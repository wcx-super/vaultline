// Package detect flags snapshots that look like a ransomware attack and
// finds the last clean recovery point.
//
// Ransomware rewrites files with encrypted bytes. Encrypted data is close to
// uniformly random, so its Shannon entropy jumps to ~8 bits/byte. Judging a
// file's entropy alone gives false alarms (JPEGs and ZIPs are already ~8), so
// each file is compared against its own baseline in the previous snapshot:
// a low-entropy document that suddenly becomes high-entropy is suspicious.
// A snapshot is flagged when many files show this at once, or when known
// ransom notes / ransomware extensions appear.
package detect

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"vaultline/internal/snapshot"
)

// Config holds detection thresholds.
type Config struct {
	HighEntropy     float64 // "looks encrypted" (bits/byte)
	BaselineMax     float64 // a parent file above this was already high-entropy
	MinSuspicious   int     // minimum suspicious files to raise an alert
	MinChangedRatio float64 // suspicious / changed files needed to alert

	// Encrypt-to-new-file attacks: the original is deleted and an encrypted
	// copy appears under another name.
	SizeSlack int64 // an encrypted copy may be up to this many bytes larger (appended key/footer)
	MinSwap   int   // unpaired low-entropy deletions AND unfamiliar high-entropy additions needed to alert

	// Slow attacks: a few files per backup, each backup below MinSuspicious.
	// Scan sums suspicious files over the last Window backups.
	Window        int // number of consecutive backups to sum over (0 disables)
	MinCumulative int // suspicious files within the window needed to alert
}

// DefaultConfig is tuned to be conservative.
var DefaultConfig = Config{
	HighEntropy: 7.5, BaselineMax: 7.0, MinSuspicious: 3, MinChangedRatio: 0.5,
	SizeSlack: 4096, MinSwap: 5,
	Window: 7, MinCumulative: 5,
}

var ransomExt = map[string]bool{
	".locked": true, ".encrypted": true, ".enc": true, ".crypt": true, ".crypted": true,
	".crypto": true, ".lockbit": true, ".ryk": true, ".conti": true, ".wncry": true,
}

// noteHints are fragments of real ransom-note file names (WannaCry, Ryuk,
// LockBit, STOP/Djvu, Conti, ...). Names are lower-cased and '-' / ' ' are
// turned into '_' before matching. A generic word such as "ransom" is not a
// hint: it matches research papers and security reports.
var noteHints = []string{"readme_decrypt", "how_to_decrypt", "how_to_recover", "decrypt_instructions",
	"decrypt_info", "decrypt_my_files", "restore_files", "restore_my_files", "!!!read",
	"your_files_are_encrypted", "files_encrypted", "ryukreadme", "@please_read_me@"}

// noteExt are the formats ransom notes are dropped in.
var noteExt = map[string]bool{".txt": true, ".html": true, ".htm": true, ".hta": true, ".rtf": true, ".url": true}

const noteReason = "ransom note file name"

// noteMaxSize: real notes are a few KB of text. A large file with a
// note-like name is a document, not a note.
const noteMaxSize = 64 << 10

// isRansomNote reports whether f looks like a ransom note: a known note name,
// in a text format, and small.
func isRansomNote(f *snapshot.File) bool {
	base := strings.ToLower(path.Base(f.Path))
	if !noteExt[path.Ext(base)] || f.Size > noteMaxSize {
		return false
	}
	name := strings.NewReplacer("-", "_", " ", "_").Replace(base)
	for _, h := range noteHints {
		if strings.Contains(name, h) {
			return true
		}
	}
	return false
}

// Finding is one suspicious file.
type Finding struct {
	Path   string
	Reason string
}

// Report is the analysis of one snapshot against its parent.
type Report struct {
	Snapshot   string
	Parent     string
	Modified   int
	Added      int
	Deleted    int
	Suspicious []Finding
	Alert      bool
	Summary    string
}

// Analyze compares cur with its parent (which may be nil for a first backup).
//
// Besides in-place encryption (same path, entropy jumps), it looks for
// ransomware that writes an encrypted copy under a new name and deletes the
// original. Each new high-entropy file is matched against deleted
// low-entropy files in three layers:
//
//  1. name: the new path starts with the deleted path (doc.txt -> doc.txt.x7k2q)
//  2. size: same size, or at most SizeSlack bytes larger (encryption barely
//     changes size), so a completely random new name is still caught
//  3. volume: if nothing pairs (random name AND random size), many
//     low-entropy files disappearing while about as many high-entropy files
//     with never-seen extensions appear is itself an alert
func Analyze(parent, cur *snapshot.Manifest, cfg Config) Report {
	rep := Report{Snapshot: cur.ID}
	base := map[string]*snapshot.File{}
	knownExt := map[string]bool{}
	if parent != nil {
		rep.Parent = parent.ID
		for i := range parent.Files {
			f := &parent.Files[i]
			base[f.Path] = f
			knownExt[strings.ToLower(path.Ext(f.Path))] = true
		}
	}
	seen := map[string]bool{}
	notes := 0
	var added []*snapshot.File // new files that look encrypted
	for i := range cur.Files {
		f := &cur.Files[i]
		seen[f.Path] = true
		if isRansomNote(f) {
			rep.Suspicious = append(rep.Suspicious, Finding{f.Path, noteReason})
			notes++
		}
		p, existed := base[f.Path]
		switch {
		case !existed:
			rep.Added++
			if f.Entropy >= cfg.HighEntropy {
				added = append(added, f)
			}
		case p.SHA256 != f.SHA256:
			rep.Modified++
			if f.Entropy >= cfg.HighEntropy && p.Entropy <= cfg.BaselineMax {
				rep.Suspicious = append(rep.Suspicious,
					Finding{f.Path, fmt.Sprintf("entropy %.2f -> %.2f", p.Entropy, f.Entropy)})
			}
		}
	}
	// Deleted files that were low-entropy are candidates for "encrypted
	// elsewhere". Iterate in parent order so results are deterministic.
	deleted := map[string]*snapshot.File{}
	var bySize []*snapshot.File
	if parent != nil {
		for i := range parent.Files {
			p := &parent.Files[i]
			if seen[p.Path] {
				continue
			}
			rep.Deleted++
			if p.Entropy <= cfg.BaselineMax {
				deleted[p.Path] = p
				bySize = append(bySize, p)
			}
		}
	}
	sort.SliceStable(bySize, func(i, j int) bool { return bySize[i].Size < bySize[j].Size })
	used := map[string]bool{}
	pair := make([]*snapshot.File, len(added)) // deleted original for each added file

	// Layer 1: name. Try every prefix of the new path that ends right before
	// a '.', '_' or '-' in the file name: doc.txt.x7k2q -> doc.txt, doc.
	for i, f := range added {
		dir := len(f.Path) - len(path.Base(f.Path))
		for j := len(f.Path) - 1; j > dir; j-- {
			if c := f.Path[j]; c != '.' && c != '_' && c != '-' {
				continue
			}
			if d, ok := deleted[f.Path[:j]]; ok && !used[d.Path] {
				pair[i], used[d.Path] = d, true
				break
			}
		}
	}
	// Layer 2: size. A deleted file d fits an added file f when
	// f.Size-SizeSlack <= d.Size <= f.Size. Taking added files smallest first
	// and giving each the smallest unused fitting d maximises the number of
	// pairs; a naive order lets one file take another's original when many
	// files have similar sizes.
	var open []int
	for i := range added {
		if pair[i] == nil {
			open = append(open, i)
		}
	}
	sort.SliceStable(open, func(a, b int) bool { return added[open[a]].Size < added[open[b]].Size })
	for _, i := range open {
		f := added[i]
		k := sort.Search(len(bySize), func(k int) bool { return bySize[k].Size >= f.Size-cfg.SizeSlack })
		for ; k < len(bySize) && bySize[k].Size <= f.Size; k++ {
			if d := bySize[k]; !used[d.Path] {
				pair[i], used[d.Path] = d, true
				break
			}
		}
	}
	unfamiliar := 0 // unpaired high-entropy additions with a never-seen extension
	for i, f := range added {
		ext := strings.ToLower(path.Ext(f.Path))
		switch d := pair[i]; {
		case d != nil && strings.HasPrefix(f.Path, d.Path):
			rep.Suspicious = append(rep.Suspicious, Finding{f.Path,
				fmt.Sprintf("replaces deleted %s, entropy %.2f -> %.2f", d.Path, d.Entropy, f.Entropy)})
		case d != nil:
			rep.Suspicious = append(rep.Suspicious, Finding{f.Path,
				fmt.Sprintf("same size as deleted %s (+%d B), entropy %.2f -> %.2f",
					d.Path, f.Size-d.Size, d.Entropy, f.Entropy)})
		case ransomExt[ext]:
			rep.Suspicious = append(rep.Suspicious,
				Finding{f.Path, fmt.Sprintf("new %s file with entropy %.2f", ext, f.Entropy)})
		case parent != nil && !knownExt[ext]:
			unfamiliar++
		}
	}
	// Layer 3: volume.
	lostDocs := len(deleted) - len(used)
	swap := lostDocs >= cfg.MinSwap && unfamiliar >= cfg.MinSwap &&
		2*min(lostDocs, unfamiliar) >= max(lostDocs, unfamiliar)

	changed := rep.Modified + rep.Added
	hits := len(rep.Suspicious) - notes
	ratio := 0.0
	if changed > 0 {
		ratio = float64(hits) / float64(changed)
	}
	switch {
	case notes > 0:
		rep.Alert = true
		rep.Summary = fmt.Sprintf("ransom note detected (%d file(s)); %d files look encrypted", notes, hits)
	case hits >= cfg.MinSuspicious && ratio >= cfg.MinChangedRatio:
		rep.Alert = true
		rep.Summary = fmt.Sprintf("%d of %d changed files look newly encrypted (%.0f%%)", hits, changed, ratio*100)
	case swap:
		rep.Alert = true
		rep.Summary = fmt.Sprintf("%d low-entropy files deleted while %d high-entropy files with new extensions appeared",
			lostDocs, unfamiliar)
	default:
		rep.Summary = fmt.Sprintf("clean: %d modified, %d added, %d deleted", rep.Modified, rep.Added, rep.Deleted)
	}
	return rep
}

// hits counts the suspicious files in r that are not ransom notes.
func hits(r Report) int {
	n := 0
	for _, f := range r.Suspicious {
		if f.Reason != noteReason {
			n++
		}
	}
	return n
}

// Scan analyses a chronological list of snapshots of one source and returns
// every report plus the ID of the recommended recovery point.
//
// Each snapshot is first compared with the one before it (Analyze). On top
// of that, Scan sums suspicious files over the last cfg.Window snapshots, so
// an attacker that encrypts only one or two files per backup, and therefore
// never trips a single-snapshot alert, is still flagged once the total
// reaches cfg.MinCumulative.
//
// When an alert fires, earlier snapshots in the window that already had
// suspicious files are treated as the start of the same attack: they are
// marked as alerts too and the recovery point moves to before them.
//
// lastClean is "" if the very first snapshot is already infected, and the
// newest snapshot if nothing was flagged.
func Scan(snaps []*snapshot.Manifest, cfg Config) (reports []Report, lastClean string) {
	var prev *snapshot.Manifest
	firstBad := -1
	n := make([]int, len(snaps)) // suspicious files per snapshot
	for i, s := range snaps {
		r := Analyze(prev, s, cfg)
		n[i] = hits(r)
		lo := 0
		if cfg.Window > 0 {
			lo = max(0, i-cfg.Window+1)
		}
		sum := 0
		for k := lo; k <= i; k++ {
			sum += n[k]
		}
		if !r.Alert && cfg.Window > 0 && sum >= cfg.MinCumulative {
			r.Alert = true
			r.Summary = fmt.Sprintf("slow attack: %d files newly encrypted across the last %d backups",
				sum, i-lo+1)
		}
		reports = append(reports, r)
		if r.Alert {
			start := i
			for k := lo; k < i && cfg.Window > 0; k++ {
				if n[k] > 0 {
					start = k
					break
				}
			}
			for k := start; k < i; k++ {
				if n[k] > 0 && !reports[k].Alert {
					reports[k].Alert = true
					reports[k].Summary = fmt.Sprintf("%d file(s) look newly encrypted: early stage of the attack flagged at %s",
						n[k], s.ID)
				}
			}
			if firstBad < 0 || start < firstBad {
				firstBad = start
			}
		}
		prev = s
	}
	switch {
	case firstBad < 0 && len(snaps) > 0:
		lastClean = snaps[len(snaps)-1].ID
	case firstBad > 0:
		lastClean = snaps[firstBad-1].ID
	}
	return reports, lastClean
}
