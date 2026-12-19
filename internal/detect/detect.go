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
	"strings"

	"vaultline/internal/snapshot"
)

// Config holds detection thresholds.
type Config struct {
	HighEntropy     float64 // "looks encrypted" (bits/byte)
	BaselineMax     float64 // a parent file above this was already high-entropy
	MinSuspicious   int     // minimum suspicious files to raise an alert
	MinChangedRatio float64 // suspicious / changed files needed to alert
}

// DefaultConfig is tuned to be conservative.
var DefaultConfig = Config{HighEntropy: 7.5, BaselineMax: 7.0, MinSuspicious: 3, MinChangedRatio: 0.5}

var ransomExt = map[string]bool{
	".locked": true, ".encrypted": true, ".enc": true, ".crypt": true, ".crypted": true,
	".crypto": true, ".lockbit": true, ".ryk": true, ".conti": true, ".wncry": true,
}

var noteHints = []string{"readme_decrypt", "how_to_decrypt", "how_to_recover", "decrypt_instructions",
	"restore_files", "!!!read", "your_files_are_encrypted", "ransom"}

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
func Analyze(parent, cur *snapshot.Manifest, cfg Config) Report {
	rep := Report{Snapshot: cur.ID}
	base := map[string]*snapshot.File{}
	if parent != nil {
		rep.Parent = parent.ID
		for i := range parent.Files {
			base[parent.Files[i].Path] = &parent.Files[i]
		}
	}
	seen := map[string]bool{}
	notes := 0
	for _, f := range cur.Files {
		seen[f.Path] = true
		name := strings.ToLower(path.Base(f.Path))
		for _, h := range noteHints {
			if strings.Contains(name, h) {
				rep.Suspicious = append(rep.Suspicious, Finding{f.Path, "ransom note file name"})
				notes++
				break
			}
		}
		p, existed := base[f.Path]
		switch {
		case !existed:
			rep.Added++
			ext := strings.ToLower(path.Ext(f.Path))
			if ransomExt[ext] && f.Entropy >= cfg.HighEntropy {
				rep.Suspicious = append(rep.Suspicious,
					Finding{f.Path, fmt.Sprintf("new %s file with entropy %.2f", ext, f.Entropy)})
			}
		case p.SHA256 != f.SHA256:
			rep.Modified++
			if f.Entropy >= cfg.HighEntropy && p.Entropy <= cfg.BaselineMax {
				rep.Suspicious = append(rep.Suspicious,
					Finding{f.Path, fmt.Sprintf("entropy %.2f -> %.2f", p.Entropy, f.Entropy)})
			}
		}
	}
	for p := range base {
		if !seen[p] {
			rep.Deleted++
		}
	}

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
	default:
		rep.Summary = fmt.Sprintf("clean: %d modified, %d added, %d deleted", rep.Modified, rep.Added, rep.Deleted)
	}
	return rep
}

// Scan analyses a chronological list of snapshots of one source and returns
// every report plus the ID of the last snapshot taken before the first alert
// (the recommended recovery point). lastClean is "" if the first snapshot is
// already suspicious, and equals the newest snapshot if nothing was flagged.
func Scan(snaps []*snapshot.Manifest, cfg Config) (reports []Report, lastClean string) {
	var prev *snapshot.Manifest
	flagged := false
	for _, s := range snaps {
		r := Analyze(prev, s, cfg)
		reports = append(reports, r)
		if r.Alert {
			flagged = true
		}
		if !flagged {
			lastClean = s.ID
		}
		prev = s
	}
	return reports, lastClean
}
