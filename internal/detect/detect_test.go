package detect

import (
	"fmt"
	"strings"
	"testing"

	"vaultline/internal/snapshot"
)

// Entropy values used to build synthetic manifests (bits per byte).
const (
	textEnt  = 4.5 // documents, logs, source code
	photoEnt = 7.9 // JPEG/ZIP: already high before any attack
	encEnt   = 7.99
)

func file(path string, ent float64, hash string) snapshot.File {
	return snapshot.File{Path: path, Entropy: ent, SHA256: hash}
}

func manifest(id string, files ...snapshot.File) *snapshot.Manifest {
	return &snapshot.Manifest{ID: id, Files: files}
}

// docs returns n text files doc0..doc(n-1) with the given hash version.
func docs(n int, version string) []snapshot.File {
	out := make([]snapshot.File, n)
	for i := range out {
		out[i] = file(fmt.Sprintf("doc%d.txt", i), textEnt, fmt.Sprintf("doc%d-%s", i, version))
	}
	return out
}

func analyze(parent, cur *snapshot.Manifest) Report {
	return Analyze(parent, cur, DefaultConfig)
}

// ---------- normal activity must not alert ----------

func TestFirstBackupIsClean(t *testing.T) {
	r := analyze(nil, manifest("s1", docs(20, "v1")...))
	if r.Alert {
		t.Fatalf("first backup flagged: %s", r.Summary)
	}
	if r.Added != 20 || r.Parent != "" {
		t.Fatalf("added=%d parent=%q", r.Added, r.Parent)
	}
}

func TestFirstBackupOfAlreadyEncryptedDataIsNotFlaggedByEntropy(t *testing.T) {
	// With no parent there is no baseline, so high entropy alone is not
	// evidence (it could just be a photo library).
	var fs []snapshot.File
	for i := range 10 {
		fs = append(fs, file(fmt.Sprintf("img%d.jpg", i), encEnt, fmt.Sprint(i)))
	}
	if r := analyze(nil, manifest("s1", fs...)); r.Alert {
		t.Fatalf("photo library flagged: %s", r.Summary)
	}
}

func TestEditedDocumentsAreClean(t *testing.T) {
	parent := manifest("p", docs(20, "v1")...)
	cur := manifest("c", docs(20, "v2")...) // every doc edited, still text
	r := analyze(parent, cur)
	if r.Alert || r.Modified != 20 {
		t.Fatalf("alert=%v modified=%d: %s", r.Alert, r.Modified, r.Summary)
	}
}

func TestReplacedPhotosAreNotFalsePositives(t *testing.T) {
	var p, c []snapshot.File
	for i := range 10 {
		name := fmt.Sprintf("photo%d.jpg", i)
		p = append(p, file(name, photoEnt, name+"-v1"))
		c = append(c, file(name, encEnt, name+"-v2")) // re-edited, still ~8
	}
	if r := analyze(manifest("p", p...), manifest("c", c...)); r.Alert {
		t.Fatalf("re-edited photos flagged: %s", r.Summary)
	}
}

func TestManyNewHighEntropyFilesWithNormalNamesAreClean(t *testing.T) {
	// e.g. importing a camera roll or downloading archives.
	cur := docs(5, "v1")
	for i := range 50 {
		cur = append(cur, file(fmt.Sprintf("IMG_%04d.jpg", i), encEnt, fmt.Sprint(i)))
	}
	if r := analyze(manifest("p", docs(5, "v1")...), manifest("c", cur...)); r.Alert {
		t.Fatalf("camera import flagged: %s", r.Summary)
	}
}

func TestDeletingFilesIsClean(t *testing.T) {
	r := analyze(manifest("p", docs(20, "v1")...), manifest("c", docs(5, "v1")...))
	if r.Alert || r.Deleted != 15 {
		t.Fatalf("alert=%v deleted=%d", r.Alert, r.Deleted)
	}
}

// ---------- attacks must alert ----------

func TestInPlaceEncryptionAlerts(t *testing.T) {
	parent := manifest("p", docs(10, "v1")...)
	cur := docs(10, "v1")
	for i := range 6 {
		cur[i].Entropy, cur[i].SHA256 = encEnt, "enc"+fmt.Sprint(i)
	}
	r := analyze(parent, manifest("c", cur...))
	if !r.Alert || len(r.Suspicious) != 6 {
		t.Fatalf("alert=%v suspicious=%d: %s", r.Alert, len(r.Suspicious), r.Summary)
	}
	if !strings.Contains(r.Suspicious[0].Reason, "4.50 -> 7.99") {
		t.Errorf("reason should show the entropy jump, got %q", r.Suspicious[0].Reason)
	}
}

func TestRansomNoteAloneAlerts(t *testing.T) {
	cur := append(docs(10, "v1"), file("HOW_TO_DECRYPT.html", textEnt, "note"))
	r := analyze(manifest("p", docs(10, "v1")...), manifest("c", cur...))
	if !r.Alert || !strings.Contains(r.Summary, "ransom note") {
		t.Fatalf("note not detected: %s", r.Summary)
	}
}

func TestRansomNoteNameIsCaseInsensitiveAndInSubdirs(t *testing.T) {
	cur := append(docs(3, "v1"), file("dept/sales/ReadMe_Decrypt.TXT", textEnt, "note"))
	if r := analyze(manifest("p", docs(3, "v1")...), manifest("c", cur...)); !r.Alert {
		t.Fatalf("note in subdir / mixed case missed: %s", r.Summary)
	}
}

func TestRansomNoteInFirstBackupAlerts(t *testing.T) {
	cur := append(docs(3, "v1"), file("README_DECRYPT.txt", textEnt, "note"))
	if r := analyze(nil, manifest("s1", cur...)); !r.Alert {
		t.Fatal("note in first backup missed")
	}
}

func TestEncryptAndRenameToRansomExtensionAlerts(t *testing.T) {
	// Originals disappear, encrypted copies appear as *.locked.
	var cur []snapshot.File
	for i := range 6 {
		cur = append(cur, file(fmt.Sprintf("doc%d.txt.locked", i), encEnt, fmt.Sprint(i)))
	}
	cur = append(cur, docs(10, "v1")[6:]...)
	r := analyze(manifest("p", docs(10, "v1")...), manifest("c", cur...))
	if !r.Alert || r.Added != 6 || r.Deleted != 6 {
		t.Fatalf("alert=%v added=%d deleted=%d: %s", r.Alert, r.Added, r.Deleted, r.Summary)
	}
}

func TestLowEntropyFileWithRansomExtensionIsNotSuspicious(t *testing.T) {
	// A plain-text "notes.enc" is not encrypted data.
	cur := docs(3, "v1")
	for i := range 5 {
		cur = append(cur, file(fmt.Sprintf("n%d.enc", i), textEnt, fmt.Sprint(i)))
	}
	if r := analyze(manifest("p", docs(3, "v1")...), manifest("c", cur...)); r.Alert {
		t.Fatalf("low-entropy .enc flagged: %s", r.Summary)
	}
}

// ---------- exact thresholds (DefaultConfig) ----------

func TestThresholds(t *testing.T) {
	cases := []struct {
		name      string
		encrypted int     // docs whose entropy jumps
		edited    int     // docs edited normally
		baseline  float64 // parent entropy of the encrypted docs
		newEnt    float64 // entropy after the change
		alert     bool
	}{
		{"3 files, 100% of changes", 3, 0, textEnt, encEnt, true},
		{"2 files is below MinSuspicious", 2, 0, textEnt, encEnt, false},
		{"exactly 50% of changes", 3, 3, textEnt, encEnt, true},
		{"just under 50% of changes", 3, 4, textEnt, encEnt, false},
		{"new entropy exactly 7.5 counts", 3, 0, textEnt, 7.5, true},
		{"new entropy 7.49 does not count", 3, 0, textEnt, 7.49, false},
		{"baseline exactly 7.0 counts", 3, 0, 7.0, encEnt, true},
		{"baseline 7.01 was already high", 3, 0, 7.01, encEnt, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := tc.encrypted + tc.edited
			parent := docs(n, "v1")
			cur := docs(n, "v2") // every file changed
			for i := range tc.encrypted {
				parent[i].Entropy = tc.baseline
				cur[i].Entropy = tc.newEnt
			}
			r := analyze(manifest("p", parent...), manifest("c", cur...))
			if r.Alert != tc.alert {
				t.Fatalf("alert=%v want %v: %s", r.Alert, tc.alert, r.Summary)
			}
		})
	}
}

// ---------- Scan: picking the recovery point ----------

func TestScan(t *testing.T) {
	clean := func(id string) *snapshot.Manifest { return manifest(id, docs(10, "v1")...) }
	attacked := func(id string) *snapshot.Manifest {
		return manifest(id, append(docs(10, "v1"), file("README_DECRYPT.txt", textEnt, "n"))...)
	}

	t.Run("empty", func(t *testing.T) {
		reports, last := Scan(nil, DefaultConfig)
		if len(reports) != 0 || last != "" {
			t.Fatalf("reports=%d last=%q", len(reports), last)
		}
	})
	t.Run("nothing flagged returns newest", func(t *testing.T) {
		_, last := Scan([]*snapshot.Manifest{clean("a"), clean("b"), clean("c")}, DefaultConfig)
		if last != "c" {
			t.Fatalf("last=%q want c", last)
		}
	})
	t.Run("first snapshot already infected", func(t *testing.T) {
		_, last := Scan([]*snapshot.Manifest{attacked("a"), clean("b")}, DefaultConfig)
		if last != "" {
			t.Fatalf("last=%q want empty", last)
		}
	})
	t.Run("clean snapshots after an attack do not move the recovery point", func(t *testing.T) {
		// The user deletes the note after the attack; the next snapshot looks
		// clean relative to its (infected) parent but is still not safe.
		inf := attacked("c")
		later := manifest("d", docs(10, "v1")...)
		reports, last := Scan([]*snapshot.Manifest{clean("a"), clean("b"), inf, later}, DefaultConfig)
		if !reports[2].Alert || reports[3].Alert {
			t.Fatalf("want only c flagged, got c=%v d=%v", reports[2].Alert, reports[3].Alert)
		}
		if last != "b" {
			t.Fatalf("last=%q want b", last)
		}
	})
}

// ---------- known blind spots ----------
//
// These tests document attacks the current rules MISS (or legitimate files
// they wrongly flag). They assert today's behaviour so the suite stays green;
// when the detector is improved, flip the assertion.

// ---------- slow attacks: cumulative window in Scan ----------

// chain builds snapshots s0..sN of 20 docs. perDay[d] docs are encrypted
// between s(d) and s(d+1), continuing where the previous day stopped.
func chain(perDay ...int) []*snapshot.Manifest {
	snaps := []*snapshot.Manifest{manifest("s0", docs(20, "v1")...)}
	next := 0
	for d, k := range perDay {
		cur := append([]snapshot.File(nil), snaps[len(snaps)-1].Files...)
		for range k {
			cur[next].Entropy, cur[next].SHA256 = encEnt, fmt.Sprintf("enc%d", next)
			next++
		}
		snaps = append(snaps, manifest(fmt.Sprintf("s%d", d+1), cur...))
	}
	return snaps
}

func alerts(reports []Report) string {
	var b strings.Builder
	for _, r := range reports {
		if r.Alert {
			b.WriteString("A")
		} else {
			b.WriteString(".")
		}
	}
	return b.String()
}

func TestSlowAttackIsCaughtCumulatively(t *testing.T) {
	// 2 files per backup: no single backup reaches MinSuspicious=3.
	reports, last := Scan(chain(2, 2, 2, 2, 2), DefaultConfig)
	for _, r := range reports {
		t.Logf("%s alert=%v %s", r.Snapshot, r.Alert, r.Summary)
	}
	// s3 crosses 5 (2+2+2); s1 and s2 are its early stage; s4, s5 keep adding.
	if got := alerts(reports); got != ".AAAAA" {
		t.Fatalf("alerts = %s, want .AAAAA", got)
	}
	if !strings.Contains(reports[3].Summary, "slow attack: 6 files") {
		t.Errorf("s3 summary = %q", reports[3].Summary)
	}
	if !strings.Contains(reports[1].Summary, "early stage of the attack flagged at s3") {
		t.Errorf("s1 summary = %q", reports[1].Summary)
	}
	if last != "s0" {
		t.Fatalf("recovery point = %q, want s0 (before the first encrypted file)", last)
	}
}

func TestOneFilePerBackupIsCaughtWithinTheWindow(t *testing.T) {
	reports, last := Scan(chain(1, 1, 1, 1, 1, 1), DefaultConfig)
	if got := alerts(reports); got != ".AAAAAA" {
		t.Fatalf("alerts = %s", got)
	}
	if last != "s0" {
		t.Fatalf("recovery point = %q", last)
	}
}

func TestSporadicSingleFilesOutsideTheWindowAreNotFlagged(t *testing.T) {
	// One file every 3 backups: at most 3 within any 7-backup window.
	reports, last := Scan(chain(1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1), DefaultConfig)
	if got := alerts(reports); strings.Contains(got, "A") {
		t.Fatalf("alerts = %s", got)
	}
	if last != reports[len(reports)-1].Snapshot {
		t.Fatalf("recovery point = %q, want newest", last)
	}
}

func TestBigAttackPullsRecoveryPointBeforeItsPrecursor(t *testing.T) {
	// 1 file, then a normal alert of 10 files: the single file a day earlier
	// is the same attack starting, so recover from before it.
	reports, last := Scan(chain(0, 1, 10), DefaultConfig)
	if got := alerts(reports); got != "..AA" {
		t.Fatalf("alerts = %s", got)
	}
	if last != "s1" {
		t.Fatalf("recovery point = %q, want s1", last)
	}
}

func TestWindowZeroDisablesCumulative(t *testing.T) {
	cfg := DefaultConfig
	cfg.Window = 0
	reports, _ := Scan(chain(2, 2, 2, 2, 2), cfg)
	if got := alerts(reports); strings.Contains(got, "A") {
		t.Fatalf("alerts = %s", got)
	}
}

func TestKnownGapDilutionByNormalEdits(t *testing.T) {
	// 5 documents encrypted while 10 others are edited normally: 5/15 = 33%
	// is under MinChangedRatio, so the attack hides in normal churn.
	parent := docs(15, "v1")
	cur := docs(15, "v2")
	for i := range 5 {
		cur[i].Entropy = encEnt
	}
	r := analyze(manifest("p", parent...), manifest("c", cur...))
	if r.Alert {
		t.Fatalf("gap closed? %s (update this test)", r.Summary)
	}
	t.Logf("MISSED: %d suspicious files hidden among %d changes", len(r.Suspicious), r.Modified)
}

// ---------- encrypt-to-new-file: three pairing layers ----------

// sized returns n text docs with distinct sizes (10 KB, 11 KB, ...).
func sized(n int) []snapshot.File {
	out := docs(n, "v1")
	for i := range out {
		out[i].Size = int64(10_000 + 1_000*i)
	}
	return out
}

// replaceAll deletes every doc and adds an encrypted copy named by name(i)
// whose size is the original plus pad(i).
func replaceAll(orig []snapshot.File, name func(int) string, pad func(int) int64) []snapshot.File {
	var cur []snapshot.File
	for i, d := range orig {
		f := file(name(i), encEnt, fmt.Sprint("enc", i))
		f.Size = d.Size + pad(i)
		cur = append(cur, f)
	}
	return cur
}

func TestLayer1NamePrefixPairing(t *testing.T) {
	orig := sized(10)
	cur := replaceAll(orig, func(i int) string { return orig[i].Path + ".x7k2q" },
		func(i int) int64 { return int64(50_000 + i*7_919) }) // sizes unrelated: only the name can pair
	r := analyze(manifest("p", orig...), manifest("c", cur...))
	if !r.Alert || len(r.Suspicious) != 10 {
		t.Fatalf("alert=%v suspicious=%d: %s", r.Alert, len(r.Suspicious), r.Summary)
	}
	if !strings.Contains(r.Suspicious[0].Reason, "replaces deleted doc0.txt") {
		t.Errorf("reason = %q", r.Suspicious[0].Reason)
	}
}

func TestLayer1NamePrefixWithIDMarker(t *testing.T) {
	// Families like Phobos append "-id[...]" or "_[mail]" before the extension.
	orig := sized(5)
	cur := replaceAll(orig, func(i int) string { return orig[i].Path + "-id[8F3A].[help@evil].eking" },
		func(i int) int64 { return 99_999 })
	if r := analyze(manifest("p", orig...), manifest("c", cur...)); !r.Alert {
		t.Fatalf("id-marker rename missed: %s", r.Summary)
	}
}

func TestLayer2SizePairingWithRandomNames(t *testing.T) {
	orig := sized(10)
	cur := replaceAll(orig, func(i int) string { return fmt.Sprintf("a8f3k%d.bin", i) },
		func(i int) int64 { return int64(i * 256) }) // 0..2304 bytes appended, within SizeSlack
	r := analyze(manifest("p", orig...), manifest("c", cur...))
	if !r.Alert || len(r.Suspicious) != 10 {
		t.Fatalf("alert=%v suspicious=%d: %s", r.Alert, len(r.Suspicious), r.Summary)
	}
	if !strings.Contains(r.Suspicious[0].Reason, "same size as deleted") {
		t.Errorf("reason = %q", r.Suspicious[0].Reason)
	}
}

func TestLayer2SizeSlackBoundary(t *testing.T) {
	for _, tc := range []struct {
		pad  int64
		pair bool
	}{{0, true}, {4096, true}, {4097, false}, {-1, false}} {
		orig := sized(1)
		cur := replaceAll(orig, func(int) string { return "zz.bin" }, func(int) int64 { return tc.pad })
		r := analyze(manifest("p", orig...), manifest("c", cur...))
		if got := len(r.Suspicious) == 1; got != tc.pair {
			t.Errorf("pad %d: paired=%v want %v", tc.pad, got, tc.pair)
		}
	}
}

func TestLayer3VolumeWithRandomNamesAndSizes(t *testing.T) {
	orig := sized(10)
	cur := replaceAll(orig, func(i int) string { return fmt.Sprintf("q%d.x9z", i) },
		func(i int) int64 { return int64(20_000 + i*13_337) }) // padding defeats size pairing
	r := analyze(manifest("p", orig...), manifest("c", cur...))
	if len(r.Suspicious) != 0 {
		t.Fatalf("expected no 1:1 pairs, got %v", r.Suspicious)
	}
	if !r.Alert || !strings.Contains(r.Summary, "10 low-entropy files deleted") {
		t.Fatalf("volume rule missed: %s", r.Summary)
	}
}

func TestLayer3NeedsEnoughOnBothSides(t *testing.T) {
	// 4 docs swapped for 4 unfamiliar blobs: below MinSwap=5.
	orig := sized(4)
	cur := replaceAll(orig, func(i int) string { return fmt.Sprintf("q%d.x9z", i) },
		func(i int) int64 { return int64(20_000 + i*13_337) })
	if r := analyze(manifest("p", orig...), manifest("c", cur...)); r.Alert {
		t.Fatalf("4 swaps flagged: %s", r.Summary)
	}
}

// ---------- the new layers must not flag normal activity ----------

func TestCleanupPlusDownloadsIsNotFlagged(t *testing.T) {
	// Delete 10 old docs and download 10 photos of unrelated sizes. Photos
	// use an extension the backup has seen before, so layer 3 ignores them.
	orig := append(sized(10), func() snapshot.File {
		f := file("old.jpg", photoEnt, "old")
		f.Size = 1
		return f
	}())
	cur := []snapshot.File{orig[10]}
	for i := range 10 {
		f := file(fmt.Sprintf("dl/IMG_%d.jpg", i), photoEnt, fmt.Sprint(i))
		f.Size = int64(3_000_000 + i)
		cur = append(cur, f)
	}
	if r := analyze(manifest("p", orig...), manifest("c", cur...)); r.Alert {
		t.Fatalf("cleanup + downloads flagged: %s", r.Summary)
	}
}

func TestRenamedPhotoIsNotFlagged(t *testing.T) {
	// The deleted original was already high-entropy, so it is not a "document
	// that became encrypted" even though name and size both match.
	var p, c []snapshot.File
	for i := range 5 {
		f := file(fmt.Sprintf("pic%d.jpg", i), photoEnt, fmt.Sprint(i))
		f.Size = 1000
		p = append(p, f)
		g := file(fmt.Sprintf("pic%d.jpg.bak", i), photoEnt, fmt.Sprint(i))
		g.Size = 1000
		c = append(c, g)
	}
	if r := analyze(manifest("p", p...), manifest("c", c...)); r.Alert || len(r.Suspicious) != 0 {
		t.Fatalf("renamed photos flagged: %s %v", r.Summary, r.Suspicious)
	}
}

func TestEachDeletedFilePairsOnlyOnce(t *testing.T) {
	// One deleted doc, five same-size encrypted blobs: only one can pair.
	orig := sized(1)
	var cur []snapshot.File
	for i := range 5 {
		f := file(fmt.Sprintf("b%d.bin", i), encEnt, fmt.Sprint(i))
		f.Size = orig[0].Size
		cur = append(cur, f)
	}
	r := analyze(manifest("p", orig...), manifest("c", cur...))
	if len(r.Suspicious) != 1 {
		t.Fatalf("want 1 pair, got %d: %v", len(r.Suspicious), r.Suspicious)
	}
}

// ---------- ransom note: name + format + size ----------

func TestRansomNoteRecognition(t *testing.T) {
	cases := []struct {
		path string
		size int64
		note bool
	}{
		// real note names
		{"README_DECRYPT.txt", 300, true},
		{"dept/Restore-My-Files.txt", 2_000, true}, // LockBit
		{"HOW TO DECRYPT FILES.hta", 9_000, true},  // spaces
		{"RyukReadMe.html", 4_000, true},
		{"@Please_Read_Me@.txt", 1_000, true}, // WannaCry
		{"decrypt_info.url", 200, true},
		{"README_DECRYPT.txt", 64 << 10, true}, // exactly at the size limit
		// legitimate files that used to be (or could be) flagged
		{"papers/ransomware_survey_2026.pdf", 2_000_000, false},
		{"ransom_case_notes.txt", 3_000, false}, // generic word is no longer a hint
		{"docs/restore_files_guide.docx", 40_000, false},
		{"README_DECRYPT.pdf", 300, false},        // wrong format
		{"README_DECRYPT.txt", 64<<10 + 1, false}, // too big for a note
		{"how_to_recover_deleted_photos.txt", 500_000, false},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			f := file(tc.path, textEnt, "x")
			f.Size = tc.size
			r := analyze(manifest("p", docs(3, "v1")...), manifest("c", append(docs(3, "v1"), f)...))
			if r.Alert != tc.note {
				t.Fatalf("alert=%v want %v: %s", r.Alert, tc.note, r.Summary)
			}
		})
	}
}
