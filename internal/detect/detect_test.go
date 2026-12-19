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

func TestKnownGapSlowAttackBelowMinSuspicious(t *testing.T) {
	// Encrypting 2 files per backup never reaches MinSuspicious=3, so an
	// attacker that goes slowly over many days is never flagged.
	snaps := []*snapshot.Manifest{manifest("s0", docs(20, "v1")...)}
	for day := 1; day <= 5; day++ {
		cur := append([]snapshot.File(nil), snaps[len(snaps)-1].Files...)
		for _, i := range []int{2*day - 2, 2*day - 1} {
			cur[i].Entropy, cur[i].SHA256 = encEnt, fmt.Sprintf("enc%d", i)
		}
		snaps = append(snaps, manifest(fmt.Sprintf("s%d", day), cur...))
	}
	reports, last := Scan(snaps, DefaultConfig)
	for _, r := range reports {
		if r.Alert {
			t.Fatalf("gap closed? %s flagged: %s (update this test)", r.Snapshot, r.Summary)
		}
	}
	t.Logf("MISSED: 10 of 20 files encrypted over 5 backups; recovery point reported as %s (infected)", last)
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

func TestKnownGapEncryptToUnlistedExtension(t *testing.T) {
	// Ransomware that writes encrypted copies under a random extension and
	// deletes the originals shows up as added+deleted, not modified, and the
	// extension is not in the list, so no file is suspicious.
	var cur []snapshot.File
	for i := range 10 {
		cur = append(cur, file(fmt.Sprintf("doc%d.txt.x7k2q", i), encEnt, fmt.Sprint(i)))
	}
	r := analyze(manifest("p", docs(10, "v1")...), manifest("c", cur...))
	if r.Alert {
		t.Fatalf("gap closed? %s (update this test)", r.Summary)
	}
	t.Logf("MISSED: all 10 docs replaced by encrypted copies (%d added, %d deleted)", r.Added, r.Deleted)
}

func TestKnownGapNoteHintFalsePositive(t *testing.T) {
	// "ransom" is a substring hint, so a legitimate research paper alerts.
	cur := append(docs(10, "v1"), file("papers/ransomware_survey_2026.pdf", 7.9, "pdf"))
	r := analyze(manifest("p", docs(10, "v1")...), manifest("c", cur...))
	if !r.Alert {
		t.Fatalf("gap closed? no longer flagged (update this test)")
	}
	t.Logf("FALSE POSITIVE: %s", r.Summary)
}
