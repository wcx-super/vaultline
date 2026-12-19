package engine

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultline/internal/chunker"
	"vaultline/internal/dataset"
	"vaultline/internal/detect"
	"vaultline/internal/snapshot"
)

var small = chunker.Config{Min: 2 << 10, Avg: 8 << 10, Max: 32 << 10}

func opts() BackupOptions {
	return BackupOptions{FileWorkers: 4, ChunkWorkers: 4, Chunking: small, MaxInFlight: 256 << 10}
}

func setup(t *testing.T, files int, total int64) (repo *Repo, src string) {
	t.Helper()
	src = t.TempDir()
	if err := dataset.Tree(src, files, total, 5, 42); err != nil {
		t.Fatal(err)
	}
	repo, err := Open(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	return repo, src
}

// assertSameTree checks that two directory trees have identical files.
func assertSameTree(t *testing.T, want, got string) {
	t.Helper()
	n := 0
	filepath.WalkDir(want, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, _ := filepath.Rel(want, p)
		a, _ := os.ReadFile(p)
		b, err := os.ReadFile(filepath.Join(got, rel))
		if err != nil || !bytes.Equal(a, b) {
			t.Errorf("restored %s differs: %v", rel, err)
		}
		n++
		return nil
	})
	if n == 0 {
		t.Fatal("source tree is empty")
	}
}

func TestBackupRestoreRoundTrip(t *testing.T) {
	repo, src := setup(t, 60, 6<<20)
	os.WriteFile(filepath.Join(src, "empty.txt"), nil, 0o600)

	m, err := repo.Backup(context.Background(), src, opts())
	if err != nil {
		t.Fatal(err)
	}
	if m.Stats.Files != 61 || m.Stats.NewChunks == 0 {
		t.Fatalf("unexpected stats %+v", m.Stats)
	}
	dst := t.TempDir()
	st, err := repo.Restore(context.Background(), m.ID, dst, RestoreOptions{Workers: 4})
	if err != nil {
		t.Fatal(err)
	}
	if st.Files != 61 {
		t.Fatalf("restored %d files", st.Files)
	}
	assertSameTree(t, src, dst)
	// Compare against what the OS reports for the source file rather than a
	// hard-coded 0o600: Windows has no Unix permission bits and reports a
	// writable file as 0o666 (only the read-only attribute is kept).
	want, err := os.Stat(filepath.Join(src, "empty.txt"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.Stat(filepath.Join(dst, "empty.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode().Perm() != want.Mode().Perm() {
		t.Fatalf("mode not restored: got %v, want %v", got.Mode(), want.Mode())
	}
}

// TestReadOnlyFileStaysReadOnly checks the one permission bit every platform
// supports: a read-only file (the only kind of permission Windows keeps) must
// come back read-only, and a writable file must come back writable.
func TestReadOnlyFileStaysReadOnly(t *testing.T) {
	src := t.TempDir()
	ro := filepath.Join(src, "readonly.txt")
	rw := filepath.Join(src, "writable.txt")
	if err := os.WriteFile(ro, []byte("do not edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rw, []byte("edit me"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo, err := Open(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := repo.Backup(context.Background(), src, opts())
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if _, err := repo.Restore(context.Background(), m.ID, dst, RestoreOptions{}); err != nil {
		t.Fatal(err)
	}

	writable := func(p string) bool {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()&0o200 != 0 // owner write bit
	}
	if writable(filepath.Join(dst, "readonly.txt")) {
		t.Error("read-only file was restored as writable")
	}
	if !writable(filepath.Join(dst, "writable.txt")) {
		t.Error("writable file was restored as read-only")
	}
	// The read-only flag must be real, not just reported: writing must fail.
	if err := os.WriteFile(filepath.Join(dst, "readonly.txt"), []byte("x"), 0o644); err == nil {
		t.Error("was able to overwrite a restored read-only file")
	}
}

func TestIncrementalForever(t *testing.T) {
	repo, src := setup(t, 40, 4<<20)
	ctx := context.Background()
	first, err := repo.Backup(ctx, src, opts())
	if err != nil {
		t.Fatal(err)
	}

	// Nothing changed: no file is even read.
	second, err := repo.Backup(ctx, src, opts())
	if err != nil {
		t.Fatal(err)
	}
	if second.Parent != first.ID || second.Stats.FilesReused != 40 || second.Stats.BytesScanned != 0 {
		t.Fatalf("unchanged backup did work: %+v", second.Stats)
	}

	// Insert a line in the middle of one file: CDC means only ~1-2 chunks change.
	p := filepath.Join(src, "dept01", "doc0001.txt")
	data, _ := os.ReadFile(p)
	edited := append(append(append([]byte{}, data[:len(data)/2]...), "NEW PARAGRAPH\n"...), data[len(data)/2:]...)
	os.WriteFile(p, edited, 0o644)

	// A byte-identical copy of an existing file dedups to zero new chunks.
	same, _ := os.ReadFile(filepath.Join(src, "dept02", "doc0002.txt"))
	os.WriteFile(filepath.Join(src, "copy-of-doc0002.txt"), same, 0o644)

	third, err := repo.Backup(ctx, src, opts())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("after edit: read %d bytes, wrote %d new chunks (%d bytes)",
		third.Stats.BytesScanned, third.Stats.NewChunks, third.Stats.NewRawBytes)
	if third.Stats.NewChunks > 3 {
		t.Fatalf("small edit created %d new chunks", third.Stats.NewChunks)
	}

	// Every snapshot is still a full, independent restore point.
	for _, m := range []*snapshot.Manifest{first, third} {
		dst := t.TempDir()
		if _, err := repo.Restore(ctx, m.ID, dst, RestoreOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	dst := t.TempDir()
	repo.Restore(ctx, third.ID, dst, RestoreOptions{})
	assertSameTree(t, src, dst)
}

func TestVerifyFindsCorruptionAndRestoreRefusesIt(t *testing.T) {
	repo, src := setup(t, 20, 2<<20)
	ctx := context.Background()
	m, err := repo.Backup(ctx, src, opts())
	if err != nil {
		t.Fatal(err)
	}
	if rep, _ := repo.Verify(ctx, 4); !rep.Healthy() {
		t.Fatal("fresh repo should be healthy")
	}

	// Flip one byte inside one chunk on disk.
	victim := m.Files[3].Chunks[0]
	p := filepath.Join(repo.Root, "chunks", victim[:2], victim[2:])
	os.Chmod(p, 0o644)
	raw, _ := os.ReadFile(p)
	raw[len(raw)/2] ^= 0x01
	os.WriteFile(p, raw, 0o444)

	rep, err := repo.Verify(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Healthy() || len(rep.Corrupt) != 1 || len(rep.Damaged[m.ID]) == 0 {
		t.Fatalf("corruption not reported: %+v", rep)
	}
	if _, err := repo.Restore(ctx, m.ID, t.TempDir(), RestoreOptions{}); err == nil {
		t.Fatal("restore of corrupted data must fail")
	}
}

func TestForgetAndGC(t *testing.T) {
	repo, src := setup(t, 20, 2<<20)
	ctx := context.Background()
	a, _ := repo.Backup(ctx, src, opts())
	dataset.Attack(src, 1.0, false) // every file rewritten
	b, err := repo.Backup(ctx, src, opts())
	if err != nil {
		t.Fatal(err)
	}
	before := len(repo.Store.List())
	if err := repo.Forget(a.ID); err != nil {
		t.Fatal(err)
	}
	rep, err := repo.GC()
	if err != nil {
		t.Fatal(err)
	}
	if rep.Removed == 0 || len(repo.Store.List()) != before-rep.Removed {
		t.Fatalf("gc did not reclaim: %+v", rep)
	}
	if _, err := repo.Restore(ctx, b.ID, t.TempDir(), RestoreOptions{}); err != nil {
		t.Fatalf("gc broke a live snapshot: %v", err)
	}
}

func TestCancellationLeavesNoSnapshot(t *testing.T) {
	repo, src := setup(t, 50, 8<<20)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := repo.Backup(ctx, src, opts()); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if snaps, _ := repo.Snapshots.List(); len(snaps) != 0 {
		t.Fatal("cancelled backup saved a snapshot")
	}
	if _, err := os.Stat(filepath.Join(repo.Root, "lock")); !os.IsNotExist(err) {
		t.Fatal("lock not released")
	}
}

func TestWriterLockIsExclusive(t *testing.T) {
	repo, _ := setup(t, 1, 1024)
	unlock, err := repo.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GC(); !errors.Is(err, ErrLocked) {
		t.Fatalf("GC ran while locked: %v", err)
	}
	unlock()
	if _, err := repo.GC(); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRejectsPathTraversal(t *testing.T) {
	repo, _ := setup(t, 1, 1024)
	evil := &snapshot.Manifest{ID: "evil", Files: []snapshot.File{{Path: "../../etc/cron.d/x", Mode: 0o644}}}
	if err := repo.Snapshots.Save(evil); err != nil {
		t.Fatal(err)
	}
	_, err := repo.Restore(context.Background(), "evil", t.TempDir(), RestoreOptions{})
	if err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("want unsafe path error, got %v", err)
	}
}

func TestRansomwareDetectionFindsLastCleanSnapshot(t *testing.T) {
	repo, src := setup(t, 40, 4<<20)
	ctx := context.Background()

	clean1, _ := repo.Backup(ctx, src, opts())
	// Normal work: edit a couple of documents and replace a photo.
	os.WriteFile(filepath.Join(src, "dept01", "doc0001.txt"), dataset.Text(50_000, 7), 0o644)
	os.WriteFile(filepath.Join(src, "dept00", "photo0000.jpg"), dataset.Random(80_000, 9), 0o644)
	clean2, _ := repo.Backup(ctx, src, opts())

	// Attack: encrypt 60% of files and rename them, drop a ransom note.
	if _, err := dataset.Attack(src, 0.6, true); err != nil {
		t.Fatal(err)
	}
	attacked, err := repo.Backup(ctx, src, opts())
	if err != nil {
		t.Fatal(err)
	}

	snaps, _ := repo.Snapshots.List()
	reports, lastClean := detect.Scan(snaps, detect.DefaultConfig)
	for _, r := range reports {
		t.Logf("%s alert=%v %s", r.Snapshot, r.Alert, r.Summary)
	}
	if reports[0].Alert || reports[1].Alert {
		t.Fatal("false positive on normal activity (including a changed photo)")
	}
	if !reports[2].Alert || reports[2].Snapshot != attacked.ID {
		t.Fatal("attack not detected")
	}
	if lastClean != clean2.ID {
		t.Fatalf("last clean = %s, want %s", lastClean, clean2.ID)
	}

	// Recover: restore the last clean snapshot and check it matches pre-attack data.
	dst := t.TempDir()
	if _, err := repo.Restore(ctx, lastClean, dst, RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dst, "dept01", "doc0001.txt"))
	if !bytes.Equal(b, dataset.Text(50_000, 7)) {
		t.Fatal("recovered file is not the clean version")
	}
	_ = clean1
}

func TestStealthyEncryptionWithoutNoteOrRename(t *testing.T) {
	repo, src := setup(t, 30, 3<<20)
	ctx := context.Background()
	repo.Backup(ctx, src, opts())
	var n int
	filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".txt") && n < 10 {
			dataset.Encrypt(p)
			n++
		}
		return nil
	})
	m, _ := repo.Backup(ctx, src, opts())
	parent, _ := repo.Snapshots.Load(m.Parent)
	rep := detect.Analyze(parent, m, detect.DefaultConfig)
	if !rep.Alert || len(rep.Suspicious) != 10 {
		t.Fatalf("entropy-only detection failed: %+v", rep)
	}
}

// encryptPrefix encrypts the first `fraction` of a file in place with
// AES-256-CTR, like "intermittent" ransomware (LockBit, BlackCat) that only
// encrypts part of each file to go faster.
func encryptPrefix(t *testing.T, path string, fraction float64) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key, iv := make([]byte, 32), make([]byte, aes.BlockSize)
	rand.Read(key)
	rand.Read(iv)
	block, _ := aes.NewCipher(key)
	n := int(float64(len(data)) * fraction)
	cipher.NewCTR(block, iv).XORKeyStream(data[:n], data[:n])
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestKnownGapPartialEncryption documents a blind spot with real data:
// whole-file entropy of a half-encrypted text file stays below the 7.5
// threshold, so intermittent encryption without a note or rename is missed.
// Fully encrypted files are caught (see TestStealthyEncryptionWithoutNoteOrRename).
func TestKnownGapPartialEncryption(t *testing.T) {
	for _, fraction := range []float64{0.1, 0.5, 0.9} {
		t.Run(fmt.Sprintf("%.0f%%", fraction*100), func(t *testing.T) {
			repo, src := setup(t, 20, 2<<20)
			ctx := context.Background()
			parent, err := repo.Backup(ctx, src, opts())
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
				if err == nil && d.Type().IsRegular() && filepath.Ext(p) == ".txt" {
					encryptPrefix(t, p, fraction)
					n++
				}
				return nil
			})
			cur, err := repo.Backup(ctx, src, opts())
			if err != nil {
				t.Fatal(err)
			}
			r := detect.Analyze(parent, cur, detect.DefaultConfig)
			var maxEnt float64
			for _, f := range cur.Files {
				if filepath.Ext(f.Path) == ".txt" && f.Entropy > maxEnt {
					maxEnt = f.Entropy
				}
			}
			t.Logf("%d text files %.0f%% encrypted: max entropy %.2f, alert=%v (%s)",
				n, fraction*100, maxEnt, r.Alert, r.Summary)
			if fraction <= 0.5 && r.Alert {
				t.Fatalf("gap closed? %.0f%% encryption now detected (update this test)", fraction*100)
			}
		})
	}
}

// encryptToRandomName simulates ransomware that writes an encrypted copy of
// every .txt file under a random name with an unfamiliar extension, appends
// `pad` random bytes (pad < 0 means a random length up to 64 KiB), and
// deletes the original.
func encryptToRandomName(t *testing.T, dir string, pad int) int {
	t.Helper()
	var paths []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && filepath.Ext(p) == ".txt" {
			paths = append(paths, p)
		}
		return nil
	})
	for i, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		key, iv := make([]byte, 32), make([]byte, aes.BlockSize)
		rand.Read(key)
		rand.Read(iv)
		block, _ := aes.NewCipher(key)
		cipher.NewCTR(block, iv).XORKeyStream(data, data)
		n := pad
		if n < 0 {
			n = 8192 + i*4099%57344 // varied lengths, always > SizeSlack
		}
		junk := make([]byte, n)
		rand.Read(junk)
		data = append(data, junk...)
		name := filepath.Join(filepath.Dir(p), fmt.Sprintf("%08x.x9z", i*2654435761))
		if err := os.WriteFile(name, data, 0o644); err != nil {
			t.Fatal(err)
		}
		os.Remove(p)
	}
	return len(paths)
}

func TestEncryptToRandomNameIsDetected(t *testing.T) {
	for _, tc := range []struct {
		name string
		pad  int
		want string // substring expected in the report
	}{
		{"same size (layer 2)", 0, "look newly encrypted"},
		{"small footer (layer 2)", 512, "look newly encrypted"},
		{"random padding (layer 3)", -1, "low-entropy files deleted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, src := setup(t, 30, 3<<20)
			ctx := context.Background()
			parent, err := repo.Backup(ctx, src, opts())
			if err != nil {
				t.Fatal(err)
			}
			n := encryptToRandomName(t, src, tc.pad)
			cur, err := repo.Backup(ctx, src, opts())
			if err != nil {
				t.Fatal(err)
			}
			r := detect.Analyze(parent, cur, detect.DefaultConfig)
			t.Logf("%d docs replaced: alert=%v %s", n, r.Alert, r.Summary)
			if !r.Alert || !strings.Contains(r.Summary, tc.want) {
				t.Fatalf("want alert containing %q, got alert=%v %q", tc.want, r.Alert, r.Summary)
			}
		})
	}
}
