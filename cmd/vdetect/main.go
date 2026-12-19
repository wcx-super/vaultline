// Command vdetect evaluates ransomware detection end to end on real files.
//
// Every scenario builds a fresh synthetic tree (80% text documents, 20%
// incompressible "photos"), takes a baseline backup, applies one or more
// rounds of changes with a backup after each, and runs detect.Scan over the
// chain. Attack scenarios check that an alert fires and that the recovery
// point is the last snapshot before the attack started. Benign scenarios
// check that no alert fires.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"flag"
	"fmt"
	"io/fs"
	"log"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vaultline/internal/dataset"
	"vaultline/internal/detect"
	"vaultline/internal/engine"
	"vaultline/internal/snapshot"
)

type env struct {
	src string
	rng *mrand.Rand
}

// docs and photos list the current files of each kind, sorted.
func (e *env) list(ext string) []string {
	var out []string
	filepath.WalkDir(e.src, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && filepath.Ext(p) == ext {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out
}
func (e *env) docs() []string   { return e.list(".txt") }
func (e *env) photos() []string { return e.list(".jpg") }

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// encrypt encrypts the first frac of data with AES-256-CTR under a random key.
func encrypt(data []byte, frac float64) []byte {
	block, _ := aes.NewCipher(randBytes(32))
	n := int(float64(len(data)) * frac)
	cipher.NewCTR(block, randBytes(aes.BlockSize)).XORKeyStream(data[:n], data[:n])
	return data
}

func encryptInPlace(p string, frac float64) {
	data, err := os.ReadFile(p)
	must(err)
	must(os.WriteFile(p, encrypt(data, frac), 0o644))
}

// encryptTo writes an encrypted copy of p (plus pad random bytes) to dst and
// deletes p.
func encryptTo(p, dst string, pad int) {
	data, err := os.ReadFile(p)
	must(err)
	data = append(encrypt(data, 1), randBytes(pad)...)
	must(os.WriteFile(dst, data, 0o644))
	must(os.Remove(p))
}

func appendText(p, s string) {
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o644)
	must(err)
	_, err = f.WriteString(s)
	must(err)
	must(f.Close())
}

func randomName(e *env, dir, ext string) string {
	return filepath.Join(dir, fmt.Sprintf("%016x%s", e.rng.Uint64(), ext))
}

func dropNote(e *env) {
	must(os.WriteFile(filepath.Join(e.src, "README_DECRYPT.txt"),
		[]byte("Your files are encrypted. Pay 2 BTC to recover them.\n"), 0o644))
}

type scenario struct {
	name   string
	attack bool
	rounds []func(*env) // each round is followed by a backup
}

func one(f func(*env)) []func(*env) { return []func(*env){f} }

func repeat(n int, f func(*env)) []func(*env) {
	r := make([]func(*env), n)
	for i := range r {
		r[i] = f
	}
	return r
}

// firstN applies f to the first n paths.
func firstN(paths []string, n int, f func(string)) {
	for _, p := range paths[:min(n, len(paths))] {
		f(p)
	}
}

var scenarios = []scenario{
	// ---- attacks ----
	{"Encrypt 70% in place + .locked rename + ransom note", true, one(func(e *env) {
		_, err := dataset.Attack(e.src, 0.7, true)
		must(err)
	})},
	{"Encrypt 30% in place, no rename, no note", true, one(func(e *env) {
		firstN(e.docs(), 48, func(p string) { encryptInPlace(p, 1) })
	})},
	{"Encrypt + rename to .locked, no note", true, one(func(e *env) {
		firstN(e.docs(), 40, func(p string) { encryptTo(p, p+".locked", 0) })
	})},
	{"Encrypt to random name, same size, delete original", true, one(func(e *env) {
		firstN(e.docs(), 40, func(p string) { encryptTo(p, randomName(e, filepath.Dir(p), ".bin"), 0) })
	})},
	{"Encrypt to random name + 512 B footer", true, one(func(e *env) {
		firstN(e.docs(), 40, func(p string) { encryptTo(p, randomName(e, filepath.Dir(p), ".dat"), 512) })
	})},
	{"Encrypt to random name + random padding (8-64 KiB)", true, one(func(e *env) {
		firstN(e.docs(), 40, func(p string) {
			encryptTo(p, randomName(e, filepath.Dir(p), ".x9z"), 8192+e.rng.IntN(57344))
		})
	})},
	{"Slow attack: 2 files per backup x 5 backups", true, repeat(5, func(e *env) {
		firstN(e.docs(), 2, func(p string) { encryptTo(p, p+".enc", 0) })
	})},
	{"Slow attack: 1 file per backup x 6 backups", true, repeat(6, func(e *env) {
		firstN(e.docs(), 1, func(p string) { encryptInPlace(p, 1); must(os.Rename(p, p+".dat")) })
	})},
	{"Ransom note only (encryption not started yet)", true, one(dropNote)},
	{"Intermittent encryption: first 90% of each file", true, one(func(e *env) {
		firstN(e.docs(), 40, func(p string) { encryptInPlace(p, 0.9) })
	})},
	{"Intermittent encryption: first 50% of each file", true, one(func(e *env) {
		firstN(e.docs(), 40, func(p string) { encryptInPlace(p, 0.5) })
	})},
	{"Intermittent encryption: first 10% of each file", true, one(func(e *env) {
		firstN(e.docs(), 40, func(p string) { encryptInPlace(p, 0.1) })
	})},
	{"Encrypt 5 docs hidden among 10 normal edits", true, one(func(e *env) {
		d := e.docs()
		firstN(d, 5, func(p string) { encryptInPlace(p, 1) })
		firstN(d[5:], 10, func(p string) { appendText(p, "\nreviewed and approved.\n") })
	})},

	// ---- normal activity ----
	{"Edit 20 documents", false, one(func(e *env) {
		firstN(e.docs(), 20, func(p string) { appendText(p, "\nmeeting notes: renewal approved.\n") })
	})},
	{"Insert a paragraph mid-file in 50 documents", false, one(func(e *env) {
		firstN(e.docs(), 50, func(p string) {
			b, _ := os.ReadFile(p)
			b = append(append(append([]byte{}, b[:len(b)/2]...), dataset.Text(2000, 9)...), b[len(b)/2:]...)
			must(os.WriteFile(p, b, 0o644))
		})
	})},
	{"Re-edit (replace) all photos", false, one(func(e *env) {
		for _, p := range e.photos() {
			must(os.WriteFile(p, randBytes(100<<10), 0o644))
		}
	})},
	{"Import 100 new photos", false, one(func(e *env) {
		dir := filepath.Join(e.src, "camera")
		must(os.MkdirAll(dir, 0o755))
		for i := range 100 {
			must(os.WriteFile(filepath.Join(dir, fmt.Sprintf("IMG_%04d.jpg", i)), randBytes(200<<10+i), 0o644))
		}
	})},
	{"Delete 50 documents", false, one(func(e *env) {
		firstN(e.docs(), 50, func(p string) { must(os.Remove(p)) })
	})},
	{"Move 30 documents to another folder", false, one(func(e *env) {
		dir := filepath.Join(e.src, "archive")
		must(os.MkdirAll(dir, 0o755))
		firstN(e.docs(), 30, func(p string) { must(os.Rename(p, filepath.Join(dir, filepath.Base(p)))) })
	})},
	{"Add papers named ransomware_survey.pdf etc.", false, one(func(e *env) {
		must(os.WriteFile(filepath.Join(e.src, "ransomware_survey_2026.pdf"), randBytes(2<<20), 0o644))
		must(os.WriteFile(filepath.Join(e.src, "how_to_recover_deleted_photos.txt"), dataset.Text(300<<10, 3), 0o644))
	})},
	{"Delete 20 docs and download 20 .zip files", false, one(func(e *env) {
		firstN(e.docs(), 20, func(p string) { must(os.Remove(p)) })
		for i := range 20 {
			must(os.WriteFile(filepath.Join(e.src, fmt.Sprintf("download_%02d.zip", i)), randBytes(1<<20+i*777), 0o644))
		}
	})},
	{"Gzip 20 docs (doc.txt -> doc.txt.gz)", false, one(func(e *env) {
		firstN(e.docs(), 20, func(p string) {
			b, _ := os.ReadFile(p)
			var buf bytes.Buffer
			w := gzip.NewWriter(&buf)
			w.Write(b)
			w.Close()
			must(os.WriteFile(p+".gz", buf.Bytes(), 0o644))
			must(os.Remove(p))
		})
	})},
}

type result struct {
	s           scenario
	alert       bool
	firstAlert  int // index of the first alerting snapshot, -1 if none
	clean, want string
	summary     string
}

func run(s scenario, files int, mb int64, seed uint64) result {
	root, err := os.MkdirTemp("", "vdetect-")
	must(err)
	defer os.RemoveAll(root)
	e := &env{src: filepath.Join(root, "src"), rng: mrand.New(mrand.NewPCG(seed, 7))}
	must(dataset.Tree(e.src, files, mb<<20, 5, seed))
	repo, err := engine.Open(filepath.Join(root, "repo"), false)
	must(err)
	ctx := context.Background()
	backup := func() *snapshot.Manifest {
		m, err := repo.Backup(ctx, e.src, engine.BackupOptions{})
		must(err)
		time.Sleep(2 * time.Millisecond) // distinct, ordered snapshot IDs
		return m
	}
	// Two clean backups first, so the attack never hits the first snapshot.
	backup()
	appendText(e.docs()[len(e.docs())-1], "\nnormal day.\n")
	baseline := backup()
	for _, round := range s.rounds {
		round(e)
		backup()
	}
	snaps, err := repo.Snapshots.List()
	must(err)
	reports, clean := detect.Scan(snaps, detect.DefaultConfig)
	r := result{s: s, firstAlert: -1, clean: clean, want: baseline.ID}
	for i, rep := range reports {
		if rep.Alert {
			if r.firstAlert < 0 {
				r.firstAlert = i
			}
			r.alert = true
		}
	}
	last := reports[len(reports)-1]
	r.summary = last.Summary
	if r.firstAlert >= 0 {
		r.summary = reports[r.firstAlert].Summary
		for _, rep := range reports[r.firstAlert:] {
			if strings.HasPrefix(rep.Summary, "slow attack") || !strings.Contains(rep.Summary, "early stage") {
				r.summary = rep.Summary
				break
			}
		}
	}
	return r
}

func main() {
	files := flag.Int("files", 200, "files in each synthetic tree")
	mb := flag.Int64("mb", 20, "size of each synthetic tree in MiB")
	seed := flag.Uint64("seed", 1, "random seed")
	flag.Parse()

	fmt.Printf("vdetect: %d files, %d MiB per scenario (80%% text, 20%% photos), seed %d\n\n", *files, *mb, *seed)
	fmt.Println("| # | scenario | expected | result | recovery point | detail |")
	fmt.Println("|---|---|---|---|---|---|")
	var tp, fn, tn, fp, rpOK int
	for i, s := range scenarios {
		r := run(s, *files, *mb, *seed+uint64(i))
		want, res, rp := "clean", "clean", "-"
		if s.attack {
			want = "alert"
		}
		if r.alert {
			res = "ALERT"
		}
		switch {
		case s.attack && r.alert:
			tp++
			if r.clean == r.want {
				rpOK++
				rp = "correct"
			} else {
				rp = "WRONG"
			}
			res = "✅ " + res
		case s.attack:
			fn++
			res = "❌ missed"
		case r.alert:
			fp++
			res = "❌ false alarm"
		default:
			tn++
			res = "✅ " + res
		}
		fmt.Printf("| %d | %s | %s | %s | %s | %s |\n", i+1, s.name, want, res, rp, r.summary)
	}
	fmt.Printf("\nattacks detected: %d/%d, recovery point correct: %d/%d\n", tp, tp+fn, rpOK, tp)
	fmt.Printf("normal scenarios without false alarm: %d/%d\n", tn, tn+fp)
}
