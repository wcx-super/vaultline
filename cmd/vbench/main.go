// Command vbench measures backup throughput, worker scaling and
// incremental/dedup efficiency on a synthetic dataset.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"vaultline/internal/dataset"
	"vaultline/internal/engine"
)

func main() {
	mb := flag.Int64("mb", 256, "dataset size in MiB")
	files := flag.Int("files", 400, "number of files")
	workerList := flag.String("workers", "1,2,4,8", "comma-separated worker counts to compare")
	flag.Parse()
	var counts []int
	for _, f := range strings.Split(*workerList, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 1 {
			log.Fatalf("bad -workers value %q", f)
		}
		counts = append(counts, n)
	}
	last := counts[len(counts)-1]

	root, err := os.MkdirTemp("", "vbench-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(root)
	src := filepath.Join(root, "src")
	fmt.Printf("generating %d files, %d MiB (80%% text, 20%% incompressible media)...\n", *files, *mb)
	if err := dataset.Tree(src, *files, *mb<<20, 5, 1); err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	fmt.Printf("CPUs: %d\n\n", runtime.NumCPU())

	fmt.Println("| file workers | chunk workers | time | throughput | stored on disk |")
	fmt.Println("|---|---|---|---|---|")
	for _, w := range counts {
		repo, err := engine.Open(filepath.Join(root, fmt.Sprintf("repo-%d", w)), false)
		if err != nil {
			log.Fatal(err)
		}
		m, err := repo.Backup(ctx, src, engine.BackupOptions{FileWorkers: w, ChunkWorkers: w})
		if err != nil {
			log.Fatal(err)
		}
		s := m.Stats
		fmt.Printf("| %d | %d | %.2fs | %.0f MiB/s | %.0f MiB (%.1fx smaller) |\n", w, w, s.Seconds,
			float64(s.BytesScanned)/(1<<20)/s.Seconds, float64(s.NewDiskBytes)/(1<<20),
			float64(s.BytesTotal)/float64(s.NewDiskBytes))
		if w != last {
			os.RemoveAll(repo.Root)
		}
	}

	repo, _ := engine.Open(filepath.Join(root, fmt.Sprintf("repo-%d", last)), false)
	m, err := repo.Backup(ctx, src, engine.BackupOptions{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("\nincremental, nothing changed: %.3fs, %d/%d files reused, %d new chunks\n",
		m.Stats.Seconds, m.Stats.FilesReused, m.Stats.Files, m.Stats.NewChunks)

	// Touch 5% of files with a small insertion.
	n := 0
	filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || filepath.Ext(p) != ".txt" || n >= *files/20 {
			return nil
		}
		b, _ := os.ReadFile(p)
		b = append(append(append([]byte{}, b[:len(b)/3]...), "edited line\n"...), b[len(b)/3:]...)
		os.WriteFile(p, b, 0o644)
		n++
		return nil
	})
	m, err = repo.Backup(ctx, src, engine.BackupOptions{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("incremental, %d files edited: %.3fs, read %.1f MiB, stored %.2f MiB new (%d chunks)\n",
		n, m.Stats.Seconds, float64(m.Stats.BytesScanned)/(1<<20), float64(m.Stats.NewDiskBytes)/(1<<20), m.Stats.NewChunks)

	rep, err := repo.Verify(ctx, 0)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("verify: %d chunks ok, healthy=%v\n", rep.OK, rep.Healthy())

	dst := filepath.Join(root, "restore")
	st, err := repo.Restore(ctx, m.ID, dst, engine.RestoreOptions{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("restore: %d files, %.0f MiB in %.2fs (%.0f MiB/s, every file hash-verified)\n",
		st.Files, float64(st.Bytes)/(1<<20), st.Seconds, float64(st.Bytes)/(1<<20)/st.Seconds)
}
