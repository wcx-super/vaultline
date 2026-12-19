// Command vaultline is a concurrent, deduplicating backup tool with
// integrity verification and ransomware detection.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"text/tabwriter"
	"time"

	"vaultline/internal/detect"
	"vaultline/internal/engine"
)

const usage = `vaultline - concurrent deduplicating backup with ransomware detection

Usage:
  vaultline backup    -repo DIR -src DIR [-file-workers N] [-chunk-workers N] [-full]
  vaultline snapshots -repo DIR
  vaultline restore   -repo DIR -snap ID -dst DIR [-workers N] [-prefix PATH]
  vaultline verify    -repo DIR [-workers N]
  vaultline scan      -repo DIR [-src DIR]
  vaultline forget    -repo DIR -snap ID
  vaultline gc        -repo DIR
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	// Ctrl-C cancels the context; pipelines stop and leave no partial files.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	repoDir := fs.String("repo", "", "repository directory")
	src := fs.String("src", "", "source directory")
	dst := fs.String("dst", "", "restore destination")
	snap := fs.String("snap", "", "snapshot ID")
	prefix := fs.String("prefix", "", "restore only paths with this prefix")
	workers := fs.Int("workers", 0, "parallel workers (default NumCPU)")
	fileWorkers := fs.Int("file-workers", 0, "parallel file readers (default NumCPU)")
	chunkWorkers := fs.Int("chunk-workers", 0, "parallel chunk writers (default NumCPU)")
	full := fs.Bool("full", false, "ignore the parent snapshot and read every file")
	durable := fs.Bool("fsync", false, "fsync every chunk (slower, crash-safe)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repoDir == "" {
		return errors.New("-repo is required")
	}
	repo, err := engine.Open(*repoDir, *durable)
	if err != nil {
		return err
	}

	switch cmd {
	case "backup":
		if *src == "" {
			return errors.New("-src is required")
		}
		m, err := repo.Backup(ctx, *src, engine.BackupOptions{
			FileWorkers: *fileWorkers, ChunkWorkers: *chunkWorkers, NoParent: *full,
		})
		if err != nil {
			return err
		}
		s := m.Stats
		fmt.Printf("snapshot %s\n", m.ID)
		if m.Parent != "" {
			fmt.Printf("  parent        %s\n", m.Parent)
		}
		fmt.Printf("  files         %d (%d unchanged, reused from parent)\n", s.Files, s.FilesReused)
		fmt.Printf("  data          %s total, %s read\n", human(s.BytesTotal), human(s.BytesScanned))
		fmt.Printf("  new data      %s in %d new chunks -> %s on disk\n", human(s.NewRawBytes), s.NewChunks, human(s.NewDiskBytes))
		if s.BytesScanned > 0 {
			fmt.Printf("  dedup+compress %.1fx on data read\n", float64(s.BytesScanned)/float64(max(s.NewDiskBytes, 1)))
		}
		fmt.Printf("  time          %.2fs (%s/s)\n", s.Seconds, human(int64(float64(s.BytesScanned)/max(s.Seconds, 1e-9))))
		// Scan the whole chain for this source, not just the last pair, so
		// slow attacks (a few files per backup) are reported right away.
		rep, err := latestReport(repo, m)
		if err != nil {
			return err
		}
		if rep.Alert {
			fmt.Printf("\n  !! RANSOMWARE ALERT: %s\n  !! run `vaultline scan -repo %s` to find the last clean snapshot\n", rep.Summary, *repoDir)
		}

	case "snapshots":
		snaps, err := repo.Snapshots.List()
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tCREATED\tFILES\tSIZE\tNEW ON DISK\tSOURCE")
		for _, m := range snaps {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", m.ID, m.CreatedAt.Local().Format(time.DateTime),
				m.Stats.Files, human(m.Stats.BytesTotal), human(m.Stats.NewDiskBytes), m.Source)
		}
		tw.Flush()

	case "restore":
		if *snap == "" || *dst == "" {
			return errors.New("-snap and -dst are required")
		}
		st, err := repo.Restore(ctx, *snap, *dst, engine.RestoreOptions{Workers: *workers, Prefix: *prefix})
		if err != nil {
			return err
		}
		fmt.Printf("restored %d files (%s) in %.2fs, all hashes verified\n", st.Files, human(st.Bytes), st.Seconds)

	case "verify":
		rep, err := repo.Verify(ctx, *workers)
		if err != nil {
			return err
		}
		fmt.Printf("checked %d chunks across %d snapshots: %d ok, %d missing, %d corrupt\n",
			rep.Chunks, rep.Snapshots, rep.OK, len(rep.Missing), len(rep.Corrupt))
		for id, files := range rep.Damaged {
			fmt.Printf("  snapshot %s: %d damaged file(s), e.g. %s\n", id, len(files), files[0])
		}
		if !rep.Healthy() {
			return errors.New("repository is damaged")
		}

	case "scan":
		snaps, err := repo.Snapshots.List()
		if err != nil {
			return err
		}
		bySource := map[string][]int{}
		var order []string
		for i, m := range snaps {
			if *src != "" && m.Source != *src {
				continue
			}
			if _, ok := bySource[m.Source]; !ok {
				order = append(order, m.Source)
			}
			bySource[m.Source] = append(bySource[m.Source], i)
		}
		for _, source := range order {
			var chain = snapsAt(snaps, bySource[source])
			reports, clean := detect.Scan(chain, detect.DefaultConfig)
			fmt.Printf("source %s\n", source)
			for _, r := range reports {
				mark := "ok   "
				if r.Alert {
					mark = "ALERT"
				}
				fmt.Printf("  [%s] %s  %s\n", mark, r.Snapshot, r.Summary)
				if r.Alert {
					for i, f := range r.Suspicious {
						if i == 5 {
							fmt.Printf("           ... and %d more\n", len(r.Suspicious)-5)
							break
						}
						fmt.Printf("           %s (%s)\n", f.Path, f.Reason)
					}
				}
			}
			switch {
			case clean == "":
				fmt.Println("  no clean snapshot found")
			case clean != chain[len(chain)-1].ID:
				fmt.Printf("  => last clean recovery point: %s\n     vaultline restore -repo %s -snap %s -dst <DIR>\n", clean, *repoDir, clean)
			default:
				fmt.Println("  => no anomalies detected")
			}
		}

	case "forget":
		if *snap == "" {
			return errors.New("-snap is required")
		}
		if err := repo.Forget(*snap); err != nil {
			return err
		}
		fmt.Printf("forgot %s (run gc to reclaim space)\n", *snap)

	case "gc":
		rep, err := repo.GC()
		if err != nil {
			return err
		}
		fmt.Printf("gc: %d live chunks kept, %d removed, %s freed\n", rep.Live, rep.Removed, human(rep.FreedBytes))

	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
	return nil
}
