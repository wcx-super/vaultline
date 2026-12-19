package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"vaultline/internal/snapshot"
	"vaultline/internal/syncx"
)

// RestoreOptions tune a restore.
type RestoreOptions struct {
	Workers int    // files restored in parallel (default NumCPU)
	Prefix  string // only restore paths under this prefix (slash-separated)
}

// RestoreStats summarise a restore.
type RestoreStats struct {
	Files   int64
	Bytes   int64
	Seconds float64
}

// Restore rebuilds snapshot id under dst. Files are restored in parallel;
// each is written to a temp file, checked chunk by chunk and then as a whole
// against the SHA-256 recorded at backup time, and only then renamed into
// place. A corrupted repository can therefore never produce a silently wrong
// file: the restore fails loudly instead.
func (r *Repo) Restore(ctx context.Context, id, dst string, opt RestoreOptions) (RestoreStats, error) {
	start := time.Now()
	m, err := r.Snapshots.Load(id)
	if err != nil {
		return RestoreStats{}, err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return RestoreStats{}, err
	}

	var nFiles, nBytes atomic.Int64
	g, ctx := syncx.WithContext(ctx)
	jobs := make(chan *snapshot.File)

	g.Go(func() error {
		defer close(jobs)
		for i := range m.Files {
			f := &m.Files[i]
			if opt.Prefix != "" && !strings.HasPrefix(f.Path, opt.Prefix) {
				continue
			}
			select {
			case jobs <- f:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	for range defaultWorkers(opt.Workers) {
		g.Go(func() error {
			for f := range jobs {
				if err := r.restoreFile(ctx, f, dst); err != nil {
					return fmt.Errorf("restore %s: %w", f.Path, err)
				}
				nFiles.Add(1)
				nBytes.Add(f.Size)
			}
			return nil
		})
	}
	err = g.Wait()
	return RestoreStats{Files: nFiles.Load(), Bytes: nBytes.Load(), Seconds: time.Since(start).Seconds()}, err
}

func (r *Repo) restoreFile(ctx context.Context, f *snapshot.File, dst string) error {
	// A manifest is untrusted input: refuse "../" or absolute paths that
	// would escape the restore directory.
	local := filepath.FromSlash(f.Path)
	if !filepath.IsLocal(local) {
		return fmt.Errorf("unsafe path %q", f.Path)
	}
	target := filepath.Join(dst, local)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(target), ".restore-")
	if err != nil {
		return err
	}
	tmp := out.Name()
	ok := false
	defer func() {
		if !ok {
			out.Close()
			os.Remove(tmp)
		}
	}()

	h := sha256.New()
	for _, id := range f.Chunks {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := r.Store.Get(id) // verifies the chunk hash
		if err != nil {
			return err
		}
		h.Write(data)
		if _, err := out.Write(data); err != nil {
			return err
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != f.SHA256 {
		return fmt.Errorf("file hash mismatch: got %s want %s", got[:12], f.SHA256[:12])
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, f.Mode); err != nil {
		return err
	}
	if err := os.Chtimes(tmp, f.ModTime, f.ModTime); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		return err
	}
	ok = true
	return nil
}
