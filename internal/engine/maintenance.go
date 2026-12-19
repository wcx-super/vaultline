package engine

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"

	"vaultline/internal/store"
	"vaultline/internal/syncx"
)

// VerifyReport is the result of an integrity scrub.
type VerifyReport struct {
	Snapshots int
	Chunks    int
	OK        int64
	Missing   []string
	Corrupt   []string
	// Damaged maps snapshot ID -> files that can no longer be restored.
	Damaged map[string][]string
}

// Healthy reports whether every referenced chunk is present and intact.
func (v *VerifyReport) Healthy() bool { return len(v.Missing) == 0 && len(v.Corrupt) == 0 }

// Verify re-reads and re-hashes every chunk referenced by any snapshot, in
// parallel, and maps any damage back to the snapshots and files it affects.
// This is the "scrub" a backup system runs on a schedule so that bit rot is
// found long before someone needs to restore.
func (r *Repo) Verify(ctx context.Context, workers int) (*VerifyReport, error) {
	snaps, err := r.Snapshots.List()
	if err != nil {
		return nil, err
	}
	refs := map[string]struct{}{}
	for _, m := range snaps {
		for _, f := range m.Files {
			for _, id := range f.Chunks {
				refs[id] = struct{}{}
			}
		}
	}
	rep := &VerifyReport{Snapshots: len(snaps), Chunks: len(refs), Damaged: map[string][]string{}}
	var mu sync.Mutex
	var ok atomic.Int64
	bad := map[string]bool{}

	g, ctx := syncx.WithContext(ctx)
	jobs := make(chan string, 1024)
	g.Go(func() error {
		defer close(jobs)
		for id := range refs {
			select {
			case jobs <- id:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	for range defaultWorkers(workers) {
		g.Go(func() error {
			for id := range jobs {
				_, err := r.Store.Get(id)
				switch {
				case err == nil:
					ok.Add(1)
				case errors.Is(err, store.ErrNotFound):
					mu.Lock()
					rep.Missing = append(rep.Missing, id)
					bad[id] = true
					mu.Unlock()
				case errors.Is(err, store.ErrCorrupt):
					mu.Lock()
					rep.Corrupt = append(rep.Corrupt, id)
					bad[id] = true
					mu.Unlock()
				default:
					return err
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	rep.OK = ok.Load()
	sort.Strings(rep.Missing)
	sort.Strings(rep.Corrupt)
	if len(bad) > 0 {
		for _, m := range snaps {
			for _, f := range m.Files {
				for _, id := range f.Chunks {
					if bad[id] {
						rep.Damaged[m.ID] = append(rep.Damaged[m.ID], f.Path)
						break
					}
				}
			}
		}
	}
	return rep, nil
}

// GCReport is the result of garbage collection.
type GCReport struct {
	Live, Removed int
	FreedBytes    int64
}

// Forget deletes a snapshot manifest. Run GC afterwards to reclaim space.
func (r *Repo) Forget(id string) error {
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return r.Snapshots.Delete(id)
}

// GC deletes chunks that no snapshot references (mark and sweep). It holds
// the writer lock, so no backup can add a reference to a chunk mid-sweep.
func (r *Repo) GC() (*GCReport, error) {
	unlock, err := r.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	snaps, err := r.Snapshots.List()
	if err != nil {
		return nil, err
	}
	live := map[string]struct{}{}
	for _, m := range snaps {
		for _, f := range m.Files {
			for _, id := range f.Chunks {
				live[id] = struct{}{}
			}
		}
	}
	rep := &GCReport{Live: len(live)}
	for _, id := range r.Store.List() {
		if _, ok := live[id]; ok {
			continue
		}
		n, err := r.Store.Delete(id)
		if err != nil {
			return rep, err
		}
		rep.Removed++
		rep.FreedBytes += n
	}
	return rep, nil
}
