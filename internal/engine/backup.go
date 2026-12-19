package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"vaultline/internal/chunker"
	"vaultline/internal/snapshot"
	"vaultline/internal/store"
	"vaultline/internal/syncx"
)

// BackupOptions tune the backup pipeline.
type BackupOptions struct {
	FileWorkers  int            // files read+chunked in parallel (default NumCPU)
	ChunkWorkers int            // chunks compressed+written in parallel (default NumCPU)
	MaxInFlight  int64          // max chunk bytes buffered between stages (default 64 MiB)
	Chunking     chunker.Config // zero value = chunker.DefaultConfig
	NoParent     bool           // force a full read of every file
}

type fileJob struct {
	abs, rel string
	info     fs.FileInfo
}

type chunkJob struct {
	id   string
	data []byte
	wg   *sync.WaitGroup
}

// Backup snapshots the directory tree at src.
//
// Pipeline (every arrow is a bounded channel, so stages apply backpressure):
//
//	walker ──files──▶ N file workers ──chunks──▶ M chunk workers ──▶ store
//	                       │ (read, CDC-chunk, SHA-256, entropy)  (compress, write)
//	                       └──entries──▶ collector ──▶ manifest
//
// File workers are I/O and hashing bound; chunk workers are compression and
// write bound, so the two pools are sized independently. A weighted semaphore
// caps the bytes buffered between them. Files whose size, mtime and mode match
// the parent snapshot are not read at all: their chunk list is reused.
// The first error anywhere cancels the whole pipeline via context.
func (r *Repo) Backup(parent context.Context, src string, opt BackupOptions) (*snapshot.Manifest, error) {
	start := time.Now()
	src, err := filepath.Abs(src)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(src); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("backup source %s is not a directory", src)
	}
	unlock, err := r.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	fileWorkers := defaultWorkers(opt.FileWorkers)
	chunkWorkers := defaultWorkers(opt.ChunkWorkers)
	if opt.MaxInFlight <= 0 {
		opt.MaxInFlight = 64 << 20
	}
	if opt.Chunking == (chunker.Config{}) {
		opt.Chunking = chunker.DefaultConfig
	}
	if err := opt.Chunking.Validate(); err != nil {
		return nil, err
	}

	var prev *snapshot.Manifest
	if !opt.NoParent {
		if prev, err = r.Snapshots.Latest(src); err != nil {
			return nil, err
		}
	}
	prevFiles := map[string]*snapshot.File{}
	if prev != nil {
		for i := range prev.Files {
			prevFiles[prev.Files[i].Path] = &prev.Files[i]
		}
	}

	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	fail := func(err error) { cancel(err) } // first cause wins

	before := r.Store.Stats()
	sem := syncx.NewWeighted(opt.MaxInFlight)
	files := make(chan fileJob, 256)
	chunks := make(chan chunkJob, chunkWorkers*4)
	entries := make(chan snapshot.File, 256)
	var scanned, chunkRefs atomic.Int64
	var reused atomic.Int64

	// Stage 1: walk the tree.
	go func() {
		defer close(files)
		err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() { // dirs are implied; symlinks/devices skipped
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(src, path)
			if err != nil {
				return err
			}
			select {
			case files <- fileJob{abs: path, rel: filepath.ToSlash(rel), info: info}:
				return nil
			case <-ctx.Done():
				return context.Cause(ctx)
			}
		})
		if err != nil {
			fail(fmt.Errorf("walk: %w", err))
		}
	}()

	// Stage 3: compress and store chunks. Workers drain the channel until it
	// is closed even after a failure, so every WaitGroup is always released.
	var chunkWG sync.WaitGroup
	for range chunkWorkers {
		chunkWG.Add(1)
		go func() {
			defer chunkWG.Done()
			for j := range chunks {
				if ctx.Err() == nil {
					if _, err := r.Store.Put(j.id, j.data); err != nil {
						fail(err)
					}
				}
				sem.Release(int64(len(j.data)))
				j.wg.Done()
			}
		}()
	}

	// Stage 2: read, chunk and hash files.
	var fileWG sync.WaitGroup
	for range fileWorkers {
		fileWG.Add(1)
		go func() {
			defer fileWG.Done()
			for job := range files {
				if ctx.Err() != nil {
					continue // drain so the walker can exit
				}
				if p, ok := prevFiles[job.rel]; ok && unchanged(p, job.info) {
					e := *p
					reused.Add(1)
					entries <- e
					continue
				}
				e, err := r.backupFile(ctx, job, opt.Chunking, sem, chunks, &scanned, &chunkRefs)
				if err != nil {
					fail(fmt.Errorf("%s: %w", job.rel, err))
					continue
				}
				entries <- e
			}
		}()
	}

	// Stage 4: collect entries.
	m := &snapshot.Manifest{
		ID:        snapshot.NewID(start),
		Source:    src,
		CreatedAt: start.UTC(),
	}
	if prev != nil {
		m.Parent = prev.ID
	}
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for e := range entries {
			m.Files = append(m.Files, e)
		}
	}()

	fileWG.Wait()
	close(chunks)
	close(entries)
	chunkWG.Wait()
	<-collected

	if err := context.Cause(ctx); err != nil {
		return nil, err
	}

	after := r.Store.Stats()
	var total int64
	for _, f := range m.Files {
		total += f.Size
	}
	m.Stats = snapshot.Stats{
		Files:        len(m.Files),
		FilesReused:  int(reused.Load()),
		BytesScanned: scanned.Load(),
		BytesTotal:   total,
		Chunks:       chunkRefs.Load(),
		NewChunks:    after.NewChunks - before.NewChunks,
		NewRawBytes:  after.RawBytes - before.RawBytes,
		NewDiskBytes: after.StoredBytes - before.StoredBytes,
		Seconds:      time.Since(start).Seconds(),
	}
	if err := r.Snapshots.Save(m); err != nil {
		return nil, err
	}
	return m, nil
}

func unchanged(p *snapshot.File, info fs.FileInfo) bool {
	return p.Size == info.Size() && p.ModTime.Equal(info.ModTime()) && p.Mode == info.Mode().Perm()
}

// backupFile chunks one file. Chunk IDs are computed here, in order, so the
// manifest's chunk list needs no reordering; only compression and writing
// are fanned out. It returns once every chunk of the file is durable.
func (r *Repo) backupFile(ctx context.Context, job fileJob, cfg chunker.Config, sem *syncx.Weighted,
	out chan<- chunkJob, scanned, chunkRefs *atomic.Int64) (snapshot.File, error) {

	f, err := os.Open(job.abs)
	if err != nil {
		return snapshot.File{}, err
	}
	defer f.Close()

	c, err := chunker.New(f, cfg)
	if err != nil {
		return snapshot.File{}, err
	}
	whole := sha256.New()
	var hist [256]int64
	var size int64
	var ids []string
	var pending sync.WaitGroup
	defer pending.Wait() // never return while workers still reference our data

	for {
		chunk, err := c.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return snapshot.File{}, err
		}
		whole.Write(chunk)
		for _, b := range chunk {
			hist[b]++
		}
		size += int64(len(chunk))
		id := store.ID(chunk)
		ids = append(ids, id)
		chunkRefs.Add(1)

		if r.Store.Has(id) { // fast path: known chunk, no copy, no hand-off
			continue
		}
		if err := sem.Acquire(ctx, int64(len(chunk))); err != nil {
			return snapshot.File{}, context.Cause(ctx)
		}
		data := make([]byte, len(chunk)) // chunker reuses its buffer
		copy(data, chunk)
		pending.Add(1)
		select {
		case out <- chunkJob{id: id, data: data, wg: &pending}:
		case <-ctx.Done():
			sem.Release(int64(len(data)))
			pending.Done()
			return snapshot.File{}, context.Cause(ctx)
		}
	}
	scanned.Add(size)
	pending.Wait()
	if err := ctx.Err(); err != nil {
		return snapshot.File{}, context.Cause(ctx)
	}
	return snapshot.File{
		Path:    job.rel,
		Size:    size,
		Mode:    job.info.Mode().Perm(),
		ModTime: job.info.ModTime(),
		SHA256:  hex.EncodeToString(whole.Sum(nil)),
		Entropy: entropy(&hist, size),
		Chunks:  ids,
	}, nil
}

// entropy returns Shannon entropy in bits per byte. Plain text and documents
// sit around 4–6; compressed or encrypted data sits near 8.
func entropy(hist *[256]int64, n int64) float64 {
	if n == 0 {
		return 0
	}
	var h float64
	for _, c := range hist {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return math.Round(h*1000) / 1000
}
