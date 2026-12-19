// Package store is a content-addressed, immutable chunk store.
//
// Every chunk is stored once under the SHA-256 of its plaintext, so identical
// data anywhere in any backup is deduplicated automatically. Chunks are
// written to a temp file and atomically renamed into place, then made
// read-only: a stored chunk is never modified, only added or garbage
// collected. Reads re-hash the data, so silent disk corruption is detected
// instead of being restored.
package store

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

// ErrCorrupt is returned when stored bytes do not match their hash.
var ErrCorrupt = errors.New("store: chunk failed integrity check")

// ErrNotFound is returned when a chunk is missing.
var ErrNotFound = errors.New("store: chunk not found")

const (
	encRaw   byte = 0
	encFlate byte = 1
	nShards       = 256
)

// ID returns the content address of data.
func ID(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type call struct {
	done chan struct{}
	err  error
}

// shard is one stripe of the in-memory index. Striping by the first hash
// byte keeps lock contention low when many workers write at once.
type shard struct {
	mu       sync.Mutex
	have     map[string]struct{}
	inflight map[string]*call // chunks being written right now
}

// Stats are cumulative counters for this Store instance.
type Stats struct {
	PutCalls    int64 // chunks offered
	DedupHits   int64 // chunks that already existed
	NewChunks   int64 // chunks written
	RawBytes    int64 // plaintext bytes of new chunks
	StoredBytes int64 // on-disk bytes of new chunks (after compression)
}

// Store is safe for concurrent use.
type Store struct {
	dir     string
	durable bool
	shards  [nShards]shard

	putCalls, dedupHits, newChunks, rawBytes, storedBytes atomic.Int64

	zpool sync.Pool
}

// Open opens (or creates) a chunk store in dir and loads its index.
// If durable is true every chunk is fsynced before it becomes visible.
func Open(dir string, durable bool) (*Store, error) {
	s := &Store{dir: dir, durable: durable}
	for i := range s.shards {
		s.shards[i].have = make(map[string]struct{})
		s.shards[i].inflight = make(map[string]*call)
	}
	s.zpool.New = func() any {
		w, _ := flate.NewWriter(nil, flate.BestSpeed)
		return w
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name := d.Name()
		if strings.HasPrefix(name, ".tmp-") { // left over from a crash
			return os.Remove(path)
		}
		if len(name) != 62 { // 64 hex chars minus the 2-char shard dir
			return nil
		}
		id := filepath.Base(filepath.Dir(path)) + name
		sh := s.shard(id)
		sh.have[id] = struct{}{}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: load index: %w", err)
	}
	return s, nil
}

func (s *Store) shard(id string) *shard {
	b, _ := hex.DecodeString(id[:2])
	return &s.shards[b[0]]
}

func (s *Store) path(id string) string {
	return filepath.Join(s.dir, id[:2], id[2:])
}

// Has reports whether a chunk is stored.
func (s *Store) Has(id string) bool {
	sh := s.shard(id)
	sh.mu.Lock()
	_, ok := sh.have[id]
	sh.mu.Unlock()
	return ok
}

// Put stores data under id (which must equal ID(data)). If the chunk already
// exists, or another goroutine is writing the same chunk right now, Put does
// not write it again: concurrent duplicates wait for the single in-flight
// write ("single-flight") and share its result.
func (s *Store) Put(id string, data []byte) (dup bool, err error) {
	s.putCalls.Add(1)
	sh := s.shard(id)
	sh.mu.Lock()
	if _, ok := sh.have[id]; ok {
		sh.mu.Unlock()
		s.dedupHits.Add(1)
		return true, nil
	}
	if c, ok := sh.inflight[id]; ok {
		sh.mu.Unlock()
		<-c.done
		if c.err != nil {
			return false, c.err
		}
		s.dedupHits.Add(1)
		return true, nil
	}
	c := &call{done: make(chan struct{})}
	sh.inflight[id] = c
	sh.mu.Unlock()

	c.err = s.write(id, data) // disk I/O happens outside the lock

	sh.mu.Lock()
	delete(sh.inflight, id)
	if c.err == nil {
		sh.have[id] = struct{}{}
	}
	sh.mu.Unlock()
	close(c.done)
	return false, c.err
}

func (s *Store) encode(data []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(data)/2 + 16)
	buf.WriteByte(encFlate)
	zw := s.zpool.Get().(*flate.Writer)
	zw.Reset(&buf)
	_, _ = zw.Write(data)
	_ = zw.Close()
	s.zpool.Put(zw)
	// Already-compressed or encrypted data does not shrink; store it raw so
	// reads skip a pointless decompression.
	if buf.Len() >= len(data)*97/100 {
		out := make([]byte, 1+len(data))
		out[0] = encRaw
		copy(out[1:], data)
		return out
	}
	return buf.Bytes()
}

func (s *Store) write(id string, data []byte) error {
	enc := s.encode(data)
	dir := filepath.Join(s.dir, id[:2])
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(enc)
	if err == nil && s.durable {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o444) // immutable once written
	}
	if err == nil {
		err = os.Rename(tmp, s.path(id)) // atomic publish
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("store: write %s: %w", id[:12], err)
	}
	s.newChunks.Add(1)
	s.rawBytes.Add(int64(len(data)))
	s.storedBytes.Add(int64(len(enc)))
	return nil
}

// Get reads a chunk and verifies it against its hash.
func (s *Store) Get(id string) ([]byte, error) {
	raw, err := os.ReadFile(s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: %s (empty)", ErrCorrupt, id)
	}
	var data []byte
	switch raw[0] {
	case encRaw:
		data = raw[1:]
	case encFlate:
		data, err = io.ReadAll(flate.NewReader(bytes.NewReader(raw[1:])))
		if err != nil {
			return nil, fmt.Errorf("%w: %s (%v)", ErrCorrupt, id, err)
		}
	default:
		return nil, fmt.Errorf("%w: %s (unknown encoding %d)", ErrCorrupt, id, raw[0])
	}
	if ID(data) != id {
		return nil, fmt.Errorf("%w: %s", ErrCorrupt, id)
	}
	return data, nil
}

// List returns every stored chunk ID.
func (s *Store) List() []string {
	var ids []string
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		for id := range sh.have {
			ids = append(ids, id)
		}
		sh.mu.Unlock()
	}
	return ids
}

// Delete removes a chunk. Only garbage collection should call this.
func (s *Store) Delete(id string) (int64, error) {
	p := s.path(id)
	fi, err := os.Stat(p)
	if err != nil {
		return 0, err
	}
	if err := os.Remove(p); err != nil {
		return 0, err
	}
	sh := s.shard(id)
	sh.mu.Lock()
	delete(sh.have, id)
	sh.mu.Unlock()
	return fi.Size(), nil
}

// Stats returns a snapshot of the counters.
func (s *Store) Stats() Stats {
	return Stats{
		PutCalls:    s.putCalls.Load(),
		DedupHits:   s.dedupHits.Load(),
		NewChunks:   s.newChunks.Load(),
		RawBytes:    s.rawBytes.Load(),
		StoredBytes: s.storedBytes.Load(),
	}
}
