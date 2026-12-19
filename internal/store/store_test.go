package store

import (
	"bytes"
	"errors"
	"os"
	"sync"
	"testing"
)

func TestConcurrentPutOfSameChunkWritesOnce(t *testing.T) {
	s, err := Open(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("vaultline "), 10_000)
	id := ID(data)

	const n = 64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // release all goroutines at once to maximise contention
			if _, err := s.Put(id, data); err != nil {
				t.Error(err)
			}
		}()
	}
	close(start)
	wg.Wait()

	st := s.Stats()
	if st.NewChunks != 1 || st.DedupHits != n-1 {
		t.Fatalf("want 1 write and %d dedup hits, got %+v", n-1, st)
	}
	got, err := s.Get(id)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip failed: %v", err)
	}
	if st.StoredBytes >= st.RawBytes/10 {
		t.Fatalf("repetitive data should compress well: %d -> %d", st.RawBytes, st.StoredBytes)
	}
}

func TestDetectsCorruptionAndReloadsIndex(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, true)
	data := []byte("important customer data")
	id := ID(data)
	if _, err := s.Put(id, data); err != nil {
		t.Fatal(err)
	}

	// Simulate bit rot.
	p := s.path(id)
	os.Chmod(p, 0o644)
	raw, _ := os.ReadFile(p)
	raw[len(raw)-1] ^= 0xFF
	os.WriteFile(p, raw, 0o444)

	if _, err := s.Get(id); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}

	s2, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !s2.Has(id) {
		t.Fatal("index not reloaded from disk")
	}
	if _, err := s2.Get(ID([]byte("nope"))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestIncompressibleStoredRaw(t *testing.T) {
	s, _ := Open(t.TempDir(), false)
	data := make([]byte, 64<<10)
	for i := range data {
		data[i] = byte(i*7919 ^ i>>3*31)
	}
	// make it look random enough
	for i := range data {
		data[i] ^= byte((uint32(i) * 2654435761) >> 24)
	}
	id := ID(data)
	s.Put(id, data)
	raw, _ := os.ReadFile(s.path(id))
	if raw[0] == encFlate && len(raw) > len(data) {
		t.Fatal("expanded data instead of storing raw")
	}
}
