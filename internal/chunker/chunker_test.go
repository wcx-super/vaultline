package chunker

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"math/rand/v2"
	"testing"
)

var testCfg = Config{Min: 2 << 10, Avg: 8 << 10, Max: 32 << 10}

func randBytes(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func split(t testing.TB, data []byte, cfg Config) [][]byte {
	t.Helper()
	c, err := New(bytes.NewReader(data), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for {
		ch, err := c.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, append([]byte(nil), ch...))
	}
}

func TestReassemblesAndRespectsBounds(t *testing.T) {
	data := randBytes(3<<20, 1)
	chunks := split(t, data, testCfg)
	if got := bytes.Join(chunks, nil); !bytes.Equal(got, data) {
		t.Fatal("chunks do not reassemble to the input")
	}
	for i, c := range chunks {
		if len(c) > testCfg.Max {
			t.Fatalf("chunk %d is %d bytes > max", i, len(c))
		}
		if len(c) < testCfg.Min && i != len(chunks)-1 {
			t.Fatalf("chunk %d is %d bytes < min", i, len(c))
		}
	}
	avg := len(data) / len(chunks)
	if avg < testCfg.Avg/2 || avg > testCfg.Avg*2 {
		t.Fatalf("average chunk %d too far from target %d", avg, testCfg.Avg)
	}
	t.Logf("%d chunks, average %d bytes", len(chunks), avg)
}

func TestDeterministic(t *testing.T) {
	data := randBytes(1<<20, 2)
	a, b := split(t, data, testCfg), split(t, data, testCfg)
	if len(a) != len(b) {
		t.Fatal("chunking is not deterministic")
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			t.Fatal("chunking is not deterministic")
		}
	}
}

// The property that makes CDC worth it: inserting bytes near the start of a
// file must not shift every later boundary (fixed-size chunking would).
func TestInsertionOnlyChangesNearbyChunks(t *testing.T) {
	data := randBytes(4<<20, 3)
	edited := append(append(append([]byte{}, data[:1<<20]...), []byte("a few inserted bytes")...), data[1<<20:]...)

	set := map[[32]byte]bool{}
	for _, c := range split(t, data, testCfg) {
		set[sha256.Sum256(c)] = true
	}
	after := split(t, edited, testCfg)
	shared := 0
	for _, c := range after {
		if set[sha256.Sum256(c)] {
			shared++
		}
	}
	ratio := float64(shared) / float64(len(after))
	t.Logf("%d/%d chunks unchanged after insertion (%.1f%%)", shared, len(after), ratio*100)
	if ratio < 0.95 {
		t.Fatalf("only %.1f%% of chunks survived a small insertion", ratio*100)
	}
}

func TestEmptyAndTiny(t *testing.T) {
	if n := len(split(t, nil, testCfg)); n != 0 {
		t.Fatalf("empty input gave %d chunks", n)
	}
	if c := split(t, []byte("hi"), testCfg); len(c) != 1 || string(c[0]) != "hi" {
		t.Fatal("tiny input should be one chunk")
	}
}

func BenchmarkChunker(b *testing.B) {
	data := randBytes(16<<20, 4)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		c, _ := New(bytes.NewReader(data), DefaultConfig)
		for {
			if _, err := c.Next(); err != nil {
				break
			}
		}
	}
}
