// Package chunker implements FastCDC content-defined chunking.
//
// Content-defined chunking (CDC) picks chunk boundaries from the data itself
// using a rolling "gear" hash, instead of cutting at fixed offsets. Inserting
// or deleting bytes therefore only changes the chunks near the edit; every
// other chunk keeps the same boundaries and the same hash, which is what makes
// incremental-forever backup and cross-file deduplication effective.
//
// Reference: Xia et al., "FastCDC: a Fast and Efficient Content-Defined
// Chunking Approach for Data Deduplication", USENIX ATC 2016.
package chunker

import (
	"errors"
	"fmt"
	"io"
	"math/bits"
)

// Config controls chunk sizes. Avg must be a power of two.
type Config struct {
	Min, Avg, Max int
}

// DefaultConfig gives 16 KiB / 64 KiB / 256 KiB chunks.
var DefaultConfig = Config{Min: 16 << 10, Avg: 64 << 10, Max: 256 << 10}

func (c Config) Validate() error {
	if c.Min <= 0 || c.Avg <= c.Min || c.Max <= c.Avg {
		return fmt.Errorf("chunker: need 0 < min < avg < max, got %d/%d/%d", c.Min, c.Avg, c.Max)
	}
	if c.Avg&(c.Avg-1) != 0 {
		return fmt.Errorf("chunker: avg must be a power of two, got %d", c.Avg)
	}
	return nil
}

// gear is a fixed table of 256 pseudo-random 64-bit values. It is generated
// from a constant seed so chunk boundaries are stable across runs and builds.
var gear [256]uint64

func init() {
	x := uint64(0x9E3779B97F4A7C15)
	for i := range gear {
		// splitmix64
		x += 0x9E3779B97F4A7C15
		z := x
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		gear[i] = z ^ (z >> 31)
	}
}

// Chunker splits a stream into content-defined chunks.
type Chunker struct {
	r            io.Reader
	cfg          Config
	maskS, maskL uint64
	buf          []byte
	start, end   int // unread window is buf[start:end]
	eof          bool
}

// New returns a Chunker reading from r.
func New(r io.Reader, cfg Config) (*Chunker, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	b := bits.TrailingZeros(uint(cfg.Avg)) // log2(avg)
	// Normalized chunking: a stricter mask (more bits) before the average
	// size and a looser one after it pulls chunk sizes toward the average.
	// Masks use the HIGH bits because with fp = fp<<1 + gear[b] the high bits
	// depend on the last 64 input bytes, while low bits depend on very few.
	return &Chunker{
		r:     r,
		cfg:   cfg,
		maskS: ((uint64(1) << (b + 1)) - 1) << (64 - (b + 1)),
		maskL: ((uint64(1) << (b - 1)) - 1) << (64 - (b - 1)),
		buf:   make([]byte, cfg.Max*2),
	}, nil
}

// Next returns the next chunk. The returned slice is only valid until the
// next call; callers that keep it must copy it. Returns io.EOF when done.
func (c *Chunker) Next() ([]byte, error) {
	if err := c.fill(); err != nil {
		return nil, err
	}
	if c.start == c.end {
		return nil, io.EOF
	}
	n := c.cut(c.buf[c.start:c.end])
	chunk := c.buf[c.start : c.start+n]
	c.start += n
	return chunk, nil
}

// fill makes sure at least Max bytes are buffered unless the stream ended.
func (c *Chunker) fill() error {
	if c.end-c.start >= c.cfg.Max || c.eof {
		return nil
	}
	copy(c.buf, c.buf[c.start:c.end])
	c.end -= c.start
	c.start = 0
	for c.end < len(c.buf) && !c.eof {
		n, err := c.r.Read(c.buf[c.end:])
		c.end += n
		if errors.Is(err, io.EOF) {
			c.eof = true
		} else if err != nil {
			return err
		}
	}
	return nil
}

// cut returns the length of the first chunk in data.
func (c *Chunker) cut(data []byte) int {
	n := len(data)
	if n <= c.cfg.Min {
		return n
	}
	if n > c.cfg.Max {
		n = c.cfg.Max
	}
	normal := c.cfg.Avg
	if n < normal {
		normal = n
	}
	var fp uint64
	i := c.cfg.Min
	for ; i < normal; i++ {
		fp = (fp << 1) + gear[data[i]]
		if fp&c.maskS == 0 {
			return i + 1
		}
	}
	for ; i < n; i++ {
		fp = (fp << 1) + gear[data[i]]
		if fp&c.maskL == 0 {
			return i + 1
		}
	}
	return n
}
