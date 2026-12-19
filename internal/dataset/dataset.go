// Package dataset generates synthetic file trees for tests and benchmarks,
// and simulates a ransomware attack on them.
package dataset

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"strings"
)

var words = strings.Fields(`backup restore snapshot cluster policy archive replica tenant
invoice customer quarterly revenue forecast contract compliance retention audit
kubernetes database volume encrypt network service region latency throughput
the of and to in is for on with as by at from that this be are was it or an`)

// Text returns n bytes of pseudo-English (entropy ~4.5 bits/byte), like the
// documents, logs and source code that make up most enterprise data.
func Text(n int, seed uint64) []byte {
	r := mrand.New(mrand.NewPCG(seed, seed^0xABCDEF))
	var b strings.Builder
	b.Grow(n + 32)
	for b.Len() < n {
		b.WriteString(words[r.IntN(len(words))])
		if r.IntN(12) == 0 {
			b.WriteString(".\n")
		} else {
			b.WriteByte(' ')
		}
	}
	return []byte(b.String()[:n])
}

// Random returns n incompressible bytes (like JPEG/ZIP/video, entropy ~8).
func Random(n int, seed uint64) []byte {
	r := mrand.New(mrand.NewPCG(seed, seed^0x1234))
	b := make([]byte, n)
	for i := 0; i+8 <= n; i += 8 {
		v := r.Uint64()
		for k := 0; k < 8; k++ {
			b[i+k] = byte(v >> (8 * k))
		}
	}
	return b
}

// Tree writes `files` files totalling roughly totalBytes under dir across a
// few sub-directories. mediaEvery > 0 makes every Nth file incompressible.
func Tree(dir string, files int, totalBytes int64, mediaEvery int, seed uint64) error {
	per := int(totalBytes / int64(files))
	for i := range files {
		sub := filepath.Join(dir, fmt.Sprintf("dept%02d", i%8))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			return err
		}
		var data []byte
		name := fmt.Sprintf("doc%04d.txt", i)
		if mediaEvery > 0 && i%mediaEvery == 0 {
			data = Random(per, seed+uint64(i))
			name = fmt.Sprintf("photo%04d.jpg", i)
		} else {
			data = Text(per, seed+uint64(i))
		}
		if err := os.WriteFile(filepath.Join(sub, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Encrypt simulates ransomware on one file: it rewrites the contents with
// AES-256-CTR under a throw-away key, as real ransomware families do.
func Encrypt(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	rand.Read(key)
	rand.Read(iv)
	block, _ := aes.NewCipher(key)
	cipher.NewCTR(block, iv).XORKeyStream(data, data)
	return os.WriteFile(path, data, 0o644)
}

// Attack encrypts roughly `fraction` of the regular files under dir, renames
// them with a .locked suffix when rename is true, and drops a ransom note.
func Attack(dir string, fraction float64, rename bool) (int, error) {
	var paths []string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			paths = append(paths, p)
		}
		return nil
	})
	n := int(float64(len(paths)) * fraction)
	for _, p := range paths[:n] {
		if err := Encrypt(p); err != nil {
			return 0, err
		}
		if rename {
			if err := os.Rename(p, p+".locked"); err != nil {
				return 0, err
			}
		}
	}
	note := "Your files are encrypted. Pay 2 BTC to recover them.\n"
	return n, os.WriteFile(filepath.Join(dir, "README_DECRYPT.txt"), []byte(note), 0o644)
}
