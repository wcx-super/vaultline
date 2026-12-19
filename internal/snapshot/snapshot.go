// Package snapshot defines point-in-time backup manifests.
//
// A snapshot is a small JSON document listing every file and the ordered
// chunk IDs that rebuild it. Because chunks are shared and immutable, every
// snapshot is a full, independently restorable image even though only
// changed chunks were written ("incremental forever").
package snapshot

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// File is one backed-up file.
type File struct {
	Path    string      `json:"path"` // slash-separated, relative to source root
	Size    int64       `json:"size"`
	Mode    fs.FileMode `json:"mode"`
	ModTime time.Time   `json:"mtime"`
	SHA256  string      `json:"sha256"`  // whole-file hash, checked on restore
	Entropy float64     `json:"entropy"` // Shannon entropy, bits per byte (0..8)
	Chunks  []string    `json:"chunks"`
}

// Stats summarise what one backup run did.
type Stats struct {
	Files        int     `json:"files"`
	FilesReused  int     `json:"files_reused"` // unchanged, chunk list copied from parent
	BytesScanned int64   `json:"bytes_scanned"`
	BytesTotal   int64   `json:"bytes_total"`
	Chunks       int64   `json:"chunks"`
	NewChunks    int64   `json:"new_chunks"`
	NewRawBytes  int64   `json:"new_raw_bytes"`
	NewDiskBytes int64   `json:"new_disk_bytes"`
	Seconds      float64 `json:"seconds"`
}

// Manifest is a snapshot.
type Manifest struct {
	ID        string    `json:"id"`
	Parent    string    `json:"parent,omitempty"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
	Files     []File    `json:"files"`
	Stats     Stats     `json:"stats"`
}

// NewID returns a sortable, unique snapshot ID.
func NewID(t time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return t.UTC().Format("20060102T150405.000Z") + "-" + hex.EncodeToString(b[:])
}

// Repo stores manifests in a directory.
type Repo struct{ Dir string }

func (r Repo) path(id string) string { return filepath.Join(r.Dir, id+".json") }

// Save writes a manifest atomically and makes it read-only.
func (r Repo) Save(m *Manifest) error {
	if err := os.MkdirAll(r.Dir, 0o755); err != nil {
		return err
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	data, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(r.Dir, ".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o444)
	}
	if err == nil {
		err = os.Rename(tmp, r.path(m.ID))
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Load reads one manifest.
func (r Repo) Load(id string) (*Manifest, error) {
	data, err := os.ReadFile(r.path(id))
	if err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", id, err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", id, err)
	}
	return &m, nil
}

// List returns all manifests, oldest first.
func (r Repo) List() ([]*Manifest, error) {
	entries, err := os.ReadDir(r.Dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Manifest
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		m, err := r.Load(strings.TrimSuffix(name, ".json"))
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Latest returns the newest manifest for source, or nil.
func (r Repo) Latest(source string) (*Manifest, error) {
	all, err := r.List()
	if err != nil {
		return nil, err
	}
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Source == source {
			return all[i], nil
		}
	}
	return nil, nil
}

// Delete removes a manifest ("forget"). Its chunks are reclaimed by GC.
func (r Repo) Delete(id string) error { return os.Remove(r.path(id)) }
