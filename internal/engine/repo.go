// Package engine ties the chunker, chunk store and snapshots together into
// concurrent backup, restore, verify and garbage-collection pipelines.
package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"vaultline/internal/snapshot"
	"vaultline/internal/store"
)

// Repo is an on-disk backup repository:
//
//	<root>/chunks/ab/cdef...   content-addressed, immutable chunks
//	<root>/snapshots/<id>.json  point-in-time manifests
//	<root>/lock                 exclusive writer lock
type Repo struct {
	Root      string
	Store     *store.Store
	Snapshots snapshot.Repo
}

// Open opens a repository, creating it if needed.
func Open(root string, durable bool) (*Repo, error) {
	st, err := store.Open(filepath.Join(root, "chunks"), durable)
	if err != nil {
		return nil, err
	}
	return &Repo{
		Root:      root,
		Store:     st,
		Snapshots: snapshot.Repo{Dir: filepath.Join(root, "snapshots")},
	}, nil
}

// ErrLocked means another process holds the repository writer lock.
var ErrLocked = errors.New("repository is locked by another process")

// lock takes the exclusive writer lock. Backup, forget and GC all mutate the
// repository; GC in particular must never run while a backup is adding
// references to chunks it might sweep. A lock left behind by a dead process
// is detected through its PID and broken.
func (r *Repo) lock() (unlock func(), err error) {
	p := filepath.Join(r.Root, "lock")
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { os.Remove(p) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if !staleLock(p) {
			return nil, ErrLocked
		}
		os.Remove(p)
	}
	return nil, ErrLocked
}

func staleLock(p string) bool {
	data, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return true
	}
	if pid == os.Getpid() {
		return false
	}
	if runtime.GOOS == "windows" {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return true
	}
	return proc.Signal(syscall.Signal(0)) != nil
}

func defaultWorkers(n int) int {
	if n > 0 {
		return n
	}
	return max(2, runtime.NumCPU())
}
