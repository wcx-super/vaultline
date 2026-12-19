// Package syncx holds small concurrency primitives used by the engine.
// They are written here (instead of importing golang.org/x/sync) to keep the
// project dependency-free and to make the mechanics easy to read.
package syncx

import (
	"context"
	"sync"
)

// Group runs goroutines that share a context. The first goroutine to return
// a non-nil error cancels the context; Wait returns that first error.
type Group struct {
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
	err    error
}

// WithContext returns a Group and a context that is cancelled on first error.
func WithContext(parent context.Context) (*Group, context.Context) {
	ctx, cancel := context.WithCancel(parent)
	return &Group{cancel: cancel}, ctx
}

// Go starts f in a new goroutine.
func (g *Group) Go(f func() error) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		if err := f(); err != nil {
			g.once.Do(func() {
				g.err = err
				g.cancel()
			})
		}
	}()
}

// Wait blocks until all goroutines finish and returns the first error.
func (g *Group) Wait() error {
	g.wg.Wait()
	g.cancel()
	return g.err
}

// Weighted is a counting semaphore over an arbitrary weight (bytes here).
// It bounds how much chunk data is in flight between pipeline stages, so a
// fast reader cannot outrun slow hashing/compression and exhaust memory.
type Weighted struct {
	mu   sync.Mutex
	cond *sync.Cond
	size int64
	cur  int64
}

// NewWeighted returns a semaphore with capacity n.
func NewWeighted(n int64) *Weighted {
	w := &Weighted{size: n}
	w.cond = sync.NewCond(&w.mu)
	return w
}

// Acquire blocks until n units are free or ctx is done. A request larger than
// the whole capacity is admitted alone so it can never deadlock.
func (w *Weighted) Acquire(ctx context.Context, n int64) error {
	if n > w.size {
		n = w.size
	}
	// Wake waiters when the context is cancelled so they can observe it.
	stop := context.AfterFunc(ctx, func() {
		w.mu.Lock()
		w.cond.Broadcast()
		w.mu.Unlock()
	})
	defer stop()

	w.mu.Lock()
	defer w.mu.Unlock()
	for w.cur+n > w.size {
		if err := ctx.Err(); err != nil {
			return err
		}
		w.cond.Wait()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	w.cur += n
	return nil
}

// Release returns n units.
func (w *Weighted) Release(n int64) {
	if n > w.size {
		n = w.size
	}
	w.mu.Lock()
	w.cur -= n
	if w.cur < 0 {
		panic("syncx: released more than acquired")
	}
	w.cond.Broadcast()
	w.mu.Unlock()
}
