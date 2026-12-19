package syncx

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestWeightedBoundsInFlight(t *testing.T) {
	w := NewWeighted(10)
	var cur, peak atomic.Int64
	g, ctx := WithContext(context.Background())
	for range 50 {
		g.Go(func() error {
			if err := w.Acquire(ctx, 3); err != nil {
				return err
			}
			n := cur.Add(3)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			cur.Add(-3)
			w.Release(3)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	if peak.Load() > 10 {
		t.Fatalf("in-flight weight reached %d > 10", peak.Load())
	}
}

func TestWeightedAcquireUnblocksOnCancel(t *testing.T) {
	w := NewWeighted(1)
	w.Acquire(context.Background(), 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := w.Acquire(ctx, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
}

func TestGroupFirstErrorCancels(t *testing.T) {
	boom := errors.New("boom")
	g, ctx := WithContext(context.Background())
	g.Go(func() error { return boom })
	g.Go(func() error { <-ctx.Done(); return ctx.Err() })
	if err := g.Wait(); !errors.Is(err, boom) {
		t.Fatalf("want boom, got %v", err)
	}
}
