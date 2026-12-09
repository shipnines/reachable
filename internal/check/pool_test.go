package check

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestForEachBoundsConcurrencyAndVisitsAll(t *testing.T) {
	const n, workers = 100, 7
	var running, peak int32
	seen := make([]int32, n)
	ForEach(context.Background(), n, workers, func(i int) {
		cur := atomic.AddInt32(&running, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if cur <= p || atomic.CompareAndSwapInt32(&peak, p, cur) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		atomic.AddInt32(&seen[i], 1)
		atomic.AddInt32(&running, -1)
	})
	for i, v := range seen {
		if v != 1 {
			t.Fatalf("index %d visited %d times", i, v)
		}
	}
	if peak > workers {
		t.Fatalf("peak concurrency %d > %d", peak, workers)
	}
	if peak < 2 {
		t.Fatalf("no parallelism observed (peak %d)", peak)
	}
}

func TestForEachDefaultsAndEdgeCases(t *testing.T) {
	ForEach(context.Background(), 0, 4, func(int) { t.Fatal("called for n=0") })
	var calls int32
	ForEach(context.Background(), 3, 0, func(int) { atomic.AddInt32(&calls, 1) })
	if calls != 3 {
		t.Fatalf("calls = %d with default workers", calls)
	}
}

func TestForEachStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls int32
	ForEach(ctx, 1000, 2, func(int) {
		if atomic.AddInt32(&calls, 1) == 4 {
			cancel()
		}
		time.Sleep(time.Millisecond)
	})
	if c := atomic.LoadInt32(&calls); c >= 1000 || c < 4 {
		t.Fatalf("calls = %d, expected early stop", c)
	}
}
