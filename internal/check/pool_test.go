package check

import (
	"context"
	"strings"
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

// A panic inside a worker is re-raised in the caller (where runOne
// recovers it) instead of crashing the process; other calls still run.
func TestForEachPanicReachesCaller(t *testing.T) {
	var ran atomic.Int32
	defer func() {
		r := recover()
		if r != "boom" {
			t.Fatalf("recovered %v, want boom", r)
		}
		if ran.Load() != 9 {
			t.Fatalf("%d other calls ran, want 9", ran.Load())
		}
	}()
	ForEach(context.Background(), 10, 3, func(i int) {
		if i == 4 {
			panic("boom")
		}
		ran.Add(1)
	})
	t.Fatal("ForEach returned normally")
}

type panickyCheck struct{}

func (panickyCheck) ID() string       { return "t.panicky" }
func (panickyCheck) Title() string    { return "panics in a worker" }
func (panickyCheck) Category() string { return "test" }
func (panickyCheck) Run(ctx context.Context, env *Env) ([]Finding, error) {
	ForEach(ctx, 4, 2, func(i int) {
		if i == 2 {
			var m map[string]int
			m["x"] = 1 // nil map write
		}
	})
	return nil, nil
}

func TestRunnerSurvivesWorkerPanic(t *testing.T) {
	env := &Env{Timeout: time.Second}
	res := Run(context.Background(), env, []Check{panickyCheck{}})
	if len(res) != 1 || res[0].Status != StatusError || !strings.Contains(res[0].Note, "panic") {
		t.Fatalf("got %+v", res)
	}
}
