package check

import (
	"context"
	"sync"
)

// DefaultConcurrency bounds parallel network probes when Env.Concurrency
// is not set.
const DefaultConcurrency = 16

// ForEach calls fn(i) for i in [0, n) on at most workers goroutines and
// returns when all started calls have finished. Indices not yet started
// when ctx is cancelled are skipped. Callers keep output deterministic by
// writing results into a slice slot per index.
func ForEach(ctx context.Context, n, workers int, fn func(i int)) {
	if n <= 0 {
		return
	}
	if workers <= 0 {
		workers = DefaultConcurrency
	}
	if workers > n {
		workers = n
	}
	next := make(chan int)
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := range next {
				fn(i)
			}
		}()
	}
	defer func() {
		close(next)
		wg.Wait()
	}()
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			return
		case next <- i:
		}
	}
}
