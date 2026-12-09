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
// writing results into a slice slot per index. If fn panics, the remaining
// calls still run and the first panic is re-raised in the calling
// goroutine, where the check runner recovers it.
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
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		firstPanic any
	)
	call := func(i int) {
		// A probe that panics on a hostile reply must not take the whole
		// process down: worker goroutines are outside the runner's
		// recover, so the panic is re-raised in the caller below.
		defer func() {
			if r := recover(); r != nil {
				mu.Lock()
				if firstPanic == nil {
					firstPanic = r
				}
				mu.Unlock()
			}
		}()
		fn(i)
	}
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := range next {
				call(i)
			}
		}()
	}
feed:
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			break feed
		case next <- i:
		}
	}
	close(next)
	wg.Wait()
	if firstPanic != nil {
		panic(firstPanic)
	}
}
