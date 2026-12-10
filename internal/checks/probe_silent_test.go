package checks

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// Every probe, run against a service that accepts the connection and never
// answers, must give up after one connection and report the timeout, so
// probeTarget skips the port's other probes. A probe that swallows the
// timeout or retries with another scheme multiplies the wait on every
// silent target (rule 4, and the UnauthServices budget estimate).
func TestProbesStopOnSilentTarget(t *testing.T) {
	for _, p := range probes {
		p := p
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			addr, _, accepted := countingSilentListener(t)
			env := testEnv(t)
			env.Timeout = 150 * time.Millisecond
			client := &http.Client{Timeout: 150 * time.Millisecond}
			env.HTTP, env.InsecureHTTP = client, client
			start := time.Now()
			f, err := p.run(context.Background(), env, addr)
			if f != nil {
				t.Fatalf("finding from a silent service: %+v", f)
			}
			if !isTimeout(err) {
				t.Errorf("err = %v, want a timeout so the port's other probes are skipped", err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("took %v", d)
			}
			time.Sleep(50 * time.Millisecond)
			if n := atomic.LoadInt32(accepted); n != 1 {
				t.Errorf("%d connections, want 1 (no retry after a timeout)", n)
			}
		})
	}
}
