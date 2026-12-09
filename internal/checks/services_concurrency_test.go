package checks

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestUnauthServicesParallelDeterministic routes many "redis" targets to
// slow fakes and checks that probes run in parallel, never exceed the
// configured concurrency, and produce output in target order.
func TestUnauthServicesParallelDeterministic(t *testing.T) {
	const n = 24
	var active, peak int32
	addr := fakeConnServer(t, func(c net.Conn) {
		buf := make([]byte, 64)
		if k, _ := c.Read(buf); k > 0 {
			time.Sleep(40 * time.Millisecond)
			c.Write([]byte("+PONG\r\n"))
		}
	})

	for _, conc := range []int{1, 6} {
		t.Run(fmt.Sprintf("concurrency=%d", conc), func(t *testing.T) {
			atomic.StoreInt32(&peak, 0)
			env := testEnv(t)
			env.Concurrency = conc
			env.Timeout = 2 * time.Second
			env.Targets = nil
			for i := 0; i < n; i++ {
				env.Targets = append(env.Targets, fmt.Sprintf("10.0.0.%d:6379", i+1))
			}
			dial := env.Dial
			// Count connections open on the client side: each worker holds
			// at most one at a time (open check, then the probe).
			env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
				if isInterceptCanary(a) {
					return nil, errRefused
				}
				c, err := dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				cur := atomic.AddInt32(&active, 1)
				for {
					p := atomic.LoadInt32(&peak)
					if cur <= p || atomic.CompareAndSwapInt32(&peak, p, cur) {
						break
					}
				}
				return &countedConn{Conn: c, active: &active}, nil
			}
			start := time.Now()
			fs, err := UnauthServices{}.Run(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			elapsed := time.Since(start)
			var redis []string
			for _, f := range fs {
				if f.ID == "network.unauth_services.redis" {
					redis = append(redis, strings.Fields(f.Evidence)[0])
				}
			}
			if len(redis) != n {
				t.Fatalf("got %d redis findings, want %d", len(redis), n)
			}
			for i, ev := range redis {
				if want := fmt.Sprintf("10.0.0.%d:6379:", i+1); ev != want {
					t.Fatalf("finding %d is %q, want %q (order not deterministic)", i, ev, want)
				}
			}
			last := fs[len(fs)-1]
			if last.ID != "network.unauth_services.reachable" || !strings.HasPrefix(last.Evidence, "10.0.0.1:6379, 10.0.0.2:6379") {
				t.Fatalf("reachable finding = %+v", last)
			}
			if p := atomic.LoadInt32(&peak); p > int32(conc) {
				t.Fatalf("peak %d concurrent probes > %d", p, conc)
			}
			if conc > 1 && elapsed > time.Duration(n)*40*time.Millisecond/2 {
				t.Fatalf("took %v; probes do not look parallel", elapsed)
			}
		})
	}
}

type countedConn struct {
	net.Conn
	active *int32
	closed int32
}

func (c *countedConn) Close() error {
	if atomic.CompareAndSwapInt32(&c.closed, 0, 1) {
		atomic.AddInt32(c.active, -1)
	}
	return c.Conn.Close()
}
