package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
)

// silentListener accepts connections and never answers, like a hung
// service or a black-holing middlebox.
func silentListener(t *testing.T) (addr string, port int) {
	addr, port, _ = countingSilentListener(t)
	return addr, port
}

func countingSilentListener(t *testing.T) (addr string, port int, accepted *int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted = new(int32)
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(accepted, 1)
			held = append(held, c)
		}
	}()
	return ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port, accepted
}

// After one probe times out on a target, the other probes for that port
// are skipped: each would wait as long again.
func TestProbeTargetStopsAfterTimeout(t *testing.T) {
	addr, port := silentListener(t)
	env := testEnv(t)
	env.InsecureHTTP = &http.Client{Timeout: 150 * time.Millisecond}
	var later int32
	list := []probe{
		{"first", []int{port}, func(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
			_, _, _, err := anonGET(ctx, env, addr, "/", "http", "https")
			return nil, err
		}},
		{"second", []int{port}, func(context.Context, *check.Env, string) (*check.Finding, error) {
			atomic.AddInt32(&later, 1)
			return nil, nil
		}},
	}
	start := time.Now()
	if f := probeTarget(context.Background(), env, list, Target{Addr: addr, Source: "test"}); len(f) != 0 {
		t.Fatalf("findings from a silent service: %+v", f)
	}
	if atomic.LoadInt32(&later) != 0 {
		t.Errorf("probes after a timeout still ran")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
}

// Other errors (refused, reset, TLS mismatch) and findings do not stop the
// remaining probes, and only probes registered for the port run.
func TestProbeTargetContinuesAfterOtherErrors(t *testing.T) {
	addr, _ := httpFixture(t, "/x", http.StatusOK, "x")
	_, ps, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(ps)
	var ran []string
	mk := func(name string, ports []int, f *check.Finding, err error) probe {
		return probe{name, ports, func(context.Context, *check.Env, string) (*check.Finding, error) {
			ran = append(ran, name)
			return f, err
		}}
	}
	list := []probe{
		mk("refused", []int{port}, nil, errors.New("connection refused")),
		mk("other-port", []int{port + 1}, nil, nil),
		mk("found", []int{port}, &check.Finding{ID: "x.found", Evidence: "e"}, nil),
		mk("last", []int{port}, nil, nil),
	}
	got := probeTarget(context.Background(), testEnv(t), list, Target{Addr: addr, Source: "flag"})
	if fmt.Sprint(ran) != "[refused found last]" {
		t.Errorf("ran %v", ran)
	}
	if len(got) != 1 || got[0].Subject != addr || got[0].Evidence != "e (target from flag)" {
		t.Errorf("findings %+v", got)
	}
}

func TestIsTimeout(t *testing.T) {
	if isTimeout(nil) || isTimeout(errors.New("x")) {
		t.Error("non-timeouts")
	}
	if !isTimeout(context.DeadlineExceeded) || !isTimeout(fmt.Errorf("wrapped: %w", context.DeadlineExceeded)) {
		t.Error("deadline")
	}
	addr, _ := silentListener(t)
	_, err := (&http.Client{Timeout: 50 * time.Millisecond}).Get("http://" + addr + "/")
	if !isTimeout(err) {
		t.Errorf("client timeout not recognised: %v", err)
	}
}

// anonGET does not retry with TLS after plain HTTP timed out.
func TestAnonGETNoSchemeRetryAfterTimeout(t *testing.T) {
	addr, _, accepted := countingSilentListener(t)
	env := testEnv(t)
	env.InsecureHTTP = &http.Client{Timeout: 100 * time.Millisecond}
	_, code, _, err := anonGET(context.Background(), env, addr, "/", "http", "https")
	if !isTimeout(err) || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := atomic.LoadInt32(accepted); n != 1 {
		t.Errorf("%d connections, want 1 (no HTTPS retry)", n)
	}
}

// The Elasticsearch probe has its own scheme loop; it follows the same
// rule and reports the timeout.
func TestElasticsearchNoSchemeRetryAfterTimeout(t *testing.T) {
	addr, _, accepted := countingSilentListener(t)
	env := testEnv(t)
	env.InsecureHTTP = &http.Client{Timeout: 100 * time.Millisecond}
	if f, err := probeElasticsearch(context.Background(), env, addr); f != nil || !isTimeout(err) {
		t.Fatalf("got %+v %v", f, err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := atomic.LoadInt32(accepted); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}
