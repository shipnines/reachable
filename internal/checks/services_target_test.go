package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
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

// A target that answers every request just inside the timeout never times
// out, but its probes together may not take more than targetProbeBudget:
// otherwise one slow service on a shared port eats the check budget.
func TestProbeTargetCapsSlowAnsweringTarget(t *testing.T) {
	env := testEnv(t)
	env.Timeout = 200 * time.Millisecond
	var ran int32
	slowProbe := func(ctx context.Context, _ *check.Env, _ string) (*check.Finding, error) {
		atomic.AddInt32(&ran, 1)
		select {
		case <-time.After(150 * time.Millisecond): // answers inside Timeout
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var list []probe
	for i := 0; i < 7; i++ {
		list = append(list, probe{fmt.Sprint("p", i), []int{8080}, slowProbe})
	}
	start := time.Now()
	f, slow := probeTargetSlow(context.Background(), env, list, Target{Addr: "127.0.0.1:8080", Source: "test"})
	d := time.Since(start)
	if len(f) != 0 || !slow {
		t.Errorf("findings %v slow %v, want none and slow", f, slow)
	}
	if d > targetProbeBudget(env)+100*time.Millisecond {
		t.Errorf("took %v, cap is %v", d, targetProbeBudget(env))
	}
	// Two finish and the third is cut; a loaded machine may cut the second.
	if n := atomic.LoadInt32(&ran); n < 2 || n > 3 {
		t.Errorf("%d probes started, want 2 or 3 of 7", n)
	}
}

// A fast target is not marked slow, and a cut caused by the check's own
// deadline is not blamed on the target.
func TestProbeTargetSlowOnlyForTargetCap(t *testing.T) {
	env := testEnv(t)
	quick := probe{"q", []int{80}, func(context.Context, *check.Env, string) (*check.Finding, error) { return nil, nil }}
	if _, slow := probeTargetSlow(context.Background(), env, []probe{quick, quick}, Target{Addr: "127.0.0.1:80"}); slow {
		t.Error("fast target marked slow")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	wait := probe{"w", []int{80}, func(ctx context.Context, _ *check.Env, _ string) (*check.Finding, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	if _, slow := probeTargetSlow(ctx, env, []probe{wait, quick}, Target{Addr: "127.0.0.1:80"}); slow {
		t.Error("check deadline blamed on the target")
	}
}

// Raw TCP probes honour their context after the dial: a cancel or an
// earlier context deadline (the per-target cap) ends a read that the
// connection deadline (env.Timeout) alone would keep waiting on.
func TestRawProbesHonourContext(t *testing.T) {
	addr, _ := silentListener(t)
	env := testEnv(t)
	env.Timeout = 3 * time.Second
	raw := map[string]func(context.Context, *check.Env, string) (*check.Finding, error){
		"redis": probeRedis, "postgres": probePostgres, "kafka": probeKafka,
		"zookeeper": probeZooKeeper, "cassandra": probeCassandra,
	}
	for name, run := range raw {
		t.Run(name+"/deadline", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			start := time.Now()
			if f, err := run(ctx, env, addr); f != nil || !isTimeout(err) {
				t.Errorf("got %+v %v, want a timeout", f, err)
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("took %v; the context deadline was 100ms", d)
			}
		})
		t.Run(name+"/cancel", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(100*time.Millisecond, cancel)
			start := time.Now()
			if f, _ := run(ctx, env, addr); f != nil {
				t.Errorf("finding from a silent service: %+v", f)
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("took %v after a cancel at 100ms", d)
			}
		})
	}
}

// End to end: a service on 8080 that answers every request just inside the
// timeout ends the check within budget, and the reachable finding says
// that some of its probes were skipped.
func TestUnauthServicesNotesSlowTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	env := testEnv(t)
	env.Timeout = 300 * time.Millisecond
	env.Targets = []string{"10.9.9.9:8080"}
	dial := env.Dial
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		if a == "10.9.9.9:8080" {
			return dial(ctx, network, srv.Listener.Addr().String())
		}
		return nil, &net.OpError{Op: "dial", Err: errRefused}
	}
	env.InsecureHTTP = &http.Client{
		Timeout:   2 * env.Timeout,
		Transport: &http.Transport{DialContext: env.Dial},
	}
	start := time.Now()
	fs, err := UnauthServices{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*env.Timeout+200*time.Millisecond {
		t.Errorf("took %v, want about 3 × Timeout at most", d)
	}
	var ev string
	for _, f := range fs {
		if f.ID == "network.unauth_services.reachable" {
			ev = f.Evidence
		}
	}
	if !strings.Contains(ev, "10.9.9.9:8080") || !strings.Contains(ev, "1 answered too slowly, some probes skipped") {
		t.Errorf("reachable evidence = %q", ev)
	}
}

// A probe that panics on one target's reply is recovered there: the other
// probes for that target still run, other targets keep their findings, and
// the reachable finding names the probe and target.
func TestProbePanicIsolatedToTarget(t *testing.T) {
	boom := probe{"boom", []int{8080}, func(_ context.Context, _ *check.Env, addr string) (*check.Finding, error) {
		if addr == "10.0.0.1:8080" {
			var m map[string]int
			m["x"] = 1 // nil map write: a parser bug hit by a hostile reply
		}
		return nil, nil
	}}
	found := probe{"found", []int{8080}, func(_ context.Context, _ *check.Env, addr string) (*check.Finding, error) {
		return &check.Finding{ID: "network.unauth_services.found", Evidence: addr}, nil
	}}
	f, _, panicked := probeTargetSafe(context.Background(), testEnv(t), []probe{boom, found}, Target{Addr: "10.0.0.1:8080", Source: "t"})
	if fmt.Sprint(panicked) != "[boom]" || len(f) != 1 {
		t.Fatalf("panicked %v findings %+v", panicked, f)
	}

	saved := probes
	t.Cleanup(func() { probes = saved })
	probes = []probe{boom, found}
	env := testEnv(t)
	env.Targets = []string{"10.0.0.1:8080", "10.0.0.2:8080"}
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		if strings.HasPrefix(a, "10.0.0.") {
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		}
		return nil, &net.OpError{Op: "dial", Err: errRefused}
	}
	fs, err := UnauthServices{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var ev string
	for _, f := range fs {
		switch f.ID {
		case "network.unauth_services.found":
			n++
		case "network.unauth_services.reachable":
			ev = f.Evidence
		}
	}
	if n != 2 || !strings.Contains(ev, "boom on 10.0.0.1:8080") {
		t.Errorf("%d findings, reachable evidence %q", n, ev)
	}
}
