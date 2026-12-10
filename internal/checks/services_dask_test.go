package checks

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// daskServer serves body on /json/identity.json and 404 elsewhere.
func daskServer(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/json/identity.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// recordDials wraps env.Dial and records every address it is asked for.
func recordDials(env *check.Env) func() []string {
	var mu sync.Mutex
	var got []string
	inner := env.Dial
	env.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		got = append(got, addr)
		mu.Unlock()
		return inner(ctx, network, addr)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func TestProbeDask(t *testing.T) {
	// A listener standing in for the scheduler port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	open := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	// A port with nothing listening.
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := strconv.Itoa(l2.Addr().(*net.TCPAddr).Port)
	l2.Close()

	identity := func(address string) string {
		// The scheduler advertises its pod IP; the probe must dial the
		// dashboard's host instead.
		return `{"type":"Scheduler","id":"Scheduler-secret-uuid","address":"` + address + `","services":{"dashboard":8787},` +
			`"started":1.7e9,"n_workers":3,"total_threads":12,"memory":1,` +
			`"workers":{"tcp://10.9.9.9:40000":{"type":"Worker","host":"secret-worker-host"}}}`
	}
	cases := []struct {
		name     string
		body     string
		sev      check.Severity
		evidence string
		dials    int
	}{
		{"plain tcp, scheduler reachable", identity("tcp://10.255.255.1:" + open), check.Critical, "accepts connections", 1},
		{"plain tcp, scheduler not reachable", identity("tcp://10.255.255.1:" + closed), check.Medium, "not reachable from here", 1},
		{"websocket", identity("ws://10.255.255.1:" + open), check.Critical, "ws://…:" + open, 1},
		{"mutual TLS", identity("tls://10.255.255.1:" + open), check.Low, "tls://…)", 0},
		{"in-process", identity("inproc://10.0.0.5/1/1"), check.Low, "inproc://", 0},
		{"no n_workers (older Dask)", `{"type":"Scheduler","id":"x","address":"tls://10.0.0.5:8786","workers":{"a":{},"b":{}}}`,
			check.Low, "2 worker(s)", 0},
		{"subclass", `{"type":"GatewaySchedulerService","id":"x","address":"tls://10.0.0.5:8786"}`, check.Low, "GatewaySchedulerService", 0},
		{"cut at the read limit", identity("tcp://10.255.255.1:" + open)[:160] + strings.Repeat(" ", probeBodyLimit),
			check.Critical, "3 worker(s)", 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr := daskServer(t, c.body)
			env := testEnv(t)
			dials := recordDials(env)
			f, err := probeDask(context.Background(), env, addr)
			if err != nil || f == nil {
				t.Fatalf("got %v, %v", f, err)
			}
			if f.ID != "network.unauth_services.dask" || f.Severity != c.sev {
				t.Errorf("got %s %v, want %v", f.ID, f.Severity, c.sev)
			}
			if !strings.Contains(f.Evidence, c.evidence) {
				t.Errorf("evidence %q lacks %q", f.Evidence, c.evidence)
			}
			for _, s := range []string{"secret", "10.255.255.1", "10.9.9.9"} {
				if strings.Contains(f.Evidence, s) {
					t.Errorf("evidence %q contains %q", f.Evidence, s)
				}
			}
			got := dials()
			if len(got) != c.dials {
				t.Fatalf("dialled %v, want %d dial(s)", got, c.dials)
			}
			for _, d := range got {
				if !strings.HasPrefix(d, "127.0.0.1:") {
					t.Errorf("dialled %s; only the dashboard's host may be dialled", d)
				}
			}
		})
	}
}

func TestProbeDaskLookalikes(t *testing.T) {
	for _, body := range []string{
		`{}`, `[]`, `not json`, `null`,
		`{"type":"Worker","id":"x","address":"tcp://10.0.0.5:40000"}`,
		`{"type":"Scheduler","id":"x"}`,
		`{"type":"Scheduler","address":"10.0.0.5:8786"}`,
		`{"type":"Scheduler","address":null}`,
		`{"type":null,"address":"tcp://10.0.0.5:8786"}`,
		`{"type":"Scheduler","address":"tcp://10.0.0.5"}`,
		`{"type":"Scheduler","address":"tcp://10.0.0.5:99999"}`,
		`{"type":"Scheduler","address":"tcp://10.0.0.5:0"}`,
	} {
		addr := daskServer(t, body)
		env := testEnv(t)
		dials := recordDials(env)
		if f, _ := probeDask(context.Background(), env, addr); f != nil {
			t.Errorf("%s: unexpected finding %+v", body, f)
		}
		if got := dials(); len(got) != 0 {
			t.Errorf("%s: dialled %v", body, got)
		}
	}
	// Not 200.
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if f, _ := probeDask(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://")); f != nil {
		t.Errorf("404: unexpected finding %+v", f)
	}
}
