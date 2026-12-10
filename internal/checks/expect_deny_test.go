package checks

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

func TestParseExpectDeny(t *testing.T) {
	for in, want := range map[string]string{"db:5432": "db:5432", " 10.0.0.1:22 ": "10.0.0.1:22", "[fd00::1]:443": "[fd00::1]:443", "db:05432": "db:5432"} {
		got, err := ParseExpectDeny(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"db", ":5432", "db:0", "db:70000", "db:http", "db:+5432", "db:-1", "db: 22"} {
		if _, err := ParseExpectDeny(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestExpectDeny(t *testing.T) {
	open := fakeLineServer(t, "")
	_, openPort, _ := net.SplitHostPort(open)
	env := testEnv(t)
	env.Timeout = 300 * time.Millisecond
	env.ExpectDeny = []string{"payments.prod:5432", "10.0.0.9:22", "admin.internal:443", "ghost.invalid:80"}
	dial := env.Dial
	var sent int
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		switch a {
		case "payments.prod:5432", "admin.internal:443":
			c, err := dial(ctx, network, net.JoinHostPort("127.0.0.1", openPort))
			if err != nil {
				return nil, err
			}
			return &writeCounter{Conn: c, n: &sent}, nil
		case "ghost.invalid:80":
			return nil, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "ghost.invalid", IsNotFound: true}}
		default:
			<-ctx.Done() // filtered: times out
			return nil, ctx.Err()
		}
	}
	fs, err := ExpectDeny{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("got %v", findingIDs(fs))
	}
	if fs[0].ID != "network.expect_deny.connected" || fs[0].Severity != check.High || !strings.HasPrefix(fs[0].Evidence, "payments.prod:5432") {
		t.Errorf("first finding = %+v", fs[0])
	}
	if !strings.HasPrefix(fs[1].Evidence, "admin.internal:443") {
		t.Errorf("order not deterministic: %+v", fs[1])
	}
	if fs[2].ID != "network.expect_deny.unresolved" || fs[2].Evidence != "ghost.invalid:80" || fs[2].Severity != check.Info {
		t.Errorf("unresolved finding = %+v", fs[2])
	}
	if sent != 0 {
		t.Errorf("wrote %d bytes; expect_deny must only handshake", sent)
	}
}

func TestExpectDenyAllBlocked(t *testing.T) {
	env := testEnv(t)
	env.ExpectDeny = []string{"10.0.0.1:5432"}
	env.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: errRefused}
	}
	fs, err := ExpectDeny{}.Run(context.Background(), env)
	if err != nil || len(fs) != 0 {
		t.Fatalf("got %v %v", findingIDs(fs), err)
	}
}

func TestExpectDenySkips(t *testing.T) {
	env := testEnv(t)
	if _, err := (ExpectDeny{}).Run(context.Background(), env); err == nil || !strings.Contains(err.Error(), "no --expect-deny") {
		t.Fatalf("err = %v", err)
	}
	env.ExpectDeny = []string{"db:5432"}
	env.NoNetwork = true
	if _, err := (ExpectDeny{}).Run(context.Background(), env); err == nil || !strings.Contains(err.Error(), "network checks disabled") {
		t.Fatalf("err = %v", err)
	}
}

type writeCounter struct {
	net.Conn
	n *int
}

func (w *writeCounter) Write(b []byte) (int, error) {
	*w.n += len(b)
	return w.Conn.Write(b)
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{"db:5432": "db:5432", " 10.0.0.1:6379 ": "10.0.0.1:6379", "[::1]:2379": "[::1]:2379", "db:06379": "db:6379"} {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"db", ":6379", "db:0", "db:65536", "db:http", "::1:2379", "db:+6379"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q): want error", bad)
		}
	}
}

// A sidecar/transparent proxy accepts every connection on intercepted
// ports; the canary to an unroutable address exposes that.
func TestExpectDenyInterceptedPorts(t *testing.T) {
	open := fakeLineServer(t, "")
	env := testEnv(t)
	env.Timeout = 300 * time.Millisecond
	env.ExpectDeny = []string{"payments.prod:5432", "10.0.0.9:443", "[fd00::9]:443", "127.0.0.1:9000"}
	dial := env.Dial
	var dialled []string
	var mu sync.Mutex
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, a)
		mu.Unlock()
		_, port, _ := net.SplitHostPort(a)
		// 443 intercepted except for 192.0.2.0/24 (as seen in a sandbox); 5432 really open.
		if (port == "443" && !strings.HasPrefix(a, "192.0.2.")) || a == "payments.prod:5432" || a == "127.0.0.1:9000" {
			return dial(ctx, network, open)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	fs, err := ExpectDeny{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	ids := findingIDs(fs)
	if len(fs) != 3 || fs[0].Subject != "payments.prod:5432" || fs[1].Subject != "127.0.0.1:9000" || fs[2].ID != "network.expect_deny.intercepted" {
		t.Fatalf("got %v %+v", ids, fs)
	}
	if fs[2].Severity != check.Info || !strings.HasPrefix(fs[2].Evidence, "10.0.0.9:443, [fd00::9]:443 ") {
		t.Errorf("intercepted finding = %+v", fs[2])
	}
	joined := strings.Join(dialled, " ")
	for _, want := range []string{"192.0.2.1:5432", "203.0.113.1:5432", "192.0.2.1:443", "203.0.113.1:443", "[2001:db8::1]:443"} {
		if !strings.Contains(joined, want) {
			t.Errorf("canary %s not dialled: %v", want, dialled)
		}
	}
	if strings.Contains(joined, "192.0.2.1:9000") || strings.Contains(joined, "203.0.113.1:9000") {
		t.Errorf("loopback target got a canary: %v", dialled)
	}
}

// The same destination listed twice (or with a zero-padded port) is
// dialled once and reported once.
func TestExpectDenyDuplicateTargets(t *testing.T) {
	open := fakeLineServer(t, "")
	env := testEnv(t)
	env.ExpectDeny = []string{"payments.prod:5432", " payments.prod:05432", "payments.prod:5432"}
	var mu sync.Mutex
	dials := map[string]int{}
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		mu.Lock()
		dials[a]++
		mu.Unlock()
		if a == "payments.prod:5432" {
			return (&net.Dialer{}).DialContext(ctx, network, open)
		}
		return nil, &net.OpError{Op: "dial", Err: errRefused}
	}
	fs, err := ExpectDeny{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "network.expect_deny.connected" {
		t.Fatalf("findings = %v, want one connected", findingIDs(fs))
	}
	if dials["payments.prod:5432"] != 1 {
		t.Errorf("target dialled %d times, want 1", dials["payments.prod:5432"])
	}
}
