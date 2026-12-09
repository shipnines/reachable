package checks

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
)

func TestParseExpectDeny(t *testing.T) {
	for in, want := range map[string]string{"db:5432": "db:5432", " 10.0.0.1:22 ": "10.0.0.1:22", "[fd00::1]:443": "[fd00::1]:443"} {
		got, err := ParseExpectDeny(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"db", ":5432", "db:0", "db:70000", "db:http"} {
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
	for in, want := range map[string]string{"db:5432": "db:5432", " 10.0.0.1:6379 ": "10.0.0.1:6379", "[::1]:2379": "[::1]:2379"} {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"db", ":6379", "db:0", "db:65536", "db:http", "::1:2379"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q): want error", bad)
		}
	}
}
