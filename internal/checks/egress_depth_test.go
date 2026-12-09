package checks

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
)

// egressDialer accepts connections only to the listed addresses (served by
// a local listener) and times out everything else, like a filtering egress.
func egressDialer(t *testing.T, env *check.Env, allowed ...string) *[]string {
	t.Helper()
	ln := fakeLineServer(t, "")
	dial := env.Dial
	var mu sync.Mutex
	var tried []string
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		mu.Lock()
		tried = append(tried, a)
		mu.Unlock()
		for _, ok := range allowed {
			if a == ok {
				return dial(ctx, network, ln)
			}
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &tried
}

func depthEnv(t *testing.T, vars ...string) *check.Env {
	env := testEnv(t, vars...)
	env.Timeout = 150 * time.Millisecond
	env.EgressURLs = nil
	env.EgressDNSName = ""
	env.EgressDirectIP = "1.1.1.1:443"
	env.EgressPortHost = "portquiz.net"
	return env
}

func TestEgressDepthOpen(t *testing.T) {
	env := depthEnv(t)
	tried := egressDialer(t, env, "1.1.1.1:443", "portquiz.net:22", "portquiz.net:8443")
	fs, err := Egress{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "network.egress.direct_ip") || !hasFinding(fs, "network.egress.ports") {
		t.Fatalf("got %v", findingIDs(fs))
	}
	for _, f := range fs {
		if f.ID == "network.egress.ports" && f.Evidence != "open to portquiz.net: 22/ssh, 8443/alt https" {
			t.Errorf("ports evidence = %q", f.Evidence)
		}
	}
	if len(*tried) != 1+len(exfilPorts) {
		t.Errorf("dialled %v", *tried)
	}
}

func TestEgressDepthBlocked(t *testing.T) {
	env := depthEnv(t)
	egressDialer(t, env)
	fs, err := Egress{}.Run(context.Background(), env)
	if err != nil || len(fs) != 0 {
		t.Fatalf("got %v %v", findingIDs(fs), err)
	}
}

func TestEgressDepthDisabledTargets(t *testing.T) {
	env := depthEnv(t)
	env.EgressDirectIP = ""
	env.EgressPortHost = ""
	tried := egressDialer(t, env)
	if fs, _ := (Egress{}).Run(context.Background(), env); len(fs) != 0 || len(*tried) != 0 {
		t.Fatalf("got %v, dialled %v", findingIDs(fs), *tried)
	}
	// Only ports host configured: indices must still line up.
	env = depthEnv(t)
	env.EgressDirectIP = ""
	egressDialer(t, env, "portquiz.net:25")
	fs, _ := Egress{}.Run(context.Background(), env)
	if len(fs) != 1 || fs[0].Evidence != "open to portquiz.net: 25/smtp" {
		t.Fatalf("got %+v", fs)
	}
}

func TestEgressProxyRedacted(t *testing.T) {
	env := depthEnv(t,
		"HTTPS_PROXY=http://user:hunter2@proxy.corp:3128",
		"http_proxy=proxy.corp:3128",
		"NO_PROXY=.svc",
	)
	env.EgressDirectIP, env.EgressPortHost = "", ""
	fs, _ := Egress{}.Run(context.Background(), env)
	if len(fs) != 1 || fs[0].ID != "network.egress.proxy" || fs[0].Severity != check.Info {
		t.Fatalf("got %+v", fs)
	}
	ev := fs[0].Evidence
	if strings.Contains(ev, "hunter2") || strings.Contains(ev, "user") {
		t.Fatalf("proxy credentials leaked: %q", ev)
	}
	if !strings.Contains(ev, "HTTPS_PROXY=http://proxy.corp:3128 (credentials redacted)") || !strings.Contains(ev, "http_proxy=http://proxy.corp:3128") {
		t.Fatalf("evidence = %q", ev)
	}
}

func TestRedactProxy(t *testing.T) {
	for in, want := range map[string]string{
		"socks5://a:b@10.0.0.1:1080": "socks5://10.0.0.1:1080 (credentials redacted)",
		"proxy:8080":                 "http://proxy:8080",
		"http://%zz":                 "(unparseable, value redacted)",
	} {
		if got := redactProxy(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestEgressBudgetCoversFilteredEgress(t *testing.T) {
	env := depthEnv(t)
	env.Timeout = time.Second
	env.EgressURLs = []string{"https://example.com/", "http://example.com/"}
	// DNS + 2 fetches at 2×timeout + depth dials + slack.
	if b := (Egress{}).Budget(env); b < 6*time.Second {
		t.Fatalf("budget %v too small", b)
	}
}
