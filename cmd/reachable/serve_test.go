package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/report"
	"github.com/shipnines/reachable/internal/serve"
)

func TestServeBadInput(t *testing.T) {
	var errb bytes.Buffer
	for _, args := range [][]string{
		{"serve", "--interval", "10s"},
		{"serve", "--interval", "0"},
		{"serve", "--interval", "soon"},
		{"serve", "--timeout", "0"},
		{"serve", "--only", "nope"},
		{"serve", "--concurrency", "0"},
		{"serve", "--scan-cidr", "10.0.0.0/16"},
		{"serve", "stray"},
		{"serve", "--format", "json"}, // serve has no report format
	} {
		if code := run(args, io.Discard, &errb); code != 64 {
			t.Errorf("%v: exit %d, want 64", args, code)
		}
	}
}

func TestServeListenError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var errb bytes.Buffer
	if code := run([]string{"serve", "--no-network", "--listen", ln.Addr().String()}, io.Discard, &errb); code != 1 {
		t.Errorf("listen on a taken port: exit %d, want 1 (%s)", code, errb.String())
	}
}

// TestServeOn runs the real scanner (offline, one local check) behind the
// HTTP server and stops it like SIGTERM would.
func TestServeOn(t *testing.T) {
	var errb bytes.Buffer
	sc, ok := func() (*scanner, bool) {
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		opts := addScanFlags(fs)
		if err := fs.Parse([]string{"--no-network", "--only", "host.runtime_socket"}); err != nil {
			t.Fatal(err)
		}
		return opts.build(fs, &errb)
	}()
	if !ok {
		t.Fatal(errb.String())
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	scanned := make(chan struct{}, 1)
	srv := &serve.Server{
		Interval:       time.Hour,
		ReportEndpoint: true,
		Scan: func(ctx context.Context) *report.Report {
			r := sc.run(ctx)
			select {
			case scanned <- struct{}{}:
			default:
			}
			return r
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- serveOn(ctx, ln, srv, &errb) }()

	select {
	case <-scanned:
	case <-time.After(10 * time.Second):
		t.Fatal("first scan did not finish")
	}
	base := "http://" + ln.Addr().String()
	fetch := func(path string) (int, string) {
		t.Helper()
		// The scan has returned, publishing follows immediately; poll briefly.
		for i := 0; ; i++ {
			resp, err := http.Get(base + path)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable || i > 50 {
				return resp.StatusCode, string(b)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if code, body := fetch("/report.json"); code != 200 || !strings.Contains(body, `"check": "host.runtime_socket"`) {
		t.Errorf("report.json: %d %s", code, body)
	}
	if code, body := fetch("/metrics"); code != 200 || !strings.Contains(body, "reachable_scans_total 1") ||
		!strings.Contains(body, `reachable_check_error{check="host.runtime_socket"} 0`) {
		t.Errorf("metrics: %d %s", code, body)
	}
	if code, _ := fetch("/healthz"); code != 200 {
		t.Errorf("healthz: %d", code)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d: %s", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	if _, err := http.Get(base + "/healthz"); err == nil {
		t.Error("listener still open after shutdown")
	}
}

func TestCapDuration(t *testing.T) {
	for _, c := range []struct{ max, interval, want time.Duration }{
		{0, time.Hour, time.Hour},
		{2 * time.Hour, time.Hour, time.Hour},
		{time.Minute, time.Hour, time.Minute},
	} {
		if got := capDuration(c.max, c.interval); got != c.want {
			t.Errorf("capDuration(%s, %s) = %s, want %s", c.max, c.interval, got, c.want)
		}
	}
}

// --scan-cidr raises the default --max-duration to its own budget, but an
// explicit --max-duration (including 0 = no limit) is kept as given.
func TestScanCIDRMaxDurationDefault(t *testing.T) {
	cases := []struct {
		args []string
		want time.Duration
	}{
		{nil, defaultMaxDuration},
		{[]string{"--scan-cidr", "10.0.0.0/24"}, scanMaxDuration},
		{[]string{"--scan-cidr", "10.0.0.0/24", "--max-duration", "30s"}, 30 * time.Second},
		{[]string{"--scan-cidr", "10.0.0.0/24", "--max-duration", "0"}, 0},
		{[]string{"--max-duration", "5s"}, 5 * time.Second},
	}
	for _, c := range cases {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		opts := addScanFlags(fs)
		if err := fs.Parse(c.args); err != nil {
			t.Fatal(err)
		}
		var errb bytes.Buffer
		sc, ok := opts.build(fs, &errb)
		if !ok {
			t.Fatalf("%v: %s", c.args, errb.String())
		}
		if sc.maxDuration != c.want {
			t.Errorf("%v: maxDuration = %s, want %s", c.args, sc.maxDuration, c.want)
		}
	}
}

// --settle holds network checks back until the pod's NetworkPolicy
// applies. By default only inside Kubernetes; an explicit value applies
// anywhere, and 0 turns it off.
func TestSettle(t *testing.T) {
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		args  []string
		inK8s bool
		want  time.Time
	}{
		{nil, true, start.Add(defaultSettle)},
		{nil, false, time.Time{}},
		{[]string{"--settle", "0"}, true, time.Time{}},
		{[]string{"--settle", "12s"}, true, start.Add(12 * time.Second)},
		{[]string{"--settle", "3s"}, false, start.Add(3 * time.Second)},
	}
	for _, c := range cases {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		opts := addScanFlags(fs)
		if err := fs.Parse(c.args); err != nil {
			t.Fatal(err)
		}
		var errb bytes.Buffer
		sc, ok := opts.build(fs, &errb)
		if !ok {
			t.Fatalf("%v: %s", c.args, errb.String())
		}
		if got := sc.networkReadyAt(start, c.inK8s); !got.Equal(c.want) {
			t.Errorf("%v in k8s=%v: %s, want %s", c.args, c.inK8s, got, c.want)
		}
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	opts := addScanFlags(fs)
	_ = fs.Parse([]string{"--settle", "-1s"})
	if _, ok := opts.build(fs, &bytes.Buffer{}); ok {
		t.Error("negative --settle accepted")
	}
}

// The egress endpoints are third-party hosts by default; each can be
// replaced with your own or turned off with an empty value.
func TestEgressEndpointFlags(t *testing.T) {
	def := check.NewEnv(time.Second)
	cases := []struct {
		args              []string
		urls              []string
		dns, ip, portHost string
	}{
		{nil, def.EgressURLs, def.EgressDNSName, def.EgressDirectIP, def.EgressPortHost},
		{[]string{"--egress-url", "https://probe.example.org/ok,http://probe.example.org/ok", "--egress-dns", "probe.example.org", "--egress-ip", "203.0.113.7:443", "--egress-port-host", "ports.example.org"},
			[]string{"https://probe.example.org/ok", "http://probe.example.org/ok"}, "probe.example.org", "203.0.113.7:443", "ports.example.org"},
		{[]string{"--egress-url", "", "--egress-dns", "", "--egress-ip", "", "--egress-port-host", ""}, nil, "", "", ""},
		{[]string{"--egress-ip", "[2001:db8::7]:8443"}, def.EgressURLs, def.EgressDNSName, "[2001:db8::7]:8443", def.EgressPortHost},
	}
	for _, c := range cases {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		opts := addScanFlags(fs)
		if err := fs.Parse(c.args); err != nil {
			t.Fatal(err)
		}
		var errb bytes.Buffer
		sc, ok := opts.build(fs, &errb)
		if !ok {
			t.Fatalf("%v: %s", c.args, errb.String())
		}
		env := check.NewEnv(time.Second)
		sc.applyEgress(env)
		if strings.Join(env.EgressURLs, " ") != strings.Join(c.urls, " ") || env.EgressDNSName != c.dns || env.EgressDirectIP != c.ip || env.EgressPortHost != c.portHost {
			t.Errorf("%v: got %v %q %q %q", c.args, env.EgressURLs, env.EgressDNSName, env.EgressDirectIP, env.EgressPortHost)
		}
	}
	for _, bad := range [][]string{
		{"--egress-url", "ftp://x/"},
		{"--egress-url", "example.com"},
		{"--egress-ip", "one.one.one.one:443"},
		{"--egress-ip", "1.1.1.1"},
		{"--egress-port-host", "host:22"},
		{"--egress-dns", "bad name"},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		opts := addScanFlags(fs)
		if err := fs.Parse(bad); err != nil {
			t.Fatal(err)
		}
		if _, ok := opts.build(fs, &bytes.Buffer{}); ok {
			t.Errorf("%v accepted", bad)
		}
	}
}
