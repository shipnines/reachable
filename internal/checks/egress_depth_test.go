package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// egressDialer accepts connections only to the listed addresses (served by
// a local listener) and times out everything else, like a filtering egress.
func egressDialer(t *testing.T, env *check.Env, allowed ...string) *[]string {
	t.Helper()
	return egressDialerTLS(t, env, "", allowed...)
}

// egressDialerTLS is egressDialer, but sends 1.1.1.1:443 to tlsAddr when
// it is set (a TLS server with a certificate for that IP).
func egressDialerTLS(t *testing.T, env *check.Env, tlsAddr string, allowed ...string) *[]string {
	t.Helper()
	ln := fakeLineServer(t, "HTTP/1.0 200 OK\r\n\r\nport open\n")
	dial := env.Dial
	var mu sync.Mutex
	var tried []string
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		mu.Lock()
		tried = append(tried, a)
		mu.Unlock()
		for _, ok := range allowed {
			if a == ok {
				if a == "1.1.1.1:443" && tlsAddr != "" {
					return dial(ctx, network, tlsAddr)
				}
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

// fakeDirectIPTLS serves TLS with a self-signed certificate for IP 1.1.1.1
// and makes env trust it.
func fakeDirectIPTLS(t *testing.T, env *check.Env) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "one.one.one.one"},
		IPAddresses:  []net.IP{net.ParseIP("1.1.1.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	env.EgressTLSRoots = pool
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

// A transparent proxy accepts the TCP handshake for 1.1.1.1:443 but cannot
// present 1.1.1.1's certificate: no direct-IP finding.
func TestEgressDirectIPTransparentProxy(t *testing.T) {
	env := depthEnv(t)
	env.EgressPortHost = ""
	egressDialer(t, env, "1.1.1.1:443") // plain TCP accept, no TLS
	fs, _ := Egress{}.Run(context.Background(), env)
	if hasFinding(fs, "network.egress.direct_ip") {
		t.Fatalf("bare TCP accept reported as egress: %v", findingIDs(fs))
	}
}

func TestEgressDepthOpen(t *testing.T) {
	env := depthEnv(t)
	tried := egressDialerTLS(t, env, fakeDirectIPTLS(t, env), "1.1.1.1:443", "portquiz.net:22", "portquiz.net:8443")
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

// A transparent proxy that accepts the handshake on an exfil port but never
// answers like portquiz does not count as open.
func TestEgressPortsTransparentProxy(t *testing.T) {
	env := depthEnv(t)
	env.EgressDirectIP = ""
	silent := fakeConnServer(t, func(c net.Conn) {}) // accept, then close
	dial := env.Dial
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		return dial(ctx, network, silent)
	}
	fs, _ := Egress{}.Run(context.Background(), env)
	if hasFinding(fs, "network.egress.ports") {
		t.Fatalf("handshake-only ports reported: %v", findingIDs(fs))
	}
}

func TestPortquizRequest(t *testing.T) {
	env := depthEnv(t)
	gotc := make(chan string, 1)
	addr := fakeConnServer(t, func(c net.Conn) {
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		gotc <- string(buf[:n])
		c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	})
	if !portquizAnswers(context.Background(), env, addr, "portquiz.net") {
		t.Fatal("HTTP answer not accepted")
	}
	if got := <-gotc; !strings.HasPrefix(got, "GET / HTTP/1.0\r\nHost: portquiz.net\r\n") {
		t.Fatalf("request = %q", got)
	}
}

// Firewalls that identify HTTP on any port (application-aware policies)
// answer with their own block page, a proxy-auth demand or a captive-portal
// redirect: an HTTP reply, but the port is not open to the internet.
func TestPortquizBlockPages(t *testing.T) {
	cases := []struct {
		reply string
		want  bool
	}{
		{"HTTP/1.1 200 OK\r\n\r\nport 22 open", true},
		{"HTTP/1.0 204 No Content\r\n\r\n", true},
		{"HTTP/1.1 403 Forbidden\r\n\r\n<html>Web Page Blocked</html>", false},
		{"HTTP/1.1 503 Application Blocked\r\n\r\n", false},
		{"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", false},
		{"HTTP/1.1 302 Found\r\nLocation: http://portal.example/login\r\n\r\n", false},
		{"HTTP/1.1 2000 OK\r\n\r\n", false},
		{"HTTP/1.1\r\n\r\n", false},
		{"SSH-2.0-OpenSSH_9.6\r\n", false},
	}
	for _, tc := range cases {
		env := depthEnv(t)
		reply := tc.reply
		addr := fakeConnServer(t, func(c net.Conn) {
			buf := make([]byte, 256)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte(reply))
		})
		if got := portquizAnswers(context.Background(), env, addr, "portquiz.net"); got != tc.want {
			t.Errorf("%q: got %v, want %v", strings.SplitN(tc.reply, "\r\n", 2)[0], got, tc.want)
		}
	}
}

// With --concurrency 1 the depth attempts run one after another, each up
// to a dial plus a reply (2 × Timeout); the budget must cover them all.
func TestEgressBudgetFollowsConcurrency(t *testing.T) {
	env := depthEnv(t)
	env.Timeout = time.Second
	env.EgressURLs = nil
	env.EgressDirectIP, env.EgressPortHost = "1.1.1.1:443", "portquiz.net"
	env.Concurrency = 1
	if b, want := (Egress{}).Budget(env), time.Duration(2*(1+len(exfilPorts)))*time.Second; b < want {
		t.Fatalf("budget %v, want >= %v", b, want)
	}
	env.Concurrency = 16
	if b := (Egress{}).Budget(env); b < 3*time.Second {
		t.Fatalf("budget %v with parallel attempts", b)
	}
}

// With every endpoint turned off nothing was tested: the check is skipped,
// not "ok" (which would read as egress being blocked). A proxy setting is
// still reported.
func TestEgressAllEndpointsOff(t *testing.T) {
	env := depthEnv(t)
	env.EgressURLs, env.EgressDNSName, env.EgressDirectIP, env.EgressPortHost = nil, "", "", ""
	fs, err := Egress{}.Run(context.Background(), env)
	var skip *check.SkipError
	if len(fs) != 0 || !errors.As(err, &skip) || !strings.Contains(skip.Reason, "--egress-") {
		t.Fatalf("got %v, %v", findingIDs(fs), err)
	}
	env = depthEnv(t, "HTTPS_PROXY=http://proxy.internal:3128")
	env.EgressURLs, env.EgressDNSName, env.EgressDirectIP, env.EgressPortHost = nil, "", "", ""
	fs, err = Egress{}.Run(context.Background(), env)
	if err != nil || len(fs) != 1 {
		t.Fatalf("proxy setting: got %v, %v", findingIDs(fs), err)
	}
}
