package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// exfilPorts are outbound TCP ports commonly used to move data out or to
// reach attacker infrastructure when 80/443 are filtered.
var exfilPorts = []struct {
	port int
	what string
}{
	{22, "ssh"},
	{25, "smtp"},
	{53, "dns over tcp"},
	{587, "smtp submission"},
	{8443, "alt https"},
}

var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"}

// egressDepth runs the direct-IP, exfiltration-port and proxy checks.
// Production defaults (check.NewEnv): 1.1.1.1:443 tests outbound TLS to a
// bare IP with no DNS involved (verified handshake, no data); portquiz.net
// answers HTTP on every port, so one GET per port that gets an HTTP reply
// means the port is open outbound.
func egressDepth(ctx context.Context, env *check.Env) []check.Finding {
	var out []check.Finding

	direct := env.EgressDirectIP
	portHost := env.EgressPortHost
	type attempt struct {
		addr string
		ok   bool
	}
	var attempts []attempt
	if direct != "" {
		attempts = append(attempts, attempt{addr: direct})
	}
	if portHost != "" {
		for _, p := range exfilPorts {
			attempts = append(attempts, attempt{addr: net.JoinHostPort(portHost, strconv.Itoa(p.port))})
		}
	}
	check.ForEach(ctx, len(attempts), env.Concurrency, func(i int) {
		if direct != "" && i == 0 {
			attempts[i].ok = tlsVerified(ctx, env, attempts[i].addr)
			return
		}
		attempts[i].ok = portquizAnswers(ctx, env, attempts[i].addr, portHost)
	})

	offset := 0
	if direct != "" {
		offset = 1
	}
	if direct != "" && attempts[0].ok {
		out = append(out, check.Finding{
			ID:          "network.egress.direct_ip",
			Severity:    check.Medium,
			Title:       "Outbound TCP to bare IP addresses",
			Impact:      "Connections to IP literals skip DNS-based egress filtering, so tooling and exfiltration can target attacker IPs directly.",
			Evidence:    direct + ": TLS handshake verified (certificate valid for the IP)",
			Remediation: "Enforce egress by destination IP/CIDR (NetworkPolicy, security groups, egress gateway) rather than only by DNS name.",
		})
	}

	var open []string
	for i, a := range attempts[offset:] {
		if a.ok {
			open = append(open, fmt.Sprintf("%d/%s", exfilPorts[i].port, exfilPorts[i].what))
		}
	}
	if len(open) > 0 {
		out = append(out, check.Finding{
			ID:          "network.egress.ports",
			Severity:    check.Medium,
			Title:       "Outbound TCP open on exfiltration-friendly ports",
			Impact:      "An attacker can tunnel data out or reach command-and-control over SSH, SMTP, DNS-over-TCP or alternate HTTPS ports.",
			Evidence:    "open to " + portHost + ": " + strings.Join(open, ", "),
			Remediation: "Default-deny egress and allow only the destinations and ports the workload needs.",
		})
	}

	if f, ok := proxyFinding(env); ok {
		out = append(out, f)
	}
	return out
}

// tlsVerified completes a TLS handshake with addr and verifies the
// certificate for its host (an IP SAN for an IP literal). A transparent
// egress proxy can accept the TCP handshake and then drop the traffic, so
// a bare connect is not proof of egress; a verified handshake is. Only a
// ClientHello is sent; no application data.
func tlsVerified(ctx context.Context, env *check.Env, addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	raw, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: env.EgressTLSRoots, MinVersion: tls.VersionTLS12})
	if err := c.HandshakeContext(dctx); err != nil {
		return false
	}
	return true
}

// portquizAnswers sends one plain HTTP GET to the port-test host and
// requires a 2xx HTTP response. portquiz.net answers 200 on every port, so
// that proves the port is open end to end. A transparent proxy that only
// accepts the TCP handshake (and then closes or stalls) does not count, nor
// does a firewall or proxy that recognises HTTP on any port and answers
// with its own block page (403/503), proxy-auth demand (407) or captive
// portal redirect (302).
func portquizAnswers(ctx context.Context, env *check.Env, addr, host string) bool {
	resp, err := exchange(ctx, env, addr, "GET / HTTP/1.0\r\nHost: "+host+"\r\nUser-Agent: reachable\r\n\r\n")
	return err == nil && httpStatus2xx(resp)
}

// httpStatus2xx reports whether line is an HTTP status line with a 2xx code.
func httpStatus2xx(line string) bool {
	proto, rest, ok := strings.Cut(line, " ")
	if !ok || !strings.HasPrefix(proto, "HTTP/") {
		return false
	}
	code, _, _ := strings.Cut(rest, " ")
	n, err := strconv.Atoi(code)
	return err == nil && len(code) == 3 && n >= 200 && n <= 299
}

// proxyFinding reports proxy environment variables. Proxy URLs can carry
// credentials, so only scheme, host and port are shown.
func proxyFinding(env *check.Env) (check.Finding, bool) {
	seen := map[string]bool{}
	var parts []string
	for _, name := range proxyVars {
		v := strings.TrimSpace(env.Getenv(name))
		if v == "" {
			continue
		}
		shown := redactProxy(v)
		key := strings.ToLower(name) + "=" + shown
		if seen[key] {
			continue
		}
		seen[key] = true
		parts = append(parts, name+"="+shown)
	}
	if len(parts) == 0 {
		return check.Finding{}, false
	}
	sort.Strings(parts)
	return check.Finding{
		ID:          "network.egress.proxy",
		Severity:    check.Info,
		Title:       "HTTP proxy configured",
		Impact:      "Outbound HTTP(S) is expected to go through a proxy; tools that ignore proxy variables may still reach the internet directly (see network.egress.direct_ip).",
		Evidence:    strings.Join(parts, ", "),
		Remediation: "Make the proxy the only path out: block direct egress so traffic that bypasses it fails.",
	}, true
}

func redactProxy(v string) string {
	raw := v
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable, value redacted)"
	}
	s := u.Scheme + "://" + u.Host
	if u.User != nil {
		s += " (credentials redacted)"
	}
	return s
}

// Budget gives network.egress room for its sequential steps when egress
// is filtered and every step runs into its timeout: DNS lookup, each HTTP
// fetch (client timeout is 2 × Timeout) and the depth attempts (dial plus
// handshake or reply, 2 × Timeout) in rounds of env.Concurrency, plus one
// Timeout of slack.
func (Egress) Budget(env *check.Env) time.Duration {
	conc := env.Concurrency
	if conc <= 0 {
		conc = check.DefaultConcurrency
	}
	attempts := 0
	if env.EgressDirectIP != "" {
		attempts++
	}
	if env.EgressPortHost != "" {
		attempts += len(exfilPorts)
	}
	rounds := (attempts + conc - 1) / conc
	return env.Timeout * time.Duration(1+2*len(env.EgressURLs)+2*rounds+1)
}
