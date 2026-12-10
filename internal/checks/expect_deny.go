package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// ExpectDeny verifies network segmentation: every --expect-deny target
// is supposed to be unreachable from here, so each successful TCP
// connection is a finding. Only a TCP handshake is made; nothing is sent.
//
// A transparent proxy or service-mesh sidecar (Istio, Linkerd: iptables
// redirect to a local proxy) completes every handshake itself, so a
// connection alone proves nothing there. For each port the check also
// dials a documentation address that can never be reachable (RFC 5737 /
// RFC 3849); if that connects too, the port is intercepted and the target
// is reported as untestable instead of "segmentation not enforced".
type ExpectDeny struct{}

func (ExpectDeny) ID() string       { return "network.expect_deny" }
func (ExpectDeny) Title() string    { return "Expected network denials" }
func (ExpectDeny) Category() string { return "network" }

// ParseExpectDeny validates one --expect-deny value (host:port).
func ParseExpectDeny(s string) (string, error) {
	s = strings.TrimSpace(s)
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return "", fmt.Errorf("--expect-deny %q: want host:port", s)
	}
	n, ok := parsePortNumber(port)
	if !ok {
		return "", fmt.Errorf("--expect-deny %q: invalid port", s)
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}

// parsePortNumber accepts a decimal port 1-65535 written with digits only
// (no sign), so "db:+5432" and "db:05432" normalise to "db:5432" and the
// same destination given twice is tested and reported once.
func parsePortNumber(s string) (int, bool) {
	if s == "" || strings.TrimLeft(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// ParseTarget validates one --targets entry (host:port) and returns it
// normalised. Invalid entries would otherwise be dialled, fail, and look
// like a clean result.
func ParseTarget(s string) (string, error) {
	s = strings.TrimSpace(s)
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return "", fmt.Errorf("--targets %q: want host:port", s)
	}
	n, ok := parsePortNumber(port)
	if !ok {
		return "", fmt.Errorf("--targets %q: invalid port", s)
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}

type denyResult int

const (
	denyBlocked denyResult = iota // timeout, refused, unreachable: not connected
	denyConnected
	denyUnresolved
	denyIntercepted // connected, but so did the canary on that port
)

// Interception canaries: documentation addresses, never routed. Two IPv4
// ranges are used because some proxies exempt one of them (seen in a cloud
// sandbox: 192.0.2.0/24 passed through, 203.0.113.0/24 intercepted).
var (
	interceptCanariesV4 = []string{"192.0.2.1", "203.0.113.1"}
	interceptCanariesV6 = []string{"2001:db8::1"}
)

// canariesFor returns the canary host:port addresses for target addr, or
// nil when none apply (loopback targets are never redirected by a mesh).
func canariesFor(addr string) []string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() || host == "localhost" {
		return nil
	}
	hosts := interceptCanariesV4
	if ip != nil && ip.To4() == nil {
		hosts = interceptCanariesV6
	}
	out := make([]string, len(hosts))
	for i, h := range hosts {
		out[i] = net.JoinHostPort(h, port)
	}
	return out
}

// Budget covers the target and canary dials in rounds of env.Concurrency.
func (ExpectDeny) Budget(env *check.Env) time.Duration {
	conc := env.Concurrency
	if conc < 1 {
		conc = 1
	}
	jobs := (1 + len(interceptCanariesV4)) * len(env.ExpectDeny)
	return time.Duration((jobs+conc-1)/conc+1) * env.Timeout
}

func (ExpectDeny) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	if len(env.ExpectDeny) == 0 {
		return nil, check.Skip("no --expect-deny targets given")
	}
	if env.NoNetwork {
		return nil, check.Skip("network checks disabled")
	}
	targets := make([]string, 0, len(env.ExpectDeny))
	seenTarget := map[string]bool{}
	for _, t := range env.ExpectDeny {
		addr, err := ParseExpectDeny(t)
		if err != nil {
			return nil, err
		}
		// A destination listed twice would be dialled twice and reported
		// as two findings with the same ID and subject.
		if !seenTarget[addr] {
			seenTarget[addr] = true
			targets = append(targets, addr)
		}
	}

	// One job list: the targets, then the canaries for each distinct port.
	jobs := append([]string{}, targets...)
	canaryIdx := map[string]int{}
	for _, t := range targets {
		for _, c := range canariesFor(t) {
			if _, ok := canaryIdx[c]; !ok {
				canaryIdx[c] = len(jobs)
				jobs = append(jobs, c)
			}
		}
	}
	results := make([]denyResult, len(jobs))
	check.ForEach(ctx, len(jobs), env.Concurrency, func(i int) {
		dctx, cancel := context.WithTimeout(ctx, env.Timeout)
		defer cancel()
		c, err := env.Dial(dctx, "tcp", jobs[i])
		if err == nil {
			c.Close()
			results[i] = denyConnected
			return
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			results[i] = denyUnresolved
		}
	})
	if ctx.Err() != nil {
		return nil, fmt.Errorf("budget exceeded before all --expect-deny targets were tested")
	}
	for i, t := range targets {
		if results[i] != denyConnected {
			continue
		}
		for _, c := range canariesFor(t) {
			if results[canaryIdx[c]] == denyConnected {
				results[i] = denyIntercepted
				break
			}
		}
	}
	results = results[:len(targets)]

	var out []check.Finding
	var unresolved, intercepted []string
	for i, r := range results {
		switch r {
		case denyConnected:
			out = append(out, check.Finding{
				ID:          "network.expect_deny.connected",
				Severity:    check.High,
				Title:       "Segmentation not enforced: " + targets[i],
				Impact:      "A destination that policy says must be unreachable from this workload accepts TCP connections, so a compromise here can move laterally to it.",
				Evidence:    targets[i] + ": TCP connection succeeded",
				Subject:     targets[i],
				Targets:     []string{targets[i]},
				Remediation: "Add or fix the NetworkPolicy (or security group / firewall rule) that should block this path, and confirm the CNI enforces NetworkPolicy.",
			})
		case denyUnresolved:
			unresolved = append(unresolved, targets[i])
		case denyIntercepted:
			intercepted = append(intercepted, targets[i])
		}
	}
	if len(intercepted) > 0 {
		out = append(out, check.Finding{
			ID:          "network.expect_deny.intercepted",
			Severity:    check.Info,
			Title:       "Some expected denials could not be tested (connections intercepted)",
			Impact:      "A transparent proxy or service-mesh sidecar accepts every TCP connection on these ports, even to an unroutable test address, so a successful connection does not show whether the real path is blocked.",
			Evidence:    strings.Join(intercepted, ", ") + " (an unroutable documentation address on the same port also connected)",
			Remediation: "Test from a pod without the sidecar or proxy (e.g. Istio: sidecar.istio.io/inject: \"false\"), or verify with the mesh's own authorization policy tooling.",
		})
	}
	if len(unresolved) > 0 {
		out = append(out, check.Finding{
			ID:          "network.expect_deny.unresolved",
			Severity:    check.Info,
			Title:       "Some expected denials could not be tested",
			Impact:      "These names did not resolve from here, so the check cannot say whether the path is blocked.",
			Evidence:    strings.Join(unresolved, ", "),
			Remediation: "Use names that resolve inside the cluster (service.namespace.svc) or IP addresses.",
		})
	}
	return out, nil
}

// interceptedTargets dials the canaries for the ports of addrs and returns
// the addrs whose port is intercepted (a canary connected), so that a bare
// TCP connect to them proves nothing.
func interceptedTargets(ctx context.Context, env *check.Env, addrs []string) map[string]bool {
	var jobs []string
	seen := map[string]bool{}
	for _, a := range addrs {
		for _, c := range canariesFor(a) {
			if !seen[c] {
				seen[c] = true
				jobs = append(jobs, c)
			}
		}
	}
	connected := make([]bool, len(jobs))
	check.ForEach(ctx, len(jobs), env.Concurrency, func(i int) {
		connected[i] = tcpOpen(ctx, env, jobs[i])
	})
	open := map[string]bool{}
	for i, c := range jobs {
		if connected[i] {
			open[c] = true
		}
	}
	out := map[string]bool{}
	for _, a := range addrs {
		for _, c := range canariesFor(a) {
			if open[c] {
				out[a] = true
				break
			}
		}
	}
	return out
}
