package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
)

// ExpectDeny verifies network segmentation: every --expect-deny target
// is supposed to be unreachable from here, so each successful TCP
// connection is a finding. Only a TCP handshake is made; nothing is sent.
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
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("--expect-deny %q: invalid port", s)
	}
	return net.JoinHostPort(host, port), nil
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
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("--targets %q: invalid port", s)
	}
	return net.JoinHostPort(host, port), nil
}

type denyResult int

const (
	denyBlocked denyResult = iota // timeout, refused, unreachable: not connected
	denyConnected
	denyUnresolved
)

func (ExpectDeny) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	if len(env.ExpectDeny) == 0 {
		return nil, check.Skip("no --expect-deny targets given")
	}
	if env.NoNetwork {
		return nil, check.Skip("network checks disabled")
	}
	targets := make([]string, 0, len(env.ExpectDeny))
	for _, t := range env.ExpectDeny {
		addr, err := ParseExpectDeny(t)
		if err != nil {
			return nil, err
		}
		targets = append(targets, addr)
	}

	results := make([]denyResult, len(targets))
	check.ForEach(ctx, len(targets), env.Concurrency, func(i int) {
		dctx, cancel := context.WithTimeout(ctx, env.Timeout)
		defer cancel()
		c, err := env.Dial(dctx, "tcp", targets[i])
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

	var out []check.Finding
	var unresolved []string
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
				Remediation: "Add or fix the NetworkPolicy (or security group / firewall rule) that should block this path, and confirm the CNI enforces NetworkPolicy.",
			})
		case denyUnresolved:
			unresolved = append(unresolved, targets[i])
		}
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
