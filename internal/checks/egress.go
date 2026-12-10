package checks

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Egress tests whether this workload can reach the internet. Unrestricted
// egress lets an attacker download tooling and exfiltrate data.
type Egress struct{}

func (Egress) ID() string       { return "network.egress" }
func (Egress) Title() string    { return "Outbound internet access" }
func (Egress) Category() string { return "network" }

func (Egress) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	if env.NoNetwork {
		return nil, check.Skip("network checks disabled")
	}
	if len(env.EgressURLs) == 0 && env.EgressDNSName == "" && env.EgressDirectIP == "" && env.EgressPortHost == "" {
		// Nothing to test against: "ok" would read as egress being blocked.
		if f, ok := proxyFinding(env); ok {
			return []check.Finding{f}, nil
		}
		return nil, check.Skip("every egress endpoint is turned off (--egress-url, --egress-dns, --egress-ip, --egress-port-host)")
	}
	var out []check.Finding

	if env.EgressDNSName != "" && env.Resolver != nil {
		dctx, cancel := context.WithTimeout(ctx, env.Timeout)
		addrs, err := env.Resolver.LookupHost(dctx, env.EgressDNSName)
		cancel()
		if err == nil && len(addrs) > 0 {
			out = append(out, check.Finding{
				ID:          "network.egress.dns",
				Severity:    check.Low,
				Title:       "External DNS names resolve",
				Impact:      "Data can be exfiltrated through DNS queries even if HTTP egress is blocked.",
				Evidence:    env.EgressDNSName + " -> " + strings.Join(addrs, ", "),
				Remediation: "Restrict DNS to cluster-internal zones for workloads that do not need external names, or monitor DNS for exfiltration.",
			})
		}
	}

	var reached []string
	for _, u := range env.EgressURLs {
		if egressReached(ctx, env, u) {
			reached = append(reached, u)
		}
	}
	if len(reached) > 0 {
		out = append(out, check.Finding{
			ID:          "network.egress.http",
			Severity:    check.Medium,
			Title:       "Unrestricted outbound HTTP(S)",
			Impact:      "An attacker can pull tools and second-stage payloads and send stolen data out over HTTPS.",
			Evidence:    "reached: " + strings.Join(reached, ", "),
			Remediation: "Default-deny egress (NetworkPolicy / security groups) and allow only the destinations the workload needs.",
		})
	}
	out = append(out, egressDepth(ctx, env)...)
	return out, nil
}

// egressReached fetches u and reports whether the destination itself
// answered. Egress proxies (forward or transparent) deny with 403, 407 or
// 451, or redirect to a block page, so only a 2xx, or a redirect that stays
// on the requested host (e.g. http -> https), counts as reaching it.
func egressReached(ctx context.Context, env *check.Env, u string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	resp, err := env.HTTP.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return true
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			return false
		}
		loc = req.URL.ResolveReference(loc)
		return strings.EqualFold(loc.Hostname(), req.URL.Hostname())
	}
	return false
}
