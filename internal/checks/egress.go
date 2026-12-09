package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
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
		code, _, err := get(ctx, env.HTTP, http.MethodGet, u, nil)
		if err == nil && code > 0 && code < 500 {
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
