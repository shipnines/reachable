package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeAlloy asks Grafana Alloy's HTTP server whether it is ready
// (/-/ready answers "Alloy is ready."). That server has no authentication
// of its own, and the same port serves the UI with every component's
// arguments and health, the support bundle, pprof profiles and the
// configuration reload. Only the readiness text is read.
func probeAlloy(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/-/ready", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	if strings.TrimSpace(body) != "Alloy is ready." {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.alloy",
		Severity: check.Medium,
		Title:    "Grafana Alloy's HTTP server is reachable without authentication",
		Impact: "Anyone who reaches it can read the pipeline UI (every component, its arguments and the endpoints it scrapes " +
			"and writes to), download a support bundle and pprof profiles, stream live data where live debugging is on, and " +
			"trigger configuration reloads.",
		Evidence:    url + " -> 200 \"Alloy is ready.\" without credentials (UI, support bundle and profiles not requested)",
		Remediation: "Keep Alloy's --server.http.listen-addr on 127.0.0.1 unless something must scrape it, or restrict port 12345 with NetworkPolicy to the monitoring that does.",
	}, nil
}
