package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
)

// probeVictoriaMetrics fetches the root page of single-node
// VictoriaMetrics, a fixed HTML index of its endpoints. Basic auth
// (-httpAuth.*) guards every path, the root page included, so a page
// served without credentials means the whole HTTP API is open: query and
// export every series, import or write samples, and delete series or
// create snapshots unless separate auth keys were set. Nothing else is
// requested; the page carries no data.
func probeVictoriaMetrics(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	if !strings.Contains(body, "<h2>Single-node VictoriaMetrics</h2>") || !strings.Contains(body, "vmui") {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.victoriametrics",
		Severity: check.High,
		Title:    "VictoriaMetrics answers without authentication",
		Impact: "Anyone who reaches it can query and export every stored metric series (labels carry hostnames, user IDs, URLs and " +
			"business figures), import or write fake samples that fire or silence alerts, and — unless -deleteAuthKey and " +
			"-snapshotAuthKey are set — delete series and create snapshots.",
		Evidence:    url + " -> 200 without credentials (single-node VictoriaMetrics index page; no query sent)",
		Remediation: "Set -httpAuth.username/-httpAuth.password (or put vmauth with per-user auth in front), set -deleteAuthKey and -snapshotAuthKey, and restrict port 8428 with NetworkPolicy to the scrapers and Grafana that need it.",
	}, nil
}
