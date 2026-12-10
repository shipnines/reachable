package checks

import (
	"context"
	"encoding/json"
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

// probeVMSelect asks a VictoriaMetrics cluster vmselect for the label names
// of tenant 0 (counted, not recorded) under /select/0/prometheus, a path
// only vmselect serves; no series are queried. vmselect has no
// authentication of its own (tenants are path segments, not credentials):
// anyone who reaches it reads every tenant's metrics and, unless
// -deleteAuthKey is set, deletes series.
func probeVMSelect(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/select/0/prometheus/api/v1/labels", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	status := ""
	elems, complete, ok := jsonNestedList(body, []string{"data"}, func(key string, raw json.RawMessage) {
		if key == "status" {
			_ = json.Unmarshal(raw, &status)
		}
	})
	if !ok || status != "success" || !allJSONStrings(elems) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.victoriametrics",
		Severity: check.High,
		Title:    "VictoriaMetrics vmselect answers queries without authentication",
		Impact: "Anyone who reaches it can query and export every tenant's metric series (tenants are URL path segments, not " +
			"credentials; labels carry hostnames, user IDs, URLs and business figures) and, unless -deleteAuthKey is set, delete series.",
		Evidence: url + " -> 200 without credentials " + countNote(len(elems), complete, "label name(s)") +
			" for tenant 0 (names not recorded, no series queried)",
		Remediation: "Put vmauth with per-user auth in front of vmselect, set -deleteAuthKey, never expose port 8481 directly, and restrict it with NetworkPolicy to vmauth and Grafana.",
	}, nil
}
