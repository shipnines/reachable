package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeMimir asks Grafana Mimir (or Cortex) for the label names of its
// metrics through the Prometheus-compatible API under /prometheus (names
// counted, not recorded); no series or samples are queried. With
// multitenancy off (-auth.multitenancy-enabled=false) Mimir serves every
// request as the "anonymous" tenant: anyone who reaches it reads every
// metric, and the same port accepts remote-write pushes and ruler/
// Alertmanager configuration. A label list alone could be a Prometheus
// started with --web.route-prefix=/prometheus, so a 200 counts only when
// the build-info endpoint (tenant-free) names Grafana Mimir. With
// multitenancy on, Mimir and Cortex want only a tenant header, which is
// not authentication; that case is reported at medium from the "no org id"
// refusal alone, without sending a header.
func probeMimir(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	const labelsPath = "/prometheus/api/v1/labels"
	url, code, body, err := anonGET(ctx, env, addr, labelsPath, "http", "https")
	if err != nil {
		return nil, err
	}
	switch {
	case code == http.StatusOK:
		status := ""
		elems, complete, ok := jsonNestedList(body, []string{"data"}, func(key string, raw json.RawMessage) {
			if key == "status" {
				_ = json.Unmarshal(raw, &status)
			}
		})
		if !ok || status != "success" || !allJSONStrings(elems) {
			return nil, nil
		}
		base := strings.TrimSuffix(url, labelsPath)
		bcode, bbody, err := httpProbe(ctx, env, base+"/prometheus/api/v1/status/buildinfo")
		if err != nil || bcode != http.StatusOK {
			return nil, nil
		}
		var info struct {
			Status string `json:"status"`
			Data   struct {
				Application string `json:"application"`
			} `json:"data"`
		}
		if json.Unmarshal([]byte(bbody), &info) != nil || info.Status != "success" || !mimirApplication(info.Data.Application) {
			return nil, nil
		}
		app := "Grafana Mimir"
		if strings.Contains(strings.ToLower(info.Data.Application), "enterprise metrics") {
			app = "Grafana Enterprise Metrics"
		}
		return &check.Finding{
			ID:       "network.unauth_services.mimir",
			Severity: check.High,
			Title:    "Grafana Mimir answers queries without authentication",
			Impact: "Mimir runs with multitenancy off, so every request is the anonymous tenant: anyone who reaches it can query every " +
				"metric series (labels carry hostnames, user IDs, URLs and business figures), push fake samples that fire or silence " +
				"alerts, and rewrite recording/alerting rules and Alertmanager configuration.",
			Evidence: url + " -> 200 without credentials or tenant header " + countNote(len(elems), complete, "label name(s)") +
				"; build info names " + app + " (label names not recorded, no series queried)",
			Remediation: "Enable multitenancy (-auth.multitenancy-enabled=true) behind an authenticating gateway that sets X-Scope-OrgID, " +
				"never expose Mimir's HTTP port directly, and restrict it with NetworkPolicy to the gateway.",
		}, nil
	case code == http.StatusUnauthorized && strings.Contains(strings.ToLower(body), "no org id"):
		return &check.Finding{
			ID:       "network.unauth_services.mimir",
			Severity: check.Medium,
			Title:    "Grafana Mimir / Cortex is reachable directly in multi-tenant mode",
			Impact: "Mimir and Cortex ask only for a tenant header (X-Scope-OrgID), which is not authentication: anyone who reaches " +
				"them directly, bypassing the authenticating gateway, can name a tenant, read its metrics, push samples and change its rules.",
			Evidence:    url + " -> 401 \"no org id\" (multi-tenant; no tenant header sent)",
			Remediation: "Allow only the authenticating gateway to reach Mimir/Cortex HTTP and gRPC ports with NetworkPolicy; clients must not talk to the components directly.",
		}, nil
	}
	return nil, nil
}

// allJSONStrings reports whether every element is a JSON string.
func allJSONStrings(elems []json.RawMessage) bool {
	for _, e := range elems {
		var s string
		if json.Unmarshal(e, &s) != nil {
			return false
		}
	}
	return true
}

// mimirApplication reports whether a build-info "application" names Grafana
// Mimir or Grafana Enterprise Metrics (built on Mimir). Prometheus, Thanos
// and VictoriaMetrics build info carry no such field.
func mimirApplication(app string) bool {
	a := strings.ToLower(app)
	return strings.Contains(a, "mimir") || strings.Contains(a, "grafana enterprise metrics")
}
