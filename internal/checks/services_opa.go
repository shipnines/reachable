package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeOPA asks an Open Policy Agent server for its active configuration
// (/v1/config, credentials excluded by OPA). OPA's REST API has no
// authentication unless it runs with --authentication=token and an authz
// policy; then this request gets 401. Without it, anyone who reaches the
// API can read every data document (often synced Kubernetes objects and
// pushed secrets or user data), and replace or delete the policies and data
// that the services asking this OPA base their authorization decisions on.
// Only the version is recorded; services, bundles and labels are not.
func probeOPA(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v1/config", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var cfg struct {
		Result *struct {
			Labels *struct {
				ID      string `json:"id"`
				Version string `json:"version"`
			} `json:"labels"`
			DefaultDecision      *string `json:"default_decision"`
			DefaultAuthzDecision *string `json:"default_authorization_decision"`
		} `json:"result"`
	}
	if json.Unmarshal([]byte(body), &cfg) != nil || cfg.Result == nil || cfg.Result.Labels == nil ||
		cfg.Result.Labels.ID == "" || cfg.Result.Labels.Version == "" ||
		(cfg.Result.DefaultDecision == nil && cfg.Result.DefaultAuthzDecision == nil) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.opa",
		Severity: check.High,
		Title:    "Open Policy Agent's REST API answers without authentication",
		Impact: "Anyone who reaches it can read every data document OPA holds (synced Kubernetes objects, pushed user and " +
			"secret data) and replace or delete the policies and data that other services ask it for authorization " +
			"decisions — turning their deny into allow.",
		Evidence:    url + " -> 200 without credentials (OPA " + truncate(cfg.Result.Labels.Version, 20) + "; configuration not recorded, no data or policy read)",
		Remediation: "Run OPA with --authentication=token and --authorization=basic (a system.authz policy), bind it to 127.0.0.1 when it is a sidecar, and restrict port 8181 with NetworkPolicy to the services that query it.",
	}, nil
}
