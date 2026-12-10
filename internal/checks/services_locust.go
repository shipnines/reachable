package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/rsk0-app/reachable/internal/check"
)

// probeLocust reads the Locust web UI's statistics (8089). Its routes share
// one decorator that requires a login only when Locust runs with
// --web-login (then this request is redirected to /login), so a 200 means
// anyone can start a swarm (POST /swarm, never sent here) with any user
// count against any host the form names: request forgery and load from the
// workers' network position, past this pod's NetworkPolicy, and stopping
// or resetting a running test. Only the runner state is recorded; request
// names and errors (target URLs and paths) are not.
func probeLocust(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/stats/requests", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var r struct {
		Stats     []json.RawMessage `json:"stats"`
		Errors    []json.RawMessage `json:"errors"`
		State     string            `json:"state"`
		UserCount *float64          `json:"user_count"`
		TotalRPS  *float64          `json:"total_rps"`
		FailRatio *float64          `json:"fail_ratio"`
	}
	if json.Unmarshal([]byte(body), &r) != nil || r.Stats == nil || r.Errors == nil || r.UserCount == nil ||
		r.TotalRPS == nil || r.FailRatio == nil || !isLocustState(r.State) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.locust",
		Severity: check.Medium,
		Title:    "Locust web UI answers without login",
		Impact: "Anyone who reaches it starts load tests with any number of users against any host it names — request forgery and " +
			"denial of service from the Locust workers' network position, past the NetworkPolicy that restricts this pod — " +
			"and stops or resets running tests.",
		Evidence:    url + " -> 200 (runner state " + r.State + "; request names and errors not recorded)",
		Remediation: "Run Locust with --web-login (or behind an authenticating proxy), fix the target with --host and restrict the workers' egress to it, remove the web UI when it is not used (--headless), and restrict port 8089 with NetworkPolicy.",
	}, nil
}

// isLocustState accepts the runner states locust/runners.py defines.
func isLocustState(s string) bool {
	switch s {
	case "ready", "spawning", "running", "cleanup", "stopping", "stopped", "missing":
		return true
	}
	return false
}
