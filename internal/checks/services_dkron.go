package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeDkron reads a Dkron agent's index (8080). The open-source edition
// has no authentication (ACLs are a Pro feature, enforced by middleware on
// the /v1/ group; the bare /v1 route bypasses it, so /v1/ is asked), and
// a job created through the API with the shell executor runs its command
// on every agent its tags select, as the agent's user. Only the version is
// recorded (node name and tags are not); no job is listed or created.
func probeDkron(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v1/", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"agent":{"name":"dkron-0","version":"4.0.3"},"serf":{"members":"3","health_score":"0",…},"tags":{…}}
	var r struct {
		Agent map[string]string `json:"agent"`
		Serf  map[string]string `json:"serf"`
	}
	if json.Unmarshal([]byte(body), &r) != nil || r.Agent["version"] == "" || r.Agent["name"] == "" ||
		r.Serf["members"] == "" || r.Serf["health_score"] == "" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.dkron",
		Severity: check.Critical,
		Title:    "Dkron API answers without authentication",
		Impact: "Anyone who reaches it creates a job with the shell executor and runs commands on every Dkron agent (often with " +
			"cloud and database credentials for the jobs they run), and reads, changes or deletes existing jobs.",
		Evidence:    url + " -> 200 (Dkron " + truncate(r.Agent["version"], 20) + "; node name and tags not recorded, no job listed)",
		Remediation: "Do not expose the Dkron API inside the cluster: put it behind an authenticating proxy or use ACLs (Dkron Pro), disable the shell executor where it is not needed, run agents as an unprivileged user, and restrict port 8080 with NetworkPolicy to operators.",
	}, nil
}
