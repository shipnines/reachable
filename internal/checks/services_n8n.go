package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeN8n reads the public front-end settings of an n8n instance (the page
// the login screen itself loads; no secrets by design) and reports an
// instance whose owner account has not been created yet. Until then the
// setup screen is open to the first visitor, who becomes the owner and can
// run Code and Execute Command nodes (code execution in the n8n container)
// and read every stored credential through workflows. An instance with an
// owner asks for a login and is not reported.
func probeN8n(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/rest/settings", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var s struct {
		Data struct {
			VersionCli     string `json:"versionCli"`
			UserManagement *struct {
				ShowSetupOnFirstLoad *bool `json:"showSetupOnFirstLoad"`
			} `json:"userManagement"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &s) != nil || !plainVersion(s.Data.VersionCli) || s.Data.UserManagement == nil ||
		s.Data.UserManagement.ShowSetupOnFirstLoad == nil || !*s.Data.UserManagement.ShowSetupOnFirstLoad {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.n8n_uninitialized",
		Severity: check.Critical,
		Title:    "n8n has no owner account yet: the first visitor becomes owner",
		Impact: "Anyone who reaches it can create the owner account and then run Code and Execute Command nodes (commands in the n8n " +
			"container, with its network access and environment) and use every credential stored in it from their own workflows.",
		Evidence:    url + " -> 200, userManagement.showSetupOnFirstLoad true (n8n " + s.Data.VersionCli + "; owner not created; nothing sent)",
		Remediation: "Create the owner account now (or remove the instance), keep NODES_EXCLUDE with n8n-nodes-base.executeCommand on shared instances, and restrict port 5678 with NetworkPolicy.",
	}, nil
}

// plainVersion accepts a short dotted version such as 1.72.1 (with an
// optional -suffix), which keeps hostile text out of the evidence.
func plainVersion(v string) bool {
	if v == "" || len(v) > 32 || v[0] < '0' || v[0] > '9' {
		return false
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '.', r == '-', r == '+':
		default:
			return false
		}
	}
	return true
}
