package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeTemporalUI asks a Temporal Web UI server for its settings and, when
// they show UI authentication off, lists namespaces through the API it
// proxies to the Temporal frontend. A 200 there means the frontend has no
// authorizer either: whoever reaches the UI reads every workflow's
// history, inputs and results and can terminate, cancel, signal and reset
// workflows or start new runs of registered workflow types, unless the UI
// runs with write actions disabled. Namespace names and workflows are not
// recorded; only the count is kept.
func probeTemporalUI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	_, code, body, err := anonGET(ctx, env, addr, "/api/v1/settings", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var settings struct {
		Auth *struct {
			Enabled *bool `json:"Enabled"`
		} `json:"Auth"`
		DefaultNamespace    *string `json:"DefaultNamespace"`
		Version             string  `json:"Version"`
		DisableWriteActions bool    `json:"DisableWriteActions"`
	}
	if json.Unmarshal([]byte(body), &settings) != nil || settings.Auth == nil || settings.Auth.Enabled == nil ||
		settings.DefaultNamespace == nil || *settings.Auth.Enabled {
		return nil, nil
	}
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/namespaces", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	elems, complete, ok := jsonList(body, "namespaces")
	if !ok || !jsonElemsHave(elems, map[string]string{"namespaceInfo": ""}) {
		return nil, nil
	}
	f := &check.Finding{
		ID:          "network.unauth_services.temporal_ui",
		Severity:    check.High,
		Title:       "Temporal Web UI answers without authentication",
		Remediation: "Enable UI authentication (TEMPORAL_AUTH_ENABLED with OIDC) and a frontend authorizer and claim mapper so the API checks every call, keep the frontend gRPC port 7233 off the pod network with NetworkPolicy, and restrict the UI port.",
	}
	f.Impact = "Anyone who reaches it reads every workflow's history, inputs and results (often customer data and tokens) and can terminate, " +
		"cancel, signal and reset workflows or start new runs of any registered workflow type with chosen inputs."
	version := ""
	if v := strings.TrimSpace(settings.Version); v != "" {
		version = "UI " + truncate(v, 20) + ", "
	}
	if settings.DisableWriteActions {
		f.Severity = check.Medium
		f.Impact = "Anyone who reaches it reads every workflow's history, inputs and results (often customer data and tokens). " +
			"Write actions are disabled in the UI, but its API proxy and the frontend behind it do not check who calls."
	}
	writes := "write actions on"
	if settings.DisableWriteActions {
		writes = "write actions disabled"
	}
	f.Evidence = url + " -> 200 without credentials (" + version + "UI auth off, " + writes + ", " +
		strings.TrimSuffix(strings.TrimPrefix(countNote(len(elems), complete, "namespace(s)"), "("), ")") + "; names and workflows not recorded)"
	return f, nil
}
