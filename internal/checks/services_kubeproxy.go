package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeKubeAPIHTTP finds the Kubernetes API served on plain HTTP without
// credentials: `kubectl proxy --address=0.0.0.0` (8001), which forwards
// every request with the credentials it was started with, and the legacy
// API server insecure port (8080, removed in 1.20), which skips
// authentication and authorization altogether. The real API server only
// speaks TLS and wants credentials for discovery, so a plain-HTTP /api
// answer is one of these.
//
// One GET /api (core group discovery) is sent; no resource is listed.
// kubectl proxy's default Host filter answers that request with 403
// "<h3>Unauthorized</h3>"; the filter checks only the Host header the
// client chooses, so that is reported too, without trying to pass it.
func probeKubeAPIHTTP(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api", "http")
	if err != nil {
		return nil, err
	}
	switch {
	case code == http.StatusOK:
		// {"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[…]}
		var d struct {
			Kind     string   `json:"kind"`
			Versions []string `json:"versions"`
		}
		if json.Unmarshal([]byte(body), &d) != nil || d.Kind != "APIVersions" || !slices.Contains(d.Versions, "v1") {
			return nil, nil
		}
		return &check.Finding{
			ID:       "network.unauth_services.kube_api_http",
			Severity: check.Critical,
			Title:    "Kubernetes API answers on plain HTTP without credentials (kubectl proxy or insecure port)",
			Impact: "Every request sent here runs as the identity behind it: kubectl proxy forwards with the credentials it was " +
				"started with (often a cluster administrator's kubeconfig or a privileged ServiceAccount), and the legacy insecure " +
				"port skips authentication and authorization entirely. Secrets, pod creation and exec follow from that identity.",
			Evidence:    url + " -> 200 APIVersions without credentials (discovery only; no resource listed)",
			Remediation: "Stop the exposed kubectl proxy (or run it on 127.0.0.1 only, its default), remove --insecure-port/--insecure-bind-address from the API server (upgrade past 1.20), and restrict the port with NetworkPolicy.",
		}, nil
	case code == http.StatusForbidden && strings.TrimSpace(body) == "<h3>Unauthorized</h3>":
		return &check.Finding{
			ID:       "network.unauth_services.kube_api_http",
			Severity: check.Medium,
			Title:    "kubectl proxy listens on the network behind its Host filter only",
			Impact: "kubectl proxy forwards requests with the credentials it was started with. Its --accept-hosts filter matches the " +
				"Host header, which the client chooses: a request naming localhost passes it and acts with that identity.",
			Evidence:    url + " -> 403 kubectl proxy Host filter (filter not bypassed; no resource listed)",
			Remediation: "Stop the exposed kubectl proxy or bind it to 127.0.0.1 (--address), and restrict the port with NetworkPolicy; do not rely on --accept-hosts.",
		}, nil
	}
	return nil, nil
}
