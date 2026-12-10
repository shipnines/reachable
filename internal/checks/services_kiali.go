package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeKiali asks Kiali (the Istio console) which login strategy it uses
// (/kiali/api/auth/info, public by design). With the "anonymous" strategy
// there is no login: every visitor acts with Kiali's own ServiceAccount,
// which reads workloads, pod logs and Envoy configuration across the mesh
// and, unless view-only mode is on, edits Istio configuration
// (AuthorizationPolicies, PeerAuthentication, VirtualServices). Other
// strategies (token, openid, openshift, header) are not reported.
func probeKiali(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/kiali/api/auth/info", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var info struct {
		Strategy string `json:"strategy"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.Strategy != "anonymous" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.kiali",
		Severity: check.High,
		Title:    "Kiali runs with the anonymous auth strategy",
		Impact: "Anyone who reaches Kiali acts with its ServiceAccount: the service graph, workloads, pod logs and Envoy " +
			"configuration of the whole mesh, and — unless view-only mode is on — editing Istio configuration, e.g. removing " +
			"AuthorizationPolicies or relaxing PeerAuthentication to open paths between services.",
		Evidence:    url + " -> 200, strategy \"anonymous\" (no login; nothing else requested)",
		Remediation: "Set auth.strategy to token or openid in the Kiali CR, enable deployment.view_only_mode where edits are not needed, and restrict port 20001 with NetworkPolicy.",
	}, nil
}
