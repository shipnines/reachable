package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeGraphite asks graphite-web for the top level of its metric tree
// (/metrics/find?query=*; nodes counted, names not recorded). No data is
// rendered. graphite-web has no authentication on its read API by
// default: anyone who reaches it reads every metric and its history.
func probeGraphite(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	const path = "/metrics/find?query=*"
	url, code, body, err := anonGET(ctx, env, addr, path, "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// [{"leaf":0,"context":{},"text":"carbon","expandable":1,"id":"carbon","allowChildren":1}]
	elems, complete, ok := jsonList(body, "")
	if !ok || len(elems) == 0 || !jsonElemsHave(elems, map[string]string{"text": "", "id": "", "leaf": "", "expandable": "", "allowChildren": ""}) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.graphite",
		Severity: check.Medium,
		Title:    "Graphite-web answers metric queries without authentication",
		Impact: "Anyone who reaches it can browse and render every stored metric and its history, which maps hosts, services and " +
			"business figures; where Carbon's plaintext port (2003) is reachable too, they can also write fake data points.",
		Evidence:    strings.TrimSuffix(url, "?query=*") + " -> 200 without credentials " + countNote(len(elems), complete, "top-level node(s)") + " (names not recorded, nothing rendered)",
		Remediation: "Put graphite-web behind an authenticating proxy, never expose it or Carbon directly, and restrict both with NetworkPolicy to Grafana and the metric senders.",
	}, nil
}
