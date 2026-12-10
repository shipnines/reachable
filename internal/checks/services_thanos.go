package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeThanosQuery asks Thanos Query for its connected store endpoints
// (/api/v1/stores, a Thanos-only endpoint; endpoints counted, names and
// label sets not recorded). No series are queried. Thanos has no
// authentication of its own: anyone who reaches the querier reads every
// metric of every Prometheus sidecar, receiver and object-storage gateway
// behind it, usually the whole fleet's history.
func probeThanosQuery(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/stores", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"status":"success","data":{"sidecar":[{"name":"10.0.0.1:10901","lastCheck":"…","labelSets":[…],…}],"store":[…]}}
	var resp struct {
		Status string                       `json:"status"`
		Data   map[string][]json.RawMessage `json:"data"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil || resp.Status != "success" || len(resp.Data) == 0 {
		return nil, nil
	}
	n := 0
	for _, elems := range resp.Data {
		if !jsonElemsHave(elems, map[string]string{"name": "", "lastCheck": ""}) {
			return nil, nil
		}
		n += len(elems)
	}
	if n == 0 {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.thanos_query",
		Severity: check.Medium,
		Title:    "Thanos Query answers without authentication",
		Impact: "Anyone who reaches it can query every metric of every Prometheus, receiver and object-storage gateway behind it " +
			"(often the whole fleet's history), mapping every host, service and tenant; labels carry hostnames, user IDs and URLs.",
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (%d store endpoint(s); names and labels not recorded, no series queried)", url, n),
		Remediation: "Put Thanos Query behind an authenticating proxy (oauth2-proxy or kube-rbac-proxy), never expose port 10902 directly, and restrict it with NetworkPolicy to Grafana and the proxy.",
	}, nil
}
