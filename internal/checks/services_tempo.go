package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeTempo asks Grafana Tempo for the span attribute names it has seen
// (counted, not recorded); no trace is searched or fetched. Tempo has no
// authentication of its own: with multitenancy off (the default) every
// trace is readable by anyone who reaches the query API, and span
// attributes routinely carry URLs with tokens, SQL statements, user IDs
// and headers. With multitenancy on it wants only a tenant header, which
// is not authentication; that case is reported at medium from the
// "no org id" refusal alone, without sending a header.
func probeTempo(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/search/tags", "http", "https")
	if err != nil {
		return nil, err
	}
	switch {
	case code == http.StatusOK:
		// {"tagNames":["http.method","service.name",…],"metrics":{…}}
		var resp struct {
			TagNames *[]string `json:"tagNames"`
		}
		if json.Unmarshal([]byte(body), &resp) != nil || resp.TagNames == nil {
			return nil, nil
		}
		return &check.Finding{
			ID:       "network.unauth_services.tempo",
			Severity: check.High,
			Title:    "Grafana Tempo answers trace queries without authentication",
			Impact: "Anyone who reaches it can search and read every stored trace; span attributes routinely hold URLs with tokens, " +
				"SQL statements, request headers and user IDs, and map every service and call path in the platform.",
			Evidence:    fmt.Sprintf("%s -> 200 without credentials or tenant header (%d attribute name(s); names not recorded, no traces searched)", url, len(*resp.TagNames)),
			Remediation: "Put Tempo's query path behind an authenticating gateway (and enable multitenancy so the gateway sets the tenant), never expose port 3200 directly, and restrict it with NetworkPolicy.",
		}, nil
	case code == http.StatusUnauthorized && strings.Contains(strings.ToLower(body), "no org id"):
		return &check.Finding{
			ID:       "network.unauth_services.tempo",
			Severity: check.Medium,
			Title:    "Grafana Tempo is reachable directly in multi-tenant mode",
			Impact: "Tempo asks only for a tenant header (X-Scope-OrgID), which is not authentication: anyone who reaches it directly, " +
				"bypassing the authenticating gateway, can name a tenant and read its traces.",
			Evidence:    url + " -> 401 \"no org id\" (multi-tenant; no tenant header sent)",
			Remediation: "Allow only the authenticating gateway to reach Tempo's HTTP and gRPC ports with NetworkPolicy; clients must not talk to Tempo directly.",
		}, nil
	}
	return nil, nil
}
