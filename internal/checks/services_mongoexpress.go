package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeMongoExpress fetches mongo-express's home page. Since 1.0 the image
// turns basic auth on by default; a 200 home page with database links
// means it was turned off (ME_CONFIG_BASICAUTH=false) or the instance is
// older, and the UI then reads, edits and drops every database its
// MongoDB connection can reach, with that connection's (often admin)
// credentials. A 401 is not reported: no password is tried. Database
// names on the page are not recorded.
func probeMongoExpress(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	lower := strings.ToLower(body)
	start := strings.Index(lower, "<title>")
	end := strings.Index(lower, "</title>")
	if start < 0 || end < start || !strings.Contains(lower[start:end], "mongo express") ||
		!strings.Contains(lower, `href="/db/`) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.mongo_express",
		Severity: check.Critical,
		Title:    "mongo-express answers without authentication",
		Impact: "Anyone who reaches it can read, edit, export and drop every database its MongoDB connection can reach, with that " +
			"connection's credentials (often the admin user); versions before 0.54 also allow code execution (CVE-2019-10758).",
		Evidence:    url + " -> 200 home page with database links, no credentials asked (database names not recorded)",
		Remediation: "Keep basic auth on (ME_CONFIG_BASICAUTH with ME_CONFIG_BASICAUTH_USERNAME/PASSWORD, the default since 1.0) or remove mongo-express from shared environments, connect it with a read-only user where browsing is enough, and restrict port 8081 with NetworkPolicy.",
	}, nil
}
