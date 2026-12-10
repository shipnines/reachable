package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeNiFi asks an Apache NiFi instance about itself. The about endpoint
// needs read access to the flow, so a 200 without credentials means the
// instance is unsecured (plain HTTP, the default before 1.14: NiFi never
// authenticates over HTTP) or grants anonymous access. Either way anyone
// can add an ExecuteProcess, ExecuteStreamCommand or ExecuteScript
// processor and start it, which runs their commands on every NiFi node,
// and read the data flowing through it. Only the version is kept.
func probeNiFi(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/nifi-api/flow/about", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"about":{"title":"NiFi","version":"1.13.2","uri":"http://…/nifi-api/","contentViewerUrl":"../nifi-content-viewer/","timezone":"UTC","buildTag":"nifi-1.13.2",…}}
	var a struct {
		About *struct {
			Title   string `json:"title"`
			Version string `json:"version"`
			URI     string `json:"uri"`
		} `json:"about"`
	}
	if json.Unmarshal([]byte(body), &a) != nil || a.About == nil || a.About.Title != "NiFi" ||
		!plainVersion(a.About.Version) || !strings.HasSuffix(a.About.URI, "/nifi-api/") {
		return nil, nil
	}
	how := "unsecured instance"
	if strings.HasPrefix(url, "https://") {
		how = "anonymous access granted"
	}
	return &check.Finding{
		ID:       "network.unauth_services.nifi",
		Severity: check.Critical,
		Title:    "Apache NiFi answers without authentication",
		Impact: "Anyone who reaches it can add and start an ExecuteProcess, ExecuteStreamCommand or ExecuteScript processor, " +
			"which runs their commands on every NiFi node with its service account and network access, and can read, " +
			"change or redirect all data flowing through it and use the credentials stored in its controller services.",
		Evidence:    url + " -> 200 without credentials (NiFi " + a.About.Version + "; " + how + ")",
		Remediation: "Run NiFi over HTTPS with an authentication provider (single-user, LDAP, OIDC or mTLS) and authorizer, never expose an HTTP port, do not grant policies to anonymous, and restrict ports 8080/8443 with NetworkPolicy.",
	}, nil
}
