package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// igniteReply is the envelope of every Apache Ignite REST reply.
type igniteReply struct {
	SuccessStatus *int            `json:"successStatus"`
	Response      json.RawMessage `json:"response"`
}

func parseIgniteReply(body string) (igniteReply, bool) {
	var r igniteReply
	if json.Unmarshal([]byte(body), &r) != nil || r.SuccessStatus == nil {
		return r, false
	}
	return r, true
}

// probeIgnite identifies an Apache Ignite node's REST endpoint
// (/ignite?cmd=version) and then asks for the cluster state
// (/ignite?cmd=state, Ignite 2.9+), which is subject to authentication:
// with authenticationEnabled it fails (successStatus 2) without a login,
// without it the state comes back. An open REST API reads and writes every
// cache (get, put, remove, SQL queries) and runs compute tasks already
// deployed on the cluster. The topology command is never used (node
// attributes carry environment variables and system properties).
func probeIgnite(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	vurl, code, body, err := anonGET(ctx, env, addr, "/ignite?cmd=version", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	r, ok := parseIgniteReply(body)
	var version string
	if !ok || *r.SuccessStatus != 0 || json.Unmarshal(r.Response, &version) != nil || !igniteVersion(version) {
		return nil, nil
	}
	surl := strings.TrimSuffix(vurl, "/ignite?cmd=version") + "/ignite?cmd=state"
	scode, sbody, err := httpProbe(ctx, env, surl)
	if err != nil || scode != http.StatusOK {
		return nil, err
	}
	s, ok := parseIgniteReply(sbody)
	var state string
	if !ok || *s.SuccessStatus != 0 || json.Unmarshal(s.Response, &state) != nil ||
		(state != "ACTIVE" && state != "INACTIVE" && state != "ACTIVE_READ_ONLY") {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.ignite",
		Severity: check.High,
		Title:    "Apache Ignite REST API answers without authentication",
		Impact: "Anyone who reaches it can read, overwrite and delete the entries of every cache, run SQL queries over them and " +
			"start compute tasks deployed on the cluster, and can deactivate the cluster.",
		Evidence:    surl + " -> 200, cluster state " + state + " without credentials (Ignite " + truncate(version, 20) + "; no cache read)",
		Remediation: "Enable authentication (authenticationEnabled with native persistence, or a security plugin), disable the REST connector when it is unused (remove ignite-rest-http), and restrict port 8080 with NetworkPolicy.",
	}, nil
}

// igniteVersion matches Ignite's version string: digits and dots, an
// optional -SNAPSHOT style suffix.
func igniteVersion(v string) bool {
	num, _, _ := strings.Cut(v, "-")
	if len(v) > 32 || strings.Count(num, ".") < 1 {
		return false
	}
	for _, r := range num {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return !strings.HasPrefix(num, ".") && !strings.HasSuffix(num, ".")
}
