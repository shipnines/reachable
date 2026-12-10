package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probePgweb asks pgweb for its version info, then whether it already holds
// a database connection. pgweb's HTTP basic auth is off unless --auth-user
// and --auth-pass are set, and deployments usually start it with
// --url / DATABASE_URL: then every visitor runs any SQL with those
// credentials (often the owner or a superuser: COPY … PROGRAM runs commands
// on the database host) and exports whole tables. /api/connection runs
// pgweb's small session-info query; its answer (user, database, addresses,
// server version) is not recorded. Without a preset connection it answers
// 400 "Not connected" and nothing is reported. No query, table, export or
// connect endpoint is requested.
func probePgweb(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	iurl, code, body, err := anonGET(ctx, env, addr, "/api/info", "http", "https")
	if err != nil || code != http.StatusOK || !isPgwebInfo(body) {
		return nil, err
	}
	url := strings.TrimSuffix(iurl, "/api/info") + "/api/connection"
	code, body, err = httpProbe(ctx, env, url)
	if err != nil || code != http.StatusOK {
		return nil, nil
	}
	var conn map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &conn) != nil || conn["current_database"] == nil || conn["version"] == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.pgweb",
		Severity: check.High,
		Title:    "pgweb is connected to PostgreSQL and answers without authentication",
		Impact: "Anyone who reaches it runs any SQL with its preset database credentials: read and change every table they reach, " +
			"export tables, and with owner or superuser rights run commands on the database host (COPY … PROGRAM).",
		Evidence:    url + " -> 200 (pgweb holds a database connection; user, database and server details not recorded)",
		Remediation: "Set --auth-user/--auth-pass (PGWEB_AUTH_USER/PGWEB_AUTH_PASS) or put pgweb behind an authenticating proxy, do not start shared instances with --url/DATABASE_URL, use a read-only role (--readonly) where browsing is enough, and restrict its port with NetworkPolicy.",
	}, nil
}

// isPgwebInfo matches /api/info: {"app":{"version","git_sha",…},"features":
// {"session_lock",…}} since 0.12, {"version","git_sha","build_time"} before.
func isPgwebInfo(body string) bool {
	var info struct {
		App *struct {
			Version *string `json:"version"`
			GitSHA  *string `json:"git_sha"`
		} `json:"app"`
		Features map[string]json.RawMessage `json:"features"`
		Version  *string                    `json:"version"`
		GitSHA   *string                    `json:"git_sha"`
		Build    *string                    `json:"build_time"`
	}
	if json.Unmarshal([]byte(body), &info) != nil {
		return false
	}
	if info.App != nil {
		return info.App.Version != nil && *info.App.Version != "" && info.App.GitSHA != nil && info.Features["session_lock"] != nil
	}
	return info.Version != nil && *info.Version != "" && info.GitSHA != nil && info.Build != nil
}
