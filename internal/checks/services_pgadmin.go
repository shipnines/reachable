package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probePgAdmin finds pgAdmin 4 running in desktop mode on a network port
// (PGADMIN_CONFIG_SERVER_MODE=False in the container image, a common
// docker-compose shortcut). Desktop mode has no login: every visitor is the
// single desktop user, with that user's registered database servers and
// saved passwords.
//
// pgAdmin is recognised by its /misc/ping reply ("PING", open in both
// modes) and then asked for /browser/, the main page: server mode
// redirects it to the login form, a desktop runtime with its internal key
// answers 401, and an open desktop mode serves the page. No server is
// listed, no connection is opened and no preference is read.
func probePgAdmin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	purl, code, body, err := anonGET(ctx, env, addr, "/misc/ping", "http", "https")
	if err != nil || code != http.StatusOK || strings.TrimSpace(body) != "PING" {
		return nil, err
	}
	burl := strings.TrimSuffix(purl, "/misc/ping") + "/browser/"
	bcode, body, err := httpProbe(ctx, env, burl)
	if err != nil || bcode != http.StatusOK || !strings.Contains(strings.ToLower(body), "pgadmin") ||
		strings.Contains(strings.ToLower(body), `name="password"`) {
		// 302 to /login: server mode. 401: desktop runtime key.
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.pgadmin",
		Severity: check.High,
		Title:    "pgAdmin 4 runs in desktop mode without a login",
		Impact: "Anyone who reaches it is pgAdmin's desktop user: every registered database server, with its saved passwords " +
			"(unless a master password is required), opens a SQL session with the saved role; the query tool, backup/restore " +
			"utilities and file manager run on pgAdmin's host.",
		Evidence:    burl + " -> 200 without login (desktop mode; no server listed or connected)",
		Remediation: "Run pgAdmin in server mode (do not set PGADMIN_CONFIG_SERVER_MODE=False) with a strong admin password and MASTER_PASSWORD_REQUIRED, or put it behind an authenticating proxy; restrict its port with NetworkPolicy to the people who use it.",
	}, nil
}
