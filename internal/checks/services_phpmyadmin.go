package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probePhpMyAdmin finds phpMyAdmin that opens already logged in: config
// authentication (the official image sets it when PMA_USER/PMA_PASSWORD
// are given) or AllowNoPassword with a password-less account. Its start
// page then carries the navigation panel, which phpMyAdmin renders only
// for a logged-in user; with cookie or HTTP authentication the same request
// gets the login form or a 401.
//
// One GET of the start page; nothing in it (server, user, database names)
// is recorded, and no database page, export or SQL route is requested.
func probePhpMyAdmin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK || !isPhpMyAdminLoggedIn(body) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.phpmyadmin",
		Severity: check.High,
		Title:    "phpMyAdmin opens logged in without credentials",
		Impact: "Anyone who reaches it works as the configured MySQL/MariaDB account: browse, export, change and drop every " +
			"database that account can reach, and run arbitrary SQL (FILE privilege: read and write files on the database host).",
		Evidence:    url + " -> 200, start page with the logged-in navigation panel (no login form; nothing browsed)",
		Remediation: "Use cookie authentication (do not set PMA_USER/PMA_PASSWORD or auth_type 'config' on a shared port), disable AllowNoPassword, put phpMyAdmin behind an authenticating proxy, and restrict its port with NetworkPolicy.",
	}, nil
}

// isPhpMyAdminLoggedIn matches phpMyAdmin's start page as a logged-in
// user sees it: the navigation panel (id="pma_navigation") and no login
// form fields.
func isPhpMyAdminLoggedIn(body string) bool {
	return strings.Contains(body, "phpMyAdmin") &&
		strings.Contains(body, `id="pma_navigation"`) &&
		!strings.Contains(body, `name="pma_username"`) &&
		!strings.Contains(body, `name="pma_password"`) &&
		!strings.Contains(body, `id="login_form"`)
}
