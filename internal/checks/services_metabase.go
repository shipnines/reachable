package checks

import (
	"context"
	"net/http"
	"regexp"

	"github.com/shipnines/reachable/internal/check"
)

var (
	// The setup token is a random UUID; it is matched, never recorded.
	metabaseSetupToken = regexp.MustCompile(`"setup-token"\s*:\s*"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"`)
	metabaseHasUser    = regexp.MustCompile(`"has-user-setup"\s*:\s*(true|false)`)
)

// probeMetabase reads Metabase's public session properties, which the
// login page loads without authentication, and checks only whether they
// still carry the setup token (never recorded). Before setup the token lets
// the first visitor create the admin account; after setup only versions
// affected by CVE-2023-38646 (before 0.46.6.1 / 1.46.6.1) still hand it
// out, and with it /api/setup/validate runs code before authentication.
func probeMetabase(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/session/properties", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	m := metabaseHasUser.FindStringSubmatch(body)
	if m == nil || !metabaseSetupToken.MatchString(body) {
		return nil, nil
	}
	if m[1] == "false" {
		return &check.Finding{
			ID:       "network.unauth_services.metabase_setup",
			Severity: check.Critical,
			Title:    "Metabase has not been set up: anyone can create the admin account",
			Impact: "The first visitor completes setup and becomes Metabase admin: they add database connections (including an " +
				"embedded H2 database, a known code-execution route), run native SQL against every connected database and read its data.",
			Evidence:    url + " -> 200: has-user-setup false and a setup token is published (token not recorded; setup not touched)",
			Remediation: "Complete Metabase setup now (or provision the admin account from its config file), and restrict who can reach port 3000 with NetworkPolicy until then.",
		}, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.metabase_setup",
		Severity: check.Critical,
		Title:    "Metabase publishes its setup token after setup (CVE-2023-38646)",
		Impact: "Versions affected by CVE-2023-38646 keep handing out the setup token after setup; with it, the setup " +
			"database-validation endpoint runs attacker-chosen code on the Metabase server before authentication, with every " +
			"stored database credential in reach.",
		Evidence:    url + " -> 200: has-user-setup true and a setup token is still published (token not recorded; nothing sent to /api/setup)",
		Remediation: "Upgrade Metabase to 0.46.6.1 / 1.46.6.1 or later at once, rotate the credentials of connected databases, and restrict port 3000 with NetworkPolicy.",
	}, nil
}
