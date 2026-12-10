package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeOpenWebUI reads Open WebUI's public front-end configuration
// (/api/config, served before login). It reports, from that page alone:
//   - features.auth false (WEBUI_AUTH=False): no login at all, every
//     visitor is the administrator;
//   - onboarding true: no account exists yet, and the first visitor to sign
//     up becomes the administrator;
//   - features.auth_trusted_header true: logins come from a proxy header
//     (WEBUI_AUTH_TRUSTED_EMAIL_HEADER) that a direct caller sets itself.
//
// An administrator adds Functions and Tools, Python that Open WebUI runs in
// its own process: code execution with its credentials (model API keys,
// connections). No account is created, no header is forged and no model or
// chat is requested.
func probeOpenWebUI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/config", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"onboarding":true,"status":true,"name":"Open WebUI","version":"0.6.5","features":{"auth":true,"auth_trusted_header":false,"enable_signup":true,…},…}
	var c struct {
		Onboarding bool    `json:"onboarding"`
		Status     *bool   `json:"status"`
		Name       *string `json:"name"`
		Version    string  `json:"version"`
		Features   *struct {
			Auth          *bool `json:"auth"`
			TrustedHeader bool  `json:"auth_trusted_header"`
			EnableSignup  *bool `json:"enable_signup"`
		} `json:"features"`
	}
	if json.Unmarshal([]byte(body), &c) != nil || c.Status == nil || !*c.Status || c.Name == nil || c.Version == "" ||
		c.Features == nil || c.Features.Auth == nil || c.Features.EnableSignup == nil {
		return nil, nil
	}
	ver := truncate(oneLineASCII(c.Version), 32)
	const exec = " Administrators add Functions and Tools, Python that Open WebUI runs in its own process: code execution with " +
		"its model API keys, connections and network access."
	f := &check.Finding{
		ID:          "network.unauth_services.open_webui",
		Severity:    check.Critical,
		Remediation: "Keep WEBUI_AUTH on, create the administrator account before exposing it, set ENABLE_SIGNUP=false or the pending default role, use trusted-header login only behind a proxy that strips the header (and allow only that proxy with NetworkPolicy), and restrict the port with NetworkPolicy.",
	}
	switch {
	case !*c.Features.Auth:
		f.Title = "Open WebUI runs without authentication"
		f.Impact = "WEBUI_AUTH is off: every visitor is the single administrator, with every model, chat, document and setting." + exec
		f.Evidence = url + " -> features.auth false (version " + ver + "; nothing else requested)"
	case c.Onboarding:
		f.Title = "Open WebUI has no administrator yet"
		f.Impact = "No account exists: the first visitor to sign up becomes the administrator." + exec
		f.Evidence = url + " -> onboarding true, no account yet (version " + ver + "; no account created)"
	case c.Features.TrustedHeader:
		f.Severity = check.High
		f.Title = "Open WebUI trusts a login header and is reachable directly"
		f.Impact = "Logins come from a proxy header (WEBUI_AUTH_TRUSTED_EMAIL_HEADER): a caller that reaches Open WebUI without the " +
			"proxy names any user, administrators included, in that header." + exec
		f.Evidence = url + " -> features.auth_trusted_header true (version " + ver + "; no header sent)"
	default:
		return nil, nil
	}
	return f, nil
}
