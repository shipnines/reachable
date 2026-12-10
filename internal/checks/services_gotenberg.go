package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeGotenberg recognises a Gotenberg document-conversion API by its
// health report (Chromium and LibreOffice modules). Gotenberg has no
// authentication unless basic auth is turned on (8.x, off by default); a
// health reply does not show whether it is, and no conversion is tried to
// find out, so the finding says reachable.
// Its Chromium route renders any URL or HTML the caller sends from inside
// the network: the PDF that comes back shows internal dashboards, APIs and,
// where nothing blocks it, the cloud metadata service. Nothing is converted.
func probeGotenberg(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/health", "http", "https")
	if err != nil || (code != http.StatusOK && code != http.StatusServiceUnavailable) {
		return nil, err
	}
	// {"status":"up","details":{"chromium":{"status":"up","timestamp":"…"},"libreoffice":{"status":"up","timestamp":"…"}}}
	var h struct {
		Status  string `json:"status"`
		Details map[string]struct {
			Status string `json:"status"`
		} `json:"details"`
	}
	if json.Unmarshal([]byte(body), &h) != nil || (h.Status != "up" && h.Status != "down") {
		return nil, nil
	}
	chromium, okC := h.Details["chromium"]
	office, okL := h.Details["libreoffice"]
	if (!okC || chromium.Status == "") && (!okL || office.Status == "") {
		return nil, nil
	}
	f := &check.Finding{
		ID:       "network.unauth_services.gotenberg",
		Severity: check.Low,
		Title:    "Gotenberg document conversion is reachable",
		Impact: "Gotenberg has no authentication unless basic auth is enabled (8.x, off by default). Its LibreOffice route converts " +
			"documents the caller uploads, a parser attack surface.",
		Evidence:    url + " -> " + http.StatusText(code) + " (Gotenberg health; nothing converted)",
		Remediation: "Enable basic auth (--api-enable-basic-auth) or put it behind an authenticating proxy, keep --chromium-deny-list covering internal ranges and 169.254.169.254, and restrict port 3000 with NetworkPolicy to the services that convert documents.",
	}
	if okC && chromium.Status != "" {
		f.Severity = check.Medium
		f.Impact = "Gotenberg has no authentication unless basic auth is enabled (8.x, off by default). Its Chromium route renders " +
			"any URL or HTML the caller sends from inside the network and returns the result as a PDF: internal dashboards and " +
			"APIs, and the cloud metadata service where nothing blocks it (server-side request forgery)."
		f.Evidence = url + " -> " + http.StatusText(code) + " (Gotenberg health, Chromium module; nothing converted)"
	}
	return f, nil
}
