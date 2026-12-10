package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// chromeHostRefusal is Chrome's reply when the Host header is a name rather
// than an IP address or localhost (its DNS-rebinding guard).
const chromeHostRefusal = "Host header is specified and is not an IP address or localhost."

// probeDevTools asks a debug port for its version (/json/version): Chrome
// or Chromium started with --remote-debugging-port (headless browsers,
// browserless without a token, Puppeteer/Playwright workers), and Node.js
// or Deno started with --inspect=0.0.0.0. Neither protocol has any
// authentication: a client of the Node.js inspector evaluates code in the
// process (its environment, files and credentials), and a DevTools client
// runs script in every page with its cookies and sessions, opens internal
// URLs (cloud metadata included) and reads local files. Only the browser or
// runtime version is recorded; the debugger WebSocket URL and its ID are
// not. Nothing is opened or evaluated.
func probeDevTools(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/json/version", "http", "https")
	if err != nil {
		return nil, err
	}
	if code == http.StatusInternalServerError && strings.TrimSpace(body) == chromeHostRefusal {
		return &check.Finding{
			ID:       "network.unauth_services.devtools",
			Severity: check.High,
			Title:    "A Chrome DevTools debug port is reachable",
			Impact: "Chrome's remote debugging protocol has no authentication; it only refuses Host names, so anyone who connects " +
				"by IP address can run script in every open page with its cookies and sessions, open internal URLs (cloud " +
				"metadata included) and read local files.",
			Evidence:    url + " -> 500 \"" + chromeHostRefusal + "\" (DevTools answered; nothing opened)",
			Remediation: devToolsFix,
		}, nil
	}
	if code != http.StatusOK {
		return nil, nil
	}
	var v struct {
		Browser  string `json:"Browser"`
		Protocol string `json:"Protocol-Version"`
	}
	if json.Unmarshal([]byte(body), &v) != nil || v.Browser == "" || !devToolsProtocolVersion(v.Protocol) {
		return nil, nil
	}
	version := truncate(v.Browser, 40)
	if rt := strings.ToLower(v.Browser); strings.HasPrefix(rt, "node.js/") || strings.HasPrefix(rt, "deno/") {
		return &check.Finding{
			ID:       "network.unauth_services.devtools",
			Severity: check.Critical,
			Title:    "A Node.js / Deno inspector port is reachable",
			Impact: "The inspector protocol has no authentication: anyone who reaches it can attach a debugger and evaluate code " +
				"in the process — reading its environment variables, files and credentials and running commands as its user.",
			Evidence:    url + " -> 200 without credentials (" + version + ", inspector protocol " + truncate(v.Protocol, 8) + "; nothing evaluated)",
			Remediation: "Never start production processes with --inspect on 0.0.0.0; bind the inspector to 127.0.0.1 (the default) and use kubectl port-forward to debug, and restrict port 9229 with NetworkPolicy.",
		}, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.devtools",
		Severity: check.Critical,
		Title:    "A Chrome DevTools debug port answers without authentication",
		Impact: "The remote debugging protocol has no authentication: anyone who reaches it can run script in every open page " +
			"with its cookies and sessions, open internal URLs (cloud metadata included) through the browser and read local files.",
		Evidence:    url + " -> 200 without credentials (" + version + ", protocol " + truncate(v.Protocol, 8) + "; debugger URL not recorded, nothing opened)",
		Remediation: devToolsFix,
	}, nil
}

const devToolsFix = "Bind --remote-debugging-port to 127.0.0.1 (or use --remote-debugging-pipe), require a token on browser services " +
	"such as browserless (TOKEN), and restrict ports 9222 and 3000 with NetworkPolicy to the clients that drive the browser."

// devToolsProtocolVersion matches the protocol version both Chrome ("1.3")
// and Node.js ("1.1") report: digits, one dot, digits.
func devToolsProtocolVersion(s string) bool {
	major, minor, ok := strings.Cut(s, ".")
	if !ok || major == "" || minor == "" || len(s) > 8 {
		return false
	}
	for _, r := range major + minor {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
