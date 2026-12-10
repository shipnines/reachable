package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeVSCodeServer finds browser IDEs that open without credentials:
// code-server started with --auth none, and OpenVSCode Server or
// `code serve-web` started with --without-connection-token. Either gives
// whoever reaches it an integrated terminal (commands as the IDE's user)
// and read/write access to the workspace and home directory, where source
// trees sit next to git, cloud and cluster credentials.
//
// code-server is recognised by its unauthenticated /healthz report and then
// asked for /login, which redirects to the workbench when auth is none and
// renders the password form otherwise. The workbench itself is never
// requested from code-server: serving it stores the request's query in
// code-server's settings file. Anything else gets one GET / and counts only
// when the VS Code workbench page comes back (a server that wants a
// connection token answers 403). The editor is never opened, no WebSocket
// is made and no file or setting is read.
func probeVSCodeServer(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	hurl, code, body, err := anonGET(ctx, env, addr, "/healthz", "http", "https")
	if err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(hurl, "/healthz")
	if code == http.StatusOK && isCodeServerHealth(body) {
		lurl := base + "/login"
		lcode, hdr, _, lerr := getWithHeader(ctx, env.InsecureHTTP, http.MethodGet, lurl, nil)
		if lerr != nil || !isRedirect(lcode) || !redirectsToRoot(hdr.Get("Location")) {
			// 200: the password form is served, auth is on. Any other
			// redirect (an OAuth proxy, an IdP) is not code-server's own.
			return nil, lerr
		}
		return &check.Finding{
			ID:       "network.unauth_services.vscode_server",
			Severity: check.Critical,
			Title:    "code-server is open without authentication",
			Impact: "Anyone who reaches it gets the full browser IDE: an integrated terminal that runs commands as code-server's " +
				"user, and read/write access to the workspace and home directory (source code, git credentials, kubeconfigs and " +
				"cloud credentials kept there), plus everything that user can reach on the network.",
			Evidence:    lurl + " -> " + http.StatusText(lcode) + " to the workbench (--auth none; editor not opened)",
			Remediation: "Start code-server with --auth password (hashed-password in config.yaml) or put it behind an authenticating proxy, bind it to 127.0.0.1, and restrict its port with NetworkPolicy to the people who use it.",
		}, nil
	}
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK || !isVSCodeWorkbench(body) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.vscode_server",
		Severity: check.Critical,
		Title:    "VS Code server is open without a connection token",
		Impact: "Anyone who reaches it gets the full browser IDE (OpenVSCode Server or code serve-web): an integrated terminal that " +
			"runs commands as the server's user, and read/write access to the workspace and home directory (source code, git " +
			"credentials, kubeconfigs and cloud credentials kept there), plus everything that user can reach on the network.",
		Evidence:    url + " -> 200, VS Code workbench served without a token (editor not opened)",
		Remediation: "Drop --without-connection-token and pass --connection-token-file (or put the server behind an authenticating proxy), bind it to 127.0.0.1, and restrict its port with NetworkPolicy.",
	}, nil
}

// isCodeServerHealth matches code-server's /healthz reply,
// {"status":"alive","lastHeartbeat":1733822000000} ("expired" when idle),
// with exactly those two members.
func isCodeServerHealth(body string) bool {
	var h map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &h) != nil || len(h) != 2 {
		return false
	}
	var status string
	var beat float64
	if json.Unmarshal(h["status"], &status) != nil || (status != "alive" && status != "expired") {
		return false
	}
	return json.Unmarshal(h["lastHeartbeat"], &beat) == nil && beat >= 0
}

// isVSCodeWorkbench matches the VS Code web workbench page, which carries
// its configuration in a meta element of this id.
func isVSCodeWorkbench(body string) bool {
	return strings.Contains(body, `id="vscode-workbench-web-configuration"`)
}

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// redirectsToRoot reports whether loc points back at the server's own root
// the way code-server writes it: relative ("./", "../", ".") or "/", with
// no query naming a login page.
func redirectsToRoot(loc string) bool {
	if loc == "" || strings.Contains(strings.ToLower(loc), "login") {
		return false
	}
	if i := strings.IndexByte(loc, '?'); i >= 0 {
		loc = loc[:i]
	}
	for {
		switch {
		case strings.HasPrefix(loc, "../"):
			loc = loc[3:]
		case strings.HasPrefix(loc, "./"):
			loc = loc[2:]
		default:
			return loc == "" || loc == "/" || loc == "." || loc == ".."
		}
	}
}
