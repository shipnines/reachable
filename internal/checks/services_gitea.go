package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeGiteaInstall finds a Gitea, Forgejo or Gogs server that has not been
// installed yet. Until INSTALL_LOCK is set its install form is open to
// the first visitor, who chooses the database (any host and credentials
// the server can reach), the repository and run-user paths, and the
// administrator account, then owns the code host the team is about to
// push to.
//
// Gitea 1.17+ and Forgejo serve the form on /; Gogs and older Gitea
// redirect / to /install, which is then fetched once. Nothing is posted.
func probeGiteaInstall(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	var (
		url  string
		code int
		hdr  http.Header
		body string
		err  error
	)
	for _, scheme := range []string{"http", "https"} {
		url = scheme + "://" + addr + "/"
		code, hdr, body, err = getWithHeader(ctx, env.InsecureHTTP, http.MethodGet, url, nil)
		if isTimeout(err) {
			return nil, err // silent service: no TLS retry (see anonGET)
		}
		if err == nil && !(scheme == "http" && plainHTTPToTLSPort(code, body)) {
			break
		}
	}
	if err != nil {
		return nil, nil
	}
	if isRedirect(code) {
		if !strings.HasSuffix(strings.SplitN(hdr.Get("Location"), "?", 2)[0], "/install") {
			return nil, nil
		}
		url += "install"
		if code, body, err = httpProbe(ctx, env, url); err != nil {
			return nil, err
		}
	}
	if code != http.StatusOK || !isGiteaInstallForm(body) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.gitea_install",
		Severity: check.High,
		Title:    "Gitea / Forgejo / Gogs install page is open",
		Impact: "The server has not been installed: the first visitor picks its database (connecting to any host and credentials " +
			"it can reach), repository and run-user paths and the administrator account, and then owns the code host the team " +
			"will push to and pull from.",
		Evidence:    url + " -> 200, install form (not installed; nothing submitted)",
		Remediation: "Finish the installation (or set INSTALL_LOCK = true in app.ini with the admin created from the CLI) before the server is reachable, and restrict its port with NetworkPolicy until then.",
	}, nil
}

// isGiteaInstallForm matches the install form shared by Gitea, Forgejo and
// Gogs: database type, application name, repository root and run user.
func isGiteaInstallForm(body string) bool {
	for _, f := range []string{`name="db_type"`, `name="app_name"`, `name="repo_root_path"`, `name="run_user"`} {
		if !strings.Contains(body, f) {
			return false
		}
	}
	return true
}
