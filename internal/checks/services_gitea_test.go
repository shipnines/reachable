package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const giteaInstallForm = `<!DOCTYPE html><html><head><title>Installation - Gitea: Git with a cup of tea</title></head><body>` +
	`<form class="ui form" action="/" method="post"><input type="hidden" id="db_type" name="db_type" value="sqlite3">` +
	`<input id="db_host" name="db_host" value="secret-db:5432"><input id="app_name" name="app_name" value="Gitea">` +
	`<input id="repo_root_path" name="repo_root_path" value="/data/git/repositories"><input id="run_user" name="run_user" value="git">` +
	`<input id="admin_name" name="admin_name"></form></body></html>`

func TestProbeGiteaInstall(t *testing.T) {
	for name, c := range map[string]struct {
		replies map[string]vscodeReply
		want    string
	}{
		"gitea 1.17+":  {map[string]vscodeReply{"/": {200, "", giteaInstallForm}}, "/,"},
		"gogs":         {map[string]vscodeReply{"/": {http.StatusFound, "/install", ""}, "/install": {200, "", giteaInstallForm}}, "/,/install,"},
		"sub path old": {map[string]vscodeReply{"/": {http.StatusFound, "/git/install?x=1", ""}, "/install": {200, "", giteaInstallForm}}, "/,/install,"},
	} {
		addr, asked := vscodeServer(t, c.replies)
		f, err := probeGiteaInstall(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.gitea_install" || f.Severity != check.High {
			t.Fatalf("%s: got %+v, %v", name, f, err)
		}
		if strings.Contains(f.Evidence, "secret") || !strings.Contains(f.Evidence, "install form") {
			t.Errorf("%s: evidence %q", name, f.Evidence)
		}
		if got := strings.Join(asked(), ",") + ","; got != c.want {
			t.Errorf("%s: requests %q, want %q", name, got, c.want)
		}
	}
}

func TestProbeGiteaInstallLookalikes(t *testing.T) {
	for name, replies := range map[string]map[string]vscodeReply{
		"installed home":   {"/": {200, "", `<html><title>Gitea: Git with a cup of tea</title><a href="/user/login">Sign in</a></html>`}},
		"login redirect":   {"/": {http.StatusFound, "/user/login", ""}, "/install": {200, "", giteaInstallForm}},
		"install 404":      {"/": {http.StatusFound, "/install", ""}},
		"install gone":     {"/": {http.StatusFound, "/install", ""}, "/install": {http.StatusNotFound, "", giteaInstallForm}},
		"partial form":     {"/": {200, "", strings.Replace(giteaInstallForm, `name="run_user"`, `name="user"`, 1)}},
		"form on 403":      {"/": {http.StatusForbidden, "", giteaInstallForm}},
		"other install":    {"/": {http.StatusFound, "/wp-admin/install.php", ""}},
		"redirect no host": {"/": {http.StatusFound, "", ""}},
	} {
		addr, asked := vscodeServer(t, replies)
		if f, _ := probeGiteaInstall(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
		if n := len(asked()); n > 2 {
			t.Errorf("%s: %d requests", name, n)
		}
	}
}
