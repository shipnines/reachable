package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const (
	pmaLoggedIn = `<!DOCTYPE HTML><html lang="en" dir="ltr"><head><title>db-secret.internal / mysql | phpMyAdmin 5.2.1</title></head>` +
		`<body><div id="pma_navigation" data-config-navigation-width="0"><div id="pma_navigation_tree">` +
		`<a href="index.php?route=/database/structure&db=customers_secret">customers_secret</a></div></div></body></html>`
	pmaLogin = `<!DOCTYPE HTML><html><head><title>phpMyAdmin</title></head><body><form method="post" id="login_form" class="disableAjax">` +
		`<input type="text" name="pma_username" id="input_username"><input type="password" name="pma_password" id="input_password"></form></body></html>`
)

func TestProbePhpMyAdmin(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{"/": {200, "", pmaLoggedIn}})
	f, err := probePhpMyAdmin(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.phpmyadmin" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "mysql") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if got := asked(); strings.Join(got, ",") != "/" {
		t.Errorf("requests %v", got)
	}
}

func TestProbePhpMyAdminLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{200, pmaLogin},
		{200, strings.Replace(pmaLogin, "</form>", `</form><div id="pma_navigation"></div>`, 1)}, // login form wins
		{http.StatusUnauthorized, pmaLoggedIn},                                                   // HTTP auth
		{http.StatusForbidden, pmaLoggedIn},
		{200, `<html><title>phpMyAdmin</title><body>Cannot log in to the MySQL server</body></html>`}, // config auth, wrong password
		{200, `<html><div id="pma_navigation"></div></html>`},                                         // not phpMyAdmin
		{200, `<html><title>Adminer</title></html>`},
		{http.StatusNotFound, "not found"},
	} {
		addr, _ := vscodeServer(t, map[string]vscodeReply{"/": {c.status, "", c.body}})
		if f, _ := probePhpMyAdmin(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.60s: unexpected finding %+v", c.status, c.body, f)
		}
	}
}
