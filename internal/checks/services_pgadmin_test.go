package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const pgAdminBrowser = `<!DOCTYPE html><html lang="en"><head><title>pgAdmin 4</title>` +
	`<script>var pgAdmin = {"user":"pgadmin4@pgadmin.org","servers":"secret-db.internal"};</script></head><body></body></html>`

func TestProbePgAdmin(t *testing.T) {
	for _, ping := range []string{"PING", "PING\n"} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{
			"/misc/ping": {200, "", ping},
			"/browser/":  {200, "", pgAdminBrowser},
		})
		f, err := probePgAdmin(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.pgadmin" || f.Severity != check.High {
			t.Fatalf("got %+v, %v", f, err)
		}
		if !strings.Contains(f.Evidence, "/browser/ -> 200") || strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "pgadmin4@") {
			t.Errorf("evidence %q", f.Evidence)
		}
		if got := asked(); strings.Join(got, ",") != "/misc/ping,/browser/" {
			t.Errorf("requests %v", got)
		}
	}
}

func TestProbePgAdminProtected(t *testing.T) {
	for name, c := range map[string]map[string]vscodeReply{
		"server mode":  {"/misc/ping": {200, "", "PING"}, "/browser/": {http.StatusFound, "/login?next=%2Fbrowser%2F", ""}},
		"desktop key":  {"/misc/ping": {200, "", "PING"}, "/browser/": {http.StatusUnauthorized, "", "Unauthorized"}},
		"login form":   {"/misc/ping": {200, "", "PING"}, "/browser/": {200, "", `<title>pgAdmin 4</title><form><input type="password" name="password"></form>`}},
		"not pgAdmin":  {"/misc/ping": {200, "", "PING"}, "/browser/": {200, "", "<html>file browser</html>"}},
		"other ping":   {"/misc/ping": {200, "", "pong"}, "/browser/": {200, "", pgAdminBrowser}},
		"ping in json": {"/misc/ping": {200, "", `{"PING":true}`}, "/browser/": {200, "", pgAdminBrowser}},
		"ping 404":     {"/browser/": {200, "", pgAdminBrowser}},
		"ping 500":     {"/misc/ping": {500, "", "PING"}, "/browser/": {200, "", pgAdminBrowser}},
	} {
		addr, _ := vscodeServer(t, c)
		if f, err := probePgAdmin(context.Background(), testEnv(t), addr); f != nil || err != nil {
			t.Errorf("%s: unexpected finding %+v, %v", name, f, err)
		}
	}
}
