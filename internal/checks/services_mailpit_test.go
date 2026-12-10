package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const mailpitInfo = `{"Version":"v1.21.4","LatestVersion":"","Database":"/data/secret-mailpit.db","DatabaseSize":131072,` +
	`"Messages":42,"Unread":5,"Tags":{"secret-tag":3},"RuntimeStats":{"Uptime":600,"Memory":1024,"MessagesDeleted":0,` +
	`"SMTPAccepted":42,"SMTPAcceptedSize":1,"SMTPRejected":0,"SMTPIgnored":0}}`

func TestProbeMailpit(t *testing.T) {
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uris = append(uris, r.Method+" "+r.URL.RequestURI())
		if r.URL.Path != "/api/v1/info" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(mailpitInfo))
	}))
	defer srv.Close()
	f, err := probeMailpit(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
	if err != nil || f == nil || f.ID != "network.unauth_services.mailpit" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "Mailpit v1.21.4, 42 captured message(s)") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if len(uris) != 1 || uris[0] != "GET /api/v1/info" {
		t.Errorf("requests %v, want one GET /api/v1/info", uris)
	}
}

func TestProbeMailpitNotOpen(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"ui auth", 401, `Unauthorised.`},
		{"forbidden", 403, mailpitInfo},
		{"not found", 404, `404 page not found`},
		{"empty", 200, `{}`},
		{"no version", 200, `{"Database":"x","Messages":1,"Unread":0}`},
		{"no database", 200, `{"Version":"v1","Messages":1,"Unread":0}`},
		{"no unread", 200, `{"Version":"v1","Database":"x","Messages":1}`},
		{"string count", 200, `{"Version":"v1","Database":"x","Messages":"1","Unread":0}`},
		{"negative", 200, `{"Version":"v1","Database":"x","Messages":-1,"Unread":0}`},
		{"unread above total", 200, `{"Version":"v1","Database":"x","Messages":1,"Unread":2}`},
		{"other info api", 200, `{"version":"1.0","name":"svc"}`},
		{"array", 200, `[]`},
		{"html", 200, `<html>Mailpit</html>`},
	} {
		f, err := probeMailpit(context.Background(), testEnv(t), jsonServer(t, "/api/v1/info", c.status, c.body))
		if f != nil || err != nil {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
	}
}
