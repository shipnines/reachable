package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeSelenoid(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`{"total":80,"used":10,"queued":0,"pending":1,"browsers":{"firefox":{"46.0":{"secret-user":{"count":1,` +
			`"sessions":[{"id":"secret-session","container":"secret-container","vnc":true}]}}},"chrome":{"120.0":{}}}}`,
			"80 session slot(s), 2 browser type(s)"},
		{`{"total":5,"used":0,"queued":0,"pending":0,"browsers":{}}`, "5 session slot(s), 0 browser type(s)"},
	} {
		var uris []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uris = append(uris, r.Method+" "+r.URL.RequestURI())
			if r.URL.Path != "/status" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(c.body))
		}))
		f, err := probeSelenoid(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
		srv.Close()
		if err != nil || f == nil || f.ID != "network.unauth_services.selenoid" || f.Severity != check.High {
			t.Fatalf("got %+v, %v", f, err)
		}
		if !strings.Contains(f.Evidence, c.want) || strings.Contains(f.Evidence, "secret") {
			t.Errorf("evidence %q", f.Evidence)
		}
		if len(uris) != 1 || uris[0] != "GET /status" {
			t.Errorf("requests %v, want one GET /status", uris)
		}
	}
}

func TestProbeSelenoidLookalikes(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"ggr basic auth", 401, `Unauthorized`},
		{"forbidden", 403, `{"total":1,"used":0,"queued":0,"pending":0,"browsers":{}}`},
		{"selenium grid", 200, `{"value":{"ready":true,"message":"Selenium Grid ready."}}`},
		{"empty", 200, `{}`},
		{"no browsers", 200, `{"total":1,"used":0,"queued":0,"pending":0}`},
		{"null browsers", 200, `{"total":1,"used":0,"queued":0,"pending":0,"browsers":null}`},
		{"no pending", 200, `{"total":1,"used":0,"queued":0,"browsers":{}}`},
		{"string total", 200, `{"total":"1","used":0,"queued":0,"pending":0,"browsers":{}}`},
		{"negative", 200, `{"total":-1,"used":0,"queued":0,"pending":0,"browsers":{}}`},
		{"browser not a map", 200, `{"total":1,"used":0,"queued":0,"pending":0,"browsers":{"chrome":["120"]}}`},
		{"generic status", 200, `{"status":"ok","total":1}`},
		{"array", 200, `[]`},
	} {
		f, err := probeSelenoid(context.Background(), testEnv(t), jsonServer(t, "/status", c.status, c.body))
		if f != nil || err != nil {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
	}
}
