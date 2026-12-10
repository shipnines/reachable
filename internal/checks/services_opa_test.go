package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const opaConfig = `{"result":{"services":{"secret-svc":{"url":"https://bundles.internal/secret"}},` +
	`"bundles":{"authz":{"service":"secret-svc"}},"labels":{"id":"secret-instance-id","version":"0.70.0"},` +
	`"default_decision":"/system/main","default_authorization_decision":"/system/authz/allow"}}`

func TestProbeOPA(t *testing.T) {
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uris = append(uris, r.Method+" "+r.URL.RequestURI())
		if r.URL.Path != "/v1/config" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(opaConfig))
	}))
	defer srv.Close()
	f, err := probeOPA(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
	if err != nil || f == nil || f.ID != "network.unauth_services.opa" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "OPA 0.70.0") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if len(uris) != 1 || uris[0] != "GET /v1/config" {
		t.Errorf("requests %v, want one GET /v1/config", uris)
	}
	// Minimal configuration: labels and one default decision.
	min := `{"result":{"labels":{"id":"a","version":"1.0.0"},"default_decision":"/system/main"}}`
	if f, err := probeOPA(context.Background(), testEnv(t), jsonServer(t, "/v1/config", 200, min)); f == nil || err != nil {
		t.Errorf("minimal config: got %+v, %v", f, err)
	}
}

func TestProbeOPANotOpen(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"token auth", 401, `{"code":"unauthorized","message":"request rejected by administrative policy"}`},
		{"forbidden", 403, opaConfig},
		{"old opa", 404, `{"code":"resource_not_found","message":"..."}`},
		{"empty", 200, `{}`},
		{"empty result", 200, `{"result":{}}`},
		{"no labels", 200, `{"result":{"default_decision":"/system/main"}}`},
		{"no version", 200, `{"result":{"labels":{"id":"a"},"default_decision":"/system/main"}}`},
		{"no id", 200, `{"result":{"labels":{"version":"1"},"default_decision":"/system/main"}}`},
		{"no decisions", 200, `{"result":{"labels":{"id":"a","version":"1"}}}`},
		{"other config api", 200, `{"labels":{"id":"a","version":"1"},"default_decision":"x"}`},
		{"result array", 200, `{"result":[]}`},
		{"html", 200, `<html>config</html>`},
	} {
		f, err := probeOPA(context.Background(), testEnv(t), jsonServer(t, "/v1/config", c.status, c.body))
		if f != nil || err != nil {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
	}
}
