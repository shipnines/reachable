package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeKiali(t *testing.T) {
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uris = append(uris, r.Method+" "+r.URL.RequestURI())
		if r.URL.Path != "/kiali/api/auth/info" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"strategy":"anonymous","authorizationEndpoint":"","logoutEndpoint":"",` +
			`"sessionInfo":{"username":"anonymous","expiresOn":""}}`))
	}))
	defer srv.Close()
	f, err := probeKiali(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
	if err != nil || f == nil || f.ID != "network.unauth_services.kiali" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if len(uris) != 1 || uris[0] != "GET /kiali/api/auth/info" {
		t.Errorf("requests %v", uris)
	}
}

func TestProbeKialiProtected(t *testing.T) {
	const path = "/kiali/api/auth/info"
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"token", 200, `{"strategy":"token","sessionInfo":{}}`},
		{"openid", 200, `{"strategy":"openid","authorizationEndpoint":"https://idp/auth"}`},
		{"openshift", 200, `{"strategy":"openshift"}`},
		{"header", 200, `{"strategy":"header"}`},
		{"uppercase", 200, `{"strategy":"Anonymous"}`},
		{"empty", 200, `{}`},
		{"proxy 401", 401, `{"strategy":"anonymous"}`},
		{"not found", 404, `{"strategy":"anonymous"}`},
		{"array", 200, `[]`},
		{"html", 200, `<html>anonymous</html>`},
	} {
		f, err := probeKiali(context.Background(), testEnv(t), jsonServer(t, path, c.status, c.body))
		if f != nil || err != nil {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
	}
}
