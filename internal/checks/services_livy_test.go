package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeLivy(t *testing.T) {
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uris = append(uris, r.Method+" "+r.URL.RequestURI())
		if r.URL.Path != "/sessions" {
			http.NotFound(w, r)
			return
		}
		// A server that ignores size= still must not leak session details.
		_, _ = w.Write([]byte(`{"from":0,"total":3,"sessions":[{"id":7,"owner":"secret-owner","proxyUser":"hdfs",` +
			`"kind":"pyspark","log":["token=secret-value"],"state":"idle"}]}`))
	}))
	defer srv.Close()
	f, err := probeLivy(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
	if err != nil || f == nil || f.ID != "network.unauth_services.livy" || f.Severity != check.Critical {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "3 interactive session(s)") || strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "hdfs") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if len(uris) != 1 || uris[0] != "GET /sessions?from=0&size=0" {
		t.Errorf("requests %v, want one GET of an empty session page", uris)
	}

	f, err = probeLivy(context.Background(), testEnv(t), jsonServer(t, "/sessions", 200, `{"from":0,"total":0,"sessions":[]}`))
	if err != nil || f == nil || !strings.Contains(f.Evidence, "0 interactive session(s)") {
		t.Fatalf("empty Livy: got %+v, %v", f, err)
	}
}

func TestProbeLivyNotOpen(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"kerberos", 401, `<html><body>Authentication required</body></html>`},
		{"proxy forbids", 403, `{"from":0,"total":1,"sessions":[]}`},
		{"not found", 404, `{"msg":"not found"}`},
		{"empty object", 200, `{}`},
		{"no sessions key", 200, `{"from":0,"total":1}`},
		{"sessions not array", 200, `{"from":0,"total":1,"sessions":{}}`},
		{"string total", 200, `{"from":0,"total":"1","sessions":[]}`},
		{"negative total", 200, `{"from":0,"total":-1,"sessions":[]}`},
		{"other offset", 200, `{"from":5,"total":9,"sessions":[]}`},
		{"more sessions than total", 200, `{"from":0,"total":0,"sessions":[{}]}`},
		{"generic list", 200, `{"items":[],"total":0}`},
		{"array", 200, `[]`},
		{"html", 200, `<html>sessions</html>`},
	} {
		f, err := probeLivy(context.Background(), testEnv(t), jsonServer(t, "/sessions", c.status, c.body))
		if f != nil || err != nil {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
	}
}
