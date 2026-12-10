package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// dagsterMu guards the request logs written by test servers.
var dagsterMu sync.Mutex

func dagsterServer(t *testing.T, routes map[string]string) (string, *[]string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dagsterMu.Lock()
		paths = append(paths, r.URL.Path)
		dagsterMu.Unlock()
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), &paths
}

func TestProbeDagster(t *testing.T) {
	for name, c := range map[string]struct {
		routes   map[string]string
		version  string
		requests int
	}{
		"webserver": {map[string]string{"/server_info": `{"dagster_webserver_version":"1.9.3","dagster_version":"1.9.3","dagster_graphql_version":"1.9.3"}`}, "Dagster 1.9.3", 1},
		"dev build": {map[string]string{"/server_info": `{"dagster_webserver_version":"1!0+dev","dagster_version":"1!0+dev","dagster_graphql_version":"1!0+dev"}`}, "Dagster 1!0+dev", 1},
		"old dagit": {map[string]string{"/dagit_info": `{"dagit_version":"1.1.20","dagster_version":"1.1.20","dagster_graphql_version":"1.1.20"}`}, "Dagster 1.1.20", 2},
	} {
		addr, paths := dagsterServer(t, c.routes)
		f, err := probeDagster(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.dagster" || f.Severity != check.High {
			t.Fatalf("%s: got %+v, %v", name, f, err)
		}
		if !strings.Contains(f.Evidence, c.version) {
			t.Errorf("%s: evidence %q", name, f.Evidence)
		}
		if len(*paths) != c.requests {
			t.Errorf("%s: requests %v", name, *paths)
		}
	}
}

func TestProbeDagsterLookalikes(t *testing.T) {
	for _, body := range []string{
		`{}`, `[]`, `null`, `{"status":"ok"}`,
		`{"dagster_webserver_version":"1.9.3","dagster_version":"1.9.3"}`,
		`{"dagster_webserver_version":"1.9.3","dagster_graphql_version":"1.9.3"}`,
		`{"dagster_webserver_version":"","dagster_version":"1.9.3","dagster_graphql_version":"x"}`,
		`{"dagster_webserver_version":"1.9.3","dagster_version":"1.9.3\nInjected","dagster_graphql_version":"x"}`,
		`{"dagster_webserver_version":"v1.9","dagster_version":"v1.9","dagster_graphql_version":"x"}`,
		`{"dagster_webserver_version":1,"dagster_version":"1.9.3","dagster_graphql_version":"x"}`,
	} {
		addr, _ := dagsterServer(t, map[string]string{"/server_info": body})
		if f, _ := probeDagster(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: unexpected finding %+v", body, f)
		}
	}
	// A 401/403 on /server_info is not followed by /dagit_info.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/server_info" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	if f, _ := probeDagster(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://")); f != nil {
		t.Errorf("401: unexpected finding %+v", f)
	}
	// Grafana on 3000 answers neither path.
	addr, paths := dagsterServer(t, map[string]string{"/api/health": `{"database":"ok","version":"11.0.0"}`})
	if f, _ := probeDagster(context.Background(), testEnv(t), addr); f != nil || len(*paths) != 2 {
		t.Errorf("grafana: %+v, requests %v", f, *paths)
	}
}
