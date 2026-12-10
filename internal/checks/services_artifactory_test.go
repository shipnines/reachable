package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeArtifactory(t *testing.T) {
	body := `[{"key":"secret-libs-release","type":"LOCAL","url":"http://art/artifactory/secret-libs-release","packageType":"Maven"},` +
		`{"key":"docker-remote","type":"REMOTE","url":"https://registry-1.docker.io/","packageType":"Docker"}]`
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uris = append(uris, r.Method+" "+r.URL.RequestURI())
		if r.URL.Path != "/artifactory/api/repositories" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	f, err := probeArtifactory(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
	if err != nil || f == nil || f.ID != "network.unauth_services.artifactory" || f.Severity != check.Medium {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(2 repositories)") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if len(uris) != 1 || uris[0] != "GET /artifactory/api/repositories" {
		t.Errorf("requests %v", uris)
	}
}

func TestProbeArtifactoryNotOpen(t *testing.T) {
	const path = "/artifactory/api/repositories"
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"anonymous off", 401, `{"errors":[{"status":401,"message":"Authentication is required"}]}`},
		{"forbidden", 403, `[{"key":"a","type":"LOCAL","url":"u"}]`},
		{"no readable repositories", 200, `[]`},
		{"nexus shape", 200, `[{"name":"maven-releases","format":"maven2","type":"hosted","url":"u"}]`},
		{"no url", 200, `[{"key":"a","type":"LOCAL"}]`},
		{"one bad element", 200, `[{"key":"a","type":"LOCAL","url":"u"},{"name":"b"}]`},
		{"object", 200, `{"key":"a","type":"LOCAL","url":"u"}`},
		{"html", 200, `<html>Artifactory</html>`},
	} {
		f, err := probeArtifactory(context.Background(), testEnv(t), jsonServer(t, path, c.status, c.body))
		if f != nil || err != nil {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
	}
}
