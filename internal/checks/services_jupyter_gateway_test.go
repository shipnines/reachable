package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

type fixedReply struct {
	status int
	body   string
}

func routesServer(t *testing.T, routes map[string]fixedReply) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(rep.status)
		_, _ = w.Write([]byte(rep.body))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

const gatewaySpecs = `{"default":"python3","kernelspecs":{"python3":{"name":"python3","spec":{"argv":["python","-m","ipykernel_launcher","-f","{connection_file}"],` +
	`"env":{"SECRET_TOKEN":"secret-value"},"display_name":"Python 3","language":"python"},"resources":{}},` +
	`"spark_python_k8s":{"name":"spark_python_k8s","spec":{"argv":[],"display_name":"Spark - Python (Kubernetes Mode)","language":"python"},"resources":{}}}}`

func TestProbeJupyterGateway(t *testing.T) {
	addr := routesServer(t, map[string]fixedReply{
		"/api/kernels":     {http.StatusForbidden, `{"reason":"Forbidden","message":""}`},
		"/api/kernelspecs": {http.StatusOK, gatewaySpecs},
	})
	f, err := probeJupyter(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.jupyter" || f.Severity != check.Critical {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "2 kernel spec(s)") || !strings.Contains(f.Title, "gateway") ||
		strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "spark") {
		t.Errorf("finding %+v", f)
	}
}

func TestProbeJupyterGatewayLocked(t *testing.T) {
	for name, specs := range map[string]fixedReply{
		"server with token":   {http.StatusForbidden, `{"message":"Forbidden"}`},
		"gateway with token":  {http.StatusUnauthorized, `{"reason":"Unauthorized"}`},
		"empty object":        {http.StatusOK, `{}`},
		"no default":          {http.StatusOK, `{"kernelspecs":{"python3":{"name":"python3","spec":{}}}}`},
		"no specs":            {http.StatusOK, `{"default":"python3","kernelspecs":{}}`},
		"spec without spec":   {http.StatusOK, `{"default":"python3","kernelspecs":{"python3":{"name":"python3"}}}`},
		"specs not an object": {http.StatusOK, `{"default":"python3","kernelspecs":["python3"]}`},
		"null spec":           {http.StatusOK, `{"default":"python3","kernelspecs":{"python3":null}}`},
	} {
		addr := routesServer(t, map[string]fixedReply{
			"/api/kernels":     {http.StatusForbidden, `{"message":"Forbidden"}`},
			"/api/kernelspecs": specs,
		})
		if f, _ := probeJupyter(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
	}
	// Kernel specs are only asked for after a 403 on /api/kernels.
	addr := routesServer(t, map[string]fixedReply{
		"/api/kernels":     {http.StatusNotFound, `not found`},
		"/api/kernelspecs": {http.StatusOK, gatewaySpecs},
	})
	if f, _ := probeJupyter(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("404 on /api/kernels: unexpected finding %+v", f)
	}
}
