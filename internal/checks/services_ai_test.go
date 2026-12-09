package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rsk0-app/reachable/internal/check"
)

func TestProbeAIServices(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name   string
		probe  probeFn
		path   string
		body   string
		id     string
		sev    check.Severity
		secret string
		count  string
	}{
		{"ollama", probeOllama, "/api/tags", `{"models":[{"name":"secret-model:7b"},{"name":"b"}]}`, "network.unauth_services.ollama", check.High, "secret-model", "(2 model(s))"},
		{"ollama empty", probeOllama, "/api/tags", `{"models":[]}`, "network.unauth_services.ollama", check.High, "", "(0 model(s))"},
		{"openai", probeOpenAICompat, "/v1/models", `{"object":"list","data":[{"id":"secret-llama","object":"model"}]}`, "network.unauth_services.openai_api", check.Medium, "secret-llama", "(1 model(s))"},
		{"jupyter", probeJupyter, "/api/kernels", `[{"id":"k1","name":"python3","execution_state":"secret-state"}]`, "network.unauth_services.jupyter", check.Critical, "secret-state", "(1 running kernel(s))"},
		{"jupyter idle", probeJupyter, "/api/kernels", `[]`, "network.unauth_services.jupyter", check.Critical, "", "(0 running kernel(s))"},
		{"mlflow", probeMLflow, "/api/2.0/mlflow/experiments/search", `{"experiments":[{"name":"secret-exp","artifact_location":"s3://b"}]}`, "network.unauth_services.mlflow", check.Medium, "secret-exp", ""},
		{"mlflow empty", probeMLflow, "/api/2.0/mlflow/experiments/search", `{}`, "network.unauth_services.mlflow", check.Medium, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			addr, auth := httpFixture(t, tc.path, http.StatusOK, tc.body)
			f, err := tc.probe(context.Background(), env, addr)
			if err != nil || f == nil || f.ID != tc.id || f.Severity != tc.sev {
				t.Fatalf("open: %+v %v", f, err)
			}
			if tc.secret != "" && strings.Contains(f.Evidence, tc.secret) {
				t.Errorf("response body leaked into evidence: %q", f.Evidence)
			}
			if !strings.Contains(f.Evidence, tc.count) {
				t.Errorf("evidence %q, want %q", f.Evidence, tc.count)
			}
			if f.Title == "" || f.Impact == "" || f.Remediation == "" {
				t.Errorf("missing text fields: %+v", f)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
			locked, _ := httpFixture(t, "/nothing-open", http.StatusOK, tc.body)
			if f, _ := tc.probe(context.Background(), env, locked); f != nil {
				t.Errorf("401 reported: %+v", f)
			}
			for _, other := range []string{`<html>some other app</html>`, `{"status":"ok","version":"1"}`} {
				addr, _ := httpFixture(t, tc.path, http.StatusOK, other)
				if f, _ := tc.probe(context.Background(), env, addr); f != nil {
					t.Errorf("unrelated 200 %q reported: %+v", other, f)
				}
			}
		})
	}
}

// Jupyter with a token answers 403; an OpenAI-style server with a key 401.
func TestProbeAIServicesLocked(t *testing.T) {
	env := testEnv(t)
	addr, _ := httpFixture(t, "/api/kernels", http.StatusForbidden, `{"message":"Forbidden"}`)
	if f, _ := probeJupyter(context.Background(), env, addr); f != nil {
		t.Errorf("jupyter 403 reported: %+v", f)
	}
	addr, _ = httpFixture(t, "/v1/models", http.StatusUnauthorized, `{"object":"list","data":[]}`)
	if f, _ := probeOpenAICompat(context.Background(), env, addr); f != nil {
		t.Errorf("openai 401 reported: %+v", f)
	}
}

func rayFixture(t *testing.T, jobsStatus int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected request %s auth=%q", r.Method, r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/api/version":
			w.Write([]byte(`{"version":"4","ray_version":"2.9.0","ray_commit":"abc"}`))
		case "/api/jobs/":
			w.WriteHeader(jobsStatus)
			// A body with a secret: it must never reach the evidence.
			w.Write([]byte(`[{"entrypoint":"python train.py","runtime_env":{"env_vars":{"AWS_SECRET_ACCESS_KEY":"s3cr3t"}}}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestProbeRay(t *testing.T) {
	env := testEnv(t)
	addr := rayFixture(t, http.StatusOK)
	f, err := probeRay(context.Background(), env, addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.ray" || f.Severity != check.Critical {
		t.Fatalf("open: %+v %v", f, err)
	}
	if strings.Contains(f.Evidence, "s3cr3t") || strings.Contains(f.Evidence, "train.py") || !strings.Contains(f.Evidence, "/api/jobs/ -> 200") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	locked := rayFixture(t, http.StatusUnauthorized)
	if f, _ := probeRay(context.Background(), env, locked); f != nil {
		t.Errorf("jobs 401 reported: %+v", f)
	}
	other, _ := httpFixture(t, "/api/version", http.StatusOK, `{"version":"1"}`)
	if f, _ := probeRay(context.Background(), env, other); f != nil {
		t.Errorf("non-Ray /api/version reported: %+v", f)
	}
}

func TestAIProbesRegistered(t *testing.T) {
	want := map[string]int{"ollama": 11434, "openai-api": 8000, "jupyter": 8888, "ray": 8265, "mlflow": 5000}
	for _, p := range probes {
		for _, port := range p.ports {
			if want[p.name] == port {
				delete(want, p.name)
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("probes not registered on their default ports: %v", want)
	}
}
