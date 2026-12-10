package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeCICD(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name   string
		probe  probeFn
		path   string
		body   string
		id     string
		sev    check.Severity
		secret string
	}{
		{"registry", probeDockerRegistry, "/v2/_catalog", `{"repositories":["secret-repo/api"]}`, "network.unauth_services.docker_registry", check.High, "secret-repo"},
		{"registry empty", probeDockerRegistry, "/v2/_catalog", `{"repositories":[]}`, "network.unauth_services.docker_registry", check.High, ""},
		{"harbor", probeHarbor, "/api/v2.0/projects", `[{"project_id":1,"name":"secret-proj","metadata":{"public":"true"}}]`, "network.unauth_services.harbor_public", check.Medium, "secret-proj"},
		{"nexus", probeNexus, "/service/rest/v1/repositories", `[{"name":"secret-maven","format":"maven2","type":"hosted"}]`, "network.unauth_services.nexus", check.Medium, "secret-maven"},
		{"prefect", probePrefect, "/api/admin/version", `"3.1.4"`, "network.unauth_services.prefect", check.Critical, ""},
		{"prefect 2", probePrefect, "/api/admin/version", `"2.20.16+12.g3e9a1b2"`, "network.unauth_services.prefect", check.Critical, ""},
		{"argo rollouts", probeArgoRollouts, "/api/v1/version", `{"rolloutsVersion":"v1.7.2+59e5bd3"}`, "network.unauth_services.argo_rollouts", check.High, ""},
		{"airflow", probeAirflow, "/api/v1/dags", `{"dags":[{"dag_id":"secret-dag"}],"total_entries":1}`, "network.unauth_services.airflow", check.Critical, "secret-dag"},
		{"tekton", probeTektonDashboard, "/apis/tekton.dev", `{"kind":"APIGroup","apiVersion":"v1","name":"tekton.dev","versions":[{"groupVersion":"tekton.dev/v1"}]}`, "network.unauth_services.tekton_dashboard", check.High, ""},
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
			if f.Title == "" || f.Impact == "" || f.Remediation == "" {
				t.Errorf("missing text fields: %+v", f)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
			for _, other := range []string{`<html>other app</html>`, `{"status":"ok"}`, `[]`, `[{"id":1}]`} {
				addr, _ := httpFixture(t, tc.path, http.StatusOK, other)
				if f, _ := tc.probe(context.Background(), env, addr); f != nil {
					t.Errorf("unrelated 200 %q reported: %+v", other, f)
				}
			}
			locked, _ := httpFixture(t, "/nothing-open", http.StatusOK, tc.body)
			if f, _ := tc.probe(context.Background(), env, locked); f != nil {
				t.Errorf("401 reported: %+v", f)
			}
		})
	}
}

func TestProbeArgoWorkflows(t *testing.T) {
	argo := func(workflowsStatus int, paths *[]string) string {
		return httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
			*paths = append(*paths, r.URL.Path)
			if r.Header.Get("Authorization") != "" || r.Method != http.MethodGet {
				t.Errorf("unexpected request %s auth=%q", r.Method, r.Header.Get("Authorization"))
			}
			switch r.URL.Path {
			case "/api/v1/version":
				w.Write([]byte(`{"version":"v3.5.5","buildDate":"2024","gitCommit":"abc","platform":"linux/amd64"}`))
			case "/api/v1/workflows/":
				w.WriteHeader(workflowsStatus)
				w.Write([]byte(`{"items":[{"spec":{"arguments":{"parameters":[{"name":"token","value":"s3cr3t"}]}}}]}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
	}
	env := testEnv(t)
	var paths []string
	f, err := probeArgoWorkflows(context.Background(), env, argo(http.StatusOK, &paths))
	if err != nil || f == nil || f.ID != "network.unauth_services.argo_workflows" || f.Severity != check.Critical {
		t.Fatalf("open: %+v %v (paths %v)", f, err, paths)
	}
	if strings.Contains(f.Evidence, "s3cr3t") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	if f, _ := probeArgoWorkflows(context.Background(), env, argo(http.StatusUnauthorized, &paths)); f != nil {
		t.Errorf("client auth mode (401) reported: %+v", f)
	}
	other, _ := httpFixture(t, "/api/v1/version", http.StatusOK, `{"version":"1.0"}`)
	if f, _ := probeArgoWorkflows(context.Background(), env, other); f != nil {
		t.Errorf("non-Argo reported: %+v", f)
	}
}

// Harbor with no public projects returns an empty list: nothing to report.
func TestProbeHarborNoPublicProjects(t *testing.T) {
	addr, _ := httpFixture(t, "/api/v2.0/projects", http.StatusOK, `[]`)
	if f, _ := probeHarbor(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("empty project list reported: %+v", f)
	}
}

// Airflow 3 removed /api/v1 (404) and serves the DAG list under /api/v2.
func TestProbeAirflow3(t *testing.T) {
	airflow3 := func(v2Status int, requested *[]string) string {
		return httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
			*requested = append(*requested, r.URL.Path)
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
				t.Errorf("unexpected request %s auth=%q", r.Method, r.Header.Get("Authorization"))
			}
			switch r.URL.Path {
			case "/api/v2/dags":
				w.WriteHeader(v2Status)
				_, _ = w.Write([]byte(`{"dags":[{"dag_id":"secret-dag"}],"total_entries":1}`))
			default:
				http.NotFound(w, r)
			}
		})
	}
	var paths []string
	f, err := probeAirflow(context.Background(), testEnv(t), airflow3(http.StatusOK, &paths))
	if err != nil || f == nil || f.ID != "network.unauth_services.airflow" {
		t.Fatalf("airflow 3 open: %+v %v (requested %v)", f, err, paths)
	}
	if !strings.Contains(f.Evidence, "/api/v2/dags") || strings.Contains(f.Evidence, "secret-dag") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	paths = nil
	if f, _ := probeAirflow(context.Background(), testEnv(t), airflow3(http.StatusUnauthorized, &paths)); f != nil {
		t.Errorf("airflow 3 with auth reported: %+v", f)
	}
	// Airflow 2 with auth: 401 on v1, v2 is not asked.
	paths = nil
	addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.WriteHeader(http.StatusUnauthorized)
	})
	if f, _ := probeAirflow(context.Background(), testEnv(t), addr); f != nil || len(paths) != 1 {
		t.Errorf("airflow 2 locked: finding %+v, requests %v", f, paths)
	}
}

// A Nexus with hundreds of repositories answers with more than the read
// limit; the cut list must still be recognised.
func TestProbeNexusLongList(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; b.Len() < 2*probeBodyLimit; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name":"secret-repo-%d","format":"maven2","type":"hosted","url":"http://nexus/repository/r%d","attributes":{}}`, i, i)
	}
	b.WriteString("]")
	addr, _ := httpFixture(t, "/service/rest/v1/repositories", http.StatusOK, b.String())
	f, err := probeNexus(context.Background(), testEnv(t), addr)
	if err != nil || f == nil {
		t.Fatalf("long list not recognised: %+v %v", f, err)
	}
	if !strings.Contains(f.Evidence, "at least") || strings.Contains(f.Evidence, "secret-repo") {
		t.Errorf("evidence = %q", f.Evidence)
	}
}

func TestProbeArgoRolloutsRegistered(t *testing.T) {
	found := false
	for _, p := range probes {
		if p.name == "argo-rollouts" {
			found = containsInt(p.ports, 3100)
		}
	}
	if !found {
		t.Error("argo-rollouts not registered on 3100")
	}
	// Other version documents are not Argo Rollouts.
	for _, body := range []string{`{"Version":"v3.5.0"}`, `{"rolloutsVersion":""}`, `{"version":"v1.7.2"}`} {
		addr, _ := httpFixture(t, "/api/v1/version", http.StatusOK, body)
		if f, _ := probeArgoRollouts(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
}

// Bare JSON strings that are not a Prefect 2/3 version are not Prefect.
func TestProbePrefectShapes(t *testing.T) {
	for _, body := range []string{`"ok"`, `""`, `"1.4.0"`, `"3"`, `3.1`, `{"version":"3.1.4"}`, `"3.x"`} {
		addr, _ := httpFixture(t, "/api/admin/version", http.StatusOK, body)
		if f, _ := probePrefect(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
	found := false
	for _, p := range probes {
		if p.name == "prefect" {
			found = containsInt(p.ports, 4200)
		}
	}
	if !found {
		t.Error("prefect not registered on 4200")
	}
}

// Portainer is reported only for the "no administrator" 404 of a fresh
// instance, over plain HTTP (9000) or TLS (9443).
func TestProbePortainer(t *testing.T) {
	fresh := `{"message":"No administrator account found inside the database","details":"Object not found inside the database"}`
	addr, auth := httpFixture(t, "/api/users/admin/check", http.StatusNotFound, fresh)
	f, err := probePortainer(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.portainer_uninitialized" || f.Severity != check.Critical {
		t.Fatalf("fresh instance: %+v %v", f, err)
	}
	if strings.Contains(f.Evidence, "Object not found") || atomic.LoadInt32(auth) != 0 {
		t.Errorf("evidence %q, auth %d", f.Evidence, atomic.LoadInt32(auth))
	}
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/users/admin/check" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(fresh))
	}))
	defer tlsSrv.Close()
	tenv := testEnv(t)
	tenv.InsecureHTTP = tlsSrv.Client()
	if f, err := probePortainer(context.Background(), tenv, strings.TrimPrefix(tlsSrv.URL, "https://")); f == nil || !strings.HasPrefix(f.Evidence, "https://") {
		t.Errorf("TLS port: %+v %v", f, err)
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{http.StatusNoContent, ""}, // admin exists
		{http.StatusNotFound, `404 page not found`},
		{http.StatusNotFound, `{"message":"Not found"}`},
		{http.StatusOK, fresh},
		{http.StatusNotFound, `{"error":"No administrator account found"}`},
	} {
		addr, _ := httpFixture(t, "/api/users/admin/check", tc.status, tc.body)
		if f, _ := probePortainer(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %q reported: %+v", tc.status, tc.body, f)
		}
	}
}
