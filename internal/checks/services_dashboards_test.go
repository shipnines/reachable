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

func TestProbeDashboards(t *testing.T) {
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
		{"grafana", probeGrafana, "/api/datasources", `[{"id":1,"orgId":1,"name":"prod-db","type":"postgres","access":"proxy","url":"postgres://secret-host:5432"}]`, "network.unauth_services.grafana", check.High, "secret-host"},
		{"argocd", probeArgoCD, "/api/v1/applications", `{"metadata":{},"items":[{"metadata":{"name":"secret-app"}}]}`, "network.unauth_services.argocd", check.High, "secret-app"},
		{"jenkins", probeJenkins, "/api/json", `{"_class":"hudson.model.Hudson","jobs":[{"name":"secret-job"}]}`, "network.unauth_services.jenkins", check.High, "secret-job"},
		{"kibana", probeKibana, "/api/status", `{"name":"secret-kibana","version":{"number":"8.13.0"},"status":{"overall":{"level":"available"}}}`, "network.unauth_services.kibana", check.Medium, "secret-kibana"},
		{"ttyd", probeTTYd, "/token", `{"token": ""}`, "network.unauth_services.ttyd", check.Critical, `{"token"`},
		{"k8s-dashboard", probeK8sDashboard, "/api/v1/login/status", `{"tokenPresent":false,"headerPresent":false,"httpsMode":true,"impersonationPresent":false,"impersonatedUser":"secret-user"}`, "network.unauth_services.k8s_dashboard", check.Medium, "secret-user"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			addr, auth := httpFixture(t, tc.path, http.StatusOK, tc.body)
			f, err := tc.probe(context.Background(), env, addr)
			if err != nil || f == nil || f.ID != tc.id || f.Severity != tc.sev {
				t.Fatalf("open: %+v %v", f, err)
			}
			if strings.Contains(f.Evidence, tc.secret) {
				t.Errorf("response body leaked into evidence: %q", f.Evidence)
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
			other, _ := httpFixture(t, tc.path, http.StatusOK, `<html>some other app</html>`)
			if f, _ := tc.probe(context.Background(), env, other); f != nil {
				t.Errorf("unrelated 200 reported: %+v", f)
			}
		})
	}
}

func TestProbeGrafanaCountsDataSources(t *testing.T) {
	env := testEnv(t)
	addr, _ := httpFixture(t, "/api/datasources", http.StatusOK, `[{"id":1,"orgId":1,"type":"prometheus","access":"proxy"},{"id":2,"orgId":1,"type":"loki","access":"proxy"}]`)
	f, _ := probeGrafana(context.Background(), env, addr)
	if f == nil || !strings.Contains(f.Evidence, "2 data source") {
		t.Fatalf("got %+v", f)
	}
}

// Argo CD: applications visible to the anonymous user are counted (also
// in a list cut at the read limit); anonymous access with nothing visible
// is reported lower; other shapes are not Argo CD.
// Grafana: data source entries need orgId, type and access; an empty list
// counts only when /api/health confirms Grafana.
func TestProbeGrafanaShapes(t *testing.T) {
	fixture := func(list, health string) string {
		return httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/datasources":
				w.Write([]byte(list))
			case r.URL.Path == "/api/health" && health != "":
				w.Write([]byte(health))
			default:
				http.NotFound(w, r)
			}
		})
	}
	health := `{"commit":"abc","database":"ok","version":"11.3.0"}`
	for _, tc := range []struct{ name, list, health, want string }{
		{"empty, Grafana health", `[]`, health, "(0 data source(s))"},
		{"one", `[{"id":1,"orgId":1,"type":"postgres","access":"proxy"}]`, "", "(1 data source(s))"},
	} {
		f, err := probeGrafana(context.Background(), testEnv(t), fixture(tc.list, tc.health))
		if err != nil || f == nil || !strings.Contains(f.Evidence, tc.want) {
			t.Errorf("%s: got %+v %v", tc.name, f, err)
		}
	}
	for _, tc := range []struct{ name, list, health string }{
		{"empty, no health", `[]`, ""},
		{"empty, other health", `[]`, `{"status":"UP"}`},
		{"not data sources", `[{"id":1,"name":"x"}]`, health},
		{"not objects", `[1,2,3]`, health},
		{"not a list", `{"datasources":[]}`, health},
	} {
		if f, _ := probeGrafana(context.Background(), testEnv(t), fixture(tc.list, tc.health)); f != nil {
			t.Errorf("%s reported: %+v", tc.name, f)
		}
	}
}

func TestProbeArgoCDApplications(t *testing.T) {
	app := func(i int) string {
		return fmt.Sprintf(`{"metadata":{"name":"secret-app-%d","namespace":"argocd"},"spec":{"source":{"repoURL":"https://git.example/secret-repo","path":"deploy","targetRevision":"HEAD"},"destination":{"server":"https://kubernetes.default.svc","namespace":"shop"},"project":"default"},"status":{"sync":{"status":"Synced"},"health":{"status":"Healthy"}}}`, i)
	}
	var many []string
	for i := 0; len(strings.Join(many, ",")) < 2*probeBodyLimit; i++ {
		many = append(many, app(i))
	}
	for _, tc := range []struct {
		name, body, want string
		sev              check.Severity
	}{
		{"two", `{"metadata":{"resourceVersion":"1"},"items":[` + app(1) + `,` + app(2) + `]}`, "(2 application(s)); names not recorded", check.High},
		{"cut", `{"metadata":{},"items":[` + strings.Join(many, ",") + `]}`, "(at least ", check.High},
		{"none visible", `{"metadata":{"resourceVersion":"7"},"items":null}`, "(no applications visible)", check.Medium},
		{"none, empty list", `{"metadata":{},"items":[]}`, "(no applications visible)", check.Medium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := httpFixture(t, "/api/v1/applications", http.StatusOK, tc.body)
			f, err := probeArgoCD(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.argocd" || f.Severity != tc.sev {
				t.Fatalf("got %+v %v", f, err)
			}
			if !strings.Contains(f.Evidence, tc.want) || strings.Contains(f.Evidence, "secret-") {
				t.Errorf("evidence = %q", f.Evidence)
			}
		})
	}
	for _, other := range []string{
		`{"items":[]}`,                      // no metadata
		`{"metadata":{},"items":{}}`,        // not a list
		`{"metadata":{},"items":[1,2]}`,     // not objects
		`{"metadata":{},"items":[{"a":1}]}`, // no metadata per item
		`{"metadata":null,"items":null}`,
		`{"metadata":{},"items":null,"error":"x"}`,
		`{"error":"no session information","code":16}`,
	} {
		addr, _ := httpFixture(t, "/api/v1/applications", http.StatusOK, other)
		if f, _ := probeArgoCD(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %s reported: %+v", other, f)
		}
	}
}

func TestProbeArgoCDOverTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/applications" {
			w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"a"}}]}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	env := testEnv(t)
	env.InsecureHTTP = srv.Client()
	f, err := probeArgoCD(context.Background(), env, strings.TrimPrefix(srv.URL, "https://"))
	if err != nil || f == nil || !strings.HasPrefix(f.Evidence, "https://") {
		t.Fatalf("got %+v %v", f, err)
	}
}

// A TLS-only server answers a plain-HTTP request with 400 ("Client sent an
// HTTP request to an HTTPS server" from Go, similar text from nginx and
// Apache). That reply must not stop the probe from retrying over https.
func TestHTTPFirstProbesFallBackOnTLSOnlyPort(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name  string
		probe probeFn
		path  string
		body  string
		id    string
	}{
		{"grafana", probeGrafana, "/api/datasources", `[{"id":1,"orgId":1,"type":"loki","access":"proxy"}]`, "network.unauth_services.grafana"},
		{"jenkins", probeJenkins, "/api/json", `{"_class":"hudson.model.Hudson"}`, "network.unauth_services.jenkins"},
		{"kibana", probeKibana, "/api/status", `{"version":{"number":"8.13.0"},"status":{}}`, "network.unauth_services.kibana"},
		{"elasticsearch", probeElasticsearch, "/", `{"cluster_name":"c"}`, "network.unauth_services.elasticsearch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tc.path {
					w.Write([]byte(tc.body))
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer srv.Close()
			env := testEnv(t)
			env.InsecureHTTP = srv.Client()
			f, err := tc.probe(context.Background(), env, strings.TrimPrefix(srv.URL, "https://"))
			if err != nil || f == nil || f.ID != tc.id || !strings.Contains(f.Evidence, "https://") {
				t.Fatalf("got %+v %v", f, err)
			}
		})
	}
}

func TestPlainHTTPToTLSPort(t *testing.T) {
	cases := []struct {
		code int
		body string
		want bool
	}{
		{400, "Client sent an HTTP request to an HTTPS server.\n", true},
		{400, "<html><center>The plain HTTP request was sent to HTTPS port</center></html>", true},
		{400, "You're speaking plain HTTP to an SSL-enabled server port.", true},
		{400, `{"error":"bad request"}`, false},
		{200, "https://example", false},
		{401, "Client sent an HTTP request to an HTTPS server.", false},
	}
	for _, tc := range cases {
		if got := plainHTTPToTLSPort(tc.code, tc.body); got != tc.want {
			t.Errorf("plainHTTPToTLSPort(%d, %q) = %v", tc.code, tc.body, got)
		}
	}
}

func fakeVault(t *testing.T, healthCode int, sealed, mountsOpen bool) (string, *int32) {
	t.Helper()
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		if r.Header.Get("X-Vault-Token") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("probe sent a token")
		}
		switch r.URL.Path {
		case "/v1/sys/health":
			w.WriteHeader(healthCode)
			if sealed {
				w.Write([]byte(`{"initialized":true,"sealed":true,"standby":true,"version":"1.17.2"}`))
			} else {
				w.Write([]byte(`{"initialized":true,"sealed":false,"standby":false,"version":"1.17.2","cluster_name":"vault-secret-cluster"}`))
			}
		case "/v1/sys/mounts":
			if mountsOpen {
				w.Write([]byte(`{"secret/":{"type":"kv","description":"secret-desc"}}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"errors":["permission denied"]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), &requests
}

func TestProbeVault(t *testing.T) {
	env := testEnv(t)

	addr, _ := fakeVault(t, http.StatusOK, false, true)
	f, err := probeVault(context.Background(), env, addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.vault" || f.Severity != check.Critical {
		t.Fatalf("open mounts: %+v %v", f, err)
	}
	if strings.Contains(f.Evidence, "secret-desc") || strings.Contains(f.Evidence, "kv") {
		t.Errorf("mount data leaked: %q", f.Evidence)
	}

	addr, n := fakeVault(t, http.StatusOK, false, false)
	f, _ = probeVault(context.Background(), env, addr)
	if f == nil || f.ID != "network.unauth_services.vault_reachable" || f.Severity != check.Info {
		t.Fatalf("locked vault: %+v", f)
	}
	if !strings.Contains(f.Evidence, "unsealed") || !strings.Contains(f.Evidence, "1.17.2") || strings.Contains(f.Evidence, "secret-cluster") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	if got := atomic.LoadInt32(n); got != 2 {
		t.Errorf("sent %d HTTP requests, want 2 (health + mounts)", got)
	}

	addr, _ = fakeVault(t, 503, true, false)
	f, _ = probeVault(context.Background(), env, addr)
	if f == nil || !strings.Contains(f.Evidence, "sealed") || !strings.Contains(f.Evidence, "503") {
		t.Fatalf("sealed vault: %+v", f)
	}

	notVault, _ := httpFixture(t, "/v1/sys/health", http.StatusOK, `{"status":"ok"}`)
	if f, _ := probeVault(context.Background(), env, notVault); f != nil {
		t.Fatalf("non-vault reported: %+v", f)
	}
}

func TestDashboardProbesRegistered(t *testing.T) {
	want := map[string]int{"grafana": 3000, "argocd": 8080, "jenkins": 8080, "kibana": 5601, "k8s-dashboard": 8443, "vault": 8200}
	for _, p := range probes {
		if port, ok := want[p.name]; ok {
			if !containsInt(p.ports, port) {
				t.Errorf("%s not on port %d", p.name, port)
			}
			delete(want, p.name)
		}
	}
	if len(want) != 0 {
		t.Errorf("probes not registered: %v", want)
	}
}

// Generic /api/status endpoints (port 80 gets the Kibana probe) are not
// Kibana.
func TestProbeKibanaIgnoresOtherStatusAPIs(t *testing.T) {
	env := testEnv(t)
	for _, body := range []string{
		`{"status":"ok","version":"1.4.2"}`,
		`{"status":{"db":"up"},"version":"2.0"}`,
		`{"version":{"number":""},"status":{}}`,
		`{"version":{"number":"8.13.0"},"status":"green"}`,
	} {
		addr, _ := httpFixture(t, "/api/status", http.StatusOK, body)
		if f, _ := probeKibana(context.Background(), env, addr); f != nil {
			t.Errorf("%s reported as Kibana: %+v", body, f)
		}
	}
}

// Vault's version string comes from the server; it must not break the
// one-line evidence.
func TestProbeVaultVersionOneLine(t *testing.T) {
	addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/health" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Write([]byte(`{"initialized":true,"sealed":false,"version":"1.15.0\n## injected\u001b[2J"}`))
	})
	f, err := probeVault(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.vault_reachable" {
		t.Fatalf("vault: %+v %v", f, err)
	}
	if strings.ContainsAny(f.Evidence, "\r\n\x1b") || !strings.Contains(f.Evidence, "1.15.0## injected") {
		t.Errorf("evidence %q", f.Evidence)
	}
}

func TestProbeWeaveScope(t *testing.T) {
	addr, auth := httpFixture(t, "/api", http.StatusOK, `{"id":"3f1c","version":"1.13.2","hostname":"secret-node-7","plugins":[],"capabilities":{"report_persistence":false}}`)
	f, err := probeWeaveScope(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.weave_scope" || f.Severity != check.Critical {
		t.Fatalf("open: %+v %v", f, err)
	}
	if strings.Contains(f.Evidence, "secret-node") || !strings.Contains(f.Evidence, "Weave Scope 1.13.2") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if atomic.LoadInt32(auth) != 0 {
		t.Errorf("probe sent credentials")
	}
	for _, body := range []string{`{"id":"a","version":"1"}`, `{"version":"1","hostname":"h"}`, `{"id":"a","hostname":"h"}`, `[]`, `<html>scope</html>`} {
		addr, _ := httpFixture(t, "/api", http.StatusOK, body)
		if f, _ := probeWeaveScope(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
	locked, _ := httpFixture(t, "/nothing-open", http.StatusOK, "")
	if f, _ := probeWeaveScope(context.Background(), testEnv(t), locked); f != nil {
		t.Errorf("401 reported: %+v", f)
	}
	for _, p := range probes {
		if p.name == "weave-scope" && !containsInt(p.ports, 4040) {
			t.Errorf("weave-scope not on 4040: %v", p.ports)
		}
	}
}

// ttyd is reported only for the exact empty-token reply; a token (which
// is a credential) is never reported or recorded.
func TestProbeTTYdShapes(t *testing.T) {
	for _, body := range []string{
		`{"token":"dXNlcjpzZWNyZXQ="}`,
		`{"token":null}`,
		`{"token":"","user":"x"}`,
		`{}`,
		`"token"`,
		`<html>ttyd - Terminal</html>`,
	} {
		addr, _ := httpFixture(t, "/token", http.StatusOK, body)
		if f, _ := probeTTYd(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
	addr, _ := httpFixture(t, "/token", http.StatusUnauthorized, `{"token":""}`)
	if f, _ := probeTTYd(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("401 reported: %+v", f)
	}
}
