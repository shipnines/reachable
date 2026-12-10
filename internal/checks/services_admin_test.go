package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeAdminEndpoints(t *testing.T) {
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
		{"envoy", probeEnvoyAdmin, "/server_info", `{"version":"abc/1.29.1","state":"LIVE","command_line_options":{"config_path":"/etc/secret-envoy.yaml"}}`, "network.unauth_services.envoy_admin", check.High, "secret-envoy"},
		{"istiod", probeIstiodDebug, "/debug/registryz", `[{"Attributes":{"Name":"secret-svc"},"hostname":"secret-svc.prod.svc.cluster.local"}]`, "network.unauth_services.istiod_debug", check.Medium, "secret-svc"},
		{"traefik", probeTraefikAPI, "/api/overview", `{"http":{"routers":{"total":3}},"tcp":{},"udp":{},"features":{"tracing":""},"providers":["secret-provider"]}`, "network.unauth_services.traefik_api", check.Medium, "secret-provider"},
		{"haproxy", probeHAProxyStats, "/stats", `<html><head><title>Statistics Report for HAProxy on secret-lb</title></head></html>`, "network.unauth_services.haproxy_stats", check.Low, "secret-lb"},
		{"actuator", probeSpringActuator, "/actuator", `{"_links":{"self":{"href":"http://secret-app/actuator"},"health":{},"env":{},"heapdump":{},"loggers":{}}}`, "network.unauth_services.spring_actuator", check.High, "secret-app"},
		{"linkerd", probeLinkerdAdmin, "/ready", "ready\n", "network.unauth_services.linkerd_admin", check.Info, ""},
		{"pushgateway", probePushgateway, "/api/v1/status", `{"status":"success","data":{"build_information":{"branch":"HEAD","buildUser":"secret-builder","version":"1.9.0"},"flags":{"persistence.file":"","persistence.interval":"5m0s","web.enable-admin-api":"false"},"start_time":"2026-12-01T00:00:00Z"}}`, "network.unauth_services.pushgateway", check.Medium, "secret-builder"},
		{"alertmanager", probeAlertmanager, "/api/v2/receivers", `[{"name":"secret-pager"},{"name":"null"}]`, "network.unauth_services.alertmanager", check.Medium, "secret-pager"},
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
			for _, other := range []string{`<html>other app</html>`, `{"status":"UP"}`, `[]`} {
				addr, _ := httpFixture(t, tc.path, http.StatusOK, other)
				if f, _ := tc.probe(context.Background(), env, addr); f != nil {
					t.Errorf("unrelated 200 %q reported: %+v", other, f)
				}
			}
		})
	}
}

// Actuator exposing only health/info is the recommended setup: quiet. The
// listing must never lead to requests for /env or /heapdump.
func TestProbeSpringActuatorSafe(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Write([]byte(`{"_links":{"self":{},"health":{},"info":{}}}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if f, _ := probeSpringActuator(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("health/info only reported: %+v", f)
	}
	exposed := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Write([]byte(`{"_links":{"env":{},"heapdump":{}}}`))
	})
	f, _ := probeSpringActuator(context.Background(), testEnv(t), exposed)
	if f == nil || !strings.Contains(f.Evidence, "listing env, heapdump") {
		t.Fatalf("got %+v", f)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range paths {
		if p != "/actuator" {
			t.Errorf("probe requested %s", p)
		}
	}
}

// HAProxy: the second path is tried only after a 404 on the first.
func TestProbeHAProxyStatsFallback(t *testing.T) {
	var asked int32
	addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&asked, 1)
		if r.URL.Path == "/haproxy" && r.URL.RawQuery == "stats" {
			w.Write([]byte("<title>Statistics Report for HAProxy</title>"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	f, _ := probeHAProxyStats(context.Background(), testEnv(t), addr)
	if f == nil || !strings.Contains(f.Evidence, "/haproxy?stats") || atomic.LoadInt32(&asked) != 2 {
		t.Fatalf("fallback: %+v asked=%d", f, asked)
	}
	atomic.StoreInt32(&asked, 0)
	locked, _ := httpFixture(t, "/stats", http.StatusUnauthorized, "")
	if f, _ := probeHAProxyStats(context.Background(), testEnv(t), locked); f != nil {
		t.Errorf("401 reported: %+v", f)
	}
}

func httpFixtureFunc(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// Jolokia and the Spring Cloud Gateway route API are reported on their
// own; shutdown/loggers alone are not.
func TestProbeSpringActuatorWritableEndpoints(t *testing.T) {
	for _, tc := range []struct {
		body string
		want string
	}{
		{`{"_links":{"self":{},"health":{},"jolokia":{}}}`, "listing jolokia"},
		{`{"_links":{"self":{},"health":{},"gateway":{}}}`, "listing gateway"},
		{`{"_links":{"self":{},"health":{},"loggers":{},"shutdown":{}}}`, ""},
	} {
		addr, _ := httpFixture(t, "/actuator", http.StatusOK, tc.body)
		f, err := probeSpringActuator(context.Background(), testEnv(t), addr)
		if tc.want == "" {
			if f != nil {
				t.Errorf("%s reported: %+v", tc.body, f)
			}
			continue
		}
		if err != nil || f == nil || f.Severity != check.High || !strings.Contains(f.Evidence, tc.want) {
			t.Errorf("%s: %+v %v", tc.body, f, err)
		}
	}
}

// With `stats admin` the page offers server actions: medium, not low.
func TestProbeHAProxyStatsAdmin(t *testing.T) {
	page := `<title>Statistics Report for HAProxy</title><form method="post"><div class=tips>Choose the action to perform on the checked servers : <select name=action><option value="">---</option><option value="drain">Set state to DRAIN</option></select></div></form>`
	addr, _ := httpFixture(t, "/stats", http.StatusOK, page)
	f, err := probeHAProxyStats(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.Severity != check.Medium || !strings.Contains(f.Evidence, "stats admin") {
		t.Fatalf("admin page: %+v %v", f, err)
	}
}

// Look-alikes on 9093: other JSON lists of named objects, an empty list.
func TestProbeAlertmanagerLookAlikes(t *testing.T) {
	for _, body := range []string{`[]`, `[{"name":"a","id":1}]`, `[{"name":""}]`, `[{"name":1}]`, `[{"title":"a"}]`, `{"name":"a"}`, `[{"name":"a"},{}]`} {
		addr, _ := httpFixture(t, "/api/v2/receivers", http.StatusOK, body)
		if f, _ := probeAlertmanager(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
	addr, _ := httpFixture(t, "/api/v2/receivers", http.StatusOK, `[{"name":"default"}]`)
	f, err := ProbeByName(context.Background(), testEnv(t), "alertmanager", addr)
	if err != nil || len(f) != 1 || !strings.Contains(f[0].Evidence, "1 receiver(s)") {
		t.Fatalf("single receiver: %+v %v", f, err)
	}
	for _, p := range probes {
		if p.name == "alertmanager" && !containsInt(p.ports, 9093) {
			t.Errorf("alertmanager not on 9093: %v", p.ports)
		}
	}
}

// Prometheus's own status documents and partial shapes are not a
// Pushgateway; an enabled admin API is called out.
func TestProbePushgatewayShapes(t *testing.T) {
	for _, body := range []string{`{"status":"success","data":{"version":"2.53.0","goVersion":"go1.22"}}`,
		`{"status":"success","data":{"build_information":{"version":"1.9.0"},"flags":{}}}`,
		`{"status":"error","data":{"build_information":{"version":"1.9.0"},"flags":{"persistence.interval":"5m"}}}`} {
		addr, _ := httpFixture(t, "/api/v1/status", http.StatusOK, body)
		if f, _ := probePushgateway(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
	addr, _ := httpFixture(t, "/api/v1/status", http.StatusOK, `{"status":"success","data":{"build_information":{"version":"1.9.0"},"flags":{"persistence.interval":"5m0s","web.enable-admin-api":"true"}}}`)
	f, err := probePushgateway(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || !strings.Contains(f.Evidence, "admin API enabled") {
		t.Fatalf("admin api: %+v %v", f, err)
	}
	for _, p := range probes {
		if p.name == "pushgateway" && !containsInt(p.ports, 9091) {
			t.Errorf("pushgateway not on 9091: %v", p.ports)
		}
	}
}

func TestProbeLoki(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
		sev  check.Severity
		want string
	}{
		{"single tenant", http.StatusOK, `{"status":"success","data":["app","namespace","secret-label"]}`, check.High, "3 label name(s)"},
		{"empty", http.StatusOK, `{"status":"success","data":null}`, check.High, "0 label name(s)"},
		{"multi tenant", http.StatusUnauthorized, "no org id\n", check.Medium, "no tenant header sent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tenant int32
			addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Scope-OrgID") != "" || r.Header.Get("Authorization") != "" {
					atomic.StoreInt32(&tenant, 1)
				}
				if r.URL.Path != "/loki/api/v1/labels" {
					t.Errorf("requested %s", r.URL.Path)
				}
				w.WriteHeader(tc.code)
				w.Write([]byte(tc.body))
			})
			f, err := probeLoki(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.loki" || f.Severity != tc.sev || !strings.Contains(f.Evidence, tc.want) {
				t.Fatalf("got %+v %v", f, err)
			}
			if strings.Contains(f.Evidence, "secret-label") || atomic.LoadInt32(&tenant) != 0 {
				t.Errorf("label leaked or header sent: %q", f.Evidence)
			}
		})
	}
	for _, tc := range []struct {
		code int
		body string
	}{
		{http.StatusOK, `{"status":"success","data":[1,2]}`},
		{http.StatusOK, `{"status":"success"}`},
		{http.StatusOK, `{"status":"error","data":[]}`},
		{http.StatusUnauthorized, "Unauthorized"},
		{http.StatusOK, `["app"]`},
	} {
		addr, _ := httpFixture(t, "/loki/api/v1/labels", tc.code, tc.body)
		if f, _ := probeLoki(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %s reported: %+v", tc.code, tc.body, f)
		}
	}
}

func TestProbeJaeger(t *testing.T) {
	for _, body := range []string{
		`{"data":["secret-svc","driver"],"total":2,"limit":0,"offset":0,"errors":null}`,
		`{"data":[],"total":0,"limit":0,"offset":0,"errors":null}`,
	} {
		addr, auth := httpFixture(t, "/api/services", http.StatusOK, body)
		f, err := probeJaeger(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.jaeger" || f.Severity != check.Medium {
			t.Fatalf("%s: %+v %v", body, f, err)
		}
		if strings.Contains(f.Evidence, "secret-svc") || atomic.LoadInt32(auth) != 0 || !strings.Contains(f.Evidence, "service(s)") {
			t.Errorf("evidence %q", f.Evidence)
		}
	}
	for _, body := range []string{
		`{"data":["a"],"total":1}`,
		`{"data":["a"],"total":2,"limit":0,"offset":0,"errors":null}`,
		`{"data":null,"total":0,"limit":0,"offset":0,"errors":[{"code":500,"msg":"x"}]}`,
		`{"data":[1],"total":1,"limit":0,"offset":0,"errors":null}`,
		`["frontend"]`,
	} {
		addr, _ := httpFixture(t, "/api/services", http.StatusOK, body)
		if f, _ := probeJaeger(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
}

func TestProbeZipkin(t *testing.T) {
	addr, auth := httpFixture(t, "/health", http.StatusOK, `{"status":"UP","zipkin":{"status":"UP","details":{"ElasticsearchStorage{initialEndpoints=http://secret-es:9200}":{"status":"UP"}}}}`)
	f, err := probeZipkin(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.zipkin" || f.Severity != check.Medium {
		t.Fatalf("got %+v %v", f, err)
	}
	if strings.Contains(f.Evidence, "secret-es") || atomic.LoadInt32(auth) != 0 {
		t.Errorf("evidence %q", f.Evidence)
	}
	for _, body := range []string{
		`{"status":"UP"}`,
		`{"status":"UP","components":{"db":{"status":"UP"}}}`,
		`{"status":"UP","zipkin":{}}`,
		`{"zipkin":{"status":"UP"}}`,
		`ok`,
	} {
		addr, _ := httpFixture(t, "/health", http.StatusOK, body)
		if f, _ := probeZipkin(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
}

// The Kong Admin API lists its endpoints without authentication; only
// that list is requested, never / (whole configuration) or consumers.
func TestProbeKongAdmin(t *testing.T) {
	open := `{"data":["/","/acls","/basic-auths","/cache","/certificates","/consumers","/endpoints","/key-auths","/plugins","/plugins/enabled","/routes","/services","/status","/upstreams"]}`
	var (
		mu    sync.Mutex
		paths []string
	)
	addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if r.Header.Get("Authorization") != "" || r.Header.Get("Kong-Admin-Token") != "" {
			t.Errorf("credentials sent: %v", r.Header)
		}
		if r.URL.Path != "/endpoints" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(open))
	})
	f, err := probeKongAdmin(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.kong_admin" || f.Severity != check.Critical {
		t.Fatalf("got %+v %v", f, err)
	}
	if !strings.Contains(f.Evidence, "/endpoints -> 200 without credentials") || f.Title == "" || f.Impact == "" || f.Remediation == "" {
		t.Errorf("finding = %+v", f)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(paths, ",") != "GET /endpoints" {
		t.Errorf("requests = %v, want only GET /endpoints", paths)
	}
	for _, other := range []string{
		`{"data":["/","/routes","/services"]}`,                                     // no /plugins
		`{"data":[{"path":"/routes"},{"path":"/services"},{"path":"/plugins"}]}`,   // objects
		`{"data":["routes","services","plugins"]}`,                                 // not paths
		`{"data":["frontend","api"],"total":2,"limit":0,"offset":0,"errors":null}`, // Jaeger
		`{"endpoints":["/routes","/services","/plugins"]}`,
		`<html>other app</html>`,
	} {
		addr, _ := httpFixture(t, "/endpoints", http.StatusOK, other)
		if f, _ := probeKongAdmin(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %s reported: %+v", other, f)
		}
	}
	addr, _ = httpFixture(t, "/endpoints", http.StatusUnauthorized, `{"message":"Invalid credentials. Token or User credentials required"}`)
	if f, _ := probeKongAdmin(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("RBAC-protected Admin API reported: %+v", f)
	}
}

// RedisInsight has no authentication; only /api/info is requested, never
// the saved database list.
func TestProbeRedisInsight(t *testing.T) {
	var (
		mu    sync.Mutex
		paths []string
	)
	addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path != "/api/info" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"id":"secret-install-id","createDateTime":"2026-01-01T00:00:00.000Z","appVersion":"2.58.0","osPlatform":"linux","buildType":"DOCKER_ON_PREMISE","appType":"DOCKER","encryptionStrategies":["PLAIN","KEY"],"sessionId":1,"controlNumber":4.2,"controlGroup":"4"}`))
	})
	f, err := probeRedisInsight(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.redisinsight" || f.Severity != check.High {
		t.Fatalf("got %+v %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(RedisInsight 2.58.0; saved databases not listed)") || strings.Contains(f.Evidence, "secret-") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	mu.Lock()
	if strings.Join(paths, ",") != "GET /api/info" {
		t.Errorf("requests = %v, want only GET /api/info", paths)
	}
	mu.Unlock()
	for _, other := range []string{
		`{"appVersion":"2.58.0","osPlatform":"linux","buildType":"DOCKER_ON_PREMISE"}`,                       // no encryptionStrategies
		`{"appVersion":"2.58.0","osPlatform":"linux","encryptionStrategies":[]}`,                             // no buildType
		`{"appVersion":"","osPlatform":"linux","buildType":"ELECTRON","encryptionStrategies":[]}`,            // empty version
		`{"appVersion":"2.58.0","osPlatform":"linux","buildType":"ELECTRON","encryptionStrategies":"PLAIN"}`, // not a list
		`{"version":"1.0","platform":"linux"}`,
		`<html>other app</html>`,
	} {
		addr, _ := httpFixture(t, "/api/info", http.StatusOK, other)
		if f, _ := probeRedisInsight(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %s reported: %+v", other, f)
		}
	}
}

// Netdata serves /api/v1/info without authentication by default; host
// names and labels in the reply are not recorded.
// netdataChildren is n mirrored_hosts_status entries of a parent agent.
func netdataChildren(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`{"hostname":"secret-child-%d","machine_guid":"00000000-0000-0000-0000-%012d","reachable":true,"hops":1,"stream":{"since":1700000000,"status":"online","connections":1,"replication":{"in_progress":false,"completion":100.0},"collected_metrics":4000,"collected_instances":300,"collected_contexts":200}}`, i, i)
	}
	return strings.Join(parts, ",")
}

func TestProbeNetdata(t *testing.T) {
	open := `{"version":"v1.44.1","uid":"secret-uid","mirrored_hosts":["secret-node-1","b"],"mirrored_hosts_status":[],"os_name":"Ubuntu","kernel_name":"Linux","container":"docker","host_labels":{"_hostname":"secret-node-1"},"collectors":[],"alarms":{"normal":42,"warning":1,"critical":0}}`
	addr, auth := httpFixture(t, "/api/v1/info", http.StatusOK, open)
	f, err := probeNetdata(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.netdata" || f.Severity != check.Medium {
		t.Fatalf("got %+v %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(Netdata v1.44.1, 2 mirrored host(s); host names not recorded") || strings.Contains(f.Evidence, "secret-") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	if atomic.LoadInt32(auth) != 0 {
		t.Errorf("probe sent credentials")
	}
	for _, other := range []string{
		`{"version":"v1.44.1","mirrored_hosts":["a"]}`,                 // no alarms
		`{"version":"v1.44.1","alarms":{"normal":1}}`,                  // no mirrored_hosts
		`{"version":"v1.44.1","mirrored_hosts":["a"],"alarms":{}}`,     // no normal count
		`{"version":"","mirrored_hosts":["a"],"alarms":{"normal":1}}`,  // no version
		`{"version":"1.0","mirrored_hosts":"a","alarms":{"normal":1}}`, // not a list
		`<html>other app</html>`,
		// Cut replies: no uid; no mirrored hosts; cut before
		// mirrored_hosts_status; a short broken reply.
		`{"version":"v1.44.1","mirrored_hosts":["a"],"mirrored_hosts_status":[` + netdataChildren(400) + `]}`,
		`{"version":"v1.44.1","uid":"u","mirrored_hosts":[],"mirrored_hosts_status":[` + netdataChildren(400) + `]}`,
		`{"version":"v1.44.1","uid":"u","mirrored_hosts":["a"],"collectors":[` + netdataChildren(400) + `]}`,
		`{"version":"v1.44.1","uid":"u","mirrored_hosts":["a"],"mirrored_hosts_status":[{"hostname":"a"`,
	} {
		addr, _ := httpFixture(t, "/api/v1/info", http.StatusOK, other)
		if f, _ := probeNetdata(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %s reported: %+v", other, f)
		}
	}
	// A parent with hundreds of children: cut inside mirrored_hosts_status,
	// before alarms.
	hosts := make([]string, 400)
	for i := range hosts {
		hosts[i] = fmt.Sprintf(`"secret-child-%d"`, i)
	}
	parent := `{"version":"v1.44.1","uid":"secret-uid","mirrored_hosts":[` + strings.Join(hosts, ",") +
		`],"mirrored_hosts_status":[` + netdataChildren(400) + `],"alarms":{"normal":1}}`
	addr, _ = httpFixture(t, "/api/v1/info", http.StatusOK, parent)
	f, err = probeNetdata(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || !strings.Contains(f.Evidence, "400 mirrored host(s); reply cut at the read limit;") ||
		strings.Contains(f.Evidence, "secret-") {
		t.Errorf("cut parent reply: %+v %v", f, err)
	}
	addr, _ = httpFixture(t, "/api/v1/info", http.StatusUnauthorized, "")
	if f, _ := probeNetdata(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("bearer-protected agent reported: %+v", f)
	}
}
