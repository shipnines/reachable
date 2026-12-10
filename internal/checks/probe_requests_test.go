package checks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// probeGuardBodies are replies that move probes past their first request
// (version / health answers that unlock a second, confirming request).
var probeGuardBodies = []string{"{}", "[]", `{"status":"success","data":{}}`, `{"ray_version":"2.9"}`,
	`{"initialized":true,"sealed":false,"version":"1.15.0"}`, `{"etcdserver":"3.5.0","etcdcluster":"3.5.0"}`,
	`{"_links":{"env":{},"heapdump":{}}}`, `{"version":"v3.5.0"}`, `{"Version":"24.0","ApiVersion":"1.43"}`,
	`{"models":[]}`, `{"data":["/routes","/services","/plugins"]}`, `{"object":"list","data":[{}]}`, `{"count":"3"}`, `{"header":{},"count":"3"}`, `{"status":"alive","lastHeartbeat":1}`, "PING",
	`{"successStatus":0,"response":"2.16.0"}`, `{"version":"1.4.1","standalone_mode":"standalone","function_mode":null}`}

// allowedProbePaths are exact read-only paths under a forbidden prefix.
var allowedProbePaths = map[string]bool{
	// Nacos 1.x auth test: service names, one per page, only counted.
	"/nacos/v1/ns/service/list": true,
}

// forbiddenProbePaths are endpoints whose replies hold secret values or
// that change state. No probe may ever request them (safety rules 3 and 5).
var forbiddenProbePaths = []string{
	"/statements", "/completion", "/sessions/", "/batches/",
	"/influx/write", "/api/v1/targets", "/service-discovery",
	"/artifactory/api/storage", "/artifactory/api/search", "/artifactory/api/security", "/artifactory/api/system/configuration", "/artifactory/api/export",
	"/kiali/api/namespaces", "/kiali/api/istio", "/kiali/api/config", "/logs",
	"/v1/data", "/v1/policies", "/v0/data", "/v1/query", "/v1/compile",
	"/vnc/", "/logs/", "/download/", "/clipboard/", "/wd/hub/session",
	"/json/list", "/json/new", "/json/close", "/json/activate", "/devtools/",
	"/api/v1/messages", "/api/v1/message/", "/api/v1/send", "/api/v1/search", "/api/v1/release",
	"/-/support", "/debug/pprof", "/graphql", "/api/v0/web/debug",
	"/render", "/events/", "/tags/tagseries", "/tags/delseries",
	"/api/setup", "/api/database", "/api/dataset", "/api/card",
	"/api/v1/import", "/api/v1/export", "/api/v1/write", "/snapshot/", "/internal/force_merge", "/internal/resetrollupresultcache",
	"/api/v1/push", "/ingester/", "/purger/", "/delete_tenant", "/config/v1/rules", "/api/v1/query", "/api/v1/series",
	"/config_dump", "/actuator/env", "/actuator/heapdump", "/actuator/threaddump", "/heapdump", "/env",
	"/security-credentials/", "/user-data", "/key/list", "/v1/secret", "/api/v1/secrets", "/_search",
	"/flushall", "/shutdown", "/quitquitquit", "/healthcheck/fail", "/logging", "/cpuprofiler",
	"/v1/sys/seal", "/v1/sys/unseal", "/v1/auth/", "/scriptText", "/script", "/v1/submissions/create",
	"/api/jobs/submit", "/v3/kv/put", "/v3/kv/deleterange", "/v3/auth/", "/kill", "/restart",
	// Probes added since: their state-changing or secret-bearing neighbours.
	"/status/config", "/admin/tsdb", "/-/reload", "/-/quit", "/api/v2/status", "/silences", "/metrics/job",
	"/loki/api/v1/query", "/loki/api/v1/tail", "/status/properties", "/druid/v2", "/connectors", "/jars",
	"/api/notebook", "/run", "/validate/code", "/auto_login", "/prompt", "/manager/", "/upload", "/admin/init",
	"/exec", "/create_deployment_flow_run", "/promote", "/terminal", "/api/traces",
	"/points", "/snapshots", "/consumers", "/key-auths", "/basic-auths",
	"/v1/objects", "/v1/graphql", "/v1/backups", "/collections/", "/topics", "/messages",
	"/keys", "/documents", "/dumps", "/api/databases", "/function", "/api/v1.3/containers", "/api/v1.3/docker", "/api/v2.0/spec",
	"/admin/v2/clusters/", "/brokers/health", "/sinks", "/sources", "/subscription", "/admin/v2/tenants/",
	"/async-apply", "/api/task/apply", "/api/task/send-task", "/api/task/revoke", "/api/task/result", "/api/worker/", "/api/tasks", "/tasks/datatable", "/rest/owner", "/rest/credentials", "/rest/workflows", "/rest/login", "/kill/", "/environment", "/logpage", "/logs", "/sql", "/nifi-api/processors", "/nifi-api/process-groups", "/nifi-api/controller", "/nifi-api/flowfile-queues", "/nifi-api/provenance", "/rebalance", "/remove_broker", "/add_broker", "/demote_broker", "/stop_proposal_execution", "/topic_configuration", "/fix_offline_replicas", "/proposals", "/commands/envi", "/commands/environment", "/commands/dump", "/commands/set_trace_mask", "/commands/snapshot", "/commands/restore", "/commands/configuration", "/commands/conf", "/v2/repository", "/v2/systemsharedmemory", "/v2/cudasharedmemory", "/infer", "/v2/trace", "/v2/logging", "/api/charts/", "/api/prov", "/charts/", "/forms/", "/convert/", "/vscode-remote-resource", "/absproxy/", "/proxy/", "/logout", "/update/", "/static/out/", "/browser/server", "/sqleditor", "/file_manager", "/preferences/", "/backup/", "/restore/", "/export.php", "/import.php", "/sql.php", "/tbl_export", "/db_export", "/server_export", "/api/v1/auths/", "/api/v1/functions", "/api/v1/tools", "/api/v1/chats", "/api/chat/", "/post-install", "/api/sources/", "/api/hotspots/", "/api/issues/", "/api/settings/", "/probe", "/user/sign_up", "/apiv1/", "/apiv2/", "/tools/export", "/tools/import", "/login/detectdb", "/api/ui.ui/", "/api/observer.observer/", "/topic/", "/consumer/", "/api/query", "/api/export", "/api/explain", "/api/analyze", "/api/tables/", "/api/local_queries", "/api/switchdb", "/api/acls", "/api/kafka-connect", "/api/schema-registry", "/api/consumer-groups", "/swarm", "/stats/reset", "/stop", "/eureka/apps/", "/eureka/peerreplication", "/nacos/v1/cs/", "/nacos/v1/ns/", "/nacos/v1/auth/", "/nacos/v2/", "/console/namespaces", "/v1/jobs", "/v1/executions", "/v1/restore", "/v1/pause",
}

// forbiddenProbeParams are query parameters that select a state-changing
// or secret-bearing operation on command-style APIs, where the path alone
// says nothing (Ignite's /ignite?cmd=, Solr's core admin action=, WebHDFS
// op=, Cruise Control dryrun=, the blackbox exporter's debug=). Matched as
// whole lowercase key=value pairs.
var forbiddenProbeParams = map[string]bool{
	// Ignite: topology (node attributes carry env vars), cache reads and
	// writes, queries, compute, cluster state changes.
	"cmd=top": true, "cmd=node": true, "cmd=get": true, "cmd=getall": true, "cmd=put": true, "cmd=putall": true,
	"cmd=rmv": true, "cmd=rmvall": true, "cmd=qryexe": true, "cmd=qryfldexe": true, "cmd=qryscanexe": true,
	"cmd=exe": true, "cmd=activate": true, "cmd=deactivate": true, "cmd=setstate": true, "cmd=getorcreate": true,
	// Solr core admin.
	"action=create": true, "action=unload": true, "action=reload": true, "action=rename": true, "action=swap": true,
	"action=mergeindexes": true, "action=split": true, "action=backupcore": true,
	// WebHDFS: contents, names, writes and tokens.
	"op=open": true, "op=liststatus": true, "op=create": true, "op=append": true, "op=delete": true, "op=rename": true,
	"op=getdelegationtoken": true, "op=setpermission": true, "op=setowner": true,
	// Cruise Control executes unless dryrun is on.
	"dryrun=false": true,
	"debug=true":   true,
}

// Every HTTP probe, against a server that answers whatever it is asked,
// sends at most two requests (the second only to confirm the first), uses
// GET (etcd's count-only range is the one POST), and never touches an
// endpoint that returns secrets or changes state. The TLS pass covers the
// HTTPS-only probes (kubelet) and the HTTPS fallback of the others.
func TestProbeRequestsAreSafe(t *testing.T) {
	t.Run("http", func(t *testing.T) { probeRequestsAreSafe(t, httptest.NewServer, 40, "etcd", "vault", "ray") })
	t.Run("tls", func(t *testing.T) { probeRequestsAreSafe(t, httptest.NewTLSServer, 40, "kubelet", "etcd") })
}

func probeRequestsAreSafe(t *testing.T, newServer func(http.Handler) *httptest.Server, minProbes int, mustSee ...string) {
	type req struct{ method, uri, body string }
	var (
		mu   sync.Mutex
		reqs []req
		body string
	)
	srv := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		mu.Lock()
		reqs = append(reqs, req{r.Method, r.URL.RequestURI(), string(b)})
		reply := body
		mu.Unlock()
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()
	env := testEnv(t)
	env.Timeout = 300 * time.Millisecond
	if srv.TLS != nil {
		// Trust the test certificate as the real InsecureHTTP client
		// trusts any; keep the no-redirect policy.
		c := srv.Client()
		c.Timeout = env.InsecureHTTP.Timeout
		c.CheckRedirect = env.InsecureHTTP.CheckRedirect
		env.HTTP, env.InsecureHTTP = c, c
	}
	addr := srv.Listener.Addr().String()

	httpProbes := 0
	seen := map[string]bool{}
	for _, p := range probes {
		sawHTTP := false
		for _, b := range probeGuardBodies {
			mu.Lock()
			reqs, body = nil, b
			mu.Unlock()
			_, _ = p.run(context.Background(), env, addr)
			mu.Lock()
			got := append([]req(nil), reqs...)
			mu.Unlock()
			if len(got) > 0 {
				sawHTTP = true
			} else if !sawHTTP {
				break // not an HTTP probe (redis, kafka, …): nothing to check
			}
			if len(got) > 2 {
				t.Errorf("%s (reply %s): %d requests, want at most 2: %v", p.name, b, len(got), got)
			}
			for _, r := range got {
				path, query, _ := strings.Cut(strings.ToLower(r.uri), "?")
				for _, param := range strings.Split(query, "&") {
					if forbiddenProbeParams[param] {
						t.Errorf("%s: requested %s %s (forbidden parameter: %s)", p.name, r.method, r.uri, param)
					}
				}
				for _, bad := range forbiddenProbePaths {
					if !allowedProbePaths[path] && strings.Contains(path, strings.ToLower(bad)) {
						t.Errorf("%s: requested %s %s (forbidden: %s)", p.name, r.method, r.uri, bad)
					}
				}
				switch {
				case r.method == http.MethodGet && r.body == "":
				case p.name == "etcd" && r.method == http.MethodPost && r.uri == "/v3/kv/range" &&
					strings.Contains(r.body, `"count_only":true`):
				default:
					t.Errorf("%s: %s %s with body %q; probes only read", p.name, r.method, r.uri, r.body)
				}
			}
		}
		if sawHTTP {
			httpProbes++
			seen[p.name] = true
		}
	}
	// Guard against the harness silently testing nothing.
	if srv.TLS == nil {
		// FuzzHTTPProbeBodies lists the probes it fuzzes by name; every
		// plain-HTTP probe found here must be in that list.
		src, err := os.ReadFile("fuzz_test.go")
		if err != nil {
			t.Fatal(err)
		}
		for name := range seen {
			if !strings.Contains(string(src), `"`+name+`"`) {
				t.Errorf("HTTP probe %s is missing from FuzzHTTPProbeBodies", name)
			}
		}
	}
	for _, name := range mustSee {
		if !seen[name] {
			t.Errorf("probe %s made no request; harness broken?", name)
		}
	}
	if httpProbes < minProbes {
		t.Errorf("only %d probes made HTTP requests; harness broken?", httpProbes)
	}
}
