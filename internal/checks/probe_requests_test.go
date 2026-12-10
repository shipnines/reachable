package checks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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
	`{"models":[]}`, `{"object":"list","data":[{}]}`, `{"count":"3"}`, `{"header":{},"count":"3"}`}

// forbiddenProbePaths are endpoints whose replies hold secret values or
// that change state. No probe may ever request them (safety rules 3 and 5).
var forbiddenProbePaths = []string{
	"/config_dump", "/actuator/env", "/actuator/heapdump", "/actuator/threaddump", "/heapdump", "/env",
	"/security-credentials/", "/user-data", "/key/list", "/v1/secret", "/api/v1/secrets", "/_search",
	"/flushall", "/shutdown", "/quitquitquit", "/healthcheck/fail", "/logging", "/cpuprofiler",
	"/v1/sys/seal", "/v1/sys/unseal", "/v1/auth/", "/scriptText", "/script", "/v1/submissions/create",
	"/api/jobs/submit", "/v3/kv/put", "/v3/kv/deleterange", "/v3/auth/", "/kill", "/restart",
}

// Every HTTP probe, against a server that answers whatever it is asked,
// sends at most two requests (the second only to confirm the first), uses
// GET (etcd's count-only range is the one POST), and never touches an
// endpoint that returns secrets or changes state.
func TestProbeRequestsAreSafe(t *testing.T) {
	type req struct{ method, uri, body string }
	var (
		mu   sync.Mutex
		reqs []req
		body string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	addr := strings.TrimPrefix(srv.URL, "http://")

	httpProbes := 0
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
				path := strings.ToLower(r.uri)
				if i := strings.IndexByte(path, '?'); i >= 0 {
					path = path[:i]
				}
				for _, bad := range forbiddenProbePaths {
					if strings.Contains(path, strings.ToLower(bad)) {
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
		}
	}
	// Guard against the harness silently testing nothing.
	if httpProbes < 40 {
		t.Errorf("only %d probes made HTTP requests; harness broken?", httpProbes)
	}
}
