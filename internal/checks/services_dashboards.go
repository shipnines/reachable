package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Probes for dashboards, CI servers and secret stores. Each sends one
// unauthenticated GET per scheme tried; the second scheme is only tried
// when the first got no HTTP response at all.

// anonGET fetches path on addr with no credentials, trying the schemes in
// order until one returns an HTTP response. A plain-HTTP request that a
// TLS-only port rejects with 400 counts as no response, so the next scheme
// is still tried.
func anonGET(ctx context.Context, env *check.Env, addr, path string, schemes ...string) (url string, code int, body string, err error) {
	for i, s := range schemes {
		url = s + "://" + addr + path
		code, body, err = httpProbe(ctx, env, url)
		if isTimeout(err) {
			// A TLS-only port answers plain HTTP at once (a 400, an alert
			// or a close); a timeout means the service is not answering,
			// and the next scheme would only wait as long again.
			return url, 0, "", err
		}
		if err != nil {
			continue
		}
		if s == "http" && i+1 < len(schemes) && plainHTTPToTLSPort(code, body) {
			err = fmt.Errorf("%s: port expects TLS", url)
			continue
		}
		return url, code, body, nil
	}
	return url, 0, "", err
}

// plainHTTPToTLSPort recognises the 400 reply that TLS-only servers send
// to a plain-HTTP request: Go ("Client sent an HTTP request to an HTTPS
// server"), nginx ("The plain HTTP request was sent to HTTPS port") and
// Apache ("speaking plain HTTP to an SSL-enabled server port").
func plainHTTPToTLSPort(code int, body string) bool {
	if code != http.StatusBadRequest {
		return false
	}
	b := strings.ToLower(body)
	return strings.Contains(b, "https") || strings.Contains(b, "ssl") || strings.Contains(b, "tls")
}

// probeGrafana lists data sources as an anonymous user (counted, never
// recorded). Every Grafana data source entry carries orgId, type and
// access. An empty list proves nothing by itself (many APIs answer [] for
// unknown collections), so it counts only when /api/health confirms
// Grafana: anonymous access with list rights, no data source configured
// yet.
func probeGrafana(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/datasources", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// [{"id":1,"uid":"…","orgId":1,"name":"…","type":"postgres","access":"proxy","url":"…",…}]
	ds, complete, ok := jsonList(body, "")
	if !ok {
		return nil, nil
	}
	if len(ds) > 0 && !jsonElemsHave(ds, map[string]string{"orgId": "", "type": "", "access": ""}) {
		return nil, nil
	}
	if len(ds) == 0 {
		// {"commit":"…","database":"ok","version":"11.3.0"}
		base := strings.TrimSuffix(url, "/api/datasources")
		hcode, hbody, herr := httpProbe(ctx, env, base+"/api/health")
		var h struct {
			Database string `json:"database"`
			Version  string `json:"version"`
		}
		if herr != nil || hcode != http.StatusOK || json.Unmarshal([]byte(hbody), &h) != nil || h.Database == "" || h.Version == "" {
			return nil, herr
		}
	}
	n := " " + countNote(len(ds), complete, "data source(s)")
	return &check.Finding{
		ID:          "network.unauth_services.grafana",
		Severity:    check.High,
		Title:       "Grafana lists data sources anonymously",
		Impact:      "Anonymous users can see every data source (database and cloud endpoints) and query them through Grafana's proxy with Grafana's credentials.",
		Evidence:    url + " -> 200 without credentials" + n,
		Remediation: "Disable anonymous access ([auth.anonymous] enabled=false) or give the anonymous org role no data source access; restrict access with NetworkPolicy.",
	}, nil
}

// probeArgoCD lists Argo CD applications as an anonymous user (names not
// recorded). With users.anonymous.enabled=false the request is refused
// (401). With anonymous access on, the list holds what policy.default lets
// the anonymous user see; an empty list (items null) still means anonymous
// access is on, so it is reported lower. Application objects carry their
// full spec and status, so a long list arrives cut at the read limit.
func probeArgoCD(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/applications", "https", "http")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"metadata":{"resourceVersion":"…"},"items":[{"metadata":{"name":"…"},"spec":{…},"status":{…}}]}
	items, complete, ok := jsonList(body, "items")
	if ok && len(items) > 0 {
		if !jsonElemsHave(items, map[string]string{"metadata": ""}) {
			return nil, nil
		}
		return &check.Finding{
			ID:          "network.unauth_services.argocd",
			Severity:    check.High,
			Title:       "Argo CD API lists applications anonymously",
			Impact:      "Anonymous users can see every application, its source repositories and target clusters; with write RBAC for anonymous users they can deploy arbitrary manifests.",
			Evidence:    url + " -> 200 without credentials " + countNote(len(items), complete, "application(s)") + "; names not recorded",
			Remediation: "Set users.anonymous.enabled to false in argocd-cm and review policy.default in argocd-rbac-cm.",
		}, nil
	}
	// No application visible: {"metadata":{…},"items":null} (or []).
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &top) != nil || len(top) != 2 || !jsonObjectHas(top["metadata"], nil) ||
		(string(top["items"]) != "null" && string(top["items"]) != "[]") {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.argocd",
		Severity: check.Medium,
		Title:    "Argo CD accepts anonymous API requests",
		Impact: "Anonymous access is on. No application is visible to it now, but whatever policy.default grants applies to " +
			"every anonymous caller (often role:readonly: every application, its repositories and target clusters), and " +
			"applications added later become visible.",
		Evidence:    url + " -> 200 without credentials (no applications visible)",
		Remediation: "Set users.anonymous.enabled to false in argocd-cm and review policy.default in argocd-rbac-cm.",
	}, nil
}

func probeJenkins(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/json", "http", "https")
	if err != nil || code != http.StatusOK || !strings.Contains(body, "\"_class\"") || !strings.Contains(body, "hudson") {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.jenkins",
		Severity:    check.High,
		Title:       "Jenkins API readable anonymously",
		Impact:      "Anonymous users can list jobs and builds; build logs and job configs often leak credentials and internal hostnames.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Remove Overall/Read from the Anonymous user in the authorization strategy and restrict access with NetworkPolicy.",
	}, nil
}

func probeKibana(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/status", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// Many apps on port 80 have an /api/status with "status" and "version"
	// strings; Kibana's has a version object with a number and a status
	// object.
	var st struct {
		Version *struct {
			Number string `json:"number"`
		} `json:"version"`
		Status map[string]json.RawMessage `json:"status"`
	}
	if json.Unmarshal([]byte(body), &st) != nil || st.Version == nil || st.Version.Number == "" || st.Status == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:          "network.unauth_services.kibana",
		Severity:    check.Medium,
		Title:       "Kibana answers without authentication",
		Impact:      "Kibana without security usually means the Elasticsearch data behind it can be searched and changed by anyone who reaches it.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Enable Elasticsearch/Kibana security (xpack.security.enabled) and restrict access with NetworkPolicy.",
	}, nil
}

func probeK8sDashboard(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/login/status", "https", "http")
	if err != nil || code != http.StatusOK || !strings.Contains(body, "tokenPresent") {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.k8s_dashboard",
		Severity:    check.Medium,
		Title:       "Kubernetes Dashboard reachable",
		Impact:      "The dashboard is a web UI over the Kubernetes API; if its own ServiceAccount is privileged or login can be skipped, anyone reaching it controls the cluster.",
		Evidence:    url + " -> 200",
		Remediation: "Do not expose the dashboard inside the cluster network; keep its ServiceAccount unprivileged, disable --enable-skip-login and use kubectl proxy for access.",
	}, nil
}

// probeVault checks the unauthenticated health endpoint first (to confirm
// it is Vault) and then whether secret engine mounts are listable without
// a token.
func probeVault(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	healthURL, code, body, err := anonGET(ctx, env, addr, "/v1/sys/health", "https", "http")
	if err != nil {
		return nil, err
	}
	var h struct {
		Initialized *bool  `json:"initialized"`
		Sealed      bool   `json:"sealed"`
		Version     string `json:"version"`
	}
	// Vault answers health with 200/429/472/473/501/503 depending on state;
	// the JSON shape, not the status, identifies it.
	if json.Unmarshal([]byte(body), &h) != nil || h.Initialized == nil {
		return nil, nil
	}
	scheme, _, _ := strings.Cut(healthURL, "://")
	mountsURL := scheme + "://" + addr + "/v1/sys/mounts"
	mcode, mbody, merr := httpProbe(ctx, env, mountsURL)
	if merr == nil && mcode == http.StatusOK && strings.Contains(mbody, "\"type\"") {
		return &check.Finding{
			ID:          "network.unauth_services.vault",
			Severity:    check.Critical,
			Title:       "Vault lists secret engines without a token",
			Impact:      "Vault policy allows unauthenticated access to sys/mounts; the same misconfiguration usually exposes secrets themselves.",
			Evidence:    mountsURL + " -> 200 without token",
			Remediation: "Remove any policy that grants access to unauthenticated requests and audit the default policy; restrict access with NetworkPolicy.",
		}, nil
	}
	state := "unsealed"
	if h.Sealed {
		state = "sealed"
	}
	version := truncate(h.Version, 40)
	return &check.Finding{
		ID:          "network.unauth_services.vault_reachable",
		Severity:    check.Info,
		Title:       "Vault reachable",
		Impact:      "Vault is reachable from this workload; its security rests entirely on token and auth method configuration.",
		Evidence:    fmt.Sprintf("%s -> %d (%s, version %s); sys/mounts requires a token", healthURL, code, state, version),
		Remediation: "Confirm this workload needs Vault; otherwise restrict access with NetworkPolicy.",
	}, nil
}

// probeWeaveScope asks a Weave Scope app for its identity. Scope has no
// authentication of its own and its UI and API offer a shell in, and
// start/stop/delete of, every container on every node its probes run on
// (used by cryptomining campaigns). The reply names the app's host, which
// is not recorded. No control is invoked.
func probeWeaveScope(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var info struct {
		ID       string  `json:"id"`
		Version  string  `json:"version"`
		Hostname *string `json:"hostname"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.ID == "" || info.Version == "" || info.Hostname == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.weave_scope",
		Severity: check.Critical,
		Title:    "Weave Scope answers without authentication",
		Impact: "Weave Scope's controls open a shell in any container and start, stop or delete containers on every node it monitors: " +
			"anyone who reaches it runs commands across the cluster (abused by cryptomining campaigns).",
		Evidence:    url + " -> 200 without credentials (Weave Scope " + truncate(info.Version, 20) + "; host name not recorded; no control invoked)",
		Remediation: "Remove Weave Scope (archived upstream) or put it behind an authenticating proxy, never expose it with a LoadBalancer, run it read-only (--probe.no-controls), and restrict port 4040 with NetworkPolicy.",
	}, nil
}

// probeTTYd asks a ttyd web terminal for its auth token. ttyd started
// without -c (credential) answers with an empty token, and every visitor
// gets the terminal it serves: a shell with the server's credentials when
// writable (-W, or any release before 1.7.0), otherwise a live read-only
// view of it. With a credential the request is refused (401). A non-empty
// token is never recorded or reported.
func probeTTYd(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/token", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var tok map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &tok) != nil || len(tok) != 1 || string(tok["token"]) != `""` {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.ttyd",
		Severity: check.Critical,
		Title:    "ttyd web terminal is open without credentials",
		Impact: "Anyone who reaches it gets the terminal ttyd serves: a shell with that process's privileges, credentials and network " +
			"access when it is writable (-W, or ttyd before 1.7.0), otherwise a live view of everything typed and printed there.",
		Evidence:    url + " -> 200, empty token (no credential configured; terminal not opened)",
		Remediation: "Remove ttyd from the workload, or start it with -c user:password (or behind an authenticating proxy with --auth-header), bind it to localhost, and restrict port 7681 with NetworkPolicy.",
	}, nil
}
