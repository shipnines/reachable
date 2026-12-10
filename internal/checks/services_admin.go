package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Probes for proxy, service-mesh and application admin endpoints. Only
// endpoints that describe themselves are requested: never Envoy's
// /config_dump, Actuator's /env or /heapdump, which contain secrets.

func probeEnvoyAdmin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/server_info", "http", "https")
	if err != nil || code != http.StatusOK || !strings.Contains(body, `"command_line_options"`) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.envoy_admin",
		Severity: check.High,
		Title:    "Envoy admin interface is reachable",
		Impact: "The admin API dumps the full configuration including TLS private keys and upstream credentials (/config_dump), " +
			"and lets anyone drain listeners or shut the proxy down (/quitquitquit).",
		Evidence:    url + " -> 200 (config_dump not requested)",
		Remediation: "Bind the Envoy admin listener to 127.0.0.1 (the Istio default) or a Unix socket; never expose it through a Service; restrict access with NetworkPolicy.",
	}, nil
}

func probeIstiodDebug(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/debug/registryz", "http", "https")
	b := strings.TrimSpace(body)
	if err != nil || code != http.StatusOK || !strings.HasPrefix(b, "[") || !strings.Contains(strings.ToLower(b), `"hostname"`) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.istiod_debug",
		Severity: check.Medium,
		Title:    "istiod debug endpoints answer without authentication",
		Impact: "The control plane's debug API lists every service, endpoint and pod IP in the mesh, and its other debug pages expose " +
			"proxy configurations and authorization policies.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Do not expose istiod's monitoring port (15014) beyond the monitoring system; restrict it with NetworkPolicy.",
	}, nil
}

// probeKongAdmin asks a Kong Admin API for the list of its own endpoints
// (no configuration, consumers or credentials). Kong's open-source Admin
// API has no authentication: whoever reaches it controls the gateway. GET /
// is not used because its reply includes Kong's whole configuration. With
// Enterprise RBAC the request is refused (401). Nothing is changed.
func probeKongAdmin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/endpoints", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"data":["/","/routes","/services","/plugins",…]}
	var resp struct {
		Data []string `json:"data"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil {
		return nil, nil
	}
	want := map[string]bool{"/routes": false, "/services": false, "/plugins": false}
	for _, e := range resp.Data {
		if _, ok := want[e]; ok {
			want[e] = true
		}
	}
	for _, seen := range want {
		if !seen {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.kong_admin",
		Severity: check.Critical,
		Title:    "Kong Admin API answers without authentication",
		Impact: "Anyone who reaches it controls the API gateway: route any request (with its Authorization headers and cookies) to " +
			"themselves, remove the authentication plugins in front of internal APIs, read consumers' API keys and credentials, " +
			"and add plugins that run Lua inside Kong.",
		Evidence:    url + " -> 200 without credentials (Admin API endpoint list; no configuration or consumers read, nothing changed)",
		Remediation: "Bind admin_listen to 127.0.0.1 or a separate management network (do not publish ports 8001/8444 through a Service), protect it with Enterprise RBAC or by proxying it through Kong with key-auth and an IP restriction, keep untrusted_lua sandboxed, and restrict the ports with NetworkPolicy.",
	}, nil
}

// probeRedisInsight asks a RedisInsight (v2) server for its build info.
// RedisInsight has no authentication: whoever reaches it can open every
// Redis database saved in it, with the stored credentials, and run any
// command there (CONFIG, FLUSHALL, MODULE LOAD). The saved database list
// (host names, users) is never requested; only the app version is kept.
func probeRedisInsight(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/info", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"id":"…","appVersion":"2.58.0","osPlatform":"linux","buildType":"DOCKER_ON_PREMISE","encryptionStrategies":["PLAIN"],…}
	var info struct {
		AppVersion           string          `json:"appVersion"`
		OSPlatform           string          `json:"osPlatform"`
		BuildType            string          `json:"buildType"`
		EncryptionStrategies json.RawMessage `json:"encryptionStrategies"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.AppVersion == "" || info.OSPlatform == "" || info.BuildType == "" ||
		!strings.HasPrefix(string(info.EncryptionStrategies), "[") {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.redisinsight",
		Severity: check.High,
		Title:    "RedisInsight is reachable (it has no authentication)",
		Impact: "Anyone who reaches it can open every Redis database saved in it with the stored credentials and run any command " +
			"there: read and change all keys, FLUSHALL, CONFIG SET, and on many deployments MODULE LOAD (code execution on Redis).",
		Evidence:    url + " -> 200 (RedisInsight " + truncate(info.AppVersion, 20) + "; saved databases not listed)",
		Remediation: "Do not run RedisInsight as a shared in-cluster service; if you must, put it behind an authenticating proxy, restrict its port with NetworkPolicy to operators, and give its saved connections ACL users without dangerous commands.",
	}, nil
}

// probeNetdata asks a Netdata agent for its info. Netdata serves its API
// without authentication by default: per-second metrics of the host and
// every container, alert states, and on recent agents functions that list
// every process with its command line (often carrying credentials) and
// every network connection. Only the version is kept (mirrored host names
// and labels are not); no function is called.
func probeNetdata(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/info", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"version":"v1.44.1","uid":"…","mirrored_hosts":["node-1"],"mirrored_hosts_status":[{…}],…,"alarms":{"normal":42,…},…}
	// A parent that children stream to lists every child twice before
	// "alarms", the second time with a long status object each, so with a
	// hundred or more children the reply is cut at the read limit inside
	// mirrored_hosts_status. Members are decoded one at a time to keep what
	// came before the cut.
	info, ok := netdataInfo(body)
	if !ok {
		return nil, nil
	}
	note := ""
	if info.cut {
		note = "; reply cut at the read limit"
	}
	return &check.Finding{
		ID:       "network.unauth_services.netdata",
		Severity: check.Medium,
		Title:    "Netdata agent answers without authentication",
		Impact: "Anyone who reaches it sees live metrics of the host and every container, alert states and, on recent agents, " +
			"functions that list every process with its full command line (often carrying passwords and tokens) and every " +
			"network connection: a map of the node and its secrets in transit.",
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (Netdata %s, %d mirrored host(s)%s; host names not recorded, no functions called)", url, truncate(info.version, 20), info.mirrored, note),
		Remediation: "Bind the agent to localhost ([web] bind to = 127.0.0.1) or a management network, enable bearer token protection or put it behind an authenticating proxy, and restrict port 19999 with NetworkPolicy.",
	}, nil
}

type netdataAgentInfo struct {
	version  string
	mirrored int
	cut      bool
}

// netdataInfo recognises Netdata's /api/v1/info: a non-empty version, a
// mirrored_hosts list and a numeric alarms.normal. A reply cut at the read
// limit is accepted when version, a string uid and a non-empty
// mirrored_hosts list came whole before the cut and the cut fell in or
// after mirrored_hosts_status (and alarms, if it came, has its count).
func netdataInfo(body string) (info netdataAgentInfo, ok bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	if !expectDelim(dec, '{') {
		return info, false
	}
	uid, hostsList, statusSeen, alarmsSeen, normal := false, false, false, false, false
	cut := false
	for {
		if !dec.More() {
			if _, err := dec.Token(); err != nil { // closing '}'
				if !truncatedJSON(err) {
					return info, false
				}
				cut = true
			}
			break
		}
		tok, err := dec.Token()
		if err != nil {
			if !truncatedJSON(err) {
				return info, false
			}
			cut = true
			break
		}
		key, _ := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if !truncatedJSON(err) {
				return info, false
			}
			statusSeen = statusSeen || key == "mirrored_hosts_status"
			cut = true
			break
		}
		switch key {
		case "version":
			if string(raw) == "null" || json.Unmarshal(raw, &info.version) != nil {
				info.version = ""
			}
		case "uid":
			var s string
			uid = string(raw) != "null" && json.Unmarshal(raw, &s) == nil
		case "mirrored_hosts":
			var hosts []json.RawMessage
			hostsList = json.Unmarshal(raw, &hosts) == nil && hosts != nil
			info.mirrored = len(hosts)
		case "mirrored_hosts_status":
			statusSeen = true
		case "alarms":
			alarmsSeen = true
			var a struct {
				Normal *int `json:"normal"`
			}
			normal = json.Unmarshal(raw, &a) == nil && a.Normal != nil
		}
	}
	if info.version == "" || !hostsList {
		return info, false
	}
	if !cut {
		return info, normal
	}
	info.cut = true
	return info, len(body) >= probeBodyLimit && uid && info.mirrored > 0 && statusSeen && (!alarmsSeen || normal)
}

func probeTraefikAPI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/overview", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var ov map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &ov) != nil || ov["http"] == nil || ov["features"] == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:          "network.unauth_services.traefik_api",
		Severity:    check.Medium,
		Title:       "Traefik API answers without authentication",
		Impact:      "The API lists every router, rule, backend service and middleware: a map of the internal applications and their hostnames.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Disable api.insecure, serve the dashboard through a router with an authentication middleware, and restrict port 8080 with NetworkPolicy.",
	}, nil
}

func probeHAProxyStats(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	// The second path is only asked when the first does not exist.
	for _, p := range []string{"/stats", "/haproxy?stats"} {
		url, code, body, err := anonGET(ctx, env, addr, p, "http", "https")
		if err != nil {
			return nil, err
		}
		if code == http.StatusOK && strings.Contains(body, "Statistics Report") && strings.Contains(body, "HAProxy") {
			sev, note := check.Low, ""
			if haproxyAdminForm(body) {
				sev, note = check.Medium, "; admin actions offered (stats admin)"
			}
			return &check.Finding{
				ID:          "network.unauth_services.haproxy_stats",
				Severity:    sev,
				Title:       "HAProxy statistics page is open",
				Impact:      "Shows every frontend, backend and server address with health and traffic; with `stats admin` enabled it can also take servers out of rotation.",
				Evidence:    url + " -> 200 without credentials" + note,
				Remediation: "Protect the stats page with `stats auth`, never enable `stats admin` without it, and bind it to an internal address.",
			}, nil
		}
		if code != http.StatusNotFound {
			return nil, nil
		}
	}
	return nil, nil
}

// haproxyAdminForm recognises the server-action form HAProxy adds to the
// stats page when `stats admin` is enabled for this client (drain or
// maintenance mode, shut down sessions).
func haproxyAdminForm(body string) bool {
	return strings.Contains(body, "Choose the action to perform on the checked servers") ||
		strings.Contains(body, "<select name=action>") || strings.Contains(body, `<select name="action">`)
}

// actuatorSensitive are Actuator endpoints whose output contains secrets
// or allow changes; they are only looked for in the /actuator listing.
var actuatorSensitive = []string{"env", "heapdump", "threaddump", "configprops", "loggers", "shutdown", "jolokia", "gateway"}

func probeSpringActuator(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/actuator", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var idx struct {
		Links map[string]json.RawMessage `json:"_links"`
	}
	if json.Unmarshal([]byte(body), &idx) != nil || idx.Links == nil {
		return nil, nil
	}
	var exposed []string
	for _, name := range actuatorSensitive {
		if _, ok := idx.Links[name]; ok {
			exposed = append(exposed, name)
		}
	}
	// env and heapdump leak secrets; jolokia (JMX over HTTP) and gateway
	// (Spring Cloud Gateway: add routes at runtime) let callers change the
	// application, with known paths to code execution and SSRF.
	if !contains(exposed, "env") && !contains(exposed, "heapdump") && !contains(exposed, "jolokia") && !contains(exposed, "gateway") {
		return nil, nil
	}
	sort.Strings(exposed)
	return &check.Finding{
		ID:       "network.unauth_services.spring_actuator",
		Severity: check.High,
		Title:    "Spring Boot Actuator exposes sensitive endpoints without authentication",
		Impact: "/actuator/env shows configuration properties (masking is often incomplete), /actuator/heapdump downloads process " +
			"memory with every password, token and session in it, /actuator/jolokia calls JMX operations (known code-execution " +
			"chains) and /actuator/gateway adds routes to internal URLs (SSRF; code execution on Spring Cloud Gateway before 3.0.7/3.1.1, CVE-2022-22947).",
		Evidence:    fmt.Sprintf("%s -> 200 listing %s (endpoints themselves not requested)", url, strings.Join(exposed, ", ")),
		Remediation: "Expose only health and info (management.endpoints.web.exposure.include=health,info), move management to a separate port, and require authentication with Spring Security.",
	}, nil
}

func probeLinkerdAdmin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/ready", "http")
	if err != nil || code != http.StatusOK || strings.TrimSpace(body) != "ready" {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.linkerd_admin",
		Severity:    check.Info,
		Title:       "Linkerd proxy admin port is reachable",
		Impact:      "The proxy's admin port (metrics, readiness, log level) answers from here; its /metrics lists the pod's peers and traffic.",
		Evidence:    url + " -> 200",
		Remediation: "Restrict port 4191 to the monitoring system with NetworkPolicy.",
	}, nil
}

// probeAlertmanager lists the configured receivers of a Prometheus
// Alertmanager: names only, unlike /api/v2/status, whose reply carries the
// whole configuration (notification URLs and credentials) and is never
// requested. Alertmanager has no authentication of its own; an open API
// lets anyone create silences, so alerts about an intrusion never reach a
// person. Alertmanager always has at least one receiver (the root route's),
// so an empty list or any other shape is not reported.
func probeAlertmanager(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v2/receivers", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var receivers []map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &receivers) != nil || len(receivers) == 0 {
		return nil, nil
	}
	for _, r := range receivers {
		var name string
		if len(r) != 1 || json.Unmarshal(r["name"], &name) != nil || name == "" {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.alertmanager",
		Severity: check.Medium,
		Title:    "Alertmanager API answers without authentication",
		Impact: "Anyone who reaches it can create silences that stop alerts (including alerts about this intrusion) from " +
			"reaching anyone, expire existing silences, and read every active alert with its labels, which map the infrastructure.",
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (%d receiver(s); names not recorded; /api/v2/status not requested)", url, len(receivers)),
		Remediation: "Put Alertmanager behind an authenticating proxy or enable its web basic auth (--web.config.file with basic_auth_users) and TLS, and restrict port 9093 with NetworkPolicy to Prometheus and operators.",
	}, nil
}

// probePushgateway asks a Prometheus Pushgateway for its status: build
// information and command-line flags (paths and intervals, nothing
// secret). The Pushgateway has no authentication of its own; anyone who
// reaches it can push or delete metric groups that Prometheus scrapes as if
// they were real, which fakes or suppresses alerts and steers autoscalers
// (HPA via an adapter, KEDA) that act on those metrics. Nothing is pushed.
func probePushgateway(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/status", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var st struct {
		Status string `json:"status"`
		Data   *struct {
			Build *struct {
				Version string `json:"version"`
			} `json:"build_information"`
			Flags map[string]json.RawMessage `json:"flags"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &st) != nil || st.Status != "success" || st.Data == nil || st.Data.Build == nil ||
		st.Data.Build.Version == "" || st.Data.Flags["persistence.interval"] == nil {
		return nil, nil
	}
	admin := ""
	var on string
	if json.Unmarshal(st.Data.Flags["web.enable-admin-api"], &on) == nil && on == "true" {
		admin = "; admin API enabled (wipe all groups)"
	}
	return &check.Finding{
		ID:       "network.unauth_services.pushgateway",
		Severity: check.Medium,
		Title:    "Prometheus Pushgateway accepts requests without authentication",
		Impact: "Anyone who reaches it can push or delete metric groups that Prometheus scrapes as genuine: fake or suppress " +
			"alerts, poison dashboards, and steer autoscalers (HPA through a metrics adapter, KEDA) that act on those metrics.",
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (Pushgateway %s%s; nothing pushed)", url, truncate(st.Data.Build.Version, 20), admin),
		Remediation: "Enable basic auth and TLS (--web.config.file), keep --web.enable-admin-api off, push only from trusted jobs, and restrict port 9091 with NetworkPolicy.",
	}, nil
}

// probeLoki asks Grafana Loki for its label names (counted, not recorded);
// log lines are never queried. With auth_enabled: false (the default) the
// query API is open to anyone and logs routinely carry tokens, passwords and
// personal data. With auth_enabled: true Loki only wants a tenant header,
// which is not authentication: reached directly (not through an
// authenticating gateway) anyone can name a tenant. That case is reported
// at medium from the "no org id" refusal alone; no header is ever sent.
func probeLoki(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/loki/api/v1/labels", "http", "https")
	if err != nil {
		return nil, err
	}
	switch {
	case code == http.StatusOK:
		var resp struct {
			Status string          `json:"status"`
			Data   json.RawMessage `json:"data"`
		}
		var labels []string
		if json.Unmarshal([]byte(body), &resp) != nil || resp.Status != "success" ||
			(string(resp.Data) != "null" && json.Unmarshal(resp.Data, &labels) != nil) || resp.Data == nil {
			return nil, nil
		}
		return &check.Finding{
			ID:       "network.unauth_services.loki",
			Severity: check.High,
			Title:    "Grafana Loki answers queries without authentication",
			Impact: "Anyone who reaches it can query every log line Loki stores; application and audit logs routinely contain " +
				"tokens, passwords, session IDs and personal data, and reveal the whole infrastructure.",
			Evidence:    fmt.Sprintf("%s -> 200 without credentials or tenant header (%d label name(s); names not recorded, no logs queried)", url, len(labels)),
			Remediation: "Put Loki behind an authenticating gateway (and set auth_enabled: true so the gateway sets the tenant), never expose the read path directly, and restrict port 3100 with NetworkPolicy.",
		}, nil
	case code == http.StatusUnauthorized && strings.Contains(strings.ToLower(body), "no org id"):
		return &check.Finding{
			ID:       "network.unauth_services.loki",
			Severity: check.Medium,
			Title:    "Grafana Loki is reachable directly in multi-tenant mode",
			Impact: "Loki asks only for a tenant header (X-Scope-OrgID), which is not authentication: anyone who reaches it directly, " +
				"bypassing the authenticating gateway, can name a tenant and read its logs.",
			Evidence:    url + " -> 401 \"no org id\" (multi-tenant; no tenant header sent)",
			Remediation: "Allow only the authenticating gateway to reach Loki's HTTP and gRPC ports with NetworkPolicy; clients must not talk to Loki directly.",
		}, nil
	}
	return nil, nil
}

// probeJaeger lists the services known to a Jaeger query service (names
// counted, not recorded); no trace is fetched. Jaeger has no
// authentication of its own: anyone who reaches the query API can read
// every trace, whose spans routinely carry URLs with tokens, SQL
// statements, user IDs and the call graph of the whole system.
func probeJaeger(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/services", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"data":["frontend",…],"total":2,"limit":0,"offset":0,"errors":null}
	var resp struct {
		Data   []string        `json:"data"`
		Total  *int            `json:"total"`
		Limit  *int            `json:"limit"`
		Offset *int            `json:"offset"`
		Errors json.RawMessage `json:"errors"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil || resp.Total == nil || resp.Limit == nil || resp.Offset == nil ||
		string(resp.Errors) != "null" || *resp.Total != len(resp.Data) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.jaeger",
		Severity: check.Medium,
		Title:    "Jaeger query API answers without authentication",
		Impact: "Anyone who reaches it can read every stored trace: span tags routinely carry URLs with tokens, SQL statements " +
			"and user identifiers, and the traces map every service and call path in the system.",
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (%d service(s); names not recorded, no traces fetched)", url, len(resp.Data)),
		Remediation: "Put the Jaeger UI/query service behind an authenticating proxy (oauth2-proxy), avoid recording secrets in span tags, and restrict port 16686 with NetworkPolicy.",
	}, nil
}

// probeZipkin asks a Zipkin server for its health. Zipkin has no
// authentication at all, so a server that answers is open: anyone can read
// every trace (span tags carry URLs with tokens, SQL, user IDs) and post
// forged spans. The health details name the storage backend, sometimes with
// its endpoint and credentials in the description; they are not recorded.
func probeZipkin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/health", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"status":"UP","zipkin":{"status":"UP","details":{"InMemoryStorage{}":{"status":"UP"}}}}
	var h struct {
		Status string `json:"status"`
		Zipkin *struct {
			Status string `json:"status"`
		} `json:"zipkin"`
	}
	if json.Unmarshal([]byte(body), &h) != nil || h.Status == "" || h.Zipkin == nil || h.Zipkin.Status == "" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.zipkin",
		Severity: check.Medium,
		Title:    "Zipkin server is reachable (it has no authentication)",
		Impact: "Zipkin has no authentication: anyone who reaches it can read every stored trace (span tags routinely carry URLs " +
			"with tokens, SQL statements and user identifiers, and map every call path) and inject forged spans.",
		Evidence:    url + " -> 200 (Zipkin health; storage details not recorded, no traces fetched)",
		Remediation: "Put Zipkin behind an authenticating proxy, avoid recording secrets in span tags, and restrict port 9411 with NetworkPolicy to the collectors and operators that need it.",
	}, nil
}
