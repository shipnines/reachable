package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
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
			return &check.Finding{
				ID:          "network.unauth_services.haproxy_stats",
				Severity:    check.Low,
				Title:       "HAProxy statistics page is open",
				Impact:      "Shows every frontend, backend and server address with health and traffic; with `stats admin` enabled it can also take servers out of rotation.",
				Evidence:    url + " -> 200 without credentials",
				Remediation: "Protect the stats page with `stats auth`, never enable `stats admin` without it, and bind it to an internal address.",
			}, nil
		}
		if code != http.StatusNotFound {
			return nil, nil
		}
	}
	return nil, nil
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
	if !contains(exposed, "env") && !contains(exposed, "heapdump") {
		return nil, nil
	}
	sort.Strings(exposed)
	return &check.Finding{
		ID:       "network.unauth_services.spring_actuator",
		Severity: check.High,
		Title:    "Spring Boot Actuator exposes env or heapdump without authentication",
		Impact: "/actuator/env shows configuration properties (masking is often incomplete) and /actuator/heapdump downloads process " +
			"memory with every password, token and session in it.",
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
