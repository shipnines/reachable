package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeBlackboxExporter recognises the Prometheus blackbox exporter by its
// landing page. The exporter has no authentication, and /probe connects to
// whatever target and module the caller names: from its network position
// (often a monitoring namespace allowed everywhere), a caller learns which
// hosts and ports answer, HTTP status codes and TLS details of services
// this pod's NetworkPolicy keeps it from, including the cloud metadata
// address. /probe is never requested.
func probeBlackboxExporter(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK || !isBlackboxLanding(body) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.blackbox_exporter",
		Severity: check.Medium,
		Title:    "Prometheus blackbox exporter is reachable",
		Impact: "Its /probe endpoint has no authentication and connects to any target the caller names (HTTP, TCP, ICMP, DNS " +
			"modules): a blind request forgery and port scanner that works from the exporter's network position, past the " +
			"NetworkPolicy that restricts this pod, cloud metadata address included.",
		Evidence:    url + " -> 200, blackbox exporter landing page (/probe not requested)",
		Remediation: "Allow only Prometheus to reach the exporter's port with NetworkPolicy, restrict the egress of the exporter itself to the targets it should probe, and keep modules that follow redirects or send bodies out of the config.",
	}, nil
}

// isBlackboxLanding matches the exporter's landing page in both its old
// hand-written form and the exporter-toolkit form: its name and the
// sample probe link.
func isBlackboxLanding(body string) bool {
	return strings.Contains(body, "Blackbox Exporter") && strings.Contains(body, "probe?target=")
}
