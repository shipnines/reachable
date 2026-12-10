package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeHubbleUI recognises Cilium's Hubble UI by its page. Hubble UI has
// no authentication of its own (it is meant to sit behind kubectl
// port-forward or an authenticating proxy), and its backend streams the
// network flows Hubble Relay collects from every node: who talks to whom
// in every namespace, with ports, verdicts, DNS names and, where L7
// visibility is on, HTTP methods and paths. That is a live map of the
// cluster and of which NetworkPolicies drop what. Only the page is
// requested; the backend's gRPC-web API (POST, flow streams) is not.
func probeHubbleUI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK || !isHubbleUIPage(body) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.hubble_ui",
		Severity: check.Medium,
		Title:    "Hubble UI is reachable without authentication",
		Impact: "Anyone who reaches it watches the cluster's network flows live: every namespace's service map, ports, policy " +
			"verdicts (which NetworkPolicies drop what), DNS names and, with L7 visibility, HTTP methods and paths — " +
			"reconnaissance that shows where to move next.",
		Evidence:    url + " -> 200, Hubble UI page (flows not requested)",
		Remediation: "Do not expose Hubble UI as a plain in-cluster or ingress service: reach it with `cilium hubble ui` / kubectl port-forward, or put it behind an authenticating proxy (oauth2-proxy), and restrict its port with NetworkPolicy.",
	}, nil
}

// isHubbleUIPage matches the single-page app's index.html: its title and
// the element the app mounts into.
func isHubbleUIPage(body string) bool {
	lower := strings.ToLower(body)
	start := strings.Index(lower, "<title>")
	end := strings.Index(lower, "</title>")
	if start < 0 || end < start {
		return false
	}
	return strings.TrimSpace(lower[start+len("<title>"):end]) == "hubble ui" &&
		(strings.Contains(lower, `id="app"`) || strings.Contains(lower, `id=app`))
}
