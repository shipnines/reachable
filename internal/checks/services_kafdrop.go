package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeKafdrop recognises Kafdrop's cluster overview page. Kafdrop has no
// authentication of its own (the project points to a reverse proxy), so a
// 200 overview means every visitor reads every topic's messages, consumer
// group offsets and ACLs, and — with the defaults topic.createEnabled and
// topic.deleteEnabled = true — creates and deletes topics. One GET of the
// page; broker hosts and topic names on it are not recorded, and no topic,
// message or ACL page is requested.
func probeKafdrop(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK || !isKafdropOverview(body) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.kafdrop",
		Severity: check.High,
		Title:    "Kafdrop answers without authentication",
		Impact: "Anyone who reaches it reads every message of every topic on its Kafka cluster (events, personal data, tokens " +
			"carried in payloads), sees consumer groups and ACLs, and with the default settings creates and deletes topics.",
		Evidence:    url + " -> 200, Kafdrop cluster overview (broker hosts and topic names not recorded)",
		Remediation: "Put Kafdrop behind an authenticating proxy or remove it from shared environments, set topic.deleteEnabled=false and topic.createEnabled=false, connect it with a read-only Kafka principal, and restrict its port with NetworkPolicy.",
	}, nil
}

// isKafdropOverview matches the overview rendered by templates
// lib/template.ftlh ("<title>Kafdrop: …</title>") and cluster-overview.ftlh.
func isKafdropOverview(body string) bool {
	lower := strings.ToLower(body)
	start := strings.Index(lower, "<title>")
	end := strings.Index(lower, "</title>")
	if start < 0 || end < start {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(lower[start+len("<title>"):end]), "kafdrop:") &&
		strings.Contains(lower, "kafka cluster overview")
}
