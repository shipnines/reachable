package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeRedpandaConsole asks Redpanda Console (8080) which of its endpoints
// the connected cluster supports. The route sits in the /api group, which
// the enterprise login guards; the free edition has no login at all, so a
// 200 means every visitor browses and searches the messages of every topic,
// produces records, deletes topics, records and consumer groups, and
// manages ACLs, schemas and Kafka Connect connectors with the console's
// Kafka credentials. Only the distribution (Redpanda or Apache Kafka) is
// recorded; the version and the endpoint list are not. No topic, message,
// ACL or connector endpoint is requested.
func probeRedpandaConsole(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/console/endpoints", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"distribution":"redpanda","endpointCompatibility":{"kafkaVersion":"v24.2","endpoints":[{"endpoint":"/api/topics","method":"GET","isSupported":true},…]}}
	var r struct {
		Distribution string `json:"distribution"`
		Compat       *struct {
			Endpoints []struct {
				Endpoint string `json:"endpoint"`
				Method   string `json:"method"`
			} `json:"endpoints"`
		} `json:"endpointCompatibility"`
	}
	if json.Unmarshal([]byte(body), &r) != nil || r.Compat == nil || len(r.Compat.Endpoints) == 0 ||
		(r.Distribution != "redpanda" && r.Distribution != "apache_kafka") {
		return nil, nil
	}
	for _, e := range r.Compat.Endpoints {
		if e.Endpoint == "" || e.Method == "" {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.redpanda_console",
		Severity: check.High,
		Title:    "Redpanda Console answers without login",
		Impact: "Anyone who reaches it reads and searches every message of every topic (events, personal data, tokens in payloads), " +
			"produces and deletes records, deletes topics and consumer groups, and manages ACLs, schemas and Kafka Connect " +
			"connectors with the console's Kafka credentials.",
		Evidence:    url + " -> 200 (cluster: " + r.Distribution + "; version and endpoint list not recorded)",
		Remediation: "Enable Console authentication (enterprise login with RBAC) or put it behind an authenticating proxy, give it a Kafka principal with only the rights operators need, and restrict its port with NetworkPolicy.",
	}, nil
}
