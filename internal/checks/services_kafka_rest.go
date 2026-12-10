package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/shipnines/reachable/internal/check"
)

// Probes for the HTTP front ends of a Confluent-style Kafka platform. Both
// have no authentication unless a security extension or proxy is added.

// probeKafkaREST lists the Kafka clusters behind a Confluent REST Proxy (or
// Confluent Server's embedded v3 API). The same API produces to and, through
// consumer instances, reads from every topic with the proxy's own Kafka
// credentials, so whoever reaches it acts as the proxy. Only the cluster
// count is kept; no topic is listed and nothing is produced or consumed.
func probeKafkaREST(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v3/clusters", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var list struct {
		Kind string `json:"kind"`
		Data []struct {
			Kind      string `json:"kind"`
			ClusterID string `json:"cluster_id"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &list) != nil || list.Kind != "KafkaClusterList" {
		return nil, nil
	}
	for _, c := range list.Data {
		if c.Kind != "KafkaCluster" || c.ClusterID == "" {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.kafka_rest",
		Severity: check.High,
		Title:    "Kafka REST Proxy answers without authentication",
		Impact: "Anyone who reaches it uses the proxy's own Kafka credentials: they can read every message of the topics it can read " +
			"(events, personal data, tokens), produce forged messages into them and, where its ACLs allow, create or delete topics.",
		Evidence:    url + " -> 200 without credentials (" + strconv.Itoa(len(list.Data)) + " cluster(s); IDs not recorded, no topics listed)",
		Remediation: "Enable authentication on the REST Proxy (rest.servlet.initializor.classes with Basic/mTLS and confluent.rest.auth.propagate.method, or an authenticating proxy), give its Kafka principal only the topics it serves, and restrict port 8082 with NetworkPolicy.",
	}, nil
}

// probeSchemaRegistry asks a Confluent Schema Registry (or Karapace) for
// its global compatibility level. Without authentication the same API
// registers schema versions, sets compatibility to NONE and deletes
// subjects, which breaks or silently corrupts every producer and consumer
// that resolves schemas through it. Subjects are not listed.
func probeSchemaRegistry(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/config", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var cfg struct {
		Level *string `json:"compatibilityLevel"`
	}
	if json.Unmarshal([]byte(body), &cfg) != nil || cfg.Level == nil {
		return nil, nil
	}
	switch *cfg.Level {
	case "BACKWARD", "BACKWARD_TRANSITIVE", "FORWARD", "FORWARD_TRANSITIVE", "FULL", "FULL_TRANSITIVE", "NONE":
	default:
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.schema_registry",
		Severity: check.Medium,
		Title:    "Kafka Schema Registry answers without authentication",
		Impact: "Anyone who reaches it can read every schema (the data model of every topic), register new schema versions, " +
			"set compatibility to NONE and delete subjects: producers and consumers that resolve schemas through it then fail or " +
			"misread data. Read-only mode (/mode READONLY) blocks the writes.",
		Evidence:    url + " -> 200 without credentials (global compatibility " + *cfg.Level + "; subjects not listed)",
		Remediation: "Enable authentication and authorization (Basic or mTLS with schema.registry resource ACLs, or an authenticating proxy), put registries that only serve reads in READONLY mode, and restrict port 8081 with NetworkPolicy.",
	}, nil
}
