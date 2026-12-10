package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/shipnines/reachable/internal/check"
)

// pulsarMaxClusters bounds the list a Pulsar reply may hold; real
// deployments have a handful of clusters (geo-replication peers).
const pulsarMaxClusters = 256

// probePulsarAdmin lists the cluster names of an Apache Pulsar broker (or
// proxy) admin REST API. Pulsar ships with authenticationEnabled=false, and
// then every admin call is allowed: tenants, namespaces and topics can be
// created and deleted, any subscription read or reset, retention cleared,
// and, where the Functions worker runs (the default in standalone mode),
// functions, sources and sinks uploaded, which is code execution on the
// workers. Only the cluster count is kept. Cluster details are never asked
// for: ClusterData carries the geo-replication authenticationParameters and
// TLS key store passwords.
func probePulsarAdmin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/admin/v2/clusters", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var names []string
	if json.Unmarshal([]byte(body), &names) != nil || len(names) == 0 || len(names) > pulsarMaxClusters {
		return nil, nil
	}
	for _, n := range names {
		if !pulsarClusterName(n) {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.pulsar_admin",
		Severity: check.High,
		Title:    "Apache Pulsar admin API answers without authentication",
		Impact: "Anyone who reaches it administers the Pulsar cluster: they can read or reset any subscription (every message on every topic), " +
			"delete tenants, namespaces and topics, change retention and permissions and, where the Functions worker runs, " +
			"upload functions, sources or sinks, which runs their code on the workers.",
		Evidence:    url + " -> 200 without credentials (" + strconv.Itoa(len(names)) + " cluster(s); names and cluster details not recorded)",
		Remediation: "Set authenticationEnabled=true and authorizationEnabled=true on brokers and proxies (JWT or mTLS) with a superUserRoles list, leave anonymousUserRole unset, and restrict ports 8080/8443 with NetworkPolicy.",
	}, nil
}

// pulsarClusterName accepts what Pulsar accepts as a cluster name
// (NamedEntity: letters, digits and - _ = : .), capped in length.
func pulsarClusterName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '=', r == ':', r == '.':
		default:
			return false
		}
	}
	return true
}
