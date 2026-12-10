package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeZooKeeperAdmin asks a ZooKeeper AdminServer (Jetty, port 8080, on
// by default since 3.5) for the srvr command. The AdminServer answers the
// four-letter-word commands over HTTP without authentication (only the 3.9
// snapshot/restore commands ask for it), even where the 4lw whitelist on
// the client port is closed: server configuration and quorum peers, JVM
// environment, connected clients, session and ephemeral-node dumps and the
// watch tables. Only the version and znode count are kept.
func probeZooKeeperAdmin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/commands/srvr", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"version":"3.8.4-…, built on …","read_only":false,"server_stats":{…},"client_response":{…},"node_count":12,"command":"srvr","error":null}
	var r struct {
		Command   string          `json:"command"`
		Error     json.RawMessage `json:"error"`
		Version   string          `json:"version"`
		NodeCount *int            `json:"node_count"`
		Stats     json.RawMessage `json:"server_stats"`
	}
	if json.Unmarshal([]byte(body), &r) != nil || r.Command != "srvr" || string(r.Error) != "null" ||
		r.NodeCount == nil || *r.NodeCount < 0 || len(r.Stats) == 0 || r.Stats[0] != '{' {
		return nil, nil
	}
	version := zkVersion(r.Version)
	if version == "" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.zookeeper_admin",
		Severity: check.Low,
		Title:    "ZooKeeper AdminServer answers without authentication",
		Impact: "Anyone who reaches it runs the ZooKeeper monitoring commands over HTTP, even where four-letter words are disabled " +
			"on the client port: server configuration and quorum peers, JVM environment, connected client addresses, session and " +
			"ephemeral-node dumps and watched paths, which map the services (Kafka, HBase, Solr, ClickHouse) that rely on it.",
		Evidence:    url + " -> 200 without credentials (ZooKeeper " + version + ", " + strconv.Itoa(*r.NodeCount) + " znode(s); no paths read)",
		Remediation: "Disable the AdminServer (admin.enableServer=false) or bind it to localhost (admin.serverAddress=127.0.0.1), and restrict port 8080 with NetworkPolicy.",
	}, nil
}

// zkVersion returns the version number at the start of ZooKeeper's
// version string ("3.8.4-9316c2a7a97e1666d8f4593f34dd6fc36ecc436c, built
// on …"), or "" when it does not start with one.
func zkVersion(s string) string {
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == '.') {
		end++
	}
	v := s[:end]
	if len(v) < 3 || len(v) > 16 || !strings.Contains(v, ".") || v[0] == '.' || v[len(v)-1] == '.' {
		return ""
	}
	return v
}
