package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeRedisCommander asks Redis Commander (8081) for its connection list.
// Its HTTP authentication is off unless HTTP_USER/HTTP_PASSWORD (or
// --http-auth-*) are set; then /connections answers 401 "Unauthorized -
// Missing Token" while the web client stays public, so the API answer is
// the signal, not the page. Without authentication every visitor uses the
// configured Redis connections with their stored passwords: browse, edit
// and delete keys, export databases, and run any command from the built-in
// CLI. Only the number of connections is recorded (labels, hosts, ports and
// connection IDs are not); no key, export or CLI endpoint is requested.
func probeRedisCommander(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/connections", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	n := redisCommanderConnections(body)
	if n <= 0 {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.redis_commander",
		Severity: check.High,
		Title:    "Redis Commander answers without authentication",
		Impact: "Anyone who reaches it uses its Redis connections with their stored passwords: read, change and delete every key, " +
			"export whole databases, and run any command from its CLI (FLUSHALL, CONFIG SET — file writes on the Redis host) " +
			"unless it was started read-only.",
		Evidence:    fmt.Sprintf("%s -> 200, %d Redis connection(s) configured (labels and hosts not recorded)", url, n),
		Remediation: "Set HTTP_USER and HTTP_PASSWORD (or --http-auth-username/--http-auth-password-hash) or put Redis Commander behind an authenticating proxy, start it with --read-only where browsing is enough, give its connections ACL users without dangerous commands, and restrict port 8081 with NetworkPolicy.",
	}, nil
}

// redisCommanderConnections counts the connections in a /connections
// reply, or returns 0 if the reply is not Redis Commander's. Two shapes:
// 0.x {"ok":true,"connections":[{"label","conId","foldingChar","options":{…}}]}
// and 1.x [{"id","type","db","tls","foldingChar",…}]. Every entry must
// carry its id and folding character, which generic JSON APIs do not.
func redisCommanderConnections(body string) int {
	body = strings.TrimSpace(body)
	type conn struct {
		ConID       string          `json:"conId"`
		ID          string          `json:"id"`
		FoldingChar *string         `json:"foldingChar"`
		Options     json.RawMessage `json:"options"`
		Type        string          `json:"type"`
		DB          *int            `json:"db"`
	}
	var list []conn
	legacy := strings.HasPrefix(body, "{")
	if legacy {
		var r struct {
			OK          bool   `json:"ok"`
			Connections []conn `json:"connections"`
		}
		if json.Unmarshal([]byte(body), &r) != nil || !r.OK {
			return 0
		}
		list = r.Connections
	} else if json.Unmarshal([]byte(body), &list) != nil {
		return 0
	}
	for _, c := range list {
		if c.FoldingChar == nil {
			return 0
		}
		if legacy {
			if c.ConID == "" || !strings.HasPrefix(string(c.Options), "{") {
				return 0
			}
		} else if c.ID == "" || c.Type == "" || c.DB == nil {
			return 0
		}
	}
	return len(list)
}
