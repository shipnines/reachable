package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// Replies of Redis Commander 0.9 (home.js getConnections) and 1.x
// (ConnectionsController.listConnections) with HTTP auth off.
const (
	redisCommanderLegacy = `{"ok":true,"connections":[` +
		`{"label":"sessions-prod","conId":"R:redis-sessions.shop.svc:6379:0","foldingChar":":","options":{"db":0,"type":"Standalone","host":"redis-sessions.shop.svc","port":6379}},` +
		`{"label":"cache","conId":"S:sentinel.cache.svc:26379:mymaster-1","foldingChar":":","options":{"db":"mymaster-1","type":"Sentinel","host":"sentinel.cache.svc","port":26379}}]}`
	redisCommanderV1 = `[{"id":"R:redis-sessions.shop.svc:6379:0","label":"sessions-prod","type":"standalone","host":"redis-sessions.shop.svc","port":6379,"db":0,"tls":false,"foldingChar":":"}]`
)

func TestProbeRedisCommander(t *testing.T) {
	for _, c := range []struct {
		body string
		n    string
	}{
		{redisCommanderLegacy, "2 Redis connection(s)"},
		{redisCommanderV1, "1 Redis connection(s)"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/connections": {200, "", c.body}})
		f, err := probeRedisCommander(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.redis_commander" || f.Severity != check.High {
			t.Fatalf("got %+v, %v", f, err)
		}
		if !strings.Contains(f.Evidence, c.n) {
			t.Errorf("evidence %q, want %q", f.Evidence, c.n)
		}
		for _, leak := range []string{"sessions", "redis-sessions", "sentinel", "6379", "mymaster", "R:"} {
			if strings.Contains(f.Evidence, leak) || strings.Contains(f.Title, leak) {
				t.Errorf("finding leaks %q: %+v", leak, f)
			}
		}
		if got := asked(); strings.Join(got, ",") != "/connections" {
			t.Errorf("requests %v, want only /connections", got)
		}
	}
}

func TestProbeRedisCommanderLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{http.StatusUnauthorized, "Unauthorized - Missing Token"}, // HTTP auth on
		{http.StatusUnauthorized, redisCommanderLegacy},
		{200, `{"ok":true,"connections":[]}`}, // nothing configured: nothing to reach through it
		{200, `[]`},
		{200, `{}`},
		{200, `{"ok":false,"connections":[{"conId":"a","foldingChar":":","options":{}}]}`},
		{200, `{"ok":true,"connections":[{"label":"a","conId":"","foldingChar":":","options":{}}]}`},
		{200, `{"ok":true,"connections":[{"label":"a","conId":"x","options":{}}]}`}, // no folding char
		{200, `[{"id":"x","name":"db","type":"postgres"}]`},                         // another tool's list
		{200, `[{"id":"x","type":"standalone","foldingChar":":"}]`},                 // no db
		{200, `[1,2]`},
		{200, `<html><title>Redis Commander</title></html>`}, // public web client page served on any path
		{http.StatusNotFound, "Cannot GET /connections"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/connections": {c.status, "", c.body}})
		if f, _ := probeRedisCommander(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.60s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%.40s: %d requests %v", c.body, len(got), got)
		}
	}
}
