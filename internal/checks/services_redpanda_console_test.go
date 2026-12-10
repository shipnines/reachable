package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// Reply of handle_console.go handleGetEndpoints (free edition, no login).
const redpandaConsoleEndpoints = `{"distribution":"redpanda","endpointCompatibility":{"kafkaVersion":"Redpanda v24.2.7","endpoints":[` +
	`{"endpoint":"/api/consumer-groups","method":"GET","isSupported":true},` +
	`{"endpoint":"/api/operations/reassign-partitions","method":"PATCH","isSupported":true},` +
	`{"endpoint":"/api/acls","method":"POST","isSupported":true}]}}`

func TestProbeRedpandaConsole(t *testing.T) {
	for _, c := range []struct{ body, dist string }{
		{redpandaConsoleEndpoints, "cluster: redpanda;"},
		{strings.Replace(redpandaConsoleEndpoints, `"redpanda"`, `"apache_kafka"`, 1), "cluster: apache_kafka;"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/api/console/endpoints": {200, "", c.body}})
		f, err := probeRedpandaConsole(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.redpanda_console" || f.Severity != check.High {
			t.Fatalf("got %+v, %v", f, err)
		}
		if !strings.Contains(f.Evidence, c.dist) || strings.Contains(f.Evidence, "24.2") || strings.Contains(f.Evidence, "/api/acls") {
			t.Errorf("evidence %q", f.Evidence)
		}
		if got := asked(); strings.Join(got, ",") != "/api/console/endpoints" {
			t.Errorf("requests %v", got)
		}
	}
}

func TestProbeRedpandaConsoleLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{401, `{"statusCode":401,"message":"User is not logged in."}`}, // enterprise login
		{200, `{"distribution":"redpanda","endpointCompatibility":{"kafkaVersion":"x","endpoints":[]}}`},
		{200, `{"distribution":"redpanda"}`},
		{200, `{"distribution":"confluent","endpointCompatibility":{"endpoints":[{"endpoint":"/a","method":"GET"}]}}`},
		{200, `{"distribution":"redpanda","endpointCompatibility":{"endpoints":[{"isSupported":true}]}}`},
		{200, `{"endpoints":[{"endpoint":"/a","method":"GET"}]}`},
		{200, `<html><title>Redpanda Console</title></html>`}, // SPA served on unknown paths
		{404, "404 page not found"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/api/console/endpoints": {c.status, "", c.body}})
		if f, _ := probeRedpandaConsole(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.60s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%d: %d requests %v", c.status, len(got), got)
		}
	}
}
