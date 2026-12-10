package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const dkronIndex = `{"agent":{"name":"dkron-server-0.billing","version":"4.0.3"},` +
	`"serf":{"coordinate_resets":"0","encrypted":"false","event_queue":"0","event_time":"7","failed":"0","health_score":"0","intent_queue":"0","left":"0","member_time":"5","members":"3","query_queue":"0","query_time":"1"},` +
	`"tags":{"dc":"dc1","rpc_addr":"10.2.0.14:6868","server":"true"}}`

func TestProbeDkron(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{"/v1/": {200, "", dkronIndex}})
	f, err := probeDkron(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.dkron" || f.Severity != check.Critical {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "Dkron 4.0.3") || strings.Contains(f.Evidence, "billing") || strings.Contains(f.Evidence, "10.2.") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if got := asked(); strings.Join(got, ",") != "/v1/" {
		t.Errorf("requests %v", got)
	}
}

func TestProbeDkronLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{401, `{"error":"unauthorized"}`}, // Pro ACL
		{403, dkronIndex},
		{200, `{"agent":{"name":"a","version":"1"}}`},                             // no serf stats
		{200, `{"agent":{"name":"a"},"serf":{"members":"1","health_score":"0"}}`}, // no version
		{200, `{"serf":{"members":"1","health_score":"0"}}`},
		{200, `{"agent":{"name":"a","version":"1"},"serf":{"members":1}}`}, // not Serf's string map
		{200, `{"version":"1.0","name":"api"}`},
		{404, "404 page not found"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/v1/": {c.status, "", c.body}})
		if f, _ := probeDkron(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.60s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%d: %d requests %v", c.status, len(got), got)
		}
	}
}
