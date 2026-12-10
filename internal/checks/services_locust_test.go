package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/rsk0-app/reachable/internal/check"
)

// /stats/requests of a Locust 2.x master with --web-login off.
const locustStats = `{"stats":[{"method":"GET","name":"/internal/admin?token=abc","num_requests":12,"num_failures":0},` +
	`{"method":null,"name":"Aggregated","num_requests":12}],"errors":[{"method":"GET","name":"/internal/admin","error":"ConnectionError","occurrences":1}],` +
	`"total_rps":3.2,"total_fail_per_sec":0.0,"fail_ratio":0.0,"current_response_time_percentiles":{},"state":"running","user_count":10,"workers":[],"worker_count":0}`

func TestProbeLocust(t *testing.T) {
	for _, c := range []struct{ body, state string }{
		{locustStats, "state running"},
		{`{"stats":[],"errors":[],"total_rps":0.0,"total_fail_per_sec":0.0,"fail_ratio":0.0,"current_response_time_percentiles":{},"state":"ready","user_count":0}`, "state ready"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/stats/requests": {200, "", c.body}})
		f, err := probeLocust(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.locust" || f.Severity != check.Medium {
			t.Fatalf("got %+v, %v", f, err)
		}
		if !strings.Contains(f.Evidence, c.state) || strings.Contains(f.Evidence, "internal") || strings.Contains(f.Evidence, "token") {
			t.Errorf("evidence %q", f.Evidence)
		}
		if got := asked(); strings.Join(got, ",") != "/stats/requests" {
			t.Errorf("requests %v", got)
		}
	}
}

func TestProbeLocustLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{302, ""}, // --web-login: redirect to /login
		{401, locustStats},
		{200, `Locust auth exception: x`},
		{200, `{"stats":[],"errors":[],"total_rps":0,"fail_ratio":0,"state":"weird","user_count":0}`},
		{200, `{"stats":[],"errors":[],"state":"ready","user_count":0}`},                  // no rps / fail ratio
		{200, `{"stats":[],"total_rps":0,"fail_ratio":0,"state":"ready","user_count":0}`}, // no errors
		{200, `{"stats":{"uptime":1},"state":"running"}`},
		{404, "Not Found"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/stats/requests": {c.status, "/login", c.body}})
		if f, _ := probeLocust(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.60s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%d: %d requests %v", c.status, len(got), got)
		}
	}
}
