package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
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

// locustBigSorted is a /stats/requests reply as Locust 2.x sends it (Flask
// sorts the keys) with n stats entries, which takes it past the read limit
// from a few hundred request names on.
func locustBigSorted(n int) string {
	var b strings.Builder
	b.WriteString(`{"current_fail_per_sec":0.0,"current_response_time_percentiles":{"response_time_percentile_0.5":12,"response_time_percentile_0.95":40},"current_rps":31.5,"errors":[{"error":"ConnectionError","method":"GET","name":"/internal/x","occurrences":1}],"fail_ratio":0.01,"state":"running","stats":[`)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `{"avg_content_length":512.0,"avg_response_time":12.5,"current_fail_per_sec":0.0,"current_rps":0.1,"max_response_time":80.0,"median_response_time":11,"method":"GET","min_response_time":3.0,"name":"/internal/api/v1/item/%d?token=secret","ninetieth_response_time":30,"ninety_ninth_response_time":70,"num_failures":0,"num_requests":42,"response_time_percentile_0.95":40,"response_time_percentile_0.99":70,"safe_name":"/internal/api/v1/item/%d"},`, i, i)
	}
	b.WriteString(`{"method":"","name":"Aggregated","num_requests":1}],"total_avg_response_time":12.5,"total_fail_per_sec":0.0,"total_rps":31.5,"user_count":50,"worker_count":0,"workers":[]}`)
	return b.String()
}

// A busy test's statistics pass the read limit; the reply was dropped
// whole (one json.Unmarshal of the cut body). Flask sorts the keys, so the
// markers before stats are enough.
func TestProbeLocustCutAtReadLimit(t *testing.T) {
	body := locustBigSorted(400)
	if len(body) <= probeBodyLimit {
		t.Fatalf("fixture is %d bytes, not past the read limit", len(body))
	}
	addr, asked := vscodeServer(t, map[string]vscodeReply{"/stats/requests": {200, "", body}})
	f, err := probeLocust(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.locust" {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "state running, reply cut at the read limit") || strings.Contains(f.Evidence, "internal") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if got := asked(); strings.Join(got, ",") != "/stats/requests" {
		t.Errorf("requests %v", got)
	}
	// The same shape below the limit is complete.
	if state, complete, ok := parseLocustStats(locustBigSorted(5)); !ok || !complete || state != "running" {
		t.Errorf("small sorted reply: %q %v %v", state, complete, ok)
	}
}

func TestParseLocustStatsCuts(t *testing.T) {
	big := locustBigSorted(400)
	// Insertion order (stats first): nothing identifies Locust before the cut.
	insertion := `{"stats":[` + strings.TrimPrefix(big[strings.Index(big, `"stats":[`)+len(`"stats":[`):], "")
	for _, c := range []struct {
		name, body string
	}{
		{"short cut", big[:2000]},
		{"stats first, cut", (insertion + strings.Repeat(" ", probeBodyLimit))[:probeBodyLimit]},
		{"cut before state", strings.Replace(big, `"state":"running",`, ``, 1)[:probeBodyLimit]},
		{"cut, unknown state", strings.Replace(big, `"state":"running"`, `"state":"busy"`, 1)[:probeBodyLimit]},
		{"cut, no errors array", strings.Replace(big, `"errors":[{"error":"ConnectionError","method":"GET","name":"/internal/x","occurrences":1}],`, ``, 1)[:probeBodyLimit]},
		{"stats not an array", `{"errors":[],"fail_ratio":0,"state":"ready","stats":{"a":1},"total_rps":0,"user_count":0}`},
		{"complete, user_count null", `{"errors":[],"fail_ratio":0,"state":"ready","stats":[],"total_rps":0,"user_count":null}`},
	} {
		if state, _, ok := parseLocustStats(c.body); ok {
			t.Errorf("%s: accepted (state %q)", c.name, state)
		}
	}
	if _, complete, ok := parseLocustStats(big[:probeBodyLimit]); !ok || complete {
		t.Errorf("cut at the limit: complete=%v ok=%v", complete, ok)
	}
}

// A test with many distinct failures fills the errors array, which Flask
// sorts before state: the cut then comes before the runner state, and the
// current_* keys sorted ahead of errors identify Locust.
func TestProbeLocustCutInsideErrors(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"current_fail_per_sec":3.0,"current_response_time_percentiles":{"response_time_percentile_0.5":12},"current_rps":31.5,"errors":[`)
	for i := 0; b.Len() < probeBodyLimit+1000; i++ {
		fmt.Fprintf(&b, `{"error":"HTTPError('500 Server Error: Internal Server Error for url: /internal/item/%d?token=secret')","method":"GET","name":"/internal/item/%d","occurrences":3},`, i, i)
	}
	body := b.String()
	addr, _ := vscodeServer(t, map[string]vscodeReply{"/stats/requests": {200, "", body}})
	f, err := probeLocust(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.locust" {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "runner state after the cut, reply cut at the read limit") || strings.Contains(f.Evidence, "internal") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
	cut := body[:probeBodyLimit]
	for _, c := range []struct{ name, body string }{
		{"no current_rps", strings.Replace(cut, `"current_rps":31.5,`, `"x":1,`, 1)},
		{"no percentiles", strings.Replace(cut, `"current_response_time_percentiles"`, `"x"`, 1)},
		{"current_fail_per_sec not a number", strings.Replace(cut, `"current_fail_per_sec":3.0`, `"current_fail_per_sec":"3"`, 1)},
		{"short cut", cut[:5000]},
	} {
		if _, _, ok := parseLocustStats(c.body); ok {
			t.Errorf("%s: accepted", c.name)
		}
	}
}
