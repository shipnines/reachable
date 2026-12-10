package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const sparkApp = `{"id":"app-20241203101500-%d","name":"secret-etl","attempts":[{"startTime":"2024-12-03T10:15:00.000GMT",` +
	`"endTime":"1969-12-31T23:59:59.999GMT","lastUpdated":"2024-12-03T10:15:00.000GMT","duration":0,"sparkUser":"spark",` +
	`"completed":false,"appSparkVersion":"3.5.3","startTimeEpoch":1733220900000}]}`

func sparkApps(n int) string {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(strings.Replace(sparkApp, "%d", "000"+string(rune('0'+i%10)), 1))
	}
	b.WriteString("]")
	return b.String()
}

func TestProbeSparkUI(t *testing.T) {
	for n, want := range map[int]string{1: "(1 application(s))", 3: "(3 application(s))"} {
		f, err := probeSparkUI(context.Background(), testEnv(t), jsonServer(t, "/api/v1/applications", 200, sparkApps(n)))
		if err != nil || f == nil || f.ID != "network.unauth_services.spark_ui" || f.Severity != check.Medium {
			t.Fatalf("%d apps: got %+v, %v", n, f, err)
		}
		if !strings.Contains(f.Evidence, want) || strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "app-2024") {
			t.Errorf("evidence %q", f.Evidence)
		}
	}
	// A History Server with a long list: the reply is cut at the read limit.
	long := sparkApps(probeBodyLimit/len(sparkApp) + 10)
	f, _ := probeSparkUI(context.Background(), testEnv(t), jsonServer(t, "/api/v1/applications", 200, long))
	if f == nil || !strings.Contains(f.Evidence, "at least") {
		t.Errorf("cut list: got %+v", f)
	}
}

func TestProbeSparkUILookalikes(t *testing.T) {
	app := strings.Replace(sparkApp, "%d", "1", 1)
	for _, b := range []string{
		`[]`, `{}`, `null`, `[{}]`, `[null]`, `["app"]`,
		`[{"id":"app-1","name":"x"}]`,
		`[{"id":"app-1","name":"x","attempts":[]}]`,
		`[{"id":"app-1","name":"x","attempts":{}}]`,
		`[{"id":"app-1","name":"x","attempts":null}]`,
		`[{"id":"app-1","attempts":[{}]}]`,
		`[` + app + `,{"id":"x"}]`,
		`[` + app, // short broken reply, not a cut one
		`{"applications":[` + app + `]}`,
	} {
		if f, _ := probeSparkUI(context.Background(), testEnv(t), jsonServer(t, "/api/v1/applications", 200, b)); f != nil {
			t.Errorf("%.70s: unexpected finding", b)
		}
	}
	for _, code := range []int{401, 403, 302, 404} {
		if f, _ := probeSparkUI(context.Background(), testEnv(t), jsonServer(t, "/api/v1/applications", code, sparkApps(1))); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}
