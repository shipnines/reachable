package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const thanosStore = `{"name":"10.1.2.3:10901","lastCheck":"2026-12-10T07:00:00Z","lastError":null,` +
	`"labelSets":[{"cluster":"secret-prod","prometheus_replica":"prometheus-0"}],"minTime":1733000000000,"maxTime":9223372036854775807}`

func TestProbeThanosQuery(t *testing.T) {
	body := `{"status":"success","data":{"sidecar":[` + thanosStore + `,` + thanosStore + `],"store":[` + thanosStore + `]}}`
	f, err := probeThanosQuery(context.Background(), testEnv(t), jsonServer(t, "/api/v1/stores", 200, body))
	if err != nil || f == nil || f.ID != "network.unauth_services.thanos_query" || f.Severity != check.Medium {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(3 store endpoint(s)") || strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "10.1.2.3") {
		t.Errorf("evidence %q", f.Evidence)
	}
}

func TestProbeThanosQueryLookalikes(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
	}{
		{200, `{"status":"success","data":{}}`},
		{200, `{"status":"success","data":null}`},
		{200, `{"status":"success","data":{"sidecar":[]}}`},
		{200, `{"status":"success","data":{"sidecar":[{"name":"a"}]}}`},
		{200, `{"status":"success","data":{"sidecar":[` + thanosStore + `,{}]}}`},
		{200, `{"status":"success","data":["a"]}`},
		{200, `{"status":"error","data":{"sidecar":[` + thanosStore + `]}}`},
		{200, `{"data":{"sidecar":[` + thanosStore + `]}}`},
		{200, `[` + thanosStore + `]`},
		{401, `{"status":"success","data":{"sidecar":[` + thanosStore + `]}}`},
		{404, `404 page not found`},
	} {
		if f, _ := probeThanosQuery(context.Background(), testEnv(t), jsonServer(t, "/api/v1/stores", c.code, c.body)); f != nil {
			t.Errorf("%d %.60s: unexpected finding", c.code, c.body)
		}
	}
}
