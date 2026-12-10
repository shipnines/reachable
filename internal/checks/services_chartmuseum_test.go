package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const cmVersion = `{"name":"%s","home":"https://x","version":"1.%d.0","description":"d","apiVersion":"v2","appVersion":"1.0",` +
	`"type":"application","urls":["charts/%s-1.%d.0.tgz"],"created":"2024-11-02T10:00:00Z","digest":"0123abcd"}`

func cmCharts(n int) string {
	var parts []string
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("secret-chart-%d", i)
		v := fmt.Sprintf(cmVersion, name, i, name, i)
		parts = append(parts, fmt.Sprintf(`"%s":[%s,%s]`, name, v, v))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func TestProbeChartMuseum(t *testing.T) {
	for n, want := range map[int]string{1: "(1 chart(s))", 4: "(4 chart(s))"} {
		f, err := probeChartMuseum(context.Background(), testEnv(t), jsonServer(t, "/api/charts", 200, cmCharts(n)))
		if err != nil || f == nil || f.ID != "network.unauth_services.chartmuseum" || f.Severity != check.High {
			t.Fatalf("%d charts: got %+v, %v", n, f, err)
		}
		if !strings.Contains(f.Evidence, want) || strings.Contains(f.Evidence, "secret") {
			t.Errorf("evidence %q", f.Evidence)
		}
	}
	long := cmCharts(probeBodyLimit/len(cmVersion) + 10)
	f, _ := probeChartMuseum(context.Background(), testEnv(t), jsonServer(t, "/api/charts", 200, long))
	if f == nil || !strings.Contains(f.Evidence, "at least") {
		t.Errorf("cut list: got %+v", f)
	}
}

func TestProbeChartMuseumLookalikes(t *testing.T) {
	v := fmt.Sprintf(cmVersion, "a", 1, "a", 1)
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"a":[]}`, `{"a":null}`, `{"a":{}}`, `{"a":[{}]}`, `{"a":["x"]}`,
		`{"a":[{"name":"a","version":"1"}]}`,
		`{"a":[` + v + `],"b":[{"name":"b"}]}`,
		`{"a":[` + v + `]`, // short broken reply
		`{"error":"unauthorized"}`,
		`[` + v + `]`,
	} {
		if f, _ := probeChartMuseum(context.Background(), testEnv(t), jsonServer(t, "/api/charts", 200, b)); f != nil {
			t.Errorf("%.70s: unexpected finding", b)
		}
	}
	for _, code := range []int{401, 403, 404} {
		if f, _ := probeChartMuseum(context.Background(), testEnv(t), jsonServer(t, "/api/charts", code, cmCharts(1))); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}
