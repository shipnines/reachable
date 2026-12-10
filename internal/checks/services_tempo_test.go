package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeTempo(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		sev    check.Severity
		evid   string
	}{
		"open":         {200, `{"tagNames":["http.url","secret.attr","service.name"],"metrics":{"inspectedBytes":"1024"}}`, check.High, "3 attribute name(s)"},
		"open, empty":  {200, `{"tagNames":[]}`, check.High, "0 attribute name(s)"},
		"multi-tenant": {401, "no org id\n", check.Medium, `401 "no org id"`},
	} {
		addr := jsonServer(t, "/api/search/tags", c.status, c.body)
		f, err := probeTempo(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.tempo" || f.Severity != c.sev {
			t.Fatalf("%s: got %+v, %v", name, f, err)
		}
		if !strings.Contains(f.Evidence, c.evid) || strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "http.url") {
			t.Errorf("%s: evidence %q", name, f.Evidence)
		}
	}
}

func TestProbeTempoLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{200, `{}`}, {200, `[]`}, {200, `null`}, {200, `{"tagNames":null}`}, {200, `{"tagNames":"a"}`},
		{200, `{"status":"success","data":["job"]}`}, // Loki/Prometheus label list
		{200, `{"scopes":[{"name":"span","tags":["a"]}]}`},
		{401, `Unauthorized`}, {403, `no org id`}, {http.StatusNotFound, `404 page not found`},
	} {
		if f, _ := probeTempo(context.Background(), testEnv(t), jsonServer(t, "/api/search/tags", c.status, c.body)); f != nil {
			t.Errorf("%d %s: unexpected finding %+v", c.status, c.body, f)
		}
	}
}
