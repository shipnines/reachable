package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const graphiteNode = `{"leaf":0,"context":{},"text":"secret_host","expandable":1,"id":"secret_host","allowChildren":1}`

func TestProbeGraphite(t *testing.T) {
	f, err := probeGraphite(context.Background(), testEnv(t), jsonServer(t, "/metrics/find", 200, `[`+graphiteNode+`,`+graphiteNode+`]`))
	if err != nil || f == nil || f.ID != "network.unauth_services.graphite" || f.Severity != check.Medium {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(2 top-level node(s))") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
}

func TestProbeGraphiteLookalikes(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
	}{
		{200, `[]`}, {200, `{}`}, {200, `null`}, {200, `[{}]`}, {200, `["a"]`},
		{200, `[{"text":"a","id":"a"}]`},
		{200, `[` + graphiteNode + `,{"text":"a"}]`},
		{200, `{"metrics":[` + graphiteNode + `]}`},
		{200, `[` + graphiteNode}, // short broken reply
		{401, `[` + graphiteNode + `]`}, {404, `Not found`},
	} {
		if f, _ := probeGraphite(context.Background(), testEnv(t), jsonServer(t, "/metrics/find", c.code, c.body)); f != nil {
			t.Errorf("%d %.60s: unexpected finding", c.code, c.body)
		}
	}
}
