package checks

import (
	"context"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeAlloy(t *testing.T) {
	for _, body := range []string{"Alloy is ready.", "Alloy is ready.\n"} {
		f, err := probeAlloy(context.Background(), testEnv(t), jsonServer(t, "/-/ready", 200, body))
		if err != nil || f == nil || f.ID != "network.unauth_services.alloy" || f.Severity != check.Medium {
			t.Fatalf("%q: got %+v, %v", body, f, err)
		}
	}
	for _, c := range []struct {
		code int
		body string
	}{
		{200, "Prometheus Server is Ready.\n"}, {200, "Agent is Ready.\n"}, {200, "ready"}, {200, "Alloy is ready. Not really"},
		{503, "Alloy is not ready.\n"}, {401, "Alloy is ready."}, {404, "404 page not found"},
	} {
		if f, _ := probeAlloy(context.Background(), testEnv(t), jsonServer(t, "/-/ready", c.code, c.body)); f != nil {
			t.Errorf("%d %q: unexpected finding", c.code, c.body)
		}
	}
}
