package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const blackboxLanding = `<html>
    <head><title>Blackbox Exporter</title></head>
    <body>
    <h1>Blackbox Exporter</h1>
    <p><a href="probe?target=prometheus.io&module=http_2xx">Probe prometheus.io for http_2xx</a></p>
    <p><a href="metrics">Metrics</a></p>
    <h2>Recent Probes</h2>
    <table border='1'><tr><th>Module</th><th>Target</th><th>Result</th><th>Debug</th>
    <tr><td>http_2xx</td><td>https://secret-internal.svc/health</td><td>Success</td></tr></table></body></html>`

func TestProbeBlackboxExporter(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{"/": {200, "", blackboxLanding}})
	f, err := probeBlackboxExporter(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.blackbox_exporter" || f.Severity != check.Medium {
		t.Fatalf("got %+v, %v", f, err)
	}
	if strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "prometheus.io") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if got := asked(); strings.Join(got, ",") != "/" {
		t.Errorf("requests %v (probe must never be called)", got)
	}
}

func TestProbeBlackboxExporterLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{200, `<html><title>Blackbox Exporter</title><a href="metrics">Metrics</a></html>`}, // no probe link
		{200, `<html><title>Node Exporter</title><a href="probe?target=x">x</a></html>`},
		{200, `<html><title>Prometheus Time Series Collection and Processing Server</title></html>`},
		{http.StatusUnauthorized, blackboxLanding},
		{http.StatusNotFound, "404 page not found"},
	} {
		addr, _ := vscodeServer(t, map[string]vscodeReply{"/": {c.status, "", c.body}})
		if f, _ := probeBlackboxExporter(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.50s: unexpected finding %+v", c.status, c.body, f)
		}
	}
}
