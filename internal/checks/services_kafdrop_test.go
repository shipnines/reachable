package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// Excerpt of Kafdrop 4's cluster overview (template.ftlh + cluster-overview.ftlh).
const kafdropOverview = `<!DOCTYPE html><html><head>
    <title>Kafdrop: Broker List</title>
    <link type="image/svg+xml" rel="icon" href="/images/kafdrop-logo.svg">
</head><body>
<div class="container">
    <h2>Kafka Cluster Overview</h2>
    <table class="table table-bordered overview">
        <tr><td><i class="fa fa-server"></i>&nbsp;&nbsp;Bootstrap servers</td><td>kafka-0.kafka-headless.payments.svc:9092</td></tr>
        <tr><td><i class="fa fa-database"></i>&nbsp;&nbsp;Total topics</td><td>42</td></tr>
    </table>
    <div id="topics"><a href="/topic/payments.card-events">payments.card-events</a></div>
</div></body></html>`

func TestProbeKafdrop(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{"/": {200, "", kafdropOverview}})
	f, err := probeKafdrop(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.kafdrop" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	for _, leak := range []string{"payments", "kafka-0", "9092", "card-events"} {
		if strings.Contains(f.Evidence, leak) {
			t.Errorf("evidence leaks %q: %q", leak, f.Evidence)
		}
	}
	if got := asked(); strings.Join(got, ",") != "/" {
		t.Errorf("requests %v, want only /", got)
	}
}

func TestProbeKafdropLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{http.StatusFound, ""}, // authenticating proxy redirect
		{http.StatusUnauthorized, kafdropOverview},
		{200, `<html><title>Kafdrop: Error</title><h2>Error</h2></html>`},                       // Kafka unreachable
		{200, `<html><title>UI for Apache Kafka</title><h2>Kafka Cluster Overview</h2></html>`}, // other UI
		{200, `<html><h2>Kafka Cluster Overview</h2>Kafdrop: Broker List</html>`},               // no title
		{http.StatusNotFound, "404 page not found"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/": {c.status, "/oauth2/start", c.body}})
		if f, _ := probeKafdrop(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.50s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%d: %d requests %v", c.status, len(got), got)
		}
	}
}
