package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// Hubble UI's index.html (src/index.html) as built: webpack adds the bundle.
const hubbleUIPage = `<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>Hubble UI</title>
    <base href="/" />
    <link rel="icon" type="image/png" sizes="32x32" href="favicon-32x32.png" />
  <script defer="defer" src="/app.7f3a.js"></script></head>
  <body>
    <div id="app" class="test"></div>
  </body>
</html>`

func TestProbeHubbleUI(t *testing.T) {
	for _, page := range []string{hubbleUIPage, `<html><head><title>Hubble UI</title></head><body><div id=app></div></body></html>`} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/": {200, "", page}})
		f, err := probeHubbleUI(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.hubble_ui" || f.Severity != check.Medium {
			t.Fatalf("got %+v, %v", f, err)
		}
		if got := asked(); strings.Join(got, ",") != "/" {
			t.Errorf("requests %v, want only /", got)
		}
	}
}

func TestProbeHubbleUILookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{http.StatusFound, ""}, // oauth2-proxy sign-in redirect
		{http.StatusForbidden, hubbleUIPage},
		{http.StatusUnauthorized, hubbleUIPage},
		{200, `<html><title>Hubble UI</title><body>no app</body></html>`},
		{200, `<html><title>Hubble UI login</title><div id="app"></div></html>`},
		{200, `<html><title>Grafana</title><div id="app"></div></html>`},
		{200, `<html><div id="app"></div>Hubble UI</html>`}, // no title
		{http.StatusNotFound, "404 page not found"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/": {c.status, "/oauth2/start", c.body}})
		if f, _ := probeHubbleUI(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.50s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%d: %d requests %v", c.status, len(got), got)
		}
	}
}
