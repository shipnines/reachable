package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeDevTools(t *testing.T) {
	for _, c := range []struct {
		name, body, title, version string
	}{
		{"chrome", `{"Browser":"HeadlessChrome/120.0.6099.109","Protocol-Version":"1.3","User-Agent":"Mozilla/5.0",` +
			`"V8-Version":"12.0.267.8","WebKit-Version":"537.36","webSocketDebuggerUrl":"ws://10.0.0.5:9222/devtools/browser/secret-uuid"}`,
			"Chrome DevTools", "HeadlessChrome/120.0.6099.109, protocol 1.3"},
		{"node", `{"Browser":"node.js/v20.10.0","Protocol-Version":"1.1"}`, "Node.js", "node.js/v20.10.0, inspector protocol 1.1"},
		{"deno", `{"Browser":"Deno/1.40.0","Protocol-Version":"1.3","V8-Version":"12.1"}`, "Node.js / Deno", "Deno/1.40.0"},
	} {
		var uris []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uris = append(uris, r.Method+" "+r.URL.RequestURI())
			if r.URL.Path != "/json/version" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(c.body))
		}))
		f, err := probeDevTools(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
		srv.Close()
		if err != nil || f == nil || f.ID != "network.unauth_services.devtools" || f.Severity != check.Critical {
			t.Fatalf("%s: got %+v, %v", c.name, f, err)
		}
		if !strings.Contains(f.Title, c.title) || !strings.Contains(f.Evidence, c.version) || strings.Contains(f.Evidence, "secret") {
			t.Errorf("%s: title %q evidence %q", c.name, f.Title, f.Evidence)
		}
		if len(uris) != 1 || uris[0] != "GET /json/version" {
			t.Errorf("%s: requests %v, want one GET /json/version", c.name, uris)
		}
	}
}

// Chrome refuses Host names (DNS-rebinding guard) but still answers by IP.
func TestProbeDevToolsHostRefusal(t *testing.T) {
	f, err := probeDevTools(context.Background(), testEnv(t), jsonServer(t, "/json/version", 500, chromeHostRefusal))
	if err != nil || f == nil || f.ID != "network.unauth_services.devtools" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
}

func TestProbeDevToolsLookalikes(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"browserless token", 401, `Unauthorized`},
		{"browserless forbidden", 403, `{"Browser":"HeadlessChrome/120","Protocol-Version":"1.3"}`},
		{"not found", 404, `{"Browser":"HeadlessChrome/120","Protocol-Version":"1.3"}`},
		{"other 500", 500, `Internal Server Error`},
		{"refusal on 200", 200, chromeHostRefusal},
		{"empty", 200, `{}`},
		{"no browser", 200, `{"Protocol-Version":"1.3"}`},
		{"no protocol", 200, `{"Browser":"Chrome/120"}`},
		{"protocol word", 200, `{"Browser":"Chrome/120","Protocol-Version":"latest"}`},
		{"protocol three parts", 200, `{"Browser":"Chrome/120","Protocol-Version":"1.3.0"}`},
		{"app version", 200, `{"version":"1.3","name":"api"}`},
		{"array", 200, `[]`},
	} {
		f, err := probeDevTools(context.Background(), testEnv(t), jsonServer(t, "/json/version", c.status, c.body))
		if f != nil || err != nil {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
	}
}
