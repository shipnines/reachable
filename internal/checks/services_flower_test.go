package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const flowerPage = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Flower</title>` +
	`<link href="/static/css/flower.css" rel="stylesheet"></head><body><nav class="navbar">` +
	`<a class="navbar-brand" href="/">Flower</a><ul><li><a href="/workers">Workers</a></li>` +
	`<li><a href="/tasks">Tasks</a></li><li><a href="/broker">Broker</a></li></ul></nav></body></html>`

// flowerServer answers the API path with apiCode/apiBody and / with
// rootCode/rootBody, and records the paths asked.
func flowerServer(t *testing.T, apiCode int, apiBody string, rootCode int, rootBody string) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/api/task/types":
			if apiCode == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", `Basic realm="flower"`)
			}
			w.WriteHeader(apiCode)
			_, _ = w.Write([]byte(apiBody))
		case "/":
			w.WriteHeader(rootCode)
			_, _ = w.Write([]byte(rootBody))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), paths...)
	}
}

func TestProbeFlower(t *testing.T) {
	// API enabled (Flower 1.x, or 2.x with FLOWER_UNAUTHENTICATED_API).
	for body, want := range map[string]string{
		`{"task-types": ["billing.charge_card_secret", "mail.send"]}`: "2 task type(s)",
		`{"task-types": []}`: "0 task type(s)",
	} {
		addr, paths := flowerServer(t, 200, body, 200, flowerPage)
		f, err := probeFlower(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.flower" || f.Severity != check.High {
			t.Fatalf("%s: got %+v, %v", body, f, err)
		}
		if !strings.Contains(f.Evidence, want) || strings.Contains(f.Evidence, "secret") {
			t.Errorf("evidence %q", f.Evidence)
		}
		if p := paths(); len(p) != 1 {
			t.Errorf("requests %v, want only the API", p)
		}
	}
	// Flower 2.x without authentication: API refused, UI open.
	addr, paths := flowerServer(t, 401, "Access denied", 200, flowerPage)
	f, err := probeFlower(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.flower" || f.Severity != check.Medium {
		t.Fatalf("UI only: got %+v, %v", f, err)
	}
	if p := paths(); len(p) != 2 || p[1] != "/" {
		t.Errorf("requests %v", p)
	}
	// Flower 1.x navigation (Dashboard/Tasks/Broker/Monitor), URL prefix.
	old := strings.NewReplacer(`href="/workers"`, `href="/flower/dashboard"`, `href="/tasks"`, `href="/flower/tasks"`,
		`href="/broker"`, `href="/flower/broker"`).Replace(flowerPage)
	addr, _ = flowerServer(t, 401, "Access denied", 200, old)
	if f, _ := probeFlower(context.Background(), testEnv(t), addr); f == nil || f.Severity != check.Medium {
		t.Errorf("1.x page: got %+v", f)
	}
}

func TestProbeFlowerLookalikes(t *testing.T) {
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"task-types":null}`, `{"task-types":"x"}`, `{"task-types":[1]}`, `{"task_types":[]}`,
		`<html><title>Flower</title></html>`, `{"task-types":[`,
	} {
		addr, _ := flowerServer(t, 200, b, 200, flowerPage)
		if f, _ := probeFlower(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: unexpected finding", b)
		}
	}
	for name, c := range map[string]struct {
		apiCode  int
		rootCode int
		root     string
	}{
		"basic auth":        {401, 401, "Access denied"},
		"oauth redirect":    {401, 302, ""},
		"other 401 service": {401, 200, `<html><title>Grafana</title><a href="/tasks">x</a></html>`},
		"flower title only": {401, 200, `<html><title>Flower</title><body>flower shop</body></html>`},
		"403 not followed":  {403, 200, flowerPage},
		"404 not followed":  {404, 200, flowerPage},
	} {
		addr, paths := flowerServer(t, c.apiCode, "Access denied", c.rootCode, c.root)
		if f, _ := probeFlower(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
		if c.apiCode != 401 && len(paths()) != 1 {
			t.Errorf("%s: requests %v, want only the API", name, paths())
		}
	}
}
