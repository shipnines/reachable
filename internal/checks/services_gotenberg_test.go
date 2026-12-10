package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeGotenberg(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
		sev  check.Severity
		want string
	}{
		{200, `{"status":"up","details":{"chromium":{"status":"up","timestamp":"2024-11-02T10:00:00Z"},` +
			`"libreoffice":{"status":"up","timestamp":"2024-11-02T10:00:00Z"}}}`, check.Medium, "Chromium module"},
		{503, `{"status":"down","details":{"chromium":{"status":"down","timestamp":"x","error":"secret"}}}`, check.Medium, "Service Unavailable"},
		{200, `{"status":"up","details":{"libreoffice":{"status":"up","timestamp":"x"}}}`, check.Low, "(Gotenberg health; nothing converted)"},
	} {
		f, err := probeGotenberg(context.Background(), testEnv(t), jsonServer(t, "/health", c.code, c.body))
		if err != nil || f == nil || f.ID != "network.unauth_services.gotenberg" || f.Severity != c.sev {
			t.Fatalf("%s: got %+v, %v", c.body, f, err)
		}
		if !strings.Contains(f.Evidence, c.want) || strings.Contains(f.Evidence, "secret") {
			t.Errorf("evidence %q", f.Evidence)
		}
	}
}

func TestProbeGotenbergLookalikes(t *testing.T) {
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"status":"up"}`, `{"status":"UP","details":{"chromium":{"status":"up"}}}`,
		`{"status":"up","details":{"db":{"status":"up"}}}`, `{"status":"up","details":{"chromium":{}}}`,
		`{"status":"pass","checks":{"chromium":[{"status":"pass"}]}}`, `{"status":"ok"}`,
		`{"status":"UP","components":{"diskSpace":{"status":"UP"}}}`,
	} {
		if f, _ := probeGotenberg(context.Background(), testEnv(t), jsonServer(t, "/health", 200, b)); f != nil {
			t.Errorf("%s: unexpected finding", b)
		}
	}
	for _, code := range []int{401, 404, 500} {
		if f, _ := probeGotenberg(context.Background(), testEnv(t), jsonServer(t, "/health", code,
			`{"status":"up","details":{"chromium":{"status":"up"}}}`)); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}
