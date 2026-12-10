package checks

import (
	"context"
	"testing"

	"github.com/rsk0-app/reachable/internal/check"
)

// vmIndex is the shape of single-node VictoriaMetrics' root page.
const vmIndex = `<h2>Single-node VictoriaMetrics</h2>See docs at <a href='https://docs.victoriametrics.com/'>https://docs.victoriametrics.com/</a><br>` +
	`Useful endpoints:<br><a href="vmui">vmui</a> - Web UI<br><a href="targets">targets</a> - status for discovered active targets<br>` +
	`<a href="metrics">metrics</a> - internal metrics<br><a href="-/reload">-/reload</a> - reload configuration<br>`

func TestProbeVictoriaMetrics(t *testing.T) {
	// Relative links as served, and the absolute form some versions use.
	for _, body := range []string{vmIndex, `<h2>Single-node VictoriaMetrics</h2><a href="/vmui">/vmui</a>`} {
		f, err := probeVictoriaMetrics(context.Background(), testEnv(t), jsonServer(t, "/", 200, body))
		if err != nil || f == nil || f.ID != "network.unauth_services.victoriametrics" || f.Severity != check.High {
			t.Fatalf("got %+v, %v", f, err)
		}
	}
}

func TestProbeVictoriaMetricsLookalikes(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
	}{
		{200, `<h1>VictoriaMetrics</h1><a href="vmui">`},                 // no marker heading
		{200, `<h2>Single-node VictoriaMetrics</h2>`},                    // no endpoint index
		{200, `<html><title>vmui</title><a href="vmui">vmui</a></html>`}, // UI only
		{200, `Single-node VictoriaMetrics vmui`},                        // text, not the page
		{401, vmIndex}, {403, vmIndex}, {302, vmIndex}, {404, vmIndex},
	} {
		if f, _ := probeVictoriaMetrics(context.Background(), testEnv(t), jsonServer(t, "/", c.code, c.body)); f != nil {
			t.Errorf("%d %.40s: unexpected finding", c.code, c.body)
		}
	}
}
