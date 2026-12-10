package checks

import (
	"context"
	"strings"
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

func TestProbeVMSelect(t *testing.T) {
	const path = "/select/0/prometheus/api/v1/labels"
	f, err := probeVMSelect(context.Background(), testEnv(t), jsonServer(t, path, 200, `{"status":"success","isPartial":false,"data":["__name__","secret_label","job"]}`))
	if err != nil || f == nil || f.ID != "network.unauth_services.victoriametrics" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(3 label name(s))") || strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "__name__") {
		t.Errorf("evidence %q", f.Evidence)
	}
	for _, c := range []struct {
		code int
		body string
	}{
		{200, `{"status":"error","data":["a"]}`}, {200, `{"data":["a"]}`}, {200, `{"status":"success","data":{}}`},
		{200, `{"status":"success","data":null}`}, {200, `{"status":"success","data":[1]}`}, {200, `["a"]`},
		{200, `{"status":"success","data":["a",`}, {401, `{"status":"success","data":["a"]}`}, {404, `not found`},
	} {
		if f, _ := probeVMSelect(context.Background(), testEnv(t), jsonServer(t, path, c.code, c.body)); f != nil {
			t.Errorf("%d %s: unexpected finding", c.code, c.body)
		}
	}
}
