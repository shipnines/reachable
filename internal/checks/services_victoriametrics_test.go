package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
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

// vmagentIndex is the shape of vmagent's root page.
const vmagentIndex = `<h2>vmagent</h2>See docs at <a href='https://docs.victoriametrics.com/vmagent/'>https://docs.victoriametrics.com/vmagent/</a></br>` +
	`Useful endpoints:</br><a href="targets">targets</a> - status for discovered active targets</br>` +
	`<a href="service-discovery">service-discovery</a> - labels before and after relabeling for discovered targets</br>` +
	`<a href="config">config</a> - -promscrape.config contents</br><a href="metrics">metrics</a> - internal metrics</br>`

func TestProbeVMAgent(t *testing.T) {
	// Current docs links, and the older vmagent.html form.
	for _, body := range []string{vmagentIndex, strings.ReplaceAll(vmagentIndex, "vmagent/'", "vmagent.html'")} {
		f, err := probeVMAgent(context.Background(), testEnv(t), jsonServer(t, "/", 200, body))
		if err != nil || f == nil || f.ID != "network.unauth_services.vmagent" || f.Severity != check.Medium {
			t.Fatalf("got %+v, %v", f, err)
		}
	}
}

func TestProbeVMAgentLookalikes(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
	}{
		{200, vmIndex},            // single-node VictoriaMetrics is its own probe
		{200, `<h2>vmagent</h2>`}, // no docs link or endpoint index
		{200, `<h1>vmagent</h1> docs.victoriametrics.com/vmagent targets`}, // other heading
		{200, `vmagent docs.victoriametrics.com/vmagent targets`},          // text, not the page
		{200, `<h2>vmagent</h2> docs.victoriametrics.com/vmagent/`},        // no endpoint index
		{200, `<h2>vmalert</h2>See docs at <a href='https://docs.victoriametrics.com/vmalert/'></a> targets`},
		{401, vmagentIndex}, {403, vmagentIndex}, {302, vmagentIndex}, {404, vmagentIndex},
	} {
		if f, _ := probeVMAgent(context.Background(), testEnv(t), jsonServer(t, "/", c.code, c.body)); f != nil {
			t.Errorf("%d %.40s: unexpected finding", c.code, c.body)
		}
	}
	if f, _ := probeVictoriaMetrics(context.Background(), testEnv(t), jsonServer(t, "/", 200, vmagentIndex)); f != nil {
		t.Errorf("single-node probe matched vmagent's page: %+v", f)
	}
}
