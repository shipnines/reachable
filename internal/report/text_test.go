package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

func TestWriteTextPlain(t *testing.T) {
	var buf bytes.Buffer
	if err := sample().WriteText(&buf, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("colour codes without colour:\n%s", out)
	}
	lines := strings.Split(out, "\n")
	if !strings.HasPrefix(lines[0], "reachable test — host pod-1") || !strings.Contains(lines[0], "kubernetes ns prod") {
		t.Errorf("header = %q", lines[0])
	}
	crit := strings.Index(out, "CRIT  a.crit")
	low := strings.Index(out, "LOW   a.low")
	if crit < 0 || low < 0 || crit > low {
		t.Errorf("findings missing or not worst-first:\n%s", out)
	}
	if !strings.Contains(out, "      has `backticks`") {
		t.Errorf("evidence not indented:\n%s", out)
	}
	if !strings.Contains(out, "2 findings: 1 critical, 1 low (2 checks, 1 skipped, 0 errors)") {
		t.Errorf("summary missing:\n%s", out)
	}
}

func TestWriteTextColorAndSanitize(t *testing.T) {
	r := New("v", nil, []check.Result{
		{Check: "x", Status: check.StatusFindings, Findings: []check.Finding{
			{ID: "x.high", Severity: check.High, Title: "bad", Evidence: "line1\nline2 \x1b[2Jcleared", Diff: DiffNew},
		}},
		{Check: "y", Status: check.StatusError, Note: "boom"},
	}, time.Now())
	r.Baseline = &BaselineSummary{New: 1, Fixed: 1}
	r.Fixed = []check.Finding{{ID: "z.gone", Severity: check.Medium, Title: "old thing"}}
	var buf bytes.Buffer
	if err := r.WriteText(&buf, true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{ansiRed + "HIGH" + ansiReset, "NEW", "FIXD", "z.gone", "baseline: ", "error" + ansiReset + " y: boom", "line1 line2 [2Jcleared"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%q", want, out)
		}
	}
	if strings.Contains(out, "\x1b[2J") {
		t.Error("control sequence from evidence passed through")
	}
}

func TestWriteTextEmpty(t *testing.T) {
	var buf bytes.Buffer
	_ = New("v", nil, nil, time.Now()).WriteText(&buf, false)
	if !strings.Contains(buf.String(), "No findings. (0 checks") {
		t.Fatalf("got %q", buf.String())
	}
}

func TestHostNetworkInHeaders(t *testing.T) {
	r := sample()
	var md, txt bytes.Buffer
	if err := r.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteText(&txt, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md.String(), "Host network") || strings.Contains(txt.String(), "host network") {
		t.Fatal("host network shown without hostNetwork")
	}
	r.Context.HostNetwork = true
	md.Reset()
	txt.Reset()
	_ = r.WriteMarkdown(&md)
	_ = r.WriteText(&txt, false)
	if !strings.Contains(md.String(), "| Host network | yes") {
		t.Errorf("markdown header lacks host network:\n%s", md.String())
	}
	if first, _, _ := strings.Cut(txt.String(), "\n"); !strings.Contains(first, "host network") {
		t.Errorf("text header lacks host network: %q", first)
	}
}
