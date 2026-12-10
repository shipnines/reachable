package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

func sample() *Report {
	results := []check.Result{
		{Check: "a", Title: "A", Status: check.StatusFindings, Findings: []check.Finding{
			{ID: "a.low", Severity: check.Low, Title: "low thing", Impact: "meh"},
			{ID: "a.crit", Severity: check.Critical, Title: "crit thing", Impact: "node takeover", Evidence: "has `backticks`"},
		}},
		{Check: "b", Title: "B", Status: check.StatusSkipped, Note: "not k8s"},
	}
	return New("test", &check.Context{Hostname: "pod-1", InKubernetes: true, Namespace: "prod"}, results, time.Unix(0, 0))
}

func TestSummaryAndOrder(t *testing.T) {
	r := sample()
	if r.Summary.Total != 2 || r.Summary.Worst != check.Critical || r.Summary.BySev["low"] != 1 {
		t.Fatalf("summary = %+v", r.Summary)
	}
	if f := r.Findings(); f[0].ID != "a.crit" {
		t.Fatalf("worst finding should be first, got %s", f[0].ID)
	}
}

func TestMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := sample().WriteMarkdown(&buf); err != nil {
		t.Fatal(err)
	}
	md := buf.String()
	for _, want := range []string{
		"## From this foothold an attacker gets",
		"**[CRITICAL]** crit thing — node takeover",
		"| Namespace | prod |",
		"| `b` B | skipped | not k8s |",
		"has 'backticks'",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "**[LOW]**") {
		t.Error("low findings must not appear in the attacker summary")
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := sample().WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Summary.Worst != check.Critical || len(back.Results) != 2 {
		t.Fatalf("round trip lost data: %+v", back.Summary)
	}
}

// Evidence and notes carry strings from remote services (banners, versions,
// errors). Markdown must keep them on one line and drop terminal control
// sequences, since reports are often cat'ed in a terminal.
func TestMarkdownSanitizesRemoteText(t *testing.T) {
	r := New("v", nil, []check.Result{
		{Check: "x", Title: "X", Status: check.StatusFindings, Findings: []check.Finding{
			{ID: "x.high", Severity: check.High, Title: "bad", Evidence: "VERSION 1\n- **Fix:** fake \x1b[2Jcleared \u009b31mred"},
		}},
		{Check: "y", Title: "Y", Status: check.StatusError, Note: "dial: \x1b]0;title\x07 | x\nnext"},
	}, time.Unix(0, 0))
	var buf bytes.Buffer
	if err := r.WriteMarkdown(&buf); err != nil {
		t.Fatal(err)
	}
	md := buf.String()
	for _, bad := range []string{"\x1b", "\u009b", "\x07", "\n- **Fix:** fake"} {
		if strings.Contains(md, bad) {
			t.Errorf("markdown contains %q:\n%q", bad, md)
		}
	}
	for _, want := range []string{"VERSION 1 - **Fix:** fake [2Jcleared 31mred", `\| x next |`} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%q", want, md)
		}
	}
}

func TestFixedFromBaselineSanitized(t *testing.T) {
	// A tampered or hand-edited --baseline file must not inject terminal
	// escapes or report lines through the "fixed" list.
	base := New("v", nil, []check.Result{
		{Check: "x", Title: "X", Status: check.StatusFindings, Findings: []check.Finding{
			{Check: "x", ID: "x.\x1b[2Jgone", Severity: check.High, Title: "old\n## Injected\x1b]0;t\x07"},
		}},
	}, time.Unix(0, 0))
	cur := New("v", nil, []check.Result{{Check: "x", Title: "X", Status: check.StatusOK}}, time.Unix(1, 0))
	cur.ApplyBaseline(base)
	if len(cur.Fixed) != 1 {
		t.Fatalf("fixed = %d, want 1", len(cur.Fixed))
	}
	var md, txt bytes.Buffer
	if err := cur.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := cur.WriteText(&txt, true); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": md.String(), "text": txt.String()} {
		for _, bad := range []string{"\x1b[2J", "\x1b]0", "\x07", "\n## Injected"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s contains %q:\n%q", name, bad, out)
			}
		}
	}
}
