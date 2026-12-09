package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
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
