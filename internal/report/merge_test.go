package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
)

func podReport(ns, pod string, fs ...check.Finding) *Report {
	return New("v0.2", &check.Context{Namespace: ns, Hostname: pod}, []check.Result{{Check: "x", Status: check.StatusFindings, Findings: fs}}, time.Unix(100, 0))
}

func TestMerge(t *testing.T) {
	shop := podReport("shop", "api-1",
		check.Finding{ID: "network.unauth_services.reachable", Severity: check.Info, Title: "Reachable", Evidence: "10.0.0.5:6379, 10.0.0.6:5432", Targets: []string{"10.0.0.5:6379", "10.0.0.6:5432"}},
		check.Finding{ID: "network.expect_deny.connected", Severity: check.High, Title: "Seg", Subject: "db.prod:5432", Targets: []string{"db.prod:5432"}},
		check.Finding{ID: "network.unauth_services.redis", Severity: check.High, Title: "Redis"},
	)
	// A report written before Targets existed: endpoints from evidence.
	old := podReport("web", "front-1",
		check.Finding{ID: "network.unauth_services.reachable", Severity: check.Info, Title: "Reachable", Evidence: "10.0.0.5:6379 (+3 more) (2 on ports intercepted by a proxy or mesh sidecar not listed)"},
		check.Finding{ID: "k8s.rbac.pods_create", Severity: check.Critical, Title: "Pods"},
	)
	clean := podReport("batch", "job-1")
	m := Merge([]*Report{clean, shop, old}, time.Unix(200, 0))

	var labels []string
	for _, s := range m.Sources {
		labels = append(labels, s.Label())
	}
	if strings.Join(labels, ",") != "web/front-1,shop/api-1,batch/job-1" {
		t.Fatalf("source order %v (worst first, clean last)", labels)
	}
	if m.Findings[0].Source != 0 || m.Findings[0].ID != "k8s.rbac.pods_create" {
		t.Errorf("first finding %+v", m.Findings[0])
	}
	want := []Edge{
		{"shop", "10.0.0.5:6379", "reachable"},
		{"shop", "10.0.0.6:5432", "reachable"},
		{"shop", "db.prod:5432", "expect_deny"},
		{"web", "10.0.0.5:6379", "reachable"},
	}
	if len(m.Matrix) != len(want) {
		t.Fatalf("matrix %+v", m.Matrix)
	}
	for i := range want {
		if m.Matrix[i] != want[i] {
			t.Errorf("matrix[%d] = %+v, want %+v", i, m.Matrix[i], want[i])
		}
	}

	var md, js bytes.Buffer
	if err := m.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"| web/front-1 | 2 | CRITICAL |", "| batch/job-1 | 0 | — |", "### shop/api-1",
		"| From namespace | 10.0.0.5:6379 | 10.0.0.6:5432 | db.prod:5432 |", "| shop | open | open | **open (should be denied)** |", "| web | open |  |  |"} {
		if !strings.Contains(md.String(), s) {
			t.Errorf("markdown missing %q:\n%s", s, md.String())
		}
	}
	if err := m.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	var back Merged
	if err := json.Unmarshal(js.Bytes(), &back); err != nil || back.Kind != "merge" || len(back.Matrix) != 4 || len(back.Sources) != 3 {
		t.Fatalf("json: %v %+v", err, back)
	}
}

func TestMergeMatrixAsListWhenWide(t *testing.T) {
	var targets []string
	for i := 0; i < maxMatrixColumns+1; i++ {
		targets = append(targets, "10.0.1."+string(rune('a'+i))+":80")
	}
	r := podReport("shop", "p", check.Finding{ID: "network.unauth_services.reachable", Targets: targets})
	var md bytes.Buffer
	if err := Merge([]*Report{r}, time.Unix(0, 0)).WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "| From namespace | Target | |") || strings.Count(md.String(), "| shop | 10.0.1.") != len(targets) {
		t.Fatalf("markdown:\n%s", md.String())
	}
}

// Reports come from many pods: their text must not forge Markdown.
func TestMergeSanitizes(t *testing.T) {
	r := podReport("shop|x", "p\n## Injected",
		check.Finding{ID: "x.y", Severity: check.High, Title: "t\x1b[2J", Evidence: "e`\n## Fake"})
	var md bytes.Buffer
	if err := Merge([]*Report{r}, time.Unix(0, 0)).WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\n## Injected", "\n## Fake", "\x1b", "shop|x"} {
		if strings.Contains(md.String(), bad) {
			t.Errorf("markdown contains %q", bad)
		}
	}
}
