package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
)

func res(id string, st check.Status, fs ...check.Finding) check.Result {
	for i := range fs {
		fs[i].Check = id
		fs[i].Key = fs[i].IdentityKey()
	}
	return check.Result{Check: id, Title: id, Status: st, Findings: fs}
}

func TestApplyBaseline(t *testing.T) {
	old := New("v1", nil, []check.Result{
		res("network.unauth_services", check.StatusFindings,
			check.Finding{ID: "network.unauth_services.redis", Severity: check.High, Subject: "10.0.0.1:6379", Evidence: "PING -> +PONG (old evidence)"},
			check.Finding{ID: "network.unauth_services.redis", Severity: check.High, Subject: "10.0.0.2:6379"},
		),
		res("secrets.env", check.StatusFindings, check.Finding{ID: "secrets.env.named", Severity: check.Medium, Title: "env secrets"}),
		res("k8s.rbac", check.StatusFindings, check.Finding{ID: "k8s.rbac.pods_create", Severity: check.Critical}),
	}, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))

	var buf bytes.Buffer
	if err := old.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	base, err := ReadReport(&buf)
	if err != nil {
		t.Fatal(err)
	}

	cur := New("v2", nil, []check.Result{
		res("network.unauth_services", check.StatusFindings,
			check.Finding{ID: "network.unauth_services.redis", Severity: check.High, Subject: "10.0.0.1:6379", Evidence: "different evidence now"},
			check.Finding{ID: "network.unauth_services.redis", Severity: check.High, Subject: "10.0.0.3:6379"},
		),
		res("secrets.env", check.StatusOK),
		res("k8s.rbac", check.StatusSkipped),
		res("host.privileges", check.StatusFindings, check.Finding{ID: "host.privileges.root", Severity: check.Medium}),
	}, time.Now())
	cur.ApplyBaseline(base)

	diff := map[string]string{}
	for _, f := range cur.Findings() {
		diff[f.IdentityKey()] = f.Diff
	}
	want := map[string]string{
		"network.unauth_services.redis@10.0.0.1:6379": DiffUnchanged, // evidence changed, identity did not
		"network.unauth_services.redis@10.0.0.3:6379": DiffNew,
		"host.privileges.root":                        DiffNew,
	}
	for k, v := range want {
		if diff[k] != v {
			t.Errorf("%s: diff %q, want %q (all: %v)", k, diff[k], v, diff)
		}
	}
	var fixed []string
	for _, f := range cur.Fixed {
		fixed = append(fixed, f.IdentityKey())
	}
	if strings.Join(fixed, ",") != "network.unauth_services.redis@10.0.0.2:6379,secrets.env.named" {
		t.Errorf("fixed = %v", fixed)
	}
	b := cur.Baseline
	if b.New != 2 || b.Unchanged != 1 || b.Fixed != 2 || b.NotRechecked != 1 || b.GeneratedAt != "2026-12-01T00:00:00Z" {
		t.Errorf("summary = %+v", *b)
	}
	if !cur.NewAtOrAbove(check.High) || cur.NewAtOrAbove(check.Critical) {
		t.Error("NewAtOrAbove wrong")
	}

	var md bytes.Buffer
	if err := cur.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"## Changes since baseline", "**2 new**, 1 unchanged, **2 fixed**, 1 not re-checked", "fixed: **[HIGH]**", "### [HIGH] NEW"} {
		if !strings.Contains(md.String(), s) {
			t.Errorf("markdown missing %q", s)
		}
	}
	var js bytes.Buffer
	_ = cur.WriteJSON(&js)
	for _, s := range []string{`"diff": "new"`, `"diff": "unchanged"`, `"fixed": [`, `"baseline": {`, `"key": "network.unauth_services.redis@10.0.0.3:6379"`} {
		if !strings.Contains(js.String(), s) {
			t.Errorf("json missing %s", s)
		}
	}
}

func TestBaselineDuplicateKeysPairOneToOne(t *testing.T) {
	dup := func(n int) []check.Result {
		var fs []check.Finding
		for i := 0; i < n; i++ {
			fs = append(fs, check.Finding{ID: "x.same", Severity: check.Low})
		}
		return []check.Result{res("x", check.StatusFindings, fs...)}
	}
	base := New("v", nil, dup(1), time.Now())
	cur := New("v", nil, dup(2), time.Now())
	cur.ApplyBaseline(base)
	if cur.Baseline.New != 1 || cur.Baseline.Unchanged != 1 {
		t.Fatalf("summary = %+v", *cur.Baseline)
	}
}

func TestReadReportRejectsOtherJSON(t *testing.T) {
	if _, err := ReadReport(strings.NewReader(`{"tool":"trivy"}`)); err == nil {
		t.Fatal("accepted foreign JSON")
	}
	if _, err := ReadReport(strings.NewReader(`not json`)); err == nil {
		t.Fatal("accepted garbage")
	}
	if _, err := LoadBaseline("/nonexistent/report.json"); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestNoBaselineNoDiffFields(t *testing.T) {
	var js bytes.Buffer
	_ = sample().WriteJSON(&js)
	if strings.Contains(js.String(), `"diff"`) || strings.Contains(js.String(), `"baseline"`) {
		t.Fatalf("diff fields present without baseline:\n%s", js.String())
	}
	var md bytes.Buffer
	_ = sample().WriteMarkdown(&md)
	if strings.Contains(md.String(), "NEW") || strings.Contains(md.String(), "baseline") {
		t.Fatal("markdown mentions baseline without one")
	}
}

// A baseline whose findings lack "check" (written by other tooling) still
// pairs with the check that ran: gone findings are fixed, not "not
// re-checked".
func TestBaselineFindingWithoutCheckField(t *testing.T) {
	base, err := ReadReport(strings.NewReader(`{"tool":"reachable","results":[{"check":"host.privileges","status":"findings","findings":[{"id":"host.privileges.root","severity":"medium"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cur := New("v", nil, []check.Result{{Check: "host.privileges", Status: check.StatusOK}}, time.Unix(0, 0))
	cur.ApplyBaseline(base)
	if cur.Baseline.Fixed != 1 || cur.Baseline.NotRechecked != 0 {
		t.Fatalf("summary %+v", cur.Baseline)
	}
}
