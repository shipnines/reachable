package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVersionAndList(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "reachable ") {
		t.Fatalf("version: %d %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"list"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "network.egress") {
		t.Fatalf("list: %d %q", code, out.String())
	}
}

func TestBadInput(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{"frobnicate"},
		{"scan", "--format", "xml"},
		{"scan", "--fail-on", "severe"},
		{"scan", "--only", "nope"},
		{"scan", "--concurrency", "0"},
		{"scan", "--concurrency", "1000"},
		{"scan", "--scan-cidr", "10.0.0.0/16"},
		{"scan", "--scan-cidr", "nope"},
		{"scan", "--scan-cidr", "10.0.0.0/22,10.0.4.0/22"},
		{"scan", "--ports", "8080"},
		{"scan", "--expect-deny", "db"},
		{"scan", "--expect-deny", "db:0"},
		{"scan", "--targets", "redis"},
		{"scan", "--targets", "redis:6379,10.0.0.1:99999"},
		{"scan", "--targets", ":6379"},
		{"scan", "--only", "secrets.env", "stray"},
		{"scan", "--scan-cidr", "10.0.0.0/24", "--ports", "99999"},
		{"scan", "--fail-on-new", "high"},
		{"scan", "--max-duration", "-1s"},
		{"scan", "--timeout", "0"},
		{"scan", "--notify-url", "https://hooks.example.com/x"},
		{"scan", "--baseline", "/nonexistent/report.json", "--notify-url", "hooks.example.com"},
		{"scan", "--timeout", "-1s"},
		{"scan", "--max-duration", "soon"},
		{"scan", "--baseline", "/nonexistent/report.json"},
	} {
		if code := run(args, &out, &errb); code != 64 {
			t.Errorf("%v: exit %d, want 64", args, code)
		}
	}
}

func TestScanJSONOffline(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-network", "--format", "json", "--only", "host.runtime_socket"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep map[string]any
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if rep["tool"] != "reachable" {
		t.Fatalf("unexpected report: %v", rep)
	}
}

func TestScanWithBaseline(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	// A baseline finding from a check that is not selected this run must be
	// reported as not re-checked, never as fixed.
	content := `{"tool":"reachable","version":"old","generated_at":"2026-12-01T00:00:00Z","results":[
	 {"check":"k8s.rbac","status":"findings","findings":[{"id":"k8s.rbac.pods_create","check":"k8s.rbac","severity":"critical","title":"pods"}]}]}`
	if err := os.WriteFile(base, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	// No --fail-on-new here: what the local checks find depends on the
	// machine running the tests (CI runners have a docker.sock).
	code := run([]string{"scan", "--no-network", "--format", "json", "--only", "host.runtime_socket", "--baseline", base}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep struct {
		Baseline struct {
			Fixed        int `json:"fixed"`
			NotRechecked int `json:"not_rechecked"`
		} `json:"baseline"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Baseline.NotRechecked != 1 || rep.Baseline.Fixed != 0 {
		t.Fatalf("baseline summary = %+v\n%s", rep.Baseline, out.String())
	}
}

// TestScanFailOnNewAgainstOwnBaseline is deterministic on any machine: a
// run compared with its own report has no new findings, so even
// --fail-on-new info must exit 0.
func TestScanFailOnNewAgainstOwnBaseline(t *testing.T) {
	base := filepath.Join(t.TempDir(), "self.json")
	args := []string{"scan", "--no-network", "--only", "host,secrets"}
	var out, errb bytes.Buffer
	if code := run(append(args, "--format", "json", "--out", base), &out, &errb); code != 0 {
		t.Fatalf("first run exit %d: %s", code, errb.String())
	}
	if code := run(append(args, "--format", "json", "--baseline", base, "--fail-on-new", "info"), &out, &errb); code != 0 {
		t.Fatalf("second run exit %d (new findings against own baseline): %s\n%s", code, errb.String(), out.String())
	}
}

func TestScanTextFormatAndDefault(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "--no-network", "--format", "text", "--only", "host.runtime_socket"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.HasPrefix(out.String(), "reachable ") || strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("text output = %q", out.String())
	}
	// Not a terminal: the default stays Markdown.
	out.Reset()
	if code := run([]string{"scan", "--no-network", "--only", "host.runtime_socket"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(out.String(), "# reachable report") {
		t.Fatalf("default output is not markdown: %q", out.String()[:40])
	}
	if isTerminal(&out) {
		t.Fatal("buffer detected as terminal")
	}
}

func TestScanMaxDuration(t *testing.T) {
	var out, errb bytes.Buffer
	// 1ns: the deadline has passed before the first check starts, so every
	// selected check is reported as budget exceeded and the report is
	// still written.
	code := run([]string{"scan", "--no-network", "--format", "json", "--only", "host", "--max-duration", "1ns"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep struct {
		Results []struct {
			Status string `json:"status"`
			Note   string `json:"note"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) == 0 {
		t.Fatal("no results")
	}
	// The 1ns timer fires asynchronously, so the very first check may
	// occasionally start (and finish) before cancellation; every later one
	// must be cut.
	for i, r := range rep.Results {
		if i == 0 && r.Status != "error" {
			continue
		}
		if r.Status != "error" || !strings.HasPrefix(r.Note, "budget exceeded") {
			t.Errorf("result %d = %+v", i, r)
		}
	}
	if len(rep.Results) < 2 {
		t.Fatalf("need at least two host checks, got %d", len(rep.Results))
	}
	// JSON on stdout: no warning, `kubectl logs` would mix it into the JSON.
	if strings.Contains(errb.String(), "did not finish") {
		t.Errorf("warning with JSON on stdout: %q", errb.String())
	}
	// Markdown, or JSON to a file: failed checks are called out on stderr.
	for _, args := range [][]string{
		{"scan", "--no-network", "--format", "md", "--only", "host", "--max-duration", "1ns"},
		{"scan", "--no-network", "--format", "json", "--out", filepath.Join(t.TempDir(), "r.json"), "--only", "host", "--max-duration", "1ns"},
	} {
		out.Reset()
		errb.Reset()
		if code := run(args, &out, &errb); code != 0 {
			t.Fatalf("%v: exit %d", args, code)
		}
		if !strings.Contains(errb.String(), "check(s) did not finish, results are incomplete: host.") {
			t.Errorf("%v: stderr %q", args, errb.String())
		}
	}
}

func TestScanFix(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-network", "--format", "json", "--only", "host.privileges", "--fix"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep struct {
		Summary struct {
			Total int `json:"total"`
		} `json:"summary"`
		Fixes []struct {
			ID string `json:"id"`
		} `json:"fixes"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	// Findings depend on where the test runs (root or not); fixes must
	// follow them.
	if (rep.Summary.Total > 0) != (len(rep.Fixes) > 0) {
		t.Fatalf("findings %d, fixes %v", rep.Summary.Total, rep.Fixes)
	}
}

func TestMergeCLI(t *testing.T) {
	dir := t.TempDir()
	var paths []string
	for _, ns := range []string{"a", "b"} {
		var out, errb bytes.Buffer
		if code := run([]string{"scan", "--no-network", "--format", "json", "--only", "host.runtime_socket"}, &out, &errb); code != 0 {
			t.Fatalf("scan: %d %s", code, errb.String())
		}
		p := dir + "/" + ns + ".json"
		if err := os.WriteFile(p, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	var out, errb bytes.Buffer
	if code := run(append([]string{"merge", "--format", "json"}, paths...), &out, &errb); code != 0 {
		t.Fatalf("merge: %d %s", code, errb.String())
	}
	var m struct {
		Kind    string `json:"kind"`
		Sources []any  `json:"sources"`
	}
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m.Kind != "merge" || len(m.Sources) != 2 {
		t.Fatalf("merge output: %v %s", err, out.String())
	}
	for _, args := range [][]string{{"merge"}, {"merge", "--format", "xml", paths[0]}, {"merge", dir + "/missing.json"}} {
		if code := run(args, &out, &errb); code != 64 {
			t.Errorf("%v: exit %d, want 64", args, code)
		}
	}
	bad := dir + "/bad.json"
	os.WriteFile(bad, []byte(`{"tool":"other"}`), 0o600)
	if code := run([]string{"merge", bad}, &out, &errb); code != 64 {
		t.Errorf("non-reachable JSON accepted: exit %d", code)
	}
	// A merged report is not a scan report: merging it again would read
	// as an empty, clean scan.
	merged := dir + "/merged.json"
	out.Reset()
	if code := run(append([]string{"merge", "--format", "json", "--out", merged}, paths...), &out, &errb); code != 0 {
		t.Fatalf("merge --out: %d %s", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"merge", merged, paths[0]}, &out, &errb); code != 64 || !strings.Contains(errb.String(), "not a scan report") {
		t.Errorf("merged report accepted as input: exit %d, %q", code, errb.String())
	}
}

func TestScanNotify(t *testing.T) {
	var calls int32
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	dir := t.TempDir()
	empty := dir + "/empty.json"
	if err := os.WriteFile(empty, []byte(`{"tool":"reachable","results":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	args := []string{"scan", "--no-network", "--format", "json", "--only", "host.privileges", "--baseline", empty, "--notify-url", srv.URL + "/hook", "--notify-min", "info"}
	if code := run(args, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep struct {
		Summary struct {
			Total int `json:"total"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	// Findings depend on where the test runs; a call must follow them.
	if (rep.Summary.Total > 0) != (atomic.LoadInt32(&calls) == 1) {
		t.Fatalf("findings %d, webhook calls %d", rep.Summary.Total, calls)
	}
	if rep.Summary.Total > 0 && (!bytes.Contains(body, []byte(`"text":"reachable: `)) || bytes.Contains(body, []byte("evidence"))) {
		t.Errorf("payload %s", body)
	}
}

// A failed webhook is reported after the report: `kubectl logs` mixes
// stderr into stdout, and the JSON must come first to stay parseable.
func TestScanNotifyWarningAfterReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	t.Setenv("REACHABLE_TEST_DB_PASSWORD", "fixture-value-long-enough") // secrets.env ignores values under 8 bytes
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"tool":"reachable","results":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var both bytes.Buffer
	args := []string{"scan", "--no-network", "--format", "json", "--only", "secrets.env", "--baseline", empty, "--notify-url", srv.URL + "/hook", "--notify-min", "info"}
	if code := run(args, &both, &both); code != 0 {
		t.Fatalf("exit %d: %s", code, both.String())
	}
	var rep map[string]any
	if err := json.NewDecoder(bytes.NewReader(both.Bytes())).Decode(&rep); err != nil {
		t.Fatalf("combined stream does not start with the JSON report: %v\n%s", err, both.String())
	}
	if !strings.Contains(both.String(), "}\nwarning: notify ") {
		t.Fatalf("notify warning missing or not after the report:\n%s", both.String())
	}
}

func TestJobFromCLI(t *testing.T) {
	var out, errb bytes.Buffer
	in := strings.NewReader(`{"kind":"Pod","metadata":{"name":"p","namespace":"ns","labels":{"app":"p"}},"spec":{"containers":[{"name":"c","env":[{"name":"SECRET","value":"v4lue"}]}]}}`)
	if code := mirrorJob([]string{"--from", "-", "--", "--only", "network"}, in, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), `"kind": "Job"`) || strings.Contains(out.String(), "v4lue") || !strings.Contains(out.String(), `"--only"`) {
		t.Fatalf("output:\n%s", out.String())
	}
	for _, args := range [][]string{{}, {"--from", "/nonexistent.json"}} {
		if code := mirrorJob(args, strings.NewReader(""), &out, &errb); code != 64 {
			t.Errorf("%v: exit %d, want 64", args, code)
		}
	}
}

func TestVersionString(t *testing.T) {
	oldV, oldC, oldD := version, commit, date
	defer func() { version, commit, date = oldV, oldC, oldD }()
	version, commit, date = "0.2.0", "0123456789abcdef0123", "2026-12-10T00:00:00Z"
	if got := versionString(); got != "reachable 0.2.0 (commit 0123456789ab, built 2026-12-10T00:00:00Z)" {
		t.Fatalf("got %q", got)
	}
}

// The mirror Job's readiness probe runs the reachable binary with an
// argument that must always fail: the copied labels can match a Service
// selector, and a ready mirror pod would receive production traffic.
func TestMirrorReadinessProbeNeverSucceeds(t *testing.T) {
	var out, errb bytes.Buffer
	in := strings.NewReader(`{"kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c"}]}}`)
	if code := mirrorJob([]string{"--from", "-"}, in, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var job struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						ReadinessProbe struct {
							Exec struct {
								Command []string `json:"command"`
							} `json:"exec"`
						} `json:"readinessProbe"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(out.Bytes(), &job); err != nil || len(job.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("job: %v\n%s", err, out.String())
	}
	cmd := job.Spec.Template.Spec.Containers[0].ReadinessProbe.Exec.Command
	if len(cmd) < 2 || cmd[0] != "/reachable" {
		t.Fatalf("readiness command %q", cmd)
	}
	var o, e bytes.Buffer
	if code := run(cmd[1:], &o, &e); code == 0 {
		t.Fatalf("readiness command %q exits 0: the mirror pod would become ready", cmd)
	}
}

// Flags naming what to probe must reach a check that probes it; otherwise
// the scan reports nothing about them and a --fail-on gate passes.
func TestScanRejectsProbeFlagsThatCannotRun(t *testing.T) {
	for _, tc := range []struct {
		args []string
		msg  string
	}{
		{[]string{"scan", "--no-network", "--expect-deny", "10.0.0.1:5432"}, "--expect-deny needs the network"},
		{[]string{"scan", "--no-network", "--targets", "10.0.0.1:6379"}, "--targets needs the network"},
		{[]string{"scan", "--no-network", "--scan-cidr", "10.0.0.0/30"}, "--scan-cidr needs the network"},
		{[]string{"scan", "--only", "host", "--expect-deny", "10.0.0.1:5432"}, "--expect-deny is used by check network.expect_deny"},
		{[]string{"scan", "--skip", "network", "--expect-deny", "10.0.0.1:5432"}, "network.expect_deny, which --only/--skip leaves out"},
		{[]string{"scan", "--skip", "network.unauth_services", "--targets", "10.0.0.1:6379"}, "--targets is used by check network.unauth_services"},
		{[]string{"serve", "--only", "secrets", "--scan-cidr", "10.0.0.0/30"}, "--scan-cidr is used by check network.unauth_services"},
	} {
		var out, errb bytes.Buffer
		if code := run(tc.args, &out, &errb); code != 64 || !strings.Contains(errb.String(), tc.msg) {
			t.Errorf("%v: exit %d, stderr %q; want 64 and %q", tc.args, code, errb.String(), tc.msg)
		}
	}
	// Selecting the check by its prefix is enough.
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "--only", "network.expect_deny", "--expect-deny", "127.0.0.1:1", "--timeout", "200ms", "--format", "json"}, &out, &errb); code != 0 && code != 2 {
		t.Errorf("--only network.expect_deny --expect-deny: exit %d, stderr %q", code, errb.String())
	}
}
