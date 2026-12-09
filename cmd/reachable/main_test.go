package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
		{"scan", "--ports", "8080"},
		{"scan", "--expect-deny", "db"},
		{"scan", "--expect-deny", "db:0"},
		{"scan", "--scan-cidr", "10.0.0.0/24", "--ports", "99999"},
		{"scan", "--fail-on-new", "high"},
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
	// A finding from a check that runs and finds nothing in a test sandbox
	// becomes "fixed"; a check that is not selected is "not re-checked".
	content := `{"tool":"reachable","version":"old","generated_at":"2026-12-01T00:00:00Z","results":[
	 {"check":"host.runtime_socket","status":"findings","findings":[{"id":"host.runtime_socket.docker","check":"host.runtime_socket","severity":"critical","title":"docker.sock"}]},
	 {"check":"k8s.rbac","status":"findings","findings":[{"id":"k8s.rbac.pods_create","check":"k8s.rbac","severity":"critical","title":"pods"}]}]}`
	if err := os.WriteFile(base, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-network", "--format", "json", "--only", "host.runtime_socket", "--baseline", base, "--fail-on-new", "critical"}, &out, &errb)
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
	if rep.Baseline.NotRechecked != 1 {
		t.Fatalf("baseline summary = %+v\n%s", rep.Baseline, out.String())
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
