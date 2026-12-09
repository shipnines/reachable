package main

import (
	"bytes"
	"encoding/json"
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
