package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exp := write("exp.json", `{"findings":["a.x","b.y"]}`)
	ok := write("ok.json", `{"tool":"reachable","results":[{"findings":[{"id":"a.x"}]},{"findings":[{"id":"b.y"},{"id":"c.z"}]}]}`)
	short := write("short.json", `{"tool":"reachable","results":[{"findings":[{"id":"a.x"}]}]}`)
	other := write("other.json", `{"tool":"x"}`)
	var out bytes.Buffer
	if code := run(exp, ok, &out); code != 0 {
		t.Fatalf("ok: %d %s", code, out.String())
	}
	out.Reset()
	if code := run(exp, short, &out); code != 1 || !strings.Contains(out.String(), "[b.y]") {
		t.Fatalf("short: %d %s", code, out.String())
	}
	if code := run(exp, other, &out); code != 1 {
		t.Fatal("non-reachable report accepted")
	}
}

// The committed expectations must parse.
func TestExpectedFile(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	rep := filepath.Join(dir, "r.json")
	os.WriteFile(rep, []byte(`{"tool":"reachable","results":[]}`), 0o600)
	if code := run("../expected.json", rep, &out); code != 1 || !strings.Contains(out.String(), "missing") {
		t.Fatalf("expected.json unreadable or empty: %s", out.String())
	}
}
