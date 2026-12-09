package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestChecksDocUpToDate fails when docs/checks.md no longer matches the
// catalog. Regenerate with:
//
//	go run ./cmd/reachable list --format md > docs/checks.md
func TestChecksDocUpToDate(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"list", "--format", "md"}, &out, &errb); code != 0 {
		t.Fatalf("list --format md: exit %d: %s", code, errb.String())
	}
	path := filepath.Join("..", "..", "docs", "checks.md")
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !bytes.Equal(got, out.Bytes()) {
		t.Fatalf("docs/checks.md is stale; regenerate it with:\n\tgo run ./cmd/reachable list --format md > docs/checks.md")
	}
}

func TestListFormats(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"list"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "low – critical") {
		t.Fatalf("list text: %d %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"list", "--format", "md"}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "# Check catalog\n") {
		t.Fatalf("list md: %d %q", code, out.String())
	}
	for _, args := range [][]string{{"list", "--format", "json"}, {"list", "extra"}, {"list", "--nope"}} {
		errb.Reset()
		if code := run(args, &out, &errb); code != 64 {
			t.Errorf("%v: exit %d, want 64", args, code)
		}
	}
}
