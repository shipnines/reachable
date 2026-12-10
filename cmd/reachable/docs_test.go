package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/checks"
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

func TestExplainCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"explain", "k8s.rbac.secrets_read"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "reported by k8s.rbac") {
		t.Fatalf("explain: %d %q %q", code, out.String(), errb.String())
	}
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"explain"}, 64},
		{[]string{"explain", "a", "b"}, 64},
		{[]string{"explain", "--nope"}, 64},
		{[]string{"explain", "no.such.check"}, 1},
		{[]string{"explain", "egress"}, 1},
	} {
		errb.Reset()
		if code := run(c.args, &out, &errb); code != c.code || errb.Len() == 0 {
			t.Errorf("%v: exit %d (stderr %q), want %d", c.args, code, errb.String(), c.code)
		}
	}
}

// TestReadmeCheckTable fails when the README's check table misses a
// registered check or lists one that no longer exists (the table is
// written by hand; docs/checks.md is generated).
func TestReadmeCheckTable(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	inTable := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		id, _, ok := strings.Cut(strings.TrimPrefix(line, "| `"), "`")
		// Rows of other tables (serve endpoints) start with "/".
		if ok && !strings.HasPrefix(id, "/") {
			inTable[id] = true
		}
	}
	registered := map[string]bool{}
	for _, c := range checks.All() {
		registered[c.ID()] = true
		if !inTable[c.ID()] {
			t.Errorf("README check table has no row for %s", c.ID())
		}
	}
	for id := range inTable {
		if !registered[id] {
			t.Errorf("README check table lists %s, which is not a registered check", id)
		}
	}
}
