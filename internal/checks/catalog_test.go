package checks

import (
	"context"

	"bytes"
	"github.com/rsk0-app/reachable/internal/check"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// findingIDRe matches finding ID literals such as `ID: "host.mounts.sys_rw"`
// and dynamic prefixes such as `ID: "k8s.rbac." + d.id`.
var findingIDRe = regexp.MustCompile(`ID:\s+"([a-z0-9_.]+)"(\s*\+)?`)

func sourceFindingIDs(t *testing.T) (exact, prefixes map[string]bool) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	exact, prefixes = map[string]bool{}, map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range findingIDRe.FindAllStringSubmatch(string(b), -1) {
			if m[2] != "" {
				prefixes[m[1]] = true
			} else {
				exact[m[1]] = true
			}
		}
	}
	if len(exact) < 20 || len(prefixes) < 3 {
		t.Fatalf("source scan found too few finding IDs (%d exact, %d dynamic); did the code style change?", len(exact), len(prefixes))
	}
	return exact, prefixes
}

func ownerOf(id string) string {
	best := ""
	for _, c := range All() {
		if strings.HasPrefix(id, c.ID()+".") && len(c.ID()) > len(best) {
			best = c.ID()
		}
	}
	return best
}

func TestCatalogComplete(t *testing.T) {
	registered := map[string]bool{}
	for _, c := range All() {
		registered[c.ID()] = true
		d, ok := DocFor(c.ID())
		if !ok {
			t.Errorf("check %s has no entry in the catalog (internal/checks/catalog.go)", c.ID())
			continue
		}
		if d.Min > d.Max {
			t.Errorf("%s: severity range %v > %v", c.ID(), d.Min, d.Max)
		}
		if d.Does == "" || d.Fix == "" || len(d.Findings) == 0 {
			t.Errorf("%s: catalog entry needs Does, Fix and Findings", c.ID())
		}
		for _, f := range d.Findings {
			if !strings.HasPrefix(f, c.ID()+".") {
				t.Errorf("%s: finding %q does not start with the check ID", c.ID(), f)
			}
		}
	}
	for id := range docs {
		if !registered[id] {
			t.Errorf("catalog entry %s has no registered check", id)
		}
	}
}

func TestCatalogListsSourceFindingIDs(t *testing.T) {
	exact, prefixes := sourceFindingIDs(t)
	documented := map[string]bool{}
	var patterns []string
	for _, d := range docs {
		for _, f := range d.Findings {
			documented[f] = true
			if i := strings.Index(f, "<"); i >= 0 {
				patterns = append(patterns, f[:i])
			}
		}
	}
	coveredByPattern := func(id string) bool {
		for _, p := range patterns {
			if strings.HasPrefix(id, p) {
				return true
			}
		}
		return false
	}
	for id := range exact {
		if ownerOf(id) == "" {
			t.Errorf("finding %s does not belong to a registered check", id)
		}
		if !documented[id] && !coveredByPattern(id) {
			t.Errorf("finding %s is not listed in the catalog", id)
		}
	}
	for p := range prefixes {
		found := false
		for _, pat := range patterns {
			if pat == p {
				found = true
			}
		}
		if !found {
			t.Errorf("dynamic finding IDs %s<...> have no pattern entry in the catalog", p)
		}
	}
	// The reverse: every concrete documented ID must still exist.
	for id := range documented {
		if !strings.Contains(id, "<") && !exact[id] {
			t.Errorf("catalog lists %s but no check emits it", id)
		}
	}
}

func TestWriteCatalogMarkdown(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCatalogMarkdown(&b, All()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, c := range All() {
		if !strings.Contains(out, "\n## "+c.ID()+"\n") || !strings.Contains(out, "(#"+anchor(c.ID())+")") {
			t.Errorf("catalog lacks section or link for %s", c.ID())
		}
	}
	for _, want := range []string{"[`k8s.rbac`](#k8srbac) | kubernetes | low – critical |", "**How to fix.**", "`network.egress.proxy`"} {
		if !strings.Contains(out, want) {
			t.Errorf("catalog lacks %q", want)
		}
	}
	if err := WriteCatalogMarkdown(&b, append(All(), fakeCheck{})); err == nil {
		t.Error("undocumented check: want error")
	}
}

type fakeCheck struct{}

func (fakeCheck) ID() string       { return "test.undocumented" }
func (fakeCheck) Title() string    { return "Undocumented" }
func (fakeCheck) Category() string { return "test" }
func (fakeCheck) Run(context.Context, *check.Env) ([]check.Finding, error) {
	return nil, nil
}
