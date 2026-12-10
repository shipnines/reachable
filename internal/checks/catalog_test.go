package checks

import (
	"context"

	"bytes"
	"github.com/shipnines/reachable/internal/check"
	"os"
	"path/filepath"
	"regexp"
	"sort"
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
		if d.Why == "" || d.Attack == "" || len(d.References) == 0 {
			t.Errorf("%s: needs Why, Attack and References in catalog_details.go", c.ID())
		}
		for _, r := range d.References {
			if !strings.HasPrefix(r, "https://") || strings.ContainsAny(r, " <>") {
				t.Errorf("%s: reference %q is not a plain https URL", c.ID(), r)
			}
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
	for id := range details {
		if !registered[id] {
			t.Errorf("catalog details for %s have no registered check", id)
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
	// A dynamic prefix needs a family entry or concrete IDs (checked
	// against their source tables in TestCatalogDynamicIDs).
	for p := range prefixes {
		found := false
		for id := range documented {
			found = found || strings.HasPrefix(id, p)
		}
		if !found {
			t.Errorf("dynamic finding IDs %s... are not documented in the catalog", p)
		}
	}
	// The reverse: every concrete documented ID must still exist.
	for id := range documented {
		if strings.Contains(id, "<") || exact[id] {
			continue
		}
		dynamic := false
		for p := range prefixes {
			dynamic = dynamic || strings.HasPrefix(id, p)
		}
		if !dynamic {
			t.Errorf("catalog lists %s but no check emits it", id)
		}
	}
}

// TestCatalogDynamicIDs checks the concrete IDs of dynamically built
// finding families against the tables that produce them.
func TestCatalogDynamicIDs(t *testing.T) {
	want := map[string][]string{} // check ID -> emitted IDs
	for _, r := range dangerousRBAC {
		want["k8s.rbac"] = append(want["k8s.rbac"], "k8s.rbac."+r.id)
	}
	want["k8s.api_anonymous"] = []string{"k8s.api_anonymous.version"}
	for _, p := range anonProbes {
		want["k8s.api_anonymous"] = append(want["k8s.api_anonymous"], "k8s.api_anonymous."+p.id)
	}
	want["secrets.env"] = []string{"secrets.env.named", "secrets.env.other_containers"}
	for _, p := range secretValuePatterns {
		want["secrets.env"] = append(want["secrets.env"], "secrets.env."+slug(p.name))
	}
	src, err := os.ReadFile("files_secrets.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`fileKind\{"([a-z_]+)"`).FindAllStringSubmatch(string(src), -1) {
		want["secrets.files"] = append(want["secrets.files"], "secrets.files."+m[1])
	}
	if len(want["secrets.files"]) < 5 {
		t.Fatalf("found only %d file kinds in files_secrets.go", len(want["secrets.files"]))
	}
	for checkID, ids := range want {
		d, _ := DocFor(checkID)
		got := strings.Join(sortedCopy(d.Findings), ",")
		if exp := strings.Join(sortedCopy(ids), ","); got != exp {
			t.Errorf("%s catalog findings:\n got  %s\n want %s", checkID, got, exp)
		}
	}
}

func sortedCopy(xs []string) []string {
	out := append([]string(nil), xs...)
	sort.Strings(out)
	return out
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
