package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestSelect(t *testing.T) {
	all := All()
	got, err := Select(all, []string{"network"}, []string{"network.egress", "network.expect_deny"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID() != "network.unauth_services" {
		t.Fatalf("got %v", got)
	}
	if _, err := Select(all, []string{"nope"}, nil); err == nil {
		t.Fatal("expected error for unknown check")
	}
	got, _ = Select(all, nil, nil)
	if len(got) != len(all) {
		t.Fatalf("empty include should select all")
	}
}

func TestCheckIDsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range All() {
		if seen[c.ID()] {
			t.Fatalf("duplicate check id %s", c.ID())
		}
		seen[c.ID()] = true
	}
}

// Every check whose Run consults env.NoNetwork sends packets, so it must be
// check.Networked (held back until the pod's NetworkPolicy applies), and
// no other check may be.
func TestNetworkedMatchesNoNetwork(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	readsNoNetwork := func(body ast.Node) bool {
		found := false
		ast.Inspect(body, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "NoNetwork" {
				found = true
			}
			return !found
		})
		return found
	}
	var decls []*ast.FuncDecl
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
					decls = append(decls, fn)
				}
			}
		}
	}
	callsHelper := func(body ast.Node, helpers map[string]bool) bool {
		found := false
		ast.Inspect(body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if f, ok := call.Fun.(*ast.Ident); ok && helpers[f.Name] {
					found = true
				}
			}
			return !found
		})
		return found
	}
	// Plain functions that read NoNetwork, directly or through each other
	// (FetchRules -> saCredentials).
	helpers := map[string]bool{}
	for changed := true; changed; {
		changed = false
		for _, fn := range decls {
			if fn.Recv != nil || helpers[fn.Name.Name] {
				continue
			}
			if readsNoNetwork(fn.Body) || callsHelper(fn.Body, helpers) {
				helpers[fn.Name.Name] = true
				changed = true
			}
		}
	}
	uses := map[string]bool{} // receiver types whose Run reads NoNetwork, directly or via a helper
	for _, fn := range decls {
		if fn.Recv == nil || fn.Name.Name != "Run" {
			continue
		}
		recv := fn.Recv.List[0].Type
		if st, ok := recv.(*ast.StarExpr); ok {
			recv = st.X
		}
		id, ok := recv.(*ast.Ident)
		if !ok {
			continue
		}
		if readsNoNetwork(fn.Body) || callsHelper(fn.Body, helpers) {
			uses[id.Name] = true
		}
	}
	for _, c := range All() {
		name := reflect.TypeOf(c).Name()
		_, networked := c.(check.Networked)
		if uses[name] != networked {
			t.Errorf("%s (%s): reads NoNetwork=%v but Networked=%v", c.ID(), name, uses[name], networked)
		}
	}
}
