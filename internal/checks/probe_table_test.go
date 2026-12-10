package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// The probe table is keyed by name in the fuzz list, the request-safety
// tests and --scan-cidr port selection: names must be unique and
// well-formed, and every probe needs at least one valid port. Many probes
// are added in parallel; a copy-pasted entry would otherwise slip through.
func TestProbeTableIntegrity(t *testing.T) {
	seen := map[string]bool{}
	for i, p := range probes {
		if p.name == "" || p.run == nil {
			t.Errorf("probe %d: empty name or nil run", i)
			continue
		}
		for _, r := range p.name {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				t.Errorf("probe %q: name must be lower-case letters, digits and '-'", p.name)
				break
			}
		}
		if seen[p.name] {
			t.Errorf("probe %q registered twice", p.name)
		}
		seen[p.name] = true
		if len(p.ports) == 0 {
			t.Errorf("probe %q has no port", p.name)
		}
		ports := map[int]bool{}
		for _, port := range p.ports {
			if port < 1 || port > 65535 {
				t.Errorf("probe %q: port %d out of range", p.name, port)
			}
			if ports[port] {
				t.Errorf("probe %q lists port %d twice", p.name, port)
			}
			ports[port] = true
		}
	}
}

// Every probe function (func probeX(ctx, env, addr) (*check.Finding,
// error)) must be reachable: in the probe table or called by other code.
// A probe written and tested but never registered passes every other test
// and never runs in a scan.
func TestProbeFunctionsRegistered(t *testing.T) {
	registered := map[string]bool{}
	for _, p := range probes {
		name := runtime.FuncForPC(reflect.ValueOf(p.run).Pointer()).Name()
		registered[name[strings.LastIndexByte(name, '.')+1:]] = true
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	decls := map[string]bool{}
	used := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				if n.Recv == nil && strings.HasPrefix(n.Name.Name, "probe") && n.Type.Params.NumFields() == 3 &&
					n.Type.Results != nil && n.Type.Results.NumFields() == 2 {
					decls[n.Name.Name] = true
				}
				if n.Body != nil {
					ast.Inspect(n.Body, func(m ast.Node) bool {
						if id, ok := m.(*ast.Ident); ok {
							used[id.Name] = true
						}
						return true
					})
				}
				return false
			case *ast.Ident:
				used[n.Name] = true // package-level references (the table)
			}
			return true
		})
	}
	if len(decls) < 40 {
		t.Fatalf("found only %d probe functions; the source scan is broken", len(decls))
	}
	for name := range decls {
		if !registered[name] && !used[name] {
			t.Errorf("%s is neither in the probe table nor called anywhere: it never runs", name)
		}
	}
}
