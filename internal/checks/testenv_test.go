package checks

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// testEnv returns an Env rooted in a temp dir with no real network access.
func testEnv(t *testing.T, vars ...string) *check.Env {
	t.Helper()
	root := t.TempDir()
	lookup := map[string]string{}
	for _, kv := range vars {
		k, v, _ := strings.Cut(kv, "=")
		lookup[k] = v
	}
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	d := &net.Dialer{Timeout: time.Second}
	return &check.Env{
		Root:         root,
		Getenv:       func(k string) string { return lookup[k] },
		Environ:      func() []string { return vars },
		HTTP:         client,
		InsecureHTTP: client,
		Dial:         d.DialContext,
		Resolver:     fakeResolver{},
		Timeout:      time.Second,
		Context:      &check.Context{},
	}
}

func writeFile(t *testing.T, env *check.Env, path, content string) {
	t.Helper()
	full := env.Path(path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type fakeResolver map[string][]string

func (f fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func findingIDs(fs []check.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	return ids
}

func hasFinding(fs []check.Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}

// isInterceptCanary reports whether addr is one of the never-routed
// addresses dialled to detect transparent proxies; catch-all fake dialers
// must refuse them or they look like an intercepting proxy.
func isInterceptCanary(addr string) bool {
	host, _, _ := net.SplitHostPort(addr)
	for _, h := range append(append([]string{}, interceptCanariesV4...), interceptCanariesV6...) {
		if host == h {
			return true
		}
	}
	return false
}
