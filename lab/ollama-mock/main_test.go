package main

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/checks"
)

// The mock must be recognised by the real Ollama probe, or the lab's
// expected finding would never appear.
func TestMockIsDetectedAsOllama(t *testing.T) {
	srv := httptest.NewServer(handler())
	defer srv.Close()
	env := check.NewEnv(2 * time.Second)
	env.Getenv = func(string) string { return "" }
	env.Environ = func() []string { return nil }
	env.Targets = []string{strings.TrimPrefix(srv.URL, "http://")}
	env.Context = &check.Context{}
	fs, err := checks.ProbeByName(context.Background(), env, "ollama", env.Targets[0])
	if err != nil || len(fs) != 1 || fs[0].ID != "network.unauth_services.ollama" {
		t.Fatalf("got %+v %v", fs, err)
	}
}
