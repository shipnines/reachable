package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbePulsarAdmin(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`["standalone"]`, "1 cluster(s)"},
		{`["pulsar-eu-west","pulsar-us-east","global"]`, "3 cluster(s)"},
		{"[\"secret-cluster.prod_1\"]\n", "1 cluster(s)"},
	} {
		f, err := probePulsarAdmin(context.Background(), testEnv(t), jsonServer(t, "/admin/v2/clusters", 200, c.body))
		if err != nil || f == nil || f.ID != "network.unauth_services.pulsar_admin" || f.Severity != check.High {
			t.Fatalf("%s: got %+v, %v", c.body, f, err)
		}
		if !strings.Contains(f.Evidence, c.want) || strings.Contains(f.Evidence, "secret") ||
			strings.Contains(f.Evidence, "standalone") || strings.Contains(f.Evidence, "pulsar-eu") {
			t.Errorf("%s: evidence %q", c.body, f.Evidence)
		}
	}
}

func TestProbePulsarAdminLookalikes(t *testing.T) {
	for _, b := range []string{
		`[]`, `{}`, `null`, `""`, `["standalone"`, `[1]`, `[null]`, `[""]`, `["a","b",3]`,
		`["has space"]`, `["new\nline"]`, `["<html>"]`, `["a/b"]`, `{"clusters":["standalone"]}`,
		`["` + strings.Repeat("a", 129) + `"]`,
		`[` + strings.TrimSuffix(strings.Repeat(`"c",`, pulsarMaxClusters+1), ",") + `]`,
		`<!doctype html><html><body>app</body></html>`,
		`{"reason":"Authentication required"}`,
	} {
		if f, _ := probePulsarAdmin(context.Background(), testEnv(t), jsonServer(t, "/admin/v2/clusters", 200, b)); f != nil {
			t.Errorf("%.60s: unexpected finding", b)
		}
	}
	// Authentication on: 401 (anonymous) or 403 (role without access).
	for _, code := range []int{401, 403, 404, 500} {
		if f, _ := probePulsarAdmin(context.Background(), testEnv(t),
			jsonServer(t, "/admin/v2/clusters", code, `["standalone"]`)); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}

func TestPulsarClusterName(t *testing.T) {
	for _, s := range []string{"standalone", "a", "us-east_1.prod", "k=v:x"} {
		if !pulsarClusterName(s) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{"", " ", "a b", "a/b", "é", "a\x00"} {
		if pulsarClusterName(s) {
			t.Errorf("%q accepted", s)
		}
	}
}
