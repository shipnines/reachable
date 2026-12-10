package report

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/checks"
)

// End to end, safety rule 3: a filesystem and environment full of secret
// values go through every built-in check (network off), the attack paths
// and --fix, and every output format; no secret value may appear anywhere
// in the output.
func TestNoSecretValuesInAnyOutput(t *testing.T) {
	const canary = "Zq7canaryVALUE9xK"
	secrets := map[string]string{
		"AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/" + canary,
		"AWS_ACCESS_KEY_ID":     "AKIAIOSFODNN7EXAMPLE",
		"DATABASE_URL":          "postgres://app:" + canary + "@db.shop.svc:5432/app",
		"GITHUB_TOKEN":          "ghp_" + canary + strings.Repeat("a", 36),
		"STRIPE_KEY":            "sk_live_" + canary + strings.Repeat("b", 20),
		"SERVICE_PASSWORD":      canary + "-plain",
		"JWT":                   "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ" + canary + ".c2lnbmF0dXJlLXZhbHVl",
		"HOME":                  "/home/app",
	}
	var environ []string
	for k, v := range secrets {
		environ = append(environ, k+"="+v)
	}

	root := t.TempDir()
	write := func(p, content string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := []string{
		"/home/app/.aws/credentials", "/home/app/.kube/config", "/home/app/.docker/config.json",
		"/home/app/.ssh/id_ed25519", "/home/app/.git-credentials", "/home/app/.my.cnf", "/home/app/.pgpass",
		"/root/.netrc", "/app/.env", "/run/secrets/db-password", "/etc/ssl/private/server.key",
		checks.ServiceAccountDir + "/token",
	}
	for _, f := range files {
		write(f, "secret = "+canary+"\n")
	}
	write(checks.ServiceAccountDir+"/namespace", "shop")
	write("/proc/self/status", "Name:\treachable\nUid:\t0\t0\t0\t0\nSeccomp:\t0\nNoNewPrivs:\t0\nCapEff:\t000001ffffffffff\n")
	write("/proc/sys/kernel/osrelease", "5.10.0\n")

	client := &http.Client{Timeout: time.Second}
	env := &check.Env{
		Root:         root,
		Getenv:       func(k string) string { return secrets[k] },
		Environ:      func() []string { return environ },
		HTTP:         client,
		InsecureHTTP: client,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
		},
		Timeout:   200 * time.Millisecond,
		NoNetwork: true,
		Context:   &check.Context{},
	}
	checks.DetectContext(env)
	results := check.Run(context.Background(), env, checks.All())
	rep := New("test", env.Context, results, time.Unix(0, 0))
	rep.Fixes = BuildFixes(rep)

	ids := map[string]bool{}
	for _, f := range rep.Findings() {
		ids[f.ID[:strings.LastIndex(f.ID, ".")]] = true
	}
	if len(rep.Findings()) < 10 {
		t.Fatalf("only %d findings; fixture not picked up", len(rep.Findings()))
	}
	// The test means something only if the secret checks fired.
	for _, want := range []string{"secrets.env", "secrets.files"} {
		if !ids[want] {
			t.Fatalf("no %s finding; got %v", want, ids)
		}
	}

	var md, js, txt bytes.Buffer
	if err := rep.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteText(&txt, true); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": md.String(), "json": js.String(), "text": txt.String()} {
		for _, needle := range []string{canary, "wJalrXUtnFEMI", "AKIAIOSFODNN7EXAMPLE"} {
			if i := strings.Index(out, needle); i >= 0 {
				lo := max(0, i-80)
				t.Errorf("%s output contains secret %q: …%s…", name, needle, out[lo:min(len(out), i+40)])
			}
		}
	}
}
