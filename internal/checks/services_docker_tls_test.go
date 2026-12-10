package checks

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const dockerVersion = `{"Platform":{"Name":"Docker Engine - Community"},"Version":"26.1.0","ApiVersion":"1.45","KernelVersion":"6.1-secret"}`

// dockerTLS starts a dockerd-like TLS server; requireCert mimics
// --tlsverify. The returned env trusts any server certificate, like the
// real InsecureHTTP client, and sends no client certificate.
func dockerTLS(t *testing.T, requireCert bool, body string) (string, *check.Env) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	srv.TLS = &tls.Config{}
	if requireCert {
		srv.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	env := testEnv(t)
	env.InsecureHTTP = &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		Timeout:       env.Timeout * 2,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return strings.TrimPrefix(srv.URL, "https://"), env
}

func TestProbeDockerAPITLSWithoutClientCert(t *testing.T) {
	addr, env := dockerTLS(t, false, dockerVersion)
	f, err := probeDockerAPI(context.Background(), env, addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.docker_api" || f.Severity != check.Critical {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Title, "without a client certificate") || !strings.HasPrefix(f.Evidence, "https://") ||
		strings.Contains(f.Evidence, "secret") || !strings.Contains(f.Remediation, "--tlsverify") {
		t.Errorf("finding %+v", f)
	}
}

func TestProbeDockerAPITLSVerify(t *testing.T) {
	addr, env := dockerTLS(t, true, dockerVersion)
	if f, _ := probeDockerAPI(context.Background(), env, addr); f != nil {
		t.Errorf("--tlsverify daemon reported: %+v", f)
	}
}

func TestProbeDockerAPIPlainTitle(t *testing.T) {
	addr := jsonServer(t, "/version", 200, dockerVersion)
	f, err := probeDockerAPI(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.Title != "Docker Engine API exposed without TLS" || !strings.HasPrefix(f.Evidence, "http://") {
		t.Fatalf("got %+v, %v", f, err)
	}
}

func TestProbeDockerAPILookalikes(t *testing.T) {
	for _, b := range []string{
		`{}`, `[]`, `{"ApiVersion":"1.45"}`, `{"Version":"1.0"}`, `{"Version":"","ApiVersion":""}`,
		`{"message":"ApiVersion is required"}`, `"ApiVersion"`, `{"Version":1,"ApiVersion":"1.45"}`,
	} {
		if f, _ := probeDockerAPI(context.Background(), testEnv(t), jsonServer(t, "/version", 200, b)); f != nil {
			t.Errorf("%s: unexpected finding %+v", b, f)
		}
	}
	for _, code := range []int{401, 403, 404} {
		if f, _ := probeDockerAPI(context.Background(), testEnv(t), jsonServer(t, "/version", code, dockerVersion)); f != nil {
			t.Errorf("%d: unexpected finding %+v", code, f)
		}
	}
}
