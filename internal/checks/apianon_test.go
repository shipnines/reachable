package checks

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// fakeAPI serves 200 for the given paths and 403 for everything else,
// and records whether any request carried credentials.
type fakeAPI struct {
	*httptest.Server
	mu       sync.Mutex
	sawAuth  bool
	requests int
}

func newFakeAPI(t *testing.T, open ...string) *fakeAPI {
	t.Helper()
	f := &fakeAPI{}
	allowed := map[string]bool{}
	for _, p := range open {
		allowed[p] = true
	}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests++
		if r.Header.Get("Authorization") != "" {
			f.sawAuth = true
		}
		f.mu.Unlock()
		if r.URL.Path != "/version" && (r.URL.Query().Get("fieldSelector") != "metadata.name=reachable-probe-no-such-object" || r.URL.Query().Get("limit") != "1") {
			t.Errorf("anonymous list without an empty selector: %s", r.URL)
		}
		if allowed[r.URL.Path] {
			_, _ = w.Write([]byte(`{"items":[{"data":{"password":"c2VjcmV0"}}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(f.Close)
	return f
}

func anonEnv(t *testing.T, f *fakeAPI, withCA bool) *check.Env {
	t.Helper()
	env := testEnv(t)
	if withCA {
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw})
		writeFile(t, env, ServiceAccountDir+"/ca.crt", string(ca))
	}
	// A mounted token must never be sent by this check.
	writeFile(t, env, ServiceAccountDir+"/token", fakeToken)
	env.Context = &check.Context{InKubernetes: true, APIServer: strings.TrimPrefix(f.URL, "https://")}
	return env
}

func TestAPIAnonymousSecretsOpen(t *testing.T) {
	f := newFakeAPI(t, "/version", "/api/v1/secrets", "/api/v1/namespaces")
	env := anonEnv(t, f, true)
	fs, err := APIAnonymous{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "k8s.api_anonymous.secrets") || !hasFinding(fs, "k8s.api_anonymous.namespaces") {
		t.Fatalf("got %v", findingIDs(fs))
	}
	if hasFinding(fs, "k8s.api_anonymous.pods") || hasFinding(fs, "k8s.api_anonymous.version") {
		t.Fatalf("unexpected findings %v", findingIDs(fs))
	}
	for _, fd := range fs {
		if fd.ID == "k8s.api_anonymous.secrets" && fd.Severity != check.Critical {
			t.Errorf("secrets severity = %s", fd.Severity)
		}
		if strings.Contains(fd.Evidence, "c2VjcmV0") || strings.Contains(fd.Evidence, "password") {
			t.Errorf("response body leaked into evidence: %q", fd.Evidence)
		}
	}
	if f.sawAuth {
		t.Fatal("anonymous check sent credentials")
	}
}

func TestAPIAnonymousLockedDown(t *testing.T) {
	f := newFakeAPI(t, "/version")
	env := anonEnv(t, f, false) // no CA: falls back to unverified TLS, still no credentials
	fs, err := APIAnonymous{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "k8s.api_anonymous.version" || fs[0].Severity != check.Info {
		t.Fatalf("expected only the info finding, got %+v", fs)
	}
	if f.sawAuth {
		t.Fatal("anonymous check sent credentials")
	}
}

func TestAPIAnonymousFullyClosed(t *testing.T) {
	f := newFakeAPI(t)
	fs, err := APIAnonymous{}.Run(context.Background(), anonEnv(t, f, true))
	if err != nil || len(fs) != 0 {
		t.Fatalf("expected clean, got %v %v", fs, err)
	}
}

func TestAPIAnonymousSkips(t *testing.T) {
	var skip *check.SkipError

	env := testEnv(t)
	if _, err := (APIAnonymous{}).Run(context.Background(), env); !errors.As(err, &skip) {
		t.Fatalf("no API server: expected skip, got %v", err)
	}

	env.Context.APIServer = "127.0.0.1:1"
	if _, err := (APIAnonymous{}).Run(context.Background(), env); !errors.As(err, &skip) {
		t.Fatalf("unreachable API server: expected skip, got %v", err)
	}

	env.NoNetwork = true
	if _, err := (APIAnonymous{}).Run(context.Background(), env); !errors.As(err, &skip) {
		t.Fatalf("no-network: expected skip, got %v", err)
	}
}

// A RoleBinding to system:anonymous in one namespace leaves the
// cluster-wide list refused; the pod's own namespace is asked too.
func TestAPIAnonymousNamespaceGrant(t *testing.T) {
	f := newFakeAPI(t, "/version", "/api/v1/namespaces/shop/secrets")
	env := anonEnv(t, f, true)
	env.Context.Namespace = "shop"
	fs, err := APIAnonymous{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "k8s.api_anonymous.secrets" || fs[0].Severity != check.Critical {
		t.Fatalf("got %+v", fs)
	}
	if !strings.Contains(fs[0].Title, "namespace shop") || !strings.Contains(fs[0].Evidence, "/api/v1/namespaces/shop/secrets") {
		t.Errorf("title %q evidence %q", fs[0].Title, fs[0].Evidence)
	}
	if strings.Contains(fs[0].Evidence, "c2VjcmV0") || f.sawAuth {
		t.Fatal("body in evidence or credentials sent")
	}

	// Cluster-wide open: the namespace is not asked again.
	f = newFakeAPI(t, "/version", "/api/v1/secrets", "/api/v1/namespaces/shop/secrets")
	env = anonEnv(t, f, true)
	env.Context.Namespace = "shop"
	fs, _ = APIAnonymous{}.Run(context.Background(), env)
	if len(fs) != 1 || strings.Contains(fs[0].Title, "namespace") {
		t.Fatalf("got %+v", fs)
	}
	// version + secrets + pods (+ pods in namespace) + namespaces
	if f.requests != 5 {
		t.Errorf("requests = %d, want 5", f.requests)
	}
}
