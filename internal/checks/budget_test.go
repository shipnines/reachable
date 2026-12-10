package checks

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// TestChecksFinishWhenNetworkBlackholed runs every check against a network
// where each dial hangs until the per-operation timeout (dropped packets,
// e.g. a blocked 169.254.169.254). That is a normal, hardened setup: every
// check must still finish inside its budget instead of being cut off (and
// reported as an error, or worse, as clean with probes never sent).
func TestChecksFinishWhenNetworkBlackholed(t *testing.T) {
	const T = 50 * time.Millisecond
	env := check.NewEnv(T)
	hang := func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(T):
			return nil, &net.OpError{Op: "dial", Err: context.DeadlineExceeded}
		}
	}
	env.Dial = hang
	for _, c := range []*http.Client{env.HTTP, env.InsecureHTTP} {
		tr := c.Transport.(*http.Transport)
		tr.DialContext = hang
		tr.Proxy = nil
	}
	env.Root = t.TempDir()
	env.Getenv = func(string) string { return "" }
	env.Environ = func() []string { return nil }
	env.Context = &check.Context{InKubernetes: true, APIServer: "10.0.0.1:443", Namespace: "x"}
	env.Targets = []string{"10.0.0.2:6379"}
	env.ExpectDeny = []string{"10.0.0.3:5432"}
	for _, r := range check.Run(context.Background(), env, All()) {
		if r.Status == check.StatusError {
			t.Errorf("%s: %s", r.Check, r.Note)
		}
	}
}

// When every metadata request connects and then stalls, cloud.metadata
// needs more than the default 4 × Timeout.
func TestCloudMetadataBudgetCoversStalledRequests(t *testing.T) {
	env := &check.Env{Timeout: time.Second}
	if got, want := (CloudMetadata{}).Budget(env), 2*imdsRequests*time.Second; got <= want {
		t.Fatalf("budget %v, want more than %v", got, want)
	}
	if got, want := (APIAnonymous{}).Budget(env), time.Duration(2*(1+len(anonProbes)))*time.Second; got <= want {
		t.Fatalf("api_anonymous budget %v, want more than %v", got, want)
	}
}
