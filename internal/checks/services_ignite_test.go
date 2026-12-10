package checks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// igniteServer answers /ignite by the cmd parameter.
func igniteServer(t *testing.T, replies map[string]string, uris *[]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if uris != nil {
			*uris = append(*uris, r.Method+" "+r.URL.RequestURI())
		}
		reply, ok := replies[r.URL.Query().Get("cmd")]
		if r.URL.Path != "/ignite" || !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

const igniteVersionReply = `{"successStatus":0,"error":null,"sessionToken":null,"response":"2.16.0"}`

func TestProbeIgnite(t *testing.T) {
	for _, state := range []string{"ACTIVE", "INACTIVE", "ACTIVE_READ_ONLY"} {
		var uris []string
		addr := igniteServer(t, map[string]string{
			"version": igniteVersionReply,
			"state":   `{"successStatus":0,"error":null,"sessionToken":null,"response":"` + state + `"}`,
		}, &uris)
		f, err := probeIgnite(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.ignite" || f.Severity != check.High {
			t.Fatalf("%s: got %+v, %v", state, f, err)
		}
		if !strings.Contains(f.Evidence, "cluster state "+state) || !strings.Contains(f.Evidence, "Ignite 2.16.0") {
			t.Errorf("evidence %q", f.Evidence)
		}
		if strings.Join(uris, ",") != "GET /ignite?cmd=version,GET /ignite?cmd=state" {
			t.Errorf("requests %v", uris)
		}
	}
}

func TestProbeIgniteNotOpen(t *testing.T) {
	authFailed := `{"successStatus":2,"error":"The user name or password is incorrect","sessionToken":null,"response":null}`
	for _, c := range []struct {
		name    string
		replies map[string]string
	}{
		{"authentication on", map[string]string{"version": igniteVersionReply, "state": authFailed}},
		{"version needs auth too", map[string]string{"version": authFailed, "state": authFailed}},
		{"old ignite without state", map[string]string{"version": igniteVersionReply,
			"state": `{"successStatus":1,"error":"Failed to find registered handler for command: state","response":null}`}},
		{"state boolean", map[string]string{"version": igniteVersionReply, "state": `{"successStatus":0,"response":true}`}},
		{"state other word", map[string]string{"version": igniteVersionReply, "state": `{"successStatus":0,"response":"OK"}`}},
		{"state missing", map[string]string{"version": igniteVersionReply}},
		{"version not a version", map[string]string{"version": `{"successStatus":0,"response":"hello"}`, "state": `{"successStatus":0,"response":"ACTIVE"}`}},
		{"version number", map[string]string{"version": `{"successStatus":0,"response":2}`, "state": `{"successStatus":0,"response":"ACTIVE"}`}},
		{"no status", map[string]string{"version": `{"response":"2.16.0"}`, "state": `{"response":"ACTIVE"}`}},
		{"other app", map[string]string{"version": `{"version":"2.16.0"}`, "state": `{"state":"ACTIVE"}`}},
	} {
		if f, err := probeIgnite(context.Background(), testEnv(t), igniteServer(t, c.replies, nil)); f != nil || err != nil {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
	}
	for _, code := range []int{401, 403, 404} {
		if f, _ := probeIgnite(context.Background(), testEnv(t), jsonServer(t, "/ignite", code, igniteVersionReply)); f != nil {
			t.Errorf("%d: unexpected finding", code)
		}
	}
}

func TestIgniteVersion(t *testing.T) {
	for v, want := range map[string]bool{"2.16.0": true, "2.8.1-SNAPSHOT": true, "3.0": true, "2": false, "": false,
		"2.x": false, ".2": false, "2.": false, "hello": false, "2.16.0\n": false} {
		if got := igniteVersion(v); got != want {
			t.Errorf("igniteVersion(%q) = %v, want %v", v, got, want)
		}
	}
}
