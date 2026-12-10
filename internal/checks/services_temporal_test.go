package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func temporalServer(t *testing.T, settings string, nsStatus int, namespaces string, nsCalls *int32) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/settings":
			_, _ = w.Write([]byte(settings))
		case "/api/v1/namespaces":
			atomic.AddInt32(nsCalls, 1)
			w.WriteHeader(nsStatus)
			_, _ = w.Write([]byte(namespaces))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

const temporalSettingsOff = `{"Auth":{"Enabled":false,"Options":null},"BannerText":"","DefaultNamespace":"default",` +
	`"ShowTemporalSystemNamespace":false,"FeedbackURL":"","NotifyOnNewVersion":true,"Codec":{"Endpoint":"","PassAccessToken":false},` +
	`"Version":"2.31.2","DisableWriteActions":false}`

const temporalNamespaces = `{"namespaces":[` +
	`{"namespaceInfo":{"name":"secret-payments","state":"NAMESPACE_STATE_REGISTERED","id":"x"},"config":{"workflowExecutionRetentionTtl":"259200s"}},` +
	`{"namespaceInfo":{"name":"temporal-system","state":"NAMESPACE_STATE_REGISTERED"},"config":{}}],"nextPageToken":null}`

func TestProbeTemporalUI(t *testing.T) {
	var calls int32
	f, err := probeTemporalUI(context.Background(), testEnv(t), temporalServer(t, temporalSettingsOff, 200, temporalNamespaces, &calls))
	if err != nil || f == nil || f.ID != "network.unauth_services.temporal_ui" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "2 namespace(s)") || !strings.Contains(f.Evidence, "UI 2.31.2") ||
		!strings.Contains(f.Evidence, "write actions on") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}

	readOnly := strings.Replace(temporalSettingsOff, `"DisableWriteActions":false`, `"DisableWriteActions":true`, 1)
	f, _ = probeTemporalUI(context.Background(), testEnv(t), temporalServer(t, readOnly, 200, temporalNamespaces, &calls))
	if f == nil || f.Severity != check.Medium || !strings.Contains(f.Evidence, "write actions disabled") {
		t.Errorf("read-only UI: got %+v", f)
	}

	// Cut at the read limit: counted up to the cut.
	long := `{"namespaces":[` + strings.Repeat(`{"namespaceInfo":{"name":"n","state":"x"},"config":{}},`, probeBodyLimit/50)
	f, _ = probeTemporalUI(context.Background(), testEnv(t), temporalServer(t, temporalSettingsOff, 200, long, &calls))
	if f == nil || !strings.Contains(f.Evidence, "at least") {
		t.Errorf("cut list: got %+v", f)
	}
}

func TestProbeTemporalUILookalikes(t *testing.T) {
	authOn := strings.Replace(temporalSettingsOff, `"Enabled":false`, `"Enabled":true`, 1)
	for _, c := range []struct {
		name, settings string
		status         int
		namespaces     string
		wantNSCall     bool
	}{
		{"UI auth on", authOn, 200, temporalNamespaces, false},
		{"settings without Auth", `{"DefaultNamespace":"default","Version":"2"}`, 200, temporalNamespaces, false},
		{"settings without DefaultNamespace", `{"Auth":{"Enabled":false}}`, 200, temporalNamespaces, false},
		{"Enabled null", `{"Auth":{"Enabled":null},"DefaultNamespace":"d"}`, 200, temporalNamespaces, false},
		{"other app", `{"status":"ok"}`, 200, temporalNamespaces, false},
		{"frontend authorizer denies", temporalSettingsOff, 403, `{"code":7,"message":"Request unauthorized."}`, true},
		{"namespaces without namespaceInfo", temporalSettingsOff, 200, `{"namespaces":[{"name":"x"}]}`, true},
		{"namespaces not a list", temporalSettingsOff, 200, `{"namespaces":null}`, true},
		{"short broken list", temporalSettingsOff, 200, `{"namespaces":[{"namespaceInfo":{}},`, true},
	} {
		var calls int32
		f, _ := probeTemporalUI(context.Background(), testEnv(t), temporalServer(t, c.settings, c.status, c.namespaces, &calls))
		if f != nil {
			t.Errorf("%s: unexpected finding %+v", c.name, f)
		}
		if (calls > 0) != c.wantNSCall {
			t.Errorf("%s: namespaces requested %d time(s), want call=%v", c.name, calls, c.wantNSCall)
		}
	}
}
