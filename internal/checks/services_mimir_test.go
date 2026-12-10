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

const (
	mimirLabels    = `{"status":"success","data":["__name__","secret_label","instance","job"]}`
	mimirBuildInfo = `{"status":"success","data":{"application":"Grafana Mimir","version":"2.14.2","revision":"abc",` +
		`"branch":"HEAD","goVersion":"go1.23.2","features":{"ruler_config_api":"true","alertmanager_config_api":"true"}}}`
	promBuildInfo = `{"status":"success","data":{"version":"2.53.0","revision":"abc","branch":"HEAD","buildUser":"root@x",` +
		`"buildDate":"20240618-15:43:03","goVersion":"go1.22.4"}}`
)

// mimirServer answers the labels and build-info endpoints and counts every
// request it sees.
func mimirServer(t *testing.T, code int, labels, buildinfo string, calls *int32) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		if r.Header.Get("X-Scope-OrgID") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("probe sent a tenant or credential header")
		}
		switch r.URL.Path {
		case "/prometheus/api/v1/labels":
			w.WriteHeader(code)
			_, _ = w.Write([]byte(labels))
		case "/prometheus/api/v1/status/buildinfo":
			if buildinfo == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(buildinfo))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestProbeMimir(t *testing.T) {
	var calls int32
	f, err := probeMimir(context.Background(), testEnv(t), mimirServer(t, 200, mimirLabels, mimirBuildInfo, &calls))
	if err != nil || f == nil || f.ID != "network.unauth_services.mimir" || f.Severity != check.High {
		t.Fatalf("open: got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(4 label name(s))") || strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "instance") {
		t.Errorf("open: evidence %q", f.Evidence)
	}
	if calls != 2 {
		t.Errorf("open: %d requests, want 2", calls)
	}

	// Grafana Enterprise Metrics (built on Mimir) names itself.
	gem := strings.Replace(mimirBuildInfo, "Grafana Mimir", "Grafana Enterprise Metrics", 1)
	f, _ = probeMimir(context.Background(), testEnv(t), mimirServer(t, 200, mimirLabels, gem, &calls))
	if f == nil || !strings.Contains(f.Evidence, "names Grafana Enterprise Metrics") {
		t.Errorf("GEM: got %+v", f)
	}

	// No data yet: still open.
	f, _ = probeMimir(context.Background(), testEnv(t), mimirServer(t, 200, `{"status":"success","data":[]}`, mimirBuildInfo, &calls))
	if f == nil || f.Severity != check.High || !strings.Contains(f.Evidence, "(0 label name(s))") {
		t.Errorf("empty: got %+v", f)
	}

	// A long label list arrives cut at the read limit.
	var b strings.Builder
	b.WriteString(`{"status":"success","data":["a"`)
	for b.Len() < probeBodyLimit+100 {
		b.WriteString(`,"label_name_padding_xxxxxxxxxxxxxxxx"`)
	}
	b.WriteString(`]}`)
	f, _ = probeMimir(context.Background(), testEnv(t), mimirServer(t, 200, b.String(), mimirBuildInfo, &calls))
	if f == nil || !strings.Contains(f.Evidence, "at least") {
		t.Errorf("cut: got %+v", f)
	}

	// Multi-tenant: one request, no header sent.
	calls = 0
	f, _ = probeMimir(context.Background(), testEnv(t), mimirServer(t, 401, "no org id\n", "", &calls))
	if f == nil || f.Severity != check.Medium || !strings.Contains(f.Evidence, `401 "no org id"`) {
		t.Errorf("multi-tenant: got %+v", f)
	}
	if calls != 1 {
		t.Errorf("multi-tenant: %d requests, want 1", calls)
	}
}

func TestProbeMimirLookalikes(t *testing.T) {
	for _, c := range []struct {
		name      string
		code      int
		labels    string
		buildinfo string
	}{
		{"prefixed Prometheus", 200, mimirLabels, promBuildInfo},
		{"no build info", 200, mimirLabels, ""},
		{"other application", 200, mimirLabels, `{"status":"success","data":{"application":"Grafana Loki"}}`},
		{"build info error", 200, mimirLabels, `{"status":"error","data":{"application":"Grafana Mimir"}}`},
		{"build info not JSON", 200, mimirLabels, `Grafana Mimir`},
		{"empty application", 200, mimirLabels, `{"status":"success","data":{"application":""}}`},
		{"labels error", 200, `{"status":"error","data":["a"]}`, mimirBuildInfo},
		{"labels no status", 200, `{"data":["a"]}`, mimirBuildInfo},
		{"labels object", 200, `{"status":"success","data":{}}`, mimirBuildInfo},
		{"labels null", 200, `{"status":"success","data":null}`, mimirBuildInfo},
		{"labels numbers", 200, `{"status":"success","data":[1,2]}`, mimirBuildInfo},
		{"labels short broken", 200, `{"status":"success","data":["a",`, mimirBuildInfo},
		{"labels bare list", 200, `["a"]`, mimirBuildInfo},
		{"401 other", 401, `Unauthorized`, mimirBuildInfo},
		{"403 no org id", 403, `no org id`, mimirBuildInfo},
		{"404", 404, `404 page not found`, mimirBuildInfo},
	} {
		var calls int32
		if f, _ := probeMimir(context.Background(), testEnv(t), mimirServer(t, c.code, c.labels, c.buildinfo, &calls)); f != nil {
			t.Errorf("%s: unexpected finding %+v", c.name, f)
		}
		if calls > 2 {
			t.Errorf("%s: %d requests", c.name, calls)
		}
	}
}
