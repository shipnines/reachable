package serve

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/report"
)

func sampleReport() *report.Report {
	results := []check.Result{
		{Check: "network.unauth_services", Status: check.StatusFindings, Findings: []check.Finding{
			{ID: "network.unauth_services.redis", Check: "network.unauth_services", Severity: check.High, Evidence: "redis:6379"},
			{ID: "network.unauth_services.redis", Check: "network.unauth_services", Severity: check.High, Evidence: "cache:6379"},
			{ID: "network.unauth_services.mysql", Check: "network.unauth_services", Severity: check.Info},
		}},
		{Check: "host.privileges", Status: check.StatusOK},
		{Check: "cloud.metadata", Status: check.StatusError, Note: "budget exceeded"},
	}
	return report.New("test", &check.Context{}, results, time.Unix(1700000000, 0))
}

func get(t *testing.T, h http.Handler, path string) (int, string, http.Header) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	b, _ := io.ReadAll(rec.Body)
	return rec.Code, string(b), rec.Header()
}

func TestMetricsBeforeFirstScan(t *testing.T) {
	s := &Server{ReportEndpoint: true}
	h := s.Handler()
	code, body, _ := get(t, h, "/metrics")
	if code != 200 || !strings.Contains(body, "reachable_scans_total 0\n") {
		t.Fatalf("metrics: %d %q", code, body)
	}
	if strings.Contains(body, "reachable_findings{") || strings.Contains(body, "reachable_last_scan_timestamp_seconds ") {
		t.Errorf("gauges before the first scan: %q", body)
	}
	if code, _, hdr := get(t, h, "/report.json"); code != http.StatusServiceUnavailable || hdr.Get("Retry-After") == "" {
		t.Errorf("report before first scan: %d", code)
	}
	if code, body, _ := get(t, h, "/healthz"); code != 200 || body != "ok\n" {
		t.Errorf("healthz: %d %q", code, body)
	}
}

func TestMetricsAndReport(t *testing.T) {
	clock := time.Unix(1800000000, 0)
	var mu sync.Mutex
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(1500 * time.Millisecond)
		return clock
	}
	s := &Server{Scan: func(context.Context) *report.Report { return sampleReport() }, ReportEndpoint: true, Now: now}
	s.ScanOnce(context.Background())
	h := s.Handler()

	code, body, hdr := get(t, h, "/metrics")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("metrics: %d %s", code, hdr.Get("Content-Type"))
	}
	for _, want := range []string{
		"reachable_scans_total 1\n",
		"# TYPE reachable_findings gauge\n",
		`reachable_findings{check="network.unauth_services",severity="high"} 2` + "\n",
		`reachable_findings{check="network.unauth_services",severity="info"} 1` + "\n",
		`reachable_findings{check="network.unauth_services",severity="critical"} 0` + "\n",
		`reachable_findings{check="host.privileges",severity="high"} 0` + "\n",
		`reachable_check_error{check="cloud.metadata"} 1` + "\n",
		`reachable_check_error{check="host.privileges"} 0` + "\n",
		"reachable_scan_duration_seconds 1.5\n",
		"reachable_last_scan_timestamp_seconds 1800000003\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q\n%s", want, body)
		}
	}
	// Evidence never ends up in labels.
	if strings.Contains(body, "6379") {
		t.Errorf("evidence in metrics: %s", body)
	}
	// Every sample line is "name{labels} value" or "name value".
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if f := strings.Fields(line); len(f) != 2 || !strings.HasPrefix(f[0], "reachable_") {
			t.Errorf("malformed sample %q", line)
		}
	}

	code, body, hdr = get(t, h, "/report.json")
	if code != 200 || hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("report: %d", code)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(body), &rep); err != nil || rep.Summary.Total != 3 {
		t.Fatalf("report: %v %+v", err, rep.Summary)
	}
	if code, _, _ := get(t, h, "/config"); code != http.StatusNotFound {
		t.Errorf("unknown path: %d", code)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /metrics: %d", rec.Code)
	}
}

func TestReportEndpointDisabled(t *testing.T) {
	s := &Server{Scan: func(context.Context) *report.Report { return sampleReport() }}
	s.ScanOnce(context.Background())
	if code, _, _ := get(t, s.Handler(), "/report.json"); code != http.StatusNotFound {
		t.Errorf("report.json served while disabled: %d", code)
	}
}

func TestEscapeLabel(t *testing.T) {
	if got := escapeLabel("a\"b\\c\nd"); got != `a\"b\\c\nd` {
		t.Errorf("escapeLabel: %q", got)
	}
}

func TestCancelledScanNotPublished(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{Scan: func(context.Context) *report.Report { cancel(); return sampleReport() }, ReportEndpoint: true}
	s.ScanOnce(ctx)
	if code, _, _ := get(t, s.Handler(), "/report.json"); code != http.StatusServiceUnavailable {
		t.Errorf("partial report published: %d", code)
	}
}

func TestLoopRescansAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var n atomic.Int32
	s := &Server{
		Interval: 10 * time.Millisecond,
		Scan: func(context.Context) *report.Report {
			if n.Add(1) == 3 {
				cancel()
			}
			return sampleReport()
		},
	}
	done := make(chan struct{})
	go func() { s.Loop(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Loop did not stop after cancel")
	}
	if got := n.Load(); got != 3 {
		t.Errorf("scans = %d, want 3", got)
	}
	_, body, _ := get(t, s.Handler(), "/metrics")
	if !strings.Contains(body, "reachable_scans_total 2\n") {
		t.Errorf("published scans: %s", body)
	}
}

func TestLoopWaitsForInterval(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var n atomic.Int32
	s := &Server{Interval: time.Hour, Scan: func(context.Context) *report.Report { n.Add(1); return sampleReport() }}
	done := make(chan struct{})
	go func() { s.Loop(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if got := n.Load(); got != 1 {
		t.Errorf("scans = %d, want 1 (next one is an hour away)", got)
	}
}

// blockingWriter is a ResponseWriter whose Write blocks until released,
// like a scraper that stopped reading.
type blockingWriter struct {
	h       http.Header
	writing chan struct{}
	release chan struct{}
}

func (w *blockingWriter) Header() http.Header { return w.h }
func (w *blockingWriter) WriteHeader(int)     {}
func (w *blockingWriter) Write(b []byte) (int, error) {
	close(w.writing)
	<-w.release
	return len(b), nil
}

// A slow /metrics client must not block publishing the next scan.
func TestSlowMetricsClientDoesNotBlockScan(t *testing.T) {
	s := &Server{Scan: func(context.Context) *report.Report { return sampleReport() }}
	s.ScanOnce(context.Background())
	w := &blockingWriter{h: http.Header{}, writing: make(chan struct{}), release: make(chan struct{})}
	served := make(chan struct{})
	go func() {
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		close(served)
	}()
	<-w.writing
	scanned := make(chan struct{})
	go func() { s.ScanOnce(context.Background()); close(scanned) }()
	select {
	case <-scanned:
	case <-time.After(5 * time.Second):
		t.Error("ScanOnce blocked behind a /metrics response being written")
	}
	close(w.release)
	<-served
	<-scanned
}
