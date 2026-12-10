// Package serve keeps reachable running: it rescans on an interval and
// exposes the latest result as Prometheus metrics and a JSON report.
package serve

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/report"
)

// ScanFunc runs one scan. It must return when ctx is done.
type ScanFunc func(ctx context.Context) *report.Report

// Server holds the latest scan and serves it over HTTP.
type Server struct {
	// Scan runs one scan.
	Scan ScanFunc
	// Interval is the time between the starts of two scans.
	Interval time.Duration
	// ReportEndpoint enables /report.json. The report has no secret
	// values, but it is a map of what is reachable from here, so it can be
	// turned off when the listener is exposed beyond the pod.
	ReportEndpoint bool
	// Now is the clock (tests substitute it).
	Now func() time.Time

	mu       sync.RWMutex
	last     *report.Report
	lastJSON []byte
	duration time.Duration
	finished time.Time
	scans    int
}

// Loop scans immediately, then every Interval until ctx is done. A scan
// that takes longer than Interval is followed by the next one right away;
// scans never overlap.
func (s *Server) Loop(ctx context.Context) {
	for {
		start := s.now()
		s.ScanOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		wait := s.Interval - s.now().Sub(start)
		if wait <= 0 {
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// ScanOnce runs one scan and publishes it. A scan cut short because ctx
// was cancelled (shutdown) is not published: it would replace a complete
// report with a partial one.
func (s *Server) ScanOnce(ctx context.Context) {
	start := s.now()
	rep := s.Scan(ctx)
	if rep == nil || ctx.Err() != nil {
		return
	}
	end := s.now()
	var buf bytes.Buffer
	if err := rep.WriteJSON(&buf); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = rep
	s.lastJSON = buf.Bytes()
	s.duration = end.Sub(start)
	s.finished = end
	s.scans++
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Handler serves /metrics, /report.json (if enabled) and /healthz.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		// Copy under the lock and write after it: a slow scraper must not
		// hold the read lock while the response goes out, or ScanOnce's
		// write lock (and every later request) waits behind it. A
		// published report is never modified.
		s.mu.RLock()
		last, duration, finished, scans := s.last, s.duration, s.finished, s.scans
		s.mu.RUnlock()
		WriteMetrics(w, last, duration, finished, scans)
	})
	if s.ReportEndpoint {
		mux.HandleFunc("GET /report.json", func(w http.ResponseWriter, _ *http.Request) {
			s.mu.RLock()
			body := s.lastJSON
			s.mu.RUnlock()
			if body == nil {
				w.Header().Set("Retry-After", "10")
				http.Error(w, "first scan has not finished yet", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		})
	}
	return mux
}

// WriteMetrics writes the Prometheus text exposition format. rep is nil
// before the first scan; only reachable_scans_total is written then, so
// absent gauges are not mistaken for "zero findings".
func WriteMetrics(w io.Writer, rep *report.Report, duration time.Duration, finished time.Time, scans int) {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	p("# HELP reachable_scans_total Completed scans since start.\n")
	p("# TYPE reachable_scans_total counter\n")
	p("reachable_scans_total %d\n", scans)
	if rep == nil {
		io.WriteString(w, b.String())
		return
	}

	p("# HELP reachable_findings Findings in the latest scan by check and severity.\n")
	p("# TYPE reachable_findings gauge\n")
	// Every check that ran gets a series for every severity, so a fixed
	// finding drops to 0 instead of disappearing.
	type key struct {
		check string
		sev   check.Severity
	}
	counts := map[key]int{}
	var ids []string
	seen := map[string]bool{}
	for _, res := range rep.Results {
		if !seen[res.Check] {
			seen[res.Check] = true
			ids = append(ids, res.Check)
		}
		for _, f := range res.Findings {
			id := f.Check
			if id == "" {
				id = res.Check
			}
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
			counts[key{id, f.Severity}]++
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		for sev := check.Info; sev <= check.Critical; sev++ {
			p("reachable_findings{check=\"%s\",severity=\"%s\"} %d\n", escapeLabel(id), sev, counts[key{id, sev}])
		}
	}

	p("# HELP reachable_check_error 1 if the check failed or was cut short in the latest scan (its findings may be incomplete).\n")
	p("# TYPE reachable_check_error gauge\n")
	results := append([]check.Result(nil), rep.Results...)
	sort.SliceStable(results, func(i, j int) bool { return results[i].Check < results[j].Check })
	for _, res := range results {
		v := 0
		if res.Status == check.StatusError {
			v = 1
		}
		p("reachable_check_error{check=\"%s\"} %d\n", escapeLabel(res.Check), v)
	}

	p("# HELP reachable_scan_duration_seconds Wall time of the latest scan.\n")
	p("# TYPE reachable_scan_duration_seconds gauge\n")
	p("reachable_scan_duration_seconds %g\n", duration.Seconds())
	p("# HELP reachable_last_scan_timestamp_seconds Unix time the latest scan finished.\n")
	p("# TYPE reachable_last_scan_timestamp_seconds gauge\n")
	p("reachable_last_scan_timestamp_seconds %d\n", finished.Unix())
	io.WriteString(w, b.String())
}

// escapeLabel escapes a label value for the text exposition format.
func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}
