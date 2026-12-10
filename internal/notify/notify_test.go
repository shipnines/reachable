package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/report"
)

func reportWithNew(t *testing.T) *report.Report {
	t.Helper()
	base := report.New("v", nil, []check.Result{{Check: "x", Status: check.StatusFindings, Findings: []check.Finding{
		{Check: "x", ID: "x.old", Severity: check.High, Title: "Old"},
	}}}, time.Unix(0, 0))
	cur := report.New("v", &check.Context{Namespace: "shop", Hostname: "api-1"}, []check.Result{{Check: "x", Status: check.StatusFindings, Findings: []check.Finding{
		{Check: "x", ID: "x.old", Severity: check.High, Title: "Old"},
		{Check: "x", ID: "x.new", Severity: check.Critical, Title: "New\nthing", Evidence: "password=hunter2"},
		{Check: "x", ID: "x.info", Severity: check.Info, Title: "Info"},
	}}}, time.Unix(1, 0))
	cur.ApplyBaseline(base)
	return cur
}

func TestBuild(t *testing.T) {
	p := Build(reportWithNew(t), check.Low)
	if p == nil || len(p.New) != 1 || p.New[0].ID != "x.new" || p.New[0].Severity != "critical" {
		t.Fatalf("payload %+v", p)
	}
	if p.Text != "reachable: 1 new finding(s) in shop/api-1\n[CRITICAL] New thing (x.new)" {
		t.Errorf("text %q", p.Text)
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "evidence") {
		t.Errorf("payload carries evidence: %s", b)
	}
	if p := Build(reportWithNew(t), check.Info); p == nil || len(p.New) != 2 {
		t.Errorf("info threshold: %+v", p)
	}
	// Nothing new at the threshold: no notification.
	if p := Build(reportWithNew(t), check.Critical+1); p != nil {
		t.Errorf("expected nil, got %+v", p)
	}
}

func TestBuildCapsText(t *testing.T) {
	base := report.New("v", nil, nil, time.Unix(0, 0))
	var fs []check.Finding
	for i := 0; i < maxTextLines+5; i++ {
		fs = append(fs, check.Finding{Check: "x", ID: "x.f" + string(rune('a'+i)), Severity: check.High, Title: "t"})
	}
	cur := report.New("v", nil, []check.Result{{Check: "x", Status: check.StatusFindings, Findings: fs}}, time.Unix(1, 0))
	cur.ApplyBaseline(base)
	p := Build(cur, check.Low)
	if len(p.New) != maxTextLines+5 || !strings.HasSuffix(p.Text, "… and 5 more") || !strings.Contains(p.Text, "in this host") {
		t.Fatalf("text %q (%d items)", p.Text, len(p.New))
	}
}

func TestSendRetriesOnce(t *testing.T) {
	old := retryDelay
	retryDelay = time.Millisecond
	defer func() { retryDelay = old }()

	var calls int32
	var got Payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request %s %q", r.Method, r.Header.Get("Content-Type"))
		}
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	p := Build(reportWithNew(t), check.Low)
	if err := Send(context.Background(), Client(time.Second), srv.URL+"/hooks/T000/SECRET", p); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&calls) != 2 || got.Text == "" || len(got.New) != 1 {
		t.Fatalf("calls %d payload %+v", calls, got)
	}
}

func TestSendErrorsHideURL(t *testing.T) {
	old := retryDelay
	retryDelay = time.Millisecond
	defer func() { retryDelay = old }()

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	p := &Payload{Text: "x"}
	err := Send(context.Background(), Client(time.Second), srv.URL+"/hooks/SECRET", p)
	if err == nil || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("err = %v", err)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Errorf("4xx retried: %d calls", calls)
	}
	// Unreachable: two attempts, URL path never in the error.
	srv.Close()
	err = Send(context.Background(), Client(200*time.Millisecond), srv.URL+"/hooks/SECRET", p)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidateURL(t *testing.T) {
	for _, ok := range []string{"https://hooks.slack.com/services/T/B/X", "http://10.0.0.1:8080/hook"} {
		if ValidateURL(ok) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "hooks.slack.com/x", "ftp://x/y", "file:///etc/passwd", "https://"} {
		if ValidateURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCleanCutsOnRuneBoundary(t *testing.T) {
	s := clean(strings.Repeat("a", 199) + strings.Repeat("é", 10))
	if !utf8.ValidString(s) || !strings.HasSuffix(s, "…") || len(s) > 200+len("…") {
		t.Fatalf("clean = %q (valid UTF-8: %v)", s, utf8.ValidString(s))
	}
}

func TestClientBoundsResponseHeaders(t *testing.T) {
	if got := Client(time.Second).Transport.(*http.Transport).MaxResponseHeaderBytes; got != check.MaxResponseHeaderBytes {
		t.Errorf("MaxResponseHeaderBytes = %d, want %d", got, check.MaxResponseHeaderBytes)
	}
}

func TestBuildIncludesEscalated(t *testing.T) {
	base := report.New("v", nil, []check.Result{{Check: "x", Status: check.StatusFindings, Findings: []check.Finding{
		{Check: "x", ID: "x.rbac", Severity: check.Medium, Title: "Reads secrets"},
		{Check: "x", ID: "x.same", Severity: check.High, Title: "Same"},
	}}}, time.Unix(0, 0))
	cur := report.New("v", nil, []check.Result{{Check: "x", Status: check.StatusFindings, Findings: []check.Finding{
		{Check: "x", ID: "x.rbac", Severity: check.High, Title: "Reads secrets"},
		{Check: "x", ID: "x.same", Severity: check.High, Title: "Same"},
	}}}, time.Unix(1, 0))
	cur.ApplyBaseline(base)
	mixed := report.New("v", nil, append(cur.Results, check.Result{Check: "y", Status: check.StatusFindings, Findings: []check.Finding{
		{Check: "y", ID: "y.new", Severity: check.Low, Title: "Fresh"},
	}}), time.Unix(1, 0))
	mixed.ApplyBaseline(base)
	if mp := Build(mixed, check.Low); mp == nil || !strings.HasPrefix(mp.Text, "reachable: 1 new and 1 escalated finding(s) in this host\n") {
		t.Errorf("mixed payload %+v", mp)
	}
	p := Build(cur, check.Low)
	if p == nil || len(p.New) != 1 || p.New[0].ID != "x.rbac" || p.New[0].BaselineSeverity != "medium" {
		t.Fatalf("payload %+v", p)
	}
	if p.Text != "reachable: 1 escalated finding(s) in this host\n[HIGH] Reads secrets (x.rbac) — escalated, was medium" {
		t.Errorf("text %q", p.Text)
	}
}
