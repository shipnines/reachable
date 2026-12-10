// Package notify posts a short summary of new findings to a webhook
// (--notify-url). It is opt-in and sends only finding IDs, titles,
// severities and where the scan ran: never evidence.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/report"
)

// Item is one new or escalated finding in the payload.
type Item struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	// BaselineSeverity is set for a finding whose severity rose since the
	// baseline (diff "escalated").
	BaselineSeverity string `json:"baseline_severity,omitempty"`
}

// Payload is the webhook body. Text makes it a valid Slack (and Mattermost,
// Teams-workflow, …) incoming-webhook message; the other fields are for
// generic receivers.
type Payload struct {
	Text      string `json:"text"`
	Tool      string `json:"tool"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	New       []Item `json:"new"`
}

// maxTextLines caps the findings listed in Text; New always has them all.
const maxTextLines = 20

// Build returns the payload for the report's new findings at or above
// minSev, or nil when there are none. The report must have a baseline
// applied.
func Build(r *report.Report, minSev check.Severity) *Payload {
	p := &Payload{Tool: "reachable", New: []Item{}}
	if r.Context != nil {
		p.Namespace, p.Pod = clean(r.Context.Namespace), clean(r.Context.Hostname)
	}
	for _, f := range r.Findings() {
		if (f.Diff != report.DiffNew && f.Diff != report.DiffEscalated) || f.Severity < minSev {
			continue
		}
		it := Item{ID: clean(f.ID), Title: clean(f.Title), Severity: f.Severity.String()}
		if f.Diff == report.DiffEscalated {
			it.BaselineSeverity = "lower"
			if f.BaselineSeverity != nil {
				it.BaselineSeverity = f.BaselineSeverity.String()
			}
		}
		p.New = append(p.New, it)
	}
	if len(p.New) == 0 {
		return nil
	}
	where := strings.Trim(p.Namespace+"/"+p.Pod, "/")
	if where == "" {
		where = "this host"
	}
	var b strings.Builder
	escalated := 0
	for _, it := range p.New {
		if it.BaselineSeverity != "" {
			escalated++
		}
	}
	switch {
	case escalated == 0:
		fmt.Fprintf(&b, "reachable: %d new finding(s) in %s", len(p.New), where)
	case escalated == len(p.New):
		fmt.Fprintf(&b, "reachable: %d escalated finding(s) in %s", escalated, where)
	default:
		fmt.Fprintf(&b, "reachable: %d new and %d escalated finding(s) in %s", len(p.New)-escalated, escalated, where)
	}
	for i, it := range p.New {
		if i == maxTextLines {
			fmt.Fprintf(&b, "\n… and %d more", len(p.New)-maxTextLines)
			break
		}
		fmt.Fprintf(&b, "\n[%s] %s (%s)", strings.ToUpper(it.Severity), it.Title, it.ID)
		if it.BaselineSeverity != "" {
			fmt.Fprintf(&b, " — escalated, was %s", it.BaselineSeverity)
		}
	}
	p.Text = b.String()
	return p
}

// clean keeps text on one line and drops control characters.
func clean(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		// Cut on a rune boundary: a split multi-byte character would
		// reach the receiver as U+FFFD.
		cut := 200
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// ValidateURL accepts only absolute http(s) URLs with a host.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("--notify-url must be an absolute http(s) URL")
	}
	return nil
}

// retryDelay is the wait before the single retry; a variable for tests.
var retryDelay = time.Second

// Send posts p to rawURL with client, retrying once on a network error,
// 429 or 5xx. Errors name the host only: webhook URLs carry their secret
// in the path.
func Send(ctx context.Context, client *http.Client, rawURL string, p *Payload) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("notify: invalid URL")
	}
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return fmt.Errorf("notify %s: %w", u.Host, ctx.Err())
			case <-time.After(retryDelay):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
		if err != nil {
			return errors.New("notify: invalid URL")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "reachable")
		resp, err := client.Do(req)
		if err != nil {
			// *url.Error repeats the full URL: report the host only.
			last = fmt.Errorf("notify %s: request failed", u.Host)
			var ue *url.Error
			if errors.As(err, &ue) && ue.Timeout() {
				last = fmt.Errorf("notify %s: timed out", u.Host)
			}
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			return nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			last = fmt.Errorf("notify %s: HTTP %d", u.Host, resp.StatusCode)
			continue
		default:
			return fmt.Errorf("notify %s: HTTP %d", u.Host, resp.StatusCode)
		}
	}
	return last
}

// Client returns the HTTP client for webhooks: honours HTTP(S)_PROXY (the
// receiver is usually on the internet) and bounds each attempt.
func Client(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.MaxResponseHeaderBytes = check.MaxResponseHeaderBytes
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		// A webhook that redirects is misconfigured; do not follow it with the payload.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
