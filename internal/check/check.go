// Package check defines the core types shared by every reachable check:
// findings, severities, the execution environment and the runner.
package check

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Severity ranks how much a finding helps an attacker who already has a
// foothold where reachable is running.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if int(s) < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// MarshalJSON renders the severity as its lowercase name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON parses a lowercase severity name.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err != nil {
		return err
	}
	v, err := ParseSeverity(name)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ParseSeverity converts a name such as "high" into a Severity.
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(n, strings.TrimSpace(name)) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want one of %s)", name, strings.Join(severityNames, ", "))
}

// Finding is one thing an attacker could use from this foothold.
type Finding struct {
	ID          string   `json:"id"`
	Check       string   `json:"check"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Impact      string   `json:"impact"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	// Subject distinguishes findings that share an ID, such as the same
	// probe on two targets (usually host:port). It must not depend on
	// volatile evidence so that baseline comparison stays stable.
	Subject string `json:"subject,omitempty"`
	// Targets lists the host:port endpoints a finding is about, for
	// machine consumers such as `reachable merge` (evidence is capped and
	// meant for people).
	Targets []string `json:"targets,omitempty"`
	// Key is the evidence-independent identity used for baseline diffs:
	// ID, or ID@Subject. Filled in by the runner.
	Key string `json:"key,omitempty"`
	// Diff is "new", "escalated" or "unchanged" when the report was
	// compared with a baseline.
	Diff string `json:"diff,omitempty"`
	// BaselineSeverity is the severity the baseline had for an escalated
	// finding.
	BaselineSeverity *Severity `json:"baseline_severity,omitempty"`
}

// IdentityKey returns the finding's evidence-independent identity.
func (f Finding) IdentityKey() string {
	if f.Subject == "" {
		return f.ID
	}
	return f.ID + "@" + f.Subject
}

// Status describes how a check run ended.
type Status string

const (
	StatusOK       Status = "ok"       // ran, nothing found
	StatusFindings Status = "findings" // ran, produced findings
	StatusSkipped  Status = "skipped"  // not applicable here
	StatusError    Status = "error"    // failed to run
)

// Result is the outcome of a single check.
type Result struct {
	Check    string        `json:"check"`
	Title    string        `json:"title"`
	Category string        `json:"category"`
	Status   Status        `json:"status"`
	Note     string        `json:"note,omitempty"`
	Duration time.Duration `json:"duration_ns"`
	Findings []Finding     `json:"findings,omitempty"`
}

// Check is a single read-only probe. Checks must never modify the
// environment, exploit anything or brute-force credentials.
type Check interface {
	ID() string
	Title() string
	Category() string
	Run(ctx context.Context, env *Env) ([]Finding, error)
}

// Budgeter is implemented by checks that legitimately need more than the
// default per-check budget (4 × Env.Timeout), for example an opt-in scan.
// The runner uses the larger of the two.
type Budgeter interface {
	Budget(env *Env) time.Duration
}

// Networked marks checks that send packets. The runner holds them back
// until Env.NetworkReadyAt.
type Networked interface {
	Networked()
}

// SkipError marks a check as not applicable in the current environment.
type SkipError struct{ Reason string }

func (e *SkipError) Error() string { return "skipped: " + e.Reason }

// Skip returns an error that makes the runner record the check as skipped.
func Skip(format string, args ...any) error {
	return &SkipError{Reason: fmt.Sprintf(format, args...)}
}

// BudgetExceeded is the note on checks cut short or never started because
// the run-wide deadline (--max-duration) passed.
const BudgetExceeded = "budget exceeded"

// Interrupted is the note on checks cut short or never started because the
// run was cancelled (for example with Ctrl-C) before its deadline.
const Interrupted = "interrupted"

// stopNote explains why the run-wide context ended.
func stopNote(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return BudgetExceeded
	}
	return Interrupted
}

// abandonGrace is how long the runner waits, after a check's context is
// done, for the check to return before giving up on it.
var abandonGrace = 2 * time.Second

// Run executes the checks sequentially, each bounded by its own budget
// (4 × env.Timeout, or more via Budgeter) and by ctx, and never lets one
// failing check stop the others. When ctx is done (the run-wide budget),
// checks that have not started are reported as errors with note
// BudgetExceeded and the one in flight keeps whatever it returned.
func Run(ctx context.Context, env *Env, checks []Check) []Result {
	results := make([]Result, 0, len(checks))
	for _, c := range checks {
		if ctx.Err() != nil {
			results = append(results, Result{
				Check: c.ID(), Title: c.Title(), Category: c.Category(),
				Status: StatusError, Note: stopNote(ctx),
			})
			continue
		}
		if _, ok := c.(Networked); ok && !env.NoNetwork {
			waitNetworkReady(ctx, env.NetworkReadyAt)
			if ctx.Err() != nil {
				results = append(results, Result{
					Check: c.ID(), Title: c.Title(), Category: c.Category(),
					Status: StatusError, Note: stopNote(ctx),
				})
				continue
			}
		}
		results = append(results, runOne(ctx, env, c))
	}
	return results
}

// waitNetworkReady sleeps until t or until ctx is done.
func waitNetworkReady(ctx context.Context, t time.Time) {
	d := time.Until(t)
	if t.IsZero() || d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

type runOutcome struct {
	findings []Finding
	err      error
	panicked any
}

func runOne(ctx context.Context, env *Env, c Check) (res Result) {
	res = Result{Check: c.ID(), Title: c.Title(), Category: c.Category()}
	start := time.Now()
	defer func() { res.Duration = time.Since(start) }()

	budget := env.Timeout * 4
	if budget <= 0 {
		budget = 10 * time.Second
	}
	if b, ok := c.(Budgeter); ok {
		if d := b.Budget(env); d > budget {
			budget = d
		}
	}
	cctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	// Run in a goroutine so a check that ignores its context cannot hold
	// the whole scan hostage. The channel is buffered: an abandoned check
	// can still finish without blocking.
	done := make(chan runOutcome, 1)
	go func() {
		var out runOutcome
		defer func() {
			if r := recover(); r != nil {
				out = runOutcome{panicked: r}
			}
			done <- out
		}()
		out.findings, out.err = c.Run(cctx, env)
	}()

	var out runOutcome
	select {
	case out = <-done:
	case <-cctx.Done():
		select {
		case out = <-done:
		case <-time.After(abandonGrace):
			res.Status = StatusError
			if ctx.Err() != nil {
				res.Note = stopNote(ctx)
			} else {
				res.Note = fmt.Sprintf("did not finish within its %s budget", budget)
			}
			return res
		}
	}

	if out.panicked != nil {
		res.Status = StatusError
		res.Note = fmt.Sprintf("panic: %v", out.panicked)
		return res
	}
	findings, err := out.findings, out.err
	var skip *SkipError
	switch {
	case ctx.Err() != nil && !errors.As(err, &skip):
		// The run-wide budget ran out while this check was running: keep
		// what it found but mark the result incomplete.
		res.Status = StatusError
		res.Note = stopNote(ctx)
		if len(findings) > 0 {
			res.Note += " (partial results)"
		}
		res.Findings = findings
	case cctx.Err() != nil && !errors.As(err, &skip):
		// The check's own budget ran out. Its probes failed with timeouts
		// rather than "unreachable", so an empty result is not a clean one
		// (and must not turn baseline findings into "fixed").
		res.Status = StatusError
		res.Note = fmt.Sprintf("did not finish within its %s budget", budget)
		if len(findings) > 0 {
			res.Note += " (partial results)"
		}
		if err != nil {
			res.Note += ": " + err.Error()
		}
		res.Findings = findings
	case errors.As(err, &skip):
		res.Status = StatusSkipped
		res.Note = skip.Reason
	case err != nil:
		res.Status = StatusError
		res.Note = err.Error()
		res.Findings = findings
	case len(findings) > 0:
		res.Status = StatusFindings
		res.Findings = findings
	default:
		res.Status = StatusOK
	}
	for i := range res.Findings {
		if res.Findings[i].Check == "" {
			res.Findings[i].Check = c.ID()
		}
		res.Findings[i].Key = res.Findings[i].IdentityKey()
	}
	return res
}
