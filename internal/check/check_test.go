package check

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeCheck struct {
	id  string
	run func() ([]Finding, error)
}

func (f fakeCheck) ID() string       { return f.id }
func (f fakeCheck) Title() string    { return f.id }
func (f fakeCheck) Category() string { return "test" }
func (f fakeCheck) Run(context.Context, *Env) ([]Finding, error) {
	return f.run()
}

func TestRunStatuses(t *testing.T) {
	env := &Env{Timeout: time.Second}
	res := Run(context.Background(), env, []Check{
		fakeCheck{"ok", func() ([]Finding, error) { return nil, nil }},
		fakeCheck{"find", func() ([]Finding, error) { return []Finding{{ID: "x", Severity: High}}, nil }},
		fakeCheck{"skip", func() ([]Finding, error) { return nil, Skip("not here") }},
		fakeCheck{"err", func() ([]Finding, error) { return nil, errors.New("boom") }},
		fakeCheck{"panic", func() ([]Finding, error) { panic("oops") }},
	})
	want := []Status{StatusOK, StatusFindings, StatusSkipped, StatusError, StatusError}
	for i, r := range res {
		if r.Status != want[i] {
			t.Errorf("%s: status %s, want %s", r.Check, r.Status, want[i])
		}
	}
	if res[1].Findings[0].Key != "x" {
		t.Errorf("finding key not filled: %+v", res[1].Findings[0])
	}
	if k := (Finding{ID: "a.b", Subject: "10.0.0.1:80"}).IdentityKey(); k != "a.b@10.0.0.1:80" {
		t.Errorf("IdentityKey = %q", k)
	}
	if res[1].Findings[0].Check != "find" {
		t.Errorf("finding check not filled: %+v", res[1].Findings[0])
	}
	if res[2].Note != "not here" {
		t.Errorf("skip note = %q", res[2].Note)
	}
}

func TestSeverityJSON(t *testing.T) {
	b, err := json.Marshal(Critical)
	if err != nil || string(b) != `"critical"` {
		t.Fatalf("marshal: %s %v", b, err)
	}
	var s Severity
	if err := json.Unmarshal([]byte(`"medium"`), &s); err != nil || s != Medium {
		t.Fatalf("unmarshal: %v %v", s, err)
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Fatal("expected error")
	}
}

type budgetCheck struct {
	budget   time.Duration
	deadline *time.Duration
}

func (budgetCheck) ID() string       { return "budget" }
func (budgetCheck) Title() string    { return "budget" }
func (budgetCheck) Category() string { return "test" }
func (b budgetCheck) Budget(*Env) time.Duration {
	return b.budget
}
func (b budgetCheck) Run(ctx context.Context, _ *Env) ([]Finding, error) {
	d, _ := ctx.Deadline()
	*b.deadline = time.Until(d)
	return nil, nil
}

func TestRunHonoursBudgeter(t *testing.T) {
	env := &Env{Timeout: 10 * time.Millisecond}
	var got time.Duration
	Run(context.Background(), env, []Check{budgetCheck{budget: time.Minute, deadline: &got}})
	if got < 50*time.Second {
		t.Fatalf("budget not extended: %v", got)
	}
	// A smaller budget never shrinks the default.
	Run(context.Background(), &Env{Timeout: time.Second}, []Check{budgetCheck{budget: time.Millisecond, deadline: &got}})
	if got < 3*time.Second {
		t.Fatalf("default budget shrunk: %v", got)
	}
}

type ctxCheck struct {
	id  string
	run func(ctx context.Context) ([]Finding, error)
}

func (c ctxCheck) ID() string       { return c.id }
func (c ctxCheck) Title() string    { return c.id }
func (c ctxCheck) Category() string { return "test" }
func (c ctxCheck) Run(ctx context.Context, _ *Env) ([]Finding, error) {
	return c.run(ctx)
}

func TestRunGlobalBudget(t *testing.T) {
	env := &Env{Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := false
	res := Run(ctx, env, []Check{
		ctxCheck{"quick", func(context.Context) ([]Finding, error) { return []Finding{{ID: "quick.x"}}, nil }},
		ctxCheck{"slow", func(ctx context.Context) ([]Finding, error) {
			<-ctx.Done()
			return []Finding{{ID: "slow.partial"}}, nil
		}},
		ctxCheck{"never", func(context.Context) ([]Finding, error) { started = true; return nil, nil }},
	})
	if res[0].Status != StatusFindings {
		t.Errorf("quick: %+v", res[0])
	}
	if res[1].Status != StatusError || res[1].Note != BudgetExceeded+" (partial results)" || len(res[1].Findings) != 1 {
		t.Errorf("slow: %+v", res[1])
	}
	if res[2].Status != StatusError || res[2].Note != BudgetExceeded || started {
		t.Errorf("never: %+v started=%v", res[2], started)
	}
}

func TestRunAbandonsCheckIgnoringContext(t *testing.T) {
	old := abandonGrace
	abandonGrace = 20 * time.Millisecond
	defer func() { abandonGrace = old }()

	env := &Env{Timeout: 5 * time.Millisecond} // per-check budget 20ms
	release := make(chan struct{})
	defer close(release)
	start := time.Now()
	res := Run(context.Background(), env, []Check{
		ctxCheck{"stuck", func(context.Context) ([]Finding, error) { <-release; return nil, nil }},
		ctxCheck{"next", func(context.Context) ([]Finding, error) { return nil, nil }},
	})
	if time.Since(start) > 2*time.Second {
		t.Fatalf("runner waited for a stuck check: %v", time.Since(start))
	}
	if res[0].Status != StatusError || !strings.Contains(res[0].Note, "did not finish within") {
		t.Errorf("stuck: %+v", res[0])
	}
	if res[1].Status != StatusOK {
		t.Errorf("next check did not run: %+v", res[1])
	}
}

func TestRunSkipWinsOverBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	res := Run(ctx, &Env{Timeout: time.Second}, []Check{
		ctxCheck{"skipper", func(context.Context) ([]Finding, error) { cancel(); return nil, Skip("n/a") }},
	})
	if res[0].Status != StatusSkipped {
		t.Errorf("got %+v", res[0])
	}
}

// A cancelled run (Ctrl-C) is reported as interrupted, not as an exhausted
// budget, so users do not raise --max-duration for no reason.
func TestRunInterrupted(t *testing.T) {
	env := &Env{Timeout: 10 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	started := false
	res := Run(ctx, env, []Check{
		ctxCheck{"running", func(ctx context.Context) ([]Finding, error) {
			cancel()
			<-ctx.Done()
			return []Finding{{ID: "running.partial"}}, nil
		}},
		ctxCheck{"never", func(context.Context) ([]Finding, error) { started = true; return nil, nil }},
	})
	if res[0].Status != StatusError || res[0].Note != Interrupted+" (partial results)" || len(res[0].Findings) != 1 {
		t.Errorf("running: %+v", res[0])
	}
	if res[1].Status != StatusError || res[1].Note != Interrupted || started {
		t.Errorf("never: %+v started=%v", res[1], started)
	}
}

// A check that honours its context and returns nothing once its own budget
// is spent did not finish: it must not be reported as ok (clean), or a
// baseline diff would mark its earlier findings as fixed.
func TestRunPerCheckBudgetIsNotClean(t *testing.T) {
	env := &Env{Timeout: 5 * time.Millisecond} // per-check budget 20ms
	res := Run(context.Background(), env, []Check{
		ctxCheck{"empty", func(ctx context.Context) ([]Finding, error) { <-ctx.Done(); return nil, nil }},
		ctxCheck{"partial", func(ctx context.Context) ([]Finding, error) {
			<-ctx.Done()
			return []Finding{{ID: "partial.x"}}, nil
		}},
		ctxCheck{"skip", func(ctx context.Context) ([]Finding, error) { <-ctx.Done(); return nil, Skip("n/a") }},
	})
	if res[0].Status != StatusError || !strings.Contains(res[0].Note, "did not finish within its 20ms budget") {
		t.Errorf("empty: %+v", res[0])
	}
	if res[1].Status != StatusError || !strings.HasSuffix(res[1].Note, "(partial results)") || len(res[1].Findings) != 1 || res[1].Findings[0].Key == "" {
		t.Errorf("partial: %+v", res[1])
	}
	if res[2].Status != StatusSkipped {
		t.Errorf("skip: %+v", res[2])
	}
}

type netCheck struct{ fakeCheck }

func (netCheck) Networked() {}

// Before the first check that sends packets the runner waits until
// NetworkReadyAt: a CNI applies NetworkPolicy to a new pod a moment after
// it starts, and a scan inside that window reports egress the workload
// does not have. Checks that only read the local system do not wait.
func TestRunWaitsForNetworkReady(t *testing.T) {
	start := time.Now()
	env := &Env{Timeout: time.Second, NetworkReadyAt: start.Add(300 * time.Millisecond)}
	var hostAt, netAt, net2At time.Time
	Run(context.Background(), env, []Check{
		fakeCheck{"host", func() ([]Finding, error) { hostAt = time.Now(); return nil, nil }},
		netCheck{fakeCheck{"net", func() ([]Finding, error) { netAt = time.Now(); return nil, nil }}},
		netCheck{fakeCheck{"net2", func() ([]Finding, error) { net2At = time.Now(); return nil, nil }}},
	})
	if hostAt.Sub(start) > 100*time.Millisecond {
		t.Errorf("host check waited %s", hostAt.Sub(start))
	}
	if netAt.Before(env.NetworkReadyAt) || net2At.Before(env.NetworkReadyAt) {
		t.Errorf("network checks ran before NetworkReadyAt: %s, %s", netAt.Sub(start), net2At.Sub(start))
	}
}

func TestRunNetworkReadyNoWait(t *testing.T) {
	for name, env := range map[string]*Env{
		"no network": {Timeout: time.Second, NoNetwork: true, NetworkReadyAt: time.Now().Add(time.Hour)},
		"past":       {Timeout: time.Second, NetworkReadyAt: time.Now().Add(-time.Second)},
		"unset":      {Timeout: time.Second},
	} {
		start := time.Now()
		Run(context.Background(), env, []Check{netCheck{fakeCheck{"net", func() ([]Finding, error) { return nil, nil }}}})
		if d := time.Since(start); d > 100*time.Millisecond {
			t.Errorf("%s: waited %s", name, d)
		}
	}
}

// The run-wide budget still applies while waiting.
func TestRunNetworkReadyRespectsBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	env := &Env{Timeout: time.Second, NetworkReadyAt: time.Now().Add(time.Hour)}
	start := time.Now()
	res := Run(ctx, env, []Check{netCheck{fakeCheck{"net", func() ([]Finding, error) { return nil, nil }}}})
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waited %s past the budget", d)
	}
	if res[0].Status != StatusError || res[0].Note != BudgetExceeded {
		t.Fatalf("got %s %q, want error %q", res[0].Status, res[0].Note, BudgetExceeded)
	}
}
