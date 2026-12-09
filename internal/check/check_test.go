package check

import (
	"context"
	"encoding/json"
	"errors"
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
