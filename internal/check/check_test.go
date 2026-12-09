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
