package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/shipnines/reachable/internal/check"
)

// Diff values set on findings when a baseline is applied.
const (
	DiffNew       = "new"
	DiffUnchanged = "unchanged"
	// DiffEscalated marks a finding that was in the baseline at a lower
	// severity (same key): for example a Role widened from named secrets to
	// all secrets. It gates --fail-on-new and --notify-url like a new one.
	DiffEscalated = "escalated"
)

// BaselineSummary counts changes against a previous report.
type BaselineSummary struct {
	GeneratedAt string `json:"generated_at,omitempty"`
	New         int    `json:"new"`
	Unchanged   int    `json:"unchanged"`
	Escalated   int    `json:"escalated"`
	Fixed       int    `json:"fixed"`
	// NotRechecked counts baseline findings whose check did not run to
	// completion this time (skipped, error, or not selected); they are not
	// reported as fixed.
	NotRechecked int `json:"not_rechecked"`
}

// ReadReport parses a JSON report written by WriteJSON.
func ReadReport(r io.Reader) (*Report, error) {
	var raw struct {
		Report
		// Kind is set on other reachable documents, such as the output of
		// `reachable merge` ("merge"). Those carry no check results, so
		// reading one as a scan report would silently look clean.
		Kind string `json:"kind"`
	}
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if raw.Tool != "reachable" {
		return nil, fmt.Errorf("baseline: not a reachable JSON report")
	}
	if raw.Kind != "" {
		return nil, fmt.Errorf("baseline: this is a reachable %q document, not a scan report (reachable scan --format json)", raw.Kind)
	}
	rep := raw.Report
	return &rep, nil
}

// LoadBaseline reads a JSON report from path.
func LoadBaseline(path string) (*Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	defer f.Close()
	return ReadReport(f)
}

// occurrenceKeys returns the identity key of each finding, suffixed with
// #n for the n-th repeat of the same key so duplicates pair up one-to-one.
func occurrenceKeys(fs []check.Finding) []string {
	count := map[string]int{}
	keys := make([]string, len(fs))
	for i, f := range fs {
		k := f.IdentityKey()
		count[k]++
		if count[k] > 1 {
			k = fmt.Sprintf("%s#%d", k, count[k])
		}
		keys[i] = k
	}
	return keys
}

// ApplyBaseline marks every current finding as new or unchanged and
// collects baseline findings that are gone as fixed. Findings are
// compared by identity key, never by evidence.
func (r *Report) ApplyBaseline(base *Report) {
	ran := map[string]bool{}
	for _, res := range r.Results {
		if res.Status == check.StatusOK || res.Status == check.StatusFindings {
			ran[res.Check] = true
		}
	}

	var baseFindings []check.Finding
	for _, res := range base.Results {
		for _, f := range res.Findings {
			// The runner fills Finding.Check, but a baseline written by
			// other tooling may only name the check on its result; without
			// it every finding would count as not re-checked.
			if f.Check == "" {
				f.Check = res.Check
			}
			baseFindings = append(baseFindings, f)
		}
	}
	baseKeys := occurrenceKeys(baseFindings)
	baseSev := make(map[string]check.Severity, len(baseKeys))
	for i, k := range baseKeys {
		baseSev[k] = baseFindings[i].Severity
	}

	sum := &BaselineSummary{}
	if !base.GeneratedAt.IsZero() {
		sum.GeneratedAt = base.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z")
	}

	// Walk current findings in result order so occurrence numbering is
	// stable, and write the diff back in place.
	current := map[string]bool{}
	var all []*check.Finding
	for ri := range r.Results {
		for fi := range r.Results[ri].Findings {
			all = append(all, &r.Results[ri].Findings[fi])
		}
	}
	flat := make([]check.Finding, len(all))
	for i, p := range all {
		flat[i] = *p
	}
	for i, k := range occurrenceKeys(flat) {
		current[k] = true
		all[i].BaselineSeverity = nil
		prev, inBase := baseSev[k]
		switch {
		case !inBase:
			all[i].Diff = DiffNew
			sum.New++
		case all[i].Severity > prev:
			all[i].Diff = DiffEscalated
			all[i].BaselineSeverity = &prev
			sum.Escalated++
		default:
			all[i].Diff = DiffUnchanged
			sum.Unchanged++
		}
	}

	r.Fixed = nil
	for i, f := range baseFindings {
		if current[baseKeys[i]] {
			continue
		}
		if !ran[f.Check] {
			sum.NotRechecked++
			continue
		}
		f.Diff = ""
		f.BaselineSeverity = nil
		r.Fixed = append(r.Fixed, f)
	}
	sort.SliceStable(r.Fixed, func(i, j int) bool {
		if r.Fixed[i].Severity != r.Fixed[j].Severity {
			return r.Fixed[i].Severity > r.Fixed[j].Severity
		}
		return r.Fixed[i].IdentityKey() < r.Fixed[j].IdentityKey()
	})
	sum.Fixed = len(r.Fixed)
	r.Baseline = sum
}

// NewAtOrAbove reports whether any finding marked new or escalated has at
// least sev.
func (r *Report) NewAtOrAbove(sev check.Severity) bool {
	for _, f := range r.Findings() {
		if (f.Diff == DiffNew || f.Diff == DiffEscalated) && f.Severity >= sev {
			return true
		}
	}
	return false
}
