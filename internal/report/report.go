// Package report renders scan results as JSON or Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// Report is the full output of one scan.
type Report struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	GeneratedAt time.Time      `json:"generated_at"`
	Context     *check.Context `json:"context"`
	Summary     Summary        `json:"summary"`
	Results     []check.Result `json:"results"`
	// AttackPaths chain findings into concrete attacker moves.
	AttackPaths []AttackPath `json:"attack_paths,omitempty"`
	// Baseline and Fixed are set by ApplyBaseline.
	Baseline *BaselineSummary `json:"baseline,omitempty"`
	Fixed    []check.Finding  `json:"fixed,omitempty"`
	// Fixes are snippets to close the findings, set with --fix.
	Fixes []Fix `json:"fixes,omitempty"`
}

// Summary counts findings by severity.
type Summary struct {
	Total int            `json:"total"`
	BySev map[string]int `json:"by_severity"`
	Worst check.Severity `json:"worst"`
}

// New builds a report from check results.
func New(version string, ctx *check.Context, results []check.Result, now time.Time) *Report {
	r := &Report{Tool: "reachable", Version: version, GeneratedAt: now.UTC(), Context: ctx, Results: results}
	r.Summary.BySev = map[string]int{}
	for _, f := range r.Findings() {
		r.Summary.Total++
		r.Summary.BySev[f.Severity.String()]++
		if f.Severity > r.Summary.Worst {
			r.Summary.Worst = f.Severity
		}
	}
	r.AttackPaths = AttackPaths(r.Findings())
	return r
}

// Findings returns all findings sorted by severity (worst first), then ID.
func (r *Report) Findings() []check.Finding {
	var out []check.Finding
	for _, res := range r.Results {
		out = append(out, res.Findings...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteMarkdown writes a human-readable report.
func (r *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	p("# reachable report\n\n")
	p("_Generated %s by reachable %s_\n\n", r.GeneratedAt.Format(time.RFC3339), r.Version)

	p("## Where this ran\n\n")
	c := r.Context
	if c == nil {
		c = &check.Context{}
	}
	p("| | |\n|---|---|\n")
	p("| Host | %s |\n", orDash(c.Hostname))
	p("| UID | %d |\n", c.UID)
	p("| Container | %s |\n", yesNo(c.InContainer))
	p("| Kubernetes | %s |\n", yesNo(c.InKubernetes))
	if c.InKubernetes {
		p("| Namespace | %s |\n", orDash(c.Namespace))
		p("| API server | %s |\n", orDash(c.APIServer))
	}
	if c.HostNetwork {
		p("| Host network | yes (node-local ports probed on 127.0.0.1) |\n")
	}
	p("| Default gateway | %s |\n\n", orDash(c.DefaultGateway))

	findings := r.Findings()
	if r.Baseline != nil {
		bs := r.Baseline
		p("## Changes since baseline\n\n")
		if bs.GeneratedAt != "" {
			p("Compared with the report from %s: ", bs.GeneratedAt)
		}
		p("**%d new**, %d unchanged, **%d fixed**", bs.New, bs.Unchanged, bs.Fixed)
		if bs.Escalated > 0 {
			p(", **%d escalated** (higher severity than in the baseline)", bs.Escalated)
		}
		if bs.NotRechecked > 0 {
			p(", %d not re-checked (check skipped or failed this run)", bs.NotRechecked)
		}
		p(".\n\n")
		for _, f := range r.Fixed {
			// Fixed findings come from the --baseline file, not from this run.
			p("- fixed: **[%s]** %s (`%s`)\n", strings.ToUpper(f.Severity.String()), oneLine(f.Title), strings.ReplaceAll(oneLine(f.IdentityKey()), "`", "'"))
		}
		if len(r.Fixed) > 0 {
			p("\n")
		}
	}
	p("## From this foothold an attacker gets\n\n")
	serious := 0
	for _, f := range findings {
		if f.Severity >= check.High {
			p("- **[%s]**%s %s — %s\n", strings.ToUpper(f.Severity.String()), newTag(f), f.Title, f.Impact)
			serious++
		}
	}
	if serious == 0 {
		p("Nothing rated high or critical. ")
		if r.Summary.Total > 0 {
			p("See lower-severity findings below.")
		}
		p("\n")
	}
	p("\n")

	if len(r.AttackPaths) > 0 {
		p("## Attack paths\n\n")
		for i, ap := range r.AttackPaths {
			p("%d. **[%s] %s**\n", i+1, strings.ToUpper(ap.Severity.String()), ap.Title)
			for _, st := range ap.Steps {
				p("   - %s", st.Text)
				if len(st.Findings) > 0 {
					p(" (`%s`)", strings.Join(st.Findings, "`, `"))
				}
				p("\n")
			}
			if ap.Caveat != "" {
				p("   - _%s_\n", ap.Caveat)
			}
		}
		p("\n")
	}

	p("## Findings (%d)\n\n", r.Summary.Total)
	if len(findings) == 0 {
		p("No findings.\n\n")
	}
	for _, f := range findings {
		p("### [%s]%s %s\n\n", strings.ToUpper(f.Severity.String()), newTag(f), f.Title)
		p("- **ID:** `%s`\n", f.ID)
		p("- **Impact:** %s\n", f.Impact)
		if f.Evidence != "" {
			p("- **Evidence:** `%s`\n", strings.ReplaceAll(oneLine(f.Evidence), "`", "'"))
		}
		if f.Remediation != "" {
			p("- **Fix:** %s\n", f.Remediation)
		}
		p("\n")
	}

	if len(r.Fixes) > 0 {
		p("## How to close this\n\n")
		p("_Templates generated from the findings above, with this pod's namespace filled in. Review them before applying; reachable applies nothing._\n\n")
		for _, fx := range r.Fixes {
			p("### %s\n\n", fx.Title)
			p("Closes: `%s`\n\n", strings.Join(fx.Why, "`, `"))
			if fx.Note != "" {
				p("%s\n\n", fx.Note)
			}
			p("```%s\n%s```\n\n", fx.Language, fx.Snippet)
		}
	}

	p("## Checks\n\n| Check | Status | Note |\n|---|---|---|\n")
	for _, res := range r.Results {
		p("| `%s` %s | %s | %s |\n", res.Check, res.Title, res.Status, strings.ReplaceAll(oneLine(res.Note), "|", "\\|"))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func newTag(f check.Finding) string {
	switch {
	case f.Diff == DiffNew:
		return " NEW"
	case f.Diff == DiffEscalated && f.BaselineSeverity != nil:
		return " ESCALATED (was " + f.BaselineSeverity.String() + ")"
	case f.Diff == DiffEscalated:
		return " ESCALATED"
	}
	return ""
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
