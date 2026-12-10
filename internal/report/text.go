package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// ANSI styles for the text format.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

var sevLabel = map[check.Severity]string{
	check.Critical: "CRIT",
	check.High:     "HIGH",
	check.Medium:   "MED ",
	check.Low:      "LOW ",
	check.Info:     "INFO",
}

var sevStyle = map[check.Severity]string{
	check.Critical: ansiBold + ansiRed,
	check.High:     ansiRed,
	check.Medium:   ansiYellow,
	check.Low:      ansiCyan,
	check.Info:     ansiDim,
}

// WriteText writes a compact terminal report: one line per finding, worst
// first, with evidence indented below. color enables ANSI colours.
func (r *Report) WriteText(w io.Writer, color bool) error {
	var b strings.Builder
	style := func(s, code string) string {
		if !color || code == "" {
			return s
		}
		return code + s + ansiReset
	}
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	c := r.Context
	if c == nil {
		c = &check.Context{}
	}
	where := []string{"host " + orDash(c.Hostname), fmt.Sprintf("uid %d", c.UID)}
	if c.InKubernetes {
		where = append(where, "kubernetes ns "+orDash(c.Namespace))
	} else if c.InContainer {
		where = append(where, "container")
	}
	if c.HostNetwork {
		where = append(where, "host network")
	}
	p("%s %s — %s\n", style("reachable", ansiBold), r.Version, strings.Join(where, ", "))
	if r.Baseline != nil {
		bs := r.Baseline
		p("baseline: %s new, %d unchanged, %s fixed", style(fmt.Sprint(bs.New), ansiBold), bs.Unchanged, style(fmt.Sprint(bs.Fixed), ansiBold))
		if bs.Escalated > 0 {
			p(", %s escalated", style(fmt.Sprint(bs.Escalated), ansiBold))
		}
		if bs.NotRechecked > 0 {
			p(", %d not re-checked", bs.NotRechecked)
		}
		p("\n")
	}
	p("\n")

	if len(r.AttackPaths) > 0 {
		p("%s\n", style("attack paths:", ansiBold))
		for _, ap := range r.AttackPaths {
			var hops []string
			for _, st := range ap.Steps {
				if len(st.Findings) > 0 {
					hops = append(hops, strings.Join(st.Findings, "|"))
				}
			}
			p("  %s  %s\n        %s\n", style(sevLabel[ap.Severity], sevStyle[ap.Severity]), ap.Title, style(strings.Join(hops, " → "), ansiDim))
		}
		p("\n")
	}

	findings := r.Findings()
	idWidth := 0
	for _, f := range findings {
		if len(f.ID) > idWidth {
			idWidth = len(f.ID)
		}
	}
	for _, f := range findings {
		tag := ""
		switch f.Diff {
		case DiffNew:
			tag = " " + style("NEW", ansiBold)
		case DiffEscalated:
			tag = " " + style("ESCALATED", ansiBold)
			if f.BaselineSeverity != nil {
				tag += " (was " + f.BaselineSeverity.String() + ")"
			}
		}
		p("%s  %-*s  %s%s\n", style(sevLabel[f.Severity], sevStyle[f.Severity]), idWidth, f.ID, f.Title, tag)
		if f.Evidence != "" {
			p("      %s\n", style(oneLine(f.Evidence), ansiDim))
		}
	}
	for _, f := range r.Fixed {
		// Fixed findings come from the --baseline file, not from this run.
		p("%s  %-*s  %s\n", style("FIXD", ansiDim), idWidth, oneLine(f.ID), oneLine(f.Title))
	}
	if len(findings) > 0 || len(r.Fixed) > 0 {
		p("\n")
	}

	for _, fx := range r.Fixes {
		p("%s %s (%s)\n", style("fix:", ansiBold), fx.Title, strings.Join(fx.Why, ", "))
		if fx.Note != "" {
			p("%s\n", style(fx.Note, ansiDim))
		}
		p("%s\n", fx.Snippet)
	}

	var counts []string
	for s := check.Critical; s >= check.Info; s-- {
		if n := r.Summary.BySev[s.String()]; n > 0 {
			counts = append(counts, style(fmt.Sprintf("%d %s", n, s), sevStyle[s]))
		}
	}
	if len(counts) == 0 {
		p("No findings.")
	} else {
		p("%d findings: %s", r.Summary.Total, strings.Join(counts, ", "))
	}
	skipped, failed := 0, 0
	for _, res := range r.Results {
		switch res.Status {
		case check.StatusSkipped:
			skipped++
		case check.StatusError:
			failed++
		}
	}
	p(" (%d checks, %d skipped, %d errors)\n", len(r.Results), skipped, failed)
	for _, res := range r.Results {
		if res.Status == check.StatusError {
			p("%s %s: %s\n", style("error", ansiRed), res.Check, oneLine(res.Note))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	// Never pass terminal control sequences from evidence through.
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) { // C0, DEL, C1 (incl. 8-bit CSI)
			return -1
		}
		return r
	}, s)
}
