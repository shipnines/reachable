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

// Source identifies where one merged report came from.
type Source struct {
	Namespace   string         `json:"namespace"`
	Pod         string         `json:"pod"`
	Version     string         `json:"version"`
	GeneratedAt time.Time      `json:"generated_at"`
	Worst       check.Severity `json:"worst"`
	Total       int            `json:"total"`
	// Failed lists the checks that ended with an error in this source's
	// scan. A source with failed checks and no findings is not clean.
	Failed []string `json:"failed_checks,omitempty"`
}

// Label is "namespace/pod" (with placeholders for unknown parts).
func (s Source) Label() string {
	return orDash(s.Namespace) + "/" + orDash(s.Pod)
}

// SourcedFinding is a finding with the index of its source.
type SourcedFinding struct {
	Source int `json:"source"`
	check.Finding
}

// Edge is one cell of the reachability matrix.
type Edge struct {
	From   string `json:"from_namespace"`
	Target string `json:"target"`
	// How: "reachable" (TCP open, network.unauth_services.reachable) or
	// "expect_deny" (a path policy says must be blocked connected).
	How string `json:"how"`
}

// Merged is the cluster report built from several pod reports.
type Merged struct {
	Tool        string           `json:"tool"`
	Kind        string           `json:"kind"`
	GeneratedAt time.Time        `json:"generated_at"`
	Sources     []Source         `json:"sources"`
	Findings    []SourcedFinding `json:"findings"`
	Matrix      []Edge           `json:"matrix"`
}

// Merge combines reports. Sources are ordered worst first (with findings,
// then with failed checks, then clean), then by label;
// findings by source order, then worst first.
func Merge(reports []*Report, now time.Time) *Merged {
	type item struct {
		src Source
		rep *Report
	}
	items := make([]item, 0, len(reports))
	for _, r := range reports {
		s := Source{Version: r.Version, GeneratedAt: r.GeneratedAt}
		if r.Context != nil {
			s.Namespace, s.Pod = r.Context.Namespace, r.Context.Hostname
		}
		for _, f := range r.Findings() {
			s.Total++
			if f.Severity > s.Worst {
				s.Worst = f.Severity
			}
		}
		for _, res := range r.Results {
			if res.Status == check.StatusError {
				s.Failed = append(s.Failed, res.Check)
			}
		}
		items = append(items, item{s, r})
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i].src, items[j].src
		if (a.Total > 0) != (b.Total > 0) {
			return a.Total > 0
		}
		if a.Worst != b.Worst {
			return a.Worst > b.Worst
		}
		// An incomplete scan is not as good as a clean one.
		if (len(a.Failed) > 0) != (len(b.Failed) > 0) {
			return len(a.Failed) > 0
		}
		return a.Label() < b.Label()
	})

	m := &Merged{Tool: "reachable", Kind: "merge", GeneratedAt: now.UTC(), Sources: []Source{}, Findings: []SourcedFinding{}, Matrix: []Edge{}}
	seen := map[Edge]bool{}
	for i, it := range items {
		m.Sources = append(m.Sources, it.src)
		for _, f := range it.rep.Findings() {
			m.Findings = append(m.Findings, SourcedFinding{Source: i, Finding: f})
			how := ""
			switch f.ID {
			case "network.unauth_services.reachable":
				how = "reachable"
			case "network.expect_deny.connected":
				how = "expect_deny"
			default:
				continue
			}
			for _, t := range findingTargets(f) {
				e := Edge{From: orDash(it.src.Namespace), Target: t, How: how}
				if !seen[e] {
					seen[e] = true
					m.Matrix = append(m.Matrix, e)
				}
			}
		}
	}
	sort.Slice(m.Matrix, func(i, j int) bool {
		a, b := m.Matrix[i], m.Matrix[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.How < b.How
	})
	return m
}

// findingTargets returns the endpoints of a reachability finding: the
// Targets field, or for reports written before it existed, the
// comma-separated host:port list at the start of the evidence.
func findingTargets(f check.Finding) []string {
	if len(f.Targets) > 0 {
		return f.Targets
	}
	if f.Subject != "" {
		return []string{f.Subject}
	}
	ev := f.Evidence
	if i := strings.Index(ev, " ("); i >= 0 {
		ev = ev[:i]
	}
	var out []string
	for _, p := range strings.Split(ev, ", ") {
		p = strings.TrimSpace(strings.TrimSuffix(p, ": TCP connection succeeded"))
		if strings.Contains(p, ":") && !strings.ContainsAny(p, " \t") {
			out = append(out, p)
		}
	}
	return out
}

// WriteJSON writes the merged report as indented JSON.
func (m *Merged) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(m)
}

// maxMatrixColumns is the most targets drawn as a grid; beyond that the
// matrix is a list.
const maxMatrixColumns = 12

// WriteMarkdown writes the merged report for people. All text from the
// input reports is passed through oneLine: they come from many pods.
func (m *Merged) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	cell := func(s string) string { return strings.ReplaceAll(oneLine(s), "|", "\\|") }

	p("# reachable cluster report\n\n")
	p("_Merged %d report(s) on %s_\n\n", len(m.Sources), m.GeneratedAt.Format(time.RFC3339))

	p("## Sources\n\n| Namespace / pod | Findings | Worst | Failed checks | Scanned |\n|---|---|---|---|---|\n")
	incomplete := 0
	for _, s := range m.Sources {
		worst := "—"
		if s.Total > 0 {
			worst = strings.ToUpper(s.Worst.String())
		}
		failed := "—"
		if len(s.Failed) > 0 {
			incomplete++
			failed = cell(strings.Join(s.Failed, ", "))
		}
		p("| %s | %d | %s | %s | %s |\n", cell(s.Label()), s.Total, worst, failed, s.GeneratedAt.UTC().Format(time.RFC3339))
	}
	p("\n")
	if incomplete > 0 {
		p("**%d source(s) did not finish every check**: a source with failed checks may have more findings than shown, and its missing matrix rows do not mean the path is blocked.\n\n", incomplete)
	}

	p("## Findings by source\n\n")
	if len(m.Findings) == 0 {
		p("No findings.\n\n")
	}
	last := -1
	for _, f := range m.Findings {
		if f.Source != last {
			if last >= 0 {
				p("\n")
			}
			p("### %s\n\n", cell(m.Sources[f.Source].Label()))
			last = f.Source
		}
		p("- **[%s]** %s (`%s`)", strings.ToUpper(f.Severity.String()), cell(f.Title), strings.ReplaceAll(oneLine(f.ID), "`", "'"))
		if f.Evidence != "" {
			p(" — `%s`", strings.ReplaceAll(oneLine(f.Evidence), "`", "'"))
		}
		p("\n")
	}
	if last >= 0 {
		p("\n")
	}

	p("## Reachability matrix\n\n")
	if len(m.Matrix) == 0 {
		p("No reachable endpoints reported (needs `network.unauth_services` or `--expect-deny` results).\n")
	} else {
		writeMatrix(p, m.Matrix, cell)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeMatrix(p func(string, ...any), edges []Edge, cell func(string) string) {
	var froms, targets []string
	has := map[[2]string]string{}
	for _, e := range edges {
		if !contains(froms, e.From) {
			froms = append(froms, e.From)
		}
		if !contains(targets, e.Target) {
			targets = append(targets, e.Target)
		}
		k := [2]string{e.From, e.Target}
		// A connected expect-deny target is the stronger statement.
		if has[k] != "expect_deny" {
			has[k] = e.How
		}
	}
	sort.Strings(targets)
	mark := func(how string) string {
		switch how {
		case "expect_deny":
			return "**open (should be denied)**"
		case "reachable":
			return "open"
		}
		return ""
	}
	if len(targets) > maxMatrixColumns {
		p("| From namespace | Target | |\n|---|---|---|\n")
		for _, e := range edges {
			if has[[2]string{e.From, e.Target}] == e.How {
				p("| %s | %s | %s |\n", cell(e.From), cell(e.Target), mark(e.How))
			}
		}
		return
	}
	p("| From namespace |")
	for _, t := range targets {
		p(" %s |", cell(t))
	}
	p("\n|---|%s\n", strings.Repeat("---|", len(targets)))
	for _, f := range froms {
		p("| %s |", cell(f))
		for _, t := range targets {
			p(" %s |", mark(has[[2]string{f, t}]))
		}
		p("\n")
	}
}
