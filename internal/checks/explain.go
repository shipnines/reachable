package checks

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// ExplainError is returned by Explain when the query does not name exactly
// one check or finding. Candidates lists the IDs that contain the query
// when there are several.
type ExplainError struct {
	Query      string
	Candidates []string
}

func (e *ExplainError) Error() string {
	if len(e.Candidates) > 0 {
		return fmt.Sprintf("%q matches %d IDs, pick one:\n  %s", e.Query, len(e.Candidates), strings.Join(e.Candidates, "\n  "))
	}
	return fmt.Sprintf("unknown check or finding ID %q (see \"reachable list\")", e.Query)
}

// explained is what a query resolved to.
type explained struct {
	check   check.Check
	finding string // the finding ID asked about, "" for a check
	family  string // catalog entry it matched, such as "host.runtime_socket.<socket path>"
}

// resolveExplain maps a query to a check and, optionally, one of its
// findings. It accepts a check ID, a finding ID (including members of a
// "<…>" family), a report key "<finding ID>@<subject>", or a substring
// that matches exactly one ID.
func resolveExplain(all []check.Check, query string) (explained, error) {
	q := strings.Trim(strings.TrimSpace(query), "`")
	if i := strings.Index(q, "@"); i >= 0 {
		q = q[:i] // report key: drop the subject
	}
	if q == "" {
		return explained{}, &ExplainError{Query: query}
	}
	var owner check.Check
	for _, c := range all {
		if c.ID() == q {
			return explained{check: c}, nil
		}
		if strings.HasPrefix(q, c.ID()+".") && (owner == nil || len(c.ID()) > len(owner.ID())) {
			owner = c
		}
	}
	if owner != nil {
		d, _ := DocFor(owner.ID())
		for _, f := range d.Findings {
			if f == q {
				return explained{check: owner, finding: q, family: f}, nil
			}
		}
		for _, f := range d.Findings {
			if i := strings.Index(f, "<"); i >= 0 && strings.HasPrefix(q, f[:i]) && len(q) > i {
				return explained{check: owner, finding: q, family: f}, nil
			}
		}
		return explained{}, &ExplainError{Query: query}
	}

	// Free text: a unique substring of a check or finding ID.
	needle := strings.ToLower(q)
	var hits []explained
	var names []string
	for _, c := range all {
		if strings.Contains(strings.ToLower(c.ID()), needle) {
			hits = append(hits, explained{check: c})
			names = append(names, c.ID())
		}
		d, _ := DocFor(c.ID())
		for _, f := range d.Findings {
			if strings.Contains(strings.ToLower(f), needle) {
				hits = append(hits, explained{check: c, finding: f, family: f})
				names = append(names, f)
			}
		}
	}
	switch len(hits) {
	case 0:
		return explained{}, &ExplainError{Query: query}
	case 1:
		return hits[0], nil
	}
	// A service or finding name typed whole ("kubelet", "vault") also
	// appears inside longer IDs (kubelet_readonly, vault_reachable); prefer
	// the one finding whose last segment is exactly the query.
	var whole []explained
	for _, h := range hits {
		if h.finding != "" && strings.ToLower(h.finding[strings.LastIndex(h.finding, ".")+1:]) == needle {
			whole = append(whole, h)
		}
	}
	if len(whole) == 1 {
		return whole[0], nil
	}
	sort.Strings(names)
	return explained{}, &ExplainError{Query: query, Candidates: names}
}

// Explain writes the catalog details for a check or finding ID: what the
// check does, why it matters, how attackers use it, how to fix it, and
// references. It works offline.
func Explain(w io.Writer, all []check.Check, query string) error {
	e, err := resolveExplain(all, query)
	if err != nil {
		return err
	}
	d, ok := DocFor(e.check.ID())
	if !ok {
		return fmt.Errorf("check %s has no catalog entry", e.check.ID())
	}
	var b strings.Builder
	if e.finding != "" {
		b.WriteString(e.finding + "\n")
		if e.family != e.finding {
			fmt.Fprintf(&b, "  one of %s\n", e.family)
		}
		fmt.Fprintf(&b, "  reported by %s — %s\n", e.check.ID(), e.check.Title())
	} else {
		fmt.Fprintf(&b, "%s — %s\n", e.check.ID(), e.check.Title())
	}
	fmt.Fprintf(&b, "  category %s · severity %s\n", e.check.Category(), d.SeverityRange())

	section := func(title, text string) {
		if text == "" {
			return
		}
		fmt.Fprintf(&b, "\n%s\n%s", title, wrap(plain(text), 2, 78))
	}
	section("What the check does", d.Does)
	section("Why it matters", d.Why)
	section("How attackers use it", d.Attack)
	section("How to fix", d.Fix)
	if e.finding == "" {
		b.WriteString("\nFindings\n")
		for _, f := range d.Findings {
			b.WriteString("  " + f + "\n")
		}
	}
	if len(d.References) > 0 {
		b.WriteString("\nReferences\n")
		for _, r := range d.References {
			b.WriteString("  " + r + "\n")
		}
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// plain drops Markdown code marks for terminal output.
func plain(s string) string { return strings.ReplaceAll(s, "`", "") }

// wrap breaks text into lines of at most width columns (longer words stay
// whole), each indented by indent spaces.
func wrap(text string, indent, width int) string {
	pad := strings.Repeat(" ", indent)
	var b strings.Builder
	line := 0
	for _, word := range strings.Fields(text) {
		n := len([]rune(word))
		switch {
		case line == 0:
			b.WriteString(pad + word)
			line = indent + n
		case line+1+n > width:
			b.WriteString("\n" + pad + word)
			line = indent + n
		default:
			b.WriteString(" " + word)
			line += 1 + n
		}
	}
	if line > 0 {
		b.WriteString("\n")
	}
	return b.String()
}
