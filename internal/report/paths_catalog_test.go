package report

import (
	"strings"
	"testing"

	"github.com/rsk0-app/reachable/internal/checks"
)

// TestAttackPathPatternsExist ties attack-path rules to the check catalog:
// a pattern naming a finding ID no check emits would silently never match
// (for example after a typo or a rename).
func TestAttackPathPatternsExist(t *testing.T) {
	matches := catalogMatcher(t)
	for _, rule := range pathRules {
		for _, st := range rule.steps {
			for _, p := range st.patterns {
				p, _, _ = strings.Cut(p, ">=") // severity qualifier
				if !matches(p) {
					t.Errorf("attack path %s: pattern %q matches no finding in the check catalog", rule.id, p)
				}
			}
		}
	}
}

// TestFixTriggersExist does the same for --fix: a trigger that matches no
// finding would silently never emit its snippet.
func TestFixTriggersExist(t *testing.T) {
	matches := catalogMatcher(t)
	for _, rule := range fixRules {
		if len(rule.triggers) == 0 {
			t.Errorf("fix %s has no triggers", rule.id)
		}
		for _, p := range rule.triggers {
			if !matches(p) {
				t.Errorf("fix %s: trigger %q matches no finding in the check catalog", rule.id, p)
			}
		}
	}
}

// catalogMatcher reports whether a finding pattern (exact ID, or a prefix
// ending in ".") matches a finding ID documented in the check catalog.
func catalogMatcher(t *testing.T) func(string) bool {
	t.Helper()
	var documented []string
	for _, c := range checks.All() {
		d, ok := checks.DocFor(c.ID())
		if !ok {
			t.Fatalf("check %s has no catalog entry", c.ID())
		}
		documented = append(documented, d.Findings...)
	}
	matches := func(pattern string) bool {
		for _, id := range documented {
			family, isFamily := "", false
			if i := strings.Index(id, "<"); i >= 0 {
				family, isFamily = id[:i], true
			}
			switch {
			case strings.HasSuffix(pattern, "."): // prefix pattern
				if strings.HasPrefix(id, pattern) {
					return true
				}
			case isFamily:
				if strings.HasPrefix(pattern, family) {
					return true
				}
			case id == pattern:
				return true
			}
		}
		return false
	}
	return matches
}
