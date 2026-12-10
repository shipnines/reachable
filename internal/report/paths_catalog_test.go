package report

import (
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/checks"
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

// TestRBACFindingsInAttackPaths: every k8s.rbac finding the catalog
// documents takes part in an attack path, except the ones listed here with
// the reason they stand alone. A new escalation permission added to
// k8s.rbac without a path was missed before (serviceaccount_token).
func TestRBACFindingsInAttackPaths(t *testing.T) {
	standalone := map[string]string{
		"k8s.rbac.configmaps_list":                "low: configuration, not a credential or a foothold",
		"k8s.rbac.wildcard":                       "rated by the specific permissions it covers, which are reported and chained on their own",
		"k8s.rbac.pods_portforward":               "high: network reach past NetworkPolicy, not code execution or a credential by itself",
		"k8s.rbac.namespaces_modify":              "high: lifts Pod Security admission and NetworkPolicy isolation; turning that into a node takeover needs pod create, which pod_create_node_takeover chains",
		"k8s.rbac.networkpolicies_modify":         "medium: removes segmentation; what then becomes reachable is reported by the network checks",
		"k8s.rbac.cluster_networkpolicies_modify": "high: removes segmentation cluster-wide; what then becomes reachable is reported by the network checks",
		"k8s.rbac.pods_proxy":                     "high: network reach past NetworkPolicy, like pods_portforward",
		"k8s.rbac.persistentvolumes_create":       "high: bypasses Pod Security for hostPath, but a pod still has to claim the volume (pods_create chains that)",
		"k8s.rbac.secrets_write":                  "medium: tampers with credentials others consume; what that yields depends on the consumer",
		"k8s.rbac.endpoints_hijack":               "high: intercepts part of a Service's traffic; whether it carries credentials depends on the clients",
	}
	inPath := func(id string) bool {
		for _, rule := range pathRules {
			for _, st := range rule.steps {
				for _, p := range st.patterns {
					p, _, _ = strings.Cut(p, ">=")
					if matchPattern(id, p) {
						return true
					}
				}
			}
		}
		return false
	}
	d, ok := checks.DocFor("k8s.rbac")
	if !ok {
		t.Fatal("k8s.rbac has no catalog entry")
	}
	for _, id := range d.Findings {
		if _, ok := standalone[id]; !ok && !inPath(id) {
			t.Errorf("%s is in no attack path; add it to one or to the standalone list with a reason", id)
		}
	}
}
