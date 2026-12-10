package checks

import (
	"fmt"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// All returns every built-in check in run order: local checks first, then
// network probes.
func All() []check.Check {
	return []check.Check{
		Privileges{},
		RuntimeSocket{},
		HostMounts{},
		Sandbox{},
		CgroupEscape{},
		Kernel{},
		ServiceAccountToken{},
		EnvSecrets{},
		FileSecrets{},
		RBAC{},
		APIAnonymous{},
		CloudMetadata{},
		WorkloadIdentity{},
		Egress{},
		UnauthServices{},
		ExpectDeny{},
	}
}

// Select filters checks by ID or ID prefix ("network" matches
// "network.egress"). Empty include means all; exclude wins over include.
func Select(all []check.Check, include, exclude []string) ([]check.Check, error) {
	known := map[string]bool{}
	for _, c := range all {
		known[c.ID()] = true
	}
	for _, p := range append(append([]string{}, include...), exclude...) {
		if !matchesAny(p, known) {
			return nil, fmt.Errorf("unknown check %q", p)
		}
	}
	var out []check.Check
	for _, c := range all {
		if len(include) > 0 && !hasPrefixMatch(c.ID(), include) {
			continue
		}
		if hasPrefixMatch(c.ID(), exclude) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func hasPrefixMatch(id string, patterns []string) bool {
	for _, p := range patterns {
		if id == p || strings.HasPrefix(id, p+".") {
			return true
		}
	}
	return false
}

func matchesAny(p string, known map[string]bool) bool {
	for id := range known {
		if hasPrefixMatch(id, []string{p}) {
			return true
		}
	}
	return false
}

// Checks that send packets wait for Env.NetworkReadyAt (see check.Networked).
func (RBAC) Networked()             {}
func (APIAnonymous) Networked()     {}
func (CloudMetadata) Networked()    {}
func (WorkloadIdentity) Networked() {}
func (Egress) Networked()           {}
func (UnauthServices) Networked()   {}
func (ExpectDeny) Networked()       {}
