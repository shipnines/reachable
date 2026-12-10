package checks

import "testing"

// The probe table is keyed by name in the fuzz list, the request-safety
// tests and --scan-cidr port selection: names must be unique and
// well-formed, and every probe needs at least one valid port. Many probes
// are added in parallel; a copy-pasted entry would otherwise slip through.
func TestProbeTableIntegrity(t *testing.T) {
	seen := map[string]bool{}
	for i, p := range probes {
		if p.name == "" || p.run == nil {
			t.Errorf("probe %d: empty name or nil run", i)
			continue
		}
		for _, r := range p.name {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				t.Errorf("probe %q: name must be lower-case letters, digits and '-'", p.name)
				break
			}
		}
		if seen[p.name] {
			t.Errorf("probe %q registered twice", p.name)
		}
		seen[p.name] = true
		if len(p.ports) == 0 {
			t.Errorf("probe %q has no port", p.name)
		}
		ports := map[int]bool{}
		for _, port := range p.ports {
			if port < 1 || port > 65535 {
				t.Errorf("probe %q: port %d out of range", p.name, port)
			}
			if ports[port] {
				t.Errorf("probe %q lists port %d twice", p.name, port)
			}
			ports[port] = true
		}
	}
}
