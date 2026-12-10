package checks

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// MaxScanAddresses is the largest range --scan-cidr accepts: a /22 for
// IPv4, /118 for IPv6.
const MaxScanAddresses = 1024

// maxScanBudget caps how long an opt-in scan may run.
const maxScanBudget = 15 * time.Minute

// ParseScanCIDR parses one --scan-cidr value and refuses ranges larger
// than MaxScanAddresses.
func ParseScanCIDR(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("--scan-cidr %q: %v", s, err)
	}
	// An IPv4-mapped IPv6 range (::ffff:10.0.0.0/120) is the IPv4 range
	// 10.0.0.0/24: scan it as such, so that it de-duplicates against the
	// IPv4 form, counts once towards the limit and skips the network and
	// broadcast addresses.
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits > 10 { // 2^10 = MaxScanAddresses
		min := "/22"
		if p.Addr().Is6() {
			min = "/118"
		}
		return netip.Prefix{}, fmt.Errorf("--scan-cidr %s is too large: at most %d addresses (%s) per range", p, MaxScanAddresses, min)
	}
	return p, nil
}

// ParseScanCIDRs validates every --scan-cidr range and the total: the
// /22 limit applies to the whole scan, so several ranges together may not
// exceed MaxScanAddresses either. Duplicate ranges and ranges inside
// another given range are dropped, so the total counts distinct addresses.
func ParseScanCIDRs(list []string) ([]netip.Prefix, error) {
	var all []netip.Prefix
	for _, s := range list {
		p, err := ParseScanCIDR(s)
		if err != nil {
			return nil, err
		}
		all = append(all, p)
	}
	var out []netip.Prefix
	total := 0
	for i, p := range all {
		covered := false
		for j, q := range all {
			// Two CIDRs overlap only when one contains the other. Keep
			// the larger one; of equal ones, the first.
			if i != j && q.Overlaps(p) && (q.Bits() < p.Bits() || (q.Bits() == p.Bits() && j < i)) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		total += 1 << (p.Addr().BitLen() - p.Bits())
		if total > MaxScanAddresses {
			return nil, fmt.Errorf("--scan-cidr: ranges add up to more than %d addresses; scan them in separate runs", MaxScanAddresses)
		}
		out = append(out, p)
	}
	return out, nil
}

// ParsePorts parses a comma-separated --ports value.
func ParsePorts(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("--ports: invalid port %q", f)
		}
		out = append(out, n)
	}
	return out, nil
}

// scanHosts lists the addresses of p, skipping the IPv4 network and
// broadcast addresses when the prefix has more than two addresses.
func scanHosts(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	hostBits := p.Addr().BitLen() - p.Bits()
	skipEdges := p.Addr().Is4() && hostBits >= 2
	n := 1 << hostBits
	a := p.Addr()
	for i := 0; i < n; i++ {
		if !(skipEdges && (i == 0 || i == n-1)) {
			out = append(out, a)
		}
		a = a.Next()
	}
	return out
}

// scanPorts returns every port a known probe understands (except
// loopback-only ones) plus extra, sorted and de-duplicated.
func scanPorts(extra []int) []int {
	set := map[int]bool{}
	for _, p := range probes {
		for _, port := range p.ports {
			if localhostOnlyPorts[port] {
				continue
			}
			set[port] = true
		}
	}
	for _, port := range extra {
		set[port] = true
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// ScanTargets expands env.ScanCIDRs into host:port targets. Invalid or
// oversized ranges are returned as an error and nothing is scanned.
func ScanTargets(env *check.Env) ([]Target, error) {
	if len(env.ScanCIDRs) == 0 {
		return nil, nil
	}
	ports := scanPorts(env.ScanPorts)
	prefixes, err := ParseScanCIDRs(env.ScanCIDRs)
	if err != nil {
		return nil, err
	}
	var out []Target
	for _, p := range prefixes {
		src := "scan-cidr " + p.String()
		for _, h := range scanHosts(p) {
			for _, port := range ports {
				out = append(out, Target{Addr: net.JoinHostPort(h.String(), strconv.Itoa(port)), Source: src})
			}
		}
	}
	return out, nil
}

// Budget sizes the per-check budget of network.unauth_services from the
// work it may do, instead of the default 4 × Timeout that a handful of
// targets can already exhaust:
//   - known targets (flags, service env, gateway, node-local): each round of
//     Concurrency targets is a dial plus its probes, 3 × Timeout (the
//     probes of one target are capped by targetProbeBudget);
//   - with a ServiceAccount, API discovery (a few requests) and up to
//     maxAPITargets more targets;
//   - an opt-in scan: mostly closed ports, about 2 × Timeout per round;
//   - interception canaries: a Timeout per round of canary dials, two per
//     distinct port (any port for API targets).
//
// It is an upper bound: the check returns as soon as probing is done, and
// --max-duration still caps the whole run.
func (UnauthServices) Budget(env *check.Env) time.Duration {
	conc := env.Concurrency
	if conc <= 0 {
		conc = check.DefaultConcurrency
	}
	rounds := func(n int) time.Duration { return time.Duration((n + conc - 1) / conc) }
	var d time.Duration
	canaryAddrs := map[string]bool{}
	known := DiscoverTargets(env)
	if n := len(known); n > 0 {
		d += rounds(n) * 3 * env.Timeout
	}
	canaries := 0
	if env.Context != nil && env.Context.ServiceAccountPath != "" && env.Context.APIServer != "" {
		d += 6*env.Timeout + rounds(maxAPITargets)*3*env.Timeout
		canaries += len(interceptCanariesV4) * maxAPITargets // any port each
	}
	ts, err := ScanTargets(env)
	if err == nil && len(ts) > 0 {
		d += rounds(len(ts))*2*env.Timeout + 4*env.Timeout
	}
	// One canary job per canary address and port, as interceptedTargets
	// de-duplicates them (two IPv4 canaries, one IPv6).
	for _, t := range append(known, ts...) {
		for _, c := range canariesFor(t.Addr) {
			canaryAddrs[c] = true
		}
	}
	canaries += len(canaryAddrs)
	if d > 0 {
		// Interception canaries: one unrouted dial (usually a full
		// Timeout) per canary address and distinct open port.
		d += max(rounds(canaries)*env.Timeout, 4*env.Timeout)
	}
	if d > maxScanBudget {
		d = maxScanBudget
	}
	return d
}

// ProbePorts returns every TCP port a built-in probe understands, sorted.
// The demo lab's catch-all controls listen on all of them.
func ProbePorts() []int { return scanPorts(nil) }
