package checks

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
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
	var out []Target
	for _, c := range env.ScanCIDRs {
		p, err := ParseScanCIDR(c)
		if err != nil {
			return nil, err
		}
		src := "scan-cidr " + p.String()
		for _, h := range scanHosts(p) {
			for _, port := range ports {
				out = append(out, Target{Addr: net.JoinHostPort(h.String(), strconv.Itoa(port)), Source: src})
			}
		}
	}
	return out, nil
}

// Budget extends the per-check budget of network.unauth_services when an
// opt-in scan is requested: every dial may take a full timeout and each
// open port gets a protocol probe.
func (UnauthServices) Budget(env *check.Env) time.Duration {
	ts, err := ScanTargets(env)
	if err != nil || len(ts) == 0 {
		return 0
	}
	conc := env.Concurrency
	if conc <= 0 {
		conc = check.DefaultConcurrency
	}
	rounds := (len(ts) + conc - 1) / conc
	d := time.Duration(rounds)*2*env.Timeout + 4*env.Timeout
	if d > maxScanBudget {
		d = maxScanBudget
	}
	return d
}
