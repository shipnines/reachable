package checks

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseScanCIDR(t *testing.T) {
	for _, ok := range []string{"10.0.0.0/22", "10.0.1.7/24", "192.168.1.1/32", "fd00::/118", " 10.0.0.0/30 "} {
		if _, err := ParseScanCIDR(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"10.0.0.0/21", "10.0.0.0/8", "0.0.0.0/0", "fd00::/117", "10.0.0.1", "nonsense"} {
		if _, err := ParseScanCIDR(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseScanCIDR("10.0.0.0/16"); err == nil || !strings.Contains(err.Error(), "/22") {
		t.Errorf("error should name the limit: %v", err)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("8081, 9000,,")
	if err != nil || len(got) != 2 || got[0] != 8081 || got[1] != 9000 {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"0", "65536", "http", "-1"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestScanTargets(t *testing.T) {
	env := testEnv(t)
	env.ScanCIDRs = []string{"10.1.2.0/30"}
	env.ScanPorts = []int{6379, 31337}
	ts, err := ScanTargets(env)
	if err != nil {
		t.Fatal(err)
	}
	ports := scanPorts(env.ScanPorts)
	if len(ts) != 2*len(ports) {
		t.Fatalf("got %d targets, want %d (2 hosts × %d ports)", len(ts), 2*len(ports), len(ports))
	}
	if ts[0].Addr != "10.1.2.1:"+strconv.Itoa(ports[0]) || ts[len(ts)-1].Addr != "10.1.2.2:"+strconv.Itoa(ports[len(ports)-1]) {
		t.Errorf("order/edges wrong: first %s last %s", ts[0].Addr, ts[len(ts)-1].Addr)
	}
	for _, tg := range ts {
		if strings.HasPrefix(tg.Addr, "10.1.2.0:") || strings.HasPrefix(tg.Addr, "10.1.2.3:") {
			t.Errorf("network/broadcast address scanned: %s", tg.Addr)
		}
		if tg.Source != "scan-cidr 10.1.2.0/30" {
			t.Errorf("source = %q", tg.Source)
		}
	}
	seen := map[int]bool{}
	for _, p := range ports {
		seen[p] = true
	}
	for _, want := range []int{6379, 5432, 2375, 8200, 31337} {
		if !seen[want] {
			t.Errorf("port %d not scanned", want)
		}
	}

	// The limit covers the whole scan, not each range on its own.
	env.ScanCIDRs = []string{"10.0.0.0/22", "10.0.8.0/24"}
	if _, err := ScanTargets(env); err == nil {
		t.Fatal("ranges adding up to more than MaxScanAddresses accepted")
	}
	env.ScanCIDRs = []string{"10.0.0.0/23", "10.0.8.0/23", "10.0.8.0/23"}
	if _, err := ScanTargets(env); err != nil {
		t.Fatalf("two /23 (one repeated) rejected: %v", err)
	}

	env.ScanCIDRs = []string{"10.0.0.0/20"}
	if _, err := ScanTargets(env); err == nil {
		t.Fatal("oversized range accepted by ScanTargets")
	}
	if _, err := (UnauthServices{}).Run(context.Background(), env); err == nil {
		t.Fatal("oversized range accepted by Run")
	}
}

func TestScanHostsSmallPrefixes(t *testing.T) {
	for cidr, want := range map[string]int{"10.0.0.5/32": 1, "10.0.0.4/31": 2, "10.0.0.0/22": 1022, "fd00::/126": 4} {
		p, _ := ParseScanCIDR(cidr)
		if got := len(scanHosts(p)); got != want {
			t.Errorf("%s: %d hosts, want %d", cidr, got, want)
		}
	}
}

func TestUnauthServicesBudget(t *testing.T) {
	env := testEnv(t)
	env.Timeout = time.Second
	if b := (UnauthServices{}).Budget(env); b != 0 {
		t.Fatalf("budget without scan = %v", b)
	}
	env.ScanCIDRs = []string{"10.0.0.0/22"}
	env.Concurrency = 16
	b := (UnauthServices{}).Budget(env)
	if b <= 4*env.Timeout || b > maxScanBudget {
		t.Fatalf("scan budget = %v", b)
	}
}

func TestUnauthServicesScanEndToEnd(t *testing.T) {
	redis := fakeLineServer(t, "+PONG\r\n")
	host, port, _ := net.SplitHostPort(redis)
	env := testEnv(t)
	env.Timeout = 200 * time.Millisecond
	env.ScanCIDRs = []string{"10.9.9.8/30"}
	dial := env.Dial
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		if a == "10.9.9.9:6379" {
			return dial(ctx, network, net.JoinHostPort(host, port))
		}
		return nil, &net.OpError{Op: "dial", Err: errRefused}
	}
	fs, err := UnauthServices{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "network.unauth_services.redis") {
		t.Fatalf("got %v", findingIDs(fs))
	}
	for _, f := range fs {
		if f.ID == "network.unauth_services.redis" && !strings.Contains(f.Evidence, "scan-cidr 10.9.9.8/30") {
			t.Errorf("evidence = %q", f.Evidence)
		}
		if f.ID == "network.unauth_services.reachable" && f.Evidence != "10.9.9.9:6379" {
			t.Errorf("reachable = %q", f.Evidence)
		}
	}
}

func TestJoinCapped(t *testing.T) {
	if got := joinCapped([]string{"a", "b", "c"}, 2); got != "a, b (+1 more)" {
		t.Fatalf("got %q", got)
	}
}

type refusedErr struct{}

func (refusedErr) Error() string { return "connection refused" }

var errRefused = refusedErr{}

// Known and API-discovered targets also extend the budget, so a pod with
// hostNetwork or a ServiceAccount that may list services is not cut short
// after 4 × Timeout.
func TestUnauthServicesBudgetForKnownTargets(t *testing.T) {
	env := testEnv(t)
	env.Timeout = time.Second
	env.Concurrency = 1
	env.Context.HostNetwork = true
	if b, want := (UnauthServices{}).Budget(env), time.Duration(len(nodeLocalPorts))*3*time.Second; b < want {
		t.Fatalf("hostNetwork budget = %v, want >= %v", b, want)
	}
	env.Context.HostNetwork = false
	env.Concurrency = 16
	env.Context.ServiceAccountPath = ServiceAccountDir
	env.Context.APIServer = "10.96.0.1:443"
	if b, want := (UnauthServices{}).Budget(env), time.Duration(maxAPITargets/16)*3*time.Second; b < want {
		t.Fatalf("API discovery budget = %v, want >= %v", b, want)
	}
}

// The /22 limit counts distinct addresses: duplicates and ranges inside
// another range add nothing; disjoint ranges add up.
func TestParseScanCIDRs(t *testing.T) {
	cases := []struct {
		in      []string
		want    []string
		wantErr bool
	}{
		{in: []string{"10.0.0.0/24", "10.0.0.0/24"}, want: []string{"10.0.0.0/24"}},
		{in: []string{"10.0.0.0/22", "10.0.1.0/24"}, want: []string{"10.0.0.0/22"}},
		{in: []string{"10.0.1.0/24", "10.0.0.0/22"}, want: []string{"10.0.0.0/22"}},
		{in: []string{"10.0.0.7/24", "10.0.0.0/24"}, want: []string{"10.0.0.0/24"}},
		{in: []string{"10.0.0.0/23", "10.0.2.0/23"}, want: []string{"10.0.0.0/23", "10.0.2.0/23"}},
		{in: []string{"10.0.0.0/23", "10.0.2.0/23", "10.0.4.0/30"}, wantErr: true},
		{in: []string{"10.0.0.0/22", "fd00::/118"}, wantErr: true},
		// IPv4-mapped IPv6 is the same IPv4 range.
		{in: []string{"::ffff:10.0.0.0/120", "10.0.0.0/24"}, want: []string{"10.0.0.0/24"}},
		{in: []string{"10.0.0.0/22", "::ffff:10.0.8.0/118"}, wantErr: true},
		{in: []string{"10.0.0.0/21"}, wantErr: true},
	}
	for _, c := range cases {
		got, err := ParseScanCIDRs(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("%v: expected error, got %v", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%v: %v", c.in, err)
			continue
		}
		var s []string
		for _, p := range got {
			s = append(s, p.String())
		}
		if strings.Join(s, " ") != strings.Join(c.want, " ") {
			t.Errorf("%v: got %v, want %v", c.in, s, c.want)
		}
	}
}

// The canary step dials two unrouted addresses per distinct open port,
// each usually waiting a full Timeout; the budget must cover that after
// slow probing, not a fixed 4 × Timeout.
func TestUnauthServicesBudgetCoversCanaries(t *testing.T) {
	env := testEnv(t)
	env.Timeout = time.Second
	env.Concurrency = 16
	var ts []string
	for p := 20000; p < 20040; p++ {
		ts = append(ts, fmt.Sprintf("10.1.2.3:%d", p))
	}
	env.Targets = ts
	probing := time.Duration((40+15)/16) * 3 * time.Second
	canaries := time.Duration((2*40+15)/16) * time.Second
	if b := (UnauthServices{}).Budget(env); b < probing+canaries {
		t.Fatalf("budget %v, want >= %v", b, probing+canaries)
	}
}
