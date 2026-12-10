package checks

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

const hostNetDev = "Inter-|   Receive |  Transmit\n face |bytes    packets|bytes\n" +
	"    lo: 1\n  ens5: 1\n  cni0: 1\n vethabc: 1\n vethdef: 1\n"

func TestDetectContextHostNetwork(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/proc/net/dev", hostNetDev)
	if c := DetectContext(env); !c.HostNetwork {
		t.Fatal("hostNetwork not recorded in context")
	}
	env2 := testEnv(t)
	writeFile(t, env2, "/proc/net/dev", "Inter-|\n face |\n    lo: 1\n  eth0: 1\n")
	if c := DetectContext(env2); c.HostNetwork {
		t.Fatal("pod network namespace recorded as hostNetwork")
	}
}

func TestDiscoverTargetsHostNetwork(t *testing.T) {
	env := testEnv(t)
	if got := DiscoverTargets(env); len(got) != 0 {
		t.Fatalf("no hostNetwork: want no targets, got %v", got)
	}
	env.Context.HostNetwork = true
	got := DiscoverTargets(env)
	if len(got) != len(nodeLocalPorts) {
		t.Fatalf("got %d targets, want %d", len(got), len(nodeLocalPorts))
	}
	for i, tg := range got {
		if !strings.HasPrefix(tg.Addr, "127.0.0.1:") || tg.Source != "node localhost (hostNetwork)" {
			t.Errorf("target %d = %+v", i, tg)
		}
	}
	for _, want := range []string{"127.0.0.1:10248", "127.0.0.1:10250", "127.0.0.1:2379", "127.0.0.1:9100", "127.0.0.1:1338"} {
		found := false
		for _, tg := range got {
			found = found || tg.Addr == want
		}
		if !found {
			t.Errorf("%s not probed", want)
		}
	}
}

func TestNodeLocalPortsHaveProbes(t *testing.T) {
	for _, port := range nodeLocalPorts {
		found := false
		for _, p := range probes {
			found = found || containsInt(p.ports, port)
		}
		if !found {
			t.Errorf("node-local port %d has no probe", port)
		}
	}
	ports := scanPorts(nil)
	if containsInt(ports, 10248) {
		t.Error("loopback-only kubelet healthz port must not be swept by --scan-cidr")
	}
	if !containsInt(ports, 9100) {
		t.Error("node-exporter port should be swept by --scan-cidr")
	}
}

func serve(t *testing.T, path, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("non-GET request %s", r.Method)
		}
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestNodeLocalProbes(t *testing.T) {
	env := testEnv(t)
	ctx := context.Background()
	cases := []struct {
		name string
		run  func(context.Context, *check.Env, string) (*check.Finding, error)
		path string
		body string
		id   string
		bad  string // a 200 body that must not match
		sev  check.Severity
	}{
		{"healthz", probeKubeletHealthz, "/healthz", "ok", "network.unauth_services.kubelet_healthz", "<html>ok</html>", check.Info},
		{"node-exporter", probeNodeExporter, "/metrics", "# HELP node_exporter_build_info\nnode_exporter_build_info{version=\"1.8\"} 1\n",
			"network.unauth_services.node_exporter", "# HELP go_goroutines\ngo_goroutines 7\n", check.Low},
		{"crio", probeRuntimeMetrics, "/metrics", "container_runtime_crio_operations_total 3\n",
			"network.unauth_services.runtime_metrics", "go_goroutines 7\n", check.Low},
	}
	for _, c := range cases {
		addr := serve(t, c.path, c.body)
		f, err := c.run(ctx, env, addr)
		if err != nil || f == nil || f.ID != c.id || f.Severity != c.sev {
			t.Errorf("%s: got %+v, %v", c.name, f, err)
		}
		if f != nil && !strings.Contains(f.Evidence, addr) {
			t.Errorf("%s: evidence %q lacks target", c.name, f.Evidence)
		}
		addr = serve(t, c.path, c.bad)
		if f, _ := c.run(ctx, env, addr); f != nil {
			t.Errorf("%s: unrelated body reported: %+v", c.name, f)
		}
	}
}

// containerd serves metrics under /v1/metrics on 1338; the probe must use
// that path for port 1338 and /metrics elsewhere.
func TestRuntimeMetricsContainerdPath(t *testing.T) {
	upstream := serve(t, "/v1/metrics", "containerd_cri_containers 12\n")
	env := testEnv(t)
	redirect := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "127.0.0.1:1338" {
			addr = upstream
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
	}
	env.InsecureHTTP = &http.Client{Transport: &http.Transport{DialContext: redirect}, Timeout: 2 * time.Second}
	f, err := probeRuntimeMetrics(context.Background(), env, "127.0.0.1:1338")
	if err != nil || f == nil || !strings.Contains(f.Evidence, "/v1/metrics") {
		t.Fatalf("containerd metrics not detected: %+v %v", f, err)
	}
}

// End to end: with hostNetwork, UnauthServices probes 127.0.0.1 and
// reports the node-local services it finds; without it, nothing is probed.
func TestUnauthServicesHostNetwork(t *testing.T) {
	healthz := serve(t, "/healthz", "ok")
	exporter := serve(t, "/metrics", "node_uname_info{release=\"6.1\"} 1\n")
	routes := map[string]string{"127.0.0.1:10248": healthz, "127.0.0.1:9100": exporter}
	var dialed []string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		up, ok := routes[addr]
		if !ok {
			return nil, &net.OpError{Op: "dial", Net: network, Err: errRefused}
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, up)
	}
	env := testEnv(t)
	env.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return dial(ctx, network, addr)
	}
	env.Concurrency = 1 // dialed is appended without a lock
	env.InsecureHTTP = &http.Client{Transport: &http.Transport{DialContext: dial}, Timeout: 2 * time.Second}

	if _, err := (UnauthServices{}).Run(context.Background(), env); err == nil {
		t.Fatal("without hostNetwork or targets the check should skip")
	}
	if len(dialed) != 0 {
		t.Fatalf("dialed %v without hostNetwork", dialed)
	}

	env.Context.HostNetwork = true
	fs, err := (UnauthServices{}).Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]check.Finding{}
	for _, f := range fs {
		ids[f.ID] = f
	}
	for _, want := range []string{"network.unauth_services.kubelet_healthz", "network.unauth_services.node_exporter", "network.unauth_services.reachable"} {
		if _, ok := ids[want]; !ok {
			t.Errorf("missing %s in %v", want, fs)
		}
	}
	if f := ids["network.unauth_services.node_exporter"]; f.Subject != "127.0.0.1:9100" || !strings.Contains(f.Evidence, "hostNetwork") {
		t.Errorf("node_exporter finding = %+v", f)
	}
	if len(dialed) != len(nodeLocalPorts) {
		t.Errorf("dialed %d addresses, want %d: %v", len(dialed), len(nodeLocalPorts), dialed)
	}
}

// On a big node the marker families come after far more than 64 KiB of
// per-CPU / per-disk / per-container series.
func TestMetricsMarkersBeyondFirstChunk(t *testing.T) {
	var b strings.Builder
	b.WriteString("# HELP go_goroutines x\ngo_goroutines 7\n")
	for i := 0; b.Len() < 512<<10; i++ {
		fmt.Fprintf(&b, "go_memstats_series{i=\"%d\",pad=\"%s\"} 1\n", i, strings.Repeat("x", 80))
	}
	big := b.String()
	env := testEnv(t)
	if f, err := probeNodeExporter(context.Background(), env, serve(t, "/metrics", big+"node_uname_info{release=\"6.1\"} 1\n")); err != nil || f == nil {
		t.Errorf("node-exporter marker after 512 KiB missed: %v %v", f, err)
	}
	if f, _ := probeRuntimeMetrics(context.Background(), env, serve(t, "/metrics", big+"engine_daemon_container_states_containers 3\n")); f == nil {
		t.Error("docker engine marker after 512 KiB missed")
	}
	if f, _ := probeNodeExporter(context.Background(), env, serve(t, "/metrics", big)); f != nil {
		t.Errorf("reported without marker: %+v", f)
	}
}

// Standalone cAdvisor answers /api/v1.3/machine without authentication;
// only the core count is kept, and a long machine document (topology on a
// big node) is read only as far as the identifying fields.
func TestProbeCAdvisor(t *testing.T) {
	machine := `{"timestamp":"2026-12-10T04:00:00Z","vendor_id":"GenuineIntel","num_cores":8,"num_physical_cores":4,"num_sockets":1,"cpu_frequency_khz":2400000,"memory_capacity":33554432000,"swap_capacity":0,"machine_id":"secret-machine-id","system_uuid":"secret-uuid","boot_id":"secret-boot","filesystems":[],"topology":[`
	long := machine + strings.Repeat(`{"node_id":0,"memory":1,"cores":[{"core_id":0,"thread_ids":[0,1]}]},`, 2000) // past the read limit, cut
	for _, tc := range []struct{ name, body string }{
		{"whole", machine + `],"cloud_provider":"AWS","instance_type":"m5.large","instance_id":"secret-instance"}`},
		{"cut", long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, auth := httpFixture(t, "/api/v1.3/machine", http.StatusOK, tc.body)
			f, err := probeCAdvisor(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.cadvisor" || f.Severity != check.Low {
				t.Fatalf("got %+v %v", f, err)
			}
			if !strings.Contains(f.Evidence, "(8 cores; machine and instance IDs not recorded") || strings.Contains(f.Evidence, "secret-") {
				t.Errorf("evidence = %q", f.Evidence)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
		})
	}
	for _, other := range []string{
		`{"num_cores":8,"memory_capacity":1}`,                    // no machine_id
		`{"num_cores":8,"machine_id":"a"}`,                       // no memory_capacity
		`{"num_cores":"8","memory_capacity":1,"machine_id":"a"}`, // not a number
		`{"num_cores":0,"memory_capacity":1,"machine_id":"a"}`,   // no cores
		`{"num_cores":8,"memory_capacity":1,"machine_id":null}`,  // null id
		`[{"num_cores":8}]`,
		`<html>other app</html>`,
	} {
		addr, _ := httpFixture(t, "/api/v1.3/machine", http.StatusOK, other)
		if f, _ := probeCAdvisor(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %s reported: %+v", other, f)
		}
	}
}
