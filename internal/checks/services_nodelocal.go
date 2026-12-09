package checks

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
)

// Node-local services. With hostNetwork the pod shares the node's network
// namespace, so services the node binds to 127.0.0.1 (kubelet healthz,
// container runtime metrics, often etcd on control-plane nodes) become
// reachable from the pod. Each probe is a single GET or the existing
// kubelet / etcd probe.

// nodeLocalPorts are probed on 127.0.0.1 when hostNetwork is detected.
var nodeLocalPorts = []int{
	10248, // kubelet healthz
	10250, // kubelet API
	10255, // kubelet read-only
	2379,  // etcd client (control-plane nodes)
	9100,  // node-exporter
	1338,  // containerd metrics (/v1/metrics)
	9537,  // CRI-O metrics
	9323,  // Docker engine metrics
}

// localhostOnlyPorts are only ever bound to loopback by default, so a
// --scan-cidr sweep would never find them; they are not swept.
var localhostOnlyPorts = map[int]bool{10248: true}

// nodeLocalTargets returns the 127.0.0.1 targets to probe when the pod
// shares the node's network namespace.
func nodeLocalTargets(env *check.Env) []Target {
	if env.Context == nil || !env.Context.HostNetwork {
		return nil
	}
	out := make([]Target, 0, len(nodeLocalPorts))
	for _, p := range nodeLocalPorts {
		out = append(out, Target{Addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), Source: "node localhost (hostNetwork)"})
	}
	return out
}

func probeKubeletHealthz(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	code, body, err := httpProbe(ctx, env, "http://"+addr+"/healthz")
	if err != nil || code != http.StatusOK || strings.TrimSpace(body) != "ok" {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.kubelet_healthz",
		Severity: check.Info,
		Title:    "Kubelet health endpoint reachable",
		Impact: "The kubelet binds this port to the node's loopback interface; reaching it means this workload shares " +
			"the node's network namespace and can talk to every node-local service.",
		Evidence:    "http://" + addr + "/healthz -> 200 ok",
		Remediation: "Remove hostNetwork: true unless the workload is a node agent that needs it.",
	}, nil
}

func probeNodeExporter(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	code, found, err := metricsContain(ctx, env, "http://"+addr+"/metrics", nodeExporterMarkers)
	if err != nil || code != http.StatusOK || !found {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.node_exporter",
		Severity: check.Low,
		Title:    "node-exporter metrics readable without authentication",
		Impact: "Node kernel version, filesystems, mounts and network interfaces help an attacker pick a kernel exploit " +
			"and map the node's networks.",
		Evidence:    "http://" + addr + "/metrics -> 200 (node_exporter metrics)",
		Remediation: "Serve node-exporter behind kube-rbac-proxy or TLS client auth, or bind it to 127.0.0.1 and restrict who can reach it with NetworkPolicies.",
	}, nil
}

// runtimeMetricMarkers identify container runtime metrics.
// nodeExporterMarkers are node-exporter metric families; node_boot_time
// and node_cpu sort near the top, the build info further down.
var nodeExporterMarkers = []string{"node_exporter_build_info", "node_uname_info", "node_boot_time_seconds", "node_cpu_seconds_total"}

// Metrics pages on a busy node run to megabytes (per-CPU, per-disk and
// per-container series), so markers are searched while streaming instead
// of in the first 64 KiB that httpProbe keeps.
const metricsScanLimit = 8 << 20

// metricsContain GETs a Prometheus text page and reports whether a line
// starts with (or is the HELP/TYPE line of) one of the marker prefixes. It
// reads at most metricsScanLimit bytes and keeps one line in memory.
func metricsContain(ctx context.Context, env *check.Env, url string, markers []string) (int, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, false, err
	}
	resp, err := env.InsecureHTTP.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, false, nil
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, metricsScanLimit))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		line = strings.TrimPrefix(strings.TrimPrefix(line, "# HELP "), "# TYPE ")
		for _, m := range markers {
			if strings.HasPrefix(line, m) {
				return resp.StatusCode, true, nil
			}
		}
	}
	return resp.StatusCode, false, nil
}

var runtimeMetricMarkers = []string{"containerd_", "container_runtime_crio", "crio_", "engine_daemon_"}

func probeRuntimeMetrics(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	path := "/metrics"
	if _, port, _ := net.SplitHostPort(addr); port == "1338" {
		path = "/v1/metrics" // containerd
	}
	code, found, err := metricsContain(ctx, env, "http://"+addr+path, runtimeMetricMarkers)
	if err != nil || code != http.StatusOK || !found {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.runtime_metrics",
		Severity: check.Low,
		Title:    "Container runtime metrics readable without authentication",
		Impact: "Runtime metrics list containers, images and namespaces on the node, revealing what else runs next to " +
			"this workload.",
		Evidence:    "http://" + addr + path + " -> 200 (container runtime metrics)",
		Remediation: "Keep runtime metrics on loopback and do not run workloads with hostNetwork: true unless they are node agents.",
	}, nil
}
