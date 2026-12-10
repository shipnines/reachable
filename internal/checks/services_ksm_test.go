package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func metricsServer(t *testing.T, page string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

const ksmPage = `# HELP kube_namespace_created [STABLE] Unix creation timestamp
# TYPE kube_namespace_created gauge
kube_namespace_created{namespace="default"} 1.7e+09
kube_namespace_created{namespace="secret-team"} 1.7e+09
# HELP kube_pod_info [STABLE] Information about pod.
kube_pod_info{namespace="secret-team",pod="api-0",uid="u",host_ip="10.0.0.1",pod_ip="10.1.0.5",node="n1",created_by_kind="StatefulSet",created_by_name="api",priority_class="",host_network="false"} 1
# HELP kube_secret_info [STABLE] Information about secret.
kube_secret_info{namespace="secret-team",secret="secret-db-password"} 1
kube_secret_info{namespace="default",secret="secret-tls"} 1
# HELP kube_secret_annotations Kubernetes annotations converted to Prometheus labels.
kube_secret_annotations{namespace="secret-team",secret="secret-db-password"} 1
kube_secret_labels{namespace="secret-team",secret="secret-db-password"} 1
`

func TestProbeKubeStateMetrics(t *testing.T) {
	f, err := probeKubeStateMetrics(context.Background(), testEnv(t), metricsServer(t, ksmPage))
	if err != nil || f == nil || f.ID != "network.unauth_services.kube_state_metrics" || f.Severity != check.Medium {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "2 Secret(s), 1 pod(s), 2 namespace(s)") || strings.Contains(f.Evidence, "secret-") ||
		strings.Contains(f.Impact, "allowlisted") {
		t.Errorf("evidence %q / impact %q", f.Evidence, f.Impact)
	}

	// Allowlisted labels: noted, still medium.
	labelled := strings.Replace(ksmPage, `kube_secret_labels{namespace="secret-team",secret="secret-db-password"}`,
		`kube_secret_labels{namespace="secret-team",secret="secret-db-password",label_app="api"}`, 1)
	f, _ = probeKubeStateMetrics(context.Background(), testEnv(t), metricsServer(t, labelled))
	if f == nil || f.Severity != check.Medium || !strings.Contains(f.Impact, "allowlisted") {
		t.Errorf("allowlisted labels: got %+v", f)
	}

	// last-applied allowlisted: the Secret's data is in the label value.
	leaked := strings.Replace(ksmPage, `kube_secret_annotations{namespace="secret-team",secret="secret-db-password"}`,
		`kube_secret_annotations{namespace="secret-team",secret="secret-db-password",`+
			`annotation_kubectl_kubernetes_io_last_applied_configuration="{\"apiVersion\":\"v1\",\"data\":{\"password\":\"c2VjcmV0LXZhbHVl\"},\"kind\":\"Secret\"}\n"}`, 1)
	f, _ = probeKubeStateMetrics(context.Background(), testEnv(t), metricsServer(t, leaked))
	if f == nil || f.Severity != check.Critical || strings.Contains(f.Evidence, "c2VjcmV0") || strings.Contains(f.Evidence, "password") {
		t.Errorf("last-applied: got %+v", f)
	}

	// Allowlisted but empty on this Secret (applied without kubectl apply).
	empty := strings.Replace(ksmPage, `kube_secret_annotations{namespace="secret-team",secret="secret-db-password"}`,
		`kube_secret_annotations{namespace="secret-team",secret="secret-db-password",annotation_kubectl_kubernetes_io_last_applied_configuration=""}`, 1)
	f, _ = probeKubeStateMetrics(context.Background(), testEnv(t), metricsServer(t, empty))
	if f == nil || f.Severity != check.Medium {
		t.Errorf("empty last-applied: got %+v", f)
	}

	// Secrets collector disabled: pods and namespaces only.
	var noSecrets []string
	for _, l := range strings.Split(ksmPage, "\n") {
		if !strings.Contains(l, "kube_secret") {
			noSecrets = append(noSecrets, l)
		}
	}
	f, _ = probeKubeStateMetrics(context.Background(), testEnv(t), metricsServer(t, strings.Join(noSecrets, "\n")))
	if f == nil || f.Severity != check.Low {
		t.Errorf("no secrets: got %+v", f)
	}
}

func TestProbeKubeStateMetricsLookalikes(t *testing.T) {
	for name, page := range map[string]string{
		"node-exporter":   "# HELP node_boot_time_seconds x\nnode_boot_time_seconds 1.7e9\n",
		"help lines only": "# HELP kube_pod_info x\n# TYPE kube_pod_info gauge\n# HELP kube_secret_info x\n",
		"prometheus":      "prometheus_build_info{version=\"2.50\"} 1\n",
		"json":            `{"kube_secret_info{":1}`,
		"empty":           "",
	} {
		if f, _ := probeKubeStateMetrics(context.Background(), testEnv(t), metricsServer(t, page)); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
	}
}

func TestScanKSMCut(t *testing.T) {
	page := strings.Repeat("kube_pod_info{namespace=\"a\",pod=\"b\"} 1\n", metricsScanLimit/30)
	c := scanKSM(strings.NewReader(page))
	if !c.cut || c.pods == 0 {
		t.Errorf("got %+v, want cut with pods counted", c)
	}
	c = scanKSM(strings.NewReader(ksmPage))
	if c.cut {
		t.Errorf("short page marked cut: %+v", c)
	}
}
