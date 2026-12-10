package checks

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// ksmLastApplied is the label kube-state-metrics gives the
// kubectl.kubernetes.io/last-applied-configuration annotation when it is
// allowlisted for Secrets (--metric-annotations-allowlist). kubectl apply
// stores the whole object there, data included.
const ksmLastApplied = `annotation_kubectl_kubernetes_io_last_applied_configuration="`

// ksmCounts is what probeKubeStateMetrics keeps from a metrics page:
// counts and flags, never names or label values.
type ksmCounts struct {
	secrets, pods, namespaces int
	allowlisted, lastApplied  bool
	cut                       bool
}

// probeKubeStateMetrics reads kube-state-metrics' /metrics page, which
// describes every object in the cluster: each Secret's name, namespace
// and type, every pod with its node, ServiceAccount and images. It is
// served without authentication unless a kube-rbac-proxy sits in front.
// With Secret annotations allowlisted for kubectl's last-applied
// annotation, Secret values themselves are exported as label values. The
// page is streamed and only counted; no name or label value is kept.
func probeKubeStateMetrics(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url := "http://" + addr + "/metrics"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := env.InsecureHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	c := scanKSM(resp.Body)
	if c.secrets == 0 && c.pods == 0 && c.namespaces == 0 {
		return nil, nil
	}
	counts := fmt.Sprintf("%d Secret(s), %d pod(s), %d namespace(s)", c.secrets, c.pods, c.namespaces)
	if c.cut {
		counts = "at least " + counts + "; page cut at the scan limit"
	}
	f := &check.Finding{
		ID:          "network.unauth_services.kube_state_metrics",
		Evidence:    url + " -> 200 without credentials (" + counts + "; names and label values not recorded)",
		Remediation: "Serve kube-state-metrics only through kube-rbac-proxy (or restrict ports 8080/8081 with NetworkPolicy to Prometheus), and never allowlist Secret annotations or labels (--metric-annotations-allowlist / --metric-labels-allowlist for secrets).",
	}
	switch {
	case c.lastApplied:
		f.Severity = check.Critical
		f.Title = "kube-state-metrics exports Secret contents without authentication"
		f.Impact = "Secret annotations are allowlisted, so kubectl's last-applied-configuration (the whole Secret, data included) is " +
			"exported as a metric label: anyone who reaches the page reads those Secrets' values, plus every Secret's name and every pod's images."
		f.Evidence = strings.TrimSuffix(f.Evidence, ")") + "; a last-applied Secret annotation is exported)"
	case c.secrets > 0:
		f.Severity = check.Medium
		f.Title = "kube-state-metrics readable without authentication"
		f.Impact = "Anyone who reaches it gets a cluster-wide inventory: every Secret's name, namespace and type, every pod with its node, " +
			"ServiceAccount and images — a target list for the credentials and workloads worth attacking."
	default:
		f.Severity = check.Low
		f.Title = "kube-state-metrics readable without authentication"
		f.Impact = "Anyone who reaches it gets a cluster-wide inventory of pods with their nodes, ServiceAccounts and images, and of namespaces."
	}
	if c.allowlisted && !c.lastApplied {
		f.Impact += " Secret labels or annotations are allowlisted and exported too; check they hold no values."
	}
	return f, nil
}

// scanKSM streams a Prometheus text page (at most metricsScanLimit bytes)
// and counts kube-state-metrics series.
func scanKSM(r io.Reader) ksmCounts {
	var c ksmCounts
	lr := &io.LimitedReader{R: r, N: metricsScanLimit}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "kube_secret_info{"):
			c.secrets++
		case strings.HasPrefix(line, "kube_pod_info{"):
			c.pods++
		case strings.HasPrefix(line, "kube_namespace_created{"):
			c.namespaces++
		case strings.HasPrefix(line, "kube_secret_annotations{"), strings.HasPrefix(line, "kube_secret_labels{"):
			// Label values may contain '}' (JSON), so the whole rest of the
			// line is searched.
			labels := line[strings.IndexByte(line, '{')+1:]
			if strings.Contains(labels, "annotation_") || strings.Contains(labels, "label_") {
				c.allowlisted = true
			}
			if i := strings.Index(labels, ksmLastApplied); i >= 0 {
				rest := labels[i+len(ksmLastApplied):]
				if rest != "" && rest[0] != '"' {
					c.lastApplied = true
				}
			}
		}
	}
	c.cut = lr.N <= 0 || sc.Err() != nil
	return c
}
