package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/checks"
)

func fs(ids ...string) []check.Finding {
	var out []check.Finding
	for _, id := range ids {
		out = append(out, check.Finding{ID: id, Severity: check.Medium, Title: id})
	}
	return out
}

func pathIDs(ps []AttackPath) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.ID)
	}
	return out
}

func TestAttackPathsChains(t *testing.T) {
	got := AttackPaths(fs(
		"k8s.sa_token.mounted",
		"k8s.rbac.pods_create",
		"cloud.metadata.aws_role",
		"network.egress.http",
		"network.egress.direct_ip",
		"secrets.files.kubeconfig",
		"network.unauth_services.reachable",
	))
	ids := strings.Join(pathIDs(got), ",")
	for _, want := range []string{"pod_create_node_takeover", "cloud_credentials_exfiltrated", "local_credentials_lateral"} {
		if !strings.Contains(ids, want) {
			t.Errorf("missing path %s in %s", want, ids)
		}
	}
	for _, not := range []string{"token_to_cluster_admin", "container_escape_node_secrets", "data_store_exfiltration"} {
		if strings.Contains(ids, not) {
			t.Errorf("unexpected path %s", not)
		}
	}
	if got[0].Severity != check.Critical {
		t.Errorf("paths not worst-first: %v", ids)
	}
	for _, p := range got {
		if p.ID == "cloud_credentials_exfiltrated" {
			if strings.Join(p.Steps[1].Findings, ",") != "network.egress.direct_ip,network.egress.http" {
				t.Errorf("step findings = %v", p.Steps[1].Findings)
			}
		}
		if p.ID == "pod_create_node_takeover" && p.Caveat == "" {
			t.Error("pod create path must state the admission caveat")
		}
	}
}

func TestAttackPathWorkloadControllers(t *testing.T) {
	got := pathIDs(AttackPaths(fs("k8s.sa_token.mounted", "k8s.rbac.workloads_create")))
	if strings.Join(got, ",") != "pod_create_node_takeover" {
		t.Fatalf("got %v, want pod_create_node_takeover", got)
	}
}

func TestAttackPathsNeedEveryStep(t *testing.T) {
	// Cloud credentials without egress, pods create without a token: nothing.
	if got := AttackPaths(fs("cloud.metadata.aws_role", "k8s.rbac.pods_create")); len(got) != 0 {
		t.Fatalf("got %v", pathIDs(got))
	}
	if got := AttackPaths(nil); len(got) != 0 {
		t.Fatalf("got %v", pathIDs(got))
	}
}

func TestAttackPathPrefixPatterns(t *testing.T) {
	sock := fs("host.runtime_socket.var_run_docker_sock")
	sock[0].Severity = check.Critical
	got := AttackPaths(sock)
	if len(got) != 1 || got[0].ID != "container_escape_node_secrets" {
		t.Fatalf("got %v", pathIDs(got))
	}
	// A host D-Bus socket seen by a non-root process is medium: no escape.
	if got := AttackPaths(fs("host.runtime_socket.run_dbus_system_bus_socket")); len(got) != 0 {
		t.Fatalf("medium socket chained: %v", pathIDs(got))
	}
	if matchPattern("host.runtime_socketx", "host.runtime_socket.") || !matchPattern("a.b", "a.b") || matchPattern("a.bc", "a.b") {
		t.Fatal("matchPattern semantics")
	}
}

// A hostPath of the kubelet directory, the node's /etc/kubernetes or the
// host /proc exposes every pod's credentials on the node just like a full
// escape does.
func TestAttackPathNodeCredentialMounts(t *testing.T) {
	for _, id := range []string{
		"host.mounts.hostpath_var_lib_kubelet",
		"host.mounts.hostpath_etc_kubernetes",
		"host.mounts.hostpath_proc",
	} {
		got := AttackPaths(fs(id))
		if len(got) != 1 || got[0].ID != "container_escape_node_secrets" {
			t.Errorf("%s: got %v", id, pathIDs(got))
		}
	}
	if got := AttackPaths(fs("host.mounts.hostpath_var_log")); len(got) != 0 {
		t.Errorf("hostpath_var_log: got %v", pathIDs(got))
	}
}

// TestAttackPathPatternsReferenceRegisteredChecks catches renamed checks:
// every pattern must start with a registered check ID.
func TestAttackPathPatternsReferenceRegisteredChecks(t *testing.T) {
	var ids []string
	for _, c := range checks.All() {
		ids = append(ids, c.ID()+".")
	}
	for _, r := range pathRules {
		for _, st := range r.steps {
			for _, pat := range st.patterns {
				pat, sev, hasSev := strings.Cut(pat, ">=")
				if _, err := check.ParseSeverity(sev); hasSev && err != nil {
					t.Errorf("rule %s: bad severity in %q", r.id, pat)
				}
				ok := false
				for _, id := range ids {
					if strings.HasPrefix(pat, id) {
						ok = true
					}
				}
				if !ok {
					t.Errorf("rule %s: pattern %q matches no registered check", r.id, pat)
					continue
				}
				if !strings.HasSuffix(pat, ".") && !documentedFinding(pat) {
					t.Errorf("rule %s: %q is not a finding ID listed in the check catalog", r.id, pat)
				}
			}
		}
	}
}

func TestAttackPathsRendered(t *testing.T) {
	r := New("v", nil, []check.Result{{Check: "x", Status: check.StatusFindings, Findings: fs("network.unauth_services.redis", "network.egress.http")}}, time.Now())
	if len(r.AttackPaths) != 1 {
		t.Fatalf("paths = %v", pathIDs(r.AttackPaths))
	}
	var md, txt, js bytes.Buffer
	_ = r.WriteMarkdown(&md)
	_ = r.WriteText(&txt, false)
	_ = r.WriteJSON(&js)
	if !strings.Contains(md.String(), "## Attack paths") || !strings.Contains(md.String(), "**[HIGH] Dump an unauthenticated data store**") {
		t.Errorf("markdown:\n%s", md.String())
	}
	if !strings.Contains(txt.String(), "attack paths:") || !strings.Contains(txt.String(), "network.unauth_services.redis → network.egress.http") {
		t.Errorf("text:\n%s", txt.String())
	}
	if !strings.Contains(js.String(), `"attack_paths"`) || !strings.Contains(js.String(), `"id": "data_store_exfiltration"`) {
		t.Errorf("json missing attack paths")
	}
	var none bytes.Buffer
	_ = sample().WriteMarkdown(&none)
	if strings.Contains(none.String(), "Attack paths") {
		t.Error("attack paths section without paths")
	}
}

// documentedFinding reports whether id appears in the catalog entry of its
// check, either verbatim or as a "<family>" entry.
func documentedFinding(id string) bool {
	for _, c := range checks.All() {
		if !strings.HasPrefix(id, c.ID()+".") {
			continue
		}
		doc, ok := checks.DocFor(c.ID())
		if !ok {
			return false
		}
		for _, f := range doc.Findings {
			if f == id {
				return true
			}
			if i := strings.Index(f, "<"); i > 0 && strings.HasPrefix(id, f[:i]) {
				return true
			}
		}
	}
	return false
}

func TestAttackPathSeverityPatterns(t *testing.T) {
	egress := check.Finding{ID: "network.egress.http", Severity: check.Medium}
	gcpLow := check.Finding{ID: "cloud.metadata.gcp", Severity: check.Medium}
	gcpSA := check.Finding{ID: "cloud.metadata.gcp", Severity: check.High}
	azure := check.Finding{ID: "cloud.metadata.azure", Severity: check.Medium}
	if got := AttackPaths([]check.Finding{gcpLow, azure, egress}); len(got) != 0 {
		t.Fatalf("metadata without identity made a path: %v", pathIDs(got))
	}
	if got := AttackPaths([]check.Finding{gcpSA, egress}); len(got) != 1 || got[0].ID != "cloud_credentials_exfiltrated" {
		t.Fatalf("GCP service account + egress: %v", pathIDs(got))
	}
}

func TestAttackPathNewRBACFindings(t *testing.T) {
	if got := pathIDs(AttackPaths(fs("k8s.rbac.ephemeral_containers"))); strings.Join(got, ",") != "exec_into_other_pods" {
		t.Fatalf("ephemeral containers: got %v, want exec_into_other_pods", got)
	}
	if got := pathIDs(AttackPaths(fs("k8s.sa_token.mounted", "k8s.rbac.admission_webhooks"))); strings.Join(got, ",") != "token_to_cluster_admin" {
		t.Fatalf("admission webhooks: got %v, want token_to_cluster_admin", got)
	}
	if got := pathIDs(AttackPaths(fs("k8s.sa_token.mounted", "k8s.rbac.admission_policies"))); strings.Join(got, ",") != "token_to_cluster_admin" {
		t.Fatalf("admission policies: got %v, want token_to_cluster_admin", got)
	}
	if got := pathIDs(AttackPaths(fs("k8s.sa_token.mounted", "k8s.rbac.serviceaccount_token"))); strings.Join(got, ",") != "token_to_cluster_admin" {
		t.Fatalf("serviceaccount token minting: got %v, want token_to_cluster_admin", got)
	}
}

func TestAttackPathCgroupReleaseAgent(t *testing.T) {
	got := pathIDs(AttackPaths(fs("host.cgroup_escape.release_agent")))
	if strings.Join(got, ",") != "container_escape_node_secrets" {
		t.Fatalf("got %v, want container_escape_node_secrets", got)
	}
	if got := AttackPaths(fs("host.cgroup_escape.notify_on_release")); len(got) != 0 {
		t.Fatalf("notify_on_release alone is not an escape: %v", pathIDs(got))
	}
}

// Vault, Airflow and Actuator hold other systems' credentials: with egress
// they form a path of their own (they were in none).
func TestAttackPathCredentialStores(t *testing.T) {
	for _, id := range []string{"network.unauth_services.vault", "network.unauth_services.airflow", "network.unauth_services.spring_actuator", "network.unauth_services.nacos"} {
		got := pathIDs(AttackPaths(fs(id, "network.egress.http")))
		if !strings.Contains(strings.Join(got, ","), "credential_store_exfiltrated") {
			t.Errorf("%s + egress: paths %v", id, got)
		}
		if got := pathIDs(AttackPaths(fs(id))); strings.Contains(strings.Join(got, ","), "credential_store_exfiltrated") {
			t.Errorf("%s without egress: paths %v", id, got)
		}
	}
	// The bare "Vault reachable" info finding is not a credential store.
	if got := pathIDs(AttackPaths(fs("network.unauth_services.vault_reachable", "network.egress.http"))); len(got) != 0 {
		t.Errorf("vault_reachable: paths %v", got)
	}
}

func TestAttackPathCLICloudCredentials(t *testing.T) {
	for _, id := range []string{"secrets.files.gcloud_credentials", "secrets.files.azure_cli_credentials", "secrets.files.object_storage_client", "secrets.files.cloud_cli_credentials"} {
		got := pathIDs(AttackPaths(fs(id, "network.egress.http")))
		if !strings.Contains(strings.Join(got, ","), "cloud_credentials_exfiltrated") {
			t.Errorf("%s + egress: got %v, want cloud_credentials_exfiltrated", id, got)
		}
	}
	// Patching pods counts as running code in other pods; wildcards alone
	// no longer claim a path.
	if got := pathIDs(AttackPaths(fs("k8s.rbac.pods_modify"))); strings.Join(got, ",") != "exec_into_other_pods" {
		t.Errorf("pods_modify: got %v, want exec_into_other_pods", got)
	}
	if got := pathIDs(AttackPaths(fs("k8s.sa_token.mounted", "k8s.rbac.wildcard"))); len(got) != 0 {
		t.Errorf("wildcard alone: got %v, want none", got)
	}
}

func TestAttackPathDistributionStateMounts(t *testing.T) {
	for _, id := range []string{"host.mounts.hostpath_etc_rancher", "host.mounts.hostpath_var_lib_rancher", "host.mounts.hostpath_var_lib_etcd"} {
		got := pathIDs(AttackPaths(fs(id)))
		if strings.Join(got, ",") != "container_escape_node_secrets" {
			t.Errorf("%s: got %v, want container_escape_node_secrets", id, got)
		}
	}
}

// A "privileged" container inside a user namespace (capped at medium by
// host.privileges) has no host devices: it is not an escape to the node.
func TestAttackPathPrivilegedInUserNamespace(t *testing.T) {
	userNS := check.Finding{ID: "host.privileges.privileged", Severity: check.Medium}
	host := check.Finding{ID: "host.privileges.privileged", Severity: check.Critical}
	if got := AttackPaths([]check.Finding{userNS}); len(got) != 0 {
		t.Fatalf("user-namespaced privileged container made a path: %v", pathIDs(got))
	}
	if got := AttackPaths([]check.Finding{host}); len(got) == 0 {
		t.Fatal("privileged container made no path")
	}
}

// TorchServe is code execution only when registration is on by default
// (critical, before 0.11); the high 0.11+ finding does not chain.
func TestAttackPathTorchServeSeverity(t *testing.T) {
	high := check.Finding{ID: "network.unauth_services.torchserve", Severity: check.High}
	crit := check.Finding{ID: "network.unauth_services.torchserve", Severity: check.Critical}
	if got := AttackPaths([]check.Finding{high}); len(got) != 0 {
		t.Errorf("TorchServe 0.11+ (high) made a path: %v", pathIDs(got))
	}
	if got := pathIDs(AttackPaths([]check.Finding{crit})); strings.Join(got, ",") != "exec_into_other_pods" {
		t.Errorf("TorchServe before 0.11 (critical): got %v, want exec_into_other_pods", got)
	}
}

func TestAttackPathHostPIDRoot(t *testing.T) {
	both := fs("host.mounts.host_pid", "host.privileges.root")
	got := pathIDs(AttackPaths(both))
	if strings.Join(got, ",") != "host_pid_proc_root" {
		t.Fatalf("got %v", got)
	}
	// Root only in a user namespace (low), or hostPID alone: no path.
	userNS := fs("host.mounts.host_pid", "host.privileges.root")
	userNS[1].Severity = check.Low
	for _, in := range [][]check.Finding{userNS, fs("host.mounts.host_pid"), fs("host.privileges.root")} {
		if got := AttackPaths(in); len(got) != 0 {
			t.Errorf("%v: got %v", findingIDsOf(in), pathIDs(got))
		}
	}
}

func findingIDsOf(fs []check.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID+"/"+f.Severity.String())
	}
	return out
}

func TestAttackPathAKHQ(t *testing.T) {
	high := fs("network.egress.http")
	high = append(high, check.Finding{ID: "network.unauth_services.akhq", Severity: check.High})
	if got := pathIDs(AttackPaths(high)); strings.Join(got, ",") != "data_store_exfiltration" {
		t.Errorf("high AKHQ + egress: got %v", got)
	}
	if got := AttackPaths(fs("network.unauth_services.akhq", "network.egress.http")); len(got) != 0 {
		t.Errorf("metadata-only AKHQ + egress: %v", pathIDs(got))
	}
}

// Probes added on 2026-12-10 that run code elsewhere or read whole brokers
// join the existing paths.
func TestAttackPathNewServiceFindings(t *testing.T) {
	for _, id := range []string{"network.unauth_services.nifi", "network.unauth_services.n8n_uninitialized", "network.unauth_services.metabase_setup", "network.unauth_services.vscode_server", "network.unauth_services.fastcgi", "network.unauth_services.dkron"} {
		if got := pathIDs(AttackPaths(fs(id))); strings.Join(got, ",") != "exec_into_other_pods" {
			t.Errorf("%s: got %v, want exec_into_other_pods", id, got)
		}
	}
	for _, id := range []string{"network.unauth_services.kafka_rest", "network.unauth_services.pulsar_admin", "network.unauth_services.pgadmin", "network.unauth_services.phpmyadmin", "network.unauth_services.redis_commander", "network.unauth_services.kafdrop", "network.unauth_services.pgweb", "network.unauth_services.redpanda_console"} {
		if got := pathIDs(AttackPaths(fs(id, "network.egress.http"))); strings.Join(got, ",") != "data_store_exfiltration" {
			t.Errorf("%s + egress: got %v, want data_store_exfiltration", id, got)
		}
		if got := AttackPaths(fs(id)); len(got) != 0 {
			t.Errorf("%s without egress: %v", id, pathIDs(got))
		}
	}
}

// Open trace and time-series stores join the exfiltration path; their
// multi-tenant (medium) variants and read-only metric APIs do not.
func TestAttackPathTraceAndMetricStores(t *testing.T) {
	high := func(id string) check.Finding { return check.Finding{ID: id, Severity: check.High, Title: id} }
	egress := check.Finding{ID: "network.egress.http", Severity: check.Medium, Title: "egress"}
	for _, id := range []string{"network.unauth_services.tempo", "network.unauth_services.mimir", "network.unauth_services.victoriametrics"} {
		if got := pathIDs(AttackPaths([]check.Finding{high(id), egress})); strings.Join(got, ",") != "data_store_exfiltration" {
			t.Errorf("%s (high) + egress: got %v, want data_store_exfiltration", id, got)
		}
	}
	for _, id := range []string{"network.unauth_services.tempo", "network.unauth_services.mimir", "network.unauth_services.thanos_query", "network.unauth_services.prometheus"} {
		if got := AttackPaths(fs(id, "network.egress.http")); len(got) != 0 {
			t.Errorf("%s (medium) + egress: %v", id, pathIDs(got))
		}
	}
}

// An exposed kubectl proxy (critical) acts with its own identity; the Host
// filter variant (medium) forms no path on its own.
func TestAttackPathKubeAPIHTTP(t *testing.T) {
	crit := check.Finding{ID: "network.unauth_services.kube_api_http", Severity: check.Critical}
	if got := pathIDs(AttackPaths([]check.Finding{crit})); strings.Join(got, ",") != "exec_into_other_pods" {
		t.Errorf("critical: got %v, want exec_into_other_pods", got)
	}
	if got := AttackPaths(fs("network.unauth_services.kube_api_http")); len(got) != 0 {
		t.Errorf("medium: %v", pathIDs(got))
	}
}

func TestAttackPathLivy(t *testing.T) {
	f := check.Finding{ID: "network.unauth_services.livy", Severity: check.Critical}
	if got := pathIDs(AttackPaths([]check.Finding{f})); strings.Join(got, ",") != "exec_into_other_pods" {
		t.Errorf("got %v, want exec_into_other_pods", got)
	}
}

// Open WebUI without auth or administrator (critical) runs Python Functions;
// the trusted-header variant (high) forms no path on its own.
func TestAttackPathOpenWebUI(t *testing.T) {
	crit := check.Finding{ID: "network.unauth_services.open_webui", Severity: check.Critical}
	if got := pathIDs(AttackPaths([]check.Finding{crit})); strings.Join(got, ",") != "exec_into_other_pods" {
		t.Errorf("critical: got %v, want exec_into_other_pods", got)
	}
	high := check.Finding{ID: "network.unauth_services.open_webui", Severity: check.High}
	if got := AttackPaths([]check.Finding{high}); len(got) != 0 {
		t.Errorf("high: %v", pathIDs(got))
	}
}

// A reachable inspector or DevTools port runs code elsewhere; Chrome's
// Host-name refusal variant (high) forms no path on its own.
func TestAttackPathDevTools(t *testing.T) {
	crit := check.Finding{ID: "network.unauth_services.devtools", Severity: check.Critical}
	if got := pathIDs(AttackPaths([]check.Finding{crit})); strings.Join(got, ",") != "exec_into_other_pods" {
		t.Errorf("critical: got %v, want exec_into_other_pods", got)
	}
	high := check.Finding{ID: "network.unauth_services.devtools", Severity: check.High}
	if got := AttackPaths([]check.Finding{high}); len(got) != 0 {
		t.Errorf("high: %v", pathIDs(got))
	}
}

func TestAttackPathIgnite(t *testing.T) {
	f := check.Finding{ID: "network.unauth_services.ignite", Severity: check.High, Title: "ignite"}
	egress := check.Finding{ID: "network.egress.http", Severity: check.Medium, Title: "egress"}
	if got := pathIDs(AttackPaths([]check.Finding{f, egress})); strings.Join(got, ",") != "data_store_exfiltration" {
		t.Errorf("got %v, want data_store_exfiltration", got)
	}
}
