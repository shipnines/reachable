package report

import (
	"sort"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// AttackPath chains findings into what an attacker would actually do.
type AttackPath struct {
	ID       string         `json:"id"`
	Severity check.Severity `json:"severity"`
	Title    string         `json:"title"`
	// Steps are the narrative, one line per hop, each naming the findings
	// that make it possible.
	Steps []PathStep `json:"steps"`
	// Caveat states what reachable cannot see that would break the path.
	Caveat string `json:"caveat,omitempty"`
}

// PathStep is one hop of an attack path.
type PathStep struct {
	Text     string   `json:"text"`
	Findings []string `json:"findings,omitempty"`
}

// pathRule describes a path; every step needs at least one matching
// finding. A pattern is an exact finding ID or a prefix ending in ".",
// optionally followed by ">=<severity>" to require a minimum severity.
type pathRule struct {
	id       string
	severity check.Severity
	title    string
	caveat   string
	steps    []ruleStep
}

type ruleStep struct {
	text     string
	patterns []string
}

var (
	escapeToNode = []string{
		// Medium when only in a user namespace (hostUsers: false): no host devices.
		"host.privileges.privileged>=high",
		// Medium for a host D-Bus socket used by a non-root process.
		"host.runtime_socket.>=critical",
		"host.mounts.hostpath_root",
		"host.cgroup_escape.release_agent",
		"network.unauth_services.docker_api",
	}
	// Host paths that hand over the node's credentials without a full
	// escape: every pod's volumes and the kubelet's PKI, the node's
	// kubeconfigs, or the host /proc (every process's environment).
	nodeCredentialMounts = []string{
		"host.mounts.hostpath_var_lib_kubelet",
		"host.mounts.hostpath_etc_kubernetes",
		"host.mounts.hostpath_proc",
		// k3s/RKE2 state and kubeconfigs, etcd's data directory.
		"host.mounts.hostpath_etc_rancher",
		"host.mounts.hostpath_var_lib_rancher",
		"host.mounts.hostpath_var_lib_etcd",
		// MicroK8s and k0s state directories hold admin kubeconfigs.
		"host.mounts.hostpath_var_snap_microk8s",
		"host.mounts.hostpath_var_lib_k0s",
	}
	egressOut = []string{
		"network.egress.http",
		"network.egress.direct_ip",
		"network.egress.ports",
	}
	cloudCreds = []string{
		"cloud.metadata.aws_role",
		"cloud.metadata.alibaba_role",
		// High only when the metadata server lists service accounts, i.e.
		// tokens can be minted. The bare Azure "IMDS reachable" finding does
		// not prove an identity exists, so it is not a credential here.
		"cloud.metadata.gcp>=high",
		"cloud.workload_identity.",
		"secrets.env.aws_access_key",
		"secrets.files.aws_credentials",
		// Cached assume-role credentials and Identity Center tokens.
		"secrets.files.aws_cli_cache",
		"secrets.files.gcloud_credentials",
		// Static S3/GCS keys in s3cmd/boto/MinIO/rclone configs; OCI, DigitalOcean, Databricks CLI credentials.
		"secrets.files.object_storage_client",
		"secrets.files.cloud_cli_credentials",
		"secrets.files.azure_cli_credentials",
	}
	clusterAdminRBAC = []string{
		"k8s.rbac.impersonate",
		"k8s.rbac.escalate",
		"k8s.rbac.bind",
		"k8s.rbac.rolebindings_create",
		"k8s.rbac.admission_webhooks",
		// CEL mutating admission policy plus a binding: same effect.
		"k8s.rbac.admission_policies",
		// Mint a token for any ServiceAccount in scope, including the
		// controllers' and other workloads' more privileged ones.
		"k8s.rbac.serviceaccount_token",
		// Have the token controller fill a service-account-token Secret.
		"k8s.rbac.secret_token_mint",
		// Sign a client certificate for system:masters.
		"k8s.rbac.csr_approve",
	}
	secretReaders = []string{
		"k8s.rbac.secrets_read",
		"k8s.api_anonymous.secrets",
		"network.unauth_services.etcd",
	}
	codeExecElsewhere = []string{
		"k8s.rbac.pods_exec",
		"k8s.rbac.pods_attach",
		// Swap a running pod's container image.
		"k8s.rbac.pods_modify",
		"k8s.rbac.ephemeral_containers",
		"k8s.rbac.nodes_proxy",
		"network.unauth_services.kubelet",
		"network.unauth_services.jupyter",
		"network.unauth_services.ray",
		"network.unauth_services.argo_workflows",
		"network.unauth_services.yarn",
		"network.unauth_services.spark_rest",
		"network.unauth_services.nomad",
		"network.unauth_services.dkron",
		"network.unauth_services.selenium_grid",
		"network.unauth_services.flink",
		"network.unauth_services.livy",
		"network.unauth_services.devtools>=critical",
		"network.unauth_services.kubeflow_pipelines",
		"network.unauth_services.weave_scope",
		"network.unauth_services.zeppelin",
		"network.unauth_services.prefect",
		"network.unauth_services.langflow_rce",
		"network.unauth_services.torchserve>=critical",
		"network.unauth_services.portainer_uninitialized",
		"network.unauth_services.ttyd",
		"network.unauth_services.open_webui>=critical",
		"network.unauth_services.kube_api_http>=critical",
		"network.unauth_services.fastcgi",
		"network.unauth_services.vscode_server",
		// Processors / workflow nodes that run shell commands.
		"network.unauth_services.nifi",
		"network.unauth_services.n8n_uninitialized",
		// Admin by setup, or CVE-2023-38646 pre-auth code execution.
		"network.unauth_services.metabase_setup",
	}
	openDataStores = []string{
		"network.unauth_services.redis",
		"network.unauth_services.postgres",
		"network.unauth_services.mongodb",
		"network.unauth_services.elasticsearch",
		"network.unauth_services.memcached",
		"network.unauth_services.kafka",
		"network.unauth_services.kafka_ui",
		"network.unauth_services.kafdrop",
		"network.unauth_services.redpanda_console",
		// Anonymous rights may be metadata only.
		"network.unauth_services.akhq>=high",
		"network.unauth_services.kafka_rest",
		"network.unauth_services.pulsar_admin",
		"network.unauth_services.pgadmin",
		"network.unauth_services.phpmyadmin",
		"network.unauth_services.pgweb",
		"network.unauth_services.rabbitmq",
		"network.unauth_services.s3_anonymous",
		"network.unauth_services.clickhouse",
		"network.unauth_services.influxdb",
		"network.unauth_services.cassandra",
		"network.unauth_services.nats",
		"network.unauth_services.qdrant",
		"network.unauth_services.weaviate",
		"network.unauth_services.chroma",
		"network.unauth_services.meilisearch",
		"network.unauth_services.redisinsight",
		"network.unauth_services.redis_commander",
		"network.unauth_services.couchdb",
		"network.unauth_services.solr",
		"network.unauth_services.webhdfs",
		"network.unauth_services.druid",
		"network.unauth_services.ignite",
		// Logs routinely carry tokens and personal data.
		"network.unauth_services.loki>=high",
		// Trace spans carry the same (URLs with tokens, SQL, headers);
		// open time-series stores hand out every metric and take writes.
		"network.unauth_services.tempo>=high",
		"network.unauth_services.mimir>=high",
		"network.unauth_services.victoriametrics",
	}
	// Services whose job is to hold other systems' credentials (Vault),
	// that store them for their tasks (Airflow connections and variables),
	// or that hand out process memory and configuration (Actuator heapdump
	// and env).
	credentialStores = []string{
		"network.unauth_services.vault",
		"network.unauth_services.airflow",
		"network.unauth_services.spring_actuator",
		// Connector configurations usually carry database and cloud credentials.
		"network.unauth_services.kafka_connect",
		// Configuration centres keep other services' passwords and keys.
		"network.unauth_services.nacos",
	}
	localCreds = []string{
		"secrets.env.",
		"secrets.files.",
	}
)

var pathRules = []pathRule{
	{
		id: "pod_create_node_takeover", severity: check.Critical,
		title:  "Create a privileged pod and take over a node",
		caveat: "Blocked if Pod Security admission enforces baseline or restricted in the namespace (reachable cannot see admission policy).",
		steps: []ruleStep{
			{"The ServiceAccount token is mounted in this pod", []string{"k8s.sa_token.mounted"}},
			{"It may create pods, directly or through a workload controller or an operator (Argo, Tekton, Flux, Spark, Ray)", []string{"k8s.rbac.pods_create", "k8s.rbac.workloads_create", "k8s.rbac.operator_workloads_create"}},
			{"A pod with privileged: true and a hostPath / mount gives root on its node, plus every ServiceAccount and Secret the namespace holds", nil},
		},
	},
	{
		id: "token_to_cluster_admin", severity: check.Critical,
		title: "Escalate the pod's token to cluster admin",
		steps: []ruleStep{
			{"The ServiceAccount token is mounted in this pod", []string{"k8s.sa_token.mounted"}},
			{"Its RBAC lets it grant itself more (impersonate, escalate, bind, role bindings, admission webhooks, tokens minted for other ServiceAccounts, or approved client certificates)", clusterAdminRBAC},
		},
	},
	{
		id: "container_escape_node_secrets", severity: check.Critical,
		title: "Escape to the node and harvest every pod's credentials",
		steps: []ruleStep{
			{"This container can reach the node as root, or has the node's credential stores mounted", append(append([]string{}, escapeToNode...), nodeCredentialMounts...)},
			{"From the node, the kubelet's credentials and every pod's ServiceAccount token and mounted Secret on it are readable", nil},
		},
	},
	{
		// /proc/<pid>/root and /environ pass the ptrace read check for a
		// root caller without CAP_SYS_PTRACE when the target is also UID 0
		// and its permitted capabilities are a subset of the caller's:
		// other containers running as root with default capabilities, not
		// the node's own daemons (full capability set). Root inside a user
		// namespace is low and does not match; privileged containers are
		// covered by container_escape_node_secrets.
		id: "host_pid_proc_root", severity: check.High,
		title:  "Read other containers' files and secrets through /proc",
		caveat: "Only for other containers' processes that run as root with no more capabilities than this one; blocked by SELinux MCS separation (OpenShift, RHEL). Docker's and containerd's default AppArmor profiles allow it between containers that share the profile.",
		steps: []ruleStep{
			{"The container shares the node's PID namespace", []string{"host.mounts.host_pid"}},
			{"It runs as root outside a user namespace", []string{"host.privileges.root>=medium"}},
			{"/proc/<pid>/root and /proc/<pid>/environ of other root containers on the node expose their filesystems, mounted ServiceAccount tokens and Secrets, and environment", nil},
		},
	},
	{
		id: "exec_into_other_pods", severity: check.Critical,
		title: "Run commands in other pods",
		steps: []ruleStep{
			{"This pod can execute code in other pods (pods/exec, pods/attach, a patched pod image, ephemeral containers, nodes/proxy, or an anonymous kubelet, Jupyter, Ray, Argo Workflows, YARN, Spark, Nomad, Selenium Grid, Flink, Kubeflow Pipelines, Weave Scope, Zeppelin, Prefect, Langflow, TorchServe, Portainer, ttyd, Open WebUI without an administrator, an exposed kubectl proxy, PHP-FPM/FastCGI, code-server/VS Code server, NiFi or an n8n without owner)", codeExecElsewhere},
			{"Each of those pods' tokens, secrets and network access become the attacker's", nil},
		},
	},
	{
		id: "cloud_credentials_exfiltrated", severity: check.High,
		title: "Cloud credentials leave the network",
		steps: []ruleStep{
			{"Cloud credentials are available here", cloudCreds},
			{"Outbound internet access lets them be used from attacker infrastructure", egressOut},
		},
	},
	{
		id: "cluster_secrets_exfiltrated", severity: check.Critical,
		title: "Read cluster Secrets and send them out",
		steps: []ruleStep{
			{"Kubernetes Secrets are readable from here", secretReaders},
			{"Outbound internet access lets them leave the cluster", egressOut},
		},
	},
	{
		id: "data_store_exfiltration", severity: check.High,
		title: "Dump an unauthenticated data store",
		steps: []ruleStep{
			{"A data store or broker answers without credentials", openDataStores},
			{"Outbound internet access lets its contents leave the network", egressOut},
		},
	},
	{
		id: "credential_store_exfiltrated", severity: check.High,
		title: "Read a service's stored credentials and send them out",
		steps: []ruleStep{
			{"A service that holds credentials for other systems answers without authentication (Vault, Airflow connections and variables, Spring Boot Actuator env/heapdump, Nacos configurations)", credentialStores},
			{"Outbound internet access lets those credentials be used from attacker infrastructure", egressOut},
		},
	},
	{
		id: "local_credentials_lateral", severity: check.High,
		title: "Use local credentials against reachable internal services",
		steps: []ruleStep{
			{"Credentials are readable in this pod's environment or files", localCreds},
			{"Internal services are reachable from here to use them against", []string{"network.unauth_services.reachable"}},
		},
	},
}

// matchFinding applies a pattern, including an optional ">=severity".
func matchFinding(f check.Finding, pattern string) bool {
	pat, minSev, hasMin := strings.Cut(pattern, ">=")
	if hasMin {
		s, err := check.ParseSeverity(minSev)
		if err != nil || f.Severity < s {
			return false
		}
	}
	return matchPattern(f.ID, pat)
}

// matchPattern reports whether a finding ID matches an exact ID or a
// prefix pattern ending in ".".
func matchPattern(id, pattern string) bool {
	if strings.HasSuffix(pattern, ".") {
		return strings.HasPrefix(id, pattern)
	}
	return id == pattern
}

// AttackPaths derives attack paths from findings, worst first.
func AttackPaths(findings []check.Finding) []AttackPath {
	var out []AttackPath
	for _, rule := range pathRules {
		path := AttackPath{ID: rule.id, Severity: rule.severity, Title: rule.title, Caveat: rule.caveat}
		ok := true
		for _, st := range rule.steps {
			step := PathStep{Text: st.text}
			if len(st.patterns) > 0 {
				seen := map[string]bool{}
				for _, f := range findings {
					for _, pat := range st.patterns {
						if matchFinding(f, pat) && !seen[f.ID] {
							seen[f.ID] = true
							step.Findings = append(step.Findings, f.ID)
						}
					}
				}
				if len(step.Findings) == 0 {
					ok = false
					break
				}
				sort.Strings(step.Findings)
			}
			path.Steps = append(path.Steps, step)
		}
		if ok {
			out = append(out, path)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}
