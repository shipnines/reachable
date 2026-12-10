package checks

import (
	"fmt"
	"io"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Doc describes a check for the generated catalog (docs/checks.md).
type Doc struct {
	// Min and Max bound the severities the check's findings can have.
	Min, Max check.Severity
	// Does says what the check looks at and how, in one paragraph.
	Does string
	// Findings lists the finding IDs the check can emit. A part in angle
	// brackets, as in "host.runtime_socket.<socket path>", stands for a
	// family derived from a path.
	Findings []string
	// Fix is the general remediation; each finding carries a specific one.
	Fix string
	// Why, Attack and References come from details (catalog_details.go):
	// why it matters, how attackers use it, and links for further reading.
	Why, Attack string
	References  []string
}

// docs is keyed by check ID. TestCatalogComplete fails when a registered
// check has no entry or a finding ID in the source is not listed.
var docs = map[string]Doc{
	"host.privileges": {
		Min: check.Low, Max: check.Critical,
		Does: "Reads /proc/self/status and the root mount: running as UID 0, effective capabilities that allow escapes or " +
			"lateral movement (CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE, CAP_BPF, CAP_NET_ADMIN, …) or node-wide effects (CAP_SYS_TIME sets the node clock, " +
			"CAP_MAC_ADMIN changes AppArmor policy, CAP_SYSLOG reads kernel addresses, CAP_SYS_BOOT), privileged mode " +
			"(full capability set, also for non-root processes via the bounding set), dangerous capabilities a non-root " +
			"process can regain through setuid/file-capability binaries when no_new_privs is off, and a writable root filesystem. " +
			"In a user namespace (Kubernetes `hostUsers: false`, rootless runtimes; read from /proc/self/uid_map) root is low and " +
			"capability findings are capped at medium, since they cover only namespaced resources.",
		Findings: []string{"host.privileges.root", "host.privileges.capabilities", "host.privileges.privileged", "host.privileges.rootfs_rw"},
		Fix: "Set `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `privileged: false`, `readOnlyRootFilesystem: true` " +
			"and `capabilities.drop: [ALL]`, adding back only what the workload needs. Enforce with Pod Security Admission `restricted`.",
	},
	"host.runtime_socket": {
		Min: check.Medium, Max: check.Critical,
		Does: "Looks for container runtime sockets (Docker incl. its embedded containerd, containerd, CRI-O, Podman, cri-dockerd, dockershim, balena-engine, LXD, and the NRI plugin socket) at their well-known paths, and at " +
			"non-standard mount points found in /proc/self/mountinfo (a bind-mounted socket file, or a host /run mounted elsewhere). " +
			"Also the node's D-Bus system bus and systemd private socket: critical for a root process (systemd runs a transient unit " +
			"on the node for it), medium otherwise. The socket is only stat'ed, never spoken to.",
		Findings: []string{"host.runtime_socket.<socket path>"},
		Fix:      "Remove the hostPath volume that mounts the socket. Build images with rootless builders (Kaniko, BuildKit rootless) instead of Docker-in-Docker.",
	},
	"host.mounts": {
		Min: check.High, Max: check.Critical,
		Does: "Parses /proc/self/mounts for sensitive host paths (host `/`, /etc, /var/lib/kubelet, /etc/kubernetes, /var/lib/docker, " +
			"/var/log, /proc, MicroK8s, k0s and CRI-O state, …, and parents such as /var or /var/lib when node state exists inside them), writable /proc/sys and /sys and block devices in /dev. Detects hostPID (kthreadd visible, or an init system as PID 1 in another mount namespace) " +
			"and hostNetwork (node interfaces such as cni0, cbr0, flannel.1, cali*, cilium_* or the host-side pod veths of EKS, AKS, GKE and Cilium visible; " +
			"kernel fallback tunnels such as tunl0 and a Docker-in-Docker sidecar's docker0 do not count).",
		Findings: []string{"host.mounts.hostpath_<path>", "host.mounts.proc_sys_rw", "host.mounts.sys_rw", "host.mounts.block_devices",
			"host.mounts.host_pid", "host.mounts.host_network"},
		Fix: "Drop hostPath volumes, `hostPID` and `hostNetwork` unless the workload is a node agent that needs them; mount what remains " +
			"read-only and as narrowly as possible. Pod Security Admission `baseline` blocks all of these.",
	},
	"host.sandbox": {
		Min: check.Low, Max: check.Medium,
		Does: "Containers only. Reads `Seccomp:` and `NoNewPrivs:` from /proc/self/status and the AppArmor profile or SELinux context " +
			"from /proc/self/attr. Reports no seccomp filter, an unconfined or complain-mode AppArmor profile, an unconfined SELinux " +
			"type (spc_t, unconfined_t, …) and, for non-root processes, privilege escalation left enabled.",
		Findings: []string{"host.sandbox.no_seccomp", "host.sandbox.apparmor_unconfined", "host.sandbox.selinux_unconfined",
			"host.sandbox.privilege_escalation"},
		Fix: "Set `seccompProfile.type: RuntimeDefault`, keep the runtime's default AppArmor/SELinux confinement and set " +
			"`allowPrivilegeEscalation: false`. Pod Security Admission `restricted` enforces all three.",
	},
	"host.cgroup_escape": {
		Min: check.High, Max: check.High,
		Does: "Containers only. Looks for cgroup v1 hierarchies mounted read-write (in /proc/self/mountinfo) whose `release_agent` or " +
			"`notify_on_release` file this process may write — the preconditions of the release_agent escape (CVE-2022-0492). " +
			"Writability is asked of the kernel with access(2); nothing is opened for writing. cgroup v2 and read-only mounts are not reported.",
		Findings: []string{"host.cgroup_escape.release_agent", "host.cgroup_escape.notify_on_release"},
		Fix: "Keep cgroups mounted read-only in containers (the runtime default): drop `privileged: true` and CAP_SYS_ADMIN, keep the " +
			"RuntimeDefault seccomp and AppArmor profiles, patch the kernel for CVE-2022-0492, or move nodes to cgroup v2.",
	},
	"host.kernel": {
		Min: check.Low, Max: check.Low,
		Does: "Reads the kernel release (/proc/sys/kernel/osrelease; the upstream sublevel from /proc/version_signature on Ubuntu or " +
			"/proc/version on Debian) and matches it against a small table of container-escape CVEs with public exploits " +
			"(Dirty Pipe CVE-2022-0847, CVE-2022-0185, CVE-2023-0386, CVE-2024-1086), using upstream mainline and stable fix versions. " +
			"Version-based only: distribution backports are invisible, so every match says to verify.",
		Findings: []string{"host.kernel.cve_<year>_<number>"},
		Fix: "Check the distribution's security tracker for the exact kernel build and update the node image if the fix is missing; " +
			"block unprivileged user namespaces and keep the RuntimeDefault seccomp profile.",
	},
	"k8s.sa_token": {
		Min: check.Medium, Max: check.Medium,
		Does: "Checks whether a Kubernetes ServiceAccount token is mounted (/var/run/secrets/kubernetes.io/serviceaccount/token). " +
			"Reports the namespace, never the token.",
		Findings: []string{"k8s.sa_token.mounted"},
		Fix:      "Set `automountServiceAccountToken: false` on the pod or ServiceAccount when the workload does not call the Kubernetes API.",
	},
	"k8s.rbac": {
		Min: check.Low, Max: check.Critical,
		Does: "Uses the mounted token to POST a SelfSubjectRulesReview for the pod's namespace and reports dangerous rules: " +
			"wildcards, pod create/exec/attach, workload controller create/update/patch, operator resources that run pods or apply manifests (Argo Workflows/CD, Tekton, Flux, Spark, Ray), nodes/proxy, impersonate, escalate, bind, (cluster)rolebinding create, serviceaccounts/token create, pods/ephemeralcontainers update/patch, admission webhook create/update/patch, mutating admission policy + binding writes, EndpointSlice create/update/patch and Endpoints update/patch (Service traffic redirect), pods/proxy and services/proxy, persistentvolumes create, namespace update/patch (Pod Security and NetworkPolicy labels), NetworkPolicy writes (Kubernetes, Cilium, Calico; cluster-wide AdminNetworkPolicy and global policies rated higher), secrets " +
			"get/list/watch, secrets update/patch and configmaps list. Rules limited to named resources are downgraded.",
		Findings: []string{"k8s.rbac.wildcard", "k8s.rbac.pods_create", "k8s.rbac.workloads_create", "k8s.rbac.operator_workloads_create", "k8s.rbac.pods_exec", "k8s.rbac.pods_attach", "k8s.rbac.pods_modify", "k8s.rbac.pods_portforward", "k8s.rbac.pods_proxy", "k8s.rbac.persistentvolumes_create", "k8s.rbac.nodes_proxy", "k8s.rbac.impersonate", "k8s.rbac.escalate", "k8s.rbac.bind", "k8s.rbac.rolebindings_create", "k8s.rbac.serviceaccount_token", "k8s.rbac.secret_token_mint", "k8s.rbac.ephemeral_containers", "k8s.rbac.admission_webhooks", "k8s.rbac.admission_policies", "k8s.rbac.csr_approve", "k8s.rbac.endpoints_hijack", "k8s.rbac.namespaces_modify", "k8s.rbac.networkpolicies_modify", "k8s.rbac.cluster_networkpolicies_modify", "k8s.rbac.secrets_read", "k8s.rbac.secrets_write", "k8s.rbac.configmaps_list"},
		Fix:      "Give the ServiceAccount a Role with only the verbs and resources it uses, prefer `resourceNames`, and never grant wildcards, escalate, bind or impersonate to workloads.",
	},
	"k8s.api_anonymous": {
		Min: check.Info, Max: check.Critical,
		Does: "Sends unauthenticated GET requests to the API server for /api/v1/secrets, /api/v1/pods and /api/v1/namespaces, with a field selector that matches no object so no Secret or pod is ever returned. " +
			"When a cluster-wide list is refused, secrets and pods are also asked in the pod's own namespace (namespace-scoped " +
			"RoleBindings to system:anonymous). A reachable /version alone is informational.",
		Findings: []string{"k8s.api_anonymous.secrets", "k8s.api_anonymous.pods", "k8s.api_anonymous.namespaces", "k8s.api_anonymous.version"},
		Fix:      "Remove RBAC bindings to `system:anonymous` or `system:unauthenticated`, and run the API server with `--anonymous-auth=false` where possible.",
	},
	"secrets.env": {
		Min: check.Medium, Max: check.High,
		Does: "Matches environment variable values against credential formats (AWS keys, GitHub/GitLab/Slack/Stripe tokens, " +
			"private keys, JWTs, connection strings with passwords) and names such as *_PASSWORD or *_TOKEN. Reports variable names only. In a pod with shareProcessNamespace " +
			"(PID 1 is pause) it also lists other containers' processes whose /proc/<pid>/environ this process can open (opened, never read).",
		Findings: []string{"secrets.env.aws_access_key", "secrets.env.github_token", "secrets.env.gitlab_token", "secrets.env.slack_token", "secrets.env.stripe_secret_key", "secrets.env.anthropic_api_key", "secrets.env.openai_api_key", "secrets.env.hugging_face_token", "secrets.env.npm_token", "secrets.env.pypi_token", "secrets.env.docker_hub_token", "secrets.env.google_api_key", "secrets.env.jwt", "secrets.env.private_key", "secrets.env.connection_string_with_password", "secrets.env.named", "secrets.env.other_containers"},
		Fix:      "Mount secrets as files from a Secret or a secret manager CSI driver instead of environment variables, and scope each secret to the container that needs it.",
	},
	"secrets.files": {
		Min: check.Medium, Max: check.High,
		Does: "Looks for readable credential files: ~/.aws/credentials, kubeconfigs, Docker config, SSH private keys, " +
			".git-credentials, .netrc, .pgpass, .my.cnf, cloud and tool CLI stores (gcloud, Azure, OCI, doctl, Databricks, gh, Vault, " +
			"Terraform, Hugging Face, glab, AWS CLI/SSO token caches, npm/PyPI/Yarn/Maven/Gradle/Cargo/RubyGems/Composer/NuGet, Podman/Helm registry auth, s3cmd/boto/MinIO/rclone), .env in the working directory and /app, TLS keys and /run/secrets. " +
			"Walks are depth- and count-limited; only paths are reported, contents are never read.",
		Findings: []string{"secrets.files.aws_credentials", "secrets.files.kubeconfig", "secrets.files.docker_config", "secrets.files.ssh_private_key", "secrets.files.git_credentials", "secrets.files.netrc", "secrets.files.pgpass", "secrets.files.gcloud_credentials", "secrets.files.azure_cli_credentials", "secrets.files.github_cli", "secrets.files.gitlab_cli", "secrets.files.aws_cli_cache", "secrets.files.vault_token", "secrets.files.terraform_credentials", "secrets.files.huggingface_token", "secrets.files.package_registry_config", "secrets.files.container_registry_auth", "secrets.files.mysql_client_config", "secrets.files.object_storage_client", "secrets.files.cloud_cli_credentials", "secrets.files.dotenv", "secrets.files.tls_private_key", "secrets.files.mounted_secrets"},
		Fix:      "Keep credential files out of images and working directories, mount only the secrets the container needs with `defaultMode: 0400`, and prefer short-lived workload identity over static keys.",
	},
	"cloud.metadata": {
		Min: check.Medium, Max: check.High,
		Does: "Queries the instance metadata service (169.254.169.254) the way the cloud SDKs do: AWS IMDSv2 and IMDSv1 (over IPv6 at fd00:ec2::254 when 169.254.169.254 cannot be reached, i.e. an IPv4-only block), " +
			"the instance role name, GCP, Azure, Oracle Cloud, DigitalOcean and Hetzner Cloud metadata (instance ID only, never user-data), and Alibaba Cloud ECS metadata (100.100.100.200, " +
			"incl. hardened token mode and the RAM role name). Credentials are never requested.",
		Findings: []string{"cloud.metadata.aws_reachable", "cloud.metadata.aws_imdsv1", "cloud.metadata.aws_role",
			"cloud.metadata.gcp", "cloud.metadata.azure", "cloud.metadata.oci", "cloud.metadata.alibaba", "cloud.metadata.alibaba_role",
			"cloud.metadata.digitalocean", "cloud.metadata.hetzner"},
		Fix: "Block 169.254.169.254 (and 100.100.100.200 on Alibaba Cloud) from pods with a NetworkPolicy, require IMDSv2 with a hop limit of 1 on AWS, enable GKE " +
			"Workload Identity / metadata concealment, and give workloads their own identity instead of the node's.",
	},
	"cloud.workload_identity": {
		Min: check.Medium, Max: check.High,
		Does: "Detects cloud identities the pod can assume without using them: AWS IRSA, EKS Pod Identity and ECS task roles " +
			"(environment), GCP service accounts (metadata email or key file), Azure Workload Identity, Alibaba Cloud RRSA " +
			"and Oracle Cloud resource principals.",
		Findings: []string{"cloud.workload_identity.aws_irsa", "cloud.workload_identity.aws_container_credentials",
			"cloud.workload_identity.aws_ecs_task_role", "cloud.workload_identity.gcp_service_account",
			"cloud.workload_identity.gcp_key_file", "cloud.workload_identity.azure", "cloud.workload_identity.alibaba_rrsa",
			"cloud.workload_identity.oci_resource_principal"},
		Fix: "Review the identity's cloud permissions and reduce them to what the workload uses; replace service account key files with workload identity federation.",
	},
	"network.egress": {
		Min: check.Info, Max: check.Medium,
		Does: "Tests outbound access with handshakes only: HTTPS to a public site, external DNS resolution, TCP to a bare IP " +
			"(1.1.1.1:443), exfiltration-friendly ports 22, 25, 53/tcp, 587 and 8443, and reports proxy variables with " +
			"credentials redacted.",
		Findings: []string{"network.egress.http", "network.egress.dns", "network.egress.direct_ip", "network.egress.ports", "network.egress.proxy"},
		Fix:      "Default-deny egress with a NetworkPolicy and allow only required destinations, ideally through an egress proxy or gateway that logs and filters by name.",
	},
	"network.unauth_services": {
		Min: check.Info, Max: check.Critical,
		Does: "Probes targets from --targets, Kubernetes service variables, the default gateway, the Kubernetes API (when the " +
			"ServiceAccount may list services), node-local ports on 127.0.0.1 when hostNetwork is detected, and opt-in " +
			"--scan-cidr ranges. One harmless request per service, never with a password: Redis, Redis Sentinel (INFO sentinel, monitored master count only), Memcached, Elasticsearch, " +
			"etcd, kubelet (API, read-only port, healthz), Prometheus, node-exporter, cAdvisor (machine info only, no container list), kube-state-metrics (series counted while streaming; no names or label values), container runtime metrics, Kafka, ActiveMQ OpenWire (WireFormatInfo read on connect, nothing sent; version against CVE-2023-46604), " +
			"ZooKeeper, the ZooKeeper AdminServer (srvr command only), RabbitMQ, Kafka Connect, the Kafka REST Proxy (v3 cluster count only, no topics), Schema Registry (global compatibility level only, no subjects), the Apache Pulsar admin API (cluster count only; cluster details never fetched), Kafka Cruise Control (executor state only), Kafdrop (overview page only; no topic, message or ACL page), Redpanda Console (endpoint compatibility only; distribution recorded, no topic, message, ACL or connector endpoint), AKHQ (/api/me rights of a visitor not logged in; patterns and clusters not recorded), Kafka UI (cluster list only, no topics or messages), Consul, Eureka (/eureka/apps; application and instance counts only, nothing registered), Nacos (public console state: auth_enabled false; for 1.x and 2.0.x, whose state has no auth_enabled, the service list with one name per page answering without a token, count only; no configuration read), Docker API (2375 plain; 2376 TLS without a client certificate), Grafana, Argo CD, Jenkins, Kibana, Kubernetes Dashboard, Weave Scope, Hubble UI (page only; no flows requested), the ttyd web terminal (empty-token check), the Kubernetes API on plain HTTP — kubectl proxy or the legacy insecure port (core discovery only; no resource listed), FastCGI responders such as PHP-FPM (one FCGI_GET_VALUES management record; no request begun), code-server (health report, then the /login redirect; the workbench is never fetched) and OpenVSCode Server / code serve-web (workbench page without a connection token; editor never opened), pgAdmin 4 in desktop mode (ping, then the main page without login; no server listed or connected), phpMyAdmin opening logged in (start page only; nothing browsed), Vault, " +
			"PostgreSQL, MongoDB, MySQL, mongo-express (home page only; database names not recorded), pgweb (version info, then its session-info query only when a connection is preset; nothing recorded, no SQL, export or connect endpoint), and AI/ML services: Ollama, Open WebUI (public /api/config: auth off, no account yet, or trusted-header login; nothing created), OpenAI-compatible APIs (vLLM, LiteLLM, LocalAI), Jupyter (kernel list; kernel specs only after a 403, for kernel gateways), " +
			"the Ray dashboard (job API checked by status code only), MLflow, the Kubeflow Pipelines API (healthz: standalone mode), Zeppelin (anonymous principal), ComfyUI (system stats; nothing queued), Langflow (version: before 1.3.0 critical for CVE-2025-3248, otherwise info; the code endpoint is never called) and the TorchServe management API (model list counted, version from its API description: critical when confirmed older than 0.11, where model registration is always on; high for 0.11+ or an unknown version; nothing registered), NVIDIA Triton (server metadata only; models not listed); storage and analytics: S3-compatible anonymous ListBuckets " +
			"(MinIO), ClickHouse HTTP (SELECT 1 as default), InfluxDB 1.x (SHOW DATABASES), Cassandra (STARTUP → READY), NATS " +
			"(INFO without auth_required; nothing sent), Qdrant (collections counted without an API key; no points or snapshots), Weaviate (schema classes counted; no objects, GraphQL or backups), Chroma (collections counted, v2 then v1 path; no documents), Meilisearch (index count without a key; no documents, keys or dumps), Longhorn (volumes counted through the manager API or UI; names not recorded), Apache Druid (/status, never /status/properties) Celery Flower (task type count, then the UI root only after the API refuses; no tasks read), Apache NiFi (about endpoint, version only) and the Dask dashboard (scheduler class, listen scheme and port and worker count from /json/identity.json; for a plain-TCP scheduler one connect without data to that port on the dashboard's host, never the advertised address); admin endpoints: Envoy admin (/server_info, never /config_dump), istiod debug " +
			"(/debug/registryz), Traefik API, Kong Admin API (endpoint list only, never / or consumers), RedisInsight (build info only, saved databases never listed), Redis Commander (/connections counted; labels and hosts not recorded, no key, export or CLI endpoint), Netdata (agent info; no functions), HAProxy stats, Spring Boot Actuator (/actuator listing only, never /env or /heapdump), " +
			"Kiali (auth strategy only; anonymous reported), the Linkerd proxy admin port, the Prometheus blackbox exporter (landing page only; /probe never called), the Locust web UI (statistics only, runner state recorded; no swarm started), Alertmanager API (receiver names counted, never /api/v2/status) the Prometheus Pushgateway (status only), Grafana Loki (label names counted, no log queries), Grafana Tempo (span attribute names counted, no traces searched), Grafana Mimir / Cortex (label names counted after build info confirms Mimir, no series queried), VictoriaMetrics (single-node index page only; cluster vmselect label names of tenant 0 counted, no series queried), vmagent (index page only; targets, config and push endpoints not requested), Thanos Query (store endpoints counted, no series queried), graphite-web (top-level metric nodes counted, nothing rendered), Grafana Alloy (readiness text only), the Jaeger query API (service names counted, no traces fetched) and Zipkin (health only, storage details not recorded); registries and CI/CD: Gitea / Forgejo / Gogs install pages (form detected, nothing submitted), SonarQube (public status, then one project search counted; no source read), Docker Registry v2 catalog, ChartMuseum (chart count only), Harbor public projects, Nexus, JFrog Artifactory (anonymous repository count; keys not recorded), Argo " +
			"Workflows (workflow list by status code only), Airflow REST API, the Tekton Dashboard, the Argo Rollouts dashboard, the Prefect server (version only), the Temporal Web UI (settings, then namespaces counted only when UI auth is off; no workflows), the Dagster webserver (version only; nothing launched), Metabase (public session properties: setup token present, never recorded), n8n (public front-end settings: owner not yet created), Gotenberg (health only; nothing converted), Mailpit (version and message count; no message listed or read), Open Policy Agent (/v1/config version only; no data or policy read), Chrome DevTools / Node.js and Deno inspector ports (/json/version; browser or runtime version only, nothing opened or evaluated) and Portainer (administrator-exists check only); compute schedulers and document stores: Hadoop YARN ResourceManager " +
			"(cluster info), Spark standalone REST server (status of a non-existent submission), the Spark application UI and History Server (application count only; environment, SQL and logs never fetched), Nomad (ACL token self-lookup), Dkron (agent index on /v1/; version only, no job listed or created), " +
			"CouchDB (_all_dbs, names not recorded), Solr (core status without index details) Selenium Grid (/status), Selenoid (/status slot and browser counts; users and sessions not recorded), Apache Flink (/config), Apache Livy (session count from an empty page; nothing created), Apache Ignite REST (version, then cluster state; no cache read, topology never requested) and Hadoop WebHDFS/HttpFS (root directory status, no names). " +
			"Nothing is ever submitted.",
		Findings: []string{"network.unauth_services.redis", "network.unauth_services.redis_sentinel", "network.unauth_services.memcached", "network.unauth_services.elasticsearch", "network.unauth_services.etcd", "network.unauth_services.kubelet", "network.unauth_services.kubelet_readonly", "network.unauth_services.kubelet_healthz", "network.unauth_services.prometheus", "network.unauth_services.node_exporter", "network.unauth_services.cadvisor", "network.unauth_services.kube_state_metrics", "network.unauth_services.runtime_metrics", "network.unauth_services.postgres", "network.unauth_services.mongodb", "network.unauth_services.mysql", "network.unauth_services.mongo_express", "network.unauth_services.kafka", "network.unauth_services.activemq", "network.unauth_services.zookeeper", "network.unauth_services.rabbitmq", "network.unauth_services.kafka_connect", "network.unauth_services.kafka_rest", "network.unauth_services.schema_registry", "network.unauth_services.pulsar_admin", "network.unauth_services.cruise_control", "network.unauth_services.kafka_ui", "network.unauth_services.akhq", "network.unauth_services.redpanda_console", "network.unauth_services.kafdrop", "network.unauth_services.consul", "network.unauth_services.eureka", "network.unauth_services.nacos", "network.unauth_services.docker_api", "network.unauth_services.grafana", "network.unauth_services.argocd", "network.unauth_services.jenkins", "network.unauth_services.kibana", "network.unauth_services.k8s_dashboard", "network.unauth_services.weave_scope", "network.unauth_services.hubble_ui", "network.unauth_services.ttyd", "network.unauth_services.kube_api_http", "network.unauth_services.fastcgi", "network.unauth_services.vscode_server", "network.unauth_services.pgadmin", "network.unauth_services.phpmyadmin", "network.unauth_services.pgweb", "network.unauth_services.vault", "network.unauth_services.vault_reachable", "network.unauth_services.ollama", "network.unauth_services.open_webui", "network.unauth_services.openai_api", "network.unauth_services.jupyter", "network.unauth_services.ray", "network.unauth_services.mlflow", "network.unauth_services.kubeflow_pipelines", "network.unauth_services.zeppelin", "network.unauth_services.comfyui", "network.unauth_services.langflow_rce", "network.unauth_services.langflow", "network.unauth_services.torchserve", "network.unauth_services.s3_anonymous", "network.unauth_services.clickhouse", "network.unauth_services.influxdb", "network.unauth_services.cassandra", "network.unauth_services.nats", "network.unauth_services.qdrant", "network.unauth_services.weaviate", "network.unauth_services.chroma", "network.unauth_services.meilisearch", "network.unauth_services.longhorn", "network.unauth_services.druid", "network.unauth_services.dask", "network.unauth_services.flower", "network.unauth_services.nifi", "network.unauth_services.envoy_admin", "network.unauth_services.istiod_debug", "network.unauth_services.kiali", "network.unauth_services.traefik_api", "network.unauth_services.kong_admin", "network.unauth_services.redisinsight", "network.unauth_services.redis_commander", "network.unauth_services.netdata", "network.unauth_services.haproxy_stats", "network.unauth_services.spring_actuator", "network.unauth_services.linkerd_admin", "network.unauth_services.blackbox_exporter", "network.unauth_services.locust", "network.unauth_services.alertmanager", "network.unauth_services.pushgateway", "network.unauth_services.loki", "network.unauth_services.tempo", "network.unauth_services.mimir", "network.unauth_services.victoriametrics", "network.unauth_services.vmagent", "network.unauth_services.thanos_query", "network.unauth_services.graphite", "network.unauth_services.alloy", "network.unauth_services.metabase_setup", "network.unauth_services.jaeger", "network.unauth_services.zipkin", "network.unauth_services.gitea_install", "network.unauth_services.sonarqube", "network.unauth_services.docker_registry", "network.unauth_services.chartmuseum", "network.unauth_services.harbor_public", "network.unauth_services.nexus", "network.unauth_services.artifactory", "network.unauth_services.argo_workflows", "network.unauth_services.airflow", "network.unauth_services.tekton_dashboard", "network.unauth_services.argo_rollouts", "network.unauth_services.prefect", "network.unauth_services.temporal_ui", "network.unauth_services.dagster", "network.unauth_services.portainer_uninitialized", "network.unauth_services.yarn", "network.unauth_services.spark_rest", "network.unauth_services.spark_ui", "network.unauth_services.nomad", "network.unauth_services.dkron", "network.unauth_services.couchdb", "network.unauth_services.solr", "network.unauth_services.selenium_grid", "network.unauth_services.selenoid", "network.unauth_services.flink", "network.unauth_services.livy", "network.unauth_services.ignite", "network.unauth_services.webhdfs", "network.unauth_services.reachable", "network.unauth_services.n8n_uninitialized", "network.unauth_services.gotenberg", "network.unauth_services.mailpit", "network.unauth_services.opa", "network.unauth_services.devtools", "network.unauth_services.zookeeper_admin", "network.unauth_services.triton"},
		Fix:      "Turn on authentication on every internal service, and restrict who can reach it with NetworkPolicies; being inside the cluster is not authentication.",
	},
	"network.expect_deny": {
		Min: check.Info, Max: check.High,
		Does: "Opens a TCP connection to each --expect-deny host:port (no data sent). A connection means segmentation is not " +
			"enforced; names that do not resolve are reported so an untested path is not mistaken for a pass. Per port it also " +
			"dials an unroutable documentation address: if that connects too, a transparent proxy or mesh sidecar is intercepting " +
			"the port and the target is reported as untestable rather than open.",
		Findings: []string{"network.expect_deny.connected", "network.expect_deny.unresolved", "network.expect_deny.intercepted"},
		Fix:      "Add or fix the NetworkPolicy (or firewall rule) that should block the path, and check that the CNI enforces NetworkPolicies.",
	},
}

// DocFor returns the catalog entry for a check ID.
func DocFor(id string) (Doc, bool) {
	d, ok := docs[id]
	if !ok {
		return Doc{}, false
	}
	x := details[id]
	d.Why, d.Attack, d.References = x.Why, x.Attack, x.References
	return d, true
}

// SeverityRange renders "high" or "low – critical".
func (d Doc) SeverityRange() string {
	if d.Min == d.Max {
		return d.Min.String()
	}
	return d.Min.String() + " – " + d.Max.String()
}

// WriteCatalogMarkdown writes the check catalog (docs/checks.md) for the
// given checks in registry order.
func WriteCatalogMarkdown(w io.Writer, all []check.Check) error {
	var b strings.Builder
	b.WriteString("# Check catalog\n\n")
	b.WriteString("<!-- Generated by `reachable list --format md > docs/checks.md`. Do not edit by hand. -->\n\n")
	b.WriteString("Every check is read-only: it never writes to the system, never guesses credentials and never prints secret values. ")
	b.WriteString("Finding IDs are stable and can be used in baselines and `--only` / `--skip`.\n\n")
	b.WriteString("| ID | Category | Severity | Title |\n|---|---|---|---|\n")
	for _, c := range all {
		d, ok := DocFor(c.ID())
		if !ok {
			return fmt.Errorf("check %s has no catalog entry", c.ID())
		}
		fmt.Fprintf(&b, "| [`%s`](#%s) | %s | %s | %s |\n", c.ID(), anchor(c.ID()), c.Category(), d.SeverityRange(), c.Title())
	}
	for _, c := range all {
		d, _ := DocFor(c.ID())
		fmt.Fprintf(&b, "\n## %s\n\n", c.ID())
		fmt.Fprintf(&b, "**%s** · category `%s` · severity %s\n\n", c.Title(), c.Category(), d.SeverityRange())
		fmt.Fprintf(&b, "**What it does.** %s\n\n", d.Does)
		b.WriteString("**Findings:** ")
		for i, f := range d.Findings {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "`%s`", f)
		}
		b.WriteString("\n\n")
		if d.Why != "" {
			fmt.Fprintf(&b, "**Why it matters.** %s\n\n", d.Why)
		}
		if d.Attack != "" {
			fmt.Fprintf(&b, "**How attackers use it.** %s\n\n", d.Attack)
		}
		fmt.Fprintf(&b, "**How to fix.** %s\n", d.Fix)
		if len(d.References) > 0 {
			b.WriteString("\n**References:**\n\n")
			for _, r := range d.References {
				fmt.Fprintf(&b, "- <%s>\n", r)
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// anchor mirrors GitHub's heading anchors for a check ID heading.
func anchor(id string) string {
	return strings.ReplaceAll(id, ".", "")
}
