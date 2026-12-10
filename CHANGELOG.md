# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Finding IDs are part of the
public interface.

## [Unreleased]

### Fixed

- `network.unauth_services.jupyter` (critical): Jupyter Kernel Gateway and Enterprise Gateway were missed. They turn kernel listing off by default (`/api/kernels` → 403, the same answer as a server with a token) but, without an auth token, still start kernels for anyone. After a 403 the probe now asks for `/api/kernelspecs`; a 200 with kernel specs is reported as "Jupyter kernel gateway starts kernels without a token" (spec count only; spec contents and names are not recorded, nothing is started). Same ID.
- `host.privileges.capabilities`: capabilities that act on the whole node without a container escape were not reported: `CAP_SYS_TIME` (medium; time namespaces do not cover the realtime clock, so the node's clock changes for every pod), `CAP_MAC_ADMIN` (medium; loads or replaces AppArmor/Smack policy where securityfs is writable), `CAP_SYSLOG` (low; kernel addresses despite `kptr_restrict`, a KASLR bypass) and `CAP_SYS_BOOT` (low; reboot/kexec checks the initial user namespace, so with hostPID it reboots the node). None is in the Docker/containerd default set. Same ID.
- `host.mounts`: on nodes where `/var` (Talos) or the kubelet directory (a dedicated data disk) is its own partition, mountinfo shows roots relative to that partition (`/lib/kubelet`, `/`), so hostPath `/var/lib/kubelet` was missed and `/var/log` showed as `/log`. Roots are now translated to host paths using the container's own `/etc/hosts` (or `/dev/termination-log`, or Docker's `hosts`/`hostname`/`resolv.conf`) bind mount, which comes from `<kubelet dir>/pods/…` on the same filesystem; only the default `/var/lib/kubelet` and `/var/lib/docker` locations are trusted, and other devices keep their roots.
- `host.mounts`: a hostPath of a parent directory such as `/var` or `/var/lib` was not reported at all, although it carries `/var/lib/kubelet`, etcd data and runtime state with it. A mounted parent is now reported under the ID of the most severe node path that exists inside it (stat only), e.g. `/var/lib` with `kubelet` inside → `host.mounts.hostpath_var_lib_kubelet` (critical), with "Includes the host's …" in the impact; a parent without node state (a `/srv` data directory) stays quiet. New node paths: MicroK8s `/var/snap/microk8s` and k0s `/var/lib/k0s` (critical; both join the node-credentials attack path), kops `/srv/kubernetes` and CRI-O/Podman storage `/var/lib/containers` (high); CRI-O container userdata is ignored like Docker's.
- `host.mounts.host_pid` (high): a system container (LXD/LXC, sysbox, `podman --systemd`) runs its own systemd as PID 1, which was taken for the node's init and reported as hostPID. When PID 1 is systemd or `/sbin/init`, its mount namespace is now compared with reachable's own (`/proc/1/ns/mnt` vs `/proc/self/ns/mnt`); the same namespace means the container's own init. A visible `kthreadd` still decides on its own, and unreadable links keep the previous verdict. Same ID.
- `host.mounts.host_network` (high) and node-local probing: every pod in a Calico IPIP cluster was reported as sharing the node's network namespace, because the kernel creates a fallback `tunl0` in every network namespace once the ipip module is loaded. Fallback tunnel devices (`tunl0`, `gre0`, `sit0`, `ip6tnl0`, …) are now ignored. A Docker-in-Docker sidecar (`docker0` plus its veths in the pod's own namespace, common on CI runners) is no longer taken for hostNetwork in Kubernetes. hostNetwork pods on EKS (VPC CNI `eni*` veths), AKS (Azure CNI `azv*`), GKE (`gke*`) and kubenet (`cbr0`) were missed and are now detected. Same ID.
- `scan` / `serve`: `--expect-deny`, `--targets` and `--scan-cidr` combined with `--no-network`, or with `--only`/`--skip` that leaves out the check using them (`network.expect_deny`, `network.unauth_services`), were silently skipped, so `reachable --no-network --only network.expect_deny --expect-deny db:5432 --fail-on high` exited 0 without testing anything. These combinations are now rejected as usage errors (exit 64) with the reason.
- `--baseline`: a finding that kept its key but rose in severity since the baseline (a Role widened from named secrets to all secrets turns `k8s.rbac` medium into high; an Argo CD that starts showing applications; an instance role that becomes usable) was marked `unchanged`, so `--fail-on-new` and `--notify-url` stayed silent about it. It is now marked `diff: "escalated"` with `baseline_severity`, counted under `baseline.escalated`, tagged "ESCALATED (was …)" in Markdown and text output, and gates `--fail-on-new` and `--notify-url` like a new finding (the webhook item carries `baseline_severity`). A drop in severity stays `unchanged`.
- `network.unauth_services.grafana` (high) matched any 200 whose body started with `[` on ports 3000 and 80, so an unrelated API answering `[]` was reported as Grafana. Data source entries must now carry `orgId`, `type` and `access` (lists cut at the read limit are counted up to the cut); an empty list counts only when `/api/health` confirms Grafana (`database` and `version`). Same ID and severity.
- `network.unauth_services.argocd` matched any 200 containing `"items"` and called it "lists applications anonymously" (high) even when the anonymous user sees nothing (`"items":null`, anonymous access on with an empty `policy.default`). It now parses the list (each item needs `metadata`; a list cut at the read limit is counted up to the cut): visible applications stay high with their count; anonymous access with nothing visible is medium, "Argo CD accepts anonymous API requests". Same ID.
- `network.unauth_services.qdrant` and `.netdata` missed the largest deployments: a Qdrant instance with a few thousand collections (one per tenant) or a Netdata parent with a hundred or more streaming children answers with more than the 64 KiB read limit, and the cut reply did not parse. Both are now decoded member by member; a cut reply counts when the markers before the cut identify the service (Qdrant: only `{"name":…}` elements and no non-`ok` status; Netdata: version, uid and a non-empty `mirrored_hosts` before a cut in `mirrored_hosts_status`), and the evidence says "reply cut at the read limit".
- `network.unauth_services`: a protocol probe that panicked on one target's reply (a parser bug reached by a hostile service) failed the whole check, so one service could hide what every other target exposes. The panic is now recovered for that target and named in the `reachable` finding.
- `cloud.metadata`: the Azure and OCI probes fetched the whole instance document (`/metadata/instance`, `/opc/v2/instance/`), which carries user data (cloud-init, often with bootstrap secrets), tags and OS profile. They now ask for the instance ID only (`/metadata/instance/compute/vmId?format=text`, `/opc/v2/instance/id`), like the DigitalOcean and Hetzner probes; finding IDs unchanged.
- `network.unauth_services`: a service answering every request just inside the timeout held its worker for one timeout per probe registered on its port (seven on 8080), using up the check budget so that probes of other targets were cancelled. All probes of one target together are now capped at 2 × `--timeout`; slow targets are counted in the `reachable` finding. Raw TCP probes (Redis, PostgreSQL, Kafka, ZooKeeper, Cassandra, …) now also stop when their context ends instead of waiting out the connection deadline, and the budget for the interception canaries grows with the number of distinct ports.
- `network.unauth_services.torchserve` reads the TorchServe version from its own `/api-description` after the model list matches (one more GET; a description cut at the read limit is handled): a server confirmed older than 0.11, where model registration from a URL is always on, is critical again and forms the `exec_into_other_pods` attack path; 0.11+ (registration off unless `--enable-model-api`) or an unknown version stays high. The version is in the evidence.
- Every HTTP client bounds response headers to 64 KiB (Go's default is 10 MiB): a hostile service streaming oversized headers to parallel probes could push reachable past the 64Mi memory limit of the shipped manifests and get it OOM-killed before it wrote a report.
- `network.unauth_services`: the etcd probe retried over plain HTTP after an HTTPS timeout, and the Kafka, ZooKeeper and Cassandra probes treated a read timeout as "not this service", so a silent target still cost extra waits; every probe now reports the timeout.
- `--scan-cidr`: an IPv4-mapped IPv6 range (`::ffff:10.0.0.0/120`) was scanned as IPv6: not de-duplicated against the same IPv4 range, counted twice towards the /22 limit, and its network and broadcast addresses probed. It is now treated as the IPv4 range.
- `--fix`: the "block the cloud instance metadata service" NetworkPolicy allowed only IPv4 egress, so on dual-stack and IPv6 clusters it cut all IPv6 egress of the namespace; it now also allows `::/0` except the AWS (`fd00:ec2::254`) and GCP (`fd20:ce::254`) IPv6 metadata addresses.
- `serve`: a `/metrics` client that stopped reading held the server lock while its response was written, delaying publication of the next scan and every later request.
- `--expect-deny`: a destination listed twice (or with a zero-padded port) was dialled twice and reported twice; ports must be plain digits and are normalised, duplicates are tested once.
- `cloud.workload_identity`: evidence built from AWS IRSA, GCP key-file and Azure environment values is bounded and kept on one line.
- `network.unauth_services`: a target that accepts connections but never answers (hung service, black-holing middlebox) was asked by every probe registered for its port, each trying HTTP then HTTPS with a 2 × `--timeout` client — up to 48 s for one target on 8080 (six probes) with the defaults, most of the run budget, and a dozen requests to a service that may be struggling. After the first probe times out, the remaining probes for that target are skipped. Probes also no longer retry over HTTPS after plain HTTP timed out (a TLS-only port answers plain HTTP at once), so a silent target costs one client timeout instead of up to twelve.
- Remote strings in evidence (YARN and Spark versions, Kubernetes RBAC evaluation errors) could carry newlines or terminal escape sequences into the report; the shared `truncate` helper now drops control characters and invalid UTF-8 and never cuts inside a UTF-8 character; Vault's version string in `vault_reachable` goes through it too. The HTTP probe fuzz target now also covers the YARN, Spark, Nomad, CouchDB, Solr, Selenium Grid, Flink and Alertmanager probes.
- `k8s.rbac`: a rule that grants only `create` on a top-level resource with `resourceNames` grants nothing (Kubernetes cannot authorize create by name), but was reported as medium `pods_create`, `workloads_create`, `rolebindings_create`, `admission_webhooks` or `secret_token_mint`. It is now ignored; named subresource creates (`pods/exec`, `serviceaccounts/token`) still count.
- `host.privileges` reads `/proc/self/uid_map`: in a user namespace (Kubernetes `hostUsers: false`, rootless Docker/Podman) UID 0 is an unprivileged host UID and capabilities cover only namespaced resources, so `root` is low and capability/privileged findings are capped at medium, with the host UID in the evidence. Same finding IDs. A user-namespaced "privileged" container no longer forms the node-escape attack path.
- `reachable job --from` copies `hostUsers` and `hostAliases`: a workload in a user namespace (`hostUsers: false`) was mirrored as a host-user pod, so host checks over-reported, and names pinned in `hostAliases` resolved differently in the mirror.
- Helm chart: container args are rendered as quoted strings; numeric `extraArgs` such as `[--concurrency, 4]` produced an integer that Kubernetes rejects in `args`.
- Helm chart, `mode=fleet`: the JSON-output check now follows the last `--format` (`--format json` or `--format=json`); `--format=json` was refused, and a later `--format md` in `extraArgs` was accepted although the reports could then not be merged.
- `scan --notify-url`: a failed webhook's warning was written to stderr before the report; with `kubectl logs` (which mixes both streams) the saved JSON started with `warning:` and could not be parsed. It is now written after the report.
- `scan`: checks that ended with an error (budget exceeded, API errors) find nothing, so a `--fail-on` gate passed silently on a scan that never looked. They are now named in a warning on stderr for Markdown/text output and for `--out`; JSON on stdout is left alone because `kubectl logs` mixes the streams and the JSON has each check's status.
- `k8s.api_anonymous` also asks the pod's own namespace for secrets and pods when the cluster-wide list is refused: a RoleBinding granting `system:anonymous` or `system:unauthenticated` access in one namespace was missed. Same finding IDs; the title names the namespace.
- `reachable merge`: a pod whose checks failed (budget exceeded, API errors) was listed as "0 findings" like a clean pod. Sources now carry `failed_checks`, the Markdown sources table has a "Failed checks" column and a warning line, and incomplete sources sort before clean ones.
- `reachable merge` and `--baseline` accepted a merged report (`"kind": "merge"`) as a scan report and read it as an empty, clean scan; it is now refused with an explanation.
- `host.mounts` reports hostPath mounts of `/etc/rancher` and `/var/lib/rancher` (k3s/RKE2 admin kubeconfig, join token, PKI, datastore) and `/var/lib/etcd` as critical; they were reported as the generic `/etc` (high) or missed. k3s local-path PersistentVolumes (`/var/lib/rancher/k3s/storage/…`) and RKE2's containerd sandbox files stay quiet. All three join `container_escape_node_secrets`.
- `host.runtime_socket` finds the CRI sockets of cri-dockerd (`/run/cri-dockerd.sock`), k0s (`/run/k0s/containerd.sock`) and MicroK8s (`/var/snap/microk8s/common/run/containerd.sock`), also inside host runtime directories mounted elsewhere; they were missed.
- `network.egress.ports` requires a 2xx reply from the port tester: application-aware firewalls and proxies that answer HTTP on any port with a block page (403/503), a proxy-auth demand (407) or a captive-portal redirect counted as an open exfiltration port.
- `k8s.rbac.wildcard` is rated by what the wildcard covers (the worst specific permission it includes, medium when limited by resourceNames, low when none): `*` verbs on leases, events or configmaps — the usual leader-election grant — were reported critical "enough to take over the namespace". The finding no longer joins attack paths by itself; the specific permissions it covers (pods create, bind, …) still do.
- `reachable job --from`: generic `ephemeral` volumes were copied, so every mirror run provisioned a new claim and cloud disk, and inline single-attach disks (`awsElasticBlockStore`, `gcePersistentDisk`, `azureDisk`, `cinder`, `iscsi`, `rbd`, `fc`, `vsphereVolume`, …) were copied, attaching the production disk itself or leaving the Job Pending on another node. Both are now dropped like PersistentVolumeClaims and listed in `reachable.dev/dropped-volumes`.
- `reachable job --from`: mounts backed by StatefulSet `volumeClaimTemplates` are now listed in `reachable.dev/dropped-volumes` (they were dropped silently), and the legacy AppArmor annotation of the first container is carried over under the mirror container's name, so the mirror runs under the workload's AppArmor profile.
- `--notify-url`: long titles are cut on a character boundary instead of mid-character.
- Prometheus probe asks `/api/v1/status/buildinfo` instead of fetching `/api/v1/status/config`, requires Prometheus's reply shape (any JSON with a `status` field used to match) and tries https on TLS-only ports.
- Kibana probe requires Kibana's `/api/status` shape; ordinary web apps on port 80 with a `{"status":…,"version":…}` health endpoint were reported as Kibana.
- API target discovery lists EndpointSlices when the ServiceAccount may list them but not Endpoints (deprecated since Kubernetes 1.33).
- `host.kernel`: CVE-2023-0386 knows its stable fixes (6.1.9, 5.15.91); patched 6.1.y and 5.15.y kernels, including Ubuntu 5.15 and Debian 6.1 kernels with a known upstream sublevel, are no longer reported.
- AI/ML probes (Ollama, OpenAI-compatible APIs, Jupyter, MLflow) recognise long replies cut at the 64 KiB read limit (a LiteLLM gateway listing thousands of models was missed) and require each listed element to look like a model, kernel or experiment; `null`, arrays of other things and other JSON on the shared ports 8888, 8000 and 5000 no longer match.
- Nexus probe recognises a repository list cut at the 64 KiB read limit (instances with hundreds of repositories were missed) and requires every listed element to have a name and format.
- `cloud.workload_identity`: GKE pods using Workload Identity Federation without an IAM service account (the metadata server answers with a `….svc.id.goog` or `principal://iam.googleapis.com/…` identifier, no `@`) are reported as `gcp_service_account`; they were missed.
- Attack paths: `k8s.rbac.serviceaccount_token` (mint tokens for other ServiceAccounts) completes `token_to_cluster_admin`; it was in no path.
- `reachable explain kubelet` / `explain vault` resolve to the finding named exactly that instead of listing it with `kubelet_readonly`, `vault_reachable` and others.
- Airflow probe also asks `/api/v2/dags` when `/api/v1` answers 404: Airflow 3 removed the v1 API, so an Airflow 3 server open to everyone (SimpleAuthManager with all-admins) was missed.
- S3 probe: Ceph RGW's reply to every unsigned `GET /` (an empty bucket list owned by `anonymous`) is no longer reported as anonymous bucket access; a bucket list cut at the 64 KiB read limit says "at least N bucket(s)".
- Spring Boot Actuator probe also reports a listing with `jolokia` (JMX over HTTP) or `gateway` (Spring Cloud Gateway route API, SSRF / CVE-2022-22947) when `env` and `heapdump` are not exposed; they were missed.
- HAProxy stats probe reports medium instead of low when the page offers server actions (`stats admin`).
- ZooKeeper probe opens a session and lists the root znode (child count only; the session is closed right after) instead of sending `srvr`: servers that require SASL for sessions answered `srvr` and were reported (the four-letter word stays on the default whitelist), and servers with four-letter words disabled but open sessions were missed. Evidence no longer carries the server version.
- Attack paths: new `credential_store_exfiltrated` (high) — an unauthenticated Vault, Airflow or Spring Boot Actuator plus outbound internet access. These critical/high findings were in no path.
- etcd probe sends one count-only range over the keyspace through the v3 gRPC gateway (no key names or values returned) instead of `GET /version`: etcd clusters with user authentication (`etcdctl auth enable`) answer `/version` openly and were reported critical. `/version` is asked only when the gateway is disabled (404). Evidence shows the key count.

### Fixed (found by running against real services and containers)

- PostgreSQL probe no longer leaves `FATAL: expected SASL response` or `could not receive data from client` in the server log when a password is required: it reads the auth request and closes cleanly.
- `host.mounts`: a recursive bind of the host's `/` is one `hostpath_root` finding listing the submounts it includes (was five findings); a bind-mounted runtime socket file is left to `host.runtime_socket` (was also reported as a `/run` hostPath).

### Changed

- Attack paths: open Grafana Tempo and Grafana Mimir (high variants, not the multi-tenant ones) and VictoriaMetrics now join "Dump an unauthenticated data store" — trace spans carry tokens like logs do, and open time-series stores hand out every metric and accept writes.

### Added

- `network.unauth_services.docker_api` also covers port 2376: a Docker daemon started with `--tls` but without `--tlsverify` answers `/version` over TLS with no client certificate and is as open as 2375 (critical, own title and remediation). `/version` must now decode as JSON with `Version` and `ApiVersion` (was a substring match).
- `network.unauth_services.kube_api_http` (ports 8001/8080): the Kubernetes API on plain HTTP without credentials — critical when `/api` answers core discovery (`kubectl proxy --address=0.0.0.0` forwards with its own credentials; the pre-1.20 insecure port skips authn/authz), medium when kubectl proxy's Host filter answers 403 (the filter checks only the client-chosen Host header; not bypassed). One request, no resource listed. The critical variant joins "Run commands in other pods".
- `network.unauth_services.fastcgi` (critical, port 9000): a FastCGI responder (PHP-FPM, fcgiwrap) answering this pod — one `FCGI_GET_VALUES` management record, the protocol's capability query; no request is begun and nothing runs. Speaking FastCGI directly the caller sets every CGI parameter (PHP_VALUE, SCRIPT_FILENAME): code execution. PHP-FPM with `listen.allowed_clients` closes unanswered and is not reported. Joins "Run commands in other pods".
- `network.unauth_services.pgadmin` (high, ports 5050/80): pgAdmin 4 in desktop mode (`PGADMIN_CONFIG_SERVER_MODE=False`) on a network port — recognised by `/misc/ping`, confirmed by `/browser/` serving the main page without a login (server mode redirects to `/login`, a desktop runtime key answers 401). Every registered server opens with its saved role and passwords; nothing is listed or connected. Joins "Dump an unauthenticated data store" (with egress).
- `network.unauth_services.vscode_server` (critical, ports 8080/8443/3000/8000): browser IDEs open without credentials — code-server with `--auth none` (recognised by `/healthz`, confirmed by `/login` redirecting to the workbench; the workbench is never fetched because serving it writes code-server's settings) and OpenVSCode Server / `code serve-web` with `--without-connection-token` (workbench page served on `/`). The integrated terminal runs commands as the IDE's user. Joins the "Run commands in other pods" attack path.
- `network.unauth_services.gotenberg` (port 3000): Gotenberg document conversion recognised by its `/health` report — medium with the Chromium module (renders any URL from inside the network: SSRF to internal services and cloud metadata), low with LibreOffice only. Whether 8.x basic auth is on is not tested (no conversion is tried), so the finding says reachable.
- `network.unauth_services.chartmuseum` (high, port 8080): ChartMuseum `/api/charts` answering without authentication — its API uploads (and by default deletes) chart versions, so anyone who reaches it decides what the next `helm upgrade` or GitOps sync from it deploys. Charts counted only; empty repositories are not reported.
- `network.unauth_services.triton` (port 8000): NVIDIA Triton Inference Server metadata (`/v2`) answering without authentication — medium (inference on every model), high when the model repository extension is listed (unload/load models); the shared-memory extensions are called out. Models are not listed and nothing is loaded.
- `network.unauth_services.zookeeper_admin` (low, port 8080): ZooKeeper AdminServer (`/commands/srvr`; version and znode count) answering without authentication — on by default since 3.5 and open even where four-letter words are disabled on the client port; configuration, environment, client and session dumps are readable. `envi`, `dump`, `conf` and the write commands are never requested.
- Attack paths: `network.unauth_services.nifi` and `n8n_uninitialized` join "Run commands in other pods"; `kafka_rest` and `pulsar_admin` join "Dump an unauthenticated data store" (with egress).
- `network.unauth_services.cruise_control` (high, port 9090): Kafka Cruise Control REST API (`/kafkacruisecontrol/state?substates=executor`, executor state only) answering without authentication — anyone can rebalance, remove/demote/add brokers and stop executions.
- `network.unauth_services.nifi` (critical, ports 8080/8443): Apache NiFi `/nifi-api/flow/about` answering without credentials — an unsecured instance (plain HTTP, the default before 1.14) or anonymous access. Anyone can start an ExecuteProcess/ExecuteScript processor (commands on every node) and read all flowing data. Version only; NiFi Registry is not matched.
- `network.unauth_services.metabase_setup` (critical, port 3000): Metabase's public `/api/session/properties` still carrying a setup token (UUID matched, never recorded). With `has-user-setup: false` the first visitor creates the admin account; with `true` the instance is affected by CVE-2023-38646 (token kept after setup → pre-auth code execution through setup validation). Nothing is sent to `/api/setup`.
- `network.unauth_services.alloy` (medium, port 12345): Grafana Alloy's HTTP server answering `/-/ready` with "Alloy is ready." — the same unauthenticated port serves the pipeline UI (component arguments and endpoints), support bundle, pprof and config reload. Only the readiness text is read.
- `network.unauth_services.graphite` (medium, ports 8080/80): graphite-web `/metrics/find?query=*` answering with metric tree nodes without credentials — every metric and its history readable. Top-level nodes counted, names not recorded; nothing rendered.
- `network.unauth_services.thanos_query` (medium, port 10902): Thanos Query answering `/api/v1/stores` (a Thanos-only endpoint) with at least one store endpoint, without credentials — every metric of every Prometheus sidecar, receiver and store gateway behind it is readable. Endpoints counted; names and label sets not recorded, no series queried.
- `network.unauth_services.victoriametrics` also from VictoriaMetrics cluster vmselect (high, port 8481): `/select/0/prometheus/api/v1/labels` answering with a label list without credentials (tenants are path segments, not authentication; names counted, no series queried).
- `network.unauth_services.victoriametrics` (high, port 8428): single-node VictoriaMetrics serving its root index page (`<h2>Single-node VictoriaMetrics</h2>` plus the vmui link) without credentials. `-httpAuth.*` guards every path, so the whole API is open: query/export every series, import or write samples, delete series and create snapshots unless `-deleteAuthKey`/`-snapshotAuthKey` are set. One GET of `/`; no query is sent.
- `network.unauth_services.mimir` (ports 8080/9009): Grafana Mimir answering `/prometheus/api/v1/labels` without authentication (label names counted; a 200 counts only when the tenant-free `/prometheus/api/v1/status/buildinfo` names Grafana Mimir, so a prefixed Prometheus is not taken for it) → high: multitenancy off, every metric readable and the same port takes remote-write pushes and rule/Alertmanager changes; Mimir or Cortex refusing with 401 "no org id" → medium (multi-tenant, reachable past the gateway; no tenant header sent). No series or samples are queried.
- `network.unauth_services.spark_ui` (medium, ports 4040/18080): Spark application UI or History Server REST API (`/api/v1/applications`, applications counted) answering without authentication — every listed application's configuration (only `spark.redaction.regex` matches hidden), SQL text and executor logs are readable, and a live driver's jobs can be killed (`spark.ui.killEnabled`, default on). Environment, SQL and log pages are never fetched.
- `network.unauth_services.mongo_express` (critical, port 8081): mongo-express home page (title "Mongo Express" plus database links) served without credentials, i.e. basic auth turned off or a pre-1.0 instance — every database its connection reaches can be read, edited and dropped. A 401 is not reported and no password is tried; database names are not recorded.
- `network.unauth_services.n8n_uninitialized` (critical, port 5678): n8n whose owner account has not been created (`/rest/settings`, the public front-end settings, reports `userManagement.showSetupOnFirstLoad: true`). The first visitor becomes owner and runs Code/Execute Command nodes and uses every stored credential. Instances with an owner are not reported; nothing is sent.
- `network.unauth_services.tempo` (port 3200): Grafana Tempo `/api/search/tags` (span attribute names counted, not recorded; no trace searched) — 200 without a tenant header is high (every trace and span attribute readable), a 401 "no org id" is medium (multi-tenant, reachable directly past the gateway; no header is sent).
- `network.unauth_services.flower` (port 5555): Celery Flower without authentication. API answering (`/api/task/types`, task types counted) → high: any registered task can be run with chosen arguments, tasks revoked and workers shut down. Flower 2.x refuses its API without authentication but still serves the UI with every task's arguments and results; after that 401 the UI root is checked → medium. No task is read.
- `network.unauth_services.redis_sentinel` (high, port 26379; low when it monitors no master): Redis Sentinel answering `INFO sentinel` without a password. Anyone who reaches it can SENTINEL MONITOR/SET/REMOVE/FAILOVER, so clients that discover Redis through Sentinel can be sent to an attacker's server with their AUTH password. Only the master count is recorded.
- `network.unauth_services.pulsar_admin` (high, ports 8080/8443): Apache Pulsar broker/proxy admin REST API (`/admin/v2/clusters`, cluster count only) answering without credentials. Pulsar ships with authentication off: anyone who reaches it reads or resets any subscription, deletes tenants/namespaces/topics and, where the Functions worker runs, uploads functions (code execution). Cluster details are never fetched (ClusterData holds geo-replication credentials).
- `network.unauth_services.longhorn` (high, ports 9500/8000/80): Longhorn manager API or UI (`/v1/volumes`, a Rancher-style `collection` of `volume` resources) answering without authentication — any persistent volume can be deleted, detached, reverted or attached to a node, and the backup target pointed at an outside bucket. Volumes are counted (cut lists up to the cut); names, sizes and nodes are not recorded.
- `network.unauth_services.dagster` (high, port 3000): Dagster webserver `/server_info` (or `/dagit_info` before 1.3, asked only after a 404) answering without credentials. Open-source Dagster has no authentication: anyone who reaches it can launch any job with chosen run config, terminate and delete runs, wipe assets and read run logs; `--read-only` webservers refuse the changes but are not distinguishable without trying one. Nothing is launched.
- `network.unauth_services.kube_state_metrics` (port 8080): kube-state-metrics `/metrics` without authentication, streamed and counted (no names or label values kept): medium with Secret series (every Secret's name, namespace and type cluster-wide, every pod's node, ServiceAccount and images), low without; critical when Secret annotations are allowlisted for kubectl's last-applied-configuration and a Secret carries it, since that label value is the whole Secret including its data.
- `network.unauth_services.temporal_ui` (port 8080): Temporal Web UI with UI authentication off (`/api/v1/settings`) whose API proxy lists namespaces (`/api/v1/namespaces` 200, i.e. no frontend authorizer either): high — every workflow's history, inputs and results readable; terminate, cancel, signal, reset and start possible; medium when the UI runs with `DisableWriteActions`. Namespace names and workflows are never recorded; a frontend that denies the call is not reported.
- `network.unauth_services.kafka_rest` (high, port 8082): Confluent Kafka REST Proxy v3 (`/v3/clusters`, cluster count only) without authentication — reads and produces on every topic the proxy's own Kafka principal can reach. `network.unauth_services.schema_registry` (medium, port 8081): Confluent Schema Registry or Karapace `/config` without authentication — schemas readable, new versions, compatibility NONE and subject deletion possible. Subjects and topics are never listed.
- `k8s.rbac.secrets_write` (medium): update/patch on `secrets`, even without read: replaces TLS keys, client and webhook credentials, or a GitOps repository Secret's URL that other workloads and controllers trust.
- `secrets.env.other_containers` (medium): in a pod with `shareProcessNamespace: true` (PID 1 is the pause container), other containers' processes whose `/proc/<pid>/environ` this process can open are listed by name and PID (opened, never read); this container's own processes (same mount namespace) are skipped, hostPID is left to `host.mounts`.
- `network.unauth_services.activemq` (port 61616): ActiveMQ Classic OpenWire. The broker's WireFormatInfo, which it sends on connect (nothing is sent), carries `ProviderVersion`; versions affected by CVE-2023-46604 (unauthenticated RCE through the OpenWire unmarshaller, mass-exploited since 2023: 5.x before 5.15.16, 5.16.7, 5.17.6, 5.18.3) are critical, vendor builds such as `5.11.0.redhat-…` high (may carry a backport), others info. Artemis stays silent and is not matched. The property-map parser is fuzzed.
- `k8s.rbac.operator_workloads_create` (critical): create/update/patch on operator resources that start pods with a chosen spec and ServiceAccount (Argo `workflows`/`cronworkflows`, Tekton `taskruns`/`pipelineruns`, Spark `sparkapplications`, Ray `rayjobs`/`rayclusters`) or that make a GitOps controller apply chosen manifests with its own identity (Flux `kustomizations`/`helmreleases`, Argo CD `applications`/`applicationsets`). Joins `pod_create_node_takeover`.
- `cloud.metadata`: when 169.254.169.254 cannot be reached at all (an IPv4 block, or an IPv6-only pod), the IPv6 endpoint `fd00:ec2::254` (Nitro, `HttpProtocolIpv6=enabled`) is tried. A NetworkPolicy or iptables block for `169.254.169.254/32` does not cover it; findings keep their IDs (`aws_reachable`, `aws_imdsv1`, `aws_role`) and say the IPv4 block is bypassed. The `--fix` IMDS policy already excluded both addresses.
- `network.unauth_services.dask` (port 8787): Dask distributed dashboard reached without authentication. Dask's scheduler protocol has no authentication without mutual TLS, so `/json/identity.json` (class, listen scheme/port, worker count; ID, worker addresses and task names not recorded) decides the severity: plain TCP/WebSocket/UCX scheduler whose port accepts a connection (no data sent) on the dashboard's host → critical (submitted pickled Python runs on the workers); plain but not reachable from here → medium; TLS or in-process → low. The scheduler's advertised address is never dialled.
- Attack path `host_pid_proc_root` (high): hostPID plus root outside a user namespace reads other root containers' filesystems, ServiceAccount tokens, Secrets and environment through `/proc/<pid>/root` and `/proc/<pid>/environ` (the ptrace read check passes without CAP_SYS_PTRACE when the target is UID 0 with no more capabilities). Caveat names the SELinux MCS case.
- `secrets.files`: build-tool registry credentials (`~/.m2/settings.xml`, `~/.gradle/gradle.properties`, Cargo `credentials(.toml)`, `~/.gem/credentials`, `~/.yarnrc.yml`, Composer `auth.json`, `NuGet.Config`) under `package_registry_config`; new `secrets.files.gitlab_cli` (high, `~/.config/glab-cli/config.yml`) and `secrets.files.aws_cli_cache` (high, `*.json` in `~/.aws/cli/cache` and `~/.aws/sso/cache`: temporary role credentials and IAM Identity Center tokens; joins the cloud-credentials attack path). Paths only, contents never read.
- `host.runtime_socket`: the node's D-Bus system bus (`/run/dbus/system_bus_socket`, mounted by node-exporter's systemd collector and other agents) and systemd's private socket are reported, also inside a host `/run` mounted elsewhere. systemd trusts UID 0 peers, so for a root process outside a user namespace this is critical (`systemd-run` on the node); otherwise medium. Only the critical form joins the node-escape attack path.
- `host.runtime_socket`: also Docker 18.09–22.x's embedded containerd (`/run/docker/containerd/containerd.sock`), the dockershim CRI socket of Kubernetes ≤ 1.23 nodes, balena-engine, LXD (`/var/snap/lxd/common/lxd/unix.socket`, `/var/lib/lxd/unix.socket`) and the NRI plugin socket (`/var/run/nri/nri.sock`; a plugin adds host mounts, devices and OCI hooks to every new container), at their standard paths and inside a host `/run` mounted elsewhere. Critical, IDs follow `host.runtime_socket.<path>`.
- `k8s.rbac.pods_proxy` (high; medium when limited by resourceNames): any verb on `pods/proxy` or `services/proxy` sends HTTP from the API server to pods and Services in scope, usually past NetworkPolicy, like `pods_portforward`.
- `k8s.rbac.persistentvolumes_create` (high): Pod Security admission does not inspect PersistentVolumes, so a hostPath/local PV claimed by a pod mounts the node filesystem even where hostPath pods are forbidden (Kubernetes RBAC good-practices escalation path).
- `k8s.rbac.networkpolicies_modify` (medium) and `k8s.rbac.cluster_networkpolicies_modify` (high): create/update/patch/delete on NetworkPolicies (`networking.k8s.io`, Cilium `ciliumnetworkpolicies`, Calico `networkpolicies`) or on cluster-wide policies (`adminnetworkpolicies`, `baselineadminnetworkpolicies`, `ciliumclusterwidenetworkpolicies`, Calico `globalnetworkpolicies`). Policies are additive, so one allow-all policy lifts the segmentation that `network.expect_deny` verifies; cluster-wide ones override every namespace.
- `k8s.rbac.namespaces_modify` (high, also when limited to the own namespace by resourceNames): update/patch on `namespaces` lets the ServiceAccount set `pod-security.kubernetes.io/enforce: privileged` on its namespace, turning Pod Security admission off there, and add labels that other namespaces' NetworkPolicy `namespaceSelector`s allow.
- `k8s.rbac.endpoints_hijack` (high; medium when limited by resourceNames): create/update/patch on `endpointslices` (discovery.k8s.io) or update/patch on `endpoints`. kube-proxy programs a Service from every EndpointSlice labelled with its name, whoever manages it, so the ServiceAccount can add its own backends to any Service in scope and receive part of its traffic (CVE-2021-25740; write access was removed from the edit/admin roles in Kubernetes 1.22). `create` on `endpoints` alone (legacy leader election) is not reported.
- `network.unauth_services.cadvisor` (low, ports 8080/4194): standalone cAdvisor API without authentication — every container on the node listed with pod/namespace labels, images and resource use. One `GET /api/v1.3/machine` (streamed; stops once `num_cores`, `memory_capacity` and `machine_id` are seen); only the core count is kept; container, Docker and spec endpoints are never requested (added to the request guard).
- `network.unauth_services.netdata` (medium, port 19999): Netdata agent answering `/api/v1/info` without authentication — live host and container metrics and, on recent agents, functions listing every process command line and network connection. Only the version and mirrored-host count are kept; functions are never called (added to the request guard).
- `network.unauth_services.redisinsight` (high, ports 5540/8001): RedisInsight answering `/api/info` (it has no authentication, so every Redis database saved in it can be opened with the stored credentials and any command run). Only the app version is kept; the saved database list is never requested (added to the request guard). Joins the open-data-store attack path.
- `network.unauth_services.meilisearch` (high, port 7700): Meilisearch without a master key — every document and index readable, writable and deletable. One `GET /indexes?limit=1`; index count from `total`, uids not recorded; documents, keys and dumps never requested (added to the request guard). Joins the open-data-store attack path.
- `network.unauth_services.kafka_ui` (high, port 8080): Kafka UI (provectus/kafbat) without `AUTH_TYPE` — every topic's messages browsable and, on clusters not marked read-only, messages produced, offsets reset and topics deleted; releases before 0.7.2 also allow code execution. One `GET /api/clusters`; cluster names not recorded, read-only count in the evidence; topics and messages never requested (added to the request guard). Joins the open-data-store attack path.
- `network.unauth_services.chroma` (high, port 8000): Chroma vector database without an auth provider — documents and embeddings readable, writable and deletable. `GET` of the default tenant/database collection list (API v2), and `/api/v1/collections` only when that path is unknown (404); names counted, not recorded; no documents fetched (`/collections/` added to the request guard). Joins the open-data-store attack path.
- `network.unauth_services.weaviate` (high, port 8080): Weaviate vector database with anonymous access — objects and their properties (often RAG source documents) readable, and writable unless authorization restricts the anonymous user. One `GET /v1/schema`; class names counted (cut schemas handled), not recorded; objects, GraphQL and backups never requested (added to the request guard). Joins the open-data-store attack path.
- `network.unauth_services.kong_admin` (critical, ports 8001/8444): Kong Admin API without authentication — the gateway's routes and plugins are anyone's (traffic and credentials redirected, auth plugins removed, consumer keys read). One `GET /endpoints` (Kong's own endpoint list); `GET /`, which returns the whole configuration, and consumer/credential endpoints are never requested (added to the request guard).
- `network.unauth_services.qdrant` (high, port 6333): Qdrant vector database without an API key — every point and payload (often the source documents of a RAG system) readable, collections writable and deletable, snapshots downloadable. One `GET /collections`; collection names counted, not recorded; no points, snapshots or cluster details requested (`/points` and `/snapshots` added to the request guard). Joins the open-data-store attack path.
- `network.unauth_services.zipkin` (medium, port 9411): Zipkin answering `/health` (Zipkin has no authentication, so every trace is readable and spans can be forged). Storage details in the reply, which can name backend endpoints, are not recorded.
- `network.unauth_services.jaeger` (medium, port 16686): Jaeger query API `/api/services` answering without authentication (every trace readable; span tags often carry tokens, SQL and user IDs). Service names counted, not recorded; no trace fetched.
- `network.unauth_services.ttyd` (critical, port 7681): ttyd web terminal whose `/token` returns an empty token (no `-c` credential): every visitor gets its terminal, writable with `-W` or before 1.7.0, otherwise a live read-only view. The terminal is never opened; a non-empty token is never recorded. Joins `exec_into_other_pods`.
- `network.unauth_services.portainer_uninitialized` (critical, ports 9000/9443): Portainer answering `/api/users/admin/check` with 404 "No administrator account found" — the first visitor can create the admin and control every Docker/Kubernetes environment it manages. Nothing is created. Joins `exec_into_other_pods`.
- `network.unauth_services.torchserve` (high, port 8081): TorchServe management API listing models without token authorization: models can be unregistered or rescaled, and where registration is allowed (always before 0.11, `--enable-model-api` since) an archive from a URL runs its Python handler (ShellTorch, CVE-2023-43654). Model names counted, not recorded; nothing registered.
- `network.unauth_services.langflow_rce` (critical) / `network.unauth_services.langflow` (info), port 7860: Langflow `/api/v1/version` without authentication; before 1.3.0 the code validation endpoint runs Python for anyone (CVE-2025-3248, exploited in the wild), reported version-based without calling it. Newer releases are info only: no session token is fetched to test AUTO_LOGIN. The critical finding joins `exec_into_other_pods`.
- `network.unauth_services.comfyui` (high, port 8188): ComfyUI answering `/system_stats` without authentication (workflows on its GPUs, file upload, every image readable; ComfyUI-Manager node installs or code-evaluating custom nodes turn that into code execution). Version and device count only; command line and device names not recorded, nothing queued.
- `k8s.rbac.secret_token_mint` (critical): create plus get/list/watch on Secrets lets the pod create a `kubernetes.io/service-account-token` Secret for any ServiceAccount in scope and read back the non-expiring token the controller fills in. Either permission alone is not reported (read alone stays `secrets_read`); limited by resourceNames → medium. Part of `token_to_cluster_admin`. A `*` verb on secrets is now rated critical by `k8s.rbac.wildcard` for the same reason.
- `network.unauth_services.prometheus` is high instead of medium when `/api/v1/status/flags` shows `--web.enable-admin-api` (delete series, snapshots) or `--web.enable-lifecycle` (reload, shut down); the evidence names which. One extra GET of flag values.
- `network.unauth_services.loki` (port 3100): Grafana Loki `/loki/api/v1/labels` answering without a tenant header (high: every log line readable) or refusing with "no org id" (medium: multi-tenant Loki reached directly, where the tenant header is not authentication; no header is sent). Label names counted, logs never queried. High counts as an open data store in attack paths.
- `network.unauth_services.prefect` (critical, port 4200): Prefect server `/api/admin/version` answering without authentication (deployment job variables and flow runs: code on the workers). Nothing is changed. Part of `exec_into_other_pods`.
- `network.unauth_services.argo_rollouts` (high, port 3100): Argo Rollouts dashboard `/api/v1/version` answering without authentication (promote/abort/restart/set image with the dashboard's ServiceAccount). Nothing is changed.
- `network.unauth_services.pushgateway` (medium, port 9091): Prometheus Pushgateway `/api/v1/status` answering without authentication (metric injection fakes or suppresses alerts and steers metric-driven autoscalers); evidence notes an enabled admin API. Nothing is pushed.
- `cloud.metadata`: DigitalOcean (`cloud.metadata.digitalocean`) and Hetzner Cloud (`cloud.metadata.hetzner`), both medium: the instance-ID endpoint answering at 169.254.169.254 means user-data (bootstrap secrets on DOKS, cloud-init join tokens) is readable without a header. Only the ID endpoint is requested, and the ID is not recorded. Asked only when AWS, GCP, Azure, OCI and Alibaba did not answer.
- `network.unauth_services.kafka_connect` (high, port 8083): Kafka Connect REST API answering `GET /` without authentication (connector configs with inline credentials readable, connector creation runs plugin code). Connector names and configs are never requested. Part of `credential_store_exfiltrated`.
- `secrets.files`: `container_registry_auth` (medium: Podman/Buildah/Skopeo `auth.json` in the home directory, `/run/containers/0` and `/run/user/<uid>`, Helm `registry/config.json`), `mysql_client_config` (high: `~/.my.cnf`), `object_storage_client` (high: `.s3cfg`, `.boto`, `.mc/config.json`, `rclone.conf`) and `cloud_cli_credentials` (high: OCI CLI config, doctl, `.databrickscfg`). Paths only. The last two count as cloud credentials in attack paths.
- `k8s.rbac.admission_policies` (critical): create/update/patch on both `mutatingadmissionpolicies` and `mutatingadmissionpolicybindings` (admissionregistration.k8s.io, beta since Kubernetes 1.34) — CEL mutation of every matching object cluster-wide, like a mutating webhook. Part of `token_to_cluster_admin`.
- `network.unauth_services.zeppelin` (critical, port 8080): Apache Zeppelin whose `/api/security/ticket` names the caller `anonymous` (Shiro off; notebooks run shell/Python/Spark on the server). The ticket is not recorded. Part of `exec_into_other_pods`.
- `network.unauth_services.weave_scope` (critical, port 4040): Weave Scope `/api` answering without authentication; its controls open shells in and stop/delete containers on every monitored node. Host name not recorded, no control invoked. Part of `exec_into_other_pods`.
- `network.unauth_services.kubeflow_pipelines` (critical, port 8888): Kubeflow Pipelines API server whose `/apis/v1beta1/healthz` reports `multi_user: false` (standalone mode, no authentication: anyone can start a run with containers of their choice under the pipeline runner ServiceAccount). Multi-user installs are not reported. Nothing is created. Part of `exec_into_other_pods`.
- `network.unauth_services.druid` (high, ports 8888/8082/8081): Apache Druid `/status` answering without an authenticator (SQL over every datasource, ingestion tasks with the cluster's storage credentials). `/status/properties`, which holds credentials, is never requested. Counts as an open data store in attack paths.
- `network.unauth_services.webhdfs` (high, ports 9870/9871/50070/14000): Hadoop NameNode WebHDFS or HttpFS answering a root-directory `GETFILESTATUS` without credentials (child count only, no names). Without Kerberos the `user.name` parameter is trusted, so any client acts as any HDFS user. Counts as an open data store in attack paths.
- `network.unauth_services.alertmanager` (medium, port 9093): Prometheus Alertmanager API answering `/api/v2/receivers` without authentication (receiver names counted, not recorded; `/api/v2/status`, which carries the configuration, is never requested). An open API lets anyone silence alerts.
- `network.unauth_services.flink` (critical, port 8081): Apache Flink JobManager REST API, which has no authentication, answering `/config` (version and UI feature flags only); job submission with an attacker jar runs code on every TaskManager. Flink History Server (`web-history`) is not reported. Nothing is uploaded or submitted. Part of `exec_into_other_pods`.
- `network.unauth_services.selenium_grid` (critical, port 4444): Selenium Grid `/status` answering without authentication; session creation with a chosen browser binary and arguments runs commands on the node ("SeleniumGreed" cryptomining). No session is created. Part of `exec_into_other_pods`.
- `cloud.workload_identity`: Alibaba Cloud RRSA (`ALIBABA_CLOUD_ROLE_ARN` + `ALIBABA_CLOUD_OIDC_TOKEN_FILE` → `alibaba_rrsa`) and Oracle Cloud resource principals (`OCI_RESOURCE_PRINCIPAL_VERSION` → `oci_resource_principal`; the RPST and private key variables, which may hold the values themselves, are never shown). Both medium and part of `cloud_credentials_exfiltrated` via the `cloud.workload_identity.` prefix.
- `cloud.metadata`: Oracle Cloud IMDSv2 (`cloud.metadata.oci`, medium; instance principal certificates never requested) and Alibaba Cloud ECS metadata at 100.100.100.200, including hardened token mode (`cloud.metadata.alibaba` medium, `cloud.metadata.alibaba_role` high with the RAM role name; STS credentials never fetched). `alibaba_role` counts as cloud credentials in attack paths; the `--fix` IMDS block also excepts 100.100.100.200/32. Azure and OCI are no longer asked when AWS's requests could not connect to the shared 169.254.169.254 at all, so a blackholed metadata address costs less of the run budget.
- `--fix`: `rbac_review` for any `k8s.rbac.*` finding — read-only `kubectl auth can-i --list --as=system:serviceaccount:…` and binding lookups with the namespace filled in, so the binding behind a dangerous permission can be found and narrowed. Fix snippets now carry their language (`sh` here, `yaml` elsewhere).
- `k8s.rbac.csr_approve` (critical): update/patch on `certificatesigningrequests/approval` together with `approve` on `signers` lets the ServiceAccount approve its own CSR for the kube-apiserver-client signer, i.e. a client certificate for `system:masters`. Either permission alone is not reported; a signer limited by resourceNames is medium. Part of `token_to_cluster_admin`.
- `network.unauth_services`: probes for compute schedulers and document stores that cryptominer campaigns scan for — Hadoop YARN ResourceManager (`yarn`, 8088, critical), Spark standalone REST submission server (`spark_rest`, 6066, critical), Nomad without ACLs (`nomad`, 4646, critical), CouchDB `_all_dbs` (`couchdb`, 5984, high) and Solr core admin (`solr`, 8983, high). One read-only GET each; nothing is submitted, database and core names are not recorded. YARN, Spark and Nomad join `exec_into_other_pods`, CouchDB and Solr `data_store_exfiltration`.
- `secrets.files`: CLI credential stores in home directories — gcloud (`application_default_credentials.json`, `credentials.db`), Azure CLI (token cache, service principal entries), GitHub CLI `hosts.yml`, `~/.vault-token`, Terraform CLI `credentials.tfrc.json`, Hugging Face token, `.npmrc`/`.pypirc` (medium). gcloud and Azure CLI files count as cloud credentials in `cloud_credentials_exfiltrated`. Paths only, contents never read.
- `secrets.env`: value patterns for Anthropic, OpenAI (project, service-account, admin and legacy keys) and Hugging Face keys, and npm, PyPI and Docker Hub tokens (`secrets.env.anthropic_api_key`, `openai_api_key`, `hugging_face_token`, `npm_token`, `pypi_token`, `docker_hub_token`). Under a neutral variable name they were missed.
- `k8s.rbac`: `pods_modify` (critical) — update/patch on pods swaps a running pod's container image, running attacker code with that pod's token, Secrets and network (part of `exec_into_other_pods`); `pods_portforward` (high) — tunnels to any pod's ports through the API server, past NetworkPolicy. Both were missed.
- `--fix`: `pod_security_baseline` — a Namespace manifest with Pod Security `enforce: baseline` (and `warn: restricted`) labels, emitted for runtime-socket, sensitive host mount, hostPID/hostNetwork and privileged findings, with a dry-run command to preview rejected pods.
- `test/e2e/docker.sh` and CI job `e2e-docker`: host checks asserted in real Docker containers (hardened, default, privileged, privileged non-root, docker.sock, host root, seccomp off, host namespaces, env secrets).

## [0.2.0] — not yet tagged

### Added

- `reachable version` prints the commit and build date (from ldflags in
  releases, images and `make build`; from Go's VCS stamp otherwise).
- Helm chart 0.2.0 (appVersion 0.2.0).

- `host.sandbox`: no seccomp filter, unconfined or complain-mode AppArmor, unconfined SELinux type (spc_t, unconfined_t, …), privilege escalation left enabled for non-root processes.
- `host.cgroup_escape` — cgroup v1 hierarchy mounted read-write with a
  writable `release_agent` or `notify_on_release` (release_agent escape
  preconditions, CVE-2022-0492). Containers only; checked with access(2),
  never written.
- `host.kernel` — kernel version against an embedded table of
  container-escape CVEs (CVE-2022-0847, CVE-2022-0185, CVE-2023-0386,
  CVE-2024-1086); low, version-based, says to verify distro backports.
- `network.unauth_services`: AI/ML probes — Ollama (`/api/tags`, high),
  OpenAI-compatible APIs on 8000/4000 (`/v1/models` without a key, medium),
  Jupyter (`/api/kernels` without a token, critical), Ray dashboard
  (`/api/jobs/` by status code only, critical), MLflow (medium).
- `network.unauth_services`: storage and analytics probes — S3-compatible
  anonymous ListBuckets (MinIO, high, bucket count only), ClickHouse HTTP
  `SELECT 1` as default (high), InfluxDB 1.x `SHOW DATABASES` (high),
  Cassandra STARTUP → READY (high), NATS INFO without `auth_required`
  (medium).
- `network.unauth_services`: admin endpoint probes — Envoy admin
  `/server_info` (high; `/config_dump` never requested), istiod
  `/debug/registryz` (medium), Traefik `/api/overview` (medium), HAProxy
  stats (low), Spring Boot Actuator listing `env`/`heapdump` (high; those
  endpoints never requested), Linkerd admin `/ready` (info).
- `network.unauth_services`: registry and CI/CD probes — Docker Registry v2
  `/v2/_catalog?n=1` (high), Harbor public projects (medium), Nexus
  repositories (medium), Argo Workflows list by status code only
  (critical), Airflow `/api/v1/dags` (critical), Tekton Dashboard (high).
- `--fix`: a "How to close this" section (Markdown, text, and `fixes` in
  JSON) with templates generated from the findings — pod securityContext
  patch, default-deny egress NetworkPolicy with DNS allowed, IMDS-blocking
  NetworkPolicy (only when egress stays open), KubeletConfiguration. The
  pod's namespace is filled in; nothing is ever applied.
- `reachable serve` — rescans every `--interval` (default 1h, at least 1m;
  `--max-duration` capped at the interval) and serves `/metrics`
  (Prometheus text format: `reachable_findings{check,severity}`,
  `reachable_check_error{check}`, `reachable_scan_duration_seconds`,
  `reachable_last_scan_timestamp_seconds`, `reachable_scans_total`),
  `/report.json` (`--report-endpoint=false` to disable) and `/healthz`.
  Listens on 127.0.0.1:9469 by default (`--listen`). A scan cut short by
  shutdown is never published.
- Helm chart: `mode=deployment` runs `reachable serve` as a Deployment with
  a Service and an optional ServiceMonitor (`serve.*` values;
  `serve.reportEndpoint` off by default).
- `reachable merge REPORT.json...`: one cluster report from many pod
  reports — sources worst first, findings grouped by namespace/pod, and a
  reachability matrix (source namespace × endpoint) from
  `network.unauth_services.reachable` and `network.expect_deny.connected`.
  Markdown and JSON. Findings carry a machine-readable `targets` list.
- Helm: `mode=fleet` (one Job per listed namespace; NOTES print the collect
  and merge commands; requires `namespaces` and JSON output).
- `--notify-url URL` (with `--baseline`, opt-in): POSTs new findings at or
  above `--notify-min` (default low) as JSON with a Slack-compatible `text`
  field. Only IDs, titles, severities and namespace/pod are sent, never
  evidence; 10s per attempt, one retry on network errors, 429 and 5xx;
  errors name the host only (webhook URLs carry secrets) and do not change
  the exit code.
- Fuzz tests for the parsers of remote data (BSON, Kafka, CQL, mountinfo,
  kernel versions, HTTP probe bodies); a non-blocking `govulncheck` CI job;
  a threat model in SECURITY.md.
- `reachable job --from FILE|-`: prints a Job that mirrors a workload's
  reachability settings (namespace, ServiceAccount, labels, placement, host
  namespaces, securityContext, first container's volumes, env names) and
  runs reachable; never-ready readiness probe keeps it out of Services.
- Demo lab: `make lab` runs reachable next to misconfigured Redis,
  PostgreSQL, MongoDB, Grafana and an Ollama mock (`lab/docker-compose.yml`)
  and checks `lab/expected.json`; a CI job runs it.
- `reachable explain <check ID | finding ID | report key | term>` — offline
  details from the check catalog: what the check does, why it matters, how
  attackers use it, how to fix, references. docs/checks.md gains the same
  sections (single source: `internal/checks/catalog*.go`).

## [0.1.0] — not yet tagged

First release.

### Checks

- `host.privileges` — root UID, dangerous capabilities, privileged mode,
  writable root filesystem.
- `host.runtime_socket` — Docker, containerd, CRI-O and Podman sockets.
- `host.mounts` — sensitive hostPath mounts, writable `/proc/sys` and `/sys`,
  host block devices, hostPID and hostNetwork.
- `k8s.sa_token` — mounted ServiceAccount token.
- `k8s.rbac` — dangerous ServiceAccount permissions via
  SelfSubjectRulesReview (secrets, pod create/exec/attach, workload
  controller create/patch, nodes/proxy,
  wildcards, impersonate/escalate/bind, role bindings, ServiceAccount
  token minting, ephemeral containers, admission webhooks).
- `k8s.api_anonymous` — anonymous access to secrets, pods and namespaces.
- `secrets.env` — credentials in environment variables (names only).
- `secrets.files` — readable credential files (paths only, never read).
- `cloud.metadata` — AWS IMDSv1/v2 and instance role name, GCP, Azure.
- `cloud.workload_identity` — IRSA, EKS Pod Identity, ECS task role, GCP and
  Azure workload identities.
- `network.egress` — outbound HTTP(S), DNS, direct-IP TCP, exfiltration
  ports, proxy configuration.
- `network.unauth_services` — Redis, Memcached, Elasticsearch, etcd,
  kubelet, Prometheus, node-exporter, container runtime metrics,
  PostgreSQL, MongoDB, MySQL, Kafka, ZooKeeper, RabbitMQ, Consul, Docker
  API, Grafana, Argo CD, Jenkins, Kibana, Kubernetes Dashboard and Vault
  without authentication.
- `network.expect_deny` — segmentation check for `--expect-deny` targets;
  ports intercepted by a transparent proxy or service-mesh sidecar are
  reported as untestable (`network.expect_deny.intercepted`).

### Scanning

- Targets from `--targets`, Kubernetes service environment variables, the
  default gateway, the Kubernetes API when the ServiceAccount may list
  services or endpoints, and node-local ports on 127.0.0.1 when the pod
  uses hostNetwork.
- Opt-in `--scan-cidr` (at most 1024 addresses, e.g. one /22, across all ranges) with `--ports`.
- Bounded parallel probing (`--concurrency`, default 16) with deterministic
  output.
- Run-wide budget `--max-duration` (default 60s); unfinished checks are
  reported as `budget exceeded` (or `interrupted` after Ctrl-C).

### Reports

- Markdown, JSON and compact coloured text (default on a terminal).
- Attack paths that chain findings into concrete attacker moves.
- Baseline comparison with `--baseline` and `--fail-on-new`; `--fail-on`
  for CI gates.
- Generated check catalog in `docs/checks.md`.

### Packaging

- Distroless, non-root, multi-arch container image that needs no
  capabilities.
- Hardened `deploy/job.yaml` and `deploy/cronjob.yaml`; Helm chart with
  per-namespace Jobs/CronJobs and an RBAC-free ServiceAccount.
- Release pipeline (goreleaser, checksums, ghcr.io image) triggered by
  `v*` tags.
