# reachable

[![CI](https://github.com/shipnines/reachable/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shipnines/reachable/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/shipnines/reachable)](https://github.com/shipnines/reachable/releases/latest)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue)](LICENSE)

**If an attacker gets code execution in this pod, what can they get to?**
The node, the Kubernetes API, cloud credentials, the databases next door,
the internet: `reachable` runs inside a pod, container or VM and finds out,
read-only.

> Status: early (v0.2.1). Tested in a demo lab of real services, kind and one
> production k3s cluster; not yet on EKS, GKE or AKS. Finding IDs stay stable;
> flags and output may still change. Expect false positives and misses: please
> [report them](https://github.com/shipnines/reachable/issues/new?template=false-result.yml).

It looks around the way an attacker with a foothold would and turns what it sees into a short report. This is real output from the project's kind integration test, scanning from a deliberately insecure pod (privileged, root, containerd socket mounted, a ServiceAccount that can read Secrets, a password-less Redis next door):

```
reachable it — host reachable-insecure-q68w7, uid 0, kubernetes ns reachable-it

attack paths:
  CRIT  Escape to the node and harvest every pod's credentials
        host.privileges.privileged|host.runtime_socket.run_containerd_containerd_sock
  CRIT  Read cluster Secrets and send them out
        k8s.rbac.secrets_read → network.egress.direct_ip|network.egress.http|network.egress.ports
  HIGH  Dump an unauthenticated data store
        network.unauth_services.redis → network.egress.direct_ip|network.egress.http|network.egress.ports

CRIT  host.privileges.privileged                          Container has the full capability set (likely privileged)
      CapEff=000001ffffffffff
CRIT  host.runtime_socket.run_containerd_containerd_sock  Container runtime socket is mounted
      /run/containerd/containerd.sock
HIGH  host.mounts.block_devices                           Host block devices are visible in /dev
      /dev: root, sda, sda1, sda13, sda14, sda15
HIGH  host.mounts.proc_sys_rw                             /proc/sys is writable
      /proc/sys is not mounted read-only
HIGH  host.mounts.sys_rw                                  /sys is writable
      /sys mounted rw
HIGH  k8s.rbac.secrets_read                               ServiceAccount can read secrets
      namespace "reachable-it": verbs [get,list] on [secrets] in groups [core]
HIGH  network.unauth_services.redis                       Redis answers without a password
      10.96.126.9:6379: PING -> +PONG (target from service env redis)
…
18 findings: 2 critical, 6 high, 6 medium, 2 low, 2 info (13 checks, 1 skipped, 0 errors)
```

The same scan from the shipped, Pod Security "restricted" `deploy/job.yaml` in the same namespace drops to `9 findings: 1 high, 5 medium, 1 low, 2 info` — no root, no capabilities, no Secrets access; the open Redis and internet egress remain.

## Why

Scanners like Trivy read manifests, RBAC and package versions: what is *declared*. Real exposure depends on what actually happens at runtime: a NetworkPolicy your CNI does not enforce, IMDSv1 left on a node group, a Redis chart without a password, a pod that can reach the internet. `reachable` tests those from the inside instead of reading about them.

| | Trivy | kube-hunter | reachable |
|---|---|---|---|
| Image CVEs, IaC misconfig | ✅ | — | — (use Trivy) |
| Runs inside the workload | Operator, reads API | partly | ✅ |
| Cloud metadata / node role reachable | — | partly | ✅ |
| Unauthenticated internal services | — | partly | ✅ |
| Egress / exfiltration paths | — | — | ✅ |
| Safe to schedule in production | ✅ | active mode exploits | ✅ read-only |
| Maintained | ✅ | deprecated | ✅ |

## Safety

`reachable` is read-only by design:

- no exploits, no writes, no password guessing;
- cloud checks read role *names*, never fetch credentials;
- secret values are never printed, only the variable or file names;
- every network operation has a short timeout.

**Outside hosts it contacts.** To test egress, `network.egress` talks to
third-party hosts by default: it resolves and fetches `example.com`
(one GET over HTTP and one over HTTPS), completes a TLS handshake with
`1.1.1.1:443` (no data sent) and sends one HTTP GET to `portquiz.net` on
each of ports 22, 25, 53, 587 and 8443. Nothing about your environment is
sent; the requests are plain GETs. Point them at endpoints you control with
`--egress-url`, `--egress-dns`, `--egress-ip` and `--egress-port-host`,
turn any of them off with an empty value (`--egress-port-host=`), or skip
the check with `--skip network.egress`. The other checks contact only the
cloud metadata address, the Kubernetes API server, services they find in
the cluster and the targets you pass.

Only run it on infrastructure you own or are authorised to test. If you find
a way `reachable` breaks these promises, please report it as described in
[SECURITY.md](SECURITY.md).

## Try it in a few minutes

The demo lab runs reachable next to real services. Seventeen are left open
(Redis, PostgreSQL with trust auth, MongoDB, Grafana with anonymous Admin,
memcached, etcd, NATS, ClickHouse, InfluxDB, Consul, Docker Registry,
Prometheus, ZooKeeper, Elasticsearch, the Traefik API, MySQL and an
Ollama-compatible mock); eleven run with authentication on (Redis,
PostgreSQL, MongoDB, Grafana, NATS, ClickHouse, InfluxDB, Consul with ACLs,
Elasticsearch, RabbitMQ, Vault); and two negative controls answer 200 with
the same HTML or JSON on every path of every port a probe knows. The
scanner runs with the Docker socket mounted. Nothing is published to the
host's ports.

```sh
make lab        # needs Docker with Compose v2 and about 3 GB of memory; writes lab/out/report.json
make lab-down   # remove the lab
```

`make lab` fails if an open service is missed, if a protected service or a
control is reported (a false positive), or if one of them never accepted
the connection; see `lab/expected.json`. CI runs it on every push.

## Install

```sh
# binary: pick your OS (linux, darwin) and arch (amd64, arm64)
curl -sSfL https://github.com/shipnines/reachable/releases/download/v0.2.1/reachable_0.2.1_linux_amd64.tar.gz | tar xz reachable
./reachable version

# from source (Go 1.24+)
go install github.com/shipnines/reachable/cmd/reachable@latest

# container image (static, non-root, no capabilities needed)
docker run --rm ghcr.io/shipnines/reachable:0.2.1

# Helm chart (OCI)
helm install reachable oci://ghcr.io/shipnines/charts/reachable --version 0.2.1
```

Each release has `checksums.txt`; verify a downloaded archive with `sha256sum -c --ignore-missing checksums.txt`.

## Quick start

```sh
# from inside a pod or container
reachable                       # Markdown report to stdout
reachable --format json --out report.json
reachable --fail-on high        # exit 2 if anything high or critical is found

# one-off run in a namespace
kubectl -n my-namespace apply -f https://raw.githubusercontent.com/shipnines/reachable/v0.2.1/deploy/job.yaml
kubectl -n my-namespace logs job/reachable

# scheduled scans from several namespaces with the Helm chart
helm install reachable oci://ghcr.io/shipnines/charts/reachable --set 'namespaces={shop,payments}'

# continuous scans with Prometheus metrics
helm install reachable oci://ghcr.io/shipnines/charts/reachable --set mode=deployment --set serve.serviceMonitor.enabled=true
```

The manifests and the chart run the scanner Pod Security "restricted"
(non-root, no capabilities, read-only root filesystem). The chart creates a
ServiceAccount with no RBAC bindings in each namespace (`serviceAccount.create`;
set it to `false` with `name=default` to scan as the namespace's default
identity), runs as a CronJob (`mode=cronjob`, default) or a Job on every
install/upgrade (`mode=job`), and writes the JSON report to the pod log, or
as a long-running `reachable serve` Deployment with metrics
(`mode=deployment`, see below).

### Scan as a real workload (`reachable job --from`)

What a pod can reach depends on its namespace, ServiceAccount, labels
(NetworkPolicy selection), node pool, host and user namespaces, host
aliases and mounts.
`reachable job --from` prints a Job that copies exactly those from a
Deployment, StatefulSet, DaemonSet, ReplicaSet or Pod, and runs reachable
in place of the app:

```sh
kubectl get deploy/api -n shop -o json | reachable job --from - | kubectl apply -f -
kubectl -n shop logs job/reachable-mirror-api > api.json
```

Env variables keep their names but get a placeholder value (`--copy-env`
copies Secret/ConfigMap references, never literal values). Only the first
container's volumes are copied, PersistentVolumeClaims, generic ephemeral
volumes and inline cloud/block disks are dropped (listed in the
`reachable.dev/dropped-volumes` annotation), and
cloud-identity webhook env/volumes are left for the webhook to inject. The
mirror pod has a readiness probe that never passes, so a Service that
selects the copied labels never sends it traffic.

### Cluster view (`reachable merge`)

`mode=fleet` runs one Job per namespace in `namespaces` and prints how to
collect their reports. `reachable merge` combines them into one report:
findings grouped by namespace/pod (worst first) and a reachability matrix of
which namespace reaches which endpoint, with connected `--expect-deny`
targets marked "should be denied". Sources whose checks failed (for example
on `--max-duration`) list those checks, so an incomplete scan never reads as
clean. Only scan reports are accepted as input, not an earlier merge output.

```sh
helm install reachable deploy/helm/reachable --set mode=fleet --set 'namespaces={shop,payments,batch}'
for ns in shop payments batch; do kubectl -n "$ns" logs job/reachable > "reachable-$ns.json"; done
reachable merge reachable-*.json > cluster-report.md   # or --format json
```

## Checks

| ID | What it looks for |
|---|---|
| `host.privileges` | root UID, dangerous capabilities, privileged mode, writable root filesystem; lower severity inside a user namespace (`hostUsers: false`) |
| `host.runtime_socket` | docker / containerd / CRI-O / podman / cri-dockerd / dockershim / balena-engine / LXD sockets, the NRI plugin socket and the host D-Bus/systemd socket (incl. k3s, k0s, MicroK8s paths), also at non-standard mount points |
| `host.mounts` | sensitive hostPath mounts (host `/`, `/var/lib/kubelet`, `/etc/kubernetes`, k3s/RKE2 `/etc/rancher` and `/var/lib/rancher`, MicroK8s, k0s, CRI-O storage, `/var/lib/etcd`, `/var/log`, parents such as `/var` holding them, …), writable `/proc/sys` and `/sys`, block devices, hostPID, hostNetwork |
| `host.sandbox` | missing seccomp, unconfined AppArmor / SELinux, privilege escalation not blocked |
| `host.cgroup_escape` | cgroup v1 hierarchy mounted read-write with a writable `release_agent` / `notify_on_release` (release_agent escape, CVE-2022-0492) |
| `host.kernel` | kernel version in the upstream affected range of container-escape CVEs (Dirty Pipe, CVE-2022-0185, CVE-2023-0386, CVE-2024-1086); version-based, verify backports |
| `k8s.sa_token` | mounted ServiceAccount token |
| `k8s.rbac` | dangerous ServiceAccount permissions via SelfSubjectRulesReview (secrets read and write, pod create/exec/attach/patch, port-forward, pods/services proxy, PersistentVolume create, workload controller create/patch, Argo/Tekton/Flux/Spark/Ray resources, nodes/proxy, wildcards, impersonate/escalate/bind, rolebinding create, token minting (TokenRequest or service-account-token Secrets), ephemeral containers, admission webhooks and mutating admission policies, CSR approval, Service traffic redirect via Endpoints/EndpointSlices, namespace relabelling, NetworkPolicy and cluster-wide network policy writes) |
| `k8s.api_anonymous` | API server answering anonymous requests for secrets, pods or namespaces, cluster-wide or in the pod's namespace |
| `secrets.env` | credentials in environment variables (AWS keys, GitHub/GitLab/Slack/Stripe tokens, OpenAI/Anthropic/Hugging Face keys, npm/PyPI/Docker Hub tokens, connection strings); with shareProcessNamespace, other containers whose /proc/<pid>/environ is readable |
| `secrets.files` | readable credential files: ~/.aws/credentials, gcloud and Azure CLI credentials, kubeconfig, docker config, SSH keys, .git-credentials, gh and glab CLIs, AWS CLI/SSO token caches, .vault-token, Terraform CLI, Hugging Face token, .npmrc/.pypirc and Maven/Gradle/Cargo/RubyGems/Yarn/Composer/NuGet credentials, Podman/Helm registry auth, OCI/doctl/Databricks CLI configs, s3cmd/boto/MinIO/rclone configs, .netrc, .pgpass, .my.cnf, .env, TLS keys, /run/secrets (paths only, contents never read) |
| `cloud.metadata` | AWS IMDSv1/v2 and instance role (also over IPv6 when the IPv4 address is blocked), GCP, Azure, Oracle Cloud, DigitalOcean and Hetzner Cloud metadata, Alibaba Cloud ECS metadata and RAM role (role names only, credentials never requested) |
| `cloud.workload_identity` | cloud identities the workload can assume: AWS IRSA / Pod Identity / ECS task role, GCP service account or key file, Azure Workload Identity, Alibaba Cloud RRSA, Oracle Cloud resource principal |
| `network.egress` | outbound HTTP(S), external DNS, TLS to a bare IP (1.1.1.1:443, certificate verified so transparent proxies do not count), exfiltration ports 22/25/53/587/8443 (one HTTP GET to portquiz.net per port, 2xx reply required so firewall block pages do not count), proxy env vars (credentials redacted) |
| `network.unauth_services` | Redis, Redis Sentinel, Memcached, Elasticsearch, etcd, kubelet, Prometheus, node-exporter, cAdvisor, kube-state-metrics, container runtime metrics, Kafka, ActiveMQ OpenWire (CVE-2023-46604 by version), ZooKeeper (client port and AdminServer), RabbitMQ management, Kafka Connect, Kafka REST Proxy, Schema Registry, Kafka UI, AKHQ (anonymous default group), Redpanda Console without login, Kafdrop, Apache Pulsar admin API, Kafka Cruise Control, Consul, Eureka service registry, Nacos (authentication disabled, 1.x and later), Docker API (2375, and 2376 without --tlsverify), Grafana, Argo CD, Jenkins, Kibana, Kubernetes Dashboard, Weave Scope, Hubble UI, ttyd web terminal, Kubernetes API on plain HTTP (kubectl proxy, insecure port), PHP-FPM / FastCGI port (9000), code-server / OpenVSCode Server without authentication, pgAdmin 4 in desktop mode, phpMyAdmin without a login, pgweb with a preset connection, Vault, PostgreSQL (trust auth), MongoDB answering without auth, mongo-express without basic auth; AI/ML: Ollama, Open WebUI (auth off / no admin yet / trusted header), OpenAI-compatible APIs (vLLM, LiteLLM, LocalAI), Jupyter (servers and kernel gateways), Ray dashboard, MLflow, Kubeflow Pipelines, Zeppelin, ComfyUI, Langflow, TorchServe management API, NVIDIA Triton; storage: MinIO/S3 anonymous listing, ClickHouse, InfluxDB, Cassandra, NATS, Qdrant, Weaviate, Chroma, Meilisearch, Longhorn, Apache Druid, Dask, Celery Flower, Apache NiFi; admin endpoints: Envoy admin, istiod debug, Traefik API, Kong Admin API, RedisInsight, Redis Commander, Netdata, HAProxy stats, Spring Boot Actuator, Linkerd admin, Kiali (anonymous strategy), Prometheus blackbox exporter (SSRF), Locust web UI (load against any host), Alertmanager, Pushgateway, Loki, Grafana Tempo, Grafana Mimir / Cortex, VictoriaMetrics (single-node, cluster vmselect and vmagent), Thanos Query, Graphite, Grafana Alloy, Jaeger query API, Zipkin; registries and CI/CD: Gitea/Forgejo/Gogs install page, SonarQube without login, Docker Registry, ChartMuseum, Harbor, Nexus, JFrog Artifactory, Argo Workflows, Airflow, Tekton Dashboard, Argo Rollouts dashboard, Prefect, Temporal Web UI, Dagster, Metabase (setup token / CVE-2023-38646), n8n (no owner yet), Gotenberg, Mailpit, Open Policy Agent, Chrome DevTools and Node.js/Deno inspector debug ports, Portainer (no administrator yet); compute and document stores: Hadoop YARN, Spark REST submission, Spark UI / History Server, Nomad without ACLs, Dkron, CouchDB, Solr, Selenium Grid, Selenoid, Apache Flink, Apache Livy, Apache Ignite REST, Hadoop WebHDFS/HttpFS; MySQL reachability |
| `network.expect_deny` | segmentation check: each `--expect-deny host:port` that accepts a TCP connection is a high finding (NetworkPolicy verification); ports intercepted by a transparent proxy or mesh sidecar are reported as untestable |

`network.unauth_services` probes targets from `--targets`, Kubernetes service
environment variables, the default gateway (kubelet ports), node-local ports
on 127.0.0.1 when the pod uses hostNetwork (kubelet 10248/10250/10255, etcd
2379, node-exporter 9100, containerd/CRI-O/Docker metrics 1338/9537/9323) and, when the pod's
ServiceAccount may list services, endpoints or endpointslices, the Kubernetes API (cluster-wide,
or the pod's namespace on 403; capped at 256 targets; ready and not-ready pods). When the
rules review is incomplete (a webhook authorizer such as GKE IAM), services and endpoints are
listed anyway, and a refusal is not reported.

`reachable list` prints the current set; [docs/checks.md](docs/checks.md) is the full
catalog (severity ranges, finding IDs, why it matters, how attackers use it,
how to fix, references), generated by `reachable list --format md`.
`reachable explain <ID>` prints the same details offline for a check ID, a
finding ID, a report key such as `network.unauth_services.redis@10.0.4.7:6379`,
or a search term that matches one ID (`reachable explain jupyter`). What is coming next is in [ROADMAP.md](ROADMAP.md).

## Flags

```
--format text|md|json  output format (default: text on a terminal, md otherwise; NO_COLOR disables colour)
--out FILE           write the report to a file
--timeout 2s         timeout for one network operation
--no-network         only local checks
--targets h:p,...    extra host:port targets to probe
--concurrency 16     maximum parallel network probes (1-256)
--max-duration 60s   stop the whole scan after this long (0 = no limit; 16m with --scan-cidr)
--egress-url U,...   URLs fetched to test outbound HTTP(S) (default example.com over http and https)
--egress-dns NAME    name resolved to test external DNS (default example.com)
--egress-ip IP:PORT  TLS handshake to a bare IP, certificate valid for the IP (default 1.1.1.1:443)
--egress-port-host H host answering HTTP 2xx on every port, for exfiltration ports (default portquiz.net)
                     an empty value turns any of the four off, e.g. --egress-port-host=
--settle 5s          in Kubernetes, start network checks this long after reachable starts, so the
                     pod's NetworkPolicy is already enforced (0 = off; an explicit value applies anywhere)
--expect-deny h:p,.. targets that must be unreachable (segmentation check)
--scan-cidr CIDR,... opt-in: probe every host in these ranges (at most /22 in total)
--ports p,...        extra TCP ports for --scan-cidr hosts
--only / --skip      run or skip checks by ID or prefix (e.g. --only network)
--fail-on SEVERITY   exit 2 if a finding is at or above SEVERITY (checks that failed find nothing:
                     they are named on stderr, except for JSON on stdout, which has each check's status)
--baseline FILE      compare with a previous JSON report (new / unchanged / fixed)
--fail-on-new SEV    with --baseline: exit 2 only for NEW findings at or above SEV
--fix                add "How to close this": securityContext patch, Pod Security labels, NetworkPolicies, kubelet config, RBAC binding lookup (templates, never applied)
--notify-url URL     with --baseline: POST NEW findings (IDs, titles, severities, namespace/pod; never evidence) to a webhook; Slack-compatible
--notify-min SEV     with --notify-url: lowest severity that notifies (default low)
```

## Attack paths

Reports chain findings into concrete attacker moves, for example "the pod's
token can create pods → privileged pod → node root" or "instance role via
IMDS + direct internet egress → credentials used from outside". Each path
lists the findings behind every hop and states what reachable cannot see
(such as Pod Security admission). They appear under `attack_paths` in JSON,
as a section in Markdown and at the top of the text output.

## Comparing runs (`--baseline`)

Save a JSON report and pass it to the next run:

```sh
reachable --format json --out baseline.json
reachable --baseline baseline.json --fail-on-new high
```

Each finding gets a `diff` of `new`, `escalated` (same finding, higher
severity than in the baseline; `baseline_severity` says what it was) or
`unchanged`, and findings that are gone are listed under `fixed`.
`--fail-on-new` and `--notify-url` act on new and escalated findings. Findings are matched by `key` — the finding ID, plus
the target (`subject`) for per-target findings such as
`network.unauth_services.redis@10.0.4.7:6379` — never by evidence, so a
changed version string does not make a finding "new". Baseline findings from
checks that were skipped or failed this run are counted as "not re-checked",
not as fixed.

## Long-running mode (`reachable serve`)

`reachable serve` rescans on an interval and serves the latest result:

```sh
reachable serve                            # 127.0.0.1:9469, rescan every hour
reachable serve --listen :9469 --interval 30m --report-endpoint=false
```

| Path | What |
|---|---|
| `/metrics` | Prometheus text format: `reachable_findings{check,severity}` (every check that ran × every severity, so a fixed finding drops to 0), `reachable_check_error{check}` (1 = failed or cut short, findings may be incomplete), `reachable_scan_duration_seconds`, `reachable_last_scan_timestamp_seconds`, `reachable_scans_total`. Gauges appear after the first scan. |
| `/report.json` | the latest JSON report (503 until the first scan finishes); `--report-endpoint=false` turns it off |
| `/healthz` | `ok` |

It takes the same scan flags as `scan` (`--only`, `--expect-deny`, `--targets`, …).
`--interval` is at least 1m and `--max-duration` is capped at the interval,
so scans never overlap. The default listener only answers inside the pod;
`/report.json` has no secret values, but it is a map of what an attacker
could reach, so think about who can reach the port before exposing it.

Helm: `--set mode=deployment` runs it as a Deployment (plus a Service;
`serve.serviceMonitor.enabled=true` adds a Prometheus Operator
ServiceMonitor). The chart keeps `serve.reportEndpoint` off by default.

```promql
# alert on new critical exposure
max by (namespace, check) (reachable_findings{severity="critical"}) > 0
```

## Scanning a range (`--scan-cidr`)

By default reachable only probes targets it already knows about. With
`--scan-cidr 10.0.4.0/24` it also connects to every host in the range on all
ports the built-in probes understand (Redis, PostgreSQL, Kafka, Vault, kubelet,
80/443/8080, …) plus `--ports`. Ranges larger than /22 (1024 addresses; /118
for IPv6) are refused, and so are several ranges that add up to more than
1024 addresses.

This is noisy by design:

- It opens one TCP connection per host × port (more than 60 ports today), so
  a /22 is over 60 000 connection attempts. Network IDS, cloud flow-log
  detections (GuardDuty, Defender, Security Command Center) and
  NetworkPolicy deny logs will likely flag it as a port scan.
- Open ports then get one protocol probe each, exactly as for discovered
  targets: no credentials, no writes.
- The scan gets its own time budget (up to 15 minutes). Where closed ports
  drop packets instead of refusing them (NetworkPolicy, security groups),
  every attempt waits the full `--timeout`: at the defaults (2 s, 16 in
  parallel) even a /24 (about 16 000 attempts) needs over 30 minutes, so
  the check stops at the budget with an error. Use something like
  `--concurrency 256 --timeout 500ms`; a /22 then takes a few minutes.

Tell your security team before running it, and prefer the default discovery
(service env vars, Kubernetes API, `--targets`) for scheduled runs.

## Build

```sh
go build -o reachable ./cmd/reachable
go test ./...
```

### Integration test

`.github/workflows/integration.yml` builds the image, starts a kind cluster
with the deliberately insecure fixtures in `test/integration/` (Redis without
a password, an over-privileged ServiceAccount, a privileged root pod with the
containerd socket) and asserts the expected finding IDs. It also runs the
shipped `deploy/job.yaml` and asserts that the restricted pod does **not**
report root, capabilities or secrets access.

### Container image

```sh
make image                 # ghcr.io/shipnines/reachable:<git describe>
make image-test            # runs it with --cap-drop=ALL --read-only --security-opt no-new-privileges
make image-multiarch       # linux/amd64 + linux/arm64 via buildx
```

The image is distroless `static` with a single static binary, runs as UID
65532, and needs no Linux capabilities, no shell and no writable filesystem.

### Releases

Pushing a `v*` tag runs `.github/workflows/release.yml`: tests, then
[goreleaser](.goreleaser.yaml) builds static binaries for linux and darwin
(amd64, arm64) with `checksums.txt` into a **draft** GitHub release, and the
image is pushed to `ghcr.io/shipnines/reachable:<version>` (linux/amd64 +
linux/arm64) after the same no-capability smoke test, and the Helm chart
to `oci://ghcr.io/shipnines/charts/reachable` (its version must equal the
tag). `deploy/job.yaml` and `deploy/cronjob.yaml` pin the image to the
chart's appVersion (a test checks it), so bump all three for a release. CI checks the
goreleaser config and does a snapshot build on every push; `make snapshot`
does the same locally.

## More

- [docs/checks.md](docs/checks.md) — every check, its findings and fixes
- [CHANGELOG.md](CHANGELOG.md) — what is in each release
- [CONTRIBUTING.md](CONTRIBUTING.md) — safety rules and how to add a check
- [SECURITY.md](SECURITY.md) — reporting vulnerabilities in reachable itself

## License

[FSL-1.1-ALv2](LICENSE) (Functional Source License): use, modify and
redistribute `reachable` for anything except a competing product, so you may
run it on your own systems, inside your company, for research or teaching,
and when you provide professional services to a client who uses it. You may
not sell it, or a modified version, as a product or service that does what
`reachable` does.

Each version becomes Apache-2.0 two years after its release. v0.2.0 and
v0.2.1 were released under Apache-2.0 and stay under it.
