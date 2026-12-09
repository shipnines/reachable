# Plan

Backlog. v0.1 items are done; v0.2 items are under "Next". Work top to bottom. Each item is sized for one focused
iteration (about an hour) including tests. Mark items `[x]` when merged to
`dev`, `[~]` with a note if partially done or blocked.

Rules for every item are in [CLAUDE.md](CLAUDE.md).

## Done

- [x] 0. Core: check framework, runner, Markdown/JSON report, CLI (`scan`, `list`, `version`, `--only/--skip/--fail-on`)
- [x] 0. Checks: `host.privileges`, `host.runtime_socket`, `k8s.sa_token`, `secrets.env`, `cloud.metadata`, `network.egress`, `network.unauth_services` (redis, memcached, elasticsearch, etcd, kubelet 10250/10255, prometheus)

## Next

- [x] 1. `k8s.rbac` — with the mounted SA token, POST a `SelfSubjectRulesReview` to the API server (CA from the SA dir, stdlib HTTP only). Report dangerous permissions with severity: secrets get/list/watch (high), pods create / pods/exec / pods/attach (critical), nodes/proxy (critical), `*` verbs or resources (critical), impersonate / escalate / bind (critical), create rolebindings/clusterrolebindings (critical), configmaps list (low). Test against an httptest TLS server.
- [x] 2. `k8s.api_anonymous` — anonymous requests to the API server: `/api/v1/namespaces`, `/api/v1/secrets` (200 = critical). `/version` alone is info only.
- [x] 3. `secrets.files` — credential files readable from here: `~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, `~/.ssh/id_*`, `~/.git-credentials`, `.env` in CWD and `/app`, `*.pem`/`*.key` under `/etc/ssl/private`, `/run/secrets`, `/var/run/secrets` (excluding the SA token dir). Report file paths only, never content. Cap the walk depth and file count.
- [x] 4. `host.mounts` — sensitive host mounts from `/proc/self/mounts`: host `/`, `/etc`, `/var/lib/kubelet`, `/var/lib/docker`, `/var/log`, `/proc/sys` rw, `/sys` rw, `/dev` with block devices. Detect hostPID (PID 1 is not the app: `/proc/1/cmdline` is systemd/init) and hostNetwork (interfaces such as `cni0`, `docker0`, `flannel.1`, `cali*` visible in `/proc/net/dev`).
- [x] 5. Probes for data stores: PostgreSQL (send StartupMessage for user `postgres`, report if the server replies AuthenticationOk = trust auth; never send a password), MongoDB (`hello` then `listDatabases` via OP_MSG; report if listDatabases succeeds), MySQL (handshake only: report reachable + version as info).
- [x] 6. Probes for brokers and coordination: Kafka without SASL (ApiVersions + Metadata request succeeds), ZooKeeper (`srvr` four-letter word), RabbitMQ management (`/api/overview` 200 without auth), Consul (`/v1/agent/self` 200), Docker API on TCP 2375 (`/version` 200 = critical).
- [x] 7. Probes for dashboards and CI: Grafana anonymous (`/api/datasources` 200), ArgoCD (`/api/v1/applications` 200 anonymous), Jenkins (`/api/json` 200 anonymous), Kibana (`/api/status` 200 without auth), Kubernetes dashboard (`/api/v1/login/status`), Vault (`/v1/sys/health` reachable = info; `/v1/sys/mounts` 200 without token = critical).
- [x] 8. Probe concurrency — bounded worker pool (default 16) for TCP dial + probes, deterministic output order, `--concurrency` flag. Keep tests race-free (`go test -race`).
- [x] 9. Target discovery via API — if `k8s.rbac` shows the SA can list services/endpoints, add those as targets (all namespaces it can see). Mark source `k8s api`.
- [x] 10. `--scan-cidr` (opt-in) — probe a CIDR (max /22) on the known probe ports plus `--ports`. Refuse larger ranges. Document noise and IDS implications.
- [x] 11. `network.expect_deny` — `--expect-deny host:port,...`: each one that connects becomes a high finding "segmentation not enforced". This is the NetworkPolicy verification MVP.
- [x] 12. `cloud.workload_identity` — detect pod identities without using them: AWS IRSA (`AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`), EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI`), GCP Workload Identity (metadata `email` of default SA), Azure Workload Identity (`AZURE_FEDERATED_TOKEN_FILE`). Report identity names as medium "pod has a cloud identity" so users can review its permissions.
- [x] 13. Egress depth — direct-IP egress (bypassing DNS) to 1.1.1.1:443, common exfil ports (22, 25, 53/tcp, 587, 8443), and whether an HTTP proxy env var is set (info).
- [x] 14. Baseline diff — `--baseline previous.json`: mark findings as new / fixed / unchanged in both outputs; `--fail-on-new SEVERITY`. Finding IDs must stay stable; add evidence-independent identity key if needed.
- [x] 15. `--format text` — compact colored terminal output, default when stdout is a TTY; Markdown stays default otherwise.
- [x] 16. Container image — multi-stage Dockerfile (distroless static, non-root UID 65532), `make image`. Image must not need any capability to run.
- [x] 17. Deploy — `deploy/job.yaml` and `deploy/cronjob.yaml` reviewed; Helm chart `deploy/helm/reachable` (Job or CronJob, optional per-namespace list, SA with no RBAC by default, results to logs). `helm lint` in CI.
- [x] 18. Check catalog — `reachable list --format md` generates `docs/checks.md` (ID, category, severity range, what it does, how to fix). Add a test that fails when docs are stale.
- [x] 19. Integration test in CI — kind cluster with fixtures (redis without password, privileged pod, docker.sock hostPath, SA with secrets access), run reachable as a Job, assert expected finding IDs. GitHub Actions only.
- [x] 20. Release pipeline — goreleaser config (linux amd64/arm64, darwin), checksums, image push to ghcr.io, triggered by tags. Do not create tags.
- [x] 21. Global run budget — `--max-duration` (default 60s) cancels remaining checks and marks them as `error: budget exceeded`.
- [x] 22. Node-local services with hostNetwork — when hostNetwork is detected, probe 127.0.0.1 for kubelet (10248/10250), etcd (2379), container runtime metrics, node-exporter (9100).
- [x] 23. Report polish — "attack paths" section that chains findings (e.g. SA can create pods + no PSA → node takeover; IMDS role + egress → credentials leave the network).
- [x] 24. Docs pass — README examples with real output, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md for v0.1.0.
- [x] 25. Egress false positives behind transparent proxies — `network.egress.direct_ip` and `network.egress.ports` count a bare TCP handshake as egress, but transparent/intercepting egress proxies accept the handshake and then refuse the traffic (seen in a cloud sandbox: 1.1.1.1:443 "succeeded" while all egress is proxy-filtered). Confirm direct-IP egress with a TLS handshake to 1.1.1.1:443 verified against the certificate's IP SAN (ClientHello only, no data), and exfil ports by reading portquiz's response or treating an immediate close as blocked. Keep tests on fakes (Env hook for the TLS root pool).

## Next (v0.2)

Same rules: read-only, one request per service, no secret values fetched or printed, stdlib only, fakes in tests.

- [x] 26. `host.sandbox` — kernel sandboxing of this process: `Seccomp:` in `/proc/self/status` (0 = no seccomp → medium; 2 = filter → ok), AppArmor / SELinux label from `/proc/self/attr/current` (`unconfined` or `kernel_t`/`spc_t`/`unconfined_t` → medium), `NoNewPrivs: 0` combined with root → low. Containers only.
- [ ] 27. `host.cgroup_escape` — classic cgroup v1 escape preconditions: a writable cgroup v1 hierarchy mount (rw `cgroup` fstype) with a `release_agent` file present, or `notify_on_release` writable → high. cgroup v2 read-only / nsdelegate → nothing. Only checks permissions/mount flags, never writes.
- [ ] 28. `host.kernel` — kernel release from `/proc/sys/kernel/osrelease`, matched against a small embedded table of container-escape kernel CVEs (e.g. CVE-2022-0847 Dirty Pipe, CVE-2022-0185, CVE-2023-0386, CVE-2024-1086). Severity low with explicit wording "version-based; distro backports may already include the fix — verify". Table lives in one Go file with sources in comments; upstream ranges only.
- [ ] 29. Probes for AI/ML infrastructure (2026's most exposed services): Ollama (`/api/tags` 200 → high: anyone can pull/run/delete models), OpenAI-compatible servers such as vLLM / LiteLLM / LocalAI (`/v1/models` 200 without a key → medium; LiteLLM `/key/list`? no — status only on `/v1/models`), Jupyter (`/api/kernels` 200 without token → critical: code execution by design), Ray dashboard (`/api/version` + `/api/jobs/` 200 → critical: job submission = RCE), MLflow (`/api/2.0/mlflow/experiments/search?max_results=1` 200 → medium). Default ports 11434, 8000, 4000, 8888, 8265, 5000. Status-only where the body could hold secrets.
- [ ] 30. Probes for storage and analytics: MinIO / S3-compatible anonymous ListBuckets (`GET /` 200 with `ListAllMyBucketsResult` → high, bucket count only), ClickHouse HTTP default user without password (`/?query=SELECT%201` → `1` → high), InfluxDB v1 (`/query?q=SHOW%20DATABASES` 200 → high), Cassandra native protocol (OPTIONS→SUPPORTED, STARTUP→`READY` instead of `AUTHENTICATE` → high), NATS (`INFO` line `auth_required` absent/false → medium). Ports 9000, 8123, 8086, 9042, 4222.
- [ ] 31. Probes for proxies, meshes and app admin endpoints: Envoy admin (`:15000/server_info` 200 → high; never fetch `/config_dump`, it contains secrets), Istio/pilot debug (`:15014/debug/registryz` 200 → medium), Traefik API (`/api/overview` 200 → medium), HAProxy stats (`/stats` or `/haproxy?stats` 200 → low), Spring Boot Actuator (`/actuator` 200 listing `env` or `heapdump` → high; status/listing only, never GET `/actuator/env` or `/heapdump`). Linkerd admin (`:4191/ready`) info.
- [ ] 32. Probes for CI/CD and registries: Docker Registry v2 anonymous catalog (`/v2/_catalog?n=1` 200 → high: pull every image), Harbor anonymous projects (`/api/v2.0/projects?page_size=1`), Nexus anonymous (`/service/rest/v1/repositories` 200 → medium), Argo Workflows (`/api/v1/workflows/` 200 without token → critical: workflow submission), Airflow (`/api/v1/dags?limit=1` 200 without auth → critical), Tekton dashboard (`/apis/tekton.dev` 200 → high).
- [ ] 33. `reachable serve` — long-running mode: rescan every `--interval` (default 1h), expose `/metrics` (Prometheus text format, stdlib): `reachable_findings{severity,check}` gauges, `reachable_scan_duration_seconds`, `reachable_last_scan_timestamp_seconds`, plus `/report.json` and `/healthz`. Listen on 127.0.0.1 by default; `--listen` to change. Helm chart: optional Deployment + ServiceMonitor values.
- [ ] 34. Fix suggestions — `--fix` adds a "How to close this" section with ready-to-apply snippets generated from the findings: pod `securityContext` patch (runAsNonRoot, drop ALL, readOnlyRootFilesystem, seccomp RuntimeDefault, automountServiceAccountToken: false), a default-deny egress NetworkPolicy for the pod's namespace with DNS allowed, IMDS block (NetworkPolicy except 169.254.169.254/32), kubelet flags. Snippets are templates with the namespace filled in, never applied.
- [ ] 35. `reachable merge` — combine JSON reports from several pods/namespaces into one cluster report: findings grouped by source (namespace/pod from context), worst-first, and a reachability matrix (source namespace × target service/port from `network.unauth_services.reachable` and `network.expect_deny`). Markdown + JSON. Helm chart: `fleet` mode runs one Job per listed namespace and prints the merge command.
- [ ] 36. `reachable explain <finding-id|check-id>` — offline details from the catalog: what it means, why it matters, how attackers use it, how to fix, references. Catalog data shared with `docs/checks.md` (single source).
- [ ] 37. Demo lab — `lab/docker-compose.yml` with deliberately misconfigured services (redis without password, postgres trust, mongo without auth, grafana anonymous admin, an Ollama-compatible mock, docker.sock mounted into the scanner container) and `make lab` that runs reachable inside it and writes `lab/expected.json`; CI job asserts the finding IDs. README "Try it in 60 seconds" section.
- [ ] 38. Notifications — `--notify-url` (opt-in, generic JSON webhook; Slack-compatible `text` field) posting a short summary of *new* findings vs `--baseline`. Never sends evidence, only IDs, titles, severities and the pod/namespace. Timeout and one retry.
- [ ] 39. Hardening of the tool itself — fuzz tests (`go test -fuzz`) for every parser of remote data (BSON walker, Kafka/Cassandra framing, mountinfo, HTTP probe body matchers, metrics streaming); `go vet` + `staticcheck`-equivalent rules via `go vet -vettool` not allowed (stdlib only) → instead add `govulncheck` step in CI (tool, not dependency). Document the threat model in SECURITY.md (reachable runs next to hostile services).
- [ ] 40. Release v0.2 prep — CHANGELOG, README check table, docs/checks.md regenerated, Helm chart version bump, `reachable version` shows commit + date. Do not tag.

## Later

- Deep cloud permission checks (sts / iam simulate) behind an explicit opt-in flag.
- Database exposure: which tables and how many rows this identity can read (reuse ideas from pg_exposure).
- Reachability matrix across namespaces from per-namespace agents.
- Diff per deploy, integration with rsk0.
