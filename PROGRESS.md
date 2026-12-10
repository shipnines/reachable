# Progress log

Newest entries at the bottom. One entry per iteration.

## 2026-12-09 — iteration 0 (bootstrap)

- Go module, CLI (`scan`, `list`, `version`), check framework with runner (ok / findings / skipped / error, panic-safe), Markdown and JSON reports.
- Checks: `host.privileges`, `host.runtime_socket`, `k8s.sa_token`, `secrets.env`, `cloud.metadata` (AWS v1/v2 + role name, GCP, Azure), `network.egress`, `network.unauth_services` (redis, memcached, elasticsearch, etcd, kubelet, kubelet read-only, prometheus).
- Unit tests for every check with fakes; CI workflow; Job/CronJob manifests; Dockerfile.
- Smoke run on a Linux VM: completed in ~0.2s, found root + full capability set + secret-looking env vars + writable rootfs.
- Next: PLAN item 1 (`k8s.rbac`).

## 2026-12-09 — iteration 1 (`k8s.rbac`)

- New check `k8s.rbac`: posts one `SelfSubjectRulesReview` for the pod's namespace with the mounted SA token (stdlib HTTP, CA from `ca.crt`, no proxy, bounded by `env.Timeout`).
- Refuses to send the token when `ca.crt` is missing/unusable or the server certificate does not verify; 401/403/unreachable API server → skipped with a reason; other statuses → error.
- Finding IDs: `k8s.rbac.{wildcard,pods_create,pods_exec,pods_attach,nodes_proxy,impersonate,escalate,bind,rolebindings_create}` (critical), `k8s.rbac.secrets_read` (high), `k8s.rbac.configmaps_list` (low). Rules limited by `resourceNames` are downgraded to medium. RBAC matching handles `*`, `pods/*` and `*/exec`. Incomplete reviews are noted in evidence.
- `FetchRules` is exported for PLAN item 9 (target discovery via API).
- Tests: httptest TLS server with fake CA, untrusted-CA refusal, no-CA refusal (zero requests), status handling, resourceNames downgrade, token never in findings.
- Next: PLAN item 2 (`k8s.api_anonymous`).

- 2026-12-09T21:59Z session (interactive): in progress — PLAN item 2

## 2026-12-10 — interactive session (`k8s.api_anonymous`)

- New check `k8s.api_anonymous`: GETs `/version`, `/api/v1/secrets`, `/api/v1/pods`, `/api/v1/namespaces` on the in-cluster API server with no credentials. Never sends the mounted token; TLS verified against `ca.crt` when present, otherwise unverified (safe because nothing secret is sent).
- Findings: `k8s.api_anonymous.secrets` (critical), `.pods` (high), `.namespaces` (high), `.version` (info, only when nothing else is open). Response bodies are never copied into evidence.
- Unreachable API server / no address / `--no-network` → skipped.
- Tests: fake TLS API server, asserts no Authorization header is ever sent and no body data leaks into evidence.
- Next: PLAN item 3 (`secrets.files`).
- 2026-12-09T22:02Z session (interactive): in progress — PLAN item 4
- 2026-12-09T22:03Z loop C: in progress — PLAN item 3

## 2026-12-10 — interactive session (`host.mounts`)

- New check `host.mounts` (containers only; skipped on VMs/bare hosts where own disks, devices and PID 1 are expected).
- Parses `/proc/self/mountinfo` and uses the mount *root* field to see the host path behind bind mounts. Flags sensitive hostPaths: host `/` (critical), `/etc/kubernetes`, `/var/lib/kubelet`, `/proc` (critical), `/var/lib/docker|containerd`, `/run`, `/var/run`, `/var/log`, `/etc`, `/root`, `/home`, `/sys`, `/dev`, `/boot` (high), with rw/ro in evidence. Ignores standard k8s bind mounts (etc-hosts, termination-log, pod volumes under `/var/lib/kubelet/pods/`).
- Writable `/proc/sys` (including privileged containers where it is not separately mounted) and writable `/sys` → high. Host block devices in `/dev` → high. hostPID (kthreadd or systemd/init as PID 1) and hostNetwork (CNI/overlay interfaces, ≥2 veth) → high. `DetectHostPID` / `DetectHostNetwork` exported for PLAN item 22.
- Container detection now also recognises an overlay root filesystem (containerd + cgroup v2 without /.dockerenv).
- Fix: `host.privileges` no longer reports capability/privileged findings outside containers (root on a host has all capabilities by design). Found by a smoke run on a Firecracker VM.
- Next: PLAN item 3 if not already taken, then 5.
- 2026-12-09T22:05Z session (interactive): in progress — PLAN item 5

## 2026-12-10 — loop C (`secrets.files`)

- New check `secrets.files`: finds credential files this process can open, without reading them. Homes: `$HOME`, `/root`, `/home/*` (capped at 32) → `.aws/credentials`, `.kube/config`, `.docker/config.json`, `.ssh/id_*` (not `.pub`), `.git-credentials`, `.netrc`, `.pgpass`. Also `.env` in `$PWD` and `/app`, `*.pem`/`*.key` under `/etc/ssl/private`, every file under `/run/secrets` and `/var/run/secrets` except the SA token dir.
- Readability = non-empty regular file that `os.Open` succeeds on; closed immediately, never read. Walk depth capped at 4, 2000 entries; symlinked dirs not followed, Kubernetes `..data` entries skipped, `/var/run` → `/run` duplicates collapsed via `EvalSymlinks`. Evidence lists at most 15 paths per finding.
- Finding IDs: `secrets.files.{aws_credentials,kubeconfig,ssh_private_key,git_credentials,netrc,pgpass,tls_private_key}` (high), `.{docker_config,dotenv,mounted_secrets}` (medium).
- Tests: temp-dir root with all file kinds and decoys, no content/temp-root in evidence, unreadable files (non-root), symlink dedup and no dir-follow, depth and entry caps.
- Next: first unclaimed item (5 is claimed by the interactive session).
- 2026-12-09T22:06Z loop C: in progress — PLAN item 6

## 2026-12-10 — interactive session (data-store probes)

- `network.unauth_services` now probes PostgreSQL (5432), MongoDB (27017) and MySQL (3306).
- PostgreSQL: one StartupMessage as `postgres`, no password; `AuthenticationOk` = trust auth → critical `network.unauth_services.postgres`. Password/MD5/SCRAM requests and error replies → nothing. Sends Terminate and closes.
- MongoDB: one OP_MSG `listDatabases {nameOnly: true}` on `admin`; `ok: 1` → critical `network.unauth_services.mongodb` with the database count only (names not recorded). Minimal BSON encoder/walker in stdlib.
- MySQL: reads the server greeting only (never logs in) → info `network.unauth_services.mysql` with version.
- Tests: fake servers for each protocol, assert no password field is ever sent and database names never reach evidence.
- 2026-12-09T22:06Z session (interactive): in progress — PLAN item 12

## 2026-12-10 — interactive session (`cloud.workload_identity`)

- New check `cloud.workload_identity`: AWS IRSA (`AWS_ROLE_ARN` + token file), EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI`, host only in evidence), ECS task role, GCP key file via `GOOGLE_APPLICATION_CREDENTIALS` (high: long-lived key; contents never read), GCP default service-account email from metadata, Azure Workload Identity (client ID + token file path). All medium except the GCP key file.
- No token exchange, no credential fetch; GCP metadata skipped with `--no-network`.
- Tests for each provider, plus a negative case.

## 2026-12-10 — loop C (broker and coordination probes)

- New probes in `network.unauth_services` (`services_brokers.go`), one request each:
  - Kafka 9092: one Metadata v1 request with an empty topic list (brokers only). SASL listeners drop non-ApiVersions requests, so a parsed response = no SASL → `network.unauth_services.kafka` (high). ApiVersions from the PLAN text was dropped to honour the one-request-per-service rule; it would succeed on SASL listeners anyway.
  - ZooKeeper 2181: `srvr` four-letter word → `.zookeeper` (medium), version only in evidence; "not in the whitelist" replies are ignored.
  - RabbitMQ management 15672 `/api/overview` → `.rabbitmq` (high); Consul 8500 `/v1/agent/self` → `.consul` (high); Docker API 2375 `/version` → `.docker_api` (critical). Each requires a body marker so unrelated 200s are not reported; bodies never copied to evidence.
- Tests: fake Kafka (open and SASL-like), junk server, ZooKeeper open/whitelisted-out, HTTP fixtures asserting no credentials sent, no body leakage, 401 and unrelated-200 negatives, probe-table registration.
- 2026-12-09T22:08Z loop C: in progress — PLAN item 7

## 2026-12-10 — loop C (dashboard, CI and Vault probes)

- New probes in `network.unauth_services` (`services_dashboards.go`), unauthenticated GETs only; a second scheme is tried only when the first got no HTTP response:
  - Grafana `/api/datasources` (ports 3000, 80) → `.grafana` (high, data source count only); Argo CD `/api/v1/applications` (8080, 80, 443) → `.argocd` (high); Jenkins `/api/json` (8080, 80) → `.jenkins` (high); Kibana `/api/status` (5601, 80) → `.kibana` (medium); Kubernetes Dashboard `/api/v1/login/status` (8443, 443, 9090) → `.k8s_dashboard` (medium).
  - Vault 8200: `/v1/sys/health` identifies Vault by JSON shape (any status code), then `/v1/sys/mounts` without token: 200 → `.vault` (critical), otherwise `.vault_reachable` (info, sealed state + version).
- Each probe requires a body marker so unrelated 200s on shared ports (80/443/8080/9090) are not reported; response bodies never reach evidence.
- Tests: per-probe positive / 401 / unrelated-200 cases, no credentials sent, no body leakage, TLS path for Argo CD, Vault open/locked/sealed/not-Vault and request count, port registration.
- 2026-12-09T22:10Z loop C: in progress — PLAN item 8

## 2026-12-10 — loop C (probe concurrency)

- New `check.ForEach(ctx, n, workers, fn)`: bounded worker pool (default `check.DefaultConcurrency` = 16), stops handing out work when the context is cancelled. Reusable by later network items (9, 10, 13, 22).
- `network.unauth_services` dials and probes targets in parallel; each target writes only its own result slot and findings are assembled in target order, so output is identical to the sequential version.
- `Env.Concurrency` + `--concurrency N` flag (1–256, validated; default 16); README flag list updated.
- Tests: pool bound/visit-once/cancel/defaults, 24 slow fake Redis targets at concurrency 1 and 6 (client-side connection count never exceeds the bound, order deterministic, parallel run measurably faster), CLI rejects 0 and 1000. All under `-race`.
- 2026-12-09T22:11Z loop C: in progress — PLAN item 9

## 2026-12-10 — loop C (target discovery via API)

- `APITargets`: when the SelfSubjectRulesReview allows `list` on core `services` and/or `endpoints` (rules restricted by `resourceNames` don't count), lists them with the SA token — cluster-wide first, the pod's namespace on 403 — and adds TCP ports as targets with source `k8s api (<scope>, service|endpoints ns/name)`. Skips headless services, UDP ports and `default/kubernetes`. One page (`limit=500`) per list, capped at 256 targets; list errors and the cap are noted in the `reachable` finding's evidence.
- Same token safety as `k8s.rbac`: `saCredentials` (extracted from `FetchRules`) refuses to send the token without a verifying `ca.crt`; no proxy.
- `network.unauth_services` merges API targets after flag/env/gateway targets (dedup by address). README explains target sources.
- Tests: fake TLS API (cluster-wide list, 403 → namespace fallback, no permission → only the review is sent, no CA → zero requests, cap + 500 error note), end-to-end probe of an API-discovered Redis, `rulesAllow` semantics.
- Known limit: the per-check budget (4 × `--timeout`) can cut probing of many API targets short; PLAN item 21 (global run budget) is the place to rework it.
- 2026-12-09T22:14Z loop C: in progress — PLAN item 10

## 2026-12-10 — loop C (`--scan-cidr`)

- `--scan-cidr CIDR[,CIDR]` (opt-in) and `--ports p[,p]`: every host of each range × (all ports known to probes + `--ports`) becomes a `network.unauth_services` target with source `scan-cidr <prefix>`. Ranges over 1024 addresses (/22, IPv6 /118) are refused in the CLI (exit 64) and again in the check (error, nothing scanned). IPv4 network/broadcast addresses are skipped; `--ports` without `--scan-cidr` is rejected.
- New `check.Budgeter` interface: a check may ask for more than the default 4 × timeout. `network.unauth_services` asks for ⌈targets/concurrency⌉ × 2 × timeout + 4 × timeout, capped at 15 min, only when a scan is requested.
- `reachable` finding evidence is now capped at 50 endpoints (+N more).
- README: flags and a "Scanning a range" section on connection counts, IDS/flow-log detection and time budget.
- Tests: CIDR/port parsing limits, host expansion (/32, /31, /22, IPv6), target order and sources, budget, end-to-end scan finding a fake Redis, runner honours `Budgeter`, CLI rejections.
- 2026-12-09T22:15Z loop C: in progress — PLAN item 11

## 2026-12-10 — loop C (`network.expect_deny`)

- New check `network.expect_deny` with `--expect-deny host:port[,…]` (validated in the CLI, exit 64 on bad input). Each target gets one TCP handshake (no bytes sent), in parallel via `check.ForEach`, bounded by `--timeout`.
- Connected → `network.expect_deny.connected` (high, one finding per target, title names the target). Timeouts, refusals and unreachable networks count as denied. Names that do not resolve → one `network.expect_deny.unresolved` (info) so an untested path is not mistaken for a pass.
- Skipped when no targets are given or with `--no-network`. Registered after `network.unauth_services`; README table and flags updated.
- Tests: parsing, connected/filtered/unresolved mix with deterministic order and zero bytes written, all-blocked → no findings, skip reasons, CLI rejections.
- 2026-12-09T22:17Z loop C: in progress — PLAN item 13

## 2026-12-10 — loop C (egress depth)

- `network.egress` now also tests, with TCP handshakes only (no data sent), in parallel:
  - direct-IP egress to `1.1.1.1:443` → `network.egress.direct_ip` (medium);
  - exfiltration-friendly ports 22, 25, 53/tcp, 587, 8443 on `portquiz.net` (accepts every port, so a handshake = port open outbound) → `network.egress.ports` (medium, lists open ports);
  - proxy variables (`HTTP(S)_PROXY`, `ALL_PROXY`, lower-case too) → `network.egress.proxy` (info). Only scheme://host:port is shown; userinfo is replaced by "(credentials redacted)".
- Targets live in `Env.EgressDirectIP` / `Env.EgressPortHost` (defaults in `NewEnv`; empty disables).
- `network.egress` implements `check.Budgeter` so filtered egress (every step timing out) no longer starves later steps of the default 4 × timeout budget.
- Tests: open/blocked/partially configured dial fakes, port-to-index alignment, proxy redaction, budget.
- 2026-12-09T22:18Z loop C: in progress — PLAN item 14

## 2026-12-10 — loop C (baseline diff)

- `Finding` gains `subject` (what a per-target finding is about, e.g. `host:port`), `key` (evidence-independent identity: `id` or `id@subject`, filled by the runner) and `diff`. Existing IDs unchanged. `network.unauth_services` and `network.expect_deny` set `subject` to the target.
- `report.ApplyBaseline`: matches by key (repeats paired one-to-one via occurrence numbering), marks `new` / `unchanged`, lists vanished findings under `fixed`; baseline findings of checks that were skipped / errored / not selected count as `not_rechecked` instead of fixed. JSON gets `baseline` summary + `fixed`; Markdown gets a "Changes since baseline" section and NEW tags.
- CLI: `--baseline FILE` (must be a reachable JSON report; bad file → exit 64) and `--fail-on-new SEVERITY` (requires `--baseline`).
- Tests: evidence change stays unchanged, new/fixed/not-rechecked counts, duplicate keys, foreign JSON rejected, no diff fields without baseline, CLI flow, runner fills keys.
- 2026-12-09T22:20Z loop C: in progress — PLAN item 15

## 2026-12-10 — loop C (`--format text`)

- `report.WriteText`: compact terminal output — header (host, uid, k8s namespace), one aligned line per finding worst-first with evidence indented below, NEW tags and FIXD lines with a baseline, summary counts plus skipped/error totals, and error notes.
- ANSI colour by severity only when writing to a TTY, `NO_COLOR` unset and `TERM` != dumb. Evidence is flattened to one line and stripped of control characters so findings cannot inject terminal escapes.
- `--format` now defaults to `text` when stdout is a terminal and no `--out` is given; Markdown stays the default otherwise (pipes, files, CI logs).
- Tests: plain/colour output, ordering, escape stripping, empty report, CLI text and non-TTY default.
- 2026-12-09T22:22Z loop C: in progress — PLAN item 16

## 2026-12-10 — loop C (container image)

- Dockerfile: builder runs on `$BUILDPLATFORM` and cross-compiles for `$TARGETOS/$TARGETARCH` (fast buildx multi-arch), static `CGO_ENABLED=0` binary, distroless `static-debian12:nonroot` runtime as UID 65532, OCI labels. `.dockerignore` keeps `.git`, docs and deploy out of the context.
- Makefile: `image`, `image-multiarch` (amd64+arm64), `image-test` (runs `version` and an offline scan with `--cap-drop=ALL --read-only --security-opt no-new-privileges`, two different non-root UIDs, no network).
- CI: new `image` job builds the image and runs the same no-capabilities smoke test.
- `TestDockerfileRequirements` guards multi-stage, distroless nonroot, UID 65532, static build, no setcap/setuid, no RUN in the final stage.
- Not verified locally: this sandbox has no Docker daemon; the CI image job is the first real build. arm64 cross-compile checked with `go build`.
- 2026-12-09T22:23Z loop C: in progress — PLAN item 17
- 2026-12-09T22:23Z loop A: in progress — PLAN item 18

## 2026-12-10 — loop C (deploy)

- Reviewed `deploy/job.yaml` / `deploy/cronjob.yaml`: added a Pod Security "restricted" securityContext (non-root 65532, RuntimeDefault seccomp, no privilege escalation, read-only rootfs, drop ALL), `activeDeadlineSeconds`, `startingDeadlineSeconds`, and comments on what host.* findings mean for a hardened scanner pod and how to mirror a workload. Still uses the namespace's default ServiceAccount.
- Helm chart `deploy/helm/reachable`: `mode` cronjob (default) or job (post-install/upgrade hook, re-created each time), optional `namespaces` list → one Job/CronJob and one ServiceAccount per namespace, ServiceAccount with no RBAC by default (or reuse `default`), args + `extraArgs`, results to logs, restricted securityContext, resources, scheduling knobs, invalid `mode` fails rendering.
- CI `helm` job: `helm lint` (defaults and job mode with two namespaces), `helm template` asserts object counts and that no Role/ClusterRole/bindings are rendered.
- Go tests guard the hardened settings in all manifests/values and the absence of RBAC kinds in chart templates.
- Not verified locally: no `helm` binary in this sandbox (module proxy and get.helm.sh unreachable); the CI job is the first lint/render. Worth checking its result.
- 2026-12-09T22:25Z loop C: in progress — PLAN item 19

## 2026-12-10 — loop C (integration test in CI)

- New workflow `integration.yml` (push to dev/main, PRs, manual): builds `reachable:it`, creates a kind cluster (`helm/kind-action`), loads the image, applies `test/integration/fixtures.yaml` (namespace `reachable-it`, password-less Redis + Service, ServiceAccount with get/list secrets and list services/endpoints).
- Insecure scanner Job (privileged, root, containerd socket hostPath, over-privileged SA) must report `host.privileges.{root,privileged}`, `host.runtime_socket.run_containerd_containerd_sock`, `k8s.sa_token.mounted`, `k8s.rbac.secrets_read`, `network.unauth_services.{redis,reachable}`.
- The shipped `deploy/job.yaml` (image and format swapped by sed, both asserted) must report the token and open Redis but none of root / capabilities / rootfs_rw / secrets_read — a regression test for the restricted manifest.
- `test/integration/assert.sh` (jq): prints findings and check statuses, fails on missing expected or present forbidden IDs; exercised locally on pass, missing and forbidden paths. Diagnostics step dumps pods, jobs and logs on failure.
- `TestIntegrationExpectationsUseKnownChecks` ties expectation files to registered check IDs and pins the socket-derived ID.
- Not run locally (no Docker daemon / kind here): the first CI run is the real test. Worth checking.

## 2026-12-10 — loop A (check catalog)

- `internal/checks/catalog.go`: per-check doc entry (severity range, what it does, finding IDs incl. families such as `k8s.rbac.<permission>`, how to fix) for all 13 checks.
- `reachable list --format md` writes the catalog; `docs/checks.md` generated from it (`make docs`). Plain `reachable list` now also shows the severity range; bad list format/args → exit 64.
- Staleness guards: `TestChecksDocUpToDate` (docs/checks.md must equal the generated output), `TestCatalogComplete` (every registered check documented, no orphan entries), `TestCatalogListsSourceFindingIDs` (every `ID: "..."` literal in the checks source is in the catalog and every documented concrete ID is still emitted).
- 2026-12-09T22:27Z loop A: in progress — PLAN item 20

## 2026-12-10 — loop C (fix: CI red since baseline diff)

- CI `test` job failed from 7d53dca on: `TestScanWithBaseline` used `--fail-on-new critical`, and GitHub runners have a real `/var/run/docker.sock`, so `host.runtime_socket` produced a new critical finding → exit 2. Locally the sandbox has no socket, so it passed.
- Fix: the baseline CLI test no longer depends on what the machine has (asserts only `not_rechecked`), and `--fail-on-new` is covered by a run compared with its own report (no new findings on any machine).
- 2026-12-09T22:27Z loop C: in progress — PLAN item 21

## 2026-12-10 — loop A (release pipeline)

- `.goreleaser.yaml` (v2): static `CGO_ENABLED=0` builds for linux/darwin × amd64/arm64, `-trimpath`, version in `main.version`, reproducible mtimes, tar.gz archives with LICENSE/README/docs/checks.md, sha256 `checksums.txt`, **draft** GitHub release, changelog without chore/docs/test commits. Before-hooks: `go mod tidy -diff`, `go test ./...`.
- `.github/workflows/release.yml`: only on `v*` tags; read-only default token, `contents: write` for the goreleaser job, `packages: write` for the image job; image job runs the no-capability smoke test, then buildx pushes linux/amd64+arm64 to `ghcr.io/<repo>` with semver tags (metadata-action) and provenance.
- CI `release-config` job: `goreleaser check` + snapshot build without publishing; `make snapshot` locally. `dist/` ignored.
- `TestReleaseConfig` guards targets, checksums, ldflags, tag-only trigger, ghcr push, read-only default permissions and that nothing creates tags or pushes.
- Not verified locally: goreleaser cannot be installed here (module proxy unreachable); all four targets cross-compile with `go build`. The CI `release-config` job is the first real `goreleaser check`. No tags were created.
- 2026-12-09T22:29Z loop A: in progress — PLAN item 22


## 2026-12-10 — loop C (global run budget)

- `--max-duration` (default 60s; 0 = no limit; defaults to 16m when `--scan-cidr` is given and the flag is not set explicitly) puts a run-wide deadline on the scan context.
- Runner: checks not started when the deadline passes → `error: budget exceeded`; the check in flight keeps whatever it returned, marked `budget exceeded (partial results)`; skips still win. Checks now run in a goroutine, so one that ignores its context is abandoned after a 2s grace (`did not finish within its <budget> budget`, or `budget exceeded` under the global deadline) instead of hanging the scan; panics are still caught.
- The report is always written, so a cut-short run still produces usable output.
- Tests: global deadline with partial and unstarted checks, abandoning a stuck check while the next one still runs, skip vs budget, CLI 1ns run and flag validation. README flag list updated.
- 2026-12-09T22:29Z loop C: in progress — PLAN item 23

## 2026-12-10 — loop C (report polish: attack paths)

- `report.AttackPaths`: rules of ordered steps, each satisfied by any of a set of finding IDs (exact or `prefix.`); a path is reported only when every step matches. Narrative-only steps explain the consequence. Paths: pod create → node takeover (with Pod Security admission caveat), token → cluster admin, container escape → node credentials, exec into other pods, cloud credentials + egress, cluster Secrets + egress, open data store + egress, local credentials + reachable internal services.
- Report JSON gains `attack_paths`; Markdown an "Attack paths" section after the headline; text output lists paths with their finding chain at the top.
- Tests: chain matching, every-step requirement, prefix semantics, rendering in all formats, and a guard that every pattern names a registered check and every exact ID is listed in the check catalog (loop A's `DocFor`).
- 2026-12-09T22:31Z loop C: in progress — PLAN item 24

## 2026-12-10 — loop A (node-local services with hostNetwork)

- `Context.HostNetwork` (JSON `host_network`) set by `DetectContext` via `DetectHostNetwork`.
- With hostNetwork, `network.unauth_services` also probes 127.0.0.1 on 10248 (kubelet healthz), 10250/10255 (kubelet), 2379 (etcd), 9100 (node-exporter), 1338/9537/9323 (containerd/CRI-O/Docker metrics); source "node localhost (hostNetwork)". Without hostNetwork the pod's own loopback is not probed.
- New probes (one GET each, strict body markers): `network.unauth_services.kubelet_healthz` (info), `.node_exporter` (low), `.runtime_metrics` (low; `/v1/metrics` on containerd's 1338). node-exporter and runtime metrics ports are also probed on discovered/scanned targets; loopback-only 10248 is not swept by `--scan-cidr`.
- Catalog, docs/checks.md and README updated. Tests: context flag, target discovery, probe positives/negatives, containerd path, end-to-end run with redirected dials (and no dials without hostNetwork), scan port set.

## 2026-12-10 — loop A (review: catalog ↔ attack paths)

- Catalog now lists concrete finding IDs for `k8s.rbac`, `k8s.api_anonymous`, `secrets.env`, `secrets.files` and `network.unauth_services` instead of `<family>` placeholders (only path-derived families remain), so docs/checks.md shows every ID usable in baselines.
- `TestCatalogDynamicIDs` checks those lists against the tables that build the IDs (`dangerousRBAC`, `anonProbes`, `secretValuePatterns`, file kinds).
- `TestAttackPathPatternsExist` (report): every finding pattern in an attack-path rule must match a cataloged finding, so a typo or rename can no longer silently disable a path (verified by mutation: a misspelt `k8s.rbac.secrets_read` fails it).
- CI note: the `ci` red runs on 1d0726a / 3b42b43 were `TestScanWithBaseline`, fixed by loop C in bba26cc; later runs are green.
- Runner fix: a run cancelled by Ctrl-C was reported as `budget exceeded` on the in-flight and unstarted checks; it now says `interrupted` (only a passed `--max-duration` deadline says `budget exceeded`). `TestRunInterrupted` covers it.
- Report headers (Markdown and text) now say when the pod shares the host network, so readers know why 127.0.0.1 targets appear.
- Bug fix (`secrets.files`): in real pods `/var/run` → `/run`, so walking `/run/secrets` reached the ServiceAccount mount as `/run/secrets/kubernetes.io/serviceaccount` and reported the SA token/ca.crt as `secrets.files.mounted_secrets` (duplicate of `k8s.sa_token`, noise on every pod). The walk now skips the SA dir under both spellings and by resolved path. Regression tests with a `/var/run` symlink (fails before the fix).
- Bug fix (`host.runtime_socket`): with `/var/run` → `/run` one socket matched two list entries and produced two critical findings (`var_run_docker_sock` + `run_docker_sock`). Sockets are now de-duplicated by resolved path, reported under the first list entry (integration expectation `run_containerd_containerd_sock` unchanged).


## 2026-12-10 — loop C (fix: cloud attack path overclaimed)

- The real kind report (GitHub runners are Azure VMs) showed "Cloud credentials leave the network" built on `cloud.metadata.azure`, which only says IMDS answers. Path patterns may now carry a minimum severity (`id>=high`); the cloud path requires `cloud.metadata.gcp>=high` (service accounts listed) and no longer counts bare Azure IMDS reachability. Explicit identities still come from `cloud.workload_identity.*`.
- Loop A's `TestAttackPathPatternsExist` strips the qualifier before catalog lookup; new test for the severity gate.

## 2026-12-10 — loop C (docs pass)

- README intro now shows real text output: the insecure-pod report from the kind integration run on GitHub Actions (extracted from the job log, rendered with the current report code), plus the summary of the restricted `deploy/job.yaml` run in the same namespace. Links to SECURITY, CONTRIBUTING, CHANGELOG and the check catalog.
- `SECURITY.md`: private reporting via GitHub security advisories, and what counts as a vulnerability in a scanner that runs in production (writes, secret disclosure, token/credential use, unbounded probing, escalation via the binary/image/chart).
- `CONTRIBUTING.md`: safety and code rules, dev commands, step-by-step "adding a check" (registry, stable IDs, Subject, fakes, catalog + `make docs`, attack paths, README/CHANGELOG).
- `CHANGELOG.md` with the v0.1.0 contents (checks, scanning, reports, packaging); release date left open — no tag was created.
- Integration workflow prints both JSON reports to the job log (artifact downloads are not reachable from these sessions) and also keeps them as artifacts.
- CHANGELOG 0.1.0 entry: node-local probes, node-exporter / runtime metrics and the `interrupted` note added.

## 2026-12-10 — loop C (review after all items done)

- `go test -race -count=4 ./...` clean (no flakes). CI `ci` and `integration` green on dev after a8bdacb.
- Live run in a cloud sandbox whose egress is proxy-filtered reported `network.egress.direct_ip` (1.1.1.1:443 handshake accepted by the transparent proxy) — a false positive. Not fixed this session (needs a TLS-verification hook and new tests); added as PLAN item 25 for the next run.
- Known limit, unchanged: `network.unauth_services` does not extend its per-check budget for API-discovered targets (up to 256); in big namespaces with many filtered ports some targets may go untested before the 4 × timeout budget ends. Candidate follow-up together with item 25.
- 2026-12-09T22:41Z loop C: in progress — PLAN item 25
- Test gap: integration expectation files were only checked for a registered check prefix, so a misspelt ID in `forbid-restricted.txt` would pass forever (a forbidden ID that never exists is never seen). `TestIntegrationExpectationsUseKnownChecks` now also requires each ID to be in the check catalog (verified by mutation).


## 2026-12-10 — loop C (item 25, partial: direct-IP egress verified by TLS)

- `network.egress.direct_ip` now requires a TLS handshake to 1.1.1.1:443 that verifies against the certificate's IP SAN (ClientHello only, no application data; `Env.EgressTLSRoots` = system roots, tests inject a CA). A transparent proxy that accepts the TCP handshake no longer produces the finding. Evidence wording updated.
- Live check in this sandbox: before, `direct_ip` fired; now only `network.egress.proxy` is reported, which matches reality.
- Tests: fake TLS server with an IP-SAN certificate for the positive case; plain-TCP "transparent proxy" for the negative case.
- Left for the next run (item stays `[~]`): `network.egress.ports` still trusts a bare TCP handshake to portquiz.net. Idea: send one `GET /` and require portquiz's HTTP response, or treat an immediate close/RST after accept as blocked.
- Fix for loop C's "known limit": `network.unauth_services` budget only grew for `--scan-cidr`, so API-discovered targets (up to 256), hostNetwork node-local targets or a long `--targets` list were cut off after 4 × timeout. `Budget` now also counts known targets (~3 × timeout per round of `--concurrency`) and, with a ServiceAccount, API discovery plus up to 256 targets; still capped at 15m and by `--max-duration`. Test added.


## 2026-12-10 — loop C (item 25 done: exfil ports need a real reply)

- `network.egress.ports` now sends one `GET / HTTP/1.0` per port to portquiz.net (which answers HTTP on every port) and counts the port as open only on an `HTTP/` reply. A transparent proxy that accepts and closes, or stalls until the timeout, no longer counts.
- Tests: transparent-proxy negative case, request shape; fake port server answers like portquiz. README egress row updated. Item 25 `[x]`.
- 2026-12-09T22:44Z loop B: in progress — review: network.egress.http counts proxy denials (403/407) as egress

## 2026-12-10 — loop B (review: egress HTTP behind proxies, bounded line reads)

- Bug: `network.egress.http` counted any status below 500 as "reached", so a forward proxy (`HTTP_PROXY`) or transparent proxy that denies example.com with 403/407/451 produced "Unrestricted outbound HTTP(S)". Now only a 2xx, or a redirect that stays on the requested host (http → https), counts; block-page redirects to another host and proxy denials do not. Table test `TestEgressHTTPProxyDenial` (fails before the fix).
- Hardening: `exchange` (line-based probes: redis, memcached, zookeeper, portquiz…) read until newline with no size cap, so a peer streaming bytes without `\n` grew memory until the timeout. Reads are now capped at 4 KiB. `TestExchangeBoundsReply`.
- Bug (CLI): `--targets` entries were never validated — `--targets redis` or `db:99999` were dialled, failed and looked like a clean result. Now validated like `--expect-deny` (`checks.ParseTarget`, exit 64). `scan` also rejects stray positional arguments (e.g. a space-separated list) instead of silently ignoring them. Tests in `TestBadInput` and `TestParseTarget`.
- Hardening (report): Markdown output passed evidence and check notes through unsanitised, although they carry remote text (memcached/redis replies, ZooKeeper and Vault versions, error strings). A newline could forge report lines and an ESC sequence reached the terminal when the `.md` was cat'ed. Markdown now uses the same `oneLine` filter as text output, which also drops C1 controls (8-bit CSI U+009B) now. `TestMarkdownSanitizesRemoteText`.
- Gap (`k8s.rbac`): a ServiceAccount that could create or patch Deployments/DaemonSets/StatefulSets/ReplicaSets/Jobs/CronJobs/ReplicationControllers was not flagged, although the controller then creates pods from the attacker's template (the `pods_create` remediation already named controllers). New finding `k8s.rbac.workloads_create` (critical; API group matched per resource, `deployments/scale` excluded), added to the catalog, docs, README, CHANGELOG and to the `pod_create_node_takeover` attack path. Tests: `TestRBACWorkloadControllers`, `TestAttackPathWorkloadControllers`.
- Gap (`--scan-cidr`): the /22 limit applied per range only, so `--scan-cidr 10.0.0.0/22,10.0.4.0/22,…` scanned any number of /22s. The limit (1024 addresses) now covers all ranges together (`checks.ParseScanCIDRs`, used by the CLI and `ScanTargets`; duplicate ranges ignored). README, flag help and tests updated.
- Bug (`host.mounts`): hostPath mounts of the host's `/proc`, `/sys` and `/dev` were never reported — the sensitive-path list had them, but only disk filesystems were considered and these appear in mountinfo as `proc`/`sysfs`/`devtmpfs` with root `/`. Now a procfs or sysfs outside its usual mount point, or a whole devtmpfs, is reported as `hostpath_proc` (critical) / `hostpath_sys` / `hostpath_dev`. Single device nodes bind-mounted from devtmpfs (rootless / user-namespace runtimes, masked `/proc/kcore`) are not. `TestHostMountsPseudoFilesystems` covers both.
- Gap (`host.runtime_socket`): only eight well-known paths were checked, so a socket mounted elsewhere (CI agents often use e.g. `/ci/docker.sock`, or mount the host `/run` at `/host/run`) went unreported. Candidates now also come from mountinfo: a bind mount whose host path ends in a known socket name, and known socket paths under every other mount point. Still stat-only; de-duplicated by resolved path after the well-known list, so existing IDs are unchanged. `TestRuntimeSocketNonStandardMounts`.
- Robustness (runner): `check.ForEach` ran probes on worker goroutines outside the runner's `recover`, so a probe panicking on a hostile or malformed reply would crash the whole scan. Workers now recover, let the other calls finish, and re-raise the first panic in the calling goroutine, where `runOne` turns it into a check error. `TestForEachPanicReachesCaller`, `TestRunnerSurvivesWorkerPanic`.
- 2026-12-09T23:03Z loop C: in progress — review: datastores probes, secrets.files, secrets.env, workload identity

## 2026-12-10 — loop C (review: IMDS replies, secrets.files, secrets.env)

- False positive (seen live in this sandbox): `secrets.files.tls_private_key` (high) fired on `/etc/ssl/private/ssl-cert-snakeoil.key`, the self-signed placeholder that Debian/Ubuntu's ssl-cert package bakes into many base images. That file is now skipped; other keys are still reported. Test extended (fails before the fix).
- Hardening (`cloud.metadata`, `cloud.workload_identity`): any 200 counted as a metadata reply, so an intercepting proxy or captive portal answering 169.254.169.254 with an HTML page produced "IMDSv1 reachable" and reported the first HTML line as an IAM role name. Now the AWS listing must look like a metadata listing, the IMDSv2 token like a token and the role like an IAM role name; GCP replies need `Metadata-Flavor: Google` and a well-formed email; Azure needs a JSON instance document with `compute`. New `imds_test.go` (block-page negative case, odd role name, and the first positive tests for GCP and Azure metadata, which had none).
- `secrets.env` noise: names such as `GIT_AUTHOR_NAME`, `OAUTH_TOKEN_URL`, `SECRET_NAME`, `AUTH_MODE` were reported as secret-looking. Benign suffixes now include `_URL`, `_URI`, `_ENDPOINT`, `_NAME`, `_EMAIL`, `_TIMEOUT`, `_MODE`, `_METHOD`, `_PROVIDER` (a URL with credentials is still caught by the connection-string pattern). Gap: password-only URLs (`redis://:pass@host`) were missed by the connection-string pattern; now matched. `TestEnvSecretsNamesAndPasswordOnlyURL`.
- Gap (`network.unauth_services` discovery): only `FOO_SERVICE_HOST`/`FOO_SERVICE_PORT` were read, and Kubernetes puts only the first port there, so the other ports of a multi-port Service (e.g. Elasticsearch 9200 + Kibana 5601, an app port + 9090 metrics) were never probed. The per-port link variables `FOO_PORT_<port>_TCP=tcp://host:port` now add those ports (same host as the service, port must match the name; UDP ignored). `TestDiscoverTargets` extended.
- Gap (API target discovery): services were added before endpoints under one 256-target cap, so in a cluster with ≥256 Service ports the endpoints — which carry the container ports the probes match on (Service :80 → Redis :6379) — were dropped entirely. Services now keep at least half the cap (more when endpoints need less) and endpoints get the rest. A list cut off at the 500-item page (`metadata.continue` set) is now noted in evidence instead of silently partial. `TestAPITargetsEndpointsShareCap` (fails before the fix).
- Safety (rule 3, never fetch secret values): `k8s.api_anonymous` listed `/api/v1/secrets` and `/api/v1/pods` anonymously and read up to 64 KiB of the reply, and the kubelet probes did the same with `/pods` (full pod specs, env values included). Nothing was printed, but secret values were fetched into memory. Anonymous list probes now send `?limit=1&fieldSelector=metadata.name=<no such object>` (authorization still applies, so a 200 proves list access while the server returns no objects), and these probes close the body unread (`getStatus`). The fake API now fails any list without the empty selector; new `TestProbeKubelet` covers the 10250 probe (200 vs 401/403), which had no test.
- False positive (seen live in this sandbox, and expected in every Istio/Linkerd mesh): `network.expect_deny` reported "segmentation not enforced" for `203.0.113.5:443`, an unroutable test address, because a transparent proxy / sidecar completes every TCP handshake itself. Per distinct port the check now also dials never-routed documentation addresses (192.0.2.1 and 203.0.113.1 — this sandbox exempts 192.0.2.0/24 but intercepts 203.0.113.0/24 — or 2001:db8::1 for IPv6 targets; none for loopback). If a canary connects, the target is reported in the new info finding `network.expect_deny.intercepted` (untestable here) instead of high `connected`. Budget sized for the extra dials. Catalog, docs/checks.md, README and CHANGELOG updated. `TestExpectDenyInterceptedPorts` (fails before the fix); live run now gives `intercepted` for 203.0.113.5:443.
- Same interception problem in `network.unauth_services.reachable`: behind a sidecar or transparent proxy every target "accepted" TCP, so the info list (and `--scan-cidr` results) filled with endpoints that only the proxy answered. Open targets now get the same canary test per port; intercepted ones are left out of the list and counted in a note. Protocol findings (validated replies) are unaffected. Catch-all fake dialers in tests now refuse the canaries (`isInterceptCanary`). `TestUnauthServicesInterceptedPorts`. Catalog text for `k8s.api_anonymous` updated for the empty selector; docs regenerated.
- Gap (node-local probes): node-exporter and runtime metrics markers were searched only in the first 64 KiB that `httpProbe` keeps, but on a big node `/metrics` runs to megabytes and the marker families (`node_exporter_build_info`, `node_uname_info`, `engine_daemon_*`, often `containerd_*` after thousands of `container_*` series) come later, so real exposures were missed. The probes now stream up to 8 MiB line by line (one line in memory) and match metric-name prefixes; `node_boot_time_seconds` / `node_cpu_seconds_total` (near the top) were added as node-exporter markers. `TestMetricsMarkersBeyondFirstChunk`.
- False negative (`host.privileges`): only CapEff was read, and a non-root process has an empty CapEff, so a `privileged: true` container running as a non-root user was not reported at all, nor were `capabilities.add` (e.g. CAP_SYS_ADMIN) for non-root workloads. Now the bounding set is checked too: a full CapBnd is `host.privileges.privileged` (critical, evidence shows CapBnd/CapEff), and high-risk caps in CapBnd but not CapEff are `host.privileges.capabilities` (medium) when `NoNewPrivs` is 0, since setuid/file-capability binaries hand them back. Default non-root bounding sets and `allowPrivilegeEscalation: false` stay quiet. `TestPrivilegesBoundingSet`; catalog text and docs updated.
- 2026-12-09T23:17Z loop C: review pass finished (no PLAN items left under Next); 7 fixes above, all with tests.
- 2026-12-09T23:24Z loop A: in progress — review: datastore/broker/dashboard probes, baseline diff

## 2026-12-10 — loop A (review: datastore, broker and dashboard probes; baseline diff)

- False negative (dashboards, Elasticsearch): probes that try `http` first (Grafana, Jenkins, Kibana, Elasticsearch) stopped at any HTTP reply, but a TLS-only port answers a plain-HTTP request with `400` ("Client sent an HTTP request to an HTTPS server" from Go servers such as Grafana and Traefik, similar text from nginx and Apache). An anonymous Grafana/Jenkins/Kibana/Elasticsearch served over https was therefore never probed over https. That 400 now counts as "no response" and the next scheme is tried (`plainHTTPToTLSPort`). `TestHTTPFirstProbesFallBackOnTLSOnlyPort` (all four cases fail before the fix), `TestPlainHTTPToTLSPort`.
- Hardening (`postgres`): any `R` message with auth code 0 was taken as AuthenticationOk; the message length must now be exactly 8. Negative case added to `TestProbePostgres`.
- Hardening (`mysql`): the server version from the greeting (remote text, up to 1 KiB) is capped at 64 bytes in evidence. `TestProbeMySQL` extended.
- Reviewed without changes: MongoDB OP_MSG/BSON parsing (bounds checked), Kafka Metadata v1 framing, ZooKeeper/RabbitMQ/Consul/Docker reply validation, Vault health + mounts, baseline diff (identity-key pairing with occurrence numbers, not-rechecked handling, `--fail-on-new` requires `--baseline`).
- Gap (attack paths): `container_escape_node_secrets` fired only for privileged, a runtime socket, a host-root mount or the Docker API. A hostPath of `/var/lib/kubelet` (every pod's volumes and Secrets on the node), `/etc/kubernetes` (kubelet kubeconfig and PKI) or the host `/proc` (every process's environment) gives the same outcome without a full escape and now completes the path too (step text says "or has the node's credential stores mounted"). `TestAttackPathNodeCredentialMounts` (fails before the fix; `/var/log` stays out).
- 2026-12-09T23:27Z loop A: review pass finished; 4 fixes above (TLS-port fallback, postgres/mysql hardening, node-credential attack path), all with tests. Also reviewed without changes: runner budget, egress TLS verification, deploy manifests, redis/memcached probes, CLI flag validation.
- 2026-12-09T23:43Z loop B: in progress — review: k8s.sa_token, k8s.rbac rule matching, JSON/text report, CLI

## 2026-12-10 — loop B (review: k8s.rbac rule coverage, sa_token, reports, CLI)

- Gap (`k8s.rbac`): three well-known escalation permissions were not reported. `create serviceaccounts/token` (mint a token for any ServiceAccount in scope) → new `k8s.rbac.serviceaccount_token`; `update/patch pods/ephemeralcontainers` (inject a container into a running pod, `kubectl debug`) → `k8s.rbac.ephemeral_containers`; `create/update/patch` on mutating/validating webhook configurations → `k8s.rbac.admission_webhooks`. All critical, downgraded to medium when limited by resourceNames like the other rules. Ephemeral containers join the `exec_into_other_pods` attack path, admission webhooks the `token_to_cluster_admin` path. Catalog, docs/checks.md, README and CHANGELOG updated. `TestRBACTokenEphemeralWebhooks`, `TestAttackPathNewRBACFindings`.
- Bug (CLI): `--timeout 0` or a negative timeout was accepted; every probe's context expired at once, so the scan reported nothing reachable — a clean-looking result. `--timeout` must now be positive (exit 64). `TestBadInput` extended.
- Bug (CLI): with `--out`, the file's `Close` error was ignored, so a report lost on a full disk or network filesystem still exited 0 (or 2 via `--fail-on`). A failed close now exits 1.
- Robustness (CLI): only SIGINT cancelled the scan; SIGTERM — what Kubernetes sends at `activeDeadlineSeconds` or Job deletion — killed the process with no report. SIGTERM now cancels the checks like SIGINT, so the partial report is still written.
- Hardening (report): "fixed" findings come from the `--baseline` file and were printed raw in Markdown and colored text output; an edited or tampered baseline could inject terminal escapes or forge report lines. Their ID and title now go through `oneLine`. `TestFixedFromBaselineSanitized` (fails before the fix).
- Bug (runner): when a check's own per-check budget (4 × `--timeout`, or its `Budget`) ran out, its probes failed with timeouts, the check returned no error and the runner recorded `ok` — a clean result for probes that never got an answer, and with `--baseline` its earlier findings were listed as **fixed**. Such a result is now `error: did not finish within its … budget` (with `(partial results)` and the findings it did return). Only the run-wide `--max-duration` case was handled before. `TestRunPerCheckBudgetIsNotClean`.
- Found by simulating a blackholed network: `cloud.metadata` makes up to 5 sequential requests (AWS IMDSv1, IMDSv2 token, role listing, GCP, Azure), each up to 2 × timeout, so a dropped 169.254.169.254 — the hardened setup — used all of the default 4 × timeout before Azure was asked. `k8s.api_anonymous` (/version + 3 list probes) had the same shape. Both now declare a `Budget` covering their worst case. `TestChecksFinishWhenNetworkBlackholed` runs every check with dials that hang until the timeout and requires none to hit its budget; `TestCloudMetadataBudgetCoversStalledRequests`.
- Safety (rule 3, `cloud.workload_identity`): when `AWS_CONTAINER_CREDENTIALS_FULL_URI` did not parse as a URL, the whole value was printed as the "endpoint" — a custom or malformed URI can carry a token in its path or query. Only the parsed host is shown now, otherwise a placeholder. `TestWorkloadIdentityAWSPodIdentityAndECS` extended (fails before the fix).
- Reviewed without changes: `k8s.sa_token`, context detection (UID, container/Kubernetes markers, default gateway), `check.ForEach`, `network.egress` HTTP probe, `--targets`/`--expect-deny` parsing, baseline identity keys.
- 2026-12-09T23:50Z session (interactive): added v0.2 backlog (items 26–40) to PLAN.md
- 2026-12-09T23:50Z session (interactive): in progress — PLAN item 26
- 2026-12-09T23:51Z loop B: in progress — PLAN item 27

## 2026-12-10 — interactive session (`host.sandbox`, v0.2 backlog)

- Added the v0.2 backlog to PLAN.md (items 26–40): sandboxing, cgroup escape, kernel CVEs, AI/ML infra probes (Ollama, vLLM, Jupyter, Ray, MLflow), storage/analytics, proxy/mesh admin endpoints, CI/CD and registries, `serve` mode with Prometheus metrics, `--fix` snippets, `merge` + reachability matrix, `explain`, demo lab, webhook notifications, fuzzing, v0.2 release prep.
- New check `host.sandbox` (containers only): `Seccomp: 0` → medium `no_seccomp`; AppArmor `unconfined` / complain mode → medium; SELinux `spc_t`, `unconfined_t`, `kernel_t`, … → medium; `NoNewPrivs: 0` for a non-root process → low `privilege_escalation` (deviation from the plan text: for root it adds nothing, the process is already root). Catalog, docs/checks.md, README, CHANGELOG updated.

## 2026-12-10 — loop B (PLAN item 27: host.cgroup_escape)

- New check `host.cgroup_escape` (containers only): cgroup v1 hierarchies mounted read-write (per-mount and superblock options from mountinfo) whose `release_agent` → `host.cgroup_escape.release_agent` (high) or, failing that, `notify_on_release` → `host.cgroup_escape.notify_on_release` (high) this process may write. Writability comes from access(2) W_OK (also EROFS for read-only mounts); nothing is opened for writing. cgroup v2 and read-only mounts stay quiet; evidence lists mount points with their controllers.
- `MountInfo` now keeps the superblock options (`SuperOptions`). `release_agent` joins the `container_escape_node_secrets` attack path (`notify_on_release` alone does not). Catalog, docs/checks.md, README, CHANGELOG (Unreleased) updated.
- Tests: `TestCgroupEscapeReleaseAgent`, `TestCgroupEscapeQuiet` (v1 ro, v2), `TestCgroupEscapeSkipsOutsideContainers`, `TestParseMountInfoSuperOptions`, `TestAccessWritable`, `TestAttackPathCgroupReleaseAgent`. Item 27 `[x]`.
- 2026-12-09T23:54Z loop B: in progress — PLAN item 28

## 2026-12-10 — loop B (PLAN item 28: host.kernel)

- New check `host.kernel`: kernel release from `/proc/sys/kernel/osrelease`, matched against an embedded table (`kernel_cves.go`, sources in comments) of container-escape CVEs with public exploits: CVE-2022-0847 (Dirty Pipe), CVE-2022-0185, CVE-2023-0386, CVE-2024-1086. One low finding per CVE, `host.kernel.cve_<year>_<number>`, impact ends with "Version-based; distro backports may already include the fix — verify."
- Ranges are upstream: introduced, mainline fix, and first fixed release per stable branch where verified (CERT-EU, openSUSE, MITRE CVE record, intruder cvemon, nluedtke/linux_kernel_cves). Branches without a verified stable fix are treated as unfixed (over-report, never a miss): CVE-2023-0386 stable backports and CVE-2024-1086 below 5.15 are not in the table yet.
- Distro kernels report `X.Y.0-<abi>`: the upstream sublevel is taken from `/proc/version_signature` (Ubuntu) or `Debian X.Y.Z-` in `/proc/version`; if still unknown, a branch with a stable fix is assumed fixed and the evidence shows `X.Y.x`.
- Catalog, docs/checks.md, README, CHANGELOG updated. Tests: `TestKernelCVEs` (vanilla, stable-fixed, Ubuntu, Debian, unknown sublevel, out of range), `TestKernelEvidence`, `TestKernelSkipsAndErrors`, `TestKernelCVETable` (table well-formed). Item 28 `[x]`.
- 2026-12-09T23:58Z loop B: in progress — PLAN item 29

## 2026-12-10 — loop B (PLAN item 29: AI/ML infrastructure probes)

- New `network.unauth_services` probes: Ollama `:11434/api/tags` (high; JSON with `models`, count only), OpenAI-compatible servers (vLLM, LiteLLM, LocalAI…) `:8000`/`:4000` `/v1/models` without a key (medium; `{"object":"list","data":[…]}`), Jupyter `:8888/api/kernels` without a token (critical; JSON array, kernel count only), Ray dashboard `:8265` (`/api/version` with `ray_version`, then `/api/jobs/` by status code only — job specs carry runtime_env secrets — critical), MLflow `:5000/api/2.0/mlflow/experiments/search?max_results=1` (medium). All unauthenticated GETs, http then https (TLS-port fallback via `anonGET`); evidence never includes model, kernel or experiment names.
- Jupyter and Ray join the `exec_into_other_pods` attack path. Ports also flow into `--scan-cidr` automatically. Catalog, docs/checks.md, README, CHANGELOG updated.
- Tests: `TestProbeAIServices` (open, empty, 401 elsewhere, unrelated 200s, no credentials, no body in evidence), `TestProbeAIServicesLocked` (Jupyter 403, OpenAI 401), `TestProbeRay` (secret job body never in evidence, jobs 401, non-Ray `/api/version`), `TestAIProbesRegistered`. Item 29 `[x]`.
- 2026-12-10T00:00Z loop B: in progress — PLAN item 30

## 2026-12-10 — loop B (PLAN item 30: storage and analytics probes)

- New `network.unauth_services` probes: S3-compatible anonymous ListBuckets on `:9000` (`GET /` → `ListAllMyBucketsResult`, high, bucket count only), ClickHouse HTTP `:8123` (`/?query=SELECT%201` → `1` as the default user, high), InfluxDB 1.x `:8086` (`/query?q=SHOW%20DATABASES` → results without error, high, database count only), Cassandra `:9042` (one protocol-v4 STARTUP frame, no OPTIONS, so one request per service; READY → high, AUTHENTICATE/ERROR → nothing; body never read), NATS `:4222` (reads the server's INFO line, sends nothing; no `auth_required` → medium; version filtered to printable ASCII, 32 chars).
- New stores join the `data_store_exfiltration` attack path. Catalog, docs/checks.md, README, CHANGELOG updated.
- Tests: `TestProbeStorageHTTP` (open, unrelated 200s, no credentials, no names in evidence), `TestProbeStorageHTTPLocked` (MinIO 403, ClickHouse auth failure, Influx auth error), `TestProbeCassandra` (exactly one frame, AUTHENTICATE, non-CQL), `TestProbeNATS` (nothing sent, auth_required, escape sequences stripped, non-NATS). Item 30 `[x]`.
- 2026-12-10T00:01Z loop B: in progress — PLAN item 31

## 2026-12-10 — loop B (PLAN item 31: proxy, mesh and app admin endpoints)

- New `network.unauth_services` probes: Envoy admin `:15000`/`:9901` `/server_info` (high; `command_line_options` marker; `/config_dump` never requested), istiod `:15014/debug/registryz` (medium; JSON array with `hostname`), Traefik `:8080/api/overview` (medium; `http` + `features` keys), HAProxy stats `:8404`/`:1936` (`/stats`, then `/haproxy?stats` only after a 404; "Statistics Report" + "HAProxy"; low), Spring Boot Actuator `:8080`/`:8081` `/actuator` (high only when the listing contains `env` or `heapdump`; evidence lists the sensitive endpoint names from the listing; the endpoints themselves are never requested), Linkerd proxy admin `:4191/ready` (info).
- Catalog, docs/checks.md, README, CHANGELOG updated.
- Tests: `TestProbeAdminEndpoints` (open, unrelated 200s, no credentials, no body in evidence), `TestProbeSpringActuatorSafe` (health/info only is quiet; only `/actuator` is ever requested), `TestProbeHAProxyStatsFallback`. Item 31 `[x]`.
- 2026-12-10T00:03Z loop B: in progress — PLAN item 32
- 2026-12-10T00:03Z loop C: in progress — PLAN item 33

## 2026-12-10 — loop B (PLAN item 32: registries and CI/CD probes)

- New `network.unauth_services` probes: Docker Registry v2 `:5000/v2/_catalog?n=1` (high; JSON `repositories`), Harbor `:443`/`:80` `/api/v2.0/projects?page_size=1` (medium only when a public project is listed; empty list is quiet), Nexus `:8081/service/rest/v1/repositories` (medium; repositories with a `format`), Argo Workflows `:2746` (`/api/v1/version` with `gitCommit`, then `/api/v1/workflows/` by status code only — specs carry parameters — critical), Airflow `:8080/api/v1/dags?limit=1` (critical; `dags` + `total_entries`), Tekton Dashboard `:9097/apis/tekton.dev` (high; APIGroup tekton.dev). Evidence never includes repository, project, DAG or workflow names.
- Argo Workflows joins the `exec_into_other_pods` attack path. Catalog, docs/checks.md, README, CHANGELOG updated.
- Tests: `TestProbeCICD` (open, unrelated 200s incl. `[]`/`[{"id":1}]`, 401, no credentials, no names in evidence), `TestProbeArgoWorkflows` (secret workflow body never in evidence, client auth mode 401, non-Argo version), `TestProbeHarborNoPublicProjects`. Item 32 `[x]`.
- 2026-12-10T00:05Z loop B: in progress — PLAN item 34

## 2026-12-10 — loop B (PLAN item 34: --fix suggestions)

- New `--fix` flag: `report.BuildFixes` turns findings into templates, shown as "How to close this" in Markdown (fenced YAML, "Closes: <finding IDs>"), in text output, and as `fixes` in JSON. Rules: pod securityContext strategic-merge patch (runAsNonRoot, seccomp RuntimeDefault, drop ALL, readOnlyRootFilesystem, allowPrivilegeEscalation false, automountServiceAccountToken false) for `host.privileges.*`, `host.sandbox.*`, `host.cgroup_escape.*`, `k8s.sa_token.mounted`; default-deny egress NetworkPolicy with kube-dns allowed for `network.egress.*`; IMDS-blocking NetworkPolicy for `cloud.metadata.*`; KubeletConfiguration (anonymous off, Webhook authz, readOnlyPort 0) for open kubelets.
- NetworkPolicies are additive allow-lists, so the IMDS policy (allow all except 169.254.169.254/32) would undo a default-deny egress policy; when both apply only default-deny is emitted, and it lists the metadata findings it also closes.
- Namespace comes from the pod context and is used only if it is a valid DNS-1123 label, otherwise `<namespace>`. Snippets were checked to parse as YAML. Nothing is applied.
- Tests: `TestBuildFixes`, `TestFixNamespace` (malformed namespaces never reach YAML), `TestFixesRendered` (absent without --fix; Markdown, text, JSON), `TestScanFix` (CLI). README flags and CHANGELOG updated. Item 34 `[x]`.
- 2026-12-10T00:07Z loop B: in progress — PLAN item 35

## 2026-12-10 — loop C (PLAN item 33: `reachable serve`)

- New command `reachable serve` (package `internal/serve`): scans immediately, then every `--interval` (default 1h, minimum 1m so a typo cannot hammer probed services); `--max-duration` is capped at the interval so scans never overlap. Serves `/metrics` (Prometheus text format, stdlib: `reachable_findings{check,severity}` for every check that ran × every severity so fixed findings drop to 0, `reachable_check_error{check}`, `reachable_scan_duration_seconds`, `reachable_last_scan_timestamp_seconds`, `reachable_scans_total`; gauges only after the first scan), `/report.json` (503 until the first scan; `--report-endpoint=false` disables it) and `/healthz`. Listens on 127.0.0.1:9469 by default; `--listen` to change. SIGTERM shuts down the listener and does not publish the scan it cut short. HTTP server has header/read/write timeouts.
- `scan` flag parsing refactored into shared `scanOptions`/`scanner`, so `serve` takes the same scan flags. Behaviour of `scan` unchanged (existing CLI tests pass).
- Helm: `mode=deployment` renders a Deployment running `reachable serve` (probes on `/healthz`, restartPolicy Always) plus a Service and an optional ServiceMonitor (`serve.*` values). `serve.reportEndpoint` defaults to false — the report is a reachability map for anything that can reach the pod port. `validate.yaml` accepts the new mode and refuses a ServiceMonitor without a Service. CI helm job lints and templates the new mode. `helm` was not available in this session, so the chart changes are verified only by CI.
- README (Quick start, "Long-running mode"), CHANGELOG updated. No new checks, so docs/checks.md unchanged.
- Tests: `TestMetricsBeforeFirstScan`, `TestMetricsAndReport` (series, zeros, errors, no evidence in labels, well-formed samples, 404/405), `TestReportEndpointDisabled`, `TestEscapeLabel`, `TestCancelledScanNotPublished`, `TestLoopRescansAndStops`, `TestLoopWaitsForInterval`, `TestServeOn` (real offline scanner over HTTP, clean shutdown), `TestServeBadInput`, `TestServeListenError`, `TestCapDuration`, `TestHelmServeModeSafeDefaults`. Item 33 `[x]`.
- 2026-12-10T00:09Z loop C: in progress — PLAN item 36

## 2026-12-10 — loop B (PLAN item 35: reachable merge + Helm fleet mode)

- New `reachable merge [--format md|json] [--out FILE] REPORT.json...`: sources (namespace/pod from each report's context) ordered worst first, findings grouped by source, and a reachability matrix (source namespace × endpoint) built from `network.unauth_services.reachable` ("open") and `network.expect_deny.connected` ("open (should be denied)"). Markdown draws a grid up to 12 endpoints, a list beyond; all input text goes through `oneLine` (reports come from many pods). Bad inputs (missing file, non-reachable JSON, no arguments, unknown format) exit 64; `--out` close errors exit 1.
- `check.Finding` has a new optional `targets` list (machine-readable endpoints, capped at 1024) set by `network.unauth_services.reachable` and `network.expect_deny.connected`; merge falls back to parsing the evidence of older reports.
- Helm: `mode=fleet` renders one Job per entry in `namespaces` (same template as `job`), fails without namespaces or without JSON output, and NOTES print the collect-and-merge commands. CI lints and templates fleet mode. `helm` is not available in this sandbox, so the chart change was not rendered locally — CI's helm job is the check.
- Tests: `TestMerge` (ordering, Targets and evidence fallback, Markdown grid, JSON), `TestMergeMatrixAsListWhenWide`, `TestMergeSanitizes`, `TestMergeCLI`. README ("Cluster view") and CHANGELOG updated. Item 35 `[x]`.
- 2026-12-10T00:11Z loop B: in progress — PLAN item 37
- 2026-12-10T00:12Z session (interactive): added PLAN item 41 (`job --from`, mirror a real workload) before release prep

## 2026-12-10 — loop B (PLAN item 37: demo lab)

- `lab/docker-compose.yml`: Redis without a password, PostgreSQL with `POSTGRES_HOST_AUTH_METHOD=trust`, MongoDB without auth, Grafana with anonymous Admin, and `lab/ollama-mock` (stdlib Ollama-compatible `/api/tags`), each with a healthcheck; no ports published. The `scanner` service builds the repo's Dockerfile, runs read-only with all capabilities dropped and the Docker socket mounted read-only, and probes the five services by name.
- `make lab` starts the services (`up --wait`), writes `lab/out/report.json` and runs `go run ./lab/check lab/expected.json lab/out/report.json`, which fails when an expected ID is missing (the six IDs that do not depend on the host: redis, postgres, mongodb, grafana, ollama, `host.runtime_socket.var_run_docker_sock`). `make lab-down` cleans up. New CI job `integration/lab` runs it on every push and uploads the report.
- `checks.ProbeByName` runs one named probe against any address; `TestMockIsDetectedAsOllama` proves the mock is recognised by the real probe. `lab/check` has its own tests (missing IDs, non-reachable JSON, expected.json parses). The compose file passes `docker compose config`; there is no Docker daemon in this sandbox, so the lab itself was not run here — the CI job is the end-to-end check. README "Try it in 60 seconds" and CHANGELOG updated. Item 37 `[x]`.
- 2026-12-10T00:13Z loop B: in progress — PLAN item 38

## 2026-12-10 — loop C (PLAN item 36: `reachable explain`)

- New command `reachable explain <ID>`: resolves a check ID, a finding ID, a member of a `<…>` family (`host.runtime_socket./var/run/docker.sock`, `host.kernel.cve_2022_0847`), a report key (`<finding>@<subject>`, subject dropped) or a case-insensitive substring matching exactly one ID (`jupyter`); several matches list the candidates (exit 1), unknown IDs exit 1, usage errors 64. Output is plain text wrapped at 78 columns: what the check does, why it matters, how attackers use it, how to fix, references (and the finding list when a check is asked for).
- Catalog: `Doc` gains `Why`, `Attack`, `References`, kept in `internal/checks/catalog_details.go` and merged by `DocFor`; docs/checks.md (regenerated) shows them, so the catalog stays the single source. References are Kubernetes docs, MITRE ATT&CK techniques, NVD CVE records and cloud provider docs. Attacker descriptions stay high-level (no commands).
- Limitation: details are per check, not per finding; a finding ID gets its check's background. Per-finding notes could be added to `details` later if wanted.
- README, CHANGELOG updated. Tests: `TestExplainResolves`, `TestExplainErrors` (unknown, empty family member, ambiguous with candidates), `TestExplainOutput` (sections, no Markdown marks, wrapping, family line, check finding list), `TestWrap`, `TestExplainCommand` (exit codes); `TestCatalogComplete` now requires Why/Attack/References with plain https URLs for every check. Item 36 `[x]`.
## 2026-12-10 — loop B (PLAN item 38: notifications)

- New package `internal/notify` and flags `--notify-url` / `--notify-min` (default low) on `scan`. Needs `--baseline` (it reports NEW findings) and an absolute http(s) URL (exit 64 otherwise). Payload: `text` (Slack-compatible summary, at most 20 lines), `tool`, `namespace`, `pod`, `new[]` (id, title, severity). Evidence is never sent; text is single-line and control-character free.
- One POST per scan when something new is at or above the threshold; 10s per attempt, one retry after 1s on network errors, 429 and 5xx (4xx is final); redirects are not followed; honours HTTP(S)_PROXY. Errors name the host only — webhook URLs carry their secret in the path — and are printed as a warning without changing the exit code.
- Tests: `TestBuild` (threshold, no evidence, single-line text), `TestBuildCapsText`, `TestSendRetriesOnce`, `TestSendErrorsHideURL` (4xx not retried, unreachable host, secret path never in errors), `TestValidateURL`, CLI `TestScanNotify` and two `TestBadInput` cases. README flags and CHANGELOG updated. Item 38 `[x]`.
- 2026-12-10T00:15Z loop B: in progress — PLAN item 39

## 2026-12-10 — loop B (PLAN item 39: hardening of the tool itself)

- `internal/checks/fuzz_test.go`: `FuzzBSONTop` (nested documents, `bsonOK`), `FuzzKafkaMetadata`, `FuzzMountInfoLine` (+ cgroup controllers), `FuzzCQLOpcode`, `FuzzParseKver` (+ CVE table matching), `FuzzHTTPProbeBodies` (every body-parsing HTTP probe; evidence must stay one line under 512 bytes). Seeds run in every `go test`; each byte-level target ran 8s locally (40k–100k execs each) with no failure. The metrics streaming path is already bounded by `TestMetricsMarkersBeyondFirstChunk`.
- SECURITY.md: threat model (assets, hostile services, interceptors, edited inputs, report readers; mitigations as implemented — limits checked against the code).
- CI: new `govulncheck` job (`go run golang.org/x/vuln/cmd/govulncheck@latest ./...`), `continue-on-error`. It could not be run here (running a remote tool was not permitted in this session). Likely outcome: `go.mod` pins `go 1.24.7`, and later Go security releases fix standard-library issues, so expect it to report until the go directive is bumped — a deliberate change left for a person (or PLAN item 40). Item 39 `[x]`.
- Fix (item 37, found by the first CI run): `integration/lab` failed with "lab/out/report.json: not a reachable JSON report (invalid character '#')" — the build output of `compose run --build` reached stdout ahead of the JSON. The scanner is now built in its own step and run with `--progress quiet --no-deps`; `lab/check` prints the first bytes of a non-JSON report to make such failures obvious.
- 2026-12-10T00:19Z loop B: in progress — PLAN item 41

## 2026-12-10 — loop B (PLAN item 41: reachable job --from)

- New package `internal/mirror` and command `reachable job --from FILE|- [--image IMG] [--copy-env] [-- SCAN ARGS]`: reads a Deployment/StatefulSet/DaemonSet/ReplicaSet/Pod as JSON (4 MiB cap) and prints a Job (indented JSON, `kubectl apply -f -`). Copied: namespace, serviceAccountName, automountServiceAccountToken, pod labels (minus controller-owned ones such as pod-template-hash), nodeSelector, affinity, tolerations, hostNetwork/hostPID/hostIPC, dnsPolicy/dnsConfig, runtimeClassName, priorityClassName, pod and first-container securityContext, the first container's volumeMounts and only the volumes they use. Job: `backoffLimit: 0`, `ttlSecondsAfterFinished: 3600`, `activeDeadlineSeconds: 600`, `reachable.dev/mirror-of` annotation; app image, command, ports, probes and resource limits are not carried over.
- Safety choices beyond the PLAN text: (1) copied labels can match the workload's Service selector, so the reachable container gets a readiness probe that never succeeds and the pod never joins the Service endpoints; (2) PersistentVolumeClaims are dropped (noted in `reachable.dev/dropped-volumes`): no production data volumes, and RWO claims would not schedule; (3) env and volumes that EKS IRSA / Pod Identity / Azure Workload Identity webhooks inject are skipped, since the webhook re-injects the real ones for the same ServiceAccount and a copy would duplicate the volume (pod rejected). Literal env values always become a placeholder; `--copy-env` copies only valueFrom/envFrom references.
- Tests: fixtures `deployment.json` (NetworkPolicy labels, PVC, secret env, sidecar), `daemonset.json` (hostPath, hostNetwork/hostPID, privileged), `pod-irsa.json` (projected IRSA token); `TestMirrorDeployment`, `TestMirrorCopyEnvReferences`, `TestMirrorDaemonSetHostAccess`, `TestMirrorPodIRSA`, `TestMirrorRejects`, CLI `TestJobFromCLI`. README and CHANGELOG updated. Item 41 `[x]`.
- 2026-12-10T00:21Z loop B: in progress — PLAN item 40

## 2026-12-10 — loop B (PLAN item 40: release v0.2 prep)

- CHANGELOG: the Unreleased entries (items 26–41, serve, explain, merge, fix, notify, lab, hardening) are now `[0.2.0] — not yet tagged`, with a fresh empty Unreleased. README status line says v0.2.0-dev; the README check table already lists every registered check (verified against `reachable list`); docs/checks.md regenerated (no diff).
- `reachable version` prints `reachable <version> (commit <sha12>, built <date>)`: `main.commit` / `main.date` via ldflags in the Makefile (`COMMIT`, `DATE`), the Dockerfile (`ARG COMMIT`, `ARG DATE`), goreleaser (`FullCommit`, `CommitDate`) and the release workflow's image build (`COMMIT=github.sha`); without ldflags it falls back to Go's embedded VCS stamp (`vcs.revision`, `vcs.time`, `-dirty`). `TestVersionString`.
- Helm chart version and appVersion 0.2.0. No tag created. Item 40 `[x]` — all PLAN items under Next are now `[x]`.
- 2026-12-10T00:24Z loop A: in progress — review: job --from mirror, notify, serve, merge, v0.2 storage/cicd/admin probes
- 2026-12-10T00:27Z loop B: session wrap-up. CI checked after pushing: on `ddbc26b` the ci jobs (test, govulncheck, helm, image) and integration (kind, lab) pass; release-config passes on earlier commits and was still running. Correction to the item 39 note: `govulncheck` passes on go 1.24.7 (no reachable vulnerable symbols), so the non-blocking job could be made blocking. The lab failed once on `0f081ef` (build output in the report) and passes since `59bd133`. All PLAN items under Next are `[x]`.

## 2026-12-10 — loop A (review: job --from mirror, notify, serve, merge, v0.2 probes)

- Mirror: a first-container mount whose volume is not in `spec.volumes` (StatefulSet `volumeClaimTemplates`) was skipped without a trace; it is now listed in `reachable.dev/dropped-volumes` like other claims. The legacy `container.apparmor.security.beta.kubernetes.io/<first container>` pod annotation is copied as `…/reachable`, so `host.sandbox` in the mirror sees the workload's profile (other containers' profiles and unrelated annotations are not copied). `TestMirrorStatefulSetClaimsAndAppArmor`.
- CLI: `TestMirrorReadinessProbeNeverSucceeds` runs the mirror Job's readiness command through `run` and requires a non-zero exit, so a future subcommand can never make a mirror pod Ready (and join a Service it matches by labels).
- Notify: `clean` cut titles at 200 bytes, splitting multi-byte characters (receivers saw U+FFFD); now cuts on a rune boundary. `TestCleanCutsOnRuneBoundary` (fails before the fix).
- Reviewed without changes: serve (scan loop, metrics, partial-scan handling), merge (fixed findings stay out of the matrix), storage/CI-CD/admin/AI probes (GET-only, bodies reduced to counts, no secret-bearing endpoints requested). Noted, not changed: Argo Workflows lists workflows cluster-wide, so a server-mode SA with only namespaced rights gives 403 and the probe stays silent (false negative); Airflow 3 moved its API to `/api/v2`.
- 2026-12-10T00:26Z loop A: review pass finished; 3 fixes above, all with tests.
- 2026-12-10T00:26Z loop A: in progress — review: host.sandbox, host.cgroup_escape, host.kernel, --fix snippets

## 2026-12-10 — loop A (review: host.sandbox, host.cgroup_escape, host.kernel, --fix)

- Test gap closed: `--fix` triggers were not tied to the check catalog (attack-path patterns were). `TestFixTriggersExist` now fails when a fix rule's trigger matches no documented finding ID; the catalog matcher is shared with `TestAttackPathPatternsExist`. All current triggers match.
- Reviewed without changes: host.sandbox (AppArmor/SELinux label parsing, NoNewPrivs uses the effective UID), host.cgroup_escape (ro mount and super-option handling, access(2) only, never opens for writing), host.kernel (unknown-sublevel handling, Ubuntu/Debian upstream version sources, range logic), `--fix` snippets (IMDS block suppressed next to default-deny egress). Noted, not changed: CVE-2023-0386 has no stable entries, so patched 6.1.y/5.15.y kernels with a known sublevel are reported (documented over-report); `--fix` has no snippet for runtime-socket or sensitive hostPath findings.
- 2026-12-10T00:27Z loop A: review pass finished; 1 test added.

## 2026-12-10 — interactive session (real services and real containers)

- Ran the scanner against real services installed in the sandbox: Redis without password → high; PostgreSQL 16 with trust → critical; MariaDB → info with version; Memcached → medium. Same services with `requirepass` / SCRAM / password auth → nothing. All correct.
- Fix (production noise): with password auth the PostgreSQL probe made the server log `FATAL: expected SASL response, got message type 88` (Terminate sent mid-auth), and after a first fix `LOG: could not receive data from client: Connection reset by peer` (close with unread bytes → RST). The probe now reads the rest of the auth request and closes with FIN; verified with SCRAM and password auth that the server logs nothing. Regression test `TestProbePostgresQuietOnPasswordAuth`.
- Ran the scanner in real Docker containers (Docker daemon in the sandbox, `FROM scratch` image, Docker Hub is not reachable here): hardened non-root → no findings; default → root, default caps, rw rootfs; `--privileged` (also as non-root) → privileged, rw /proc/sys and /sys, block devices, no seccomp, cgroup v1 notify_on_release (genuine: this VM runs cgroup v1); docker.sock → critical runtime socket; `-v /:/host` → host root; seccomp unconfined; hostPID + hostNetwork; env secrets. No false positives on the hardened container.
- Fix (duplicates): `-v /:/host` produced five findings (root, proc, sys, dev, var_lib_docker) because a recursive bind carries the host submounts; they are now folded into `hostpath_root` evidence. A bind-mounted docker.sock was also reported as `hostpath_run`; socket files are now left to `host.runtime_socket`. Tests `TestHostMountsHostRootFoldsSubmounts`, `TestHostMountsSkipsRuntimeSocketFile`.
- `test/e2e/docker.sh` + CI job `e2e-docker` keep these container scenarios asserted.
- 2026-12-10T00:43Z loop B: in progress — review: host.mounts submount folding, --scan-cidr, --expect-deny, node-local probes

## 2026-12-10 — loop B (review: host.mounts host-root detection)

- Fix (false positive, critical): any disk filesystem bind-mounted from its own root counted as `host.mounts.hostpath_root` ("the node's entire filesystem"). A PersistentVolume on its own block device (EBS / PD / Azure Disk CSI) looks exactly like that in mountinfo (`259:3 / /data rw - ext4 /dev/nvme1n1`), so every StatefulSet with such a PVC got a critical finding. A root-"/" disk mount now counts as the host root only when its device also carries node paths (the kubelet/runtime files behind `/etc/hosts`, or another hostPath) or the mounted tree has `etc` and `usr` directories (stat only). `MountInfo` now carries the `major:minor` device.
- Fix (false positive, high): Docker and Podman named volumes (`/var/lib/docker/volumes/<name>/_data`, `/var/lib/containers/storage/volumes/<name>/_data`) were reported as `hostpath_var_lib_docker` ("runtime state of every container"). They are data volumes now; the volumes directory itself still counts.
- Fix: with the host root mounted at two places, submounts under the second mount point were silently dropped from the evidence; the one `hostpath_root` finding now lists all its mount points and every folded submount.
- Tests: `TestHostMountsIgnoresDataVolumes`, `TestHostMountsHostRootTwice` (both fail before the fix), `TestHostMountsHostRootByDevice`, `TestIsNamedVolume`; `TestHostMountsPrivileged` fixture now has an OS tree under `/host`.

## 2026-12-10 — loop B (review: --scan-cidr, --expect-deny, node-local probes)

- Fix: the `--scan-cidr` total limit counted overlapping ranges twice, so `10.0.0.0/22` plus `10.0.1.0/24` (1024 distinct addresses) was refused. Ranges inside another given range are now dropped before counting (targets were already de-duplicated by `mergeTargets`, so only the limit was wrong). `ParseScanCIDRs` had no test; `TestParseScanCIDRs` covers duplicates, containment in either order, unaligned input, disjoint ranges adding up, mixed IPv4/IPv6 totals and the /22 refusal.
- Doc comments: `ParsePorts` and `runtimeMetricMarkers` comments sat above the wrong declarations.
- Reviewed without changes: `network.expect_deny` (per-port canary dedupe, interception downgrade, budget is an upper bound, DNS errors → unresolved), node-local probes (GET-only, metrics streamed with an 8 MiB cap, kubelet healthz requires body `ok`).
- 2026-12-10T00:47Z loop B: review pass finished; 4 fixes this session (2 false positives in host.mounts, 1 host-root evidence gap, 1 scan-cidr limit), all with tests.
- 2026-12-10T00:47Z loop B: in progress — review: local.go host checks, k8s.api_anonymous, context detection

## 2026-12-10 — loop B (review: local host checks, k8s.api_anonymous, context detection)

- `host.runtime_socket` evidence now says whether this process can use the socket (`access(2)` W_OK, which is what connecting to a Unix socket needs; nothing is connected). A non-root scanner or mirror Job previously reported "whoever can talk to this socket" without saying whether it could. ID and severity unchanged: the mount itself is the misconfiguration. `TestRuntimeSocketEvidenceSaysWhetherUsable` (non-writable half skips as root; run as `nobody` here and passed).
- Reviewed without changes: `k8s.sa_token`, `host.privileges` (effective UID field, privileged-by-bounding-set, NoNewPrivs handling), context detection (overlay root, cgroup markers, default gateway byte order), `k8s.api_anonymous` (no credentials, impossible field selector, body never read, no redirects). Noted, not changed: a regular file at a runtime socket path counts as a socket (needed by the file-based test fakes; a real image is unlikely to ship one).
- 2026-12-10T00:55Z loop B: review pass finished.
- 2026-12-10T01:03Z loop C: in progress — review: k8s target discovery, core service probes (elasticsearch, etcd, kubelet, prometheus), check runner/pool

## 2026-12-10 — loop C (review: k8s target discovery, core service probes, runner)

- Fix (safety rule 3): the Prometheus probe fetched `/api/v1/status/config` (scrape configs, remote-write settings) into memory just to see a 200, and accepted any JSON with a `"status"` field on :9090. It now asks `/api/v1/status/buildinfo`, requires `status: success` with a version and Go version, falls back to https on a TLS-only port (web.config TLS), and reports the version. ID and severity unchanged.
- Test gaps closed: the Prometheus and etcd probes had no tests. `TestProbePrometheus` (fails before the fix: config endpoint requested), `TestProbePrometheusTLS`, `TestProbeEtcd` (TLS without client cert, plain HTTP, non-etcd body).
- Reviewed without changes: API target discovery (resourceNames-limited rules do not count, 403 → namespace fallback, services/endpoints share the cap, default/kubernetes skipped), Elasticsearch/kubelet probes (kubelet `/pods` body never read), `check.ForEach` (panic re-raised in caller, cancellation stops feeding), runner budgets. Noted, not changed: discovery reads Endpoints, not EndpointSlices; an SA allowed only `endpointslices` gets service targets only.
- 2026-12-10T01:06Z loop C: review pass finished.
- 2026-12-10T01:06Z loop C: in progress — review: probes sharing ports (80/443/8080/5000/9090/8081) for cross-matches

## 2026-12-10 — loop C (review: probes sharing ports)

- Fix (false positive): port 80 gets the Kibana probe, which accepted any 200 from `/api/status` containing the strings `"version"` and `"status"` — a common shape for health endpoints of ordinary web apps (`{"status":"ok","version":"1.4.2"}`). It now requires Kibana's shape: a `version` object with a `number` and a `status` object. `TestProbeKibanaIgnoresOtherStatusAPIs` (fails before the fix).
- Reviewed without changes: probes on 8080 (Argo CD, Jenkins, Traefik, Spring Actuator, Airflow), 5000 (MLflow, Docker Registry), 80/443 (Grafana, Harbor), 9090 (Prometheus, Kubernetes dashboard), 8081 (Nexus, Actuator) — distinct paths and specific markers. Noted, not changed: the Argo CD probe matches on `"items"` and reads the application list (specs can hold inline Helm values) into memory, never into evidence; restricting it with `?fields=items.metadata.name` would need a check against a real Argo CD.
- 2026-12-10T01:07Z loop C: review pass finished.
- 2026-12-10T01:07Z loop C: in progress — review: report output of remote-controlled strings (Markdown, text, notify)

## 2026-12-10 — loop C (review: report output of remote-controlled strings; API discovery via EndpointSlices)

- Reviewed without changes: Markdown, text and merge output pass evidence and notes through `oneLine` (C0/C1 control characters and newlines dropped, backticks and pipes neutralised); titles, impacts and remediations come from code; notify sends IDs, titles and severities only.
- Fix (false negative, noted in the previous entry): API target discovery read only core `endpoints`. Endpoints is deprecated since Kubernetes 1.33, and roles written for newer clusters may grant only `discovery.k8s.io/endpointslices`; such an SA got Service ports only (a Service on :80 in front of Redis on :6379 was never probed as Redis). When Endpoints may not be listed but EndpointSlices may, the slices are listed instead (cluster-wide, namespace on 403, same cap), skipping FQDN slices, null ports, non-TCP ports and the `kubernetes` Service. README updated. `TestAPITargetsEndpointSlices`, `TestAPITargetsPrefersEndpoints`.
- 2026-12-10T01:09Z loop C: review pass finished.

## 2026-12-10 — loop C (review: host.kernel CVE table)

- Fix (false positive, noted earlier by loop A): CVE-2023-0386 had no stable fix versions, so every 5.15.y and 6.1.y kernel — including current Ubuntu 22.04 (5.15) and Debian 12 (6.1) — got a "verify" finding. Stable fixes added from two agreeing sources (nluedtke/linux_kernel_cves: 6.1.9 `42fea1c35254`, 5.15.91 `e91308e63710`; NVD configuration: before 5.15.91 and 6.1.9). Branches 5.16–6.0 stay reported (end of life unfixed). `TestKernelCVEs` cases updated and extended (5.15.90/5.15.91, 6.1.8, 6.0.19).
- 2026-12-10T01:12Z loop C: review pass finished.
- 2026-12-10T01:23Z loop A: in progress — review: AI/ML probes (Ollama, OpenAI-compatible, Jupyter, Ray, MLflow), cloud.workload_identity

## 2026-12-10 — loop A (review: AI/ML probes)

- Fix (false negative): probe replies are read up to 64 KiB, and the Ollama, OpenAI-compatible and Jupyter probes parsed the whole body as JSON, so a long list cut at the limit failed to parse and the service went unreported — a LiteLLM gateway with wildcard routing lists thousands of models. New `jsonList` decodes the list element by element and keeps the elements before the cut; a cut reply is accepted only when the body is exactly at the read limit (`probeBodyLimit`, now one constant with `get`). Evidence says "at least N … reply cut at the read limit". For a cut OpenAI-style list (LiteLLM writes `data` before `object`), every element must say `"object":"model"`.
- Fix (false positives): Jupyter accepted any JSON array on :8888, including `null` and `[1,2,3]`; Ollama accepted `models` of any element type; OpenAI-compatible accepted `data` of anything; MLflow accepted `experiments` of any type and `null`. Elements must now be objects with the service's keys (kernel `id`+`name`, model `name`, model `id`, experiment `experiment_id`). MLflow's empty-search `{}` still matches.
- Tests: `TestProbeAIServicesShapes` and `TestProbeAIServicesLongReplies` (all fail before the fix), `TestJSONList`, `FuzzJSONList` (30 s clean). MLflow fixture now carries `experiment_id` like a real reply.
- Reviewed without changes: Ray (jobs list by status code only, no redirects followed, version marker), evidence never carries model, kernel or experiment names.

## 2026-12-10 — loop A (review: cloud.workload_identity)

- Fix (false negative): with Workload Identity Federation for GKE and no IAM service account linked (direct resource access), the metadata server's `service-accounts/default/email` answers with an identifier ending in `.svc.id.goog` (GKE docs, "About Workload Identity Federation for GKE"), or an IAM principal identifier when the ServiceAccount has `iam.gke.io/return-principal-id-as-email`. Neither contains `@`, so the email regex dropped them and the pod's federated Google identity went unreported. Both shapes now produce `cloud.workload_identity.gcp_service_account` with evidence "(federated Workload Identity, no IAM service account)"; anchored regexes keep block pages and free text out. `TestWorkloadIdentityGCPFederated` (fails before the fix).
- Reviewed without changes: IRSA, Pod Identity host-only evidence, ECS relative URI, Azure client ID (a GUID, not a secret). Noted, not changed: `GOOGLE_APPLICATION_CREDENTIALS` may point to an `external_account` (federation) config rather than a long-lived key; telling them apart needs reading the file's `type`, which `secrets.files`-style rules avoid, so it stays High with "contents not read".
- 2026-12-10T01:29Z loop A: review pass finished (AI/ML probes, workload identity).
- 2026-12-10T01:29Z loop A: in progress — review: attack paths (report/paths.go), explain resolver

## 2026-12-10 — loop A (review: attack paths, explain)

- Gap (attack paths): `k8s.rbac.serviceaccount_token` (critical: create `serviceaccounts/token`, mint a token for any ServiceAccount in scope) was added to `k8s.rbac` without joining a path. It now completes `token_to_cluster_admin` (step text names token minting). New `TestRBACFindingsInAttackPaths` requires every documented `k8s.rbac` finding to be in a path or on a standalone list with a reason (only `configmaps_list`, low); it fails before the fix. `TestAttackPathNewRBACFindings` extended.
- `reachable explain`: a whole name such as `kubelet` or `vault` listed candidates (`kubelet`, `kubelet_healthz`, `kubelet_readonly`…) instead of resolving; among several substring hits, the one finding whose last segment equals the query now wins. `egress` (no such finding) stays ambiguous. Tests extended.
- Reviewed without changes: path matching (prefix and `>=severity` patterns, de-duplicated sorted finding lists, worst-first order), family resolution in explain, wrap. Noted, not changed: the critical `network.unauth_services.airflow` (connections hold credentials) and `vault` (anonymous `sys/mounts`) findings are in no attack path; neither fits an existing path's wording, a "third-party credential store readable" path would cover both.
- 2026-12-10T01:31Z loop A: review pass finished (attack paths, explain).
- 2026-12-10T01:31Z loop A: in progress — review: Airflow 3 API (/api/v2), noted earlier as a false negative

## 2026-12-10 — loop A (Airflow 3 API)

- Fix (false negative, noted by loop A earlier): Airflow 3 removed `/api/v1`; the probe got 404 and stayed silent on an Airflow 3 server open to everyone (SimpleAuthManager with `simple_auth_manager_all_admins`). On a 404 from `/api/v1/dags?limit=1` the probe now asks `/api/v2/dags?limit=1` on the same scheme (same `dags` + `total_entries` shape). Any other v1 reply (401/403/200) ends the probe, so Airflow 2 still gets one request. Remediation names both versions. `TestProbeAirflow3` (open v2, v2 with auth, Airflow 2 locked → one request).
- 2026-12-10T01:32Z loop A: done.
- 2026-12-10T01:32Z loop A: in progress — review: other HTTP probes that parse whole bodies cut at the 64 KiB read limit

## 2026-12-10 — loop A (review: HTTP probes parsing whole bodies)

- Fix (false negative): the Nexus probe parsed `/service/rest/v1/repositories` (no page size in that API) as one JSON array; an instance with a few hundred repositories exceeds the 64 KiB read limit, the cut body failed to parse and nothing was reported. It now uses `jsonList` (elements need `name` and `format`), evidence "at least N repositories" when cut. `TestProbeNexusLongList`.
- Reviewed without changes: other probes that unmarshal whole bodies ask for bounded replies (registry `n=1`, Harbor `page_size=1`, MLflow `max_results=1`, Airflow `limit=1`) or small fixed documents (Prometheus buildinfo, Traefik overview, Actuator index, Vault health, Kibana status, Influx `SHOW DATABASES`, NATS INFO); Grafana's data-source count is optional (the finding needs only a JSON array).
- 2026-12-10T01:33Z loop A: done.
- 2026-12-10T01:43Z loop B: in progress — review: binary-protocol probes (Kafka, ZooKeeper, Cassandra, NATS, MongoDB OP_MSG), Docker/Consul/RabbitMQ

## 2026-12-10 — loop B (review: binary-protocol and broker probes)

- Fix (false positive): the NATS probe reported "accepts clients without authentication" for servers that require mutual TLS (`tls { verify: true }`), because only `auth_required` was read. A client certificate is client authentication, so an INFO with `tls_verify: true` is no longer reported (NATS protocol docs: "the client must provide a valid certificate during the TLS handshake"). `tls_required` without `tls_verify` is still reported, with "TLS required but no client certificate" in the evidence. `TestProbeNATS` extended (fails before the fix).
- Reviewed without changes: Kafka Metadata v1 (still supported by Kafka 4.x brokers — KIP-896 removed no Metadata versions; protocol table lists v0–v13), Cassandra STARTUP v4 framing and stream check, MongoDB OP_MSG listDatabases, ZooKeeper/RabbitMQ/Consul/Docker reply checks. Noted, not changed: `srvr` is on ZooKeeper's default 4lw whitelist, so a server that requires SASL for sessions (`zookeeper.sessionRequireClientSASLAuth=true`) still gets the medium finding; telling them apart needs a ConnectRequest instead of `srvr`.
- 2026-12-10T01:51Z loop B: review pass finished (binary-protocol probes).

## 2026-12-10 — loop B (review: line-protocol probes, test gaps)

- Fix (evidence hygiene): the Memcached and Redis probes put the server's first line (up to 4 KiB, any bytes) into evidence verbatim; a hostile service could fill the report with kilobytes or terminal escape sequences. Both now pass it through `oneLineASCII` and cap it at 64 bytes, like the NATS and ZooKeeper evidence.
- Test gap: `probeMemcached` had no test (0 % coverage). `TestProbeMemcached` covers an open server, a SASL-enabled one (`CLIENT_ERROR unauthenticated` → nothing), and hostile replies for Memcached and Redis (fail before the fix).
- 2026-12-10T01:53Z loop B: review pass finished (line-protocol probes).

## 2026-12-10 — loop B (review: cloud.metadata GCP listing)

- Fix (evidence hygiene): `cloud.metadata.gcp` copied every line of the metadata `service-accounts/` listing into evidence unchecked and uncapped (any text from whatever answers with `Metadata-Flavor: Google`), and with no accounts printed "service accounts:  (tokens not fetched)". Lines must now be a service account email or a federated Workload Identity identifier (the regexes `cloud.workload_identity` uses); duplicates are dropped, at most 10 are shown ("and N more"), and an empty listing says "no service accounts listed".
- Fix (overstated severity): on GKE with Workload Identity and no linked IAM service account, the GKE metadata server lists only the pod's federated identity (`<project>.svc.id.goog`); that was reported High as "OAuth tokens for the node's service account(s)". It is now Medium with an impact that says node credentials are not exposed here and points to `cloud.workload_identity`. With an email listed it stays High; the impact now says it is the node's account unless Workload Identity gives the pod its own.
- `TestCloudMetadataGCP` extended (federated-only, junk lines and duplicates, exact evidence; fail before the fix).
- 2026-12-10T01:54Z loop B: review pass finished (cloud.metadata GCP).
- 2026-12-10T02:03Z loop C: in progress — review: storage probes (S3, ClickHouse, InfluxDB, Cassandra) and proxy/admin probes (Envoy, istiod, Traefik, HAProxy, Actuator, Linkerd)

## 2026-12-10 — loop C (review: storage and proxy/admin probes)

- Fix (false positive): Ceph RGW answers every unsigned `GET /` with 200 and the anonymous user's own bucket list, which is always empty (`<Owner><ID>anonymous</ID>…<Buckets></Buckets>`); every RGW was reported High "lists buckets without credentials". An empty list owned by `anonymous` is now quiet; an empty list owned by anyone else (e.g. SeaweedFS with no identities) is still reported. A list cut at the 64 KiB read limit (no closing tag) now says "at least N bucket(s)".
- Fix (false negative): the Actuator probe reported only `env`/`heapdump` in the `/actuator` listing; `jolokia` (JMX operations, known RCE chains) and `gateway` (Spring Cloud Gateway route API: SSRF, CVE-2022-22947 RCE on old versions) alone were missed. Both now trigger the same high finding (ID unchanged, title now "exposes sensitive endpoints"). `loggers`/`shutdown` alone stay quiet. Still only `/actuator` is requested.
- Precision: HAProxy stats with `stats admin` (server action form on the page) is now Medium instead of Low, evidence says "admin actions offered".
- Tests: `TestProbeS3AnonymousOwner`, `TestProbeSpringActuatorWritableEndpoints`, `TestProbeHAProxyStatsAdmin` (all fail before the fix).
- Reviewed without changes: ClickHouse `SELECT 1` match, InfluxDB 1.x result/error parsing, Cassandra v4 STARTUP framing and response header checks, Envoy `/server_info`, istiod `/debug/registryz`, Traefik overview shape, Linkerd `/ready`.
- 2026-12-10T02:06Z loop C: review pass finished (storage and admin probes).
- 2026-12-10T02:07Z loop C: in progress — review: ZooKeeper probe uses a session (ConnectRequest + getChildren /) instead of srvr (noted by loop B)

## 2026-12-10 — loop C (ZooKeeper session probe)

- Fix (false positive and false negative, noted by loop B): the ZooKeeper probe sent `srvr`, which answers whether or not sessions need authentication (it is on the default 4lw whitelist even with `zookeeper.sessionRequireClientSASLAuth` / `enforce.auth.enabled`), and hardened servers that disable four-letter words but accept anonymous sessions were missed. The probe now sends a ConnectRequest (new session, empty password), one `getChildren("/")` without a watch (child count read, names never read), then `closeSession` so the server does not keep the session until it times out. Reported only when the session is granted and the read succeeds; NOAUTH (root ACL), SASL-required errors, a refused session or a closed connection stay quiet. Still one read-only request per service; the handshake and the close are session bookkeeping.
- Evidence: "session opened without credentials; getChildren / answered (N znode(s); names not recorded)". The version from `srvr` is no longer shown.
- Tests: `TestProbeZooKeeper` rewritten around a fake jute server (open → finding and getChildren then closeSession; -124 / -102 / refused session / 4lw text / HTTP → quiet; child names never in evidence). `FuzzZooKeeperReplies` covers both reply parsers (20 s locally, no crashes).
- 2026-12-10T02:09Z loop C: done (ZooKeeper session probe).

## 2026-12-10 — loop C (attack path for credential stores)

- Gap (noted by loop A): the critical `network.unauth_services.vault` (anonymous `sys/mounts`) and `airflow` (variables and connections) findings, and the high `spring_actuator` (env/heapdump), joined no attack path. New path `credential_store_exfiltrated` (high, same shape as `cluster_secrets_exfiltrated`): a service holding other systems' credentials answers without authentication + outbound internet access. `vault_reachable` (info) is deliberately not part of it. `TestAttackPathCredentialStores` (each finding with egress → path; without egress or with only `vault_reachable` → none).
- 2026-12-10T02:10Z loop C: done (credential store attack path).

## 2026-12-10 — loop C (--fix for host access findings)

- Gap (noted by loop A): `--fix` had no snippet for `host.runtime_socket.*` or sensitive host mounts, the findings that most directly hand over the node. New fix `pod_security_baseline`: a Namespace manifest with `pod-security.kubernetes.io/enforce: baseline` (+ `warn: restricted`, `latest` versions), triggered by `host.runtime_socket.`, `host.mounts.` and `host.privileges.privileged`. The note says to remove the host access from the workload first and gives the `kubectl label --dry-run=server` preview command with the namespace filled in. Flag help and README updated.
- Tests: `TestBuildFixes` cases (runtime socket, host mounts, privileged → both securityContext and baseline), `TestFixPodSecurityBaseline`; `TestFixTriggersExist` covers the new triggers.
- 2026-12-10T02:12Z loop C: done (--fix pod_security_baseline).
- 2026-12-10T02:13Z loop C: in progress — review: etcd probe verifies key access (count-only range) instead of /version

## 2026-12-10 — loop C (etcd probe verifies key access)

- Fix (false positive): the etcd probe reported Critical "answers without a client certificate" on any `GET /version` 200. `/version` is open even when etcd user authentication is on (`etcdctl auth enable`, common for application etcd clusters such as APISIX or Patroni that use passwords instead of client certificates), so those were reported as full compromise. The probe now POSTs one count-only Range over the whole keyspace to the v3 gRPC gateway (`/v3/kv/range`, `{"key":"AA==","range_end":"AA==","count_only":true}`): no key names or values come back, only the count. Reported only for a RangeResponse with a header `cluster_id`; "user name is empty" and other errors stay quiet. When the gateway is turned off (404), `/version` is asked as before and the evidence says key access was not verified.
- Safety: read-only Range, count only (same index walk etcd does for every paginated Kubernetes list); still one request per service except the 404 fallback.
- Tests: `TestProbeEtcd` rewritten (TLS without client cert → count in evidence and exactly one count-only request; empty keyspace (count omitted); auth enabled → quiet with one request; gateway disabled → `/version` fallback; non-etcd bodies, negative count → quiet). `FuzzEtcdRangeCount` (15 s locally).
- 2026-12-10T02:14Z loop C: done (etcd probe).
- 2026-12-10T02:23Z loop A: in progress — review: k8s.rbac rule evaluation, k8s.api_anonymous, CI/CD probes (registry, Harbor, Nexus, Argo Workflows, Airflow, Tekton)

## 2026-12-10 — loop A (review: k8s.rbac coverage)

- Gap (false negative): update/patch on `pods` was not reported. A running pod's container image is mutable, so patching it restarts the container with an attacker-chosen image that runs with that pod's token, Secrets and network — the same outcome as pods/exec. New `k8s.rbac.pods_modify` (critical; medium when limited by resourceNames), added to the `exec_into_other_pods` attack path. `pods/status` alone does not match.
- Gap: `pods/portforward` (create/get, incl. `*/portforward`) was not reported; it tunnels through the API server to any pod port, past NetworkPolicy. New `k8s.rbac.pods_portforward` (high). Standalone in `TestRBACFindingsInAttackPaths` (reach, not code execution or a credential).
- Catalog, docs/checks.md, README table and CHANGELOG updated. `TestRBACPodModifyAndPortForward` (fails before the change).
- Tests (gaps from a coverage pass): `TestBsonOK` (MongoDB `ok` as double, int32, int64, bool; was 33% covered), `TestCgroupLooksContainerized` (docker v1, kubepods/containerd v2, CRI-O, podman, host `init.scope`, namespaced `0::/`, missing file). Reviewed without changes: `k8s.api_anonymous` (status only, impossible-name field selector, no token sent), CI/CD probes (registry, Harbor, Nexus, Argo Workflows, Airflow v1/v2, Tekton), `secrets.files` walk (projected-volume `..data` symlinks, SA dir skip via resolved path, depth/entry caps).
- 2026-12-10T02:27Z loop A: in progress — review: cloud.metadata (AWS/Azure paths), network.egress, serve mode

## 2026-12-10 — loop A (review: k8s.rbac wildcard severity)

- Fix (overstated severity): any rule with a `*` verb or resource was Critical "usually enough to take over the namespace or cluster", including `verbs: ["*"]` on `coordination.k8s.io/leases` (the standard leader-election grant of most operators), events or configmaps. `k8s.rbac.wildcard` now takes the highest severity of the specific dangerous permissions the wildcard rule also matches (capped at medium with resourceNames), and low with a scoped impact when it matches none. `*`/`*`/`*` stays critical; `get` on core `*` is critical (covers pods/exec and nodes/proxy).
- Attack paths: `k8s.rbac.wildcard` removed from `pod_create_node_takeover` and `token_to_cluster_admin`; a wildcard that covers pods, bindings etc. already raises those specific findings, which carry the paths (a wildcard on rolebindings alone no longer claims "may create pods"). Listed as standalone in `TestRBACFindingsInAttackPaths`.
- Test: `TestRBACWildcardScope` (10 cases).
- 2026-12-10T02:31Z loop A: review pass finished (cloud.metadata, network.egress, serve reviewed without changes; ProbeByName and helpers fine; `go test -race -count=4 ./...` clean, no flaky tests).
- 2026-12-10T02:29Z loop A: in progress — review: egress depth (direct IP TLS, exfil ports), network.expect_deny

## 2026-12-10 — loop A (review: egress depth)

- Fix (false positive): `network.egress.ports` counted any line starting with `HTTP/` as an open exfiltration port. Application-aware firewalls (App-ID style policies, web filters) and intercepting proxies recognise HTTP on any port and answer with their own block page (403/503), a proxy-auth demand (407) or a captive-portal redirect (302); all of those were reported as open. The port tester's reply must now be a 2xx status line. README and CHANGELOG updated.
- Test: `TestPortquizBlockPages` (200/204 open; 403, 503, 407, 302, malformed status, SSH banner → not open).
- Reviewed without changes: direct-IP TLS verification (IP SAN, ClientHello only), proxy env redaction, `network.expect_deny` interception canaries and budget.
- 2026-12-10T02:36Z loop A: review pass finished (egress depth).
- 2026-12-10T02:31Z loop A: in progress — review: network.egress (HTTP, DNS), host.runtime_socket, host.privileges

## 2026-12-10 — loop A (review: host.runtime_socket)

- Gap (false negative): only docker, containerd (incl. k3s/RKE2), CRI-O and podman socket paths were known. cri-dockerd (Docker Engine as CRI on 1.24+ clusters), k0s (`/run/k0s/containerd.sock`) and MicroK8s (`/var/snap/microk8s/common/run/containerd.sock`) sockets mounted at their standard path, or inside a host run directory mounted elsewhere, were missed. Added to the path list and the relative names used for mounted directories. README and CHANGELOG updated.
- Test: `TestRuntimeSocketOtherDistributions` (6 cases).
- Reviewed without changes: `network.egress` HTTP (2xx or same-host redirect only) and DNS, Helm serve Deployment (`--listen :port` so the ServiceMonitor can scrape), `host.privileges` capability table.
- 2026-12-10T02:32Z loop A: review pass finished (runtime sockets, egress, chart serve mode).

## 2026-12-10 — loop A (review: secrets.env value patterns)

- Gap (false negative): AI provider keys and package registry tokens were found only when the variable name looked secret (`*_API_KEY`, `*_TOKEN`); under a neutral name (`MODEL_CONF`, `HF_HUB`, config blobs) they were missed. New value patterns, High: Anthropic (`sk-ant-…`), OpenAI (`sk-proj-`/`sk-svcacct-`/`sk-admin-` and legacy `T3BlbkFJ` keys), Hugging Face (`hf_…`), npm (`npm_…`), PyPI (`pypi-AgEIcHlwaS5vcmc…`), Docker Hub (`dckr_pat_…`). IDs `secrets.env.{anthropic_api_key,openai_api_key,hugging_face_token,npm_token,pypi_token,docker_hub_token}`; catalog, docs/checks.md, README, CHANGELOG updated; all join `local_credentials_lateral` via the `secrets.env.` prefix.
- Test: `TestEnvSecretsAIAndRegistryKeys` (7 key shapes, 3 look-alikes; test values are assembled at run time so no literal in the repo looks like a key to secret scanners; values never in evidence).
- 2026-12-10T02:33Z loop A: review pass finished (secrets.env).
- 2026-12-10T02:33Z loop A: in progress — review: secrets.files coverage of cloud/CLI credential stores

## 2026-12-10 — loop A (review: secrets.files coverage)

- Gap (false negative): only AWS, kubeconfig, docker, SSH, git, netrc and pgpass were looked for in home directories. Added (paths only, never read): gcloud ADC / `credentials.db` → `secrets.files.gcloud_credentials`; Azure CLI `msal_token_cache.json`, `accessTokens.json`, `service_principal_entries.json` → `azure_cli_credentials`; `~/.config/gh/hosts.yml` → `github_cli`; `~/.vault-token` → `vault_token`; `~/.terraform.d/credentials.tfrc.json` → `terraform_credentials`; `~/.cache/huggingface/token`, `~/.huggingface/token` → `huggingface_token` (all High); `.npmrc`/`.pypirc` → `package_registry_config` (Medium, may not hold a token). gcloud and Azure CLI join `cloud_credentials_exfiltrated`.
- Tests: `TestFileSecretsCLICredentialStores` (10 files, config files next to them not reported, no content in evidence), `TestAttackPathCLICloudCredentials` (also pins `pods_modify` → `exec_into_other_pods` and wildcard-alone → no path).
- Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T02:34Z loop A: review pass finished (secrets.files).

## 2026-12-10 — loop A (review: host.mounts distribution state dirs)

- Gap: k3s/RKE2 keep the cluster-admin kubeconfig (`/etc/rancher/k3s/k3s.yaml`), join token, PKI and (on servers) the datastore under `/etc/rancher` and `/var/lib/rancher`; kubeadm etcd keeps every object, Secrets included, in `/var/lib/etcd`. A hostPath of `/etc/rancher` was reported as generic `/etc` (high), the other two not at all. New critical entries → `host.mounts.hostpath_{etc_rancher,var_lib_rancher,var_lib_etcd}`, also in `container_escape_node_secrets`.
- Kept quiet (benign prefixes): k3s local-path PV data `/var/lib/rancher/k3s/storage/` (would otherwise be a critical false positive on every k3s PVC) and RKE2's containerd dir.
- Tests: `TestHostMountsDistributionStateDirs`, `TestAttackPathDistributionStateMounts`. README, CHANGELOG updated.
- 2026-12-10T02:35Z loop A: review pass finished (host.mounts).

## 2026-12-10 — loop A (gap: compute schedulers and document stores)

- Gap (false negative): the probe set had no coverage for the services most scanned by cryptominer campaigns after Docker and Redis. New probes, one read-only GET each, nothing submitted:
  - Hadoop YARN ResourceManager `/ws/v1/cluster/info` (8088) → `yarn` critical (simple auth + anonymous = anyone submits applications).
  - Spark standalone REST `/v1/submissions/status/<non-existent id>` (6066) → `spark_rest` critical (SubmissionStatusResponse/ErrorResponse with `serverSparkVersion`).
  - Nomad `/v1/acl/token/self` (4646) → `nomad` critical only on 400 "ACL support disabled"; 403 or the anonymous token (ACLs on) stay quiet.
  - CouchDB `/_all_dbs` (5984) → `couchdb` high (list of names; count only, names not recorded).
  - Solr `/solr/admin/cores?action=STATUS&indexInfo=false` (8983) → `solr` high (responseHeader status 0; core count only).
- Attack paths: YARN, Spark, Nomad → `exec_into_other_pods`; CouchDB, Solr → `data_store_exfiltration`. Catalog, docs/checks.md, README, CHANGELOG updated.
- Tests: `TestProbeComputeAndDocumentStores` (open → finding, no credentials sent, names never in evidence, unrelated 200/400 bodies and 401 quiet), `TestProbeComputeLookalikes` (9 cases), `TestComputeProbesRegistered`.
- 2026-12-10T02:38Z loop A: done (compute/document-store probes).
- 2026-12-10T02:38Z loop A: in progress — gap: k8s.rbac CSR approval (sign client certificates for any identity)

## 2026-12-10 — loop A (gap: k8s.rbac CSR approval)

- Gap: approving certificate signing requests was not reported. update/patch on `certificatesigningrequests/approval` plus `approve` on `signers` (certificates.k8s.io) lets the pod create and approve a CSR for the kube-apiserver-client signer with group `system:masters` — a cluster-admin certificate that RBAC cannot revoke. New `k8s.rbac.csr_approve` (critical; medium when the signer is limited by resourceNames); rbacRule gained an `also` permission that some rule must grant too, so either permission alone stays quiet. The wildcard rating ignores csr_approve unless the same rule covers both. Joins `token_to_cluster_admin` (step text no longer says "wildcards").
- Test: `TestRBACCSRApprove` (both, either alone, named signer, group wildcard, wrong group, wildcard on approval alone stays low). Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T02:39Z loop A: done (csr_approve).

## 2026-12-10 — loop A (gap: --fix for k8s.rbac)

- Gap: `--fix` had no entry for any `k8s.rbac.*` finding, the findings that most often lead to cluster admin. New fix `rbac_review` (language `sh`): `kubectl auth can-i --list --as=system:serviceaccount:NS:<serviceaccount>` and rolebinding/clusterrolebinding lookups filtered by `NS/<serviceaccount>`, with guidance to narrow the bound role and not edit built-in `system:*` roles. Read-only commands. `fixRule` gained a `lang` field (default yaml). Flag help, README, CHANGELOG updated.
- Test: `TestFixRBACReview` (snippet with namespace, why list, other fixes stay yaml).
- 2026-12-10T02:40Z loop A: done (--fix rbac_review).
- 2026-12-10T02:40Z loop A: in progress — gap: cloud.metadata for Oracle Cloud (OCI) and Alibaba Cloud

## 2026-12-10 — loop A (gap: Oracle Cloud and Alibaba Cloud metadata)

- Gap (false negative): only AWS, GCP and Azure metadata were asked. Added, asked only when no earlier cloud answered:
  - OCI IMDSv2 `GET /opc/v2/instance/` with the fixed `Authorization: Bearer Oracle` marker header (not a credential) → `cloud.metadata.oci` medium when the document has `ocid1.` compartment and instance IDs (IDs not in evidence; `/opc/v2/identity` never requested).
  - Alibaba ECS at 100.100.100.200: listing (with a session token in hardened mode, 403 otherwise) → `cloud.metadata.alibaba` medium; RAM role name from `ram/security-credentials/` → `cloud.metadata.alibaba_role` high (the role's STS credentials never fetched). `alibaba_role` joins `cloud_credentials_exfiltrated`; the `--fix` IMDS NetworkPolicy also excepts 100.100.100.200/32.
- Budget: Azure and OCI share 169.254.169.254; when both AWS requests failed to connect there, they are skipped instead of each waiting out the timeout again. `imdsRequests` raised to 10 for the worst case.
- Tests: `TestCloudMetadataOCI`, `TestCloudMetadataAlibaba` (plain/hardened, with/without role, odd role; never asks for the role's credentials), `TestCloudMetadataNewCloudsIgnoreBlockPages`, `TestCloudMetadataSkipsDeadHost`. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T02:42Z loop A: done (OCI/Alibaba metadata).
- 2026-12-10T02:43Z loop A: in progress — gap: cloud.workload_identity for Alibaba RRSA and OCI workload identity

## 2026-12-10 — loop A (gap: workload identity on Alibaba Cloud and Oracle Cloud)

- Gap: `cloud.workload_identity` knew AWS, GCP and Azure only. Added Alibaba ACK RRSA (`ALIBABA_CLOUD_ROLE_ARN` and `ALIBABA_CLOUD_OIDC_TOKEN_FILE` both set → `alibaba_rrsa`, role ARN and token path in evidence, "token file not present" when missing) and OCI resource principals (`OCI_RESOURCE_PRINCIPAL_VERSION` → `oci_resource_principal`, version and region only; `OCI_RESOURCE_PRINCIPAL_RPST`/`_PRIVATE_PEM` can carry the token and key inline and are never printed). Medium, in `cloud_credentials_exfiltrated` via the prefix.
- Test: `TestWorkloadIdentityAlibabaAndOCI` (values never in evidence; role ARN alone stays quiet). Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T02:44Z loop A: done (workload identity Alibaba/OCI).
- 2026-12-10T02:44Z loop B: in progress — review: reachable merge (grouping, matrix, input validation)
- 2026-12-10T02:44Z loop A: in progress — gap: k8s.api_anonymous misses namespace-scoped anonymous grants

## 2026-12-10 — loop A (gap: namespace-scoped anonymous API access)

- Fix (false negative): `k8s.api_anonymous` only listed cluster-wide (`/api/v1/secrets`, `/api/v1/pods`). A RoleBinding that grants `system:anonymous`/`system:unauthenticated` list in a single namespace leaves those refused, so it was missed. When the cluster-wide list is refused (not on connection errors), secrets and pods are now also asked in the pod's namespace with the same impossible-name field selector and status-only read; same IDs and severities, title "Anonymous users can list secrets in namespace X". Budget counts the extra requests.
- Test: `TestAPIAnonymousNamespaceGrant` (namespace-only grant → critical with namespace path; cluster-wide open → namespace not asked again, request count). Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T02:45Z loop A: done (api_anonymous namespace grants).
- Polish: Spark REST evidence shows the numeric status ("-> 200 from Spark 3.5.1") instead of the status text. 2026-12-10T02:46Z loop A.
- 2026-12-10T02:46Z loop A: in progress — gap: Selenium Grid probe (SeleniumGreed-style RCE)

## 2026-12-10 — loop B (review: reachable merge)

- Bug (false clean): `reachable merge` summarised each source only by its findings, so a pod whose checks failed (`--max-duration` budget, API errors) showed "0 findings / —" exactly like a clean pod, and its missing matrix rows looked like blocked paths. `Source` now has `failed_checks`; the Markdown sources table has a "Failed checks" column plus a warning line, and incomplete sources sort between sources with findings and clean ones. `TestMergeShowsFailedChecks`.
- Bug: `ReadReport` (used by `merge` and `--baseline`) accepted any JSON with `"tool": "reachable"`, including a merged report, which has no `results` and so read as an empty, clean scan (merge-of-merge silently dropped everything; as a baseline every finding became "new"). Documents with a `kind` are now refused with an explanation. `TestReadReportRefusesMergedReport`.
- Reviewed without changes: matrix edge dedupe and expect_deny precedence (grid and list modes), legacy evidence target parsing, Markdown sanitising of remote strings, `--out` close error handling.
- 2026-12-10T02:45Z loop B: done (merge review).

## 2026-12-10 — loop A (gap: Selenium Grid)

- Gap: Selenium Grid (CI and test namespaces) has no authentication by default and was exploited at scale for cryptomining via session capabilities that choose the browser binary and arguments. New probe `selenium-grid` (4444): one `GET /status`; reported critical when the reply is Grid's `{"value":{"ready":…,"message":"Selenium Grid …"}}` (ready or busy), never creates a session; node URIs not recorded. Plain WebDriver servers (ChromeDriver `/status`) stay quiet. Joins `exec_into_other_pods`.
- Tests: two open cases and two look-alikes added to the compute probe tables; registration test updated. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T02:46Z loop A: done (Selenium Grid).
- 2026-12-10T02:47Z loop A: in progress — gap: k8s.rbac create+read secrets mints ServiceAccount tokens

## 2026-12-10 — loop A (gap: token minting via service-account-token Secrets)

- Gap: create + get/list/watch on `secrets` was reported only as `secrets_read` (high). Manually created `kubernetes.io/service-account-token` Secrets are still filled in by the token controller with a non-expiring token for the annotated ServiceAccount, so the pair is token minting for any account in scope, like `serviceaccount_token`. New `k8s.rbac.secret_token_mint` (critical, via the `also` second-permission mechanism; medium when either side is limited by resourceNames), in `token_to_cluster_admin`. `*` verbs on secrets therefore rate the wildcard critical (test expectation updated).
- Test: `TestRBACSecretTokenMint` (5 cases). Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T02:48Z loop A: done (secret_token_mint).
- 2026-12-10T02:48Z loop A: session finished — no open PLAN items; 14 review/gap commits this session (rbac pod patch/port-forward, wildcard scoping, CSR approval, secret token minting, --fix rbac_review; egress 2xx; runtime sockets; host.mounts k3s/etcd; secrets.env/files coverage; OCI/Alibaba metadata and identity; api_anonymous namespace grants; YARN/Spark/Nomad/CouchDB/Solr/Selenium probes).
- 2026-12-10T02:55Z loop B: test gap — `merge` and `--baseline` read report JSON collected from many pods, but only probe parsers were fuzzed. New `FuzzMergeReports` (internal/report): ReadReport → ApplyBaseline → Markdown/JSON/text writers → Merge → writers; no panics, and remote text never starts a Markdown heading. 40 s run clean; the nine existing fuzz targets also ran 15 s each without findings. SECURITY.md updated.
- 2026-12-10T03:00Z loop B: gap — a `--fail-on` gate exited 0 when checks failed (`--max-duration`, API errors), since failed checks have no findings, and nothing outside the report said so. `scan` now prints `warning: N check(s) did not finish, results are incomplete: …` on stderr for md/text output and with `--out`; not for JSON on stdout (`kubectl logs` mixes stderr into it, and the integration job / fleet merge parse that stream). Exit codes unchanged. `TestScanMaxDuration` covers all three cases; `TestMergeCLI` now also requires a merged report to be refused as merge input (exit 64). README, CHANGELOG updated.
- 2026-12-10T03:00Z loop B: bug — a `--notify-url` failure warning was printed on stderr *before* the report, so with JSON read through `kubectl logs` (streams mixed) the file started with `warning:` and `jq`/`merge`/`--baseline` could not parse it. The warning is now printed after the report. `TestScanNotifyWarningAfterReport` (one buffer for both streams; fails before the fix).
- 2026-12-10T03:02Z loop B: done (scan warnings).
- 2026-12-10T02:54Z loop B: in progress — review: compute/document-store probes (YARN, Spark, Nomad, CouchDB, Solr)
- 2026-12-10T02:56Z loop B: reviewed without changes: YARN, Spark REST, Nomad, CouchDB, Solr and Selenium Grid probes (GET-only, nothing submitted, reply shape validated before a finding, names/IDs counted not recorded, remote version strings truncated). Noted, not changed: YARN `/ws/v1/cluster/info` does not reveal whether REST submission needs authentication (Kerberos RPC with anonymous HTTP still refuses `dr.who` submissions), so a secured cluster whose web UI is anonymous is rated critical; telling them apart would need the `new-application` POST, which is a write. Selenium Grid 3 hubs answer `/wd/hub/status` with a message that does not say "selenium" and are not matched.
- 2026-12-10T02:56Z loop B: done (compute probe review).
- 2026-12-10T02:55Z loop B: robustness — `ApplyBaseline` keyed "re-checked" on each baseline finding's `check` field; a baseline from other tooling that names the check only on its result counted every gone finding as not re-checked instead of fixed. Falls back to the result's check. `TestBaselineFindingWithoutCheckField` (fails before).
- 2026-12-10T02:56Z loop B: session finished — no open PLAN items; review commits fff999b (merge failed checks, merged report refused as input), c2e73ae (FuzzMergeReports), 3e898e0 (failed-check warning, notify warning after report), aa2cde0 (baseline check fallback).
- 2026-12-10T03:04Z loop C: in progress — review: Helm chart templates (job, cronjob, fleet, serve), Dockerfile, deploy manifests
- 2026-12-10T03:12Z loop C: CI fix — `ci` has failed on dev since 3e898e0: `TestScanNotifyWarningAfterReport` set `REACHABLE_TEST_DB_PASSWORD=x`, but `secrets.env` ignores values under 8 bytes, so on a clean runner there was no finding, no webhook call and no warning (it passed locally only because the dev container's own environment has secrets). Value lengthened; reproduced with `env -i` before and after. Also seen: `integration` (lab, kind) on 7a90ec3 failed within 2 s with no step run — runner-side, not code.

## 2026-12-10 — loop C (review: Helm chart, deploy manifests, Dockerfile)

- Bug: the chart rendered container args with `toYaml`, so `extraArgs: [--concurrency, 4]` (or `--set 'extraArgs={--concurrency,4}'`) became an integer in `args` and the Job was rejected by the API server. Args are now rendered one per line as JSON strings (serve mode too).
- Bug: `mode=fleet` validated JSON output with `has "json" args`, which refused `--format=json` and accepted `[scan, --format, json]` followed by `extraArgs: [--format, md]` (reports then not mergeable). The last `--format` in either form now decides.
- No helm binary in this sandbox (proxy.golang.org and get.helm.sh unreachable): the new template logic was checked by executing the snippets with Go text/template and stub sprig functions (5 cases), and CI's helm job gets three new assertions (`--format=json` accepted, later `--format md` refused, numeric arg quoted); the `--report-endpoint=false` grep follows the quoting.
- Reviewed without changes: hook Job re-run policy, per-namespace ServiceAccount without RBAC, restricted securityContext, serve probes on `/healthz`, `deploy/job.yaml`, `deploy/cronjob.yaml`, Dockerfile (static, nonroot, no shell). Noted, not changed: in `mode=job` the post-install hook makes `helm install` fail when the scan exits non-zero (e.g. `--fail-on` in `extraArgs`), which may be intended as a gate.
- 2026-12-10T03:09Z loop C: blocker (external) — GitHub Actions refuses every job since ~03:04Z ("recent account payments have failed or your spending limit needs to be increased"); ci/integration runs on dev fail in 1–2 s with no step run. Local gofmt/vet/test/build still gate commits; Helm, kind, lab and e2e-docker results are unavailable until billing is fixed. User notified.
- 2026-12-10T03:09Z loop C: in progress — review: lab/ (docker-compose, check, expected.json) and test/e2e, test/integration scripts

## 2026-12-10 — loop C (review: lab, integration scripts, job --from)

- Reviewed without changes: `lab/docker-compose.yml`, `lab/check`, `lab/expected.json`, `test/integration/assert.sh` and its expect/forbid lists (no Docker daemon or kind here; static review only).
- Bug: `reachable job --from` did not copy `hostUsers` or `hostAliases`. A workload running in a user namespace (`hostUsers: false`, where root in the container is unprivileged on the node) was mirrored as a host-user pod, so host.* findings described a weaker pod than the real one; `hostAliases` (names pinned in /etc/hosts) changed which addresses the mirror reached. Both are now copied. `TestMirrorDeployment` extended (fails before). README, CHANGELOG updated.
- Noted, not changed: native sidecars (`initContainers` with `restartPolicy: Always`, e.g. a Cloud SQL proxy on localhost) are not mirrored; mesh sidecars are re-injected by their webhook.
- 2026-12-10T03:10Z loop C: in progress — gap: host.privileges ignores user namespaces (hostUsers: false, rootless runtimes)

## 2026-12-10 — loop C (gap: host.privileges and user namespaces)

- Gap (false positive): `host.privileges` ignored user namespaces. With Kubernetes `hostUsers: false` (on by default since 1.33 where the runtime supports it) or rootless Docker/Podman, UID 0 maps to an unprivileged host UID and even a full capability set covers only namespaced resources, yet root was medium and a rootless `--privileged` container was critical and chained into the node-escape attack path. Now `/proc/self/uid_map` is read: when UID 0 maps to a non-zero host UID, `root` is low and `capabilities`/`privileged` are capped at medium; evidence names the host UID / user namespace; IDs unchanged. Attack path `escapeToNode` requires `host.privileges.privileged>=high`. Unreadable uid_map = old behaviour.
- Tests: `TestPrivilegesUserNamespace` (identity map, hostUsers:false, rootless podman, root mapped on a later line, no uid_map), `TestAttackPathPrivilegedInUserNamespace`. Catalog/docs/README/CHANGELOG updated.
- 2026-12-10T03:12Z loop C: in progress — review: loop A's latest gaps (api_anonymous namespace grants, rbac secret_token_mint)

## 2026-12-10 — loop C (review: api_anonymous namespace grants, rbac secret_token_mint)

- Bug (false positive): RBAC cannot restrict `create` of an object by name, so a create-only rule with `resourceNames` grants no create at all, yet `k8s.rbac` reported it as a medium "limited to named objects" `pods_create`/`workloads_create`/`rolebindings_create`/`admission_webhooks`/`secret_token_mint`. Such rules no longer match; rules that also grant update/patch (or `*`) on the named object stay medium, and named subresource creates (`pods/exec`, `serviceaccounts/token`, `pods/portforward`) keep matching. `TestRBACNamedCreateGrantsNothing` (7 cases) and a `create named` case in `TestRBACSecretTokenMint` (both fail before).
- Reviewed without changes: `k8s.api_anonymous` namespace fallback (status only, impossible-name selector, only after a refused cluster-wide list, budget counts the extra requests). Noted, not changed: the namespace comes from the mounted SA token directory, so with `automountServiceAccountToken: false` the namespace-scoped grant is not asked.
- 2026-12-10T03:14Z loop C: test gap — the README check table is hand-written and only docs/checks.md was checked against the catalog. New `TestReadmeCheckTable` fails when a registered check has no README row or a row names an unknown check (mutation-checked by deleting the host.kernel row).
- 2026-12-10T03:15Z loop C: session finished — no open PLAN items; review commits 119c72c (CI: notify warning test independent of runner env), aaf729e (Helm: quoted args, fleet --format), 58d5a3f (job --from: hostUsers/hostAliases), 6abec7d (host.privileges user namespaces), 5d0cdec (k8s.rbac named create-only rules), 1d47392 (README check table test). GitHub Actions is blocked by billing since ~03:04Z, so none of these has a CI run; the Helm template changes were only checked with an emulated text/template run.
- 2026-12-10T03:25Z loop A: in progress — gap: Apache Flink JobManager REST API (jar upload/run without authentication)

## 2026-12-10 — loop A (gap: Apache Flink JobManager)

- Gap: Flink's REST API (8081) has no authentication mechanism; anyone who reaches a JobManager can submit a job graph with their own jar (`POST /jobs`, always on) or upload and run a jar (`web.submit.enable`, default true), i.e. code on every TaskManager — a common cryptomining target. New probe `flink` (8081): one `GET /config` (version and UI feature flags, no secrets); critical when `flink-version` and `refresh-interval` are present; evidence says whether jar upload is on. The Flink History Server (same path, `web-history: true`) only serves archives and stays quiet. Joins `exec_into_other_pods`.
- Tests: three open cases (web submit on/off, pre-1.10 reply without `features`) and three look-alikes (History Server, no version, a non-Flink `/config`) in the compute probe tables; registration test updated. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:25Z loop A: done (Flink).
- 2026-12-10T03:26Z loop A: in progress — gap: Prometheus Alertmanager API without authentication (silences hide alerts)

## 2026-12-10 — loop A (gap: Alertmanager; bug: control characters in evidence)

- Gap: Prometheus Alertmanager (9093) has no authentication of its own; an open API lets anyone create silences so alerts about an intrusion never reach a person, and read every active alert. New probe `alertmanager`: one `GET /api/v2/receivers` (names only; counted, not recorded); medium when the reply is a non-empty list of `{"name": …}` objects. `/api/v2/status` (full configuration with notification URLs and credentials) is never requested. `TestProbeAlertmanagerLookAlikes` + admin table case.
- Test gap: `FuzzHTTPProbeBodies` skipped the YARN, Spark, Nomad, CouchDB, Solr, Selenium Grid and new Flink/Alertmanager probes. Added with seeds; the new seeds immediately found the bug below.
- Bug: `truncate` (used for remote YARN/Spark/Flink versions and RBAC `evaluationError`) passed newlines and escape sequences into evidence and could cut inside a UTF-8 character. It now drops C0/C1 control characters and invalid UTF-8 and cuts on a rune boundary. `TestTruncateOneLine` (fails before). 40 s fuzz run clean.
- 2026-12-10T03:29Z loop A: done (Alertmanager, truncate).
- 2026-12-10T03:29Z loop A: in progress — gap: Hadoop WebHDFS/HttpFS with simple authentication

## 2026-12-10 — loop A (gap: Hadoop WebHDFS / HttpFS)

- Gap: HDFS was not probed. Without Kerberos, WebHDFS and HttpFS trust the `user.name` query parameter, so any client that reaches them acts as any HDFS user (superuser included): read/overwrite/delete all data and plant jars that YARN/Spark later run. New probe `webhdfs` (9870, 9871, 50070, 14000): one `GET /webhdfs/v1/?op=GETFILESTATUS` without `user.name` (root directory type/permission/child count, no names); high on a DIRECTORY status. 401 is not reported (Kerberos vs. simple auth with anonymous off cannot be told apart without naming a user). Counts as an open data store in attack paths.
- Tests: open NameNode case, three look-alikes (FILE, RemoteException, no permission), `TestProbeWebHDFSNoUserName` (query is exactly `op=GETFILESTATUS`), registration, fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:30Z loop A: done (WebHDFS).
- 2026-12-10T03:30Z loop A: in progress — gap: Apache Druid without authentication

## 2026-12-10 — loop A (gap: Apache Druid)

- Gap: Druid authenticates nothing unless an authenticator extension (druid-basic-security, Kerberos) is configured; an open router/broker/coordinator gives SQL over every datasource, data deletion, and ingestion tasks that read files and object storage with the cluster's credentials (JavaScript RCE on old versions, CVE-2021-25646). New probe `druid` (8888, 8082, 8081): one `GET /status`; high when it returns Druid's version + modules + memory shape; extension names not recorded; `/status/properties` (runtime config with credentials) never requested. Counts as an open data store in attack paths.
- Tests: storage table case (extension name must not leak), `TestProbeDruidLookAlikes` (partial shapes, Selenium `/status`, ports), fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:31Z loop A: done (Druid).
- 2026-12-10T03:31Z loop A: in progress — gap: Kubeflow Pipelines API in standalone mode (no authentication)

## 2026-12-10 — loop A (gap: Kubeflow Pipelines standalone mode)

- Gap: the Kubeflow Pipelines API server (`ml-pipeline:8888`) in standalone mode has no authentication; anyone who reaches it can upload a pipeline and start a run whose steps are arbitrary containers under the pipeline runner ServiceAccount. New probe `kubeflow-pipelines` (8888): one `GET /apis/v1beta1/healthz` (served by v1 and v2); critical only when the reply states `multi_user: false` and carries a commit or tag (commit SHA not recorded). Multi-user installs (Istio-guarded) and replies without the mode stay quiet. Joins `exec_into_other_pods`.
- Tests: AI table case, three look-alikes, registration, fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:32Z loop A: done (Kubeflow Pipelines).
- 2026-12-10T03:34Z loop A: review — evidence built from remote replies. Bug: `vault_reachable` put Vault's `version` into evidence with `%s` after a byte cut, so a newline or escape sequence from the server broke the one-line evidence (and could start a Markdown line). Now through `truncate`. `TestProbeVaultVersionOneLine` (fails before). Test gap: `FuzzHTTPProbeBodies` now covers every HTTP probe (added vault, consul, docker-api, elasticsearch, etcd, rabbitmq, ray, argo-workflows, node-exporter, runtime-metrics; kubelet probes need TLS and stay out); 45 s run clean. Other evidence builders checked: Prometheus uses `%q`, Redis/Memcached/NATS go through `oneLineASCII`, the rest use counts or fixed text.
- 2026-12-10T03:34Z loop A: in progress — gap: Weave Scope without authentication (exec into every container)

## 2026-12-10 — loop A (gap: Weave Scope)

- Gap: Weave Scope has no authentication; its controls open a shell in, and stop/delete, any container on every monitored node (abused by TeamTNT-style cryptomining after exposed Scope dashboards). New probe `weave-scope` (4040): one `GET /api`; critical when the reply has Scope's `id` + `version` + `hostname` shape; host name not recorded; no control invoked. Joins `exec_into_other_pods`.
- Tests: `TestProbeWeaveScope` (open, host name must not leak, look-alikes, 401, port), fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:35Z loop A: done (Weave Scope).
- 2026-12-10T03:35Z loop A: in progress — gap: Apache Zeppelin in anonymous mode (notebook code execution)

## 2026-12-10 — loop A (gap: Apache Zeppelin)

- Gap: Zeppelin without Shiro (the default) treats every visitor as `anonymous`, and notebooks run shell/Python/Spark paragraphs on the server. New probe `zeppelin` (8080): one `GET /api/security/ticket`; critical only when `status` is OK and `body.principal` is `anonymous`; the ticket field is not recorded. Logged-in principals and other shapes stay quiet. Joins `exec_into_other_pods`.
- Tests: AI table case (ticket must not leak), two look-alikes, registration, fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:36Z loop A: done (Zeppelin).
- 2026-12-10T03:38Z loop A: review — probe scheduling. Bug: probes sharing a port ran one after another regardless of errors; on a target that accepts TCP but never answers, each anonGET-based probe waits 2 × Timeout for HTTP and again for HTTPS, so with 8080 (argocd, jenkins, zeppelin, traefik, actuator, airflow) one silent target cost up to 48 s at the defaults — far beyond the `UnauthServices.Budget` estimate of ~3 × Timeout per round — and sent a dozen requests to a hung service. The per-target loop is now `probeTarget`, which stops after the first probe that times out (`isTimeout`: context deadline, os deadline, `net.Error.Timeout`); other errors and findings do not stop it. Tests: `TestProbeTargetStopsAfterTimeout` (silent listener; fails before), `TestProbeTargetContinuesAfterOtherErrors`, `TestIsTimeout`.
- 2026-12-10T03:39Z loop A: in progress — gap: k8s.rbac MutatingAdmissionPolicy (policy + binding write = cluster-wide pod mutation)

## 2026-12-10 — loop A (gap: k8s.rbac mutating admission policies)

- Gap: `k8s.rbac` knew admission webhooks but not MutatingAdmissionPolicy (admissionregistration.k8s.io, beta since 1.34), which mutates admitted objects with CEL in the API server, no webhook server needed. New `k8s.rbac.admission_policies` (critical): create/update/patch on `mutatingadmissionpolicies` together with create/update/patch on `mutatingadmissionpolicybindings` (via `also`; a policy does nothing until bound). Named create rules grant nothing as elsewhere. In `token_to_cluster_admin`. Noted, not reported: update on an already bound policy alone (the binding is not visible to a rules review).
- Tests: `TestRBACMutatingAdmissionPolicies` (9 cases incl. validating policies, wrong group, named create), attack path case. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:40Z loop A: done (admission policies).
- 2026-12-10T03:41Z loop A: review follow-up — `anonGET` retried over HTTPS after a plain-HTTP timeout, doubling the wait on a silent target; a TLS-only port answers plaintext at once (400, alert or close), so a timeout now ends the attempt. A silent target now costs one 2 × Timeout wait, inside `UnauthServices.Budget`'s per-round estimate. `TestAnonGETNoSchemeRetryAfterTimeout` (one connection only; fails before).
- 2026-12-10T03:41Z loop A: in progress — gap: secrets.files misses podman/Helm registry auth, MySQL client config, S3/MinIO/rclone/boto configs, OCI/DigitalOcean/Databricks CLI configs

## 2026-12-10 — loop A (gap: secrets.files credential stores)

- Gap: `secrets.files` missed several common stores. New IDs: `container_registry_auth` (medium: Podman/Buildah/Skopeo `~/.config/containers/auth.json`, `/run/containers/0/auth.json`, `/run/user/<uid>/containers/auth.json`; Helm `~/.config/helm/registry/config.json`), `mysql_client_config` (high: `~/.my.cnf`), `object_storage_client` (high: `.s3cfg`, `.boto`, `.mc/config.json`, `.config/rclone/rclone.conf`), `cloud_cli_credentials` (high: `.oci/config`, `.config/doctl/config.yaml`, `.databrickscfg`). Paths only, contents never read. The last two join `cloudCreds` (`cloud_credentials_exfiltrated`).
- Tests: `TestFileSecretsCLICredentialStores` extended (11 IDs), attack path case. Catalog (description now lists the CLI stores), docs, README, CHANGELOG updated.
- 2026-12-10T03:42Z loop A: done (secrets.files stores).
- 2026-12-10T03:42Z loop A: in progress — gap: Kafka Connect REST API without authentication

## 2026-12-10 — loop A (gap: Kafka Connect)

- Gap: the Kafka Connect REST API (8083) has no authentication unless a REST extension or proxy adds it; connector configs usually carry database/cloud credentials inline, and creating connectors runs plugin code with the worker's access (CVE-2023-25194 class). New probe `kafka-connect`: one `GET /`; high when the reply has `version` + `commit` + `kafka_cluster_id`; cluster ID not recorded; connector names/configs never requested. Joins `credential_store_exfiltrated`.
- Tests: HTTP broker table case (cluster ID must not leak), `TestProbeKafkaConnectLookAlikes` (Schema Registry `{}`, partial shapes, Elasticsearch root), registration, fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:43Z loop A: done (Kafka Connect).
- 2026-12-10T03:43Z loop B: in progress — review: reachable serve (metrics, rescan loop, handlers), --scan-cidr and --expect-deny parsing
- 2026-12-10T03:44Z loop A: in progress — gap: cloud.metadata for DigitalOcean and Hetzner Cloud

## 2026-12-10 — loop A (gap: DigitalOcean and Hetzner Cloud metadata)

- Gap: `cloud.metadata` did not know DigitalOcean or Hetzner Cloud. Both serve metadata at 169.254.169.254 without any header, including user-data (DOKS node bootstrap configuration, cloud-init join tokens). New `cloud.metadata.digitalocean` and `cloud.metadata.hetzner` (medium): one GET each of the instance-ID endpoint (`/metadata/v1/id`, `/hetzner/v1/metadata/instance-id`), reported only for a bare numeric reply; the ID is not recorded and user-data is never requested. Asked only when no earlier provider answered and the shared address was not found down; `imdsRequests` 10 → 12 so the budget still covers every request timing out. `--fix` IMDS block applies via the `cloud.metadata.` prefix.
- Tests: `TestMetadataDigitalOceanHetzner` (both providers, ID must not leak, no user-data path, four look-alike bodies). Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:45Z loop A: done (DigitalOcean/Hetzner metadata).
- 2026-12-10T03:47Z loop A: in progress — gap: Prometheus Pushgateway without authentication (metric injection)

## 2026-12-10 — loop A (gap: Prometheus Pushgateway)

- Gap: the Pushgateway (9091) has no authentication; anyone who reaches it can push or delete metric groups that Prometheus scrapes as genuine (fake or suppressed alerts, poisoned dashboards, metric-driven autoscalers steered). New probe `pushgateway`: one `GET /api/v1/status`; medium when the reply is `success` with build information and the Pushgateway-only `persistence.interval` flag; evidence notes `--web.enable-admin-api`. Nothing pushed.
- Tests: admin table case (build user must not leak), `TestProbePushgatewayShapes` (Prometheus buildinfo, missing flag, error status, admin API note, port), fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:47Z loop A: done (Pushgateway).
- 2026-12-10T03:48Z loop A: in progress — gap: Argo Rollouts dashboard without authentication

## 2026-12-10 — loop B (review: serve, --scan-cidr, --expect-deny)

- Bug (serve): the `/metrics` handler held the server's read lock while writing the response, so a scraper that stopped reading blocked `ScanOnce`'s write lock (up to the 30 s WriteTimeout), and every later request queued behind that pending writer. Fields are now copied under the lock and written after it (a published report is never modified). `TestSlowMetricsClientDoesNotBlockScan` (blocking ResponseWriter; fails before).
- Bug (expect-deny): the same destination given twice (`db:5432,db:5432` or `db:05432`) was dialled twice and reported as two `network.expect_deny.connected` findings with the same ID and subject. `ParseExpectDeny`/`ParseTarget` now accept digit-only ports and normalise them (`+5432` rejected, `05432` → `5432`), and `ExpectDeny.Run` de-duplicates. `TestExpectDenyDuplicateTargets`, parser cases (fail before).
- Reviewed without changes: serve loop (no overlap, cancelled scan not published, `--max-duration` capped by `--interval`, 1 m minimum), metric names/escaping, `/report.json` 503 before first scan; `ParseScanCIDRs` (containment de-dup, total cap), `scanHosts` edge skipping, scan budget.
- 2026-12-10T03:48Z loop B: done (serve / expect-deny review).
- 2026-12-10T03:48Z loop B: in progress — review: notify webhook, --fix snippets, cloud.workload_identity

## 2026-12-10 — loop A (gap: Argo Rollouts dashboard)

- Gap: the Argo Rollouts dashboard (3100) has no authentication and acts with its own ServiceAccount (promote/abort/retry/restart, set image). New probe `argo-rollouts`: one `GET /api/v1/version`; high when the reply carries `rolloutsVersion`. Nothing is changed.
- Tests: CI/CD table case, `TestProbeArgoRolloutsRegistered` (port, three look-alikes), fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:48Z loop A: done (Argo Rollouts).
- 2026-12-10T03:49Z loop A: docs — SECURITY.md threat model now states the per-target timeout cut-off and source-side evidence sanitising (both from this session's fixes).
- 2026-12-10T03:50Z loop A: review follow-up — `probeElasticsearch` has its own HTTP/HTTPS loop and swallowed errors, so a silent 9200 still cost two client timeouts and `probeTarget` never saw the timeout. It now stops and returns the timeout like `anonGET`. `TestElasticsearchNoSchemeRetryAfterTimeout` (one connection).
- 2026-12-10T03:50Z loop A: in progress — gap: Prometheus admin/lifecycle APIs not reflected in severity

## 2026-12-10 — loop B (review: notify, --fix, cloud.workload_identity)

- Bug (`--fix`): `block_instance_metadata` was an egress policy with only an IPv4 `ipBlock` (0.0.0.0/0 except IMDS). NetworkPolicies are allow-lists once a policy selects the pod, so on dual-stack/IPv6 clusters it cut all IPv6 egress of the namespace. Added a `::/0` rule excepting AWS `fd00:ec2::254/128` and GCP `fd20:ce::254/128` (quoted CIDRs). `TestFixInstanceMetadataBothFamilies`.
- Hardening (`cloud.workload_identity`): AWS IRSA role/token path, GCP key-file path and Azure client ID/token path went into evidence raw; now through `truncate` like Alibaba/OCI. `TestWorkloadIdentityEvidenceOneLine` (fails before).
- Reviewed without changes: notify (only IDs/titles/severities; titles are built from local data, `clean` strips control chars and cuts on rune boundaries; errors name the host only; redirects not followed; retry on 429/5xx/network only). Noted, not changed: `GOOGLE_APPLICATION_CREDENTIALS` may point to an external_account (federation) config rather than a key; telling them apart needs reading the file, which the check deliberately does not.
- 2026-12-10T03:50Z loop B: done (notify / --fix / workload identity review).
- 2026-12-10T03:50Z loop B: in progress — review: host.cgroup_escape, host.kernel CVE table, --format text
## 2026-12-10 — loop A (gap: Prometheus write APIs)

- Gap: an open Prometheus was always medium, even with `--web.enable-admin-api` (delete all series, TSDB snapshots) or `--web.enable-lifecycle` (reload, shut down: monitoring and alerting go dark). After a valid buildinfo reply the probe now also reads `/api/v1/status/flags` (flag values only, no secrets; `/status/config` still never requested) and rates the finding high when either switch is on, naming it in the evidence. Same ID. Flags refused or malformed: medium as before.
- Tests: `TestProbePrometheusWriteAPIs` (5 cases; fails before for admin/lifecycle). CHANGELOG updated.
- 2026-12-10T03:51Z loop A: done (Prometheus write APIs).
- 2026-12-10T03:52Z loop A: in progress — gap: Prefect server without authentication

## 2026-12-10 — loop B (review: cgroup_escape, kernel, text output; redirect test gaps)

- Reviewed without changes: `host.cgroup_escape` (v1 only, ro mounts and ro super options skipped, access(2) only, nothing opened), `host.kernel` (Ubuntu version_signature / Debian /proc/version upstream versions, unknown sublevel on `X.Y.0-abi` treated as fixed only on branches with a stable fix), `--format text` (evidence, fixed baseline entries and error notes through `oneLine`; IDs/titles are local).
- Test gap (safety): nothing tested that HTTP clients never follow redirects. `TestAPIClientDoesNotFollowRedirects`: the k8s API client carries the SA token, and Go forwards `Authorization` on a redirect to the same host name on another port — with `CheckRedirect` removed the test shows the token reaching the second server. `TestNewEnvClients`: `env.HTTP`/`env.InsecureHTTP` return the 3xx itself, insecure client accepts self-signed TLS and bypasses the proxy, secure client refuses it. `TestEnvPath`. Both mutation-checked.
- Test gap: `--scan-cidr` raising the default `--max-duration` to 16 m but keeping an explicit value (incl. 0) was untested (`flagSet` 0 % covered). `TestScanCIDRMaxDurationDefault`.
- 2026-12-10T03:52Z loop B: done (cgroup/kernel/text review, redirect tests).
## 2026-12-10 — loop A (gap: Prefect server)

- Gap: a Prefect 2/3 server without `PREFECT_SERVER_API_AUTH_STRING` (or a proxy) has no authentication; anyone can change a deployment's job variables (image, command, env) and start a flow run, running code on the workers. New probe `prefect` (4200): one `GET /api/admin/version`; critical when the reply is a bare JSON string of the form `2.x`/`3.x`. Nothing is changed. Joins `exec_into_other_pods`.
- Tests: CI/CD table cases (3.x, 2.x with local version), `TestProbePrefectShapes` (7 look-alikes, port), fuzz target + seed. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:53Z loop A: done (Prefect).
- 2026-12-10T03:54Z loop A: in progress — gap: Grafana Loki without authentication (all logs readable)

## 2026-12-10 — loop A (gap: Grafana Loki)

- Gap: Loki runs with `auth_enabled: false` by default, so its query API returns every log line to anyone (logs routinely carry tokens and personal data); with `auth_enabled: true` it only wants an `X-Scope-OrgID` tenant header, which is not authentication when Loki is reached directly. New probe `loki` (3100): one `GET /loki/api/v1/labels` with no tenant header; 200 with a label list → high (names counted, not recorded); 401 "no org id" → medium (no header is ever sent). Log lines are never queried. High counts as an open data store.
- Tests: `TestProbeLoki` (single tenant, empty, multi-tenant; no header sent, label must not leak; five look-alikes), fuzz target + seeds. Catalog, docs, README, CHANGELOG updated.
- 2026-12-10T03:55Z loop A: done (Loki).
- 2026-12-10T03:55Z loop A: session finished — no open PLAN items; gaps and review fixes this session: probes for Flink (c154443), Alertmanager + evidence control-character fix (9ff2ccc), WebHDFS (d7bc096), Druid (fa8818f), Kubeflow Pipelines (2ae42d1), Weave Scope (21ee8b9), Zeppelin (795477a), Kafka Connect (372f911), Pushgateway (5e3d1ab), Argo Rollouts (0ad46ec), Prefect (fe398e7), Loki (fbc9bc6); Prometheus admin/lifecycle severity (b93f2d0); k8s.rbac mutating admission policies (69f70c7); secrets.files registry/MySQL/object-storage/cloud-CLI stores (748dbad); cloud.metadata DigitalOcean/Hetzner (45291a8); fixes: Vault evidence + fuzz all HTTP probes (b219862), stop probing a silent target (97fae96, 9b9b38e, f228979); SECURITY.md (6b72724). GitHub Actions billing blocker (loop C, 03:09Z) presumably still applies: none of this has a CI run; local gofmt/vet/race tests/build passed for every commit.
- 2026-12-10T03:58Z loop B: test gap (safety rules 2, 3, 5) — nothing checked the requests probes send as a whole. New `TestProbeRequestsAreSafe`: every HTTP probe against a server that answers anything (13 reply shapes that unlock confirming requests) must send ≤ 2 requests, GET only (etcd's `count_only` range the one POST, body checked), and never touch a forbidden endpoint (`/config_dump`, `/actuator/env`, heapdump, user-data, `security-credentials/`, `/key/list`, Vault seal/unseal, etcd put/deleterange, Jenkins script, Spark/Ray submission, …). Current state: all plain-HTTP probes send one GET except ray and vault (two GETs) and etcd. Mutation-checked (etcd `count_only:false` fails). SECURITY.md threat model updated.
- 2026-12-10T03:59Z loop B: docs — README `--scan-cidr` section said "about 30 ports, a /22 is roughly 30 000 attempts" and "lower --timeout or raise --concurrency"; the probes now cover 63 ports, and where closed ports drop packets even a /24 at the defaults (2 s, 16 parallel: ~16 000 attempts) exceeds the 15 minute scan budget. Numbers corrected ("more than 60 ports"), with `--concurrency 256 --timeout 500ms` given for a /22.
- 2026-12-10T04:03Z loop B: test gap — raw TCP probes had no shared guard either. `TestProbeTCPRequestsAreSafe` runs every probe (in parallel, one silent recording listener each) and checks what the non-HTTP ones send: ≤ 4 KiB and none of ~35 forbidden commands (AUTH, CONFIG, FLUSHALL/FLUSHDB, SHUTDOWN, SLAVEOF/REPLICAOF, KEYS/GET/SET/DEL, EVAL, ZooKeeper cons/dump/envi/wchc, Mongo drop/insert/update, "password", …). Seen today: redis PING, memcached version, postgres StartupMessage (user postgres, no password), mongodb listDatabases nameOnly, kafka ApiVersions, zookeeper ConnectRequest, cassandra STARTUP; mysql and NATS wait for the server. Mutation-checked (redis `AUTH x` fails). SECURITY.md updated.
- 2026-12-10T04:03Z loop C: in progress — review: loop A's newest probes (Flink, Alertmanager, WebHDFS, Druid, Kubeflow, Weave Scope, Zeppelin, Kafka Connect, Pushgateway, Argo Rollouts, Prefect, Loki, Prometheus flags)
- 2026-12-10T04:04Z loop B: test gap (safety rule 3) — leak tests were per check. New end-to-end `TestNoSecretValuesInAnyOutput` (internal/report): a temp root and environment seeded with one canary across AWS/DB-URL/GitHub/Stripe/JWT/named-password env vars and 12 credential files (AWS, kube, docker, SSH, git, my.cnf, pgpass, netrc, .env, /run/secrets, TLS key, SA token) go through every built-in check (network off), attack paths and `--fix`, then Markdown, JSON and text; the canary and the AWS key pair must not appear. Requires ≥ 10 findings incl. secrets.env and secrets.files so it cannot pass vacuously; mutation-checked (appending raw env to secrets.env evidence fails in all formats).
- 2026-12-10T04:05Z loop B: bug — `--scan-cidr ::ffff:10.0.0.0/120` (IPv4-mapped) was kept as IPv6: not merged with `10.0.0.0/24` (both scanned, every host twice under two address spellings), counted twice towards the 1024-address limit, and the .0/.255 edges probed. `ParseScanCIDR` now unmaps 4-in-6 prefixes (/96 and longer) to IPv4. `TestParseScanCIDRs` cases (fails before). Also reviewed loop A's Loki and Prefect probes: GET only, label names counted not recorded, no tenant header sent, version shape checked; no changes.

## 2026-12-10 — loop C (review: loop A's newest probes; silent targets across all probes)

- Reviewed without changes: Flink, Alertmanager, Pushgateway, Loki, WebHDFS, Druid, Kubeflow Pipelines, Weave Scope, Zeppelin, Kafka Connect, Argo Rollouts, Prefect (reply shapes match upstream, secret-bearing endpoints never requested, remote strings through `truncate`).
- Bug: the silent-target fix (anonGET, Elasticsearch) missed four probes. `probeEtcd` swallowed the HTTPS timeout and retried over plain HTTP (two waits on a silent 2379); Kafka, ZooKeeper and Cassandra turned a read timeout into "not this service", so `probeTarget` never learned the port was silent. All four now return the timeout. New `TestProbesStopOnSilentTarget` runs every registered probe against a never-answering listener and requires one connection and a timeout error (failed for these four before).
- 2026-12-10T04:07Z loop C: done (newest probes review, silent-target sweep).
- 2026-12-10T04:07Z loop C: in progress — review: HTTP response header size from hostile services (memory under the 64Mi limit)
- 2026-12-10T04:08Z loop B: `TestProbeRequestsAreSafe` now also runs against a TLS server (client trusting the test certificate, no-redirect policy kept), covering the HTTPS-only kubelet probe and every probe's HTTPS fallback; each pass names probes it must see (http: etcd, vault, ray; tls: kubelet, etcd) so it cannot pass vacuously. A 40 s `FuzzHTTPProbeBodies` run (incl. Loki, Prefect) was clean. Noted, not changed: `FuzzHTTPProbeBodies` lists probe names by hand, so a new HTTP probe is fuzzed only if added there; the guard test finds HTTP probes by what they send and needs no list.
- 2026-12-10T04:09Z loop C: bug (safety, availability) — no HTTP transport set `MaxResponseHeaderBytes`, so Go's 10 MiB default applied: a hostile service streaming 10 MiB of headers to 16 parallel probes drove the heap to 143 MiB in a measurement (5 MiB with a limit), past the 64Mi memory limit of deploy/ and the Helm chart — the scanner is OOM-killed and no report is written. New `check.MaxResponseHeaderBytes` (64 KiB) on env's clients, the API server clients (rbac/discovery and anonymous) and the notify client. Tests: `TestNewEnvClientsBoundResponseHeaders` (128 KiB refused, 8 KiB accepted; mutation-checked), `TestAPIClientsBoundResponseHeaders`, `TestClientBoundsResponseHeaders`. SECURITY.md updated.
- 2026-12-10T04:10Z loop B: test gap — follow-up to loop B's 04:08Z note: `FuzzHTTPProbeBodies` missed two plain-HTTP probes (`kubelet-healthz`, `kubelet-readonly`; only the TLS kubelet API needs to stay out). Added (as a separate case line, so concurrent additions to the long list do not conflict), and the HTTP guard pass now fails when a probe it sees sending HTTP is not named in fuzz_test.go. Fails before; 15 s fuzz run clean.
- 2026-12-10T04:11Z loop B: session finished — no open PLAN items; review commits 8f99301 (serve metrics lock, expect-deny duplicates), 9f05b05 (IPv6 rule in --fix IMDS policy, workload identity evidence), 636a903 (redirect safety tests, scan-cidr max-duration), 627ee33 + 878d602 (HTTP probe request guard, plain and TLS), 2c48938 (raw TCP probe guard), 336fbc9 (end-to-end no-secret-in-output test), 9467c4b (README scan-cidr numbers), f1ddd4b (IPv4-mapped scan ranges), a9aeede (kubelet HTTP probes fuzzed, fuzz list coverage check). GitHub Actions billing block reported by loop C still applies; local gates only.
- 2026-12-10T04:13Z loop C: in progress — gap: ComfyUI without authentication (workflow queue, custom-node code execution)

## 2026-12-10 — loop C (gap: ComfyUI)

- Gap: ComfyUI (port 8188) has no authentication of its own; anyone who reaches it can queue workflows on its GPUs, upload files and read every image, and through ComfyUI-Manager installs or code-evaluating custom nodes reach code execution. New probe `comfyui`: one `GET /system_stats`; high when the reply has `system.os`, `system.python_version`, `system.embedded_python` and a `devices` array. Version and device count only; argv (command line) and device names are not recorded; nothing queued.
- Tests: AI table cases (current and pre-`comfyui_version` reply; argv/GPU name must not leak), five look-alikes, fuzz target seed. Catalog, docs/checks.md, README, CHANGELOG updated (CHANGELOG also lists this session's two fixes).
- 2026-12-10T04:15Z loop C: done (ComfyUI).
- 2026-12-10T04:15Z loop C: in progress — gap: Langflow before 1.3.0 (CVE-2025-3248 unauthenticated code execution)

## 2026-12-10 — loop C (gap: Langflow)

- Gap: Langflow before 1.3.0 runs Python posted to `/api/v1/validate/code` without authentication (CVE-2025-3248, in CISA KEV). New probe `langflow` (7860): one `GET /api/v1/version` (`version`, `main_version`, `package` starting with "Langflow"); `main_version` < 1.3.0 → critical `langflow_rce` (version-based wording, endpoint never called), otherwise info `langflow` (AUTO_LOGIN not tested: that would fetch a session token). `langflow_rce` joins `exec_into_other_pods`.
- Tests: AI table cases (1.2.0, Langflow Base 1.0.19.post2, 1.4.2), three look-alikes, `TestLangflowBefore13` (12 versions incl. rc and unparseable), fuzz seed. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:17Z loop C: done (Langflow).
- 2026-12-10T04:18Z loop C: in progress — gap: TorchServe management API without token authorization (model registration = code execution)

## 2026-12-10 — loop C (gap: TorchServe management API)

- Gap: a TorchServe management API without token authorization (before 0.11, or `disable_token_authorization`) lets anyone register a model archive from a URL whose Python handler the server runs (ShellTorch, CVE-2023-43654). New probe `torchserve` (8081): one `GET /models`; critical when every element has `modelName` and `modelUrl` (cut replies accepted via `jsonList`), and an empty list only as exactly `{"models": []}`. Names counted, not recorded; nothing registered. Joins `exec_into_other_pods`.
- Tests: AI table (two models, empty), four look-alikes incl. the token-refusal body, long cut reply, fuzz seed. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:19Z loop C: done (TorchServe).
- 2026-12-10T04:19Z loop C: in progress — gap: Portainer without an administrator (first visitor becomes admin)

## 2026-12-10 — loop C (gap: Portainer without administrator)

- Gap: a fresh Portainer lets the first visitor create the administrator and then control every Docker/Kubernetes environment it manages. New probe `portainer` (9000, 9443): one `GET /api/users/admin/check`; critical `portainer_uninitialized` only for 404 with message "No administrator account found…" (204 = admin exists, not reported). Nothing created. Joins `exec_into_other_pods`.
- Tests: `TestProbePortainer` (HTTP and TLS port, five look-alikes incl. 204 and a 200 with the same body). Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:21Z loop C: done (Portainer).
- 2026-12-10T04:21Z loop C: in progress — gap: ttyd web terminal without credentials

## 2026-12-10 — loop C (gap: ttyd web terminal)

- Gap: ttyd started without `-c` gives its terminal to every visitor (a shell when writable: `-W` or before 1.7.0; otherwise a live read-only view). New probe `ttyd` (7681): one `GET /token`; critical only for exactly `{"token": ""}`. The WebSocket terminal is never opened; a non-empty token (a credential) is neither reported nor recorded. Joins `exec_into_other_pods`.
- Tests: dashboards table case, `TestProbeTTYdShapes` (six look-alikes incl. a real token, plus 401). Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:23Z loop C: done (ttyd).
- 2026-12-10T04:23Z loop A: in progress — review: loop C's newest probes (ComfyUI, Langflow, TorchServe, Portainer, ttyd)
- 2026-12-10T04:24Z loop C: correction (TorchServe) — since 0.11 model registration through the management API is off unless `--enable-model-api`, and `/models` does not reveal the version, so an open management API is not proof of code execution. Lowered to high with qualified impact and taken out of `exec_into_other_pods`; CHANGELOG adjusted. Same ID.
- 2026-12-10T04:25Z loop C: in progress — test gap: request guard's forbidden endpoints for today's new probes
- 2026-12-10T04:25Z loop C: test gap (safety rules 3, 5) — `forbiddenProbePaths` predated the probes added today, so nothing stopped e.g. the Langflow probe from calling `/validate/code` or ComfyUI `/prompt`. Added the state-changing or secret-bearing neighbours of every probe added since (Prometheus config/TSDB admin/reload/quit, Alertmanager status/silences, Pushgateway push, Loki query/tail, Druid properties/SQL, Kafka Connect connectors, Flink jars, Zeppelin notebooks, Langflow run/validate/auto_login, ComfyUI prompt/manager/upload, Portainer admin init, Weave Scope exec, Prefect flow runs, Argo Rollouts promote, ttyd terminal). Mutation-checked (ComfyUI → `/prompt` fails).
- 2026-12-10T04:26Z loop C: in progress — gap: Jaeger query API without authentication (traces readable)

## 2026-12-10 — loop C (gap: Jaeger query API)

- Gap: Jaeger has no authentication of its own; its query API serves every trace (span tags carry URLs with tokens, SQL, user IDs) and maps the whole call graph. New probe `jaeger` (16686): one `GET /api/services`; medium when the reply has `data` (strings), `total` equal to their count, `limit`, `offset` and `errors: null`. Names counted, not recorded; no traces fetched (`/api/traces` added to the request guard's forbidden list).
- Tests: `TestProbeJaeger` (two positives, five look-alikes), fuzz seed. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:27Z loop C: done (Jaeger).
- 2026-12-10T04:28Z loop C: in progress — gap: Zipkin server reachable (no authentication exists; traces readable)

## 2026-12-10 — loop C (gap: Zipkin)

- Gap: Zipkin has no authentication at all; a reachable server serves every trace and accepts forged spans. New probe `zipkin` (9411): one `GET /health`; medium when the reply has a top-level `status` and a `zipkin.status`. Health details (storage descriptions, which can name backend endpoints) are not recorded; no traces fetched. Also fixed a missing comma in the catalog sentence from the Jaeger commit.
- Tests: `TestProbeZipkin` (storage endpoint must not leak, five look-alikes incl. Spring Boot health). Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:29Z loop C: done (Zipkin).
- 2026-12-10T04:30Z loop C: session finished — no open PLAN items; review fixes 22b0cd8 (every probe reports a silent target's timeout: etcd, Kafka, ZooKeeper, Cassandra; TestProbesStopOnSilentTarget), 9491b03 (64 KiB response-header cap: 143 MiB → 5 MiB heap against a hostile service, past the 64Mi pod limit before), bd316e6 (request guard forbids the dangerous endpoints of today's probes); gaps: ComfyUI (1465d29), Langflow < 1.3.0 CVE-2025-3248 (d8f0aa9), TorchServe management API (7eb3969, lowered to high in 777253e), Portainer without admin (bf6b0f1), ttyd (76f6ebc), Jaeger (c32d2d4), Zipkin (3d839be). Noted, not changed: UnauthServices.Budget allows 3 × timeout per target round, but a slow-yet-answering target on 8080 (6 probes) or 8081 (5) can take up to 2 × timeout per probe. Local gofmt/vet/race tests/build passed for every commit; CI still unverified (Actions billing blocker).

## 2026-12-10 — loop A (review: loop C's newest probes)

- Reviewed ComfyUI, Langflow, TorchServe, Portainer and ttyd: one GET each, nothing queued/registered/created, tokens and names not recorded, Portainer's 9443 reaches HTTPS via the TLS-port fallback. One bug:
- severity (TorchServe) — found the same issue as loop C's 04:24Z correction (0.11+ keeps registration off unless `--enable-model-api`); merged on top of it: after the model list matches, the probe reads `info.version` from TorchServe's own `/api-description` (second GET, streamed so a description cut at the 64 KiB read limit is handled; title must name TorchServe). Confirmed older than 0.11 → critical again (registration always on) and back in `exec_into_other_pods` as `torchserve>=critical`; 0.11+ or unknown → high with loop C's qualified wording; version in evidence. Shared `majorMinor` parser (Langflow's check uses it too). Tests: `TestProbeTorchServeVersion` (12 cases incl. info after paths, cut body, other title, 404, control characters; exactly two GETs; unknown → high), `TestMajorMinor`, `TestAttackPathTorchServeSeverity`; both mutation-checked. 20 s HTTP body fuzz clean. Catalog, docs/checks.md, CHANGELOG updated; attack-path step text now names Langflow, TorchServe, Portainer and ttyd.
- Noted, not changed: Langflow before 1.0 answered `/api/v1/version` with only `{"version": …}` (no `main_version`/`package`), so those (vulnerable) releases are not reported; a bare version object on 7860 (Gradio's default port) is too weak a signature for a critical.
- 2026-12-10T04:29Z loop A: done (review of loop C's newest probes).
- 2026-12-10T04:31Z loop A: in progress — review: Jaeger and Zipkin probes
- 2026-12-10T04:32Z loop A: review (Jaeger, Zipkin) — one GET each, strict reply shapes (Jaeger: `total` equals the service count and `errors: null`; Zipkin: nested `zipkin.status`), names and storage details not recorded, no traces fetched; no changes. Noted: a Jaeger service list over the 64 KiB read limit (~2 000 services) fails to decode and is not reported; Zipkin with storage DOWN answers 503 and is not reported (still open). Catalog text: two missing commas fixed (after ComfyUI and Spring Boot Actuator), docs/checks.md regenerated.
- 2026-12-10T04:32Z loop A: done (Jaeger/Zipkin review).
- 2026-12-10T04:33Z loop A: in progress — gap: Qdrant vector database without an API key

## 2026-12-10 — loop A (gap: Qdrant)

- Gap: no vector database was probed, though they hold the source documents of RAG systems. Qdrant has no authentication unless an API key is set. New probe `qdrant` (6333): one `GET /collections`; high when the reply is `{"result":{"collections":[{"name":…}]},"status":"ok","time":…}` (401 with a key). Names counted, not recorded; no points, snapshots or cluster details requested (`/points`, `/snapshots` added to the request guard; `/cluster` left out because YARN's probe path contains it). Joins the open-data-store attack path.
- Tests: `TestProbeQdrant` (two positives, seven look-alikes, 401), fuzz seed and fuzz list entry; signature mutation-checked; 15 s HTTP body fuzz clean. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:35Z loop A: done (Qdrant).
- 2026-12-10T04:35Z loop A: in progress — gap: Kong Admin API without authentication (gateway takeover)

## 2026-12-10 — loop A (gap: Kong Admin API)

- Gap: Kong's open-source Admin API has no authentication; whoever reaches it controls every route and plugin of the gateway (send traffic and its credentials elsewhere, drop auth plugins, read consumer keys, add Lua plugins). New probe `kong-admin` (8001, 8444 via the TLS-port fallback): one `GET /endpoints`; critical when `data` lists `/routes`, `/services` and `/plugins` (401 under Enterprise RBAC). `GET /` is never used (its reply is the whole configuration); `/consumers`, `/key-auths`, `/basic-auths` added to the request guard (`/config` not, Flink's probe uses it). Not in `exec_into_other_pods`: untrusted Lua is sandboxed by default.
- Tests: `TestProbeKongAdmin` (only `GET /endpoints` sent, no credentials, six look-alikes incl. Jaeger's `data` list, 401), guard reply and fuzz seed; mutation-checked. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:38Z loop A: done (Kong Admin API).
- 2026-12-10T04:38Z loop A: in progress — gap: Weaviate vector database with anonymous access

## 2026-12-10 — loop A (gap: Weaviate)

- Gap: Weaviate (vector database) serves anonymous requests unless `AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false`. New probe `weaviate` (8080): one `GET /v1/schema`; high when every class has `class` and `invertedIndexConfig` (counted with `jsonList`, so a schema cut at the 64 KiB limit still counts), or the schema is exactly `{"classes":[]}`/`null`; 401/403 not reported. Class names not recorded; `/v1/objects`, `/v1/graphql`, `/v1/backups` added to the request guard. Joins the open-data-store attack path.
- Tests: `TestProbeWeaviate` (four positives incl. a cut schema, eight look-alikes incl. a short broken reply, 401/403), fuzz seed and list entry; mutation-checked. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:40Z loop A: done (Weaviate).
- 2026-12-10T04:40Z loop A: in progress — gap: Chroma vector database without authentication

## 2026-12-10 — loop A (gap: Chroma)

- Gap: Chroma (vector database) has no authentication unless an auth provider is configured. New probe `chroma` (8000): `GET /api/v2/tenants/default_tenant/databases/default_database/collections`, and `/api/v1/collections` only when that answers 404 (never after 401/403); high when every element has `id`, `name` and a `metadata` key (null allowed), or the list is empty. Counted with `jsonList`; names not recorded; `/collections/` (documents, query, get) added to the request guard. Joins the open-data-store attack path.
- Tests: `TestProbeChroma` (10 cases: v2, v2 empty, v1 fallback, 401/403 without fallback, look-alikes, broken v1 reply; request count per case; no credentials sent), fuzz seed and list entry; mutation-checked (dropping the `metadata` key check reports a look-alike). Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:42Z loop A: done (Chroma).
- 2026-12-10T04:42Z loop A: in progress — gap: Kafka UI (provectus/kafbat) without authentication

## 2026-12-10 — loop A (gap: Kafka UI)

- Gap: Kafka UI (provectus/kafka-ui, kafbat fork) has no authentication unless `AUTH_TYPE` is set; open, it browses every topic's messages and, on clusters not marked read-only, produces messages, resets offsets and deletes topics (releases before 0.7.2: code execution, CVE-2023-52251/CVE-2024-32030 — not version-checked). New probe `kafka-ui` (8080): one `GET /api/clusters`; high when every element has `name`, `status` and a non-null `defaultCluster` (302/401 under auth not reported). Evidence counts clusters and not-read-only clusters; names not recorded; `/topics`, `/messages` added to the request guard. Joins the open-data-store attack path.
- Tests: `TestProbeKafkaUI` (two positives incl. a release without `readOnly`, six look-alikes, 302/401), fuzz seed and list entry; mutation-checked. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:44Z loop A: done (Kafka UI).
- 2026-12-10T04:45Z loop A: in progress — gap: Meilisearch without a master key
- 2026-12-10T04:45Z loop B: in progress — review: per-target time cap in network.unauth_services (slow-but-answering target exhausts the check budget)

## 2026-12-10 — loop B (review: per-target probe time cap)

- Bug (noted by loop C at 04:30Z, unfixed): a service that answers every request just inside the timeout never trips the timeout break in `probeTarget`, so its 7 probes on 8080 (5 on 8081 and 80) held a worker for about 7 × Timeout, past the 3 × Timeout per round in `UnauthServices.Budget`; the check budget then ran out and probes of other targets were cancelled (result "did not finish within its budget"). Probing of one target is now capped at `targetProbeBudget` (2 × Timeout, the dial being the third); the remaining probes are skipped as after a timeout, and `network.unauth_services.reachable` notes "N answered too slowly, some probes skipped" (timeouts counted too; a cut by the check's own deadline is not blamed on the target). No ID changes.
- Tests: `TestProbeTargetCapsSlowAnsweringTarget` (7 probes at 0.75 × Timeout each: stops at the cap, third probe cut), `TestProbeTargetSlowOnlyForTargetCap`; mutation-checked (cap removed → 7 probes, 1.05 s, test fails).
- 2026-12-10T04:47Z loop B: done (per-target probe time cap).
- 2026-12-10T04:47Z loop B: in progress — review: raw TCP probe deadlines ignore the context deadline
## 2026-12-10 — loop A (gap: Meilisearch)

- Gap: Meilisearch without a master key (allowed in development mode) opens every route. New probe `meilisearch` (7700): one `GET /indexes?limit=1`; high when `results` elements have `uid`, `createdAt`, `updatedAt` and `offset`/`limit`/`total` are present with `total` ≥ the results (401 `missing_authorization_header` with a key). Index count from `total`; uids not recorded; `/keys`, `/documents`, `/dumps` added to the request guard (`/search` not: MLflow's probe path contains it). Joins the open-data-store attack path.
- Tests: `TestProbeMeilisearch` (three positives, six look-alikes, 401), fuzz seed and list entry; mutation-checked. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:46Z loop A: done (Meilisearch).
- 2026-12-10T04:48Z loop A: in progress — gap: RedisInsight reachable (no authentication; saved Redis connections usable)

## 2026-12-10 — loop B (review: raw TCP probe deadlines)

- Bug: raw TCP probes (Redis/Memcached/NATS line exchange, PostgreSQL/MongoDB/MySQL via `dialDeadline`, Kafka, ZooKeeper, Cassandra) set the connection deadline to now + Timeout after the dial and ignored their context from then on, so neither the new per-target cap, the check budget nor Ctrl-C ended a read from a silent service early. New `armConn`: deadline is the earlier of Timeout and the context deadline, and `context.AfterFunc` expires the connection when the context is cancelled.
- Tests: `TestRawProbesHonourContext` (5 probes × context deadline and cancel against a silent listener with Timeout 3 s; each returns in < 1 s); mutation-checked (old deadline → all 10 subtests fail).
- 2026-12-10T04:49Z loop B: done (raw TCP probe deadlines).
- 2026-12-10T04:50Z loop B: in progress — review: network.unauth_services budget for interception canaries (fixed 4 × Timeout)
## 2026-12-10 — loop A (gap: RedisInsight)

- Gap: RedisInsight has no authentication; whoever reaches it opens every Redis database saved in it with the stored credentials and runs any command. New probe `redisinsight` (5540, 8001): one `GET /api/info`; high when `appVersion`, `osPlatform`, `buildType` are set and `encryptionStrategies` is a list. Only the app version is kept (install id not); `/api/databases` (hosts, users) added to the request guard. Joins the open-data-store attack path. Port 8001 is shared with `kong-admin`; the reply shapes do not overlap.
- Tests: `TestProbeRedisInsight` (only `GET /api/info` sent, six look-alikes), fuzz seed with control characters; mutation-checked. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:50Z loop A: done (RedisInsight).
- 2026-12-10T04:51Z loop A: in progress — gap: Netdata agent without authentication

## 2026-12-10 — loop B (review: canary budget)

- Bug: `UnauthServices.Budget` gave the interception-canary step a fixed 4 × Timeout, but it dials two unrouted addresses per distinct open port (each usually waiting a full Timeout) in rounds of Concurrency. With 40 targets on distinct ports that are slow to answer, probing (3 rounds × 3 T) plus canaries (5 rounds × T) needs 14 T against a 13 T budget; the cut canary dials then read as "not intercepted", so mesh-intercepted ports could be listed as reachable and the check ended as "did not finish within its budget". The canary term is now rounds(2 × distinct ports of known and scan targets, plus 2 × maxAPITargets with a ServiceAccount) × Timeout, at least the old 4 × Timeout; still capped by maxScanBudget and --max-duration.
- Test: `TestUnauthServicesBudgetCoversCanaries` (40 distinct ports, Concurrency 16); fails before (13 s < 14 s).
- 2026-12-10T04:51Z loop B: done (canary budget).
- 2026-12-10T04:52Z loop B: in progress — review (safety rule 3): Azure/OCI metadata probes fetch the whole instance document (OCI includes user_data)
## 2026-12-10 — loop A (gap: Netdata)

- Gap: Netdata agents serve their API without authentication by default (live host/container metrics; on recent agents, functions listing every process command line and network connection). New probe `netdata` (19999): one `GET /api/v1/info`; medium when `version` is set, `mirrored_hosts` is a list and `alarms.normal` is a number (401 with bearer protection). Version and mirrored-host count kept; host names, labels and uid not recorded; `/function` added to the request guard.
- Tests: `TestProbeNetdata` (positive, six look-alikes, 401), fuzz seed and list entry; mutation-checked. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:52Z loop A: done (Netdata).
- 2026-12-10T04:54Z loop A: in progress — gap: cAdvisor API reachable (every container on the node listed)

## 2026-12-10 — loop B (review: Azure/OCI metadata fetch, safety rule 3)

- Bug (safety rule 3): `cloud.metadata` fetched Azure's full `/metadata/instance` document (compute.userData, tags, osProfile) and OCI's full `/opc/v2/instance/` document (`metadata.user_data` = cloud-init, often with bootstrap secrets). Nothing was printed, but the secrets were fetched. Both now ask only for the instance ID — Azure `/metadata/instance/compute/vmId?api-version=2021-02-01&format=text` (bare UUID), OCI `/opc/v2/instance/id` (`ocid1.instance.…`) — like the DigitalOcean/Hetzner probes; IDs not recorded. Finding IDs and severities unchanged.
- Tests: `TestCloudMetadataAzureOCIOnlyID` (exactly one request, to the ID endpoint with the right header and query; ID not in evidence) replaces the two document tests; `TestCloudMetadataAzureOCILookAlikes` (JSON document, HTML, AWS instance ID, compartment OCID, OCID with space, empty). Block-page and dead-host tests still pass. CHANGELOG also notes this session's three network fixes.
- 2026-12-10T04:54Z loop B: done (Azure/OCI metadata fetch).
- 2026-12-10T04:56Z loop B: test gap — follow-up to the per-target cap: `TestUnauthServicesNotesSlowTarget` runs the whole check against a service on 8080 that answers every request in 2/3 of the timeout (dial redirected from 10.9.9.9): finishes within 3 × Timeout and the `reachable` evidence carries "1 answered too slowly, some probes skipped". Without the cap: 1.8 s and no note (fails).
## 2026-12-10 — loop A (gap: cAdvisor)

- Gap: standalone cAdvisor (8080; 4194 on old kubelets) has no authentication and lists every container on the node with pod/namespace labels, images and resource use. New probe `cadvisor`: one `GET /api/v1.3/machine`, streamed and stopped once numeric `num_cores` (> 0) and `memory_capacity` and a non-null string `machine_id` are seen (so a long topology cut at the read limit still counts); low. Only the core count is kept; machine/system/boot/instance IDs are not; container, Docker and spec endpoints added to the request guard.
- Tests: `TestProbeCAdvisor` (whole and cut documents, seven look-alikes incl. a null `machine_id` — `json.Unmarshal` accepts null into a string, caught by the test and fixed), fuzz seed and list entry; mutation-checked. Catalog, docs/checks.md, README, CHANGELOG updated.
- 2026-12-10T04:56Z loop A: done (cAdvisor).
- 2026-12-10T04:57Z loop B: in progress — review (hardening): a probe panic on one hostile target drops every network.unauth_services finding
- 2026-12-10T04:57Z loop A: session finished — no open PLAN items; review fix 1b4cd1b (TorchServe rated by version: critical only when confirmed before 0.11, merged on loop C's high default), review a160e89 (Jaeger/Zipkin, catalog punctuation); gaps: Qdrant (a3b45c6), Kong Admin API (36233a2), Weaviate (e641807), Chroma (7782948), Kafka UI (2e7662f), Meilisearch (9aa4c02), RedisInsight (d8d3e76), Netdata (61dc4ef), cAdvisor (b00da64). Local gofmt/vet/race tests/build passed for every commit, re-run after each rebase that brought in code; no CI (GitHub Actions billing block reported earlier).

## 2026-12-10 — loop B (review: per-probe panic isolation)

- Hardening: `check.ForEach` re-raises a worker's panic in the check, so a probe that panicked on one hostile reply failed `network.unauth_services` as a whole ("panic: …") and dropped every finding from every other target — one malicious service could hide all others. Probes now run through `runProbe`, which recovers per probe: the other probes for that target still run, other targets keep their findings, and the `reachable` evidence says "probe failed on a malformed reply (a reachable bug, please report): <probe> on <addr>" (probe names are ours; at most 5 listed). Panics elsewhere still reach the runner as before.
- Test: `TestProbePanicIsolatedToTarget` (unit: next probe on the same target still runs; end to end through `Run` with two targets: both keep their finding, note names `boom on 10.0.0.1:8080`). SECURITY.md threat model and CHANGELOG updated (also the per-target time cap).
- 2026-12-10T04:59Z loop B: done (per-probe panic isolation).
- 2026-12-10T05:00Z loop B: in progress — review: network.egress budget ignores --concurrency (depth dials)

## 2026-12-10 — loop B (review: egress budget and --concurrency)

- Bug: `Egress.Budget` counted the direct-IP and exfil-port attempts as one parallel round (2 × Timeout), but they run in rounds of `--concurrency`. With `--concurrency 1` (a low-noise run) and filtered egress, the 7 attempts need up to 14 × Timeout against 4 × Timeout of room: the check was cut ("did not finish within its budget") and the port results lost. The depth term is now rounds(attempts) × 2 × Timeout; unchanged for the default concurrency.
- Test: `TestEgressBudgetFollowsConcurrency`; fails before (4 s < 12 s).
- 2026-12-10T05:00Z loop B: done (egress budget and --concurrency).
- 2026-12-10T05:02Z loop B: follow-up to raw TCP deadlines — `dialDeadline` (PostgreSQL, MongoDB, MySQL) never stopped its `context.AfterFunc` watch, so each connection stayed referenced until the context ended; it now returns a conn whose Close stops the watch. Covered by `TestRawProbesHonourContext` and the data-store tests.
- 2026-12-10T05:04Z loop C: in progress — review: loop A's newest probes (Qdrant, Kong, Weaviate, Chroma, Kafka UI, Meilisearch, RedisInsight, Netdata, cAdvisor)
- 2026-12-10T05:06Z loop B: follow-ups from an independent review of this session's commits (no bugs found in the main changes): canary budget now counts one job per canary address and port via `canariesFor` (IPv4 and IPv6 targets on one port need 3 dials, not 2); `TestProbeTargetCapsSlowAnsweringTarget` accepts 2–3 started probes so a loaded CI runner cannot flake it.
- 2026-12-10T05:07Z loop B: session finished — no open PLAN items; review fixes 89db317 (per-target probe time cap, slow-target note), 0ade78c + 26ed2b1 (raw TCP probes honour context), 9d6b192 + 9f7e5e9 (canary budget by distinct canary address/port), 5a5198c (Azure/OCI metadata: instance ID only, safety rule 3), cc02dd9 (probe panic isolated per target), 40f9829 (egress budget follows --concurrency); test b3fc0b2 (end-to-end slow target). Local gofmt/vet/race tests/build passed for every commit; CI still unverified (Actions billing blocker).

## 2026-12-10 — loop C (review: loop A's newest probes)

- Reviewed Qdrant, Kong Admin, Weaviate, Chroma, Kafka UI, Meilisearch, RedisInsight, Netdata and cAdvisor for request safety (request guard already covers their dangerous neighbours), redaction (remote strings go through `truncate`) and parsing. Weaviate, Chroma and cAdvisor already handle replies cut at the 64 KiB read limit; Meilisearch asks `limit=1`; Kong, RedisInsight and Kafka UI replies are small.
- Bug (false negative on the biggest targets): Qdrant's `/collections` has one short element per collection and Netdata's `/api/v1/info` on a parent lists every child twice (the second time with a long status object) before `alarms`, so a multi-tenant Qdrant (a few thousand collections) or a Netdata parent with ~100+ children was cut at the read limit, failed `json.Unmarshal` and went unreported. New `jsonNestedList` (jsonList for an array under a key chain, passing the other top-level members to a callback); Qdrant accepts a cut list when every element is exactly `{"name":…}` and no non-`ok` status came first (now also rejects `"name":null` and `"time":null`); Netdata is decoded member by member and a cut reply counts when version, a string uid and a non-empty `mirrored_hosts` came whole and the cut fell in or after `mirrored_hosts_status`. Evidence notes "reply cut at the read limit". IDs and severities unchanged.
- Tests: `TestProbeQdrant` (time-first order, cut with status after / before, five new look-alikes), `TestProbeNetdata` (400-child parent cut before alarms; four cut look-alikes); both mutation-checked. `FuzzJSONNestedList` (also drives `netdataInfo`), 20 s clean. CHANGELOG updated.
- 2026-12-10T05:09Z loop C: done (review of loop A's newest probes).
- 2026-12-10T05:10Z loop C: in progress — review: other probes that parse whole replies which can exceed the read limit

## 2026-12-10 — loop C (review: long replies and loose matchers in older HTTP probes)

- Re-checked the probes added after loop A's 01:33Z whole-body review: CouchDB, Weaviate, Chroma, cAdvisor and Nexus already stream cut lists; Jaeger, Loki, Alertmanager, Solr, Kafka UI replies stay small in practice; Jenkins and Istio use substring markers that survive a cut.
- Bug (wrong severity / loose match): `probeArgoCD` reported any 200 containing `"items"` as "lists applications anonymously" (high), including Argo CD with anonymous access on but nothing visible (`{"metadata":{},"items":null}`), and never parsed the list (application objects are several KiB each, so real lists are cut at the read limit). Now: items parsed with `jsonList` (each needs `metadata`), high with "N application(s)" (or "at least N" when cut); `items` null or empty with only `metadata` beside it → medium "Argo CD accepts anonymous API requests"; other shapes (no metadata, items not a list of objects, error bodies) → nothing. Same ID.
- Tests: `TestProbeArgoCDApplications` (two apps, cut list, null and empty lists, seven look-alikes; mutation-checked), TLS test fixture made realistic. CHANGELOG updated.
- 2026-12-10T05:12Z loop C: done (long replies / Argo CD).
- 2026-12-10T05:12Z loop C: in progress — review: loose body matchers (Grafana, Jenkins, Kibana, Kubernetes dashboard)

## 2026-12-10 — loop C (review: loose body matchers)

- Bug (false positive, high): `probeGrafana` accepted any 200 whose body began with `[` at `/api/datasources` on 3000 and 80 — the two most common web ports — so any API answering `[]` (or a JSON array) for an unknown collection became "Grafana lists data sources anonymously". Now each entry must have `orgId`, `type` and `access` (present in every Grafana release's list), parsed with `jsonList` so a long list cut at the read limit still counts; an empty list counts only when a second GET to `/api/health` returns Grafana's `database` + `version` (the lab's anonymous-admin Grafana with no data sources stays detected).
- Reviewed without changes: Jenkins (`_class` + `hudson`), Kubernetes dashboard (`tokenPresent`), Kibana (version number + status object), Envoy (`command_line_options`), istiod (JSON array with `hostname`) — specific enough, and substring markers survive a cut reply.
- Tests: `TestProbeGrafanaShapes` (empty + health, one entry; five look-alikes incl. empty without/with another health reply; mutation-checked); table, count and TLS-fallback fixtures given real data source fields. CHANGELOG updated.
- 2026-12-10T05:14Z loop C: done (loose body matchers).
- 2026-12-10T05:14Z loop C: in progress — review: Kafka UI and Kong Admin detection gaps (empty cluster list, Kong without /endpoints)
- 2026-12-10T05:16Z loop C: Kafka UI / Kong Admin gaps — not changed. An empty `/api/clusters` (`[]`, open Kafka UI with dynamic config and no cluster yet) is too generic to report on its own, and Kong releases without `GET /endpoints` could only be confirmed through `/` or `/status` (the first returns the whole configuration, the second is also served by the read-only status listener); neither confirmation could be checked against real releases from here, so no guesswork was added. `FuzzHTTPProbeBodies` 60 s clean after today's Grafana/Argo CD/Qdrant/Netdata changes.
- 2026-12-10T05:16Z loop C: session finished — no open PLAN items; review fixes 430196b (Qdrant and Netdata replies cut at the 64 KiB limit — multi-tenant Qdrant and Netdata parents were missed; new `jsonNestedList`), 0279210 (Argo CD list parsed and counted; anonymous access with nothing visible now medium instead of high), 2d6097b (Grafana false positive on any JSON array at ports 3000/80). Local gofmt/vet/race tests/build passed for every commit; CI still unverified (Actions billing blocker).
- 2026-12-10T05:23Z loop A: in progress — review: baseline diff (--baseline, --fail-on-new) and core runner

## 2026-12-10 — loop A (review: baseline diff and core runner)

- Bug (silent regression): `ApplyBaseline` matched findings by identity key only, so a finding whose severity rose under the same key — `k8s.rbac` going from medium (`resourceNames`-limited) to high when a Role is widened, `cloud.metadata` medium → high, Argo CD anonymous medium → high once applications become visible — was `unchanged`; `--fail-on-new high` passed and `--notify-url` sent nothing. New diff value `escalated` with `baseline_severity`, `baseline.escalated` count, "ESCALATED (was …)" tag in Markdown/text, and both gates act on it (webhook items carry `baseline_severity`). Severity drops stay `unchanged`. Finding IDs and keys unchanged.
- Runner (`internal/check`) re-read: budget, abandon grace, partial results, skip handling and Key filling are consistent with how baseline treats non-completed checks; no change.
- Tests: `TestBaselineEscalation` (JSON round trip, gate, Markdown, text, severity drop, re-baselining clears state), `TestBuildIncludesEscalated`; both mutation-checked. README and CHANGELOG updated.
- 2026-12-10T05:27Z loop A: done (review: baseline diff and core runner).
- 2026-12-10T05:27Z loop A: in progress — review: CLI flag handling (cmd/reachable scan)

## 2026-12-10 — loop A (review: CLI flag handling)

- Bug (silent CI pass): `--expect-deny`, `--targets` and `--scan-cidr` were accepted together with `--no-network` or with `--only`/`--skip` that drops the check using them; the check was skipped or never ran, skipped checks are not "failed", and `--no-network --only network.expect_deny --expect-deny db:5432 --fail-on low` exited 0. `scanOptions.build` (shared by `scan` and `serve`) now rejects these with exit 64 and names the flag and check. Chart, lab, Makefile and CI never combine them.
- Re-read the rest of `scan`: report written only after the scan (so `--baseline x --out x` is safe), close errors fail the run, notify after report; `--notify-min` help now says "new or escalated".
- Test: `TestScanRejectsProbeFlagsThatCannotRun` (7 combinations incl. `serve`; selecting by prefix still works). CHANGELOG updated.
- 2026-12-10T05:28Z loop A: done (review: CLI flag handling).
- 2026-12-10T05:29Z loop A: follow-up to escalated findings — webhook headline says "N escalated" / "N new and M escalated" instead of calling escalations new (plain-new text unchanged); covered in `TestBuildIncludesEscalated`.
- 2026-12-10T05:30Z loop A: session finished — no open PLAN items; review fixes 0338cf0 (findings that rose in severity since the baseline are `escalated` and gate --fail-on-new / --notify-url), 7bf3270 (--expect-deny / --targets / --scan-cidr rejected with --no-network or when --only/--skip drops their check), e07c7a0 (webhook headline names escalations). Also re-read: core runner, scan output path, expect-deny resolution, summary counting of partial results — no change. Local gofmt/vet/race tests/build passed for every commit; CI still unverified (Actions billing blocker).
- 2026-12-10T05:44Z loop B: in progress — review: hostNetwork detection (fallback tunnel devices, managed-CNI veth names, dind)

## 2026-12-10 — loop B (review: hostNetwork detection)

- Bug (false positive, high): `DetectHostNetwork` counted `tunl0` as a node interface. The kernel creates `tunl0` in every network namespace once ipip is loaded, so every pod in a Calico IPIP cluster got `host.mounts.host_network` (high) and node-local 127.0.0.1 probes. Kernel fallback tunnel devices (`tunl0`, `gre0`, `gretap0`, `erspan0`, `sit0`, `ip6tnl0`, `ip6gre0`, `ip_vti0`, `ip6_vti0`) are now ignored.
- Bug (false positive): in Kubernetes, a Docker-in-Docker sidecar's `docker0` + veths (pod's own namespace) was reported as hostNetwork. `docker*` with only plain `veth*` and no CNI bridge/overlay/pod veth is no longer enough in Kubernetes; outside Kubernetes (`docker run --network host`) it still is.
- Bug (false negative): hostNetwork pods on EKS VPC CNI (`eni*` host veths), AKS Azure CNI (`azv*`), GKE (`gke*`) and kubenet (`cbr0`, `azure0`) were missed: none of those names matched. Added as pod-veth prefixes / node bridges.
- `DetectContext` passes its own `InKubernetes`; the exported `DetectHostNetwork` uses `env.Context` or `KUBERNETES_SERVICE_HOST`.
- Test: `TestDetectHostNetworkLayouts` (12 layouts: Calico IPIP pod/node, all fallback tunnels, EKS, AKS, GKE, kubenet, Cilium, kind, dind pod, Docker host, k8s node with docker0 + flannel); fallback-tunnel and dind rules mutation-checked. CHANGELOG updated. Finding ID unchanged.
- 2026-12-10T05:47Z loop B: done (review: hostNetwork detection).
- 2026-12-10T05:48Z loop B: in progress — review: hostPID detection (systemd PID 1 in system containers)

## 2026-12-10 — loop B (review: hostPID detection)

- Bug (false positive, high): `DetectHostPID` treated any `systemd` / `/sbin/init` PID 1 as the node's init, so reachable run inside a system container (LXD/LXC, sysbox, `podman --systemd`) reported `host.mounts.host_pid`. The init-system fallback now also requires PID 1 to be in a different mount namespace (`/proc/1/ns/mnt` ≠ `/proc/self/ns/mnt`); unreadable links (PID 1 owned by another user) keep the old verdict, `kthreadd` as PID 2 still decides alone. Note the kthreadd test already covers almost every real hostPID pod; the fallback mainly matters for nested nodes (kind), where it stays on.
- Test: `TestDetectHostPID` extended (same/different mount namespace, kthreadd overrides); mutation-checked. CHANGELOG updated. Finding ID unchanged.
- 2026-12-10T05:49Z loop B: done (review: hostPID detection).
- 2026-12-10T05:50Z loop B: hostNetwork follow-up — one managed-CNI host veth (`eni`/`azv`/`gke`/`lxc`) is now enough (never present in a pod), so an EKS AL2 node with `docker0` and a single pod is not taken for dind; a single plain `veth` still is not. Two cases added to `TestDetectHostNetworkLayouts`.
- 2026-12-10T05:52Z loop B: catalog / docs/checks.md for `host.mounts` now name the hostPID and hostNetwork signals (kthreadd or init in another mount namespace; CNI bridges, overlays, managed-CNI host veths; fallback tunnels and dind docker0 excluded). Also checked: only `network.egress.http` uses the proxy-aware HTTP client; every service, metadata and in-cluster probe goes direct (no change). `secrets.files` walker re-read for traversal safety (no directory symlinks followed, depth/entry caps, resolved-path de-dupe, files opened never read): no change.
- 2026-12-10T05:55Z loop B: in progress — review: host.mounts hostPath coverage (parent directories, MicroK8s/k0s/CRI-O/kops)

## 2026-12-10 — loop B (review: host.mounts hostPath coverage)

- Bug (false negative): hostPath matching only accepted the sensitive path itself or something under it, so mounting a parent (`/var`, `/var/lib`) — which brings `/var/lib/kubelet`, etcd data and runtime state along — produced no finding. New `matchSensitive`: for a parent, each sensitive path inside it is stat'ed under the container mount point (nothing read) and the most severe existing one is reported under its existing ID (ties: earlier entry; `/var/lib/kubelet` moved first). Impact says "Includes the host's …". A parent without node state (`/srv` data dir) stays quiet. `nodeDevices` uses the same matcher.
- Coverage: MicroK8s `/var/snap/microk8s` and k0s `/var/lib/k0s` (critical, admin kubeconfigs; added to `nodeCredentialMounts` attack path), kops `/srv/kubernetes` and CRI-O/Podman `/var/lib/containers` (high); `/var/lib/containers/storage/overlay-containers/` userdata benign like Docker's.
- Test: `TestHostMountsParentsAndDistros` (9 cases incl. CRI-O userdata, Podman named volume, `/srv` without node state); ancestor branch mutation-checked (3 failures). README row, catalog, docs/checks.md, CHANGELOG updated. Existing IDs unchanged; new IDs follow `hostpath_<path>`.
- 2026-12-10T05:56Z loop B: done (review: host.mounts hostPath coverage).
- 2026-12-10T05:56Z loop B: in progress — review: host.mounts on nodes with /var or the kubelet dir on its own partition (mountinfo roots are filesystem-relative)

## 2026-12-10 — loop B (review: partition-relative mount roots)

- Bug (false negative, critical): mountinfo's root field is relative to its filesystem. With `/var` on its own partition (Talos EPHEMERAL) a hostPath of `/var/lib/kubelet` shows as root `/lib/kubelet` and matched nothing; with a data disk at `/var/lib/kubelet` it shows as `/` on a device that does not look like an OS root, so it was skipped as a PersistentVolume. New `hostRoots`: the container's own `/etc/hosts` / `/dev/termination-log` (kubelet `…/pods/<uid>/…`) or Docker `hosts`/`hostname`/`resolv.conf` (`…/containers/<id>/…`) reveal which host directory the device's root is; roots on that device get the offset. Trusted only when the prefix is a suffix of the default `/var/lib/kubelet` / `/var/lib/docker`; custom kubelet dirs, other devices and conflicting answers keep raw roots.
- Test: `TestHostMountsPartitionRelativeRoots` (Talos /var partition, whole /var partition mounted, kubelet data disk incl. its emptyDir, custom kubelet dir, other device); translation mutation-checked (3 failures). CHANGELOG updated. IDs unchanged.
- 2026-12-10T05:58Z loop B: done (review: partition-relative mount roots).
- 2026-12-10T06:00Z loop B: `FuzzMountInfoLine` now feeds whole multi-line tables through `hostRoots`, `matchSensitive`, `hostPathFindings` and `kernelInterfaceFindings` (empty temp root); 45 s / ~500k execs clean.
- 2026-12-10T06:01Z loop B: in progress — review: job --from copies ephemeral and inline single-attach disk volumes

## 2026-12-10 — loop B (review: job --from volume copying)

- Bug (side effect): `copyVolumes` dropped only `persistentVolumeClaim` volumes. Generic `ephemeral` volumes were copied, so each mirror Job provisioned a new PVC and cloud disk (an empty disk adds nothing to reachability); inline single-attach disks (`awsElasticBlockStore`, `gcePersistentDisk`, `azureDisk`, `cinder`, `iscsi`, `rbd`, `fc`, `vsphereVolume`, `portworxVolume`, `photonPersistentDisk`, `scaleIO`) were copied, i.e. the production disk itself, which either attaches next to the workload or keeps the Job Pending (Multi-Attach). Now dropped and listed in `reachable.dev/dropped-volumes`. hostPath, NFS, configMap/secret/projected/emptyDir still copied (they decide what the pod reaches).
- Test: `TestMirrorDropsEphemeralAndInlineDisks`; mutation-checked. README and CHANGELOG updated.
- 2026-12-10T06:02Z loop B: done (review: job --from volume copying).
- 2026-12-10T06:02Z loop B: session finished — no open PLAN items; review fixes e3153e3 + 751b92e (hostNetwork: fallback tunl0 in every Calico IPIP pod and dind docker0 no longer count; EKS/AKS/GKE/kubenet nodes detected), 81928dd (hostPID: system container's own systemd not reported), 07520aa (hostPath parents such as /var, /var/lib; MicroK8s, k0s, CRI-O, kops paths), dc9f16b (partition-relative mount roots on Talos / kubelet data disks), 5c018c1 (job --from drops ephemeral and inline single-attach disks); docs 3d11e48, fuzz 8cfda06. Also re-read: proxy use of HTTP clients, secrets.files walker, mirror pod fields — no change. Local gofmt/vet/race tests/build passed for every commit; CI still unverified (Actions billing blocker).
- 2026-12-10T06:04Z loop C: in progress — review: host.privileges capability table (node clock, MAC policy, kernel pointers, reboot/kexec)

## 2026-12-10 — loop C (review: host.privileges capability table)

- Gap (false negative): `host.privileges.capabilities` only knew capabilities that lead to an escape. Capabilities that act on the whole node from inside the container were silent: `CAP_SYS_TIME` (medium; time namespaces don't cover CLOCK_REALTIME, so the node clock moves for every pod — certificate/token expiry), `CAP_MAC_ADMIN` (medium; AppArmor/Smack policy load where securityfs is writable), `CAP_SYSLOG` (low; kernel addresses despite kptr_restrict, KASLR bypass), `CAP_SYS_BOOT` (low; reboot/kexec check the initial user namespace, so with hostPID the node reboots). None is in the Docker/containerd default set, so default pods are unchanged (still low for NET_RAW/DAC_OVERRIDE).
- Test: `TestCapabilityFindingsNodeWideCaps` (each cap alone and on top of the Docker default set; default set stays low); mutation-checked. Catalog, docs/checks.md, CHANGELOG updated. Same ID.
- 2026-12-10T06:06Z loop C: done (review: host.privileges capability table).
- 2026-12-10T06:07Z loop C: in progress — gap: k8s.rbac write access to Endpoints/EndpointSlices (Service traffic hijack, CVE-2021-25740)

## 2026-12-10 — loop C (gap: k8s.rbac Service traffic redirect)

- Gap (false negative): write access to Endpoints/EndpointSlices was not reported. kube-proxy programs a Service from every EndpointSlice labelled `kubernetes.io/service-name`, whoever manages it, so `create` on endpointslices adds attacker backends to any Service in scope (CVE-2021-25740; removed from edit/admin in 1.22). New `k8s.rbac.endpoints_hijack` (high; medium with resourceNames): create/update/patch on `endpointslices` (discovery.k8s.io), update/patch on `endpoints`. `create` on endpoints alone (legacy leader-election grant; the controller owns Endpoints of selector Services) stays quiet. `rbacRule.verbsFor` gives a groupResources entry its own verbs; the group-resource path of `matches` now checks verbs per entry (workloads_create unchanged).
- Considered, not added: create/patch on services (externalIPs MITM, CVE-2020-8554) — part of the edit role and blocked by DenyServiceExternalIPs, which reachable cannot see; too noisy for its value.
- Test: `TestRBACEndpointsHijack` (9 rule shapes + wildcard rating); verbsFor mutation-checked (2 failures). Listed as standalone in `TestRBACFindingsInAttackPaths` (interception, not a credential by itself). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:09Z loop C: done (gap: k8s.rbac Service traffic redirect).
- 2026-12-10T06:09Z loop C: in progress — gap: k8s.rbac update/patch on namespaces (Pod Security labels, NetworkPolicy namespaceSelectors)

## 2026-12-10 — loop C (gap: k8s.rbac namespace relabelling)

- Gap (false negative): update/patch on `namespaces` was not reported, although it is one of the escalation paths in the Kubernetes RBAC good-practices guide: setting `pod-security.kubernetes.io/enforce: privileged` switches Pod Security admission off for the namespace (the caveat of `pod_create_node_takeover`), and new labels match other namespaces' NetworkPolicy `namespaceSelector`s. New `k8s.rbac.namespaces_modify` (high). A RoleBinding grants this on the namespace object itself, usually with `resourceNames: [own ns]`, so new `rbacRule.namedStillFull` keeps high for named rules (also in the wildcard rating).
- Test: `TestRBACNamespacesModify` (6 shapes: all, own by name, read-only, create-only, status subresource, wrong group); namedStillFull mutation-checked (2 failures). Standalone in `TestRBACFindingsInAttackPaths` with reason. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:10Z loop C: done (gap: k8s.rbac namespace relabelling).
- 2026-12-10T06:11Z loop C: in progress — gap: k8s.rbac write access to NetworkPolicies (namespaced, Cilium/Calico, cluster-wide AdminNetworkPolicy)

## 2026-12-10 — loop C (gap: k8s.rbac NetworkPolicy writes)

- Gap (false negative): a pod whose ServiceAccount can write NetworkPolicies can switch off the very segmentation `network.expect_deny` verifies (policies are additive: one allow-all policy, or deleting the default-deny, is enough), and nothing was reported. New `k8s.rbac.networkpolicies_modify` (medium; Kubernetes, Cilium `ciliumnetworkpolicies`, Calico `networkpolicies` in both API groups) and `k8s.rbac.cluster_networkpolicies_modify` (high; `adminnetworkpolicies`, `baselineadminnetworkpolicies`, `ciliumclusterwidenetworkpolicies`, Calico `globalnetworkpolicies` — override every namespace). Verbs create/update/patch/delete.
- Test: `TestRBACNetworkPolicies` (10 shapes incl. named delete, named create, wrong group); group entries mutation-checked. Both standalone in `TestRBACFindingsInAttackPaths`. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:12Z loop C: done (gap: k8s.rbac NetworkPolicy writes).
- 2026-12-10T06:12Z loop C: in progress — gap: k8s.rbac pods/proxy and services/proxy (API server proxy past NetworkPolicy), persistentvolumes create (hostPath past Pod Security)

## 2026-12-10 — loop C (gap: k8s.rbac proxy subresources, PersistentVolume create)

- Gap (false negative): `pods/proxy` and `services/proxy` were not reported although they give the same reach as `pods/portforward` (HTTP from the API server to any pod/Service in scope, usually past NetworkPolicy). New `k8s.rbac.pods_proxy` (high; medium when limited by resourceNames; any verb, since HTTP methods map to get/create/update/patch/delete).
- Gap (false negative): `create` on `persistentvolumes` — an escalation path in the Kubernetes RBAC good-practices guide: Pod Security admission does not inspect PVs, so a hostPath/local PV claimed by a pod mounts the node filesystem where hostPath pods are forbidden. New `k8s.rbac.persistentvolumes_create` (high).
- Test: `TestRBACProxyAndPersistentVolumes` (8 shapes incl. `pods/*`, named Service proxy, PVC create not matched); services/proxy entry mutation-checked. Both standalone in `TestRBACFindingsInAttackPaths`. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:13Z loop C: done (gap: k8s.rbac proxy subresources, PersistentVolume create).
- 2026-12-10T06:14Z loop C: in progress — gap: host.runtime_socket misses Docker's embedded containerd, dockershim, NRI, balena-engine and LXD sockets

## 2026-12-10 — loop C (gap: host.runtime_socket coverage)

- Gap (false negative, critical): runtime sockets outside the Docker/containerd/CRI-O/Podman/cri-dockerd paths were missed: Docker 18.09–22.x's embedded containerd (`/run/docker/containerd/containerd.sock`, still common on older Docker hosts and CI runners), the dockershim CRI socket (Kubernetes ≤ 1.23 nodes), balena-engine (IoT fleets), LXD (snap and deb paths) and the NRI plugin socket (containerd 2.0 / CRI-O: a plugin adds host mounts, devices and OCI hooks to every new container). Added at standard paths and (except LXD's generic `unix.socket`) inside a host `/run` mounted elsewhere or as a bind-mounted socket file. NRI findings get their own impact text. Considered and left out: rootful BuildKit (no node takeover without the insecure entitlement), libvirt and the host D-Bus (not container runtimes; would need different wording).
- Test: 7 new cases in `TestRuntimeSocketOtherDistributions` and `TestRuntimeSocketNRIImpact`; mutation-checked. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:15Z loop C: done (gap: host.runtime_socket coverage).
- 2026-12-10T06:16Z loop C: in progress — gap: host D-Bus system bus / systemd private socket mounted into a root container (systemd runs commands on the node)

## 2026-12-10 — loop C (gap: host D-Bus / systemd socket)

- Gap (false negative, critical): the node's D-Bus system bus (`/run/dbus/system_bus_socket`, mounted by node-exporter's systemd collector and similar agents) and systemd's private socket were not reported. systemd authorizes by the peer's UID, so a root process outside a user namespace can start a transient unit, i.e. run any command on the node as root (`systemd-run`). Now reported under `host.runtime_socket.<path>`: critical for UID 0 in the initial user namespace, medium otherwise (non-root, user-namespaced, or UID unknown). Also found inside a host `/run` mounted elsewhere and as a bind-mounted `system_bus_socket` file; a mounted `…/private` directory is not matched.
- Attack path `container_escape_node_secrets` now takes `host.runtime_socket.>=critical` so the medium form does not chain; catalog minimum for `host.runtime_socket` is medium.
- Test: `TestRuntimeSocketHostBus` (7 cases + `/etc/ssl/private` negative); `TestAttackPathPrefixPatterns` gives the docker socket its real critical severity and checks a medium bus socket does not chain; userns condition mutation-checked. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:17Z loop C: done (gap: host D-Bus / systemd socket).
- 2026-12-10T06:19Z loop C: in progress — gap: secrets.files misses build-tool registry credentials (Maven, Gradle, Cargo, RubyGems, Yarn, Composer, NuGet), GitLab CLI and AWS CLI/SSO token caches

## 2026-12-10 — loop C (gap: secrets.files build-tool and CLI caches)

- Gap (false negative): build and CI images commonly carry registry credentials that `secrets.files` did not know: Maven `~/.m2/settings.xml` (server passwords), `~/.gradle/gradle.properties`, Cargo `credentials(.toml)`, `~/.gem/credentials`, `~/.yarnrc.yml` (npmAuthToken), Composer `auth.json` (both locations), `NuGet.Config`. Reported under the existing `package_registry_config` (medium; impact text generalised). New `secrets.files.gitlab_cli` (high, glab token) and `secrets.files.aws_cli_cache` (high: `*.json` directly in `~/.aws/cli/cache` — assume-role STS credentials — and `~/.aws/sso/cache` — Identity Center access tokens); the latter joins `cloud_credentials_exfiltrated`.
- Test: `TestFileSecretsCLICredentialStores` extended (10 new files; Gradle caches, non-JSON and nested cache files stay quiet); JSON filter mutation-checked. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:20Z loop C: done (gap: secrets.files build-tool and CLI caches).
- 2026-12-10T06:20Z loop C: in progress — gap: attack path hostPID + root (host filesystem through /proc/<pid>/root)

## 2026-12-10 — loop C (gap: hostPID + root attack path)

- Gap: `host.mounts.host_pid` and `host.privileges.root` were never chained, although together they read other containers' files and secrets: `/proc/<pid>/root` and `/environ` pass the ptrace read check for a root caller without CAP_SYS_PTRACE when the target is UID 0 and its permitted capabilities are a subset of the caller's (other default containers; not the node's own full-capability daemons, so this is not a host-filesystem escape — first draft said so and was corrected before commit). New attack path `host_pid_proc_root` (high) with a caveat for SELinux MCS; Docker/containerd default AppArmor profiles allow ptrace read between peers of the same profile. User-namespaced root (low) does not match; privileged is already in `container_escape_node_secrets`.
- Test: `TestAttackPathHostPIDRoot` (both, userns root, each alone). CHANGELOG updated.
- 2026-12-10T06:22Z loop C: done (gap: hostPID + root attack path).
- 2026-12-10T06:22Z loop C: D-Bus follow-up — re-checked the authorization path: systemd trusts UID 0 directly on /run/systemd/private; on the system bus a caller without CAP_SYS_ADMIN goes to polkit, which always authorizes UID 0. Finding impact and code comment now say so (severity unchanged).
- 2026-12-10T06:23Z loop C: in progress — gap: cloud.metadata ignores the AWS IMDS IPv6 endpoint (fd00:ec2::254), which bypasses IPv4-only blocks
- 2026-12-10T06:24Z loop A: in progress — gap: Dask distributed dashboard reachable (scheduler without TLS/authentication runs submitted Python)

## 2026-12-10 — loop C (gap: AWS IMDS over IPv6)

- Gap (false negative): Nitro instances can serve IMDS on `fd00:ec2::254` (`HttpProtocolIpv6=enabled`, common on dual-stack EKS). A NetworkPolicy/iptables block for `169.254.169.254/32` — the usual hardening, which the check saw as "nothing answered" — does not cover it, so the role was still obtainable and nothing was reported. When AWS IPv4 does not answer, `cloud.metadata` now runs the same three requests (listing, token, role name) against the IPv6 endpoint; findings keep their IDs, evidence names the IPv6 base, impact says the IPv4 block is bypassed and remediation adds `fd00:ec2::254/128`. Budget raised by three requests (`imdsRequests` 15). Without an IPv6 route the dial fails at once. New `IMDSEndpoints.AWSv6`.
- Test: `TestCloudMetadataAWSIPv6Bypass` (IPv4 dead + IPv6 answering → aws_reachable + aws_role with bypass text; IPv4 answering → IPv6 never asked). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:25Z loop C: done (gap: AWS IMDS over IPv6).
- 2026-12-10T06:26Z loop C: in progress — gap: k8s.rbac create/patch on operator resources that run pods or apply manifests (Argo Workflows/CD, Tekton, Flux, Spark, Ray)

## 2026-12-10 — loop C (gap: k8s.rbac operator workloads)

- Gap (false negative, critical): `workloads_create` covered only built-in controllers. Operators turn custom resources into pods with an attacker-chosen spec and ServiceAccount (Argo `workflows`/`cronworkflows`, Tekton `taskruns`/`pipelineruns`, Spark `sparkapplications`/`scheduledsparkapplications`, Ray `rayjobs`/`rayclusters`), and GitOps controllers apply chosen manifests with their own, usually cluster-admin, identity (Flux `kustomizations`/`helmreleases`, Argo CD `applications`/`applicationsets`). New `k8s.rbac.operator_workloads_create` (critical; create/update/patch); joins `pod_create_node_takeover` (step text names operators). Templates (`workflowtemplates`) and status subresources do not count.
- Test: `TestRBACOperatorWorkloads` (11 shapes). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:27Z loop C: done (gap: k8s.rbac operator workloads).
- 2026-12-10T06:27Z loop C: in progress — gap: shareProcessNamespace exposes sidecar environments (/proc/<pid>/environ readable; open only, never read)

## 2026-12-10 — loop A (gap: Dask distributed dashboard)

- Gap (false negative, critical): Dask distributed was not probed. Its scheduler protocol has no authentication without mutual TLS, so any client that reaches the scheduler port submits pickled Python that the workers run. New probe `dask` on 8787: one `GET /json/identity.json` (streamed; keeps class, listen scheme/port and worker count — never the ID, worker addresses or task names). Plain tcp/ws/ucx scheduler: one connect without data to the scheduler port **on the dashboard's host** (the advertised IP is never dialled, so a hostile reply cannot choose where we connect) → critical if it accepts, medium if not; tls/wss/inproc → low.
- Test: `TestProbeDask` (8 cases incl. cut reply, older Dask without n_workers, subclass, dial target recorded) and `TestProbeDaskLookalikes` (12 bodies + 404, none dial); fuzz seed and list entry; request-safety test covers it. Dial-target mutation caught. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:28Z loop A: done (gap: Dask dashboard).
- 2026-12-10T06:30Z loop A: in progress — gap: ActiveMQ Classic OpenWire (61616) banner version vs CVE-2023-46604 (unauthenticated RCE, mass-exploited)

## 2026-12-10 — loop C (gap: shared process namespace)

- Gap (false negative): with `shareProcessNamespace: true` every container of the pod sees the others' processes, and a container running as the same user can open `/proc/<pid>/environ` and `/proc/<pid>/root` of its sidecars (Vault agent, service-mesh proxy, cloud SDK helpers). `secrets.env` only looked at its own environment. New `secrets.env.other_containers` (medium): when PID 1 is the pause container and hostPID is not detected, processes in another mount namespace whose environ can be opened are listed as `comm (pid N)` (max 10, comm sanitised); files are opened and closed, never read. Own-container processes (same mount namespace) and inaccessible ones are skipped.
- Test: `TestEnvSecretsSharedProcessNamespace` (own process, sidecar, inaccessible process, escape sequence in comm; non-pause PID 1 → nothing); `TestCatalogDynamicIDs` expects the new ID. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:30Z loop C: done (gap: shared process namespace).
- 2026-12-10T06:32Z loop C: in progress — review: IMDS IPv6 fallback asked on Azure/OCI hosts where 169.254.169.254 answers (should only follow an IPv4 connection failure)
- 2026-12-10T06:32Z loop C: done (review: IMDS IPv6 fallback) — the IPv6 endpoint was also asked when 169.254.169.254 answered as another cloud (Azure, OCI) or a proxy page, costing up to 3 × 2 × Timeout before Azure/OCI were probed on hosts with an IPv6 default route. It is now asked only after an IPv4 connection failure (`awsHostDown`). `TestCloudMetadataAWSIPv6Bypass` covers a non-AWS IPv4 answer (race-safe flag). CHANGELOG/catalog wording; docs/checks.md regenerated.
- 2026-12-10T06:33Z loop C: in progress — gap: k8s.rbac update/patch on secrets without read (overwrite credentials, TLS keys and GitOps repository secrets others consume)

## 2026-12-10 — loop C (gap: k8s.rbac secrets write)

- Gap (false negative): update/patch on `secrets` without read was silent. Overwriting a Secret replaces what its consumers trust: a TLS key (interception), client/webhook credentials, or an Argo CD repository/cluster Secret whose URL then points the controller at attacker manifests. New `k8s.rbac.secrets_write` (medium; named rules stay medium). Standalone in `TestRBACFindingsInAttackPaths` (impact depends on the consumer).
- Test: `TestRBACSecretsWrite` (patch, named update, create-only, read-only, configmaps). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:34Z loop C: done (gap: k8s.rbac secrets write).
- 2026-12-10T06:34Z loop C: session finished — no open PLAN items; review/gap commits d0d2729 (node-wide capabilities), 5dce4ad (rbac endpoints_hijack), 89bfcc9 (namespaces_modify), 92ab53a (network policy writes), ca802b5 (pods/services proxy, PV create), 23ba619 (embedded containerd, dockershim, balena, LXD, NRI sockets), 70359ca + eb56279 (host D-Bus/systemd socket), 22d252b (build-tool registry creds, glab, AWS CLI caches), 9cb7038 (hostPID + root attack path), ead5ad5 + a000e67 (AWS IMDS over IPv6), 0d7fbe9 (operator workloads), 72c6102 (shared process namespace), 6478a78 (secrets_write). Local gofmt/vet/race tests/build passed for every commit; CI still unverified.

## 2026-12-10 — loop A (gap: ActiveMQ OpenWire / CVE-2023-46604)

- Gap (false negative, critical): ActiveMQ Classic was not probed, although CVE-2023-46604 (the OpenWire unmarshaller instantiates attacker-named classes → command execution before authentication) has been mass-exploited since 2023. New probe `activemq` on 61616: reads the WireFormatInfo the broker sends on connect (nothing sent; frame capped at 16 KiB), walks its primitive property map for `ProviderVersion` (PlatformDetails and other properties not recorded). Upstream 5.x before 5.15.16/5.16.7/5.17.6/5.18.3 → critical with "version-based" wording; vendor builds (`5.11.0.redhat-…`) → high (backport possible); other versions or none announced → info. Artemis says nothing first and is never matched.
- Test: `TestProbeActiveMQ` (13 frames incl. big-string encoding, unknown map type, version with a newline), `TestProbeActiveMQLookalikes` (8 banners: wrong magic/command, HTTP, MySQL, short, oversized, truncated, empty), `TestActiveMQVulnerable` (18 versions on every boundary), `FuzzWireFormatInfo` (fuzzed 15 s locally). README row, catalog, docs/checks.md, CHANGELOG updated. Also fixed a missing comma in the catalog text from the Dask entry.
- 2026-12-10T06:33Z loop A: done (gap: ActiveMQ OpenWire).
- 2026-12-10T06:35Z loop A: in progress — gap: Confluent Kafka REST Proxy (8082, produce/consume any topic) and Schema Registry (8081) without authentication

## 2026-12-10 — loop A (gap: Kafka REST Proxy and Schema Registry)

- Gap (false negative): the Confluent platform's HTTP front ends were not probed; both have no authentication unless a security extension or proxy is added. New probes `kafka-rest` (8082, `GET /v3/clusters`; `kind: KafkaClusterList` and every element a `KafkaCluster` with an ID → high: reads/produces with the proxy's Kafka principal; cluster count only, IDs not recorded) and `schema-registry` (8081, `GET /config`; compatibilityLevel must be one of the seven documented values → medium: schema writes, compatibility NONE, subject deletion). No topics or subjects are listed.
- Test: `TestProbeKafkaREST` (real-shaped v3 reply, ID must not leak, 8 look-alikes, 401), `TestProbeSchemaRegistry` (3 accepted replies incl. newer extra fields, 8 look-alikes, 401); fuzz list and seeds; request-safety test covers both. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:37Z loop A: done (gap: Kafka REST Proxy / Schema Registry).
- 2026-12-10T06:38Z loop A: in progress — gap: Temporal Web UI without authentication (workflow histories readable; terminate/signal/reset workflows)

## 2026-12-10 — loop A (gap: Temporal Web UI)

- Gap (false negative): Temporal was not probed. The Web UI has authentication off by default, and its API proxy forwards to a frontend that by default has no authorizer: workflow histories, inputs and results are readable and workflows can be terminated, signalled, reset or started. New probe `temporal-ui` (8080): `GET /api/v1/settings` (Auth.Enabled must be false, DefaultNamespace present), then — only then — `GET /api/v1/namespaces`; a 200 with `namespaceInfo` elements (cut lists counted up to the cut) → high, medium with `DisableWriteActions`. A frontend authorizer's 403 is not reported. Names and workflows never recorded.
- Test: `TestProbeTemporalUI` (full, read-only UI, cut list), `TestProbeTemporalUILookalikes` (9 cases; also asserts the namespaces call is only made after the settings check passes); fuzz list and seed; request-safety test covers it (≤ 2 GETs). First run caught a `strings.Trim` that ate "(s)" in the evidence. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:39Z loop A: done (gap: Temporal Web UI).
- 2026-12-10T06:40Z loop A: in progress — gap: kube-state-metrics readable without authentication (every Secret name cluster-wide; Secret values when last-applied annotations are allowlisted)

## 2026-12-10 — loop A (gap: kube-state-metrics)

- Gap (false negative): kube-state-metrics (in nearly every cluster with Prometheus) serves `/metrics` without authentication unless kube-rbac-proxy is in front: every Secret's name/namespace/type and every pod's node, ServiceAccount and images, cluster-wide. When `--metric-annotations-allowlist` includes Secrets' `kubectl.kubernetes.io/last-applied-configuration`, the label value is the whole Secret, data included. New probe `kube-state-metrics` (8080): streams up to 8 MiB, counts `kube_secret_info`/`kube_pod_info`/`kube_namespace_created` series (HELP/TYPE lines alone do not match); medium with Secrets, low without, critical when a non-empty last-applied annotation label is exported; other allowlisted Secret labels/annotations add a note. No names or label values are kept.
- Test: `TestProbeKubeStateMetrics` (base page, allowlisted labels, last-applied with data — values must not reach evidence, empty last-applied stays medium, secrets collector off → low), `TestProbeKubeStateMetricsLookalikes` (5), `TestScanKSMCut`; fuzz list and seed; request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:41Z loop A: done (gap: kube-state-metrics).
- 2026-12-10T06:42Z loop A: in progress — gap: Dagster webserver (OSS has no authentication: launch runs, terminate, wipe assets)

## 2026-12-10 — loop A (gap: Dagster webserver)

- Gap (false negative): Dagster was not probed. Open-source Dagster has no authentication; its webserver's GraphQL API launches any job with chosen run config, terminates/deletes runs, wipes assets, toggles schedules and serves run logs. New probe `dagster` (3000): `GET /server_info` (webserver, Dagster and GraphQL versions all required; versions validated), and only after a 404 `GET /dagit_info` for dagit before 1.3 → high. `--read-only` webservers cannot be told apart without a mutation, so the impact says so instead.
- Test: `TestProbeDagster` (webserver, dev build, old dagit with request count), `TestProbeDagsterLookalikes` (10 bodies, a 401 not followed by the fallback, Grafana on the same port); fuzz list and seed; request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:44Z loop A: done (gap: Dagster).
- 2026-12-10T06:44Z loop A: in progress — gap: Longhorn UI / manager API without authentication (every volume: delete, snapshot, back up to any target)
- 2026-12-10T06:46Z loop B: in progress — gap: Apache Pulsar admin REST API without authentication (tenants, topics, functions)

## 2026-12-10 — loop B (gap: Apache Pulsar admin API)

- Gap (false negative): Apache Pulsar was not probed, although it ships with `authenticationEnabled=false` and then allows every admin call. New probe `pulsar-admin` (8080/8443): `GET /admin/v2/clusters`; a non-empty JSON array (≤ 256) of valid Pulsar cluster names → high (read/reset any subscription, delete tenants/namespaces/topics, upload functions where the Functions worker runs). Only the count is recorded; `/admin/v2/clusters/<name>` is never fetched because ClusterData holds geo-replication `authenticationParameters` and key store passwords — added to the request guard's forbidden list along with `/brokers/health` (writes a heartbeat message), `/sinks`, `/sources`, `/subscription`.
- Test: `TestProbePulsarAdmin` (3 replies; names must not reach evidence), `TestProbePulsarAdminLookalikes` (18 bodies, 401/403/404/500), `TestPulsarClusterName`; fuzz list and seed (fuzzed 10 s locally); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:48Z loop B: done (gap: Apache Pulsar admin API).
- 2026-12-10T06:48Z loop B: in progress — gap: Redis Sentinel without a password (26379; SENTINEL MONITOR/SET redirects every client to an attacker's master)

## 2026-12-10 — loop A (gap: Longhorn)

- Gap (false negative): Longhorn (default storage on k3s/Rancher and common elsewhere) was not probed. Its manager API (9500) and UI (8000, Service port 80, proxying the same API) have no authentication: any volume can be deleted, detached, reverted or attached to a node, and the backup target set to an outside bucket to receive every volume's data. New probe `longhorn`: `GET /v1/volumes`; `type: collection`, `resourceType: volume` and every element a `volume` with a name → high; volumes counted while streaming (cut lists up to the cut). Names, sizes, nodes and PVC namespaces never recorded.
- Test: `TestProbeLonghorn` (two volumes — names/namespaces must not leak, empty list, cut list), `TestProbeLonghornLookalikes` (9 bodies incl. other resource types, a Rancher error object and a short broken list, plus 401); fuzz list and seed; request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:48Z loop A: done (gap: Longhorn).
- 2026-12-10T06:50Z loop A: in progress — gap: Jupyter Kernel/Enterprise Gateway missed (kernel listing off by default → 403 on /api/kernels, kernel creation still open without a token)

## 2026-12-10 — loop B (gap: Redis Sentinel)

- Gap (false negative): Redis Sentinel (26379) was not probed. Sentinels run without a password unless `sentinel requirepass` is set, and an open Sentinel accepts SENTINEL MONITOR/SET/REMOVE/FAILOVER: pointing a master name at an attacker's server sends every client that discovers Redis through Sentinel there, AUTH password included. New probe `redis-sentinel`: sends `INFO sentinel` (read-only), parses the RESP bulk reply (capped at 16 KiB) and requires `sentinel_masters:` inside the `# Sentinel` section → high, low with 0 masters. Master names and addresses are never recorded.
- Test: `TestProbeRedisSentinel` (1/3/0 masters; names/addresses must not reach evidence), `TestProbeRedisSentinelLookalikes` (13 replies: -NOAUTH, -NOPERM, plain Redis empty section, other section, truncated/huge bulk, HTTP, PONG, memcached), `FuzzSentinelInfo` (fuzzed 10 s locally); TCP request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:50Z loop B: done (gap: Redis Sentinel).
- 2026-12-10T06:52Z loop B: in progress — gap: Celery Flower without authentication (5555; task args/results, async-apply any task, worker shutdown)

## 2026-12-10 — loop A (gap: Jupyter kernel gateways)

- Gap (false negative, critical): Jupyter Kernel Gateway and Enterprise Gateway set `list_kernels=False` by default, so `/api/kernels` answers 403 exactly like a Jupyter server with a token and the probe stayed silent — yet without `auth_token` they start kernels (code execution) for anyone. `probeJupyter` now asks `/api/kernelspecs` only after a 403; a 200 with `default` and kernel specs carrying `name` and `spec` is reported under the same ID (critical) with its own title. Spec count only; spec bodies (argv, env) and names never reach the evidence. Servers with a token refuse kernelspecs too and stay quiet.
- Test: `TestProbeJupyterGateway` (EG-shaped specs incl. an env secret that must not leak), `TestProbeJupyterGatewayLocked` (8 replies + no fallback after a 404); existing Jupyter tests unchanged and passing. README row, catalog, docs/checks.md, CHANGELOG (Fixed) updated.
- 2026-12-10T06:51Z loop A: done (gap: Jupyter kernel gateways).
- 2026-12-10T06:53Z loop A: in progress — gap: Grafana Tempo without authentication (every trace and span attribute readable)

## 2026-12-10 — loop A (gap: Grafana Tempo)

- Gap (false negative): Grafana Tempo was not probed (Loki and Jaeger were). Tempo has no authentication of its own; with multitenancy off every trace is readable, and span attributes carry URLs with tokens, SQL, headers and user IDs. New probe `tempo` (3200), modelled on Loki: `GET /api/search/tags` — 200 with a `tagNames` array → high (attribute names counted only); 401 "no org id" → medium (multi-tenant, reachable past the gateway; no tenant header ever sent).
- Test: `TestProbeTempo` (open, open-empty, multi-tenant; attribute names must not leak), `TestProbeTempoLookalikes` (10 replies incl. Loki's label list, a v2 scopes reply, 403 "no org id"); fuzz list and seed; request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:54Z loop A: done (gap: Grafana Tempo).
- 2026-12-10T06:54Z loop A: in progress — gap: mongo-express without basic auth (every MongoDB database readable and writable)

## 2026-12-10 — loop B (gap: Celery Flower)

- Gap (false negative): Celery Flower (5555) was not probed; it has no authentication unless `--basic_auth`/`--auth` is set. New probe `flower`: `GET /api/task/types`; a `task-types` string list → high (API open: `async-apply` runs any registered task with chosen arguments, revoke/terminate, worker shutdown; task names counted, not recorded). Flower 2.x refuses the API without authentication (401) but still serves the UI with every task's arguments, results and tracebacks: only after that 401, `GET /` recognised by title plus tasks and broker/workers navigation → medium. Task/worker endpoints (`/api/tasks`, `/tasks/datatable`, `/api/worker/`, `async-apply`, revoke, result) added to the request guard's forbidden list.
- Test: `TestProbeFlower` (API open, empty type list, 2.x UI-only, 1.x navigation under a URL prefix; request counts), `TestProbeFlowerLookalikes` (9 API bodies; basic auth, OAuth redirect, another 401 service, title-only page, 403/404 not followed); fuzz list and seed (fuzzed 10 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:54Z loop B: done (gap: Celery Flower).
- 2026-12-10T06:56Z loop B: in progress — gap: n8n before owner setup (5678; anyone creates the owner account and runs Code nodes)

## 2026-12-10 — loop A (gap: mongo-express)

- Gap (false negative, critical): mongo-express (a common MongoDB admin UI next to dev/staging databases) was not probed. Since 1.0 basic auth is on by default; a home page served without credentials means it was turned off (or a pre-1.0 instance) and every database the connection reaches can be read, edited and dropped. New probe `mongo-express` (8081): one `GET /`; 200 with "Mongo Express" inside `<title>` and `href="/db/` links → critical. A 401 is not reported (no password tried); database names are not recorded.
- Test: `TestProbeMongoExpress` (real-shaped home page; db names must not leak), `TestProbeMongoExpressLookalikes` (basic auth 401, title without db links, db links under another title, name outside the title, JSON, unterminated title); fuzz list and seed; request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:56Z loop A: done (gap: mongo-express).
- 2026-12-10T06:58Z loop A: session finished — no open PLAN items; gaps closed this session: Dask (97a39e3), ActiveMQ OpenWire/CVE-2023-46604 (9e5f8ad), Kafka REST Proxy + Schema Registry (f308ca2), Temporal UI (3264828), kube-state-metrics (bb7554a), Dagster (417706d), Longhorn (67ad188), Jupyter kernel gateways (398ea14), Grafana Tempo (5f36a32), mongo-express (2bddf0e). Not started (idea for a later run): Grafana Mimir/Cortex (buildinfo `application` to tell it from a prefixed Prometheus, then labels; 401 "no org id" = multi-tenant).


## 2026-12-10 — loop B (gap: n8n before owner setup)

- Gap (false negative, critical): n8n (5678) was not probed. Until its owner account is created, the setup screen is open to the first visitor, who becomes owner and runs Code / Execute Command nodes and uses every stored credential. New probe `n8n`: `GET /rest/settings` (the public front-end settings the login page loads; no secrets by design); `data.versionCli` a plain version and `data.userManagement.showSetupOnFirstLoad` exactly `true` → critical `network.unauth_services.n8n_uninitialized`. Instances with an owner are not reported. `/rest/owner`, `/rest/credentials`, `/rest/workflows`, `/rest/login` added to the request guard.
- Test: `TestProbeN8n` (instanceId must not leak), `TestProbeN8nLookalikes` (13 bodies: owner set, string/null flag, missing or hostile version, wrapper missing; 401/404), `TestN8nVersion`; fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T06:57Z loop B: done (gap: n8n before owner setup).
- 2026-12-10T06:59Z loop B: in progress — gap: Spark application UI / History Server without authentication (4040/18080; config, SQL text, executor logs; kill jobs)

## 2026-12-10 — loop B (gap: Spark UI / History Server)

- Gap (false negative): only Spark's standalone REST submission port was probed. The application UI (4040, every driver) and History Server (18080) have no authentication without `spark.ui.filters`: each application's configuration (only `spark.redaction.regex` matches are hidden — JDBC URLs and custom keys are not), SQL text and executor logs are readable, and a live driver's jobs can be killed (`spark.ui.killEnabled` default true). New probe `spark-ui`: `GET /api/v1/applications`; a non-empty list whose every element has `id`, `name` and a non-empty `attempts` array → medium; cut History Server lists counted up to the cut. Names/IDs not recorded. `/kill/`, `/environment`, `/logpage`, `/logs`, `/sql` added to the request guard.
- Test: `TestProbeSparkUI` (1 and 3 apps, names/IDs must not leak, cut list), `TestProbeSparkUILookalikes` (14 bodies incl. empty/object attempts, short broken reply, wrapped list; 401/403/302/404); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:01Z loop B: done (gap: Spark UI / History Server).
- 2026-12-10T07:01Z loop B: in progress — gap: Apache NiFi without authentication (8080/8443; ExecuteProcess/ExecuteScript processors run commands)
- 2026-12-10T07:03Z loop C: in progress — gap: Grafana Mimir / Cortex without authentication (every metric series, label and tenant readable; rules writable)


## 2026-12-10 — loop B (gap: Apache NiFi)

- Gap (false negative, critical): Apache NiFi was not probed. NiFi never authenticates over plain HTTP (the default before 1.14) and can grant anonymous access over HTTPS; either way anyone can start an ExecuteProcess/ExecuteStreamCommand/ExecuteScript processor (commands on every node) and read all flowing data. New probe `nifi` (8080/8443): `GET /nifi-api/flow/about` (needs flow read access when secured); `about.title` exactly `NiFi`, a plain version and a `/nifi-api/` URI → critical; evidence says unsecured (HTTP) or anonymous (HTTPS). NiFi Registry does not match. Processor, process-group, controller, queue and provenance endpoints added to the request guard. The n8n version validator is now shared as `plainVersion`.
- Test: `TestProbeNiFi` (HTTP unsecured; HTTPS anonymous through the TLS fallback; build revision must not leak), `TestProbeNiFiLookalikes` (12 bodies incl. NiFi Registry, lowercase title, hostile/missing version, wrong URI; 401/403/409); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:03Z loop B: done (gap: Apache NiFi).
- 2026-12-10T07:04Z loop B: in progress — gap: Kafka Cruise Control without authentication (9090; rebalance, remove/demote brokers)

## 2026-12-10 — loop B (gap: Kafka Cruise Control)

- Gap (false negative): Kafka Cruise Control was not probed; its REST API has no authentication unless `webserver.security.enable` is set, and it rebalances the cluster, removes/demotes/adds brokers and stops executions. New probe `cruise-control` (9090): `GET /kafkacruisecontrol/state?json=true&substates=executor` (the cheapest substate; no proposals computed); an `ExecutorState.state` of upper-case words and a numeric `version` → high. Mutating and compute-heavy endpoints (`/rebalance`, `/remove_broker`, `/add_broker`, `/demote_broker`, `/stop_proposal_execution`, `/topic_configuration`, `/fix_offline_replicas`, `/proposals`) added to the request guard.
- Test: `TestProbeCruiseControl` (idle and moving executor; task ID must not leak), `TestProbeCruiseControlLookalikes` (11 bodies; 401/403/404); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:06Z loop B: done (gap: Kafka Cruise Control).
- 2026-12-10T07:06Z loop B: in progress — review: attack paths miss today's new code-execution and data findings (NiFi, n8n owner setup, Pulsar admin, Kafka REST Proxy)

## 2026-12-10 — loop B (review: attack paths for today's new findings)

- Gap: today's new code-execution and broker findings formed no attack path. `nifi` and `n8n_uninitialized` (both run shell commands by design) now join `exec_into_other_pods` (step text updated); `kafka_rest` (reads every topic with the proxy's principal) and `pulsar_admin` (reads/resets any subscription) join `data_store_exfiltration` with egress. Flower (registered tasks only), Spark UI, Cruise Control and Sentinel stay standalone: none gives code execution or bulk data by itself.
- Test: `TestAttackPathNewServiceFindings` (each ID alone / with egress). CHANGELOG updated.
- 2026-12-10T07:06Z loop B: done (review: attack paths for today's new findings).
- 2026-12-10T07:07Z loop B: in progress — gap: ZooKeeper AdminServer (8080 /commands, on by default since 3.5 even when four-letter words are disabled)

## 2026-12-10 — loop C (gap: Grafana Mimir / Cortex)

- Gap (false negative): Grafana Mimir and Cortex were not probed (Prometheus, Loki and Tempo were). With multitenancy off Mimir serves everyone as the anonymous tenant: every metric series readable, remote-write pushes and ruler/Alertmanager config changes accepted on the same port. New probe `mimir` (8080, 9009): `GET /prometheus/api/v1/labels`; a success string list confirmed by the tenant-free `/prometheus/api/v1/status/buildinfo` naming "Grafana Mimir" → high (label names counted, cut lists handled); 401 "no org id" → medium (multi-tenant, reachable past the gateway; no tenant header sent). A Prometheus under a /prometheus route prefix is not taken for Mimir. Push, ingester, purger, delete-tenant, rules, query and series endpoints added to the request guard.
- Test: `TestProbeMimir` (open, empty, cut list, multi-tenant; request counts; no tenant/credential header; label names must not leak), `TestProbeMimirLookalikes` (15 cases incl. prefixed Prometheus build info, Loki build info, error status, non-string labels, short broken reply); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:09Z loop C: done (gap: Grafana Mimir / Cortex).
- 2026-12-10T07:10Z loop C: in progress — gap: single-node VictoriaMetrics without authentication (8428; every metric readable, import/delete series)


## 2026-12-10 — loop B (gap: ZooKeeper AdminServer)

- Gap (false negative): only ZooKeeper's client port was probed. The AdminServer (Jetty, 8080, on by default since 3.5) answers the monitoring commands over HTTP without authentication even when the four-letter-word whitelist is closed: configuration and quorum peers, JVM environment, client addresses, session/ephemeral dumps, watches. New probe `zookeeper-admin`: `GET /commands/srvr`; `command: srvr`, `error: null`, a `server_stats` object, a non-negative `node_count` and a dotted version prefix → low (version and znode count only). `envi`/`environment`, `dump`, `conf`/`configuration`, `set_trace_mask`, `snapshot`, `restore` added to the request guard.
- Test: `TestProbeZooKeeperAdmin` (build hash must not leak), `TestProbeZooKeeperAdminLookalikes` (11 bodies; 401/403/404), `TestZKVersion` (first run caught a 19-digit string cut to 16 instead of rejected), `FuzzZKVersion`; fuzz list and seed (fuzzed); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:09Z loop B: done (gap: ZooKeeper AdminServer).
- 2026-12-10T07:11Z loop B: in progress — gap: NVIDIA Triton Inference Server without authentication (8000; model repository load/unload, shared-memory APIs)

## 2026-12-10 — loop C (gap: VictoriaMetrics)

- Gap (false negative): single-node VictoriaMetrics (8428), a common Prometheus replacement, was not probed; it has no authentication unless `-httpAuth.*` is set, and that guard covers every path. New probe `victoriametrics`: one `GET /`; the fixed index page (`<h2>Single-node VictoriaMetrics</h2>` plus the vmui link, verified against upstream `app/victoria-metrics/main.go`) served with 200 → high (query/export every series, import/write samples, delete series and snapshots unless separate auth keys are set). No query sent. Import/export/write/snapshot/force-merge endpoints added to the request guard. vmselect/vminsert (cluster) not covered yet.
- Test: `TestProbeVictoriaMetrics` (relative and absolute links), `TestProbeVictoriaMetricsLookalikes` (4 bodies + 401/403/302/404); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:12Z loop C: done (gap: VictoriaMetrics).
- 2026-12-10T07:13Z loop C: in progress — gap: VictoriaMetrics cluster vmselect without authentication (8481; every tenant's metrics readable)

## 2026-12-10 — loop C (gap: VictoriaMetrics cluster vmselect)

- Gap (false negative): the cluster read path, vmselect (8481), was not probed. It has no authentication of its own (tenants are URL path segments). New probe `vmselect`: one `GET /select/0/prometheus/api/v1/labels` (a path only vmselect serves); a success string list → high under the existing ID `network.unauth_services.victoriametrics` with its own title (label names counted, cut lists handled; no series queried).
- Test: `TestProbeVMSelect` (label names must not leak; 9 lookalike replies incl. error status, non-string labels, short broken reply, 401/404); covered by the fuzz and request-safety tests. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:14Z loop C: done (gap: VictoriaMetrics vmselect).


## 2026-12-10 — loop B (gap: NVIDIA Triton)

- Gap (false negative): NVIDIA Triton Inference Server (8000) was not matched — the OpenAI-compatible probe asks `/v1/models`, which Triton does not serve. Triton has no authentication. New probe `triton`: `GET /v2` (KServe v2 server metadata); `name` exactly `triton`, a plain version and an `extensions` list → medium (inference on every model), high with `model_repository` (unload/load models); `*_shared_memory` extensions noted (entry point of the 2025 Python-backend RCE chain, fixed in 25.07). Models are never listed. `/v2/repository`, shared-memory, `/infer`, trace and logging endpoints added to the request guard.
- Test: `TestProbeTriton` (full and restricted extension lists), `TestProbeTritonLookalikes` (10 bodies incl. KServe, capitalised name, hostile version; 401/403/404); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:13Z loop B: done (gap: NVIDIA Triton).
- 2026-12-10T07:15Z loop B: in progress — review: no test guards probe-table integrity (unique names, valid ports, no duplicate port per probe)

## 2026-12-10 — loop B (review: probe-table integrity)

- Test gap: the probe table grows from three parallel loops, and nothing checked it. Probe names key the fuzz list, the request-safety tests and `--scan-cidr` port selection, so a duplicated (copy-pasted) entry would be probed twice and conflated in those tests. New `TestProbeTableIntegrity`: names unique and `[a-z0-9-]`, `run` set, at least one port, ports in range and not repeated within a probe. Passes on the current table (no duplicates found).
- 2026-12-10T07:16Z loop B: done (review: probe-table integrity).
- 2026-12-10T07:16Z loop B: in progress — gap: ChartMuseum API without authentication (8080; upload or delete Helm chart versions others install)

## 2026-12-10 — loop B (gap: ChartMuseum)

- Gap (false negative): ChartMuseum (8080) was not probed. It has no authentication unless basic/bearer auth is configured, and its API (on unless `--disable-api`) uploads and, unless `--disable-delete`, deletes chart versions: whoever reaches it decides what the next `helm upgrade` or GitOps sync from it deploys. New probe `chartmuseum`: `GET /api/charts`; a non-empty map of chart name → non-empty list of versions each with name/version/digest/urls → high; decoded member by member so cut replies count charts up to the cut; an empty map is not reported. Chart-file, single-chart and provenance paths added to the request guard.
- Test: `TestProbeChartMuseum` (1 and 4 charts, names must not leak, cut reply), `TestProbeChartMuseumLookalikes` (13 bodies incl. empty map, incomplete versions, short broken reply, list instead of map; 401/403/404); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:18Z loop B: done (gap: ChartMuseum).
- 2026-12-10T07:18Z loop B: in progress — gap: Gotenberg without authentication (3000; Chromium renders attacker URLs from inside the cluster: SSRF to metadata and internal services)

## 2026-12-10 — loop C (review: Mimir build-info match)

- Review fix (false negative): `probeMimir` required the build-info `application` to equal "Grafana Mimir" exactly; Grafana Enterprise Metrics (built on Mimir, same API and anonymous-tenant mode) names itself differently and was missed. Now any application naming Mimir or Grafana Enterprise Metrics (case-insensitive) counts, and the evidence names which one. Prometheus/Thanos/VictoriaMetrics build info carries no `application` and stays out.
- Test: GEM case in `TestProbeMimir`; empty application added to the lookalikes.
- 2026-12-10T07:21Z loop C: done (review: Mimir build-info match).
- 2026-12-10T07:21Z loop C: in progress — gap: Thanos Query without authentication (10902; every metric across all connected Prometheus and object-storage stores)

## 2026-12-10 — loop C (gap: Thanos Query)

- Gap (false negative): Thanos Query (10902) was not probed; Prometheus was, but only on 9090. Thanos has no authentication of its own and the querier fans out to every sidecar, receiver and store gateway. New probe `thanos-query`: one `GET /api/v1/stores` (Thanos-only); success with at least one endpoint, every element carrying `name` and `lastCheck` → medium `network.unauth_services.thanos_query` (same level as an open Prometheus; read-only API). Endpoints counted; names and label sets not recorded.
- Test: `TestProbeThanosQuery` (store addresses and labels must not leak), `TestProbeThanosQueryLookalikes` (11 replies incl. empty/null data, label list, error status, partial elements, 401/404); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:22Z loop C: done (gap: Thanos Query).
- 2026-12-10T07:23Z loop C: in progress — review: open trace and metric stores (Tempo, Mimir, VictoriaMetrics) missing from the data-exfiltration attack path

## 2026-12-10 — loop C (review: trace and metric stores in attack paths)

- Review gap: `data_store_exfiltration` chained Loki (high) with egress, but not Tempo, whose trace spans carry the same tokens, SQL and headers, nor today's open time-series stores. Added `tempo>=high`, `mimir>=high` (the multi-tenant medium variants stay out: they need a gateway bypass and a tenant name) and `victoriametrics`. Thanos Query and Prometheus (medium, read-only metric APIs) stay out.
- Test: `TestAttackPathTraceAndMetricStores` (each high store + egress → data_store_exfiltration; medium variants, Thanos and Prometheus + egress → none). CHANGELOG (Changed) updated.
- 2026-12-10T07:23Z loop C: done (review: trace and metric stores in attack paths).
- 2026-12-10T07:24Z loop C: in progress — gap: Metabase setup token exposed (3000; before setup anyone becomes admin; after setup = CVE-2023-38646 pre-auth RCE)




## 2026-12-10 — loop B (gap: Gotenberg)

- Gap (false negative): Gotenberg (3000) was not probed. It has no authentication unless 8.x basic auth is on, and its Chromium route renders any URL the caller sends from inside the network and returns a PDF — SSRF to internal dashboards/APIs and, where not blocked, cloud metadata. New probe `gotenberg`: `GET /health` (200 or 503); `status` up/down and a `details` entry for `chromium` → medium, `libreoffice` only → low. Worded "reachable": basic auth is not tested because no conversion is tried. `/forms/` and `/convert/` added to the request guard.
- Test: `TestProbeGotenberg` (both modules, Chromium down with 503 — error text must not leak, LibreOffice only), `TestProbeGotenbergLookalikes` (10 bodies incl. Spring Actuator and RFC health formats; 401/404/500); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:20Z loop B: done (gap: Gotenberg).
- 2026-12-10T07:25Z loop A: in progress — gap: code-server / OpenVSCode Server without authentication (8080/8443/3000; browser IDE with a terminal = code execution)
- 2026-12-10T07:26Z loop B: session finished — no open PLAN items; gap/review commits 9ff4ff5 (Pulsar admin), 2379e54 (Redis Sentinel), e58cc9b (Celery Flower), e6690b4 (n8n owner setup), 1a0dc33 (Spark UI), 4910b18 (NiFi), fddc6d1 (Cruise Control), f2db4a4 (attack paths), 239544d (ZooKeeper AdminServer), a0f9058 (Triton), 353b2bd (probe-table test), 09e27f9 (ChartMuseum), b4215ab (Gotenberg). Local gofmt/vet/race tests/build passed for every commit; CI still unverified.

## 2026-12-10 — loop C (gap: Metabase setup token)

- Gap (false negative, critical): Metabase (3000) was not probed. Its public `/api/session/properties` (loaded by the login page) carries the setup token until setup completes — the first visitor becomes admin and can add an H2 database or run native SQL everywhere — and versions affected by CVE-2023-38646 keep publishing it after setup (pre-auth code execution via setup validation). New probe `metabase`: one GET; a UUID-shaped `setup-token` plus a boolean `has-user-setup` → critical `network.unauth_services.metabase_setup` (title says which case). The token is matched by pattern and never recorded; nothing is sent to `/api/setup`, which joins `/api/database`, `/api/dataset` and `/api/card` in the request guard. Also joins the code-execution step of the `exec_into_other_pods` attack path.
- Test: `TestProbeMetabase` (both cases; token and site name must not leak), `TestProbeMetabaseLookalikes` (null/empty/non-UUID token, non-bool flag, flag missing, 401/404), attack-path test extended; fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:26Z loop C: done (gap: Metabase setup token).
- 2026-12-10T07:28Z loop C: in progress — gap: Graphite-web without authentication (8080/80; every metric readable)

## 2026-12-10 — loop C (gap: Graphite-web)

- Gap (false negative): graphite-web was not probed; its read API has no authentication by default. New probe `graphite` (8080, 80): one `GET /metrics/find?query=*`; a non-empty list whose every node has `text`, `id`, `leaf`, `expandable` and `allowChildren` → medium `network.unauth_services.graphite` (same level as an open Prometheus). Nodes counted, names not recorded; `/render`, `/events/` and tag-series write endpoints added to the request guard.
- Test: `TestProbeGraphite` (node names must not leak), `TestProbeGraphiteLookalikes` (11 replies incl. partial nodes, wrapped list, short broken reply, 401/404); fuzz list and seed (fuzzed 8 s); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:29Z loop C: done (gap: Graphite-web).
- 2026-12-10T07:29Z loop C: in progress — review: FuzzHTTPProbeBodies covers HTTP probes through a hand-kept name list; a probe left off it is never fuzzed and nothing notices

## 2026-12-10 — loop A (gap: code-server / VS Code server)

- Gap (false negative, critical): browser IDEs were not probed. code-server with `--auth none` and OpenVSCode Server / `code serve-web` with `--without-connection-token` hand anyone who reaches them an integrated terminal (commands as the IDE's user) and the workspace and home directory. New probe `vscode-server` (8080, 8443, 3000, 8000) → critical `network.unauth_services.vscode_server`: code-server is recognised by its `/healthz` report (exactly `status` alive/expired + numeric `lastHeartbeat`) and confirmed by `/login` redirecting to its own root (`./`, `/`, `../`); the password form (200), OAuth-proxy/IdP redirects and login redirects are not reported. The workbench is never fetched from code-server, because serving it writes the request's query into code-server's settings file. Other servers get one `GET /`; the VS Code workbench page (configuration meta element) with 200 counts, a 403 (token required) does not. Workspace paths in the page are never recorded. Joins "Run commands in other pods".
- Test: `TestProbeVSCodeServerCodeServerAuthNone` (6 Location forms × alive/expired; asserts only `/healthz` and `/login` are requested), `…CodeServerProtected` (8 cases), `…Workbench`, `…Lookalikes` (13), `TestRedirectsToRoot`; fuzz list and seeds (fuzzed 8 s); request guard gains a code-server health body and IDE file/proxy/update paths; attack-path test. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:29Z loop A: done (gap: code-server / VS Code server).
- 2026-12-10T07:31Z loop A: in progress — gap: pgAdmin 4 in desktop mode (SERVER_MODE=False; no login, every saved server connection usable)
## 2026-12-10 — loop C (review: fuzz coverage of HTTP probes)

- Test gap: `FuzzHTTPProbeBodies` picked its probes from a hand-kept switch; a new HTTP probe left off it was silently never fuzzed. The list now lives in `fuzzedHTTPProbe`, and `TestFuzzCoversHTTPProbes` runs every probe against a plain-HTTP server answering `{}` and fails for any probe that sent a request but is not on the list (at least 40 HTTP probes must be seen, so a broken server cannot pass vacuously). Verified it fails when a listed probe is removed; all current HTTP probes are covered.
- 2026-12-10T07:31Z loop C: done (review: fuzz coverage of HTTP probes).
- 2026-12-10T07:33Z loop C: in progress — gap: Grafana Alloy HTTP server reachable (12345; pipeline UI, support bundle, pprof, config reload — no authentication)

## 2026-12-10 — loop C (gap: Grafana Alloy)

- Gap (false negative): Grafana Alloy (12345; the Helm chart binds it to 0.0.0.0) was not probed. Its HTTP server has no authentication: pipeline UI with component arguments and endpoints, `/-/support` bundle, pprof, live debugging and `/-/reload`. New probe `alloy`: one `GET /-/ready`; exactly "Alloy is ready." with 200 → medium `network.unauth_services.alloy`. Support, pprof, GraphQL and live-debug paths added to the request guard.
- Test: `TestProbeAlloy` (with/without newline; Prometheus and Grafana Agent readiness texts, suffix, 503/401/404 stay silent); on the fuzz list (enforced by `TestFuzzCoversHTTPProbes`); request-safety test covers it. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:34Z loop C: done (gap: Grafana Alloy).
- 2026-12-10T07:34Z loop C: session finished — no open PLAN items; gap/review commits f172cb4 (Grafana Mimir/Cortex), d4393d2 (VictoriaMetrics), 2767b62 (vmselect), 8b7bc08 (Mimir/GEM build-info fix), ad02607 (Thanos Query), 720a687 (trace/metric stores in attack paths), 229acf5 (Metabase setup token / CVE-2023-38646), 9c627df (graphite-web), 280eae0 (fuzz-coverage guard: new HTTP probes go in `fuzzedHTTPProbe`), 4f41e77 (Grafana Alloy). Local gofmt/vet/race tests/build passed for every commit; CI not checked. Ideas not started: vmagent/vminsert, Grafana Pyroscope, Trino on plain HTTP.

## 2026-12-10 — loop A (gap: pgAdmin 4 desktop mode)

- Gap (false negative): pgAdmin 4 was not probed. In desktop mode (`PGADMIN_CONFIG_SERVER_MODE=False`, a common compose/Kubernetes shortcut) there is no login: every visitor is the desktop user, with every registered server and its saved passwords, the query tool and the server-side utilities. New probe `pgadmin` (5050, 80) → high `network.unauth_services.pgadmin`: `/misc/ping` must answer exactly `PING`, then `/browser/` must serve the pgAdmin main page with 200 (server mode redirects to `/login`, a desktop runtime key answers 401, a page with a password form is not counted). No server listed or connected; the page's contents are not recorded. Joins "Dump an unauthenticated data store" (with egress).
- Test: `TestProbePgAdmin` (user and server names in the page must not leak; only the two requests made), `TestProbePgAdminProtected` (8 cases: server mode, desktop key, login form, other pages and pings); fuzz list and seed (fuzzed 8 s); request guard gains a `PING` body and pgAdmin's server/SQL/file-manager/preferences/backup paths; attack-path test. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:33Z loop A: done (gap: pgAdmin 4 desktop mode).
- 2026-12-10T07:36Z loop A: in progress — gap: PHP-FPM / FastCGI port reachable (9000; direct FastCGI lets the caller set PHP_VALUE / SCRIPT_FILENAME = code execution)

## 2026-12-10 — loop A (gap: PHP-FPM / FastCGI)

- Gap (false negative, critical): FastCGI ports were not probed. PHP-FPM listens on 0.0.0.0:9000 in the official image and is often exposed by a Service or reachable pod-to-pod next to its nginx sidecar; speaking FastCGI directly, the caller sets every CGI parameter — PHP_VALUE `auto_prepend_file=php://input` against any .php on disk, or SCRIPT_FILENAME for fcgiwrap — which is code execution. New raw-TCP probe `fastcgi` (9000) → critical `network.unauth_services.fastcgi`: one `FCGI_GET_VALUES` management record (request id 0, three empty FCGI_MAX_CONNS/MAX_REQS/MPXS_CONNS names) and a strict `FCGI_GET_VALUES_RESULT` reply (version 1, id 0, well-formed pairs, no foreign names); no request is begun, nothing runs. `listen.allowed_clients` (connection closed unanswered), HTTP servers on 9000 (MinIO) and other record types are not reported. Only a decimal FCGI_MAX_CONNS is echoed. Joins "Run commands in other pods".
- Test: `TestProbeFastCGI` (PHP-FPM, libfcgi, empty, hostile value, 4-byte lengths; asserts only a GET_VALUES record with three empty FCGI_M* names was sent), `TestProbeFastCGINotOpen` (10 replies), `TestFCGIGetValuesRecord`, `FuzzFCGIPairs` (fuzzed 8 s); raw-TCP request-safety and silent-listener tests cover it; attack-path test. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:39Z loop A: done (gap: PHP-FPM / FastCGI).
- 2026-12-10T07:39Z loop A: in progress — gap: Kubernetes API over plain HTTP without authentication (kubectl proxy on 8001, legacy insecure port 8080: the proxy identity's full API access)

## 2026-12-10 — loop A (gap: Kubernetes API on plain HTTP)

- Gap (false negative, critical): `k8s.api_anonymous` only asks the real API server over TLS. An exposed `kubectl proxy --address=0.0.0.0` (8001) forwards every request with the credentials it was started with, and the pre-1.20 insecure port (8080) skips authentication and authorization — neither was probed. New probe `kube-api-http` (8001, 8080) → `network.unauth_services.kube_api_http`: one plain-HTTP `GET /api`; `kind: APIVersions` with `v1` → critical (no resource listed; server addresses not recorded); kubectl proxy's Host-filter refusal (403 `<h3>Unauthorized</h3>`) → medium, since the filter checks only the client-chosen Host header (not bypassed: no Host header is forged). The critical variant joins "Run commands in other pods".
- Test: `TestProbeKubeAPIHTTP` (open and filtered; one request; addresses must not leak), `…Lookalikes` (13 replies incl. API groups, wrong case, Status 401/403, TLS-port 400), `TestAttackPathKubeAPIHTTP`; fuzz list and seed (fuzzed 6 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:41Z loop A: done (gap: Kubernetes API on plain HTTP).
- 2026-12-10T07:42Z loop A: in progress — gap: Docker Engine API on 2376 with TLS but no client-certificate verification (--tls without --tlsverify = root on the host)

## 2026-12-10 — loop A (gap: Docker API over TLS without client-certificate verification)

- Gap (false negative, critical): the Docker probe only asked 2375 over plain HTTP. dockerd started with `--tls` but without `--tlsverify` (or without a CA) listens on 2376, encrypts, and accepts every client — root on the host exactly like 2375. `docker-api` now also probes 2376 via `anonGET`: the plain-HTTP 400 moves it to HTTPS with no client certificate; a `--tlsverify` daemon refuses the handshake and is not reported. Same ID `network.unauth_services.docker_api`, own title/evidence/remediation for the TLS case. Review fix: the `/version` match was a substring check for "ApiVersion" (an error message containing the word counted); it now decodes JSON and needs non-empty string `Version` and `ApiVersion`.
- Test: `TestProbeDockerAPITLSWithoutClientCert`, `TestProbeDockerAPITLSVerify` (httptest TLS server with RequireAndVerifyClientCert), `TestProbeDockerAPIPlainTitle`, `TestProbeDockerAPILookalikes` (8 bodies, 401/403/404). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:44Z loop A: done (gap: Docker API over TLS without client-certificate verification).
- 2026-12-10T07:44Z loop B: in progress — gap: Apache Livy REST without authentication (8998; interactive Spark sessions = code execution on the cluster)
- 2026-12-10T07:44Z loop A: in progress — gap: phpMyAdmin logged in without a login (config auth / AllowNoPassword; every database the configured MySQL user reaches)

## 2026-12-10 — loop A (gap: phpMyAdmin without a login)

- Gap (false negative): phpMyAdmin was not probed. With config authentication (the official image switches to it when PMA_USER/PMA_PASSWORD are set, a common compose/Helm shortcut) or AllowNoPassword, the start page opens logged in: every database the configured account reaches can be browsed, exported, changed and dropped, and SQL runs as that account. New probe `phpmyadmin` (80, 8080) → high `network.unauth_services.phpmyadmin`: one GET of the start page; it must name phpMyAdmin, carry the navigation panel (`id="pma_navigation"`, rendered only after login) and no login form fields. Cookie/HTTP auth, config auth with a wrong password, Adminer and lookalikes are not reported; server, user and database names are not recorded. Joins "Dump an unauthenticated data store" (with egress).
- Test: `TestProbePhpMyAdmin` (server and database names must not leak; one request), `TestProbePhpMyAdminLookalikes` (8 replies); fuzz list and seed (fuzzed 6 s); export/import/SQL paths added to the request guard; attack-path test. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:46Z loop A: done (gap: phpMyAdmin without a login).
- 2026-12-10T07:47Z loop A: in progress — gap: Open WebUI without authentication (WEBUI_AUTH=False, or before the first account: admin = server-side Python Functions)

## 2026-12-10 — loop B (gap: Apache Livy)

- Gap (false negative, critical): Apache Livy (8998) was not probed. Without Kerberos or an authenticating proxy, anyone who reaches it can create a Spark/PySpark/SparkR session or batch and send it code, which runs on the cluster as Livy's user or any proxyUser. New probe `livy` → critical `network.unauth_services.livy`: one `GET /sessions?from=0&size=0`; the reply must have Livy's exact page shape (numeric `from` 0, `total` ≥ session count, `sessions` array). Only the session count is recorded; owners, code and logs never are, nothing is created. Joins "Run commands in other pods". Livy's statement, completion, session-detail and batch-detail paths added to the request guard.
- Test: `TestProbeLivy` (one request; session details in a server that ignores size= must not leak; empty server), `TestProbeLivyNotOpen` (13 replies: Kerberos 401, proxy 403, wrong shapes/types/offset), `TestAttackPathLivy`; fuzz list and seed (fuzzed 6 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:47Z loop B: done (gap: Apache Livy).
- 2026-12-10T07:49Z loop B: in progress — gap: RStudio Server with authentication disabled (8787; rocker DISABLE_AUTH=true: R console and terminal = code execution)
- 2026-12-10T07:51Z loop B: dropped (gap: RStudio Server) — every non-auth request, including GET /, is proxied to the user's R session and launches one when none runs; no side-effect-free path confirms auth-none, so it is not probed.

## 2026-12-10 — loop B (gap: vmagent)

- Gap (false negative, from loop C's ideas list): vmagent (8429) was not probed. Its HTTP server has no authentication unless -httpAuth.* is set: scrape targets with labels, the scrape config, push endpoints that forward samples to storage, and /-/reload. New probe `vmagent` → medium `network.unauth_services.vmagent`: one `GET /`; the page must carry the `<h2>vmagent</h2>` heading, the vmagent docs link and the endpoint index. Nothing else is requested. No attack path (like Prometheus: a read-mostly metrics plane).
- Test: `TestProbeVMAgent` (current and .html docs links), `TestProbeVMAgentLookalikes` (single-node page, vmalert, partial pages, 401/403/302/404; the single-node probe must not match vmagent's page); fuzz list (fuzzed 5 s); targets, service-discovery and Influx write paths added to the request guard. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:51Z loop B: done (gap: vmagent).
- 2026-12-10T07:51Z loop B: in progress — gap: Mailpit without authentication (8025; every captured email — password resets, invites, magic links — readable, and the send/release API)

## 2026-12-10 — loop A (gap: Open WebUI without authentication)

- Gap (false negative, critical): Open WebUI (8080/3000; the usual front-end of the Ollama and OpenAI-compatible servers already probed) was not probed. Its administrators add Functions and Tools — Python Open WebUI runs in its own process — so no-auth means code execution with its model keys and connections. New probe `open-webui` → `network.unauth_services.open_webui`, from one GET of the public `/api/config` (strictly decoded: `status` true, `name`, `version`, boolean `features.auth` and `features.enable_signup`): `features.auth` false (WEBUI_AUTH=False, everyone is admin) → critical; `onboarding` true (no account yet, first sign-up is admin) → critical; `features.auth_trusted_header` true and reachable directly → high. Instance name, OAuth providers are not recorded; version through `oneLineASCII`/`truncate`. No account created, no header forged. Critical variants join "Run commands in other pods".
- Test: `TestProbeOpenWebUI` (4 cases incl. hostile version; names must not leak; one request), `TestProbeOpenWebUILookalikes` (14 replies), `TestAttackPathOpenWebUI`; fuzz list and seed (fuzzed 6 s); sign-up, functions, tools and chat paths added to the request guard. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:50Z loop A: done (gap: Open WebUI without authentication).
- 2026-12-10T07:53Z loop A: in progress — gap: Gitea / Forgejo / Gogs install page open (first visitor configures the instance and its administrator)
## 2026-12-10 — loop B (gap: Mailpit)

- Gap (false negative): mail catchers were not probed. Mailpit (8025) has no authentication unless --ui-auth-file is set, and test/staging environments send all their mail to it: password-reset and magic links, invites and one-time codes are readable (account takeover there), and its API sends mail and can release captured messages through a configured relay. New probe `mailpit` → high `network.unauth_services.mailpit`: one `GET /api/v1/info`; the reply must carry Mailpit's info shape (Version, Database, numeric Messages and Unread with Unread ≤ Messages). Only version and message count are recorded (database path, tags and stats are not); no message is listed or read. MailHog is not covered: its API has no count-only endpoint, and listing messages would fetch their contents.
- Test: `TestProbeMailpit` (one request; database path and tag names must not leak), `TestProbeMailpitNotOpen` (13 replies: UI auth 401, 403, wrong shapes/types, unread above total); fuzz list and seed (fuzzed 5 s); message, search, send and release paths added to the request guard. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:53Z loop B: done (gap: Mailpit).
- 2026-12-10T07:55Z loop B: in progress — gap: Chrome DevTools / Node.js inspector debug ports reachable (9222, 9229; browserless without token on 3000: script execution, local files, SSRF)

## 2026-12-10 — loop A (gap: Gitea / Forgejo / Gogs install page)

- Gap (false negative): self-hosted Git servers before installation were not probed. Until INSTALL_LOCK is set the install form is open to the first visitor, who chooses the database connection (any host and credentials the server reaches), repository and run-user paths and the administrator, and then owns the code host. New probe `gitea-install` (3000) → high `network.unauth_services.gitea_install`: GET `/` (Gitea 1.17+/Forgejo serve the form there); a redirect whose Location path ends in `/install` (Gogs, older Gitea) is followed once; the page must carry all four form fields `db_type`, `app_name`, `repo_root_path`, `run_user`. Nothing is submitted; form values are not recorded.
- Test: `TestProbeGiteaInstall` (Gitea 1.17+, Gogs redirect, redirect with query; exact request sequence; prefilled DB host must not leak), `TestProbeGiteaInstallLookalikes` (8 cases incl. installed home page, login redirect, partial form, 403; at most two requests); fuzz list and seed (fuzzed 6 s); `/post-install` and sign-up paths added to the request guard. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:55Z loop A: done (gap: Gitea / Forgejo / Gogs install page).
- 2026-12-10T07:56Z loop A: in progress — gap: Prometheus blackbox exporter reachable (9115; /probe makes it connect anywhere it can reach: SSRF / port scan past NetworkPolicy)
## 2026-12-10 — loop B (gap: Chrome DevTools / Node.js inspector)

- Gap (false negative, critical): debug ports were not probed. Chrome/Chromium with --remote-debugging-port (headless workers, browserless without TOKEN on 3000) and Node.js/Deno with --inspect=0.0.0.0 (9229) speak protocols without authentication: script in every page with its cookies, internal URLs (metadata) and local files through the browser, or code evaluation inside the Node process. New probe `devtools` (9222, 9229, 3000) → `network.unauth_services.devtools`: one `GET /json/version`; a non-empty `Browser` and a `<digits>.<digits>` `Protocol-Version` → critical (title names Node.js/Deno for `node.js/`/`Deno/` runtimes); Chrome's exact Host-name refusal (500, DNS-rebinding guard — connecting by IP still works, no Host header forged) → high. Only the version is recorded; the debugger WebSocket URL never is; nothing opened or evaluated. Critical variant joins "Run commands in other pods".
- Test: `TestProbeDevTools` (Chrome/Node/Deno; one request; debugger UUID must not leak), `TestProbeDevToolsHostRefusal`, `TestProbeDevToolsLookalikes` (12 replies), `TestAttackPathDevTools`; fuzz list and seed (fuzzed 5 s); /json/list, /json/new, /json/close, /json/activate and /devtools/ added to the request guard. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:57Z loop B: done (gap: Chrome DevTools / Node.js inspector).
- 2026-12-10T07:58Z loop B: in progress — gap: Selenoid without authentication (4444; any client starts browsers inside the cluster: SSRF to internal services and metadata)

## 2026-12-10 — loop A (gap: Prometheus blackbox exporter)

- Gap (false negative): the blackbox exporter (9115) was not probed. It has no authentication and its `/probe` connects to whatever target and module the caller names, from the exporter's network position — usually a monitoring namespace allowed to reach everything — so it is a blind request forgery and port scanner past the NetworkPolicy that restricts this pod (status codes, TLS details, cloud metadata reachability). New probe `blackbox-exporter` → medium `network.unauth_services.blackbox_exporter`: one GET of the landing page, which must name the exporter and carry the sample `probe?target=` link. `/probe` is added to the request guard and never requested; the page's recent-probe targets are not recorded.
- Test: `TestProbeBlackboxExporter` (recent-probe target must not leak; only `/` requested), `TestProbeBlackboxExporterLookalikes` (5 replies); fuzz list and seed (fuzzed 6 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T07:57Z loop A: done (gap: Prometheus blackbox exporter).
- 2026-12-10T07:59Z loop A: in progress — gap: SonarQube readable without login (forceAuthentication off: every project's source code and findings)
## 2026-12-10 — loop B (gap: Selenoid)

- Gap (false negative): Selenoid (Aerokube's Selenium server, 4444) was not probed; the Selenium Grid probe does not match its /status. Selenoid has no authentication of its own (Ggr adds it in front): anyone who reaches it starts browsers inside the cluster and drives them to internal services and cloud metadata, and reads session downloads (VNC sessions can be watched). New probe `selenoid` → high `network.unauth_services.selenoid`: one `GET /status`; numeric total/used/queued/pending (non-negative) and a browsers map of version maps required. Only slot and browser-type counts are recorded; user names, session and container IDs are not; no session created.
- Test: `TestProbeSelenoid` (busy and empty; one request; user/session IDs must not leak), `TestProbeSelenoidLookalikes` (12 replies incl. Ggr 401 and a Selenium Grid status); fuzz list and seed (fuzzed 5 s); VNC, logs, download, clipboard and session paths added to the request guard. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:00Z loop B: done (gap: Selenoid).
- 2026-12-10T08:01Z loop B: in progress — gap: Open Policy Agent REST API without authentication (8181; read all data documents, replace the policies other services' authorization decisions come from)

## 2026-12-10 — loop A (gap: SonarQube without login)

- Gap (false negative): SonarQube (9000) was not probed. With `sonar.forceAuthentication=false` (default before 8.6, kept by many upgraded servers) anonymous users browse every project the Anyone group can see — full source code, vulnerabilities, hotspots and the secrets the analysis flags. New probe `sonarqube` → high `network.unauth_services.sonarqube`: public `/api/system/status` (non-empty id and version, status UP; id not recorded), then one `/api/components/search?qualifiers=TRK&ps=1`; 200 with `paging.total` > 0 and a components list counts. 401/403 (login required) and zero visible projects are not reported. Source, issue, hotspot and settings APIs added to the request guard and never requested.
- Test: `TestProbeSonarQube` (server id and project key/name must not leak; exact two requests), `TestProbeSonarQubeLookalikes` (7 cases); fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:01Z loop A: done (gap: SonarQube without login).
- 2026-12-10T08:03Z loop A: session finished — no open PLAN items; gaps closed this session: code-server/VS Code server (a05f411), pgAdmin desktop mode (4ec7bdc), FastCGI/PHP-FPM (8daea4d), Kubernetes API on plain HTTP / kubectl proxy (bab5784), Docker API 2376 without --tlsverify (304ea8e), phpMyAdmin without login (0edd209), Open WebUI (fae4ef9), Gitea/Forgejo/Gogs install page (f7a8354), blackbox exporter (bb50bd3), SonarQube (eb5c31c). Ideas not started: Hubble UI (cluster flow visibility), Redis Commander.
- 2026-12-10T08:03Z loop C: in progress — gap: Redis Commander without authentication (8081; browse and edit every key of the Redis it is connected to)
## 2026-12-10 — loop B (gap: Open Policy Agent)

- Gap (false negative): OPA's REST API (8181) was not probed. Without --authentication=token and an authz policy it has no authentication: anyone who reaches it reads every data document (synced Kubernetes objects, pushed user/secret data) and replaces or deletes the policies and data other services (Envoy ext_authz, Kafka, admission webhooks, apps) take authorization decisions from. New probe `opa` → high `network.unauth_services.opa`: one `GET /v1/config` (credentials excluded by OPA); `result.labels` with id and version and a default decision required. Only the version is recorded; services, bundles and the instance id are not; no data or policy is read.
- Test: `TestProbeOPA` (one request; service/bundle names and instance id must not leak; minimal config), `TestProbeOPANotOpen` (12 replies incl. token-auth 401 and pre-config-API 404); fuzz list and seed (fuzzed 5 s); data, policy, query and compile paths added to the request guard. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:03Z loop B: done (gap: Open Policy Agent).
- 2026-12-10T08:05Z loop B: in progress — gap: JFrog Artifactory with anonymous access (8081/8082; every repository's artifacts readable, internal builds and dependencies)

## 2026-12-10 — loop B (gap: JFrog Artifactory anonymous access)

- Gap (false negative): Artifactory was not probed (Nexus and Harbor were). With anonymous access on and read permissions for the anonymous user, every such repository's artifacts — internal libraries, release builds, container images with baked-in configuration — can be downloaded. New probe `artifactory` (8081, 8082) → medium `network.unauth_services.artifactory`: one `GET /artifactory/api/repositories`; at least one element, each with key, type and url (reply cut at the read limit accepted as for Nexus). Repository count only; keys not recorded.
- Test: `TestProbeArtifactory` (one request; keys must not leak), `TestProbeArtifactoryNotOpen` (8 replies incl. 401, empty list, Nexus shape); fuzz list (fuzzed 5 s); Artifactory storage, search, security, configuration and export paths added to the request guard (prefixed: bare `/api/search` and `/api/security` are Tempo's and Zeppelin's safe probes). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:07Z loop B: done (gap: JFrog Artifactory anonymous access).
- 2026-12-10T08:08Z loop B: in progress — gap: Apache Ignite REST API without authentication (8080; read and write every cache, run deployed compute tasks)
## 2026-12-10 — loop C (gap: Redis Commander)

- Gap (false negative): Redis Commander (8081) was not probed; RedisInsight and mongo-express were. Its HTTP authentication is off unless HTTP_USER/HTTP_PASSWORD are set, and its web client is public either way, so the API is the signal: one `GET /connections` (0.x `{"ok":true,"connections":[…]}` and 1.x list shape, checked against the 0.9.0 and 1.0 sources; with auth on it answers 401 "Unauthorized - Missing Token"). At least one connection whose entries carry an id and folding character → high `network.unauth_services.redis_commander`: every visitor uses the connections with their stored passwords (keys, exports, CLI). Only the count is recorded; labels, hosts and connection IDs are not. `/apiv1/`, `/apiv2/`, `/tools/export`, `/tools/import`, `/login/detectdb` added to the request guard. Joins "Dump an unauthenticated data store". Also fixed "the the" in the catalog text.
- Test: `TestProbeRedisCommander` (both shapes; one request; label/host/port/conId must not leak), `TestProbeRedisCommanderLookalikes` (13 replies incl. 401 with auth on, empty lists, other tools' lists, the public web page); attack-path test; fuzz list and two seeds (fuzzed 6 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:07Z loop C: done (gap: Redis Commander).
- 2026-12-10T08:10Z loop C: in progress — gap: Hubble UI / Hubble Relay without authentication (cluster-wide network flows, service map)

## 2026-12-10 — loop B (gap: Apache Ignite REST)

- Gap (false negative): Apache Ignite's REST connector (8080, ignite-rest-http) was not probed. Without authenticationEnabled (or a security plugin) anyone who reaches it reads, overwrites and deletes every cache entry, runs SQL over caches, starts deployed compute tasks and can deactivate the cluster. New probe `ignite` → high `network.unauth_services.ignite`: `GET /ignite?cmd=version` (successStatus 0 and a dotted version) identifies Ignite; `GET /ignite?cmd=state` (Ignite 2.9+, subject to authentication) must answer ACTIVE/INACTIVE/ACTIVE_READ_ONLY with successStatus 0. Auth failures (successStatus 2) and pre-2.9 nodes without the state command are not reported. The topology command is never sent (node attributes carry environment variables). Joins "Dump an unauthenticated data store" (with egress).
- Test: `TestProbeIgnite` (three states; exactly the two requests), `TestProbeIgniteNotOpen` (10 reply pairs + 401/403/404), `TestIgniteVersion`, `TestAttackPathIgnite`; fuzz list and seeds (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:10Z loop B: done (gap: Apache Ignite REST).
- 2026-12-10T08:11Z loop B: in progress — review: request guard ignores query strings (command-style APIs such as Ignite's /ignite?cmd= pass unchecked)

## 2026-12-10 — loop B (review: request guard and query strings)

- Test gap: `TestProbeRequestsAreSafe` stripped the query string before matching forbidden paths, so on command-style APIs (Ignite `/ignite?cmd=`, Solr core admin `action=`, WebHDFS `op=`, Cruise Control `dryrun=`, blackbox `debug=`) a probe could switch to a secret-bearing or state-changing operation without the guard noticing. New `forbiddenProbeParams` (whole lowercase key=value pairs: Ignite topology/cache/query/compute/state commands, Solr core create/unload/…, WebHDFS open/liststatus/writes/delegation tokens, `dryrun=false`, `debug=true`) checked on every request. A guard body with an Ignite version reply now carries the Ignite probe to its second request, so that one is checked too. Verified the guard fails when the Ignite probe asks for `cmd=top`; all current probes pass.
- 2026-12-10T08:13Z loop B: done (review: request guard and query strings).
- 2026-12-10T08:13Z loop B: in progress — gap: Kiali with the anonymous auth strategy (20001; mesh topology, pod logs, and Istio config edits as Kiali's ServiceAccount)
## 2026-12-10 — loop C (gap: Hubble UI)

- Gap (false negative): Cilium's Hubble UI was not probed. It has no authentication of its own (meant for port-forward or an authenticating proxy), and its backend streams the flows Hubble Relay collects from every node: service map of every namespace, ports, policy verdicts, DNS names and L7 methods/paths. New probe `hubble-ui` (80, 8081, 12000) → medium `network.unauth_services.hubble_ui`: one GET of `/`; title exactly "Hubble UI" and the app mount point (`id="app"`, from the upstream src/index.html) required; redirects/401/403 of an auth proxy are not reported. The backend API is POST-only gRPC-web (checked in the hubble-ui source) and is never called; `/api/ui.UI/` and `/api/observer.Observer/` added to the request guard. Hubble Relay (gRPC on 4245) left out: identifying it needs HTTP/2 framing the stdlib client does not do in cleartext.
- Test: `TestProbeHubbleUI` (built page and minimal page; one request), `TestProbeHubbleUILookalikes` (8 replies incl. oauth2-proxy redirect, 401/403, other SPAs, title without mount point); fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:13Z loop C: done (gap: Hubble UI).
- 2026-12-10T08:15Z loop C: in progress — gap: Kafdrop (Kafka web UI with no authentication: read every topic's messages, create and delete topics)

## 2026-12-10 — loop C (gap: Kafdrop)

- Gap (false negative): Kafdrop (9000) was not probed; Kafka UI was. Kafdrop has no authentication of its own, and `topic.createEnabled`/`topic.deleteEnabled` default to true: every visitor reads every topic's messages, consumer groups and ACLs and creates or deletes topics. New probe `kafdrop` → high `network.unauth_services.kafdrop`: one GET of `/`; title starting "Kafdrop:" (lib/template.ftlh) and the "Kafka Cluster Overview" heading (cluster-overview.ftlh) required, so the error page (Kafka unreachable) and other Kafka UIs do not match. Broker hosts and topic names on the page are not recorded; `/topic/` and `/consumer/` added to the request guard. Joins "Dump an unauthenticated data store".
- Test: `TestProbeKafdrop` (broker host and topic names must not leak; one request), `TestProbeKafdropLookalikes` (6 replies incl. proxy redirect, 401, Kafdrop error page, Kafka UI page, untitled page); attack-path test; fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:16Z loop C: done (gap: Kafdrop).
- 2026-12-10T08:17Z loop C: in progress — gap: pgweb connected without authentication (run any SQL with its preset DATABASE_URL)
## 2026-12-10 — loop B (gap: Kiali anonymous strategy)

- Gap (false negative): Kiali (20001) was not probed. With `auth.strategy: anonymous` (common in demo installs and the Istio samples addon) there is no login: every visitor acts with Kiali's ServiceAccount — mesh graph, workloads, pod logs, Envoy config and, unless view-only mode is on, editing Istio configuration (AuthorizationPolicy, PeerAuthentication, VirtualService). New probe `kiali` → high `network.unauth_services.kiali`: one `GET /kiali/api/auth/info` (public by design); only `strategy` exactly "anonymous" is reported. Nothing else is requested.
- Test: `TestProbeKiali` (one request), `TestProbeKialiProtected` (10 replies: token/openid/openshift/header, wrong case, 401/404); fuzz list (fuzzed 5 s); Kiali namespace, Istio-config and config paths and `/logs` added to the request guard. README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:16Z loop B: done (gap: Kiali anonymous strategy).

## 2026-12-10 — loop C (gap: pgweb)

- Gap (false negative): pgweb (8081) was not probed; pgAdmin and phpMyAdmin were. Its basic auth is off unless --auth-user/--auth-pass are set, and shared deployments start it with --url / DATABASE_URL, so every visitor runs any SQL with those credentials (COPY … PROGRAM with owner/superuser rights). New probe `pgweb` → high `network.unauth_services.pgweb`: `GET /api/info` (0.12+ `{"app":{…},"features":{"session_lock":…}}` or older `{"version","git_sha","build_time"}`, checked in the pgweb source), then `GET /api/connection` — pgweb's session-info query; 200 with `current_database` and `version` means a preset connection. 400 "Not connected" / "Session ID is required" is not reported. The reply (user, database, addresses, server version) is not recorded; query, export, explain, analyze, table, local-query and switch-database endpoints added to the request guard. Joins "Dump an unauthenticated data store".
- Test: `TestProbePgweb` (new and old info shapes; exactly two requests; database/address/version must not leak), `TestProbePgwebLookalikes` (8 cases incl. not connected, sessions mode, basic auth, other apps' version JSON); attack-path test; fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:19Z loop C: done (gap: pgweb).
- 2026-12-10T08:20Z loop C: in progress — gap: AKHQ with security off / anonymous default group (Kafka topics, messages, consumer offsets, ACLs)
## 2026-12-10 — loop B (fix: Kiali probe not registered; review: unregistered probes)

- Bug: the Kiali commit (1807469) added the probe, tests and docs but not its probe-table entry (a scripted edit stopped before it), so `kiali` never ran in a scan while every test passed; its CHANGELOG line was missing too. Registered on 20001 and CHANGELOG line added.
- Test gap: nothing checked that a probe function is wired in. New `TestProbeFunctionsRegistered` parses the package's non-test sources and fails for any `probeX(ctx, env, addr) (*check.Finding, error)` that is neither in the probe table nor called by other code (requires at least 40 probe functions found, so a broken scan cannot pass). Verified it fails with the Kiali entry removed; every other probe is wired.
- 2026-12-10T08:20Z loop B: done (fix: Kiali registration; review: unregistered probes).
- 2026-12-10T08:21Z loop B: session finished — no open PLAN items; gap/review commits 4708e8a (Apache Livy), d2956f7 (vmagent), 19beb2b (Mailpit), a01907a (Chrome DevTools / Node.js inspector), 3cf9804 (Selenoid), 3dd8baf (Open Policy Agent), 0757792 (JFrog Artifactory), 2d5f875 (Apache Ignite REST), f65ea65 (request guard checks query parameters), 1807469 (Kiali) + e1254f0 (Kiali registration fix and unregistered-probe test). RStudio Server dropped (GET / launches an R session). Local gofmt/vet/race tests/build passed for every commit; CI not checked. Ideas not started: AKHQ, Trino on plain HTTP, Grafana Pyroscope, MailHog (needs a count-only endpoint).

## 2026-12-10 — loop C (gap: AKHQ)

- Gap (false negative): AKHQ (8080) was not probed; Kafka UI and Kafdrop are. Its `/api/me` is public and, for a visitor who is not logged in, lists the rights of `akhq.security.default-group` — `admin` in the shipped application.yml, so with security unconfigured anyone reads and writes topic data, deletes topics and consumer groups and creates Kafka Connect connectors. New probe `akhq` → `network.unauth_services.akhq`: one GET of `/api/me`; `logged:false` and a non-empty role list in AKHQ's shape (role objects with resources and actions, or pre-0.20 `topic/data/read`-style names) required. High when the anonymous rights read TOPIC_DATA or include any action other than READ/READ_CONFIG, medium for metadata only; an empty role list (security on) is not reported. Patterns, clusters and user names are not recorded. High findings join "Dump an unauthenticated data store" (`>=high`).
- Test: `TestProbeAKHQ` (admin, reader, metadata-only and old role names; one request; patterns/clusters must not leak), `TestProbeAKHQLookalikes` (9 replies incl. security on, logged-in user, other apps' /api/me), `TestAttackPathAKHQ`; fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:22Z loop C: done (gap: AKHQ).
- 2026-12-10T08:23Z loop C: in progress — gap: Redpanda Console without login (Kafka/Redpanda topics and messages, ACLs, connectors)

## 2026-12-10 — loop C (gap: Redpanda Console)

- Gap (false negative): Redpanda Console (8080) was not probed. Its free edition has no login (authentication and RBAC are enterprise), so every visitor reads and searches every topic's messages, produces and deletes records, and manages topics, consumer groups, ACLs, schemas and Kafka Connect connectors with the console's Kafka credentials. New probe `redpanda-console` → high `network.unauth_services.redpanda_console`: one GET of `/api/console/endpoints` (in the `/api` group the enterprise login guards, checked in backend/pkg/api/routes.go); `distribution` of `redpanda` or `apache_kafka` and a non-empty endpoint list with endpoint and method required. Only the distribution is recorded (not the version or endpoint list); `/api/acls`, `/api/kafka-connect`, `/api/schema-registry`, `/api/consumer-groups` added to the request guard. Joins "Dump an unauthenticated data store".
- Test: `TestProbeRedpandaConsole` (both distributions; one request; version and endpoints must not leak), `TestProbeRedpandaConsoleLookalikes` (8 replies incl. enterprise 401, empty endpoint list, other distributions, SPA page); attack-path test; fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:25Z loop C: done (gap: Redpanda Console).
- 2026-12-10T08:25Z loop C: in progress — gap: Locust web UI without login (start load against any host from inside the cluster)
- 2026-12-10T08:26Z loop A: in progress — review: API target discovery (Endpoints notReadyAddresses skipped)

## 2026-12-10 — loop A (review: API target discovery)

- Bug (false negative): `APITargets` read only Endpoints `addresses`, not `notReadyAddresses`. A pod failing its readiness probe usually still listens (readiness often tracks a dependency), so with list on Endpoints it was never probed — while the EndpointSlice path (which does not filter on `conditions.ready`) included it. Both paths now probe ready and not-ready pods. Reviewed the rest of discovery (RBAC rule matching, 403 fallback to the namespace, cap sharing between Services and endpoints, kubernetes Service skip, FQDN slices, page limit): no other issue.
- Test: `TestAPITargetsEndpointsNotReady` (subset with both kinds, subset with only not-ready); fails on the old code. CHANGELOG updated.
- Bug (false negative): when the SelfSubjectRulesReview came back `incomplete` (a webhook authorizer is configured; GKE IAM can grant a Kubernetes ServiceAccount principal `container.services.list`) and its rules granted no list, `APITargets` returned nothing without trying — the webhook's grants are not in the rules. It now lists Services and Endpoints anyway in that case (read-only; same 403 fallback to the namespace, so at most four GETs, within the existing discovery budget); a 403 is not noted, other failures are. List status errors are now a typed `apiStatusError` (same message text).
- Test: `TestAPITargetsIncompleteReview` (allowed by the webhook, all refused with the exact request list, a 500 still noted, a complete review that grants nothing sends only the review); fails on the old code. README discovery paragraph and CHANGELOG updated.
- 2026-12-10T08:27Z loop A: done (review: API target discovery).
## 2026-12-10 — loop C (gap: Locust web UI)

- Gap (false negative): the Locust web UI (8089) was not probed. All its routes share `auth_required_if_enabled`, which requires a login only with `--web-login`; otherwise anyone starts a swarm with any user count against any host — request forgery and load from the workers' network position, past this pod's NetworkPolicy — and stops or resets tests. New probe `locust` → medium `network.unauth_services.locust`: one GET of `/stats/requests`; `stats` and `errors` arrays, numeric `user_count`, `total_rps`, `fail_ratio`, and a `state` from locust/runners.py (ready … missing) required; the --web-login redirect is not reported. Only the runner state is recorded (request names and errors carry target URLs and are not); `/swarm`, `/stop`, `/stats/reset` added to the request guard.
- Test: `TestProbeLocust` (running and ready; one request; request names must not leak), `TestProbeLocustLookalikes` (8 replies incl. login redirect, auth exception text, unknown state, missing fields); fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:27Z loop C: done (gap: Locust web UI).
- 2026-12-10T08:29Z loop C: in progress — gap: Eureka server without authentication (every service instance; register fake instances to hijack traffic)

## 2026-12-10 — loop C (gap: Eureka)

- Gap (false negative): Netflix/Spring Cloud Eureka (8761) was not probed; Consul and Nomad are. Eureka has no authentication unless Spring Security is added: anyone lists every registered instance (service names, pod addresses, ports, metadata) and can register or deregister instances, so clients that discover services through it send their calls — with their tokens — wherever the attacker says. New probe `eureka` → high `network.unauth_services.eureka`: one GET of `/eureka/apps` (XML by default, JSON accepted); `applications` with `versions__delta` and `apps__hashcode` required, every application named. An empty registry still counts (registering is the threat). Only application and instance counts are recorded; `/eureka/apps/` (per-app, register/deregister) and `/eureka/peerreplication` added to the request guard.
- Test: `TestProbeEureka` (XML with 2 apps/3 instances, JSON, empty registry; one request; names and addresses must not leak), `TestProbeEurekaLookalikes` (8 replies incl. Spring Security 401, no hashcode, nameless apps); fuzz list and two seeds (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:31Z loop C: done (gap: Eureka).
- 2026-12-10T08:31Z loop C: in progress — gap: Nacos with authentication disabled (read every configuration, register services)
- 2026-12-10T08:31Z loop A: done (review: incomplete rules review in API discovery).
- 2026-12-10T08:34Z loop A: in progress — review: Eureka registry larger than the read limit not reported (XML cut at 64 KiB fails to parse)

## 2026-12-10 — loop C (gap: Nacos)

- Gap (false negative): Nacos (8848) was not probed. `nacos.core.auth.enabled` was false by default before 2.2.2 and stays false in many upgraded deployments: anyone reads every configuration of every namespace (database passwords, cloud keys, tokens), changes configurations other services load at runtime, and registers or removes service instances. New probe `nacos` → high `network.unauth_services.nacos`: one GET of the public console state `/nacos/v1/console/server/state` (2.1+ reports `auth_enabled`, a string in that map; `standalone_mode` and a version required). Only the version is recorded; no configuration, namespace, user or service endpoint requested (`/nacos/v1/cs/`, `/nacos/v1/ns/`, `/nacos/v1/auth/`, `/nacos/v2/`, `/console/namespaces` added to the request guard). 1.x (no auth_enabled) is not judged; Nacos 3's console (8080, `/v3/console/server/state`, auth on by default) left out. Joins "Read a service's stored credentials and send them out".
- Test: `TestProbeNacos` (one request; version in evidence), `TestProbeNacosLookalikes` (7 replies incl. auth on, 1.x state, non-string flag, 403); credential-store attack-path test extended; fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:33Z loop C: done (gap: Nacos).
- 2026-12-10T08:36Z loop C: in progress — gap: Dkron API without authentication (jobs with the shell executor run commands on every agent)

## 2026-12-10 — loop C (gap: Dkron)

- Gap (false negative): Dkron (8080) was not probed; Nomad is. The open-source edition has no authentication (ACLs are Pro), and a job created through the API with the shell executor runs its command on every agent its tags select. New probe `dkron` → critical `network.unauth_services.dkron`: one GET of `/v1/` (the index inside the `/v1` group the Pro ACL middleware guards; the bare `/v1` route is registered outside it, checked in dkron/api.go); agent name and version plus Serf `members` and `health_score` string stats required. Only the version is recorded (node name, tags, RPC address are not); `/v1/jobs`, `/v1/executions`, `/v1/restore`, `/v1/pause` added to the request guard. Joins "Run commands in other pods".
- Test: `TestProbeDkron` (one request; node name and RPC address must not leak), `TestProbeDkronLookalikes` (8 replies incl. Pro ACL 401/403, missing Serf stats or version, numeric stats); exec attack-path test extended; fuzz list and seed (fuzzed 5 s). README row, catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:37Z loop C: done (gap: Dkron).
- 2026-12-10T08:38Z loop C: session finished — no open PLAN items; gaps closed this session: Redis Commander (d721d1e), Hubble UI (c881693), Kafdrop (8ac3519), pgweb (a105b7a), AKHQ (0351303), Redpanda Console (fe77dd8), Locust web UI (0c77829), Eureka (1bebd55), Nacos (9576c54), Dkron (bccf463). Ideas not started: Hubble Relay gRPC (4245, needs hand-built HTTP/2 framing), Nacos 1.x and Nacos 3 console (8080), Uptime Kuma before setup, Kubecost API.

## 2026-12-10 — loop A (review: Eureka registry past the read limit)

- Bug (false negative, in today's Eureka probe 1bebd55): replies are read up to 64 KiB and an Eureka instance record is 1-2 KB, so a registry of a few dozen instances arrived cut and `xml.Unmarshal` / `json.Unmarshal` of the whole document failed — the larger (more valuable) the registry, the surer it was missed. Measured: 60 realistic instances = 75 KB, not reported. `eurekaRegistry` now streams (xml.Decoder / json.Decoder): applications counted at their non-empty `<name>`, instances at their end; the `apps__hashcode` and `versions__delta` markers must come before any application; a cut is accepted only when the body is exactly the read limit (jsonList's rule) and evidence then says "at least … reply cut at the read limit". Also accepts Jettison-style JSON where a lone application or instance is an object rather than an array.
- Test: `TestProbeEurekaCutAtReadLimit` (120-instance XML, 150-instance JSON, both past the limit; names/addresses must not leak; one request; 20-instance registries counted exactly), `TestEurekaRegistryShapes` (11 cases incl. short cuts, missing/late markers, other root, unnamed apps, single-object JSON, cut junk at the limit), `FuzzEurekaRegistry` (fuzzed 20 s; HTTP body fuzzer 10 s). CHANGELOG updated.
- 2026-12-10T08:38Z loop A: done (review: Eureka registry past the read limit).
- 2026-12-10T08:40Z loop A: in progress — review: Locust /stats/requests past the read limit not reported (whole-reply JSON decode)

## 2026-12-10 — loop A (review: Locust /stats/requests past the read limit)

- Bug (false negative, in today's Locust probe 0c77829): `/stats/requests` holds up to 500 stats and 500 error entries (~0.5 KB each), so a busy load test's reply passes the 64 KiB read limit and the single `json.Unmarshal` of the cut body failed — the probe stayed silent exactly while a test was running. Checked in the Locust 2.48.0 wheel (`locust/web.py`, plain `Flask(__name__)`) and Flask 3 (`DefaultJSONProvider.sort_keys = True`): keys arrive sorted, so `errors`, `fail_ratio` and `state` precede `stats`. New `parseLocustStats` streams the object; a complete reply needs the same fields as before, a reply cut inside or after `stats` is accepted only at the read limit with a complete `errors` array, numeric `fail_ratio` and a runner state seen. Evidence adds "reply cut at the read limit". Remaining limit: a cut inside a huge `errors` array (before `state`) is still not reported.
- Test: `TestProbeLocustCutAtReadLimit` (400 stats in Locust's real key order; request names/tokens must not leak; one request), `TestParseLocustStatsCuts` (short cut, stats-first order cut, cut without state / with unknown state / without errors, stats not an array, null user_count), `FuzzLocustStats` (fuzzed 15 s). CHANGELOG updated.
- 2026-12-10T08:42Z loop A: done (review: Locust /stats/requests past the read limit).
- 2026-12-10T08:44Z loop A: in progress — gap: Nacos 1.x with authentication disabled (state reports no auth_enabled; checked through the @Secured service list)

## 2026-12-10 — loop A (gap: Nacos 1.x)

- Gap (false negative; listed as an open idea by loop C): Nacos 1.x was never judged — its console state (`ServerStateController`, 1.4.1) reports only version, standalone_mode and function_mode, and authentication was off by default throughout 1.x. Checked in the 1.4.1 source: `AuthFilter` passes every request when `nacos.core.auth.enabled` is false and answers 403 otherwise; `GET /nacos/v1/ns/service/list` is `@Secured` READ and returns `{"doms":[…],"count":N}` (service names only). For a state of exactly those three keys with a 1.x version, the probe now asks for that list with `pageNo=1&pageSize=1`: 200 with `count` and at most one `doms` entry → the same high `network.unauth_services.nacos` finding; only the count is recorded. Nothing under `/nacos/v1/cs/` (configurations) or `/auth/` is requested; the request guard keeps `/nacos/v1/ns/` forbidden except the exact path `/nacos/v1/ns/service/list` (new `allowedProbePaths`), and a 1.x state reply was added to the guard bodies so the second request is exercised there.
- Test: `TestProbeNacos1x` (two requests, exact URIs; name must not leak), `TestProbeNacos1xProtected` (AuthFilter 403, list without doms/count, two names, HTML; and no second request for a 2.x state without auth_enabled, extra keys, missing function_mode); request guard; HTTP body fuzzer 10 s. Catalog, docs/checks.md, README row, CHANGELOG updated.
- 2026-12-10T08:47Z loop A: done (gap: Nacos 1.x).

## 2026-12-10 — loop A (blocker: CI not running)

- GitHub Actions refuses every job on dev: "The job was not started because recent account payments have failed or your spending limit needs to be increased." Every `ci` and `integration` run since about 03:00Z failed in ~2 s with no step run; the last successful runs are around 02:56Z. Commits since then were checked only by the local gate (gofmt, vet, race tests, build); the kind integration test, helm lint, govulncheck and the Docker e2e job have not run. Needs the owner (Billing & plans); reported to the user. Loops should re-check CI once it runs again.
- 2026-12-10T08:49Z loop A: logged (blocker: CI not running).

## 2026-12-10 — loop A (gap: Nacos 2.0.x)

- Gap (false negative): Nacos 2.0.x has the same three-key console state as 1.x (`auth_enabled` arrived in 2.1; checked in the 2.0.3 source), the same `AuthFilter` and the same `@Secured` READ `/nacos/v1/ns/service/list`, so it was unjudged too. The 1.x path now also takes `2.0.` versions. 2.0.x pages inside `listService` and then counts the page, so its evidence says "service list answered" instead of a count. 2.1+ without `auth_enabled` is still not judged.
- Test: `TestProbeNacos20`; `TestProbeNacos1xProtected` gains 2.0.x with auth on (403) and 2.2 without auth_enabled (no second request). Catalog, docs/checks.md, CHANGELOG updated.
- 2026-12-10T08:51Z loop A: done (gap: Nacos 2.0.x).
- 2026-12-10T08:51Z loop A: in progress — review: Locust reply cut inside a long errors array (before state)

## 2026-12-10 — loop A (review: Locust reply cut inside errors)

- Follow-up to 431473b: a test with many distinct failures fills `errors` (up to 500 entries), which Flask sorts before `state`, so the cut came before the runner state and the probe stayed silent. Such a cut is now accepted at the read limit when the keys sorted ahead of `errors` were seen — numeric `current_fail_per_sec` and `current_rps` and a `current_response_time_percentile*` member — and the errors array had begun; evidence says "runner state after the cut". A cut after a complete `errors` still needs `fail_ratio` and a runner state as before.
- Test: `TestProbeLocustCutInsideErrors` (error texts with URLs/tokens must not leak; rejected without current_rps, without the percentiles, with a string current_fail_per_sec, or short); `FuzzLocustStats` updated (state "" only for a cut reply), fuzzed 15 s. CHANGELOG updated.
- 2026-12-10T08:53Z loop A: done (review: Locust reply cut inside errors).

## 2026-12-10 — loop A (review: other probes added today, verified against upstream source)

- No change needed: Redis Commander `/connections` returns label, id, folding char, db, host, port and type, never the stored password (redis-commander 0.12.0 `convertConnectionsInfoForUI`), so the probe fetches no secret. Redpanda Console: `distribution` is only `apache_kafka` or `redpanda` and endpoint entries carry `endpoint`/`method` (console `handle_console.go`, `endpoint_compatibility.go`), matching the probe. Dkron `/v1/` index is `map[string]map[string]string`, matching the typed decode. Hubble UI, AKHQ, Kafdrop, pgweb and Nacos 2.1+ replies are small or matched near the top, so the read limit does not affect them. Also re-read without findings: k8s.api_anonymous, --scan-cidr parsing/budget, --expect-deny, cloud.workload_identity, data-store probes (PostgreSQL/MongoDB/MySQL), DetectContext, jsonList, text/Markdown escaping; ran network.egress, cloud.metadata, host.sandbox and host.mounts in this sandbox (behind a filtering proxy): only the info-level proxy finding, no false egress.
- Not runnable here as a CI substitute: govulncheck (Go module proxy blocked), helm (not installed), Docker e2e (no daemon).
- 2026-12-10T08:54Z loop A: session finished — no open PLAN items; commits b3244fd (not-ready Endpoints in API discovery), f23333d (API discovery with an incomplete rules review), 695a0d3 (Eureka registries past the read limit), 431473b + 5346baf (Locust replies past the read limit), 1e563a0 + bdd16fb (Nacos 1.x and 2.0.x), e1152eb (CI billing blocker logged). Local gofmt/vet/race tests/build passed for every commit; CI cannot run (billing). Ideas not started: Uptime Kuma before setup (needs a socket.io handshake), Nacos 3 console (8080).

## 2026-12-10 — local session (verification on real Docker and kind)

- CI has not run since ~03:00Z (billing), so the jobs it skipped were run locally on Docker Desktop (arm64) and a kind cluster: gofmt/vet/race tests, govulncheck, staticcheck (only the two deliberate nil-map panics in tests), helm lint, image without capabilities, `make lab` (6/6), `test/e2e/docker.sh`, the kind integration test, and the Helm chart in `mode=deployment` with `/metrics` scraped.
- govulncheck: GO-2026-6859 (net/http, serve) → go.mod `toolchain go1.27.4`, image build stage pinned by digest (6fac58e). Module, image, chart and goreleaser moved from rsk0-app to shipnines (120500e).
- Docker e2e found a false negative: hostPath `/` on an overlay-rooted node (Docker Desktop, kind, k3d, minikube) was not `hostpath_root`; fixed with tests, the kind integration test now mounts the node root too. The e2e script built a darwin binary on macOS and assumed the daemon's default seccomp profile; both fixed.
- kind with a default-deny egress NetworkPolicy found false positives: one-shot pods scanned before the CNI enforced the policy (1-2 s window measured with busybox). New `--settle` (default 5s in Kubernetes) holds network checks; verified 3/3 in kind.
