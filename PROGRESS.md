# Progress log

Newest entries at the bottom. One entry per iteration.

## 2026-12-09 — iteration 0 (bootstrap)

- Go module, CLI (`scan`, `list`, `version`), check framework with runner (ok / findings / skipped / error, panic-safe), Markdown and JSON reports.
- Checks: `host.privileges`, `host.runtime_socket`, `k8s.sa_token`, `secrets.env`, `cloud.metadata` (AWS v1/v2 + role name, GCP, Azure), `network.egress`, `network.unauth_services` (redis, memcached, elasticsearch, etcd, kubelet, kubelet read-only, prometheus).
- Unit tests for every check with fakes; CI workflow; Job/CronJob manifests; Dockerfile.
- Smoke run on a Linux VM: completed in ~0.2s, found root + full capability set + secret-looking env vars + writable rootfs.
- Next: PLAN item 1 (`k8s.rbac`).
