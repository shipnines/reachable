# Roadmap

What is planned after 0.2. Released changes are in [CHANGELOG.md](CHANGELOG.md).
Ideas and reports from real clusters are welcome as issues.

## Next

- Configurable egress endpoints: `network.egress` contacts `example.com`, `1.1.1.1:443` and `portquiz.net` by default; flags to point it at your own endpoints, and the defaults documented in the Safety section.
- A larger lab: real images of the probed services (Grafana, Jupyter, Kafka, MinIO, Vault, …) in both a protected and an open configuration, to measure false positives and misses on every release.
- Validation on managed clusters (EKS, GKE, AKS): IMDS, workload identity and NetworkPolicy enforcement with their CNIs.
- Helm chart: run fleet Jobs as ordinary resources instead of install hooks, so `helm install` does not wait for every scan and `helm uninstall` removes them.
- `host.kernel` on vendor kernels: compare RHEL-family and Amazon Linux builds with the vendor's first fixed build instead of skipping them.

## Later

- Deep cloud permission checks (sts / iam simulate) behind an explicit opt-in flag.
- Database exposure: which tables and how many rows this identity can read.
- Reachability matrix across namespaces from per-namespace agents.
- Diff per deploy.
