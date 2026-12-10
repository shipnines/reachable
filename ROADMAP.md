# Roadmap

What is planned after 0.2. Released changes are in [CHANGELOG.md](CHANGELOG.md).
Ideas and reports from real clusters are welcome as issues.

## Next

- More lab services: Jupyter, Kafka, MinIO-compatible S3, Argo, Kibana and the AI servers, open and protected, next to the 28 services already there.
- Validation on managed clusters (EKS, GKE, AKS): IMDS, workload identity and NetworkPolicy enforcement with their CNIs.
- `host.kernel` on vendor kernels: compare RHEL-family and Amazon Linux builds with the vendor's first fixed build instead of skipping them.

## Later

- Deep cloud permission checks (sts / iam simulate) behind an explicit opt-in flag.
- Database exposure: which tables and how many rows this identity can read.
- Reachability matrix across namespaces from per-namespace agents.
- Diff per deploy.
