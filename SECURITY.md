# Security policy

## Reporting a vulnerability

Please report security problems in `reachable` privately, not in public
issues: use GitHub's **Report a vulnerability** button on the repository's
Security tab (private security advisory). Include the version
(`reachable version`), how you ran it, and what you observed.

We aim to acknowledge reports within three working days and to agree a
disclosure date with you once a fix is ready.

## What counts as a vulnerability here

`reachable` runs inside production workloads, so its own safety promises
are part of its security surface. Please report anything that breaks them:

- **Writes or side effects.** Any check that modifies the system, a
  service it probes, or Kubernetes/cloud state.
- **Secret disclosure.** Any secret *value* (token, password, key, file
  content, response body containing credentials) appearing in a report, log
  or error message. Reports may contain names, paths and role names only.
- **Credential use.** Sending the ServiceAccount token anywhere other than
  the in-cluster API server verified against the mounted `ca.crt`, fetching
  cloud credentials (as opposed to role names), or trying passwords.
- **Unbounded network activity.** Probes that are not bounded by
  `--timeout` / `--max-duration`, that send more than one request per
  service, or that scan ranges without `--scan-cidr`.
- **Escalation through reachable itself.** Anything that lets a report
  consumer or another workload gain privileges via the binary, image, Helm
  chart or manifests (e.g. terminal escape injection through evidence).

Findings that `reachable` *reports* about your environment are not
vulnerabilities in `reachable`; fix them in the environment.

## Supported versions

Until v1.0, only the latest release receives fixes.
