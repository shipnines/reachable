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

## Threat model

`reachable` runs next to services it does not trust: the point of a scan is
to talk to whatever answers on the network, and an attacker may already
control some of those services, or the node.

**Assets.** The pod's ServiceAccount token and cloud identity, the secrets
the pod can read, the integrity of the report (people act on it), and the
terminals and dashboards that display it.

**Adversaries and what they control.**

- *A hostile or compromised service* chooses every byte of its replies:
  oversized or truncated frames, malformed BSON/Kafka/CQL, endless lines,
  slow drips, redirects, TLS tricks, terminal escape sequences and forged
  Markdown in banners and versions.
- *An intercepting proxy or mesh sidecar* can accept every connection and
  answer for any destination (false "reachable" results).
- *Whoever edits the inputs* — a `--baseline` file, reports given to
  `reachable merge` — controls their text.
- *A reader of the report or webhook* must not learn secret values.

**Mitigations in the code.**

- Every network operation is bounded by `--timeout`; every check by its
  budget and the run by `--max-duration`. Reads are capped (64 KiB HTTP
  bodies, 64 KiB HTTP response headers, 4 KiB lines, 1 MiB MongoDB replies, 8 MiB streamed metrics, frame
  sizes validated before allocation). A target that accepts connections but
  stops answering is not asked again: after one probe times out, the other
  probes for its port are skipped (every probe reports the timeout), and
  plain HTTP that timed out is not retried over TLS or the reverse. All
  probes of one target together get at most 2 × `--timeout`, so a service
  that answers each request just inside the timeout cannot use up the
  check's budget either.
- Parsers of remote data are fuzzed (`internal/checks/fuzz_test.go`, and
  reports read by `merge` / `--baseline` in `internal/report/fuzz_test.go`; the
  seed corpus runs in every `go test`). A protocol probe that panics anyway
  is recovered for that target only: the other targets keep their findings,
  and `network.unauth_services.reachable` names the probe and target. A
  panic elsewhere is recovered by the runner and reported as a check error.
- Replies are validated against protocol-specific markers before a finding
  is raised; interception is detected with unroutable canary addresses.
- Remote text reaches reports only through filters that drop control
  characters and newlines (Markdown, text, merge, webhook); evidence is
  counts and status codes, never bodies. Version strings that do reach
  evidence are stripped of control characters and invalid UTF-8 where they
  are read, and every HTTP probe is fuzzed to keep its evidence one bounded
  line.
- The ServiceAccount token is only sent to the API server after the
  certificate verifies against the mounted `ca.crt`; redirects are never
  followed with credentials (no HTTP client follows redirects; tested for
  the API client and both probe clients); webhook URLs never appear in error
  messages.
- `TestProbeRequestsAreSafe` runs every HTTP probe against a server that
  answers whatever it is asked and fails if a probe sends more than two
  requests, anything but GET (etcd's count-only range is the one POST), or
  touches an endpoint that returns secrets or changes state
  (`/config_dump`, `/actuator/env`, user-data, credential paths, …).
  `TestProbeTCPRequestsAreSafe` does the same for raw TCP probes against a
  silent listener: small handshakes only, never AUTH, CONFIG, FLUSH*,
  SHUTDOWN, KEYS/GET or other state-changing or credential commands.
- Dependencies: standard library only. CI runs `govulncheck` against the
  Go toolchain and standard library (job `govulncheck`, reported without
  blocking merges; fixes are Go toolchain bumps in `go.mod`).

## Supported versions

Until v1.0, only the latest release receives fixes.
