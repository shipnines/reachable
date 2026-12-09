# Contributing

Thanks for helping. `reachable` is small on purpose: Go, standard library
only, read-only probes. Please read the safety rules before writing a check.

## Ground rules

1. **Read-only.** No writes to the system or to anything a probe talks to,
   no exploits, no payloads.
2. **No credential guessing.** At most one request per service, with no
   password or an empty client hello.
3. **Never fetch or print secret values.** Findings carry names, paths and
   role names; evidence is redacted.
4. **Bounded.** Every network operation uses `env.Timeout`; long-running work
   respects the context (the runner abandons checks that don't).
5. **Production-safe.** No heavy queries, admin commands or
   FLUSH/CONFIG/SHUTDOWN-style requests.
6. **Stdlib only.** A new dependency needs a strong reason in the commit
   message.

## Development

```sh
go build ./cmd/reachable
go test -race ./...
gofmt -l .          # must print nothing
go vet ./...
make image-test     # optional: build the image and run it without capabilities
```

CI runs the same commands, `helm lint` on the chart, the image smoke test,
and an end-to-end test in kind (`test/integration/`).

## Adding a check

1. Implement `check.Check` in `internal/checks/<area>.go` and register it in
   `registry.go`. Use `env.Path`, `env.Dial`, `env.HTTP` / `env.InsecureHTTP`
   and `env.Resolver` so the check is testable without real network or root.
2. Finding IDs are stable API: `<check id>.<thing>`. Never rename existing
   ones. Per-target findings set `Subject` (usually `host:port`) so baseline
   comparison can tell them apart.
3. Every finding has `Title`, `Impact` (what the attacker gets), redacted
   `Evidence` and `Remediation`.
4. Test with fakes: `httptest`, `net.Listen` on 127.0.0.1, temp-dir roots.
   Assert that secrets never reach evidence and that probes send what you
   expect (one request, no credentials).
5. Add the check's catalog entry in `internal/checks/catalog.go` and
   regenerate `docs/checks.md` with `make docs`; a test fails when it is
   stale.
6. If the finding feeds an attack path, add it to a rule in
   `internal/report/paths.go`.
7. Update the README check table and `CHANGELOG.md`.

## Commits

Conventional style: `feat(<area>): …`, `fix(<area>): …`, `docs: …`. Keep a
change focused on one thing, with tests.
