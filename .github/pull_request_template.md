## What and why

<!-- What changes, and what it fixes or adds. For a new or changed check: what the attacker gets, and how a protected service answers differently. -->

## Checklist

- [ ] Read-only: no writes, no credentials, no secret values fetched or printed, every network call bounded by the timeout
- [ ] Tests with fakes (no real network or root needed); `go test -race ./...` passes
- [ ] Finding IDs unchanged, or the change is called out in CHANGELOG.md
- [ ] `docs/checks.md` regenerated if the catalog changed (`go run ./cmd/reachable list --format md > docs/checks.md`)
- [ ] CHANGELOG.md updated under Unreleased
