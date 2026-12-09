# reachable — working rules

`reachable` is a read-only scanner that runs inside a pod, container or VM
and reports what an attacker with a foothold there could reach. Go, stdlib
only, Apache-2.0.

## Layout

- `cmd/reachable` — CLI
- `internal/check` — core types: `Check`, `Finding`, `Severity`, `Env`, runner
- `internal/checks` — built-in checks, one file per area, registered in `registry.go`
- `internal/report` — Markdown and JSON output
- `deploy/` — Kubernetes manifests
- `PLAN.md` — ordered backlog; `PROGRESS.md` — iteration log

## Safety rules (non-negotiable)

1. Read-only. No writes to the system, no exploits, no payloads.
2. No credential guessing. At most one request per service, with no
   password or with an empty client hello.
3. Never fetch or print secret values. Report names, paths and role names.
4. Every network operation is bounded by `env.Timeout`.
5. Probes must be safe against production services (no heavy queries,
   no admin commands, no FLUSH/CONFIG/SHUTDOWN-style commands).

## Code rules

- Stdlib only. Adding a dependency needs a strong reason written in the commit message.
- Every check is testable without real network or root: use `env.Path`,
  `env.Dial`, `env.HTTP`/`env.InsecureHTTP`, `env.Resolver` and fakes
  (`httptest`, `net.Listen` on 127.0.0.1, temp-dir roots).
- Finding IDs are stable API: `<check id>.<thing>`. Don't rename existing ones.
- Each finding has Title, Impact (what the attacker gets), Evidence
  (redacted), Remediation.
- `gofmt`, `go vet ./...` and `go test -race ./...` must pass before every commit.

## Autonomous loop protocol

Scheduled runs work on branch `dev` and follow exactly this:

1. `git fetch origin dev` and check out `dev` (create it from `main` if missing).
2. Read `PLAN.md` and `PROGRESS.md`. Take the first item under "Next" that is `[ ]`.
3. Implement it with tests. Keep the change focused on that item.
4. Run `gofmt -l .` (must print nothing), `go vet ./...`, `go test -race ./...`,
   and `go build ./cmd/reachable`.
5. If everything passes: mark the item `[x]` in `PLAN.md`, update README's
   check table if checks changed, append an entry to `PROGRESS.md`, commit
   (`feat(<area>): <item>`), push `dev`.
6. If the item cannot be finished in the run: commit the working, tested part
   if any, mark it `[~]` with a one-line reason, log it in `PROGRESS.md`, push,
   and stop. The next run continues it.
7. Never push to `main`, never force-push, never create tags or releases,
   never change repository visibility.
