# Handover — amrta

Snapshot 2026-12-30.

## State
- Spec v1 (architecture/Spec.md), Plan M0–M8 (architecture/Plan.md), TestCases T-1..T-114.
- Decisions: Pebble index (ADR-0001), MIT licence, Go 1.27 (toolchain go1.27.5), no CGO.
- M0 done locally: skeleton `cmd/amrta`, `cmd/amrta-server`, `internal/{cli,version,exitcode}`; Makefile; tools/go.mod; CI; Dependabot.

## Stopped at
- M0 committed locally; waiting for user push + first GitHub CI run.

## Next
1. Verify CI run green (`gh run list -R maarten-boot/amrta`).
2. Crosscheck suggested after M0.
3. M1 core library: FastCDC, hashing, classifier, zstd, crypto, object formats, fuzz job in CI.

## How to run
- `make ci` (fmt-check, lint, test, race, vuln, licenses, checks, build). `make build` → bin/.
- Tools via `go tool -modfile=tools/go.mod <tool>`.

## Read first
1. CLAUDE.md
2. architecture/Plan.md
3. architecture/Spec.md
4. architecture/adr/0001-index-engine.md
5. latest architecture/Conversation-*.md

## Gotchas
- Test file is TestCases.md.
- Shared-mode chunk params repo-fixed (cross-client dedup).
- Temp files in ./tmp (git-ignored). Claude cannot push: user runs `git push`, Claude verifies with gh read-only.
- `make race` needs CGO_ENABLED=1 (set inside target); everything else CGO off.
- Go toolchain auto-downloads via GOTOOLCHAIN=auto.
