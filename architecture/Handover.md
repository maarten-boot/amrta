# Handover — amrta

Snapshot 2026-12-30, after Crosscheck-2026-12-30-01.

## State
- M0 done; main = origin/main `6657fb3` (+ local crosscheck commit). CI green (3 runs). PR #1 (govulncheck v1.11.0) merged.
- Decisions: Pebble index (ADR-0001), MIT, Go 1.27 / toolchain go1.27.5, no CGO.
- Code: skeleton `cmd/amrta`, `cmd/amrta-server`, `internal/{cli,version,exitcode}`.

## Stopped at
- M0 complete; crosscheck 01 fixes pushed, CI green (run 52805566819). Open: I-4 branch protection (user), O-7.

## M1 progress
- M1a, M1b, M1c, M1e done. Next M1d: CBOR object formats (file record, tree, snapshot) + repo config (zstd settings S-3.4, chunk params S-2.4).

## Next
1. (CI verified green.)
2. M1 core library: FastCDC, hashing, classifier, zstd, crypto, object formats, fuzz job.
3. Decide O-7 (CLI library) before M3.

## How to run
- `make ci` = fmt-check, lint, actionlint, test, race, cover-check, vuln, licenses, checks, build, cross. `make cover` → tmp/cover.out.
- Tools: `go tool -modfile=tools/go.mod <tool>`.
- CI: `gh run list -R maarten-boot/amrta` (read-only).

## Read first
1. CLAUDE.md
2. architecture/Plan.md
3. architecture/Crosscheck-2026-12-30-01.md
4. architecture/Spec.md
5. architecture/adr/0001-index-engine.md

## Gotchas
- Test file is TestCases.md.
- Shared-mode chunk params repo-fixed (cross-client dedup).
- Temp files in ./tmp (git-ignored). Claude cannot push: user runs `git push`; Claude verifies with gh read-only.
- Go tool versions: check `go list -m <mod>@latest`, not GitHub releases.
- tools/go.mod is the single source of tool versions (CI uses make targets).
- `make race` needs CGO (set inside target).
