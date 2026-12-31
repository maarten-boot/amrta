# Handover — amrta

Snapshot 2026-12-31, after Crosscheck-2026-12-31-01 fixes were applied.

## State
- M0 and M1 complete; origin/main `965b9f2`; local commit with crosscheck fixes awaits push. CI 6/6 green on 09eb303.
- Core library: `internal/{hash,chunker,classify,compress,crypt,format}` + `cli,version,exitcode`.
- Decisions: Pebble index (ADR-0001), chunking/keys frozen (ADR-0002), entropy classifier + deterministic zstd (ADR-0003, Spec S-3.4), crypto design (ADR-0004), canonical CBOR formats (ADR-0005). MIT, Go 1.27.5, no CGO.

## Stopped at
- All crosscheck 2026-12-31-01 fixes applied (X-1..X-7, examples, I-1 fuzz split + nightly, I-2 Formats.md). make ci green.
- After push: verify CI (7 jobs incl. new nightly workflow file; nightly first runs 03:17 UTC, or `gh workflow run fuzz-nightly` by user).

## Next
1. M2 local end-to-end: pack writer/reader with per-blob BLAKE3 (T-126) + Pebble index, parallel backup pipeline, append-style seal APIs (I-3), local repo backend, restore + verify.
2. Decide O-7 (CLI library) before M3; O-2..O-4 before M4/M5.

## How to run
- `make ci`; `make fuzz` (FUZZTIME); `make bench`; `make cover`.
- Tools: `go tool -modfile=tools/go.mod <tool>`. CI: `gh run list -R maarten-boot/amrta`.

## Read first
1. CLAUDE.md
2. architecture/Plan.md
3. architecture/Crosscheck-2026-12-31-01.md
4. architecture/Spec.md
5. architecture/Formats.md (frozen goldens)
6. architecture/adr/0002..0005

## Gotchas
- Goldens pin repository format (registry: architecture/Formats.md, checked by `make checks`) (chunker, classify, compress, crypt, format): never update without a format version bump.
- format decodes canonical CBOR only: any new field ⇒ new object version.
- Names/paths are []byte (not UTF-8 strings).
- Temp files in ./tmp (git-ignored). Claude cannot push: user runs `git push`; Claude verifies with gh read-only.
- Go tool versions: `go list -m <mod>@latest`, not GitHub releases.
- Conversation log is per day: architecture/Conversation-2026-12-31.md.
