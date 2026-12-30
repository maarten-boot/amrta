# Handover — amrta

Snapshot 2026-12-31, after Crosscheck-2026-12-31-01.

## State
- M0 and M1 complete; main = origin/main `09eb303` (+ local crosscheck commit). CI 6/6 green.
- Core library: `internal/{hash,chunker,classify,compress,crypt,format}` + `cli,version,exitcode`.
- Decisions: Pebble index (ADR-0001), chunking/keys frozen (ADR-0002), entropy classifier + deterministic zstd (ADR-0003, Spec S-3.4), crypto design (ADR-0004), canonical CBOR formats (ADR-0005). MIT, Go 1.27.5, no CGO.

## Stopped at
- Crosscheck 2026-12-31-01 written; fixes X-1..X-7 + improvements proposed, awaiting user OK.

## Next
1. Apply approved crosscheck fixes (Plan.md follow-ups).
2. M2 local end-to-end: pack writer/reader + index (Pebble), backup pipeline (parallel), local repo backend, restore + verify.
3. Decide O-7 (CLI library) before M3; O-2..O-4 before M4/M5.

## How to run
- `make ci`; `make fuzz` (FUZZTIME); `make bench`; `make cover`.
- Tools: `go tool -modfile=tools/go.mod <tool>`. CI: `gh run list -R maarten-boot/amrta`.

## Read first
1. CLAUDE.md
2. architecture/Plan.md
3. architecture/Crosscheck-2026-12-31-01.md
4. architecture/Spec.md
5. architecture/adr/0002..0005

## Gotchas
- Goldens pin repository format (chunker, classify, compress, crypt, format): never update without a format version bump.
- format decodes canonical CBOR only: any new field ⇒ new object version.
- Names/paths are []byte (not UTF-8 strings).
- Temp files in ./tmp (git-ignored). Claude cannot push: user runs `git push`; Claude verifies with gh read-only.
- Go tool versions: `go list -m <mod>@latest`, not GitHub releases.
- Conversation log is per day: architecture/Conversation-2026-12-31.md.
