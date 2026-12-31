# Handover — amrta

Snapshot 2026-12-31, M2a done, ADR-0006 proposed.

## State
- M0, M1 complete. M2 started. origin/main `ff144ac`; local M2a commit awaits push. CI 6/6 green; nightly fuzz green.
- Core library: `internal/{hash,chunker,classify,compress,crypt,format}` + `cli,version,exitcode`.
- Decisions: Pebble index (ADR-0001), chunking/keys frozen (ADR-0002), entropy classifier + deterministic zstd (ADR-0003, Spec S-3.4), crypto design (ADR-0004), canonical CBOR formats (ADR-0005). ADR-0006 (repo/packs/index/pipeline) **proposed**. MIT, Go 1.27.5, no CGO.

## Stopped at
- M2a done: append-style crypt APIs (T-130). ADR-0006 drafted; awaiting user OK on P-1..P-12 and O-7 (CLI library, recommend kong).

## Next
1. After OK: M2b `internal/pack` (format P-2, golden → Formats.md), `internal/index` (Pebble v2.1.7), `internal/repo` (P-1, P-4..P-9).
2. M2c backup pipeline + restore/verify; M2d CLI; M2e perf + crosscheck.
3. O-2..O-4 before M4/M5.

## How to run
- `make ci`; `make fuzz` (FUZZTIME); `make bench`; `make cover`.
- Tools: `go tool -modfile=tools/go.mod <tool>`. CI: `gh run list -R maarten-boot/amrta`.

## Read first
1. CLAUDE.md
2. architecture/Plan.md
3. architecture/adr/0006-repository-packs-index.md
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
