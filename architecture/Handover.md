# Handover — amrta

Snapshot 2026-12-31, M2b done.

## State
- M0, M1 complete. M2a + M2b done. origin/main `5155df3`; local M2b commit awaits push.
- Packages: `internal/{hash,chunker,classify,compress,crypt,format}` (M1), `internal/{pack,index,repo}` (M2b), `cli,version,exitcode`.
- ADRs 0001–0006 accepted. O-7 → kong. MIT, Go 1.27.5, no CGO. Pebble v2.1.7.

## Stopped at
- M2b done: pack format v1, Pebble index, repo (Put/Get/Missing/Flush/AddSnapshot/Check, crash recovery). make ci green, core coverage 90.9 %.

## Next
1. M2c `internal/backup`: parallel pipeline (ADR-0006 P-11) for regular files/dirs/symlinks → trees → snapshot → RefList → `repo.AddSnapshot`. Use `SealFullTo`/`SealSharedTo` with reused buffers; full-mode dedup check before compress (P-10).
2. M2c `internal/restore` + verify (S-4.7); file handle cache in repo.Get.
3. M2d CLI with kong (add `github.com/alecthomas/kong` v1.17.0, `golang.org/x/term` v0.49.0); M2e perf + crosscheck.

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
- Temp files in ./tmp (git-ignored); Makefile sets TMPDIR=./tmp — when running `go test` by hand use `TMPDIR=$PWD/tmp go test ...`.
- One process per repo (Pebble lock), readers too. Claude cannot push: user runs `git push`; Claude verifies with gh read-only.
- Go tool versions: `go list -m <mod>@latest`, not GitHub releases.
- Conversation log is per day: architecture/Conversation-2026-12-31.md.
