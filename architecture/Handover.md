# Handover — amrta

Snapshot 2026-12-31, M2c done.

## State
- M0, M1 complete. M2a–M2c done. origin/main `82c5b0b`; local M2c commit awaits push.
- Packages: M1 core + `internal/{pack,index,repo}` (M2b) + `internal/{object,backup,restore}` (M2c) + `cli,version,exitcode`.
- ADRs 0001–0006 accepted; ADR-0006 P-13/P-14 added in M2c, P-15 (atime off) awaits user OK.
- End to end works as a library: backup → repo → restore/verify, full and shared mode. 260 MB/s quick bench.

## Stopped at
- M2c done; make ci green; core coverage 90.7 %. Waiting for user OK on Spec S-1.4 atime change.

## Next
1. M2d CLI with kong (`github.com/alecthomas/kong` v1.17.0, `golang.org/x/term` v0.49.0): `init`, `key` (create/add passphrase/recovery), `backup`, `snapshots`, `ls`, `restore`, `check` [--read-data] on a local repo path; `--password-file`/`AMRTA_PASSWORD_FILE`; exit codes 0/1/2/3 (S-11.4); e2e test T-139.
2. M2e: benchmark on clean data vs S-20.4; crosscheck.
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
- Temp files in ./tmp (git-ignored); Makefile sets TMPDIR=./tmp — when running `go test` by hand use `TMPDIR=$PWD/tmp go test ...`.
- One process per repo (Pebble lock), readers too.
- backup: dirNode/fileTask completion counters; workers write via stable pointers (never into growing slices).
- Trees are deduplicated by plaintext-hash IDs; atime off keeps them stable. Claude cannot push: user runs `git push`; Claude verifies with gh read-only.
- Go tool versions: `go list -m <mod>@latest`, not GitHub releases.
- Conversation log is per day: architecture/Conversation-2026-12-31.md.
