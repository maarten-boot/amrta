# Handover — amrta

Snapshot 2026-12-31, M2d done.

## State
- M0, M1 complete. M2a–M2d done. origin/main `367d6e8`; local M2d commit awaits push.
- `amrta` CLI works on a local repo: init, key, backup, snapshots, ls, restore, check [--read-data]. README has the quick start.
- Packages: M1 core + `pack,index,repo` + `object,backup,restore` + `clientcmd` (kong) + `cli` (server skeleton), `version`, `exitcode`.
- ADRs 0001–0006 accepted (0006 incl. P-13..P-15).

## Stopped at
- M2d done; make ci green; core coverage 88.5 %.

## Next
1. M2e: benchmark first backup on clean data (no internal repetition) vs S-20.4 (≥ 200 MB/s on 4 cores) and incremental; profile if short.
2. Crosscheck (end of M2), then M3 (walker rules, full metadata, client cache, restore options).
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
