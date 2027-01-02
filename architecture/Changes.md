# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]
### Added
- RefList in parts (ADR-0008): new RefPart object (type 5), RefList version 2 lists the parts; version 1 stays readable.
- Referenced block IDs collected on disk during backup (`internal/refset`): run files in `<cache base>/runs/`, merged at the end; memory no longer grows with the number of blocks.
- `check` verifies every snapshot's RefList: parts, order, count, and that every listed block is stored.
- Project skeleton: CLAUDE.md, architecture docs (Spec, Plan, TestCases, ADRs, crosschecks).
- MIT licence; SPDX headers; dependency licence check.
- ADR-0001: Pebble as server index engine (benchmark of LMDB, Pebble, bbolt).
- Go module (Go 1.27, toolchain go1.27.5); skeleton binaries `amrta`, `amrta-server` with `--version` and exit codes.
- Makefile with local CI; dev tools pinned in `tools/go.mod` (golangci-lint, gofumpt, govulncheck, go-licenses, actionlint).
- GitHub Actions CI (SHA-pinned actions, read-only token, no persisted credentials): checks, lint, tests, race, coverage gate, amd64+arm64 build, govulncheck, licences.
- Dependabot for actions and Go modules.
- SECURITY.md.
- `internal/hash`: content key `[SHA-256, BLAKE3, len]` (ADR-0002).
- `internal/chunker`: FastCDC + fixed-size chunker, frozen cut rule with golden tests (ADR-0002).
- Fuzz job in CI (`make fuzz`).
- `internal/classify`: content classifier (magic bytes + integer fixed-point byte entropy) (ADR-0003).
- `internal/compress`: deterministic zstd wrapper with size-checked decoding (ADR-0003).
- CI job `test-arm64`.
- `internal/crypt`: master key + HKDF subkeys, Ed25519 identity, key file with Argon2id passphrase and recovery slots, chunk envelope v1 (full / shared / meta) (ADR-0004).
- `internal/format`: repository config, trees/entries, snapshots, ref lists in deterministic, canonical-only CBOR (ADR-0005).
- `Example*` functions for hash, chunker, classify, compress, crypt, format (run as tests).
- `architecture/Formats.md` frozen-format golden registry; `scripts/check-formats.sh` in `make checks`.
- Nightly fuzz workflow `fuzz-nightly` (5 min per target; crashing inputs uploaded as artifact, 14 days).
- ADR-0007: client walker, metadata, cache and restore design (M3).
- `internal/match`: gitignore-subset path patterns (excludes, ignore files, partial restore, find).
- `amrta backup`: `--exclude`, `--exclude-file`, `--ignore-file-name` (default `.amrtaignore`), `--exclude-caches`, `--cross-file-systems`; default skips `/proc /sys /dev /run /tmp`; stays on one file system; the repository is never backed up into itself; nested start points override excludes.
- Backup records xattrs (incl. POSIX ACLs, SELinux labels, capabilities), owner/group names, hardlinks (content once) and sparse-file holes (not read, not stored); warnings (e.g. unreadable xattrs) give exit 1.
- `amrta backup --retries N` (default 3): files changing during read are read again, then stored with a warning.
- Client cache (`internal/cache`, Pebble): unchanged files are skipped without reading; previous snapshot of the same host used when the cache is empty; `amrta backup --cache-dir`, `--no-cache`.
- `amrta restore`: partial restore (`--include`, `--exclude`), `--dry-run`, `--skip-existing`, `--only-changed`, `--numeric-owner`; restores owners (as root, by name then number), xattrs/ACLs, hardlinks, devices (root), sparse files, symlink times; repeated metadata failures grouped into one warning.
- Parallel restore and `check --read-data`: blocks fetched in batches in storage order (one open per pack, each block once), decrypted and written by several workers (≈ 2× faster restore).
- `amrta find` (pattern search over snapshots) and `amrta diff` (changes between two snapshots; unchanged subtrees skipped).

- `crypt`: append-style `SealFullTo`, `SealMetaTo`, `SealSharedTo`, `OpenTo`, `OpenSharedTo` (reuse buffers).
- ADR-0006 (accepted): repository layout, pack format, index keys, crash order, backup pipeline.
- `internal/pack`: pack file v1 writer, reader, scanner (per-record BLAKE3-128 checksum, trailer, content-hash names).
- `internal/index`: Pebble v2 index (block locations, pack table, snapshot refs).
- `internal/repo`: local repository (init/open/lock, config with checksum, put/get/missing with envelope validation, pack rotation, crash recovery, snapshot refs, keyless `check`).
- Dependency: `github.com/cockroachdb/pebble/v2` v2.1.7 (BSD-3).
- `internal/object`: meta object seal/open with length-prefixed zstd payload; plain object IDs.
- `internal/backup`: parallel backup pipeline (walker, readers, workers, bounded memory), full/shared chunk modes, snapshot + RefList.
- `internal/restore`: restore to a directory and verify without writing; every chunk and file checked against its content key.
- Snapshot refs carry the RefList ID; repo refuses plain objects not named by BLAKE3 of their bytes.
- `amrta` client CLI (kong): `init`, `key init|show|add-passphrase|recover`, `backup`, `snapshots`, `ls`, `restore`, `check [--read-data]`; JSON output; exit codes 0/1/2/3.
- Dependencies: `github.com/alecthomas/kong` v1.17.0 (MIT), `golang.org/x/term` v0.49.0 (BSD-3).

### Changed
- Backup skips re-asking the store for recently seen block IDs with a 2 MiB recent-ID cache (was a map of every ID in the run).
- README: `-e` / `--exclude-file` are per run; lasting excludes go in `.amrtaignore` until the M7 config file.
- Restore "exists" errors name the snapshot path only (`<path>: exists in target`, `restore.ErrExists`); the CLI adds one hint with the existing-entry flags.
- Client cache drops entries outside the backed-up paths after 30 runs without them, and undecodable entries at once.
- Backup workers check chunk IDs with one `Missing` call per batch (up to 256 chunks) instead of one per chunk; IDs seen earlier in the run are not asked again.
- Restore default policy: existing directories are entered (metadata unchanged); only existing non-directories are refused.
- Restore into `/` asks for confirmation (`--yes` to skip).
- Backup never includes the client cache dir, also with `--no-cache` (was backed up then).
- `restore.Options.Overwrite` replaced by `Existing` (refuse/overwrite/skip/changed); restore entry errors name the snapshot path; restore warnings give exit 1.
- CI fuzz job on push/PR: 10 s per target (was 30 s).
- Tests write temp dirs under `./tmp` (`TMPDIR` set by the Makefile).
- Coverage gate counts cross-package coverage (`-coverpkg=./internal/...`).
- `check --read-data-subset=N%`: verify a stable, ID-selected share of chunks (S-10.2).
- Snapshot arguments accept a local date/time `YYYY-MM-DD[THH:MM[:SS]]` (S-9.3).
- New repositories use zstd level 1 by default (was 3); existing repositories keep their level (S-3.1, F-14).
- Performance (M2e): parallel zstd encoders, background pack sealing, async pack writes, index lookups outside the repository lock, reused chunker buffers (`chunker.NewBuffered`).
- atime not recorded by default (Spec S-1.4, ADR-0006 P-15).
- Spec S-1.4, S-4.1, S-10.3 aligned with code (crosscheck 2026-12-31-01); new S-0.7.
### Fixed
- A snapshot with more than about 1.97 M distinct blocks failed at the very end (RefList above the 64 MiB blob limit); RefLists are now split into parts (ADR-0008).
