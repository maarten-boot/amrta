# Conversation 2026-12-31

## Crosscheck end of M1
- User pushed 09eb303; CI run 52858017540 6/6 green. 0 artifacts, 0 releases, 0 PRs.
- Crosscheck-2026-12-31-01: make ci green; 53 tests pass, 0 fail; core coverage 96.1 %; deps latest.
- Mismatches X-1..X-7, examples proposal, improvements I-1..I-4. Fixes await user OK. Plan follow-ups + Handover updated.

## Crosscheck fixes applied
- User pushed 965b9f2 and approved all fixes.
- Spec: S-1.4 (inode/dev in client cache only), S-4.1 (HKDF over full content key), S-10.3 (plain objects: per-blob BLAKE3 in pack, M2), new S-0.7 (golden registry).
- Plan: parallel pipeline + append-style seal APIs moved to M2; follow-ups ticked. README status M1.
- TestCases: T-50a → T-129; 7 tests referenced; new T-126 (pending M2), T-127 (examples), T-128 (registry + nightly fuzz).
- Code: 10 `Example*` functions; `architecture/Formats.md` + `scripts/check-formats.sh` (negative case verified).
- CI: fuzz 10 s/target on push; new `fuzz-nightly.yml` (cron 03:17 UTC, 5 min/target, upload-artifact v7.0.2 pinned).
- make ci green.

## M2 start
- CI ff144ac 6/6 green; push fuzz job 1m50 (was 4m32). Manual fuzz-nightly 52990464796 green, 40m38 (8 targets, not 10 as written in the crosscheck), no crashers.
- M2a: append-style seal/open APIs (I-3, T-130), 64 KiB seal 0.82 → 1.53 GB/s with buffer reuse.
- ADR-0006 drafted (proposed): repo layout, self-describing pack records with BLAKE3-128 checksum on every record, data/meta packs, content-hash pack names, commit order, Pebble index keys, flock, config with BLAKE3 trailer, snapshot refs in Pebble, dedup order, parallel pipeline, restore/verify. O-7 CLI needed in M2d (recommend kong).
- Awaiting user OK on ADR-0006 P-1..P-12 and O-7.

## M2b
- User pushed 5155df3; approved ADR-0006 and kong (O-7).
- `internal/pack` (format P-2, goldens F-12/F-13, FuzzScan), `internal/index` (Pebble v2.1.7), `internal/repo` (P-1, P-4..P-9, Check).
- Finding: Pebble locks its dir even read-only → repo lock exclusive for readers too; ADR-0006 P-7 amended.
- Added: repo Put validates envelopes and shared IDs (S-4.6 at storage layer).
- Makefile exports TMPDIR=./tmp so t.TempDir() stays in the project.
- Licences: Pebble pulls 45 modules, all permissive (Apache-2.0/BSD/MIT); sentry-go via cockroachdb/errors noted.
- make ci green; core coverage 90.9 %.

## M2c
- User pushed 82c5b0b; continue M2c.
- `internal/object` (meta payload uvarint‖zstd, ADR-0006 P-13; plain IDs P-14), `internal/backup` (pipeline P-11), `internal/restore` (restore + verify).
- Repo: snapshot ref value = RefList ID; plain ID check; refcounted pack file cache.
- Race found in design (workers writing into a growing slice) → stable item pointers.
- Finding: atime changes on read → tree IDs change every run. Implemented atime off by default (P-15); Spec S-1.4 change awaits user OK.
- Quick bench: 260 MB/s first backup, 6 cores, 64 MiB mixed (target ≥ 200 MB/s on 4 cores).
- make ci green; core coverage 90.7 % (now cross-package).

## M2d
- User pushed 367d6e8; approved atime off (Spec S-1.4 updated, ADR-0006 P-15 accepted); continue M2d.
- `internal/clientcmd` with kong; cmd/amrta uses it (amrta-server keeps the skeleton until M4).
- Manual e2e in ./tmp/e2e (removed): init → backup ×2 (0 new chunks) → snapshots → ls → restore (diff identical) → check --read-data; exit codes 0/1/2/3 verified.
- Tests T-139, T-101; README quick start. make ci green; core coverage 88.5 %.

## M2e performance
- User pushed 371576f; continue M2e.
- Clean 1.1 GiB dataset (text/random/small files). First CLI run 60 MB/s on 4 cores at ~1.1 cores CPU: serialised.
- Profiles: zstd encoder concurrency 1 (all workers on one encoder) → fixed; seal under repo lock → background sealer; pack write/hash under lock → async per-pack writer; index lookups moved off lock (commit counter); chunker buffer per file → reused.
- Host loaded by another session's C++ build (load 6–7.6): wall numbers noisy; CPU-based projection ≈ 170 MiB/s on 4 cores for mixed data; incompressible ≈ 400 MiB/s. Written to architecture/Benchmarks.md.
- Open decision: zstd level 1 vs 3; file-key double hashing.

## Crosscheck 2026-12-31-02 (end of M2)
- 107/107 tests, make ci green, coverage 88.6 %, 9 fuzz targets. CI cleanup: nothing.
- Mismatches M-1..M-6 proposed, waiting for OK.
