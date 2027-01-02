# Plan — amrta

Production-quality v1. Milestones in order; each ends with crosscheck + Handover.md.

## Done
- Repo init, process docs, project CLAUDE.md.
- Spec v1 draft 1.

## M0 Foundations — done locally 2026-12-30 (CI run on GitHub pending)
- [x] Go module `github.com/maarten-boot/amrta`, go 1.27 / toolchain go1.27.5.
- [x] Layout: `cmd/amrta`, `cmd/amrta-server`, `internal/{cli,version,exitcode}`.
- [x] Pinned dev tools in `tools/go.mod` (`go tool`): golangci-lint v2.16.0, gofumpt v0.12.0, govulncheck v1.11.0, go-licenses v2.0.1, actionlint v1.7.12.
- [x] Makefile (`GOFLAGS=-p=2`, `CGO_ENABLED=0`): build, test, race, cover, fmt, lint, vuln, licenses, checks, ci.
- [x] CI `.github/workflows/ci.yml`, all actions SHA-pinned (S-0.1): checks, lint, test+race+build, security (govulncheck, licences).
- [x] Dependabot for actions + gomod (keeps SHA pins current).
- [x] Scripts: `check-pinned-actions.sh` (T-1), `check-spdx.sh` (T-113).
- [x] Pebble chosen (ADR-0001). ADR folder `architecture/adr/`.
- [ ] Fuzz-smoke CI job → added in M1 when first fuzz targets exist.
- [x] First CI run green on GitHub (run 52792390046).
- [x] Dependabot PR #1 merged (govulncheck v1.1.4 → v1.11.0).

## Crosscheck 2026-12-30-01 follow-ups (approved, applied)
- [x] X-1 Plan versions (govulncheck v1.11.0), tick PR #1.
- [x] X-2 Changes.md M0 entries.
- [x] X-3 CLAUDE.md: add `adr/`.
- [x] X-4 lint job via `make lint`, drop golangci-lint-action (single version source).
- [x] X-5 coverage gate ≥ 85 % on `internal/...` (T-115).
- [x] X-6 arm64 build in CI (T-116).
- [x] README run example.
- [x] I-1 checkout `persist-credentials: false`.
- [x] I-2 actionlint in CI. zizmor not added (Rust/Python tool, not a Go module; needs pip/cargo/docker) — revisit.
- [x] I-3 SECURITY.md.
- [ ] I-4 branch protection on main (user, GitHub settings).
- [x] O-7 CLI library → kong (ADR-0006).

## M1 Core library (no I/O) — done locally 2026-12-30
Steps: M1a hash + chunker ✔ · M1b classifier + zstd ✔ · M1c crypto ✔ · M1d object formats ✔ · M1e fuzz CI job ✔
- [x] M1a `internal/hash` Key `[SHA-256, BLAKE3, len]`, Hasher, binary/text forms (ADR-0002).
- [x] M1a `internal/chunker` FastCDC + fixed, frozen gear table, golden tests (ADR-0002).
- [x] M1e `scripts/fuzz.sh`, `make fuzz`, CI job `fuzz` (30 s per target).
- [x] M1b `internal/classify` (magic + fixed-point entropy), `internal/compress` (deterministic zstd), arm64 CI test job (ADR-0003).
- [x] M1c `internal/crypt`: key hierarchy, key file (passphrase + recovery slots, CBOR), envelopes full/shared/meta (ADR-0004 accepted).
- [x] M1d `internal/format`: Config, Tree/Entry, Snapshot, RefList; deterministic CBOR, canonical-only decoding (ADR-0005).
- [x] Crosscheck 2026-12-31-01 (end of M1).

## Crosscheck 2026-12-31-01 follow-ups (approved, applied 2026-12-31)
- [x] X-1 Spec S-4.1 shared: HKDF input = full content key.
- [x] X-2 Spec S-1.4: inode/dev in client cache only.
- [x] X-3 Spec S-10.3: integrity of plain objects via pack checksum (M2, T-126 pending).
- [x] X-4 Plan: parallel pipeline → M2.
- [x] X-5 README status.
- [x] X-6 T-50a → T-129 (T-126–T-128 used for new cases).
- [x] X-7 reference 7 unlisted tests in TestCases.
- [x] Examples: `Example*` functions for core packages (T-127).
- [x] I-1 fuzz: 10 s/target on push, nightly 5 min/target (T-128).
- [x] I-2 `architecture/Formats.md` golden registry + `scripts/check-formats.sh` (S-0.7, T-128).
- [ ] I-3 append-style seal APIs → M2.

M1 scope (original list):
- FastCDC chunker + fixed chunker (S-2.1, S-2.2).
- Hashing `[SHA-256, BLAKE3, len]` (S-2.5).
- Classifier: magic bytes + compressibility probe (S-2.3).
- zstd wrapper (S-3).
- Crypto: key hierarchy, Argon2id wrap, HKDF, XChaCha20-Poly1305, convergent mode, block IDs (S-4).
- Object formats: chunk, file record, tree, snapshot; versioned (S-10.3, S-20.9).
- Test vectors, fuzz targets, benchmarks.

## M2 Local end-to-end — in progress (ADR-0006 accepted)
Steps: M2a append APIs + ADR ✔ · M2b pack + index + repo ✔ · M2c pipeline + restore ✔ · M2d CLI (kong) ✔ · M2e perf ✔ + crosscheck
- [x] M2a Append-style seal/open APIs `SealFullTo`, `SealMetaTo`, `SealSharedTo`, `OpenTo`, `OpenSharedTo` (I-3, T-130): 64 KiB seal 0.82 → 1.53 GB/s.
- [x] M2a ADR-0006 draft: repo layout, pack format, index keys, crash order, pipeline (P-1..P-12).
- [x] M2b `internal/pack` writer/reader/scan (records with BLAKE3-128 checksum, trailer), golden F-12/F-13, `FuzzScan` (T-126, T-131, T-132).
- [x] M2b `internal/index` (`index.Store`, Pebble v2.1.7, bloom filters, quiet logger) (T-133).
- [x] M2b `internal/repo`: init/open, flock, config file + BLAKE3, Put (envelope validation, dedup, pending set), pack rotation, seal → rename → commit, tmp cleanup, orphan re-index, Get, Missing, snapshot refs, `Check` (T-100, T-126, T-134–T-136).
- [ ] Later: open-pack file handle cache for Get (M2c restore speed); orphan scan cost at 750 k packs (M4).
- [x] M2c `internal/object` meta seal/open (P-13), plain IDs (P-14) (T-141).
- [x] M2c `internal/backup` parallel pipeline (P-11): walker → 2 readers → GOMAXPROCS workers, in-flight budget, dir completion counters, multi start points, trees, snapshot, RefList (T-137, T-142, T-143, T-17 library).
- [x] M2c `internal/restore`: restore + verify, chunk and file key checks, holes, overwrite rules (T-45, T-138).
- [x] M2c repo: RefList ID in snapshot refs, plain ID check, pack file handle cache (T-144).
- [x] User OK: Spec S-1.4 — atime not recorded by default (ADR-0006 P-15).
- [x] Parallel restore, hardlinks, xattrs, sparse, change-during-read done in M3. Open: per-path mode policy (M5); group numbers for group secrets (M5).
- [x] M2d `internal/clientcmd` (kong v1.17.0, x/term v0.49.0): `init`, `key init|show|add-passphrase|recover`, `backup [--shared --tag --hostname --atime]`, `snapshots`, `ls`, `restore [--overwrite]`, `check [--read-data] [snapshot]`; `--repo/--key-file/--password-file` + env vars; `--json`; exit codes 0/1/2/3; SIGINT/SIGTERM cancel (T-139, T-101). README quick start.
- [x] Restore into existing dirs with skip/changed modes (S-9.5) and `find`/`diff` (S-9.6) done in M3. Open: `forget` (M6), `stats` (S-11.1, M6/M7), TOML config (M7).
- [x] M2e benchmark + profiling (`architecture/Benchmarks.md`): zstd encoder concurrency, background sealer, async pack writes, index lookups off the lock, reused chunker buffers. 63 → ≈ 170 MiB/s projected (4 cores, mixed data, loaded host).
- [x] S-20.4 decision: zstd level 1 default for new repos (user, 2027-01-01) → ≈ 190 MiB/s projected.
- [ ] Re-run benchmark on an idle host to confirm S-20.4. Single-pass file key (format change, ADR) only if still short.
- [x] M2e crosscheck (end of M2): Crosscheck-2026-12-31-02 — all tests pass; mismatches M-1..M-6 await user OK.
- [x] Crosscheck fixes M-1 snapshot by date · M-2 `--read-data-subset` · M-3 ADR P-12 text (grouping → M3) · M-4 CLAUDE.md lists Formats.md + Benchmarks.md · M-5 T-147..T-150, S-0.8 · M-6 zstd level 1.
- [x] M3: restore chunk fetch grouped by pack and offset (ADR-0006 P-12), with parallel restore (M3f).
- Proves format before network.

## M3 Client walker + metadata — in progress (ADR-0007 accepted 2027-01-01)
Steps: M3a walker rules · M3b metadata · M3c change-during-read · M3d client cache · M3e restore metadata/partial/modes/dry-run · M3f parallel grouped restore · M3g find/diff · crosscheck
- [x] M3a default skips, repo/cache auto-exclude, gitignore-subset excludes, `.amrtaignore`, `--exclude-caches`, one-file-system (W-1..W-3); nested start points override excludes/skips/fs boundary (T-151–T-154).
- [x] M3b backup side: xattrs + ACLs raw, owner names, hardlinks (link ID from head path), sparse via SEEK_DATA/SEEK_HOLE, `Result.Warnings` (M-1..M-4, T-155–T-158). Restore side (incl. devices M-5) in M3e.
- [ ] Xattr tests skip on `./tmp` (fuseblk, no xattrs): need a run on an xattr-capable fs (CI ext4, or user OK for another local dir).
- [x] M3c change-during-read: re-open + fstat before/after, `--retries` (default 3), warning when still changing; entry mtime/ctime from the kept read (C-1, C-2, T-159).
- [x] M3d `internal/cache` (Pebble, generations, prune below start points), batched hit check, parent snapshot fallback, racy-mtime rule; CLI `--cache-dir`, `--no-cache` (K-1, T-160–T-164).
- [~] Benchmark S-20.4 incremental: 20 k files 1.5 s → ≈ 75 s / 1 M by extrapolation (Benchmarks.md); confirm with a real 1 M-file tree.
- [x] M3e restore rework (planner `plan.go`, `meta.go`, `file.go`): owner by name/number (root), xattrs, devices (root), hardlinks (head scan for partial restores), symlink times, `--include/--exclude`, `--overwrite/--skip-existing/--only-changed`, `--dry-run` (+ `--json` actions), `--numeric-owner`, grouped warnings, exit 1 on warnings (R-1..R-3, T-165–T-172).
- [x] M3f parallel restore: `restore.BatchSource` / `Repo.GetBatch` (pack, offset order; one open per pack), batches ≤ 64 MiB / 512 files, each block fetched and decrypted once per batch, GOMAXPROCS workers, `WriteAt`, reorder-buffer file key, dir metadata by completion counters; Verify on the same path. Restore ≈ 2× faster (Benchmarks.md) (R-4, T-173, T-174).
- [x] M3g `internal/browse` (Find pruned by pattern, Diff skipping equal subtree IDs); CLI `find [-s SNAP]... PATTERN...`, `diff A B`, `--json` (R-5, T-175–T-177).
- [x] M3 crosscheck: Crosscheck-2027-01-01-01 — 148 pass, 2 skip (xattr, pass on CI), 0 fail.
- [x] Crosscheck fixes (user OK 2027-01-01): M-1 S-1.1 text · M-2 S-1.3 text · M-3 restore to `/` needs `--yes` (T-178) · M-4 default policy enters existing dirs (T-167) · M-5 cache dir always skipped (T-164) · M-6 S-1.4/S-1.10 text · M-7 ADR-0007 R-4/K-1 text · `match` examples (T-127).
- [ ] Suggestions I-1 root CI job · I-2 verbose CI tests · I-3 ~~batch per-chunk Missing~~ done (T-179) · I-4 ~~prune old cache generations~~ done (T-180) · I-5 ~~restore error text~~ done (T-167) · I-6 ~~README note on excludes~~ done · I-7 ~~1 M-file benchmark~~ done (Benchmarks 2027-01-02: incremental 14 s, met).
- [x] S-20.6 memory gap profiled (Benchmarks 2027-01-02). Causes: run ID set ≈ 80 B/ID; chunk buffers 64 KiB per tiny chunk (≈ 128 MB); RefList one blob.
- [x] **Bug (found by profile): snapshots with > ≈ 1.97 M distinct blocks fail** — fixed by ADR-0008 (9be9403); 2.5 M-file end-to-end run pending (needs user OK, idle host) — RefList blob exceeds `pack.MaxBlob`. ADR-0008 **accepted** 2027-01-02 (split RefList D-1 + on-disk ID set D-2; Q-1…Q-4 as recommended). Next: ADR-0008 steps 1–4. Background:
  - R-a RefList in parts (each ≤ N IDs, sorted, disjoint ranges); the snapshot ref points to a small parts list.
  - R-b Build the ID set out of core: sorted runs spilled to the cache dir, merged at finish straight into the parts; in-memory "known" filter only (or none: Missing is batched, Put dedups).
- [ ] Chunk buffers: charge the budget with the buffer's capacity and add a small size class (≤ 4 KiB), or copy tiny chunks exactly. ≈ 100 MB less at 1 M small files; no format change.
- [ ] Client soft memory limit (`debug.SetMemoryLimit`) so RSS stays near live heap.
- [ ] Check the same blob limit for trees: one dir with ≈ 400 k+ entries (estimate, unverified) may exceed `pack.MaxBlob`.
- [ ] Cache path slower than parent fallback at 1 M files (14 vs 11.3 s): profile Lookup/Put/prune.
Original scope:
- Walker, excludes, one-file-system (S-1.1–S-1.3).
- Full metadata: xattrs, ACLs, hardlinks, sparse, specials (S-1.4–S-1.9).
- Change-during-read handling, partial exit codes (S-1.10, S-1.11).
- Local cache DB (S-5).
- Restore with metadata, partial, dry-run (S-9).

## M4 Server
- `amrta-server`: index, packs, SQLite admin DB (S-6).
- REST/HTTPS API + `serve --stdio` over SSH (S-7.1, S-7.2).
- Client registration, Ed25519 auth (S-7.3).
- Missing-blocks batch, resumable upload (S-5.3, S-7.4).
- Access control, concurrent clients (S-6.6, S-6.8).
- Crash-safety tests (kill -9 loops) (S-6.9).

## M5 Privacy modes + sharing
- Per-path policy, full vs shared, groups (S-4.1, S-4.2).
- Anti-poisoning verification (S-4.6).
- Cross-client dedup integration tests.
- Threat model doc (`architecture/ThreatModel.md`).

## M6 Retention, GC, verify
- forget policy (S-8.1, S-8.2).
- Mark-and-sweep, repack with grace period (S-8.3–S-8.5).
- check / check --read-data (S-10).

## M7 Operations
- TOML config, CLI polish, `--json`, exit codes (S-11).
- deb/rpm packaging (nfpm), systemd units, timer (S-12.1, S-12.2).
- Ship third-party licence notices with binaries/packages (`go-licenses save`); MIT/BSD/Apache-2.0 require attribution.
- slog logging, Prometheus metrics (S-12.3, S-12.4).
- SELinux on Rocky/Fedora (S-12.5).
- Test matrix: Debian, Ubuntu, Rocky, Fedora containers/VMs (record in DockerImages.md).
- User + admin docs, examples.

## M8 Hardening → 1.0
- Perf against S-20.4/S-20.5; profiling.
- Extended fuzzing, failure injection (disk full, network drop).
- Security review of crypto + auth.
- Crosscheck, Changes.md, release 1.0, cleanup review.

## v2 backlog
- FUSE mount, S3 backend (Garage/SeaweedFS), append-only mode, Windows/macOS, TUI (S-0.2–S-0.4 apply), replication.

## Open questions
- ~~O-1 Index engine~~ → Pebble (ADR-0001, 2026-12-30). Rerun benchmark on real disk at 100 M+ keys in M4.
- O-2 Auth detail: mTLS vs signed requests (Ed25519 both ways).
- O-3 Wire framing for SSH stdio: HTTP/2 over stdio vs own framing.
- O-4 Group secret distribution for shared mode (admin-issued vs user-held).
- ~~O-5 Licence~~ → MIT (2026-12-30), S-20.10.
- ~~O-8 Classifier probe~~ → byte entropy, integer fixed point (2026-12-30, ADR-0003).
- ~~O-9 Object serialization~~ → deterministic CBOR, fxamacker/cbor (2026-12-30, S-10.4).
- ~~O-7 CLI library~~ → kong (2026-12-31, ADR-0006).
- O-6 Remote: https://github.com/maarten-boot/amrta (created 2026-12-30); PUBLIC.
