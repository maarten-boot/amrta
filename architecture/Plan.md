# Plan — amrta

Production-quality v1. Milestones in order; each ends with crosscheck + Handover.md.

## Done
- Repo init, process docs, project CLAUDE.md.
- Spec v1 draft 1.

## M0 Foundations
- Go module, layout: `cmd/amrta`, `cmd/amrta-server`, `internal/...`, `pkg/format`.
- Makefile (`-j2`), golangci-lint, gofumpt, govulncheck.
- CI GitHub Actions, SHA-pinned (S-0.1): lint, test, race, fuzz-smoke, build.
- Decide O-1 (index engine) with benchmark spike.
- ADR folder `architecture/adr/` for key decisions.

## M1 Core library (no I/O)
- FastCDC chunker + fixed chunker (S-2.1, S-2.2).
- Hashing `[SHA-256, BLAKE3, len]` (S-2.5), parallel pipeline.
- Classifier: magic bytes + compressibility probe (S-2.3).
- zstd wrapper (S-3).
- Crypto: key hierarchy, Argon2id wrap, HKDF, XChaCha20-Poly1305, convergent mode, block IDs (S-4).
- Object formats: chunk, file record, tree, snapshot; versioned (S-10.3, S-20.9).
- Test vectors, fuzz targets, benchmarks.

## M2 Local end-to-end
- Pack writer/reader, index, local repo dir backend.
- Backup file set → local repo; restore; verify hashes (S-4.7).
- Proves format before network.

## M3 Client walker + metadata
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
- O-1 Index engine: LMDB agreed, but Go binding needs CGO (breaks pure static build). Alternatives: Pebble (pure Go, LSM, good for large random inserts), bbolt (pure Go B+tree, LMDB-like, slower writes at scale). Proposal: spike benchmark in M0, decide by ADR.
- O-2 Auth detail: mTLS vs signed requests (Ed25519 both ways).
- O-3 Wire framing for SSH stdio: HTTP/2 over stdio vs own framing.
- O-4 Group secret distribution for shared mode (admin-issued vs user-held).
- O-5 Licence (e.g. Apache-2.0, GPL-3.0, AGPL-3.0).
- O-6 Remote: https://github.com/maarten-boot/amrta (created 2026-12-30); visibility TBD.
