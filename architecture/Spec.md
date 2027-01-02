# Spec — amrta

Name: Sanskrit amṛta, loosely "never-die".
Status: v1 spec, draft 1 (2026-12-30). Production quality target.

Goal: self-hosted, multi-client, deduplicating incremental backup for Linux.
Data shared between clients where policy allows, private where it must be.
No paid cloud storage required.

Terms:
- **chunk**: piece of file content, cut by chunker.
- **key** `[SHA-256, BLAKE3, len]`: content identity of chunk or file plaintext.
- **block ID**: name of stored chunk on server (derived per privacy mode, S-4).
- **snapshot**: one backup run of one client: tree of dirs/files/metadata.
- **pack**: server file holding many encrypted chunks back to back.

---

## S-0 Process rules (project-wide)
- S-0.1 CI actions pinned to full commit SHA, latest workable version; exceptions explained.
- S-0.2 GUI/TUI: default white background, black text.
- S-0.3 GUI/TUI: all fg/bg pairs contrast ≥ 4.5:1 (WCAG AA).
- S-0.4 GUI/TUI: contrast raisable interactively and via config file; presets AA 4.5, AAA 7, Max 21, custom ratio.
- S-0.5 Temp files only under `./tmp/` (git-ignored), tracked in TempFiles.md, cleaned when unused.
- S-0.6 Docker images/volumes tracked in DockerImages.md, reviewed at each release.
- S-0.8 Every binary prints version, commit, build time, Go version and platform (`--version`).
- S-0.7 Every frozen on-disk/wire encoding (golden) listed in `architecture/Formats.md` with the test that pins it; changing one needs a new format version.

## S-1 Tree walk and metadata (client)
- S-1.1 Walk from configurable start points: required on the CLI; the default `/` comes with the TOML config (S-11.3, M7).
- S-1.2 Always skip `/proc`, `/sys`, `/dev`, `/run`, `/tmp` when reached (kept as empty dirs); configurable extra excludes: gitignore-subset patterns, per-dir `.amrtaignore`, `CACHEDIR.TAG` (ADR-0007 W-1, W-2). The repository and client cache are never backed up. An explicit start point is never excluded.
- S-1.3 Stay on one filesystem per start point by default (the mount point is kept as an empty dir); opt-in to cross with `-x/--cross-file-systems`.
- S-1.4 Record per entry: type, path, mode, uid/gid (+ names), size, mtime/ctime (ns); atime only when enabled (off by default: reading changes it, which would defeat tree dedup; ADR-0006 P-15). inode/dev for change detection kept in the client cache only (S-5.1), not in snapshots (ctime is in both: the parent-snapshot fallback, S-5.2, compares size, mtime and ctime); hardlinks recorded via link IDs (S-1.6).
- S-1.5 Record xattrs (incl. `security.selinux`, `security.capability`) and POSIX ACLs.
- S-1.6 Hardlinks: content stored once, restored as links.
- S-1.7 Symlinks stored as target, not followed.
- S-1.8 Sparse files: holes recorded, not stored as data; restored sparse.
- S-1.9 Device nodes, FIFOs, sockets: metadata only (sockets skipped on restore).
- S-1.10 Files changing during read detected (size, mtime, ctime by fstat before vs after); retried N times (`--retries`, default 3), then recorded with warning.
- S-1.11 Unreadable entries logged, backup continues; exit code reports partial.

## S-2 Chunking and identity
- S-2.1 Content-defined chunking (FastCDC) default.
- S-2.2 Fixed-size chunking option, by path rule (VM images, DB files).
- S-2.3 File class decided by content, never by name: magic bytes of compressed formats, then byte entropy of the first 64 KiB ≥ 7.95 bits/byte → "compressed". Entropy computed in integer fixed point (identical on every platform); samples < 16 KiB → "default". (O-8, ADR-0003)
- S-2.4 Chunk params per class fixed per repo, never per client (so cross-client dedup holds). Defaults:
  - `default`: CDC min 4 KiB / avg 16 KiB / max 64 KiB, zstd.
  - `compressed`: CDC min 64 KiB / avg 256 KiB / max 1 MiB, no compression.
  - `fixed`: 1 MiB blocks (path rule), zstd.
- S-2.5 Chunk key and file key = `[SHA-256, BLAKE3, len]` of plaintext.
- S-2.6 File class and chunk params recorded in file record.
- S-2.7 Empty files: no chunks. Small files (< min chunk) one chunk.

## S-3 Compression
- S-3.1 zstd, configurable level per repository (default 1 since M2e, speed; stored in repo config, so existing repositories keep theirs).
- S-3.2 Skipped for class `compressed`; also skipped per chunk if output not smaller.
- S-3.3 Order: compress → encrypt. Always.
- S-3.4 zstd level and encoder settings fixed per repository (recorded in repo config); shared-mode chunks must be compressed with the repo settings. A compressor change that alters output needs an explicit decision (dedup with older data lost, data stays readable). (ADR-0003)

## S-4 Privacy modes and encryption
- S-4.1 Modes, per client default + per path policy (longest prefix wins):
  - **full**: per-client data key. Block ID = HMAC-SHA256(client_id_key, chunk key). No cross-client dedup.
  - **shared**: convergent encryption. Content key `[SHA-256, BLAKE3, len]` → enc key + nonce via HKDF(content key, salt = optional group secret). Deterministic encryption (key unique per content). Cross-client dedup within group.
- S-4.2 Default policy: `/usr`, `/bin`, `/sbin`, `/lib*`, `/opt`, `/boot` → shared; everything else (incl. `/etc`, `/home`, `/root`, `/var`) → full.
- S-4.3 No plain (unencrypted) mode.
- S-4.4 Snapshot trees and file metadata always encrypted with client key, regardless of mode.
- S-4.5 AEAD: XChaCha20-Poly1305 (full mode, random nonce); shared mode deterministic (nonce from HKDF of content key). Algorithm id stored per object for future change.
- S-4.6 Shared block ID = BLAKE3(ciphertext): server verifies upload matches ID (anti-poisoning).
- S-4.7 Client verifies `[SHA-256, BLAKE3, len]` of every restored chunk and file.
- S-4.8 Client master key: random 256-bit; stored wrapped by passphrase (Argon2id) and/or key file; recovery key export.
- S-4.9 Known, accepted leak of shared mode: server can confirm a client holds a known file. Documented for users.
- S-4.10 Server never holds client master keys.

## S-5 Client local state
- S-5.1 Local cache DB: path → (dev, inode, size, mtime, ctime) → file key + chunk list. Unchanged files skipped without reading.
- S-5.2 Cache loss is safe: rebuilt from server snapshot (slower first run).
- S-5.3 Before upload, client asks server which block IDs are missing (batched).

## S-6 Server
- S-6.1 Single static Go binary `amrta-server`.
- S-6.2 Index DB: block ID → (pack, offset, len, refcount hint, mode). Engine: Pebble v2 (pure Go LSM, bloom filters), behind `index.Store` interface (ADR-0001).
- S-6.3 Data in append-only pack files (target 64 MiB), fsync before index commit.
- S-6.4 Admin/metadata DB: SQLite (clients, groups, keys, retention policy, snapshot list, audit log).
- S-6.5 API: missing-blocks query (batch), upload blocks (batch, streamed), download blocks, snapshot put/list/get/delete, client info.
- S-6.6 Access control: client reads only blocks referenced by own snapshots; shared blocks readable when referenced by own snapshot.
- S-6.7 Quotas per client (bytes uniquely referenced + shared share) — reporting in v1, enforcement optional.
- S-6.8 Concurrent backups from many clients; per-client snapshot write serialized.
- S-6.9 Crash safety: no index entry points to unsynced data; orphan pack tails cleaned on start.

## S-7 Transport and auth
- S-7.1 REST over HTTPS (TLS 1.3), HTTP/2; JSON control, binary block bodies.
- S-7.2 SSH transport: client runs `amrta-server serve --stdio` via ssh; same protocol framed over stdio.
- S-7.3 Client identity: Ed25519 keypair; registered by admin (`amrta-server client add`); mTLS or signed requests.
- S-7.4 Resumable uploads: interrupted backup resumes, already-uploaded blocks not resent.
- S-7.5 Bandwidth limit option on client.

## S-8 Retention and garbage collection
- S-8.1 Retention per client: keep last N, daily D, weekly W, monthly M, yearly Y (default 7/4/12/0, keep-last 3).
- S-8.2 `forget` removes snapshot records per policy; does not free data.
- S-8.3 GC on server: mark-and-sweep from all live snapshots of all clients; unreferenced blocks freed.
- S-8.4 Repack: packs with > X % (default 30 %) dead data rewritten; online, safe vs concurrent backups (grace period for new blocks).
- S-8.5 Server-side snapshots trees are encrypted → client uploads list of referenced block IDs per snapshot for GC marking (split into parts of ≤ 2^18 IDs, any size of snapshot, ADR-0008).

## S-9 Restore
- S-9.1 Full snapshot restore to target dir (or `/` with confirmation: `--yes`, or typing "yes" on a terminal; not needed for a dry run).
- S-9.2 Partial restore: files/dirs by path/glob.
- S-9.3 Pick snapshot by id (hex prefix ≥ 4 digits), date (`YYYY-MM-DD[THH:MM[:SS]]`, local time: newest snapshot at or before; a date alone = end of that day), or "latest".
- S-9.4 Restore metadata: owner (when root), mode, times, xattrs, ACLs, hardlinks, sparse.
- S-9.5 Options: overwrite / skip existing / restore only changed; dry-run. Default: existing non-dirs are refused, existing dirs entered with their metadata unchanged.
- S-9.6 `ls` / `find` / `diff` between snapshots without restoring.

## S-10 Integrity and verification
- S-10.1 `check` (server): index ↔ packs consistency, ciphertext IDs for shared blocks.
- S-10.2 `check --read-data` (client): download, decrypt, verify all, or `--read-data-subset=N%` of chunks chosen by block ID (same chunks each run); file keys checked only for fully selected files.
- S-10.3 Every object carries a format version and is integrity-checked: encrypted envelopes by version header + AEAD tag; plain objects (repo config, ref list) by a per-blob BLAKE3 checksum in the pack/index (M2).
- S-10.4 Metadata objects (file records, trees, snapshots) encoded as deterministic CBOR (RFC 8949 core deterministic encoding). (O-9)

## S-11 CLI and config
- S-11.1 Client CLI `amrta`: `init`, `backup`, `snapshots`, `ls`, `find`, `diff`, `restore`, `forget`, `check`, `key`, `stats`.
- S-11.2 Server CLI `amrta-server`: `init`, `run`, `serve --stdio`, `client add/list/remove`, `group`, `gc`, `repack`, `check`, `stats`.
- S-11.3 Config TOML: `/etc/amrta/client.toml`, `/etc/amrta/server.toml`; CLI flags override.
- S-11.4 Exit codes: 0 ok, 1 partial (warnings), 2 error, 3 config/usage.
- S-11.5 Output: human default, `--json` for scripts.

## S-12 Operations
- S-12.1 Packages: `.deb` (Debian, Ubuntu), `.rpm` (Rocky, Fedora); plus static tarball.
- S-12.2 systemd units: server service; client service + timer.
- S-12.3 Logging: structured (slog), journald-friendly.
- S-12.4 Metrics: Prometheus endpoint on server (optional).
- S-12.5 SELinux: runs on enforcing Rocky/Fedora (policy module or documented contexts).

---

## S-20 Non-functional
- S-20.1 Linux first (x86_64, arm64). Other OS later.
- S-20.2 Server self-hosted, no paid storage; recent Debian, Ubuntu, Rocky, Fedora (VM or hardware).
- S-20.3 Language: Go (≥ 1.27, toolchain pinned in go.mod), static binaries, no CGO.
- S-20.4 Performance targets (reference: 4 cores, SSD, 1 Gbit):
  - first backup ≥ 200 MB/s chunk+hash+compress throughput (CPU bound);
  - incremental of 1 M unchanged files < 2 min (cache hit path);
  - server missing-query ≥ 100 k IDs/s.
- S-20.5 Scale target: 100 clients, 50 TB stored, 3 G blocks index.
- S-20.6 Memory: client < 512 MiB for 10 M files; server index not required in RAM.
- S-20.7 Security: no secrets in logs; keys zeroed after use where feasible; dependency audit (govulncheck) in CI.
- S-20.8 Test coverage: core packages ≥ 85 %; fuzzing on parsers/chunker/crypto framing.
- S-20.9 Format stability: on-disk/wire formats versioned; v1 readable by all later versions.
- S-20.10 Licence: MIT. Every Go file has `// SPDX-License-Identifier: MIT`. Dependencies must be MIT-compatible (permissive); copyleft deps flagged before adoption; licence may adapt to dependencies, project stays fully open source. CI licence check (go-licenses) fails on GPL/AGPL/unknown.

## S-30 Out of scope v1 (planned v2+)
- FUSE mount; S3-compatible backend (Garage, SeaweedFS); Windows/macOS clients; append-only/immutable mode; GUI/TUI; server replication.
