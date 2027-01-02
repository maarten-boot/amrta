# ADR-0006 Repository layout, pack files, index, backup pipeline (v1)

Status: **accepted** (2026-12-31, user approved P-1..P-12 and kong for O-7). P-7 amended in M2b (exclusive lock for readers too).
Context: Spec S-6.2, S-6.3, S-6.9, S-10.1, S-10.3, S-4.7, S-5.3, S-8.5, S-20.4, S-20.9; ADR-0001 (Pebble), ADR-0004 (envelopes), ADR-0005 (objects).

M2 builds the storage the server will use in M4: a local repository directory.
The same `repo` package is later wrapped by `amrta-server`; the client talks to
it in-process in M2, over the network in M4.

## P-1 Repository directory
```
<repo>/
  config            repo config (format.Config CBOR ‖ BLAKE3-256 of it)   (P-8)
  lock              flock: one process at a time                          (P-7)
  packs/<xx>/<name>.pack   sealed packs; <name> = hex BLAKE3-256 of file; <xx> = first 2 hex
  tmp/              packs being written; emptied on open                  (P-5)
  index/            Pebble database                                        (P-6)
```
No keys are stored in the repository (S-4.10). Key files live with the client
(`~/.config/amrta/key` by default, `--key-file`).

## P-2 Pack file format v1 (self-describing, no footer index)
```
pack    = header record* trailer
header  = "AMPK" | version u8 (=1) | kind u8 (1 data, 2 meta) | 0x0000          8 B
record  = id [32] | type u8 | length u32 BE | checksum [16] | blob[length]     53 B + blob
trailer = "AMPE" | count u32 BE                                                8 B
```
- `type`: 1 chunk envelope (full or shared), 2 meta envelope, 3 plain object (config copy, RefList).
- `checksum` = first 16 bytes of BLAKE3-256(id ‖ type ‖ length ‖ blob). Covers header and blob, for **every** record, not only plain ones (S-10.3): the server `check` (S-10.1) detects bit rot in full-mode blocks without any client key.
- Every record carries its own ID: the index can be rebuilt by hopping record headers; a damaged tail can be cut at the last good record.
- Limits: blob ≤ 64 MiB + envelope overhead; pack ≤ 1 GiB (u32 offsets); target size 64 MiB (S-6.3).
- Overhead per 16 KiB chunk: 53 B record + 48 B envelope ≈ 0.6 %.

## P-3 Separate data and meta packs
Chunk envelopes go to data packs; trees, snapshots, RefLists to meta packs. Listing
snapshots / `ls` / GC marking then read small meta packs only (same idea as restic).

## P-4 Pack naming = content hash
A pack is written to `tmp/`, trailer appended, fsynced, then renamed to
`packs/xx/<BLAKE3-256 hex>.pack` and the directory fsynced. The name verifies the
whole file (`check`), and identical names cannot collide.

## P-5 Commit order and crash safety (S-6.3, S-6.9)
1. Seal pack in `tmp/` → fsync → rename → fsync dir.
2. Pebble batch with all its block entries + pack entry, `Sync`.
3. Snapshot ref is written only after every pack it references is committed.

On open: delete everything in `tmp/` (unfinished packs). A sealed pack present in
`packs/` but missing from the index (crash between 1 and 2) is re-indexed from its
record headers. So no index entry ever points at unsynced data, and no snapshot ref
points at a missing block.

Implementation (M2e): sealing runs in a background sealer goroutine, in order, at most 4 packs
queued; each open pack is written and BLAKE3-hashed by its own goroutine, so `Put` only copies
bytes under the lock. Block IDs stay in the pending set until their pack is committed; a commit
counter makes `Put` re-check the index if a commit happened during its lookup.

## P-6 Index keys (Pebble v2, behind `index.Store`)
| key | value |
|-----|-------|
| `b` ‖ block ID [32] | pack number u32 ‖ offset u32 ‖ length u32 ‖ type u8 (13 B) |
| `p` ‖ pack number u32 BE | pack record (CBOR: name, size, kind, count, created) |
| `r` ‖ client [16] ‖ time ns u64 BE ‖ snapshot ID [32] | RefList ID [32] (snapshot refs, P-9; value added in M2c) |
| `m` ‖ name | repo metadata (next pack number, index format version) |

Pack number (u32) instead of the 32-byte name keeps index values small (3 G blocks × 13 B).
Refcount hint (S-6.2) is added in M6 with GC.

## P-7 Locking
One process per repository at a time (exclusive `flock` on `lock`), readers
included: Pebble locks its directory even when opened read-only (found in M2b).
Inside the process, `Repo` is safe for concurrent use. M4: the server process
holds the lock and serialises per-client snapshot writes internally (S-6.8);
clients never open the repository directly.

## P-8 Repo config file
`config` = canonical CBOR of `format.Config` ‖ BLAKE3-256 of those bytes (S-10.3).
Created once by `init`, never rewritten (S-2.4, S-3.4).

## P-9 Snapshot refs in Pebble for M2
Index keys `r…` list snapshots per client. M4 moves the snapshot list to the
SQLite admin DB (S-6.4); the `r` keys stay as the crash-safe source of truth or are
migrated then (decided in M4).

## P-10 Dedup check order
- Full mode: block ID = HMAC(content key) is known **before** compressing and sealing → skip both when the repo already has it.
- Shared mode: ID = BLAKE3(ciphertext) needs compress + seal first. M3 client cache keeps content key → shared ID to skip that work for unchanged files.
- A repo-side pending set deduplicates blocks written twice in the same run.
- As built (I-3, 2027-01-01): each worker takes the next chunk plus its share of the queue (≤ 256), hashes
  all, and asks `Missing` once for the full-mode IDs not in the recent-ID cache (S-5.3; was the run's ID map until ADR-0008). Queue 1024
  chunks; bytes stay bounded by the in-flight budget. A short queue gives small batches, no waiting.

## P-11 Backup pipeline (parallel, bounded)
```
walker ─► R readers (default 2: read, classify, chunk) ─► W workers (GOMAXPROCS:
          hash, dedup check, compress, seal into reused buffers) ─► pack writer
          ─► per-file assembler (chunk refs in order) ─► tree builder (bottom-up)
```
- In-flight bytes capped (default 256 MiB) so memory stays bounded (S-20.6).
- Chunk order inside a file is restored by sequence number; trees are built when all children are done.
- Errors on one file are recorded and the run continues (exit 1, S-1.11); full metadata and the walker rules come in M3.
- Throughput estimate from M1 benchmarks: ≈150 MB/s per core for default-class data → 4 cores > 200 MB/s (S-20.4). Measured in M2e.

## P-12 Restore and verify
- Restore reads trees, fetches chunks (M2: per file in chunk order; since M3f grouped in batches by pack and offset, parallel — ADR-0007 R-4), opens, decompresses, and checks every chunk key and the file key (S-4.7). Any mismatch: file reported, exit 2.
- `check` (repo, no keys): index ↔ packs, record checksums, pack names, shared IDs (S-10.1).
- `check --read-data` (client): decrypt and verify all or a sample (S-10.2): `--read-data-subset=N%` selects chunks with `uint64(id[0:8]) mod 100 < N`.

## P-13 Meta payload (added in M2c)
Meta envelopes (trees, snapshots) carry, when compressed, `uvarint(plain length) ‖ zstd bytes`
(the decoder must know the size); uncompressed, the plain CBOR. Objects larger than
`compress.MaxSize` (64 MiB) are stored uncompressed. Meta ID = HMAC(K_id, "meta" ‖
SHA-256(plain CBOR)) (ADR-0004), checked again after decoding. Package `internal/object`.

## P-14 Plain object IDs (added in M2c)
Plain objects (RefList) are named by BLAKE3-256 of their bytes; `repo.Put` refuses any other
ID. The snapshot ref stores the RefList ID, and `AddSnapshot` requires both objects stored.

## P-15 atime (added in M2c, accepted 2026-12-31)
Access times are **not recorded by default** (`backup.Options.Atime`): reading during backup
changes atime, so trees would change every run and unchanged directories would stop
deduplicating (borg dropped atime by default for the same reason). Restore sets atime = mtime
when not recorded. Spec S-1.4 updated.

## Dependencies
- `github.com/cockroachdb/pebble/v2` v2.1.7 (BSD-3; pure Go, `CGO_ENABLED=0` works). Transitive deps (M2b, `make licenses` green): 16 Apache-2.0, 15 BSD-3, 13 MIT, 1 BSD-2 — all permissive. Includes `getsentry/sentry-go` via `cockroachdb/errors` (library only, sends nothing unless configured) and `prometheus/client_golang`. Apache-2.0 NOTICE files go into the M7 third-party notices.
- Repo `Put` also validates envelopes (type ↔ mode, shared ID = BLAKE3(envelope)), so poisoning is refused at the storage layer, not only in the M4 API (S-4.6).
- `golang.org/x/term` v0.49.0 (BSD-3) for passphrase prompts (M2d).

## CLI library (O-7) — decided: kong
| option | licence | notes |
|--------|---------|-------|
| stdlib `flag` + own dispatcher | BSD-3 (Go) | no deps; but flags stop at first positional arg (`restore latest --target x` fails) unless hand-parsed; help text by hand |
| **kong** v1.17.0 (recommended) | MIT | struct tags, subcommands, interspersed flags, env vars, generated help; no transitive deps |
| cobra v1.10.2 | Apache-2.0 | widely used (restic, kubectl); more boilerplate; pulls pflag |

## Consequences
- Pack, record, trailer and index value layouts become frozen formats → golden tests registered in `architecture/Formats.md` (S-0.7).
- Repo directory = server storage in M4: no second format.
- Index loss is recoverable from packs alone (rebuild by scanning records).
