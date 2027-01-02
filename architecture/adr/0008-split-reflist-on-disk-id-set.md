# ADR-0008 Split RefList and on-disk block-ID set

Status: **accepted** (2027-01-02: user chose Q-1 2^18, Q-2 keep v1 reader, Q-3 cache dir else
`$TMPDIR`, Q-4 recent-ID cache; other items accepted as drafted).

Context: Spec S-8.5 (client lists referenced blocks for GC), S-20.6 (client < 512 MiB for 10 M
files), S-20.9 (old formats stay readable), S-0.7 (frozen formats); ADR-0005 (RefList v1),
ADR-0006 P-9 (snapshot refs), P-10 (dedup check, I-3). Evidence: Benchmarks 2027-01-02
(heap profile at 1 M files, RefList probe).

## Problem
1. **Bug.** RefList v1 is one plain blob: snapshot ID + every referenced block ID (≈ 34 B per ID
   in CBOR). `pack.MaxBlob` is 64 MiB + 4 KiB, so a snapshot with more than ≈ 1.97 M distinct
   blocks cannot be saved: `Put` fails after the whole backup ran (probe: 2 M IDs → 64.8 MiB →
   "pack: size limit reached"). 10 M files (S-20.6) need ≈ 10–15 M IDs.
2. **Memory.** The run keeps every ID in `engine.refs` (`map[BlockID]struct{}`, ≈ 80 B per ID)
   and at finish also a sorted slice (32 B) plus the encoded list (34 B): ≈ 150 B per ID at the
   peak. 12 M IDs ≈ 1.8 GB, against 512 MiB for the whole client.

Both come from "one in-memory set, one blob". The fix has a format half (D-1) and a client
half (D-2); D-2 streams straight into D-1's parts.

## D-1 RefList in parts (format)

New object **RefPart** (type 5, plain, version 1):

| key | field | notes |
|-----|-------|-------|
| 0 | type = 5 | |
| 1 | version = 1 | |
| 2 | snapshot ID [32] | binds the part to its snapshot |
| 3 | IDs | strictly sorted, 1 … 2^18 (262 144) IDs, ≈ 8.5 MiB max |

**RefList version 2** (type 4):

| key | field | notes |
|-----|-------|-------|
| 0 | type = 4 | |
| 1 | version = 2 | |
| 2 | snapshot ID [32] | as v1 |
| 3 | parts | plain IDs (BLAKE3-256 of the part's bytes) of the RefParts, in ID order |
| 4 | count | total IDs over all parts (u64), for progress and checks |

Rules:
- Parts are in ascending ID order: the last ID of part *i* is below the first ID of part
  *i + 1*. The union is the same strictly sorted, deduplicated set v1 held.
- Every snapshot uses parts, also a small one (one part): one code path. A snapshot always
  references at least its root tree, so parts ≥ 1.
- Part size 2^18 IDs is a writer choice; readers accept any part up to the limit. 12 M IDs →
  46 parts; the RefList itself stays tiny (≈ 34 B per part).
- Write order: snapshot → parts → RefList → `AddSnapshot` (index value unchanged: the RefList
  ID, ADR-0006 P-9). `AddSnapshot` checks only that RefList and snapshot are stored, as now
  (the repo stays format-agnostic); `check` decodes the RefList and verifies that every part
  is stored, bound to the snapshot, sorted, in range order and that the count matches.
- GC (M6, S-8.3) streams parts one at a time: bounded memory on the server too.
- RefList **v1 stays readable** (Formats.md rule: new version, old path kept): a v1 list
  is read as one inline part. Writers emit only v2.
- Goldens: new rows for a sample RefPart and a sample v2 RefList (Formats.md F-15, F-16);
  `TestCrossTypeAndVersion` extended for type 5 and RefList v2.

## D-2 On-disk ID set (client)

Replace `engine.refs` by an external sort:
- **Collect.** `addRef` appends to a run buffer of 2^18 IDs (8 MiB), under the engine mutex as
  now (workers, hitter and tree builder all call it). A full buffer is handed to one spill
  goroutine, which sorts, deduplicates and writes it as a run file of raw 32-byte IDs while
  `addRef` fills the second buffer (double buffering: sorting stays off the hot path).
- **Where.** `<cache base>/runs/<random>/`. The cache base dir is always excluded from the
  backup (M-5), also with `--no-cache`; it is created if missing. If it cannot be written:
  `$TMPDIR`. Run dirs from crashed runs are removed at the next start (only dirs older than
  the current process, matched by a `pid` file that no longer names a live process).
- **Finish.** k-way merge (heap over run readers, 64 KiB buffer each) with dedup, cut into
  parts of 2^18 IDs, each encoded, `Put` and its ID kept; then the RefList. Run files are
  deleted afterwards, on error too.
- **Memory.** Two run buffers 16 MiB + one part being encoded ≈ 8.5 MiB + 64 KiB per run
  (12 M IDs → 46 runs → 3 MiB): ≈ 28 MiB, independent of the file count.
- **Disk.** 32 B per ID per run (12 M IDs ≈ 384 MB, sequential, deleted at the end). Only
  run files go to disk: no extra reads of chunk data.
- **Cost.** Measured: `slices.SortFunc` with `bytes.Compare` sorts 1 Mi random IDs in 0.52 s
  on one core (`tmp/_memprof/sortbench`, 3 runs 514–523 ms). Done by the spill goroutine during
  the run, so mostly overlapped; at finish only the last buffer (≤ 0.13 s) and the merge
  (sequential read, ≈ 0.1 s per 1 M IDs, estimate). 10 M files ≈ 6 s CPU in the background.
  A radix sort on the first bytes (IDs are uniform hashes) is the fallback if it shows up in a
  profile. Keeps S-20.4 (incremental of 1 M files < 2 min; now 14 s).

**Known-ID check (I-3).** `missing()` asks the store only for IDs not yet seen in the run, using
`refs`. Without the map it uses a fixed **recent-ID cache**: direct-mapped, 2^16 slots of 32 B
(2 MiB), slot = low 16 bits of the ID. It catches repeats close together (duplicate files in
one dir, the same chunk in consecutive files); other repeats are asked again, which is cheap
(batched `Missing`; the repo's pending set and `Put` dedup).

## Effect on S-20.6 (estimate)
Live heap per file after D-2: dir nodes of open dirs and in-flight work only. Constants at
1 M small files today: chunk buffers ≈ 128 MB (separate fix, Plan.md), Pebble batches ≈ 20 MB,
zstd ≈ 8 MB. With D-2, the buffer fix and a soft memory limit the 10 M-file target looks
reachable; to be measured with `tmp/_memprof` at 1 M and 5 M files before closing S-20.6.

## Not in scope (follow-ups)
- Trees have the same blob limit: one directory with ≈ 400 k+ entries (estimate) may exceed
  `pack.MaxBlob`. Needs its own format decision (split trees); check first.
- Reusing the parent's RefList for unchanged subtrees (less sorting on incrementals).

## Choices (decided 2027-01-02, recommended option each)
- **Q-1 Part size: 2^18 IDs ≈ 8.5 MiB** (chosen; small peak memory, ≈ 46 parts per 12 M IDs).
  Rejected: 2^20 ≈ 34 MiB (fewer objects, 4× the finish peak).
- **Q-2 Old RefList v1: keep the reader** (chosen; S-20.9 / Formats.md rule, ≈ 20 lines).
  Rejected: drop it.
- **Q-3 Run files: cache base dir, fallback `$TMPDIR`** (chosen). Rejected: always `$TMPDIR`
  (often tmpfs: RAM).
- **Q-4 Known-ID check: recent-ID cache 2 MiB** (chosen). Rejected: none (more `Missing`
  traffic in M4).

## As built (2027-01-02)
- `format`: `RefPart` (type 5 v1), `RefList` v2 (`Parts`, `Count`), v1 decoded into `Inline`
  (not marshalable), `WalkRefList` (part ID = BLAKE3 of its bytes, binding, ID order, count),
  `SortIDs` exported; `unmarshal` checks each type's own version. Goldens F-15, F-16.
- `internal/refset` (new): `Set` (`New(base, bufIDs, partIDs)`, `Add`, `Write`, `Close`):
  two buffers, spill goroutine writes sorted unique runs `run-NNNNNN` (raw 32-byte IDs) into
  `<base>/runs/<pid>-<random>/`, fallback `$TMPDIR/amrta-runs/`; stale dirs of dead PIDs
  removed; heap merge into parts; `Verify` (RefList + parts + every ID present via batched
  `Missing`). Backup: `Options.RunDir` (CLI: cache base dir), recent-ID cache 2^16 slots
  (slot = last 2 bytes of the ID), run files removed on success and on error.
- `check` verifies every snapshot's RefList (all clients, no key needed).

## Steps
1. `format`: RefPart, RefList v2, v1 reader, goldens F-15/F-16, fuzz target for both.
2. `backup`: run writer, merge into parts, recent-ID cache; tests: > 2^18 IDs (several parts,
   small part size via test hook), crash leftovers removed, run files gone after error.
3. `check`: RefList/part verification.
4. Re-measure with `tmp/_memprof` (1 M files; 2.5 M files to cross the old limit);
   Benchmarks.md; close the bug item in Plan.md.
