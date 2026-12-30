# ADR-0001 Server index engine

Status: **proposed** (2026-12-30) — awaiting user decision.
Context: Spec S-6.2, S-20.3, S-20.4, S-20.5; Plan O-1.

## Question
Index store block ID (32 B) → location (24 B). Options: LMDB (agreed earlier, needs CGO), Pebble (pure Go LSM), bbolt (pure Go B+tree).

## Benchmark (spike `./tmp/dbbench`, 2026-12-30)
Setup: 6 vCPU VM, 15 GiB RAM, virtiofs share, Go 1.26.8. Random 32 B keys, 24 B values.
Insert: commits of 10 000 keys, fsync per commit. Lookups: 500 000, read txns of 10 000, one goroutine.
Versions: PowerDNS/lmdb-go v1.9.4, cockroachdb/pebble/v2 v2.1.7 (bloom 10 bits, 256 MiB cache), go.etcd.io/bbolt v1.5.1.

10 M keys:
- LMDB:   insert 31.9 k keys/s (313 s) · hit 707 k/s · miss 723 k/s · 90/10 mix 755 k/s · disk 1054 MiB · RSS 1.13 GiB
- Pebble: insert 76.3 k keys/s (131 s) · hit 60 k/s  · miss 127 k/s · 90/10 mix 127 k/s · disk  441 MiB · RSS 0.86 GiB
- bbolt:  insert 17.4 k keys/s (575 s) · hit 112 k/s · miss 378 k/s · 90/10 mix 615 k/s · disk 1076 MiB · RSS 1.18 GiB

1 M keys:
- LMDB:   insert 95.5 k/s · lookups ~1.1 M/s · 160 MiB
- Pebble: insert 149 k/s · hit 201 k/s · miss 372 k/s · 44 MiB
- bbolt:  insert 35.5 k/s · hit 715 k/s · miss 1.1 M/s · 150 MiB

## Observations
- Insert from 1 M → 10 M keys: LMDB drops 3.0×, bbolt 2.0×, Pebble 1.9×. B+tree random inserts get worse as the tree outgrows cache; an LSM stays mostly sequential.
- Lookups: LMDB clearly fastest (mmap B+tree, zero-copy). Pebble, single-threaded, just reaches the S-20.4 target of 100 k IDs/s for missing-queries; hits are slower.
- Disk: Pebble 2.4× smaller (block compression, key prefix sharing).
- At the S-20.5 scale (3 G blocks) the index is ~130 GB (Pebble) to ~320 GB (LMDB) and won't fit in RAM. Then random B+tree writes become IO-bound; an LSM with bloom filters holds up better on writes and reads cost about the same (~1 IO).

## Caveats
- virtiofs: fsync cost unlike a real server disk.
- Whole dataset fit in page cache; single-threaded readers; keys not sorted before lookup.

## Proposal
**Pebble.**
- Pure Go → static binary (S-20.3).
- Best write rate and scaling; smallest disk.
- Read gap closed by parallel lookups and sorting each missing-query batch.
LMDB second (fastest reads, but CGO and write degradation). bbolt rejected.

## Follow-up
- M4: rerun on ext4/XFS server disk at 100 M+ keys, parallel readers, sorted batches; confirm S-20.4.
- Hide engine behind `index.Store` interface so a switch stays possible.
