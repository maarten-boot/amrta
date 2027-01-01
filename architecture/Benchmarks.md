# Benchmarks — amrta

Results of performance runs against Spec S-20.4 / S-20.6. Newest first.

## 2027-01-01 — I-4 cache prune scan

`BenchmarkPrune`: full scan of 100 000 entries (4 chunk refs each), none deleted: 106, 114, 107 ms.
≈ 1.1 s per 1 M entries per run, against ≈ 75 s for an incremental 1 M-file run (M3d): ≈ 1.5 %.

## 2027-01-01 — I-3 batched Missing

`BenchmarkBackup`, 3 runs each, loaded host. Old (per-chunk `Missing`): 490, 485, 226 MB/s (the last one
hit by load). New (batched): 453, 494, 470 MB/s. Same within noise: a local index lookup is cheap. The
gain is fewer round trips to the M4 server: one per batch instead of one per chunk.

## 2027-01-01 — M3f parallel restore, M3d incremental (cache)

Same host and dataset (`tmp/bench`, 1.1 GiB, 20 036 files); load average 2.7–3.3 on 6 vCPU.
Restore target on the same fuseblk share. Old = serial restore (6e6a07d), new = batched fetch
in storage order + GOMAXPROCS workers. Output identical (`diff -r`).

| run | wall | user | sys |
|-----|------|------|-----|
| restore old | 24.3 s / 19.9 s | 10.8 / 9.6 s | 8.1 / 4.7 s |
| restore new | 11.5 s / 10.3 s | 10.9 / 10.1 s | 6.7 / 6.2 s |
| first backup (`--no-cache`) | 10.3 s | | |
| incremental, parent snapshot (no cache entries) | 1.64 s | | |
| incremental, cache | 1.52 s | | |

Restore ≈ 2× faster in wall time (CPU unchanged: the serial path waited on I/O). Incremental
cache path: 20 k unchanged files in 1.5 s → ≈ 75 s per 1 M files by extrapolation (S-20.4:
< 2 min), dominated by lstat + xattr reads; to confirm with a real 1 M-file tree.

## 2027-01-01 — zstd level 1 default (user decision)

Same host, dataset and binary path as below; host again loaded (load average 7.5).
| zstd level | wall | user + sys | MiB per CPU-s | 4-core projection | repo size |
|-----------|------|------------|---------------|-------------------|-----------|
| 3 (M2e) | 14.2 s | 28.4 s | 40 | ≈ 160 MiB/s | 777 MiB added |
| 1 | 15.2 s | 24.1 s | 47 | ≈ 190 MiB/s | 797 MiB added (+2.6 %) |

Wall time is not comparable under this load; CPU time drops 15 %. S-20.4 (200 MB/s = 191 MiB/s)
is at the limit by projection; confirm on an idle host.

## 2026-12-31 — M2e first backup (local repo)

**Host**: VM, 6 vCPU (i7-1185G7), 15 GiB RAM, virtiofs share (dd 1 GiB + fsync: 584 MB/s).
**Caveat**: another session compiled C++ in parallel (load average 6–7.6 on 6 vCPUs).
Wall times are pessimistic and noisy (same run: 87–129 MiB/s); CPU-seconds are the better
measure but are also inflated by contention. Re-run on an idle machine before judging S-20.4.

**Dataset** (`tmp/bench`, generator `tmp/benchgen`, no repeated content), 1.1 GiB:
- `text`: 24 × 21 MiB unique Zipf-word text (zstd ≈ 3:1) — 504 MiB
- `random`: 12 × 42 MiB random — 504 MiB (class *compressed*, no zstd)
- `small`: 20 000 files 1–7 KB, half text, half random — 80 MiB in 200 dirs

**Fixes found by profiling** (`tmp/_benchprof`: CPU, mutex, block profiles):
| step | change | first backup, 4 cores |
|------|--------|-----------------------|
| start | — | 63 MiB/s, 146 % CPU |
| 1 | zstd `WithEncoderConcurrency(1)` → GOMAXPROCS: all workers queued on one encoder | 86 MiB/s |
| 2 | pack sealing (fsync, rename, index commit) moved to a background sealer | 114 MiB/s |
| 3 | pack file write + BLAKE3 naming moved to a per-pack goroutine; index lookups out of the repo lock | (noise; lock wait −50 %) |
| 4 | chunker read buffer reused per reader (was 256 KiB–2 MiB alloc per file) | small files: CPU 9.8 s → 4.8 s |

**Final (CLI binary, no profiling)**:
| run | GOMAXPROCS | wall | user + sys | MiB per CPU-s | max RSS |
|-----|-----------|------|------------|---------------|---------|
| first | 4 | 14.2 s | 28.4 s | 40 | 135 MB |
| first | 6 | 14.7 s | 29.2 s | 39 | 140 MB |
| incremental (re-reads all; no client cache yet) | 4 | 8.8 s | 13.0 s | 87 | 125 MB |
| incremental | 6 | 7.5 s | 11.7 s | 96 | 124 MB |

**Per data type** (profiled run, 4 cores, CPU-s → projection for 4 dedicated cores):
| data | MiB per CPU-s | 4-core projection |
|------|---------------|-------------------|
| random (no zstd) | 101 | ≈ 400 MiB/s |
| text (zstd 3) | 37 | ≈ 150 MiB/s |
| small files | 16 | ≈ 64 MiB/s (syscall-bound on virtiofs) |
| all | 42 | ≈ 170 MiB/s |

**Assessment vs S-20.4** (first backup ≥ 200 MB/s on 4 cores, CPU bound):
- Not yet demonstrated for compressible data on this loaded host; met for incompressible data.
- CPU is dominated by zstd level 3 (≈ 35 %), SHA-256 (≈ 11 %, chunk key + file key), syscalls (≈ 11 %).
- Levers (need decisions, not done): repo zstd level 1 for speed (Spec S-3.1 default 3); file key
  computed from data already hashed (format change: S-2.5); more readers for small files on
  network filesystems (2 readers default; 4/8 were not faster here).
- Memory well inside S-20.6 (≈ 135 MB).
- Incremental target (1 M unchanged files < 2 min) needs the M3 client cache (S-5.1).
