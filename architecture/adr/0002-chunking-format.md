# ADR-0002 Chunking and content keys are repository format

Status: **accepted** (2026-12-30, implemented in M1a).
Context: Spec S-2.1, S-2.4, S-2.5; cross-client dedup (S-4.1 shared mode).

## Decision
- Content key = `[SHA-256, BLAKE3-256, length]`, binary 72 bytes (SHA-256 ‖ BLAKE3 ‖ uint64 BE).
  Canonical text form: `sha256hex:blake3hex:len`, lowercase hex, decimal length.
- BLAKE3 library: `lukechampine.com/blake3` (MIT, SIMD).
- Chunker: own FastCDC implementation (`internal/chunker`), not a third-party lib, so cut points stay under our control.
  - Gear table: `gear[i]` = first 8 bytes BE of SHA-256("amrta-fastcdc-gear-v1" ‖ i).
  - Rolling hash `fp = fp<<1 + gear[b]`; masks use the high bits: `maskS` = log2(Avg)+2 ones, `maskL` = log2(Avg)−2 ones (normalized chunking level 2).
  - Hashing starts at Min (cut-point skipping); cut at first mask match, else at Max.
  - Avg must be a power of two.
- Per-class params (S-2.4): default 4/16/64 KiB, compressed 64/256/1024 KiB, fixed 1 MiB.

## Consequences
- Gear table, masks, cut rule and params are frozen for repository format v1. `TestGolden` pins the gear table hash and boundary hashes for both classes; changing them needs a format version bump.
- Measured (6 vCPU VM): CDC 2.1 GB/s (default), 1.7 GB/s (compressed); SHA-256 + BLAKE3 1.2–1.3 GB/s per core.
- Edit resistance (10 MiB random): 1-byte insert or delete at start, or 5-byte insert in middle → ≥ 95 % bytes reused; fixed chunking reuses ~0 %.
