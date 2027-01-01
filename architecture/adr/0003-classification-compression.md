# ADR-0003 Deterministic classification and compression

Status: **accepted** (user, 2026-12-30), incl. Spec S-3.4.
Context: Spec S-2.3, S-2.4, S-3, S-4.6 (shared block ID = BLAKE3(ciphertext)).

## Problem
Cross-client dedup in shared mode needs every client to produce **identical bytes** for the same file:
same class → same chunk params → same chunks → same compressed payload → same ciphertext → same block ID.
Anything library- or platform-dependent in that chain silently loses dedup (not data).

## Decision
- Classification (`internal/classify`):
  - Magic-byte list of compressed formats → `compressed`.
  - Otherwise byte entropy of first 64 KiB, Shannon formula in **integer fixed point** (exact bit-by-bit log2, 128-bit sums). ≥ 7.95 bits/byte → `compressed`. Samples < 16 KiB → `default`.
  - No floats, no compressor involved: same result on every CPU/OS/Go version. Goldens pin entropy values; CI runs tests on amd64 and arm64.
  - Class values stored on disk: 1 default, 2 compressed, 3 fixed (path rule).
- Compression (`internal/compress`):
  - zstd via `github.com/klauspost/compress` (BSD-3), single-threaded encoder, fixed options (no CRC, single segment, 1 MiB window), level 3 default (level 1 since M2e, see note).
  - Output kept only if smaller, else stored raw (`None`).
  - Decoding requires the expected plaintext size (from the content key); max 64 MiB; mismatch = error.
  - Golden test pins compressed output; library updates that change it fail CI.

## Spec S-3.4 (accepted)
- "zstd level and encoder options are fixed per repository (recorded in repo config); shared-mode chunks must be compressed with the repo settings. A compressor change that alters output requires an explicit decision (dedup with older data is lost, data stays readable)."

## Measured
- Classify: ~130 µs per file (64 KiB sample). zstd L3: ~370 MB/s per core (64 KiB text chunks).

## Note (M2e, 2026-12-31)
Encoder concurrency raised from 1 to GOMAXPROCS: it only bounds how many `EncodeAll` calls run in
parallel; each call is single-goroutine, so output is unchanged (golden F-6 and
`TestConcurrentDeterministic`). With 1, all backup workers serialised on one encoder.

## Note (M2e, 2027-01-01): default level 1
User decision after the M2e benchmark: new repositories default to zstd level 1 (klauspost
`SpeedFastest`) instead of 3; level stays per repository in the config, so existing repositories
are unchanged. Both levels are pinned by goldens (F-6 level 3, F-14 level 1). Shared-mode dedup
works only between repositories using the same level.
