# ADR-0003 Deterministic classification and compression

Status: **accepted** for classification (user, 2026-12-30); compression part **proposed** (see Open).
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
  - zstd via `github.com/klauspost/compress` (BSD-3), single-threaded encoder, fixed options (no CRC, single segment, 1 MiB window), level 3 default.
  - Output kept only if smaller, else stored raw (`None`).
  - Decoding requires the expected plaintext size (from the content key); max 64 MiB; mismatch = error.
  - Golden test pins compressed output; library updates that change it fail CI.

## Open (needs user OK)
- Spec S-3.4 proposal: "zstd level and encoder options are fixed per repository (recorded in repo config); shared-mode chunks must be compressed with the repo settings. A compressor change that alters output requires an explicit decision (dedup with older data is lost, data stays readable)."

## Measured
- Classify: ~130 µs per file (64 KiB sample). zstd L3: ~370 MB/s per core (64 KiB text chunks).
