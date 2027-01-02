# Frozen formats — golden registry (Spec S-0.7, T-128)

These values are part of the repository format. Clients and servers of every
version must reproduce them exactly. A change means existing repositories stop
deduplicating or stop opening. Rules:

- **Never** update a golden to make a test pass.
- If a change is intended: bump the format/object version, keep the old code path to read old data, and add a new row here (do not edit the old row).
- `scripts/check-formats.sh` (run by `make checks`) checks that each row's test exists and contains the value.

| ID | What | Value | Package | Test | ADR |
|----|------|-------|---------|------|-----|
| F-1 | FastCDC gear table: SHA-256 over 256 × uint64 BE | `61b1725f71a850b150f5e0aaec84e788c3dce708cba6141af83ec575be2ac1da` | `internal/chunker` | `TestGolden` | 0002 |
| F-2 | Chunk boundaries, DefaultParams (4/16/64 KiB), 8 MiB seeded random: SHA-256 over uint32 BE lengths | `f3a7dd16f815b2dfff446b854d8ae28e3462725d6db8a3b5c92451aae4d60e91` | `internal/chunker` | `TestGolden` | 0002 |
| F-3 | Chunk boundaries, CompressedParams (64/256/1024 KiB), same input | `5d1f673c37ef15da4e225f2ba7cd9d1adca20dded588d4d6a54537facfd21551` | `internal/chunker` | `TestGolden` | 0002 |
| F-4 | Entropy, 64 KiB seeded random (fixed point, ×2^16) | `524114` | `internal/classify` | `TestEntropyGolden` | 0003 |
| F-5 | Entropy, 64 KiB text sample | `282334` | `internal/classify` | `TestEntropyGolden` | 0003 |
| F-6 | Deterministic zstd output (level 3): SHA-256 of compressed bytes | `6755b28d8ea0dc6571d0c0f95091fa1024462327ce104821f123613c231e4e5c` | `internal/compress` | `TestGolden` | 0003 |
| F-14 | Deterministic zstd output (level 1, default since M2e): SHA-256 of compressed bytes | `01e47cce9d26e6e978a3730048cf497f44882a502b62b93771a9bfbe90fab03c` | `internal/compress` | `TestGolden` | 0003 |
| F-7 | Ed25519 identity public key from fixed master key | `bb6f38ba97d3028a4f012d4d7de519afeb261a7d1c6bd5213957ef6524b7ad5c` | `internal/crypt` | `TestGolden` | 0004 |
| F-8 | Full-mode block ID of "abc" | `2553e31226c89419fb3b20e5425a857c154dc6253812975ce322f83bb80782d9` | `internal/crypt` | `TestGolden` | 0004 |
| F-9 | Meta-mode block ID | `c599805f99e5429e20752fbfee7cc38dcbdab4c486a937cd69520a67a290b1d3` | `internal/crypt` | `TestGolden` | 0004 |
| F-10 | Shared-mode block ID of "abc" / "payload" | `470488ed67508e6f17f44f8f74eb4af9f695e3e3b5c144a1e116c7fd5a78c7bc` | `internal/crypt` | `TestGolden` | 0004 |
| F-11 | Canonical CBOR sample tree (1110 B): SHA-256 | `feb62f61bf235f73e7ecf7e46ca4501719c6484e4e65396d1c88964cf2ca45ae` | `internal/format` | `TestGolden` | 0005 |
| F-12 | Pack file v1, 3 sample records (1183 B): SHA-256 | `03866a10e40f2cb13a68de291ea57b830cb06da49399ca14eaa5d592f9c53096` | `internal/pack` | `TestGolden` | 0006 |
| F-13 | Pack record checksum (BLAKE3-128 over id ‖ type ‖ len ‖ blob) | `e961688488a43ba6fca1afaea1229a70` | `internal/pack` | `TestGolden` | 0006 |
| F-15 | Canonical CBOR sample RefPart (type 5 v1: snapshot 07…, IDs 01…/02…/03…, 144 B): SHA-256 | `6f7ab1c83f2add4c38eb4f8b3e9fe8a173c52c3b137e42bfc52fa90815b2f815` | `internal/format` | `TestGolden` | 0008 |
| F-16 | Canonical CBOR sample RefList v2 (snapshot 07…, parts 08…/09…, count 5, 112 B): SHA-256 | `ca6650bf1a65bc637069c73db7b290c2fcaef12aaf262f8364a2b20cdaf951c7` | `internal/format` | `TestGolden` | 0008 |

Frozen without a single golden value (covered by the tests named):
- Content key binary form: 72 B = SHA-256 ‖ BLAKE3 ‖ uint64 BE length; text `sha256hex:blake3hex:len`, lowercase only — `internal/hash` `TestBinaryRoundTrip`, `TestStringRoundTrip`.
- Classifier threshold 7.95 bits/byte, sample 64 KiB, min sample 16 KiB, magic table — `internal/classify` `TestClassify`.
- Envelope v1: header `"AM"`, version, mode, compression, aead, 2 reserved; 24 B nonce; 16 B tag — `internal/crypt` `TestParseHeader`.
- HKDF labels `amrta/v1/{data,id,meta,ed25519,recovery,convergent-key,convergent-nonce}` — pinned through F-7..F-10.
- Index values: block location 13 B (pack u32, offset u32, length u32, type u8), pack info 53 B; key prefixes `b`, `p`, `r`, `m` — `internal/index` `TestValueLayout`.
- Repo config file: CBOR ‖ BLAKE3-256 — `internal/repo` `TestConfigChecksum`.
- CBOR integer keys of Config, Tree/Entry, Snapshot, RefList, RefPart (key 0 type, key 1 version) — pinned through F-11, F-15, F-16 and `TestCrossTypeAndVersion`.
- RefList v1 (IDs inline, ADR-0005) stays readable, never written since ADR-0008 — `internal/format` `TestRefListV1`.
