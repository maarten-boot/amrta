# ADR-0004 Crypto design: keys, chunk envelopes, block IDs

Status: **accepted** (user, 2026-12-30) with proposals: A-1 64 MiB, A-2 derived identity, A-3 server-wide default + optional group secret, A-4 ID bound in AAD.
Context: Spec S-4.1–S-4.10, S-3.3, S-3.4, S-7.3, S-20.7.

## Primitives (all Go stdlib or golang.org/x/crypto, BSD-3)
- AEAD: XChaCha20-Poly1305 (`x/crypto/chacha20poly1305.NewX`): 256-bit key, 192-bit nonce, 128-bit tag.
- KDF from passphrase: Argon2id (`x/crypto/argon2`).
- Key derivation: HKDF-SHA256 (`crypto/hkdf`).
- MAC: HMAC-SHA256 (`crypto/hmac`).
- Hash for shared IDs: BLAKE3-256.
- Client identity: Ed25519 (`crypto/ed25519`).
- Randomness: `crypto/rand` only.

## Key hierarchy (per client)
```
master key MK (32 random bytes, never leaves client, S-4.10)
 ├─ HKDF "amrta/v1/data"    → K_data   encrypts full-mode chunks
 ├─ HKDF "amrta/v1/id"      → K_id     HMAC key for full-mode block IDs
 ├─ HKDF "amrta/v1/meta"    → K_meta   encrypts file records, trees, snapshots
 └─ HKDF "amrta/v1/ed25519" → seed     client identity keypair (S-7.3)
group secret GS (32 bytes, per sharing group, optional; distribution = O-4)
```

## Key file (S-4.8)
- MK stored only wrapped, in a CBOR key file (`/etc/amrta/client.key`, mode 0600), with one or more **slots**:
  - **passphrase slot**: KEK = Argon2id(passphrase, 16-byte random salt, t=3, m=64 MiB, p=4) (RFC 9106 recommended profile). Parameters are stored per slot, so they can be raised later.
  - **recovery slot**: a random 32-byte recovery key, shown once to the user as base32 groups; KEK = HKDF(recovery key, "amrta/v1/recovery"). No Argon2 needed (full entropy).
- Wrap = XChaCha20-Poly1305(KEK, random nonce, MK, AAD = "amrta/v1/keyslot" ‖ slot params).
- Losing every slot = losing the data. `amrta key` will warn loudly and offer a recovery-key printout.

## Chunk envelope v1 (stored on server)
```
offset size field
0      2    magic "AM"
2      1    format version = 1
3      1    mode: 1 = full, 2 = shared, 3 = meta
4      1    compression: 0 none, 1 zstd
5      1    aead: 1 = XChaCha20-Poly1305
6      2    reserved = 0
8      24   nonce
32     n+16 ciphertext ‖ tag
```
Overhead 48 bytes per chunk (0.3 % at 16 KiB average).

### Full mode (private, S-4.1)
- Block ID = HMAC-SHA256(K_id, content key as 72 bytes). Server sees random-looking IDs and can't match known files (S-4.7 of earlier discussion, "HMAC IDs").
- Nonce: 24 random bytes.
- AAD = header[0:8] ‖ block ID. Binding the ID means the server can't swap one stored block for another: decryption fails.
- Same client, same content → same ID → dedup inside the client.

### Shared mode (convergent, S-4.1, S-4.6)
- Content-derived key: CK = HKDF-SHA256(ikm = content key (72 B), salt = GS or empty, info = "amrta/v1/convergent-key").
- Nonce = HKDF(same ikm/salt, info = "amrta/v1/convergent-nonce")[:24]. Key and nonce are unique per (content, group), so a repeat only ever encrypts the same plaintext again → identical ciphertext, nothing else leaks.
- Payload = compressed with repo settings (S-3.4) → deterministic envelope.
- AAD = header[0:8].
- Block ID = BLAKE3-256(whole envelope). Server recomputes it on upload and rejects mismatches (anti-poisoning, S-4.6).
- Client checks the content key after decrypt + decompress (S-4.7): any tampering is detected.
- Without GS: every client on the server with the same file shares the block. With GS: only clients holding that group secret.

### Meta mode (S-4.4)
- File records, trees and snapshots (deterministic CBOR, S-10.4) encrypted with K_meta, random nonce.
- ID = HMAC-SHA256(K_id, "meta" ‖ SHA-256(plaintext)). AAD = header ‖ ID. Never shared.

## What the server can learn (documented for users, S-4.9)
- Number and sizes of stored chunks, upload times, which client references which block (needed for GC/ACL).
- Shared mode: whether a client stores a file the server operator can guess exactly (confirmation-of-file). Mitigated by GS for private groups.
- Nothing about full-mode content, file names, paths or directory structure.

## Not in scope v1
- Chunk size padding (hides exact sizes). Candidate for v2.
- Post-quantum signatures: Ed25519 is not PQ-safe; symmetric parts (256-bit keys) are. Revisit when Go stdlib offers ML-DSA.
- Guaranteed key zeroing: Go's GC may copy memory; keys are cleared best effort (S-20.7).

## Open questions for review
- A-1 Argon2id defaults t=3, m=64 MiB, p=4 (small VMs OK; ~0.3 s). Higher, e.g. 256 MiB?
- A-2 Derive the Ed25519 client identity from MK (recovery key also restores identity) — or a separate random keypair?
- A-3 Default sharing scope for shared mode: server-wide (no GS, max dedup) — or require a group secret?
- A-4 OK to bind block ID into AAD for full/meta mode (as above)?
