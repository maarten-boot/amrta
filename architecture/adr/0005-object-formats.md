# ADR-0005 Stored object formats (v1)

Status: **accepted** (2026-12-30; CBOR chosen by user as O-9; details implemented in M1d).
Context: Spec S-10.3, S-10.4, S-1.4–S-1.9, S-2.4, S-3.4, S-8.5.

## Encoding
- Deterministic CBOR (RFC 8949 §4.2.1 core deterministic), `fxamacker/cbor/v2` (MIT).
- Integer map keys (`keyasint`); key 0 = object type, key 1 = version in every top-level object.
- Zero-valued fixed-size fields (file key, block IDs) use `omitzero`: not written at all.
- **Canonical decoding only**: after decode + validate, the object is re-encoded and must equal the input bytes. Rejects unknown fields, explicit zero values, non-minimal integers, unsorted maps. One object ↔ exactly one byte string (no malleability; identical trees deduplicate).
  - Consequence: adding any field needs a new object version. Readers refuse versions they don't know (S-20.9: new code reads old objects).
- Limits: object ≤ 512 MiB, nesting ≤ 16, arrays ≤ 2^26 elements, maps ≤ 1024 pairs, no indefinite lengths, strings must be valid UTF-8.
- Names, paths, symlink targets, xattr names/values: **byte strings** (Linux names are bytes, not UTF-8).

## Objects
- **Config** (type 1, plain on server): repo ID (16 B), chunk params per class, fixed size, compression + zstd level, creation time. Fixed at repo creation (S-2.4, S-3.4).
- **Tree** (type 2, meta-encrypted): one directory; entries strictly sorted by name bytes.
  - Entry: name, type (file/dir/symlink/char/block/fifo/socket), mode, uid/gid (+ names), mtime/ctime/atime ns, size, xattrs (sorted; POSIX ACLs and SELinux labels are xattrs), symlink target, rdev, class, file key, chunk refs, holes, subtree ID, hardlink group (LinkID + LinkHead).
  - Chunk ref: content key (72 B), block ID (32 B), mode (full/shared), group (shared, 0 = server-wide).
  - Sparse files: chunks hold data regions in order; `Holes` list the gaps; Σchunks + Σholes = size.
  - Hardlinks: all members share a LinkID; one head carries content, others carry none.
  - Directories point to child trees by meta block ID (Merkle tree: unchanged subtrees are reused between snapshots).
- **Snapshot** (type 3, meta-encrypted): hostname, start paths, start/end time, root tree ID, parent snapshot, tags, program version, stats.
- **RefList** (type 4, plain on server): snapshot ID + strictly sorted, deduplicated list of every referenced block ID, for server-side GC (S-8.5).
  - Superseded for writing by ADR-0008 (2027-01-02): v1 as one blob fails above ≈ 1.97 M IDs (`pack.MaxBlob`). Writers emit RefList v2 over RefParts (type 5); v1 stays readable.

## Validation highlights
- Names: 1–255 bytes, no `/`, no NUL, not `.`/`..`.
- Type-specific fields only on their type (content only on files, subtree only on dirs, target only on symlinks, rdev only on devices).
- File sizes consistent with chunks, holes and file key; holes sorted, disjoint, inside size.

## Measured
- Minimal FIFO entry 26 bytes encoded (136 before `omitzero`). Golden sample tree (10 entries) 1110 bytes.
