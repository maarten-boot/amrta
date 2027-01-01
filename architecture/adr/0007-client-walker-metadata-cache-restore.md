# ADR-0007 Client walker, metadata, cache and restore (M3)

Status: **accepted** (2027-01-01: user chose gitignore subset W-2, owner by name R-1, Pebble cache + parent fallback K-1, find/diff in M3 R-5; other items accepted as drafted).

Scope: Spec S-1 (walk, metadata), S-5.1/S-5.2 (client cache), S-9 (restore), ADR-0006 P-12
(grouped, parallel restore). The snapshot format (ADR-0005) already has fields for xattrs,
holes and hardlinks (`Entry.Xattrs`, `Holes`, `LinkID`, `LinkHead`), so M3 needs **no snapshot
format change**.

Steps: M3a walker rules · M3b metadata · M3c change-during-read · M3d client cache ·
M3e restore (metadata, partial, modes, dry-run) · M3f parallel grouped restore ·
M3g `find` / `diff` · crosscheck.

## W-1 Default skips (S-1.2)
- `/proc`, `/sys`, `/dev`, `/run`, `/tmp` are skipped when the walk *reaches* them. The mount
  point dir itself is kept as an empty dir (metadata only), so a restore of `/` recreates it.
- An explicit start point inside one of them (`amrta backup /run/foo`) is honoured: the user
  asked for it.
  The same holds for a start point inside an excluded dir or on another file system: the
  walker goes down to it through the skipped dir (which keeps only that path). Snapshots
  record every given start point, nested ones included.
- The repository dir and the client cache dir are always excluded (else backing up `/`
  would back up the repo into itself).

## W-2 Exclude patterns (S-1.2)
gitignore subset, matched against the absolute path of each entry:
- `--exclude PAT` (repeatable), `--exclude-file FILE` (one pattern per line, `#` comments).
- Pattern with a `/` at start or in the middle is anchored (to `/` for CLI patterns, to the
  dir of the ignore file for `.amrtaignore`); without a `/` it matches the basename at any
  depth. Trailing `/` = dirs only.
- `*` `?` `[...]` within one path component (`path.Match`), `**` = any number of components.
- `.amrtaignore` in a dir applies to that dir and below (`--ignore-file-name NAME` to change,
  empty to disable). The file itself is backed up.
- `--exclude-caches`: skip contents of dirs with a valid `CACHEDIR.TAG` (dir itself kept).
- No negation (`!`) in v1.
- Excluded dirs are not descended into.

## W-3 One file system (S-1.3)
On by default: an entry whose `st_dev` differs from its start point's is recorded as an empty
dir (the mount point) and not descended. `--cross-file-systems` to descend. Virtual
filesystems reached via `--cross-file-systems` still obey W-1.

## M-1 Xattrs and ACLs (S-1.5)
- `llistxattr` + `lgetxattr` on every entry (no follow), all namespaces the process can read:
  `user.*`, `security.*` (SELinux label, capabilities), `trusted.*` (root only),
  `system.posix_acl_access` / `system.posix_acl_default`.
- ACLs stored as their raw kernel xattr value (stable little-endian format,
  `posix_acl_xattr_header` version 2); no libacl, no text form.
- `ENOTSUP` on a filesystem = no xattrs, not an error. Other read errors: warning, entry kept
  without xattrs.
- Dep: `golang.org/x/sys/unix` (BSD-3, already indirect) becomes direct.

## M-2 Owner names
Names looked up at backup time from `/etc/passwd` / `/etc/group` via `os/user` (pure Go,
`CGO_ENABLED=0` reads the files; no NSS/LDAP), cached per uid/gid per run.

## M-3 Hardlinks (S-1.6)
- Regular files with `nlink > 1` tracked by `(dev, ino)` in the walker (single goroutine,
  deterministic order). First one in walk order = head (`LinkHead`, carries content); later
  ones = members (same `LinkID`, no content, `Size` of the file for `ls`). `LinkID` = first 8
  bytes of SHA-256(head path), next free value on a collision within the snapshot (changed
  in M3b from "numbered in walk order": a new link group would renumber all later groups and
  change their trees, breaking tree dedup).
- Dirs, symlinks and specials: hardlinks to non-files are not tracked (kernel forbids dir
  links; symlink/device links stored as separate entries).
- Head read fails → members are kept; restore reports them as errors ("link head missing").
- Restore: traversal order = walk order, so the head is always seen before its members. The
  runner keeps `LinkID → (restored path | head entry)`. Member: `link(head path, member
  path)`; if the head was not restored (partial restore, skipped), the first selected member
  gets the head's content and later members link to it.

## M-4 Sparse files (S-1.8)
- Detect only when `st_blocks * 512 < st_size` (cheap); then map data regions with
  `SEEK_DATA` / `SEEK_HOLE`. Holes = what the filesystem reports (block aligned).
- Each data region is chunked on its own (chunk boundaries at region edges). File key over
  data bytes only (as defined in ADR-0005).
- Zero runs in non-sparse files are data (stored, dedup makes them cheap); no zero detection.
- Restore: seek over holes, `ftruncate` to size at end (already in M2).

## M-5 Special files (S-1.9)
Devices restored with `mknod` when root, else skipped and counted (warning). Sockets never
restored. FIFOs restored (M2).

## C-1 Change during read (S-1.10)
- `fstat` after open and after last read: compare size, mtime, ctime. Changed → re-read, up
  to `--retries N` (default 3). Still changing: keep last read, warning `changed during
  read`, exit 1.
- Chunks of discarded attempts stay stored (harmless; GC in M6).

## C-2 Warnings vs errors (S-1.11, S-11.4)
`Result.Errors` (entry skipped) and `Result.Warnings` (entry stored, something lost:
xattrs, changed during read). Both → exit 1.

## K-1 Client cache (S-5.1, S-5.2)
- Pebble DB (no new dep), one per repo + client key + chunk mode/group: dir
  `$XDG_CACHE_HOME/amrta/<repo-id hex>-<first 8 bytes of client-id hex>-<full|shared>` (root: `/var/cache/amrta/…`),
  `--cache-dir`, `--no-cache`. Holds a `CACHEDIR.TAG`.
- Key: absolute path bytes. Value (CBOR, version byte): dev, ino, size, mtime ns, ctime ns,
  class, file key, chunk refs, holes.
- Hit = dev, ino, size, mtime, ctime all equal **and** all chunk IDs still present (one
  batched `Missing` per N files; the M4 server answers the same query, S-5.3). Hit: no open,
  no read.
- Racy mtime: an entry is not written when mtime ≥ backup start − 1 s (file may change again
  within the same timestamp tick).
- Updated as files finish; entries for paths not seen are pruned after a successful run.
  Entries outside the run's start points are pruned once unseen for 30 runs (`cache.KeepRuns`,
  Crosscheck I-4): a start point no longer backed up leaves nothing behind. One scan of all
  entries per run, ≈ 1.1 s per 1 M entries.
- Cache loss (S-5.2): on miss, look the path up in the **parent snapshot** (newest snapshot of
  this host whose paths cover the start point) and accept size + mtime + ctime equal (no
  inode there). Parent trees loaded lazily, per dir.
- Cache is local, rebuildable: versioned but not a frozen format (no golden).
- As built (M3d): the run generation advances on each successful `Prune`, so pruning works
  for several runs on one open cache. Hits are checked in batches (≤ 512 files / 8192 IDs)
  by one goroutine; a lost chunk sends the file to the readers. Parent = newest of the last
  20 own snapshots with the same hostname. `--no-cache` disables cache **and** parent (read
  every file); the cache base dir is still excluded from the backup (Crosscheck M-5). A cache that cannot be opened is a warning; the backup runs without it.

## R-1 Restore metadata (S-9.4)
Order per entry: create → content → owner (`lchown`, root only) → xattrs → mode → times.
Dirs: metadata after children. Owner: by name when the name resolves locally, else numeric;
`--numeric-owner` uses numbers only. Non-root: no chown, no warning. Xattr set failure
(`ENOTSUP`, `EPERM` for `security.*`/`trusted.*`): warning. As built (M3e): owner, xattr
and device failures are grouped into one warning per kind and cause ("xattr
security.selinux: operation not permitted (1234 entries, first shown)"), so a non-root
restore of an SELinux system does not print one line per file. Symlink times set with
`utimensat(AT_SYMLINK_NOFOLLOW)`. Entry errors name the snapshot path.

## R-2 Partial restore (S-9.2)
`restore SNAP --target DIR [--include PAT]... [--exclude PAT]...`, same syntax as W-2,
matched against the path inside the snapshot. Dirs on the way to a selected entry are
created with their metadata.

## R-3 Existing files and dry run (S-9.5)
`--overwrite` (replace), `--skip-existing`, `--only-changed` (skip when type, size and mtime
match). Exactly one, default = refuse: existing non-dirs are errors, existing dirs are entered
and their metadata left alone (changed from "refuse dirs too" after Crosscheck-2027-01-01-01 M-4:
a second partial restore into a target, or any restore to `/`, failed at the first parent).
Restore into `/` needs `--yes` or "yes" typed on a terminal (S-9.1); a dry run does not. Replacing removes the old entry first
and never writes through it (other hardlinks to it keep their content); a dir is never
replaced by a non-dir. `--skip-existing` leaves existing dirs' metadata alone; a skipped link
head becomes the link target for its members. `--dry-run`: walk and print the actions
(`--json` for scripts), write nothing, fetch no chunk data.

## R-4 Parallel restore with grouped fetch (ADR-0006 P-12)
- Planner (one goroutine) walks trees, creates dirs/links/specials, emits file jobs in
  batches (≤ 64 MiB chunk data or ≤ 512 files: every file of a batch is open until written).
- Per batch: unique chunk IDs → `Source.GetBatch(ids, fn)` delivers blobs **in storage
  order** (repo: sorted by pack, offset; one open per pack; M4 server: ranged reads). A chunk
  used several times in a batch is fetched and decrypted once.
- Decrypt + decompress + key check on `--workers` goroutines (default GOMAXPROCS); writes with
  `WriteAt`. File key checked through a per-file reorder buffer that feeds the hasher in
  chunk order.
- Dir metadata applied after all files below it finished (completion counters as in backup
  P-11).
- `Verify` uses the same path without writing.

## R-5 `find` and `diff` (S-9.6)
`find PAT [--snapshot S]...` (W-2 syntax, all snapshots by default) prints snapshot, path,
type, size, mtime. `diff A B` walks both trees, skips equal subtree IDs (tree dedup makes this
fast), prints `+`/`-`/`M` (content) / `m` (metadata only). Metadata compared: mode,
owner ids and names, mtime, xattrs, symlink target, rdev (not ctime/atime). A type change is
`-` then `+`; an added or removed dir lists its whole subtree. Package `internal/browse`.

## Consequences
- `backup.Options`, `restore.Options`, CLI flags grow; `restore.Source` gains `GetBatch`.
- No change to any frozen format; Formats.md unchanged.
- Tests need root for chown, devices, `trusted.*`: run in CI as root in a container job or
  skip with `t.Skip` when not root (decision in M3b).
