# Test cases — amrta

Format: `T-n → S-x.y` — description — level (unit/int/e2e/sys) — status.
All pending until code exists.

## Process
- T-1 → S-0.1 — every `uses:` in `.github/workflows/*` is 40-char SHA + version comment — `scripts/check-pinned-actions.sh` (CI job checks) — **pass** (local; negative case verified)
- T-2 → S-0.3 — every UI colour pair ≥ 4.5:1 — unit — pending (v2 TUI)
- T-3 → S-0.4 — contrast presets from config and interactively — unit — pending (v2)

## CLI skeleton
- T-114 → S-11.4 — `--version` exit 0; no args / unknown command / bad flag exit 3; `-h` exit 0 — `TestRun` (cli) — **pass**

- T-117 → S-0.1 — workflows pass actionlint — `make actionlint`, CI — **pass**

## Formats (S-10.4, ADR-0005)
- T-120 → S-10.4 — tree round trip, deterministic re-encoding, non-UTF-8 names preserved — `TestTreeRoundTrip` — **pass**
- T-121 → S-10.4 — encoding frozen (golden) — `TestGolden` (format) — **pass**
- T-122 → S-10.4 — non-canonical input (explicit zeros, unknown fields), wrong type, future version, garbage, oversize rejected; fuzz: accepted ⇒ canonical — `TestCrossTypeAndVersion`, `FuzzUnmarshal` — **pass**
- T-123 → S-1.4–S-1.9 — entry consistency rules (names, type-specific fields, sizes vs chunks/holes, hardlink head/members, xattr order) — `TestEntryValidation`, `TestTreeValidation` — **pass**
- T-124 → S-2.4, S-3.4 — repo config round trip and validation — `TestConfig` — **pass**
- T-125 → S-8.5 — snapshot and reflist round trip, sort/dedup, validation — `TestSnapshot`, `TestRefList` — **pass**
- T-126 → S-10.3 — plain objects (config, ref list) with a bit flip in a pack are rejected by the per-blob BLAKE3 checksum — `TestCheckDetectsDamage` (repo), `TestReadRecordErrors` (pack) — **pass**

## Storage (ADR-0006)
- T-130 → S-20.4 — append-style seal/open keep dst prefix, match allocating forms, fewer allocations; tamper rejected — `TestAppendAPIs`, `BenchmarkSealFullTo64K` — **pass**
- T-131 → S-6.3, S-10.3 — pack round trip; any bit flip in header/record/blob detected; truncated tail cut at last good record — `TestRoundTrip`, `TestBitFlips`, `TestTruncated`, `TestReadRecordErrors`, `TestWriterErrors`, `TestWriteFailure`, `TestParseHeader`, `FuzzScan` (pack) — **pass**
- T-132 → S-0.7 — pack and index value layouts frozen (golden F-12, F-13) — `TestGolden` (pack), `TestValueLayout` (index) — **pass**
- T-133 → S-6.2 — index commit/get/missing, persistence, pack numbers, snapshot refs, corrupt values and foreign versions rejected — `TestCommitGetMissing`, `TestSnapshots`, `TestOpenErrors`, `TestCorruptValues` (index); `TestPutGet`, `TestSnapshots`, `TestConcurrentPut` (repo) — **pass**
- T-134 → S-6.9 — crash between pack rename and index commit: pack re-indexed on open; files in tmp/ removed; damaged orphan left with warning — `TestCrashRecovery`, `TestCheckProblems` (repo) — **pass**
- T-135 → S-6.3 — pack rotation at target size; data and meta in separate packs — `TestRotation`, `TestPutGet` (repo) — **pass**
- T-136 → S-10.3 — config file checksum mismatch refused — `TestConfigChecksum` (repo) — **pass**
- T-140 → S-4.6, ADR-0006 P-7 — repo Put refuses poisoned shared chunks, wrong envelope modes, garbage; one process per repo (lock) — `TestPutValidation`, `TestLockAndErrors` (repo) — **pass**
- T-137 → S-2.1, S-5.3 — local backup (full and shared mode); second run stores no new chunk and keeps the start point's tree ID; snapshot refs carry RefList — `TestBackupRestore` (backup) — **pass**
- T-138 → S-9.1, S-4.7, S-1.8 — restore of files/dirs/symlinks/FIFOs byte-identical with mode and mtime (incl. setuid, read-only dirs, non-UTF-8 names); sparse holes; devices/sockets skipped; overwrite refused unless asked; verify without writing — `TestBackupRestore`, `TestRestoreOverwrite` (backup), `TestSparseAndSpecials`, `TestIntegrityErrors`, `TestHelpers` (restore) — **pass**
- T-141 → S-4.4, S-10.3 — meta objects: compressed/uncompressed round trip, stable ID, wrong key/ID/length prefix rejected — `TestMetaRoundTrip`, `TestMetaErrors`, `TestPlainID` (object) — **pass**
- T-142 → S-1.1 — several start points: intermediate dirs with metadata, siblings excluded, nested start points folded — `TestMultiplePaths` (backup) — **pass**
- T-143 → ADR-0006 P-11 — bad options rejected; cancellation stops the run without a snapshot; race detector clean — `TestOptionsAndCancel` (backup), `make race` — **pass**
- T-144 → ADR-0006 P-14, S-8.5 — plain object ID = BLAKE3 of bytes enforced; snapshot ref needs stored snapshot and RefList; pack file handle cache closes evicted handles after last use — `TestPutValidation`, `TestSnapshots`, `TestFileCache` (repo) — **pass**
- T-139 → S-11.1, S-11.5, S-4.8 — CLI init/key (show, add-passphrase, recover)/backup (full, shared, tags, JSON)/snapshots/ls/restore (overwrite)/check (--read-data, damage) end to end on a temp repo — `TestEndToEnd`, `TestCheckDetectsDamage`, `TestHelpers` (clientcmd) — **pass**

## Examples and registry
- T-127 → S-10.4, S-2.1, S-2.5, S-4.5, S-1.2 — `Example*` functions for hash, chunker, classify, compress, crypt, format, match compile and match their `// Output:` — `ExampleSum`, `ExampleHasher`, `ExampleNew`, `ExampleNewFixed`, `ExampleClassify`, `ExampleCompressor`, `ExampleKeys_SealFull`, `ExampleSealShared`, `ExampleKeyFile`, `ExampleMarshal`, `ExampleParseAll`, `ExampleReadFrom` — **pass**
- T-128 → S-0.7 — every golden in `architecture/Formats.md` names an existing test; nightly fuzz job runs 5 min per target — `scripts/check-formats.sh`, CI job `fuzz-nightly` — **pass** (registry check); nightly pending first scheduled run

## Walk / metadata
- T-10 → S-1.2 — `/proc`,`/sys`,`/dev`,`/run`,`/tmp` never entered; custom excludes honoured — int
- T-11 → S-1.3 — mount inside tree not crossed by default — sys (loop mount)
- T-12 → S-1.5 — xattrs + ACL + SELinux label round-trip — sys (root)
- T-13 → S-1.6 — hardlink group restored as links, data stored once — int
- T-14 → S-1.8 — sparse 1 GiB file with 4 KiB data: stored ≈ 4 KiB, restored sparse — int
- T-15 → S-1.9 — FIFO/device metadata round-trip — sys (root)
- T-16 → S-1.10 — file growing during read: retry then warning, exit 1 — int
- T-17 → S-1.11 — unreadable file / missing start point: reported, backup continues, snapshot valid (exit code in M2d) — `TestUnreadable` (backup) — **pass** (library)

## Chunking / identity
- T-20 → S-2.1 — insert 1 byte at start of 10 MiB file: ≥ 95 % chunks reused — `TestShiftResistance` — **pass**
- T-21 → S-2.1 — chunk sizes within min/max; deterministic across runs/machines (test vectors) — `TestBoundsAndAverage`, `TestReaderIndependence`, `TestReaderErrors`, `TestGolden`, `FuzzChunker` — **pass**
- T-22 → S-2.3 — JPEG/zip/random → `compressed`; text/binary ELF → `default`; misnamed file classified by content — `TestClassify`, `TestClassString`, `TestEntropy`, `TestEntropyGolden`, `TestLog2fp`, `FuzzClassify` (unit) — **pass**
- T-23 → S-2.4 — two clients same file → identical chunk list — int
- T-24 → S-2.5 — key matches reference SHA-256/BLAKE3 vectors — `TestSumVectors`, `TestHasherMatchesSum` — **pass**
- T-25 → S-2.7 — empty file zero chunks; tiny file one chunk — `TestSmallInputs` — **pass**

- T-26 → S-2.5 — key binary/text round trip, canonical lowercase only — `TestBinaryRoundTrip`, `TestStringRoundTrip`, `TestCompare`, `FuzzParseKey` — **pass**
- T-27 → S-2.2 — fixed chunker sizes; invalid params rejected — `TestFixed`, `TestValidate` — **pass**

## Compression
- T-30 → S-3.2 — class `compressed` never zstd'd; incompressible chunk stored raw — `TestIncompressible` (unit); class `compressed` skip enforced in pipeline (M2) — **pass**
- T-32 → S-2.3 — entropy/classification identical on amd64 and arm64 (goldens) — CI job `test-arm64` — **pass** (run on 8597fa6)
- T-33 → S-3.1, S-4.6 — zstd output deterministic (golden, concurrent) — `TestGolden`, `TestDeterministicConcurrent` — **pass**
- T-34 → S-3 — zstd round trip; size mismatch, corruption, unknown algorithm rejected; fuzz — `TestRoundTrip`, `TestErrors`, `FuzzRoundTrip`, `FuzzDecompress` — **pass**
- T-31 → S-3.3 — pipeline order compress→encrypt asserted — unit

## Privacy / crypto
- T-40 → S-4.1 — full mode: same file two clients → different block IDs, no dedup — int
- T-41 → S-4.1 — shared mode: same file two clients → same block ID, stored once — int
- T-42 → S-4.2 — default policy: `/usr/bin/x` shared, `/etc/shadow` full — unit
- T-43 → S-4.4 — server storage contains no plaintext path names (grep packs/DB) — int
- T-44 → S-4.6 — upload with ID ≠ BLAKE3(ciphertext) rejected — `TestVerifyShared` (unit; server integration in M4) — **pass**
- T-45 → S-4.7 — tampered chunk on server → restore/verify report integrity error; wrong key cannot open snapshot — `TestTamperedChunk` (backup) — **pass**
- T-46 → S-4.8 — wrong passphrase rejected; recovery key restores access — `TestKeyFile`, `TestKeyFileTamper`, `TestKeyFileValidation`, `FuzzUnmarshalKeyFile` (unit) — **pass**
- T-47 → S-4.5 — AEAD test vectors; nonce uniqueness in full mode — `TestFullRoundTrip` (random nonce), `TestParseHeader`, `FuzzOpen` (unit) — **pass**

- T-48 → S-4.1 — full-mode IDs differ per client; shared IDs identical across clients, differ per group secret — `TestFullIDsPerClient`, `TestSharedDeterministic` (unit; T-40/T-41 integration in M5) — **pass**
- T-49 → S-4.7, ADR-0004 A-4 — any bit flip or block swap fails to open — `TestFullTamper`, `TestMeta` — **pass**
- T-129 → ADR-0004, S-4.10 — subkey derivation deterministic, subkeys distinct; derivation labels / IDs frozen (golden, cross-checked with independent Python HKDF/HMAC/Ed25519) — `TestDerive`, `TestGolden` (crypt) — **pass**

## Client state
- T-50 → S-5.1 — second backup of unchanged tree reads zero file bytes — int
- T-51 → S-5.2 — delete cache: backup still correct, no re-upload — int
- T-52 → S-5.3 — only missing blocks uploaded (byte counter) — int

## Server
- T-60 → S-6.3/S-6.9 — kill -9 during upload loop ×100: `check` clean, no dangling index — sys
- T-61 → S-6.6 — client B cannot download A's full-mode blocks or snapshot — int
- T-62 → S-6.8 — 20 concurrent client backups: all snapshots valid — int

## Transport / auth
- T-70 → S-7.1 — TLS < 1.3 refused — int
- T-71 → S-7.2 — backup via SSH stdio equals backup via HTTPS — int
- T-72 → S-7.3 — unregistered key rejected — int
- T-73 → S-7.4 — network cut mid-backup, rerun: no resend of stored blocks — int

## Retention / GC
- T-80 → S-8.1 — policy 7/4/12 over simulated 2 years keeps expected set — unit
- T-81 → S-8.3 — block shared by A and B survives A's forget+GC; freed after B's — int
- T-82 → S-8.4 — repack during concurrent backup: no data loss — int

## Restore
- T-90 → S-9.1/S-9.4 — full restore tree identical (content + metadata diff tool) — sys
- T-91 → S-9.2 — partial restore by glob — int
- T-92 → S-9.5 — dry-run changes nothing — int
- T-93 → S-9.6 — diff between snapshots lists added/changed/removed — int

## Verify / CLI / ops
- T-100 → S-10.1 — corrupted pack byte, missing pack file, index/pack mismatch, unindexed file detected by `check` — `TestCheckDetectsDamage`, `TestCheckProblems` (repo; server command in M4) — **pass**
- T-101 → S-11.4 — exit codes 0/1/2/3 per scenario (version, help, usage errors, partial backup, wrong passphrase, missing repo/snapshot) — `TestExitCodes` (clientcmd) — **pass**
- T-102 → S-12.1 — packages install + service starts on Debian/Ubuntu/Rocky/Fedora — sys
- T-103 → S-12.5 — server runs on SELinux enforcing without denials — sys

## Non-functional
- T-110 → S-20.4 — throughput benchmarks meet targets — `BenchmarkBackup`, `BenchmarkCDC`, `BenchmarkClassify`, `BenchmarkCompress`, `BenchmarkSum`, `BenchmarkSealFull64K`, `BenchmarkSealFullTo64K`, `BenchmarkMissing`, `BenchmarkUnlockDefault`, `tmp/_benchprof`, CLI runs; see `architecture/Benchmarks.md` (M2e: ≈ 170 MiB/s projected on 4 cores for mixed data, loaded host) — partial, re-run on idle host
- T-145 → S-20.6 — chunker with a reused (dirty) buffer cuts identically — `TestNewBuffered` (chunker) — **pass**
- T-146 → S-3.4 — parallel zstd calls produce the same bytes as sequential ones — `TestConcurrentDeterministic` (compress) — **pass**
- T-147 → S-9.3 — snapshot by latest, hex prefix, date and date/time; bad forms rejected — `TestPickSnapshot`, `TestEndToEnd` (clientcmd) — **pass**
- T-148 → S-10.2 — `--read-data-subset`: only selected chunks, stable across runs, file key skipped when partial, 0/100 = all — `TestVerifySubset` (restore), `TestEndToEnd` (clientcmd) — **pass**
- T-149 → S-0.8 — version string contains name, version, commit, platform — `TestString` (version) — **pass**
- T-150 → S-3.1 — default zstd level 1, level 1 and 3 outputs pinned — `TestGolden` (compress, F-6/F-14), `TestConfig` (format) — **pass**
- T-151 → S-1.2, S-9.2 — pattern syntax (gitignore subset, ADR-0007 W-2): anchoring, basename, `**`, dir-only, escapes, errors, `MayMatchBelow`; fuzz `FuzzParseMatch` — `TestMatch`, `TestParseSkipAndErrors`, `TestMayMatchBelow`, `TestSetAndReadFrom` (match) — **pass**
- T-152 → S-1.2 — backup excludes, `.amrtaignore` (anchored to its dir), `CACHEDIR.TAG`, skip paths, start points never excluded; bad ignore file → entry error — `TestExcludes`, `TestBadIgnoreFile` (backup) — **pass**
- T-153 → S-1.2, S-1.3 — default skips kept as empty dirs, honoured as start points; one file system, `--cross-file-systems` — `TestDefaultSkips` (backup), `TestDescend` (backup, internal) — **pass**
- T-154 → S-1.2 — CLI `--exclude`, `--exclude-file`, `--ignore-file-name`, repo inside start point skipped, bad pattern exit 3 — `TestBackupExcludes` (clientcmd) — **pass**
- T-155 → S-1.5 — xattrs (incl. > 256-byte value) and POSIX ACL recorded raw and sorted; symlinks not followed; fs without xattrs quiet — `TestXattrs` (skips without user xattrs), `TestNoXattrSupportIsQuiet` (backup) — **pass** / skip on fuseblk
- T-156 → S-1.4 — owner and group names recorded with uid/gid — `TestOwnerNames` (backup) — **pass**
- T-157 → S-1.6 — hardlinks: head carries content, members share link ID without content; IDs and unrelated trees stable when a group is added — `TestHardlinks` (backup) — **pass**
- T-158 → S-1.8 — sparse: holes recorded not read, all-hole file, data regions only — `TestSparse` (backup) — **pass**
- T-159 → S-1.10, S-1.11 — file changing during read re-read until stable; gives up after `Retries` with warning; negative = one read — `TestChangeDuringReadRetry`, `TestChangeDuringReadGiveUp` (backup) — **pass**
- T-160 → S-5.1, S-5.2 — cache: lookup/match, generations, prune only below roots, garbage values, version wipe, CACHEDIR.TAG — `TestCache`, `TestOpenError` (cache) — **pass**
- T-161 → S-5.1 — unchanged files not read, same trees; changed file read; deleted file pruned; racy-mtime files never cached — `TestCacheSkipsUnchanged`, `TestCacheRacyMtime` (backup) — **pass**
- T-162 → S-5.1, S-5.3 — cache hit with a lost chunk is read again — `TestCacheChunkGone` (backup) — **pass**
- T-163 → S-5.2 — parent snapshot supplies unchanged files without cache; other chunk mode or bad parent → read — `TestParentFallback` (backup) — **pass**
- T-164 → S-5.1, S-5.2, S-1.2 — CLI: cache used, parent with empty cache, `--no-cache`, unusable cache dir = warning; cache dir never backed up (also with `--no-cache`) — `TestBackupCache`, `TestCacheDirNeverBackedUp` (clientcmd) — **pass**
- T-165 → S-1.6, S-9.4 — hardlinks restored as links (same inode); symlink mtime — `TestRestoreHardlinks` (backup) — **pass**
- T-166 → S-9.2 — partial restore: include/exclude by snapshot path, ancestor dirs with metadata, member without head gets content — `TestRestorePartial` (backup) — **pass**
- T-167 → S-9.5 — existing: refuse (non-dirs only; dirs entered, also by a 2nd partial restore), skip, only-changed, overwrite; no write-through to hardlinks; dir never replaced by file; error names the snapshot path only (`restore.ErrExists`), CLI prints one flag hint — `TestRestoreExisting`, `TestRestorePartial`, `TestRestoreFlags` (backup, clientcmd) — **pass**
- T-168 → S-9.5 — dry run: actions listed, target not created, no chunk fetched — `TestRestoreDryRun` (backup) — **pass**
- T-169 → S-1.5, S-9.4 — xattrs restored on files and dirs — `TestRestoreXattrs` (backup; skips without user xattrs) — skip on fuseblk
- T-170 → S-1.8 — sparse file restored sparse, same content — `TestRestoreSparse` (backup) — **pass**
- T-171 → S-9.4 — owner by name / number / `--numeric-owner`; fake root: chown, grouped owner warning, mknod error; devices without root = warning — `TestOwners`, `TestFakeRootOwnerAndDevices`, `TestFailuresSummary`, `TestSparseAndSpecials` (restore) — **pass**
- T-172 → S-9.2, S-9.5 — CLI `restore -i/-e/-n`, `--json` dry run, existing flags mutually exclusive, bad pattern exit 3 — `TestRestoreFlags` (clientcmd) — **pass**
- T-173 → S-9.1 — `Repo.GetBatch`: all blobs in storage order, missing IDs reported, fn error stops — `TestGetBatch` (repo) — **pass**
- T-174 → S-9.1, S-4.7 — parallel restore: out-of-order delivery, many batches, repeated chunks, wrong file key caught, cancel, dropped block — `TestPipelineOutOfOrder`, `TestPipelineCancel`, `TestPipelineDroppedBlock` (restore), race detector — **pass**
- T-175 → S-9.6 — find: pattern match, pruned walk, fn error, bad root — `TestFind` (browse) — **pass**
- T-176 → S-9.6 — diff: added/removed (with subtree), content, metadata, type change; equal subtree not loaded; self-diff empty — `TestDiff` (browse) — **pass**
- T-177 → S-9.6 — CLI `find` (all snapshots, `-s`, `--json`), `diff` (text summary, `--json`), errors — `TestFindDiff` (clientcmd) — **pass**
- T-178 → S-9.1 — restore into `/`: usage error without `--yes` and without a terminal; dry run allowed; prompt accepts only "yes" — `TestRestoreRootConfirm` (clientcmd) — **pass**
- T-179 → S-5.3 — backup dedup check batched: many chunks per `Missing` call, recent IDs not asked again (≤ 2 asks per ID with the recent-ID cache), duplicates in a batch stored once; batch size 1 still correct — `TestMissingBatched` (backup) — **pass**
- T-180 → S-5.1 — cache prune: entries outside the current roots survive `KeepRuns` unseen runs (also across reopen), then go; undecodable entries go at the next prune; scan cost `BenchmarkPrune` — `TestPruneOld`, `BenchmarkPrune` (cache) — **pass**
- T-181 → S-8.5 — RefPart / RefList v2: round trip, validation (snapshot, empty, unsorted, duplicate, > 2^18 IDs, count bounds, zero part ID), goldens F-15/F-16, cross-type, fuzz — `TestRefPartAndList`, `TestGolden`, `TestCrossTypeAndVersion`, `FuzzUnmarshal` (format) — **pass**
- T-182 → S-8.5, S-20.9 — RefList v1 still read (Inline), walked, not marshaled again; unsorted v1 and v3 refused — `TestRefListV1` (format) — **pass**
- T-183 → S-8.5 — `WalkRefList` refuses missing part, part under wrong ID, other snapshot, wrong order, overlap, wrong count, bad part bytes; passes fn errors — `TestWalkRefList` (format) — **pass**
- T-184 → S-8.5, S-20.6 — on-disk ID set: spills to runs, merges with dedup into full ordered parts, verifies, run dir removed on Close; small set without spill — `TestWriteSplit`, `TestWriteSmall` (refset) — **pass**
- T-185 → S-8.5 — `refset.Verify`: missing block, other snapshot, absent list, wrong type, tampered list — `TestVerifyErrors` (refset) — **pass**
- T-186 → S-20.6 — run dirs: stale dirs of dead PIDs removed, live and foreign kept; unusable base falls back to `$TMPDIR`; spill error fails Write, Close cleans up — `TestRunDirs`, `TestSpillError` (refset) — **pass**
- T-187 → S-8.5, S-20.6 — backup writes a multi-part RefList that verifies against the repo; no run files after success or cancellation — `TestRefListParts` (backup) — **pass**
- T-188 → S-8.5 — CLI `check` verifies every RefList ("checked N reflists: 0 problems"); run dirs in the cache base removed — `TestEndToEnd` (clientcmd) — **pass**
- T-111 → S-20.6 — client RSS < 512 MiB for 10 M files — bench
- T-113 → S-20.10 — go-licenses: no GPL/AGPL/unknown deps; SPDX header in every .go file — `make licenses`, `scripts/check-spdx.sh` — **pass** (local)
- T-115 → S-20.8 — core (`internal/...`) coverage ≥ 85 % — `scripts/check-coverage.sh`, CI — **pass**
- T-116 → S-20.1 — compiles for amd64 + arm64 — `make cross`, CI — **pass**
- T-112 → S-20.8 — coverage ≥ 85 % core; fuzz runs in CI — CI
