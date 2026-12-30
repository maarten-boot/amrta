# Conversation 2026-12-30

## Setup
- User gave project process rules: docs in `architecture/`, conversation log per day, Plan/Spec/TestCases, Changes.md, Handover.md + `/clear` at break points.
- Added: CI actions pinned to commit SHA (latest workable version; explain exceptions).
- Added: GUI/TUI white bg/black text, contrast ≥ 4.5:1, user-adjustable (interactive + config).
- Added: crosscheck procedure, Crosscheck-YYYY-MM-DD-nn.md files.
- Added: temp file tracking (`/tmp/amrta/`, TempFiles.md); docker image/volume tracking (DockerImages.md).
- Added: reminders for CI artifact cleanup (>14 days) and release cleanup (keep newest 2).
- Corrections confirmed: "an architecture/Plan.md"; "Pla.nmd" → Plan.md; "a frequent releases" → "frequent releases".
- Decisions: test file = `TestCases.md`; docs on `main`; Changes.md Keep-a-Changelog; temp dir `/tmp/amrta/`; project CLAUDE.md holds all rules; check cleanup at session start, after release, at crosscheck.
- Actions: `git init -b main`, created CLAUDE.md, .gitignore, architecture/* files, first commit.
- Waiting: user to describe the scenario.

## Scenario (user)
- Revive old incremental backup idea (orig. Perl, then Python).
- Walk tree from start point (often `/`), collect paths, attributes, file content.
- Split files in fixed blocks (4k/16k/64k); checksum file and blocks with two mathematically different hashes (was md5+sha1; now sha256 + another).
- Identity key: `[hash1, hash2, len]`; store/lookup by key.
- Per block: optional compress, optional encrypt, then send to storage server.
- Client and server keep DB of paths and hashes; only changed blocks sent after first backup.
- Unencrypted blocks shareable across clients (common OS binaries stored once).
- Claude: proposed corrections + open questions; awaiting confirmation.

## Decisions round 1 (user)
- Hashes: SHA-256 + BLAKE3.
- Linux first; skip /sys, /dev, /proc.
- History: Berkeley DB on server held everything incl. blocks (fast API).
- Transport now: REST API or SSH; S3-like storage an option (MinIO no longer an option).
- Storage must cost nothing extra: self-hosted on VM/hardware, recent Debian/Ubuntu/Rocky/Fedora.
- User asked: explain CDC, explain each open question, compare borg/restic/kopia (FOSS? support/lack).
- Claude: corrections "quesion"→question, "berkelydb"→Berkeley DB, "ub"→Ubuntu, "a option"→an option; noted Berkeley DB now AGPLv3.

## Decisions round 2 (user)
- CDC default; per-path encryption policy; Go; smart server.
- Name: amrta, Sanskrit, loosely "never-die".
- Privacy modes: "full privacy" (nothing shared with other clients) and "shared privacy" (encrypted on server, common data e.g. OS files dedups across clients).
- Adaptive block size by file type: already-compressed media → larger blocks, skip block compression.
- Claude: corrections loosly→loosely, ther→there, a additional→an additional, adaptible→adaptable; proposed content-based classification (magic bytes + compressibility probe) and repo-fixed chunk params per class so cross-client dedup holds.

## Spec v1 + Plan (user: "defaults ok", production quality)
- Defaults accepted: no plain mode; mark-and-sweep GC, retention 7/4/12; full Linux metadata; LMDB index + packs, SQLite admin; S3 v2; REST/HTTPS + SSH; restore full/partial/versions, FUSE v2; Ed25519 client keys; goal = usable production tool.
- Claude wrote full Spec.md (S-0..S-30), Plan.md (M0–M8, v2, open O-1..O-6), TestCases.md (T-1..T-112).
- Flagged O-1: LMDB needs CGO in Go; Pebble/bbolt alternatives, decide via M0 spike.
- User created empty GitHub repo https://github.com/maarten-boot/amrta ("a empty git" → "an empty git repo"); remote `origin` added; push pending user OK.

## Push + temp dir (user)
- Claude cannot push; gh read-only for verification. Claude shows commands, user runs them.
- Temp files relative to `./tmp` (replaces `/tmp/amrta/`); `/tmp/amrta` removed; `tmp/` git-ignored; CLAUDE.md, Spec S-0.5, TempFiles.md updated.
- User pushed; verified via gh: main, 4 commits, public, description set.

## Licence + O-1 benchmark
- User: usually MIT, adapts to dependencies, always fully open ("bit"→"but" confirmed).
- MIT LICENSE added; Spec S-20.10, Plan O-5 closed, TestCases T-113, CLAUDE.md licence rule.
- User: run index DB benchmark. Spike in ./tmp/dbbench (LMDB via PowerDNS/lmdb-go, Pebble v2, bbolt). Project dir is virtiofs → fsync timings not representative of server disk.
- Benchmark done (1M, 10M keys). ADR-0001 proposes Pebble. Awaiting user decision.
- User pushed e2a6996 (verified). User accepted Pebble; ADR-0001 accepted; Spec S-6.2, S-20.3 updated; ./tmp/dbbench removed.

## M0
- User pushed 1823127 (verified). Started M0.
- Looked up latest action releases + commit SHAs via gh (read-only): checkout v7.0.1, setup-go v7.1.0, golangci-lint-action v10.0.0 (golangci-lint v2.16.0).
- Non-action tools (govulncheck, go-licenses, gofumpt, golangci-lint) pinned as Go modules in tools/go.mod — verified by go.sum checksums, no commit-SHA form needed.
- govulncheck flagged stdlib go1.26.8 (local) → moved to go 1.27 / toolchain go1.27.5 (latest stable). Now clean.
- Skeleton CLI, version, exit codes; Makefile; lint config; CI; Dependabot; README. `make ci` all green locally.
- User pushed 77f2594. CI run 52792390046 green (checks, lint, test, security); Go 1.27.5 on runner; total coverage 84.2 % (cmd mains 0 %, cli 93.8 %, version 100 %).
- Error found: govulncheck pinned v1.1.4 — GitHub "latest release" of golang/vuln is stale; Go proxy latest is v1.11.0. Lesson: Go tools → check `go list -m <mod>@latest`, not GitHub releases. Other tools were latest.
- Dependabot PR #1 bumps x/vuln to v1.11.0 (tools only), its CI green. Merge by user.
- No artifacts, no releases → no cleanup needed.

## Crosscheck 01
- User pushed; merged PR #1. CI runs 52798110580, 52798243389 green.
- Crosscheck-2026-12-30-01: all tests pass; mismatches X-1..X-7; improvements I-1..I-5; fixes await user OK. Plan follow-ups + Handover updated.
- User pushed af0290e; approved all fixes. Applied X-1..X-6, README example, I-1 (persist-credentials false), I-2 (actionlint v1.7.12; zizmor skipped: not Go), I-3 (SECURITY.md). New T-115..T-117. `make ci` green locally (core coverage 94.1 %).
- User pushed 6399306. CI run 52805566819 green; new steps (actionlint, coverage gate, arm64 cross build, make lint) ran. 0 artifacts, 0 releases, no open PRs. M0 complete.

## M1a
- User pushed 1f296f7; start M1. Split M1 into M1a–M1e.
- internal/hash: Key [SHA-256, BLAKE3, len], lukechampine.com/blake3 v1.5.3 (MIT). Vectors pass; ~1.2 GB/s/core.
- internal/chunker: own FastCDC (gear from SHA-256 seed, normalized level 2) + fixed; goldens frozen; ≥95 % reuse after edits; 2.1 GB/s.
- Fuzz found ParseKey accepting uppercase hex → canonical lowercase only; regression corpus committed.
- Fuzz CI job added. Deps bumped to latest (cpuid v2.4.2, x/sys v0.51.0). ADR-0002 accepted. `make ci` green, core coverage 98.5 %.
- Open for user: O-8 classifier probe, O-9 serialization.

## M1b
- User pushed 9b02ee5 (CI 5/5 green incl. fuzz). Decisions: O-8 entropy, O-9 CBOR.
- internal/classify: magic list + integer fixed-point entropy (random 7.997, text 4.31 bits/byte); goldens.
- internal/compress: klauspost zstd v1.21.0, deterministic encoder, golden output, size-checked decode, fuzz.
- Finding: shared-mode block ID = BLAKE3(ciphertext) ⇒ compression must be byte-identical across clients ⇒ proposed Spec S-3.4 (zstd settings fixed per repo). Awaiting OK.
- CI job test-arm64 (ubuntu-24.04-arm) to check goldens on arm64. Spec S-2.3 (entropy), S-10.4 (CBOR) updated. ADR-0003.

## M1c start
- User pushed 8597fa6 (CI 6/6 green incl. test-arm64 → goldens match on arm64). Approved Spec S-3.4 (added; ADR-0003 accepted).
- ADR-0004 crypto design written (proposed): key hierarchy, key file slots, envelope v1, full/shared/meta modes, leaks. Open A-1..A-4 for user.

## M1c
- User pushed 6e771af; approved ADR-0004 with proposals (A-1 64 MiB, A-2 derived identity, A-3 server-wide + optional GS, A-4 ID in AAD).
- internal/crypt: keys.go (HKDF subkeys, Ed25519), envelope.go (v1 header, full/shared/meta, VerifyShared), keyfile.go (CBOR, Argon2id + recovery slots with checksum, bounded params).
- Goldens cross-checked with independent Python HKDF/HMAC/Ed25519: match. Coverage 94.7 %; fuzz clean. Unlock 0.23 s; SealFull ~415 MB/s/core.
- Deps: x/crypto v0.62.0, fxamacker/cbor v2.10.0. All licences permissive; Plan M7: ship third-party notices.

## M1d
- User pushed c1b7a16 (CI 6/6 green; crypto goldens match on arm64). Continue M1d.
- internal/format: Config, Tree/Entry (bytes for names), Snapshot, RefList; deterministic CBOR.
- Findings fixed during work: zero fields still encoded with omitempty (136 → 26 bytes with omitzero); file key with zero hashes passed validation; decoder accepted non-canonical forms → canonical-only decoding (re-encode must match).
- Consequence documented (ADR-0005): any new field ⇒ new object version.
- M1 complete locally. Crosscheck suggested.
