# Handover — 2027-01-01 (M3 done, crosscheck 2027-01-01-01 fixes applied)

## State
- M3 done, steps M3a–M3g, one commit each (6fbf025 … d3038b7), pushed up to 6b6445d; CI green
  (run 53148007467). Crosscheck commit local, not pushed.
- Design: ADR-0007 (accepted; "as built" notes added per step).
- `make ci` green, core coverage 87.3 %, race clean, 14 goldens (no format change in M3).
- New packages: `internal/match` (gitignore-subset patterns), `internal/cache` (Pebble client
  cache), `internal/browse` (find/diff). Restore split: `restore/{restore,plan,meta,file}.go`.
- CLI additions: backup `-e/--exclude`, `--exclude-file`, `--ignore-file-name`,
  `--exclude-caches`, `-x/--cross-file-systems`, `--retries`, `--cache-dir`, `--no-cache`;
  restore `-i/-e`, `-n/--dry-run`, `--overwrite|--skip-existing|--only-changed`,
  `--numeric-owner`; new `find`, `diff`.

## Waiting on user
- Push (I-3..I-7 commits).
- ADR-0008 implemented (9be9403, T-181..T-188). Left: step 4 timed re-measure at 1 M and 2.5 M
  files with `tmp/_memprof` (tree ready in `~/amrta-m1`). **Timing runs need the user's OK first**
  (shared VM; they may pause other projects). Memory at 1 M already re-checked: 322 → 182 MiB live.
- Then: chunk-buffer accounting, soft memory limit, tree blob limit check, cache path slower than
  parent fallback. Suggestions I-1, I-2 still open. Harness `tmp/_memprof` kept for re-check.
- Done from Crosscheck-2027-01-01-01 §5: I-3 (batched
  `Missing` in backup workers, T-179). I-4 done (cache entries outside roots pruned after 30
  unseen runs, T-180). I-5 done (restore "exists" errors: snapshot path only, CLI hint). I-6 done (README: excludes per run). I-7 done (1 M files: incremental 14 s).
- Xattr tests (T-155, T-169) skip locally (`./tmp` fuseblk); they ran on CI (coverage evidence).
- Still open from M2: S-20.4 idle-host benchmark, GitHub settings, O-2/O-3/O-4.
- Root-only paths (chown, mknod, `trusted.*`) tested only with faked euid; decide: CI container
  job as root, or keep fake-root tests.

## Next
- Crosscheck fixes done (M-1..M-7, match examples). Restore default now enters existing dirs;
  restore into `/` asks (`--yes`).
- Then M4 (server) needs O-2, O-3 answered; batch the per-chunk Missing first (I-3).
- Confirm incremental S-20.4 with a real 1 M-file tree (20 k files: 1.5 s → ≈ 75 s extrapolated).

## Run / test
- `make ci` (TMPDIR=./tmp, -p=2). Race: `TMPDIR=$PWD/tmp CGO_ENABLED=1 go test -race ./internal/...`.
- CLI tests set `XDG_CACHE_HOME` into the test dir (never touch `~/.cache`).
- Bench dataset `tmp/bench` (1.1 GiB, kept); results in Benchmarks.md.

## Gotchas
- Test wrappers around `*repo.Repo` must **not embed** it: the promoted `GetBatch` bypasses an
  overridden `Get` (restore type-asserts `BatchSource`).
- Cache generation advances on `Prune`; an entry is only cached outside the racy window
  (mtime/ctime ≥ start − 1 s are not cached) — tests use `Options.Now = later`.
- Hardlink `LinkID` = hash of head path (not a counter): keeps unrelated trees stable.
- Nested start points are recorded in the snapshot and override excludes/skips/fs boundary.
- Restore warnings (owner, xattr, device) are grouped per kind+cause; exit 1.
- Pebble locks dir → one process per repo (and per cache dir).

## Read first
CLAUDE.md, architecture/Crosscheck-2027-01-01-01.md, Plan.md (M3 section), adr/0007, Spec.md S-1/S-5/S-9, TestCases T-151–T-177,
Benchmarks.md (top entry).

## Gotcha: virtiofs
`./tmp` is on a virtiofs share (reported as fuseblk). The host daemon holds a file handle per cached
inode: ≈ 660 k new files exhaust it and then **every** new open on the share fails with EMFILE until
the files are deleted. Large file-count runs go to local ext4 (user OK per run), e.g. `~/amrta-m1`.
