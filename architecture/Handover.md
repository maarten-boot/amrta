# Handover — 2027-01-01 (M3 implemented, crosscheck pending)

## State
- M3 done locally, steps M3a–M3g, one commit each (6fbf025 … d3038b7), on `main`, **not pushed**
  (origin is at 77d2f26; e1baccc + 7 M3 commits ahead).
- Design: ADR-0007 (accepted; "as built" notes added per step).
- `make ci` green, core coverage 87.3 %, race clean, 14 goldens (no format change in M3).
- New packages: `internal/match` (gitignore-subset patterns), `internal/cache` (Pebble client
  cache), `internal/browse` (find/diff). Restore split: `restore/{restore,plan,meta,file}.go`.
- CLI additions: backup `-e/--exclude`, `--exclude-file`, `--ignore-file-name`,
  `--exclude-caches`, `-x/--cross-file-systems`, `--retries`, `--cache-dir`, `--no-cache`;
  restore `-i/-e`, `-n/--dry-run`, `--overwrite|--skip-existing|--only-changed`,
  `--numeric-owner`; new `find`, `diff`.

## Waiting on user
- Push (`git push origin main`).
- M3 crosscheck (CLAUDE.md procedure) before anything else.
- Xattr tests (T-155, T-169) **skip locally**: `./tmp` is fuseblk without xattr support. Need a run
  on an xattr-capable fs: GitHub CI (ext4) after push, or user OK to point TMPDIR elsewhere once.
- Still open from M2: S-20.4 idle-host benchmark, GitHub settings, O-2/O-3/O-4.
- Root-only paths (chown, mknod, `trusted.*`) tested only with faked euid; decide: CI container
  job as root, or keep fake-root tests.

## Next
- Crosscheck M3 → fixes → Plan/Handover. Then M4 (server) needs O-2, O-3 answered.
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
CLAUDE.md, architecture/Plan.md (M3 section), adr/0007, Spec.md S-1/S-5/S-9, TestCases T-151–T-177,
Benchmarks.md (top entry).
