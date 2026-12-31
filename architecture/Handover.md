# Handover — 2026-12-31 (end of M2)

## State
- M2 done (local end-to-end): pack/index/repo, backup pipeline, restore/verify, kong CLI, perf pass.
- Last commits (local, not pushed): f1dbf66 (M2e perf), plus crosscheck docs commit.
- Crosscheck-2026-12-31-02: 107/107 tests pass, `make ci` green, coverage 88.6 %.

## Waiting on user
- Push.
- OK on crosscheck mismatches M-1..M-6 (architecture/Crosscheck-2026-12-31-02.md §2).
- Decision S-20.4 levers: zstd level 1 vs 3 default; single-pass file key (format change → ADR).
- GitHub settings: private vulnerability reporting, branch protection.
- Open questions O-2, O-3, O-4 before M4/M5.

## Next
- M3 (walker rules, xattrs/ACLs, hardlinks, sparse, client cache, restore modes, parallel restore) incl. accepted M-items.

## Run / test
- `make ci` (exports TMPDIR=./tmp, -p=2). Manual: `TMPDIR=$PWD/tmp go test -race ./internal/...`.
- Benchmark: dataset `tmp/bench` (regen: `cd tmp/benchgen && go run . ../bench`); profile:
  `GOMAXPROCS=4 READERS=2 go run ./tmp/_benchprof $PWD/tmp/bench $PWD/tmp/benchrepo $PWD/tmp/prof`.
  Delete `tmp/benchrepo` between runs. Results: architecture/Benchmarks.md.

## Gotchas
- Repo: background sealer + per-pack async writer; `Put` does index lookup outside `mu`, re-checks via `commitGen`. `shut` atomic guards use after Close.
- Pebble locks dir even read-only → one process per repo.
- Restored 0555 dirs: tests use `writable()` cleanup helper.
- tmp dirs named with leading `_` are ignored by `./...`.

## Read first
CLAUDE.md, architecture/Plan.md, Spec.md, adr/0006, Crosscheck-2026-12-31-02.md, Benchmarks.md.
