# Temp files — amrta

Root: `./tmp/` (project root, git-ignored)

| Path | Purpose | Created | Status |
|------|---------|---------|--------|
| /tmp/amrta/ | old root temp dir | 2026-12-30 | removed |
| ./tmp/ | root temp dir | 2026-12-30 | in use |
| ./tmp/cover.out | coverage profile (`make cover`), regenerated | 2026-12-30 | transient |
| ./tmp/cover-core.out | core coverage gate, deleted by script | 2026-12-30 | transient |
| ./tmp/pincheck/ | negative test of pin checker | 2026-12-30 | removed |
| internal/*/testdata/fuzz/ | fuzz regression corpus — committed, not temp | 2026-12-30 | kept |
| ./bin/ | build output (git-ignored), `make clean` | 2026-12-30 | transient |
| ~/go/pkg/mod (golang.org/toolchain@go1.27.5) | Go toolchain auto-download | 2026-12-30 | Go cache, not project temp |
| ./tmp/dbbench/ | O-1 index engine benchmark spike | 2026-12-30 | removed (code kept in architecture/adr/) |
| ./tmp/Test*/, ./tmp/go-build*/ | `t.TempDir()` dirs and go work dirs via `TMPDIR` (Makefile); removed by `go test` | 2026-12-31 | transient |
| ./tmp/bench/ | 1.1 GiB benchmark dataset (M2e) | 2026-12-31 | kept for re-run on idle host (ask before delete) |
| ./tmp/benchgen/ | dataset generator (own go.mod) | 2026-12-31 | kept |
| ./tmp/_benchprof/ | profiling harness (`_` keeps it out of ./...) | 2026-12-31 | kept |
| ./tmp/benchrepo, benchkey, benchpw, prof/ | benchmark repo, key, profiles | 2026-12-31 | removed |
| ./tmp/e2e/ | manual CLI test (M2d) | 2026-12-31 | removed |
| ./tmp/rbench/ | M3f restore/incremental benchmark (binaries, repo, restore target) | 2027-01-01 | removed |
| ./tmp/xc/ | crosscheck 2027-01-01-01 logs, E2E repo and binary | 2027-01-01 | removed |
| ./tmp/m1gen/ | 1 M-file tree generator (own go.mod; source in Benchmarks.md description) | 2027-01-02 | removed |
| ./tmp/m1/ | first try of the 1 M tree: virtiofs host ran out of fds at ≈ 660 k files | 2027-01-02 | removed |
| ~/amrta-m1/ | I-7 1 M-file benchmark on local ext4 (user OK, outside ./tmp): tree, repo, key, cache, binary, logs | 2027-01-02 | removed (rebuild < 1 min) |
| ./tmp/_memprof/ | S-20.6 heap harness (`main.go`), tree generator (`gen/`), RefList size probe (`rl/`), sort timing (`sortbench/`), heap profiles (`out/`) | 2027-01-02 | kept for re-check after the fix |
| ~/amrta-m1/ (again) | 1 M-file tree + repo + cache for heap profiling (same place as I-7) | 2027-01-02 | removed |
| ~/amrta-m1/ (third) | 2.5 M-file tree (≈ 10 GB) + partial repo/cache/runs of a stopped run, for the ADR-0008 re-measure | 2027-01-02 | kept until the timed run (ask before delete) |
