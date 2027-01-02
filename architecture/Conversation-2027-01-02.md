# Conversation — 2027-01-02

- I-7 1 M-file benchmark. First try in `./tmp`: the virtiofs share ran out of host file handles at ≈ 660 k files (all new opens EMFILE until the tree was deleted). User OK: run in `~/amrta-m1` on local ext4.
- Results: first backup 35.8 s; cached incremental 13.7–14.3 s (S-20.4 < 2 min met); parent fallback 11.3 s; `--no-cache` 37.8 s. RSS 445–609 MiB, ≈ 311 MiB with GOMEMLIMIT=200MiB → S-20.6 (< 512 MiB for 10 M files) not met; follow-ups added to Plan. Dataset removed.
- S-20.6 profiled (tmp/_memprof): run ID set ≈80 B/ID, chunk buffers ≈128 MB (64 KiB per tiny chunk), RefList single blob fails > ≈1.97 M IDs (pack.MaxBlob) — bug confirmed by probe. Options R-a/R-b in Plan; waiting for user.
- ADR-0008 drafted (proposed): RefPart type 5 + RefList v2 (parts), on-disk ID set with spill goroutine + k-way merge, recent-ID cache. Sort measured 0.52 s / 1 Mi IDs. Q-1…Q-4 open.
- ADR-0008 accepted: Q-1 2^18 IDs per part, Q-2 keep v1 reader, Q-3 cache dir else TMPDIR, Q-4 recent-ID cache.
- ADR-0008 steps 1–3 implemented: format RefPart/RefList v2 + v1 reader + WalkRefList (F-15/F-16), internal/refset (spill runs, heap merge, Verify), backup RunDir + recent-ID cache, check verifies reflists. T-181..T-188. make ci green.
- 1 M memory re-check after ADR-0008: live 322→182 MiB (first), 189→71 MiB (incr), RSS 915→366 MiB; times invalid (load ≈ 10). 2.5 M run stopped on user request: timing runs need a warning and OK first (shared VM).
