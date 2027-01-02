# Conversation — 2027-01-02

- I-7 1 M-file benchmark. First try in `./tmp`: the virtiofs share ran out of host file handles at ≈ 660 k files (all new opens EMFILE until the tree was deleted). User OK: run in `~/amrta-m1` on local ext4.
- Results: first backup 35.8 s; cached incremental 13.7–14.3 s (S-20.4 < 2 min met); parent fallback 11.3 s; `--no-cache` 37.8 s. RSS 445–609 MiB, ≈ 311 MiB with GOMEMLIMIT=200MiB → S-20.6 (< 512 MiB for 10 M files) not met; follow-ups added to Plan. Dataset removed.
- S-20.6 profiled (tmp/_memprof): run ID set ≈80 B/ID, chunk buffers ≈128 MB (64 KiB per tiny chunk), RefList single blob fails > ≈1.97 M IDs (pack.MaxBlob) — bug confirmed by probe. Options R-a/R-b in Plan; waiting for user.
