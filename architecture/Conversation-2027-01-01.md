# Conversation 2027-01-01

## Crosscheck fixes
- User: push done, apply all fixes, zstd level 1.
- M-1 snapshot by date (`pickSnapshot`, local time, date = end of day); M-2 `check --read-data-subset=N%` (restore `Options.Subset`, selection by block ID); M-3 ADR-0006 P-12 text: grouping by pack planned M3; M-4 CLAUDE.md lists Formats.md and Benchmarks.md; M-5 new S-0.8 (version output) with T-149, benchmarks listed under T-110; M-6 `compress.DefaultLevel = 1`, golden F-14 added, F-6 kept for level 3.
- Level-1 benchmark (host loaded): CPU −15 %, ≈ 190 MiB/s projected on 4 cores, repo +2.6 %.
- make ci green, coverage 88.8 %, 14 goldens.
