# Conversation 2027-01-01

## Crosscheck fixes
- User: push done, apply all fixes, zstd level 1.
- M-1 snapshot by date (`pickSnapshot`, local time, date = end of day); M-2 `check --read-data-subset=N%` (restore `Options.Subset`, selection by block ID); M-3 ADR-0006 P-12 text: grouping by pack planned M3; M-4 CLAUDE.md lists Formats.md and Benchmarks.md; M-5 new S-0.8 (version output) with T-149, benchmarks listed under T-110; M-6 `compress.DefaultLevel = 1`, golden F-14 added, F-6 kept for level 3.
- Level-1 benchmark (host loaded): CPU −15 %, ≈ 190 MiB/s projected on 4 cores, repo +2.6 %.
- make ci green, coverage 88.8 %, 14 goldens.

## M3 start
- User: start M3.
- ADR-0007 drafted (walker rules, metadata, change-during-read, client cache, restore modes, parallel grouped restore, find/diff). No snapshot format change needed.
- User decisions: gitignore-subset excludes (no negation), restore owner by name then numeric, Pebble cache + parent-snapshot fallback, find/diff in M3 (M3g). ADR-0007 accepted.
- Plan: M3 split into M3a..M3g.
- M3a done: `internal/match` (gitignore subset), walker rules (default skips, excludes, `.amrtaignore`, CACHEDIR.TAG, one-fs, repo auto-skip), CLI flags. Nested start points override excludes/skips/fs boundary and are recorded in the snapshot. T-151–T-154. make ci green, coverage 89.1 %.
- M3b (backup side) done: xattrs/ACLs, owner names, hardlinks (link ID = hash of head path, for tree dedup), sparse via SEEK_DATA/HOLE, warnings. T-155–T-158. Xattr test skips locally (./tmp is fuseblk).
- M3c done: change-during-read retries (--retries, default 3), warning when still changing. T-159.
- M3d done: client cache (Pebble, gen-based prune), batched hit check, parent fallback, racy-mtime rule, CLI --cache-dir/--no-cache (disables parent too). T-160–T-164. Coverage 87.5 %.
- M3e done: restore rework (planner/meta/file), partial restore, existing policies, dry-run, owners, xattrs, hardlinks, devices, grouped warnings. T-165–T-172. Coverage 86.7 % (xattr tests skip locally).
- M3f done: parallel restore (GetBatch in storage order, workers, reorder-buffer file key, dir counters). Restore 2x faster; incremental 20k files 1.5 s. T-173, T-174. Race clean.
- M3g done: internal/browse, CLI find/diff. T-175–T-177. make ci green, coverage 87.3 %.
- Crosscheck 2027-01-01-01 (end of M3): 148 pass / 2 skip / 0 fail; CI green. Mismatches M-1..M-7 (M-3, M-4, M-5 code) await user OK.
- Crosscheck fixes applied (user OK): M-1..M-7 + match examples; T-164/T-167 extended, T-178 new. make ci green, 87.3 %.
- I-3 done: backup workers batch the dedup Missing check (≤256/batch, known IDs skipped), T-179. Local bench unchanged.
- I-4 done: cache prune also drops entries outside roots unseen for 30 runs (KeepRuns), T-180; scan ≈1.1 s/1M entries.
- I-5 done: restore exists-errors name snapshot path only (restore.ErrExists), CLI prints one flag hint; T-167 extended.
- I-6 done: README notes -e/--exclude-file are per run; lasting excludes in .amrtaignore until M7 config.
