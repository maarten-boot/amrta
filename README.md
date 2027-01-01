# amrta

Self-hosted, multi-client, deduplicating incremental backup for Linux, written in Go.
Name: Sanskrit *amṛta*, loosely "never-die".

Status: milestone M3 — local backups work (client + repository directory on the same machine) with full Linux metadata, excludes, client cache and parallel restore. No server yet (M4); not for production data yet.

- Content-defined chunking; chunks identified by `[SHA-256, BLAKE3, length]`.
- Per-path privacy: *full* (private per client) or *shared* (convergent encryption, deduplicated across clients).
- Smart self-hosted server; no paid cloud storage needed.

Design: [architecture/Spec.md](architecture/Spec.md) · Plan: [architecture/Plan.md](architecture/Plan.md)

## Build

Requires Go (version in `go.mod`).

```sh
make build      # bin/amrta, bin/amrta-server
make ci         # full local CI: format, lint, tests, coverage, vuln, licences, checks, builds
```

Run:

```sh
$ bin/amrta --version
amrta 6657fb3 (commit 6657fb3, built 2026-12-30T17:04:47Z, go1.27.5 linux/amd64)
$ bin/amrta; echo $?        # no command: usage, exit 3
```

## Quick start (local repository)

```sh
export AMRTA_REPO=/srv/backup/repo          # repository directory
# key: ~/.config/amrta/key by default (--key-file / AMRTA_KEY_FILE)
# passphrase: prompted, or --password-file / AMRTA_PASSWORD_FILE

bin/amrta init                      # creates repo + key; prints the RECOVERY KEY: keep it offline
bin/amrta backup /home/me /etc      # full (private) mode; --shared for cross-client dedup
bin/amrta backup / -e '*.o' -e '/home/*/.cache/' --exclude-caches   # stays on one file system (-x to cross)
bin/amrta snapshots                 # this client's snapshots
bin/amrta ls latest /home/me/docs   # entries below a path
bin/amrta find '*.pdf' -s latest    # search snapshots (all by default)
bin/amrta diff 2026-12-31 latest    # + added, - removed, M content, m metadata
bin/amrta restore latest --target /tmp/restore   # absolute paths recreated below target
bin/amrta restore latest -t /srv/r -i /home/me/docs -e '*.iso' -n   # partial, dry run
bin/amrta restore latest -t / --only-changed      # asks first (--yes to skip); or --overwrite / --skip-existing; owners set as root
bin/amrta check --read-data         # repository check + decrypt/verify every block
bin/amrta check --read-data --read-data-subset=5% 2026-12-31   # 5% of chunks, snapshot of that day
bin/amrta key add-passphrase        # key show | key recover --recovery-key-file F
```

Snapshots are named by `latest`, a hex prefix (≥ 4 digits) or a local date/time `YYYY-MM-DD[THH:MM[:SS]]` (newest snapshot at or before it). `--json` gives machine-readable output.
Exit codes: 0 ok, 1 partial (some entries skipped), 2 error, 3 usage.
One process at a time per repository.
Unchanged files are not read again: a client cache (`~/.cache/amrta`, root `/var/cache/amrta`, `--cache-dir`) and, without it, the previous snapshot of this host; `--no-cache` reads everything.
Exclude patterns follow a gitignore subset (`*.o` any depth, `/a/b` anchored, `dir/` dirs only, `**`); a `.amrtaignore` file in a directory applies below it. `/proc /sys /dev /run /tmp` are skipped when reached.
`-e` / `--exclude-file` apply to that run only: repeat them every time, or put lasting patterns in `.amrtaignore` files (a config file comes in M7). Without them, files excluded before are backed up again.

## Security

See [SECURITY.md](SECURITY.md).

## Licence

MIT — see [LICENSE](LICENSE).
