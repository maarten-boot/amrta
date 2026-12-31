# amrta

Self-hosted, multi-client, deduplicating incremental backup for Linux, written in Go.
Name: Sanskrit *amṛta*, loosely "never-die".

Status: milestone M1 (core library) complete; no backup yet. Not usable yet.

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
$ bin/amrta; echo $?        # no command yet: usage, exit 3
```

## Security

See [SECURITY.md](SECURITY.md).

## Licence

MIT — see [LICENSE](LICENSE).
