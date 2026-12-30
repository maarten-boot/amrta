# amrta

Self-hosted, multi-client, deduplicating incremental backup for Linux, written in Go.
Name: Sanskrit *amṛta*, loosely "never-die".

Status: early development (milestone M0). Not usable yet.

- Content-defined chunking; chunks identified by `[SHA-256, BLAKE3, length]`.
- Per-path privacy: *full* (private per client) or *shared* (convergent encryption, deduplicated across clients).
- Smart self-hosted server; no paid cloud storage needed.

Design: [architecture/Spec.md](architecture/Spec.md) · Plan: [architecture/Plan.md](architecture/Plan.md)

## Build

Requires Go (version in `go.mod`).

```sh
make build      # bin/amrta, bin/amrta-server
make ci         # fmt-check, lint, test, race, vuln, licences, checks, build
```

## Licence

MIT — see [LICENSE](LICENSE).
