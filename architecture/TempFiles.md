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
