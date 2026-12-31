# SPDX-License-Identifier: MIT
# Max 2 parallel jobs on shared build hosts (CLAUDE.md).
export GOFLAGS := -p=2
export CGO_ENABLED := 0
# Temp files only under ./tmp (CLAUDE.md): t.TempDir() and go's work dirs.
export TMPDIR := $(CURDIR)/tmp
$(shell mkdir -p $(TMPDIR))

TOOL    := go tool -modfile=tools/go.mod
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/maarten-boot/amrta/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
BINS    := amrta amrta-server

.PHONY: all build cross test race cover cover-check fmt fmt-check lint actionlint vuln licenses checks fuzz bench ci clean

all: build

build:
	@mkdir -p bin
	@for b in $(BINS); do go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$$b ./cmd/$$b || exit 1; done

# T-116 / S-20.1: compile for every supported architecture.
cross:
	GOARCH=amd64 go build ./...
	GOARCH=arm64 go build ./...

test:
	go test ./...

race:
	CGO_ENABLED=1 go test -race ./...

cover:
	@mkdir -p tmp
	go test -coverprofile=tmp/cover.out ./...
	go tool cover -func=tmp/cover.out | tail -1

# T-115 / S-20.8: core coverage gate.
cover-check:
	scripts/check-coverage.sh

# Fuzz all targets (FUZZTIME per target, default 30s). Not part of `ci` (slow).
fuzz:
	scripts/fuzz.sh

bench:
	go test -run '^$$' -bench . -benchtime 3x ./...

fmt:
	$(TOOL) gofumpt -w .

fmt-check:
	@out=$$($(TOOL) gofumpt -l .); if [ -n "$$out" ]; then echo "needs gofumpt:"; echo "$$out"; exit 1; fi

lint:
	$(TOOL) golangci-lint run ./...

# T-117 / S-0.1: workflow lint.
actionlint:
	$(TOOL) actionlint

vuln:
	$(TOOL) govulncheck ./...

# S-20.10: no copyleft / unknown licences in dependencies.
licenses:
	$(TOOL) go-licenses check ./... --disallowed_types=forbidden,restricted,reciprocal,unknown

# T-1 (S-0.1), T-113 (S-20.10), T-128 (S-0.7).
checks:
	scripts/check-pinned-actions.sh
	scripts/check-spdx.sh
	scripts/check-formats.sh

ci: fmt-check lint actionlint test race cover-check vuln licenses checks build cross

clean:
	rm -rf bin tmp/cover.out tmp/cover-core.out
