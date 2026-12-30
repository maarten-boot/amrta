# SPDX-License-Identifier: MIT
# Max 2 parallel jobs on shared build hosts (CLAUDE.md).
export GOFLAGS := -p=2
export CGO_ENABLED := 0

TOOL    := go tool -modfile=tools/go.mod
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/maarten-boot/amrta/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
BINS    := amrta amrta-server

.PHONY: all build test race cover fmt fmt-check lint vuln licenses checks ci clean

all: build

build:
	@mkdir -p bin
	@for b in $(BINS); do go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$$b ./cmd/$$b || exit 1; done

test:
	go test ./...

race:
	CGO_ENABLED=1 go test -race ./...

cover:
	@mkdir -p tmp
	go test -coverprofile=tmp/cover.out ./...
	go tool cover -func=tmp/cover.out | tail -1

fmt:
	$(TOOL) gofumpt -w .

fmt-check:
	@out=$$($(TOOL) gofumpt -l .); if [ -n "$$out" ]; then echo "needs gofumpt:"; echo "$$out"; exit 1; fi

lint:
	$(TOOL) golangci-lint run ./...

vuln:
	$(TOOL) govulncheck ./...

# S-20.10: no copyleft / unknown licences in dependencies.
licenses:
	$(TOOL) go-licenses check ./... --disallowed_types=forbidden,restricted,reciprocal,unknown

# T-1 (S-0.1) and T-113 (S-20.10).
checks:
	scripts/check-pinned-actions.sh
	scripts/check-spdx.sh

ci: fmt-check lint test race vuln licenses checks build

clean:
	rm -rf bin tmp/cover.out
