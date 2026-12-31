#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# T-115 / S-20.8: statement coverage of core packages (internal/...) must be
# at least MIN percent (default 85). cmd/ mains are excluded.
set -euo pipefail
cd "$(dirname "$0")/.."
MIN=${MIN:-85}
mkdir -p tmp
go test -coverpkg=./internal/... -coverprofile=tmp/cover-core.out ./internal/... >/dev/null
total=$(go tool cover -func=tmp/cover-core.out | awk '/^total:/ {sub("%","",$3); print $3}')
rm -f tmp/cover-core.out
if awk -v t="$total" -v m="$MIN" 'BEGIN {exit !(t+0 < m+0)}'; then
	echo "core coverage ${total}% < ${MIN}%"; exit 1
fi
echo "core coverage ${total}% >= ${MIN}%: ok"
