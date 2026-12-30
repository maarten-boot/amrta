#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run every Go fuzz target for FUZZTIME each (default 30s), one at a time.
# New failing inputs land in <pkg>/testdata/fuzz/ and must be committed as
# regression cases after the fix.
set -euo pipefail
cd "$(dirname "$0")/.."
FUZZTIME=${FUZZTIME:-30s}
fail=0
for pkg in $(go list ./...); do
	dir=$(go list -f '{{.Dir}}' "$pkg")
	for fn in $(grep -hoE '^func (Fuzz[A-Za-z0-9_]+)\(' "$dir"/*_test.go 2>/dev/null | sed -E 's/func (Fuzz[^()]+)\(/\1/' | sort -u); do
		echo "== $pkg $fn ($FUZZTIME)"
		go test -run '^$' -fuzz "^${fn}\$" -fuzztime "$FUZZTIME" "$pkg" || fail=1
	done
done
exit $fail
