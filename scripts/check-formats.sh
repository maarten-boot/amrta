#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# T-128 / S-0.7: every golden row in architecture/Formats.md names a test
# that exists and contains the value.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0 n=0
while IFS='|' read -r _ id _ value pkg test _; do
	id=$(echo "$id" | tr -d ' ')
	[[ $id == F-* ]] || continue
	value=$(echo "$value" | tr -d ' `')
	pkg=$(echo "$pkg" | tr -d ' `')
	test=$(echo "$test" | tr -d ' `')
	n=$((n + 1))
	if ! grep -q "^func ${test}(" "$pkg"/*_test.go; then
		echo "$id: $pkg has no $test"
		fail=1
	elif ! grep -qF "$value" "$pkg"/*_test.go; then
		echo "$id: value $value not found in $pkg tests"
		fail=1
	fi
done <architecture/Formats.md
if [[ $n -eq 0 ]]; then
	echo "no F- rows found in architecture/Formats.md"
	exit 1
fi
[[ $fail -eq 0 ]] && echo "formats: $n goldens registered and pinned"
exit $fail
