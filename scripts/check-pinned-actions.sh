#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# T-1 / S-0.1: every remote `uses:` in workflows must be pinned to a 40-char
# commit SHA followed by a version comment, e.g.
#   uses: actions/checkout@<sha> # v7.0.1
# Local actions (./path) and docker:// images are reported separately.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
shopt -s nullglob
for f in .github/workflows/*.yml .github/workflows/*.yaml .github/actions/*/action.yml; do
	while IFS= read -r line; do
		ref=$(sed -E 's/^[[:space:]-]*uses:[[:space:]]*//' <<<"$line" | sed -E 's/[[:space:]]+#.*$//; s/["'\'']//g')
		case "$ref" in
		./*) continue ;;
		docker://*@sha256:*) continue ;;
		docker://*) echo "$f: docker image not pinned by digest: $ref"; fail=1; continue ;;
		esac
		if ! [[ "$ref" =~ @[0-9a-f]{40}$ ]]; then
			echo "$f: not pinned to commit SHA: $ref"; fail=1
		elif ! [[ "$line" =~ \#[[:space:]]*v[0-9] ]]; then
			echo "$f: missing version comment: $ref"; fail=1
		fi
	done < <(grep -E '^[[:space:]-]*uses:' "$f" || true)
done
[ $fail -eq 0 ] && echo "actions pinned: ok"
exit $fail
