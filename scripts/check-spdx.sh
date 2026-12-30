#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# T-113 / S-20.10: every Go file starts with the MIT SPDX header.
set -euo pipefail
cd "$(dirname "$0")/.."
missing=$(git ls-files --cached --others --exclude-standard '*.go' |
	while read -r f; do head -1 "$f" | grep -q '^// SPDX-License-Identifier: MIT$' || echo "$f"; done)
if [ -n "$missing" ]; then echo "missing SPDX header:"; echo "$missing"; exit 1; fi
echo "spdx headers: ok"
