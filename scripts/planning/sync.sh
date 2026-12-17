#!/usr/bin/env sh
# SPDX-License-Identifier: MIT
# Commit and push the private nested planning repository at .planning/.
# The public source ignores .planning/; this script keeps its own history.
set -eu
root=$(git rev-parse --show-toplevel)
planning="$root/.planning"
if [ ! -d "$planning/.git" ]; then
  echo "planning: no nested repository at $planning" >&2
  exit 0
fi
git -C "$planning" add -A
if ! git -C "$planning" diff --cached --quiet; then
  git -C "$planning" commit -m "planning: sync $(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi
if [ "${1:-}" != "--no-push" ]; then
  if ! git -C "$planning" push origin main; then
    echo "planning: commit kept locally; push failed" >&2
  fi
fi
