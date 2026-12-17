#!/usr/bin/env sh
# SPDX-License-Identifier: MIT
# Install the planning sync hooks for this checkout.
set -eu
root=$(git rev-parse --show-toplevel)
git -C "$root" config core.hooksPath .githooks
chmod +x "$root/.githooks/post-commit" "$root/.githooks/pre-push" \
  "$root/scripts/planning/sync.sh"
echo "planning: core.hooksPath set to .githooks"
