#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run the optional FM-reference preparation, mapping its exit-77 skip to success.

The FM comparison needs an external reference that is not always available on a
clean hosted runner. Its documented exit 77 means "skipped, not failed"; every
other nonzero exit is a real failure and is propagated unchanged.
"""
import subprocess
import sys

SKIP_EXIT = 77
SKIP_LINE = "SKIP: fm-comparison-preparation: optional external reference unavailable"
USAGE = "usage: run_optional_fm.py -- <command> [args...]"


def main(argv):
    if "--" not in argv:
        print(USAGE, file=sys.stderr)
        return 2
    command = argv[argv.index("--") + 1:]
    if not command:
        print(USAGE, file=sys.stderr)
        return 2
    completed = subprocess.run(command, check=False)
    if completed.returncode == SKIP_EXIT:
        print(SKIP_LINE, file=sys.stderr)
        return 0
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
