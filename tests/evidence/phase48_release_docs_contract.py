#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fail by name on any stale "no serialize" / "no snapshot" documentation claim.

Standard library only; run with ``-I``. This contract is read-only: it scans the
public documentation and the generated package-metadata strings, downloads
nothing, builds nothing and writes nothing.

A stale claim is reported as::

    FAIL: <file>:<line>: stale claim "<pattern>"

with the pattern quoted verbatim, so a surviving sentence names itself. The
``--self-test`` mode runs the same scanner over an in-memory bad document and
asserts the exact message, which proves the fail-first direction without
touching a real file. Historical release notes in ``docs/delivery.md`` are
deliberately outside the scan: they are shipped records cited by frozen
contracts, not present-tense availability claims.
"""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Relative path -> forbidden substrings. Every match is a present-tense claim
#: that the shipped core cannot serialize machine state, or that a capability
#: the v0.9.0 release does not ship is promised for this milestone.
FORBIDDEN = {
    "docs/image.md": (
        "reports no serialize size",
        "refuses serialize/unserialize",
        "deferred to v0.9",
    ),
}


def normalize_with_lines(text):
    """Collapse whitespace runs to one space, keeping each index's source line.

    Returns ``(normalized, line_of)`` where ``line_of[i]`` is the 1-based line of
    the character that produced ``normalized[i]``. Wrapping prose and adjacent
    Python string literals therefore match as one sentence while a hit still
    reports the real source line.
    """
    chars = []
    line_of = []
    line = 1
    pending_space = False
    for char in text:
        if char == "\n":
            line += 1
            pending_space = bool(chars)
            continue
        if char.isspace():
            pending_space = bool(chars)
            continue
        if pending_space:
            chars.append(" ")
            line_of.append(line)
            pending_space = False
        chars.append(char)
        line_of.append(line)
    return "".join(chars), line_of


def scan_text(text, patterns):
    """Return sorted ``(line, pattern)`` hits for every forbidden substring."""
    normalized, line_of = normalize_with_lines(text)
    hits = []
    for pattern in patterns:
        start = normalized.find(pattern)
        while start != -1:
            hits.append((line_of[start], pattern))
            start = normalized.find(pattern, start + 1)
    hits.sort()
    return hits


def failure_message(relative, line, pattern):
    return 'FAIL: %s:%d: stale claim "%s"' % (relative, line, pattern)


def self_test():
    """Prove the fail-first direction on an in-memory bad document."""
    bad = (
        "# stale image page\n"
        "- PAL/SECAM automatic region selection is deferred to v0.9.\n"
        "- Save states are deferred; the Libretro adapter reports no serialize\n"
        "  size and refuses serialize/unserialize.\n"
    )
    messages = [failure_message("docs/image.md", line, pattern)
                for line, pattern in scan_text(bad, FORBIDDEN["docs/image.md"])]
    expected = 'FAIL: docs/image.md:3: stale claim "reports no serialize size"'
    if expected not in messages:
        print("FAIL: self-test did not produce the exact stale-claim message")
        print("observed: %r" % (messages,))
        return 1
    good = (
        "- PAL/SECAM automatic region selection remains deferred and unmodeled.\n"
        "- Save states are implemented for the admitted MIT fixtures; rewind and\n"
        "  run-ahead remain deferred and unmodeled.\n"
    )
    if scan_text(good, FORBIDDEN["docs/image.md"]):
        print("FAIL: self-test flagged the truthful wording")
        return 1
    print("PASS: phase48_release_docs_contract --self-test")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()

    failed = False
    for relative, patterns in FORBIDDEN.items():
        path = ROOT / relative
        if not path.is_file():
            print("FAIL: %s: missing required file" % relative)
            failed = True
            continue
        for line, pattern in scan_text(path.read_text(encoding="utf-8"), patterns):
            print(failure_message(relative, line, pattern))
            failed = True
    if failed:
        return 1
    print("PASS: phase48_release_docs_contract")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
