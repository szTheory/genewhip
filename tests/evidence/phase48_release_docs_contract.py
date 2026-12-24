#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fail by name on any stale "no serialize" / "no snapshot" documentation claim.

Standard library only; run with ``-I``. This contract is read-only: it scans the
public header, ``docs/``, the shipped packaging metadata and the generated
package-metadata source strings, downloads nothing, builds nothing and writes
nothing.

A stale claim is reported as::

    FAIL: <file>:<line>: stale claim "<pattern>"

with the pattern quoted verbatim, so a surviving sentence names itself. The
``--self-test`` mode runs the same scanner over an in-memory bad document and
asserts the exact message, which proves the fail-first direction without
touching a real file.

The historical release notes in ``docs/delivery.md`` (v0.4.0 through the
published v0.8.0 section) are deliberately outside the scan: they are shipped
records cited by frozen contracts, not present-tense availability claims. The
current v0.9.0 section is scanned.

Beyond the stale-claim sweep this contract asserts the REL-04 Deck row (a named
human observation, never an automated pass) and the PRIV-01 state invariants
(``.state`` is a private extension, nothing tracked, the golden pin is a digest
only) plus the live API-12 header surface.
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

HEADER = "include/genewhip/genewhip.h"
DELIVERY_DOC = "docs/delivery.md"
STATE_DOC = "docs/state.md"
GOLDEN_PIN = "tests/evidence/state_golden.txt"
HYGIENE = "scripts/ci/public_hygiene.py"

#: Present-tense claims that the shipped core cannot serialize machine state,
#: or that a capability the v0.9.0 release does not ship is promised for it.
#: These are regular expressions over normalized text: ``savestate snapshots``
#: must also match a generated metadata string split across two adjacent Python
#: literals, where a quote pair sits between the words.
STALE_CLAIMS = (
    r"reports no serialize size",
    r"refuses serialize/unserialize",
    r"deferred to v0\.9",
    r"Machine snapshots and complete state serialization",
    r"savestate[^A-Za-z]{0,12}snapshots",
    r"Sega CD/32X, snapshots",
    # A blanket "commercial saves and snapshots" claim survived after state
    # snapshots shipped for the admitted MIT fixtures; a bare negative
    # "snapshots are not/unproven/unsupported" is the same overclaim.
    r"commercial saves and snapshots",
    r"snapshots are (?:not|unproven|unsupported)",
)

#: Every scanned file that is not a ``docs/*.md`` page.
STATIC_TARGETS = (
    "README.md",
    HEADER,
    "packaging/README.md",
    "packaging/desktop/README.md",
    "packaging/libretro/genewhip_libretro.info",
    "scripts/package_desktop.py",
    "scripts/package_sdk.py",
)

#: ``docs/delivery.md`` historical slice: v0.4.0 through the published v0.8.0
#: section. The current v0.9.0 section begins at ``DELIVERY_CURRENT_START``.
DELIVERY_HISTORY_START = "## v0.4.0 prerelease and downloaded adoption"
DELIVERY_CURRENT_START = "## v0.9.0 prerelease documentation"

DECK_ROUTE = "Steam Deck save/quit/relaunch/resume"
DECK_HUMAN_MARKER = "human observation"

#: The v0.9.0 delivery section must carry the package identity and the visible
#: unknowns; the published subsection is guarded on its release record.
CURRENT_TOKENS = (
    "three package kinds",
    "eleven assets",
    "genewhip-0.9.0-",
    "unsigned and unnotarized",
    "Whole-game compatibility",
    "unmeasured platforms",
)
PUBLISHED_V09_HEADING = "### Published v0.9.0 release"
PHASE48_RELEASE_RECORD = "evidence/phase48-release.json"
PUBLISHED_V091_HEADING = "### Published v0.9.1 release"
PHASE48_V091_RELEASE_RECORD = "evidence/phase48-v091-release.json"
ADOPTION_SENTENCE_V091 = (
    "Downloaded-byte adoption passed for v0.9.1 on macOS arm64 and hosted Linux."
)
MACOS_ADOPTION_RECORD = "evidence/phase48-adoption-macos.json"
ADOPTION_SENTENCE = (
    "Downloaded-byte adoption passed for v0.9.0 on macOS arm64 and hosted Linux."
)
#: The published prose may claim the recorded visible checkpoint only when the
#: macOS adoption record actually carries a ``visible_checkpoint`` block, which
#: ``adopt_v09.py`` writes only under ``--visible-checkpoint``.
VISIBLE_CHECKPOINT_CLAIM = "reproduced the recorded visible checkpoint"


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


def scan_text(text, patterns=STALE_CLAIMS):
    """Return sorted ``(line, pattern)`` hits for every forbidden expression."""
    normalized, line_of = normalize_with_lines(text)
    hits = []
    for pattern in patterns:
        for match in re.finditer(pattern, normalized):
            hits.append((line_of[match.start()], pattern))
    hits.sort()
    return hits


def failure_message(relative, line, pattern):
    return 'FAIL: %s:%d: stale claim "%s"' % (relative, line, pattern)


def fail(reason):
    print("FAIL: " + reason)
    return 1


def line_number(text, offset):
    return text.count("\n", 0, offset) + 1


def delivery_history_lines(text):
    """Return the inclusive line span of the frozen v0.4.0-v0.8.0 sections."""
    if DELIVERY_HISTORY_START not in text:
        return None
    if DELIVERY_CURRENT_START not in text:
        return None
    start = text.index(DELIVERY_HISTORY_START)
    end = text.index(DELIVERY_CURRENT_START)
    return line_number(text, start), line_number(text, end)


def scan_delivery(text):
    """Scan the current delivery sections and assert the Deck human row."""
    problems = []
    span = delivery_history_lines(text)
    if span is None:
        return ["docs/delivery.md: missing required section %r"
                % DELIVERY_CURRENT_START], False
    start_line, end_line = span
    for line, pattern in scan_text(text):
        if not start_line <= line < end_line:
            problems.append(failure_message(DELIVERY_DOC, line, pattern))

    deck_lines = [row for row in text.splitlines() if DECK_ROUTE in row]
    if not deck_lines:
        problems.append("docs/delivery.md: missing named human Deck observation")
        return problems, False
    for row in deck_lines:
        if DECK_HUMAN_MARKER not in row:
            problems.append("docs/delivery.md: Deck row is not marked %r: %s"
                            % (DECK_HUMAN_MARKER, row.strip()))
        if "pass" in row.lower():
            problems.append("docs/delivery.md: Deck row claims a pass: %s"
                            % row.strip())

    current = text[text.index(DELIVERY_CURRENT_START):]
    current_flat = " ".join(current.split())
    for token in CURRENT_TOKENS:
        if token not in current_flat:
            problems.append("docs/delivery.md: v0.9.0 section omits required token %r"
                            % token)
    return problems, True


def check_published():
    """Assert the published v0.9.0 section once its release record exists."""
    record_path = ROOT / PHASE48_RELEASE_RECORD
    if not record_path.is_file():
        return []
    problems = []
    delivery_raw = (ROOT / DELIVERY_DOC).read_text(encoding="utf-8")
    if PUBLISHED_V09_HEADING not in delivery_raw:
        return ["FAIL: docs/delivery.md: missing %r section" % PUBLISHED_V09_HEADING]
    body = delivery_raw.split(PUBLISHED_V09_HEADING, 1)[1]
    for marker in ("\n## ", "\n### "):
        body = body.split(marker, 1)[0]
    published = " ".join(body.split())

    record = json.loads(record_path.read_text(encoding="utf-8"))
    source_sha = record["source_sha"]
    if source_sha not in published:
        problems.append("FAIL: docs/delivery.md: published v0.9.0 section omits "
                        "the source commit %s" % source_sha)
    digests = record["asset_digests"]
    if len(digests) != 11:
        problems.append("FAIL: docs/delivery.md: release record carries %d asset "
                        "digests, expected 11" % len(digests))
    for name, sha256 in sorted(digests.items()):
        row = "| `%s` | `%s` |" % (name, sha256)
        if row not in published:
            problems.append("FAIL: docs/delivery.md: published v0.9.0 table lacks "
                            "the row %r" % row)
    for label, run in (("qualification", record["qualification"]),
                       ("publisher", record["publisher"])):
        link = "actions/runs/%s/attempts/%s" % (run["run_id"], run["run_attempt"])
        if link not in published:
            problems.append("FAIL: docs/delivery.md: published v0.9.0 section omits "
                            "the %s run link %s" % (label, link))
    if "unsigned and unnotarized" not in published:
        problems.append("FAIL: docs/delivery.md: published v0.9.0 section does not "
                        "state the release is unsigned and unnotarized")
    if ADOPTION_SENTENCE not in published:
        problems.append("FAIL: docs/delivery.md: published v0.9.0 section omits the "
                        "adoption sentence")
    problems.extend(check_adoption_claims(published))
    return problems


def check_published_v091():
    """Assert the published v0.9.1 corrective section once its record exists."""
    record_path = ROOT / PHASE48_V091_RELEASE_RECORD
    if not record_path.is_file():
        return []
    problems = []
    delivery_raw = (ROOT / DELIVERY_DOC).read_text(encoding="utf-8")
    if PUBLISHED_V091_HEADING not in delivery_raw:
        return ["FAIL: docs/delivery.md: missing %r section" % PUBLISHED_V091_HEADING]
    body = delivery_raw.split(PUBLISHED_V091_HEADING, 1)[1]
    for marker in ("\n## ", "\n### "):
        body = body.split(marker, 1)[0]
    published = " ".join(body.split())

    record = json.loads(record_path.read_text(encoding="utf-8"))
    source_sha = record["source_sha"]
    if source_sha not in published:
        problems.append("FAIL: docs/delivery.md: published v0.9.1 section omits "
                        "the source commit %s" % source_sha)
    digests = record["asset_digests"]
    if len(digests) != 11:
        problems.append("FAIL: docs/delivery.md: v0.9.1 release record carries %d "
                        "asset digests, expected 11" % len(digests))
    for name, sha256 in sorted(digests.items()):
        row = "| `%s` | `%s` |" % (name, sha256)
        if row not in published:
            problems.append("FAIL: docs/delivery.md: published v0.9.1 table lacks "
                            "the row %r" % row)
    for label, run in (("qualification", record["qualification"]),
                       ("publisher", record["publisher"])):
        link = "actions/runs/%s/attempts/%s" % (run["run_id"], run["run_attempt"])
        if link not in published:
            problems.append("FAIL: docs/delivery.md: published v0.9.1 section omits "
                            "the %s run link %s" % (label, link))
    if "unsigned and unnotarized" not in published:
        problems.append("FAIL: docs/delivery.md: published v0.9.1 section does not "
                        "state the release is unsigned and unnotarized")
    if "supersedes v0.9.0" not in published:
        problems.append("FAIL: docs/delivery.md: published v0.9.1 section does not "
                        "state that it supersedes v0.9.0")
    if ADOPTION_SENTENCE_V091 not in published:
        problems.append("FAIL: docs/delivery.md: published v0.9.1 section omits the "
                        "adoption sentence")
    return problems


def check_adoption_claims(published):
    """Bind the visible-checkpoint prose to the macOS adoption record's keys.

    The v0.9.0 section once claimed the macOS lane "reproduced the recorded
    visible checkpoint" while ``evidence/phase48-adoption-macos.json`` carried no
    ``visible_checkpoint`` block (the ``--visible-checkpoint`` lane was never
    recorded). This guard makes the claim and the record move together: the
    sentence may appear only when the block is present, and a present block must
    be claimed.
    """
    record_path = ROOT / MACOS_ADOPTION_RECORD
    if not record_path.is_file():
        return []
    record = json.loads(record_path.read_text(encoding="utf-8"))
    recorded = isinstance(record.get("visible_checkpoint"), dict)
    claimed = VISIBLE_CHECKPOINT_CLAIM in published
    problems = []
    if claimed and not recorded:
        problems.append("FAIL: docs/delivery.md: published v0.9.0 section claims %r "
                        "but %s has no visible_checkpoint block"
                        % (VISIBLE_CHECKPOINT_CLAIM, MACOS_ADOPTION_RECORD))
    if recorded and not claimed:
        problems.append("FAIL: docs/delivery.md: %s records a visible_checkpoint "
                        "block but the published v0.9.0 section omits the claim"
                        % MACOS_ADOPTION_RECORD)
    return problems


def load_module(relative, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_priv():
    """PRIV-01: state artifacts are digests only and ``.state`` stays private."""
    problems = []
    hygiene = load_module(HYGIENE, "public_hygiene")
    if ".state" not in hygiene.PRIVATE:
        problems.append("FAIL: %s: '.state' is not in PRIVATE" % HYGIENE)

    try:
        tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"],
                                 check=True, capture_output=True, timeout=60).stdout
    except (FileNotFoundError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired):
        # A source tarball has no .git; treat it as "no tracked files" rather
        # than crashing the contract on a clean checkout.
        tracked = b""
    for raw in tracked.split(b"\0"):
        if raw.decode("utf-8", "replace").endswith(".state"):
            problems.append("FAIL: tracked state file is not private: %s"
                            % raw.decode("utf-8", "replace"))

    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames
                       if d not in (".git", "build", ".planning")]
        for name in filenames:
            if name.endswith(".state"):
                relative = (pathlib.Path(dirpath) / name).relative_to(ROOT)
                problems.append("FAIL: state file outside build/ and .git/: %s"
                                % relative.as_posix())

    golden = (ROOT / GOLDEN_PIN).read_text(encoding="utf-8")
    if "state_sha256=" not in golden:
        problems.append("FAIL: %s: missing state_sha256 digest pin" % GOLDEN_PIN)
    if "bytes=" in golden:
        problems.append("FAIL: %s: publishes state bytes" % GOLDEN_PIN)

    state_doc = " ".join((ROOT / STATE_DOC).read_text(encoding="utf-8").split())
    for token in ("537041 bytes", "## Bump procedure", "state_sha256",
                  "trajectory_sha256", "unsigned and unnotarized"):
        if token not in state_doc:
            problems.append("FAIL: %s: missing required token %r"
                            % (STATE_DOC, token))

    header = (ROOT / HEADER).read_text(encoding="utf-8")
    if "#define GW_API_VERSION UINT32_C(12)" not in header:
        problems.append("FAIL: %s: live header is not API 12" % HEADER)
    if "#define GW_API_VERSION UINT32_C(11)" in header:
        problems.append("FAIL: %s: live header still names API 11" % HEADER)
    return problems


def self_test():
    """Prove the fail-first direction on an in-memory bad document."""
    bad = (
        "# stale image page\n"
        "- PAL/SECAM automatic region selection is deferred to v0.9.\n"
        "- Save states are deferred; the Libretro adapter reports no serialize\n"
        "  size and refuses serialize/unserialize.\n"
    )
    messages = [failure_message("docs/image.md", line, pattern)
                for line, pattern in scan_text(bad)]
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
    if scan_text(good):
        print("FAIL: self-test flagged the truthful wording")
        return 1
    print("PASS: phase48_release_docs_contract --self-test")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()

    problems = []
    targets = list(STATIC_TARGETS) + sorted(
        p.relative_to(ROOT).as_posix() for p in (ROOT / "docs").glob("*.md"))
    for relative in targets:
        if relative == DELIVERY_DOC:
            continue
        path = ROOT / relative
        if not path.is_file():
            problems.append("FAIL: %s: missing required file" % relative)
            continue
        for line, pattern in scan_text(path.read_text(encoding="utf-8")):
            problems.append(failure_message(relative, line, pattern))

    delivery_path = ROOT / DELIVERY_DOC
    if not delivery_path.is_file():
        problems.append("FAIL: %s: missing required file" % DELIVERY_DOC)
    else:
        delivery_problems, _ = scan_delivery(
            delivery_path.read_text(encoding="utf-8"))
        problems.extend(delivery_problems)

    problems.extend(check_priv())
    problems.extend(check_published())
    problems.extend(check_published_v091())

    if problems:
        for problem in problems:
            print(problem)
        return 1
    print("PASS: phase48_release_docs_contract")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
