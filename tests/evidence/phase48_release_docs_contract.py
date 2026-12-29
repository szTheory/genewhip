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

Once ``evidence/v12-release.json`` exists it also binds the published v0.12.0
record: the release, adoption, image-twin and SDK-restore records must agree and
pass, and the delivery and compatibility pages must state them, including the
rule that a bad release is corrected by a warning and a new patch version.

Beyond the stale-claim sweep this contract asserts the REL-04 Deck row (a named
human observation, never an automated pass) and the PRIV-01 state invariants
(``.state`` is a private extension, nothing tracked, the golden pin is a digest
only) plus the live API-13 header surface.
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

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

#: v0.12.0 public record, dormant until the release record exists.
V091_SECTION = "## v0.9.1 corrective release documentation"
V12_SECTION = "## v0.12.0 prerelease documentation"
PUBLISHED_V12_HEADING = "### Published v0.12.0 release"
COMPATIBILITY_DOC = "docs/compatibility.md"
V12_RELEASE_RECORD = "evidence/v12-release.json"
V12_ADOPTION_RECORD = "evidence/v12-adoption.json"
V12_IMAGE_RECORDS = (
    "evidence/v12-image-adoption-macos.json",
    "evidence/v12-image-adoption-linux.json",
)
V12_SDK_RESTORE_RECORD = "evidence/v12-sdk-restore-macos.json"
V12_SDK_RESTORE_SCHEMA = "genewhip-v12-macos-sdk-restore-v1"
V12_SOURCE_SHA = "220507cd7b39242cb1cce0307ed8e82d499f546b"
V12_ASSET_COUNT = 11
V12_SIGNATURE_STATUS = "unsigned_and_unnotarized"
V12_RESTORES = ("U", "E", "state_stress")
#: GW_ERROR_STATE is 12; reasons follow the load gate order in docs/state.md.
V12_REFUSAL_REASONS = {
    "e_state_into_u": 9,
    "u_state_into_e": 9,
    "wrong_rom": 10,
    "bad_checksum": 8,
}
V12_CONTROLS = {
    "skip_restore": "mismatch-detected",
    "corrupt_archive_digest": "refused",
}
ADOPTION_SENTENCE_V12 = (
    "Downloaded-byte adoption passed for v0.12.0 on macOS arm64 and hosted Linux."
)
CORRECTION_RULE = (
    "A published release is never corrected by replacing or deleting its assets "
    "or tag. A bad release gets a warning on its release page and in these docs, "
    "followed by a new patch version."
)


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


def read_record(root, relative, problems):
    """One JSON object, or ``None`` with the problem named."""
    try:
        value = json.loads((root / relative).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        value = None
    if not isinstance(value, dict):
        problems.append("FAIL: %s: missing or unreadable record" % relative)
        return None
    return value


def read_page(root, relative):
    path = root / relative
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def check_v12_release_record(record, release_spec):
    """The release record names the qualified source and one consistent publication."""
    problems = []

    def bad(reason):
        problems.append("FAIL: %s: %s" % (V12_RELEASE_RECORD, reason))

    for key in ("source_sha", "source_commit", "tag_commit"):
        if record.get(key) != V12_SOURCE_SHA:
            bad("%s is not the qualified release source" % key)
    digests = record.get("asset_digests") or {}
    if len(digests) != V12_ASSET_COUNT:
        bad("carries %d asset digests, expected %d" % (len(digests), V12_ASSET_COUNT))
    publication = record.get("publication") or {}
    publisher = record.get("publisher") or {}
    agrees = (
        publication.get("tag") == record.get("release_tag") == "v0.12.0"
        and publication.get("source_sha") == V12_SOURCE_SHA
        and publication.get("tag_commit") == V12_SOURCE_SHA
        and all(publisher.get(key) for key in ("run_id", "run_attempt", "correlation_id"))
        and str(publication.get("publisher_run_id")) == str(publisher.get("run_id"))
        and publication.get("publisher_run_attempt") == publisher.get("run_attempt")
        and publication.get("correlation_id") == publisher.get("correlation_id")
        and publication.get("observed_asset_count") == len(digests)
        and publication.get("release_signature_status")
        == record.get("release_signature_status") == V12_SIGNATURE_STATUS
    )
    if not agrees:
        bad("publication block does not agree with the publisher block")
    if record.get("unknowns") != release_spec.V12_UNKNOWNS:
        bad("unknowns differ from the release definition")
    if record.get("unproven_claims") != release_spec.V12_UNPROVEN_CLAIMS:
        bad("unproven_claims differ from the release definition")
    return problems


def check_v12_lane_records(root, digests, release_spec):
    """Adoption, image twins and the SDK restore all pass on the released bytes."""
    problems = []

    adoption = read_record(root, V12_ADOPTION_RECORD, problems)
    if adoption is not None:
        if adoption.get("adoption_outcome") != "pass":
            problems.append("FAIL: %s: adoption_outcome is %r, not 'pass'"
                            % (V12_ADOPTION_RECORD, adoption.get("adoption_outcome")))
        if adoption.get("asset_digests") != digests:
            problems.append("FAIL: %s: asset digests differ from the release record"
                            % V12_ADOPTION_RECORD)

    for relative in V12_IMAGE_RECORDS:
        image = read_record(root, relative, problems)
        if image is not None and image.get("outcome") != "pass":
            problems.append("FAIL: %s: outcome is %r, not 'pass'"
                            % (relative, image.get("outcome")))

    restore = read_record(root, V12_SDK_RESTORE_RECORD, problems)
    if restore is None:
        return problems

    def bad(reason):
        problems.append("FAIL: %s: %s" % (V12_SDK_RESTORE_RECORD, reason))

    if (restore.get("schema") != V12_SDK_RESTORE_SCHEMA
            or restore.get("outcome") != "pass"
            or restore.get("source_sha") != V12_SOURCE_SHA):
        bad("is not a passing SDK restore record for the release source")
    for key in V12_RESTORES:
        if ((restore.get("restore") or {}).get(key) or {}).get("outcome") != "pass":
            bad("restore %s did not pass" % key)
    for name, reason in V12_REFUSAL_REASONS.items():
        expected = {"status": 12, "reason": reason, "machine_unchanged": True}
        if (restore.get("refusals") or {}).get(name) != expected:
            bad("refusal %s is not reason %d with the machine unchanged" % (name, reason))
    if restore.get("controls") != V12_CONTROLS:
        bad("both negative controls did not fire")
    sdk = release_spec.RELEASE_SPECS["0.12.0"].archives[release_spec.V04_KIND_SDK]
    if restore.get("sdk_archive") != {"name": sdk, "sha256": digests.get(sdk)}:
        bad("SDK archive digest differs from the release record")
    return problems


def check_v12_pages(root, record):
    """The delivery and compatibility pages state what the record holds."""
    problems = []

    def bad(reason):
        problems.append("FAIL: %s: %s" % (DELIVERY_DOC, reason))

    raw = read_page(root, DELIVERY_DOC)
    section = ""
    if V12_SECTION not in raw:
        bad("missing %r section" % V12_SECTION)
    else:
        section = raw.split(V12_SECTION, 1)[1].split("\n## ", 1)[0]
        if V091_SECTION not in raw or raw.index(V12_SECTION) < raw.index(V091_SECTION):
            bad("%r section does not follow the v0.9.1 section" % V12_SECTION)

    if ADOPTION_SENTENCE_V12 not in " ".join(read_page(root, COMPATIBILITY_DOC).split()):
        problems.append("FAIL: %s: omits the v0.12.0 adoption sentence"
                        % COMPATIBILITY_DOC)

    if PUBLISHED_V12_HEADING not in raw:
        bad("missing %r section" % PUBLISHED_V12_HEADING)
        return problems
    if PUBLISHED_V12_HEADING not in section:
        bad("published v0.12.0 subsection is outside the v0.12.0 section")
    body = raw.split(PUBLISHED_V12_HEADING, 1)[1]
    for marker in ("\n## ", "\n### "):
        body = body.split(marker, 1)[0]
    published = " ".join(body.split())

    if V12_SOURCE_SHA not in published:
        bad("published v0.12.0 section omits the source commit %s" % V12_SOURCE_SHA)
    for name, sha256 in sorted((record.get("asset_digests") or {}).items()):
        row = "| `%s` | `%s` |" % (name, sha256)
        if row not in published:
            bad("published v0.12.0 table lacks the row %r" % row)
    for label in ("qualification", "publisher"):
        run = record.get(label) or {}
        link = "actions/runs/%s/attempts/%s" % (run.get("run_id"), run.get("run_attempt"))
        if not run.get("run_id") or link not in published:
            bad("published v0.12.0 section omits the %s run link %s" % (label, link))
    if "unsigned and unnotarized" not in published:
        bad("published v0.12.0 section does not state the release is unsigned "
            "and unnotarized")
    if ADOPTION_SENTENCE_V12 not in published:
        bad("published v0.12.0 section omits the adoption sentence")
    if CORRECTION_RULE not in published:
        bad("published v0.12.0 section omits the correction rule")
    return problems


def check_published_v12(root):
    """Assert the published v0.12.0 record once its release record exists."""
    root = pathlib.Path(root)
    if not (root / V12_RELEASE_RECORD).is_file():
        return []
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from scripts.release import spec as release_spec

    problems = []
    record = read_record(root, V12_RELEASE_RECORD, problems)
    if record is not None:
        problems.extend(check_v12_release_record(record, release_spec))
    record = record or {}
    problems.extend(check_v12_lane_records(
        root, record.get("asset_digests") or {}, release_spec))
    problems.extend(check_v12_pages(root, record))
    return problems


def write_v12_tree(root):
    """A synthetic tree whose v0.12.0 record is complete and consistent."""
    from scripts.release import spec as release_spec

    sdk = release_spec.RELEASE_SPECS["0.12.0"].archives[release_spec.V04_KIND_SDK]
    names = [sdk] + ["synthetic-asset-%02d" % n for n in range(1, V12_ASSET_COUNT)]
    digests = {name: "%064x" % n for n, name in enumerate(names, 1)}
    publisher = {"run_id": "2", "run_attempt": 1, "correlation_id": "synthetic-id"}
    record = {
        "release_tag": "v0.12.0",
        "source_sha": V12_SOURCE_SHA,
        "source_commit": V12_SOURCE_SHA,
        "tag_commit": V12_SOURCE_SHA,
        "release_signature_status": V12_SIGNATURE_STATUS,
        "asset_digests": digests,
        "qualification": {"run_id": "1", "run_attempt": 1},
        "publisher": publisher,
        "publication": {
            "tag": "v0.12.0", "source_sha": V12_SOURCE_SHA,
            "tag_commit": V12_SOURCE_SHA, "publisher_run_id": "2",
            "publisher_run_attempt": 1, "correlation_id": "synthetic-id",
            "observed_asset_count": V12_ASSET_COUNT,
            "release_signature_status": V12_SIGNATURE_STATUS,
        },
        "unknowns": release_spec.V12_UNKNOWNS,
        "unproven_claims": release_spec.V12_UNPROVEN_CLAIMS,
    }
    restore = {
        "schema": V12_SDK_RESTORE_SCHEMA,
        "outcome": "pass",
        "source_sha": V12_SOURCE_SHA,
        "restore": {key: {"outcome": "pass"} for key in V12_RESTORES},
        "refusals": {name: {"status": 12, "reason": reason, "machine_unchanged": True}
                     for name, reason in V12_REFUSAL_REASONS.items()},
        "controls": V12_CONTROLS,
        "sdk_archive": {"name": sdk, "sha256": digests[sdk]},
    }
    rows = "\n".join("| `%s` | `%s` |" % item for item in sorted(digests.items()))
    delivery = "\n\n".join((
        V091_SECTION, V12_SECTION, PUBLISHED_V12_HEADING,
        "Source %s, actions/runs/1/attempts/1 and actions/runs/2/attempts/1, "
        "unsigned and unnotarized." % V12_SOURCE_SHA,
        rows, ADOPTION_SENTENCE_V12, CORRECTION_RULE, "## Later section", ""))
    pages = {
        V12_RELEASE_RECORD: json.dumps(record),
        V12_ADOPTION_RECORD: json.dumps(
            {"adoption_outcome": "pass", "asset_digests": digests}),
        V12_SDK_RESTORE_RECORD: json.dumps(restore),
        DELIVERY_DOC: delivery,
        COMPATIBILITY_DOC: ADOPTION_SENTENCE_V12 + "\n",
    }
    for relative in V12_IMAGE_RECORDS:
        pages[relative] = json.dumps({"outcome": "pass"})
    for relative, text in pages.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return digests


def self_test_v12():
    """The v0.12.0 check is dormant, accepts a whole tree and names each break."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    with tempfile.TemporaryDirectory(prefix="genewhip-v12-docs-") as directory:
        root = pathlib.Path(directory)
        if check_published_v12(root) != []:
            return "the check is not dormant without %s" % V12_RELEASE_RECORD
        digests = write_v12_tree(root)
        if check_published_v12(root) != []:
            return "a complete tree was rejected: %r" % check_published_v12(root)
        delivery = (root / DELIVERY_DOC).read_text(encoding="utf-8")
        adoption = (root / V12_ADOPTION_RECORD).read_text(encoding="utf-8")
        row = "| `%s` | `%s` |" % sorted(digests.items())[0]
        breaks = (
            (DELIVERY_DOC, delivery.replace(row + "\n", ""),
             "FAIL: docs/delivery.md: published v0.12.0 table lacks the row %r" % row),
            (V12_ADOPTION_RECORD, adoption.replace('"pass"', '"partial"'),
             "FAIL: evidence/v12-adoption.json: adoption_outcome is 'partial', "
             "not 'pass'"),
            (DELIVERY_DOC, delivery.replace(CORRECTION_RULE, ""),
             "FAIL: docs/delivery.md: published v0.12.0 section omits the "
             "correction rule"),
            (DELIVERY_DOC, delivery.replace(PUBLISHED_V12_HEADING, ""),
             "FAIL: docs/delivery.md: missing '### Published v0.12.0 release' "
             "section"),
        )
        for relative, broken, message in breaks:
            original = (root / relative).read_text(encoding="utf-8")
            (root / relative).write_text(broken, encoding="utf-8")
            observed = check_published_v12(root)
            (root / relative).write_text(original, encoding="utf-8")
            if observed != [message]:
                return "expected %r, observed %r" % (message, observed)
    return None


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
    if "#define GW_API_VERSION UINT32_C(13)" not in header:
        problems.append("FAIL: %s: live header is not API 13" % HEADER)
    if "#define GW_API_VERSION UINT32_C(12)" in header:
        problems.append("FAIL: %s: live header still names API 12" % HEADER)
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
    problem = self_test_v12()
    if problem:
        print("FAIL: self-test v0.12.0: %s" % problem)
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
    problems.extend(check_published_v12(ROOT))

    if problems:
        for problem in problems:
            print(problem)
        return 1
    print("PASS: phase48_release_docs_contract")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
