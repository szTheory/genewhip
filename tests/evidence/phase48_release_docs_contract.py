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
rule that a bad release is corrected by a warning and a new patch version. No
public sentence about v0.12.0 may say more ran than the image records show:
``save.bin`` and ``save.smd`` ran, ``save.mdx`` was only hashed.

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
README_DOC = "README.md"
LIBRETRO_DOC = "docs/libretro.md"
V12_LANE_RECORDS = {
    "macos": "evidence/v12-adoption-macos.json",
    "linux": "evidence/v12-adoption-linux.json",
}
V12_IMAGE_RECORDS = {
    "macos": "evidence/v12-image-adoption-macos.json",
    "linux": "evidence/v12-image-adoption-linux.json",
}
#: Combined-lane keys that must equal the host record. ``label`` and
#: ``downloaded_digest`` are derived by the combine step.
V12_LANE_KEYS = ("outcome", "blocker", "host", "save", "mapper", "state",
                 "region", "adoption_workflow")
V12_LINUX_LANES = ("smoke", "save_memory", "mapper", "state", "region_notice",
                   "region_state")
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
#: Written from the documented timing (docs/core.md), never captured from a run.
V12_TIMING = {
    "U": {"master_hz": 53693175, "lines_per_field": 262, "field_ticks": 896040,
          "peek": "a07f0003", "first_pixel": "ff0000"},
    "E": {"master_hz": 53203424, "lines_per_field": 313, "field_ticks": 1070460,
          "peek": "e07f0003", "first_pixel": "00ff00"},
}
V12_ACTIVE_TICKS = 224 * 3420
#: The probe saves after four of these eight fields.
V12_PROBE_FIELDS = 8
V12_RESTORE_PROFILES = {"U": "U", "E": "E", "state_stress": "U"}
V12_MACOS_STATE_SENTENCE = "The macOS libretro state lane is an explicit `unknown`"
V12_MDX_NOT_RUN = "The `save.mdx` member was hashed, not run."
#: A v0.12.0 sentence that names MDX must state one of these limits, or be an
#: inventory sentence with no word that says something ran.
V12_MDX_LIMITS = ("hashed, not run", "not proven against a real MDX file")
V12_INVENTORY_WORDS = r"\b(?:carries|includes|ships)\b"
V12_RUN_WORDS = (
    r"\b(?:pass(?:ed|es)?|reach(?:ed|es)?|ran|runs?|load(?:ed|s)?|"
    r"match(?:ed|es)?|decode[ds]?|checks?|checked|gave|agree[ds]?|tested|"
    r"exercised|verified)\b"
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
    if (record.get("outcome") != "qualified"
            or record.get("downloaded_bytes") != "verified"):
        bad("does not record qualified, verified downloaded bytes")
    if record.get("unknowns") != release_spec.V12_UNKNOWNS:
        bad("unknowns differ from the release definition")
    if record.get("unproven_claims") != release_spec.V12_UNPROVEN_CLAIMS:
        bad("unproven_claims differ from the release definition")
    return problems


def linux_lanes_pass(record):
    """Every adapter lane and result in the hosted Linux record is a pass."""
    lanes = record.get("lanes") or {}
    region = record.get("region") or {}
    return (
        all((lanes.get(name) or {}).get("outcome") == "pass"
            for name in V12_LINUX_LANES)
        and (record.get("save") or {}).get("continuation") == "pass"
        and (record.get("mapper") or {}).get("pages_distinct") is True
        and (record.get("state") or {}).get("save_load") == "pass"
        and region.get("notice") == region.get("restore") == "pass"
    )


def check_v12_adoption(root, digests):
    """The combined record and both host records agree on the released bytes.

    Returns ``(problems, records)`` with the host records that could be read.
    """
    problems = []
    records = {}

    def bad(relative, reason):
        problems.append("FAIL: %s: %s" % (relative, reason))

    combined = read_record(root, V12_ADOPTION_RECORD, problems)
    if combined is not None:
        if combined.get("adoption_outcome") != "pass":
            problems.append("FAIL: %s: adoption_outcome is %r, not 'pass'"
                            % (V12_ADOPTION_RECORD, combined.get("adoption_outcome")))
        if combined.get("asset_digests") != digests:
            problems.append("FAIL: %s: asset digests differ from the release record"
                            % V12_ADOPTION_RECORD)
    lanes = (combined or {}).get("lanes") or {}

    for host, relative in V12_LANE_RECORDS.items():
        lane = lanes.get(host) or {}
        if combined is not None:
            if lane.get("outcome") != "pass":
                bad(V12_ADOPTION_RECORD, "%s lane is not pass" % host)
            if (host == "macos"
                    and (lane.get("state") or {}).get("outcome") != "unknown"):
                bad(V12_ADOPTION_RECORD, "macOS state lane is not 'unknown'")
        record = read_record(root, relative, problems)
        if record is None:
            continue
        records[host] = record
        identity = tuple(record.get(key) for key in (
            "outcome", "source_sha", "release_tag", "asset_digests"))
        if identity != ("pass", V12_SOURCE_SHA, "v0.12.0", digests):
            bad(relative, "does not record a pass on the released bytes")
        elif host == "linux" and not linux_lanes_pass(record):
            bad(relative, "a Linux lane did not pass")
        elif (host == "macos"
                and (record.get("state") or {}).get("outcome") != "unknown"):
            bad(relative, "macOS state lane is not 'unknown'")
        elif combined is not None and any(
                lane.get(key) != record.get(key) for key in V12_LANE_KEYS):
            bad(relative, "disagrees with the combined record")
    return problems, records


def check_v12_image_records(root, record, linux, release_spec):
    """Each image record names the released archive and only what it ran."""
    problems = []
    digests = record.get("asset_digests") or {}
    containers = record.get("twin_container_digests") or {}
    fixtures = (linux or {}).get("fixtures") or {}
    archives = release_spec.RELEASE_SPECS["0.12.0"].archives
    names = {"macos": archives[release_spec.V04_KIND_DESKTOP],
             "linux": archives[release_spec.V04_KIND_LINUX]}

    for host, relative in V12_IMAGE_RECORDS.items():
        image = read_record(root, relative, problems)
        if image is None:
            continue

        def bad(reason):
            problems.append("FAIL: %s: %s" % (relative, reason))

        if image.get("outcome") != "pass":
            bad("outcome is %r, not 'pass'" % image.get("outcome"))
        archive = image.get("archive") or {}
        name = names[host]
        digest = digests.get(name, "absent from the release record")
        observed = (image.get("platform"), image.get("byte_source"),
                    image.get("release_tag"), image.get("source_sha"),
                    archive.get("name"), image.get("asset_digest"),
                    archive.get("sha256"))
        if observed != (host, "downloaded-release", "v0.12.0", V12_SOURCE_SHA,
                        name, digest, digest):
            bad("does not bind the released %s archive" % host)
        raw, smd, mdx = ((image.get("twins") or {}).get(key) or {}
                         for key in ("raw", "smd", "mdx"))
        if (raw.get("container_sha256"), smd.get("container_sha256"),
                mdx.get("container_sha256")) != (
                    fixtures.get("battery_save_sha256"),
                    containers.get("smd"), containers.get("mdx")):
            bad("twin container digests differ from the released fixtures")
        if (not raw.get("rom_digest")
                or raw.get("rom_digest") != smd.get("rom_digest")
                or "rom_digest" in mdx):
            bad("does not record save.bin and save.smd run and save.mdx only hashed")
    return problems


def check_v12_lane_records(root, record, release_spec):
    """Adoption, image twins and the SDK restore all pass on the released bytes."""
    digests = record.get("asset_digests") or {}
    problems, lane_records = check_v12_adoption(root, digests)
    linux = lane_records.get("linux")
    problems.extend(check_v12_image_records(root, record, linux, release_spec))

    restore = read_record(root, V12_SDK_RESTORE_RECORD, problems)
    if restore is None:
        return problems

    def bad(reason):
        problems.append("FAIL: %s: %s" % (V12_SDK_RESTORE_RECORD, reason))

    if (restore.get("schema") != V12_SDK_RESTORE_SCHEMA
            or restore.get("outcome") != "pass"
            or restore.get("release_tag") != "v0.12.0"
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

    expected = {
        key: dict(values, end_ticks=[
            field * values["field_ticks"] + V12_ACTIVE_TICKS
            for field in range(V12_PROBE_FIELDS)])
        for key, values in V12_TIMING.items()
    }
    for key, values in expected.items():
        if (restore.get("timing") or {}).get(key) != values:
            bad("region %s timing differs from the documented values" % key)
    for key, profile in V12_RESTORE_PROFILES.items():
        observed = ((restore.get("restore") or {}).get(key) or {}).get("end_ticks")
        if observed != expected[profile]["end_ticks"][V12_PROBE_FIELDS // 2:]:
            bad("restore %s field ticks differ from the documented values" % key)
    if linux is not None:
        roms = (linux.get("region") or {}).get("fixtures") or {}
        used = {
            "U": roms.get("tests/devices/roms/region-U.bin"),
            "E": roms.get("tests/devices/roms/region-E.bin"),
            "state_stress": (linux.get("fixtures") or {}).get("state_stress_sha256"),
        }
        if {key: (value or {}).get("sha256")
                for key, value in (restore.get("fixtures") or {}).items()} != used:
            bad("fixture digests differ from the Linux lane record")
    return problems


def v12_sentences(root):
    """Every public sentence about v0.12.0, as ``(page, sentence)``.

    The delivery page contributes its whole v0.12.0 section; the README,
    libretro and compatibility pages contribute each paragraph or table that
    names v0.12.0.
    """
    blocks = []
    raw = read_page(root, DELIVERY_DOC)
    if V12_SECTION in raw:
        section = raw.split(V12_SECTION, 1)[1].split("\n## ", 1)[0]
        blocks.extend((DELIVERY_DOC, part)
                      for part in re.split(r"\n\s*\n", section))
    for relative in (README_DOC, LIBRETRO_DOC, COMPATIBILITY_DOC):
        blocks.extend((relative, part)
                      for part in re.split(r"\n\s*\n", read_page(root, relative))
                      if "v0.12.0" in part)
    for relative, block in blocks:
        for sentence in re.split(r"(?<=[.!?])\s+|\s*\|\s*",
                                 " ".join(block.split())):
            yield relative, sentence


def check_v12_twin_claims(root):
    """Refuse a public sentence that says an unrun image twin ran."""
    problems = []
    for relative, sentence in v12_sentences(root):
        ran = re.search(V12_RUN_WORDS, sentence)
        reason = None
        if ("mdx" in sentence.lower()
                and not any(limit in sentence for limit in V12_MDX_LIMITS)
                and (ran or not re.search(V12_INVENTORY_WORDS, sentence))):
            reason = "names MDX without saying it was not run"
        elif ran and re.search(r"\btwins?\b", sentence) and ".smd" not in sentence:
            reason = "says an image twin ran without naming save.smd"
        if reason:
            problems.append("FAIL: %s: a v0.12.0 sentence %s: %r"
                            % (relative, reason, sentence))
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
    if V12_MDX_NOT_RUN not in published:
        bad("published v0.12.0 section does not state that save.mdx was not run")
    if V12_MACOS_STATE_SENTENCE not in published:
        bad("published v0.12.0 section does not keep the macOS libretro state "
            "lane unknown")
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
    problems.extend(check_v12_lane_records(root, record, release_spec))
    problems.extend(check_v12_pages(root, record))
    problems.extend(check_v12_twin_claims(root))
    return problems


def write_v12_tree(root):
    """A synthetic tree whose v0.12.0 record is complete and consistent."""
    from scripts.release import spec as release_spec

    archives = release_spec.RELEASE_SPECS["0.12.0"].archives
    sdk = archives[release_spec.V04_KIND_SDK]
    names = {"macos": archives[release_spec.V04_KIND_DESKTOP],
             "linux": archives[release_spec.V04_KIND_LINUX]}
    roster = [sdk] + sorted(names.values())
    roster += ["synthetic-asset-%02d" % n
               for n in range(len(roster), V12_ASSET_COUNT)]
    digests = {name: "%064x" % n for n, name in enumerate(roster, 1)}
    containers = {"smd": "b" * 64, "mdx": "c" * 64}
    publisher = {"run_id": "2", "run_attempt": 1, "correlation_id": "synthetic-id"}
    record = {
        "outcome": "qualified",
        "downloaded_bytes": "verified",
        "release_tag": "v0.12.0",
        "source_sha": V12_SOURCE_SHA,
        "source_commit": V12_SOURCE_SHA,
        "tag_commit": V12_SOURCE_SHA,
        "release_signature_status": V12_SIGNATURE_STATUS,
        "asset_digests": digests,
        "twin_container_digests": containers,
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
    host_results = {
        "outcome": "pass",
        "save": {"continuation": "pass"},
        "mapper": {"pages_distinct": True},
    }
    linux = dict(
        host_results,
        state={"save_load": "pass"},
        region={"notice": "pass", "restore": "pass", "fixtures": {
            "tests/devices/roms/region-U.bin": "d" * 64,
            "tests/devices/roms/region-E.bin": "e" * 64,
        }},
    )
    macos = dict(host_results, state={"outcome": "unknown"})
    combined = {"adoption_outcome": "pass", "asset_digests": digests,
                "lanes": {"linux": linux, "macos": macos}}
    identity = {"source_sha": V12_SOURCE_SHA, "release_tag": "v0.12.0",
                "asset_digests": digests}
    lane_records = {
        "linux": dict(
            linux, **identity,
            lanes={name: {"outcome": "pass"} for name in V12_LINUX_LANES},
            fixtures={"battery_save_sha256": "a" * 64,
                      "state_stress_sha256": "f" * 64}),
        "macos": dict(macos, **identity),
    }
    restore = {
        "schema": V12_SDK_RESTORE_SCHEMA,
        "outcome": "pass",
        "release_tag": "v0.12.0",
        "source_sha": V12_SOURCE_SHA,
        "restore": {
            key: {"outcome": "pass", "end_ticks": [
                field * V12_TIMING[profile]["field_ticks"] + V12_ACTIVE_TICKS
                for field in range(4, V12_PROBE_FIELDS)]}
            for key, profile in V12_RESTORE_PROFILES.items()},
        "timing": {
            key: dict(values, end_ticks=[
                field * values["field_ticks"] + V12_ACTIVE_TICKS
                for field in range(V12_PROBE_FIELDS)])
            for key, values in V12_TIMING.items()},
        "fixtures": {"U": {"sha256": "d" * 64}, "E": {"sha256": "e" * 64},
                     "state_stress": {"sha256": "f" * 64}},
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
        rows, ADOPTION_SENTENCE_V12, V12_MDX_NOT_RUN,
        V12_MACOS_STATE_SENTENCE + ".", CORRECTION_RULE, "## Later section", ""))
    pages = {
        V12_RELEASE_RECORD: json.dumps(record),
        V12_ADOPTION_RECORD: json.dumps(combined),
        V12_SDK_RESTORE_RECORD: json.dumps(restore),
        DELIVERY_DOC: delivery,
        COMPATIBILITY_DOC: ADOPTION_SENTENCE_V12 + "\n",
        README_DOC: "v0.12.0 carries the `save.smd` and `save.mdx` twins.\n",
        LIBRETRO_DOC: "The v0.12.0 result: `save.mdx` was hashed, not run.\n",
    }
    for host, relative in V12_LANE_RECORDS.items():
        pages[relative] = json.dumps(lane_records[host])
    for host, relative in V12_IMAGE_RECORDS.items():
        pages[relative] = json.dumps({
            "outcome": "pass", "platform": host,
            "byte_source": "downloaded-release", "release_tag": "v0.12.0",
            "source_sha": V12_SOURCE_SHA, "asset_digest": digests[names[host]],
            "archive": {"name": names[host], "sha256": digests[names[host]]},
            "twins": {
                "raw": {"container_sha256": "a" * 64, "rom_digest": "0" * 16},
                "smd": {"container_sha256": containers["smd"],
                        "rom_digest": "0" * 16},
                "mdx": {"container_sha256": containers["mdx"]},
            },
        })
    for relative, text in pages.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return digests


def altered(text, keys, value):
    """One JSON record with the value at ``keys`` replaced."""
    document = json.loads(text)
    target = document
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = value
    return json.dumps(document)


def v12_record_breaks(root):
    """``(page, altered text, expected messages)`` for the record and claim rules."""
    def text(relative):
        return (root / relative).read_text(encoding="utf-8")

    def edit(relative, keys, value, *messages):
        return (relative, altered(text(relative), keys, value), list(messages))

    def fail_line(relative, reason):
        return "FAIL: %s: %s" % (relative, reason)

    def claim(relative, sentence, reason):
        return (relative, text(relative) + "\n" + sentence + "\n",
                [fail_line(relative, "a v0.12.0 sentence %s: %r"
                           % (reason, sentence))])

    zero = "0" * 64
    macos_image = V12_IMAGE_RECORDS["macos"]
    linux_image = V12_IMAGE_RECORDS["linux"]
    macos_lane = V12_LANE_RECORDS["macos"]
    linux_lane = V12_LANE_RECORDS["linux"]
    unbound_macos = fail_line(macos_image, "does not bind the released macos archive")
    unbound_linux = fail_line(linux_image, "does not bind the released linux archive")
    failed_linux = fail_line(linux_lane, "does not record a pass on the released bytes")
    unverified = fail_line(V12_RELEASE_RECORD,
                           "does not record qualified, verified downloaded bytes")
    disagrees_macos = fail_line(macos_lane, "disagrees with the combined record")
    disagrees_linux = fail_line(linux_lane, "disagrees with the combined record")

    delivery = text(DELIVERY_DOC)
    inside = lambda sentence: delivery.replace(
        V12_MDX_NOT_RUN, V12_MDX_NOT_RUN + "\n\n" + sentence)
    twin_reason = "says an image twin ran without naming save.smd"
    mdx_reason = "names MDX without saying it was not run"

    def delivery_claim(sentence, reason):
        return (DELIVERY_DOC, inside(sentence), [fail_line(
            DELIVERY_DOC, "a v0.12.0 sentence %s: %r" % (reason, sentence))])

    return (
        edit(macos_image, ("release_tag",), "v0.9.1", unbound_macos),
        edit(macos_image, ("source_sha",), "0" * 40, unbound_macos),
        edit(macos_image, ("asset_digest",), zero, unbound_macos),
        edit(linux_image, ("archive", "sha256"), zero, unbound_linux),
        edit(linux_image, ("twins", "smd", "container_sha256"), zero,
             fail_line(linux_image,
                       "twin container digests differ from the released fixtures")),
        edit(linux_image, ("twins", "mdx", "rom_digest"), "0" * 16,
             fail_line(linux_image,
                       "does not record save.bin and save.smd run and save.mdx "
                       "only hashed")),
        edit(linux_lane, ("outcome",), "fail", failed_linux),
        edit(linux_lane, ("source_sha",), "0" * 40, failed_linux),
        edit(linux_lane, ("lanes", "state", "outcome"), "fail",
             fail_line(linux_lane, "a Linux lane did not pass")),
        edit(linux_lane, ("save", "extra"), "changed", disagrees_linux),
        edit(V12_ADOPTION_RECORD, ("lanes", "linux", "outcome"), "fail",
             fail_line(V12_ADOPTION_RECORD, "linux lane is not pass"),
             disagrees_linux),
        edit(macos_lane, ("state", "outcome"), "pass",
             fail_line(macos_lane, "macOS state lane is not 'unknown'")),
        edit(V12_ADOPTION_RECORD, ("lanes", "macos", "state", "outcome"), "pass",
             fail_line(V12_ADOPTION_RECORD, "macOS state lane is not 'unknown'"),
             disagrees_macos),
        edit(V12_RELEASE_RECORD, ("downloaded_bytes",), "not_verified", unverified),
        edit(V12_RELEASE_RECORD, ("outcome",), "failed", unverified),
        edit(V12_SDK_RESTORE_RECORD, ("timing", "E", "lines_per_field"), 262,
             fail_line(V12_SDK_RESTORE_RECORD,
                       "region E timing differs from the documented values")),
        edit(V12_SDK_RESTORE_RECORD, ("timing", "U", "master_hz"), 53203424,
             fail_line(V12_SDK_RESTORE_RECORD,
                       "region U timing differs from the documented values")),
        edit(V12_SDK_RESTORE_RECORD, ("restore", "E", "end_ticks"), [],
             fail_line(V12_SDK_RESTORE_RECORD,
                       "restore E field ticks differ from the documented values")),
        edit(V12_SDK_RESTORE_RECORD, ("fixtures", "U", "sha256"), zero,
             fail_line(V12_SDK_RESTORE_RECORD,
                       "fixture digests differ from the Linux lane record")),
        (DELIVERY_DOC, delivery.replace(V12_MDX_NOT_RUN, ""),
         [fail_line(DELIVERY_DOC, "published v0.12.0 section does not state that "
                    "save.mdx was not run")]),
        (DELIVERY_DOC, delivery.replace(
            V12_MACOS_STATE_SENTENCE, "The macOS libretro state lane is a `pass`"),
         [fail_line(DELIVERY_DOC, "published v0.12.0 section does not keep the "
                    "macOS libretro state lane unknown")]),
        delivery_claim("The committed image twins passed through the downloaded "
                       "core.", twin_reason),
        delivery_claim("The `.smd` and `.mdx` twins reached the same decoded "
                       "identity.", mdx_reason),
        delivery_claim("MDX is covered on the downloaded bytes.", mdx_reason),
        claim(README_DOC, "In v0.12.0 the `save.mdx` member loaded.", mdx_reason),
        claim(LIBRETRO_DOC, "The v0.12.0 image twin checks passed.", twin_reason),
    )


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
             ["FAIL: docs/delivery.md: published v0.12.0 table lacks the row %r"
              % row]),
            (V12_ADOPTION_RECORD, adoption.replace('"pass"', '"partial"', 1),
             ["FAIL: evidence/v12-adoption.json: adoption_outcome is 'partial', "
              "not 'pass'"]),
            (DELIVERY_DOC, delivery.replace(CORRECTION_RULE, ""),
             ["FAIL: docs/delivery.md: published v0.12.0 section omits the "
              "correction rule"]),
            (DELIVERY_DOC, delivery.replace(PUBLISHED_V12_HEADING, ""),
             ["FAIL: docs/delivery.md: missing '### Published v0.12.0 release' "
              "section"]),
        ) + v12_record_breaks(root)
        for relative, broken, messages in breaks:
            original = (root / relative).read_text(encoding="utf-8")
            (root / relative).write_text(broken, encoding="utf-8")
            observed = check_published_v12(root)
            (root / relative).write_text(original, encoding="utf-8")
            if observed != messages:
                return "expected %r, observed %r" % (messages, observed)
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
