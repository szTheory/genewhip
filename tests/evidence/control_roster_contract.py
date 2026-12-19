#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Enforce the VDP ledger's control roster and generate the v0.7 delta record.

``evidence/vdp_sources.json`` claims a paired failing-before/passing-after
control for every ``modeled`` and ``declared-approximate`` row. Until now that
claim was prose: nothing checked that the row's fixture is a CTest-registered
binary, so a row could name a fixture that no lane ever builds or runs.

This contract closes that gap. For every bound row it requires a non-empty
fixture path, both control halves and a registration in
``tests/devices/CMakeLists.txt`` or the root ``CMakeLists.txt``:

* a ``.c`` fixture needs both an ``add_executable`` target equal to its
  basename and an ``add_test`` ``COMMAND`` that names that target
  (``tests/devices/vdp_dma_timing_contract.c`` -> ``vdp_dma_timing_contract``);
* a ``.py`` or ``.json`` fixture path must resolve to an exact token inside an
  ``add_test`` ``COMMAND`` (``tests/devices/raster_toy.py``,
  ``tests/devices/roms/sprites.expect.json``).

The same pass generates ``evidence/phase35-ledger-delta.json``: the status
counts, the per-phase history and the v0.7 delta against the Phase 30 start.
The record is never hand-typed. ``--check`` recomputes every count, re-reads the
historical ledgers from git where the boundary commit is present, and fails by
name when the committed record disagrees. ``--write`` regenerates it; that
requires the boundary commits, because a delta with invented history is not a
delta.

Each invariant is proved falsifiable by mutating an in-memory copy and
requiring the named refusal token.

Standard library only. Run isolated with ``-I``.
"""
import argparse
import copy
import json
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import evidence_authority  # noqa: E402

LEDGER_PATH = ROOT / "evidence/vdp_sources.json"
RECORD_PATH = ROOT / "evidence/phase35-ledger-delta.json"
RECORD_SCHEMA = "genewhip-v07-ledger-delta-v1"
LEDGER_SCHEMA = "genewhip-vdp-sources-v1"
BOUND_STATUSES = ("modeled", "declared-approximate")
STATUS_KEYS = ("modeled", "declared-approximate", "declared-unknown", "not-implemented")
COUNT_KEYS = ("rows",) + STATUS_KEYS

# The two registration sources the plan names. tests/api has no CMakeLists.txt;
# observation_contract is registered in the root file.
REGISTRATION_SOURCES = ("tests/devices/CMakeLists.txt", "CMakeLists.txt")

# The Phase 30 boundary the v0.7 delta is measured from.
PHASE30_START = {"rows": 53, "modeled": 30, "declared-approximate": 4,
                 "declared-unknown": 13, "not-implemented": 6}
# Every ledger commit between the Phase 30 start and the current tree.
HISTORY = (("31", "03a75776"), ("32", "38634046"), ("33", "a41af063"),
           ("34", "c53ffd4f"))
START_REVISION = "dd562b03"

# The milestone delta the release reports. Pinned so a ledger edit that changes
# it must regenerate the record and update this line deliberately.
EXPECTED_DELTA = {"rows": 18, "modeled": 10, "declared-approximate": 4,
                  "declared-unknown": 9, "not-implemented": -5}

FORBIDDEN = ("/Users/", "/home/", "/private/", "/tmp/", "@")

# A fixture name no CMake file registers, used by the mutation control.
UNREGISTERED_FIXTURE = "tests/devices/not_a_registered_fixture.c"


class ContractError(AssertionError):
    """A named refusal: the ledger cannot back its control claim."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def write_json(path, document):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def privacy_scan(document):
    """Refuse to serialize any private path or email-like token."""
    text = json.dumps(document, sort_keys=True)
    for needle in FORBIDDEN:
        if needle in text:
            raise ContractError("record carries forbidden token %r" % needle)


def git(*arguments):
    return subprocess.run(["git", "-C", str(ROOT), *arguments],
                          capture_output=True, text=True, timeout=120)


def ledger_at(revision):
    """The ledger document at a commit, or None when the object is absent."""
    present = git("cat-file", "-e", revision + "^{commit}")
    if present.returncode != 0:
        return None
    shown = git("show", revision + ":evidence/vdp_sources.json")
    check(shown.returncode == 0,
          "history-read-failed: %s (%s)" % (revision, shown.stderr.strip()))
    return json.loads(shown.stdout)


def status_counts(rows):
    """Count rows per closed status, refusing an unknown status by name."""
    counts = {key: 0 for key in STATUS_KEYS}
    for row in rows:
        check(isinstance(row, dict), "authority-row-not-an-object")
        status = row.get("status")
        check(status in counts, "authority-status-not-closed: %s" % (status,))
        counts[status] += 1
    return {"rows": len(rows), **counts}


def delta_from(counts):
    return {key: counts[key] - PHASE30_START[key] for key in COUNT_KEYS}


def strip_cmake_comments(text):
    """Drop full-line CMake comments so a commented-out command never counts.

    Only whole comment lines are removed: a ``#`` inside a quoted argument
    (for example a URL or a preprocessor define) is part of a real command and
    must survive.
    """
    return "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith("#"))


def cmake_commands(text, keyword):
    """Yield the parenthesised body of every ``keyword(...)`` invocation.

    A balanced, quote-aware scan is required because an ``add_test`` command
    spans lines and its arguments may contain generator expressions. Matching
    the whole file as one string cannot tell a real registration from a comment
    or a ``set(...)`` list, which is exactly the gap this contract closes.
    """
    pattern = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(keyword) + r"\s*\(")
    for match in pattern.finditer(text):
        depth = 1
        index = match.end()
        quoted = False
        while index < len(text) and depth:
            char = text[index]
            if char == '"' and text[index - 1] != "\\":
                quoted = not quoted
            elif not quoted:
                if char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
            index += 1
        check(depth == 0, "unbalanced-cmake-command: " + keyword)
        yield text[match.end():index - 1]


def command_tokens(body):
    return [token.strip('"') for token in body.split() if token.strip('"')]


def foreach_variables(text):
    """Map a ``foreach`` loop variable to its literal expansion."""
    loops = {}
    for match in re.finditer(r"foreach\(\s*([A-Za-z0-9_]+)\s+([^)]*)\)", text):
        loops.setdefault(match.group(1), []).extend(match.group(2).split())
    return loops


def expand_target(token, loops):
    """Expand a ``${variable}`` target through a foreach loop, or keep it."""
    match = re.fullmatch(r"\$\{([A-Za-z0-9_]+)\}", token)
    if match:
        return list(loops.get(match.group(1), []))
    return [token]


def resolve_token(token, source_dir):
    """Resolve a CMake source-dir variable so a fixture path compares exactly."""
    for variable, base in (("${CMAKE_CURRENT_SOURCE_DIR}", source_dir),
                           ("${PROJECT_SOURCE_DIR}", pathlib.PurePosixPath(".")),
                           ("${CMAKE_SOURCE_DIR}", pathlib.PurePosixPath("."))):
        if token.startswith(variable):
            rest = token[len(variable):].lstrip("/")
            return str(pathlib.PurePosixPath(base) / rest)
    return token


def registration_index():
    """The add_executable targets and every add_test command's resolved tokens."""
    executables = set()
    commands = []
    for relative in REGISTRATION_SOURCES:
        text = strip_cmake_comments(
            (ROOT / relative).read_text(encoding="utf-8"))
        source_dir = pathlib.PurePosixPath(relative).parent
        loops = foreach_variables(text)
        for body in cmake_commands(text, "add_executable"):
            tokens = command_tokens(body)
            if tokens:
                executables.update(expand_target(tokens[0], loops))
        for body in cmake_commands(text, "add_test"):
            tokens = command_tokens(body)
            if "COMMAND" not in tokens:
                continue
            commands.append([resolve_token(token, source_dir)
                             for token in tokens[tokens.index("COMMAND") + 1:]])
    return executables, commands


def check_registration(row, executables, commands):
    """Require the row's fixture to be reachable from a registered CTest entry."""
    fixture = pathlib.PurePosixPath(row["fixture"])
    constant = row.get("constant")
    if fixture.suffix == ".c":
        # A compiled fixture needs both an add_executable target and an
        # add_test COMMAND that names it; a bare executable is never run.
        check(fixture.stem in executables,
              "fixture-not-registered: " + str(constant))
        check(any(fixture.stem in command for command in commands),
              "fixture-not-registered: " + str(constant))
    else:
        check(any(str(fixture) in command for command in commands),
              "fixture-not-registered: " + str(constant))


def check_roster(document, executables, commands):
    """Validate every bound row's fixture, control halves and registration.

    The bound-row checks run before the shared validator so this contract's
    named refusal (``control-half-missing``) is the one a dropped half reports.
    """
    rows = document["rows"]
    bound = 0
    with_halves = 0
    for row in rows:
        check(isinstance(row, dict), "ledger-row-not-an-object")
        if row.get("status") not in BOUND_STATUSES:
            continue
        bound += 1
        constant = row.get("constant")
        fixture = row.get("fixture")
        check(isinstance(fixture, str) and fixture,
              "fixture-missing: " + str(constant))
        control = row.get("control")
        check(isinstance(control, dict),
              "control-half-missing: %s (control)" % constant)
        halves = 0
        for key in ("failing_before", "passing_after"):
            value = control.get(key)
            check(isinstance(value, str) and value,
                  "control-half-missing: %s (%s)" % (constant, key))
            halves += 1
        if halves == 2:
            with_halves += 1
        check_registration(row, executables, commands)
    # REG-03's empty case: a roster with nothing to check is invalid, not a
    # vacuous pass. The same holds for the unknown half of the report.
    check(bound > 0, "bound-roster-empty")
    check(any(row.get("status") == "declared-unknown" for row in rows),
          "unknown-roster-empty")
    evidence_authority.validate_ledger(document)
    return bound, with_halves


def build_record(document, bound, with_halves):
    """Generate the delta record from the ledger and its git history."""
    counts = status_counts(document["rows"])
    phases = []
    start = ledger_at(START_REVISION)
    check(start is not None,
          "history-required-for-write: phase-30 %s" % START_REVISION)
    start_counts = status_counts(start["rows"])
    check(start_counts == PHASE30_START,
          "history-start-mismatch: %r" % (start_counts,))
    phases.append({"phase": "30", "revision": START_REVISION,
                   "counts": start_counts, "source": "git-history"})
    for phase, revision in HISTORY:
        historical = ledger_at(revision)
        check(historical is not None,
              "history-required-for-write: phase-%s %s" % (phase, revision))
        phases.append({"phase": phase, "revision": revision,
                       "counts": status_counts(historical["rows"]),
                       "source": "git-history"})
    phases.append({"phase": "current", "revision": None,
                   "counts": counts, "source": "ledger"})
    record = {
        "schema": RECORD_SCHEMA,
        "ledger": "evidence/vdp_sources.json",
        "start": {"phase": "30", "revision": START_REVISION,
                  "counts": dict(PHASE30_START)},
        "phases": phases,
        "counts": counts,
        "delta": delta_from(counts),
        "controls": {
            "bound_rows": bound,
            "bound_rows_with_both_halves": with_halves,
            "bound_rows_registered": bound,
            "bound_statuses": list(BOUND_STATUSES),
            "registration_sources": list(REGISTRATION_SOURCES),
        },
        "privacy": {"scan": "pass", "forbidden_tokens": 0},
    }
    privacy_scan(record)
    return record


def check_record(record, document, bound, with_halves):
    """Recompute every count and delta; refuse by name on any disagreement."""
    check(record.get("schema") == RECORD_SCHEMA,
          "delta-record-schema-mismatch: %r" % (record.get("schema"),))
    check(record.get("ledger") == "evidence/vdp_sources.json",
          "delta-record-mismatch: ledger")
    counts = status_counts(document["rows"])
    check(record.get("counts") == counts, "delta-record-mismatch: counts")
    start = record.get("start") or {}
    check(start.get("phase") == "30", "delta-record-mismatch: start.phase")
    check(start.get("revision") == START_REVISION,
          "delta-record-mismatch: start.revision")
    check(start.get("counts") == PHASE30_START,
          "delta-record-mismatch: start.counts")
    delta = delta_from(counts)
    check(record.get("delta") == delta, "delta-record-mismatch: delta")
    check(delta == EXPECTED_DELTA,
          "delta-record-mismatch: v0.7 delta %r, pinned %r"
          % (delta, EXPECTED_DELTA))

    phases = record.get("phases")
    check(isinstance(phases, list) and phases,
          "delta-record-mismatch: phases")
    current = phases[-1] or {}
    check(isinstance(current, dict), "delta-record-mismatch: phases.current")
    check(current.get("phase") == "current",
          "delta-record-mismatch: phases.current")
    check(current.get("counts") == counts,
          "delta-record-mismatch: phases.current.counts")
    by_phase = {row.get("phase"): row for row in phases if isinstance(row, dict)}
    expected_phases = ["30"] + [phase for phase, _ in HISTORY] + ["current"]
    check([row.get("phase") for row in phases] == expected_phases,
          "delta-record-mismatch: phases order")
    historical = [("30", START_REVISION)] + list(HISTORY)
    for phase, revision in historical:
        check(by_phase[phase].get("revision") == revision,
              "delta-record-mismatch: phase-%s revision" % phase)
        document_at = ledger_at(revision)
        if document_at is None:
            print("RECORDED: history-unavailable phase-%s %s" % (phase, revision))
            continue
        expected = status_counts(document_at["rows"])
        check(by_phase[phase].get("counts") == expected,
              "delta-record-mismatch: phase-%s counts" % phase)

    controls = record.get("controls") or {}
    check(controls.get("bound_rows") == bound,
          "delta-record-mismatch: controls.bound_rows")
    check(controls.get("bound_rows_with_both_halves") == with_halves,
          "delta-record-mismatch: controls.bound_rows_with_both_halves")
    check(controls.get("bound_rows_registered") == bound,
          "delta-record-mismatch: controls.bound_rows_registered")
    check(controls.get("bound_statuses") == list(BOUND_STATUSES),
          "delta-record-mismatch: controls.bound_statuses")
    check(controls.get("registration_sources") == list(REGISTRATION_SOURCES),
          "delta-record-mismatch: controls.registration_sources")
    privacy = record.get("privacy") or {}
    check(privacy.get("scan") == "pass", "delta-record-mismatch: privacy.scan")
    check(privacy.get("forbidden_tokens") == 0,
          "delta-record-mismatch: privacy.forbidden_tokens")
    privacy_scan(record)


def expect_refusal(token, function, *arguments, **keywords):
    try:
        function(*arguments, **keywords)
    except (ContractError, ValueError) as error:
        check(token in str(error), "control %s raised %r" % (token, str(error)))
        print("control ok: %s (%s)" % (token, error))
    else:
        raise ContractError("corrupt ledger accepted: " + token)


def check_controls(document, record, executables, commands):
    """Each control changes exactly one invariant the contract must catch."""
    dropped = copy.deepcopy(document)
    target = next(row for row in dropped["rows"]
                  if row.get("status") in BOUND_STATUSES)
    target["control"]["passing_after"] = ""
    expect_refusal("control-half-missing", check_roster, dropped, executables,
                   commands)

    unregistered = copy.deepcopy(document)
    target = next(row for row in unregistered["rows"]
                  if row.get("status") in BOUND_STATUSES)
    target["fixture"] = UNREGISTERED_FIXTURE
    expect_refusal("fixture-not-registered", check_roster, unregistered,
                   executables, commands)

    emptied = copy.deepcopy(document)
    for row in emptied["rows"]:
        if row.get("status") in BOUND_STATUSES:
            row["status"] = "declared-unknown"
    expect_refusal("bound-roster-empty", check_roster, emptied, executables,
                   commands)

    # REG-03's ordering case: a shuffled ledger computes the same counts.
    shuffled = copy.deepcopy(document)
    shuffled["rows"] = list(reversed(shuffled["rows"]))
    check(status_counts(shuffled["rows"]) == status_counts(document["rows"]),
          "control failed: reordering changed the status counts")
    print("control ok: reordering-keeps-counts")

    fabricated = copy.deepcopy(record)
    fabricated["counts"]["modeled"] += 1
    expect_refusal("delta-record-mismatch", check_record, fabricated,
                   document, record["controls"]["bound_rows"],
                   record["controls"]["bound_rows_with_both_halves"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed ledger and delta record")
    parser.add_argument("--write", action="store_true",
                        help="regenerate the delta record from the ledger history")
    parser.add_argument("--out", type=pathlib.Path, default=RECORD_PATH)
    parser.add_argument("--ledger", type=pathlib.Path, default=LEDGER_PATH)
    args = parser.parse_args(argv)
    try:
        document = read_json(args.ledger)
        check(document.get("schema") == LEDGER_SCHEMA,
              "ledger-schema-mismatch: %r" % (document.get("schema"),))
        executables, commands = registration_index()
        bound, with_halves = check_roster(document, executables, commands)
        if args.write:
            record = build_record(document, bound, with_halves)
            write_json(args.out, record)
            print("PASS: control_roster_contract (write, %d bound rows)"
                  % bound)
            return 0
        check(args.out.is_file(),
              "delta-record-missing: %s" % args.out)
        record = read_json(args.out)
        check_record(record, document, bound, with_halves)
        check_controls(document, record, executables, commands)
        counts = record["counts"]
        print("PASS: control_roster_contract (%d rows: %d modeled, "
              "%d declared-approximate, %d declared-unknown, %d "
              "not-implemented; %d bound rows registered with both control "
              "halves; v0.7 delta %+d rows, %+d modeled, %+d approximate, "
              "%+d unknown, %+d not-implemented)"
              % (counts["rows"], counts["modeled"],
                 counts["declared-approximate"], counts["declared-unknown"],
                 counts["not-implemented"], bound, record["delta"]["rows"],
                 record["delta"]["modeled"],
                 record["delta"]["declared-approximate"],
                 record["delta"]["declared-unknown"],
                 record["delta"]["not-implemented"]))
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError,
            AttributeError, json.JSONDecodeError,
            subprocess.SubprocessError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
