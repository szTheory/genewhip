#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the committed bus-window evidence ledger against its fixtures and gate.

``evidence/bus_sources.json`` is the machine-checked record behind the Phase 41
bus-window behaviors. The row schema belongs to ``evidence_authority``, so this
contract imports that validator instead of forking it. The bus ledger adds the
four bus constants, the fixture bindings and the control bindings to the
mutation gate.

The ledger carries four rows: the byte-only serial window decode and its
measured reset read table, and the Z80 RAM word write and read lanes. The
serial read value is ``declared-approximate`` because the core does not model
serial transmit/receive dynamics; the Z80 word lane is ``measured-secondary``.

This contract checks the schema and version, validates every row with the
shared authority module, requires the four expected constants in order,
re-hashes each committed fixture and binds every declared control mutation id
to the mutation gate's actual first assertion. ``--check`` additionally proves
twelve named invariants falsifiable by mutating an in-memory copy and requiring
the named refusal token: emulator-derived promotion, an open authority class, a
malformed digest, a duplicate constant, an empty ledger, a digest mismatch, a
swapped control assertion, a negated control clause, an authored-fixture digest
tamper, a fourth authored-fixture entry, an absolute authored source and a
changed authored-source digest.

Standard library only. Run isolated with ``-I``.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import evidence_authority  # noqa: E402

LEDGER_PATH = ROOT / "evidence/bus_sources.json"
MUTATION_GATE = ROOT / "tests/api/bus_window_mutation_gate.py"
SCHEMA = "genewhip-bus-sources-v1"
SCHEMA_VERSION = 1
EXPECTED_CONSTANTS = (
    "gw_io_serial_window_byte_decode",
    "gw_io_serial_window_read_value",
    "gw_z80_ram_word_write_lane",
    "gw_z80_ram_word_read_duplicate",
)
# The authored `.bin` fixtures the public-hygiene gate admits through this ledger
# instead of a fixtures/manifest.json row (the 42-row authored-fixture
# denominator stays frozen). Each entry binds bytes, source, source bytes and
# notice. The fixture-to-source map is exact so a fourth entry cannot widen the
# public admission.
EXPECTED_AUTHORED_SOURCES = {
    "tests/devices/roms/io_window.bin": "tests/devices/roms/io_window.s",
    "tests/devices/roms/z80_ram_word.bin": "tests/devices/roms/z80_ram_word.s",
    "tests/devices/roms/init_combined.bin": "tests/devices/roms/init_combined.s",
}
EXPECTED_AUTHORED_FIXTURES = tuple(EXPECTED_AUTHORED_SOURCES)
MUTATION_ID = re.compile(r"\bM[1-9]\b")
MUTATION_NAME = re.compile(r"M[1-9]")
# A negated clause states the opposite of a control. The assertion labels are
# pinned literals and may themselves contain a negation (the untouched-latch
# label reads "serial write does not touch the port control"), so the label is
# stripped from the clause before this test; only the framing is checked.
NEGATION = re.compile(
    r"\b(?:not|never|no|cannot|without)\b|n't\b|\bfails?\s+to\b|\brefuses?\s+to\b",
    re.IGNORECASE)


class ContractError(AssertionError):
    """A named refusal: the ledger cannot back its evidence claim."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def sha256_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def repository_relative_source(path):
    """A public source path: relative POSIX `.s`, no traversal, drive or slash."""
    if not isinstance(path, str) or not path:
        return False
    pure = pathlib.PurePosixPath(path)
    return (not pure.is_absolute() and ".." not in pure.parts
            and "\\" not in path and ":" not in path and path.endswith(".s"))


def load_ledger_text(text):
    """Parse ledger JSON, refusing any duplicated object key."""

    def unique_pairs(pairs):
        document = {}
        for key, value in pairs:
            if key in document:
                raise ValueError("object-duplicate-key: " + key)
            document[key] = value
        return document

    return json.loads(text, object_pairs_hook=unique_pairs)


def check_fixture_binding(row):
    constant = row["constant"]
    digest = row["fixture_digest"]
    check(isinstance(digest, str) and digest, "fixture-digest-missing: " + constant)
    check(evidence_authority.HEX64.fullmatch(digest) is not None,
          "fixture-digest-malformed: " + constant)
    fixture = pathlib.Path(ROOT) / row["fixture"]
    check(fixture.is_file(), "fixture-missing: " + constant)
    check(sha256_file(fixture) == digest, "fixture-digest-mismatch: " + constant)


_MUTATION_EXPECTATIONS = None


def mutation_expectations():
    """Map each mutation id to the first assertion the gate requires it to fail."""
    global _MUTATION_EXPECTATIONS
    if _MUTATION_EXPECTATIONS is None:
        spec = importlib.util.spec_from_file_location(
            "bus_window_mutation_gate", MUTATION_GATE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MUTATION_EXPECTATIONS = {
            label.split()[0]: expectation
            for label, _source, _old, _new, expectation in module.MUTATIONS
        }
    return _MUTATION_EXPECTATIONS


def check_control_prose(row):
    """Bind each mutation id to its own positive clause and the gate's assertion.

    The structured ``mutations`` entries are the declared binding; the prose is
    accepted only when each id appears in exactly one clause, that clause carries
    the id's own first assertion, and the clause is not negated. A swap of either
    half, or a "does not" framing, is refused rather than passing on a substring.
    """
    constant = row["constant"]
    control = row.get("control", {})
    failing_before = control.get("failing_before", "")
    check(isinstance(failing_before, str) and failing_before,
          "control-failing-before-missing: " + constant)
    declared = control.get("mutations")
    check(isinstance(declared, list) and declared,
          "control-mutations-missing: " + constant)

    expectations = mutation_expectations()
    binding = {}
    for entry in declared:
        check(isinstance(entry, dict), "control-mutation-malformed: " + constant)
        mutation = entry.get("id")
        assertion = entry.get("first_assertion")
        check(isinstance(mutation, str) and MUTATION_NAME.fullmatch(mutation),
              "control-mutation-malformed: %s: %r" % (constant, mutation))
        check(mutation not in binding,
              "control-mutation-duplicate: %s: %s" % (constant, mutation))
        check(mutation in expectations,
              "control-names-unknown-mutation: %s: %s" % (constant, mutation))
        check(assertion == expectations[mutation],
              "control-prose-mismatch: %s: %s declares %r, gate expects %r"
              % (constant, mutation, assertion, expectations[mutation]))
        binding[mutation] = assertion

    named = MUTATION_ID.findall(failing_before)
    check(named, "control-names-no-mutation: " + constant)
    check(set(named) == set(binding),
          "control-prose-mismatch: %s names %s, declares %s"
          % (constant, sorted(set(named)), sorted(binding)))

    clauses = [clause.strip() for clause in failing_before.split(";")
               if clause.strip()]
    for mutation, assertion in binding.items():
        owners = [clause for clause in clauses
                  if mutation in MUTATION_ID.findall(clause)]
        check(len(owners) == 1,
              "control-prose-mismatch: %s: %s appears in %d clauses"
              % (constant, mutation, len(owners)))
        clause = owners[0]
        framing = clause
        for label in set(binding.values()):
            framing = framing.replace(label, "")
        check(NEGATION.search(framing) is None,
              "control-prose-negated: %s: %s" % (constant, mutation))
        check(assertion in clause,
              "control-prose-mismatch: %s: %s expects %r"
              % (constant, mutation, assertion))
        clause_expectations = {binding[other]
                               for other in MUTATION_ID.findall(clause)}
        check(len(clause_expectations) <= 1,
              "control-prose-mismatch: %s: one clause binds %s to conflicting "
              "assertions" % (constant, sorted(set(MUTATION_ID.findall(clause)))))


def check_authored_fixtures(document):
    """Bind the three authored bus-window fixtures to their sources and bytes.

    The public-hygiene gate admits a `.bin` only through an admitted manifest row
    or this digest-bound authored-fixture section. Requiring the exact three
    fixture-to-source pairs, a repository-relative `.s`, the current `.bin` and
    `.s` digests and the source file keeps the admission closed: a missing entry,
    a fourth entry, an absolute source, a changed byte or a changed source fails
    here before the public scan can rely on it.
    """
    entries = document.get("authored_fixtures")
    check(isinstance(entries, list), "authored-fixtures-missing")
    names = [entry.get("fixture") if isinstance(entry, dict) else None
             for entry in entries]
    check(names == list(EXPECTED_AUTHORED_FIXTURES),
          "authored-fixtures-unexpected: %r" % (names,))
    for entry in entries:
        name = entry["fixture"]
        digest = entry.get("sha256")
        check(isinstance(digest, str)
              and evidence_authority.HEX64.fullmatch(digest) is not None,
              "authored-fixture-digest-malformed: " + name)
        fixture = pathlib.Path(ROOT) / name
        check(fixture.is_file(), "authored-fixture-missing: " + name)
        check(sha256_file(fixture) == digest,
              "authored-fixture-digest-mismatch: " + name)
        source = entry.get("source")
        check(repository_relative_source(source),
              "authored-fixture-source-invalid: " + name)
        check(source == EXPECTED_AUTHORED_SOURCES[name],
              "authored-fixture-source-mismatch: " + name)
        source_path = pathlib.Path(ROOT) / source
        check(source_path.is_file(), "authored-fixture-source-missing: " + name)
        source_digest = entry.get("source_sha256")
        check(isinstance(source_digest, str)
              and evidence_authority.HEX64.fullmatch(source_digest) is not None,
              "authored-fixture-source-digest-malformed: " + name)
        check(sha256_file(source_path) == source_digest,
              "authored-fixture-source-digest-mismatch: " + name)


def validate_document(document):
    """Validate the ledger, its four constants, the fixture binding and controls."""
    check(isinstance(document, dict), "authority-ledger-empty")
    check(document.get("schema") == SCHEMA,
          "schema-mismatch: %r" % (document.get("schema"),))
    check(document.get("schema_version") == SCHEMA_VERSION,
          "schema-version-mismatch: %r" % (document.get("schema_version"),))

    evidence_authority.validate_ledger(document)
    rows = document["rows"]
    constants = [row["constant"] for row in rows]
    check(constants == list(EXPECTED_CONSTANTS),
          "authority-unexpected-constants: %r" % (constants,))
    for row in rows:
        check_fixture_binding(row)
        check_control_prose(row)
    check_authored_fixtures(document)

    approximate = [row for row in rows
                   if row["status"] == "declared-approximate"]
    check(approximate, "authority-declared-approximate-missing")
    note = approximate[0].get("note", "")
    check(isinstance(note, str) and "not modeled" in note.casefold(),
          "declared-approximate-note-missing: " + approximate[0]["constant"])

    bindings = sum(len(row["control"]["mutations"]) for row in rows)
    return "%d rows, %d mutation bindings" % (len(rows), bindings)


def expect_refusal(token, function, *arguments, **keywords):
    try:
        function(*arguments, **keywords)
    except (ContractError, ValueError) as error:
        check(token in str(error), "control %s raised %r" % (token, str(error)))
        print("control ok: %s (%s)" % (token, error))
    else:
        raise ContractError("corrupt ledger accepted: " + token)


def check_controls(document):
    """Each control changes exactly one invariant the checker must catch."""
    promotion = copy.deepcopy(document)
    promotion["rows"][0]["authority_class"] = "emulator-derived"
    expect_refusal("emulator-derived-promotion",
                   evidence_authority.validate_ledger, promotion)

    open_class = copy.deepcopy(document)
    open_class["rows"][0]["authority_class"] = "inferred"
    expect_refusal("authority-class-not-closed",
                   evidence_authority.validate_ledger, open_class)

    malformed = copy.deepcopy(document)
    malformed["rows"][0]["fixture_digest"] = "not-a-digest"
    expect_refusal("fixture-digest-malformed", validate_document, malformed)

    duplicate = copy.deepcopy(document)
    duplicate["rows"][1]["constant"] = duplicate["rows"][0]["constant"]
    expect_refusal("authority-duplicate-constant",
                   evidence_authority.validate_ledger, duplicate)

    empty = copy.deepcopy(document)
    empty["rows"] = []
    expect_refusal("authority-ledger-empty",
                   evidence_authority.validate_ledger, empty)

    mismatch = copy.deepcopy(document)
    mismatch["rows"][0]["fixture_digest"] = "0" * 64
    expect_refusal("fixture-digest-mismatch", validate_document, mismatch)

    # A swapped attribution must be refused, not merely co-present.
    prose_swap = copy.deepcopy(document)
    control = prose_swap["rows"][0]["control"]
    first, second = control["mutations"][0], control["mutations"][1]
    check(first["first_assertion"] != second["first_assertion"],
          "control fixture mutations share an assertion")
    swapped = (control["failing_before"]
               .replace(first["first_assertion"], "\0")
               .replace(second["first_assertion"], first["first_assertion"])
               .replace("\0", second["first_assertion"]))
    check(swapped != control["failing_before"],
          "control fixture prose does not carry both assertions")
    control["failing_before"] = swapped
    expect_refusal("control-prose-mismatch", validate_document, prose_swap)

    negated = copy.deepcopy(document)
    control = negated["rows"][0]["control"]
    negated_prose = control["failing_before"].replace(
        "makes bus_window_contract", "does not make bus_window_contract", 1)
    check(negated_prose != control["failing_before"],
          "control fixture prose has no negatable clause")
    control["failing_before"] = negated_prose
    expect_refusal("control-prose-negated", validate_document, negated)

    # The authored-fixture admission is digest-bound: changing one byte in the
    # ledger's recorded digest must lose the public-hygiene exception.
    authored = copy.deepcopy(document)
    authored["authored_fixtures"][0]["sha256"] = "0" * 64
    expect_refusal("authored-fixture-digest-mismatch", validate_document, authored)

    # The admission is pinned to the exact three fixture-to-source pairs. A
    # fourth entry cannot widen it, an absolute source is refused, and the
    # recorded source digest must match the cited `.s`.
    fourth = copy.deepcopy(document)
    fourth["authored_fixtures"].append({
        "fixture": "tests/devices/roms/extra.bin",
        "sha256": "0" * 64,
        "source": "tests/devices/roms/extra.s",
        "source_sha256": "0" * 64,
    })
    expect_refusal("authored-fixtures-unexpected", validate_document, fourth)

    absolute = copy.deepcopy(document)
    absolute["authored_fixtures"][0]["source"] = "/etc/hosts"
    expect_refusal("authored-fixture-source-invalid", validate_document, absolute)

    source_tamper = copy.deepcopy(document)
    source_tamper["authored_fixtures"][0]["source_sha256"] = "0" * 64
    expect_refusal("authored-fixture-source-digest-mismatch",
                   validate_document, source_tamper)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="also run the twelve falsifiability controls")
    args = parser.parse_args(argv)
    try:
        document = load_ledger_text(LEDGER_PATH.read_text(encoding="utf-8"))
        summary = validate_document(document)
        if args.check:
            check_controls(document)
        print("bus_sources_contract: PASS (%s)" % summary)
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError,
            IndexError, json.JSONDecodeError) as error:
        print("bus_sources_contract: FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
