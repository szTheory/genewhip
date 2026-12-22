#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the committed MDX image-source ledger against its fixture and policy.

``evidence/image_sources.json`` is the machine-checked record behind MDX-03. The
row schema belongs to ``evidence_authority`` (Phase 29), so this contract imports
that validator instead of forking it. The image ledger adds only the image
constants, the behavioural notes and the fixture binding.

The record is deliberately ``emulator-derived`` with ``declared-unknown`` status:
there is no independent non-emulator specification for MDX. This contract proves
that encoding, re-hashes the named Python fixture, pins the reviewable prose the
decision rests on, and binds each control mutation id to its own positive clause
and to the mutation gate's actual first assertion. ``--check`` additionally
proves nine named invariants falsifiable by mutating an in-memory copy and
requiring the named refusal token: emulator-derived promotion, an open authority
class, a malformed digest, a duplicate constant, an empty ledger, a digest
mismatch, a swapped prose attribution, a swapped structured assertion and a
negated control clause.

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

LEDGER_PATH = ROOT / "evidence/image_sources.json"
FIXTURE = ROOT / "tests/api/mdx_fixture_builder.py"
MUTATION_GATE = ROOT / "tests/api/mdx_decode_mutation_gate.py"
MUTATION_ID = re.compile(r"\bM[1-9]\b")
MUTATION_NAME = re.compile(r"M[1-9]")
NEGATION = re.compile(
    r"\b(?:not|never|no|cannot|without)\b|n't\b|\bfails?\s+to\b|\brefuses?\s+to\b",
    re.IGNORECASE)
SCHEMA = "genewhip-image-sources-v1"
SCHEMA_VERSION = 1
HEX64 = re.compile(r"[0-9a-f]{64}")
EXPECTED_CLASS = "emulator-derived"
EXPECTED_STATUS = "declared-unknown"
QUOTE = "This is a decision, not a fact from a source"
CONFLICT = "remove the first 4 bytes and the last byte"
NOTE_PHRASES = (
    "declared approximate / no independent non-emulator specification",
    CONFLICT,
    "Genesis Plus GX",
    "size - 5",
    "MAME",
    "0x4040",
    "circularity",
)


class ContractError(AssertionError):
    """A named refusal: the ledger cannot back its evidence claim."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def sha256_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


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


def check_prose(row):
    constant = row["constant"]
    note = row.get("note", "")
    citation = row.get("citation", "")
    check(isinstance(note, str) and note, "note-missing: " + constant)
    check(QUOTE in citation or QUOTE in note,
          "decision-quote-missing: " + constant)
    folded = note.casefold()
    for phrase in NOTE_PHRASES:
        check(phrase.casefold() in folded,
              "note-omits-%s: %s" % (phrase, constant))


def check_fixture_binding(row):
    constant = row["constant"]
    digest = row["fixture_digest"]
    check(isinstance(digest, str) and digest, "fixture-digest-missing: " + constant)
    check(HEX64.fullmatch(digest) is not None,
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
            "mdx_decode_mutation_gate", MUTATION_GATE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MUTATION_EXPECTATIONS = {
            label.split()[0]: expectation
            for label, _old, _new, expectation in module.MUTATIONS
        }
    return _MUTATION_EXPECTATIONS


def check_control_prose(row):
    """Bind each mutation id to its own positive clause and the gate's assertion.

    The structured ``mutations`` entries are the declared binding; the prose is
    accepted only when each id appears in exactly one clause, that clause carries
    the id's own first assertion, and the clause is not negated. A swap of either
    half, or a "does not" sentence, is refused rather than passing on a substring.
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
        check(NEGATION.search(clause) is None,
              "control-prose-negated: %s: %s" % (constant, mutation))
        check(assertion in clause,
              "control-prose-mismatch: %s: %s expects %r"
              % (constant, mutation, assertion))
        clause_expectations = {binding[other]
                               for other in MUTATION_ID.findall(clause)}
        check(len(clause_expectations) <= 1,
              "control-prose-mismatch: %s: one clause binds %s to conflicting "
              "assertions" % (constant, sorted(set(MUTATION_ID.findall(clause)))))


def validate_document(document):
    """Validate the ledger, the fixture binding and the reviewable prose."""
    check(isinstance(document, dict), "authority-ledger-empty")
    check(document.get("schema") == SCHEMA,
          "schema-mismatch: %r" % (document.get("schema"),))
    check(document.get("schema_version") == SCHEMA_VERSION,
          "schema-version-mismatch: %r" % (document.get("schema_version"),))

    evidence_authority.validate_ledger(document)
    rows = document["rows"]
    for row in rows:
        constant = row["constant"]
        check(row["authority_class"] == EXPECTED_CLASS,
              "authority-class-not-emulator-derived: " + constant)
        check(row["status"] == EXPECTED_STATUS,
              "authority-status-not-declared-unknown: " + constant)
        check_fixture_binding(row)
        check_prose(row)
        check_control_prose(row)
    return "%d rows, fixture %s" % (len(rows), FIXTURE.relative_to(ROOT))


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
    promotion["rows"][0]["status"] = "declared-approximate"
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

    # WR-04: a swapped attribution must be refused, not merely co-present.
    prose_swap = copy.deepcopy(document)
    control = prose_swap["rows"][1]["control"]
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

    structured_swap = copy.deepcopy(document)
    control = structured_swap["rows"][1]["control"]
    first, second = control["mutations"][0], control["mutations"][1]
    first["first_assertion"], second["first_assertion"] = (
        second["first_assertion"], first["first_assertion"])
    expect_refusal("control-prose-mismatch", validate_document, structured_swap)

    negated = copy.deepcopy(document)
    control = negated["rows"][0]["control"]
    control["failing_before"] = control["failing_before"].replace(
        "make image_mdx_contract", "do not make image_mdx_contract", 1)
    expect_refusal("control-prose-negated", validate_document, negated)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="also run the nine falsifiability controls")
    args = parser.parse_args(argv)
    try:
        document = load_ledger_text(LEDGER_PATH.read_text(encoding="utf-8"))
        summary = validate_document(document)
        if args.check:
            check_controls(document)
        print("image_sources_contract: PASS (%s)" % summary)
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError,
            json.JSONDecodeError) as error:
        print("image_sources_contract: FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
