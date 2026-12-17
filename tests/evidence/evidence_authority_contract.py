#!/usr/bin/env python3
"""Prove the shared evidence-authority validator with a synthetic ledger.

Every refusal the policy names (EA-1..EA-6) is exercised as a control, so the
rule is executable and falsifiable on a ledger Phase 30's ``vdp_sources.json``
can reuse. Each control asserts the exact failure token, not merely that some
exception was raised.
"""
import pathlib
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import evidence_authority  # noqa: E402

HEX64 = "0" * 64


def modeled_row(constant="GWH_VDP_TEST_CONSTANT"):
    """A complete synthetic modeled row a real ledger could carry."""
    return {
        "constant": constant,
        "authority_class": "primary",
        "citation": "docs/policy/evidence-authority.md",
        "fixture": "tests/vectors/fixtures/vdp_fixture.bin",
        "fixture_digest": HEX64,
        "status": "modeled",
        "control": {"failing_before": "control fails before the fix",
                    "passing_after": "control passes after the fix"},
    }


def raises(function, *args, **kwargs):
    try:
        function(*args, **kwargs)
    except ValueError as caught:
        return str(caught)
    raise AssertionError("expected a ValueError")


def expect(token, function, *args, **kwargs):
    """Require the named token (or ``token: detail``) as the raised message."""
    message = raises(function, *args, **kwargs)
    if message != token and not message.startswith(token + ":"):
        raise AssertionError("expected %r, got %r" % (token, message))
    return message


def run_checks():
    checks = []

    def check(name):
        def register(function):
            checks.append((name, function))
            return function
        return register

    def row(**changes):
        candidate = modeled_row()
        candidate.update(changes)
        return candidate

    @check("complete row validates")
    def _():
        assert evidence_authority.validate_row(modeled_row()) == modeled_row()

    @check("single-row ledger validates")
    def _():
        document = {"rows": [modeled_row()]}
        assert evidence_authority.validate_ledger(document) == document

    @check("missing fixture")
    def _():
        expect("fixture-missing", evidence_authority.validate_row, row(fixture=""))

    @check("missing citation")
    def _():
        expect("citation-missing", evidence_authority.validate_row, row(citation=""))

    @check("missing fixture digest")
    def _():
        expect("fixture-digest-missing", evidence_authority.validate_row, row(fixture_digest=""))

    @check("malformed fixture digest")
    def _():
        expect("fixture-digest-malformed", evidence_authority.validate_row, row(fixture_digest="0" * 63))

    @check("absolute fixture")
    def _():
        expect("fixture-not-relative", evidence_authority.validate_row,
               row(fixture="/tmp/fixture.bin"))

    @check("backslash fixture")
    def _():
        expect("fixture-not-relative", evidence_authority.validate_row,
               row(fixture="src\\vdp.c"))

    @check("parent-traversal fixture")
    def _():
        expect("fixture-not-relative", evidence_authority.validate_row,
               row(fixture="a/../b"))

    @check("drive-letter fixture")
    def _():
        expect("fixture-not-relative", evidence_authority.validate_row,
               row(fixture="C:foo"))

    @check("missing control half")
    def _():
        candidate = row(control={"failing_before": "fails before"})
        expect("control-missing", evidence_authority.validate_row, candidate)

    @check("out-of-set authority class")
    def _():
        expect("authority-class-not-closed", evidence_authority.validate_row,
               row(authority_class="mystery"))

    @check("modeled emulator-derived")
    def _():
        expect("emulator-derived-promotion", evidence_authority.validate_row,
               row(authority_class="emulator-derived"))

    @check("out-of-set status")
    def _():
        expect("authority-status-not-closed", evidence_authority.validate_row,
               row(status="guessed"))

    @check("declared-unknown row keys present but empty")
    def _():
        candidate = {
            "constant": "GWH_VDP_UNKNOWN_CONSTANT",
            "authority_class": "unknown",
            "citation": "",
            "fixture": "",
            "fixture_digest": "",
            "status": "declared-unknown",
            "control": {},
        }
        assert evidence_authority.validate_row(candidate) == candidate

    @check("empty ledger")
    def _():
        expect("authority-ledger-empty", evidence_authority.validate_ledger, {"rows": []})

    @check("duplicate constant")
    def _():
        document = {"rows": [modeled_row("GWH_DUP"), modeled_row("GWH_DUP")]}
        expect("authority-duplicate-constant", evidence_authority.validate_ledger, document)

    @check("first error in document order")
    def _():
        first = row(citation="")
        second = modeled_row("GWH_SECOND")
        second["fixture"] = ""
        message = raises(evidence_authority.validate_ledger,
                         {"rows": [first, second]})
        if not message.startswith("citation-missing:"):
            raise AssertionError("expected citation-missing first, got %r" % message)
        expect("citation-missing", evidence_authority.validate_ledger,
               {"rows": [first, second]})

    failures = 0
    for name, function in checks:
        try:
            function()
            print("PASS: " + name)
        except Exception as error:  # noqa: BLE001 - harness reports every failure
            failures += 1
            print("FAIL: %s: %s" % (name, error))
    passed = len(checks) - failures
    if failures:
        print("FAIL: evidence_authority_contract (%d/%d controls passed)"
              % (passed, len(checks)))
        return 1
    print("PASS: evidence_authority_contract (%d/%d controls passed)"
          % (passed, len(checks)))
    return 0


if __name__ == "__main__":
    raise SystemExit(run_checks())
