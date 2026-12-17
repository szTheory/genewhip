#!/usr/bin/env python3
"""Shared constant -> authority-class -> fixture validator for VDP evidence rows.

This module is deliberately a plain standard-library utility with one public
surface. It implements the enforceable half of ``docs/policy/evidence-authority.md``
(EA-1..EA-6) so the policy is executable, not prose only. Phase 30's
``vdp_sources.json`` imports the same validator.

The rule: a ledger row is valid only when it names a constant, a closed-set
authority class, a citation, a repository-relative fixture with its full
64-hex SHA-256 digest, a closed-set status and — for ``modeled`` and
``declared-approximate`` rows — a control object with both a failing-before and
a passing-after half. A ``modeled`` row may not be promoted from an
emulator-derived or unknown authority class.

Every refusal raises ``ValueError`` with a stable token so a caller can name
exactly which invariant a row broke. Nothing here is defaulted.

A ledger document is an object carrying a non-empty ``rows`` list; a non-object
document or an empty ledger is rejected, and duplicate constants are rejected
naming the first repeat rather than merged.
"""
import re
import sys

sys.dont_write_bytecode = True

# One class per constant source. Order is the published order.
AUTHORITY_CLASSES = ("primary", "measured-secondary", "emulator-derived", "unknown")

# Only these classes may back a modeled or declared-approximate value.
PROMOTABLE_CLASSES = ("primary", "measured-secondary")

# The closed set of row states.
LEDGER_STATUSES = ("modeled", "declared-approximate", "declared-unknown", "not-implemented")

# Every row must carry every key, even when the value is empty (EA-3 / EA-4).
ROW_KEYS = ("constant", "authority_class", "citation", "fixture", "fixture_digest", "status", "control")

CONTROL_KEYS = ("failing_before", "passing_after")

HEX64 = re.compile(r"[0-9a-f]{64}")

# Statuses that bind a value to bytes and therefore need the full evidence chain.
_BOUND_STATUSES = ("modeled", "declared-approximate")


def _repository_relative(path):
    """True when ``path`` is a relative POSIX path that cannot escape the root."""
    if not isinstance(path, str) or not path:
        return False
    if path.startswith("/"):
        return False
    # EA-3 rejects a backslash outright: a Windows-style path is not a
    # repository-relative POSIX path, so it is never normalised and accepted.
    if "\\" in path:
        return False
    # Reject a Windows drive path such as C:foo and any parent-escape component.
    if re.match(r"^[A-Za-z]:", path):
        return False
    return ".." not in path.split("/")


def _validate_control(control, constant):
    if not isinstance(control, dict):
        raise ValueError("control-missing: " + constant)
    for key in CONTROL_KEYS:
        value = control.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError("control-missing: " + constant)


def validate_row(row):
    """Validate one ledger row and return it unchanged, or raise a named ValueError."""
    if not isinstance(row, dict):
        raise ValueError("authority-row-incomplete: row")
    for key in ROW_KEYS:
        if key not in row:
            raise ValueError("authority-row-incomplete: " + key)

    constant = row["constant"]
    if not isinstance(constant, str) or not constant:
        raise ValueError("authority-row-incomplete: constant")

    if row["authority_class"] not in AUTHORITY_CLASSES:
        raise ValueError("authority-class-not-closed: %s" % (row["authority_class"],))

    if row["status"] not in LEDGER_STATUSES:
        raise ValueError("authority-status-not-closed: %s" % (row["status"],))

    if row["status"] in _BOUND_STATUSES:
        if row["authority_class"] not in PROMOTABLE_CLASSES:
            raise ValueError("emulator-derived-promotion: " + constant)
        citation = row["citation"]
        if not isinstance(citation, str) or not citation:
            raise ValueError("citation-missing: " + constant)
        fixture = row["fixture"]
        if not isinstance(fixture, str) or not fixture:
            raise ValueError("fixture-missing: " + constant)
        if not _repository_relative(fixture):
            raise ValueError("fixture-not-relative: " + constant)
        digest = row["fixture_digest"]
        if not isinstance(digest, str) or not digest:
            raise ValueError("fixture-digest-missing: " + constant)
        if not HEX64.fullmatch(digest):
            raise ValueError("fixture-digest-malformed: " + constant)
        _validate_control(row["control"], constant)

    # declared-unknown and not-implemented are exempt from citation, fixture,
    # digest and control (EA-4) but the keys must already be present above.

    return row


def validate_ledger(document):
    """Validate a ledger document and return it unchanged, or raise a named ValueError.

    Rows are walked in document order and the first bad row is the one reported.
    Duplicate constants are rejected, never merged.
    """
    if not isinstance(document, dict):
        raise ValueError("authority-ledger-empty")
    rows = document.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("authority-ledger-empty")

    seen = []
    for row in rows:
        # Validate the row before the duplicate test so document order holds:
        # a malformed earlier row is reported ahead of a later duplicate.
        validate_row(row)
        constant = row["constant"]
        if constant in seen:
            raise ValueError("authority-duplicate-constant: " + constant)
        seen.append(constant)

    return document
