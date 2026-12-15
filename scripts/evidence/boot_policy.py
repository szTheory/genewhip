#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Apply the BC-2 and scoped-control pass policy to one decoded boot-check record.

This checker decides only whether a record's ``pass`` is allowed by the pass
policy; it does not re-run the closed ``genewhip-bootcheck-v1`` schema
validation. Validate the record with ``scripts/evidence/bootcheck.py`` first and
apply this policy second.

Rules:

* a ``pass`` whose reason is ``boot``, ``logo``, ``title-screen``,
  ``120-frames`` or ``non-crash`` is rejected for any fixture id (BC-2);
* a ``pass`` for ``genewhip-triage-control-v1`` is accepted only with reason
  ``visible-progression`` at reached stage ``interaction`` (BC-6, BC-7);
* a ``pass`` without a reason or a reached stage is rejected;
* a ``pass`` must name a ``fixture.id``, so a pass cannot evade the scoped
  control by omitting the fixture. ``--require-scope`` extends that identity
  requirement to non-pass records too.

The checker reads one regular file with the same bounded, non-blocking pattern
as the boot-check validator, never executes record content, prints one pass line
on success and ``REJECT:`` on stderr with a nonzero exit on the first failure.
The standard library only; run isolated with ``-I``.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import stat
import sys

MAX_RECORD_BYTES = 1024 * 1024

NON_PASS_REASONS = ("boot", "logo", "title-screen", "120-frames", "non-crash")
SCOPED_FIXTURE = "genewhip-triage-control-v1"
SCOPED_PASS_REASON = "visible-progression"
SCOPED_PASS_STAGE = "interaction"
REQUIRED_SCOPE_KEYS = ("outcome", "reason", "reached_stage")


class ContractFailure(ValueError):
    """A record whose ``pass`` the policy does not allow."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractFailure(message)


def load(path: pathlib.Path) -> object:
    """Read one bounded JSON file without executing its content."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ContractFailure("file-unreadable") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ContractFailure("file-not-regular")
        chunks = []
        remaining = MAX_RECORD_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as error:
        raise ContractFailure("file-unreadable") from error
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    require(len(raw) <= MAX_RECORD_BYTES, "file-too-large")
    require(bool(raw), "file-empty")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ContractFailure("json") from error


def evaluate(record: object, require_scope: bool = False) -> None:
    """Raise ContractFailure when the record's outcome is not allowed."""
    require(isinstance(record, dict), "record-not-object")
    if require_scope:
        for key in REQUIRED_SCOPE_KEYS:
            require(key in record, f"missing-{key}")
        fixture = record.get("fixture")
        require(isinstance(fixture, dict), "missing-fixture")
        require(isinstance(fixture.get("id"), str) and fixture["id"],
                "missing-fixture-id")

    if record.get("outcome") != "pass":
        return

    reason = record.get("reason")
    require(isinstance(reason, str) and reason, "missing-reason")
    require(reason not in NON_PASS_REASONS, f"non-pass-reason-{reason}")

    stage = record.get("reached_stage")
    require(isinstance(stage, str) and stage, "missing-reached-stage")

    # A pass always needs a named fixture: otherwise the scoped-control rule
    # can be evaded by omitting fixture.id, even without --require-scope.
    fixture = record.get("fixture")
    require(isinstance(fixture, dict), "missing-fixture")
    fixture_id = fixture.get("id")
    require(isinstance(fixture_id, str) and fixture_id, "missing-fixture-id")
    if fixture_id == SCOPED_FIXTURE:
        require(reason == SCOPED_PASS_REASON, f"scoped-pass-reason-{reason}")
        require(stage == SCOPED_PASS_STAGE, f"scoped-pass-stage-{stage}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", required=True, type=pathlib.Path, metavar="FILE",
                        help="apply the pass policy to one decoded record")
    parser.add_argument("--require-scope", action="store_true",
                        help="also require outcome, reason, reached_stage and "
                             "fixture.id on non-pass records (a pass always "
                             "requires fixture.id)")
    args = parser.parse_args()
    try:
        evaluate(load(args.check), require_scope=args.require_scope)
    except ContractFailure as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError) as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    print("boot policy: pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
