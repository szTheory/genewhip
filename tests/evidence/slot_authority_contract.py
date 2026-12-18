#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Enforce one VDP slot authority and one provenance tag per rate/cost constant.

Phase 30 (SRC-05) removes the last restatement of the slot schedule. The production
accessor ``gw_vdp_next_slot`` is the only place the slot formula may appear, and the
timing contract must obtain every slot from it rather than from a test-local formula.
Each ``GW_VDP_DMA_RATE_*`` / ``GW_VDP_DMA_COST_*`` enumerator must carry one
``/* provenance: <class>; <detail> */`` tag naming its authority class and source, so a
reviewer can classify it without reading prose.

The committed ``src/vdp.c`` legitimately carries the formula twice inside
``gw_vdp_next_slot`` (the while condition and the return); both are allowed and any
occurrence outside that function is refused.

Standard library only. Run isolated with ``-I``.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
VDP_HEADER_REL = "src/vdp.h"
VDP_SOURCE_REL = "src/vdp.c"
TIMING_TEST_REL = "tests/devices/vdp_timing_contract.c"

# The one allowed spelling of the slot formula, after whitespace normalisation.
SLOT_FORMULA = "start + k * GW_LINE_TICKS / n"
# Any slot arithmetic of this shape outside the accessor is a duplicated authority,
# regardless of the variable names it uses.
SLOT_ARITHMETIC = "* GW_LINE_TICKS /"
RATE_OR_COST = re.compile(r"\bGW_VDP_DMA_(?:RATE|COST)_[A-Z0-9_]+\b")
PROVENANCE = re.compile(r"provenance:")


class ContractError(AssertionError):
    """A named refusal: a second authority or an untagged constant was found."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def normalized(text):
    """Collapse whitespace so a wrapped or re-spaced formula still matches."""
    return " ".join(text.split())


def comment_above(lines, index):
    """The comment block immediately above line ``index``, or '' when none is there."""
    back = index - 1
    while back >= 0 and not lines[back].strip():
        back -= 1
    if back < 0:
        return ""
    line = lines[back].strip()
    if not (line.startswith("/*") or line.endswith("*/")):
        return ""
    block = [lines[back]]
    if "/*" in lines[back]:
        return "\n".join(block)
    back -= 1
    while back >= 0:
        block.append(lines[back])
        if "/*" in lines[back]:
            break
        back -= 1
    return "\n".join(reversed(block))


def function_body(text, name):
    """The body of the top-level function ``name``, or None when it is not defined."""
    match = re.search(r"\b%s\s*\([^;{]*\)\s*\{" % re.escape(name), text)
    if match is None:
        return None
    start = text.index("{", match.start())
    depth = 0
    for index in range(start, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:index]
    raise ContractError("slot-authority-duplicated: unterminated %s body" % name)


def check_provenance(header):
    """Require one provenance tag per rate/cost enumerator; return the count."""
    lines = header.splitlines()
    identifiers = []
    for index, line in enumerate(lines):
        if line.lstrip().startswith(("/*", "*")):
            continue
        for identifier in RATE_OR_COST.findall(line):
            identifiers.append(identifier)
            above = comment_above(lines, index)
            tagged = bool(PROVENANCE.search(line)) or bool(PROVENANCE.search(above))
            check(tagged, "slot-provenance-missing: %s" % identifier)
    check(len(identifiers) == 8,
          "slot-provenance-count: expected 8 rate/cost enumerators, found %d"
          % len(identifiers))
    return len(identifiers)


def check_slot_source(source):
    """Require the slot formula only inside gw_vdp_next_slot."""
    check(source.count("slots_for_line") == 2,
          "slot-authority-duplicated: slots_for_line occurs %d times, expected 2"
          % source.count("slots_for_line"))
    body = function_body(source, "gw_vdp_next_slot")
    check(body is not None,
          "slot-authority-missing: gw_vdp_next_slot is not defined")
    occurrences = normalized(body).count(SLOT_FORMULA)
    check(occurrences == 2,
          "slot-authority-duplicated: gw_vdp_next_slot carries %d formula occurrences, "
          "expected the while condition and the return" % occurrences)
    outside = normalized(source.replace(body, "", 1))
    check(SLOT_ARITHMETIC not in outside,
          "slot-authority-duplicated: slot formula appears outside gw_vdp_next_slot")


def check_timing_test(text):
    """Require the timing contract to consume the accessor, never a local formula."""
    check("static uint64_t next_slot(" not in text,
          "slot-authority-duplicated: a local next_slot stays in the timing contract")
    check(re.search(r"take\s*\([^)]*\bunsigned\s+n\b", text) is None,
          "slot-authority-duplicated: a take helper still takes a slot count")
    check("gw_vdp_next_slot(" in text,
          "slot-authority-missing: the timing contract never calls gw_vdp_next_slot")


def read_text(path):
    return pathlib.Path(path).read_text(encoding="utf-8")


def check_tree(root):
    root = pathlib.Path(root)
    tagged = check_provenance(read_text(root / VDP_HEADER_REL))
    check_slot_source(read_text(root / VDP_SOURCE_REL))
    check_timing_test(read_text(root / TIMING_TEST_REL))
    return tagged


def reject(name, token, function, *arguments):
    try:
        function(*arguments)
    except ContractError as error:
        check(str(error).split(":", 1)[0] == token,
              "control %s was rejected for the wrong reason: %s" % (name, error))
        print("control ok: %s" % token)
    else:
        raise ContractError("control %s was not rejected (%s)" % (name, token))


def run_controls(root):
    """Prove each refusal fires on a synthetic copy that violates exactly that rule."""
    root = pathlib.Path(root)
    source = read_text(root / VDP_SOURCE_REL)
    untagged = "enum {\n    GW_VDP_DMA_RATE_H32_ACTIVE = 16,\n};\n"
    reject("untagged rate constant", "slot-provenance-missing",
           check_provenance, untagged)
    duplicated = (source + "\nstatic uint64_t slot_copy(uint64_t start, uint64_t k, "
                  "uint64_t n)\n{\n    return start + k * GW_LINE_TICKS / n;\n}\n")
    reject("second slot formula outside the accessor", "slot-authority-duplicated",
           check_slot_source, duplicated)
    local_formula = ("static uint64_t next_slot(uint64_t base, unsigned n)\n"
                     "{\n    return base + n;\n}\n")
    reject("test-local slot formula", "slot-authority-duplicated",
           check_timing_test, local_formula)
    reject("accessor never called", "slot-authority-missing",
           check_timing_test, "int main(void) { return 0; }\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed tree (the only action)")
    parser.parse_args(argv)
    try:
        tagged = check_tree(ROOT)
        run_controls(ROOT)
        print("PASS: slot_authority_contract (%d provenance-tagged enumerators, "
              "one slot authority, 4 controls)" % tagged)
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
