#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Enforce the one per-line VDP event order in ``gw_vdp_line_step``.

Phase 31 (IRQ-01, IRQ-03) makes the raster order reviewable as one sequence: drain, DMA
step, line events (HINT counter and the line-224 VINT schedule), scheduled interrupts with
HINT asserted before VINT, the head-of-line sprite fetch tap, render, the tail-of-line select
tap, publish. This contract reads only that
helper's brace-balanced body from ``src/vdp.c``, strips comments, and requires each stage
call to appear at a strictly later position than the previous one. It also extracts
``gw_vdp_advance`` and requires its trailing ``hint_due`` call before its trailing
``vint_due`` call, so the same-tick order holds at advance boundaries too. A second helper,
a reordered call or a swapped trailing order is refused with ``vdp-event-order-mismatch``;
the negative controls prove each refusal fires.

Standard library only. Run isolated with ``-I``.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
VDP_SOURCE_REL = "src/vdp.c"
HELPER = "gw_vdp_line_step"
ADVANCE = "gw_vdp_advance"
MISMATCH = "vdp-event-order-mismatch"

# The prescribed order. Line-start bookkeeping stays in the caller; each stage here is
# an identifier immediately followed by a call parenthesis inside the helper body.
ORDER = (
    "drain",
    "dma_step",
    "hint_line",
    "hint_due",
    "vint_due",
    "sprite_fetch_line",
    "gw_render_line",
    "evaluate_line",
    "gw_render_publish",
)
# The same-tick assertion order must also hold in the trailing checks of the advance
# loop, where a target can land between two line boundaries.
TRAILING = ("hint_due", "vint_due")


class ContractError(AssertionError):
    """A named refusal: the helper is missing or its stages are out of order."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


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
    raise ContractError("%s: unterminated %s body" % (MISMATCH, name))


def strip_comments(text):
    """Remove block and line comments so a mention cannot satisfy a stage."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", " ", text)


def normalized(text):
    """Strip comments and collapse whitespace so wrapping cannot change the order."""
    return " ".join(strip_comments(text).split())


def check_order(body):
    """Require every stage call at a strictly increasing position; return the count."""
    text = normalized(body)
    position = -1
    for token in ORDER:
        match = re.search(r"\b%s\s*\(" % re.escape(token), text)
        if match is None:
            raise ContractError("%s: missing %s call" % (MISMATCH, token))
        check(match.start() > position, "%s: %s is out of order" % (MISMATCH, token))
        position = match.start()
    return len(ORDER)


def check_advance_order(body):
    """Require the trailing hint_due call before the trailing vint_due call."""
    text = normalized(body)
    first = re.search(r"\bhint_due\s*\(", text)
    if first is None:
        raise ContractError("%s: missing trailing hint_due call" % MISMATCH)
    second = re.search(r"\bvint_due\s*\(", text)
    if second is None:
        raise ContractError("%s: missing trailing vint_due call" % MISMATCH)
    check(first.start() < second.start(),
          "%s: the trailing hint_due is not before vint_due" % MISMATCH)
    return second.start()


def check_source(source):
    body = function_body(source, HELPER)
    if body is None:
        raise ContractError("%s: %s is not defined" % (MISMATCH, HELPER))
    return check_order(body)


def check_advance_source(source):
    body = function_body(source, ADVANCE)
    if body is None:
        raise ContractError("%s: %s is not defined" % (MISMATCH, ADVANCE))
    return check_advance_order(body)


def read_text(path):
    return pathlib.Path(path).read_text(encoding="utf-8")


def check_tree(root):
    source = read_text(pathlib.Path(root) / VDP_SOURCE_REL)
    stages = check_source(source)
    check_advance_source(source)
    return stages


def swap_pair(text, first, second):
    """An in-memory copy with the first ``first`` call transposed with the first ``second``."""
    text = normalized(text)
    text = re.sub(r"\b%s\b" % first, "__FIRST__", text, count=1)
    text = re.sub(r"\b%s\b" % second, first, text, count=1)
    return re.sub(r"__FIRST__", second, text, count=1)


def swap_hint_and_vint(body):
    """An in-memory copy with hint_due and vint_due transposed."""
    return swap_pair(body, "hint_due", "vint_due")


def swap_drain_and_dma(body):
    """An in-memory copy with the first drain/dma_step pair transposed."""
    text = normalized(body)
    text = re.sub(r"\bdrain\b", "__DRAIN__", text, count=1)
    text = re.sub(r"\bdma_step\b", "drain", text, count=1)
    return re.sub(r"__DRAIN__", "dma_step", text, count=1)


def swap_fetch_and_render(body):
    """An in-memory copy with sprite_fetch_line and gw_render_line transposed."""
    return swap_pair(body, "sprite_fetch_line", "gw_render_line")


def remove_publish(body):
    """An in-memory copy whose publish stage is renamed away."""
    return normalized(body).replace("gw_render_publish", "gw_render_emit", 1)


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
    """Prove each refusal fires on a synthetic body that violates exactly that rule."""
    source = read_text(pathlib.Path(root) / VDP_SOURCE_REL)
    body = function_body(source, HELPER)
    if body is None:
        raise ContractError("%s: %s is not defined" % (MISMATCH, HELPER))
    advance = function_body(source, ADVANCE)
    if advance is None:
        raise ContractError("%s: %s is not defined" % (MISMATCH, ADVANCE))
    reject("swapped drain and dma_step", MISMATCH, check_order, swap_drain_and_dma(body))
    reject("removed publish stage", MISMATCH, check_order, remove_publish(body))
    reject("swapped hint_due and vint_due", MISMATCH, check_order, swap_hint_and_vint(body))
    reject("swapped fetch and render", MISMATCH, check_order, swap_fetch_and_render(body))
    reject("swapped trailing hint_due and vint_due", MISMATCH,
           check_advance_order, swap_hint_and_vint(advance))
    reject("missing helper", MISMATCH, check_source, "int main(void) { return 0; }\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed tree (the only action)")
    parser.parse_args(argv)
    try:
        stages = check_tree(ROOT)
        run_controls(ROOT)
        print("PASS: vdp_event_order_contract (%d ordered stages in %s, trailing "
              "hint_due before vint_due in %s, 6 controls)"
              % (stages, HELPER, ADVANCE))
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
