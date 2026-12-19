#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ordered first-failing-stage classifier for black-frame triage (phase GW-16).

This is host-side evidence tooling under scripts/evidence/. It is not installed
in the SDK, never links into a host runner, never re-runs the emulator and never
selects a profile. It consumes the frozen Phase 14 headless JSONL: per-field
records (``sequence``/``width``/``height``/``fnv1a64``), the single
``genewhip-observation-v1`` record and the final ``--peek`` record carrying
``stop_reason``/``instruction_address``/``opcode``/``fault_address``. A REJECT
line on stderr may carry a ``REJECT:`` prefix, which is stripped before parsing.

The classifier applies one ordered checklist and stops at the first failing
stage. Later stages are never evaluated once an earlier predicate holds, so an
unsupported stop or VDP mode is never reported as a render cause. The verdict
vocabulary is closed and the output object carries no top-level ``load`` or
``outcome`` key; mapping a verdict to a boot-check record is a separate handoff
step.

A zero-byte ``--run`` or ``--reject`` stream means zero records and is valid
input: an omitted ``--reject`` and the empty stderr of a successful run are
normal. Only file-unreadable, file-not-regular and file-too-large are REJECT
errors. A run that carries no usable observation is ``insufficient-observation``,
never a render stage.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import stat
import sys

SCHEMA = "genewhip-black-frame-verdict-v1"
OBSERVATION_SCHEMA = "genewhip-observation-v1"
MAX_RECORD_BYTES = 1024 * 1024
DEFAULT_BOUND = 300
# The observation buffer is an XRGB field of at most the H40 320x224 shape
# (H32 is 256x224). Bounding the dimensions keeps the zero-hash loop small even
# when the JSONL record itself is within MAX_RECORD_BYTES.
MAX_FIELD_WIDTH = 320
MAX_FIELD_HEIGHT = 224

# The keys the render hypotheses read from each vdp sub-object. A missing,
# partial or wrong-typed sub-object is unshaped: it must classify
# insufficient-observation, never a render stage selected by an absent-key
# default (BF-4).
REQUIRED_COUNTER_KEYS = (
    "plane_a_pixels", "plane_b_pixels", "sprite_pixels",
    "display_enabled_lines", "display_disabled_lines",
    "sprite_visited", "sprite_drawn", "fifo_count", "dma_mode",
)
REQUIRED_BASE_KEYS = ("plane_a", "plane_b")
REQUIRED_STATUS_KEYS = ("vint_pending", "hint_pending")
# Optional API 8 evidence: read only when present and an integer, never added to
# a REQUIRED_* tuple, so the frozen Phase 14 JSONL keeps classifying.
OPTIONAL_V8_KEYS = ("field_parity", "display_height", "hv_h", "hv_v")

# The frozen closed verdict vocabulary. This is a vocabulary, not an evaluation
# order: ``insufficient-observation`` is the observation guard and is evaluated
# before every render hypothesis (see ``classify``), so it is listed before the
# render stages rather than last.
STAGES = (
    "load-rejected",
    "unsupported-execution",
    "unsupported-vdp-mode",
    "no-field-delivered",
    "insufficient-observation",
    "display-disabled",
    "cram-black",
    "uniform-backdrop",
    "planes-unconfigured",
    "sprites-absent",
    "dma-fifo-active",
    "interrupt-state-observed",
    "no-black-frame-hypothesis",
)

STOP_UNSUPPORTED_INSTRUCTION = 2
STOP_UNSUPPORTED_ADDRESS = 3
STOP_UNSUPPORTED_STATE = 4
VDP_FAULT_BIT = 0x80000000

FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211

_ZERO_HASH_CACHE: dict[tuple[int, int], str] = {}


class Invalid(ValueError):
    """An input the classifier rejects.

    This covers a stream that is unreadable, not regular or too large, and an
    out-of-range field dimension: a validated-input error, not only a read
    error.
    """


def read_stream(path: pathlib.Path | None) -> list[dict]:
    """Read one JSONL stream with a bounded, non-blocking regular-file read.

    Zero bytes is valid and yields an empty record list. Only unreadable,
    non-regular and oversized files raise ``Invalid``.
    """
    if path is None:
        return []
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise Invalid("file-unreadable") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise Invalid("file-not-regular")
        chunks = []
        remaining = MAX_RECORD_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as error:
        raise Invalid("file-unreadable") from error
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    if len(raw) > MAX_RECORD_BYTES:
        raise Invalid("file-too-large")
    return parse_records(raw.decode("utf-8", "replace"))


def parse_records(text: str) -> list[dict]:
    records = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("REJECT:"):
            line = line[len("REJECT:"):].strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def fnv1a64_zeros(length: int) -> int:
    value = FNV_OFFSET
    for _ in range(length):
        value = (value * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return value


def zero_hash(record: dict) -> str:
    """Return the FNV-1a hash of an all-zero field of the record's shape.

    The dimensions come from untrusted run output, so they are bounded before
    the hash loop and the result is memoized per ``(width, height)``: a genuine
    run reuses one shape across every field, so each shape is hashed once.
    """
    width = int(record.get("width", 0))
    height = int(record.get("height", 0))
    if not (0 < width <= MAX_FIELD_WIDTH and 0 < height <= MAX_FIELD_HEIGHT):
        raise Invalid("field-dimensions")
    key = (width, height)
    cached = _ZERO_HASH_CACHE.get(key)
    if cached is None:
        cached = f"{fnv1a64_zeros(width * height * 4):016x}"
        _ZERO_HASH_CACHE[key] = cached
    return cached


def is_black(record: dict) -> bool:
    return record.get("fnv1a64") == zero_hash(record)


def is_int(value: object) -> bool:
    """True for a JSON integer, excluding bool (a bool is an int subclass)."""
    return isinstance(value, int) and not isinstance(value, bool)


def verdict(stage: str, evidence: dict, bound: int) -> dict:
    # Every call site passes a literal from the closed STAGES vocabulary, which
    # protocol_checks pins against the protocol and BF-2, so no runtime
    # vocabulary branch is needed here.
    return {
        "schema": SCHEMA,
        "stage": stage,
        "reason": stage,
        "evidence": evidence,
        "bound": bound,
        "advisory": True,
    }


def split_streams(records: list[dict]):
    fields = [r for r in records if "sequence" in r]
    observations = [r for r in records if r.get("schema") == OBSERVATION_SCHEMA]
    finals = [r for r in records if "stop_reason" in r and "sequence" not in r]
    return fields, observations, finals


def classify(records: list[dict], bound: int) -> dict:
    """Return the first failing stage or the residual hypothesis."""
    fields, observations, finals = split_streams(records)

    def insufficient(evidence: dict) -> dict:
        return verdict("insufficient-observation", evidence, bound)

    if not observations:
        return insufficient({"observation": "missing"})
    observation = observations[-1]
    load = observation.get("load")
    if not isinstance(load, dict):
        return insufficient({"observation": "load-missing"})
    # The load sub-object is shape-checked like counters/bases above: an empty,
    # partial or wrong-typed load is unshaped, never a confident load-rejected
    # selected by absent-key defaults (``status`` default 0 and ``reason``
    # default None would otherwise read a rejection the record does not
    # evidence).
    if not is_int(load.get("status")) or not isinstance(load.get("reason"), str):
        return insufficient({"observation": "load-unshaped"})
    typed_reason = load["reason"]
    status = load["status"]
    if status != 0 or typed_reason != "none":
        return verdict("load-rejected", {"typed_reason": typed_reason}, bound)

    vdp = observation.get("vdp")
    if not isinstance(vdp, dict):
        # A successful-load observation with no vdp object is machine-NULL.
        return insufficient({"observation": "machine-null"})
    if not finals:
        # --peek is mandatory for stop_reason and fault_address.
        return insufficient({"final": "missing"})
    final = finals[-1]
    stop_reason = final.get("stop_reason")
    fault_address = final.get("fault_address", 0)

    if stop_reason in (STOP_UNSUPPORTED_INSTRUCTION, STOP_UNSUPPORTED_ADDRESS):
        return verdict("unsupported-execution", {
            "stop_reason": stop_reason,
            "fault_address": fault_address,
        }, bound)
    if stop_reason == STOP_UNSUPPORTED_STATE:
        if fault_address & VDP_FAULT_BIT:
            return verdict("unsupported-vdp-mode", {
                "stop_reason": stop_reason,
                "fault_address": fault_address,
            }, bound)
        return verdict("unsupported-execution", {
            "stop_reason": stop_reason,
            "fault_address": fault_address,
        }, bound)

    # The observation guard precedes every render hypothesis: a vdp object
    # whose sub-objects are missing, partial or wrong-typed is unshaped, never
    # a definite render stage, because absent-key defaults would otherwise
    # select a confident-looking cause (BF-4).
    counters = vdp.get("counters")
    if not isinstance(counters, dict):
        return insufficient({"observation": "counters-missing"})
    if not all(key in counters for key in REQUIRED_COUNTER_KEYS):
        return insufficient({"observation": "counters-partial"})
    if not all(is_int(counters[key]) for key in REQUIRED_COUNTER_KEYS):
        return insufficient({"observation": "counters-mistyped"})
    has_field = vdp.get("has_field")
    if not is_int(has_field):
        return insufficient({"observation": "has-field-missing"})
    cram = vdp.get("cram")
    if not isinstance(cram, list) or not cram:
        return insufficient({"observation": "cram-missing"})
    if not all(is_int(word) for word in cram):
        return insufficient({"observation": "cram-mistyped"})
    cram_all_zero = all(word == 0 for word in cram)
    bases = vdp.get("bases")
    if not isinstance(bases, dict):
        return insufficient({"observation": "bases-missing"})
    if not all(key in bases for key in REQUIRED_BASE_KEYS):
        return insufficient({"observation": "bases-partial"})
    if not all(is_int(bases[key]) for key in REQUIRED_BASE_KEYS):
        return insufficient({"observation": "bases-mistyped"})
    status = vdp.get("status")
    if not isinstance(status, dict):
        return insufficient({"observation": "status-missing"})
    if not all(key in status for key in REQUIRED_STATUS_KEYS):
        return insufficient({"observation": "status-partial"})
    registers = vdp.get("registers")
    if not isinstance(registers, list):
        return insufficient({"observation": "registers-missing"})
    if not all(is_int(value) for value in registers):
        return insufficient({"observation": "registers-mistyped"})
    field_sequence = vdp.get("field_sequence")
    if has_field == 0:
        return verdict("no-field-delivered", {
            "field_sequence": field_sequence,
        }, bound)
    if len(fields) < bound:
        return insufficient({"fields": len(fields), "bound": bound})

    newest = max(fields, key=lambda record: int(record.get("sequence", 0)))
    newest_black = is_black(newest)
    black_fields = sum(1 for record in fields if is_black(record))
    first_nonblack = next((record.get("sequence") for record in fields
                           if not is_black(record)), None)
    plane_a = counters["plane_a_pixels"]
    plane_b = counters["plane_b_pixels"]
    sprite_pixels = counters["sprite_pixels"]
    layer_pixels = plane_a + plane_b + sprite_pixels
    plane_a_base = bases["plane_a"]
    plane_b_base = bases["plane_b"]
    evidence = {
        "field_sequence": newest.get("sequence"),
        "display_enabled_lines": counters["display_enabled_lines"],
        "display_disabled_lines": counters["display_disabled_lines"],
        "plane_a_pixels": plane_a,
        "plane_b_pixels": plane_b,
        "sprite_pixels": sprite_pixels,
        "sprite_visited": counters["sprite_visited"],
        "sprite_drawn": counters["sprite_drawn"],
        "newest_field_black": newest_black,
        "black_fields": black_fields,
        "first_nonblack_sequence": first_nonblack,
    }
    # An absent or mistyped optional key is ignored, never treated as shaped
    # data, so the verdict is byte-identical to the pre-API-8 result.
    for key in OPTIONAL_V8_KEYS:
        if is_int(vdp.get(key)):
            evidence[key] = vdp[key]
    if counters["display_enabled_lines"] == 0:
        return verdict("display-disabled", evidence, bound)

    # Stage 6: CRAM empty and the newest field uniformly black.
    if layer_pixels == 0 and newest_black and cram_all_zero:
        evidence["cram_all_zero"] = True
        return verdict("cram-black", evidence, bound)
    # A zero-layer non-black field is a uniform backdrop, not a black frame.
    if layer_pixels == 0 and not newest_black:
        return verdict("uniform-backdrop", evidence, bound)

    # The remaining hypotheses are evidence-only: they are evaluated solely
    # when the newest completed field is black or a uniform backdrop, so a
    # visible field always returns no-black-frame-hypothesis.
    if newest_black or layer_pixels == 0:
        # Stage 8: CRAM populated but both plane bases unconfigured.
        if plane_a_base == 0 and plane_b_base == 0 and plane_a + plane_b == 0:
            return verdict("planes-unconfigured", evidence, bound)
        # Planes carry pixels but no sprite was visited or drawn. Subordinate
        # evidence only; actor visibility belongs to a later phase.
        if plane_a + plane_b > 0 and not counters["sprite_visited"] \
                and not counters["sprite_drawn"]:
            return verdict("sprites-absent", evidence, bound)
        # Stage 9: DMA or a non-empty FIFO is active at the sample.
        if counters["fifo_count"] or counters["dma_mode"] in (2, 3):
            return verdict("dma-fifo-active", evidence, bound)
        # Stage 10: display, CRAM and planes are populated but the field is
        # still black/uniform. The snapshot has no SR, so this is observed
        # interrupt state, never a provable stall.
        evidence["vint_pending"] = status["vint_pending"]
        evidence["hint_pending"] = status["hint_pending"]
        if len(registers) > 1:
            evidence["register1_display_bit"] = bool(int(registers[1]) & 0x40)
            evidence["register1_ie0_bit"] = bool(int(registers[1]) & 0x20)
        if registers:
            evidence["register0_hint_bit"] = bool(int(registers[0]) & 0x10)
        return verdict("interrupt-state-observed", evidence, bound)

    return verdict("no-black-frame-hypothesis", evidence, bound)


def bound_value(text: str) -> int:
    """Parse ``--bound`` and keep it inside the closed 1..DEFAULT_BOUND range."""
    try:
        value = int(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("bound must be an integer") from error
    if not 1 <= value <= DEFAULT_BOUND:
        raise argparse.ArgumentTypeError(
            f"bound must be between 1 and {DEFAULT_BOUND}")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=pathlib.Path, metavar="FILE",
                        help="headless stdout JSONL")
    parser.add_argument("--reject", type=pathlib.Path, default=None, metavar="FILE",
                        help="headless stderr JSONL (optional; may carry REJECT: prefixes)")
    parser.add_argument("--bound", type=bound_value, default=DEFAULT_BOUND, metavar="INT",
                        help="declared completed-field bound (default 300)")
    parser.add_argument("--out", type=pathlib.Path, default=None, metavar="FILE",
                        help="write the verdict line here as well as stdout")
    args = parser.parse_args()
    try:
        records = read_stream(args.run) + read_stream(args.reject)
        result = classify(records, args.bound)
    except (Invalid, OSError, TypeError, ValueError, AttributeError) as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    line = json.dumps(result, separators=(",", ":"))
    if args.out is not None:
        try:
            args.out.write_text(line + "\n")
        except OSError as error:
            print(f"REJECT: {error}", file=sys.stderr)
            return 1
    print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
