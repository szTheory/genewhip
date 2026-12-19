#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ordered first-failing-stage classifier for sprite-visibility triage (phase GW-17).

This is host-side evidence tooling under scripts/evidence/. It is not installed
in the SDK, never links into a host runner, never re-runs the emulator and never
selects a profile. It consumes the frozen Phase 14 headless JSONL: per-field
records (``sequence``/``width``/``height``/``fnv1a64``), the single
``genewhip-observation-v1`` record and the final ``--peek`` record carrying
``stop_reason``/``instruction_address``/``opcode``/``fault_address``. A REJECT
line on stderr may carry a ``REJECT:`` prefix, which is stripped before parsing.

The classifier applies one ordered checklist and stops at the first failing
stage. Later stages are never evaluated once an earlier predicate holds, so an
unsupported stop or VDP mode is never reported as a sprite stage. The verdict
vocabulary is closed and the output object carries no top-level ``load`` or
``outcome`` key; mapping a verdict to a boot-check record is a separate handoff
step.

A zero-byte ``--run`` or ``--reject`` stream means zero records and is valid
input: an omitted ``--reject`` and the empty stderr of a successful run are
normal. Only file-unreadable, file-not-regular and file-too-large are REJECT
errors. A run that carries no usable observation is ``insufficient-observation``,
never a sprite stage.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import stat
import sys

SCHEMA = "genewhip-sprite-verdict-v1"
OBSERVATION_SCHEMA = "genewhip-observation-v1"
MAX_RECORD_BYTES = 1024 * 1024
DEFAULT_BOUND = 300
# The observation buffer is an XRGB field of at most the H40 320x224 shape
# (H32 is 256x224). Bounding the dimensions keeps the zero-hash loop small even
# when the JSONL record itself is within MAX_RECORD_BYTES.
MAX_FIELD_WIDTH = 320
MAX_FIELD_HEIGHT = 224

# The keys the sprite hypotheses read from each vdp sub-object. A missing,
# partial or wrong-typed sub-object is unshaped: it must classify
# insufficient-observation, never a sprite stage selected by an absent-key
# default. The sprite counters are all required so a hand-authored mutant
# cannot drive a sprite stage from an absent key.
REQUIRED_COUNTER_KEYS = (
    "plane_a_pixels", "plane_b_pixels", "sprite_pixels",
    "display_enabled_lines", "display_disabled_lines",
    "sprite_visited", "sprite_drawn", "sprite_clipped",
    "sprite_overflow_lines", "sprite_collision_pixels",
)
REQUIRED_BASE_KEYS = ("plane_a", "plane_b", "window", "sat")
REQUIRED_STATUS_KEYS = ("vint_pending", "hint_pending")
# Optional API 8 evidence: read only when present and an integer, never added to
# a REQUIRED_* tuple, so the frozen Phase 14 JSONL keeps classifying.
OPTIONAL_V8_KEYS = ("sprite_overflow_entries",)
REQUIRED_REGISTER_COUNT = 24
REQUIRED_CRAM_WORDS = 64
# The upper sprite CRAM entries (indices 16..63) carry the four sprite palette
# lines. A nonzero tile colour mapped to an all-zero upper CRAM line is the only
# palette failure the aggregate counters can evidence.
SPRITE_CRAM_FIRST = 16
SPRITE_CRAM_LAST = 64

# The frozen closed verdict vocabulary. This is a vocabulary, not an evaluation
# order: ``insufficient-observation`` is the observation guard and is evaluated
# before every sprite hypothesis (see ``classify``), so it is listed before the
# sprite stages rather than last.
STAGES = (
    "load-rejected",
    "unsupported-execution",
    "unsupported-vdp-mode",
    "no-field-delivered",
    "insufficient-observation",
    "display-disabled",
    "sat-base-unconfigured-suspected",
    "sprite-chain-single",
    "sprite-not-drawn",
    "sprite-clipped",
    "sprite-overflow",
    "sprite-frame-limit",
    "sprite-palette-transparent",
    "sprite-priority-unobservable",
    "no-sprite-defect-observed",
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


def is_int(value: object) -> bool:
    """True for a JSON integer, excluding bool (a bool is an int subclass)."""
    return isinstance(value, int) and not isinstance(value, bool)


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


def verdict(stage: str, evidence: dict, bound: int) -> dict:
    # Every call site passes a literal from the closed STAGES vocabulary, which
    # protocol_checks pins against the protocol and SV-2, so no runtime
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
    # The load sub-object is shape-checked like every other sub-object: an
    # empty, partial or wrong-typed load is unshaped, never a confident
    # load-rejected selected by absent-key defaults (``status`` default 0 and
    # ``reason`` default None would otherwise read a rejection the record does
    # not evidence).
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

    # The observation guard precedes every sprite hypothesis: a vdp object
    # whose sub-objects are missing, partial or wrong-typed is unshaped, never
    # a definite sprite stage, because absent-key defaults would otherwise
    # select a confident-looking cause.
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
    mode = vdp.get("mode")
    if mode not in ("h40", "h32"):
        return insufficient({"observation": "mode-missing"})
    bases = vdp.get("bases")
    if not isinstance(bases, dict):
        return insufficient({"observation": "bases-missing"})
    if not all(key in bases for key in REQUIRED_BASE_KEYS):
        return insufficient({"observation": "bases-partial"})
    if not all(is_int(bases[key]) for key in REQUIRED_BASE_KEYS):
        return insufficient({"observation": "bases-mistyped"})
    status_object = vdp.get("status")
    if not isinstance(status_object, dict):
        return insufficient({"observation": "status-missing"})
    if not all(key in status_object for key in REQUIRED_STATUS_KEYS):
        return insufficient({"observation": "status-partial"})
    registers = vdp.get("registers")
    if not isinstance(registers, list) or len(registers) < REQUIRED_REGISTER_COUNT:
        return insufficient({"observation": "registers-missing"})
    if not all(is_int(value) for value in registers):
        return insufficient({"observation": "registers-mistyped"})
    cram = vdp.get("cram")
    if not isinstance(cram, list) or len(cram) < REQUIRED_CRAM_WORDS:
        return insufficient({"observation": "cram-missing"})
    if not all(is_int(word) for word in cram):
        return insufficient({"observation": "cram-mistyped"})

    if has_field == 0:
        return verdict("no-field-delivered", {
            "field_sequence": vdp.get("field_sequence"),
        }, bound)
    if len(fields) < bound:
        return insufficient({"fields": len(fields), "bound": bound})

    enabled = counters["display_enabled_lines"]
    drawn = counters["sprite_drawn"]
    clipped = counters["sprite_clipped"]
    # The latched per-field counter, never the live clearable status bit.
    overflow_lines = counters["sprite_overflow_lines"]
    sprite_pixels = counters["sprite_pixels"]
    upper_cram_empty = all(
        word == 0 for word in cram[SPRITE_CRAM_FIRST:SPRITE_CRAM_LAST])
    frame_limit = 80 if mode == "h40" else 64
    line_limit = 20 if mode == "h40" else 16
    # Integer floor division, never modulo: visited is capped at the frame
    # limit per line, so the ratio is the traversal depth.
    entries_per_line = counters["sprite_visited"] // enabled if enabled else 0

    newest = max(fields, key=lambda record: int(record.get("sequence", 0)))
    newest_black = is_black(newest)

    evidence = {
        "field_sequence": vdp.get("field_sequence"),
        "mode": mode,
        "line_limit": line_limit,
        "frame_limit": frame_limit,
        "entries_per_line": entries_per_line,
        "display_enabled_lines": enabled,
        "display_disabled_lines": counters["display_disabled_lines"],
        "plane_a_pixels": counters["plane_a_pixels"],
        "plane_b_pixels": counters["plane_b_pixels"],
        "sprite_pixels": sprite_pixels,
        "sprite_visited": counters["sprite_visited"],
        "drawn": drawn,
        "clipped": clipped,
        "overflow_lines": overflow_lines,
        "upper_cram_empty": upper_cram_empty,
        "sat_base": bases["sat"],
        "ste_enabled": bool(registers[12] & 0x08),
        "window_base": bases["window"],
        "window_h_register": registers[11],
        "window_v_register": registers[17],
        "window_line_register": registers[18],
        "vint_pending": status_object["vint_pending"],
        "hint_pending": status_object["hint_pending"],
        "newest_field_black": newest_black,
    }
    # An absent or mistyped optional key is ignored, never treated as shaped
    # data, so the verdict is byte-identical to the pre-API-8 result.
    for key in OPTIONAL_V8_KEYS:
        if is_int(vdp.get(key)):
            evidence[key] = vdp[key]
    if enabled == 0:
        return verdict("display-disabled", evidence, bound)

    # The ordered sprite checklist. Each predicate reads only latched
    # observation data; the live status.sprite_overflow bit is never read. The
    # grouped, evidence-limited tokens are used instead of a unique subcause the
    # frozen snapshot cannot prove.
    if bases["sat"] == 0 and drawn == 0 and clipped == 0:
        return verdict("sat-base-unconfigured-suspected", evidence, bound)
    if entries_per_line <= 1 and drawn == 0 and clipped == 0:
        return verdict("sprite-chain-single", evidence, bound)
    if drawn == 0 and clipped == 0:
        return verdict("sprite-not-drawn", evidence, bound)
    if clipped > 0 and overflow_lines == 0:
        return verdict("sprite-clipped", evidence, bound)
    if overflow_lines > 0:
        return verdict("sprite-overflow", evidence, bound)
    if overflow_lines == 0 and entries_per_line == frame_limit:
        return verdict("sprite-frame-limit", evidence, bound)
    if drawn > 0 and upper_cram_empty:
        return verdict("sprite-palette-transparent", evidence, bound)
    if drawn > 0 and sprite_pixels > 0 and not upper_cram_empty and newest_black:
        return verdict("sprite-priority-unobservable", evidence, bound)

    return verdict("no-sprite-defect-observed", evidence, bound)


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
