#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ordered first-failing-stage classifier for progression triage (phase GW-18).

This is host-side evidence tooling under scripts/evidence/. It is not installed
in the SDK, never links into a host runner, never re-runs the emulator, reads no
cartridge bytes and never selects a profile. It consumes the frozen Phase 14
headless JSONL: per-field records (``sequence``/``width``/``height``/``fnv1a64``),
the single ``genewhip-observation-v1`` record and the final ``--peek`` record
carrying ``stop_reason``/``instruction_address``/``opcode``/``fault_address``. A
REJECT line on stderr may carry a ``REJECT:`` prefix, which is stripped before
parsing.

The classifier applies one ordered progression checklist and stops at the first
failing stage. Later stages are never evaluated once an earlier predicate holds,
so a render failure is never reported as a static frame and a stopped CPU is
never reported as a static frame. The verdict vocabulary is closed and the output
object carries no top-level ``load`` or ``outcome`` key.

The optional ``--input-log`` side input is the bounded, path-free
``genewhip-input-log 1`` text that ``gw_headless --replay`` consumes. It is read
with the same bounded regular-file read as the run stream, validated for header,
tick order, port, mask and capacity, and reduced to a path-free identity
(``program``, ``sha256``, ``entries``, ``first_tick``, ``last_tick``,
``in_window_entries``). The log path is never emitted in the verdict.

A zero-byte ``--run`` or ``--reject`` stream means zero records and is valid
input: an omitted ``--reject`` and the empty stderr of a successful run are
normal. Only file-unreadable, file-not-regular and file-too-large are REJECT
errors. A run that carries no usable observation is ``insufficient-observation``,
never a progression stage. The residual ``no-stall-observed`` is never a pass or
a progress claim.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import sys

SCHEMA = "genewhip-progression-verdict-v1"
OBSERVATION_SCHEMA = "genewhip-observation-v1"
MAX_RECORD_BYTES = 1024 * 1024
DEFAULT_BOUND = 300
# The observation buffer is an XRGB field of at most the H40 320x224 shape
# (H32 is 256x224). Bounding the dimensions keeps the zero-hash loop small even
# when the JSONL record itself is within MAX_RECORD_BYTES.
MAX_FIELD_WIDTH = 320
MAX_FIELD_HEIGHT = 224

# The keys each vdp sub-object must carry before any progression hypothesis is
# evaluated. A missing, partial or wrong-typed sub-object is unshaped: it must
# classify insufficient-observation, never a progression stage selected by an
# absent-key default.
REQUIRED_COUNTER_KEYS = (
    "plane_a_pixels", "plane_b_pixels", "sprite_pixels",
    "display_enabled_lines", "display_disabled_lines",
    "sprite_overflow_lines",
)
REQUIRED_BASE_KEYS = ("plane_a", "plane_b", "window", "sat")
REQUIRED_STATUS_KEYS = ("vint_pending", "hint_pending")
REQUIRED_REGISTER_COUNT = 24
REQUIRED_CRAM_WORDS = 64

# The frozen closed verdict vocabulary. This is a vocabulary, not an evaluation
# order: ``insufficient-observation`` is the observation guard and is evaluated
# before every progression hypothesis (see ``classify``), so it is listed before
# the progression stages rather than last. There is no bare umbrella token: the
# snapshot cannot prove a running-but-stalled guest, so only provable observable
# shapes and an honest residual are reported.
STAGES = (
    "load-rejected",
    "unsupported-execution",
    "unsupported-vdp-mode",
    "no-field-delivered",
    "insufficient-observation",
    "display-disabled",
    "render-failure-suspected",
    "cpu-stopped",
    "static-frame",
    "striped-frame",
    "input-not-consumed",
    "no-stall-observed",
)

# Declared policy constants, identical for every title. A trailing identical-hash
# run of STATIC_RUN fields is a static frame; a STRIPE_WINDOW-field window whose
# distinct-hash set is at most STRIPE_SET_MAX with at least STRIPE_MIN_CHANGES
# adjacent changes is a striped frame; input response is judged over
# INPUT_RESPONSE_FIELDS fields. They are fractions of the 300-field bound and the
# documented GW_FIELD_TICKS field period, never per-title tuning.
STATIC_RUN = 120
STRIPE_WINDOW = 60
STRIPE_SET_MAX = 4
STRIPE_MIN_CHANGES = 8
INPUT_RESPONSE_FIELDS = 60
GW_FIELD_TICKS = 896040
GW_INPUT_LOG_MAX = 65536

# Declared evidence-limit terms. Every verdict records the limits its shape
# cannot cross; each names a limit, never a proven cause.
EVIDENCE_LIMITS = (
    "frame-change-is-not-progress",
    "stall-unobservable",
    "input-consumption-unobservable",
    "port-config-unobservable",
    "static-shape-not-cause",
    "trailing-window-only",
)

STOP_CPU_STOPPED = 1
STOP_UNSUPPORTED_INSTRUCTION = 2
STOP_UNSUPPORTED_ADDRESS = 3
STOP_UNSUPPORTED_STATE = 4
VDP_FAULT_BIT = 0x80000000

INPUT_PROGRAM_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211

_ZERO_HASH_CACHE: dict[tuple[int, int], str] = {}


class Invalid(ValueError):
    """An input the classifier rejects.

    This covers a stream that is unreadable, not regular or too large, an input
    log that breaks its header/order/port/mask/capacity contract, and an
    out-of-range field dimension: a validated-input error, not only a read error.
    """


def read_raw(path: pathlib.Path | None) -> bytes:
    """Read one file with a bounded, non-blocking regular-file read.

    Zero bytes is valid and yields an empty byte string. Only unreadable,
    non-regular and oversized files raise ``Invalid``.
    """
    if path is None:
        return b""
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
    return raw


def read_stream(path: pathlib.Path | None) -> list[dict]:
    """Read one JSONL stream, returning an empty list for zero bytes or None."""
    return parse_records(read_raw(path).decode("utf-8", "replace"))


def read_input_log(path: pathlib.Path | None) -> dict | None:
    """Read and validate a bounded ``genewhip-input-log 1`` text side input.

    The exact bytes are hashed for the path-free identity; the parsed entries are
    reduced to their tick list. Any header, tick-order, port, mask, syntax or
    capacity violation raises ``Invalid`` with a closed REJECT token.
    """
    if path is None:
        return None
    raw = read_raw(path)
    lines = raw.decode("utf-8", "replace").splitlines()
    if not lines or lines[0].strip() != "genewhip-input-log 1":
        raise Invalid("input-log-header")
    ticks: list[int] = []
    last_tick = -1
    for line in lines[1:]:
        if not line.strip():
            continue
        parts = line.split()
        try:
            if len(parts) == 2 and parts[1] == "reset":
                tick = int(parts[0], 10)
                port = 0
                mask = 0
            elif len(parts) == 4 and parts[1] == "pad":
                tick = int(parts[0], 10)
                port = int(parts[2], 10)
                mask = int(parts[3], 16)
            else:
                raise ValueError("unrecognised line")
        except ValueError as error:
            raise Invalid("input-log-syntax") from error
        if len(ticks) >= GW_INPUT_LOG_MAX:
            raise Invalid("input-log-capacity")
        if tick < last_tick:
            raise Invalid("input-log-order")
        if port not in (0, 1):
            raise Invalid("input-log-port")
        if not 0 <= mask <= 0xFF:
            raise Invalid("input-log-mask")
        last_tick = tick
        ticks.append(tick)
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "entries": len(ticks),
        "ticks": ticks,
        "first_tick": ticks[0] if ticks else None,
        "last_tick": ticks[-1] if ticks else None,
    }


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


def has_black_shape(record: dict) -> bool:
    return record.get("fnv1a64") == zero_hash(record)


def verdict(stage: str, evidence: dict, bound: int) -> dict:
    # Every call site passes a literal from the closed STAGES vocabulary, which
    # protocol_checks pins against the protocol, so no runtime vocabulary branch
    # is needed here.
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


def static_run(hashes: list) -> int:
    """Length of the trailing run of identical field hashes."""
    if not hashes:
        return 0
    run = 1
    for index in range(len(hashes) - 1, 0, -1):
        if hashes[index] == hashes[index - 1]:
            run += 1
        else:
            break
    return run


def striped(hashes: list) -> bool:
    """The trailing closed-set, high-change window predicate.

    A mostly-static frame with a couple of flickers is excluded by the adjacent
    change floor; a five-or-more value animation is ordinary and falls through
    to the residual.
    """
    window = hashes[-STRIPE_WINDOW:]
    changes = sum(1 for first, second in zip(window, window[1:]) if first != second)
    return (len(set(window)) <= STRIPE_SET_MAX
            and changes >= STRIPE_MIN_CHANGES
            and static_run(hashes) < STATIC_RUN)


def input_unanswered(hashes: list, input_log: dict | None) -> bool:
    """Whether the first in-window input entry was followed by no frame change.

    A truncated remainder (fewer than INPUT_RESPONSE_FIELDS complete fields after
    the entry) cannot prove non-consumption and returns False. An entry outside
    the observed field window is ignored.
    """
    if input_log is None:
        return False
    field_count = len(hashes)
    for tick in input_log["ticks"]:
        index = tick // GW_FIELD_TICKS
        if index >= field_count:
            continue
        end = index + INPUT_RESPONSE_FIELDS
        if end > field_count:
            return False
        return len(set(hashes[index:end])) == 1
    return False


def classify(records: list[dict], bound: int, input_program: str = "none",
             input_log: dict | None = None) -> dict:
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
    # The load sub-object is shape-checked like every other sub-object: an empty,
    # partial or wrong-typed load is unshaped, never a confident load-rejected
    # selected by absent-key defaults.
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
    # The final record is shape-checked like every other sub-object: a missing,
    # wrong-typed or non-integer stop_reason/fault_address is unshaped, never a
    # progression stage selected by an absent-key default.
    stop_reason = final.get("stop_reason")
    fault_address = final.get("fault_address", 0)
    if not is_int(stop_reason) or not is_int(fault_address):
        return insufficient({"final": "unshaped"})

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

    # The observation guard precedes every progression hypothesis: a vdp object
    # whose sub-objects are missing, partial or wrong-typed is unshaped, never a
    # definite progression stage, because absent-key defaults would otherwise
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

    ordered = sorted(fields, key=lambda record: int(record.get("sequence", 0)))
    # Every field record must carry a string fnv1a64 before any hash predicate
    # runs: absent or wrong-typed hashes are unshaped, never a confident
    # "the field never changed" claim selected by an absent-key default.
    for record in ordered:
        if not isinstance(record.get("fnv1a64"), str):
            return insufficient({"fields": "unshaped-hash"})
    field_count = len(ordered)
    hashes = [record["fnv1a64"] for record in ordered]
    newest = ordered[-1]
    newest_black = has_black_shape(newest)
    trailing_run = static_run(hashes)
    window = hashes[-STRIPE_WINDOW:]
    trailing_window_distinct = len(set(window))
    trailing_window_changes = sum(
        1 for first, second in zip(window, window[1:]) if first != second)
    plane_a = counters["plane_a_pixels"]
    plane_b = counters["plane_b_pixels"]
    sprite_pixels = counters["sprite_pixels"]
    layer_pixels = plane_a + plane_b + sprite_pixels
    in_window_entries = 0
    if input_log is not None:
        in_window_entries = sum(
            1 for tick in input_log["ticks"]
            if tick // GW_FIELD_TICKS < field_count)

    evidence = {
        "field_sequence": vdp.get("field_sequence"),
        "mode": mode,
        "field_count": field_count,
        "bound": bound,
        "trailing_run": trailing_run,
        "distinct_hashes": len(set(hashes)),
        "trailing_window_distinct": trailing_window_distinct,
        "trailing_window_changes": trailing_window_changes,
        "plane_a_pixels": plane_a,
        "plane_b_pixels": plane_b,
        "sprite_pixels": sprite_pixels,
        "display_enabled_lines": counters["display_enabled_lines"],
        "display_disabled_lines": counters["display_disabled_lines"],
        "sprite_overflow_lines": counters["sprite_overflow_lines"],
        "stop_reason": stop_reason,
        "fault_address": fault_address,
        "newest_field_black": newest_black,
        "input": {
            "program": input_program,
            "sha256": input_log["sha256"] if input_log is not None else None,
            "entries": input_log["entries"] if input_log is not None else 0,
            "first_tick": input_log["first_tick"] if input_log is not None else None,
            "last_tick": input_log["last_tick"] if input_log is not None else None,
            "in_window_entries": in_window_entries,
        },
        "evidence_limits": {term: True for term in EVIDENCE_LIMITS},
    }

    if counters["display_enabled_lines"] == 0:
        return verdict("display-disabled", evidence, bound)

    # The render-failure guard precedes every progression hypothesis: a newest
    # field that is uniformly black or whose plane A, plane B and sprite pixel
    # counts sum to zero is a render failure, deferred to black_frame_classify.py,
    # never misreported as a static or striped frame.
    if newest_black or layer_pixels == 0:
        return verdict("render-failure-suspected", evidence, bound)

    # A stopped CPU with a static field is cpu-stopped, never static-frame.
    if stop_reason == STOP_CPU_STOPPED and trailing_run >= STATIC_RUN:
        return verdict("cpu-stopped", evidence, bound)
    if trailing_run >= STATIC_RUN:
        return verdict("static-frame", evidence, bound)
    if striped(hashes):
        return verdict("striped-frame", evidence, bound)
    if input_unanswered(hashes, input_log):
        return verdict("input-not-consumed", evidence, bound)
    return verdict("no-stall-observed", evidence, bound)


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
    parser.add_argument("--input-log", type=pathlib.Path, default=None, metavar="FILE",
                        help="genewhip-input-log 1 text consumed by --replay (optional)")
    parser.add_argument("--input-program", type=str, default=None, metavar="LABEL",
                        help="sanitized program label, never a path")
    args = parser.parse_args()
    try:
        records = read_stream(args.run) + read_stream(args.reject)
        input_log = read_input_log(args.input_log)
        if args.input_program is not None:
            if not INPUT_PROGRAM_RE.match(args.input_program):
                raise Invalid("input-program-label")
            program = args.input_program
        else:
            program = "replay-log" if input_log is not None else "none"
        result = classify(records, args.bound, program, input_log)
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
