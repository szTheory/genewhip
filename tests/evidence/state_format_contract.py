#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Gate the published state format, the API 12 surface and the writer's limits.

The state format is a frozen on-disk contract, so the things that describe it
must not drift independently: the API 12 header literals, the save and load
result structs and reason set, the compile-time asserts, the allocation-free
writer, the published prose and the pinned byte count. This contract reads every
one of them from the committed tree and refuses by name when any two disagree.

The byte-count gate is the reason this contract reads ``tests/evidence/state_size.txt``
at all. The ``state_contract`` C lane asserts the pinned size equals the compiled
``GW_STATE_SIZE`` and the pinned CRC equals the CRC it recomputes for the
deterministic minimal machine; this contract asserts the ``docs/state.md`` byte
literal equals the same pin. Together the chain is pin == constant (C lane) and
docs == pin (this lane), so a changed constant, a moved body byte or a stale
prose number fails one lane or the other. A bare "a 4+ digit literal is present"
check would let the prose drift and is explicitly not sufficient.

``--check`` proves every invariant falsifiable by rewriting one input in a copied
temporary tree and requiring the named refusal. Standard library only; run
isolated with ``-I``.
"""
import argparse
import pathlib
import re
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
HEADER = "include/genewhip/genewhip.h"
STATE_HEADER = "src/state.h"
STATE_SOURCE = "src/state.c"
STATE_DOC = "docs/state.md"
CORE_DOC = "docs/core.md"
PIN = "tests/evidence/state_size.txt"

# Every token the published format must carry. Each names a rule a reader
# relies on: the magic, the header size, the checksum, the honesty limits, the
# derived field, the observation gap, the SRAM rollback, the header fields, the
# size, and the implemented reader and save-point rules (the 16-step order, the
# mid-field back-buffer-only rule, the post-load video/audio semantics and the
# API 12 load surface).
REQUIRED_TOKENS = (
    "GWST",
    "64-byte",
    "CRC-32",
    "not tamper resistance",
    "unproven",
    "next_line_tick",
    "observation.partial",
    "rollback",
    "format_version",
    "behaviour_revision",
    "reserved",
    "total_size",
    "state_size",
    "Reader rules",
    "Mid-field save points",
    "Post-load video and audio semantics",
    "GW_ERROR_STATE",
    "gw_set_state_data",
    "audio_first_index",
    "API 12",
    # Phase 46 PROOF-05: the behaviour-revision bump procedure names the golden
    # pin and the trajectory digest it must move with, so a docs edit that drops
    # the procedure or the pin reference fails this contract.
    "Bump procedure",
    "state_golden.txt",
    "trajectory",
)

# The locked gw_state_result field order. Changing it changes the published
# 64-byte layout, so it is pinned here by name and order.
RESULT_FIELDS = (
    "struct_size",
    "version",
    "status",
    "reason",
    "flags",
    "state_size",
    "format_version",
    "behaviour_revision",
    "emulated_tick",
    "emulated_field_sequence",
    "rom_digest",
    "reserved",
)

# The locked gw_state_load_result field order. It is the save-side layout plus
# the restored audio first index, and it carries no api_version field: the state
# header records the api_version and the load result does not repeat it.
LOAD_RESULT_FIELDS = (
    "struct_size",
    "version",
    "status",
    "reason",
    "flags",
    "state_size",
    "format_version",
    "behaviour_revision",
    "emulated_tick",
    "emulated_field_sequence",
    "rom_digest",
    "audio_first_index",
    "reserved",
)

# The closed reason set, in order. Value N is the Nth entry; no gaps allowed.
EXPECTED_REASONS = (
    "NONE",
    "NOT_LOADED",
    "CAPACITY",
    "INPUT_TOO_SMALL",
    "MAGIC",
    "HEADER_SIZE",
    "FORMAT_VERSION",
    "TOTAL_SIZE",
    "CHECKSUM",
    "BEHAVIOUR_REVISION",
    "ROM_IDENTITY",
    "CONFIG_IDENTITY",
    "FLAGS",
    "RESERVED",
    "RANGE",
)

# The documented header table, bound to ``src/state.h``. Each row is
# (field, offset macro, on-disk width): the offset must equal the
# ``GW_STATE_OFF_*`` define and the width must match the writer's field width.
# The C test reads ``GW_STATE_OFF_*`` from the header, not from this document,
# so a swapped ``flags``/``reserved`` row would otherwise pass every lane.
HEADER_TABLE = (
    ("magic", "GW_STATE_OFF_MAGIC", 4),
    ("format_version", "GW_STATE_OFF_FORMAT_VERSION", 2),
    ("header_size", "GW_STATE_OFF_HEADER_SIZE", 2),
    ("total_size", "GW_STATE_OFF_TOTAL_SIZE", 4),
    ("behaviour_revision", "GW_STATE_OFF_BEHAVIOUR_REVISION", 4),
    ("api_version", "GW_STATE_OFF_API_VERSION", 4),
    ("rom_size", "GW_STATE_OFF_ROM_SIZE", 4),
    ("rom_digest", "GW_STATE_OFF_ROM_DIGEST", 8),
    ("crc32", "GW_STATE_OFF_CRC32", 4),
    ("flags", "GW_STATE_OFF_FLAGS", 4),
    ("reserved", "GW_STATE_OFF_RESERVED", 8),
    ("emulated_tick", "GW_STATE_OFF_EMULATED_TICK", 8),
    ("emulated_field_sequence", "GW_STATE_OFF_FIELD_SEQUENCE", 8),
)

# The two claims Phase 44 invalidates. The whole of docs/core.md is the intended
# scope: all three historical "no serializer" sentences must be gone.
STALE_CORE_CLAIMS = ("no public snapshot", "ships no serializer")
CORE_REQUIRED_TOKENS = ("fixed byte layout", "state.md")

ALLOCATION_CALLS = ("malloc", "calloc", "realloc", "free")


class ContractError(Exception):
    pass


def check(condition, message):
    if not condition:
        raise ContractError(message)


def read(root, relative):
    return (pathlib.Path(root) / relative).read_text(encoding="utf-8")


def strip_c(text):
    """Remove comments and string/char literals so a code scan sees code only."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        char = text[i]
        if char == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            out.append(" ")
        elif char == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            out.append("\n")
        elif char == '"':
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                i += 1
            i += 1
            out.append(" ")
        elif char == "'":
            i += 1
            while i < n and text[i] != "'":
                if text[i] == "\\":
                    i += 1
                i += 1
            i += 1
            out.append(" ")
        else:
            out.append(char)
            i += 1
    return "".join(out)


def parse_pin(root):
    """Return (size, crc) from the two-line pin, refusing a malformed file."""
    text = read(root, PIN)
    sizes = re.findall(r"^size=(\d+)$", text, re.MULTILINE)
    crcs = re.findall(r"^crc32=([0-9a-fA-F]+)$", text, re.MULTILINE)
    check(len(sizes) == 1, "pin-format: expected exactly one size= line")
    check(len(crcs) == 1, "pin-format: expected exactly one crc32= line")
    return int(sizes[0]), int(crcs[0], 16)


def check_header(root):
    text = strip_c(read(root, HEADER))
    check(re.search(r"#define\s+GW_API_VERSION\s+UINT32_C\(12\)", text),
          "api-version: GW_API_VERSION is not UINT32_C(12)")
    check(re.search(r"\bgw_get_state_size\s*\(", text),
          "declaration-missing: gw_get_state_size")
    check(re.search(r"\bgw_get_state_data\s*\(", text),
          "declaration-missing: gw_get_state_data")
    check(re.search(r"\bgw_set_state_data\s*\(", text),
          "setter-missing: gw_set_state_data is not declared")
    check(not re.search(r"#define\s+GW_STATE_SIZE\b", text),
          "public-size-constant: GW_STATE_SIZE must not be defined in the header")

    struct = re.search(
        r"typedef\s+struct\s+gw_state_result\s*\{(.*?)\}\s*gw_state_result\s*;",
        text, re.DOTALL)
    check(struct is not None, "result-struct: gw_state_result not found")
    fields = tuple(re.findall(
        r"\b(?:uint32_t|uint64_t)\s+(\w+)\s*(?:\[\s*\d+\s*\])?\s*;",
        struct.group(1)))
    check(fields == RESULT_FIELDS,
          "result-fields: %s != %s" % (", ".join(fields),
                                       ", ".join(RESULT_FIELDS)))

    load = re.search(
        r"typedef\s+struct\s+gw_state_load_result\s*\{(.*?)\}\s*"
        r"gw_state_load_result\s*;", text, re.DOTALL)
    check(load is not None, "load-result-struct: gw_state_load_result not found")
    load_fields = tuple(re.findall(
        r"\b(?:uint32_t|uint64_t)\s+(\w+)\s*(?:\[\s*\d+\s*\])?\s*;",
        load.group(1)))
    check("api_version" not in load_fields,
          "load-result-api-version: gw_state_load_result must not carry "
          "api_version; the state header records it")
    check(load_fields == LOAD_RESULT_FIELDS,
          "load-result-fields: %s != %s"
          % (", ".join(load_fields), ", ".join(LOAD_RESULT_FIELDS)))

    status_bodies = re.findall(r"enum\s*\{(.*?)\}\s*;", text, re.DOTALL)
    status_body = next((body for body in status_bodies
                        if "GW_ERROR_STATE" in body), None)
    check(status_body is not None, "status-enum: GW_ERROR_STATE not found")
    check(re.search(r"GW_ERROR_STATE\s*=\s*12\b", status_body) is not None,
          "state-error: GW_ERROR_STATE is not 12")

    enum_bodies = re.findall(r"enum\s*\{(.*?)\}\s*;", text, re.DOTALL)
    reason_body = next((body for body in enum_bodies
                        if "GW_STATE_REASON_NONE" in body), None)
    check(reason_body is not None, "reason-enum: GW_STATE_REASON_* not found")
    pairs = re.findall(r"GW_STATE_REASON_(\w+)\s*=\s*(\d+)", reason_body)
    check(len(pairs) == len(EXPECTED_REASONS),
          "reason-count: %d reasons, expected %d"
          % (len(pairs), len(EXPECTED_REASONS)))
    for index, (name, value) in enumerate(pairs):
        expected = EXPECTED_REASONS[index]
        check(name == expected and int(value) == index,
              "reason-value: GW_STATE_REASON_%s = %s, expected %s = %d"
              % (name, value, expected, index))


def check_state_header(root):
    text = read(root, STATE_HEADER)
    check("_Static_assert(GW_STATE_HEADER_SIZE == 64u" in text,
          "state-header-assert: 64-byte header assert missing")
    check("_Static_assert(GW_STATE_SIZE <= GW_STATE_MAX_SIZE" in text,
          "state-header-assert: size bound assert missing")
    check("_Static_assert(sizeof(gw_state_result) == 64" in text,
          "state-header-assert: 64-byte result assert missing")


def check_no_allocation(root):
    text = strip_c(read(root, STATE_SOURCE))
    for name in ALLOCATION_CALLS:
        check(not re.search(r"\b%s\s*\(" % name, text),
              "state-allocation: %s call in src/state.c" % name)


def check_public_header(root):
    """The locked rule: the public header carries no ``_Static_assert``."""
    text = strip_c(read(root, HEADER))
    check(not re.search(r"\b_Static_assert\b", text),
          "public-header-assert: _Static_assert in the public header")


def check_header_table(root):
    """Bind the docs/state.md header table to src/state.h and the writer widths."""
    doc = read(root, STATE_DOC)
    header = read(root, STATE_HEADER)
    rows = re.findall(
        r"^\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*`([a-z0-9_]+)`\s*\|",
        doc, re.MULTILINE)
    check(len(rows) == len(HEADER_TABLE),
          "header-table: %d documented rows, expected %d"
          % (len(rows), len(HEADER_TABLE)))
    documented = {name: (int(offset), int(width))
                  for offset, width, name in rows}
    for name, macro, width in HEADER_TABLE:
        check(name in documented, "header-table: %s is not documented" % name)
        offset, doc_width = documented[name]
        match = re.search(r"#define\s+%s\s+(\d+)u" % macro, header)
        check(match is not None, "header-table: %s is not defined" % macro)
        check(offset == int(match.group(1)),
              "header-table: %s is at %d in docs/state.md, %s is %s"
              % (name, offset, macro, match.group(1)))
        check(doc_width == width,
              "header-table: %s width is %d in docs/state.md, expected %d"
              % (name, doc_width, width))


def check_docs(root):
    text = read(root, STATE_DOC)
    for token in REQUIRED_TOKENS:
        check(token in text, "docs-token-missing: %s" % token)


def check_byte_count(root):
    size, _crc = parse_pin(root)
    check("%d bytes" % size in read(root, STATE_DOC),
          "docs-byte-count: docs/state.md does not publish %d bytes" % size)


def check_core_prose(root):
    text = read(root, CORE_DOC)
    for phrase in STALE_CORE_CLAIMS:
        check(phrase not in text, "stale-core-claim: %s" % phrase)
    for token in CORE_REQUIRED_TOKENS:
        check(token in text, "core-token-missing: %s" % token)


def check_tree(root):
    check_header(root)
    check_state_header(root)
    check_public_header(root)
    check_header_table(root)
    check_no_allocation(root)
    check_docs(root)
    check_byte_count(root)
    check_core_prose(root)


def _stage(root):
    for relative in (HEADER, STATE_HEADER, STATE_SOURCE, STATE_DOC, CORE_DOC,
                     PIN):
        target = pathlib.Path(root) / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / relative).read_bytes())


def _rewrite(root, relative, old, new):
    target = pathlib.Path(root) / relative
    text = target.read_text(encoding="utf-8")
    check(old in text, "control setup: %r is absent from %s" % (old, relative))
    target.write_text(text.replace(old, new), encoding="utf-8")


def _append(root, relative, text):
    target = pathlib.Path(root) / relative
    target.write_text(target.read_text(encoding="utf-8") + text,
                      encoding="utf-8")


def _require_rejection(root, token):
    try:
        check_tree(root)
    except ContractError as error:
        check(str(error).startswith(token),
              "control %s was rejected for the wrong reason: %s" % (token, error))
    else:
        raise ContractError("control %s was not rejected" % token)


def run_controls():
    size, _crc = parse_pin(ROOT)
    with tempfile.TemporaryDirectory(prefix="gw-state-format-") as directory:
        root = pathlib.Path(directory)

        _stage(root)
        _rewrite(root, STATE_DOC, "next_line_tick", "next-line-tick")
        _require_rejection(root, "docs-token-missing: next_line_tick")
        print("control ok: docs-token-missing: next_line_tick")

        _stage(root)
        _rewrite(root, STATE_DOC, "Mid-field save points", "Mid-field notes")
        _require_rejection(root, "docs-token-missing: Mid-field save points")
        print("control ok: docs-token-missing: Mid-field save points")

        _stage(root)
        _rewrite(root, STATE_DOC, "## Bump procedure", "## Bump notes")
        _require_rejection(root, "docs-token-missing: Bump procedure")
        print("control ok: docs-token-missing: Bump procedure")

        _stage(root)
        _append(root, STATE_SOURCE, "\nvoid *probe = malloc(4);\n")
        _require_rejection(root, "state-allocation: malloc")
        print("control ok: state-allocation: malloc")

        _stage(root)
        _rewrite(root, HEADER, "#define GW_API_VERSION UINT32_C(12)",
                 "#define GW_API_VERSION UINT32_C(13)")
        _require_rejection(root, "api-version")
        print("control ok: api-version")

        _stage(root)
        _rewrite(root, HEADER, "uint64_t audio_first_index;",
                 "uint64_t audio_first_index;\n    uint32_t api_version;")
        _require_rejection(root, "load-result-api-version")
        print("control ok: load-result-api-version")

        _stage(root)
        _rewrite(root, HEADER, "gw_set_state_data", "gw_set_state_data_disabled")
        _require_rejection(root, "setter-missing")
        print("control ok: setter-missing")

        _stage(root)
        _rewrite(root, PIN, "size=%d" % size, "size=%d" % (size + 1))
        _require_rejection(root, "docs-byte-count")
        print("control ok: docs-byte-count")

        _stage(root)
        _append(root, CORE_DOC, "\nThere is no public snapshot here.\n")
        _require_rejection(root, "stale-core-claim: no public snapshot")
        print("control ok: stale-core-claim: no public snapshot")

        _stage(root)
        _append(root, HEADER, "\n_Static_assert(1, \"probe\");\n")
        _require_rejection(root, "public-header-assert")
        print("control ok: public-header-assert")

        _stage(root)
        _rewrite(root, STATE_DOC, "| 36 | 4 | `flags` |",
                 "| 40 | 4 | `flags` |")
        _require_rejection(root, "header-table")
        print("control ok: header-table")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed format contract (the only "
                             "action)")
    parser.parse_args(argv)
    try:
        check_tree(ROOT)
        run_controls()
        size, _crc = parse_pin(ROOT)
        print("PASS: state_format_contract (pinned %d bytes; copied-tree "
              "controls)" % size)
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
