#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Bind ``src/state_roster.h`` to the leaf set of ``struct gw_machine``.

The roster is the only field list. This contract re-derives every leaf from the
eight struct headers -- descending each non-array struct-typed member and
stopping at a scalar, a pointer or an array -- and refuses by name when the two
sets disagree. The ``GW_TEST_HOOKS`` tail of ``struct gw_machine`` is
build-conditional test state and is removed before parsing; any other
conditional inside a parsed struct is refused rather than guessed at. An
``#else``/``#elif`` branch of the tail itself is refused too: the tail is
removed wholesale, so such a branch would silently hide a production member.
Struct definitions are collected regardless of an enclosing guard; that is
sound here because the only guarded structs are reachable solely from the
removed tail.

It also enforces the locked class split by name (execution, output-continuation,
identity, config, excluded-with-disposition) and binds ``src/state_digest.c`` to
the roster: every ``m->`` reference in the digest must resolve to a roster row or
a rostered struct prefix. It binds the published totals in ``docs/core.md`` as
well: the ``## State roster (v0.9)`` class and excluded-disposition tables are
parsed and every ``Rows`` cell is compared with the count the roster derives, so
the human view cannot drift from the only field list. The digest's element
aliases (``e->tick``,
``c->slot`` and the other public element-struct members) are not name-bound; a
change inside a public element struct is already a public API change, so the
binding covers the machine-level names it can and does not pretend otherwise.

``--check`` proves every invariant falsifiable by rewriting one declaration, one
roster row or one digest line in a copied temporary tree and requiring the named
refusal. Standard library only; run isolated with ``-I``.
"""
import argparse
import pathlib
import re
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
ROSTER = "src/state_roster.h"
DIGEST_SOURCE = "src/state_digest.c"
STATE_SOURCE = "src/state.c"
CORE_DOC = "docs/core.md"
ROSTER_HEADING = "## State roster (v0.9)"
PHASE2_HEADING = "## State inventory (Phase 2 plus PSG)"
CLASS_HEADER = "| Class | Rows | Serialized? | Load policy |"
DISPOSITION_HEADER = "| Disposition | Rows | Meaning |"
DOC_CLASS = {
    "execution": "EXECUTION",
    "output-continuation": "OUTPUT_CONTINUATION",
    "identity": "IDENTITY",
    "config": "CONFIG",
    "excluded": "EXCLUDED",
}
DOC_DISPOSITION = {
    "none": "NONE",
    "reset": "RESET",
    "clear-preserve-capacity": "CLEAR_PRESERVE_CAPACITY",
    "per-run-scratch": "PER_RUN_SCRATCH",
    "test-only": "TEST_ONLY",
}
SUBSYSTEM_TOKENS = ("VDP", "Z80", "YM2612", "mapper", "video buffers")
CONFLICT_TOKENS = ("next_line_tick", "raster authority", "has_field",
                   "reset on load", "buffers[video.back^1]")
HEADERS = (
    "src/internal.h",
    "src/io.h",
    "src/psg.h",
    "src/z80.h",
    "src/ym2612.h",
    "src/vdp.h",
    "src/audio_out.h",
    "include/genewhip/genewhip.h",
)
CLASSES = ("EXECUTION", "OUTPUT_CONTINUATION", "IDENTITY", "CONFIG", "EXCLUDED")
DISPOSITIONS = ("NONE", "RESET", "CLEAR_PRESERVE_CAPACITY", "PER_RUN_SCRATCH", "TEST_ONLY")
# A serialized row is carried forward (NONE) or, for video.buffers alone,
# ACTIVE_ONLY: only the element selected by video.back is written and read.
SERIALIZED_DISPOSITIONS = ("NONE", "ACTIVE_ONLY")
MIN_ROWS = 200

# The locked class split, enforced by name so a roster edit cannot silently
# reclassify state that the serializer or the load path depends on.
CLASS_INVARIANTS = (
    ("cpu.stop_reason", "EXECUTION", None),
    ("audio.integrator", "OUTPUT_CONTINUATION", None),
    ("audio.delta_ring", "OUTPUT_CONTINUATION", None),
    ("audio.finalised_frames", "OUTPUT_CONTINUATION", None),
    ("audio.queue", "OUTPUT_CONTINUATION", None),
    ("audio.queue_head", "OUTPUT_CONTINUATION", None),
    ("audio.queue_count", "OUTPUT_CONTINUATION", None),
    ("audio.first_index", "OUTPUT_CONTINUATION", None),
    ("ym.last_output", "OUTPUT_CONTINUATION", None),
    ("video.buffers", "OUTPUT_CONTINUATION", "ACTIVE_ONLY"),
    ("video.back", "EXECUTION", "NONE"),
    ("diagnostic_events", "EXCLUDED", "CLEAR_PRESERVE_CAPACITY"),
    ("audio.trace", "EXCLUDED", "CLEAR_PRESERVE_CAPACITY"),
    ("diagnostic_capacity", "EXCLUDED", "NONE"),
    ("audio.trace_capacity", "EXCLUDED", "NONE"),
    ("video.has_field", "EXCLUDED", "RESET"),
    ("video.front_width", "EXCLUDED", "RESET"),
    ("video.front_sequence", "EXCLUDED", "RESET"),
    ("image_format", "EXCLUDED", "NONE"),
    ("image_input_size", "EXCLUDED", "NONE"),
    ("image_input_digest", "EXCLUDED", "NONE"),
    ("config.struct_size", "EXCLUDED", "NONE"),
    ("config.version", "EXCLUDED", "NONE"),
    ("requested_profile", "EXCLUDED", "NONE"),
    ("selection_reason", "EXCLUDED", "NONE"),
    ("config.diagnostics", "EXCLUDED", "NONE"),
    ("video.next_line_tick", "EXCLUDED", "RESET"),
    ("config.profile", "CONFIG", "NONE"),
    ("config.reset_policy", "CONFIG", "NONE"),
    ("config.port_device", "CONFIG", None),
    ("config.audio_rate_hz", "CONFIG", None),
    ("config.save_profile", "CONFIG", None),
    ("config.mapper_profile", "CONFIG", None),
    ("save_profile", "CONFIG", None),
    ("mapper_profile", "CONFIG", None),
    ("io.device", "CONFIG", None),
    ("rom", "IDENTITY", None),
    ("rom_size", "IDENTITY", None),
    ("rom_digest", "IDENTITY", None),
)

# Every enriched KIND token maps back to the derived SCALAR/ARRAY shape. The
# serializer and the size fold expand the same tokens; this map keeps the Phase
# 43 struct-derived shape check meaningful after the vocabulary grew.
KIND_SHAPE = {
    "SCALAR": "SCALAR",
    "ARRAY": "ARRAY",
    "U8": "SCALAR",
    "U16": "SCALAR",
    "U32": "SCALAR",
    "U64": "SCALAR",
    "I16": "SCALAR",
    "I32": "SCALAR",
    "I64": "SCALAR",
    "HDR_U64": "SCALAR",
    "ARR_U8": "ARRAY",
    "ARR_U16": "ARRAY",
    "ARR_U32": "ARRAY",
    "ARR_U64": "ARRAY",
    "ARR_I16": "ARRAY",
    "ARR_I32": "ARRAY",
    "ARR_I64": "ARRAY",
    "ARR_SAT": "ARRAY",
    "ARR_CAND": "ARRAY",
    "ARR_FIFO": "ARRAY",
    "ARR_EVENT": "ARRAY",
    "ARR_YM_CH": "ARRAY",
    "ARR_YM_OP": "ARRAY",
}
# Every KIND that has an on-disk body form. SCALAR, ARRAY and HDR_U64 do not.
BODY_KINDS = tuple(kind for kind in KIND_SHAPE
                   if kind not in ("SCALAR", "ARRAY", "HDR_U64"))

# The six canonical config identity fields, in roster order. `config.port_device`
# is third, before `config.audio_rate_hz`, so the ordered comparison passes on
# the correct tree and refuses a reordering, a dropped row or a seventh written
# row. The four config-derived live duplicates keep SCALAR/ARRAY and write
# nothing, so KIND alone decides membership.
CONFIG_WRITE_SET = (
    "config.profile",
    "config.reset_policy",
    "config.port_device",
    "config.audio_rate_hz",
    "config.save_profile",
    "config.mapper_profile",
)

# The KIND of rows whose classification the serializer depends on, pinned by
# name. A serialized KIND on an IDENTITY or EXCLUDED row would put bytes in the
# body that the class says never travel.
KIND_INVARIANTS = (
    ("tick", "HDR_U64"),
    ("video.next_line_tick", "SCALAR"),
    ("video.buffers", "ARR_U32"),
    ("config.struct_size", "SCALAR"),
    ("config.version", "SCALAR"),
    ("config.diagnostics", "SCALAR"),
    ("io.device", "ARRAY"),
    ("audio.rate_hz", "SCALAR"),
    ("save_profile", "SCALAR"),
    ("mapper_profile", "SCALAR"),
    ("config.profile", "U32"),
    ("config.reset_policy", "U32"),
    ("config.port_device", "ARR_U32"),
    ("config.audio_rate_hz", "U32"),
    ("config.save_profile", "U32"),
    ("config.mapper_profile", "U32"),
)

DIRECTIVE = re.compile(r"#\s*(ifdef|ifndef|if|elif|else|endif)\b")
TEST_TAIL = re.compile(r"#\s*ifdef\s+GW_TEST_HOOKS\b")
STRUCT_OPEN = re.compile(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
DIGEST_REF = re.compile(r"m->([A-Za-z0-9_.]+)")
ROW = re.compile(r"^    X\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*([A-Z_]+)\s*,\s*([A-Z_]+)"
                 r"\s*,\s*([A-Z0-9_]+)\s*\)\s*\\?\s*$", re.M)
DECLARATOR = re.compile(r"(\*?)([A-Za-z_][A-Za-z0-9_]*)((?:\[[^\]]*\])*)")


class ContractError(AssertionError):
    """A named refusal: the roster and the struct headers no longer agree."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def strip_comments(text):
    """Remove block and line comments before any structural analysis."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def struct_bodies(root):
    """Every ``struct <tag> { ... }`` body in the eight headers, keyed by tag."""
    bodies = {}
    for relative in HEADERS:
        text = strip_comments((pathlib.Path(root) / relative).read_text(encoding="utf-8"))
        for match in STRUCT_OPEN.finditer(text):
            start = match.end() - 1
            depth = 0
            for index in range(start, len(text)):
                if text[index] == "{":
                    depth += 1
                elif text[index] == "}":
                    depth -= 1
                    if depth == 0:
                        bodies[match.group(1)] = text[start + 1:index]
                        break
    return bodies


def strip_test_tail(body):
    """Remove the single ``GW_TEST_HOOKS`` tail; refuse any other conditional.

    An ``#else``/``#elif`` inside the tail is refused rather than dropped with
    the tail: only the ``GW_TEST_HOOKS`` branch is test state, while an ``#else``
    branch is production state that the completeness check must still see.

    Backslash-newline continuations are spliced out first (C translation phase 2)
    so a directive written as ``#\\`` newline ``else`` is scanned as ``#else`` and
    cannot slip past the refusal below.
    """
    body = re.sub(r"\\\r?\n", "", body)
    match = TEST_TAIL.search(body)
    if match:
        depth = 0
        closed = False
        for directive in DIRECTIVE.finditer(body, match.start()):
            kind = directive.group(1)
            if kind in ("ifdef", "ifndef", "if"):
                depth += 1
            elif kind in ("else", "elif"):
                check(False, "struct-conditional-unsupported: #%s inside the "
                             "GW_TEST_HOOKS tail is not parsed" % kind)
            elif kind == "endif":
                depth -= 1
                if depth == 0:
                    check(not body[directive.end():].strip(),
                          "struct-conditional-unsupported: the GW_TEST_HOOKS tail is "
                          "not the last region of the struct")
                    body = body[:match.start()]
                    closed = True
                    break
        check(closed, "struct-conditional-unsupported: unterminated GW_TEST_HOOKS tail")
    check(DIRECTIVE.search(body) is None,
          "struct-conditional-unsupported: an unsupported conditional appears inside "
          "a parsed struct")
    return body


def split_declarators(declaration):
    """Split one declaration into declarators on commas at bracket/paren depth 0."""
    parts = []
    current = ""
    depth = 0
    for character in declaration:
        if character in "[(":
            depth += 1
        elif character in "])":
            depth -= 1
        if character == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += character
    parts.append(current)
    return parts


def members(body):
    """The (type, declarator) pairs of one struct body, or a named refusal."""
    body = strip_test_tail(body)
    result = []
    for statement in body.split(";"):
        statement = " ".join(statement.split())
        if not statement or statement.startswith("_Static_assert"):
            continue
        parts = split_declarators(statement)
        first = parts[0].strip()
        type_name, _, declarator = first.partition(" ")
        declarator = declarator.strip()
        check(declarator and DECLARATOR.fullmatch(declarator) is not None,
              "struct-unparsed: %s" % statement)
        result.append((type_name, declarator))
        for extra in parts[1:]:
            extra = extra.strip()
            check(extra and DECLARATOR.fullmatch(extra) is not None,
                  "struct-unparsed: %s" % statement)
            result.append((type_name, extra))
    return result


def leaves(bodies):
    """Every leaf of ``gw_machine`` in struct order, as (path, kind) pairs."""
    tags = set(bodies)
    found = []

    def walk(tag, prefix):
        for type_name, declarator in members(bodies[tag]):
            pointer = declarator.startswith("*")
            name = declarator.lstrip("*")
            bracket = name.find("[")
            base = name if bracket < 0 else name[:bracket]
            path = prefix + base
            if bracket >= 0:
                found.append((path, "ARRAY"))
            elif pointer or type_name not in tags:
                found.append((path, "SCALAR"))
            else:
                walk(type_name, path + ".")

    check("gw_machine" in bodies, "struct-unparsed: struct gw_machine is absent")
    walk("gw_machine", "")
    return found


def roster_rows(root):
    """The roster rows as (path, class, disposition, kind) tuples."""
    text = (pathlib.Path(root) / ROSTER).read_text(encoding="utf-8")
    return [match.groups() for match in ROW.finditer(text)]


def docs_section(text, heading):
    """The body of a level-2 markdown section up to the next level-2 heading."""
    start = text.find(heading)
    check(start >= 0, "docs-section-missing: %r" % heading)
    body = text[start + len(heading):]
    end = body.find("\n## ")
    return body if end < 0 else body[:end]


def docs_table(body, header):
    """The data rows of the pipe table whose header line is ``header``."""
    lines = [line.strip() for line in body.splitlines()]
    try:
        start = lines.index(header)
    except ValueError:
        raise ContractError("docs-table-missing: %r" % header)
    rows = []
    for line in lines[start + 1:]:
        if not line.startswith("|"):
            break
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if all(set(cell) <= set("-: ") for cell in cells):
            continue
        rows.append(cells)
    check(rows, "docs-table-missing: %r" % header)
    return rows


def roster_counts(rows):
    """Per-class counts over every row, per-disposition counts over EXCLUDED rows.

    ``NONE`` is the disposition of every non-excluded row except the one
    ``ACTIVE_ONLY`` row, so an unfiltered ``NONE`` count would be nearly the whole
    roster; only an ``EXCLUDED`` row contributes to the disposition totals.
    """
    class_counts = {name: 0 for name in CLASSES}
    disposition_counts = {name: 0 for name in DISPOSITIONS}
    for _path, class_name, disposition, _kind in rows:
        class_counts[class_name] += 1
        if class_name == "EXCLUDED":
            disposition_counts[disposition] += 1
    return class_counts, disposition_counts


def check_docs(root, rows):
    """Bind the published class and disposition totals, and the prose, to the roster."""
    text = (pathlib.Path(root) / CORE_DOC).read_text(encoding="utf-8")
    class_counts, disposition_counts = roster_counts(rows)
    body = docs_section(text, ROSTER_HEADING)

    published = {}
    for cells in docs_table(body, CLASS_HEADER):
        key = DOC_CLASS.get(cells[0].lower())
        check(key is not None, "docs-class-unknown: %s" % cells[0])
        published[key] = int(cells[1])
    for key, expected in class_counts.items():
        check(published.get(key) == expected,
              "docs-class-count-mismatch: %s (published %s, roster %d)"
              % (key, published.get(key), expected))

    published = {}
    for cells in docs_table(body, DISPOSITION_HEADER):
        key = DOC_DISPOSITION.get(cells[0].lower())
        check(key is not None, "docs-disposition-unknown: %s" % cells[0])
        published[key] = int(cells[1])
    for key, expected in disposition_counts.items():
        check(published.get(key) == expected,
              "docs-disposition-count-mismatch: %s (published %s, roster %d)"
              % (key, published.get(key), expected))

    for token in SUBSYSTEM_TOKENS:
        check(token in body, "docs-subsystem-missing: %s" % token)
    for token in CONFLICT_TOKENS:
        check(token in body, "docs-class-conflict-note-missing: %s" % token)
    check("State roster (v0.9)" in docs_section(text, PHASE2_HEADING),
          "docs-cross-reference-missing: the Phase 2 section has no cross-reference")
    check("exactly 440 bytes" not in text,
          "docs-stale-observation-size: the 440-byte claim returned")
    check("480 bytes" in text,
          "docs-stale-observation-size: the 480-byte API 8 size is absent")


def check_invariants(row_map):
    """The locked class split, by name, plus the zero-TEST_ONLY rule."""
    for path, class_name, disposition in CLASS_INVARIANTS:
        row = row_map.get(path)
        check(row is not None, "roster-class-invariant: %s is not rostered" % path)
        check(row[0] == class_name,
              "roster-class-invariant: %s is %s, not %s" % (path, row[0], class_name))
        if disposition is not None:
            check(row[1] == disposition,
                  "roster-disposition-invariant: %s is %s, not %s"
                  % (path, row[1], disposition))
    for path, (_class_name, disposition, _kind) in row_map.items():
        check(disposition != "TEST_ONLY",
              "roster-disposition-invariant: %s is TEST_ONLY" % path)
    # The replay's ACTIVE_ONLY comparator and load policy are hard-coded to
    # video.back and video.buffers, so a second ACTIVE_ONLY row would silently
    # index that array with video.back. Pin the documented uniqueness by name.
    active_only = [path for path, row in row_map.items() if row[1] == "ACTIVE_ONLY"]
    check(active_only == ["video.buffers"],
          "roster-disposition-invariant: ACTIVE_ONLY is not exclusive to video.buffers")


def check_config_write_set(root, row_map):
    """The six canonical CONFIG rows are the only CONFIG rows with a body form.

    ``row_map`` preserves roster order, so the filtered tuple is the on-disk
    config write order. A seventh written CONFIG row, a dropped canonical row
    or a reordering all refuse by name. A literal write of one of the four
    non-serialized config duplicates (``m->save_profile`` and friends) in
    ``src/state.c`` also refuses. A literal write of a canonical row is not
    refused here: it would duplicate bytes and fail the C cursor test, so this
    scan is one of two defenses, not a complete one.
    """
    written = tuple(path for path, (class_name, _disp, kind) in row_map.items()
                    if class_name == "CONFIG" and kind in BODY_KINDS)
    check(written == CONFIG_WRITE_SET,
          "roster-config-write-set: %s" % ", ".join(written))
    text = strip_comments((pathlib.Path(root) / STATE_SOURCE).read_text(encoding="utf-8"))
    for name in sorted(set(DIGEST_REF.findall(text))):
        row = row_map.get(name)
        if row is not None and row[0] == "CONFIG" and name not in CONFIG_WRITE_SET:
            check(False, "roster-config-write-outside-set: %s" % name)


def check_kind_invariants(row_map):
    """The KIND of classification-critical rows, by name, plus the class rule."""
    for path, kind in KIND_INVARIANTS:
        row = row_map.get(path)
        check(row is not None, "roster-kind-invariant: %s is not rostered" % path)
        check(row[2] == kind,
              "roster-kind-invariant: %s is %s, not %s" % (path, row[2], kind))
    for path, (class_name, _disp, kind) in row_map.items():
        if class_name in ("IDENTITY", "EXCLUDED"):
            check(kind not in BODY_KINDS,
                  "roster-kind-serialized-on-nonserialized-class: %s" % path)


def check_digest_binding(root, row_map):
    """Every ``m->`` reference in the digest must name a rostered path or prefix."""
    text = strip_comments((pathlib.Path(root) / DIGEST_SOURCE).read_text(encoding="utf-8"))
    paths = tuple(row_map)
    for name in sorted(set(DIGEST_REF.findall(text))):
        resolved = name in row_map or any(path.startswith(name + ".") for path in paths)
        check(resolved, "digest-field-unrostered: %s" % name)


def check_tree(root):
    """Re-derive the leaves under ``root`` and refuse every roster disagreement."""
    bodies = struct_bodies(root)
    derived = leaves(bodies)
    rows = roster_rows(root)

    seen = set()
    for path, class_name, disposition, kind in rows:
        check(path not in seen, "roster-row-duplicate: %s" % path)
        seen.add(path)
        check(class_name in CLASSES, "roster-class-invalid: %s" % path)
        check(kind in KIND_SHAPE, "roster-kind-invalid: %s" % path)
        if class_name == "EXCLUDED":
            check(disposition in DISPOSITIONS,
                  "roster-disposition-invalid: %s" % path)
        else:
            check(disposition in SERIALIZED_DISPOSITIONS,
                  "roster-disposition-invalid: %s" % path)
            check(disposition != "ACTIVE_ONLY" or
                  (class_name == "OUTPUT_CONTINUATION"
                   and KIND_SHAPE[kind] == "ARRAY"),
                  "roster-disposition-invalid: %s carries ACTIVE_ONLY" % path)

    derived_map = dict(derived)
    row_map = {path: (class_name, disposition, kind)
               for path, class_name, disposition, kind in rows}
    missing = [path for path, _kind in derived if path not in row_map]
    extra = [path for path in row_map if path not in derived_map]
    check(not missing and not extra,
          "roster-field-unclassified: %s" % ", ".join(missing + extra))
    check(len(rows) == len(derived),
          "roster-count-floor: %d roster rows, %d derived leaves" % (len(rows), len(derived)))
    check(len(rows) >= MIN_ROWS,
          "roster-count-floor: %d roster rows is below %d" % (len(rows), MIN_ROWS))
    for path, kind in derived:
        check(KIND_SHAPE[row_map[path][2]] == kind,
              "roster-kind-mismatch: %s" % path)
    check_config_write_set(root, row_map)
    check_invariants(row_map)
    check_kind_invariants(row_map)
    check_digest_binding(root, row_map)
    check_docs(root, rows)
    return rows


def _stage(root):
    """Copy the contract's whole input set into a temporary tree, same layout."""
    for relative in HEADERS + (ROSTER, DIGEST_SOURCE, STATE_SOURCE, CORE_DOC):
        target = pathlib.Path(root) / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / relative).read_bytes())


def _append(root, relative, text):
    target = pathlib.Path(root) / relative
    target.write_text(target.read_text(encoding="utf-8") + text, encoding="utf-8")


def _rewrite(root, relative, old, new):
    target = pathlib.Path(root) / relative
    text = target.read_text(encoding="utf-8")
    check(old in text, "control setup: %r is absent from %s" % (old, relative))
    target.write_text(text.replace(old, new, 1), encoding="utf-8")


def _require_rejection(root, token):
    try:
        check_tree(root)
    except ContractError as error:
        check(str(error).startswith(token),
              "control %s was rejected for the wrong reason: %s" % (token, error))
    else:
        raise ContractError("control %s was not rejected" % token)


MAPPER_BANK = "uint8_t mapper_bank[GW_MAPPER_SLOTS];"
AUDIO_CLIPPED = "uint64_t clipped;"
ROSTER_CPU_PC = "    X(cpu.pc, EXECUTION, NONE, U32) \\\n"
TAIL_END = "    uint16_t z80_overlay_miss_address;\n#endif"


def run_controls():
    """Each control changes exactly one invariant the checker must refuse."""
    with tempfile.TemporaryDirectory(prefix="gw-state-roster-") as directory:
        root = pathlib.Path(directory)

        _stage(root)
        _rewrite(root, "src/internal.h", MAPPER_BANK,
                 MAPPER_BANK + "\n    uint32_t roster_probe;")
        _require_rejection(root, "roster-field-unclassified: roster_probe")
        print("control ok: roster-field-unclassified: roster_probe")

        _stage(root)
        _rewrite(root, "src/audio_out.h", AUDIO_CLIPPED,
                 AUDIO_CLIPPED + "\n    uint32_t roster_probe;")
        _require_rejection(root, "roster-field-unclassified: audio.roster_probe")
        print("control ok: roster-field-unclassified: audio.roster_probe")

        _stage(root)
        _rewrite(root, "src/internal.h", MAPPER_BANK,
                 MAPPER_BANK + "\n    uint32_t roster_probe, second_probe;")
        _require_rejection(root, "roster-field-unclassified: roster_probe, second_probe")
        print("control ok: roster-field-unclassified: roster_probe, second_probe")

        _stage(root)
        _rewrite(root, "src/internal.h", MAPPER_BANK,
                 MAPPER_BANK + "\n#if 0\n    uint32_t roster_probe;\n#endif")
        _require_rejection(root, "struct-conditional-unsupported")
        print("control ok: struct-conditional-unsupported")

        _stage(root)
        _rewrite(root, "src/internal.h", TAIL_END,
                 "    uint16_t z80_overlay_miss_address;\n#else\n"
                 "    uint32_t roster_probe;\n#endif")
        _require_rejection(root, "struct-conditional-unsupported")
        print("control ok: struct-conditional-unsupported (#else in the test tail)")

        _stage(root)
        _rewrite(root, "src/internal.h", TAIL_END,
                 "    uint16_t z80_overlay_miss_address;\n#\\\nelse\n"
                 "    uint32_t roster_probe;\n#endif")
        _require_rejection(root, "struct-conditional-unsupported")
        print("control ok: struct-conditional-unsupported "
              "(line-continued #else in the test tail)")

        _stage(root)
        _rewrite(root, ROSTER, ROSTER_CPU_PC, "")
        _require_rejection(root, "roster-field-unclassified: cpu.pc")
        print("control ok: roster-field-unclassified: cpu.pc")

        _stage(root)
        _rewrite(root, ROSTER,
                 "X(video.buffers, OUTPUT_CONTINUATION, ACTIVE_ONLY, ARR_U32)",
                 "X(video.buffers, OUTPUT_CONTINUATION, NONE, ARR_U32)")
        _require_rejection(root, "roster-disposition-invariant: video.buffers")
        print("control ok: roster-disposition-invariant: video.buffers")

        _stage(root)
        _rewrite(root, ROSTER,
                 "X(video.buffers, OUTPUT_CONTINUATION, ACTIVE_ONLY, ARR_U32)",
                 "X(video.buffers, EXECUTION, ACTIVE_ONLY, ARR_U32)")
        _require_rejection(root, "roster-disposition-invalid: video.buffers")
        print("control ok: roster-disposition-invalid: video.buffers carries ACTIVE_ONLY")

        _stage(root)
        _rewrite(root, ROSTER,
                 "X(audio.queue, OUTPUT_CONTINUATION, NONE, ARR_I16)",
                 "X(audio.queue, OUTPUT_CONTINUATION, ACTIVE_ONLY, ARR_I16)")
        _require_rejection(root, "roster-disposition-invariant: ACTIVE_ONLY")
        print("control ok: roster-disposition-invariant: "
              "ACTIVE_ONLY is not exclusive to video.buffers")

        _stage(root)
        _rewrite(root, ROSTER,
                 "X(video.back, EXECUTION, NONE, U8)",
                 "X(video.back, EXCLUDED, RESET, U8)")
        _require_rejection(root, "roster-class-invariant: video.back")
        print("control ok: roster-class-invariant: video.back")

        _stage(root)
        _rewrite(root, ROSTER,
                 "X(io.device, CONFIG, NONE, ARRAY)",
                 "X(io.device, CONFIG, NONE, ARR_U8)")
        _require_rejection(root, "roster-config-write-set")
        print("control ok: roster-config-write-set: io.device")

        _stage(root)
        _append(root, STATE_SOURCE, "\nm->io.device\n")
        _require_rejection(root, "roster-config-write-outside-set: io.device")
        print("control ok: roster-config-write-outside-set: io.device")

        _stage(root)
        _append(root, DIGEST_SOURCE, "\nm->roster_probe\n")
        _require_rejection(root, "digest-field-unrostered: roster_probe")
        print("control ok: digest-field-unrostered: roster_probe")

        _stage(root)
        _rewrite(root, CORE_DOC, "| execution | 147 |", "| execution | 999 |")
        _require_rejection(root, "docs-class-count-mismatch: EXECUTION")
        print("control ok: docs-class-count-mismatch: EXECUTION")

        _stage(root)
        _rewrite(root, CORE_DOC,
                 "API 8 grew the snapshot to 480 bytes",
                 "API 8 grew the snapshot to exactly 440 bytes")
        _require_rejection(root, "docs-stale-observation-size")
        print("control ok: docs-stale-observation-size")

        _stage(root)
        _rewrite(root, CORE_DOC, "raster authority", "raster")
        _require_rejection(root, "docs-class-conflict-note-missing: raster authority")
        print("control ok: docs-class-conflict-note-missing: raster authority")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed roster against the struct headers "
                             "(the only action)")
    parser.parse_args(argv)
    try:
        rows = check_tree(ROOT)
        run_controls()
        print("PASS: state_roster_contract (%d roster rows match %d derived leaves; "
              "17 copied-tree controls)" % (len(rows), len(rows)))
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
