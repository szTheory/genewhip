#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Bind ``src/state_roster.h`` to the leaf set of ``struct gw_machine``.

The roster is the only field list. This contract re-derives every leaf from the
eight struct headers -- descending each non-array struct-typed member and
stopping at a scalar, a pointer or an array -- and refuses by name when the two
sets disagree. The ``GW_TEST_HOOKS`` tail of ``struct gw_machine`` is
build-conditional test state and is removed before parsing; any other
conditional inside a parsed struct is refused rather than guessed at.

It also enforces the locked class split by name (execution, output-continuation,
identity, config, excluded-with-disposition) and binds ``src/state_digest.c`` to
the roster: every ``m->`` reference in the digest must resolve to a roster row or
a rostered struct prefix. The digest's element aliases (``e->tick``,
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
    ("video.buffers", "OUTPUT_CONTINUATION", None),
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

DIRECTIVE = re.compile(r"#\s*(ifdef|ifndef|if|elif|else|endif)\b")
TEST_TAIL = re.compile(r"#\s*ifdef\s+GW_TEST_HOOKS\b")
STRUCT_OPEN = re.compile(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
DIGEST_REF = re.compile(r"m->([A-Za-z0-9_.]+)")
ROW = re.compile(r"^    X\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*([A-Z_]+)\s*,\s*([A-Z_]+)"
                 r"\s*,\s*(SCALAR|ARRAY)\s*\)\s*\\?\s*$", re.M)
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
    """Remove the single ``GW_TEST_HOOKS`` tail; refuse any other conditional."""
    match = TEST_TAIL.search(body)
    if match:
        depth = 0
        closed = False
        for directive in DIRECTIVE.finditer(body, match.start()):
            kind = directive.group(1)
            if kind in ("ifdef", "ifndef", "if"):
                depth += 1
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
    for path, class_name, disposition, _kind in rows:
        check(path not in seen, "roster-row-duplicate: %s" % path)
        seen.add(path)
        check(class_name in CLASSES, "roster-class-invalid: %s" % path)
        check(disposition in DISPOSITIONS, "roster-disposition-invalid: %s" % path)
        check(class_name == "EXCLUDED" or disposition == "NONE",
              "roster-disposition-invalid: %s" % path)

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
        check(row_map[path][2] == kind, "roster-kind-mismatch: %s" % path)
    check_invariants(row_map)
    check_digest_binding(root, row_map)
    return rows


def _stage(root):
    """Copy the contract's whole input set into a temporary tree, same layout."""
    for relative in HEADERS + (ROSTER, DIGEST_SOURCE):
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
ROSTER_CPU_PC = "    X(cpu.pc, EXECUTION, NONE, SCALAR) \\\n"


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
        _rewrite(root, ROSTER, ROSTER_CPU_PC, "")
        _require_rejection(root, "roster-field-unclassified: cpu.pc")
        print("control ok: roster-field-unclassified: cpu.pc")

        _stage(root)
        _append(root, DIGEST_SOURCE, "\nm->roster_probe\n")
        _require_rejection(root, "digest-field-unrostered: roster_probe")
        print("control ok: digest-field-unrostered: roster_probe")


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
              "6 copied-tree controls)" % (len(rows), len(rows)))
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
