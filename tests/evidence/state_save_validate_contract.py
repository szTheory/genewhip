#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""PROOF-07: every saving test validates the loader against the bytes it saved.

The shared helper ``state_save_and_validate`` in ``tests/api/contract.h`` writes
the state once and validates the bytes the writer just produced (the hooks
validate-only cursor, or a same-config scratch machine in the hooks-off lane).
A test that calls ``gw_get_state_data`` or ``gw_state_write`` directly bypasses
that validation, so this contract scans every tracked C source and header under
``tests/`` and refuses a bare writer call unless the file is on a documented
exemption table.

Comments and string/char literals are stripped before matching, so a prose
mention cannot trip the gate. The scan covers every ``tests/**/*.c`` and
``tests/**/*.h`` (a C API cannot be called from Python, so the Python evidence
files are out of scope and this contract cannot match its own source), so a
saving test added outside ``tests/api`` cannot escape.

The exemption table is validated entry by entry, never by a fixed count: a path
that is absent from the enumeration or no longer contains a writer call is
refused as stale, so an exemption cannot rot. The two Phase 46 replay tests are
deliberately not exempt; they obtain their bytes from the shared helper.

``--check`` proves the gate falsifiable over an explicit source mapping (not a
git-untracked temp tree, which a staged file would be invisible to): it rewrites
a saving test to a bare writer call and requires it to be named, deletes an
exempt path and requires the stale rejection, and blanks an exempt file's writer
call and requires the stale rejection. A control that does not reject fails the
lane. Standard library only; run isolated with ``-I``.
"""
import argparse
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
TESTS_DIR = "tests/"

# The documented exemption table: (path, reason). Each entry is a file that must
# write state deliberately, plus the one sanctioned shared helper. Every entry is
# validated against the tree, so adding a path without a live writer call fails.
EXEMPTIONS = (
    ("tests/api/contract.h",
     "the state_save_and_validate definition: the one sanctioned writer call"),
    ("tests/api/state_contract.c",
     "the writer's own contract: header, CRC pin, allocation-free and read-only legs"),
    ("tests/api/state_load_contract.c",
     "the loader/refusal matrix, which writes deliberately malformed bytes"),
    ("tests/api/state_load_fuzz.c",
     "the body-aware mutation lane"),
    ("tests/api/state_replay_process.c",
     "the cross-process helper must serialize the exact bytes that cross the "
     "process boundary, and --emit-pointer deliberately writes an invalid "
     "rom_digest, so it cannot route every write through state_save_and_validate"),
    ("tests/api/state_mutation_gate.c",
     "the gate serializes the base and mutated machines to locate body bytes by "
     "diff and repairs the CRC, so it deliberately produces bytes that must not "
     "validate"),
    ("tests/evidence/v12_sdk_restore.c",
     "the probe links a downloaded SDK and includes only its public header, so it "
     "cannot use state_save_and_validate (which needs src/state.h); "
     "v12_sdk_restore.py loads every file it saves in a second process and "
     "requires the same continuation and whole state"),
)

WRITER_PATTERNS = (
    re.compile(r"\bgw_get_state_data\s*\("),
    re.compile(r"\bgw_state_write\s*\("),
)


class ContractError(Exception):
    pass


def check(condition, message):
    if not condition:
        raise ContractError(message)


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


def calls_writer(text):
    """True when the stripped source contains an identifier-bounded writer call."""
    stripped = strip_c(text)
    return any(pattern.search(stripped) for pattern in WRITER_PATTERNS)


def tracked_sources(root=ROOT):
    """Map every enumerated tests C source/header to its text.

    Tracked plus untracked-but-not-ignored, so a test file created in the same
    change is scanned before it is committed. Build-tree paths never appear.
    """
    completed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others",
         "--exclude-standard"],
        check=True, capture_output=True, text=True, timeout=60)
    sources = {}
    for name in completed.stdout.split("\0"):
        if not name.startswith(TESTS_DIR):
            continue
        if not (name.endswith(".c") or name.endswith(".h")):
            continue
        sources[name] = (pathlib.Path(root) / name).read_text(encoding="utf-8")
    return sources


def scan(sources, exemptions=EXEMPTIONS):
    """Pure scan over an explicit path-to-text mapping. Raises ContractError."""
    exempt = dict(exemptions)
    for path in sorted(exempt):
        if path not in sources:
            raise ContractError("stale-exemption: %s" % path)
        if not calls_writer(sources[path]):
            raise ContractError("stale-exemption: %s" % path)
    for path in sorted(sources):
        if path in exempt:
            continue
        if calls_writer(sources[path]):
            raise ContractError("bare-writer: %s" % path)


def _require_rejection(sources, token, name):
    try:
        scan(sources)
    except ContractError as error:
        check(str(error).startswith(token),
              "control %s was rejected for the wrong reason: %s" % (token, error))
    else:
        raise ContractError("control %s was not rejected" % token)
    print("control ok: %s" % name)


def run_controls(sources):
    base = dict(sources)

    rewritten = dict(base)
    rewritten["tests/api/state_replay_equivalence.c"] = (
        base["tests/api/state_replay_equivalence.c"] +
        "\nvoid probe(gw_machine *m, uint8_t *b) { (void)gw_state_write(m, b); }\n")
    _require_rejection(rewritten,
                       "bare-writer: tests/api/state_replay_equivalence.c",
                       "bare-writer names the rewritten saving test")

    # The broadened scan must catch a saving test outside tests/api, not only the
    # directory the earlier gate covered.
    non_api = next(path for path in sorted(base)
                   if not path.startswith("tests/api/") and path.endswith(".c"))
    injected = dict(base)
    injected[non_api] = (base[non_api] +
                         "\nvoid probe_non_api(gw_machine *m, uint8_t *b) "
                         "{ (void)gw_state_write(m, b); }\n")
    _require_rejection(injected, "bare-writer: %s" % non_api,
                       "bare-writer names a non-tests/api saving test")

    removed = dict(base)
    del removed["tests/api/state_load_fuzz.c"]
    _require_rejection(removed,
                       "stale-exemption: tests/api/state_load_fuzz.c",
                       "a removed exempt path is stale")

    blanked = dict(base)
    blanked["tests/api/state_contract.c"] = "/* no writer call here */\n"
    _require_rejection(blanked,
                       "stale-exemption: tests/api/state_contract.c",
                       "an exempt file without a writer call is stale")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed scan (the only action)")
    parser.parse_args(argv)
    try:
        sources = tracked_sources(ROOT)
        scan(sources)
        run_controls(sources)
        print("PASS: state_save_validate_contract (%d tests sources scanned, "
              "%d exemptions validated, copied-mapping controls)"
              % (len(sources), len(EXEMPTIONS)))
        return 0
    except ContractError as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
