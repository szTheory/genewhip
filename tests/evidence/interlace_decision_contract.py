#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Pair the interlace field-descriptor decision with its source and runtime stop.

The Phase 30 decision is one-way for frontends: each field is a frame at 224
lines and the descriptor carries an explicit parity flag, never a 448-line
descriptor. A prose-only claim could drift from the code, and clearing the
``mode_ok`` interlace stop without changing geometry would silently approximate
interlace mode 2. This contract reads the committed header, docs, VDP source and
mode test, matches the normalized decision sentences, and pairs them with the
stop branch.

The CI-checked assertion lives in the public ``docs/video.md`` and ``docs/core.md``.
``.planning/PROJECT.md`` is a local-only scope note: when ``.planning/`` is absent
(the release-source tree) the note check prints a visible ``SKIP:`` and never
claims a PASS for it.

Every pairing is proven falsifiable by mutating an in-memory copy and requiring
the exact named refusal token. Standard library only. Run isolated with ``-I``.
"""
import argparse
import contextlib
import io
import pathlib
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]

FIELD_HEIGHT_CONSTANT = "GW_ACTIVE_LINES UINT32_C(224)"
FIELD_TICKS_CONSTANT = "GW_FIELD_TICKS UINT32_C(896040)"
PARITY_FLAG = "GW_VIDEO_FIELD_FLAG_ODD"
DECLARED_STOP_SENTENCE = "Phase 30 does not clear the `mode_ok` interlace stop"
IMPLEMENTED_MODE2_SENTENCE = "interlace mode 2 runs as two 224-line fields"
DECISION_SENTENCES = (
    "per-field 224",
    "there is no 448-line descriptor",
    PARITY_FLAG,
    "The first completed field (sequence 0) is even.",
)
HEIGHT_448_SENTENCE = "gw_video_field.height is 448"
SCOPE_NOTE_SENTENCE = "per-field 224"
SKIP_MESSAGE = ("SKIP: .planning/PROJECT.md is absent in the release-source tree; "
                "private scope-note check skipped")


class ContractError(AssertionError):
    """A named refusal: the decision, the geometry or the stop pairing is absent."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def normalized(text):
    """Collapse all runs of whitespace so prose wrapped across lines matches."""
    return " ".join(text.split())


def read_text(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def section(text, heading):
    """Return the body of a markdown section up to the next level-2 heading."""
    start = text.find(heading)
    check(start >= 0, "interlace-decision-missing: heading %r is absent" % heading)
    body = text[start + len(heading):]
    end = body.find("\n## ")
    return body if end < 0 else body[:end]


def check_geometry(header):
    """Require the per-field 224/896040 constants and a paired 448 geometry."""
    check(FIELD_HEIGHT_CONSTANT in header,
          "interlace-decision-missing: the header's 224-line constant is absent")
    check(FIELD_TICKS_CONSTANT in header,
          "interlace-decision-missing: the header's field-tick constant is absent")
    height_448 = any("height" in line.lower() and "448" in line
                     for line in header.splitlines())
    if height_448:
        check(PARITY_FLAG in header,
              "interlace-geometry-unpaired: the header documents a 448-line height "
              "without the field parity flag")


def check_video_decision(text):
    """Require the normalized public decision and the Field contract flags row."""
    body = normalized(text)
    for sentence in DECISION_SENTENCES:
        check(sentence in body,
              "interlace-decision-missing: docs/video.md lacks %r" % sentence)
    field_contract = section(text, "## Field contract")
    check("`flags`, `reserved`" not in field_contract,
          "interlace-decision-missing: the Field contract still folds flags and "
          "reserved into one Zero row")
    rows = [line for line in field_contract.splitlines()
            if line.lstrip().startswith("|") and "`flags`" in line]
    check(len(rows) == 1,
          "interlace-decision-missing: the Field contract flags row is absent")
    check(PARITY_FLAG in rows[0] and "1 = odd field" in rows[0],
          "interlace-decision-missing: the Field contract flags row does not name "
          "%s with 1 = odd field" % PARITY_FLAG)


def check_core_contract(text):
    """Require the matching API 8 paragraph and parity flag in docs/core.md."""
    body = normalized(text)
    check("Field descriptor contract (API 8)" in body,
          "interlace-decision-missing: docs/core.md lacks the field descriptor "
          "contract heading")
    check("per-field descriptor at 224 lines" in body,
          "interlace-decision-missing: docs/core.md lacks the per-field 224-line "
          "descriptor sentence")
    check(PARITY_FLAG in body,
          "interlace-decision-missing: docs/core.md does not name %s" % PARITY_FLAG)


def check_stop(source, video_text, modes_text):
    """Pair the documented decision with the runtime stop and its test.

    Stop present: the ``mode_ok`` interlace test is still the literal guard. Two
    states are valid there. Declared: the declaration sentence must be present and
    the mode test must exercise register 12 value 0x87. Implemented mode 2: the
    phase's exact implemented sentence must be present instead, the declaration
    sentence absent, 0x87 still exercised, and the 0x83/0x85 stops retained. Stop
    absent: the declaration sentence must be gone and the implemented geometry (a
    documented 448-line height plus the parity flag) must replace it; the Phase 32
    scope sentence alone does not satisfy the marker.
    """
    body = normalized(video_text)
    if "r[12] & 0x06u" in source:
        if IMPLEMENTED_MODE2_SENTENCE in body:
            check(DECLARED_STOP_SENTENCE not in body,
                  "interlace-stop-missing: mode 2 is admitted but docs/video.md "
                  "still declares the stop")
            check("0x87" in modes_text,
                  "interlace-stop-untested: vdp_modes_contract.c has no interlace "
                  "mode 2 case")
            check("0x83" in modes_text and "0x85" in modes_text,
                  "interlace-stop-untested: vdp_modes_contract.c lacks the "
                  "interlace mode 1 / prohibited LSM stop cases")
            return
        check(DECLARED_STOP_SENTENCE in body,
              "interlace-stop-missing: the stop is present but docs/video.md no "
              "longer declares it")
        check("0x87" in modes_text,
              "interlace-stop-untested: vdp_modes_contract.c has no interlace "
              "mode 2 case")
        return
    check(DECLARED_STOP_SENTENCE not in body,
          "interlace-stop-missing: the stop is cleared but docs/video.md still "
          "declares it")
    check(HEIGHT_448_SENTENCE in body,
          "interlace-stop-missing: the stop is cleared without documented "
          "448-line field geometry")
    check(PARITY_FLAG in body,
          "interlace-geometry-unpaired: the geometry change does not publish "
          "field parity")


def check_scope_note(root):
    """Check the private scope note when present; print a visible SKIP otherwise."""
    planning = pathlib.Path(root) / ".planning"
    if not planning.is_dir():
        print(SKIP_MESSAGE, file=sys.stderr)
        return "skipped"
    note = planning / "PROJECT.md"
    check(note.is_file(),
          "interlace-decision-missing: .planning/PROJECT.md is absent though the "
          "private tree exists")
    body = normalized(note.read_text(encoding="utf-8"))
    check(SCOPE_NOTE_SENTENCE in body,
          "interlace-decision-missing: .planning/PROJECT.md lacks the interlace "
          "descriptor decision row")
    check("Phase 32" in body,
          "interlace-decision-missing: .planning/PROJECT.md does not record the "
          "Phase 32 geometry scope")
    return "checked"


def expect_refusal(token, function, *arguments):
    """Require the named token as the raised refusal."""
    try:
        function(*arguments)
    except ContractError as error:
        check(str(error).startswith(token),
              "control %s was rejected for the wrong reason: %s" % (token, error))
    else:
        raise ContractError("control %s was not rejected" % token)


def run_controls(video, header, source, modes):
    """Prove each pairing branch falsifiable with the exact named token."""
    without_decision = video.replace("per-field 224", "single-frame 448")
    expect_refusal("interlace-decision-missing", check_video_decision,
                   without_decision)
    print("control ok: interlace-decision-missing (decision sentence absent)")

    zero_row = video.replace(
        "| `flags` | Bit 0 is `GW_VIDEO_FIELD_FLAG_ODD` (1 = odd field, "
        "0 = even or first field); every other `flags` bit is zero |\n"
        "| `reserved` | Zero |",
        "| `flags`, `reserved` | Zero |")
    check(zero_row != video, "control could not revert the Field contract flags row")
    expect_refusal("interlace-decision-missing", check_video_decision, zero_row)
    print("control ok: interlace-decision-missing (flags folded back to Zero)")

    synthetic_header = (FIELD_HEIGHT_CONSTANT + "\n" + FIELD_TICKS_CONSTANT +
                        "\nuint32_t height; /* 448 */\n")
    expect_refusal("interlace-geometry-unpaired", check_geometry, synthetic_header)
    print("control ok: interlace-geometry-unpaired")

    cleared_source = source.replace("r[12] & 0x06u", "0x00u")
    check(cleared_source != source, "control could not clear the interlace stop")
    expect_refusal("interlace-stop-missing", check_stop,
                   cleared_source, video, modes)
    print("control ok: interlace-stop-missing")

    untested_modes = modes.replace("0x87", "0x88")
    check(untested_modes != modes, "control could not drop the 0x87 stop case")
    expect_refusal("interlace-stop-untested", check_stop,
                   source, video, untested_modes)
    print("control ok: interlace-stop-untested")

    missing_mode2 = normalized(video).replace(
        IMPLEMENTED_MODE2_SENTENCE,
        "interlace mode 2 runs as one 448-line field")
    check(missing_mode2 != normalized(video),
          "control could not remove the implemented mode-2 sentence")
    expect_refusal("interlace-stop-missing", check_stop,
                   source, missing_mode2, modes)
    print("control ok: interlace-stop-missing (implemented sentence absent)")

    import tempfile
    captured = io.StringIO()
    with tempfile.TemporaryDirectory(prefix="interlace-scope-") as directory:
        with contextlib.redirect_stderr(captured):
            outcome = check_scope_note(pathlib.Path(directory))
    check(outcome == "skipped",
          "control project-scope-note-skipped did not report skipped")
    check("SKIP:" in captured.getvalue(),
          "control project-scope-note-skipped printed no visible SKIP line")
    print("control ok: project-scope-note-skipped")


def check_target():
    header = read_text("include/genewhip/genewhip.h")
    video = read_text("docs/video.md")
    core = read_text("docs/core.md")
    source = read_text("src/vdp.c")
    modes = read_text("tests/devices/vdp_modes_contract.c")

    check_geometry(header)
    check_video_decision(video)
    check_core_contract(core)
    check_stop(source, video, modes)
    scope = check_scope_note(ROOT)
    run_controls(video, header, source, modes)

    summary = ("decision recorded, stop present, 0x87 tested, private scope note "
               "%s" % scope)
    print("PASS: interlace_decision_contract (%s)" % summary)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed decision and stop pairing "
                             "(the only action)")
    parser.parse_args(argv)
    try:
        return check_target()
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
