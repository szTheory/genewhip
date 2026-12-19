#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Enforce the Phase 30 observation classification and the docs evidence boundary.

The committed ``docs/core.md`` inventory table must classify every new API 8
observation field as execution-affecting or observation-only; observation-only
names must not appear in ``src/state_digest.c``; ``sprite_overflow_entries`` may
only increment in ``src/render.c``; and every declared-approximate and
declared-unknown ledger behavior must be published in both ``docs/video.md`` and
``docs/core.md`` together with the model-conformance boundary sentence.

The Phase 2 plus PSG inventory table is selected by its heading and its exact
four-column header shape, not by "the first State inventory table", so the
earlier Phase 3 table can never satisfy the check. ``--check`` proves each
invariant falsifiable by mutating in-memory copies and requiring the named
refusal. Standard library only; run isolated with ``-I``.
"""
import argparse
import json
import pathlib
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_DOC = "docs/core.md"
VIDEO_DOC = "docs/video.md"
DIGEST_SOURCE = "src/state_digest.c"
RENDER_SOURCE = "src/render.c"
VDP_SOURCE = "src/vdp.c"
LEDGER = "evidence/vdp_sources.json"

INVENTORY_HEADING = "## State inventory (Phase 2 plus PSG)"
INVENTORY_COLUMNS = ("state", "cold init / load", "console reset", "affects execution")
FIELD_LABELS = (
    "field parity",
    "display height",
    "vint counter",
    "hint counter",
    "hv position",
    "sprite overflow entry count",
    "dma bytes remaining",
)
OBSERVATION_ONLY = (
    "field_parity",
    "display_height",
    "hv_h",
    "hv_v",
    "sprite_overflow_entries",
)
COUNTER_FIELDS = (
    "sprite_visited",
    "sprite_drawn",
    "sprite_clipped",
    "sprite_overflow_lines",
    "sprite_collision_pixels",
    "plane_a_pixels",
    "plane_b_pixels",
    "sprite_pixels",
    "display_enabled_lines",
    "display_disabled_lines",
    "sprite_overflow_entries",
)
COUNTER_FIELD = COUNTER_FIELDS[0]
DECLARED_STATUSES = ("declared-approximate", "declared-unknown")
BOUNDARY = (
    "Model conformance is not hardware truth; emulator output is a hypothesis "
    "only and is never a constant, a pass oracle or a denominator entry."
)


class ContractError(AssertionError):
    """A named refusal: the docs or the tree no longer back the classification."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def read_text(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def normalized(text):
    return " ".join(text.split())


def section(text, heading):
    """Return the body of a markdown section up to the next level-2 heading."""
    start = text.find(heading)
    check(start >= 0, "inventory-field-missing: heading %r is absent" % heading)
    body = text[start + len(heading):]
    end = body.find("\n## ")
    return body if end < 0 else body[:end]


def parse_rows(body):
    rows = []
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        rows.append([cell.strip() for cell in line.strip("|").split("|")])
    return rows


def inventory_rows(text):
    """The four-column Phase 2 plus PSG table, chosen by heading and header shape."""
    rows = parse_rows(section(text, INVENTORY_HEADING))
    check(len(rows) >= 2, "inventory-field-missing: the inventory table has no rows")
    header = tuple(cell.lower() for cell in rows[0])
    check(header == INVENTORY_COLUMNS,
          "inventory-field-missing: unexpected inventory header %r" % (header,))
    return rows[1:]


def check_inventory(rows):
    for label in FIELD_LABELS:
        row = next((candidate for candidate in rows
                    if candidate and label in candidate[0].lower()), None)
        check(row is not None, "inventory-field-missing: %s" % label)
        classification = row[3].lower() if len(row) > 3 else ""
        check(classification.startswith(("yes", "no")),
              "inventory-classification-malformed: %s" % label)


def check_digest(text):
    for name in OBSERVATION_ONLY:
        check(name not in text, "observation-field-hashed: %s" % name)


def check_counter(render_text, vdp_text):
    for name in COUNTER_FIELDS:
        check(name in render_text,
              "counter-in-advance-loop: %s is absent from src/render.c" % name)
        check(name not in vdp_text,
              "counter-in-advance-loop: %s appears in src/vdp.c" % name)


def declared_behaviors(ledger):
    return [row["behavior"] for row in ledger["rows"]
            if row.get("status") in DECLARED_STATUSES]


def check_docs(ledger, video_text, core_text):
    behaviors = declared_behaviors(ledger)
    check(behaviors, "doc-behavior-missing: the ledger declares no approximate or unknown rows")
    video_body = normalized(video_text)
    core_body = normalized(core_text)
    for behavior in behaviors:
        check(behavior in video_body,
              "doc-behavior-missing: %s is absent from docs/video.md" % behavior)
        check(behavior in core_body,
              "doc-behavior-missing: %s is absent from docs/core.md" % behavior)
    boundary = normalized(BOUNDARY)
    check(boundary in video_body, "doc-boundary-missing: docs/video.md")
    check(boundary in core_body, "doc-boundary-missing: docs/core.md")
    return behaviors


def controls(rows, digest_text, render_text, vdp_text, video_text, core_text, ledger):
    """Each control changes exactly one invariant the checker must refuse."""
    without_field = [row for row in rows if "field parity" not in row[0].lower()]
    behavior = declared_behaviors(ledger)[0]
    return (
        ("inventory-field-missing", lambda: check_inventory(without_field)),
        ("observation-field-hashed",
         lambda: check_digest(digest_text + "\n" + OBSERVATION_ONLY[0] + "\n")),
        ("counter-in-advance-loop",
         lambda: check_counter(render_text, vdp_text + "\n" + COUNTER_FIELD + "\n")),
        ("doc-behavior-missing",
         lambda: check_docs(ledger, video_text.replace(behavior, "removed"), core_text)),
        ("doc-boundary-missing",
         lambda: check_docs(ledger, video_text.replace(BOUNDARY, "Boundary removed."),
                            core_text)),
    )


def run_controls(*arguments):
    for token, action in controls(*arguments):
        try:
            action()
        except ContractError as error:
            check(str(error).startswith(token),
                  "control %s was rejected for the wrong reason: %s" % (token, error))
            print("control ok: %s (%s)" % (token, error))
        else:
            raise ContractError("control %s was not rejected" % token)


def check_target():
    core_text = read_text(CORE_DOC)
    rows = inventory_rows(core_text)
    check_inventory(rows)
    digest_text = read_text(DIGEST_SOURCE)
    check_digest(digest_text)
    render_text = read_text(RENDER_SOURCE)
    vdp_text = read_text(VDP_SOURCE)
    check_counter(render_text, vdp_text)
    ledger = json.loads(read_text(LEDGER))
    video_text = read_text(VIDEO_DOC)
    behaviors = check_docs(ledger, video_text, core_text)
    run_controls(rows, digest_text, render_text, vdp_text, video_text, core_text, ledger)
    print("PASS: state_inventory_contract (%d inventory fields classified, "
          "%d observation-only names unhashed, %d declared behaviors in both docs, "
          "boundary present)" % (len(FIELD_LABELS), len(OBSERVATION_ONLY), len(behaviors)))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed docs and sources (the only action)")
    parser.parse_args(argv)
    try:
        return check_target()
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
