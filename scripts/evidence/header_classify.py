#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Advisory cartridge-header labels for content-load triage (plan GW-15-04).

This is host-side evidence tooling under scripts/evidence/. It is not installed
in the SDK, is never linked into a host runner, and never becomes a loader or a
profile selector. It reads at most the first 0x200 bytes of a regular file with
a bounded, non-blocking read and parses only the documented header spans:

    system name     0x100-0x10f  (16 bytes)
    extra memory    0x1b0-0x1bb  (12 bytes; documented and deliberately not
                                  labelled in this closed vocabulary)
    region          0x1f0-0x1f2  (3 bytes; only the first legacy byte is read)

The tool emits one closed JSON label object. It never asserts a load outcome:
the core's typed GW_LOAD_REASON_* stays authoritative, and agreement with it is
one-directional (the classifier may add advisory labels but must never
contradict the core).

Deliberate, research-backed scope narrowing (RESEARCH.md open question 4): the
phase-context example labels ``region-not-supported`` and
``mapper-policy-unsupported`` are NOT emitted. No cited decoding table in this
repository maps a documented header span to either core rejection class, so the
closed vocabulary is limited to ``header-missing``, ``mapper-declared-sega-ssf``
and the ``region-*`` advisory labels. Only the first legacy region byte at
0x1f0 is read (J/U/E); the multi-byte combination is not decoded, so authored
``JUE`` bytes resolve to ``region-japan-ntsc``. A non-UTF-8 region byte is
treated as an unrecognized byte, never a decode error.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import stat
import sys

HEADER_BYTES = 0x200
SYSTEM_NAME_START = 0x100
SYSTEM_NAME_END = 0x110
SYSTEM_NAME_BYTES = 16
EXTRA_MEMORY_START = 0x1B0
EXTRA_MEMORY_END = 0x1BC
REGION_START = 0x1F0
REGION_END = 0x1F3
REGION_BYTES = 3

SEGA_SIGNATURE = b"SEGA "
SEGA_SSF_MARKER = b"SEGA SSF"

LABELS = (
    "header-missing",
    "mapper-declared-sega-ssf",
    "region-japan-ntsc",
    "region-americas-ntsc",
    "region-europe-ambiguous",
    "region-advisory-unknown",
)
REGION_LABELS = {
    0x4A: "region-japan-ntsc",       # 'J'
    0x55: "region-americas-ntsc",    # 'U'
    0x45: "region-europe-ambiguous",  # 'E' - never silently labelled PAL
}
# Static advisory metadata keyed by the lowercase-hyphen GW_LOAD_REASON_* names
# this tool can advise on, valued by the six-class taxonomy. Plan 15-05 parses
# this map; it is never a load verdict and never imports the core header.
ADVISORY_CLASS_MAP = {
    "invalid-reset-vector": "header",
    "invalid-stack-vector": "header",
    "mapper-size-unsupported": "mapper",
    "mapper-policy-unsupported": "mapper",
    "region-profile-unsupported": "region",
}
TAXONOMY_CLASSES = frozenset({"size", "header", "region", "mapper", "config", "infrastructure"})


class Invalid(ValueError):
    """An input that cannot be classified (unreadable, empty or not regular)."""


def read_header(path: pathlib.Path) -> bytes:
    """Read at most the first 0x200 bytes of a regular file, bounded."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise Invalid("file-unreadable") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise Invalid("file-not-regular")
        chunks = []
        remaining = HEADER_BYTES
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
    if not raw:
        raise Invalid("file-empty")
    return raw


def _is_sega_system_name(data: bytes) -> bool:
    """True when the system-name span begins with the Sega signature."""
    if len(data) < SYSTEM_NAME_END:
        return False
    span = data[SYSTEM_NAME_START:SYSTEM_NAME_END]
    return span[:len(SEGA_SIGNATURE)] == SEGA_SIGNATURE


def _region_label(data: bytes) -> str:
    """Only the first legacy region byte; other bytes are advisory-unknown."""
    if len(data) <= REGION_START:
        return "region-advisory-unknown"
    return REGION_LABELS.get(data[REGION_START], "region-advisory-unknown")


def _result(labels: list[str]) -> dict:
    if "header-missing" in labels:
        primary = "header-missing"
    elif "mapper-declared-sega-ssf" in labels:
        primary = "mapper-declared-sega-ssf"
    elif labels:
        primary = labels[-1]
    else:
        primary = None
    return {
        "schema": "genewhip-header-labels-v1",
        "labels": labels,
        "primary": primary,
        "advisory": True,
    }


def classify(data: bytes) -> dict:
    """Return the closed advisory label object for the header bytes."""
    labels: list[str] = []
    if not _is_sega_system_name(data):
        labels.append("header-missing")
        return _result(labels)
    system_name = data[SYSTEM_NAME_START:SYSTEM_NAME_END]
    if system_name[:len(SEGA_SSF_MARKER)] == SEGA_SSF_MARKER:
        labels.append("mapper-declared-sega-ssf")
    labels.append(_region_label(data))
    return _result(labels)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=pathlib.Path,
                        metavar="FILE", help="cartridge image to label")
    args = parser.parse_args()
    try:
        result = classify(read_header(args.input))
    except Invalid as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
