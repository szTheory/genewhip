#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prove the Libretro adapter reaches one decoded identity for an SMD twin.

The harness drives the real module through the ``libretro_host`` frontend:

* ``contract`` asserts the system flags (``need_fullpath``/``block_extract``)
  and the five-extension ``valid_extensions`` string.
* ``image-parity`` loads the raw twin and its ``.smd`` twin and prints the
  adapter's own ``genewhip-image-v1`` line for each.

The comparator then requires the SMD line to report the SMD format, the
container input size, the decoded ROM size, the SRAM header flag and the same
decoded ``rom_digest`` as the raw twin, while the container ``input_digest``
differs. ``--negative-control`` perturbs the expected SMD digest by one and
requires the comparator to report ``libretro-image-route-mismatch:rom_digest``;
the control process exits 0 only when that named mismatch fires.

Standard library only, so ``python3 -I`` can run it without the repository on
``sys.path``.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

SCHEMA = "genewhip-libretro-image-route-v1"
LINE_SCHEMA = "genewhip-image-v1"
RAW_NAME = "save.bin"
SMD_NAME = "save.smd"
RAW_FORMAT = 1
SMD_FORMAT = 2
EXPECTED_INPUT_SIZE = 16896
EXPECTED_ROM_SIZE = 16384
EXPECTED_HEADER_FLAGS = 1
HOST_TIMEOUT_SECONDS = 60
DIGEST_FIELDS = ("schema", "route", "status", "stage", "reason", "format",
                 "input_size", "input_digest", "rom_size", "rom_digest",
                 "header_flags")


class HarnessError(RuntimeError):
    """A bounded, named refusal for a host or parse failure."""


def json_lines(text):
    """Yield only the adapter's structured image lines from host stdout."""
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict) and value.get("schema") == LINE_SCHEMA:
            yield value


def run_host(host, *arguments):
    try:
        return subprocess.run([str(host), *(str(item) for item in arguments)],
            capture_output=True, text=True, timeout=HOST_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError) as error:
        raise HarnessError(f"host-invocation-failed:{error}") from error


def check_contract(host, library, fixtures):
    """Assert the frontend contract through the real module."""
    completed = run_host(host, "contract", library, fixtures / RAW_NAME)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()
        raise HarnessError(
            "system-contract-failed:" + (detail[-1] if detail else "no-output"))


def image_line(host, library, rom_path, label):
    completed = run_host(host, "image-parity", library, rom_path)
    if completed.returncode != 0:
        raise HarnessError(f"{label}-host-exit:{completed.returncode}")
    lines = list(json_lines(completed.stdout))
    if len(lines) != 1:
        raise HarnessError(f"{label}-line-count:{len(lines)}")
    return lines[0]


def compare(raw, smd, *, expected_rom_digest=None):
    """Return every named mismatch between the raw and SMD image lines."""
    problems = []
    expected_digest = (raw.get("rom_digest")
        if expected_rom_digest is None else expected_rom_digest)

    def mismatch(name):
        problems.append(f"libretro-image-route-mismatch:{name}")

    if raw.get("format") != RAW_FORMAT:
        mismatch("raw-format")
    if smd.get("format") != SMD_FORMAT:
        mismatch("format")
    if smd.get("input_size") != EXPECTED_INPUT_SIZE:
        mismatch("input_size")
    if smd.get("rom_size") != EXPECTED_ROM_SIZE:
        mismatch("rom_size")
    if smd.get("header_flags") != EXPECTED_HEADER_FLAGS:
        mismatch("header_flags")
    if smd.get("rom_digest") != expected_digest:
        mismatch("rom_digest")
    if smd.get("input_digest") == raw.get("input_digest"):
        mismatch("input_digest")
    if smd.get("stage") != "cartridge" or smd.get("reason") != "none":
        mismatch("outcome")
    return problems


def sanitized(line):
    """Keep only the closed, typed fields; never a path, ROM or save byte."""
    return {key: line.get(key) for key in DIGEST_FIELDS if key in line}


def positive(host, library, fixtures):
    check_contract(host, library, fixtures)
    raw = image_line(host, library, fixtures / RAW_NAME, "raw")
    smd = image_line(host, library, fixtures / SMD_NAME, "smd")
    problems = compare(raw, smd)
    if problems:
        raise HarnessError(",".join(problems))
    return {
        "schema": SCHEMA,
        "host": pathlib.Path(host).name,
        "library": pathlib.Path(library).name,
        "fixtures": {"raw": RAW_NAME, "smd": SMD_NAME},
        "raw": sanitized(raw),
        "smd": sanitized(smd),
        "outcome": "pass",
    }


def negative_control(host, library, fixtures):
    """Require the comparator to report the named rom_digest mismatch."""
    check_contract(host, library, fixtures)
    raw = image_line(host, library, fixtures / RAW_NAME, "raw")
    smd = image_line(host, library, fixtures / SMD_NAME, "smd")
    # The unperturbed comparison must pass first, so the control cannot fire on
    # an already-broken line.
    if compare(raw, smd):
        raise HarnessError("negative-control-baseline-failed")
    digest = int(str(raw.get("rom_digest")), 16)
    perturbed = f"{(digest + 1) & 0xFFFFFFFFFFFFFFFF:016x}"
    problems = compare(raw, smd, expected_rom_digest=perturbed)
    named = "libretro-image-route-mismatch:rom_digest"
    if named not in problems:
        raise HarnessError("negative-control-did-not-fire")
    print(named)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", type=pathlib.Path, required=True)
    parser.add_argument("--library", type=pathlib.Path, required=True)
    parser.add_argument("--fixtures-dir", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path)
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.negative_control:
            return negative_control(args.host, args.library, args.fixtures_dir)
        record = positive(args.host, args.library, args.fixtures_dir)
    except HarnessError as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(
            json.dumps(record, sort_keys=True, indent=2) + "\n",
            encoding="utf-8")
    print("PASS: libretro image route decoded the SMD twin to the raw twin's identity")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
