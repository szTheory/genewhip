#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prove a zipped ``.smd`` loads through the Libretro extraction route.

RetroArch, not this repository, owns archive extraction: the adapter reports
``need_fullpath = false`` and ``block_extract = false``, so the frontend extracts
one member and passes the extracted bytes to the core. This harness simulates
that frontend contract with the standard-library ``zipfile`` module:

* it builds a bounded zip in a fresh temporary directory with exactly one
  ``save.smd`` member and fixed metadata;
* it refuses any member name containing ``/``, ``\\`` or ``..`` with
  ``zip-member-unsafe`` before extracting;
* it extracts the member and runs ``libretro_host contract`` to assert the
  frontend flags (``need_fullpath``/``block_extract``) and the five-extension
  string;
* it loads the extracted bytes and the raw twin through ``image-parity`` and
  requires the same decoded ``rom_digest``.

``--negative-control`` requires two named refusals: a flipped payload byte must
report ``zip-smd-digest-mismatch`` and an unsafe member name must report
``zip-member-unsafe``. The control process exits 0 only when both fire.

Standard library only, so ``python3 -I`` can run it without the repository on
``sys.path``.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import tempfile
import zipfile

SCHEMA = "genewhip-libretro-zip-smd-v1"
LINE_SCHEMA = "genewhip-image-v1"
MEMBER_NAME = "save.smd"
UNSAFE_NAME = "../save.smd"
RAW_NAME = "save.bin"
RAW_FORMAT = 1
SMD_FORMAT = 2
EXPECTED_INPUT_SIZE = 16896
EXPECTED_ROM_SIZE = 16384
EXPECTED_HEADER_FLAGS = 1
FLIPPED_OFFSET = 512 + 0x400
HOST_TIMEOUT_SECONDS = 60
DIGEST_FIELDS = ("schema", "route", "status", "stage", "reason", "format",
                 "input_size", "input_digest", "rom_size", "rom_digest",
                 "header_flags")


class HarnessError(RuntimeError):
    """A bounded, named refusal for a zip, host or parse failure."""


def member_is_unsafe(name):
    """Reject separators and parent traversal in a frontend-supplied name."""
    return "/" in name or "\\" in name or ".." in name


def write_zip(path, name, payload):
    """Write exactly one member with fixed metadata and no compression."""
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_STORED
    info.external_attr = (0o644 & 0xFFFF) << 16
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(info, payload)


def extract_only_member(zip_path, destination):
    """Validate the member name, then extract it to the destination directory."""
    with zipfile.ZipFile(zip_path) as archive:
        names = archive.namelist()
    if len(names) != 1:
        raise HarnessError(f"zip-member-count:{len(names)}")
    name = names[0]
    if member_is_unsafe(name):
        raise HarnessError("zip-member-unsafe")
    with zipfile.ZipFile(zip_path) as archive:
        archive.extract(name, path=destination)
    extracted = pathlib.Path(destination) / name
    if not extracted.is_file():
        raise HarnessError("zip-member-missing")
    return extracted


def json_lines(text):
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
    """Assert need_fullpath = false, block_extract = false and the extensions."""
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


def sanitized(line):
    """Keep only the closed, typed fields; never a path, ROM or save byte."""
    return {key: line.get(key) for key in DIGEST_FIELDS if key in line}


def compare(raw, extracted):
    """Return every named mismatch for the extracted SMD line."""
    problems = []

    def mismatch(name):
        problems.append(f"zip-smd-{name}")

    if raw.get("format") != RAW_FORMAT:
        mismatch("raw-format")
    if extracted.get("format") != SMD_FORMAT:
        mismatch("format")
    if extracted.get("input_size") != EXPECTED_INPUT_SIZE:
        mismatch("input-size")
    if extracted.get("rom_size") != EXPECTED_ROM_SIZE:
        mismatch("rom-size")
    if extracted.get("header_flags") != EXPECTED_HEADER_FLAGS:
        mismatch("header-flags")
    if extracted.get("rom_digest") != raw.get("rom_digest"):
        mismatch("digest-mismatch")
    return problems


def positive(host, library, fixtures):
    check_contract(host, library, fixtures)
    payload = (fixtures / MEMBER_NAME).read_bytes()
    with tempfile.TemporaryDirectory(prefix="genewhip-zip-smd-") as scratch:
        scratch_path = pathlib.Path(scratch)
        archive = scratch_path / "content.zip"
        write_zip(archive, MEMBER_NAME, payload)
        extracted = extract_only_member(archive, scratch_path / "content")
        raw = image_line(host, library, fixtures / RAW_NAME, "raw")
        smd = image_line(host, library, extracted, "extracted")
    problems = compare(raw, smd)
    if problems:
        raise HarnessError(",".join(problems))
    return {
        "schema": SCHEMA,
        "host": pathlib.Path(host).name,
        "library": pathlib.Path(library).name,
        "zip_member": MEMBER_NAME,
        "fixtures": {"raw": RAW_NAME, "smd": MEMBER_NAME},
        "raw": sanitized(raw),
        "extracted": sanitized(smd),
        "outcome": "pass",
    }


def digest_mismatch_control(host, library, fixtures):
    """Require the decoded digest to change when one payload byte flips."""
    payload = bytearray((fixtures / MEMBER_NAME).read_bytes())
    if FLIPPED_OFFSET >= len(payload):
        raise HarnessError("zip-smd-flip-offset-out-of-range")
    payload[FLIPPED_OFFSET] ^= 0xFF
    with tempfile.TemporaryDirectory(prefix="genewhip-zip-smd-flip-") as scratch:
        scratch_path = pathlib.Path(scratch)
        archive = scratch_path / "content.zip"
        write_zip(archive, MEMBER_NAME, bytes(payload))
        extracted = extract_only_member(archive, scratch_path / "content")
        raw = image_line(host, library, fixtures / RAW_NAME, "raw")
        flipped = image_line(host, library, extracted, "flipped")
    if flipped.get("rom_digest") == raw.get("rom_digest"):
        raise HarnessError("zip-smd-digest-mismatch-did-not-fire")
    return "zip-smd-digest-mismatch"


def unsafe_member_control():
    """Require the member-name gate to refuse a parent-traversal member."""
    with tempfile.TemporaryDirectory(prefix="genewhip-zip-smd-unsafe-") as scratch:
        scratch_path = pathlib.Path(scratch)
        archive = scratch_path / "unsafe.zip"
        write_zip(archive, UNSAFE_NAME, b"x")
        try:
            extract_only_member(archive, scratch_path / "content")
        except HarnessError as error:
            if str(error) == "zip-member-unsafe":
                return "zip-member-unsafe"
            raise
    raise HarnessError("zip-member-unsafe-did-not-fire")


def negative_control(host, library, fixtures):
    check_contract(host, library, fixtures)
    names = [digest_mismatch_control(host, library, fixtures),
             unsafe_member_control()]
    for name in names:
        print(name)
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
    print("PASS: extracted .smd reached the raw twin's decoded identity")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
