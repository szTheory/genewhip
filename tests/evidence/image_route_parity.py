#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prove every adopter route reports the same image facts for the same bytes.

The harness drives real binaries, never a Python re-decode:

* ``headless`` - ``gw_headless ROM --fields 1 --print-image-info``
* ``desktop``  - ``genewhip-desktop ROM --fields 1 --print-image-info``
* ``reader-probe`` - the SDL-free ``gw_reader_probe ROM --print-image-info``
* ``libretro`` - ``libretro_host image-parity LIBRARY ROM``

Six cases are compared: a raw image, a valid SMD, an MDX, a truncated SMD
container, an ambiguous container and an unsupported SMD type. For a successful
load the comparator requires one identical tuple

    (status, stage, reason, format, input_size, input_digest, rom_size,
     rom_digest, header_flags)

across every configured route, and it additionally requires the SMD/MDX decoded
``rom_digest`` to equal the raw twin's while their container ``input_digest``
differs. Rejections compare only ``(stage, reason)`` because the Libretro
rejection line carries no status field.

``--negative-control`` perturbs one headless ``rom_digest`` by one and requires
the comparator to report ``route-parity-mismatch:rom_digest``; the control
process exits 0 only when that named mismatch fires.

The three generated controls live under a fresh temporary directory. The record
carries repository-relative case names, typed names, numbers and digests only -
no ROM bytes, save bytes or absolute paths.

The headless and desktop routes pass ``--save-profile sram-8k`` because the
battery-save fixture's guest writes to the save window; without the SRAM lane it
stops before publishing a field and the route would exit non-zero after printing
a correct image line. The compared tuple is unchanged by the flag.

Standard library only, so ``python3 -I`` can run it without the repository on
``sys.path``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

SCHEMA = "genewhip-image-route-parity-v1"
LINE_SCHEMA = "genewhip-image-v1"
OBSERVATION_SCHEMA = "genewhip-observation-v1"

ROUTE_NAMES = ("headless", "desktop", "reader-probe", "libretro")
CASE_NAMES = ("raw", "smd", "mdx", "truncated", "ambiguous", "unsupported")
REJECT_CASES = {
    "truncated": ("image", "image-truncated"),
    "ambiguous": ("image", "image-ambiguous"),
    "unsupported": ("image", "image-type-unsupported"),
}
SUCCESS_FIELDS = ("status", "stage", "reason", "format", "input_size",
                  "input_digest", "rom_size", "rom_digest", "header_flags")
SRAM_HEADER_FLAG = 1
RAW_NAME = "save.bin"
SMD_NAME = "save.smd"
MDX_NAME = "save.mdx"
EXPECTED_RAW_INPUT_SIZE = 16384
EXPECTED_SMD_INPUT_SIZE = 16896
EXPECTED_MDX_INPUT_SIZE = 16388
EXPECTED_ROM_SIZE = 16384
TRUNCATED_SIZE = 514
HOST_TIMEOUT_SECONDS = 60
DESKTOP_ENVIRONMENT = {"SDL_VIDEODRIVER": "dummy", "SDL_AUDIODRIVER": "dummy"}
REJECT_LINE = re.compile(r"^REJECT:\s*([A-Za-z0-9_-]+)/([A-Za-z0-9_-]+)")
HOST_REJECT = re.compile(
    r"genewhip load-rejected stage=([A-Za-z0-9_-]+) reason=([A-Za-z0-9_-]+)")


class HarnessError(RuntimeError):
    """A bounded, named refusal for a host or parse failure."""


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def json_lines(text):
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            yield value


def image_line(text):
    """Return the one genewhip-image-v1 record in stdout, or None."""
    lines = [value for value in json_lines(text)
             if value.get("schema") == LINE_SCHEMA]
    if len(lines) != 1:
        return None
    return {key: lines[0].get(key) for key in SUCCESS_FIELDS}


def observation_load(text):
    """Return the load object from a headless observation line, or None."""
    for value in json_lines(text):
        if value.get("schema") == OBSERVATION_SCHEMA:
            load = value.get("load")
            if isinstance(load, dict):
                return load
    return None


def parse_rejection(text):
    """Return (stage, reason) from any route's typed rejection stream."""
    for line in text.splitlines():
        stripped = line.strip()
        match = REJECT_LINE.match(stripped)
        if match:
            return match.group(1), match.group(2)
        match = HOST_REJECT.search(stripped)
        if match:
            return match.group(1), match.group(2)
        candidate = (stripped[len("REJECT:"):].strip()
                     if stripped.startswith("REJECT:") else stripped)
        if candidate.startswith("{"):
            try:
                value = json.loads(candidate)
            except ValueError:
                continue
            load = value.get("load") if isinstance(value, dict) else None
            if isinstance(load, dict) and "stage" in load and "reason" in load:
                return load["stage"], load["reason"]
    return None


def run_process(command, environment=None):
    env = dict(os.environ)
    if environment:
        env.update(environment)
    try:
        return subprocess.run([str(item) for item in command],
            capture_output=True, text=True, timeout=HOST_TIMEOUT_SECONDS,
            env=env)
    except (OSError, subprocess.SubprocessError) as error:
        raise HarnessError(f"route-invocation-failed:{error}") from error


def route_command(route, rom, paths):
    if route == "headless":
        return ([paths["headless"], rom, "--save-profile", "sram-8k",
                 "--fields", "1", "--print-image-info"], None)
    if route == "desktop":
        return ([paths["desktop"], rom, "--save-profile", "sram-8k",
                 "--fields", "1", "--print-image-info"], DESKTOP_ENVIRONMENT)
    if route == "reader-probe":
        return ([paths["reader-probe"], rom, "--print-image-info"], None)
    if route == "libretro":
        return ([paths["libretro"], "image-parity", paths["library"], rom], None)
    raise HarnessError(f"unknown-route:{route}")


def collect(route, rom, paths):
    """Return a success tuple or a rejection (stage, reason) for one route."""
    command, environment = route_command(route, rom, paths)
    completed = run_process(command, environment)
    line = image_line(completed.stdout)
    if line is not None and completed.returncode == 0:
        return line
    rejection = parse_rejection(completed.stderr) or parse_rejection(completed.stdout)
    if rejection is not None:
        return {"stage": rejection[0], "reason": rejection[1]}
    raise HarnessError(f"missing-route-output:{route}")


def build_controls(fixtures, directory):
    """Write the three generated controls and return their case paths/digests."""
    controls = {}
    digests = {}

    truncated = bytearray(TRUNCATED_SIZE)
    truncated[0x01] = 0x03
    truncated[0x08] = 0xAA
    truncated[0x09] = 0xBB
    truncated[0x0A] = 0x06
    controls["truncated"] = pathlib.Path(directory) / "truncated.smd"
    controls["truncated"].write_bytes(bytes(truncated))

    smd = (fixtures / SMD_NAME).read_bytes()

    ambiguous = bytearray(smd)
    ambiguous[0x100:0x104] = b"SEGA"
    controls["ambiguous"] = pathlib.Path(directory) / "ambiguous.smd"
    controls["ambiguous"].write_bytes(bytes(ambiguous))

    unsupported = bytearray(smd)
    unsupported[0x0A] = 0x02
    controls["unsupported"] = pathlib.Path(directory) / "unsupported.smd"
    controls["unsupported"].write_bytes(bytes(unsupported))

    for case, path in controls.items():
        digests[case] = sha256_file(path)
    return controls, digests


def case_paths(fixtures, controls):
    return {
        "raw": fixtures / RAW_NAME,
        "smd": fixtures / SMD_NAME,
        "mdx": fixtures / MDX_NAME,
        "truncated": controls["truncated"],
        "ambiguous": controls["ambiguous"],
        "unsupported": controls["unsupported"],
    }


def collect_all(routes, paths, case_files):
    collected = {}
    for case in CASE_NAMES:
        collected[case] = {}
        for route in routes:
            try:
                collected[case][route] = collect(route, case_files[case], paths)
            except HarnessError as error:
                collected[case][route] = {"error": str(error)}
    return collected


def compare(collected, routes):
    """Return every named mismatch across routes and cases."""
    problems = []

    def mismatch(name):
        problems.append(f"route-parity-mismatch:{name}")

    for case in CASE_NAMES:
        results = collected.get(case, {})
        missing = [route for route in routes if route not in results]
        for route in missing:
            mismatch(route)
        if missing:
            continue
        if any("error" in results[route] for route in routes):
            for route in routes:
                if "error" in results[route]:
                    mismatch(route)
            continue

        if case in REJECT_CASES:
            expected_stage, expected_reason = REJECT_CASES[case]
            for route in routes:
                result = results[route]
                if (result.get("stage") != expected_stage or
                        result.get("reason") != expected_reason):
                    problems.append(f"route-parity-reason:{route}")
            continue

        reference = results[routes[0]]
        if "status" not in reference:
            problems.append(f"route-parity-reason:{routes[0]}")
            continue
        for route in routes[1:]:
            result = results[route]
            if "status" not in result:
                problems.append(f"route-parity-reason:{route}")
                continue
            for field in SUCCESS_FIELDS:
                if result.get(field) != reference.get(field):
                    mismatch(field)

        if (reference.get("header_flags", 0) & SRAM_HEADER_FLAG) != SRAM_HEADER_FLAG:
            mismatch("header_flags")
        if case in ("smd", "mdx"):
            raw = collected["raw"].get(routes[0], {})
            if reference.get("rom_digest") != raw.get("rom_digest"):
                mismatch("rom_digest")
            if reference.get("input_digest") == raw.get("input_digest"):
                mismatch("input_digest")

    return problems


def expected_sizes():
    """The fixed success sizes the fixture twins are authored to."""
    return {
        "raw": (EXPECTED_RAW_INPUT_SIZE, EXPECTED_ROM_SIZE),
        "smd": (EXPECTED_SMD_INPUT_SIZE, EXPECTED_ROM_SIZE),
        "mdx": (EXPECTED_MDX_INPUT_SIZE, EXPECTED_ROM_SIZE),
    }


def check_success_sizes(collected, routes):
    problems = []
    for case, (input_size, rom_size) in expected_sizes().items():
        for route in routes:
            result = collected[case].get(route, {})
            if result.get("input_size") != input_size:
                problems.append("route-parity-mismatch:input_size")
            if result.get("rom_size") != rom_size:
                problems.append("route-parity-mismatch:rom_size")
    return problems


def record(collected, routes, digests):
    return {
        "schema": SCHEMA,
        "routes": list(routes),
        "cases": {case: {route: collected[case][route] for route in routes}
                  for case in CASE_NAMES},
        "generated_controls": dict(sorted(digests.items())),
    }


def collect_inputs(args):
    fixtures = args.fixtures_dir
    paths = {
        "headless": args.headless,
        "desktop": args.desktop,
        "reader-probe": args.reader_probe,
        "libretro": args.host,
        "library": args.library,
    }
    routes = [route for route in ROUTE_NAMES if paths[route] is not None]
    with tempfile.TemporaryDirectory(prefix="genewhip-parity-") as directory:
        controls, digests = build_controls(fixtures, directory)
        case_files = case_paths(fixtures, controls)
        collected = collect_all(routes, paths, case_files)
    return collected, routes, digests


def positive(args):
    collected, routes, digests = collect_inputs(args)
    problems = compare(collected, routes) + check_success_sizes(collected, routes)
    if problems:
        raise HarnessError(",".join(dict.fromkeys(problems)))
    return record(collected, routes, digests)


def negative_control(args):
    collected, routes, _digests = collect_inputs(args)
    baseline = compare(collected, routes) + check_success_sizes(collected, routes)
    if baseline:
        raise HarnessError("negative-control-baseline-failed:"
                           + ",".join(dict.fromkeys(baseline)))
    reference = collected["raw"][routes[0]]
    if "rom_digest" not in reference:
        raise HarnessError("negative-control-no-rom-digest")
    digest = int(str(reference["rom_digest"]), 16)
    collected["raw"][routes[0]] = dict(reference,
        rom_digest=f"{(digest + 1) & 0xFFFFFFFFFFFFFFFF:016x}")
    problems = compare(collected, routes) + check_success_sizes(collected, routes)
    named = "route-parity-mismatch:rom_digest"
    if named not in problems:
        raise HarnessError("negative-control-did-not-fire")
    print(named)
    return 0


def validate_arguments(parser, args):
    if args.headless is None:
        parser.error("--headless is required")
    if args.desktop is None and args.reader_probe is None:
        parser.error("either --desktop or --reader-probe is required")
    if args.host is not None and args.library is None:
        parser.error("--host requires --library")
    if args.library is not None and args.host is None:
        parser.error("--library requires --host")
    if not args.fixtures_dir.is_dir():
        parser.error(f"fixtures directory not found: {args.fixtures_dir}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", type=pathlib.Path)
    parser.add_argument("--desktop", type=pathlib.Path)
    parser.add_argument("--reader-probe", type=pathlib.Path)
    parser.add_argument("--host", type=pathlib.Path)
    parser.add_argument("--library", type=pathlib.Path)
    parser.add_argument("--fixtures-dir", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path)
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args(argv)
    validate_arguments(parser, args)
    try:
        if args.negative_control:
            return negative_control(args)
        document = positive(args)
    except HarnessError as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n",
                            encoding="utf-8")
    print("PASS: every configured route reported the same image facts and typed reason")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
