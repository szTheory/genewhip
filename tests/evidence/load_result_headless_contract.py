#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end headless typed load rejection contract.

Writes a four-byte cartridge in its own temporary directory, runs the headless
binary, and requires exit status 1 plus a structured REJECT line that carries the
typed cartridge stage and input-too-small reason.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--headless", required=True)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="gw-load-result-") as tmp:
        rom = pathlib.Path(tmp) / "tiny.bin"
        rom.write_bytes(b"\x00\x00\x00\x00")
        proc = subprocess.run(
            [args.headless, str(rom), "--fields", "1"],
            capture_output=True, text=True, check=False)

    if proc.returncode != 1:
        print(f"FAIL: expected exit 1, got {proc.returncode}", file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        return 1
    reject = next(
        (line for line in proc.stderr.splitlines() if line.startswith("REJECT: ")), None)
    if reject is None:
        print("FAIL: no REJECT line on stderr", file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        return 1
    try:
        record = json.loads(reject[len("REJECT: "):])
    except json.JSONDecodeError as error:
        print(f"FAIL: REJECT payload is not JSON: {error}", file=sys.stderr)
        return 1
    load = record.get("load")
    checks = {
        "schema": record.get("schema") == "genewhip-observation-v1",
        "exit status 1": True,
        "load object": isinstance(load, dict),
        "stage cartridge": isinstance(load, dict) and load.get("stage") == "cartridge",
        "reason input-too-small": isinstance(load, dict) and load.get("reason") == "input-too-small",
        "observed_size 4": isinstance(load, dict) and load.get("observed_size") == 4,
    }
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        print(f"FAIL: {', '.join(failed)}: {record}", file=sys.stderr)
        return 1
    print("load_result_headless_contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
