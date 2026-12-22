#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rebuild the three authored bus-window fixtures and compare committed bytes.

`evidence/bus_sources.json` binds each `.bin` to a digest and each cited `.s` to
a `source_sha256`, but a digest match alone cannot prove the `.bin` was built
from that `.s`. This gate runs the pinned assembler twice per fixture through
`scripts/fixtures/build-original-roms.sh --verify-reproducible` and requires the
committed `.bin` to match byte for byte.

The three fixtures deliberately have no `fixtures/manifest.json` row, so the
default manifest enumeration never reaches them; their names are passed
explicitly. A host without the pinned assembler skips (77) like
`z80_original_rom_pipeline`.
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
NAMES = ("io_window", "z80_ram_word", "init_combined")


def main():
    assembler = subprocess.run(
        ["bash", str(ROOT / "scripts/fixtures/m68k-as.sh")],
        capture_output=True, text=True)
    if assembler.returncode:
        print("SKIP: pinned m68k assembler unavailable for bus-window reproduction")
        return 77
    result = subprocess.run(
        ["bash", str(ROOT / "scripts/fixtures/build-original-roms.sh"),
         "--verify-reproducible", *NAMES],
        capture_output=True, text=True)
    if result.returncode:
        print("bus_window_reproduction: FAIL: " + result.stderr.strip(),
              file=sys.stderr)
        return 1
    print("bus_window_reproduction: PASS (" + ", ".join(NAMES) + ")")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
