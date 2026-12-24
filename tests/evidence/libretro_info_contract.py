#!/usr/bin/env python3
"""Keep the shipped core-info metadata honest about savestate support.

RetroArch 1.10.1 gates rewind, run-ahead and netplay on the core-info
`savestate`/`savestate_features` pair, and an absent `savestate` line defaults
to `deterministic`. This contract refuses that absence: the shipped `.info` must
declare `savestate = "true"` with `savestate_features = "basic"`, carry exactly
the packaging allow-list's key set, and sit beside a documented minimum version.
"""

from __future__ import annotations

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
INFO = ROOT / "packaging/libretro/genewhip_libretro.info"
DOCS = ROOT / "docs/libretro.md"
EXPECTED_KEYS = frozenset({
    "display_name", "corename", "version", "supported_extensions", "need_fullpath",
    "block_extract", "supports_no_game", "savestate", "savestate_features",
})
EXPECTED_VALUES = {"savestate": "true", "savestate_features": "basic"}
MINIMUM_RETROARCH = "1.10.1"


def fail(reason: str) -> int:
    print(f"libretro-info-contract: {reason}", file=sys.stderr)
    return 1


def parse_info(text: str) -> dict[str, str]:
    """Mirror the packaging parser: split on ' = ', strip surrounding quotes."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition(" = ")
        if not separator or key in values:
            raise ValueError(f"malformed line: {line!r}")
        values[key] = value.strip().strip('"')
    return values


def main() -> int:
    try:
        values = parse_info(INFO.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        return fail(f"cannot read {INFO.relative_to(ROOT).as_posix()}: {error}")
    missing = sorted(EXPECTED_KEYS - set(values))
    if missing:
        return fail("missing keys: " + ", ".join(missing))
    unexpected = sorted(set(values) - EXPECTED_KEYS)
    if unexpected:
        return fail("unexpected keys: " + ", ".join(unexpected))
    for key, expected in sorted(EXPECTED_VALUES.items()):
        if values[key] != expected:
            return fail(f"{key} is {values[key]!r}, expected {expected!r}")
    try:
        docs = DOCS.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        return fail(f"cannot read {DOCS.relative_to(ROOT).as_posix()}: {error}")
    if MINIMUM_RETROARCH not in docs:
        return fail(f"docs/libretro.md does not record the {MINIMUM_RETROARCH} minimum")
    print(f"libretro-info-contract: savestate={values['savestate']}, "
          f"savestate_features={values['savestate_features']}, "
          f"exact {len(EXPECTED_KEYS)}-key set, RetroArch {MINIMUM_RETROARCH} minimum verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
