#!/usr/bin/env python3
"""Historical record for the published v0.4.0 Linux Libretro package.

This is no longer a live 0.4.0 packaging contract. The repository has a single
authoritative version literal, and that literal is now 0.12.0, so building a
0.4.0 archive from the current tree would be a false label. Instead this record
asserts the committed evidence for the published v0.4.0 release (its qualified
outcome, downloaded-byte verification, unsigned/unnotarized signature status and
recorded asset digests) and confirms the live tree has moved to 0.12.0.
"""
from __future__ import annotations

import json
import sys

import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
RECORD = ROOT / "evidence/phase13-release.json"
LIBRETRO_ASSET = "genewhip-0.4.0-linux-x86_64-libretro.tar.gz"
LIBRETRO_SHA256 = "d8333f483a73935e62c2b6fb7eb19b31f4f30c112b9c502e6f153f6536fe73b8"
EXPECTED_ASSETS = 11


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def main() -> int:
    record = json.loads(RECORD.read_text(encoding="utf-8"))

    check(record.get("version") == "0.4.0", "recorded release version is not 0.4.0")
    check(record.get("release_tag") == "v0.4.0", "recorded release tag is not v0.4.0")
    check(record.get("outcome") == "qualified", "published v0.4.0 release is not recorded as qualified")
    check(record.get("downloaded_bytes") == "verified",
          "published v0.4.0 downloaded bytes are not recorded as verified")
    check(record.get("release_signature_status") == "unsigned_and_unnotarized",
          "published v0.4.0 signature status is not unsigned_and_unnotarized")

    assets = record["release"]["assets"]
    check(len(assets) == EXPECTED_ASSETS,
          f"published v0.4.0 release records {len(assets)} assets, expected {EXPECTED_ASSETS}")
    names = {asset["name"] for asset in assets}
    check(len(names) == EXPECTED_ASSETS,
          "published v0.4.0 release asset names are not unique")
    digests = record["asset_digests"]
    for asset in assets:
        check(digests.get(asset["name"]) == asset["sha256"],
              "recorded asset digest disagrees for " + asset["name"])
    check(LIBRETRO_ASSET in names,
          "published v0.4.0 release does not record the Linux libretro archive")
    check(digests.get(LIBRETRO_ASSET) == LIBRETRO_SHA256,
          "published v0.4.0 Linux libretro archive SHA-256 has changed")

    # The live tree has moved on: the 0.4.0 packaging path is retired rather
    # than relabelling 0.12.0 source as 0.4.0.
    cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    adapter = (ROOT / "src/libretro/adapter.c").read_text(encoding="utf-8")
    info_text = (ROOT / "packaging/libretro/genewhip_libretro.info").read_text(encoding="utf-8")
    check("project(Genewhip VERSION 0.12.0" in cmake, "live CMake project version is not 0.12.0")
    check('library_version = "0.12.0"' in adapter, "live libretro library_version is not 0.12.0")
    check('version = "0.12.0"' in info_text, "live .info version is not 0.12.0")

    print("PASS: libretro_package_v04_contract (historical v0.4.0 release record)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
