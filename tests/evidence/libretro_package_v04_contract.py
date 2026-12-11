#!/usr/bin/env python3
"""Phase 13 v0.4.0 Linux Libretro package and CI wiring contract."""
from __future__ import annotations

import io
import json
import pathlib
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts import package_libretro as pkg  # noqa: E402


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def main() -> int:
    cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    adapter = (ROOT / "src/libretro/adapter.c").read_text(encoding="utf-8")
    info_text = (ROOT / "packaging/libretro/genewhip_libretro.info").read_text(encoding="utf-8")
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

    check("project(Genewhip VERSION 0.4.0" in cmake, "CMake project version is not 0.4.0")
    check('library_version = "0.4.0"' in adapter, "Libretro library_version is not 0.4.0")
    check('version = "0.4.0"' in info_text, ".info version is not 0.4.0")
    check(pkg.VERSIONS == ("0.4.0",), f"VERSIONS is {pkg.VERSIONS!r}")
    check("--version 0.4.0" in ci, "CI libretro lane does not pass --version 0.4.0")
    check("libretro-input-${{ github.run_id }}-${{ github.run_attempt }}" in ci,
          "CI libretro artifact name is missing or renamed")
    check("build/libretro-release-assets/*.tar.gz" in ci,
          "CI attestation does not cover the libretro archive")
    check("build/libretro-release-assets/inventory.json" in ci,
          "CI attestation does not cover the libretro inventory")
    check("--version 0.3.0" not in ci, "CI still carries an older libretro version literal")

    original_validate = pkg._validate_module_contract
    original_elf = pkg._elf_x86_64_bytes
    original_info = pkg.INFO
    pkg._validate_module_contract = lambda path, version: None
    pkg._elf_x86_64_bytes = lambda data: True
    source = "a" * 40
    try:
        with tempfile.TemporaryDirectory(prefix="genewhip-v04-contract-") as temp:
            root = pathlib.Path(temp)
            module = root / "genewhip_libretro.so"
            module.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 128)
            out = root / "release"
            inventory = pkg.build(module, out, source, "0.4.0", "7", "2")
            check(inventory["version"] == "0.4.0", "inventory version is not 0.4.0")
            check(inventory["module_version"] == "0.4.0", "inventory module_version is not 0.4.0")
            check(inventory["source_revision"] == source, "inventory source revision mismatch")
            check(inventory["run_id"] == "7" and inventory["run_attempt"] == "2",
                  "inventory run identity mismatch")
            check(inventory["schema"] == "genewhip.release-inventory.v3",
                  "inventory schema changed unexpectedly")
            name = "genewhip-0.4.0-linux-x86_64-libretro.tar.gz"
            expected = {name, name + ".sha256", name + ".qualification.json",
                        "inventory.json", "SHA256SUMS"}
            actual = {path.name for path in out.iterdir() if path.is_file()}
            check(actual == expected, f"release roster mismatch: {sorted(actual)}")
            data = (out / name).read_bytes()
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                members = sorted(archive.getnames())
            check(members == sorted(["LICENSE", "LIBRETRO-HEADER-LICENSE.txt",
                                     "genewhip_libretro.info", "genewhip_libretro.so"]),
                  f"archive roster mismatch: {members}")
            qualification = json.loads((out / (name + ".qualification.json")).read_text())
            check(qualification["version"] == "0.4.0"
                  and qualification["module_version"] == "0.4.0"
                  and qualification["source_revision"] == source
                  and qualification["run_id"] == "7"
                  and qualification["run_attempt"] == "2",
                  "qualification receipt identity mismatch")
            validated = pkg.validate_bundle(out, source_sha=source, version="0.4.0",
                                            run_id="7", run_attempt="2")
            check(validated == inventory, "validate_bundle did not reproduce the inventory")

            try:
                pkg.build(module, out, source, "0.3.0", "7", "2")
            except ValueError as error:
                check("identity" in str(error), f"unexpected unlisted-version error: {error}")
            else:
                raise SystemExit("FAIL: an unlisted version was accepted")

            bad_info = root / "bad.info"
            bad_info.write_text(info_text.replace('version = "0.4.0"', 'version = "0.3.0"'),
                                encoding="utf-8")
            pkg.INFO = bad_info
            try:
                pkg.build(module, out, source, "0.4.0", "7", "2")
            except ValueError as error:
                check("info-contract" in str(error), f"unexpected .info error: {error}")
            else:
                raise SystemExit("FAIL: a mismatched .info version was accepted")
    finally:
        pkg._validate_module_contract = original_validate
        pkg._elf_x86_64_bytes = original_elf
        pkg.INFO = original_info

    mutated = ci.replace("--version 0.4.0", "--version 0.3.0")
    check("--version 0.4.0" not in mutated,
          "negative control: the CI version literal was not mutable in memory")

    print("PASS: libretro_package_v04_contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
