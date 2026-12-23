#!/usr/bin/env python3
"""Phase 28 v0.6.0 package version-identity and roster contract.

Asserts that the three authoritative version literals agree at 0.6.0, that the
public C API version is unchanged by the version bump, and that the reviewed
v0.6 package roster declares its rights for every member and ships the visible
triage-control checkpoint in the Desktop bundle.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import pathlib
import re
import shutil
import tempfile
from typing import Dict


ROOT = pathlib.Path(__file__).resolve().parents[2]
VERSION = "0.6.0"
ROSTER = ROOT / "packaging/v06-members.json"
ROSTER_SCHEMA = "genewhip-v06-package-members-v1"
TRIAGE_CONTROL_MEMBERS = (
    "share/genewhip/fixtures/triage-controls/control.bin",
    "share/genewhip/fixtures/triage-controls/checkpoint.json",
    "share/genewhip/fixtures/triage-controls/NOTICES.md",
)
PACKAGERS = ("scripts/package_sdk.py", "scripts/package_desktop.py")


def _load_module(name: str, relative: str):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def release_version_choices(relative: str) -> tuple:
    """Return the `--release-version` choices tuple declared by a packager."""
    tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (isinstance(func, ast.Attribute) and func.attr == "add_argument"):
            continue
        if not node.args or not isinstance(node.args[0], ast.Constant):
            continue
        if node.args[0].value != "--release-version":
            continue
        for keyword in node.keywords:
            if keyword.arg == "choices":
                return tuple(ast.literal_eval(keyword.value))
    raise SystemExit(f"FAIL: {relative} declares no --release-version choices")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def version_literals() -> Dict[str, str]:
    cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    adapter = (ROOT / "src/libretro/adapter.c").read_text(encoding="utf-8")
    info_text = (ROOT / "packaging/libretro/genewhip_libretro.info").read_text(encoding="utf-8")
    cmake_match = re.search(r"project\(Genewhip VERSION ([0-9]+\.[0-9]+\.[0-9]+)", cmake)
    adapter_match = re.search(r'library_version = "([0-9]+\.[0-9]+\.[0-9]+)"', adapter)
    info_match = re.search(r'^version = "([0-9]+\.[0-9]+\.[0-9]+)"', info_text, re.MULTILINE)
    check(cmake_match is not None, "CMakeLists.txt has no project version literal")
    check(adapter_match is not None, "src/libretro/adapter.c has no library_version literal")
    check(info_match is not None, "genewhip_libretro.info has no version literal")
    return {
        "CMakeLists.txt": cmake_match.group(1),
        "src/libretro/adapter.c": adapter_match.group(1),
        "packaging/libretro/genewhip_libretro.info": info_match.group(1),
    }


def check_roster() -> None:
    roster = json.loads(ROSTER.read_text(encoding="utf-8"))
    check(roster.get("schema") == ROSTER_SCHEMA,
          f"v0.6 roster schema is {roster.get('schema')!r}, expected {ROSTER_SCHEMA!r}")
    check(roster.get("release_version") == VERSION,
          f"v0.6 roster release_version is {roster.get('release_version')!r}, expected {VERSION!r}")

    rights = roster.get("rights")
    check(isinstance(rights, dict) and rights, "v0.6 roster declares no rights object")
    check("triage-control-admitted" in rights,
          "v0.6 roster has no triage-control-admitted rights row")

    desktop = roster.get("desktop", {}).get("members")
    check(isinstance(desktop, list) and desktop, "v0.6 roster declares no Desktop members")
    desktop_paths = {member.get("path") for member in desktop}
    for member_path in TRIAGE_CONTROL_MEMBERS:
        check(member_path in desktop_paths,
              f"v0.6 Desktop roster is missing the triage-control member {member_path}")
    check("bin/gw_headless" in desktop_paths,
          "v0.6 Desktop roster no longer ships bin/gw_headless")

    for kind in ("sdk", "desktop"):
        members = roster.get(kind, {}).get("members")
        check(isinstance(members, list) and members, f"v0.6 roster declares no {kind} members")
        for member in members:
            rights_id = member.get("rights")
            check(rights_id in rights,
                  f"v0.6 {kind} member {member.get('path')!r} references undeclared rights id {rights_id!r}")


def check_packagers() -> None:
    sdk = _load_module("gw_v06_package_sdk", "scripts/package_sdk.py")
    desktop = _load_module("gw_v06_package_desktop", "scripts/package_desktop.py")
    libretro = _load_module("gw_v06_package_libretro", "scripts/package_libretro.py")

    for relative in PACKAGERS:
        choices = release_version_choices(relative)
        check(VERSION in choices, f"{relative} does not offer a live {VERSION} build")
        check("0.5.0" not in choices,
              f"{relative} still offers a live 0.5.0 build; 0.6.0 source must not be relabelled")

    check(sdk.V06_SPEC["version"] == VERSION, "SDK V06_SPEC version is not 0.6.0")
    check(sdk.V06_SPEC["roster"] == "packaging/v06-members.json",
          "SDK V06_SPEC does not read the v0.6 roster")
    check(desktop is not None, "desktop packager failed to load")

    # The v0.6 SDK build must stage a consumer that asks for 0.6.0 exactly.
    with tempfile.TemporaryDirectory(prefix="gw-v06-consumer-") as directory:
        target = pathlib.Path(directory) / "CMakeLists.txt"
        shutil.copyfile(ROOT / "tests/consumer/CMakeLists.txt", target)
        sdk._set_consumer_package_version(target, sdk.V06_SPEC["version"])
        staged = target.read_text(encoding="utf-8")
    check("find_package(Genewhip 0.6.0 EXACT" in staged,
          "the staged v0.6 consumer does not request find_package(Genewhip 0.6.0 EXACT)")

    # The staged-consumer call must receive the spec version, not a literal.
    builder = (ROOT / "scripts/package_sdk.py").read_text(encoding="utf-8")
    check('_set_consumer_package_version(stage / "share/genewhip/consumer/CMakeLists.txt", version)' in builder,
          "the SDK build does not pass the release version to the staged consumer")

    check(libretro.VERSIONS == (VERSION,),
          f"package_libretro.VERSIONS is {libretro.VERSIONS!r}, expected {(VERSION,)!r}")
    with tempfile.TemporaryDirectory(prefix="gw-v06-libretro-") as directory:
        try:
            libretro.build(pathlib.Path(directory) / "absent.so", pathlib.Path(directory),
                           "a" * 40, "0.5.0", "1", "1")
        except ValueError as error:
            check("identity" in str(error),
                  f"a 0.5.0 libretro build was rejected for the wrong reason: {error}")
        else:
            raise SystemExit("FAIL: package_libretro accepted a 0.5.0 build request")


def main() -> int:
    literals = version_literals()
    for source, value in literals.items():
        check(value == VERSION, f"{source} version literal is {value!r}, expected {VERSION!r}")
    check(len(set(literals.values())) == 1,
          f"version literals drift: {literals!r}")

    header = (ROOT / "include/genewhip/genewhip.h").read_text(encoding="utf-8")
    check("#define GW_API_VERSION UINT32_C(12)" in header,
          "live development header is not API 12 (the v0.6 release source is frozen in its own artifact)")

    check_roster()
    check_packagers()

    print("PASS: v06_package_contract (version identity, roster and packagers)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
