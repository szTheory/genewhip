#!/usr/bin/env python3
"""Phase 35 v0.7.0 package version-identity and roster contract.

Asserts that the three authoritative version literals agree at 0.7.0, that the
public C API version is unchanged by the version bump, and that the release
registry carries a complete v0.7 spec beside the historical entries.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import pathlib
import re
import shutil
import sys
import tempfile
from typing import Dict

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.release import spec as release_spec  # noqa: E402

VERSION = "0.7.0"
ROSTER = ROOT / "packaging/v07-members.json"
ROSTER_SCHEMA = "genewhip-v07-package-members-v1"
TRIAGE_CONTROL_MEMBERS = (
    "share/genewhip/fixtures/triage-controls/control.bin",
    "share/genewhip/fixtures/triage-controls/checkpoint.json",
    "share/genewhip/fixtures/triage-controls/NOTICES.md",
)
PACKAGERS = ("scripts/package_sdk.py", "scripts/package_desktop.py")
ROSTER_SELF_MEMBER = "share/genewhip/v07-members.json"
ROSTER_PLACEHOLDER = "<roster-self-member>"


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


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


def check_registry() -> None:
    spec = release_spec.RELEASE_SPECS.get(VERSION)
    check(spec is not None, "RELEASE_SPECS has no 0.7.0 entry")
    check(spec.version == VERSION, "v0.7 spec version is not 0.7.0")
    check(spec.release_tag == "v0.7.0", "v0.7 release tag is not v0.7.0")
    check(spec.inventory_schema == "genewhip.release-inventory.v7",
          "v0.7 inventory schema is wrong")
    check(spec.roster_path == "packaging/v07-members.json",
          "v0.7 roster path is wrong")
    check(spec.roster_schema == "genewhip-v07-package-members-v1",
          "v0.7 roster schema is wrong")
    check(spec.required_jobs == frozenset(
        {"required-ci", "v07-package", "release-source", "libretro", "attestation"}),
        "v0.7 required job set is wrong")
    check(spec.delivery_schema == "genewhip-v07-delivery-v1",
          "v0.7 delivery schema is wrong")
    check(spec.adoption_schemas == {
        "macos": "genewhip-v07-adoption-macos-v1",
        "linux": "genewhip-v07-adoption-linux-v1",
        "combined": "genewhip-v07-adoption-v1"},
        "v0.7 adoption schemas are wrong")
    check(spec.blocker_prefix == "v07", "v0.7 blocker prefix is wrong")
    check(spec.release_body == release_spec.V07_RELEASE_BODY,
          "v0.7 does not select V07_RELEASE_BODY")
    check(spec.release_body.startswith(
        "Qualified Genewhip v0.7.0 preview artifacts; see the attached package inventory "
        "and checksums."), "v0.7 release body opening sentence is wrong")
    for kind, name in spec.archives.items():
        check(VERSION in name, f"v0.7 archive for {kind} is not 0.7.0-labelled")
    check(len(spec.archives) == 3, "v0.7 declares more than the three package kinds")

    for historical in ("0.4.0", "0.5.0", "0.6.0"):
        check(historical in release_spec.RELEASE_SPECS,
              f"RELEASE_SPECS no longer contains the historical {historical} entry")
    check(release_spec.RELEASE_VERSIONS[-1] == VERSION,
          "RELEASE_VERSIONS does not end with 0.7.0")


def check_roster() -> None:
    roster = json.loads(ROSTER.read_text(encoding="utf-8"))
    check(roster.get("schema") == ROSTER_SCHEMA,
          f"v0.7 roster schema is {roster.get('schema')!r}, expected {ROSTER_SCHEMA!r}")
    check(roster.get("release_version") == VERSION,
          f"v0.7 roster release_version is {roster.get('release_version')!r}, "
          f"expected {VERSION!r}")

    rights = roster.get("rights")
    check(isinstance(rights, dict) and rights, "v0.7 roster declares no rights object")
    check("triage-control-admitted" in rights,
          "v0.7 roster has no triage-control-admitted rights row")

    desktop = roster.get("desktop", {}).get("members")
    check(isinstance(desktop, list) and desktop, "v0.7 roster declares no Desktop members")
    desktop_paths = {member.get("path") for member in desktop}
    for member_path in TRIAGE_CONTROL_MEMBERS:
        check(member_path in desktop_paths,
              f"v0.7 Desktop roster is missing the triage-control member {member_path}")
    check("bin/gw_headless" in desktop_paths,
          "v0.7 Desktop roster no longer ships bin/gw_headless")

    for kind in ("sdk", "desktop"):
        members = roster.get(kind, {}).get("members")
        check(isinstance(members, list) and members, f"v0.7 roster declares no {kind} members")
        for member in members:
            rights_id = member.get("rights")
            check(rights_id in rights,
                  f"v0.7 {kind} member {member.get('path')!r} references undeclared "
                  f"rights id {rights_id!r}")
        shipped = [row["path"] for row in members if row["path"].endswith("members.json")]
        check(shipped == [ROSTER_SELF_MEMBER],
              f"v0.7 {kind} roster ships {shipped}")

    # The v0.7 member set must equal v0.6's after normalizing each roster's own
    # self-member row. A release phase must not widen the package contract.
    historical = json.loads(
        (ROOT / "packaging/v06-members.json").read_text(encoding="utf-8"))

    def normalized(section: dict) -> set:
        paths = set()
        for row in section["members"]:
            path = row["path"]
            if path.startswith("share/genewhip/") and path.endswith("-members.json"):
                path = ROSTER_PLACEHOLDER
            paths.add(path)
        return paths

    for kind in ("sdk", "desktop"):
        check(normalized(roster[kind]) == normalized(historical[kind]),
              f"v0.7 {kind} member set differs from the reviewed v0.6 set")
    check("docs/video.md" not in {row["path"] for row in roster["sdk"]["members"]}
          and "docs/video.md" not in {row["path"] for row in roster["desktop"]["members"]},
          "v0.7 roster widened the shipped member set with docs/video.md")


def check_packagers() -> None:
    sdk = _load_module("gw_v07_package_sdk", "scripts/package_sdk.py")
    desktop = _load_module("gw_v07_package_desktop", "scripts/package_desktop.py")
    libretro = _load_module("gw_v07_package_libretro", "scripts/package_libretro.py")

    for relative in PACKAGERS:
        choices = release_version_choices(relative)
        check(VERSION in choices, f"{relative} does not offer a live {VERSION} build")
        check("0.6.0" not in choices,
              f"{relative} still offers a live 0.6.0 build; 0.7.0 source must not be relabelled")

    check(sdk.V07_SPEC["version"] == VERSION, "SDK V07_SPEC version is not 0.7.0")
    check(sdk.V07_SPEC["roster"] == "packaging/v07-members.json",
          "SDK V07_SPEC does not read the v0.7 roster")
    check(sdk.V07_SPEC["schema"] == ROSTER_SCHEMA, "SDK V07_SPEC schema is not the v0.7 roster schema")
    check(desktop is not None, "desktop packager failed to load")

    # The v0.7 SDK build must stage a consumer that asks for 0.7.0 exactly.
    with tempfile.TemporaryDirectory(prefix="gw-v07-consumer-") as directory:
        target = pathlib.Path(directory) / "CMakeLists.txt"
        shutil.copyfile(ROOT / "tests/consumer/CMakeLists.txt", target)
        sdk._set_consumer_package_version(target, sdk.V07_SPEC["version"])
        staged = target.read_text(encoding="utf-8")
    check("find_package(Genewhip 0.7.0 EXACT" in staged,
          "the staged v0.7 consumer does not request find_package(Genewhip 0.7.0 EXACT)")

    check(libretro.VERSIONS == (VERSION,),
          f"package_libretro.VERSIONS is {libretro.VERSIONS!r}, expected {(VERSION,)!r}")
    with tempfile.TemporaryDirectory(prefix="gw-v07-libretro-") as directory:
        try:
            libretro.build(pathlib.Path(directory) / "absent.so", pathlib.Path(directory),
                           "a" * 40, "0.6.0", "1", "1")
        except ValueError as error:
            check("identity" in str(error),
                  f"a 0.6.0 libretro build was rejected for the wrong reason: {error}")
        else:
            raise SystemExit("FAIL: package_libretro accepted a 0.6.0 build request")


def check_promote_aliases() -> None:
    from scripts.release import promote

    check(promote.V07_SPEC is release_spec.RELEASE_SPECS["0.7.0"],
          "promote.V07_SPEC is not the registry entry")
    check(promote.V07_RELEASE_VERSION == VERSION, "promote.V07_RELEASE_VERSION is not 0.7.0")
    check(promote.V07_INVENTORY_SCHEMA == "genewhip.release-inventory.v7",
          "promote.V07_INVENTORY_SCHEMA is wrong")
    check(promote.V07_ARCHIVES == release_spec.RELEASE_SPECS["0.7.0"].archives,
          "promote.V07_ARCHIVES drifted from the registry")
    check(promote.V07_RELEASE_BODY is release_spec.V07_RELEASE_BODY,
          "promote.V07_RELEASE_BODY is not the registry body")


def main() -> int:
    literals = version_literals()
    for source, value in literals.items():
        check(value == VERSION, f"{source} version literal is {value!r}, expected {VERSION!r}")
    check(len(set(literals.values())) == 1, f"version literals drift: {literals!r}")

    header = (ROOT / "include/genewhip/genewhip.h").read_text(encoding="utf-8")
    check("#define GW_API_VERSION UINT32_C(11)" in header,
          "live development header is not API 11 (the version bump must not change the API)")

    check_registry()
    check_roster()
    check_packagers()
    check_promote_aliases()

    print("PASS: v07_package_contract (version identity, registry, roster, packagers and aliases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
