#!/usr/bin/env python3
"""Phase 42 v0.8.0 package version-identity and roster contract.

Asserts that the three authoritative version literals agree at 0.8.0, that the
public C API version is unchanged by the version bump, that the release registry
carries a complete v0.8 spec beside the historical entries, and that the reviewed
roster's only additions over v0.7 are the image page and the two battery-save
container twins.

The twin check is the REL-05 release-verification hook: the packager copies each
roster member from its ``source`` field, so proving the source file's SHA-256
equals the manifest container digest proves the shipped twin carries the digest
the release verifier names.
"""
from __future__ import annotations

import ast
import hashlib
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

VERSION = "0.8.0"
ROSTER = ROOT / "packaging/v08-members.json"
ROSTER_SCHEMA = "genewhip-v08-package-members-v1"
ROSTER_SELF_MEMBER = "share/genewhip/v08-members.json"
ROSTER_PLACEHOLDER = "<roster-self-member>"
HISTORICAL_ROSTER = ROOT / "packaging/v07-members.json"
MANIFEST = ROOT / "fixtures/manifest.json"
BATTERY_SAVE_ID = "genewhip-battery-save-v1"
BATTERY_SAVE_MEMBER_PREFIX = "share/genewhip/fixtures/battery-save-v1/"
TRIAGE_CONTROL_MEMBERS = (
    "share/genewhip/fixtures/triage-controls/control.bin",
    "share/genewhip/fixtures/triage-controls/checkpoint.json",
    "share/genewhip/fixtures/triage-controls/NOTICES.md",
)
# The only reviewed additions over v0.7 after normalizing the self-member row.
SDK_ADDITIONS = frozenset({"share/genewhip/image.md"})
DESKTOP_ADDITIONS = frozenset({
    "share/genewhip/image.md",
    "share/genewhip/fixtures/battery-save-v1/save.smd",
    "share/genewhip/fixtures/battery-save-v1/save.mdx",
})
PACKAGERS = ("scripts/package_sdk.py", "scripts/package_desktop.py")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def _load_module(name: str, relative: str):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    check(spec is not None, "RELEASE_SPECS has no 0.8.0 entry")
    check(spec.version == VERSION, "v0.8 spec version is not 0.8.0")
    check(spec.release_tag == "v0.8.0", "v0.8 release tag is not v0.8.0")
    check(spec.inventory_schema == "genewhip.release-inventory.v8",
          "v0.8 inventory schema is wrong")
    check(spec.roster_path == "packaging/v08-members.json",
          "v0.8 roster path is wrong")
    check(spec.roster_schema == ROSTER_SCHEMA, "v0.8 roster schema is wrong")
    check(spec.required_jobs == frozenset(
        {"required-ci", "v08-package", "release-source", "libretro", "attestation"}),
        "v0.8 required job set is wrong")
    check(spec.delivery_schema == "genewhip-v08-delivery-v1",
          "v0.8 delivery schema is wrong")
    check(spec.adoption_schemas == {
        "macos": "genewhip-v08-adoption-macos-v1",
        "linux": "genewhip-v08-adoption-linux-v1",
        "combined": "genewhip-v08-adoption-v1"},
        "v0.8 adoption schemas are wrong")
    check(spec.blocker_prefix == "v08", "v0.8 blocker prefix is wrong")
    check(spec.release_body == release_spec.V08_RELEASE_BODY,
          "v0.8 does not select V08_RELEASE_BODY")
    check(spec.release_body.startswith(
        "Qualified Genewhip v0.8.0 preview artifacts; see the attached package inventory "
        "and checksums."), "v0.8 release body opening sentence is wrong")
    for kind, name in spec.archives.items():
        check(VERSION in name, f"v0.8 archive for {kind} is not 0.8.0-labelled")
    check(len(spec.archives) == 3, "v0.8 declares more than the three package kinds")

    for historical in ("0.4.0", "0.5.0", "0.6.0", "0.7.0"):
        check(historical in release_spec.RELEASE_SPECS,
              f"RELEASE_SPECS no longer contains the historical {historical} entry")
    check(release_spec.RELEASE_VERSIONS[-1] == VERSION,
          "RELEASE_VERSIONS does not end with 0.8.0")


def check_roster() -> None:
    roster = json.loads(ROSTER.read_text(encoding="utf-8"))
    check(roster.get("schema") == ROSTER_SCHEMA,
          f"v0.8 roster schema is {roster.get('schema')!r}, expected {ROSTER_SCHEMA!r}")
    check(roster.get("release_version") == VERSION,
          f"v0.8 roster release_version is {roster.get('release_version')!r}, "
          f"expected {VERSION!r}")

    rights = roster.get("rights")
    check(isinstance(rights, dict) and rights, "v0.8 roster declares no rights object")
    check("triage-control-admitted" in rights,
          "v0.8 roster has no triage-control-admitted rights row")

    desktop = roster.get("desktop", {}).get("members")
    check(isinstance(desktop, list) and desktop, "v0.8 roster declares no Desktop members")
    desktop_paths = {member.get("path") for member in desktop}
    for member_path in TRIAGE_CONTROL_MEMBERS:
        check(member_path in desktop_paths,
              f"v0.8 Desktop roster is missing the triage-control member {member_path}")
    check("bin/gw_headless" in desktop_paths,
          "v0.8 Desktop roster no longer ships bin/gw_headless")

    for kind in ("sdk", "desktop"):
        members = roster.get(kind, {}).get("members")
        check(isinstance(members, list) and members, f"v0.8 roster declares no {kind} members")
        for member in members:
            rights_id = member.get("rights")
            check(rights_id in rights,
                  f"v0.8 {kind} member {member.get('path')!r} references undeclared "
                  f"rights id {rights_id!r}")
        shipped = [row["path"] for row in members if row["path"].endswith("members.json")]
        check(shipped == [ROSTER_SELF_MEMBER],
              f"v0.8 {kind} roster ships {shipped}")

    # The image page is adopter-facing and ships in both archives; it must exist
    # and each roster row must copy the authored page rather than a stale copy.
    check((ROOT / "docs/image.md").is_file(), "docs/image.md does not exist")
    for kind in ("sdk", "desktop"):
        image_rows = [row for row in roster[kind]["members"]
                      if row["path"] == "share/genewhip/image.md"]
        check(len(image_rows) == 1,
              f"v0.8 {kind} roster does not ship exactly one share/genewhip/image.md")
        check(image_rows[0].get("source") == "docs/image.md",
              f"v0.8 {kind} image.md member does not source docs/image.md")

    # The member set must equal v0.7's after normalizing each roster's own
    # self-member row, plus exactly the reviewed additions. A release phase must
    # not widen the package contract silently.
    historical = json.loads(HISTORICAL_ROSTER.read_text(encoding="utf-8"))

    def normalized(section: dict) -> set:
        paths = set()
        for row in section["members"]:
            path = row["path"]
            if path.startswith("share/genewhip/") and path.endswith("-members.json"):
                path = ROSTER_PLACEHOLDER
            paths.add(path)
        return paths

    for kind, additions in (("sdk", SDK_ADDITIONS), ("desktop", DESKTOP_ADDITIONS)):
        current, previous = normalized(roster[kind]), normalized(historical[kind])
        check(current - previous == additions,
              f"v0.8 {kind} roster additions are {sorted(current - previous)}, "
              f"expected {sorted(additions)}")
        check(previous - current == set(),
              f"v0.8 {kind} roster removed reviewed members: {sorted(previous - current)}")


def check_twin_digests() -> None:
    """REL-05: every shipped twin's source carries the manifest container digest."""
    roster = json.loads(ROSTER.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    rows = [row for row in manifest["fixtures"] if row.get("id") == BATTERY_SAVE_ID]
    check(len(rows) == 1, f"manifest has no single {BATTERY_SAVE_ID} row")
    twins = {entry["container"]: entry for entry in rows[0].get("container_twins", [])}
    check(set(twins) == {"smd", "mdx"},
          f"manifest container_twins are {sorted(twins)}, expected smd and mdx")

    members = [row for row in roster["desktop"]["members"]
               if row.get("role") == "admitted-image-twin"]
    check(len(members) == 2,
          f"v0.8 Desktop roster ships {len(members)} admitted-image-twin members, expected 2")
    for member in members:
        path = member["path"]
        check(path.startswith(BATTERY_SAVE_MEMBER_PREFIX),
              f"twin member path {path!r} is not the {BATTERY_SAVE_MEMBER_PREFIX} form")
        container = path.rsplit(".", 1)[-1]
        check(container in twins,
              f"twin member {path!r} names container {container!r} the manifest omits")
        entry = twins[container]
        check(entry.get("format") == container,
              f"manifest {container} twin format is {entry.get('format')!r}")
        source = member.get("source")
        check(source == entry.get("path"),
              f"twin member {path!r} sources {source!r}, manifest names {entry.get('path')!r}")
        source_bytes = (ROOT / source).read_bytes()
        check(digest(source_bytes) == entry["sha256"],
              f"twin source {source!r} digest differs from the manifest container digest")


def check_packagers() -> None:
    sdk = _load_module("gw_v08_package_sdk", "scripts/package_sdk.py")
    desktop = _load_module("gw_v08_package_desktop", "scripts/package_desktop.py")
    libretro = _load_module("gw_v08_package_libretro", "scripts/package_libretro.py")

    for relative in PACKAGERS:
        choices = release_version_choices(relative)
        check(VERSION in choices, f"{relative} does not offer a live {VERSION} build")
        check("0.7.0" not in choices,
              f"{relative} still offers a live 0.7.0 build; 0.8.0 source must not be relabelled")

    check(sdk.V08_SPEC["version"] == VERSION, "SDK V08_SPEC version is not 0.8.0")
    check(sdk.V08_SPEC["roster"] == "packaging/v08-members.json",
          "SDK V08_SPEC does not read the v0.8 roster")
    check(sdk.V08_SPEC["schema"] == ROSTER_SCHEMA,
          "SDK V08_SPEC schema is not the v0.8 roster schema")
    check(desktop is not None, "desktop packager failed to load")

    # The v0.8 SDK build must stage a consumer that asks for 0.8.0 exactly.
    with tempfile.TemporaryDirectory(prefix="gw-v08-consumer-") as directory:
        target = pathlib.Path(directory) / "CMakeLists.txt"
        shutil.copyfile(ROOT / "tests/consumer/CMakeLists.txt", target)
        sdk._set_consumer_package_version(target, sdk.V08_SPEC["version"])
        staged = target.read_text(encoding="utf-8")
    check("find_package(Genewhip 0.8.0 EXACT" in staged,
          "the staged v0.8 consumer does not request find_package(Genewhip 0.8.0 EXACT)")

    check(libretro.VERSIONS == (VERSION,),
          f"package_libretro.VERSIONS is {libretro.VERSIONS!r}, expected {(VERSION,)!r}")
    with tempfile.TemporaryDirectory(prefix="gw-v08-libretro-") as directory:
        try:
            libretro.build(pathlib.Path(directory) / "absent.so", pathlib.Path(directory),
                           "a" * 40, "0.7.0", "1", "1")
        except ValueError as error:
            check("identity" in str(error),
                  f"a 0.7.0 libretro build was rejected for the wrong reason: {error}")
        else:
            raise SystemExit("FAIL: package_libretro accepted a 0.7.0 build request")


def check_promote_aliases() -> None:
    from scripts.release import promote

    check(promote.V08_SPEC is release_spec.RELEASE_SPECS["0.8.0"],
          "promote.V08_SPEC is not the registry entry")
    check(promote.V08_RELEASE_VERSION == VERSION, "promote.V08_RELEASE_VERSION is not 0.8.0")
    check(promote.V08_INVENTORY_SCHEMA == "genewhip.release-inventory.v8",
          "promote.V08_INVENTORY_SCHEMA is wrong")
    check(promote.V08_ARCHIVES == release_spec.RELEASE_SPECS["0.8.0"].archives,
          "promote.V08_ARCHIVES drifted from the registry")
    check(promote.V08_RELEASE_BODY is release_spec.V08_RELEASE_BODY,
          "promote.V08_RELEASE_BODY is not the registry body")


def main() -> int:
    literals = version_literals()
    for source, value in literals.items():
        check(value == VERSION, f"{source} version literal is {value!r}, expected {VERSION!r}")
    check(len(set(literals.values())) == 1, f"version literals drift: {literals!r}")

    header = (ROOT / "include/genewhip/genewhip.h").read_text(encoding="utf-8")
    check("#define GW_API_VERSION UINT32_C(12)" in header,
          "live development header is not API 12 (the version bump must not change the API)")

    check_registry()
    check_roster()
    check_twin_digests()
    check_packagers()
    check_promote_aliases()

    print("PASS: v08_package_contract (version identity, registry, roster, twin digests, "
          "packagers and aliases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
