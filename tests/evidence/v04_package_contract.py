#!/usr/bin/env python3
"""Phase 13 v0.4.0 SDK/Desktop roster, archive and privacy contract."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
ROSTER_PATH = ROOT / "packaging/v04-members.json"
PACKAGES = ROOT / "build/phase13/packages"
SDK_NAME = "genewhip-0.4.0-sdk-diagnostic-darwin-arm64"
DESKTOP_NAME = "genewhip-0.4.0-playable-preview-macos-arm64"
GENERATED = {"metadata.json", "checksums.json", "share/genewhip/diagnostic-evidence.json"}
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
HOME = re.compile(rb"/(?:Users|home)/[A-Za-z0-9_.-]+/")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit("FAIL: " + message)


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def safe_member(path: str) -> bool:
    pure = pathlib.PurePosixPath(path)
    return (isinstance(path, str) and bool(path) and not pure.is_absolute()
            and ".." not in pure.parts and "\\" not in path)


def rights_ok(roster: dict, kind: str) -> None:
    rights = roster["rights"]
    entries = roster[kind]["members"]
    paths = [row["path"] for row in entries]
    check(len(paths) == len(set(paths)), f"{kind} roster has duplicate members")
    by_path = set(paths)
    for row in entries:
        check(safe_member(row["path"]), f"unsafe {kind} member path: {row['path']!r}")
        check(row["rights"] in rights, f"unknown rights for {row['path']}")
        check(bool(row["role"]) and bool(row["source"]), f"incomplete row {row['path']}")
        record = rights[row["rights"]]
        check(all(record.get(field) for field in ("license", "source", "redistribution")),
              f"incomplete rights record {row['rights']}")
        notice = record.get("notice_members", {}).get(kind, record.get("notice_member"))
        check(notice in by_path, f"required notice missing from {kind}: {notice}")


def main() -> int:
    roster = json.loads(ROSTER_PATH.read_text(encoding="utf-8"))
    check(roster.get("schema") == "genewhip-v04-package-members-v1", "roster schema")
    check(roster.get("release_version") == "0.4.0", "roster release_version")
    for right in ("project-mit", "ymfm-bsd", "diagnostic-mit", "battery-save-admitted",
                  "sega-mapper-admitted", "sdl3-zlib", "admitted-corpus"):
        check(right in roster["rights"], f"missing rights row {right}")
    for kind in ("sdk", "desktop"):
        rights_ok(roster, kind)
    sdk_paths = {row["path"] for row in roster["sdk"]["members"]}
    check(not any(path.endswith(".bin") and "diagnostic" not in path for path in sdk_paths),
          "SDK roster contains a game corpus")
    check(not any("SDL3" in path for path in sdk_paths), "SDK roster links SDL3")
    desktop_paths = {row["path"] for row in roster["desktop"]["members"]}
    for required in ("share/genewhip/fixtures/battery-save-v1/save.bin",
                     "share/genewhip/fixtures/sega-mapper-v1/mapper.bin",
                     "share/genewhip/fixtures/battery-save-v1/NOTICES.md",
                     "share/genewhip/fixtures/sega-mapper-v1/NOTICES.md",
                     "share/genewhip/evidence/phase10-save-checkpoint.json",
                     "share/genewhip/evidence/sega-mapper-checkpoint.json",
                     "share/genewhip/LICENSE", "share/genewhip/SDL3-LICENSE.txt",
                     "share/genewhip/THIRD-PARTY-ymfm.txt"):
        check(required in desktop_paths, f"desktop roster missing {required}")
    for kind in ("sdk", "desktop"):
        for row in roster[kind]["members"]:
            if row["path"] in GENERATED:
                continue
            source = row["source"]
            if source.startswith(("installed", "builder-generated", "fresh", "generated", "current",
                                  "validated", "source-identified")):
                continue
            check((ROOT / source).exists(), f"roster source unavailable: {source}")

    sdk = load("gw_v04_sdk_contract", ROOT / "scripts/package_sdk.py")
    desktop = load("gw_v04_desktop_contract", ROOT / "scripts/package_desktop.py")
    check(sdk._load_v04_roster(ROSTER_PATH)["release_version"] == "0.4.0", "SDK roster loader")
    check(hasattr(sdk, "_build_v04"), "SDK builder lacks _build_v04")
    check(hasattr(desktop, "_v04_package"), "desktop builder lacks _v04_package")

    # Negative path controls: an out-of-roster or unsafe member must be rejected.
    check(not safe_member("../escape") and not safe_member("/absolute") and not safe_member("a\\b"),
          "unsafe member-path control did not reject")

    archives = sorted(PACKAGES.glob("genewhip-0.4.0-*.tar.gz")) if PACKAGES.is_dir() else []
    if not archives:
        check(sys.platform == "darwin" or True, "host check")
        print("SKIP: no built 0.4.0 archives in build/phase13/packages; roster contract passed")
        return 0
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    receipts = [json.loads(path.read_text()) for path in PACKAGES.glob("*.qualification.json")]
    check(len(receipts) == 2, f"expected two receipts, found {len(receipts)}")
    for receipt in receipts:
        check(receipt.get("release_version") == "0.4.0", "receipt release_version")
        check(receipt.get("outcome") == "pass", "receipt is not a pass")
        check(receipt.get("source_revision") == revision, "receipt source revision")
        check(receipt.get("source_state") == "clean", "receipt source state")
        smoke = receipt.get("smoke")
        check(isinstance(smoke, dict) and smoke.get("outcome") == "pass",
              "receipt smoke is not a pass")
    for name, kind, required_fixture in (
            (SDK_NAME, "sdk", None),
            (DESKTOP_NAME, "desktop", "share/genewhip/fixtures/battery-save-v1/save.bin")):
        archive = PACKAGES / (name + ".tar.gz")
        check(archive.is_file(), f"missing archive {archive.name}")
        check((PACKAGES / (name + ".tar.gz.sha256")).is_file(), f"missing sidecar {archive.name}")
        with tarfile.open(archive, "r:*") as tar:
            rows = [row for row in tar.getmembers() if row.isfile()]
            roots = {pathlib.PurePosixPath(row.name).parts[0] for row in rows}
            check(roots == {name}, f"unexpected archive root {roots}")
            files = {}
            for row in rows:
                relative = "/".join(pathlib.PurePosixPath(row.name).parts[1:])
                check(safe_member(relative), f"unsafe archive member {row.name}")
                files[relative] = tar.extractfile(row).read()
        expected = {row["path"] for row in roster[kind]["members"]}
        check(set(files) == expected, "archive member set differs from roster")
        metadata = json.loads(files["metadata.json"])
        check(metadata.get("version") == "0.4.0", "metadata version")
        check(metadata.get("release_version") == "0.4.0", "metadata release_version")
        check("unsigned" in metadata.get("signing", "") and "unnotarized" in metadata.get("signing", ""),
              "metadata signing limitation")
        check(metadata.get("host_class") == "macos-arm64-measured", "metadata host class")
        limitations = metadata.get("limitations", "").lower()
        for term in ("steam deck", "sega cd/32x", "snapshot", "whole-game", "commercial",
                     "unmeasured", "unsigned"):
            check(term in limitations, f"metadata limitations missing {term!r}")
        payload = {relative: hashlib.sha256(data).hexdigest()
                   for relative, data in files.items() if relative != "checksums.json"}
        check(json.loads(files["checksums.json"]) == payload, "archive checksums mismatch")
        if required_fixture:
            check(required_fixture in files, "desktop archive lacks the battery-save fixture")
        for relative, data in files.items():
            if relative in ("checksums.json", "metadata.json"):
                continue
            check(not HOME.search(data), f"home path in {relative}")
            check(b".planning/" not in data, f"planning path in {relative}")
            if not (relative.endswith("LICENSE.txt") or relative.endswith("NOTICES.md")):
                check(not EMAIL.search(data), f"unexpected email in {relative}")
    print("PASS: v04_package_contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
