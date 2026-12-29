#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Restore a machine state through the downloaded v0.12.0 macOS SDK.

The downloaded macOS archives ship no libretro state lane, so this builds a
small public-API probe (v12_sdk_restore.c) against the SDK archive named by a
delivery record, saves in one process and restores in a second. It writes a
record of its own; it never changes the adopter's macOS ``state`` outcome.

Every downloaded archive is digest-checked before it is extracted, and is
extracted into a new empty directory apart from the build and from the scripts.
Run it with ``python3 -I``.
"""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.release import adopt, adopt_common  # noqa: E402
from scripts.release.adopt_common import (  # noqa: E402
    AdoptionError,
    assert_privacy,
    display,
    host_class,
    require,
    safe_extract,
    sha256_file,
    write_json,
)

VERSION = "0.12.0"
SCHEMA = "genewhip-v12-macos-sdk-restore-v1"
PROBE_SOURCE = Path(__file__).resolve().with_name("v12_sdk_restore.c")
AUTHORED_ORIGIN = "committed-authored"
FIRST_TRACE_FIELD = 4
TRACE_FIELDS = 4
# Restore fixtures: record key, source-tree image, requested profile.
AUTHORED_FIXTURES = (
    ("U", "tests/devices/roms/region-U.bin", "auto"),
)


def checked_archive(record: dict, download_dir: Path, name: str) -> Path:
    """Locate a downloaded archive and refuse it unless its digest matches."""
    path = Path(download_dir) / name
    require(path.is_file() and not path.is_symlink(), f"downloaded-asset-missing:{name}")
    require(path.stat().st_size <= adopt_common.MAX_ARCHIVE_BYTES, "archive-size-limit")
    require(sha256_file(path) == record["asset_digests"].get(name), "archive-digest-mismatch")
    return path


def open_archive(record: dict, download_dir: Path, name: str, destination: Path) -> Path:
    """Digest-check, then extract into a new directory; return the archive root."""
    archive = checked_archive(record, download_dir, name)
    require(not destination.exists(), "extraction-directory-not-new")
    safe_extract(archive, destination)
    root = destination / name.removesuffix(".tar.gz")
    require(root.is_dir(), f"archive-layout-unexpected:{name}")
    return root


def git_line(*arguments: str) -> str:
    result = subprocess.run(["git", "-C", str(ROOT), *arguments],
                            capture_output=True, text=True, check=False, timeout=60)
    return result.stdout.strip() if result.returncode == 0 else ""


def authored_fixture(source_sha: str, member: str) -> tuple[Path, dict]:
    """A source-tree fixture, accepted only when it is the blob at source_sha."""
    path = ROOT / member
    require(path.is_file() and not path.is_symlink(), f"source-tree-fixture-missing:{member}")
    committed = git_line("rev-parse", f"{source_sha}:{member}")
    require(bool(committed)
            and committed == git_line("hash-object", "--no-filters", "--", member),
            f"source-tree-fixture-not-committed:{member}")
    return path, {"origin": AUTHORED_ORIGIN, "sha256": sha256_file(path)}


def build_probe(sdk_root: Path, work: Path) -> Path:
    project = work / "probe-project"
    project.mkdir()
    (project / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.24)\n"
        "project(SdkRestore LANGUAGES C)\n"
        f"find_package(Genewhip {VERSION} EXACT CONFIG REQUIRED)\n"
        f'add_executable(sdk_restore "{PROBE_SOURCE.as_posix()}")\n'
        "target_link_libraries(sdk_restore PRIVATE Genewhip::core)\n"
        "target_compile_options(sdk_restore PRIVATE -Wall -Wextra -Wpedantic -Werror)\n"
        "set_target_properties(sdk_restore PROPERTIES C_STANDARD 17\n"
        "    C_STANDARD_REQUIRED YES C_EXTENSIONS NO)\n",
        encoding="utf-8")
    build = work / "probe-build"
    for label, command in (
            ("configure", ["cmake", "-S", project, "-B", build,
                           f"-DCMAKE_PREFIX_PATH={sdk_root}", "-DCMAKE_BUILD_TYPE=Release"]),
            ("build", ["cmake", "--build", build, "--parallel", "2"])):
        result = adopt_common.run_command(command, os.environ, timeout=600)
        require(result.returncode == 0,
                f"probe-{label}-failed: {result.stderr.decode(errors='replace').strip()[-600:]}")
    probe = build / "sdk_restore"
    require(probe.is_file(), "probe-not-produced")
    return probe


def run_probe(probe: Path, mode: str, image: Path, profile: str, state: Path) -> list[str]:
    result = adopt_common.run_command([probe, mode, image, profile, state], os.environ,
                                      timeout=120)
    require(result.returncode == 0,
            f"probe-{mode}-failed: {result.stderr.decode(errors='replace').strip()[-300:]}")
    return result.stdout.decode().splitlines()


def field_lines(lines: list[str]) -> list[str]:
    return [line for line in lines if line.startswith('{"field":')]


def trace_of(lines: list[str]) -> list[str]:
    """The raw lines of every field from the save point on."""
    rows = list(adopt_common.json_lines("\n".join(field_lines(lines))))
    return [line for line, row in zip(field_lines(lines), rows)
            if row["field"] >= FIRST_TRACE_FIELD]


def restore_fixture(probe: Path, key: str, image: Path, profile: str,
                    states: Path) -> dict:
    """Save in one process, restore in another, require byte-equal traces."""
    state = states / f"{key}.state"
    saved_lines = run_probe(probe, "save", image, profile, state)
    saved = trace_of(saved_lines)
    restored = trace_of(run_probe(probe, "restore", image, profile, state))
    require(len(saved) == TRACE_FIELDS and len(restored) == TRACE_FIELDS,
            f"trace-length-unexpected:{key}")
    require(saved == restored, f"restore-trace-mismatch:{key}")
    return {"state": state, "save_lines": saved_lines,
            "end_ticks": [row["end_tick"] for row in
                          adopt_common.json_lines("\n".join(restored))]}


def run(release_evidence: Path, download_dir: Path) -> dict:
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "macos-arm64-host-required")
    spec = adopt.adopt_spec(VERSION)
    record = adopt_common.load_release_record(release_evidence, spec)
    spec.scratch_root.mkdir(parents=True, exist_ok=True)
    fixtures: dict[str, dict] = {}
    restore: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="genewhip-sdk-restore-",
                                     dir=spec.scratch_root) as scratch:
        work = Path(scratch)
        sdk_root = open_archive(record, download_dir, spec.sdk_archive, work / "sdk")
        probe = build_probe(sdk_root, work)
        states = work / "states"
        states.mkdir()
        for key, member, profile in AUTHORED_FIXTURES:
            image, fixtures[key] = authored_fixture(record["source_sha"], member)
            result = restore_fixture(probe, key, image, profile, states)
            restore[key] = {"outcome": "pass", "end_ticks": result["end_ticks"]}
    report = {
        "schema": SCHEMA,
        "outcome": "pass",
        "release_tag": record["release_tag"],
        "source_sha": record["source_sha"],
        "host": host_class(),
        "sdk_archive": {"name": spec.sdk_archive,
                        "sha256": record["asset_digests"][spec.sdk_archive]},
        "probe": {"c_sha256": sha256_file(PROBE_SOURCE),
                  "driver_sha256": sha256_file(Path(__file__))},
        "fixtures": fixtures,
        "restore": restore,
        "privacy": "repository-relative member names and digests only",
    }
    assert_privacy(report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--release-evidence", type=Path, required=True,
                        help="verified download record")
    parser.add_argument("--download-dir", type=Path, required=True,
                        help="directory holding the downloaded assets")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = run(args.release_evidence, args.download_dir)
    except AdoptionError as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    write_json(args.out, report)
    print(f"wrote SDK restore record: {display(args.out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
