#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Restore a machine state through the downloaded v0.12.0 macOS SDK.

The downloaded macOS archives ship no libretro state lane, so this builds a
small public-API probe (v12_sdk_restore.c) against the SDK archive named by a
delivery record, saves in one process and restores in a second, for the authored
NTSC and PAL images and the state-stress fixture of the downloaded Desktop
archive. The NTSC and PAL timing values are literals below. States the machine
must not accept are offered and must be refused with their typed reason. It
writes a record of its own; it never changes the adopter's macOS ``state``
outcome.

Two negative controls run on every invocation and must fire: a restore that
skips the load must produce a different trace, and an altered archive digest
must be refused before extraction.

Every downloaded archive is digest-checked before it is extracted, and is
extracted into a new empty directory apart from the build and from the scripts.
Run it with ``python3 -I``.
"""

from __future__ import annotations

import argparse
import copy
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
    require_equal,
    safe_extract,
    sha256_file,
    write_json,
)

VERSION = "0.12.0"
SCHEMA = "genewhip-v12-macos-sdk-restore-v1"
PROBE_SOURCE = Path(__file__).resolve().with_name("v12_sdk_restore.c")
FIRST_TRACE_FIELD = 4
TRACE_FIELDS = 4
SAVE_RUN_FIELDS = 8
# Authored restore fixtures: record key, source-tree image, requested profile.
AUTHORED_FIXTURES = (
    ("U", "tests/devices/roms/region-U.bin", "auto"),
    ("E", "tests/devices/roms/region-E.bin", "auto"),
)
STATE_STRESS_KEY = "state_stress"

# Expected timing, written from the documented timing (docs/core.md) and the
# phase research table. Never replace a value with one captured from a run.
LINE_TICKS = 3420
ACTIVE_LINES = 224
TIMING = {
    "U": {"master_hz": 53693175, "lines_per_field": 262, "field_ticks": 896040},
    "E": {"master_hz": 53203424, "lines_per_field": 313, "field_ticks": 1070460},
}
# Work RAM 0xff0000 (4 bytes) three whole field periods after cold init (where
# gw_headless --fields 3 stops): version register, pad byte, guest field count
# (tests/devices/roms/pal.s). The first pixel is checked from the third field
# on: the NTSC image draws red, the PAL image green.
REGION_PEEK = {"U": "a07f0003", "E": "e07f0003"}
REGION_PIXEL = {"U": "ff0000", "E": "00ff00"}
# The state-stress header declares J, U and E, so AUTO resolves it to U.
FIXTURE_TIMING = {"U": "U", "E": "E", STATE_STRESS_KEY: "U"}

STATE_ERROR = 12  # GW_ERROR_STATE
# Name, saved state, image, requested profile, flipped byte, expected reason.
# Reasons follow the load gate order in docs/state.md: checksum (8), then
# behaviour revision (9), then ROM identity (10).
REFUSALS = (
    ("e_state_into_u", "E", "E", "U", "-", 9),
    ("u_state_into_e", "U", "E", "auto", "-", 9),
    ("wrong_rom", STATE_STRESS_KEY, "U", "auto", "-", 10),
    ("bad_checksum", "U", "U", "auto", "1024", 8),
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
    return path, {"origin": adopt.COMMITTED_ORIGIN, "sha256": sha256_file(path)}


def packaged_state_stress(desktop_root: Path, spec) -> tuple[Path, dict]:
    """The Desktop archive's state-stress image, checked against its manifest."""
    path = desktop_root / adopt.STATE_FIXTURE_MEMBER
    require(path.is_file() and not path.is_symlink(), "missing-packaged-state-stress-fixture")
    manifest = adopt_common.read_json(desktop_root / spec.manifest_member)
    entries = {entry.get("id"): entry.get("sha256")
               for entry in manifest.get("fixtures", []) if isinstance(entry, dict)}
    require(adopt.STATE_FIXTURE_ID in entries,
            f"fixture-manifest-lacks:{adopt.STATE_FIXTURE_ID}")
    digest = sha256_file(path)
    require_equal(f"{adopt.STATE_FIXTURE_ID} manifest digest",
                  digest, entries[adopt.STATE_FIXTURE_ID])
    return path, {"origin": adopt.DOWNLOADED_ORIGIN, "sha256": digest}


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


def state_digest(lines: list[str]) -> str:
    """The digest of the whole serialized machine after the last traced field."""
    digests = [row["state_fnv1a64"] for row in
               adopt_common.json_lines("\n".join(lines)) if "state_fnv1a64" in row]
    require(len(digests) == 1, "state-digest-missing")
    return digests[0]


def restore_fixture(probe: Path, key: str, image: Path, profile: str,
                    states: Path) -> dict:
    """Save in one process, restore in another, require the same continuation."""
    state = states / f"{key}.state"
    saved_lines = run_probe(probe, "save", image, profile, state)
    saved = trace_of(saved_lines)
    restored_lines = run_probe(probe, "restore", image, profile, state)
    restored = trace_of(restored_lines)
    require(len(saved) == TRACE_FIELDS and len(restored) == TRACE_FIELDS,
            f"trace-length-unexpected:{key}")
    require(saved == restored, f"restore-trace-mismatch:{key}")
    digest = state_digest(saved_lines)
    require(state_digest(restored_lines) == digest, f"restore-state-mismatch:{key}")
    return {"state": state, "save_lines": saved_lines, "saved_trace": saved,
            "state_digest": digest,
            "end_ticks": [row["end_tick"] for row in
                          adopt_common.json_lines("\n".join(restored))]}


def check_timing(key: str, save_lines: list[str]) -> dict:
    """Compare the save run with the written constants; return what was checked."""
    profile = FIXTURE_TIMING[key]
    expected = TIMING[profile]
    rows = list(adopt_common.json_lines("\n".join(save_lines)))
    reported = [row["timing"] for row in rows if "timing" in row]
    require(len(reported) == 1, f"timing-report-missing:{key}")
    for name, value in expected.items():
        require_equal(f"{key} {name}", reported[0].get(name), value)
    fields = [row for row in rows if "field" in row]
    require_equal(f"{key} field numbers", [row["field"] for row in fields],
                  list(range(SAVE_RUN_FIELDS)))
    end_ticks = [row["end_tick"] for row in fields]
    require_equal(f"{key} field end ticks", end_ticks,
                  [k * expected["field_ticks"] + ACTIVE_LINES * LINE_TICKS
                   for k in range(SAVE_RUN_FIELDS)])
    checked = dict(expected, end_ticks=end_ticks)
    if key in REGION_PEEK:
        peeks = [row["peek"] for row in rows if "peek" in row]
        require_equal(f"{key} peek after three fields", peeks, [REGION_PEEK[key]])
        pixels = {row["first_pixel"] for row in fields[2:]}
        require_equal(f"{key} first pixel", pixels, {REGION_PIXEL[key]})
        checked.update(peek=peeks[0], first_pixel=REGION_PIXEL[key])
    return checked


def refuse(probe: Path, image: Path, profile: str, state: Path, flip: str) -> dict:
    result = adopt_common.run_command(
        [probe, "refuse", image, profile, state, flip], os.environ, timeout=120)
    require(result.returncode == 0,
            f"probe-refuse-failed: {result.stderr.decode(errors='replace').strip()[-300:]}")
    rows = list(adopt_common.json_lines(result.stdout.decode()))
    require(len(rows) == 1, "probe-refuse-output-unexpected")
    return rows[0]


def control_skip_restore(probe: Path, images: dict, restores: dict) -> str:
    """A restore process that never loads must not reproduce the saved trace."""
    for key, (image, profile) in images.items():
        lines = run_probe(probe, "restore-skip", image, profile, restores[key]["state"])
        skipped = trace_of(lines)
        require(len(skipped) == TRACE_FIELDS
                and skipped != restores[key]["saved_trace"]
                and state_digest(lines) != restores[key]["state_digest"],
                f"control-did-not-fire:skip_restore:{key}")
    return "mismatch-detected"


def control_corrupt_archive_digest(record: dict, download_dir: Path, spec,
                                   work: Path) -> str:
    """A record naming another SDK digest must be refused before extraction."""
    altered = copy.deepcopy(record)
    digest = altered["asset_digests"][spec.sdk_archive]
    altered["asset_digests"][spec.sdk_archive] = ("0" if digest[0] != "0" else "1") + digest[1:]
    write_json(work / "altered-delivery.json", altered)
    altered = adopt_common.load_release_record(work / "altered-delivery.json", spec)
    destination = work / "control-sdk"
    try:
        open_archive(altered, download_dir, spec.sdk_archive, destination)
    except AdoptionError as error:
        require(str(error) == "archive-digest-mismatch" and not destination.exists(),
                "control-did-not-fire:corrupt_archive_digest")
        return "refused"
    raise AdoptionError("control-did-not-fire:corrupt_archive_digest")


def run(release_evidence: Path, download_dir: Path) -> dict:
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "macos-arm64-host-required")
    spec = adopt.adopt_spec(VERSION)
    record = adopt_common.load_release_record(release_evidence, spec)
    spec.scratch_root.mkdir(parents=True, exist_ok=True)
    fixtures: dict[str, dict] = {}
    images: dict[str, tuple[Path, str]] = {}
    restores: dict[str, dict] = {}
    timing: dict[str, dict] = {}
    refusals: dict[str, dict] = {}
    controls: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="genewhip-sdk-restore-",
                                     dir=spec.scratch_root) as scratch:
        work = Path(scratch)
        controls["corrupt_archive_digest"] = control_corrupt_archive_digest(
            record, download_dir, spec, work)
        sdk_root = open_archive(record, download_dir, spec.sdk_archive, work / "sdk")
        desktop_root = open_archive(record, download_dir, spec.desktop_archive,
                                    work / "desktop")
        probe = build_probe(sdk_root, work)
        states = work / "states"
        states.mkdir()
        for key, member, profile in AUTHORED_FIXTURES:
            image, fixtures[key] = authored_fixture(record["source_sha"], member)
            images[key] = (image, profile)
        image, fixtures[STATE_STRESS_KEY] = packaged_state_stress(desktop_root, spec)
        images[STATE_STRESS_KEY] = (image, "auto")
        for key, (image, profile) in images.items():
            restores[key] = restore_fixture(probe, key, image, profile, states)
            checked = check_timing(key, restores[key]["save_lines"])
            if key in REGION_PEEK:
                timing[key] = checked
        controls["skip_restore"] = control_skip_restore(probe, images, restores)
        for name, state_key, image_key, profile, flip, reason in REFUSALS:
            observed = refuse(probe, images[image_key][0], profile,
                              restores[state_key]["state"], flip)
            require_equal(f"{name} refusal",
                          observed, {"status": STATE_ERROR, "reason": reason,
                                     "machine_unchanged": True})
            refusals[name] = observed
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
        "restore": {key: {"outcome": "pass", "end_ticks": result["end_ticks"],
                          "state_fnv1a64": result["state_digest"]}
                    for key, result in restores.items()},
        "timing": timing,
        "refusals": refusals,
        "controls": controls,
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
