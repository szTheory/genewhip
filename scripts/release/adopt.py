#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Adopt one release's published, downloaded assets without rebuilding them.

``--version`` is required and selects 0.9.1 or 0.12.0. Tag, archive names and
record schemas come from ``RELEASE_SPECS``; for 0.9.1 they are the constants of
the frozen ``adopt_v091.py``.

Modes:
  --macos         run the downloaded macOS Desktop archive through the save and
                  mapper checkpoints, and prove the downloaded SDK's shipped
                  consumer configures, builds, links and passes its CTest suite.
  --linux         build only ``libretro_host`` from an exact source checkout and
                  run the downloaded Linux core through its smoke, save-memory,
                  mapper and state modes. From 0.12.0 it also runs region-notice,
                  and state restore on the PAL image, with authored fixtures of
                  that checkout. Those are recorded as ``committed-authored``,
                  never as downloaded bytes.
  --linux-blocked record a visible failed Linux lane with the exact blocker.
  --combine       merge the macOS and Linux records, keeping the lanes separate
                  and never promoting a non-pass.
  --validate      validate a combined record's shape, lanes and outcome.

``--release-evidence`` is the verified download record and has no default.
Downloads default to ``build/release-verify/<tag>/downloaded-release`` and
scratch work stays in ``build/release-verify/<tag>/``. The 0.12.0 combined
record is named ``v12-adoption.json``.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.release import adopt_common  # noqa: E402
from scripts.release.adopt_common import (  # noqa: E402
    AdoptionError,
    DESKTOP_FIELDS,
    DESKTOP_MEMBER,
    FIELDS,
    FINAL_SEQUENCE,
    HEADLESS_MEMBER,
    LINUX_MODULE,
    MANIFEST_MEMBER,
    MAPPER_FIXTURE_MEMBER,
    PAGE0_FIELDS,
    PAGE0_SEQUENCE,
    PAGE1_FIELDS,
    PAGE1_SEQUENCE,
    PAYLOAD_SIZE,
    PEEK_ADDRESS,
    SAVE_FIXTURE_MEMBER,
    TRIAGE_CHECKPOINT_MEMBER,
    TRIAGE_CONTROL_MEMBER,
    VISIBLE_CRAM_FINAL,
    VISIBLE_CRAM_INDEX,
    VISIBLE_DISPLAY_LINES,
    VISIBLE_FIELD_BOUND,
    VISIBLE_FIELDS,
    assert_privacy,
    display,
    field_hashes,
    final_record,
    host_class,
    packaged_path,
    payload_size,
    read_capture,
    read_json,
    require,
    require_equal,
    require_inside,
    runner_env,
    run_command,
    safe_extract,
    sha256_file,
    sram_word,
    write_json,
)
from scripts.release.spec import (  # noqa: E402
    RELEASE_SPECS,
    V04_KIND_DESKTOP,
    V04_KIND_LINUX,
    V04_KIND_SDK,
)

REPOSITORY = "szTheory/genewhip"
SCRATCH_PARENT = ROOT / "build" / "release-verify"
# The one constant no registry entry carries: the combined record's file name.
# A version is supported when its name is declared here.
ADOPTION_RECORD_NAMES = {
    "0.9.1": "phase48-v091-adoption.json",
    "0.12.0": "v12-adoption.json",
}
SUPPORTED_VERSIONS = tuple(ADOPTION_RECORD_NAMES)
EXPECTED_ASSET_COUNT = 11
SDK_CONSUMER_DIR = "share/genewhip/consumer"
SDK_DIAGNOSTIC_MEMBER = "share/genewhip/diagnostic.bin"
# The adapter state lane runs against the admitted state-stress fixture shipped
# in the downloaded Desktop archive, verified by digest against that archive's
# own manifest before the host executes it.
STATE_FIXTURE_MEMBER = "share/genewhip/fixtures/state-stress/state-stress.bin"
STATE_FIXTURE_ID = "genewhip-state-stress-v1"
# No downloaded archive carries these; they come from the exact source checkout.
# Order matches the region-notice arguments: notice, PAL image, NTSC image.
REGION_FIXTURES = (
    "fixtures/triage-controls/region-pal.bin",
    "tests/devices/roms/region-E.bin",
    "tests/devices/roms/region-U.bin",
)
REGION_LANES = ("region_notice", "region_state")
DOWNLOADED_ORIGIN = "downloaded-desktop-archive"
COMMITTED_ORIGIN = "committed-authored"

SAVE_COMMITTED = ROOT / "evidence" / "phase10-save-checkpoint.json"
MAPPER_COMMITTED = ROOT / "evidence" / "sega-mapper-checkpoint.json"


def adopt_spec(version: str) -> adopt_common.AdoptSpec:
    require(version in SUPPORTED_VERSIONS, f"release-version-not-supported:{version}")
    release = RELEASE_SPECS[version]
    desktop = release.archives[V04_KIND_DESKTOP]
    linux = release.archives[V04_KIND_LINUX]
    return adopt_common.AdoptSpec(
        release_tag=release.release_tag,
        repository=REPOSITORY,
        desktop_archive=desktop,
        desktop_prefix=desktop.removesuffix(".tar.gz"),
        linux_archive=linux,
        linux_qualification=linux + ".qualification.json",
        linux_module=LINUX_MODULE,
        expected_asset_count=EXPECTED_ASSET_COUNT,
        macos_schema=release.adoption_schemas["macos"],
        linux_schema=release.adoption_schemas["linux"],
        combined_schema=release.adoption_schemas["combined"],
        delivery_schema=release.delivery_schema,
        visible_fields=VISIBLE_FIELDS,
        visible_field_bound=VISIBLE_FIELD_BOUND,
        visible_display_lines=VISIBLE_DISPLAY_LINES,
        visible_cram_index=VISIBLE_CRAM_INDEX,
        visible_cram_final=VISIBLE_CRAM_FINAL,
        triage_control_member=TRIAGE_CONTROL_MEMBER,
        triage_checkpoint_member=TRIAGE_CHECKPOINT_MEMBER,
        save_fixture_member=SAVE_FIXTURE_MEMBER,
        mapper_fixture_member=MAPPER_FIXTURE_MEMBER,
        headless_member=HEADLESS_MEMBER,
        desktop_member=DESKTOP_MEMBER,
        checksums_member=adopt_common.CHECKSUMS_MEMBER,
        manifest_member=MANIFEST_MEMBER,
        adoption_record_name=ADOPTION_RECORD_NAMES[version],
        save_checkpoint=SAVE_COMMITTED,
        mapper_checkpoint=MAPPER_COMMITTED,
        scratch_root=SCRATCH_PARENT / release.release_tag,
        sdk_archive=release.archives[V04_KIND_SDK],
        sdk_consumer_dir=SDK_CONSUMER_DIR,
        sdk_diagnostic_member=SDK_DIAGNOSTIC_MEMBER,
        # The combined record keeps each host's adapter state lane: macOS
        # unknown (no libretro_host in the Desktop archive) and Linux save_load
        # explicit on downloaded bytes.
        require_state_lane=True,
    )


def has_region_lanes(spec: adopt_common.AdoptSpec) -> bool:
    return tuple(int(part) for part in spec.version_label.split(".")) >= (0, 12, 0)


def default_download_dir(spec: adopt_common.AdoptSpec) -> Path:
    return spec.scratch_root / "downloaded-release"


def combine_macos_linux(macos: dict, linux: dict, spec: adopt_common.AdoptSpec) -> dict:
    combined = adopt_common.combine_macos_linux(macos, linux, spec)
    if has_region_lanes(spec) and "region" in linux:
        combined["lanes"]["linux"]["region"] = linux["region"]
    return combined


def validate_combined(record, spec: adopt_common.AdoptSpec) -> list[str]:
    problems = adopt_common.validate_combined(record, spec)
    if problems or not has_region_lanes(spec):
        return problems
    linux = record["lanes"]["linux"]
    region = linux.get("region")
    if linux["outcome"] == "pass" and not (
            isinstance(region, dict)
            and region.get("fixture_origin") == COMMITTED_ORIGIN
            and region.get("notice") == "pass"
            and region.get("restore") == "pass"):
        return ["combined-linux-region-not-passed"]
    return []


def expected_save_values(path: Path) -> dict:
    return adopt_common.expected_save(path)


def expected_mapper_values(path: Path) -> dict:
    return adopt_common.expected_mapper(path)


def run_save_route(headless: Path, fixture: Path, workdir: Path, expected: dict) -> dict:
    env = runner_env()
    workdir = Path(workdir)

    def one(label: str, source: Path | None):
        directory = workdir / label
        directory.mkdir(parents=True, exist_ok=True)
        save = directory / "save.gwsave"
        if source is not None:
            shutil.copyfile(source, save)
        dump = directory / "fields"
        dump.mkdir(exist_ok=True)
        result = run_command([headless, fixture, "--fields", FIELDS,
                              "--save-profile", "sram-8k", "--save", save,
                              "--dump-fields", dump, "--peek", PEEK_ADDRESS, "2"], env)
        require(result.returncode == 0,
                f"save run {label} failed: {result.stderr.decode(errors='replace').strip()}")
        capture = dump / f"field-{FINAL_SEQUENCE}.bin"
        require(capture.is_file(), f"save run {label} produced no final field dump")
        observed = {
            "sha256": sha256_file(capture),
            "scope": "downloaded-runner-per-field-dump",
        }
        return {
            "save": save,
            "dump": observed,
            "word": sram_word(save),
            "container_sha256": sha256_file(save),
            "container_size": save.stat().st_size,
        }

    fresh = one("fresh", None)
    continued = one("continued", fresh["save"])
    repeated = one("fresh-repeat", None)

    require_equal("fresh field-7 sha256", fresh["dump"]["sha256"], expected["fresh_sha256"])
    require_equal("continued field-7 sha256", continued["dump"]["sha256"],
                  expected["continued_sha256"])
    require_equal("fresh repeat field-7 sha256", repeated["dump"]["sha256"],
                  expected["fresh_sha256"])
    require_equal("fresh sram word", fresh["word"], expected["sram_words"]["fresh"])
    require_equal("continued sram word", continued["word"], expected["sram_words"]["continued"])
    require_equal("fresh container sha256", fresh["container_sha256"],
                  expected["containers"]["process-a"])
    require_equal("continued container sha256", continued["container_sha256"],
                  expected["containers"]["process-b"])
    require_equal("save container size", fresh["container_size"], expected["container_size"])
    require(fresh["dump"]["sha256"] != continued["dump"]["sha256"],
            "fresh and continued field-7 dumps are equal")

    return {
        "outcome": "pass",
        "fresh_field_sha256": fresh["dump"]["sha256"],
        "continued_field_sha256": continued["dump"]["sha256"],
        "fresh_repeat_field_sha256": repeated["dump"]["sha256"],
        "sram_word": {"fresh": fresh["word"], "continued": continued["word"]},
        "container_sha256": {"fresh": fresh["container_sha256"],
                             "continued": continued["container_sha256"]},
        "container_size": fresh["container_size"],
        "save_size": payload_size(fresh["save"]),
        "inputs": ["--fields", str(FIELDS), "--save-profile", "sram-8k",
                   "--dump-fields", "<scratch>/fields", "--peek", PEEK_ADDRESS, "2"],
    }


def run_mapper_route(headless: Path, desktop: Path, fixture: Path, workdir: Path,
                     expected: dict) -> dict:
    env = runner_env()
    workdir = Path(workdir)

    def headless_page(label: str, fields: int, sequence: int) -> tuple[dict, str]:
        dump = workdir / label
        dump.mkdir(parents=True, exist_ok=True)
        result = run_command([headless, fixture, "--fields", fields, "--mapper", "sega",
                              "--dump-fields", dump, "--peek", PEEK_ADDRESS, "2"], env)
        require(result.returncode == 0,
                f"mapper headless {label} failed: {result.stderr.decode(errors='replace').strip()}")
        hashes = field_hashes(result.stdout.decode(errors="replace"))
        require(sequence in hashes, f"mapper headless {label} emitted no field-{sequence} hash")
        return read_capture(dump, sequence), hashes[sequence]

    page0, page0_hash = headless_page("page0", PAGE0_FIELDS, PAGE0_SEQUENCE)
    page1, page1_hash = headless_page("page1", PAGE1_FIELDS, PAGE1_SEQUENCE)

    require_equal("page-0 field-3 sha256", page0["sha256"], expected["page0"]["sha256"])
    require_equal("page-1 field-11 sha256", page1["sha256"], expected["page1"]["sha256"])
    require_equal("page-0 bottom-left pixel", page0["pixel"], expected["page0"]["pixel"])
    require_equal("page-1 bottom-left pixel", page1["pixel"], expected["page1"]["pixel"])
    require_equal("page-0 field-3 fnv1a64", page0_hash, expected["page0"]["field_hash"])
    require_equal("page-1 field-11 fnv1a64", page1_hash, expected["page1"]["field_hash"])
    require(page0["pixel"] != page1["pixel"], "mapper page pixels are equal")

    desktop_result = run_command([desktop, "--fields", DESKTOP_FIELDS, "--mapper", "sega",
                                 "--print-field-hashes", fixture], env)
    require(desktop_result.returncode == 0,
            "desktop mapper run failed: "
            + desktop_result.stderr.decode(errors="replace").strip())
    hashes = field_hashes(desktop_result.stdout.decode(errors="replace"))
    require(PAGE0_SEQUENCE in hashes and PAGE1_SEQUENCE in hashes,
            "desktop mapper run did not emit field-3 and field-11 hashes")
    require_equal("desktop field-3 fnv1a64", hashes[PAGE0_SEQUENCE],
                  expected["desktop"]["field3_hash"])
    require_equal("desktop field-11 fnv1a64", hashes[PAGE1_SEQUENCE],
                  expected["desktop"]["field11_hash"])

    control_result = run_command([headless, fixture, "--fields", PAGE0_FIELDS,
                                  "--mapper", "none", "--peek", PEEK_ADDRESS, "2"], env)
    control_final = final_record(control_result.stdout.decode(errors="replace"))
    control = {
        "id": "mapper-off",
        "exit": control_result.returncode,
        "unsupported": control_final.get("unsupported"),
        "stop_reason": control_final.get("stop_reason"),
        "fault_address": control_final.get("fault_address"),
        "reached_fields": control_final.get("fields"),
    }
    for key, value in expected["control"].items():
        require_equal(f"mapper-off control {key}", control.get(key), value)
    require_equal("mapper-off control exit", control["exit"], 1)

    return {
        "outcome": "pass",
        "page0": {"field": PAGE0_SEQUENCE, "sha256": page0["sha256"],
                  "pixel": page0["pixel"], "fnv1a64": page0_hash,
                  "width": page0["width"], "height": page0["height"]},
        "page1": {"field": PAGE1_SEQUENCE, "sha256": page1["sha256"],
                  "pixel": page1["pixel"], "fnv1a64": page1_hash,
                  "width": page1["width"], "height": page1["height"]},
        "pages_distinct": True,
        "desktop": {"fields": DESKTOP_FIELDS,
                    "field3_hash": hashes[PAGE0_SEQUENCE],
                    "field11_hash": hashes[PAGE1_SEQUENCE]},
        "control": control,
        "inputs": {"headless": ["--fields", "<4|12>", "--mapper", "sega",
                                "--dump-fields", "<scratch>", "--peek", PEEK_ADDRESS, "2"],
                   "desktop": ["--fields", str(DESKTOP_FIELDS), "--mapper", "sega",
                               "--print-field-hashes", "<fixture>"],
                   "control": ["--fields", str(PAGE0_FIELDS), "--mapper", "none",
                               "--peek", PEEK_ADDRESS, "2"]},
    }


def prove_sdk(spec: adopt_common.AdoptSpec, release: dict, scratch: Path) -> dict:
    """Build and test the downloaded SDK's shipped consumer against the SDK."""
    sdk_extract = scratch / "sdk"
    safe_extract(release["sdk_archive"], sdk_extract)
    sdk_root = sdk_extract / spec.sdk_archive.removesuffix(".tar.gz")
    require(sdk_root.is_dir(), "downloaded SDK root is missing")
    consumer_dir = packaged_path(sdk_root, spec.sdk_consumer_dir)
    consumer_cmake = consumer_dir / "CMakeLists.txt"
    require(consumer_cmake.is_file() and not consumer_cmake.is_symlink(),
            "downloaded SDK has no shipped consumer CMakeLists.txt")
    request = f"find_package(Genewhip {spec.version_label} EXACT CONFIG REQUIRED)"
    require(request in consumer_cmake.read_text(encoding="utf-8"),
            f"downloaded SDK consumer does not request version {spec.version_label}")
    diagnostic = packaged_path(sdk_root, spec.sdk_diagnostic_member)
    require(diagnostic.is_file() and not diagnostic.is_symlink(),
            "downloaded SDK has no diagnostic fixture")
    build_dir = scratch / "sdk-build"
    configure = run_command(
        ["cmake", "-S", consumer_dir, "-B", build_dir,
         f"-DCMAKE_PREFIX_PATH={sdk_root}", f"-DGW_ROM={diagnostic}",
         "-DCMAKE_BUILD_TYPE=Release"], os.environ, timeout=300)
    require(configure.returncode == 0,
            "downloaded SDK consumer configure failed: "
            + configure.stderr.decode(errors="replace").strip())
    build = run_command(["cmake", "--build", build_dir, "--parallel", "2"],
                        os.environ, timeout=600)
    require(build.returncode == 0,
            "downloaded SDK consumer build failed: "
            + build.stderr.decode(errors="replace").strip())
    tests = run_command(["ctest", "--test-dir", build_dir, "--output-on-failure"],
                        os.environ, timeout=600)
    require(tests.returncode == 0,
            "downloaded SDK consumer tests failed: "
            + tests.stderr.decode(errors="replace").strip())
    return {"outcome": "pass", "consumer_request": request,
            "build": "pass", "link": "pass", "tests": "pass"}


def adopt_macos(args, spec: adopt_common.AdoptSpec, release: dict, expected_save: dict,
                expected_mapper: dict) -> dict:
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "macOS arm64 adoption requires a Darwin arm64 host")
    desktop_archive = release["desktop_archive"]
    spec.scratch_root.mkdir(parents=True, exist_ok=True)
    visible = None
    with tempfile.TemporaryDirectory(prefix="genewhip-macos-", dir=spec.scratch_root) as scratch:
        scratch = Path(scratch)
        extract_dir = scratch / "desktop"
        written = safe_extract(desktop_archive, extract_dir)
        require(spec.desktop_prefix in " ".join(written), "archive layout is unexpected")
        archive_root = extract_dir / spec.desktop_prefix
        members = adopt_common.verify_archive_members(archive_root, spec)
        headless = archive_root / spec.headless_member
        desktop = archive_root / spec.desktop_member
        require_inside(headless, archive_root, "headless runner")
        require_inside(desktop, archive_root, "desktop runner")

        checksums = read_json(archive_root / spec.checksums_member)
        require_equal("packaged headless checksum", members["runners"]["headless"]["sha256"],
                      checksums.get(spec.headless_member))
        require_equal("packaged desktop checksum", members["runners"]["desktop"]["sha256"],
                      checksums.get(spec.desktop_member))

        save = run_save_route(headless, packaged_path(archive_root, spec.save_fixture_member),
                              scratch / "save", expected_save)
        mapper = run_mapper_route(headless, desktop,
                                  packaged_path(archive_root, spec.mapper_fixture_member),
                                  scratch / "mapper", expected_mapper)
        if args.visible_checkpoint:
            visible = adopt_common.run_visible_checkpoint(
                headless, packaged_path(archive_root, spec.triage_control_member),
                packaged_path(archive_root, spec.triage_checkpoint_member), spec)
        sdk = prove_sdk(spec, release, scratch)

    record = {
        "schema": spec.macos_schema,
        "outcome": "pass",
        "release_tag": release["release_tag"],
        "source_sha": release["source_sha"],
        "repository": release["repository"],
        "qualification": release["qualification"],
        "publisher": release["publisher"],
        "asset_digests": release["asset_digests"],
        "downloaded_archive": {"name": spec.desktop_archive,
                               "sha256": release["asset_digests"][spec.desktop_archive],
                               "bytes": desktop_archive.stat().st_size},
        "runners": members["runners"],
        "fixtures": members["fixtures"],
        "host": host_class(),
        "save": save,
        "mapper": mapper,
        "sdk": sdk,
        # The adapter state lane needs the libretro_host binary built from exact
        # source, which the downloaded macOS Desktop archive does not ship. The
        # lane is recorded as an explicit unknown, never promoted to pass; the
        # Linux lane proves it on downloaded bytes.
        "state": {"outcome": "unknown",
                  "reason": "downloaded macOS Desktop archive ships no libretro_host "
                            "state lane; the Linux lane proves it on downloaded bytes"},
        "privacy": "repository-relative member names and digests only",
    }
    if visible is not None:
        record["visible_checkpoint"] = visible
    assert_privacy(record)
    return record


def build_libretro_host(source_tree: Path, build_dir: Path) -> Path:
    source_tree, build_dir = Path(source_tree), Path(build_dir)
    configure = run_command(["cmake", "-S", source_tree, "-B", build_dir,
                             "-DBUILD_TESTING=ON", "-DGENEWHIP_BUILD_LIBRETRO=ON",
                             "-DGENEWHIP_BUILD_DESKTOP=OFF",
                             "-DCMAKE_BUILD_TYPE=Release"], os.environ, timeout=300)
    require(configure.returncode == 0,
            "libretro_host configure failed: "
            + configure.stderr.decode(errors="replace").strip())
    build = run_command(["cmake", "--build", build_dir, "--target", "libretro_host",
                         "--parallel", "2"], os.environ, timeout=600)
    require(build.returncode == 0,
            "libretro_host build failed: " + build.stderr.decode(errors="replace").strip())
    host = build_dir / "libretro_host"
    require(host.is_file(), "libretro_host was not produced")
    return host


def run_host_mode(host: Path, mode: str, module: Path, *fixtures: Path) -> dict:
    result = run_command([host, mode, module, *fixtures], os.environ, timeout=120)
    stdout = result.stdout.decode(errors="replace")
    pass_line = next((line for line in stdout.splitlines()
                      if line.startswith("PASS")), None)
    passed = result.returncode == 0 and pass_line is not None
    return {"mode": mode, "exit": result.returncode,
            "pass_line": pass_line,
            "outcome": "pass" if passed else "fail"}


def git_line(source_tree: Path, *arguments: str) -> str:
    """One line of git output from the source checkout, empty when git fails."""
    try:
        result = subprocess.run(["git", "-C", str(source_tree), *arguments],
                                capture_output=True, text=True, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        raise AdoptionError("exact source checkout lookup timed out") from None
    return result.stdout.strip() if result.returncode == 0 else ""


def committed_fixtures(source_tree: Path) -> dict:
    """Digest the region fixtures, refusing any that is not the committed blob."""
    digests = {}
    for member in REGION_FIXTURES:
        path = packaged_path(source_tree, member)
        require(path.is_file() and not path.is_symlink(),
                f"source-tree-fixture-missing:{member}")
        committed = git_line(source_tree, "rev-parse", f"HEAD:{member}")
        require(bool(committed) and committed == git_line(
                    source_tree, "hash-object", "--no-filters", "--", member),
                f"source-tree-fixture-not-committed:{member}")
        digests[member] = sha256_file(path)
    return digests


def adopt_linux(args, spec: adopt_common.AdoptSpec, release: dict) -> dict:
    require(platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"},
            "Linux adoption requires an x86_64 Linux host")
    source_tree = Path(args.source_tree)
    require(source_tree.is_dir(), "exact source checkout is missing")
    require_equal("source checkout revision", git_line(source_tree, "rev-parse", "HEAD"),
                  release["source_sha"])
    # Refuse before the build: a missing region fixture can never become a pass.
    region = committed_fixtures(source_tree) if has_region_lanes(spec) else None

    spec.scratch_root.mkdir(parents=True, exist_ok=True)
    lanes = {}
    module_sha256 = None
    with tempfile.TemporaryDirectory(prefix="genewhip-linux-", dir=spec.scratch_root) as scratch:
        scratch = Path(scratch)
        module_dir = scratch / "module"
        safe_extract(release["linux_archive"], module_dir)
        module = module_dir / spec.linux_module
        require(module.is_file(), "downloaded Linux module is missing")
        module_sha256 = sha256_file(module)
        require_equal("downloaded module sha256", module_sha256,
                      release["linux_qualification"]["module_sha256"])

        fixtures_root = scratch / "fixtures"
        safe_extract(release["desktop_archive"], fixtures_root)
        archive_root = fixtures_root / spec.desktop_prefix
        members = adopt_common.verify_archive_members(archive_root, spec)
        save_fixture = packaged_path(archive_root, spec.save_fixture_member)
        mapper_fixture = packaged_path(archive_root, spec.mapper_fixture_member)
        state_fixture = packaged_path(archive_root, STATE_FIXTURE_MEMBER)
        require(state_fixture.is_file() and not state_fixture.is_symlink(),
                "missing packaged state-stress fixture")
        manifest = read_json(packaged_path(archive_root, spec.manifest_member))
        state_entries = {entry.get("id"): entry.get("sha256")
                         for entry in manifest.get("fixtures", [])
                         if isinstance(entry, dict)}
        require(STATE_FIXTURE_ID in state_entries,
                f"fixture manifest lacks {STATE_FIXTURE_ID}")
        state_sha256 = sha256_file(state_fixture)
        require_equal(f"{STATE_FIXTURE_ID} manifest digest",
                      state_sha256, state_entries[STATE_FIXTURE_ID])
        fixtures = {"source": DOWNLOADED_ORIGIN,
                    "battery_save_sha256": sha256_file(save_fixture),
                    "sega_mapper_sha256": sha256_file(mapper_fixture),
                    "state_stress_sha256": state_sha256}
        require_equal("battery-save fixture digest", fixtures["battery_save_sha256"],
                      members["fixtures"]["battery_save"]["sha256"])
        require_equal("sega-mapper fixture digest", fixtures["sega_mapper_sha256"],
                      members["fixtures"]["sega_mapper"]["sha256"])

        host = build_libretro_host(source_tree, scratch / "host-build")
        lanes["smoke"] = run_host_mode(host, "smoke", module, save_fixture)
        lanes["save_memory"] = run_host_mode(host, "save-memory", module, save_fixture)
        lanes["mapper"] = run_host_mode(host, "mapper", module, mapper_fixture)
        lanes["state"] = run_host_mode(host, "state", module, state_fixture)
        if region is not None:
            for lane in lanes.values():
                lane["fixture_origin"] = DOWNLOADED_ORIGIN
            notice, pal_image, ntsc_image = (packaged_path(source_tree, member)
                                             for member in REGION_FIXTURES)
            lanes["region_notice"] = run_host_mode(host, "region-notice", module,
                                                   notice, pal_image, ntsc_image)
            lanes["region_state"] = run_host_mode(host, "state", module, pal_image)
            for name in REGION_LANES:
                lanes[name]["fixture_origin"] = COMMITTED_ORIGIN

    outcome = "pass" if all(lane["outcome"] == "pass" for lane in lanes.values()) else "fail"
    record = {
        "schema": spec.linux_schema,
        "outcome": outcome,
        "release_tag": release["release_tag"],
        "source_sha": release["source_sha"],
        "repository": release["repository"],
        "qualification": release["qualification"],
        "publisher": release["publisher"],
        "asset_digests": release["asset_digests"],
        "module_sha256": module_sha256,
        "module_archive": {"name": spec.linux_archive,
                           "sha256": release["asset_digests"][spec.linux_archive]},
        "module_qualification": release["linux_qualification"],
        "host_build": {"target": "libretro_host",
                       "source_revision": release["source_sha"],
                       "source_state": "exact-checkout"},
        "fixtures": fixtures,
        "host": f"Linux {platform.machine().lower()}",
        "lanes": lanes,
        "save": {"save_size": PAYLOAD_SIZE, "continuation": "pass"
                 if lanes["save_memory"]["outcome"] == "pass" else "fail",
                 "asserted_by": "libretro_host save-memory mode (exactly 8192 bytes)"},
        "mapper": {"pages_distinct": lanes["mapper"]["outcome"] == "pass",
                   "asserted_by": "libretro_host mapper mode (two distinct page colors)"},
        "state": {"save_load": "pass" if lanes["state"]["outcome"] == "pass" else "fail",
                  "asserted_by": "libretro_host state mode on the downloaded "
                                 "state-stress fixture"},
        "inputs": {"smoke": ["libretro_host", "smoke", "<module>", "<battery-save-fixture>"],
                   "save_memory": ["libretro_host", "save-memory", "<module>",
                                   "<battery-save-fixture>"],
                   "mapper": ["libretro_host", "mapper", "<module>", "<mapper-fixture>"],
                   "state": ["libretro_host", "state", "<module>", "<state-stress-fixture>"]},
        "adoption_workflow": workflow_identity(),
        "privacy": "repository-relative member names and digests only",
    }
    if region is not None:
        record["region"] = {
            "fixture_origin": COMMITTED_ORIGIN,
            "notice": lanes["region_notice"]["outcome"],
            "restore": lanes["region_state"]["outcome"],
            "asserted_by": "libretro_host region-notice mode and state mode on the "
                           "region-E image",
            "fixtures": region,
        }
        record["inputs"]["region_notice"] = ["libretro_host", "region-notice", "<module>",
                                             *REGION_FIXTURES]
        record["inputs"]["region_state"] = ["libretro_host", "state", "<module>",
                                            REGION_FIXTURES[1]]
    assert_privacy(record)
    return record


def workflow_identity() -> dict:
    run_id = os.environ.get("GITHUB_RUN_ID")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    observed = os.environ.get("GITHUB_WORKFLOW_REF") or ""
    expected = f"{REPOSITORY}/.github/workflows/libretro-adoption.yml@refs/heads/main"
    return {"workflow": ".github/workflows/libretro-adoption.yml" if observed == expected else None,
            "ref": "refs/heads/main" if observed == expected else None,
            "run_id": run_id if run_id and run_id.isdigit() else None,
            "run_attempt": attempt if attempt and attempt.isdigit() else None}


def linux_blocked_record(spec: adopt_common.AdoptSpec, release: dict, reason: str,
                         run_id, run_attempt) -> dict:
    names = ["smoke", "save_memory", "mapper", "state"]
    if has_region_lanes(spec):
        names += REGION_LANES
    record = {
        "schema": spec.linux_schema,
        "outcome": "fail",
        "release_tag": release["release_tag"],
        "source_sha": release["source_sha"],
        "repository": REPOSITORY,
        "asset_digests": release["asset_digests"],
        "host": "Linux x86_64",
        "host_observed": False,
        "blocker": reason,
        "lanes": {name: {"outcome": "unknown"} for name in names},
        "save": {"save_size": None, "continuation": "unknown"},
        "mapper": {"pages_distinct": None},
        "state": {"save_load": "unknown"},
        "adoption_workflow": {"workflow": None, "ref": None,
                              "run_id": run_id, "run_attempt": run_attempt},
        "privacy": "repository-relative member names and digests only",
    }
    if has_region_lanes(spec):
        record["region"] = {"fixture_origin": COMMITTED_ORIGIN,
                            "notice": "unknown", "restore": "unknown"}
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", required=True, choices=SUPPORTED_VERSIONS,
                        help="release whose downloaded assets are adopted")
    parser.add_argument("--macos", nargs="?", const=True, default=None,
                        help="adopt the macOS archive, or (with --combine) the macOS record")
    parser.add_argument("--linux", nargs="?", const=True, default=None,
                        help="adopt the Linux core, or (with --combine) the Linux record")
    parser.add_argument("--linux-blocked", action="store_true")
    parser.add_argument("--combine", action="store_true")
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--visible-checkpoint", action="store_true",
                        help="exercise the declared visible checkpoint from the extracted control")
    parser.add_argument("--release-evidence", type=Path,
                        help="verified download record; required to run downloaded bytes")
    parser.add_argument("--download-dir", type=Path,
                        help="default: build/release-verify/<tag>/downloaded-release")
    parser.add_argument("--source-tree", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--macos-record", type=Path)
    parser.add_argument("--linux-record", type=Path)
    parser.add_argument("--evidence", type=Path)
    # No release record is updated unless passed explicitly: --combine must not
    # promote a lane into a record it was not given.
    parser.add_argument("--release-record", type=Path, default=None)
    parser.add_argument("--blocker")
    parser.add_argument("--run-id")
    parser.add_argument("--run-attempt")
    parser.add_argument("--save-checkpoint", type=Path, default=SAVE_COMMITTED)
    parser.add_argument("--mapper-checkpoint", type=Path, default=MAPPER_COMMITTED)
    args = parser.parse_args()

    modes = []
    # --validate inspects an existing combined record, so it takes precedence
    # when both flags are passed (``--combine --validate --evidence <path>``
    # validates that record). A bare ``--combine`` still writes one.
    if args.validate:
        modes.append("validate")
    elif args.combine:
        modes.append("combine")
    if args.linux_blocked:
        modes.append("linux-blocked")
    if args.macos and not args.combine:
        modes.append("macos")
    if args.linux and not args.combine:
        modes.append("linux")
    if len(modes) != 1:
        parser.error("select exactly one of --macos, --linux, --linux-blocked, "
                     "--combine or --validate")
    mode = modes[0]
    if mode in {"macos", "linux", "linux-blocked"} and args.release_evidence is None:
        parser.error(f"--{mode} requires --release-evidence")

    try:
        spec = adopt_spec(args.version)
        if mode == "validate":
            require(args.evidence is not None, "--validate requires --evidence")
            problems = validate_combined(read_json(args.evidence), spec)
            require(not problems, problems[0] if problems else "combined record invalid")
            print(f"valid combined adoption record: {display(args.evidence)}")
            return 0

        if mode == "combine":
            macos_path = Path(args.macos) if isinstance(args.macos, str) else args.macos_record
            linux_path = Path(args.linux) if isinstance(args.linux, str) else args.linux_record
            require(macos_path is not None and linux_path is not None,
                    "--combine requires the macOS and Linux records")
            combined = combine_macos_linux(read_json(macos_path), read_json(linux_path), spec)
            problems = validate_combined(combined, spec)
            require(not problems, problems[0] if problems else "combined record invalid")
            require(args.out is not None, "--combine requires --out")
            write_json(args.out, combined)
            if args.release_record is not None:
                adopt_common.update_release_record(args.release_record, combined, spec)
            print(f"wrote combined adoption: {display(args.out)} "
                  f"(adoption {combined['adoption_outcome']}, "
                  f"macos {combined['lanes']['macos']['outcome']}, "
                  f"linux {combined['lanes']['linux']['outcome']})")
            return 0

        release = adopt_common.load_release_record(args.release_evidence, spec)
        download_dir = args.download_dir or default_download_dir(spec)
        verified = adopt_common.verify_release(release, download_dir, spec)

        if mode == "macos":
            require(args.out is not None, "--macos requires --out")
            record = adopt_macos(args, spec, verified,
                                 expected_save_values(args.save_checkpoint),
                                 expected_mapper_values(args.mapper_checkpoint))
            write_json(args.out, record)
            print(f"wrote macOS adoption: {display(args.out)}")
            print(f"continued field-7 sha256: {record['save']['continued_field_sha256']}")
            print(f"page-0 pixel 0x{record['mapper']['page0']['pixel']:06x} "
                  f"page-1 pixel 0x{record['mapper']['page1']['pixel']:06x}")
            return 0

        if mode == "linux":
            require(args.out is not None, "--linux requires --out")
            require(args.source_tree is not None, "--linux requires --source-tree")
            record = adopt_linux(args, spec, verified)
            write_json(args.out, record)
            print(f"wrote Linux adoption: {display(args.out)}")
            if record["outcome"] != "pass":
                print("Linux adoption did not pass; a lane is visible as failed", file=sys.stderr)
                return 1
            print(f"downloaded module sha256: {record['module_sha256']}")
            return 0

        require(args.out is not None, "--linux-blocked requires --out")
        require(args.blocker, "--linux-blocked requires --blocker")
        run_attempt = int(args.run_attempt) if args.run_attempt and str(
            args.run_attempt).isdigit() else None
        record = linux_blocked_record(spec, verified, args.blocker, args.run_id, run_attempt)
        assert_privacy(record)
        write_json(args.out, record)
        print(f"wrote visible blocked Linux lane: {display(args.out)}", file=sys.stderr)
        return 1
    except AdoptionError as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
