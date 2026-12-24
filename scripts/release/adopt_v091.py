#!/usr/bin/env python3
"""Adopt the published v0.9.1 corrective downloaded assets without rebuilding them.

Modes:
  --macos         run the downloaded macOS Desktop archive through the Phase 10
                  save-continuation and Phase 11 mapper checkpoints, and prove
                  the downloaded SDK's shipped consumer configures, builds,
                  links and passes its CTest suite.
  --linux         build only ``libretro_host`` from an exact source checkout and
                  run the downloaded Linux core through its smoke, save-memory,
                  mapper and state modes (hosted Linux lane). The state lane
                  runs against the ``state-stress`` fixture shipped in the
                  downloaded Desktop archive.
  --linux-blocked record a visible failed Linux lane with the exact blocker when
                  the hosted lane cannot run.
  --combine       merge the macOS and Linux records into one per-host record,
                  keeping each lane separate and never promoting a non-pass.
  --validate      validate a combined record's shape, lane separation and the
                  no-promotion rule.

The shared helpers live in ``adopt_common``; this module keeps only the v0.9
declaration, the route logic and its CLI. The route bodies are the v0.9 bodies
with the v0.9.1 spec substituted; v0.9.1 is a corrective release with an
identical package shape.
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
    # Deliberate re-export: the adoption contract imports this name from here.
    LINUX_QUALIFICATION_SCHEMA,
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

RELEASE_TAG = "v0.9.1"
REPOSITORY = "szTheory/genewhip"
DESKTOP_ARCHIVE = "genewhip-0.9.1-playable-preview-macos-arm64.tar.gz"
DESKTOP_PREFIX = "genewhip-0.9.1-playable-preview-macos-arm64"
LINUX_ARCHIVE = "genewhip-0.9.1-linux-x86_64-libretro.tar.gz"
LINUX_QUALIFICATION = LINUX_ARCHIVE + ".qualification.json"
SDK_ARCHIVE = "genewhip-0.9.1-sdk-diagnostic-darwin-arm64.tar.gz"
SDK_PREFIX = "genewhip-0.9.1-sdk-diagnostic-darwin-arm64"
SDK_CONSUMER_DIR = "share/genewhip/consumer"
SDK_DIAGNOSTIC_MEMBER = "share/genewhip/diagnostic.bin"
# The adapter state lane runs against the admitted state-stress fixture shipped
# in the downloaded Desktop archive, verified by digest against that archive's
# own manifest before the host executes it.
STATE_FIXTURE_MEMBER = "share/genewhip/fixtures/state-stress/state-stress.bin"
STATE_FIXTURE_ID = "genewhip-state-stress-v1"
EXPECTED_ASSET_COUNT = 11

SAVE_COMMITTED = ROOT / "evidence" / "phase10-save-checkpoint.json"
MAPPER_COMMITTED = ROOT / "evidence" / "sega-mapper-checkpoint.json"

V091_ADOPT = adopt_common.AdoptSpec(
    release_tag=RELEASE_TAG,
    repository=REPOSITORY,
    desktop_archive=DESKTOP_ARCHIVE,
    desktop_prefix=DESKTOP_PREFIX,
    linux_archive=LINUX_ARCHIVE,
    linux_qualification=LINUX_QUALIFICATION,
    linux_module=LINUX_MODULE,
    expected_asset_count=EXPECTED_ASSET_COUNT,
    macos_schema="genewhip-v091-adoption-macos-v1",
    linux_schema="genewhip-v091-adoption-linux-v1",
    combined_schema="genewhip-v091-adoption-v1",
    delivery_schema="genewhip-v09-delivery-v1",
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
    checksums_member="checksums.json",
    manifest_member=MANIFEST_MEMBER,
    adoption_record_name="phase48-v091-adoption.json",
    save_checkpoint=SAVE_COMMITTED,
    mapper_checkpoint=MAPPER_COMMITTED,
    scratch_root=ROOT / "build" / "phase48",
    sdk_archive=SDK_ARCHIVE,
    sdk_consumer_dir=SDK_CONSUMER_DIR,
    sdk_diagnostic_member=SDK_DIAGNOSTIC_MEMBER,
    # The combined v0.9.1 record must keep each host's adapter state lane:
    # macOS unknown (no libretro_host in the Desktop archive) and Linux
    # save_load explicit on downloaded bytes.
    require_state_lane=True,
)


def load_release_record(path: Path) -> dict:
    return adopt_common.load_release_record(path, V091_ADOPT)


def validate_release_record(record) -> list[str]:
    return adopt_common.validate_release_record(record, V091_ADOPT)


def resolve_asset(record: dict, download_dir: Path, name: str) -> Path:
    return adopt_common.resolve_asset(record, download_dir, V091_ADOPT, name)


def verify_linux_qualification(record: dict, path: Path) -> dict:
    return adopt_common.verify_linux_qualification(record, path, V091_ADOPT)


def verify_release(record: dict, download_dir: Path) -> dict:
    return adopt_common.verify_release(record, download_dir, V091_ADOPT)


def verify_archive_members(archive_root: Path) -> dict:
    return adopt_common.verify_archive_members(archive_root, V091_ADOPT)


def visible_transition_in_bound(transition) -> bool:
    return adopt_common.visible_transition_in_bound(transition, V091_ADOPT)


def evaluate_visible_checkpoint(stdout: str, exit_code: int) -> dict:
    return adopt_common.evaluate_visible_checkpoint(stdout, exit_code, V091_ADOPT)


def run_visible_checkpoint(headless: Path, control: Path, checkpoint: Path) -> dict:
    return adopt_common.run_visible_checkpoint(headless, control, checkpoint, V091_ADOPT)


def combine_macos_linux(macos: dict, linux: dict) -> dict:
    return adopt_common.combine_macos_linux(macos, linux, V091_ADOPT)


def validate_combined(record) -> list[str]:
    return adopt_common.validate_combined(record, V091_ADOPT)


def update_release_record(path: Path, combined: dict) -> dict:
    return adopt_common.update_release_record(path, combined, V091_ADOPT)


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


def prove_sdk(release: dict, scratch: Path) -> dict:
    """Build and test the downloaded SDK's shipped consumer against the SDK."""
    sdk_archive = release["sdk_archive"]
    sdk_extract = scratch / "sdk"
    safe_extract(sdk_archive, sdk_extract)
    sdk_root = sdk_extract / SDK_PREFIX
    require(sdk_root.is_dir(), "downloaded SDK root is missing")
    consumer_dir = packaged_path(sdk_root, SDK_CONSUMER_DIR)
    consumer_cmake = consumer_dir / "CMakeLists.txt"
    require(consumer_cmake.is_file() and not consumer_cmake.is_symlink(),
            "downloaded SDK has no shipped consumer CMakeLists.txt")
    diagnostic = packaged_path(sdk_root, SDK_DIAGNOSTIC_MEMBER)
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
    return {"outcome": "pass",
            "consumer_request": "find_package(Genewhip 0.9.1 EXACT CONFIG REQUIRED)",
            "build": "pass", "link": "pass", "tests": "pass"}


def adopt_macos(args, release: dict, expected_save_values: dict,
                expected_mapper_values: dict) -> dict:
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "macOS arm64 adoption requires a Darwin arm64 host")
    desktop_archive = release["desktop_archive"]
    temp_root = V091_ADOPT.scratch_root
    temp_root.mkdir(parents=True, exist_ok=True)
    visible = None
    sdk = None
    with tempfile.TemporaryDirectory(prefix="genewhip-v091-macos-", dir=temp_root) as scratch:
        scratch = Path(scratch)
        extract_dir = scratch / "desktop"
        written = safe_extract(desktop_archive, extract_dir)
        require(DESKTOP_PREFIX in " ".join(written), "archive layout is unexpected")
        archive_root = extract_dir / DESKTOP_PREFIX
        members = verify_archive_members(archive_root)
        headless = archive_root / HEADLESS_MEMBER
        desktop = archive_root / DESKTOP_MEMBER
        require_inside(headless, archive_root, "headless runner")
        require_inside(desktop, archive_root, "desktop runner")

        checksums = read_json(archive_root / V091_ADOPT.checksums_member)
        require_equal("packaged headless checksum", members["runners"]["headless"]["sha256"],
                      checksums.get(HEADLESS_MEMBER))
        require_equal("packaged desktop checksum", members["runners"]["desktop"]["sha256"],
                      checksums.get(DESKTOP_MEMBER))

        save = run_save_route(headless, packaged_path(archive_root, SAVE_FIXTURE_MEMBER),
                              scratch / "save", expected_save_values)
        mapper = run_mapper_route(headless, desktop,
                                  packaged_path(archive_root, MAPPER_FIXTURE_MEMBER),
                                  scratch / "mapper", expected_mapper_values)
        if getattr(args, "visible_checkpoint", False):
            visible = run_visible_checkpoint(
                headless, packaged_path(archive_root, TRIAGE_CONTROL_MEMBER),
                packaged_path(archive_root, TRIAGE_CHECKPOINT_MEMBER))
        sdk = prove_sdk(release, scratch)

    record = {
        "schema": V091_ADOPT.macos_schema,
        "outcome": "pass",
        "release_tag": release["release_tag"],
        "source_sha": release["source_sha"],
        "repository": release["repository"],
        "qualification": release["qualification"],
        "publisher": release["publisher"],
        "asset_digests": release["asset_digests"],
        "downloaded_archive": {"name": DESKTOP_ARCHIVE,
                               "sha256": release["asset_digests"][DESKTOP_ARCHIVE],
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


def run_host_mode(host: Path, mode: str, module: Path, fixture: Path) -> dict:
    result = run_command([host, mode, module, fixture], os.environ, timeout=120)
    stdout = result.stdout.decode(errors="replace")
    pass_line = next((line for line in stdout.splitlines()
                      if line.startswith("PASS")), None)
    passed = result.returncode == 0 and pass_line is not None
    return {"mode": mode, "exit": result.returncode,
            "pass_line": pass_line,
            "outcome": "pass" if passed else "fail"}


def adopt_linux(args, release: dict) -> dict:
    require(platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"},
            "Linux adoption requires an x86_64 Linux host")
    source_tree = Path(args.source_tree)
    require(source_tree.is_dir(), "exact source checkout is missing")
    try:
        revision = subprocess.run(["git", "-C", str(source_tree), "rev-parse", "HEAD"],
                                  capture_output=True, text=True, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        raise AdoptionError("exact source checkout revision lookup timed out") from None
    source_revision = revision.stdout.strip()
    require_equal("source checkout revision", source_revision, release["source_sha"])

    temp_root = V091_ADOPT.scratch_root
    temp_root.mkdir(parents=True, exist_ok=True)
    lanes = {}
    module_sha256 = None
    with tempfile.TemporaryDirectory(prefix="genewhip-v091-linux-", dir=temp_root) as scratch:
        scratch = Path(scratch)
        module_dir = scratch / "module"
        safe_extract(release["linux_archive"], module_dir)
        module = module_dir / LINUX_MODULE
        require(module.is_file(), "downloaded Linux module is missing")
        module_sha256 = sha256_file(module)
        require_equal("downloaded module sha256", module_sha256,
                      release["linux_qualification"]["module_sha256"])

        fixtures_root = scratch / "fixtures"
        safe_extract(release["desktop_archive"], fixtures_root)
        archive_root = fixtures_root / DESKTOP_PREFIX
        members = verify_archive_members(archive_root)
        save_fixture = packaged_path(archive_root, SAVE_FIXTURE_MEMBER)
        mapper_fixture = packaged_path(archive_root, MAPPER_FIXTURE_MEMBER)
        state_fixture = packaged_path(archive_root, STATE_FIXTURE_MEMBER)
        require(state_fixture.is_file() and not state_fixture.is_symlink(),
                "missing packaged state-stress fixture")
        manifest = read_json(packaged_path(archive_root, V091_ADOPT.manifest_member))
        state_entries = {entry.get("id"): entry.get("sha256")
                         for entry in manifest.get("fixtures", [])
                         if isinstance(entry, dict)}
        require(STATE_FIXTURE_ID in state_entries,
                f"fixture manifest lacks {STATE_FIXTURE_ID}")
        state_sha256 = sha256_file(state_fixture)
        require_equal(f"{STATE_FIXTURE_ID} manifest digest",
                      state_sha256, state_entries[STATE_FIXTURE_ID])
        fixtures = {"source": "downloaded-desktop-archive",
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

    outcome = "pass" if all(lane["outcome"] == "pass" for lane in lanes.values()) else "fail"
    record = {
        "schema": V091_ADOPT.linux_schema,
        "outcome": outcome,
        "release_tag": release["release_tag"],
        "source_sha": release["source_sha"],
        "repository": release["repository"],
        "qualification": release["qualification"],
        "publisher": release["publisher"],
        "asset_digests": release["asset_digests"],
        "module_sha256": module_sha256,
        "module_archive": {"name": LINUX_ARCHIVE,
                           "sha256": release["asset_digests"][LINUX_ARCHIVE]},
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


def linux_blocked_record(release: dict, reason: str, run_id, run_attempt) -> dict:
    return {
        "schema": V091_ADOPT.linux_schema,
        "outcome": "fail",
        "release_tag": release["release_tag"] if release else RELEASE_TAG,
        "source_sha": release["source_sha"] if release else None,
        "repository": REPOSITORY,
        "asset_digests": release["asset_digests"] if release else {},
        "host": "Linux x86_64",
        "host_observed": False,
        "blocker": reason,
        "lanes": {"smoke": {"outcome": "unknown"}, "save_memory": {"outcome": "unknown"},
                  "mapper": {"outcome": "unknown"}, "state": {"outcome": "unknown"}},
        "save": {"save_size": None, "continuation": "unknown"},
        "mapper": {"pages_distinct": None},
        "state": {"save_load": "unknown"},
        "adoption_workflow": {"workflow": None, "ref": None,
                              "run_id": run_id, "run_attempt": run_attempt},
        "privacy": "repository-relative member names and digests only",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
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
                        default=ROOT / "evidence" / "phase48-v091-release.json")
    parser.add_argument("--download-dir", type=Path,
                        default=ROOT / "build" / "phase48" / "v091-downloaded-release")
    parser.add_argument("--source-tree", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--macos-record", type=Path)
    parser.add_argument("--linux-record", type=Path)
    parser.add_argument("--evidence", type=Path)
    # Unlike adopt_v07.py, no release record is updated unless passed explicitly:
    # --combine must not promote a lane into a record it was not given.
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

    try:
        if mode == "validate":
            require(args.evidence is not None, "--validate requires --evidence")
            problems = validate_combined(read_json(args.evidence))
            require(not problems, problems[0] if problems else "combined record invalid")
            print(f"valid combined adoption record: {display(args.evidence)}")
            return 0

        if mode == "combine":
            macos_path = Path(args.macos) if isinstance(args.macos, str) else args.macos_record
            linux_path = Path(args.linux) if isinstance(args.linux, str) else args.linux_record
            require(macos_path is not None and linux_path is not None,
                    "--combine requires the macOS and Linux records")
            combined = combine_macos_linux(read_json(macos_path), read_json(linux_path))
            problems = validate_combined(combined)
            require(not problems, problems[0] if problems else "combined record invalid")
            require(args.out is not None, "--combine requires --out")
            write_json(args.out, combined)
            if args.release_record is not None:
                update_release_record(args.release_record, combined)
            print(f"wrote combined adoption: {display(args.out)} "
                  f"(adoption {combined['adoption_outcome']}, "
                  f"macos {combined['lanes']['macos']['outcome']}, "
                  f"linux {combined['lanes']['linux']['outcome']})")
            return 0

        release = load_release_record(args.release_evidence)
        verified = verify_release(release, args.download_dir)

        if mode == "macos":
            require(args.out is not None, "--macos requires --out")
            record = adopt_macos(args, verified, expected_save_values(args.save_checkpoint),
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
            record = adopt_linux(args, verified)
            write_json(args.out, record)
            print(f"wrote Linux adoption: {display(args.out)}")
            if record["outcome"] != "pass":
                print("Linux adoption did not pass; a lane is visible as failed", file=sys.stderr)
                return 1
            print(f"downloaded module sha256: {record['module_sha256']}")
            return 0

        if mode == "linux-blocked":
            require(args.out is not None, "--linux-blocked requires --out")
            require(args.blocker, "--linux-blocked requires --blocker")
            run_attempt = int(args.run_attempt) if args.run_attempt and str(
                args.run_attempt).isdigit() else None
            record = linux_blocked_record(verified, args.blocker, args.run_id, run_attempt)
            assert_privacy(record)
            write_json(args.out, record)
            print(f"wrote visible blocked Linux lane: {display(args.out)}", file=sys.stderr)
            return 1
    except AdoptionError as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        return 1

    parser.error("no mode selected")
    return 2


if __name__ == "__main__":
    sys.exit(main())
