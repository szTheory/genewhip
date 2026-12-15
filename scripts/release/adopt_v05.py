#!/usr/bin/env python3
"""Adopt the published v0.5.0 downloaded assets without rebuilding them.

Modes:
  --macos         run the downloaded macOS Desktop archive through the Phase 10
                  save-continuation and Phase 11 mapper checkpoints.
  --linux         build only ``libretro_host`` from an exact source checkout and
                  run the downloaded Linux core through its smoke, save-memory
                  and mapper modes (hosted Linux lane).
  --linux-blocked record a visible failed Linux lane with the exact blocker when
                  the hosted lane cannot run.
  --combine       merge the macOS and Linux records into one per-host record,
                  keeping each lane separate and never promoting a non-pass.
  --validate      validate a combined record's shape, lane separation and the
                  no-promotion rule.

The script treats every downloaded archive as untrusted data: it re-checks the
SHA-256 against ``evidence/phase20-release.json``, extracts with a no-follow,
size-bounded tar reader, and executes only the extracted release bytes. It never
invokes CMake, a compiler or the local build tree to produce a runner. Records
carry repository-relative member names and digests only: no save or ROM bytes,
home paths, emails or raw captures.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]

RELEASE_TAG = "v0.5.0"
REPOSITORY = "szTheory/genewhip"
DESKTOP_ARCHIVE = "genewhip-0.5.0-playable-preview-macos-arm64.tar.gz"
DESKTOP_PREFIX = "genewhip-0.5.0-playable-preview-macos-arm64"
LINUX_ARCHIVE = "genewhip-0.5.0-linux-x86_64-libretro.tar.gz"
LINUX_QUALIFICATION = LINUX_ARCHIVE + ".qualification.json"
LINUX_QUALIFICATION_SCHEMA = "genewhip-libretro-qualification-v1"
LINUX_MODULE = "genewhip_libretro.so"
EXPECTED_ASSET_COUNT = 11
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_MEMBERS = 4096

FIELDS = 8
FINAL_SEQUENCE = FIELDS - 1
HEADER_SIZE = 36
PAYLOAD_SIZE = 8192
CONTAINER_SIZE = HEADER_SIZE + PAYLOAD_SIZE
PEEK_ADDRESS = "0x00FF0010"

PAGE0_FIELDS = 4
PAGE1_FIELDS = 12
DESKTOP_FIELDS = 16
PAGE0_SEQUENCE = 3
PAGE1_SEQUENCE = 11
EXPECTED_CONTROL = {"unsupported": 1, "stop_reason": 3, "fault_address": 10563827}

HEADLESS_MEMBER = "bin/gw_headless"
DESKTOP_MEMBER = "bin/genewhip-desktop"
SAVE_FIXTURE_MEMBER = "share/genewhip/fixtures/battery-save-v1/save.bin"
MAPPER_FIXTURE_MEMBER = "share/genewhip/fixtures/sega-mapper-v1/mapper.bin"
MANIFEST_MEMBER = "share/genewhip/manifest.json"
CHECKSUMS_MEMBER = "checksums.json"
TRIAGE_CONTROL_MEMBER = "share/genewhip/fixtures/triage-controls/control.bin"
TRIAGE_CHECKPOINT_MEMBER = "share/genewhip/fixtures/triage-controls/checkpoint.json"

VISIBLE_FIELDS = 64
VISIBLE_FIELD_BOUND = 32
VISIBLE_DISPLAY_LINES = 224
VISIBLE_CRAM_INDEX = 1
VISIBLE_CRAM_FINAL = 0x0E00

SAVE_COMMITTED = ROOT / "evidence" / "phase10-save-checkpoint.json"
MAPPER_COMMITTED = ROOT / "evidence" / "sega-mapper-checkpoint.json"

PRIVATE_PATTERNS = ("/Users/", "/home/", "/private/", "/tmp/", "\\", "@")


class AdoptionError(RuntimeError):
    """A fail-closed adoption condition with a visible, sanitized reason."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise AdoptionError(f"cannot read {display(path)}: {error}") from None


def write_json(path: Path, value) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def display(path: Path) -> str:
    """Repository-relative display path when the target is under the root."""
    path = Path(path)
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except (ValueError, OSError):
        return path.as_posix()


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise AdoptionError(reason)


def require_equal(label: str, observed, expected) -> None:
    if observed != expected:
        raise AdoptionError(f"{label} mismatch: observed {observed!r}, expected {expected!r}")


def load_release_record(path: Path) -> dict:
    record = read_json(path)
    problems = validate_release_record(record)
    if problems:
        raise AdoptionError(problems[0])
    return record


def validate_release_record(record) -> list[str]:
    """Validate the verified-download release record shape before execution."""
    if not isinstance(record, dict) or record.get("schema") != "genewhip-v05-delivery-v1":
        return ["release-record-schema-invalid"]
    if record.get("outcome") != "qualified":
        return ["release-record-outcome-not-qualified"]
    if record.get("downloaded_bytes") != "verified":
        return ["release-record-downloaded-bytes-not-verified"]
    if record.get("release_tag") != RELEASE_TAG or record.get("version") != "0.5.0":
        return ["release-record-version-invalid"]
    if not isinstance(record.get("source_sha"), str) or not re.fullmatch(
            r"[0-9a-f]{40}", record["source_sha"]):
        return ["release-record-source-invalid"]
    digests = record.get("asset_digests")
    if not isinstance(digests, dict) or len(digests) != EXPECTED_ASSET_COUNT:
        return ["release-record-asset-roster-invalid"]
    if any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
           for value in digests.values()):
        return ["release-record-asset-digest-invalid"]
    for name in (DESKTOP_ARCHIVE, LINUX_ARCHIVE, "inventory.json", "SHA256SUMS"):
        if name not in digests:
            return [f"release-record-missing-asset:{name}"]
    return []


def resolve_asset(record: dict, download_dir: Path, name: str) -> Path:
    """Locate a downloaded asset and re-check its digest against the record."""
    path = Path(download_dir) / name
    require(path.is_file() and not path.is_symlink(), f"downloaded asset missing: {name}")
    require(path.stat().st_size <= MAX_ARCHIVE_BYTES, f"downloaded asset too large: {name}")
    require_equal(f"{name} sha256", sha256_file(path), record["asset_digests"][name])
    return path


def verify_linux_qualification(record: dict, path: Path) -> dict:
    """Bind the Linux module digest to the downloaded qualification manifest."""
    manifest = read_json(path)
    require(manifest.get("schema") == LINUX_QUALIFICATION_SCHEMA,
            "linux qualification schema is unexpected")
    require_equal("linux qualification archive", manifest.get("archive_sha256"),
                  record["asset_digests"][LINUX_ARCHIVE])
    require_equal("linux qualification source", manifest.get("source_revision"),
                  record["source_sha"])
    require_equal("linux qualification version", manifest.get("version"), "0.5.0")
    require_equal("linux qualification outcome", manifest.get("outcome"), "pass")
    members = {entry.get("name"): entry.get("sha256")
               for entry in manifest.get("members", []) if isinstance(entry, dict)}
    module_sha256 = members.get(LINUX_MODULE)
    require(isinstance(module_sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", module_sha256) is not None,
            "linux qualification lacks the module digest")
    return {
        "name": LINUX_QUALIFICATION,
        "sha256": sha256_file(path),
        "archive_sha256": manifest["archive_sha256"],
        "source_revision": manifest["source_revision"],
        "module_sha256": module_sha256,
    }


def verify_release(record: dict, download_dir: Path) -> dict:
    desktop = resolve_asset(record, download_dir, DESKTOP_ARCHIVE)
    linux = resolve_asset(record, download_dir, LINUX_ARCHIVE)
    qualification = resolve_asset(record, download_dir, LINUX_QUALIFICATION)
    return {
        "release_tag": record["release_tag"],
        "source_sha": record["source_sha"],
        "repository": record.get("repository", REPOSITORY),
        "qualification": record.get("qualification"),
        "publisher": record.get("publisher"),
        "asset_digests": dict(record["asset_digests"]),
        "desktop_archive": desktop,
        "linux_archive": linux,
        "linux_qualification": verify_linux_qualification(record, qualification),
    }


def safe_extract(archive: Path, destination: Path) -> list[str]:
    """Extract a gzip tar with no-follow, path and size bounds.

    Rejects absolute paths, parent traversal, links and devices. Returns the
    relative member names that were written.
    """
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    written: list[str] = []
    total = 0
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        require(len(members) <= MAX_MEMBERS, "archive member count exceeds bound")
        for member in members:
            name = member.name
            pure = PurePosixPath(name)
            require(not pure.is_absolute(), f"archive member is absolute: {name}")
            require(".." not in pure.parts, f"archive member escapes root: {name}")
            require(not member.issym() and not member.islnk(),
                    f"archive member is a link: {name}")
            require(member.isdir() or member.isreg(),
                    f"archive member is not a regular file or directory: {name}")
            target = (root / pure).resolve()
            require(target == root or root in target.parents,
                    f"archive member escapes root: {name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, 0o755)
                continue
            require(member.size <= MAX_MEMBER_BYTES, f"archive member too large: {name}")
            total += member.size
            require(total <= MAX_TOTAL_BYTES, "archive total size exceeds bound")
            target.parent.mkdir(parents=True, exist_ok=True)
            stream = bundle.extractfile(member)
            require(stream is not None, f"archive member has no data: {name}")
            remaining = member.size
            with open(target, "wb") as output:
                while remaining > 0:
                    block = stream.read(min(65536, remaining))
                    require(bool(block), f"archive member truncated: {name}")
                    output.write(block)
                    remaining -= len(block)
            os.chmod(target, member.mode & 0o777)
            written.append(pure.as_posix())
    return written


def packaged_path(root: Path, member: str) -> Path:
    return Path(root) / member


def verify_archive_members(archive_root: Path) -> dict:
    """Check the extracted runners are regular executable files and fixtures match."""
    archive_root = Path(archive_root)
    runners = {}
    for label, member in (("headless", HEADLESS_MEMBER), ("desktop", DESKTOP_MEMBER)):
        path = packaged_path(archive_root, member)
        require(path.is_file() and not path.is_symlink(), f"missing packaged {label} runner")
        require(os.access(path, os.X_OK), f"packaged {label} runner is not executable")
        runners[label] = {"member": member, "sha256": sha256_file(path)}
    fixtures = {}
    for label, member, fixture_id in (
            ("battery_save", SAVE_FIXTURE_MEMBER, "genewhip-battery-save-v1"),
            ("sega_mapper", MAPPER_FIXTURE_MEMBER, "genewhip-sega-mapper-v1")):
        path = packaged_path(archive_root, member)
        require(path.is_file() and not path.is_symlink(), f"missing packaged fixture {label}")
        fixtures[label] = {"id": fixture_id, "member": member, "sha256": sha256_file(path)}
    manifest = read_json(packaged_path(archive_root, MANIFEST_MEMBER))
    entries = {entry.get("id"): entry.get("sha256")
               for entry in manifest.get("fixtures", []) if isinstance(entry, dict)}
    for fixture in fixtures.values():
        require(fixture["id"] in entries,
                f"fixture manifest lacks {fixture['id']}")
        require_equal(f"{fixture['id']} manifest digest",
                      fixture["sha256"], entries[fixture["id"]])
    return {"runners": runners, "fixtures": fixtures}


def json_lines(text: str):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except ValueError:
                continue


def field_observation(stdout: str):
    """Return (final field hash, final sequence, peek marker, final record)."""
    field_hash = None
    sequence = None
    final = None
    for record in json_lines(stdout):
        if "fnv1a64" in record and "sequence" in record:
            field_hash = record["fnv1a64"]
            sequence = record["sequence"]
        if "fields" in record and "ram_fnv1a64" in record:
            final = record
    marker = final.get("peek") if final else None
    return field_hash, sequence, marker, final


def field_hashes(stdout: str) -> dict:
    return {int(record["sequence"]): record["fnv1a64"]
            for record in json_lines(stdout)
            if "sequence" in record and "fnv1a64" in record}


def final_record(stdout: str) -> dict:
    final = {}
    for record in json_lines(stdout):
        if "fields" in record:
            final = record
    return final


def visible_field_records(stdout: str) -> list[dict]:
    return [record for record in json_lines(stdout)
            if "sequence" in record and "fnv1a64" in record]


def visible_observation(stdout: str) -> dict:
    observation = None
    for record in json_lines(stdout):
        if record.get("schema") == "genewhip-observation-v1":
            observation = record
    return observation or {}


def first_visible_transition(fields: list[dict]):
    previous = fields[0].get("fnv1a64") if fields else None
    for field in fields[1:]:
        if field.get("fnv1a64") != previous:
            return field.get("sequence")
        previous = field.get("fnv1a64")
    return None


def visible_transition_in_bound(transition) -> bool:
    return (isinstance(transition, int) and not isinstance(transition, bool)
            and 0 < transition <= VISIBLE_FIELD_BOUND)


def evaluate_visible_checkpoint(stdout: str, exit_code: int) -> dict:
    """Assert the declared first-visible-gameplay checkpoint from runner output.

    Uses only the completed field hashes, the VDP counters and CRAM entry 1;
    never a host clock or a partial field.
    """
    require(exit_code == 0, f"visible-checkpoint runner exited {exit_code}")
    fields = visible_field_records(stdout)
    require(len(fields) == VISIBLE_FIELDS,
            f"visible checkpoint emitted {len(fields)} field lines, expected {VISIBLE_FIELDS}")
    observation = visible_observation(stdout)
    require(isinstance(observation, dict) and observation, "visible checkpoint emitted no observation")
    vdp = observation.get("vdp")
    require(isinstance(vdp, dict), "visible checkpoint observation has no vdp object")
    counters = vdp.get("counters") or {}
    require(counters.get("display_enabled_lines") == VISIBLE_DISPLAY_LINES,
            "visible checkpoint did not enable 224 display lines")
    layers = (counters.get("plane_a_pixels", 0) + counters.get("plane_b_pixels", 0)
              + counters.get("sprite_pixels", 0))
    require(layers > 0, "visible checkpoint frame has no visible layer pixels")
    hashes = [field.get("fnv1a64") for field in fields]
    require(len(set(hashes)) >= 2, "visible checkpoint field hashes never change")
    cram = vdp.get("cram")
    require(isinstance(cram, list) and len(cram) > VISIBLE_CRAM_INDEX,
            "visible checkpoint observation has no CRAM entry 1")
    require(cram[VISIBLE_CRAM_INDEX] == VISIBLE_CRAM_FINAL,
            f"visible checkpoint final CRAM entry 1 is {cram[VISIBLE_CRAM_INDEX]!r}, not 0x0e00")
    transition = first_visible_transition(fields)
    require(visible_transition_in_bound(transition),
            f"visible checkpoint first change {transition!r} is not in 1..{VISIBLE_FIELD_BOUND}")
    return {
        "outcome": "pass",
        "fields": len(fields),
        "distinct_field_hashes": len(set(hashes)),
        "first_change_field": transition,
        "display_enabled_lines": counters.get("display_enabled_lines"),
        "visible_layer_pixels": layers,
        "cram_entry_1": cram[VISIBLE_CRAM_INDEX],
        "inputs": ["--fields", str(VISIBLE_FIELDS), "--peek", "0", "2"],
    }


def run_visible_checkpoint(headless: Path, control: Path, checkpoint: Path) -> dict:
    """Run the extracted headless runner on the extracted control fixture."""
    control, checkpoint = Path(control), Path(checkpoint)
    require(control.is_file() and not control.is_symlink(),
            "visible checkpoint control fixture is missing")
    require(checkpoint.is_file() and not checkpoint.is_symlink(),
            "visible checkpoint declaration is missing")
    declared = read_json(checkpoint)
    require(declared.get("schema") == "genewhip-triage-checkpoint-v1",
            "visible checkpoint declaration schema is unexpected")
    require(declared.get("fixture_id") == "genewhip-triage-control-v1",
            "visible checkpoint declaration fixture is unexpected")
    result = run_command([headless, control, "--fields", VISIBLE_FIELDS,
                          "--peek", "0", "2"], runner_env())
    record = evaluate_visible_checkpoint(result.stdout.decode(errors="replace"),
                                         result.returncode)
    record["checkpoint"] = {
        "schema": declared["schema"],
        "fixture_id": declared["fixture_id"],
        "field_bound": declared.get("field_bound"),
        "named_visible_transition": declared.get("named_visible_transition"),
    }
    return record


def read_capture(dump_dir: Path, sequence: int) -> dict:
    metadata = read_json(Path(dump_dir) / f"field-{sequence}.json")
    width, height = int(metadata["width"]), int(metadata["height"])
    data = (Path(dump_dir) / f"field-{sequence}.bin").read_bytes()
    require_equal(f"field-{sequence} dump bytes", len(data), width * height * 4)
    offset = (height - 1) * width * 4
    pixel = int.from_bytes(data[offset:offset + 4], "little") & 0xFFFFFF
    return {
        "field_file": f"field-{sequence}.bin",
        "field_sequence": sequence,
        "width": width,
        "height": height,
        "bytes": len(data),
        "sha256": sha256_bytes(data),
        "pixel": pixel,
    }


def sram_word(container: Path) -> int:
    payload = Path(container).read_bytes()[HEADER_SIZE:]
    require_equal("save payload size", len(payload), PAYLOAD_SIZE)
    return int.from_bytes(payload[0:2], "big")


def run_command(command, env, timeout=180):
    return subprocess.run([str(item) for item in command], capture_output=True,
                          env=env, timeout=timeout, check=False)


def runner_env() -> dict:
    return dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")


def require_inside(path: Path, root: Path, label: str) -> None:
    resolved = Path(path).resolve()
    root = Path(root).resolve()
    require(resolved == root or root in resolved.parents,
            f"{label} is outside the extracted archive root (refusing local build)")


def expected_save(path: Path) -> dict:
    record = read_json(path)
    captures = record["captures"]
    runs = record["runs"]
    return {
        "fresh_sha256": captures["fresh"]["sha256"],
        "continued_sha256": captures["continued"]["sha256"],
        "containers": record["fixture"]["container_sha256"],
        "sram_words": {"fresh": runs[0]["sram_word"], "continued": runs[1]["sram_word"]},
        "container_size": record["fixture"]["container_size"],
        "container_payload": PAYLOAD_SIZE,
    }


def expected_mapper(path: Path) -> dict:
    record = read_json(path)
    desktop = record["desktop_runs"][0]
    return {
        "page0": {"sha256": record["captures"]["page0"]["sha256"],
                  "pixel": record["captures"]["page0"]["pixel"],
                  "field_sequence": record["captures"]["page0"]["field_sequence"],
                  "field_hash": record["runs"][0]["field_hash"]},
        "page1": {"sha256": record["captures"]["page1"]["sha256"],
                  "pixel": record["captures"]["page1"]["pixel"],
                  "field_sequence": record["captures"]["page1"]["field_sequence"],
                  "field_hash": record["runs"][1]["field_hash"]},
        "desktop": {"field3_hash": desktop["field3_hash"],
                    "field11_hash": desktop["field11_hash"]},
        "control": EXPECTED_CONTROL,
    }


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


def payload_size(container: Path) -> int:
    return len(Path(container).read_bytes()) - HEADER_SIZE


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


def host_class() -> str:
    return f"{platform.system()} {platform.release()} {platform.machine()}"


def assert_privacy(record) -> None:
    text = json.dumps(record, sort_keys=True)
    for token in PRIVATE_PATTERNS:
        require(token not in text, f"adoption record leaks a private token: {token!r}")


def adopt_macos(args, release: dict, expected_save_values: dict,
                expected_mapper_values: dict) -> dict:
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "macOS arm64 adoption requires a Darwin arm64 host")
    desktop_archive = release["desktop_archive"]
    temp_root = ROOT / "build" / "phase20"
    temp_root.mkdir(parents=True, exist_ok=True)
    visible = None
    with tempfile.TemporaryDirectory(prefix="genewhip-v05-adoption-", dir=temp_root) as scratch:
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

        checksums = read_json(archive_root / CHECKSUMS_MEMBER)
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

    record = {
        "schema": "genewhip-v05-adoption-macos-v1",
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
    passed = result.returncode == 0 and "PASS" in stdout
    return {"mode": mode, "exit": result.returncode,
            "pass_line": next((line for line in stdout.splitlines()
                               if line.startswith("PASS")), None),
            "outcome": "pass" if passed else "fail"}


def adopt_linux(args, release: dict) -> dict:
    require(platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"},
            "Linux adoption requires an x86_64 Linux host")
    source_tree = Path(args.source_tree)
    require(source_tree.is_dir(), "exact source checkout is missing")
    source_revision = subprocess.run(["git", "-C", str(source_tree), "rev-parse", "HEAD"],
                                     capture_output=True, text=True, check=False).stdout.strip()
    require_equal("source checkout revision", source_revision, release["source_sha"])

    temp_root = ROOT / "build" / "phase20"
    temp_root.mkdir(parents=True, exist_ok=True)
    lanes = {}
    module_sha256 = None
    with tempfile.TemporaryDirectory(prefix="genewhip-v05-linux-", dir=temp_root) as scratch:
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
        fixtures = {"source": "downloaded-desktop-archive",
                    "battery_save_sha256": sha256_file(save_fixture),
                    "sega_mapper_sha256": sha256_file(mapper_fixture)}
        require_equal("battery-save fixture digest", fixtures["battery_save_sha256"],
                      members["fixtures"]["battery_save"]["sha256"])
        require_equal("sega-mapper fixture digest", fixtures["sega_mapper_sha256"],
                      members["fixtures"]["sega_mapper"]["sha256"])

        host = build_libretro_host(source_tree, scratch / "host-build")
        lanes["smoke"] = run_host_mode(host, "smoke", module, save_fixture)
        lanes["save_memory"] = run_host_mode(host, "save-memory", module, save_fixture)
        lanes["mapper"] = run_host_mode(host, "mapper", module, mapper_fixture)

    outcome = "pass" if all(lane["outcome"] == "pass" for lane in lanes.values()) else "fail"
    record = {
        "schema": "genewhip-v05-adoption-linux-v1",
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
        "inputs": {"smoke": ["libretro_host", "smoke", "<module>", "<battery-save-fixture>"],
                   "save_memory": ["libretro_host", "save-memory", "<module>",
                                   "<battery-save-fixture>"],
                   "mapper": ["libretro_host", "mapper", "<module>", "<mapper-fixture>"]},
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
        "schema": "genewhip-v05-adoption-linux-v1",
        "outcome": "fail",
        "release_tag": release["release_tag"] if release else RELEASE_TAG,
        "source_sha": release["source_sha"] if release else None,
        "repository": REPOSITORY,
        "asset_digests": release["asset_digests"] if release else {},
        "host": "Linux x86_64",
        "host_observed": False,
        "blocker": reason,
        "lanes": {"smoke": {"outcome": "unknown"}, "save_memory": {"outcome": "unknown"},
                  "mapper": {"outcome": "unknown"}},
        "save": {"save_size": None, "continuation": "unknown"},
        "mapper": {"pages_distinct": None},
        "adoption_workflow": {"workflow": None, "ref": None,
                              "run_id": run_id, "run_attempt": run_attempt},
        "privacy": "repository-relative member names and digests only",
    }


def summarize_lane(record: dict, label: str) -> dict:
    return {
        "label": label,
        "outcome": record.get("outcome"),
        "host": record.get("host"),
        "downloaded_digest": (record.get("runners", {}).get("headless_sha256")
                              or record.get("module_sha256")),
        "save": record.get("save"),
        "mapper": record.get("mapper"),
        "blocker": record.get("blocker"),
        "adoption_workflow": record.get("adoption_workflow"),
    }


def combine_macos_linux(macos: dict, linux: dict) -> dict:
    for label, record, schema in (("macos", macos, "genewhip-v05-adoption-macos-v1"),
                                  ("linux", linux, "genewhip-v05-adoption-linux-v1")):
        require(record.get("schema") == schema, f"{label} record schema is invalid")
        require(record.get("release_tag") == RELEASE_TAG, f"{label} release tag is not v0.5.0")
        require(isinstance(record.get("source_sha"), str) and re.fullmatch(
            r"[0-9a-f]{40}", record["source_sha"]),
            f"{label} source identity is invalid")
        require(isinstance(record.get("asset_digests"), dict)
                and len(record["asset_digests"]) == EXPECTED_ASSET_COUNT,
                f"{label} asset digest roster is incomplete")
    require_equal("macOS and Linux source_sha", macos["source_sha"], linux["source_sha"])
    require_equal("macOS and Linux asset digests", macos["asset_digests"],
                  linux["asset_digests"])
    lanes = {"macos": summarize_lane(macos, "macos"),
             "linux": summarize_lane(linux, "linux")}
    outcomes = [lanes["macos"]["outcome"], lanes["linux"]["outcome"]]
    require(all(outcome in {"pass", "fail", "failed", "unknown"} for outcome in outcomes),
            "a lane outcome is not an explicit pass/fail/unknown")
    if all(outcome == "pass" for outcome in outcomes):
        adoption_outcome = "pass"
    elif any(outcome == "pass" for outcome in outcomes):
        adoption_outcome = "partial"
    else:
        adoption_outcome = "unknown"
    return {
        "schema": "genewhip-v05-adoption-v1",
        "release_tag": macos["release_tag"],
        "source_sha": macos["source_sha"],
        "repository": macos.get("repository", REPOSITORY),
        "qualification": macos.get("qualification"),
        "publisher": macos.get("publisher"),
        "asset_digests": macos["asset_digests"],
        "adoption_outcome": adoption_outcome,
        "lanes": lanes,
        "rule": "lanes are kept separate; a non-pass lane is never promoted to pass",
    }


def validate_combined(record) -> list[str]:
    if not isinstance(record, dict) or record.get("schema") != "genewhip-v05-adoption-v1":
        return ["combined-schema-invalid"]
    if record.get("release_tag") != RELEASE_TAG:
        return ["combined-release-tag-invalid"]
    if not isinstance(record.get("source_sha"), str) or not re.fullmatch(
            r"[0-9a-f]{40}", record["source_sha"]):
        return ["combined-source-invalid"]
    digests = record.get("asset_digests")
    if not isinstance(digests, dict) or len(digests) != EXPECTED_ASSET_COUNT:
        return ["combined-asset-roster-invalid"]
    lanes = record.get("lanes")
    if not isinstance(lanes, dict) or set(lanes) != {"macos", "linux"}:
        return ["combined-lanes-invalid"]
    for name in ("macos", "linux"):
        lane = lanes[name]
        if not isinstance(lane, dict) or lane.get("outcome") not in {
                "pass", "fail", "failed", "unknown"}:
            return [f"combined-lane-outcome-invalid:{name}"]
    outcomes = [lanes["macos"]["outcome"], lanes["linux"]["outcome"]]
    declared = record.get("adoption_outcome")
    if all(outcome == "pass" for outcome in outcomes):
        expected = "pass"
    elif any(outcome == "pass" for outcome in outcomes):
        expected = "partial"
    else:
        expected = "unknown"
    if declared != expected:
        return ["combined-adoption-outcome-not-supported-by-lanes"]
    return []


def update_release_record(path: Path, combined: dict) -> dict:
    record = read_json(path)
    problems = validate_release_record(record)
    require(not problems, problems[0] if problems else "release record invalid")
    adoption = combined["adoption_outcome"]
    if adoption not in {"pass", "partial", "unknown"}:
        adoption = "unknown"
    record["adoption"] = adoption
    record["adoption_record"] = display(path.parent / "phase20-adoption.json")
    record["adoption_lanes"] = {
        "macos": combined["lanes"]["macos"]["outcome"],
        "linux": combined["lanes"]["linux"]["outcome"],
    }
    write_json(path, record)
    return record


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
                        default=ROOT / "evidence" / "phase20-release.json")
    parser.add_argument("--download-dir", type=Path,
                        default=ROOT / "build" / "phase20" / "downloaded-release")
    parser.add_argument("--source-tree", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--macos-record", type=Path)
    parser.add_argument("--linux-record", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--release-record", type=Path,
                        default=ROOT / "evidence" / "phase20-release.json")
    parser.add_argument("--blocker")
    parser.add_argument("--run-id")
    parser.add_argument("--run-attempt")
    parser.add_argument("--save-checkpoint", type=Path, default=SAVE_COMMITTED)
    parser.add_argument("--mapper-checkpoint", type=Path, default=MAPPER_COMMITTED)
    args = parser.parse_args()

    modes = []
    if args.combine:
        modes.append("combine")
    if args.validate:
        modes.append("validate")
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
            record = adopt_macos(args, verified, expected_save(args.save_checkpoint),
                                 expected_mapper(args.mapper_checkpoint))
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
