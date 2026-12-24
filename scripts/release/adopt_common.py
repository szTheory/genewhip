#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Version-agnostic helpers shared by the per-release downloaded-asset adopters.

Every downloaded archive is treated as untrusted data: callers re-check its
SHA-256 against the delivery record, extract with a no-follow, size-bounded tar
reader, and execute only the extracted release bytes. Records carry
repository-relative member names and digests only: no save or ROM bytes, home
paths, emails or raw captures.

Only values that genuinely differ between releases are fields of ``AdoptSpec``.
Member paths, archive bounds and the visible-checkpoint field layout are
invariant and stay module-level here.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import platform
import re
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]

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

LINUX_QUALIFICATION_SCHEMA = "genewhip-libretro-qualification-v1"
LINUX_MODULE = "genewhip_libretro.so"

PRIVATE_PATTERNS = ("/Users/", "/home/", "/private/", "/tmp/", "\\", "@")


@dataclasses.dataclass(frozen=True)
class AdoptSpec:
    """The per-release values one downloaded-asset adoption lane needs."""

    release_tag: str
    repository: str
    desktop_archive: str
    desktop_prefix: str
    linux_archive: str
    linux_qualification: str
    linux_module: str
    expected_asset_count: int
    macos_schema: str
    linux_schema: str
    combined_schema: str
    delivery_schema: str
    visible_fields: int
    visible_field_bound: int
    visible_display_lines: int
    visible_cram_index: int
    visible_cram_final: int
    triage_control_member: str
    triage_checkpoint_member: str
    save_fixture_member: str
    mapper_fixture_member: str
    headless_member: str
    desktop_member: str
    checksums_member: str
    manifest_member: str
    adoption_record_name: str
    save_checkpoint: Path
    mapper_checkpoint: Path
    scratch_root: Path
    sdk_archive: str | None = None
    sdk_consumer_dir: str | None = None
    sdk_diagnostic_member: str | None = None
    #: When set, the combined record must carry each lane's adapter ``state``
    #: block (macOS an explicit unknown with the missing-lane reason, Linux an
    #: explicit ``save_load``). Older v05-v08 lanes leave it unset.
    require_state_lane: bool = False

    @property
    def version_label(self) -> str:
        return self.release_tag[1:] if self.release_tag.startswith("v") else self.release_tag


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


def load_release_record(path: Path, spec: AdoptSpec) -> dict:
    record = read_json(path)
    problems = validate_release_record(record, spec)
    if problems:
        raise AdoptionError(problems[0])
    return record


def validate_release_record(record, spec: AdoptSpec) -> list[str]:
    """Validate the verified-download release record shape before execution."""
    if not isinstance(record, dict) or record.get("schema") != spec.delivery_schema:
        return ["release-record-schema-invalid"]
    if record.get("outcome") != "qualified":
        return ["release-record-outcome-not-qualified"]
    if record.get("downloaded_bytes") != "verified":
        return ["release-record-downloaded-bytes-not-verified"]
    if record.get("release_tag") != spec.release_tag or record.get("version") != spec.version_label:
        return ["release-record-version-invalid"]
    if not isinstance(record.get("source_sha"), str) or not re.fullmatch(
            r"[0-9a-f]{40}", record["source_sha"]):
        return ["release-record-source-invalid"]
    digests = record.get("asset_digests")
    if not isinstance(digests, dict) or len(digests) != spec.expected_asset_count:
        return ["release-record-asset-roster-invalid"]
    if any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
           for value in digests.values()):
        return ["release-record-asset-digest-invalid"]
    for name in (spec.desktop_archive, spec.linux_archive, "inventory.json", "SHA256SUMS"):
        if name not in digests:
            return [f"release-record-missing-asset:{name}"]
    return []


def resolve_asset(record: dict, download_dir: Path, spec: AdoptSpec, name: str) -> Path:
    """Locate a downloaded asset and re-check its digest against the record."""
    path = Path(download_dir) / name
    require(path.is_file() and not path.is_symlink(), f"downloaded asset missing: {name}")
    require(path.stat().st_size <= MAX_ARCHIVE_BYTES, f"downloaded asset too large: {name}")
    expected = record.get("asset_digests", {}).get(name)
    require(expected is not None, f"downloaded asset has no recorded digest: {name}")
    require_equal(f"{name} sha256", sha256_file(path), expected)
    return path


def verify_linux_qualification(record: dict, path: Path, spec: AdoptSpec) -> dict:
    """Bind the Linux module digest to the downloaded qualification manifest."""
    manifest = read_json(path)
    require(manifest.get("schema") == LINUX_QUALIFICATION_SCHEMA,
            "linux qualification schema is unexpected")
    require_equal("linux qualification archive", manifest.get("archive_sha256"),
                  record["asset_digests"][spec.linux_archive])
    require_equal("linux qualification source", manifest.get("source_revision"),
                  record["source_sha"])
    require_equal("linux qualification version", manifest.get("version"), spec.version_label)
    require_equal("linux qualification outcome", manifest.get("outcome"), "pass")
    members = {entry.get("name"): entry.get("sha256")
               for entry in manifest.get("members", []) if isinstance(entry, dict)}
    module_sha256 = members.get(spec.linux_module)
    require(isinstance(module_sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", module_sha256) is not None,
            "linux qualification lacks the module digest")
    return {
        "name": spec.linux_qualification,
        "sha256": sha256_file(path),
        "archive_sha256": manifest["archive_sha256"],
        "source_revision": manifest["source_revision"],
        "module_sha256": module_sha256,
    }


def verify_release(record: dict, download_dir: Path, spec: AdoptSpec) -> dict:
    desktop = resolve_asset(record, download_dir, spec, spec.desktop_archive)
    linux = resolve_asset(record, download_dir, spec, spec.linux_archive)
    qualification = resolve_asset(record, download_dir, spec, spec.linux_qualification)
    verified = {
        "release_tag": record["release_tag"],
        "source_sha": record["source_sha"],
        "repository": record.get("repository", spec.repository),
        "qualification": record.get("qualification"),
        "publisher": record.get("publisher"),
        "asset_digests": dict(record["asset_digests"]),
        "desktop_archive": desktop,
        "linux_archive": linux,
        "linux_qualification": verify_linux_qualification(record, qualification, spec),
    }
    if spec.sdk_archive:
        verified["sdk_archive"] = resolve_asset(record, download_dir, spec, spec.sdk_archive)
    return verified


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


def verify_archive_members(archive_root: Path, spec: AdoptSpec) -> dict:
    """Check the extracted runners are regular executable files and fixtures match."""
    archive_root = Path(archive_root)
    runners = {}
    for label, member in (("headless", spec.headless_member),
                          ("desktop", spec.desktop_member)):
        path = packaged_path(archive_root, member)
        require(path.is_file() and not path.is_symlink(), f"missing packaged {label} runner")
        require(os.access(path, os.X_OK), f"packaged {label} runner is not executable")
        runners[label] = {"member": member, "sha256": sha256_file(path)}
    fixtures = {}
    for label, member, fixture_id in (
            ("battery_save", spec.save_fixture_member, "genewhip-battery-save-v1"),
            ("sega_mapper", spec.mapper_fixture_member, "genewhip-sega-mapper-v1")):
        path = packaged_path(archive_root, member)
        require(path.is_file() and not path.is_symlink(), f"missing packaged fixture {label}")
        fixtures[label] = {"id": fixture_id, "member": member, "sha256": sha256_file(path)}
    manifest = read_json(packaged_path(archive_root, spec.manifest_member))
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


def visible_transition_in_bound(transition, spec: AdoptSpec) -> bool:
    return (isinstance(transition, int) and not isinstance(transition, bool)
            and 0 < transition <= spec.visible_field_bound)


def evaluate_visible_checkpoint(stdout: str, exit_code: int, spec: AdoptSpec) -> dict:
    """Assert the declared first-visible-gameplay checkpoint from runner output.

    Uses only the completed field hashes, the VDP counters and CRAM entry 1;
    never a host clock or a partial field.
    """
    require(exit_code == 0, f"visible-checkpoint runner exited {exit_code}")
    fields = visible_field_records(stdout)
    require(len(fields) == spec.visible_fields,
            f"visible checkpoint emitted {len(fields)} field lines, "
            f"expected {spec.visible_fields}")
    observation = visible_observation(stdout)
    require(isinstance(observation, dict) and observation, "visible checkpoint emitted no observation")
    vdp = observation.get("vdp")
    require(isinstance(vdp, dict), "visible checkpoint observation has no vdp object")
    counters = vdp.get("counters") or {}
    require(counters.get("display_enabled_lines") == spec.visible_display_lines,
            f"visible checkpoint did not enable {spec.visible_display_lines} display lines")
    layers = (counters.get("plane_a_pixels", 0) + counters.get("plane_b_pixels", 0)
              + counters.get("sprite_pixels", 0))
    require(layers > 0, "visible checkpoint frame has no visible layer pixels")
    hashes = [field.get("fnv1a64") for field in fields]
    require(len(set(hashes)) >= 2, "visible checkpoint field hashes never change")
    cram = vdp.get("cram")
    require(isinstance(cram, list) and len(cram) > spec.visible_cram_index,
            f"visible checkpoint observation has no CRAM entry {spec.visible_cram_index}")
    require(cram[spec.visible_cram_index] == spec.visible_cram_final,
            f"visible checkpoint final CRAM entry {spec.visible_cram_index} is "
            f"{cram[spec.visible_cram_index]!r}, not 0x0e00")
    transition = first_visible_transition(fields)
    require(visible_transition_in_bound(transition, spec),
            f"visible checkpoint first change {transition!r} "
            f"is not in 1..{spec.visible_field_bound}")
    return {
        "outcome": "pass",
        "fields": len(fields),
        "distinct_field_hashes": len(set(hashes)),
        "first_change_field": transition,
        "display_enabled_lines": counters.get("display_enabled_lines"),
        "visible_layer_pixels": layers,
        "cram_entry_1": cram[spec.visible_cram_index],
        "inputs": ["--fields", str(spec.visible_fields), "--peek", "0", "2"],
    }


def run_visible_checkpoint(headless: Path, control: Path, checkpoint: Path,
                           spec: AdoptSpec) -> dict:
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
    result = run_command([headless, control, "--fields", spec.visible_fields,
                          "--peek", "0", "2"], runner_env())
    record = evaluate_visible_checkpoint(result.stdout.decode(errors="replace"),
                                         result.returncode, spec)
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


def payload_size(container: Path) -> int:
    return len(Path(container).read_bytes()) - HEADER_SIZE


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


def host_class() -> str:
    return f"{platform.system()} {platform.release()} {platform.machine()}"


def assert_privacy(record) -> None:
    text = json.dumps(record, sort_keys=True)
    for token in PRIVATE_PATTERNS:
        require(token not in text, f"adoption record leaks a private token: {token!r}")


def summarize_lane(record: dict, label: str) -> dict:
    headless = record.get("runners", {}).get("headless")
    if isinstance(headless, dict):
        headless_sha256 = headless.get("sha256")
    else:
        # Older records may carry the flat key.
        headless_sha256 = record.get("runners", {}).get("headless_sha256")
    lane = {
        "label": label,
        "outcome": record.get("outcome"),
        "host": record.get("host"),
        "downloaded_digest": headless_sha256 or record.get("module_sha256"),
        "save": record.get("save"),
        "mapper": record.get("mapper"),
        "blocker": record.get("blocker"),
        "adoption_workflow": record.get("adoption_workflow"),
    }
    # Carry the adapter state lane so the combined record shows the macOS
    # unknown and the Linux save_load instead of dropping them.
    state = record.get("state")
    if state is not None:
        lane["state"] = state
    return lane


def combine_macos_linux(macos: dict, linux: dict, spec: AdoptSpec) -> dict:
    for label, record, schema in (("macos", macos, spec.macos_schema),
                                  ("linux", linux, spec.linux_schema)):
        require(record.get("schema") == schema, f"{label} record schema is invalid")
        require(record.get("release_tag") == spec.release_tag,
                f"{label} release tag is not {spec.release_tag}")
        require(isinstance(record.get("source_sha"), str) and re.fullmatch(
            r"[0-9a-f]{40}", record["source_sha"]),
            f"{label} source identity is invalid")
        require(isinstance(record.get("asset_digests"), dict)
                and len(record["asset_digests"]) == spec.expected_asset_count,
                f"{label} asset digest roster is incomplete")
        # A record's top-level outcome must not contradict its own lanes: a
        # failing lane may never be rolled up as a pass, and an all-passing
        # lane set may not be declared failed.
        lanes_block = record.get("lanes")
        if isinstance(lanes_block, dict) and lanes_block:
            lane_outcomes = [lane.get("outcome") for lane in lanes_block.values()
                             if isinstance(lane, dict)]
            if record.get("outcome") == "pass":
                require(all(outcome == "pass" for outcome in lane_outcomes),
                        f"{label} record outcome 'pass' contradicts a non-pass lane")
            elif record.get("outcome") in {"fail", "failed"} and lane_outcomes:
                require(not all(outcome == "pass" for outcome in lane_outcomes),
                        f"{label} record outcome {record.get('outcome')!r} "
                        "contradicts all-passing lanes")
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
        "schema": spec.combined_schema,
        "release_tag": macos["release_tag"],
        "source_sha": macos["source_sha"],
        "repository": macos.get("repository", spec.repository),
        "qualification": macos.get("qualification"),
        "publisher": macos.get("publisher"),
        "asset_digests": macos["asset_digests"],
        "adoption_outcome": adoption_outcome,
        "lanes": lanes,
        "rule": "lanes are kept separate; a non-pass lane is never promoted to pass",
    }


def validate_combined(record, spec: AdoptSpec) -> list[str]:
    if not isinstance(record, dict) or record.get("schema") != spec.combined_schema:
        return ["combined-schema-invalid"]
    if record.get("release_tag") != spec.release_tag:
        return ["combined-release-tag-invalid"]
    if not isinstance(record.get("source_sha"), str) or not re.fullmatch(
            r"[0-9a-f]{40}", record["source_sha"]):
        return ["combined-source-invalid"]
    digests = record.get("asset_digests")
    if not isinstance(digests, dict) or len(digests) != spec.expected_asset_count:
        return ["combined-asset-roster-invalid"]
    lanes = record.get("lanes")
    if not isinstance(lanes, dict) or set(lanes) != {"macos", "linux"}:
        return ["combined-lanes-invalid"]
    for name in ("macos", "linux"):
        lane = lanes[name]
        if not isinstance(lane, dict) or lane.get("outcome") not in {
                "pass", "fail", "failed", "unknown"}:
            return [f"combined-lane-outcome-invalid:{name}"]
        if spec.require_state_lane:
            state = lane.get("state")
            if not isinstance(state, dict):
                return [f"combined-lane-state-missing:{name}"]
            if name == "macos":
                if state.get("outcome") != "unknown":
                    return ["combined-macos-state-not-unknown"]
                if "libretro_host" not in str(state.get("reason", "")):
                    return ["combined-macos-state-reason-missing"]
            elif state.get("save_load") not in {
                    "pass", "fail", "failed", "unknown"}:
                return [f"combined-lane-state-invalid:{name}"]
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


def update_release_record(path: Path, combined: dict, spec: AdoptSpec) -> dict:
    record = read_json(path)
    problems = validate_release_record(record, spec)
    require(not problems, problems[0] if problems else "release record invalid")
    adoption = combined["adoption_outcome"]
    if adoption not in {"pass", "partial", "unknown"}:
        adoption = "unknown"
    record["adoption"] = adoption
    record["adoption_record"] = display(path.parent / spec.adoption_record_name)
    record["adoption_lanes"] = {
        "macos": combined["lanes"]["macos"]["outcome"],
        "linux": combined["lanes"]["linux"]["outcome"],
    }
    write_json(path, record)
    return record
