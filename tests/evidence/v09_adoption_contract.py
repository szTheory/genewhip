#!/usr/bin/env python3
"""Contract controls for the v0.9.0 downloaded-asset adopter and its state lane.

Uses synthetic archives, fixtures and mocked runner output only. It never
downloads the published release, never executes released bytes and never reads
the real checkpoint captures as evidence.

Modes:
  (default)          run every contract control
  --check-macos P    validate a macOS adoption record (including sdk.outcome)
  --check-linux P    validate a Linux adoption record (including the state lane)
  --check-combined P validate a combined adoption record
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import stat
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "adopt_v09", ROOT / "scripts" / "release" / "adopt_v09.py")
adopt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adopt)

WIDTH = 256
HEIGHT = 224
CONTROL = {"unsupported": 1, "stop_reason": 3, "fault_address": 10563827}
CHECKPOINT = ROOT / "fixtures" / "triage-controls" / "checkpoint.json"
PRIVATE_TOKENS = ("/Users/someone", "/home/someone", "/private/scratch",
                  "/tmp/scratch", "back\\slash", "person@example.com")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def frame_bytes(marker: bytes, pixel: int) -> bytes:
    data = bytearray(marker * (WIDTH * HEIGHT * 4))
    offset = (HEIGHT - 1) * WIDTH * 4
    data[offset:offset + 4] = int.to_bytes(pixel, 4, "little")
    return bytes(data)


def container_bytes(word: int) -> bytes:
    payload = bytearray(8192)
    payload[0:2] = int.to_bytes(word, 2, "big")
    return b"\x00" * 36 + bytes(payload)


FRESH = b"\x11" * (WIDTH * HEIGHT * 4)
CONTINUED = b"\x22" * (WIDTH * HEIGHT * 4)
PAGE0 = frame_bytes(b"\x00", 0xCEFF77)
PAGE1 = frame_bytes(b"\x00", 0x573131)


def write_fake_runner(path: pathlib.Path) -> None:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "argv = sys.argv[1:]\n"
        "def value(flag):\n"
        "    return argv[argv.index(flag) + 1] if flag in argv else None\n"
        "def emit(record):\n"
        "    print(json.dumps(record))\n"
        "if '--print-field-hashes' in argv:\n"
        "    for seq in range(16):\n"
        "        h = 'd3hash' if seq == 3 else 'd11hash' if seq == 11 else 'h%d' % seq\n"
        "        emit({'sequence': seq, 'fnv1a64': h})\n"
        "    emit({'fields': 16, 'ram_fnv1a64': 'ram'})\n"
        "    sys.exit(0)\n"
        "if '--mapper' in argv:\n"
        "    if value('--mapper') == 'none':\n"
        "        emit({'fields': 1, 'ram_fnv1a64': 'ram', 'peek': '0000',\n"
        "              'unsupported': 1, 'stop_reason': 3, 'fault_address': 10563827})\n"
        "        sys.exit(1)\n"
        "    fields = int(value('--fields'))\n"
        "    seq = 3 if fields == 4 else 11\n"
        "    dump = value('--dump-fields')\n"
        "    pixel = 0xCEFF77 if seq == 3 else 0x573131\n"
        "    data = bytearray(b'\\x00' * (256 * 224 * 4))\n"
        "    offset = (224 - 1) * 256 * 4\n"
        "    data[offset:offset + 4] = int.to_bytes(pixel, 4, 'little')\n"
        "    open(os.path.join(dump, 'field-%d.bin' % seq), 'wb').write(bytes(data))\n"
        "    open(os.path.join(dump, 'field-%d.json' % seq), 'w').write(\n"
        "        json.dumps({'width': 256, 'height': 224}))\n"
        "    emit({'sequence': seq, 'fnv1a64': 'page0hash' if seq == 3 else 'page1hash'})\n"
        "    emit({'fields': fields, 'ram_fnv1a64': 'ram', 'peek': '0001'})\n"
        "    sys.exit(0)\n"
        "if '--save' not in argv and '--dump-fields' not in argv and value('--fields') == '64':\n"
        "    for seq in range(64):\n"
        "        emit({'sequence': seq, 'fnv1a64': 'before' if seq < 6 else 'after'})\n"
        "    emit({'schema': 'genewhip-observation-v1', 'load': {'status': 0},\n"
        "          'vdp': {'has_field': 1, 'cram': [0, 0x0E00],\n"
        "                  'counters': {'display_enabled_lines': 224, 'plane_a_pixels': 1,\n"
        "                               'plane_b_pixels': 0, 'sprite_pixels': 0}}})\n"
        "    emit({'fields': 64, 'ram_fnv1a64': 'ram', 'peek': '0000'})\n"
        "    sys.exit(0)\n"
        "fields = int(value('--fields'))\n"
        "seq = fields - 1\n"
        "save = value('--save')\n"
        "continued = os.path.exists(save)\n"
        "word = 2 if continued else 1\n"
        "payload = bytearray((b'\\x22' if continued else b'\\x11') * (256 * 224 * 4))\n"
        "dump = value('--dump-fields')\n"
        "open(os.path.join(dump, 'field-%d.bin' % seq), 'wb').write(bytes(payload))\n"
        "open(os.path.join(dump, 'field-%d.json' % seq), 'w').write(\n"
        "    json.dumps({'width': 256, 'height': 224}))\n"
        "container = bytearray(b'\\x00' * 36) + bytearray(8192)\n"
        "container[36:38] = int.to_bytes(word, 2, 'big')\n"
        "open(save, 'wb').write(bytes(container))\n"
        "emit({'sequence': seq, 'fnv1a64': 'conthash' if continued else 'freshhash'})\n"
        "emit({'fields': fields, 'ram_fnv1a64': 'ram', 'peek': '0000'})\n"
        "sys.exit(0)\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def checkpoint_stdout(transition=6, enabled=224, layers=1, cram=0x0E00, fields=64):
    lines = []
    for seq in range(fields):
        lines.append(json.dumps({"sequence": seq,
                                 "fnv1a64": "before" if seq < transition else "after"}))
    lines.append(json.dumps({
        "schema": "genewhip-observation-v1", "load": {"status": 0},
        "vdp": {"has_field": 1, "cram": [0, cram],
                "counters": {"display_enabled_lines": enabled,
                             "plane_a_pixels": layers, "plane_b_pixels": 0,
                             "sprite_pixels": 0}}}))
    lines.append(json.dumps({"fields": fields, "ram_fnv1a64": "ram", "peek": "0000"}))
    return "\n".join(lines) + "\n"


def make_archive(directory: pathlib.Path, prefix: str) -> pathlib.Path:
    root = directory / prefix
    (root / "bin").mkdir(parents=True)
    (root / "share" / "genewhip" / "fixtures" / "battery-save-v1").mkdir(parents=True)
    (root / "share" / "genewhip" / "fixtures" / "sega-mapper-v1").mkdir(parents=True)
    (root / "share" / "genewhip" / "fixtures" / "triage-controls").mkdir(parents=True)
    (root / "share" / "genewhip" / "fixtures" / "state-stress").mkdir(parents=True)
    write_fake_runner(root / "bin" / "gw_headless")
    write_fake_runner(root / "bin" / "genewhip-desktop")
    save_fixture = root / "share" / "genewhip" / "fixtures" / "battery-save-v1" / "save.bin"
    mapper_fixture = root / "share" / "genewhip" / "fixtures" / "sega-mapper-v1" / "mapper.bin"
    state_fixture = root / adopt.STATE_FIXTURE_MEMBER
    save_fixture.write_bytes(b"save-fixture")
    mapper_fixture.write_bytes(b"mapper-fixture")
    state_fixture.write_bytes(b"state-stress-fixture")
    (root / adopt.TRIAGE_CONTROL_MEMBER).write_bytes(b"control-fixture")
    (root / adopt.TRIAGE_CHECKPOINT_MEMBER).write_bytes(CHECKPOINT.read_bytes())
    manifest = {"fixtures": [
        {"id": "genewhip-battery-save-v1", "sha256": digest(save_fixture.read_bytes())},
        {"id": "genewhip-sega-mapper-v1", "sha256": digest(mapper_fixture.read_bytes())},
        {"id": adopt.STATE_FIXTURE_ID, "sha256": digest(state_fixture.read_bytes())},
    ]}
    (root / "share" / "genewhip" / "manifest.json").write_text(json.dumps(manifest))
    (root / "checksums.json").write_text(json.dumps({
        "bin/gw_headless": digest((root / "bin" / "gw_headless").read_bytes()),
        "bin/genewhip-desktop": digest((root / "bin" / "genewhip-desktop").read_bytes()),
    }))
    archive = directory / adopt.DESKTOP_ARCHIVE
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(root, arcname=prefix)
    return archive


def asset_roster() -> dict:
    names = [
        adopt.DESKTOP_ARCHIVE,
        adopt.DESKTOP_ARCHIVE + ".sha256",
        adopt.DESKTOP_ARCHIVE + ".qualification.json",
        adopt.LINUX_ARCHIVE,
        adopt.LINUX_ARCHIVE + ".sha256",
        adopt.LINUX_ARCHIVE + ".qualification.json",
        adopt.SDK_ARCHIVE,
        adopt.SDK_ARCHIVE + ".sha256",
        adopt.SDK_ARCHIVE + ".qualification.json",
        "inventory.json",
        "SHA256SUMS",
    ]
    return {name: digest(name.encode()) for name in names}


def write_linux_qualification(linux: pathlib.Path) -> pathlib.Path:
    manifest = {
        "schema": adopt.LINUX_QUALIFICATION_SCHEMA,
        "archive": adopt.LINUX_ARCHIVE,
        "archive_sha256": digest(linux.read_bytes()),
        "members": [{"name": adopt.LINUX_MODULE, "sha256": "c" * 64, "size": 4}],
        "module_version": "0.9.0",
        "version": "0.9.0",
        "outcome": "pass",
        "source_revision": "a" * 40,
        "run_id": "1",
        "run_attempt": "1",
    }
    path = linux.parent / adopt.LINUX_QUALIFICATION
    path.write_text(json.dumps(manifest))
    return path


def release_record(desktop: pathlib.Path, linux: pathlib.Path,
                   sdk: pathlib.Path) -> dict:
    roster = asset_roster()
    roster[adopt.DESKTOP_ARCHIVE] = digest(desktop.read_bytes())
    roster[adopt.LINUX_ARCHIVE] = digest(linux.read_bytes())
    roster[adopt.LINUX_QUALIFICATION] = digest(
        write_linux_qualification(linux).read_bytes())
    roster[adopt.SDK_ARCHIVE] = digest(sdk.read_bytes())
    return {
        "schema": "genewhip-v09-delivery-v1",
        "outcome": "qualified",
        "downloaded_bytes": "verified",
        "release_tag": "v0.9.0",
        "version": "0.9.0",
        "source_sha": "a" * 40,
        "repository": adopt.REPOSITORY,
        "qualification": {"run_id": "1", "run_attempt": 1,
                          "workflow": ".github/workflows/ci.yml"},
        "publisher": {"run_id": "2", "run_attempt": 1,
                      "workflow": ".github/workflows/release.yml"},
        "asset_digests": roster,
    }


def expected_save_values() -> dict:
    return {
        "fresh_sha256": digest(FRESH),
        "continued_sha256": digest(CONTINUED),
        "containers": {"process-a": digest(container_bytes(1)),
                       "process-b": digest(container_bytes(2))},
        "sram_words": {"fresh": 1, "continued": 2},
        "container_size": 8228,
        "container_payload": 8192,
    }


def expected_mapper_values() -> dict:
    return {
        "page0": {"sha256": digest(PAGE0), "pixel": 0xCEFF77,
                  "field_sequence": 3, "field_hash": "page0hash"},
        "page1": {"sha256": digest(PAGE1), "pixel": 0x573131,
                  "field_sequence": 11, "field_hash": "page1hash"},
        "desktop": {"field3_hash": "d3hash", "field11_hash": "d11hash"},
        "control": dict(CONTROL),
    }


def raises(error, function, *args, **kwargs) -> str:
    try:
        function(*args, **kwargs)
    except error as caught:
        return str(caught)
    raise AssertionError(f"expected {error.__name__}")


def macos_record() -> dict:
    return {"schema": adopt.V09_ADOPT.macos_schema, "outcome": "pass",
            "release_tag": "v0.9.0", "source_sha": "a" * 40,
            "repository": adopt.REPOSITORY, "asset_digests": asset_roster(),
            "runners": {"headless": {"sha256": "1" * 64}}, "host": "Darwin test arm64",
            "save": {"outcome": "pass"}, "mapper": {"outcome": "pass"},
            "sdk": {"outcome": "pass", "build": "pass", "link": "pass", "tests": "pass"},
            "state": {"outcome": "unknown", "reason": "downloaded macOS Desktop archive "
                                                      "ships no libretro_host state lane"}}


def linux_record(outcome: str = "pass", state_outcome: str | None = None) -> dict:
    state_outcome = state_outcome or outcome
    return {"schema": adopt.V09_ADOPT.linux_schema, "outcome": outcome,
            "release_tag": "v0.9.0", "source_sha": "a" * 40,
            "repository": adopt.REPOSITORY, "asset_digests": asset_roster(),
            "module_sha256": "2" * 64, "host": "Linux x86_64",
            "blocker": None if outcome == "pass" else "hosted workflow not deployed",
            "save": {"continuation": outcome}, "mapper": {"pages_distinct": outcome == "pass"},
            "state": {"save_load": state_outcome},
            "lanes": {"smoke": {"outcome": outcome},
                      "save_memory": {"outcome": outcome},
                      "mapper": {"outcome": outcome},
                      "state": {"outcome": state_outcome}}}


def check_record(record, schema: str, *, require_sdk: bool = False,
                 state_shape: str | None = None) -> None:
    assert isinstance(record, dict), "record is not an object"
    assert record.get("schema") == schema, "record schema is unexpected"
    assert record.get("release_tag") == "v0.9.0", "record release tag is not v0.9.0"
    assert re.fullmatch(r"[0-9a-f]{40}", str(record.get("source_sha", ""))), \
        "record source identity is not a full 40-hex SHA"
    digests = record.get("asset_digests")
    assert isinstance(digests, dict) and len(digests) == 11, \
        "record asset digest roster is not eleven assets"
    assert all(re.fullmatch(r"[0-9a-f]{64}", str(value)) for value in digests.values()), \
        "record asset digest is not a full 64-hex SHA-256"
    adopt.assert_privacy(record)
    if require_sdk:
        assert isinstance(record.get("sdk"), dict), "macOS record has no sdk block"
        assert record["sdk"].get("outcome") == "pass", "macOS record sdk.outcome is not pass"
    if state_shape is not None:
        state = record.get("state")
        assert isinstance(state, dict), "record has no state block"
        if state_shape == "macos":
            # The macOS lane is an explicit unknown and is never promoted to a
            # pass; a record that says otherwise is rejected.
            assert state.get("outcome") == "unknown", \
                "macOS state lane must be recorded unknown, never promoted to pass"
            assert "libretro_host" in str(state.get("reason", "")), \
                "macOS state reason must name the missing libretro_host lane"
        elif state_shape == "linux":
            # The Linux adopter writes {"save_load": ...}, not {"outcome": ...}.
            assert state.get("save_load") in {"pass", "fail", "failed", "unknown"}, \
                "Linux state save_load is not an explicit pass/fail/unknown"
        else:
            raise AssertionError("unknown state shape: " + state_shape)


def check_lane_outcomes(record) -> None:
    lanes = record.get("lanes")
    assert isinstance(lanes, dict) and lanes, "record has no lanes object"
    assert record.get("outcome") in {"pass", "fail", "failed", "unknown"}, \
        "record outcome is not an explicit pass/fail/unknown"
    for name, lane in lanes.items():
        assert isinstance(lane, dict), f"lane {name} is not an object"
        assert lane.get("outcome") in {"pass", "fail", "failed", "unknown"}, \
            f"lane {name} outcome is not an explicit pass/fail/unknown"
    assert "state" in lanes, "Linux record is missing the adapter state lane"


def run_checks() -> int:
    checks = []

    def check(name):
        def register(function):
            checks.append((name, function))
            return function
        return register

    @check("adopter carries the three v09 schemas and the phase48 record name")
    def _():
        assert adopt.RELEASE_TAG == "v0.9.0"
        assert adopt.V09_ADOPT.macos_schema == "genewhip-v09-adoption-macos-v1"
        assert adopt.V09_ADOPT.linux_schema == "genewhip-v09-adoption-linux-v1"
        assert adopt.V09_ADOPT.combined_schema == "genewhip-v09-adoption-v1"
        assert adopt.V09_ADOPT.adoption_record_name == "phase48-adoption.json"
        assert adopt.V09_ADOPT.delivery_schema == "genewhip-v09-delivery-v1"
        assert adopt.V09_ADOPT.scratch_root == ROOT / "build" / "phase48"

    @check("adopter uses only 0.9.0 names and an eleven-asset roster")
    def _():
        assert adopt.EXPECTED_ASSET_COUNT == 11
        assert len(asset_roster()) == 11
        assert "0.9.0" in adopt.DESKTOP_ARCHIVE and "0.9.0" in adopt.LINUX_ARCHIVE
        assert "0.9.0" in adopt.SDK_ARCHIVE

    @check("the state lane runs on the downloaded state-stress fixture")
    def _():
        assert adopt.STATE_FIXTURE_MEMBER == \
            "share/genewhip/fixtures/state-stress/state-stress.bin"
        assert adopt.STATE_FIXTURE_ID == "genewhip-state-stress-v1"
        source = (ROOT / "scripts" / "release" / "adopt_v09.py").read_text()
        assert 'run_host_mode(host, "state", module, state_fixture)' in source, \
            "adopt_v09.py does not run the host state mode"
        assert adopt.STATE_FIXTURE_MEMBER in source, \
            "adopt_v09.py does not reference the state-stress fixture member"

    @check("release accepts eleven verified 0.9.0 asset digests")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            archive = make_archive(scratch, adopt.DESKTOP_PREFIX)
            linux = scratch / adopt.LINUX_ARCHIVE
            linux.write_bytes(b"linux-archive")
            sdk = scratch / adopt.SDK_ARCHIVE
            sdk.write_bytes(b"sdk-archive")
            record = release_record(archive, linux, sdk)
            assert adopt.validate_release_record(record) == []
            verified = adopt.verify_release(record, scratch)
            assert verified["desktop_archive"] == archive
            assert verified["sdk_archive"] == sdk
            assert verified["linux_qualification"]["module_sha256"] == "c" * 64

    @check("release rejects a roster that is not eleven assets")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            archive = make_archive(scratch, adopt.DESKTOP_PREFIX)
            linux = scratch / adopt.LINUX_ARCHIVE
            linux.write_bytes(b"linux-archive")
            sdk = scratch / adopt.SDK_ARCHIVE
            sdk.write_bytes(b"sdk-archive")
            record = release_record(archive, linux, sdk)
            del record["asset_digests"]["SHA256SUMS"]
            assert adopt.validate_release_record(record) == [
                "release-record-asset-roster-invalid"]

    @check("tampered sdk digest fails closed")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            archive = make_archive(scratch, adopt.DESKTOP_PREFIX)
            linux = scratch / adopt.LINUX_ARCHIVE
            linux.write_bytes(b"linux-archive")
            sdk = scratch / adopt.SDK_ARCHIVE
            sdk.write_bytes(b"sdk-archive")
            record = release_record(archive, linux, sdk)
            sdk.write_bytes(sdk.read_bytes() + b"tamper")
            message = raises(adopt.AdoptionError, adopt.verify_release, record, scratch)
            assert "sha256" in message and "mismatch" in message

    @check("safe extraction yields runners, fixtures and the visible checkpoint")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            archive = make_archive(scratch, adopt.DESKTOP_PREFIX)
            destination = scratch / "extract"
            adopt.safe_extract(archive, destination)
            root = destination / adopt.DESKTOP_PREFIX
            members = adopt.verify_archive_members(root)
            assert members["runners"]["headless"]["member"] == adopt.HEADLESS_MEMBER
            assert (root / adopt.TRIAGE_CONTROL_MEMBER).is_file()
            assert (root / adopt.TRIAGE_CHECKPOINT_MEMBER).is_file()
            assert (root / adopt.STATE_FIXTURE_MEMBER).is_file()

    @check("safe extraction rejects absolute, traversal and link members")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            for name, kind in (("/absolute/file", tarfile.REGTYPE),
                               ("../escape", tarfile.REGTYPE),
                               ("prefix/link", tarfile.SYMTYPE)):
                archive = scratch / "bad.tar.gz"
                with tarfile.open(archive, "w:gz") as bundle:
                    info = tarfile.TarInfo(name)
                    info.type = kind
                    info.linkname = "target"
                    info.size = 0
                    bundle.addfile(info)
                raises(adopt.AdoptionError, adopt.safe_extract, archive, scratch / "out")

    @check("the visible checkpoint passes from the extracted runner")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            headless = scratch / "gw_headless"
            write_fake_runner(headless)
            control = scratch / "control.bin"
            control.write_bytes(b"control-fixture")
            record = adopt.run_visible_checkpoint(headless, control, CHECKPOINT)
            assert record["outcome"] == "pass"
            assert record["display_enabled_lines"] == 224
            assert record["first_change_field"] == 6
            assert record["cram_entry_1"] == 0x0E00
            adopt.assert_privacy(record)

    @check("a field-0 transition is rejected")
    def _():
        assert not adopt.visible_transition_in_bound(0)
        message = raises(adopt.AdoptionError, adopt.evaluate_visible_checkpoint,
                         checkpoint_stdout(transition=0), 0)
        assert "never change" in message

    @check("a field-33 transition is rejected")
    def _():
        assert not adopt.visible_transition_in_bound(33)
        message = raises(adopt.AdoptionError, adopt.evaluate_visible_checkpoint,
                         checkpoint_stdout(transition=33), 0)
        assert "1..32" in message

    @check("a missing CRAM 0x0e00 entry is rejected")
    def _():
        message = raises(adopt.AdoptionError, adopt.evaluate_visible_checkpoint,
                         checkpoint_stdout(cram=0x000E), 0)
        assert "CRAM entry 1" in message

    @check("fewer than 224 enabled lines is rejected")
    def _():
        message = raises(adopt.AdoptionError, adopt.evaluate_visible_checkpoint,
                         checkpoint_stdout(enabled=200), 0)
        assert "224" in message

    @check("a zero-layer frame is rejected")
    def _():
        message = raises(adopt.AdoptionError, adopt.evaluate_visible_checkpoint,
                         checkpoint_stdout(layers=0), 0)
        assert "visible layer" in message

    @check("two passing lanes combine to pass")
    def _():
        combined = adopt.combine_macos_linux(macos_record(), linux_record("pass"))
        assert combined["adoption_outcome"] == "pass"
        assert adopt.validate_combined(combined) == []

    @check("a non-pass lane stays partial and is never promoted")
    def _():
        combined = adopt.combine_macos_linux(macos_record(), linux_record("fail"))
        assert combined["adoption_outcome"] == "partial"
        assert combined["lanes"]["linux"]["outcome"] == "fail"
        assert combined["lanes"]["macos"]["downloaded_digest"] == "1" * 64
        assert adopt.validate_combined(combined) == []

    @check("zero passing lanes combine to unknown")
    def _():
        combined = adopt.combine_macos_linux(
            {**macos_record(), "outcome": "unknown"}, linux_record("fail"))
        assert combined["adoption_outcome"] == "unknown"
        assert adopt.validate_combined(combined) == []

    @check("a failing state lane makes the Linux record outcome fail")
    def _():
        # adopt_linux computes outcome = pass only when every lane passes, so a
        # failing state lane must show up as a failing Linux outcome.
        record = linux_record("fail", state_outcome="fail")
        assert record["outcome"] == "fail"
        combined = adopt.combine_macos_linux(macos_record(), record)
        assert combined["adoption_outcome"] == "partial"
        assert combined["lanes"]["linux"]["outcome"] == "fail"

    @check("the combiner refuses a record whose outcome contradicts its lanes")
    def _():
        # A record that claims a pass while a lane failed is unreachable from
        # adopt_linux, so the combiner must reject it rather than roll it up.
        record = linux_record("pass", state_outcome="fail")
        assert record["outcome"] == "pass"
        assert record["lanes"]["state"]["outcome"] == "fail"
        message = raises(adopt.AdoptionError, adopt.combine_macos_linux,
                         macos_record(), record)
        assert "outcome" in message and "lane" in message

    @check("validate refuses an adoption outcome the lanes do not support")
    def _():
        combined = adopt.combine_macos_linux(
            macos_record(), linux_record("unknown"))
        combined["adoption_outcome"] = "pass"
        assert adopt.validate_combined(combined) == [
            "combined-adoption-outcome-not-supported-by-lanes"]

    @check("privacy controls reject home paths, temp paths and emails")
    def _():
        adopt.assert_privacy({"note": "digest only"})
        for token in PRIVATE_TOKENS:
            raises(adopt.AdoptionError, adopt.assert_privacy, {"note": token})

    failures = 0
    for name, function in checks:
        try:
            function()
            print(f"PASS: {name}")
        except Exception as error:  # noqa: BLE001 - contract harness reports every failure
            failures += 1
            print(f"FAIL: {name}: {error}")
    passed = len(checks) - failures
    if failures:
        print(f"FAIL: v09_adoption_contract ({passed}/{len(checks)} controls passed)")
        return 1
    print(f"PASS: v09_adoption_contract ({passed}/{len(checks)} controls passed)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-macos", type=pathlib.Path)
    parser.add_argument("--check-linux", type=pathlib.Path)
    parser.add_argument("--check-combined", type=pathlib.Path)
    args = parser.parse_args()

    try:
        if args.check_macos:
            record = json.loads(args.check_macos.read_text(encoding="utf-8"))
            check_record(record, adopt.V09_ADOPT.macos_schema, require_sdk=True,
                         state_shape="macos")
            print(f"PASS: v09_adoption_contract macos record {args.check_macos}")
            return 0
        if args.check_linux:
            record = json.loads(args.check_linux.read_text(encoding="utf-8"))
            check_record(record, adopt.V09_ADOPT.linux_schema, state_shape="linux")
            check_lane_outcomes(record)
            print(f"PASS: v09_adoption_contract linux record {args.check_linux}")
            return 0
        if args.check_combined:
            record = json.loads(args.check_combined.read_text(encoding="utf-8"))
            check_record(record, adopt.V09_ADOPT.combined_schema)
            problems = adopt.validate_combined(record)
            assert not problems, problems[0]
            print(f"PASS: v09_adoption_contract combined record {args.check_combined}")
            return 0
    except (OSError, ValueError, KeyError, AssertionError) as error:
        print(f"FAIL: v09_adoption_contract record check: {error}", file=sys.stderr)
        return 1
    return run_checks()


if __name__ == "__main__":
    raise SystemExit(main())
