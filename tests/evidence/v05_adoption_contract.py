#!/usr/bin/env python3
"""Contract controls for the v0.5.0 downloaded-asset adopter and its visible checkpoint.

Uses synthetic archives, fixtures and mocked runner output only. It never
downloads the published release, never executes released bytes and never reads
the real checkpoint captures as evidence. The positive route cases drive the
adopter's real parsers and comparators against fake runners that emit the same
line formats as the shipped clients.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "adopt_v05", ROOT / "scripts" / "release" / "adopt_v05.py")
adopt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adopt)

WIDTH = 256
HEIGHT = 224
CONTROL = {"unsupported": 1, "stop_reason": 3, "fault_address": 10563827}
CHECKPOINT = ROOT / "fixtures" / "triage-controls" / "checkpoint.json"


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


def make_archive(directory: pathlib.Path, prefix: str, mutate=None) -> pathlib.Path:
    root = directory / prefix
    (root / "bin").mkdir(parents=True)
    (root / "share" / "genewhip" / "fixtures" / "battery-save-v1").mkdir(parents=True)
    (root / "share" / "genewhip" / "fixtures" / "sega-mapper-v1").mkdir(parents=True)
    (root / "share" / "genewhip" / "fixtures" / "triage-controls").mkdir(parents=True)
    write_fake_runner(root / "bin" / "gw_headless")
    write_fake_runner(root / "bin" / "genewhip-desktop")
    save_fixture = root / "share" / "genewhip" / "fixtures" / "battery-save-v1" / "save.bin"
    mapper_fixture = root / "share" / "genewhip" / "fixtures" / "sega-mapper-v1" / "mapper.bin"
    save_fixture.write_bytes(b"save-fixture")
    mapper_fixture.write_bytes(b"mapper-fixture")
    (root / adopt.TRIAGE_CONTROL_MEMBER).write_bytes(b"control-fixture")
    (root / adopt.TRIAGE_CHECKPOINT_MEMBER).write_bytes(CHECKPOINT.read_bytes())
    manifest = {"fixtures": [
        {"id": "genewhip-battery-save-v1", "sha256": digest(save_fixture.read_bytes())},
        {"id": "genewhip-sega-mapper-v1", "sha256": digest(mapper_fixture.read_bytes())},
    ]}
    (root / "share" / "genewhip" / "manifest.json").write_text(json.dumps(manifest))
    (root / "checksums.json").write_text(json.dumps({
        "bin/gw_headless": digest((root / "bin" / "gw_headless").read_bytes()),
        "bin/genewhip-desktop": digest((root / "bin" / "genewhip-desktop").read_bytes()),
    }))
    if mutate is not None:
        mutate(root)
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
        "genewhip-0.5.0-sdk-diagnostic-darwin-arm64.tar.gz",
        "genewhip-0.5.0-sdk-diagnostic-darwin-arm64.tar.gz.sha256",
        "genewhip-0.5.0-sdk-diagnostic-darwin-arm64.tar.gz.qualification.json",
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
        "module_version": "0.5.0",
        "version": "0.5.0",
        "outcome": "pass",
        "source_revision": "a" * 40,
        "run_id": "1",
        "run_attempt": "1",
    }
    path = linux.parent / adopt.LINUX_QUALIFICATION
    path.write_text(json.dumps(manifest))
    return path


def release_record(desktop: pathlib.Path, linux: pathlib.Path) -> dict:
    roster = asset_roster()
    roster[adopt.DESKTOP_ARCHIVE] = digest(desktop.read_bytes())
    roster[adopt.LINUX_ARCHIVE] = digest(linux.read_bytes())
    roster[adopt.LINUX_QUALIFICATION] = digest(
        write_linux_qualification(linux).read_bytes())
    return {
        "schema": "genewhip-v05-delivery-v1",
        "outcome": "qualified",
        "downloaded_bytes": "verified",
        "release_tag": "v0.5.0",
        "version": "0.5.0",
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


def main() -> int:
    checks = []

    def check(name):
        def register(function):
            checks.append((name, function))
            return function
        return register

    @check("adopter uses only 0.5.0 names and an eleven-asset roster")
    def _():
        assert adopt.RELEASE_TAG == "v0.5.0"
        assert adopt.EXPECTED_ASSET_COUNT == 11
        assert "0.5.0" in adopt.DESKTOP_ARCHIVE and "0.5.0" in adopt.LINUX_ARCHIVE

    @check("release accepts eleven verified 0.5.0 asset digests")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            archive = make_archive(scratch, adopt.DESKTOP_PREFIX)
            linux = scratch / adopt.LINUX_ARCHIVE
            linux.write_bytes(b"linux-archive")
            record = release_record(archive, linux)
            assert adopt.validate_release_record(record) == []
            verified = adopt.verify_release(record, scratch)
            assert verified["desktop_archive"] == archive
            assert verified["linux_qualification"]["module_sha256"] == "c" * 64

    @check("release rejects a roster that is not eleven assets")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            archive = make_archive(scratch, adopt.DESKTOP_PREFIX)
            linux = scratch / adopt.LINUX_ARCHIVE
            linux.write_bytes(b"linux-archive")
            record = release_record(archive, linux)
            del record["asset_digests"]["SHA256SUMS"]
            assert adopt.validate_release_record(record) == [
                "release-record-asset-roster-invalid"]

    @check("tampered archive digest fails closed")
    def _():
        with tempfile.TemporaryDirectory() as scratch:
            scratch = pathlib.Path(scratch)
            archive = make_archive(scratch, adopt.DESKTOP_PREFIX)
            linux = scratch / adopt.LINUX_ARCHIVE
            linux.write_bytes(b"linux-archive")
            record = release_record(archive, linux)
            archive.write_bytes(archive.read_bytes() + b"tamper")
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

    @check("a non-pass lane stays partial and is never promoted")
    def _():
        macos = {"schema": "genewhip-v05-adoption-macos-v1", "outcome": "pass",
                 "release_tag": "v0.5.0", "source_sha": "a" * 40,
                 "repository": adopt.REPOSITORY, "asset_digests": asset_roster(),
                 "runners": {"headless": {"sha256": "1" * 64}}, "host": "Darwin test arm64",
                 "save": {"outcome": "pass"}, "mapper": {"outcome": "pass"}}
        linux = {"schema": "genewhip-v05-adoption-linux-v1", "outcome": "fail",
                 "release_tag": "v0.5.0", "source_sha": "a" * 40,
                 "repository": adopt.REPOSITORY, "asset_digests": asset_roster(),
                 "module_sha256": "2" * 64, "host": "Linux x86_64",
                 "blocker": "hosted workflow not deployed", "save": {}, "mapper": {}}
        combined = adopt.combine_macos_linux(macos, linux)
        assert combined["adoption_outcome"] == "partial"
        assert combined["lanes"]["linux"]["outcome"] == "fail"
        assert combined["lanes"]["macos"]["downloaded_digest"] == "1" * 64
        assert adopt.validate_combined(combined) == []

    @check("validate refuses an adoption outcome the lanes do not support")
    def _():
        macos = {"schema": "genewhip-v05-adoption-macos-v1", "outcome": "pass",
                 "release_tag": "v0.5.0", "source_sha": "a" * 40,
                 "asset_digests": asset_roster(), "runners": {"headless": {"sha256": "1" * 64}}}
        linux = {"schema": "genewhip-v05-adoption-linux-v1", "outcome": "unknown",
                 "release_tag": "v0.5.0", "source_sha": "a" * 40,
                 "asset_digests": asset_roster(), "module_sha256": None}
        combined = adopt.combine_macos_linux(macos, linux)
        combined["adoption_outcome"] = "pass"
        assert adopt.validate_combined(combined) == [
            "combined-adoption-outcome-not-supported-by-lanes"]

    @check("privacy controls reject home paths, temp paths and emails")
    def _():
        adopt.assert_privacy({"note": "digest only"})
        for token in ("/Users/someone", "/tmp/scratch", "person@example.com"):
            raises(adopt.AdoptionError, adopt.assert_privacy, {"note": token})

    failures = 0
    for name, function in checks:
        try:
            function()
            print(f"PASS: {name}")
        except Exception as error:  # noqa: BLE001 - contract harness reports every failure
            failures += 1
            print(f"FAIL: {name}: {error}")
    print(f"{len(checks) - failures}/{len(checks)} v0.5 adoption contract controls passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
