#!/usr/bin/env python3
"""Offline contracts for the exact-byte Phase 9 publication auditor."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "phase9_publication_audit", ROOT / "scripts/evidence/phase9_publication_audit.py"
)
AUDIT = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(AUDIT)


def archive(members: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return output.getvalue()


def artifact_zip(members: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return output.getvalue()


class PublicationAuditContracts(unittest.TestCase):
    def setUp(self):
        self.members = {
            "LIBRETRO-HEADER-LICENSE.txt": b"MIT license\n",
            "LICENSE": b"MIT License\nCopyright Genewhip contributors\n",
            "genewhip_libretro.info": b"display_name = \"Genewhip\"\n",
            "genewhip_libretro.so": b"\x7fELF\x00public test binary",
        }
        self.items = [
            {"name": "asset.tar.gz", "kind": "archive", "identity": ["src", 1, "sha"], "data": archive(self.members)},
            {"name": "run.log", "kind": "text", "identity": ["src", 1, "sha"], "data": b"public qualification complete\n"},
        ]
        self.expected = {"asset.tar.gz", "run.log"}

    def test_known_clean_inventory_passes(self):
        result = AUDIT.audit_inventory(self.items, self.expected, deadline=time.monotonic() + 5)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["coverage"]["inspected_count"], 2)

    def test_private_marker_in_text_and_binary_is_detected(self):
        for payload in (b"error at " + b"/" + b"Users" + b"/alice/private/game.rom",
                        b"\x7fELF\x00password=secret-value"):
            items = [dict(item) for item in self.items]
            items[1]["data"] = payload
            result = AUDIT.audit_inventory(items, self.expected, deadline=time.monotonic() + 5)
            self.assertTrue({"personal_path_marker", "credential_marker", "private_content_path_marker"} & {f["category"] for f in result["findings"]})

    def test_github_redaction_and_protocol_labels_are_not_secrets(self):
        findings = []
        AUDIT.inspect_bytes(b"token: ***\nauthorization: Bearer\n", findings)
        self.assertEqual(findings, [])
        AUDIT.inspect_bytes(b"token: actual-value", findings)
        self.assertEqual(findings, [{"category": "credential_marker"}])

    def test_unknown_rom_payload_fails_and_admitted_project_fixture_is_identity_bound(self):
        findings = []
        self.assertIsNone(AUDIT.fixture_member("commercial-game.rom", b"unknown", findings))
        self.assertEqual(findings, [{"category": "unclassified_content_payload"}])
        findings = []
        fixture = AUDIT.fixture_member("raster-toy.bin", (ROOT / "fixtures/raster-toy/toy.bin").read_bytes(), findings)
        self.assertEqual(fixture["fixture_id"], "genewhip-raster-toy-v1")
        self.assertEqual(fixture["rights"], "project-mit")
        self.assertEqual(findings, [])

    def test_missing_duplicate_conflicting_and_unexpected_rosters_fail_closed(self):
        for items in (self.items[:1], self.items + [dict(self.items[0])],
                      [dict(self.items[0]), {**self.items[1], "identity": ["other", 1, "sha"]}],
                      self.items + [{**self.items[1], "name": "unlisted"}]):
            result = AUDIT.audit_inventory(items, self.expected, deadline=time.monotonic() + 5)
            self.assertNotEqual(result["status"], "complete")

    def test_order_does_not_change_normalized_findings_or_digest(self):
        first = AUDIT.audit_inventory(self.items, self.expected, deadline=time.monotonic() + 5)
        second = AUDIT.audit_inventory(list(reversed(self.items)), self.expected, deadline=time.monotonic() + 5)
        self.assertEqual(first["inventory_digest"], second["inventory_digest"])
        self.assertEqual(first["findings"], second["findings"])

    def test_archive_links_paths_extra_members_and_decompression_caps_fail(self):
        for members in (
            {**self.members, "../secret": b"private"},
            {**self.members, "extra.txt": b"unexpected"},
            {**self.members, "secret": b"/" + b"Users" + b"/alice/ROMs/game.bin"},
        ):
            items = [dict(item) for item in self.items]
            items[0]["data"] = archive(members)
            result = AUDIT.audit_inventory(items, self.expected, deadline=time.monotonic() + 5)
            self.assertNotEqual(result["status"], "complete")
        items = [dict(item) for item in self.items]
        items[0]["data"] = archive({"large": b"x" * (AUDIT.MAX_MEMBER_BYTES + 1)})
        result = AUDIT.audit_inventory(items, self.expected, deadline=time.monotonic() + 5)
        self.assertNotEqual(result["status"], "complete")

    def test_production_zip_reader_audits_members_and_rejects_traversal(self):
        findings = []
        clean = AUDIT.inspect_zip(artifact_zip({"report.json": b'{"status":"pass"}\n'}), findings, time.monotonic() + 5,
                                  expected_names={"report.json"})
        self.assertEqual(findings, [])
        self.assertEqual(clean["members"][0]["name"], "report.json")
        findings = []
        AUDIT.inspect_zip(artifact_zip({"../outside.json": b"private"}), findings, time.monotonic() + 5,
                          expected_names={"../outside.json"})
        self.assertIn("artifact_member_invalid", {f["category"] for f in findings})
        findings = []
        AUDIT.inspect_zip(artifact_zip({"commercial-game.rom": b"unknown"}), findings, time.monotonic() + 5,
                          expected_names={"commercial-game.rom"})
        self.assertIn("unclassified_content_payload", {f["category"] for f in findings})
        findings = []
        AUDIT.inspect_zip(artifact_zip({"unknown.dat": b"private ROM bytes"}), findings,
                          time.monotonic() + 5, expected_names={"known.json"})
        self.assertIn("artifact_member_invalid", {f["category"] for f in findings})

    def test_cached_reader_rejects_symlinks_and_checks_bounded_regular_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "source.bin"
            source.write_bytes(b"exact bytes")
            self.assertEqual(AUDIT.bounded_local_read(source, limit=32), b"exact bytes")
            with self.assertRaises(AUDIT.AuditError):
                AUDIT.bounded_local_read(source, limit=4)
            link = root / "link.bin"
            link.symlink_to(source)
            with self.assertRaises(OSError):
                AUDIT.bounded_local_read(link, limit=32)

    def test_atomic_report_refuses_symlink_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "report.json"
            report = {"status": "incomplete", "inventory_digest": "a" * 64}
            AUDIT.atomic_write(target, report)
            original = target.read_bytes()
            AUDIT.atomic_write(target, report)
            self.assertEqual(target.read_bytes(), original)
            link = Path(td) / "link.json"
            link.symlink_to(target)
            with self.assertRaises(AUDIT.AuditError):
                AUDIT.atomic_write(link, report)

    def test_interrupted_atomic_write_never_publishes_partial_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "report.json"
            target.write_bytes(b'{"status":"old"}\n')
            with self.assertRaises(AUDIT.AuditError):
                AUDIT.atomic_write(target, {"status": "complete"}, before_replace=lambda: (_ for _ in ()).throw(OSError("injected")))
            self.assertEqual(json.loads(target.read_text()), {"status": "old"})
            self.assertEqual(list(Path(td).glob("*.tmp")), [])

    def test_concurrent_replace_publishes_one_whole_report(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "report.json"
            reports = [{"status": "one", "payload": "a" * 10000}, {"status": "two", "payload": "b" * 10000}]
            threads = [threading.Thread(target=AUDIT.atomic_write, args=(target, report)) for report in reports]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertIn(json.loads(target.read_text()), reports)
            self.assertEqual(list(Path(td).glob("*.tmp")), [])

    def test_empty_inventory_is_incomplete(self):
        result = AUDIT.audit_inventory([], self.expected, deadline=time.monotonic() + 5)
        self.assertEqual(result["status"], "incomplete")

    def test_remaining_budget_accounts_for_release_archive_expansion(self):
        consumed = 61_312 + 133_120
        self.assertEqual(AUDIT.remaining_byte_budget(consumed), AUDIT.MAX_TOTAL_AUDIT_BYTES - consumed)
        self.assertEqual(AUDIT.remaining_byte_budget(AUDIT.MAX_TOTAL_AUDIT_BYTES + 1), 0)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline-contract", action="store_true")
    parser.add_argument("--timeout-seconds", type=float, default=60)
    args = parser.parse_args()
    if not args.offline_contract or not 0 < args.timeout_seconds <= 60:
        parser.error("expected --offline-contract and timeout in (0, 60]")
    deadline = time.monotonic() + args.timeout_seconds
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PublicationAuditContracts)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() and time.monotonic() <= deadline else 1


if __name__ == "__main__":
    raise SystemExit(main())
