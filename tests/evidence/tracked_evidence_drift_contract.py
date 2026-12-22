#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tracked-evidence writers refuse drift, and --check leaves the record untouched."""
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
RECORD_SCRIPT = ROOT / "tests/evidence/corpus_checkpoint_record.py"
COMPARE_SCRIPT = ROOT / "tools/evidence/fm_compare/compare.py"
COMMITTED_RECORD = ROOT / "evidence" / "phase12-corpus-checkpoint.json"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


record_module = load(RECORD_SCRIPT, "gw_tracked_evidence_corpus_record")
compare_module = load(COMPARE_SCRIPT, "gw_tracked_evidence_fm_compare")


def record_payload(document):
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()


class TrackedEvidenceDriftContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def record_path(self):
        return pathlib.Path(self.tmp.name) / "nested" / "record.json"

    def ledger_path(self):
        return pathlib.Path(self.tmp.name) / "evidence" / "ledger.json"

    def test_corpus_record_writes_a_new_file(self):
        out = self.record_path()
        self.assertTrue(record_module.write_record({"schema": record_module.SCHEMA}, out))
        self.assertEqual(out.read_bytes(), record_payload({"schema": record_module.SCHEMA}))

    def test_identical_corpus_rewrite_is_not_drift(self):
        out = self.record_path()
        record_module.write_record({"schema": record_module.SCHEMA}, out)
        before = out.read_bytes()
        self.assertFalse(record_module.write_record({"schema": record_module.SCHEMA}, out))
        self.assertEqual(out.read_bytes(), before)

    def test_corpus_drift_is_refused_without_refresh(self):
        out = self.record_path()
        record_module.write_record({"schema": record_module.SCHEMA}, out)
        before = out.read_bytes()
        changed = {"schema": record_module.SCHEMA,
                   "visible_review": {"status": "confirmed"}}
        with self.assertRaises(record_module.RecordError) as caught:
            record_module.write_record(changed, out)
        self.assertIn("output drift", str(caught.exception))
        self.assertEqual(out.read_bytes(), before)

    def test_corpus_refresh_replaces_drifted_bytes(self):
        out = self.record_path()
        record_module.write_record({"schema": record_module.SCHEMA}, out)
        changed = {"schema": record_module.SCHEMA,
                   "visible_review": {"status": "confirmed"}}
        self.assertTrue(record_module.write_record(changed, out, refresh=True))
        self.assertEqual(out.read_bytes(), record_payload(changed))

    def test_ledger_writer_refuses_drift_and_requires_refresh(self):
        out = self.ledger_path()
        first = compare_module.encode_ledger({"schema": "synthetic-fm-ledger"})
        changed = compare_module.encode_ledger(
            {"schema": "synthetic-fm-ledger", "scripts": {}})
        self.assertTrue(compare_module.write_ledger_bytes(out, first))
        self.assertFalse(compare_module.write_ledger_bytes(out, first))
        with self.assertRaises(compare_module.EvidenceError) as caught:
            compare_module.write_ledger_bytes(out, changed)
        self.assertIn("ledger drift", str(caught.exception))
        self.assertEqual(out.read_bytes(), first)
        self.assertTrue(compare_module.write_ledger_bytes(out, changed, refresh=True))
        self.assertEqual(out.read_bytes(), changed)

    def test_ledger_size_cap_precedes_any_write(self):
        out = self.ledger_path()
        with self.assertRaises(compare_module.EvidenceError) as caught:
            payload = compare_module.encode_ledger({"big": "x" * (2 * 1024 * 1024)})
            compare_module.write_ledger_bytes(out, payload)
        self.assertIn("exceeds 2 MiB", str(caught.exception))
        self.assertFalse(out.exists())

    def test_check_leaves_the_committed_record_unchanged(self):
        before = hashlib.sha256(COMMITTED_RECORD.read_bytes()).hexdigest()
        result = subprocess.run(
            [sys.executable, "-I", str(RECORD_SCRIPT), "--check", "--out",
             str(COMMITTED_RECORD)],
            cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(hashlib.sha256(COMMITTED_RECORD.read_bytes()).hexdigest(), before)
        refused = subprocess.run(
            [sys.executable, "-I", str(RECORD_SCRIPT), "--check", "--refresh", "--out",
             str(COMMITTED_RECORD)],
            cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(refused.returncode, 1, refused.stdout)
        self.assertIn("--refresh is valid only with --aggregate", refused.stderr)
        self.assertEqual(hashlib.sha256(COMMITTED_RECORD.read_bytes()).hexdigest(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
