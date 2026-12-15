#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the v0.5.0 downloaded-byte delivery verifier and its record."""
import argparse
import importlib.util
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
QUALIFY = ROOT / "scripts/release/qualify_delivery.py"
PROMOTE = ROOT / "scripts/release/promote.py"
SOURCE_SHA = "a" * 40


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def job(name, conclusion="success"):
    return {"name": name, "status": "completed", "conclusion": conclusion}


class V05DeliveryContract(unittest.TestCase):
    def setUp(self):
        self.qualify = load("gw_qualify_v05", QUALIFY)
        self.promote = load("gw_promote_v05", PROMOTE)

    def record(self):
        return {
            "schema": "genewhip-v05-delivery-v1", "outcome": "qualified",
            "repository": "szTheory/genewhip", "version": "0.5.0",
            "release_tag": "v0.5.0", "source_sha": SOURCE_SHA,
            "qualification": {"run_id": "123", "run_attempt": 2,
                              "workflow": ".github/workflows/ci.yml"},
            "publisher": {"run_id": "456", "run_attempt": 1,
                          "workflow": ".github/workflows/release.yml",
                          "correlation_id": "phase20-v050-aaaaaaaaaaaa-20261215T000000Z"},
            "asset_digests": {name: "0" * 64
                              for name in self.qualify._v05_expected_files()},
            "release": {"tag": "v0.5.0", "version": "0.5.0", "source_sha": SOURCE_SHA,
                        "release_url": "https://github.com/szTheory/genewhip/releases/tag/v0.5.0",
                        "assets": []},
            "downloaded_bytes": "verified", "adoption": "not_run",
            "release_signature_status": "unsigned_and_unnotarized"}

    def test_v05_expected_files_are_eleven(self):
        self.assertEqual(len(self.qualify._v05_expected_files()), 11)
        expected = set()
        for archive in self.promote.V05_ARCHIVES.values():
            expected.update({archive, archive + ".sha256",
                             archive + ".qualification.json"})
        expected.update({"inventory.json", "SHA256SUMS"})
        self.assertEqual(self.qualify._v05_expected_files(), expected)
        self.assertTrue(all("0.5.0" in name for name in self.promote.V05_ARCHIVES.values()))

    def test_v05_record_validator_accepts_and_rejects(self):
        record = self.record()
        self.assertEqual(self.qualify.validate_v05_delivery_record(record), [])
        for mutation, expected in (
                ({**record, "schema": "genewhip-v04-delivery-v1"},
                 "v05-record-schema-invalid"),
                ({**record, "version": "0.4.0", "release_tag": "v0.4.0"},
                 "v05-record-version-invalid"),
                ({**record, "release_tag": "v0.4.0"}, "v05-record-version-invalid"),
                ({**record, "asset_digests": {}}, "v05-record-asset-roster-invalid"),
                ({**record, "asset_digests": {**record["asset_digests"],
                                              "SHA256SUMS": "not-a-digest"}},
                 "v05-record-digest-invalid"),
                ({**record, "downloaded_bytes": "unverified"},
                 "v05-record-download-state-invalid"),
                ({**record, "release_signature_status": "signed"},
                 "v05-record-signature-status-invalid"),
                ({**record, "release": {**record["release"], "source_sha": "b" * 40}},
                 "v05-record-release-source-invalid"),
                ({**record, "release": {**record["release"], "release_url": "wrong"}},
                 "v05-record-release-url-invalid"),
                ({**record, "publisher": {"run_id": "x"}}, "v05-record-publisher-invalid")):
            with self.subTest(mutation=expected):
                self.assertIn(expected,
                              self.qualify.validate_v05_delivery_record(mutation))

    def test_v05_download_identity_is_rejected_before_any_network(self):
        bad = argparse.Namespace(version="0.4.0", release_tag="v0.4.0",
                                 repository="szTheory/genewhip", source_sha=SOURCE_SHA,
                                 run_id="123", run_attempt=2,
                                 evidence_out=pathlib.Path("/tmp/v05-evidence.json"),
                                 download_dir=pathlib.Path("/tmp/v05-download"))
        with self.assertRaises(self.qualify.DeliveryError):
            self.qualify.resolve_v05_download_context(bad)

    def test_v05_context_requires_v05_package_and_attestation_jobs(self):
        args = argparse.Namespace(
            version="0.5.0", release_tag="v0.5.0", repository="szTheory/genewhip",
            source_sha=SOURCE_SHA, run_id="123", run_attempt=2,
            evidence_out=pathlib.Path("/tmp/v05-evidence.json"),
            download_dir=pathlib.Path("/tmp/v05-download"))
        identity = {"path": ".github/workflows/ci.yml", "head_sha": SOURCE_SHA,
                    "event": "push", "status": "completed", "conclusion": "success",
                    "head_branch": "main", "id": "123", "run_attempt": 2}

        def run_with(jobs):
            return {"event": "push", "headSha": SOURCE_SHA, "status": "completed",
                    "conclusion": "success", "databaseId": "123", "attempt": 2,
                    "jobs": jobs}

        with mock.patch.object(self.qualify, "_gh_json",
                               side_effect=lambda argv: run_with(
                                   [job("required-ci"), job("v05-package"),
                                    job("libretro"), job("attestation")])
                               if argv and argv[0] == "run" else identity):
            context = self.qualify.resolve_v05_download_context(args)
            self.assertEqual(context["run"]["databaseId"], "123")

        for missing in ("required-ci", "v05-package", "libretro", "attestation"):
            jobs = [row for row in (job("required-ci"), job("v05-package"),
                                    job("libretro"), job("attestation"))
                    if row["name"] != missing]
            with self.subTest(missing=missing), \
                    mock.patch.object(self.qualify, "_gh_json",
                                      side_effect=lambda argv, jobs=jobs: run_with(jobs)
                                      if argv and argv[0] == "run" else identity), \
                    self.assertRaisesRegex(self.qualify.DeliveryError,
                                           "v05-source-required-job-invalid"):
                self.qualify.resolve_v05_download_context(args)


if __name__ == "__main__":
    unittest.main(verbosity=1)
