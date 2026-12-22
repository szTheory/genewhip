#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the v0.8.0 downloaded-byte delivery verifier and its record."""
import argparse
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
QUALIFY = ROOT / "scripts/release/qualify_delivery.py"
PROMOTE = ROOT / "scripts/release/promote.py"
SOURCE_SHA = "a" * 40
REQUIRED_JOBS = ("required-ci", "v08-package", "release-source", "libretro", "attestation")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def job(name, conclusion="success"):
    return {"name": name, "status": "completed", "conclusion": conclusion}


class V08DeliveryContract(unittest.TestCase):
    def setUp(self):
        self.qualify = load("gw_qualify_v08", QUALIFY)
        self.promote = load("gw_promote_v08", PROMOTE)

    def record(self):
        return {
            "schema": "genewhip-v08-delivery-v1", "outcome": "qualified",
            "repository": "szTheory/genewhip", "version": "0.8.0",
            "release_tag": "v0.8.0", "source_sha": SOURCE_SHA,
            "source_commit": SOURCE_SHA, "tag_commit": SOURCE_SHA,
            "qualification": {"run_id": "123", "run_attempt": 2,
                              "workflow": ".github/workflows/ci.yml"},
            "publisher": {"run_id": "456", "run_attempt": 1,
                          "workflow": ".github/workflows/release.yml",
                          "correlation_id": "phase42-v080-aaaaaaaaaaaa-20261221T000000Z"},
            "publication": {
                "correlation_id": "phase42-v080-aaaaaaaaaaaa-20261221T000000Z",
                "observed_asset_count": 11, "publisher_run_attempt": 1,
                "publisher_run_id": "456",
                "release_signature_status": "unsigned_and_unnotarized",
                "source_sha": SOURCE_SHA, "tag": "v0.8.0",
                "tag_commit": SOURCE_SHA},
            "unknowns": self.promote.V08_UNKNOWNS,
            "unproven_claims": self.promote.V08_UNPROVEN_CLAIMS,
            "asset_digests": {name: "0" * 64
                              for name in self.qualify.expected_files(
                                  self.promote.V08_SPEC)},
            "release": {"tag": "v0.8.0", "version": "0.8.0", "source_sha": SOURCE_SHA,
                        "release_url": "https://github.com/szTheory/genewhip/releases/tag/v0.8.0",
                        "assets": []},
            "downloaded_bytes": "verified", "adoption": "not_run",
            "release_signature_status": "unsigned_and_unnotarized"}

    def downloaded_record(self):
        """The pre-publication downloaded-bytes record: base shape only."""
        record = self.record()
        for key in ("source_commit", "tag_commit", "publication",
                    "unknowns", "unproven_claims"):
            record.pop(key)
        record["adoption"] = "not_run"
        return record

    def test_v08_expected_files_are_eleven(self):
        expected = self.qualify.expected_files(self.promote.V08_SPEC)
        self.assertEqual(len(expected), 11)
        archives = set()
        for archive in self.promote.V08_ARCHIVES.values():
            archives.update({archive, archive + ".sha256",
                             archive + ".qualification.json"})
        archives.update({"inventory.json", "SHA256SUMS"})
        self.assertEqual(expected, archives)
        self.assertTrue(all("0.8.0" in name for name in self.promote.V08_ARCHIVES.values()))

    def test_v08_record_validator_accepts_and_rejects(self):
        record = self.record()
        self.assertEqual(self.qualify.validate_v08_delivery_record(record), [])
        self.assertEqual(self.qualify.validate_v08_delivery_record(
            record, require_publication=True), [])
        for mutation, expected in (
                ({**record, "schema": "genewhip-v07-delivery-v1"},
                 "v08-record-schema-invalid"),
                ({**record, "outcome": "failed"}, "v08-record-outcome-invalid"),
                ({**record, "version": "0.7.0", "release_tag": "v0.7.0"},
                 "v08-record-version-invalid"),
                ({**record, "release_tag": "v0.7.0"}, "v08-record-version-invalid"),
                ({**record, "asset_digests": {}}, "v08-record-asset-roster-invalid"),
                ({**record, "asset_digests": {key: value for key, value
                                              in record["asset_digests"].items()
                                              if not key.startswith("genewhip-0.8.0-")}},
                 "v08-record-asset-roster-invalid"),
                ({**record, "asset_digests": {**record["asset_digests"],
                                              "SHA256SUMS": "not-a-digest"}},
                 "v08-record-digest-invalid"),
                ({**record, "downloaded_bytes": "unverified"},
                 "v08-record-download-state-invalid"),
                ({**record, "adoption": "not-a-state"},
                 "v08-record-adoption-invalid"),
                ({**record, "release_signature_status": "signed"},
                 "v08-record-signature-status-invalid"),
                ({**record, "release": {**record["release"], "source_sha": "b" * 40}},
                 "v08-record-release-source-invalid"),
                ({**record, "release": {**record["release"], "release_url": "wrong"}},
                 "v08-record-release-url-invalid"),
                ({**record, "publisher": {"run_id": "x"}}, "v08-record-publisher-invalid"),
                ({**record, "publication": {**record["publication"],
                                            "publisher_run_id": "999"}},
                 "v08-record-publication-invalid"),
                ({**record, "publication": {**record["publication"],
                                            "observed_asset_count": 10}},
                 "v08-record-publication-invalid"),
                ({**record, "unknowns": {}}, "v08-record-unknowns-invalid"),
                ({**record, "unproven_claims": []},
                 "v08-record-unproven-claims-invalid"),
                ({**record, "source_commit": "b" * 40},
                 "v08-record-source-commit-invalid"),
                ({**record, "tag_commit": "b" * 40},
                 "v08-record-tag-commit-invalid"),
                ({**record, "repository": "not a repository"},
                 "v08-record-repository-invalid"),
                ({**record, "source_sha": "short"}, "v08-record-source-invalid")):
            with self.subTest(mutation=expected):
                self.assertIn(expected,
                              self.qualify.validate_v08_delivery_record(mutation))

    def test_v08_downloaded_record_uses_the_base_shape(self):
        downloaded = self.downloaded_record()
        self.assertEqual(
            self.qualify.validate_v08_delivery_record(downloaded), [])
        self.assertEqual(
            self.qualify.validate_v08_delivery_record(
                downloaded, require_publication=True),
            ["v08-record-source-commit-invalid"])
        # A release record always carries the publication block, so it is
        # checked even without the opt-in flag; deleting it cannot downgrade
        # the record to the base shape.
        missing = self.record()
        del missing["publication"]
        self.assertIn(
            "v08-record-publication-invalid",
            self.qualify.validate_v08_delivery_record(missing))

    def test_v08_download_identity_is_rejected_before_any_network(self):
        bad = argparse.Namespace(version="0.7.0", release_tag="v0.7.0",
                                 repository="szTheory/genewhip", source_sha=SOURCE_SHA,
                                 run_id="123", run_attempt=2,
                                 evidence_out=pathlib.Path("/tmp/v08-evidence.json"),
                                 download_dir=pathlib.Path("/tmp/v08-download"))
        with self.assertRaises(self.qualify.DeliveryError):
            self.qualify.resolve_v08_download_context(bad)

    def test_v08_context_requires_the_five_v08_jobs(self):
        args = argparse.Namespace(
            version="0.8.0", release_tag="v0.8.0", repository="szTheory/genewhip",
            source_sha=SOURCE_SHA, run_id="123", run_attempt=2,
            evidence_out=pathlib.Path("/tmp/v08-evidence.json"),
            download_dir=pathlib.Path("/tmp/v08-download"))
        identity = {"path": ".github/workflows/ci.yml", "head_sha": SOURCE_SHA,
                    "event": "push", "status": "completed", "conclusion": "success",
                    "head_branch": "main", "id": "123", "run_attempt": 2}

        def run_with(jobs):
            return {"event": "push", "headSha": SOURCE_SHA, "status": "completed",
                    "conclusion": "success", "databaseId": "123", "attempt": 2,
                    "jobs": jobs}

        with mock.patch.object(self.qualify, "_gh_json",
                               side_effect=lambda argv: run_with(
                                   [job(name) for name in REQUIRED_JOBS])
                               if argv and argv[0] == "run" else identity):
            context = self.qualify.resolve_v08_download_context(args)
            self.assertEqual(context["run"]["databaseId"], "123")

        for missing in REQUIRED_JOBS:
            jobs = [job(name) for name in REQUIRED_JOBS if name != missing]
            with self.subTest(missing=missing), \
                    mock.patch.object(self.qualify, "_gh_json",
                                      side_effect=lambda argv, jobs=jobs: run_with(jobs)
                                      if argv and argv[0] == "run" else identity), \
                    self.assertRaisesRegex(self.qualify.DeliveryError,
                                           "v08-source-required-job-invalid"):
                self.qualify.resolve_v08_download_context(args)

        duplicate = [job(name) for name in REQUIRED_JOBS] + [job("release-source")]
        with mock.patch.object(self.qualify, "_gh_json",
                               side_effect=lambda argv: run_with(duplicate)
                               if argv and argv[0] == "run" else identity), \
                self.assertRaisesRegex(self.qualify.DeliveryError,
                                       "v08-source-required-job-invalid"):
            self.qualify.resolve_v08_download_context(args)

    def test_validate_v08_evidence_prints_the_fixed_shape(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = pathlib.Path(scratch) / "delivery.json"
            path.write_text(json.dumps(self.record()))
            result = subprocess.run(
                [sys.executable, "-I", str(QUALIFY), "--validate-v08-evidence", str(path)],
                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout),
                         {"valid": True, "record_complete": True,
                          "external_claims_reverified": False})


if __name__ == "__main__":
    unittest.main(verbosity=1)
