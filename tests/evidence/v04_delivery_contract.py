#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the v0.4.0 protected publisher and downloaded-byte verifier."""
import argparse
import importlib.util
import sys
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROMOTE = ROOT / "scripts/release/promote.py"
QUALIFY = ROOT / "scripts/release/qualify_delivery.py"
RELEASE_WORKFLOW = ROOT / ".github/workflows/release.yml"
SOURCE_SHA = "a" * 40


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class FakeGitHub:
    def __init__(self, jobs):
        self.repository = "szTheory/genewhip"
        self.jobs = jobs

    def get(self, path):
        return {"jobs": self.jobs}


def job(name, conclusion="success"):
    return {"name": name, "status": "completed", "conclusion": conclusion}


class V04DeliveryContract(unittest.TestCase):
    def setUp(self):
        self.promote = load("gw_promote_v04", PROMOTE)
        self.qualify = load("gw_qualify_v04", QUALIFY)

    def test_publisher_requires_all_four_release_jobs(self):
        base = [job("required-ci"), job("v04-package"), job("libretro"), job("attestation")]
        self.promote.GitHub.verify_required_check(FakeGitHub(base), "123", 2, "0.4.0")
        for missing in ("v04-package", "libretro", "attestation", "required-ci"):
            jobs = [row for row in base if row["name"] != missing]
            with self.subTest(missing=missing), self.assertRaises(self.promote.PromotionError):
                self.promote.GitHub.verify_required_check(FakeGitHub(jobs), "123", 2, "0.4.0")
        failed = [row if row["name"] != "libretro" else job("libretro", "failure") for row in base]
        with self.assertRaisesRegex(self.promote.PromotionError,
                                    "libretro-qualification-job-not-success"):
            self.promote.GitHub.verify_required_check(FakeGitHub(failed), "123", 2, "0.4.0")
        duplicate = base + [job("required-ci")]
        with self.assertRaisesRegex(self.promote.PromotionError,
                                    "required-qualification-check-not-success"):
            self.promote.GitHub.verify_required_check(FakeGitHub(duplicate), "123", 2, "0.4.0")

    def test_release_workflow_offers_only_the_guarded_v08_path(self):
        """Historical v0.4 record: the live workflow now routes dispatch to v0.8.0.

        The v04 promote/qualify controls above remain; the live v0.4.0 dispatch
        path is retired and must not be reintroduced even though this contract
        still pins the v04 publisher job set for the historical release.
        """
        text = RELEASE_WORKFLOW.read_text()
        self.assertIn("          - 0.8.0\n", text)
        self.assertNotIn("          - 0.7.0\n", text)
        self.assertNotIn("          - 0.6.0\n", text)
        self.assertNotIn("          - 0.5.0\n", text)
        self.assertNotIn("          - 0.4.0\n", text)
        self.assertIn("v08-release-input-${{ inputs.run_id }}-${{ inputs.run_attempt }}", text)
        self.assertNotIn("v07-release-input-", text)
        self.assertNotIn("v06-release-input-", text)
        self.assertNotIn("v05-release-input-", text)
        self.assertNotIn("v04-release-input-", text)
        self.assertIn("refs/heads/main", text)
        self.assertIn("release_version", text)
        for forbidden in ("cmake", "package_sdk", "package_desktop"):
            self.assertNotIn(forbidden, text)

    def test_v04_record_validator_accepts_and_rejects(self):
        digests = {name: "0" * 64 for name in self.qualify._v04_expected_files()}
        record = {
            "schema": "genewhip-v04-delivery-v1", "outcome": "qualified",
            "repository": "szTheory/genewhip", "version": "0.4.0",
            "release_tag": "v0.4.0", "source_sha": SOURCE_SHA,
            "qualification": {"run_id": "123", "run_attempt": 2,
                              "workflow": ".github/workflows/ci.yml"},
            "publisher": {"run_id": "456", "run_attempt": 1,
                          "workflow": ".github/workflows/release.yml",
                          "correlation_id": "phase13-v040-aaaaaaaaaaaa-20261211T000000Z"},
            "asset_digests": digests,
            "release": {"tag": "v0.4.0", "version": "0.4.0", "source_sha": SOURCE_SHA,
                        "release_url": "https://github.com/szTheory/genewhip/releases/tag/v0.4.0",
                        "assets": []},
            "downloaded_bytes": "verified", "adoption": "not_run",
            "release_signature_status": "unsigned_and_unnotarized"}
        self.assertEqual(self.qualify.validate_v04_delivery_record(record), [])
        for mutation, expected in (
                ({**record, "schema": "wrong"}, "v04-record-schema-invalid"),
                ({**record, "downloaded_bytes": "unverified"}, "v04-record-download-state-invalid"),
                ({**record, "release_tag": "v0.3.1"}, "v04-record-version-invalid"),
                ({**record, "asset_digests": {}}, "v04-record-asset-roster-invalid"),
                ({**record, "release_signature_status": "signed"},
                 "v04-record-signature-status-invalid")):
            self.assertIn(expected, self.qualify.validate_v04_delivery_record(mutation))

    def test_v04_download_identity_is_rejected_before_any_network(self):
        bad = argparse.Namespace(version="0.3.1", release_tag="v0.3.1",
                                 repository="szTheory/genewhip", source_sha=SOURCE_SHA,
                                 run_id="123", run_attempt=2,
                                 evidence_out=pathlib.Path("/tmp/v04-evidence.json"),
                                 download_dir=pathlib.Path("/tmp/v04-download"))
        with self.assertRaises(self.qualify.DeliveryError):
            self.qualify.resolve_v04_download_context(bad)


if __name__ == "__main__":
    unittest.main(verbosity=1)
