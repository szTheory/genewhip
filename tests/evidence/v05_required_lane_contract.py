#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the v0.5 required-lane roster and the parallel v05 packaging lane."""
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
AGGREGATE = ROOT / "scripts/ci/aggregate.py"
NORMAL = ("safety", "performance", "product-smoke", "libretro", "v05-package")
DISPATCH = ("safety", "performance", "product-smoke", "gameplay", "desktop", "package",
            "phase7-fast", "v02-release-qualification")
LEGACY = ("gameplay", "desktop", "package", "phase7-fast")


def load_aggregate():
    spec = importlib.util.spec_from_file_location("gw_v05_aggregate", AGGREGATE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def job_body(text, name):
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
    return match["body"] if match else None


class V05RequiredLaneContract(unittest.TestCase):
    def test_per_event_rosters_include_v05_package(self):
        module = load_aggregate()
        for event, ref in (("pull_request", "refs/pull/7/merge"),
                           ("merge_group", "refs/heads/main"),
                           ("push", "refs/heads/main")):
            self.assertEqual(module.required_lanes_for(event, ref), NORMAL, event)
        self.assertEqual(module.required_lanes_for("workflow_dispatch", "refs/heads/main"),
                         DISPATCH)
        self.assertIn("v05-package", module.RUN_BOUND_LANES)
        self.assertNotIn("v04-package", module.required_lanes_for("pull_request",
                                                                  "refs/pull/7/merge"))

    def test_v05_package_is_skipped_on_dispatch(self):
        module = load_aggregate()
        base = {name: {"result": "success", "outputs": {
            "source_sha": "1" * 40, "head_sha": "1" * 40, "base_sha": "1" * 40,
            "run_id": "1", "run_attempt": "1", "event_name": "workflow_dispatch"}}
            for name in NORMAL + LEGACY + ("v02-release-qualification",)}
        base["v05-package"] = {"result": "skipped", "outputs": {}}
        base["libretro"] = {"result": "skipped", "outputs": {}}
        base["attestation"] = {"result": "success", "outputs": {
            "source_sha": "1" * 40, "head_sha": "1" * 40, "base_sha": "1" * 40}}
        self.assertEqual(module.validate_lanes(base, "workflow_dispatch", "1" * 40,
                                               "1" * 40, "1" * 40, "refs/heads/main",
                                               "1", "1"), [])
        active = {key: dict(value) for key, value in base.items()}
        active["v05-package"] = dict(base["safety"])
        self.assertIn("v05-lane-must-skip-unselected-event", module.validate_lanes(
            active, "workflow_dispatch", "1" * 40, "1" * 40, "1" * 40,
            "refs/heads/main", "1", "1"))

    def test_legacy_lanes_stay_dispatch_only(self):
        text = WORKFLOW.read_text()
        for name in LEGACY:
            body = job_body(text, name)
            self.assertIsNotNone(body, f"job-missing:{name}")
            first = body.strip().splitlines()[0]
            self.assertIn("github.event_name == 'workflow_dispatch'", first,
                          f"legacy-lane-not-dispatch-only:{name}")

    def test_libretro_job_packages_the_v05_core(self):
        text = WORKFLOW.read_text()
        libretro = job_body(text, "libretro")
        self.assertIn("Package tested Linux x86_64 core (v0.5.0)", libretro)
        self.assertIn("--version 0.5.0", libretro)
        self.assertIn("--output-dir build/libretro-release-v05", libretro)
        self.assertIn("libretro-input-v05-${{ github.run_id }}-${{ github.run_attempt }}",
                      libretro)
        self.assertNotIn("--version 0.4.0", libretro)

    def test_v05_package_job_builds_scans_and_exports_the_exact_bundle(self):
        text = WORKFLOW.read_text()
        job = job_body(text, "v05-package")
        self.assertIsNotNone(job, "v05-package-job-missing")
        for invocation in ("scripts/package_sdk.py --release-version 0.5.0",
                           "scripts/package_desktop.py --release-version 0.5.0",
                           "promote.py prepare --release-version 0.5.0"):
            self.assertIn(invocation, job)
        self.assertIn("tests/evidence/v05_inventory_contract.py", job)
        self.assertIn("tests/evidence/v05_package_contract.py", job)
        self.assertIn("tests/evidence/release_staging_hygiene_contract.py --root . "
                      "--staging build/v05-release-assets", job)
        self.assertIn("name: v05-release-input-${{ github.run_id }}-${{ github.run_attempt }}",
                      job)
        self.assertIn("name: v05-release-identity-${{ github.run_id }}-${{ github.run_attempt }}",
                      job)
        self.assertNotIn("prepare_evidence_dependencies.sh", job)

    def test_attestation_consumes_only_the_v05_bundle(self):
        text = WORKFLOW.read_text()
        attest = job_body(text, "attestation")
        self.assertIsNotNone(attest, "attestation-job-missing")
        self.assertIn("needs.v05-package.result == 'success'", attest)
        self.assertIn("needs: [package, v05-package, v02-package, "
                      "v02-release-qualification, libretro]", attest)
        self.assertIn("verify --version 0.5.0", attest)
        self.assertIn("v05-release-input-${{ github.run_id }}-${{ github.run_attempt }}", attest)
        self.assertIn("v05-release-identity-${{ github.run_id }}-${{ github.run_attempt }}", attest)
        self.assertIn("build/v05-release-assets/*.tar.gz,build/v05-release-assets/inventory.json",
                      attest)
        # No consumer of the retired per-lane libretro artifacts or v04 bundle remains.
        self.assertNotIn("libretro-identity-", text)
        self.assertNotIn("build/libretro-release-assets", text)
        self.assertNotIn("build/libretro-identity", text)
        self.assertNotIn("v04-release-input-", text)
        self.assertNotIn("v04-release-identity-", text)

    def test_retired_v04_package_job_is_absent(self):
        text = WORKFLOW.read_text()
        self.assertIsNone(job_body(text, "v04-package"), "retired v04-package job still present")
        self.assertNotIn("--release-version 0.4.0", text)
        self.assertNotIn("verify --version 0.4.0", text)


if __name__ == "__main__":
    unittest.main(verbosity=1)
