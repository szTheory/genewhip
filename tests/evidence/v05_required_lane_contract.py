#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the v0.9 required-lane roster, the v09 packaging lane and the
release-source lane."""
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
AGGREGATE = ROOT / "scripts/ci/aggregate.py"
PULL_REQUEST = ("safety-linux", "libretro", "changes", "base-judge")
PUSH_MAIN = ("safety", "performance", "product-smoke", "v09-package",
             "release-source", "libretro", "safety-linux")
DISPATCH = ("safety", "performance", "product-smoke", "gameplay", "desktop", "package",
            "phase7-fast", "v02-release-qualification")
LEGACY = ("gameplay", "desktop", "package", "phase7-fast")


def load_aggregate():
    spec = importlib.util.spec_from_file_location("gw_v06_aggregate", AGGREGATE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def job_body(text, name):
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
    return match["body"] if match else None


class V06RequiredLaneContract(unittest.TestCase):
    def test_per_event_rosters_include_v07_package_and_release_source(self):
        module = load_aggregate()
        for event, ref in (("pull_request", "refs/pull/7/merge"),
                           ("merge_group", "refs/heads/main")):
            self.assertEqual(module.required_lanes_for(event, ref), PULL_REQUEST, event)
        self.assertEqual(module.required_lanes_for("push", "refs/heads/main"), PUSH_MAIN)
        self.assertEqual(module.required_lanes_for("workflow_dispatch", "refs/heads/main"),
                         DISPATCH)
        self.assertIn("safety-linux", module.RUN_BOUND_LANES)
        self.assertIn("changes", module.RUN_BOUND_LANES)
        self.assertIn("base-judge", module.RUN_BOUND_LANES)
        self.assertIn("v09-package", module.RUN_BOUND_LANES)
        self.assertIn("release-source", module.RUN_BOUND_LANES)
        self.assertNotIn("v05-package", module.required_lanes_for("pull_request",
                                                                  "refs/pull/7/merge"))

    def test_v07_and_release_source_are_skipped_on_dispatch(self):
        module = load_aggregate()
        base = {name: {"result": "success", "outputs": {
            "source_sha": "1" * 40, "head_sha": "1" * 40, "base_sha": "1" * 40,
            "run_id": "1", "run_attempt": "1", "event_name": "workflow_dispatch"}}
            for name in PUSH_MAIN + LEGACY + ("v02-release-qualification",)}
        base["safety-linux"] = {"result": "skipped", "outputs": {}}
        base["v09-package"] = {"result": "skipped", "outputs": {}}
        base["release-source"] = {"result": "skipped", "outputs": {}}
        base["libretro"] = {"result": "skipped", "outputs": {}}
        base["changes"] = {"result": "skipped", "outputs": {}}
        base["base-judge"] = {"result": "skipped", "outputs": {}}
        base["macos-pr"] = {"result": "skipped", "outputs": {}}
        base["attestation"] = {"result": "success", "outputs": {
            "source_sha": "1" * 40, "head_sha": "1" * 40, "base_sha": "1" * 40}}
        self.assertEqual(module.validate_lanes(base, "workflow_dispatch", "1" * 40,
                                               "1" * 40, "1" * 40, "refs/heads/main",
                                               "1", "1"), [])
        active = {key: dict(value) for key, value in base.items()}
        active["v09-package"] = dict(base["safety"])
        self.assertIn("v09-lane-must-skip-unselected-event", module.validate_lanes(
            active, "workflow_dispatch", "1" * 40, "1" * 40, "1" * 40,
            "refs/heads/main", "1", "1"))
        active = {key: dict(value) for key, value in base.items()}
        active["release-source"] = dict(base["safety"])
        self.assertIn("release-source-lane-must-skip-unselected-event", module.validate_lanes(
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

    def test_libretro_job_packages_the_v07_core(self):
        text = WORKFLOW.read_text()
        libretro = job_body(text, "libretro")
        self.assertIsNotNone(libretro, "libretro-job-missing")
        self.assertIn("Package tested Linux x86_64 core (v0.12.0)", libretro)
        self.assertIn("--version 0.12.0", libretro)
        self.assertIn("--output-dir build/libretro-release-v09", libretro)
        self.assertIn("libretro-input-v09-${{ github.run_id }}-${{ github.run_attempt }}",
                      libretro)
        self.assertNotIn("--version 0.6.0", libretro)

    def test_v07_package_job_builds_scans_and_exports_the_exact_bundle(self):
        text = WORKFLOW.read_text()
        job = job_body(text, "v09-package")
        self.assertIsNotNone(job, "v09-package-job-missing")
        for invocation in ("scripts/package_sdk.py --release-version 0.12.0",
                           "scripts/package_desktop.py --release-version 0.12.0",
                           "promote.py prepare --release-version 0.12.0"):
            self.assertIn(invocation, job)
        self.assertIn("tests/evidence/v07_inventory_contract.py", job)
        self.assertIn("tests/evidence/v09_package_contract.py", job)
        self.assertIn("tests/evidence/v12_package_contract.py", job)
        self.assertIn("tests/evidence/release_staging_hygiene_contract.py --root . "
                      "--staging build/v09-release-assets", job)
        self.assertIn("name: v09-release-input-${{ github.run_id }}-${{ github.run_attempt }}",
                      job)
        self.assertIn("name: v09-release-identity-${{ github.run_id }}-${{ github.run_attempt }}",
                      job)
        self.assertNotIn("prepare_evidence_dependencies.sh", job)

    def test_release_source_job_builds_the_headless_tool_and_runs_the_contract(self):
        text = WORKFLOW.read_text()
        job = job_body(text, "release-source")
        self.assertIsNotNone(job, "release-source-job-missing")
        self.assertIn("if: github.event_name == 'push' && "
                      "github.ref == 'refs/heads/main'", job)
        self.assertIn("cmake -S . -B build/release-source", job)
        self.assertIn("-DGENEWHIP_BUILD_TOOLS=ON -DBUILD_TESTING=OFF", job)
        self.assertIn("cmake --build build/release-source --target gw_headless", job)
        self.assertIn("tests/evidence/release_source_contract.py", job)
        self.assertIn("--headless build/release-source/tools/session/gw_headless", job)
        self.assertIn("--bootcheck scripts/evidence/bootcheck.py", job)
        self.assertIn("--policy scripts/evidence/boot_policy.py", job)
        for output in ("run_id: ${{ github.run_id }}",
                       "run_attempt: ${{ github.run_attempt }}",
                       "event_name: ${{ github.event_name }}"):
            self.assertIn(output, job, f"release-source-output-missing:{output}")

    def test_attestation_consumes_only_the_v07_bundle(self):
        text = WORKFLOW.read_text()
        attest = job_body(text, "attestation")
        self.assertIsNotNone(attest, "attestation-job-missing")
        self.assertIn("needs.v09-package.result == 'success'", attest)
        self.assertIn("needs: [package, v09-package, v02-package, "
                      "v02-release-qualification, libretro]", attest)
        self.assertIn("verify --version 0.12.0", attest)
        self.assertIn("v09-release-input-${{ github.run_id }}-${{ github.run_attempt }}", attest)
        self.assertIn("v09-release-identity-${{ github.run_id }}-${{ github.run_attempt }}", attest)
        self.assertIn("build/v09-release-assets/*.tar.gz,build/v09-release-assets/inventory.json",
                      attest)
        # No consumer of the retired per-lane libretro artifacts or older bundles remains.
        self.assertNotIn("libretro-identity-", text)
        self.assertNotIn("build/libretro-release-assets", text)
        self.assertNotIn("build/libretro-identity", text)
        self.assertNotIn("v06-release-input-", text)
        self.assertNotIn("v06-release-identity-", text)
        self.assertNotIn("v05-release-input-", text)
        self.assertNotIn("v05-release-identity-", text)
        self.assertNotIn("v04-release-input-", text)
        self.assertNotIn("v04-release-identity-", text)

    def test_retired_v05_package_job_is_absent(self):
        text = WORKFLOW.read_text()
        self.assertIsNone(job_body(text, "v05-package"), "retired v05-package job still present")
        self.assertNotIn("--release-version 0.5.0", text)
        self.assertNotIn("verify --version 0.5.0", text)


if __name__ == "__main__":
    unittest.main(verbosity=1)
