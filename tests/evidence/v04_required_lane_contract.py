#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the v0.4 required-lane roster and the 0.4.0 packager literals."""
import importlib.util
import sys
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
AGGREGATE = ROOT / "scripts/ci/aggregate.py"
DELIVERY = ROOT / "docs/delivery.md"
PULL_REQUEST = ("safety-linux", "libretro", "changes", "base-judge")
PUSH_MAIN = ("safety", "performance", "product-smoke", "v09-package",
             "release-source", "libretro", "safety-linux")
DISPATCH = ("safety", "performance", "product-smoke", "gameplay", "desktop", "package",
            "phase7-fast", "v02-release-qualification")
LEGACY = ("gameplay", "desktop", "package", "phase7-fast")


def load_aggregate():
    spec = importlib.util.spec_from_file_location("gw_v04_aggregate", AGGREGATE)
    module = importlib.util.module_from_spec(spec)
    sys.modules["gw_v04_aggregate"] = module
    spec.loader.exec_module(module)
    return module


def job_body(text, name):
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
    return match["body"] if match else None


class V04RequiredLaneContract(unittest.TestCase):
    def test_per_event_rosters(self):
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

    def test_workflow_gates_legacy_lanes_to_dispatch(self):
        text = WORKFLOW.read_text()
        for name in LEGACY:
            body = job_body(text, name)
            self.assertIsNotNone(body, f"job-missing:{name}")
            first = body.strip().splitlines()[0]
            self.assertIn("github.event_name == 'workflow_dispatch'", first,
                          f"legacy-lane-not-dispatch-only:{name}")
        v09 = job_body(text, "v09-package")
        self.assertIsNotNone(v09, "v09-package-job-missing")
        self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main'", v09)
        self.assertNotIn("github.event_name == 'pull_request'", v09)
        self.assertNotIn("github.event_name == 'merge_group'", v09)
        for output in ("run_id: ${{ github.run_id }}",
                       "run_attempt: ${{ github.run_attempt }}",
                       "event_name: ${{ github.event_name }}"):
            self.assertIn(output, v09, f"v09-run-output-missing:{output}")

    def test_attestation_and_aggregate_reference_v09(self):
        text = WORKFLOW.read_text()
        attest = job_body(text, "attestation")
        self.assertIn("needs.v09-package.result == 'success'", attest)
        self.assertIn("needs: [package, v09-package, v02-package, "
                      "v02-release-qualification, libretro]", attest)
        aggregate = job_body(text, "required-aggregate")
        self.assertIn("v09-package", aggregate)
        self.assertIn("release-source", aggregate)
        self.assertNotIn("prepare_evidence_dependencies.sh", job_body(text, "v09-package"))

    def test_legacy_release_input_steps_are_dispatch_gated(self):
        attest = job_body(WORKFLOW.read_text(), "attestation")
        for name in ("Download immutable package data from this run attempt",
                     "Download matching run identity from this attempt",
                     "Verify run identity, source and exact inventory before attesting",
                     "Attest exact package archives and inventory"):
            block = re.search(rf"(?ms)- name: {re.escape(name)}\n(?P<step>.*?)"
                              r"(?=\n      - name:|\Z)", attest)
            self.assertIsNotNone(block, f"legacy-step-missing:{name}")
            self.assertIn("if: github.event_name == 'workflow_dispatch'",
                          block.group("step"), f"legacy-step-not-dispatch-gated:{name}")

    def test_packager_and_asset_scope_literals(self):
        sdk = (ROOT / "scripts/package_sdk.py").read_text()
        desktop = (ROOT / "scripts/package_desktop.py").read_text()
        for name, text in (("sdk", sdk), ("desktop", desktop)):
            self.assertIn("0.4.0", text, f"packager-lacks-0.4.0:{name}")
        self.assertIn("genewhip-0.4.0-sdk-diagnostic-darwin-arm64", sdk)
        # 20-06 moved the historical desktop archive name into the shared V04_SPEC
        # so both packagers drive one reviewed body; the literal remains committed.
        self.assertIn("genewhip-0.4.0-playable-preview-macos-arm64", sdk)
        self.assertIn("package_sdk.V04_SPEC", desktop)
        members = json.loads((ROOT / "packaging/v04-members.json").read_text())
        self.assertEqual(members.get("release_version"), "0.4.0")
        self.assertTrue((ROOT / "tests/evidence/v04_package_contract.py").is_file())
        delivery = DELIVERY.read_text()
        self.assertIn("v0.4.0 asset scope decision", delivery)
        self.assertIn("macOS arm64 SDK", delivery)
        self.assertIn("Linux x86_64", delivery)
        self.assertIn("0.4.0", delivery)

    def test_negative_control_rejects_a_missing_dispatch_gate(self):
        body = job_body(WORKFLOW.read_text(), "gameplay")
        mutated = body.replace("if: github.event_name == 'workflow_dispatch'",
                               "if: github.event_name != 'schedule'", 1)
        first = mutated.strip().splitlines()[0]
        self.assertNotIn("github.event_name == 'workflow_dispatch'", first,
                         "negative-control-did-not-fail")


if __name__ == "__main__":
    unittest.main(verbosity=1)
