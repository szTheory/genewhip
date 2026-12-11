#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the retired legacy libretro evidence in the v0.4 lane."""
import hashlib
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
DELIVERY = ROOT / "docs/delivery.md"
EXCLUDED = ("libretro_admission", "libretro_fixture_route", "libretro_route_contract")
RETIRED = {
    "tests/fixtures/libretro_admission.py":
        "19b3bcacd91365c33e6cf8e03a52a82436272abb4548ae4748cca1fe78eda400",
    "scripts/evidence/libretro_route.py":
        "48cf6214b0c6449c51d5a404793dd588e4dd1c4118fa5e6bfdb2de3e92e1c75d",
    "tests/evidence/libretro_route_contract.py":
        "a2bf4a8bb7336a3258c2fc35b9a1a5cb706399542089dae8e2c664e4eb0b73f7",
}


def job_body(text, name):
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
    return match["body"] if match else None


def exclusion_is_exact(body):
    match = re.search(r"-E '([^']*)'", body)
    if not match:
        return False
    names = match.group(1)
    return all(name in names for name in EXCLUDED) and names.count("|") == 2


class V04LibretroLaneContract(unittest.TestCase):
    def test_lane_excludes_only_the_three_retired_tests(self):
        body = job_body(WORKFLOW.read_text(), "libretro")
        self.assertIsNotNone(body, "libretro-job-missing")
        self.assertTrue(exclusion_is_exact(body), "exclusion-roster-not-exact")
        self.assertIn("-R '^(libretro_.*|ci_baseline_contract)$'", body,
                      "retained-roster-changed")
        self.assertIn("python3 -I tests/evidence/libretro_package_v04_contract.py", body,
                      "package-contract-missing")
        self.assertNotIn("Validate source-bound Linux callback report", body,
                         "route-report-step-still-present")

    def test_retired_evidence_remains_byte_pinned(self):
        for relative, digest in RETIRED.items():
            path = ROOT / relative
            self.assertTrue(path.is_file(), f"retired-file-missing:{relative}")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"retired-file-drift:{relative}")

    def test_retirement_reason_is_recorded(self):
        text = DELIVERY.read_text()
        self.assertIn("v0.4.0 required-lane repair", text)
        self.assertIn("proven_revision", text)
        for name in EXCLUDED:
            self.assertIn(name, text, f"retired-test-not-named:{name}")

    def test_negative_control_rejects_a_widened_exclusion(self):
        body = job_body(WORKFLOW.read_text(), "libretro")
        widened = body.replace("|libretro_route_contract)$'",
                               "|libretro_route_contract|libretro_mapper)$'")
        self.assertFalse(exclusion_is_exact(widened), "negative-control-did-not-fail")


if __name__ == "__main__":
    unittest.main(verbosity=1)
