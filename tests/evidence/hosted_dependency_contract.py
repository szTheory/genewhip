#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the optional FM reference and v0.4 lane dependency independence."""
import contextlib
import importlib.util
import io
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
SCRIPT = ROOT / "scripts/ci/prepare_evidence_dependencies.sh"
WRAPPER = ROOT / "scripts/ci/run_optional_fm.py"


def load_wrapper():
    spec = importlib.util.spec_from_file_location("gw_run_optional_fm", WRAPPER)
    module = importlib.util.module_from_spec(spec)
    sys.modules["gw_run_optional_fm"] = module
    spec.loader.exec_module(module)
    return module


def job_body(text, name):
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
    return match["body"] if match else None


class HostedDependencyContract(unittest.TestCase):
    def test_wrapper_maps_only_exit_77_to_a_visible_skip(self):
        module = load_wrapper()
        python = sys.executable
        self.assertEqual(module.main(["--", python, "-c", "raise SystemExit(0)"]), 0)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = module.main(["--", python, "-c", "raise SystemExit(77)"])
        self.assertEqual(code, 0)
        self.assertIn("SKIP: fm-comparison-preparation", stderr.getvalue())
        self.assertEqual(module.main(["--", python, "-c", "raise SystemExit(3)"]), 3)
        self.assertEqual(module.main([]), 2)

    def test_only_the_fm_reference_is_optional(self):
        text = SCRIPT.read_text()
        fm_lines = [line for line in text.splitlines() if "fm_compare/compare.py" in line]
        self.assertEqual(len(fm_lines), 1, "fm-reference-line-changed")
        self.assertIn("run_optional_fm.py", fm_lines[0], "fm-reference-not-guarded")
        for required in ("z80-as.sh", "m68k-as.sh", "independent_game_toolchain.py",
                         "build-original-roms.sh"):
            line = next(line for line in text.splitlines() if required in line)
            self.assertNotIn("run_optional_fm.py", line, f"required-step-guarded:{required}")

    def test_v04_lanes_do_not_invoke_the_hosted_dependency_setup(self):
        text = WORKFLOW.read_text()
        for name in ("libretro", "v06-package"):
            body = job_body(text, name)
            self.assertIsNotNone(body, f"job-missing:{name}")
            self.assertNotIn("prepare_evidence_dependencies.sh", body,
                             f"v04-lane-invokes-dependency-setup:{name}")
        desktop = job_body(text, "desktop")
        self.assertIn("if: github.event_name == 'workflow_dispatch'", desktop,
                      "legacy-desktop-not-dispatch-gated")
        safety = job_body(text, "safety")
        self.assertIn("prepare_evidence_dependencies.sh", safety,
                      "safety-dependency-setup-missing")


if __name__ == "__main__":
    unittest.main(verbosity=1)
