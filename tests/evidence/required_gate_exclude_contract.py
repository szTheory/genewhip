#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Pin the required-gate exclude roster to exact strings and named reasons.

The required lane hides tests from CTest through one ``-E`` alternation in
``run_required_ctest``. The roster is data in
``scripts/ci/exclude-roster.json``: the gate derives the two patterns from that
file, so this contract asserts the file's exact contents and order, runs the
gate's reader and compares its output byte-for-byte with the previous strings,
and requires every excluded name to be registered only inside the
``if(APPLE AND GENEWHIP_BUILD_TOOLS)`` block or to carry a non-empty documented
reason.

Negative controls exercise each rejection by name: a widened set, a removed
name, an undocumented name and a reordered alternation.
"""
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts/ci/required-gate.sh"
ROSTER = ROOT / "scripts/ci/exclude-roster.json"
CMAKE = ROOT / "CMakeLists.txt"

ROSTER_SCHEMA = "genewhip-ci-exclude-roster-v1"
DARWIN_NAMES = ["performance_baseline_contract"]
NON_DARWIN_NAMES = [
    "performance_baseline_contract",
    "mapper_scenario_contract",
    "fixture_manifest",
    "battery_save_admission",
    "mapper_fixture_admission",
    "ym_port_fidelity",
    "ym_nuked_compare",
    "ym_nuked_negative_control",
    "ym_compare_repeat",
    "z80_toolchain",
    "z80_toolchain_negative_control",
    "z80_original_rom_pipeline",
    "bus_window_reproduction",
]

DARWIN_EXCLUDE = "^performance_baseline_contract$"
NON_DARWIN_EXCLUDE = (
    "^(performance_baseline_contract|mapper_scenario_contract|fixture_manifest|"
    "battery_save_admission|mapper_fixture_admission|ym_port_fidelity|"
    "ym_nuked_compare|ym_nuked_negative_control|ym_compare_repeat|z80_toolchain|"
    "z80_toolchain_negative_control|z80_original_rom_pipeline|"
    "bus_window_reproduction)$"
)
APPLE_BLOCK = "if(APPLE AND GENEWHIP_BUILD_TOOLS)"

# Every non-Darwin name that is not registered only under the APPLE tools block
# must say why the Linux required lane excludes it. The reasons match the
# recorded comment in ``run_required_ctest``.
DOCUMENTED_EXCLUDE_REASONS = {
    "mapper_scenario_contract":
        "fixture assembly needs the macOS-only signed toolchain and host utilities",
    "fixture_manifest":
        "fixture assembly needs the macOS-only signed toolchain and host utilities",
    "battery_save_admission":
        "fixture assembly needs the macOS-only signed toolchain and host utilities",
    "mapper_fixture_admission":
        "fixture assembly needs the macOS-only signed toolchain and host utilities",
    "ym_port_fidelity":
        "FM comparison needs macOS-only host utilities",
    "ym_nuked_compare":
        "FM comparison needs macOS-only host utilities",
    "ym_nuked_negative_control":
        "FM comparison needs macOS-only host utilities",
    "ym_compare_repeat":
        "FM comparison needs macOS-only host utilities",
    "z80_toolchain":
        "builds the signed z80 assembler toolchain",
    "z80_toolchain_negative_control":
        "builds the signed z80 assembler toolchain",
    "z80_original_rom_pipeline":
        "builds the signed z80 assembler toolchain",
    "bus_window_reproduction":
        "rebuilds authored fixtures with the macOS-only signed assembler",
}


def derive_exclude(names):
    """The CTest ``-E`` pattern the gate prints for a name list."""
    if len(names) == 1:
        return "^" + names[0] + "$"
    return "^(" + "|".join(names) + ")$"


def run_required_ctest_body(text):
    match = re.search(
        r"(?ms)^run_required_ctest\(\) \{\n(?P<body>.*?)^\}", text)
    if match is None:
        raise AssertionError("run_required_ctest-missing")
    return match.group("body")


def reader_body(body):
    """The embedded ``python3 -I`` reader the gate runs against the roster."""
    match = re.search(r"<<'PY'\n(?P<code>.*?)\nPY\n", body, re.S)
    if match is None:
        raise AssertionError("exclude-roster-reader-missing")
    return match.group("code")


def single_name(pattern):
    match = re.fullmatch(r"\^([A-Za-z0-9_]+)\$", pattern)
    return match.group(1) if match else None


def alternation_names(pattern):
    match = re.fullmatch(r"\^\((.*)\)\$", pattern)
    return match.group(1).split("|") if match else None


def apple_registered_names(cmake_text):
    """Every ``add_test(NAME ...)`` inside an APPLE tools block."""
    names = set()
    for match in re.finditer(re.escape(APPLE_BLOCK), cmake_text):
        index = match.end()
        depth = 1
        while index < len(cmake_text) and depth:
            line_end = cmake_text.find("\n", index)
            if line_end == -1:
                line_end = len(cmake_text)
            line = cmake_text[index:line_end].strip()
            if line.startswith("if("):
                depth += 1
            elif line == "endif()":
                depth -= 1
                if depth == 0:
                    block = cmake_text[match.end():index]
                    names.update(
                        re.findall(r"add_test\(NAME\s+([A-Za-z0-9_]+)", block))
                    break
            index = line_end + 1
    return names


def validate_roster(darwin, non_darwin, apple_names, reasons):
    """Return stable rejection tokens for a malformed exclude roster."""
    problems = []
    darwin_name = single_name(darwin)
    if darwin_name is None or darwin != DARWIN_EXCLUDE:
        problems.append("darwin-exclude-mismatch")
    elif darwin_name not in apple_names:
        problems.append(f"exclude-not-apple-registered:{darwin_name}")

    names = alternation_names(non_darwin)
    if names is None:
        return problems + ["non-darwin-exclude-malformed"]
    expected = alternation_names(NON_DARWIN_EXCLUDE)
    missing = [name for name in expected if name not in names]
    added = [name for name in names if name not in expected]
    for name in missing:
        problems.append(f"exclude-name-removed:{name}")
    for name in added:
        problems.append(f"exclude-name-added:{name}")
    if not missing and not added and names != expected:
        problems.append("exclude-order-changed")
    if not missing and not added and non_darwin != NON_DARWIN_EXCLUDE:
        problems.append("non-darwin-exclude-mismatch")
    for name in names:
        if name in apple_names:
            continue
        if not reasons.get(name, "").strip():
            problems.append(f"exclude-reason-missing:{name}")
    return problems


def ctest_job_snippet(body):
    """The gate's job-sizing block, from the override through its report line.

    The block is executed as-is so the test fails when the floor, cap or
    sanitizer clamp is removed rather than re-implementing the formula.
    """
    start = body.find('jobs="${CTEST_JOBS:-}"')
    if start == -1:
        raise AssertionError("ctest-job-sizing-missing")
    marker = 'echo "ci-stage $lane-ctest-jobs $jobs"'
    end = body.find(marker, start)
    if end == -1:
        raise AssertionError("ctest-job-report-missing")
    return body[start:end + len(marker)]


def _stub_tool(directory, name, output):
    """Write a PATH stub that prints ``output`` or fails when it is None."""
    path = Path(directory) / name
    if output is None:
        path.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    else:
        path.write_text("#!/bin/sh\nprintf '%s\\n' " + shlex.quote(output) + "\n",
                        encoding="utf-8")
    path.chmod(0o755)


class RequiredGateExcludeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate_text = GATE.read_text(encoding="utf-8")
        cls.body = run_required_ctest_body(cls.gate_text)
        cls.roster = json.loads(ROSTER.read_text(encoding="utf-8"))
        cls.apple_names = apple_registered_names(
            CMAKE.read_text(encoding="utf-8"))
        cls.darwin = derive_exclude(cls.roster["darwin"])
        cls.non_darwin = derive_exclude(cls.roster["non_darwin"])
        cls.job_snippet = ctest_job_snippet(cls.body)

    def test_roster_file_is_exact(self):
        self.assertEqual(self.roster, {
            "schema": ROSTER_SCHEMA,
            "darwin": DARWIN_NAMES,
            "non_darwin": NON_DARWIN_NAMES,
        })

    def test_exact_exclude_strings(self):
        self.assertEqual(self.darwin, DARWIN_EXCLUDE,
                         "darwin-exclude-mismatch")
        self.assertEqual(self.non_darwin, NON_DARWIN_EXCLUDE,
                         "non-darwin-exclude-mismatch")
        self.assertEqual(
            validate_roster(self.darwin, self.non_darwin, self.apple_names,
                            DOCUMENTED_EXCLUDE_REASONS),
            [])

    def test_gate_reads_the_roster_file(self):
        # The gate must derive the pattern from the data file, not hold it.
        self.assertIn("scripts/ci/exclude-roster.json", self.body)
        self.assertIn("python3 -I", self.body)
        self.assertNotRegex(self.body, r"exclude=['\"]")
        code = reader_body(self.body)
        for platform, expected in (("darwin", self.darwin),
                                   ("non_darwin", self.non_darwin)):
            with self.subTest(platform=platform):
                completed = subprocess.run(
                    [sys.executable, "-I", "-", platform, str(ROSTER)],
                    cwd=ROOT, input=code, capture_output=True, text=True,
                    timeout=30)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout, expected)

    def test_every_excluded_name_is_apple_only_or_documented(self):
        names = alternation_names(self.non_darwin)
        self.assertIsNotNone(names, "non-darwin-exclude-malformed")
        for name in names:
            with self.subTest(name=name):
                self.assertTrue(
                    name in self.apple_names
                    or DOCUMENTED_EXCLUDE_REASONS.get(name, "").strip(),
                    f"exclude-reason-missing:{name}")

    def test_darwin_excluded_name_is_apple_registered(self):
        self.assertIn("performance_baseline_contract", self.apple_names,
                      "exclude-not-apple-registered:performance_baseline_contract")

    def test_widened_exclude_set_is_rejected(self):
        widened = NON_DARWIN_EXCLUDE[:-2] + "|extra_contract)$"
        problems = validate_roster(self.darwin, widened, self.apple_names,
                                   DOCUMENTED_EXCLUDE_REASONS)
        self.assertIn("exclude-name-added:extra_contract", problems,
                      "widened-exclude-set-not-rejected")

    def test_removed_exclude_name_is_rejected(self):
        removed = NON_DARWIN_EXCLUDE.replace("|fixture_manifest", "")
        problems = validate_roster(self.darwin, removed, self.apple_names,
                                   DOCUMENTED_EXCLUDE_REASONS)
        self.assertIn("exclude-name-removed:fixture_manifest", problems,
                      "removed-exclude-name-not-rejected")

    def test_undocumented_exclude_name_is_rejected(self):
        reasons = dict(DOCUMENTED_EXCLUDE_REASONS)
        del reasons["ym_port_fidelity"]
        problems = validate_roster(self.darwin, self.non_darwin,
                                   self.apple_names, reasons)
        self.assertIn("exclude-reason-missing:ym_port_fidelity", problems,
                      "undocumented-exclude-name-not-rejected")

    def test_reordered_alternation_is_rejected(self):
        names = alternation_names(NON_DARWIN_EXCLUDE)
        names[1], names[2] = names[2], names[1]
        reordered = "^(" + "|".join(names) + ")$"
        problems = validate_roster(self.darwin, reordered, self.apple_names,
                                   DOCUMENTED_EXCLUDE_REASONS)
        self.assertIn("exclude-order-changed", problems,
                      "reordered-exclude-alternation-not-rejected")

    def test_widened_darwin_exclude_is_rejected(self):
        widened = "^(performance_baseline_contract|extra_contract)$"
        problems = validate_roster(widened, self.non_darwin, self.apple_names,
                                   DOCUMENTED_EXCLUDE_REASONS)
        self.assertIn("darwin-exclude-mismatch", problems,
                      "widened-darwin-exclude-not-rejected")

    def test_ctest_parallelism_is_bounded_before_the_exclude(self):
        line = next((item for item in self.body.splitlines()
                     if "ctest --test-dir" in item), None)
        self.assertIsNotNone(line, "ctest-invocation-missing")
        self.assertIn('-j "$jobs"', line, "ctest-jobs-flag-missing")
        self.assertIn('-E "$exclude"', line, "ctest-exclude-flag-missing")
        self.assertLess(line.index('-j "$jobs"'), line.index('-E "$exclude"'),
                        "ctest-jobs-flag-after-exclude")
        for token in ("--no-tests=error", "--stop-on-failure",
                      "--output-junit"):
            self.assertIn(token, line, f"ctest-contract-token-missing:{token}")

    def compute_jobs(self, lane, ctest_jobs=None, getconf="8", sysctl="8"):
        """Execute the gate's real job-sizing block with a stubbed host."""
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory)
            _stub_tool(bin_dir, "getconf", getconf)
            _stub_tool(bin_dir, "sysctl", sysctl)
            environment = dict(os.environ)
            environment["PATH"] = str(bin_dir) + os.pathsep + environment.get("PATH", "")
            environment.pop("CTEST_JOBS", None)
            if ctest_jobs is not None:
                environment["CTEST_JOBS"] = str(ctest_jobs)
            script = "set -eu\nlane=%s\n%s\n" % (shlex.quote(lane), self.job_snippet)
            completed = subprocess.run(
                ["bash", "-c", script], cwd=ROOT, env=environment,
                capture_output=True, text=True, timeout=30)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            match = re.search(r"^ci-stage (\S+)-ctest-jobs (\d+)$",
                              completed.stdout, re.MULTILINE)
            self.assertIsNotNone(match, completed.stdout)
            self.assertEqual(match.group(1), lane)
            return int(match.group(2))

    def test_job_count_override_is_numeric_floored_and_capped(self):
        cases = [
            ("native", "9", "8", "8", 4),
            ("native", "4", "8", "8", 4),
            ("native", "2", "8", "8", 2),
            ("native", "0", "8", "8", 1),
            ("native", "abc", "8", "8", 1),
            ("sanitizer", "9", "8", "8", 2),
            ("sanitizer", "1", "8", "8", 1),
            ("production", "3", "8", "8", 3),
        ]
        for lane, override, getconf, sysctl, expected in cases:
            with self.subTest(lane=lane, override=override):
                self.assertEqual(
                    self.compute_jobs(lane, override, getconf, sysctl),
                    expected, f"ctest-jobs-wrong:{lane}:{override}")

    def test_job_count_falls_back_from_the_online_cpu_count(self):
        cases = [
            ("native", None, "3", "8", 3),
            ("native", None, "12", "8", 4),
            ("native", None, None, "3", 3),
            ("native", None, None, None, 1),
            ("native", None, "not-a-number", "8", 1),
        ]
        for lane, override, getconf, sysctl, expected in cases:
            with self.subTest(getconf=getconf, sysctl=sysctl):
                self.assertEqual(
                    self.compute_jobs(lane, override, getconf, sysctl),
                    expected, f"ctest-jobs-wrong:{lane}:{getconf}:{sysctl}")

    def test_advisory_target_keeps_its_properties_and_docs(self):
        cmake = CMAKE.read_text(encoding="utf-8")
        match = re.search(
            r"set_tests_properties\(performance_baseline_contract PROPERTIES "
            r"(?P<props>[^)]*)\)", cmake, re.DOTALL)
        self.assertIsNotNone(match, "advisory-target-properties-missing")
        props = " ".join(match.group("props").split())
        self.assertIn("TIMEOUT 900", props, "advisory-timeout-changed")
        self.assertIn("SKIP_RETURN_CODE 77", props,
                      "advisory-skip-return-code-changed")
        self.assertIn('LABELS "performance;performance-live"', props,
                      "advisory-labels-changed")
        for path in (CMAKE, GATE,
                     ROOT / "tools/evidence/performance_gate.py",
                     ROOT / "docs/performance.md"):
            with self.subTest(path=path.name):
                self.assertNotIn("performance_gate_measure",
                                 path.read_text(encoding="utf-8"),
                                 f"retired-target-name-present:{path.name}")
        docs = (ROOT / "docs/performance.md").read_text(encoding="utf-8")
        self.assertIn("performance_baseline_contract", docs,
                      "advisory-target-not-documented")
        self.assertIn("advisory", docs, "advisory-status-not-documented")
        self.assertIn("10 percent", docs,
                      "advisory-tolerance-not-documented")


if __name__ == "__main__":
    unittest.main(verbosity=2)
