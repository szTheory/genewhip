#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Pin the required-gate exclude roster to exact strings and named reasons.

The required lane hides tests from CTest through one ``-E`` alternation in
``run_required_ctest``. That roster is gate policy: a widened set can hide a
failing test behind a green PR, and a removed name can silently make the lane
run a test it was never meant to run. This contract parses the two strings,
asserts them byte-for-byte, and requires every excluded name to be registered
only inside the ``if(APPLE AND GENEWHIP_BUILD_TOOLS)`` block or to carry a
non-empty documented reason.

Negative controls exercise each rejection by name: a widened set, a removed
name, an undocumented name and a reordered alternation.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts/ci/required-gate.sh"
CMAKE = ROOT / "CMakeLists.txt"

DARWIN_EXCLUDE = "^performance_baseline_contract$"
NON_DARWIN_EXCLUDE = (
    "^(performance_baseline_contract|mapper_scenario_contract|fixture_manifest|"
    "battery_save_admission|mapper_fixture_admission|ym_port_fidelity|"
    "ym_nuked_compare|ym_nuked_negative_control|ym_compare_repeat|z80_toolchain|"
    "z80_toolchain_negative_control|z80_original_rom_pipeline)$"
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
}


def run_required_ctest_body(text):
    match = re.search(
        r"(?ms)^run_required_ctest\(\) \{\n(?P<body>.*?)^\}", text)
    if match is None:
        raise AssertionError("run_required_ctest-missing")
    return match.group("body")


def exclude_strings(body):
    return re.findall(r"(?:local )?exclude='([^']*)'", body)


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


class RequiredGateExcludeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        gate_text = GATE.read_text(encoding="utf-8")
        cls.cmake_text = CMAKE.read_text(encoding="utf-8")
        body = run_required_ctest_body(gate_text)
        strings = exclude_strings(body)
        if len(strings) != 2:
            raise AssertionError("required-gate-exclude-count")
        cls.darwin, cls.non_darwin = strings
        cls.apple_names = apple_registered_names(cls.cmake_text)

    def test_exact_exclude_strings(self):
        self.assertEqual(self.darwin, DARWIN_EXCLUDE,
                         "darwin-exclude-mismatch")
        self.assertEqual(self.non_darwin, NON_DARWIN_EXCLUDE,
                         "non-darwin-exclude-mismatch")
        self.assertEqual(
            validate_roster(self.darwin, self.non_darwin, self.apple_names,
                            DOCUMENTED_EXCLUDE_REASONS),
            [])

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
