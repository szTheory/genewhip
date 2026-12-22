#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the Phase 36 parallel-CTest measurement and cache rejection.

The committed ``evidence/phase36-ctest-parallel.json`` is the only evidence for
the serial-versus-parallel claim. This contract proves it is well formed and
host-identified, that both modes ran the same configured roster and an
identical executed result set across five repeats each, that the parallel
median is strictly lower, and that build caching stays rejected. It also scans
the record recursively for absolute home paths and email addresses and scans
the workflow and every ``CMakeLists.txt`` for a cache action, ccache, sccache
or a compiler launcher while the evidence-identity launcher guard remains.
"""
import importlib.util
import json
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "evidence/phase36-ctest-parallel.json"
CORPUS_RECORD = ROOT / "tests/evidence/corpus_checkpoint_record.py"
SCHEMA = "genewhip-phase36-ctest-parallel-v1"
REPEATS = 5
HOST_KEYS = ("system", "release", "machine", "ctest_version")
CACHE_TOKENS = ("actions/cache@", "ccache", "sccache")
LAUNCHER_TOKENS = ("set(CMAKE_C_COMPILER_LAUNCHER", "-DCMAKE_C_COMPILER_LAUNCHER=")
LAUNCHER_GUARD = 'FATAL_ERROR "Evidence configuration does not support command launchers"'


def load_corpus_module(test):
    if not CORPUS_RECORD.is_file():
        test.fail("corpus-checkpoint-record-missing")
    spec = importlib.util.spec_from_file_location(
        "gw_corpus_checkpoint_record", CORPUS_RECORD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def median(values):
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


def source_cmake_files():
    """Every tracked-tree CMakeLists.txt, pruning the git and build trees."""
    files = []
    for root, directories, names in os.walk(ROOT):
        directories[:] = [
            name for name in directories if name not in (".git", "build")]
        if "CMakeLists.txt" in names:
            files.append(Path(root) / "CMakeLists.txt")
    return sorted(files)


class Phase36CiHardeningContract(unittest.TestCase):
    def setUp(self):
        if not RECORD.is_file():
            self.fail("phase36-ctest-parallel-record-missing")
        self.record = json.loads(RECORD.read_text())
        self.corpus = load_corpus_module(self)

    def test_schema_and_host_identity(self):
        self.assertEqual(self.record.get("schema"), SCHEMA, "record-schema-wrong")
        host = self.record.get("host")
        self.assertIsInstance(host, dict, "host-missing")
        for key in HOST_KEYS:
            self.assertIsInstance(host.get(key), str, f"host-key-missing:{key}")
            self.assertTrue(host[key], f"host-key-empty:{key}")

    def test_five_repeats_per_mode(self):
        for mode in ("serial", "parallel"):
            repeats = self.record.get(mode, {}).get("repeats")
            self.assertIsInstance(repeats, list, f"repeats-missing:{mode}")
            self.assertEqual(len(repeats), REPEATS, f"repeat-count-wrong:{mode}")
            for repeat in repeats:
                self.assertIsInstance(repeat.get("result_sha256"), str,
                                      f"result-digest-missing:{mode}")
                self.assertIsInstance(repeat.get("wall_seconds"), (int, float),
                                      f"wall-seconds-missing:{mode}")

    def test_configured_roster_is_recorded(self):
        roster = self.record.get("roster")
        self.assertIsInstance(roster, dict, "roster-missing")
        self.assertIsInstance(roster.get("sha256"), str, "roster-digest-missing")
        self.assertTrue(roster["sha256"], "roster-digest-empty")

    def test_record_does_not_carry_the_removed_roster_tautology(self):
        # The generator emits a single configured-roster digest; the per-mode
        # digests and the roster_identical flag were removed as tautological.
        # Reject them so the committed record cannot drift from its generator.
        for mode in ("serial", "parallel"):
            self.assertNotIn("roster_sha256", self.record[mode],
                             f"obsolete-roster-digest:{mode}")
        self.assertNotIn("roster_identical", self.record.get("analysis", {}),
                         "obsolete-roster-identical")

    def test_roster_is_positive_and_fully_executed(self):
        count = self.record.get("roster", {}).get("count")
        self.assertIsInstance(count, int, "roster-count-missing")
        self.assertGreater(count, 0, "roster-count-not-positive")
        for mode in ("serial", "parallel"):
            for repeat in self.record[mode]["repeats"]:
                self.assertEqual(
                    repeat.get("executed"), count,
                    f"executed-count-mismatch:{mode}:{repeat.get('repeat')}")

    def test_executed_result_digests_are_identical_across_both_modes(self):
        digests = {
            repeat["result_sha256"]
            for mode in ("serial", "parallel")
            for repeat in self.record[mode]["repeats"]
        }
        self.assertEqual(len(digests), 1, "executed-result-digest-mismatch")

    def test_exclusion_is_named_with_a_reason(self):
        excluded = self.record.get("excluded")
        self.assertIsInstance(excluded, list, "excluded-list-missing")
        self.assertTrue(excluded, "excluded-list-empty")
        self.assertTrue(all(isinstance(name, str) and name for name in excluded),
                        "excluded-name-invalid")
        self.assertTrue(self.record.get("excluded_reason"), "excluded-reason-missing")

    def test_medians_are_the_sorted_middle_value(self):
        for mode in ("serial", "parallel"):
            walls = [repeat["wall_seconds"] for repeat in self.record[mode]["repeats"]]
            self.assertEqual(self.record[mode].get("median_wall_seconds"),
                             median(walls), f"median-not-middle-value:{mode}")

    def test_analysis_is_measured_and_parallel_is_lower(self):
        analysis = self.record.get("analysis", {})
        self.assertEqual(analysis.get("status"), "measured", "analysis-not-measured")
        self.assertTrue(analysis.get("reason"), "analysis-reason-missing")
        self.assertLess(self.record["parallel"]["median_wall_seconds"],
                        self.record["serial"]["median_wall_seconds"],
                        "parallel-median-not-lower")

    def test_caching_stays_rejected(self):
        caching = self.record.get("caching", {})
        self.assertEqual(caching.get("decision"), "rejected", "caching-not-rejected")
        self.assertTrue(caching.get("reason"), "caching-reason-missing")

    def test_privacy_scan_rejects_absolute_home_paths_and_emails(self):
        try:
            self.corpus.assert_public(self.record)
        except self.corpus.RecordError as error:
            self.fail(f"record-privacy-rejection:{error}")

        # Assemble the synthetic path at runtime so the contract source itself
        # carries no literal absolute home path or email address.
        synthetic_home = os.sep + "Us" + "ers" + os.sep + "synthetic-user"
        synthetic_email = "synthetic" + "@" + "example.invalid"
        for label, injected in (("home", synthetic_home), ("email", synthetic_email)):
            mutated = json.loads(json.dumps(self.record))
            mutated["host"]["system"] = injected
            with self.subTest(injected=label):
                with self.assertRaises(self.corpus.RecordError,
                                       msg=f"privacy-scan-accepted-{label}"):
                    self.corpus.assert_public(mutated)

    def test_no_cache_action_or_compiler_launcher(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for token in CACHE_TOKENS:
            self.assertNotIn(token, workflow, f"workflow-cache-token:{token}")

        cmake_files = source_cmake_files()
        self.assertTrue(cmake_files, "cmake-files-missing")
        for path in cmake_files:
            relative = path.relative_to(ROOT)
            text = path.read_text(encoding="utf-8")
            for token in CACHE_TOKENS + LAUNCHER_TOKENS:
                self.assertNotIn(token, text, f"cmake-cache-token:{relative}:{token}")

        root_cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertIn(LAUNCHER_GUARD, root_cmake, "launcher-guard-missing")


if __name__ == "__main__":
    unittest.main(verbosity=2)
