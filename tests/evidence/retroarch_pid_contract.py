#!/usr/bin/env python3
"""Offline-only contracts for the PID-scoped RetroArch receipt path."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import argparse
import contextlib
import shutil
from types import SimpleNamespace
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULT = ROOT / "scripts/evidence/retroarch_pid_result.py"
HARNESS = ROOT / "tests/macos/retroarch_pid_harness.swift"
PHASE = ROOT / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"


def load_result():
    spec = importlib.util.spec_from_file_location("retroarch_pid_result", RESULT)
    if spec is None or spec.loader is None:
        raise RuntimeError("result-module-unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PIDResultContract(unittest.TestCase):
    def setUp(self):
        self.output_temp = tempfile.TemporaryDirectory(prefix="genewhip-pid-contract-")
        os.chmod(self.output_temp.name, 0o700)
        phase_fixture = Path(self.output_temp.name) / "phase"
        shutil.copytree(PHASE, phase_fixture)
        self.phase_fixture = phase_fixture
        self._patchers = []
        for name in ("PHASE", "RESULT_PATH", "REASSESSMENT_EVIDENCE_PATH", "REASSESSMENT_READINESS_PATH",
                     "REASSESSMENT_REVIEW_PATH", "CAPABILITY_PATH"):
            old = getattr(self.result, name)
            new = phase_fixture if name == "PHASE" else phase_fixture / old.name
            patcher = mock.patch.object(self.result, name, new)
            patcher.start(); self._patchers.append(patcher)
        patcher = mock.patch.object(self.result, "PRIVATE_ROOT", Path(self.output_temp.name) / "private")
        patcher.start(); self._patchers.append(patcher)

    def tearDown(self):
        for patcher in reversed(self._patchers):
            patcher.stop()
        self.output_temp.cleanup()

    def run_isolated_cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = self.result._cli(list(args))
        return SimpleNamespace(returncode=code, stdout=stdout.getvalue().encode(), stderr=stderr.getvalue().encode())

    @classmethod
    def setUpClass(cls):
        cls.result = load_result()

    def test_offline_contract_compiles_one_candidate_and_records_zero_activity(self):
        result = self.run_isolated_cli("--offline-contract", "--timeout-seconds", "60")
        self.assertEqual(result.returncode, 0, result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace"))
        self.assertIn(b"PASS pid-offline-contract", result.stdout)
        build = self.result.read_json(self.result.PRIVATE_ROOT / "offline-build.json", private=True)
        self.assertEqual(build["schema"], "pid-offline-build.v1")
        self.assertRegex(build["source_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(build["binary_sha256"], r"^[0-9a-f]{64}$")

    def test_no_go_rejects_boolean_counters_and_positive_synthetic_receipt(self):
        result = self.result
        state = result.assessment()
        public = result.no_go_result(source_sha256=state["source_sha256"], review_sha256=None,
                                     blockers=state["blockers"])
        bad = dict(public)
        bad["launches"] = True
        self.assertIn("launches-counter", result.validate_public_result(bad))
        receipt = {
            "schema": 1, "provenance": "offline-synthetic", "scope": "pid-window-v1",
            "outcome": "pass", "blocker": "source-unreviewed",
            "activity": {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0},
            "focus": "unknown", "window_capture": "not-run", "app_terminal": "not-observed",
            "acceptance_eligible": True,
        }
        self.assertIn("offline-receipt-promotion", result.audit_receipt(receipt))

    def test_module_candidate_assessment_tracks_exact_inventory_state(self):
        result = self.result
        candidate = "build/phase9-regression/genewhip_libretro.dylib"
        self.assertIn(candidate, result.MODULE_CANDIDATES)
        base = [
            {"path": "external/RetroArch.app/Contents/MacOS/RetroArch", "sha256": result.PINNED_APP_EXECUTABLE},
            {"path": "fixtures/independent-game-v2/game.bin", "sha256": result.PINNED_ROM},
            {"path": "fixtures/independent-game-v2/scenario.json", "sha256": result.PINNED_SCENARIO},
            {"path": "fixtures/independent-game-v2/src/game.s", "sha256": result.PINNED_FIXTURE_SOURCE},
            {"path": "evidence/phase9-retroarch-desktop.json", "sha256": result.PINNED_EVIDENCE_SHA},
        ]
        evidence = {"app": {"executable_sha256": result.PINNED_APP_EXECUTABLE},
                    "fixture": {"rom_sha256": result.PINNED_ROM}}

        def assess(rows):
            with mock.patch.object(result, "source_inventory", return_value=rows), \
                    mock.patch.object(result, "read_json", return_value=evidence):
                return result.assessment()

        states = [
            (base + [{"path": candidate, "sha256": result.PINNED_MODULE}], True),
            (base, False),
            (base + [{"path": candidate, "sha256": "0" * 64}], False),
            (base + [{"path": "build/unallowlisted/genewhip_libretro.dylib", "sha256": result.PINNED_MODULE}], False),
        ]
        for rows, available in states:
            with self.subTest(available=available, rows=rows):
                current = assess(rows)
                self.assertEqual(current["module_identity_match"], available)
                expected = result._expected_reassessment_blockers(
                    current,
                    [{"path": row["path"], "present": row["sha256"] is not None, "sha256": row["sha256"]}
                     for row in rows],
                    result.PINNED_COMPANION_REPORT,
                    current["source_sha256"],
                )
                self.assertEqual("pinned-module-unavailable" in expected, not available)
                projection = {"inventory": rows, "blockers": expected}
                self.assertTrue(result._reassessment_inventory_and_blockers_match(projection, rows, expected))
                changed_blockers = list(expected)
                if available:
                    changed_blockers.append("pinned-module-unavailable")
                else:
                    changed_blockers.remove("pinned-module-unavailable")
                self.assertFalse(result._reassessment_inventory_and_blockers_match(
                    {"inventory": rows, "blockers": changed_blockers}, rows, expected))
                self.assertIn("effective-settings-unavailable", expected)
                self.assertIn("normal-app-exit-status-unavailable", expected)
                self.assertFalse(current["native_allowed"])

    def test_fixture_mismatch_is_not_misclassified_as_missing_module(self):
        result = self.result
        rows = result.source_inventory()
        for row in rows:
            if row["path"] == "fixtures/independent-game-v2/scenario.json":
                row["sha256"] = "0" * 64
        evidence = {"app": {"executable_sha256": result.PINNED_APP_EXECUTABLE},
                    "fixture": {"rom_sha256": result.PINNED_ROM}}
        with mock.patch.object(result, "source_inventory", return_value=rows), \
                mock.patch.object(result, "read_json", return_value=evidence):
            current = result.assessment()
        self.assertTrue(current["module_identity_match"])
        self.assertFalse(current.get("fixture_identity_match", True))
        self.assertIn("fixture-identity-mismatch", current["blockers"])
        self.assertNotIn("pinned-module-unavailable", current["blockers"])

    def test_capability_cli_records_bounded_zero_activity_no_go(self):
        result = self.run_isolated_cli("--assess-capabilities", "--timeout-seconds", "60")
        self.assertEqual(result.returncode, 0, result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace"))
        self.assertIn(b"NO-GO", result.stdout)
        self.assertIn(b"native_calls=0", result.stdout)
        capability = (self.phase_fixture / "09-17-CAPABILITY.md").read_bytes()
        self.assertIn(b"effective-settings-unavailable", capability)
        self.assertIn(b"normal-app-exit-status-unavailable", capability)
        self.assertEqual(self.result._assert_capabilities(), 0)

    def test_capability_assessment_does_not_construct_native_or_run_subprocesses(self):
        with mock.patch.object(self.result.subprocess, "run", side_effect=AssertionError("subprocess boundary called")):
            capability = self.result.capability_assessment()
        self.assertEqual(capability["conclusion"], "NO-GO")
        self.assertFalse(capability["native_allowed"])
        self.assertEqual(capability["activity"], {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0})
        self.assertTrue(capability["identities"]["pinned_module_match"])
        self.assertEqual(capability["predecessor_readiness"].split(";")[0], "09-15 is stale history only")

    def test_capability_assertion_rejects_stale_source_and_promoted_settings(self):
        capability = self.result.capability_assessment()
        stale = dict(capability, candidate_source_sha256="0" * 64)
        self.assertIn("capability-record-stale-or-promoting", self.result._capability_errors(stale))
        promoted = dict(capability, native_allowed=True, effective_settings_proven=True)
        self.assertIn("capability-record-stale-or-promoting", self.result._capability_errors(promoted))

    def test_execute_approved_stops_at_fresh_offline_no_go_without_mutating_history(self):
        result = self.result
        preserved = [
            result.PUBLIC_EVIDENCE,
            result.PHASE / "09-15-READINESS.md",
            result.PHASE / "09-15-RESULT.json",
            result.PHASE / "09-16-EVIDENCE.json",
            result.PHASE / "09-16-READINESS.md",
        ]
        before = {path: path.read_bytes() for path in preserved}
        assessment = self.run_isolated_cli("--assess-capabilities", "--timeout-seconds", "60")
        self.assertEqual(assessment.returncode, 0, assessment.stdout.decode("utf-8", "replace") + assessment.stderr.decode("utf-8", "replace"))
        execution = self.run_isolated_cli("--execute-approved", "--timeout-seconds", "60")
        self.assertEqual(execution.returncode, 0, execution.stdout.decode("utf-8", "replace") + execution.stderr.decode("utf-8", "replace"))
        self.assertIn(b"status=NO-GO native_calls=0 launches=0 keys=0 captures=0 permission_preflight=not-run", execution.stdout)
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content, str(path))

    def test_plan17_closeout_binds_review_readiness_preservation_and_real_validator(self):
        refresh = self.run_isolated_cli("--assess-capabilities", "--timeout-seconds", "60")
        self.assertEqual(refresh.returncode, 0, refresh.stdout.decode("utf-8", "replace") + refresh.stderr.decode("utf-8", "replace"))
        self.assertEqual(self.result._assert_capabilities(), 0)
        review_path = PHASE / "09-17-REVIEW.md"
        readiness_path = PHASE / "09-17-READINESS.md"
        result_path = PHASE / "09-17-RESULT.json"
        capability_path = self.phase_fixture / "09-17-CAPABILITY.md"
        self.assertTrue(review_path.is_file())
        self.assertTrue(readiness_path.is_file())
        self.assertTrue(result_path.is_file())
        review_raw = review_path.read_bytes()
        review_text = review_raw.decode("utf-8")
        reviewed = re.findall(r"(?m)^reviewed_source_sha256:\s*([0-9a-f]{64})\s*$", review_text)
        self.assertEqual(len(reviewed), 1)
        readiness_text = readiness_path.read_text(encoding="utf-8")
        readiness_blocks = re.findall(r"(?s)```json\n(.*?)\n```", readiness_text)
        self.assertEqual(len(readiness_blocks), 1)
        readiness = self.result.loads_strict(readiness_blocks[0])
        public_result = self.result.read_json(result_path)
        capability = self.result.capability_assessment()
        review_sha = hashlib.sha256(review_raw).hexdigest()
        # The immutable Plan17 report remains bound to its own reviewed source;
        # the present consumer source has evolved and must not be relabeled with it.
        self.assertEqual(public_result["source_sha256"], reviewed[0])
        self.assertNotEqual(reviewed[0], capability["candidate_source_sha256"])
        self.assertEqual(readiness["reviewed_source_sha256"], reviewed[0])
        self.assertEqual(readiness["review_sha256"], review_sha)
        historical_capability_path = PHASE / "09-17-CAPABILITY.md"
        self.assertEqual(readiness["capability_sha256"], hashlib.sha256(historical_capability_path.read_bytes()).hexdigest())
        self.assertEqual(public_result["review_sha256"], review_sha)
        self.assertEqual(public_result["readiness_sha256"], hashlib.sha256(readiness_path.read_bytes()).hexdigest())
        self.assertEqual(public_result["capability_sha256"], readiness["capability_sha256"])
        self.assertEqual(public_result["outcome"], "no-go")
        self.assertFalse(public_result["acceptance_eligible"])
        self.assertEqual(public_result["activity"], {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0})
        self.assertEqual(public_result["cleanup"], {"status": "not-required", "sessions_started": 0})
        self.assertEqual(public_result["durable_allowance"], {"attempts_consumed": 0, "max_sessions": 2, "reset": False, "read": False, "written": False})
        expected_preserved = {
            "evidence/phase9-retroarch-desktop.json",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-06-SUMMARY.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-07-SUMMARY.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-08-SUMMARY.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-13-PLAN.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-13-RESULT.json",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-13-SUMMARY.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-DECISION.json",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-PLAN.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-READINESS.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-RESULT.json",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-SUMMARY.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-PLAN.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-READINESS.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-REVIEW.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-RESULT.json",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-SUMMARY.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-16-EVIDENCE.json",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-16-READINESS.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-16-REVIEW.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-16-SUMMARY.md",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-CONTEXT.md",
        }
        self.assertEqual({item["path"] for item in public_result["preservation_manifest"]}, expected_preserved)
        for item in public_result["preservation_manifest"]:
            self.assertEqual(hashlib.sha256((ROOT / item["path"]).read_bytes()).hexdigest(), item["sha256"], item["path"])
        validator = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/evidence/retroarch_desktop.py"),
             "--validate", str(ROOT / "evidence/phase9-retroarch-desktop.json"), "--require-pass"],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
        )
        self.assertEqual(validator.returncode, public_result["production_validator"]["exit_code"])
        self.assertEqual(validator.stdout.decode("utf-8", "replace").strip(), public_result["production_validator"]["stdout"])
        self.assertEqual(validator.stderr, b"")
        self.assertEqual(public_result["production_validator"]["stdout"], "FAIL: desktop-route-not-pass")

    def test_fixed_path_reassessment_is_zero_activity_and_preserves_historical_records(self):
        result = self.result
        phase = result.PHASE
        preserved = [
            phase / "09-06-SUMMARY.md", phase / "09-07-SUMMARY.md", phase / "09-08-SUMMARY.md",
            phase / "09-14-PLAN.md", phase / "09-14-DECISION.json", phase / "09-14-READINESS.md",
            phase / "09-14-RESULT.json", phase / "09-14-SUMMARY.md", phase / "09-15-READINESS.md",
            phase / "09-15-REVIEW.md", phase / "09-15-RESULT.json",
            result.PUBLIC_EVIDENCE,
        ]
        before = {path: path.read_bytes() for path in preserved}
        captured = {}
        original_writer = result._offline_output
        result._offline_output = lambda path, raw: captured.__setitem__(path, raw)
        try:
            self.assertEqual(result._reassess_known_evidence(), 0)
        finally:
            result._offline_output = original_writer
        evidence = json.loads(captured[phase / "09-16-EVIDENCE.json"])
        self.assertEqual(evidence["status"], "NO-GO")
        self.assertFalse(evidence["acceptance_eligible"])
        self.assertEqual(evidence["activity"], {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0})
        current = result.assessment()
        if current["module_identity_match"]:
            self.assertNotIn("pinned-module-unavailable", evidence["blockers"])
        else:
            self.assertIn("pinned-module-unavailable", evidence["blockers"])
        self.assertIn("effective-settings-unavailable", evidence["blockers"])
        self.assertIn("normal-app-exit-status-unavailable", evidence["blockers"])
        self.assertTrue(evidence["inventory"])
        self.assertTrue(all(set(item) == {"path", "present", "sha256"} for item in evidence["inventory"]))
        readiness = captured[phase / "09-16-READINESS.md"].decode("utf-8")
        self.assertIn("09-15 readiness was stale", readiness)
        self.assertIn('"status": "NO-GO"', readiness)
        self.assertIn('"native_allowed": false', readiness)
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content, str(path))

    def test_reassessment_rejects_arbitrary_path_arguments(self):
        run = subprocess.run(
            [sys.executable, "-I", str(RESULT), "--reassess-known-evidence", "--path", "/tmp/unrelated", "--timeout-seconds", "60"],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
        )
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(b"unrecognized arguments", run.stderr)

    def test_reassessment_assertion_requires_exact_inventory_and_blockers(self):
        result = self.result
        inventory = result._reassessment_inventory()
        current = result.assessment()
        report_reference = result.read_json(result.PUBLIC_EVIDENCE).get("private_proofs", {}).get(
            "companion_report_sha256"
        )
        previous_readiness = result.read_bounded(
            result.PHASE / "09-15-READINESS.md", limit=2 * 1024 * 1024
        ).decode("utf-8", "replace")
        previous_source = result._readiness_source_digest(previous_readiness)
        blockers = result._expected_reassessment_blockers(
            current, inventory, report_reference, previous_source
        )
        # A pristine output projection must match the fresh fixed-path state.
        report = {"inventory": inventory, "blockers": blockers}
        self.assertTrue(result._reassessment_inventory_and_blockers_match(
            report, inventory, blockers))
        changed_inventory = [dict(item) for item in inventory]
        changed_inventory[0]["present"] = not changed_inventory[0]["present"]
        report["inventory"] = changed_inventory
        self.assertFalse(result._reassessment_inventory_and_blockers_match(
            report, inventory, blockers))
        report["inventory"] = inventory
        report["blockers"] = blockers + ["fabricated-blocker"]
        self.assertFalse(result._reassessment_inventory_and_blockers_match(
            report, inventory, blockers))

    def test_reassessment_writer_builds_inventory_without_writing_phase_outputs(self):
        result = self.result
        captured = {}
        original_writer = result._offline_output
        result._offline_output = lambda path, raw: captured.__setitem__(path, raw)
        try:
            self.assertEqual(result._reassess_known_evidence(), 0)
        finally:
            result._offline_output = original_writer

        evidence = json.loads(captured[result.REASSESSMENT_EVIDENCE_PATH])
        self.assertEqual(set(captured), {
            result.REASSESSMENT_EVIDENCE_PATH, result.REASSESSMENT_READINESS_PATH,
        })
        inventory = result._reassessment_inventory()
        current = result.assessment()
        report_reference = result.read_json(result.PUBLIC_EVIDENCE).get("private_proofs", {}).get(
            "companion_report_sha256"
        )
        previous_readiness = result.read_bounded(
            result.PHASE / "09-15-READINESS.md", limit=2 * 1024 * 1024
        ).decode("utf-8", "replace")
        previous_source = result._readiness_source_digest(previous_readiness)
        expected = result._expected_reassessment_blockers(
            current, inventory, report_reference, previous_source
        )
        if evidence["review_sha256"] is None:
            expected.append("independent-review-unavailable")
        self.assertEqual(evidence["inventory"], inventory)
        self.assertEqual(evidence["blockers"], list(dict.fromkeys(expected)))
        self.assertEqual(evidence["status"], "NO-GO")
        self.assertFalse(evidence["native_allowed"])
        self.assertEqual(evidence["activity"], {
            "native_calls": 0, "launches": 0, "key_events": 0, "captures": 0,
        })

    def test_offline_candidate_only_accepts_prelaunch_no_go(self):
        result = self.result
        state = result.assessment()
        public = result.no_go_result(source_sha256=state["source_sha256"], review_sha256="b" * 64,
                                     blockers=state["blockers"])
        for unsupported in ("pass", "diagnostic-incomplete"):
            candidate = dict(public)
            candidate["outcome"] = unsupported
            self.assertIn("public-result-outcome", result.validate_public_result(candidate))
        candidate = dict(public)
        candidate["launches"] = 1
        self.assertIn("no-go-activity-or-credit", result.validate_public_result(candidate))
        candidate = dict(public)
        candidate["sessions"] = [{"session": 1}]
        self.assertIn("no-go-session-claim", result.validate_public_result(candidate))

    def test_private_approval_source_binds_exact_d18_and_response_text(self):
        result = self.result
        scope, response, hashes_raw = result._d18_source()
        hashes = json.loads(hashes_raw)
        self.assertIn("Yeah, follow your recommendations", response)
        self.assertIn("at most two", scope)
        self.assertRegex(hashes["context_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(hashes["decision_plan_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(hashes["scope_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(hashes["response_sha256"], r"^[0-9a-f]{64}$")

    def test_review_binding_does_not_accept_pass_substrings_with_blocking_findings(self):
        result = self.result
        failed_header = "\nstatus: issues_found\nfindings:\n  critical: 1\n  warning: 0\n  info: 0\n  necessity: 0\n  total: 1\n"
        failed = f"---{failed_header}---\nREVIEW: PASS\nnative_allowed: false\n"
        self.assertFalse(result._review_report_is_clean(failed_header, failed))
        passing_header = "\nstatus: clean\nfiles_reviewed_list:\n" + "".join(
            f"  - {path}\n" for path in result.SOURCE_PATHS) + \
            "findings:\n  critical: 0\n  warning: 0\n  info: 0\n  necessity: 0\n  total: 0\n"
        passing = f"---{passing_header}---\nREVIEW: PASS\nnative_allowed: false\n"
        self.assertTrue(result._review_report_is_clean(passing_header, passing))
        duplicate_header = passing_header + "status: issues_found\n"
        self.assertFalse(result._review_report_is_clean(duplicate_header, f"---{duplicate_header}---\nREVIEW: PASS\nnative_allowed: false\n"))
        self.assertFalse(result._review_report_is_clean(passing_header, f"---{passing_header}---\nREVIEW: FAIL\nREVIEW: PASS\nnative_allowed: false\n"))
        uncovered = "\nstatus: clean\nfiles_reviewed_list:\n  - scripts/evidence/retroarch_pid_result.py\nfindings:\n  critical: 0\n  warning: 0\n  info: 0\n  necessity: 0\n  total: 0\n"
        self.assertFalse(result._review_report_is_clean(uncovered, f"---{uncovered}---\nREVIEW: PASS\nnative_allowed: false\n"))
        inconsistent = passing_header.replace("warning: 0", "warning: 1")
        self.assertFalse(result._review_report_is_clean(inconsistent, f"---{inconsistent}---\nREVIEW: PASS\nnative_allowed: false\n"))

    def test_publication_rejects_symlink_alias(self):
        result = self.result
        public = result.no_go_result(source_sha256=result.assessment()["source_sha256"],
                                     review_sha256=None, blockers=result.assessment()["blockers"])
        with tempfile.TemporaryDirectory() as parent:
            alias = Path(parent) / "alias.json"
            alias.symlink_to(result.RESULT_PATH)
            with self.assertRaisesRegex(result.EvidenceError, "public-result-path-not-allowlisted"):
                result._atomic_public_write(alias, public)
            self.assertTrue(alias.is_symlink())

    def test_disposition_requires_current_source_review_and_preservation_digests(self):
        result = self.result
        source = result.assessment()["source_sha256"]
        blockers = result.assessment()["blockers"]
        review = "a" * 64
        evidence = result.PINNED_EVIDENCE_SHA
        public = result.no_go_result(source_sha256=source, review_sha256=review,
                                     blockers=blockers)
        self.assertEqual(result._disposition_errors(public, source, review, evidence,
                                                    ["desktop-route-not-pass"], blockers), [])
        for arguments, expected in (
            (("b" * 64, review, evidence), "disposition-source-stale"),
            ((source, "b" * 64, evidence), "disposition-review-stale"),
            ((source, review, "b" * 64), "disposition-preservation-mismatch"),
        ):
            self.assertIn(expected, result._disposition_errors(
                public, *arguments, ["desktop-route-not-pass"], blockers))
        forged = dict(public)
        forged["blockers"] = ["source-unreviewed"]
        forged["blocker"] = "source-unreviewed"
        self.assertIn("disposition-blocker-mismatch", result._disposition_errors(
            forged, source, review, evidence, ["desktop-route-not-pass"], blockers))

    def test_closeout_requires_current_source_and_review_binding(self):
        result = self.result
        source = result.assessment()["source_sha256"]
        review = "a" * 64
        public = result.no_go_result(source_sha256=source, review_sha256=review,
                                     blockers=result.assessment()["blockers"])
        self.assertEqual(result._closeout_binding_errors(public, source, review), [])
        self.assertEqual(result._closeout_binding_errors(public, "b" * 64, review), ["closeout-source-stale"])
        self.assertEqual(result._closeout_binding_errors(public, source, "b" * 64), ["closeout-review-stale"])

    def test_bounded_file_reads_check_active_deadline(self):
        result = self.result
        class Expired:
            def remaining(self):
                raise result.EvidenceError("deadline")
        result._ACTIVE_DEADLINE = Expired()
        try:
            with self.assertRaisesRegex(result.EvidenceError, "deadline"):
                result.read_bounded(RESULT)
        finally:
            result._ACTIVE_DEADLINE = None

    def test_integration_cli_refuses_unallowlisted_path(self):
        self.assertEqual(self.result._cli(["--integrate-desktop", "/tmp/unrelated-desktop.json",
                                           "--timeout-seconds", "60"]), 1)

    def test_integration_requires_exact_audited_no_go_result(self):
        result = self.result
        state = result.assessment()
        expected = result.no_go_result(source_sha256=state["source_sha256"],
                                       review_sha256="a" * 64, blockers=state["blockers"])
        self.assertEqual(result._integration_errors(expected, expected), [])
        self.assertIn("public-result-keys", result._integration_errors({}, expected))
        changed = dict(expected)
        changed["blocker"] = "source-unreviewed"
        self.assertIn("integration-result-stale-or-contradictory",
                      result._integration_errors(changed, expected))

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(self.result.EvidenceError):
            self.result.loads_strict(b'{"schema":1,"schema":2}')

    def test_private_root_symlink_is_rejected_without_changing_target(self):
        result = self.result
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / "target"
            target.mkdir(mode=0o750)
            link = Path(parent) / "run-root"
            link.symlink_to(target, target_is_directory=True)
            result.PRIVATE_ROOT = link
            with self.assertRaises(result.EvidenceError):
                result._private_root(create=True)
            self.assertEqual(target.stat().st_mode & 0o777, 0o750)

    def test_readiness_refuses_unallowlisted_output_before_review_read(self):
        result = self.result
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / "target"
            target.write_text("keep")
            link = Path(parent) / "readiness"
            link.symlink_to(target)
            with self.assertRaisesRegex(result.EvidenceError, "readiness-output-path-not-allowlisted"):
                result._prepare_private(Path("missing-review"), link)
            self.assertEqual(target.read_text(), "keep")

    def test_readiness_rejects_drifted_app_module_fixture_and_config_identities(self):
        result = self.result
        old_phase, old_private_root = result.PHASE, result.PRIVATE_ROOT
        old_deadline = result._ACTIVE_DEADLINE
        mutations = (
            "app_executable_sha256",
            "pinned_module_sha256",
            "module_candidate_inventory_sha256",
            "fixture_rom_sha256",
            "scenario_sha256",
            "effective_config_sha256",
            "companion_report_sha256",
        )
        try:
            with tempfile.TemporaryDirectory() as parent:
                root = Path(parent)
                phase = root / "phase"
                private = root / "private"
                phase.mkdir(mode=0o700)
                private.mkdir(mode=0o700)
                result.PHASE = phase
                result.PRIVATE_ROOT = private
                review = phase / "09-15-REVIEW.md"
                review_path = result.ROOT / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-REVIEW.md"
                review_text = review_path.read_text()
                source_sha = result.assessment()["source_sha256"]
                review.write_text(
                    re.sub(
                        r"(?m)^reviewed_source_sha256: [0-9a-f]{64}$",
                        f"reviewed_source_sha256: {source_sha}",
                        review_text,
                        count=1,
                    ),
                    encoding="utf-8",
                )
                review.chmod(0o600)
                result._write_private(
                    private / "offline-build.json",
                    {
                        "schema": "pid-offline-build.v1",
                        "source_sha256": source_sha,
                        "binary_sha256": "a" * 64,
                    },
                )
                readiness = phase / "09-15-READINESS.md"
                self.assertEqual(result._prepare_private(review, readiness), 0)
                result._audit_readiness()
                decision_path = private / "decision.json"
                pristine_decision = result.read_json(decision_path, private=True)

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = result._cli(["--audit-readiness", "--timeout-seconds", "60"])
                self.assertEqual(code, 0, output.getvalue().strip())
                self.assertIn("PASS pid-readiness status=no-go native_allowed=false blockers=", output.getvalue())

                for field in mutations:
                    with self.subTest(field=field):
                        decision = dict(pristine_decision)
                        decision[field] = "0" * 64
                        result._replace_private(decision_path, decision)
                        try:
                            output = io.StringIO()
                            with contextlib.redirect_stdout(output):
                                code = result._cli(["--audit-readiness", "--timeout-seconds", "60"])
                            self.assertNotEqual(
                                code,
                                0,
                                f"readiness accepted drifted {field}: {output.getvalue().strip()}",
                            )
                            self.assertEqual(
                                output.getvalue().strip(),
                                "FAIL pid-result:readiness-decision-identity-stale",
                                f"unexpected rejection for drifted {field}",
                            )
                        finally:
                            result._replace_private(decision_path, pristine_decision)
        finally:
            result.PHASE, result.PRIVATE_ROOT = old_phase, old_private_root
            result._ACTIVE_DEADLINE = old_deadline


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline-contract", action="store_true")
    parser.add_argument("--timeout-seconds", type=int, default=60)
    args, remaining = parser.parse_known_args()
    if args.timeout_seconds != 60:
        parser.error("offline contract timeout must be 60 seconds")
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
