#!/usr/bin/env python3
"""Contracts for the file-only Plan 09-51 evidence inspector."""
from __future__ import annotations

import json
import hashlib
import ast
import importlib.util
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts/evidence/retroarch_recovery_preflight.py"


class PreflightContract(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(CLI), *args], cwd=ROOT,
            text=True, capture_output=True, timeout=65, check=False,
        )

    def copy_pinned_graph(self, pinned: dict[str, str], fixture: pathlib.Path) -> pathlib.Path:
        archive_prefix = "build/phase9-source-archive/3cc4e0bc168e4335c7c2351f056393ce34c04242f8fc1e6a84c9b234fd700649/"
        for relative, expected in pinned.items():
            source_rel = relative[len("current/"):] if relative.startswith("current/") else relative
            source = ROOT / source_rel
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), expected, relative)
            target = fixture / source_rel
            target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            shutil.copy2(source, target)
            if relative.startswith(archive_prefix) and not relative.endswith("/manifest.json"):
                member = relative[len(archive_prefix):]
                copied_member = fixture / member
                copied_member.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                shutil.copy2(source, copied_member)
        for relative in ("scripts/evidence/retroarch_recovery.py", "scripts/evidence/retroarch_recovery_preflight.py"):
            target = fixture / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        return fixture / "scripts/evidence/retroarch_recovery_preflight.py"

    def test_bootstrap_reports_consumed_held_unsupported_without_authority(self) -> None:
        result = self.run_cli("--bootstrap", "--timeout-seconds", "5")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["profile_consumed"], True)
        self.assertEqual(report["reservation"], "held")
        self.assertEqual(report["historical_blocker"], "boot-too-early")
        self.assertFalse(report["current_absence_route_supported"])
        self.assertFalse(report["native_dispatch_allowed"])
        self.assertFalse(report["acceptance_eligible"])
        self.assertEqual(report["native_hold"], "preserved")

    def test_bootstrap_rejects_a_bound_over_five_seconds(self) -> None:
        result = self.run_cli("--bootstrap", "--timeout-seconds", "6")
        self.assertEqual(result.returncode, 2)
        self.assertIn("timeout-bound-invalid", result.stderr)

    def test_recorded_verifier_pass_is_not_claimed_as_a_fresh_check(self) -> None:
        result = self.run_cli("--historical", "--timeout-seconds", "60")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "historical-bytes-verified")
        self.assertEqual(report["recorded_verifier_result"], "reported-by-pinned-addendum")
        self.assertEqual(report["independent_machine_readable_verifier_transcript"],
                         "absent; not reconstructed from prose")
        self.assertFalse(report["fresh_chronology_verified"])
        self.assertFalse(report["fresh_native_cleanup_verified"])
        self.assertFalse(report["native_dispatch_allowed"])

    def test_plan50_regression_fixture_isolates_profile_outputs(self) -> None:
        source = (ROOT / "tests/evidence/retroarch_recovery_contract.py").read_text()
        self.assertIn("def _plan50_actual_evidence_fingerprint", source)
        self.assertIn("def _plan50_fresh_output_profile", source)
        self.assertIn("tempfile.TemporaryDirectory(prefix=\"plan50-fresh-profile-\"", source)
        self.assertIn("tempfile.TemporaryDirectory(prefix=\"plan50-fresh-capture-\"", source)
        self.assertIn("self.assertEqual(actual_before, self._plan50_actual_evidence_fingerprint(r))", source)

    def test_inspector_has_no_native_or_subprocess_dispatch_surface(self) -> None:
        tree = ast.parse(CLI.read_text())
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported.update(node.module.split(".")[0] for node in ast.walk(tree)
                        if isinstance(node, ast.ImportFrom) and node.module)
        self.assertNotIn("subprocess", imported)
        forbidden = {"system", "popen", "kill", "execv", "execve", "spawnv", "fork", "startfile"}
        called = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Attribute)}
        self.assertFalse(forbidden & called)

    def test_strict_json_and_path_readers_fail_closed(self) -> None:
        spec = importlib.util.spec_from_file_location("plan51_preflight_contract", CLI)
        self.assertIsNotNone(spec and spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with self.assertRaisesRegex(module.InspectionError, "duplicate-json-key"):
            module._json(b'{"state":"held","state":"released"}')
        for path in ("../outside", "/absolute", "a//b", "a\\b"):
            with self.assertRaisesRegex(module.InspectionError, "unsafe-path"):
                module._relative(path)
        original_root = module.ROOT
        with tempfile.TemporaryDirectory(prefix="plan51-safe-reader-") as temp:
            root = pathlib.Path(temp)
            (root / "actual.json").write_text('{"state":"held"}')
            (root / "alias.json").symlink_to(root / "actual.json")
            module.ROOT = root
            try:
                with self.assertRaisesRegex(module.InspectionError, "unreadable-prerequisite|unsafe-path-component"):
                    module._read("alias.json", time.monotonic() + 2)
                with self.assertRaisesRegex(module.InspectionError, "file-size-limit"):
                    module._read("actual.json", time.monotonic() + 2, 2)
                (root / "nested").mkdir()
                (root / "nested" / "leaf.json").write_text("{}")
                (root / "nested-link").symlink_to(root / "nested", target_is_directory=True)
                with self.assertRaisesRegex(module.InspectionError, "unsafe-path-component"):
                    module._read("nested-link/leaf.json", time.monotonic() + 2)
                import os
                if hasattr(os, "mkfifo"):
                    os.mkfifo(root / "waiting.fifo")
                    with self.assertRaisesRegex(module.InspectionError, "unsafe-file"):
                        module._read("waiting.fifo", time.monotonic() + 2)
                with self.assertRaisesRegex(module.InspectionError, "json-nesting-limit"):
                    module._json((b"[" * 2000) + (b"]" * 2000))
            finally:
                module.ROOT = original_root

    def test_complete_isolated_profile_supports_exclusive_record_round_trip(self) -> None:
        historical = self.run_cli("--historical", "--timeout-seconds", "60")
        self.assertEqual(historical.returncode, 0, historical.stderr)
        pinned = json.loads(historical.stdout)["finite_input_sha256"]
        archive_prefix = "build/phase9-source-archive/3cc4e0bc168e4335c7c2351f056393ce34c04242f8fc1e6a84c9b234fd700649/"
        with tempfile.TemporaryDirectory(prefix="plan51-profile-root-") as temp:
            fixture = pathlib.Path(temp) / "project"
            fixture.mkdir(mode=0o700)

            def copy_bound(relative: str, expected: str) -> None:
                source = ROOT / relative
                raw = source.read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), expected, relative)
                target = fixture / relative
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                shutil.copy2(source, target)

            for relative, expected in pinned.items():
                if relative.startswith("current/"):
                    copy_bound(relative[len("current/"):], expected)
                    continue
                copy_bound(relative, expected)
                if relative.startswith(archive_prefix) and not relative.endswith("/manifest.json"):
                    member = relative[len(archive_prefix):]
                    archived = ROOT / relative
                    self.assertEqual(hashlib.sha256(archived.read_bytes()).hexdigest(), expected, relative)
                    target = fixture / member
                    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                    shutil.copy2(archived, target)
            for relative in ("scripts/evidence/retroarch_recovery.py",
                             "scripts/evidence/retroarch_recovery_preflight.py"):
                source = ROOT / relative
                target = fixture / relative
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                shutil.copy2(source, target)

            cli = fixture / "scripts/evidence/retroarch_recovery_preflight.py"

            def invoke(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run([sys.executable, "-I", str(cli), *args], cwd=fixture,
                    text=True, capture_output=True, timeout=60, check=False)

            bootstrap = invoke("--bootstrap", "--timeout-seconds", "5")
            self.assertEqual(bootstrap.returncode, 0, bootstrap.stderr)
            report = invoke("--historical", "--timeout-seconds", "60")
            self.assertEqual(report.returncode, 0, report.stderr)
            record = invoke("--record", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-51-DISPOSITION.json",
                            "--timeout-seconds", "60")
            self.assertEqual(record.returncode, 0, record.stderr)
            self.assertEqual(json.loads(record.stdout)["status"], "record-created")
            saved = fixture / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-51-DISPOSITION.json"
            before = saved.read_bytes()
            self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
            verified = invoke("--verify-record", saved.relative_to(fixture).as_posix(), "--timeout-seconds", "60")
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(json.loads(verified.stdout)["status"], "verified-file-only-disposition")
            self.assertEqual(saved.read_bytes(), before)
            second_write = invoke("--record", saved.relative_to(fixture).as_posix(), "--timeout-seconds", "60")
            self.assertEqual(second_write.returncode, 2)
            self.assertIn("record-already-exists", second_write.stderr)
            self.assertEqual(saved.read_bytes(), before)
            archived_member = fixture / next(path for path in pinned if path.endswith("/scripts/evidence/retroarch_recovery.py"))
            archived_member.write_bytes(archived_member.read_bytes() + b"# drift\n")
            drifted = invoke("--verify-record", saved.relative_to(fixture).as_posix(), "--timeout-seconds", "60")
            self.assertEqual(drifted.returncode, 2)
            self.assertEqual(saved.read_bytes(), before)

    def test_review_eligibility_digest_cannot_be_replaced_jointly(self) -> None:
        historical = self.run_cli("--historical", "--timeout-seconds", "60")
        self.assertEqual(historical.returncode, 0, historical.stderr)
        pinned = json.loads(historical.stdout)["finite_input_sha256"]
        archive_prefix = "build/phase9-source-archive/3cc4e0bc168e4335c7c2351f056393ce34c04242f8fc1e6a84c9b234fd700649/"
        phase = ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/"
        claim_rel = "build/phase9-private-09-50/reviews/capture-claim.json"
        readiness_rel = phase + "09-50-READINESS.json"
        with tempfile.TemporaryDirectory(prefix="plan51-eligibility-mutation-") as temp:
            fixture = pathlib.Path(temp) / "project"
            fixture.mkdir(mode=0o700)
            for relative, expected in pinned.items():
                source_rel = relative[len("current/"):] if relative.startswith("current/") else relative
                source = ROOT / source_rel
                raw = source.read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), expected, relative)
                target = fixture / source_rel
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                shutil.copy2(source, target)
                if relative.startswith(archive_prefix) and not relative.endswith("/manifest.json"):
                    member = relative[len(archive_prefix):]
                    copied_member = fixture / member
                    copied_member.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                    shutil.copy2(source, copied_member)
            for relative in ("scripts/evidence/retroarch_recovery.py", "scripts/evidence/retroarch_recovery_preflight.py"):
                target = fixture / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / relative, target)
            readiness_path = fixture / readiness_rel
            readiness = json.loads(readiness_path.read_text())
            readiness["eligibility_sha256"] = "0" * 64
            readiness_raw = (json.dumps(readiness, sort_keys=True, indent=2) + "\n").encode()
            readiness_path.write_bytes(readiness_raw)
            claim_path = fixture / claim_rel
            claim = json.loads(claim_path.read_text())
            claim["eligibility_sha256"] = "0" * 64
            claim["readiness_sha256"] = hashlib.sha256(readiness_raw).hexdigest()
            claim_path.write_text(json.dumps(claim, sort_keys=True, indent=2) + "\n")
            cli = fixture / "scripts/evidence/retroarch_recovery_preflight.py"
            result = subprocess.run([sys.executable, "-I", str(cli), "--historical", "--timeout-seconds", "60"],
                cwd=fixture, text=True, capture_output=True, timeout=65, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("capture-claim-review-binding-invalid", result.stderr)

    def test_historical_join_mutation_table_fails_closed(self) -> None:
        historical = self.run_cli("--historical", "--timeout-seconds", "60")
        self.assertEqual(historical.returncode, 0, historical.stderr)
        pinned = json.loads(historical.stdout)["finite_input_sha256"]
        phase = ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/"
        private = "build/phase9-private-09-50/"

        def mutate_ledger(raw: bytes) -> bytes:
            value = json.loads(raw)
            value["events"][0]["mutation_probe"] = "changed"
            return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

        cases = (
            ("lease", "build/phase9-private-retroarch/route-reservation.json", lambda raw: raw + b"\n", "exact-lease-drift"),
            ("ledger-prefix", phase + "09-26-BATCH-LEDGER.json", mutate_ledger, "historical-ledger-prefix-drift"),
            ("transcript", private + "reviews/contract-transcript.txt", lambda raw: raw + b"# drift\n", "test-transcript-drift"),
            ("role", private + "reviews/code-review.md", lambda raw: raw + b"\nchanged\n", "review-role-drift:code"),
            ("held-status", phase + "09-50-RECONCILIATION.json", lambda raw: raw.replace(b"held-unresolved", b"changed-status"), "pinned-record-drift:09-50-RECONCILIATION.json"),
            ("review", phase + "09-50-REVIEW.md", lambda raw: raw + b"\nchanged\n", "source-review-binding-invalid"),
            ("addendum", phase + "09-50-VERIFICATION-ADDENDUM.md", lambda raw: raw + b"\nchanged\n", "saved-verifier-addendum-binding-invalid"),
        )
        for case, relative, mutate, reason in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="plan51-join-mutation-") as temp:
                fixture = pathlib.Path(temp) / "project"
                fixture.mkdir(mode=0o700)
                cli = self.copy_pinned_graph(pinned, fixture)
                target = fixture / relative
                target.write_bytes(mutate(target.read_bytes()))
                result = subprocess.run([sys.executable, "-I", str(cli), "--historical", "--timeout-seconds", "60"],
                    cwd=fixture, text=True, capture_output=True, timeout=65, check=False)
                self.assertEqual(result.returncode, 2, case + ": " + result.stdout + result.stderr)
                self.assertIn(reason, result.stderr, case)


if __name__ == "__main__":
    unittest.main(verbosity=2)
