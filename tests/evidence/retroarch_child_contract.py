#!/usr/bin/env python3
"""Offline contracts for the directly owned RetroArch child candidate."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import struct
import sys
import tempfile
import time
import unittest
import zlib
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULT = ROOT / "scripts/evidence/retroarch_child_result.py"
HARNESS = ROOT / "tests/macos/retroarch_child_harness.swift"


def load_result():
    spec = importlib.util.spec_from_file_location("retroarch_child_result", RESULT)
    if spec is None or spec.loader is None:
        raise RuntimeError("candidate-unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ChildContract(unittest.TestCase):
    def test_receipt_fault_contract_is_available_as_an_isolated_offline_suite(self):
        r = load_result()
        phase = r.PHASE
        historical = [phase / name for name in (
            "09-14-DECISION.json", "09-14-READINESS.md", "09-14-RESULT.json",
            "09-15-READINESS.md", "09-15-RESULT.json", "09-16-EVIDENCE.json",
            "09-16-READINESS.md", "09-17-CAPABILITY.md", "09-17-RESULT.json",
            "09-18-DECISION.json", "09-18-READINESS.md", "09-18-REVIEW.md",
            "09-18-OFFLINE-PROOF.json", "09-18-CONTRACT-RESULT.json",
            "09-19-PLAN.md", "09-19-SUMMARY.md", "09-19-REVIEW.md",
            "09-19-READINESS.md", "09-19-RESULT.json", "09-20-PLAN.md",
            "09-20-SUMMARY.md", "09-20-SECURITY-REVIEW.md", "09-20-VERIFICATION.md",
            ROOT / "evidence/phase9-retroarch-desktop.json",
        )]
        historical.extend(path for pattern in ("09-14-*", "09-15-*", "09-16-*", "09-17-*", "09-18-*", "09-19-*", "09-20-*")
                          for path in sorted(phase.glob(pattern)) if path.is_file())
        historical = sorted(set(historical))
        before = {path: hashlib.sha256(path.read_bytes()).digest() for path in historical if path.is_file()}
        with tempfile.TemporaryDirectory(prefix="genewhip-receipt-fault-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            io_root = root / "io"
            io_root.mkdir(mode=0o700)
            deadline = time.monotonic() + 60
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.fail("shared 60-second deadline exhausted before compile")
            recovery_path = ROOT / "scripts/evidence/retroarch_recovery.py"
            recovery_spec = importlib.util.spec_from_file_location("recovery_compile_contract", recovery_path)
            recovery = importlib.util.module_from_spec(recovery_spec)
            sys.modules[recovery_spec.name] = recovery
            recovery_spec.loader.exec_module(recovery)
            command, binary = recovery.controller_compile_command(root)
            build = subprocess.run(command, cwd=ROOT,
                                   capture_output=True, timeout=min(45, remaining), check=False)
            self.assertEqual(build.returncode, 0, build.stderr.decode(errors="replace"))
            if deadline <= time.monotonic():
                self.fail("shared 60-second deadline exhausted during compile")
            run = subprocess.run([str(binary), "--receipt-fault-contract", "--root", str(io_root)],
                                 cwd=ROOT, capture_output=True,
                                 timeout=deadline - time.monotonic(), check=False)
            self.assertEqual(run.returncode, 0, run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace"))
            self.assertIn(b"rows=6", run.stdout)
            self.assertIn(b"stages=6 launcher=prelaunch-blocked,launch-throw,launch-success post-claim-validation=typed session-sequence=stopped-after-first-failure secondary=preserved short-write=completed eintr=retried zero-write=rejected", run.stdout)
            self.assertIn(b"synthetic=true acceptance_eligible=false", run.stdout)
            operations = ("open_exclusive", "write", "file_sync", "file_close", "directory_sync", "directory_close")
            for seq, operation in enumerate(operations, start=1):
                record = r.audit_stage_failure(io_root, seq, f"stage-failure-{operation}.json")
                self.assertEqual(record["failed_stage"], "launch_attempt_persist")
                self.assertEqual(record["failed_operation"], operation)
                self.assertEqual(record["launch_state"], "unknown")
                self.assertFalse(record["acceptance_eligible"])
            stage_pairs = (("claim_consumed", "launch_attempt_persist", "not_invoked"),
                           ("launch_attempt_persist", "launch_invoked", "unknown"),
                           ("launch_invoked", "ownership_persist", "invoked"),
                           ("ownership_persist", "session_complete", "started"),
                           ("session_complete", "failure_report", "started"),
                           ("failure_report", "controller_report", "started"))
            for seq, (completed, failed, launch) in enumerate(stage_pairs, start=20):
                stage = r.audit_stage_failure(io_root, seq, f"stage-matrix-{seq - 19}.json")
                self.assertEqual((stage["completed_stage"], stage["failed_stage"], stage["launch_state"]),
                                 (completed, failed, launch))
                self.assertEqual(stage["claim_observation"], "consumed")
                self.assertEqual(stage["secondary_diagnostics"][0]["error_code"], "io_error")
            process_failure = r.audit_stage_failure(io_root, 30, "stage-process-launch.json")
            self.assertEqual((process_failure["completed_stage"], process_failure["failed_stage"],
                              process_failure["failed_operation"], process_failure["error_code"],
                              process_failure["launch_state"], process_failure["provenance"],
                              process_failure["synthetic"], process_failure["acceptance_eligible"]),
                             ("launch_attempt_persist", "launch_invoked", "process_launch", "process_failed", "invoked",
                              "offline-synthetic", True, False))
            claim_failure = r.audit_stage_failure(io_root, 31, "stage-claim-observation.json")
            self.assertEqual((claim_failure["completed_stage"], claim_failure["failed_stage"],
                              claim_failure["claim_observation"], claim_failure["launch_state"],
                              claim_failure["cleanup_state"]),
                             ("session_started", "claim_observed", "unknown", "not_invoked", "not_needed"))
            prelaunch = r.audit_stage_failure(io_root, 40, "stage-prelaunch.json")
            self.assertEqual((prelaunch["failed_stage"], prelaunch["launch_state"], prelaunch["failed_operation"]),
                             ("launch_attempt_persist", "not_invoked", "open_exclusive"))
            fake_launch = r.audit_stage_failure(io_root, 41, "stage-fake-launch.json")
            self.assertEqual((fake_launch["failed_stage"], fake_launch["launch_state"], fake_launch["failed_operation"]),
                             ("launch_invoked", "invoked", "process_launch"))
            claim_mismatch = r.audit_stage_failure(io_root, 42, "stage-claim-mismatch.json")
            self.assertEqual((claim_mismatch["failed_stage"], claim_mismatch["error_code"], claim_mismatch["launch_state"]),
                             ("launch_preparation", "claim_mismatch", "not_invoked"))
            prepare_failure = r.audit_stage_failure(io_root, 43, "stage-prepare-failed.json")
            self.assertEqual((prepare_failure["failed_stage"], prepare_failure["error_code"], prepare_failure["launch_state"]),
                             ("launch_preparation", "launch_preparation_failed", "not_invoked"))
            self.assertEqual(r.validate_stage_failure_sequence([prelaunch], 39, 40), [])
            self.assertIn("stage-failure-followed-by-consumed-claim",
                          r.validate_stage_failure_sequence([prelaunch], 39, 41))
            self.assertIn("stage-failure-session-sequence",
                          r.validate_stage_failure_sequence([prelaunch], 40, 40))
            self.assertEqual(r.audit_stage_failure(io_root, 1, "stage-failure-open_exclusive.json")["error_code"], "permission_denied")
            self.assertEqual(stat.S_IMODE((io_root / "success.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(io_root.stat().st_mode), 0o700)
            self.assertEqual(set(os.listdir(io_root)), {*(f"stage-failure-{name}.json" for name in operations),
                "success.json", "synthetic-directory_close.json", "collision.json", "symlink-target.json",
                "symlink-collision.json", "io-fault-short.json", "io-fault-eintr.json",
                *(f"stage-matrix-{i}.json" for i in range(1, 7)), "stage-process-launch.json",
                "stage-claim-observation.json", "blocked-launch-attempt.json", "stage-prelaunch.json",
                "fake-launch-attempt.json", "stage-fake-launch.json", "fake-success-attempt.json",
                "stage-claim-mismatch.json", "stage-prepare-failed.json"})
            preserved = io_root / "stage-failure-open_exclusive.json"
            hardlink = io_root / "hardlink.json"
            os.link(preserved, hardlink)
            with self.assertRaises(r.CandidateError):
                r.audit_stage_failure(io_root, 1, "hardlink.json")
            hardlink.unlink()
            os.chmod(preserved, 0o640)
            with self.assertRaises(r.CandidateError):
                r.audit_stage_failure(io_root, 1, preserved.name)
            os.chmod(preserved, 0o600)
            malformed = dict(record, sequence=True)
            malformed_path = io_root / "stage-failure-open_exclusive.json"
            malformed_path.write_text(json.dumps(malformed, sort_keys=True))
            os.chmod(malformed_path, 0o600)
            with self.assertRaises(r.CandidateError):
                r.audit_stage_failure(io_root, 1, malformed_path.name)
            valid = dict(record, sequence=1)
            invalid_records = [
                (dict(valid, failed_operation="not-real"), "stage-failure-enum"),
                (dict(valid, failed_operation=[]), "stage-failure-enum"),
                (dict(valid, completed_stage={}), "stage-failure-order"),
                (dict(valid, output_state=[]), "stage-failure-output"),
                (dict(valid, provenance=[]), "stage-failure-synthetic-promotion"),
                (dict(valid, errno=True), "stage-failure-errno"),
                (dict(valid, errno=999), "stage-failure-errno"),
                (dict(valid, claim_observation="unknown", completed_stage="claim_consumed"),
                 "stage-failure-claim-consistency"),
                (dict(valid, launch_state="not_invoked", ownership_state="confirmed"),
                 "stage-failure-knowledge-contradiction"),
                (dict(valid, terminal_state="terminated", launch_state="not_invoked"),
                 "stage-failure-knowledge-contradiction"),
                (dict(valid, cleanup_state="confirmed"), "stage-failure-knowledge-contradiction"),
                (dict(valid, secondary_diagnostics=[{"operation": "write", "error_code": "unknown", "errno": 5}]),
                 "stage-failure-secondary"),
                (dict(valid, secondary_diagnostics=[{"operation": [], "error_code": "io_error", "errno": 5}]),
                 "stage-failure-secondary"),
                (dict(valid, acceptance_eligible=True), "stage-failure-synthetic-promotion"),
            ]
            for index, (candidate, expected_error) in enumerate(invalid_records):
                with self.subTest(index=index):
                    malformed_path.write_text(json.dumps(candidate, sort_keys=True))
                    os.chmod(malformed_path, 0o600)
                    with self.assertRaisesRegex(r.CandidateError, expected_error):
                        r.audit_stage_failure(io_root, 1, malformed_path.name)
        after = {path: hashlib.sha256(path.read_bytes()).digest() for path in before}
        self.assertEqual(before, after)
        manifest = hashlib.sha256(json.dumps([
            (path.relative_to(ROOT).as_posix(), digest.hex()) for path, digest in sorted(before.items())
        ], separators=(",", ":")).encode()).hexdigest()
        self.__class__.preservation_count = len(before)
        self.__class__.preservation_manifest = manifest

    def test_expired_right_capture_uses_identity_safe_release_before_termination(self):
        source = HARNESS.read_text()
        start = source.index("static func releaseKey(")
        end = source.index("static func greenMarkerCenter(", start)
        release = source[start:end]
        self.assertIn("child.stillOwnsProcess()", release)
        self.assertIn("window.owningApplication?.processID == child.pid", release)
        self.assertIn("window.windowID > 0", release)
        self.assertIn("postKey(code, down: false, to: child.pid)", release)
        self.assertNotIn("validate(", release)
        self.assertNotIn("windows(", release)
        self.assertNotIn("sessionDeadlineNanos", release)
        session = source[source.index("static func session("):source.index("let finalWindowIdentity", source.index("static func session("))]
        self.assertIn("return try NativeChildAdapters.releaseKey(2", session)
        self.assertLess(session.index("_ = try? await pendingRelease.value"),
                        session.index("_ = app.terminate()", session.index("} catch {")))
        self.assertIn("return sessionDeadlineNanos > cleanupReserve ? sessionDeadlineNanos - cleanupReserve : launchedAtNanos", source)
        self.assertIn("deadline: child.workDeadlineNanos", source)

    def test_verify_readiness_uses_fresh_plan19_record_when_present(self):
        r = load_result()
        record = {"status": "GO", "native_allowed": True, "blockers": []}
        bundle = {"record": record, "raw": b"fresh-plan19-readiness"}
        with mock.patch.object(r, "plan19_readiness_record", return_value=bundle), \
                mock.patch.object(r, "_plan19_readiness_errors", return_value=[]), \
                mock.patch.object(r, "readiness_record", side_effect=AssertionError("historical-readiness-used")), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(r.verify_readiness(), 0)
        self.assertIn("PASS plan19-readiness status=GO native_allowed=true", output.getvalue())

    @staticmethod
    def _png(width, height, pixels):
        def chunk(kind, data):
            body = kind + data
            return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xffffffff)
        rows = b"".join(b"\0" + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
                chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))

    def test_original_png_decoder_recomputes_title_and_marker_from_bytes(self):
        r = load_result()
        width, height = 400, 224
        pixels = bytearray(width * height * 3)
        for y in range(12, 28):
            for x in range(20, 100):
                i = (y * width + x) * 3
                pixels[i:i+3] = b"\xff\xff\xff"
        # A green marker in source cell 7, at the source game's scanline-40 row.
        for y in range(40, 56):
            for x in range(70, 78):
                i = (y * width + x) * 3
                pixels[i:i+3] = bytes((0, 224, 0))
        raw = self._png(width, height, bytes(pixels))
        observed = r.source_image_observation(raw)
        self.assertTrue(observed["marker_present"])
        self.assertEqual(observed["marker_column"], 7)
        self.assertGreater(observed["title_white_pixels"], 0)
        damaged = raw[:-5] + bytes((raw[-5] ^ 1,)) + raw[-4:]
        with self.assertRaises(r.CandidateError):
            r.source_image_observation(damaged)

    def test_private_receipt_auditor_joins_every_original_capture_and_event(self):
        r = load_result()
        width, height = 400, 224
        def frame(title, column):
            pixels = bytearray(width * height * 3)
            if title:
                for y in range(12, 24):
                    for x in range(10, 80):
                        i = (y * width + x) * 3
                        pixels[i:i+3] = b"\xee\xee\xee"
            for y in range(40, 54):
                for x in range(column * 10, column * 10 + 8):
                    i = (y * width + x) * 3
                    pixels[i:i+3] = bytes((0, 224, 0))
            return self._png(width, height, bytes(pixels))
        captures = [frame(True, 0), frame(False, 0), frame(False, 0), frame(False, 1)]
        with tempfile.TemporaryDirectory(prefix="genewhip-original-receipt-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            hashes = []
            for i, name in enumerate(("baseline", "after-start", "right-held", "after-release")):
                path = root / f"session-1-{name}.png"
                path.write_bytes(captures[i])
                os.chmod(path, 0o600)
                hashes.append(hashlib.sha256(captures[i]).hexdigest())
            start = 100
            argv = ["--config", str(root / "retroarch.cfg"), "--libretro",
                    str(ROOT / "build/phase9-regression/genewhip_libretro.dylib"),
                    str(ROOT / "fixtures/independent-game-v2/game.bin")]
            identity = {"sequence": 1, "claim_number": 1, "executable": r.APP.as_posix(),
                        "app_sha256": r.PINNED_APP, "module_sha256": r.PINNED_MODULE,
                        "config_sha256": "a" * 64, "fixture_sha256": r.PINNED_ROM, "arguments": argv}
            for name, row in (
                ("session-1-launch-attempt.json", {"schema": "child-launch-attempt.v1", **identity, "deadline_ns": start + 120_000_000_000}),
                ("session-1-owned-process.json", {"schema": "child-owned-process.v1", **identity, "pid": 101,
                    "start_token": 1234, "launched_at_ns": start, "deadline_ns": start + 120_000_000_000}),
            ):
                path = root / name
                path.write_text(json.dumps(row, sort_keys=True))
                os.chmod(path, 0o600)
            private = {"pid": 101, "start_token": 1234, "executable": r.APP.as_posix(), "window_id": 44,
                       "capture_sha256": hashes, "events": [
                           {"edge": edge, "pid": 101, "start_token": 1234, "timestamp_ns": stamp, "released": True}
                           for edge, stamp in zip(("enterDown", "enterUp", "dDown", "dUp"), (120, 140, 160, 180))],
                       "capture_timestamps_ns": [110, 150, 170, 190], "session_start_ns": start,
                       "capture_window_ids": [44] * 4,
                       "capture_receipts": [{"owner_pid": 101, "owner_start_token": 1234, "window_id": 44,
                                             "on_screen": True, "same_retained_window": True, "fresh": True} for _ in range(4)],
                       "elapsed_ns": 100, "failure": None,
                       "termination_reason": "exit", "termination_status": 0,
                       "cleanup_confirmed": True, "claim_number": 1}
            capture_digest = hashlib.sha256("".join(hashes).encode()).hexdigest()
            public = {"sequence": 1, "provenance": "audited-native", "app_sha256": r.PINNED_APP,
                      "module_sha256": r.PINNED_MODULE, "config_sha256": "a" * 64, "fixture_sha256": r.PINNED_ROM,
                      "duration_ms": 0, "title_removed": True, "marker_start": 0, "marker_end": 1,
                      "event_edges": ["start-down", "start-up", "right-down", "right-up"], "released": True,
                      "capture_sha256": capture_digest, "normal_exit_reason": "exit", "normal_exit_status": 0,
                      "wait_reaped": True, "same_window_owner": True, "same_window_identity": True,
                      "audit_sha256": "b" * 64}
            audited = r.audit_private_session(public, private, root, 1)
            self.assertEqual(audited["status"], "PASS", audited["errors"])
            tampered = dict(private, window_id=99)
            self.assertIn("capture-count-or-window", r.audit_private_session(public, tampered, root, 1)["errors"])

    def test_candidate_entrypoint_exists(self):
        self.assertTrue(RESULT.is_file(), "the child candidate must expose its offline contract entrypoint")

    def test_offline_contract_compiles_and_traverses_same_swift_reducer(self):
        phase = ROOT / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
        history = [phase / name for name in (
            "09-14-DECISION.json", "09-14-READINESS.md", "09-14-RESULT.json",
            "09-15-READINESS.md", "09-15-RESULT.json", "09-16-EVIDENCE.json",
            "09-16-READINESS.md", "09-17-CAPABILITY.md", "09-17-RESULT.json",
            "09-18-DECISION.json", "09-18-READINESS.md", "09-18-REVIEW.md",
            "09-18-OFFLINE-PROOF.json", "09-18-CONTRACT-RESULT.json",
        )]
        original = {path: path.read_bytes() for path in history}
        with tempfile.TemporaryDirectory(prefix="genewhip-child-contract-") as temp:
            os.chmod(temp, 0o700)
            p = subprocess.run([sys.executable, "-I", str(RESULT), "--offline-contract", "--timeout-seconds", "60",
                                "--offline-output-dir", temp],
                               cwd=ROOT, capture_output=True, timeout=60, check=False)
            self.assertEqual(p.returncode, 0, p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace"))
            self.assertTrue((Path(temp) / "child-offline-proof.json").is_file())
        self.assertIn(b"PASS child-offline-contract", p.stdout)
        self.assertIn(b"synthetic_chain=end-to-end", p.stdout)
        self.assertIn(b"native_calls=0 launches=0 key_events=0 captures=0", p.stdout)
        for path, raw in original.items():
            self.assertEqual(path.read_bytes(), raw, path.name)

    def test_exact_module_path_and_identity_are_separate(self):
        r = load_result()
        path = ROOT / r.MODULE_PATH
        self.assertEqual(r.file_status(path, r.PINNED_MODULE), "match")
        self.assertEqual(r.file_status(path.with_name("missing-module"), r.PINNED_MODULE), "absent")
        with tempfile.TemporaryDirectory() as tmp:
            wrong = Path(tmp) / "module"
            wrong.write_bytes(b"different bytes")
            self.assertEqual(r.file_status(wrong, r.PINNED_MODULE), "mismatch")

    def test_config_and_synthetic_progress_never_satisfy_effective_settings_gate(self):
        r = load_result()
        proposal = r.assessment()
        self.assertFalse(proposal["native_allowed"])
        self.assertEqual(proposal["settings_proof"], "unknown")
        self.assertEqual(proposal["proof_strategy"], "controlled-config-observed-behavior-proposed")
        synthetic = {"provenance": "offline-synthetic", "normal_exit": True,
                     "start_seen": True, "right_moved": True, "effective_settings": True}
        self.assertIn("synthetic-proof-promotion", r.audit_synthetic(synthetic))
        for field in ("settings_proven", "native_allowed", "input_delivered", "capture_fresh", "acceptance_eligible"):
            self.assertIn("synthetic-proof-promotion", r.audit_synthetic({"provenance": "offline-synthetic", field: True}))

    def test_process_exit_semantics_require_exit_and_zero(self):
        r = load_result()
        self.assertTrue(r.normal_exit("exit", 0))
        self.assertFalse(r.normal_exit("uncaughtSignal", 0))
        self.assertFalse(r.normal_exit("exit", 1))
        self.assertFalse(r.normal_exit("missing", 0))

    def test_permission_denial_is_a_native_query_not_a_zero_activity_result(self):
        r = load_result()
        denied = {"native_calls": 3, "controller_invocations": 1, "permission_queries": 2,
                  "app_identity_queries": 0, "launches": 0, "launch_attempts": 0,
                  "key_events": 0, "captures": 0}
        self.assertEqual(r.validate_native_activity(denied), [])
        self.assertIn("native-activity-accounting", r.validate_native_activity(dict(denied, native_calls=0)))

    def test_child_launch_failure_receipt_preserves_consumed_attempt_without_promoting(self):
        r = load_result()
        with tempfile.TemporaryDirectory(prefix="genewhip-launch-failure-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            failure = {"schema": "child-launch-failure.v1", "sequence": 1, "claim_number": 1,
                       "failure": "child-identity-unconfirmed", "pid": 101, "start_token": None,
                       "executable": r.APP.as_posix(), "cleanup_confirmed": False,
                       "termination_reason": None, "termination_status": None}
            path = root / "session-1-launch-failure.json"
            path.write_text(json.dumps(failure, sort_keys=True))
            os.chmod(path, 0o600)
            audited = r.audit_launch_failure(root, 1)
            self.assertFalse(audited["cleanup_confirmed"])
            failure["pid"] = 0
            path.write_text(json.dumps(failure, sort_keys=True))
            os.chmod(path, 0o600)
            with self.assertRaises(r.CandidateError):
                r.audit_launch_failure(root, 1)

    def test_outer_controller_receipt_joins_owned_pid_and_cleanup_status(self):
        r = load_result()
        with tempfile.TemporaryDirectory(prefix="genewhip-controller-receipt-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            owner = {"pid": 42, "pgid": 42, "status": "started", "process_group_cleanup": "pending"}
            process = {"processes": [{"pid": 42, "pgid": 42, "status": "completed",
                                      "returncode": 0, "process_group_cleanup": "confirmed", "wall_seconds": 1.25}]}
            for name, record in (("controller-owner.json", owner), ("controller-process.json", process)):
                path = root / name
                path.write_text(json.dumps(record, sort_keys=True))
                os.chmod(path, 0o600)
            with mock.patch.object(r, "RUN_ROOT", root):
                self.assertEqual(r.audit_controller_process(), [])
                process["processes"][0]["process_group_cleanup"] = "unconfirmed"
                (root / "controller-process.json").write_text(json.dumps(process, sort_keys=True))
                os.chmod(root / "controller-process.json", 0o600)
                self.assertIn("controller-terminal-or-cleanup-unconfirmed", r.audit_controller_process())

    def test_public_projection_is_closed_and_counts_are_strict(self):
        r = load_result()
        record = r.public_candidate()
        self.assertEqual(r.validate_public(record), [])
        self.assertIn("private-field", r.validate_public(dict(record, pid=42)))
        self.assertIn("activity-counter", r.validate_public(dict(record, launches=True)))

    def test_duplicate_json_and_symlink_output_are_rejected_without_touching_target(self):
        r = load_result()
        with self.assertRaises(r.CandidateError):
            r.strict_json(b'{"mode":"offline","mode":"native"}')
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "target"
            target.write_bytes(b"preserve")
            output_dir = base / "phase"
            output_dir.mkdir()
            link = output_dir / "09-18-OFFLINE-PROOF.json"
            link.symlink_to(target)
            with mock.patch.object(r, "PHASE", output_dir), self.assertRaises(r.CandidateError):
                r.write_planning_record(link, {"schema": "child-offline-proof.v1"})
            self.assertEqual(target.read_bytes(), b"preserve")
            self.assertTrue(link.is_symlink())

    def test_readiness_requires_fresh_review_and_no_decision_is_fabricated(self):
        r = load_result()
        if (r.PHASE / "09-18-READINESS.md").exists():
            record = r.readiness_record()
            # Plan 09-18's decision remains source-bound history; later Plan 09-19
            # edits make it stale for current reuse without rewriting its identity.
            self.assertEqual(record["readiness_source_sha256"], record["proof"]["candidate_source_sha256"])
            self.assertNotEqual(record["readiness_source_sha256"], record["source_sha256"])
            self.assertIn("stale-source", r._readiness_errors(record))
            for key, error in (("readiness_source_sha256", "stale-source"),
                               ("readiness_binary_sha256", "stale-binary"),
                               ("readiness_proof_sha256", "stale-proof"),
                               ("readiness_contract_sha256", "stale-contract"),
                               ("readiness_review_sha256", "stale-review")):
                tampered = dict(record)
                tampered[key] = "0" * 64
                self.assertIn(error, r._readiness_errors(tampered))
        else:
            self.assertIn("readiness-missing", r._readiness_errors(r.readiness_record()))
        if (r.PHASE / "09-18-DECISION.json").exists():
            # D-19 authority is validated against its immutable artifact bundle;
            # freshness for new work is checked by Plan19's separate readiness.
            self.assertEqual(r._decision_errors(), [])
        else:
            self.assertIn("decision-pending", r._decision_errors())

    def test_historical_decision_uses_immutable_bundle_and_rejects_changed_history(self):
        r = load_result()
        original = r.PHASE
        with tempfile.TemporaryDirectory(prefix="genewhip-child-history-") as temp:
            fixture = Path(temp)
            for name in ("09-18-DECISION.json", "09-18-READINESS.md", "09-18-REVIEW.md",
                         "09-18-OFFLINE-PROOF.json", "09-18-CONTRACT-RESULT.json"):
                (fixture / name).write_bytes((original / name).read_bytes())
            with mock.patch.object(r, "PHASE", fixture):
                self.assertEqual(r._decision_errors(), [])
                review = fixture / "09-18-REVIEW.md"
                review.write_bytes(review.read_bytes() + b"\nchanged\n")
                self.assertEqual(r._decision_errors(), ["decision-stale-identities"])

    def test_execute_approved_is_zero_activity_when_current_readiness_is_missing(self):
        r = load_result()
        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="genewhip-child-execute-no-go-") as temp:
            fixture = Path(temp)
            for name in ("09-18-DECISION.json", "09-18-READINESS.md", "09-18-REVIEW.md",
                         "09-18-OFFLINE-PROOF.json", "09-18-CONTRACT-RESULT.json"):
                (fixture / name).write_bytes((r.PHASE / name).read_bytes())
            with mock.patch.object(r, "PHASE", fixture), \
                    mock.patch.object(r, "RESULT19", fixture / "09-19-RESULT.json"), \
                    mock.patch.object(r, "READINESS19", fixture / "09-19-READINESS.md"), \
                    mock.patch.object(r, "REVIEW19", fixture / "09-19-REVIEW.md"), \
                    mock.patch.object(r.subprocess, "run") as subprocess_run_mock, \
                    mock.patch("sys.stdout", output):
                code = r.cli(["--execute-approved", "--controller-timeout-seconds", "300"])
                result = json.loads((fixture / "09-19-RESULT.json").read_bytes())
                self.assertEqual(result["native_calls"], 0)
                self.assertEqual(result["launches"], 0)
                subprocess_run_mock.assert_not_called()
        self.assertEqual(code, 0)
        self.assertIn("NO-GO", output.getvalue())
        self.assertIn("native_calls=0 launches=0 key_events=0 captures=0", output.getvalue())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--timeout-seconds", type=int, default=60)
    parser.add_argument("--receipt-fault-contract", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.timeout_seconds <= 60:
        print("FAIL child-contract:timeout-range", file=sys.stderr)
        return 2
    if args.receipt_fault_contract:
        suite = unittest.TestSuite([ChildContract("test_receipt_fault_contract_is_available_as_an_isolated_offline_suite")])
    else:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ChildContract)
    stream = io.StringIO()
    result = unittest.TextTestRunner(verbosity=2, stream=stream).run(suite)
    print(stream.getvalue(), end="")
    if result.wasSuccessful():
        print(f"PASS child-offline-contract synthetic_chain=end-to-end native_calls=0 launches=0 key_events=0 captures=0 preserved_records={getattr(ChildContract, 'preservation_count', 0)} preservation_manifest_sha256={getattr(ChildContract, 'preservation_manifest', 'unavailable')}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
