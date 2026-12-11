#!/usr/bin/env python3
"""File-only contracts for D-22 outer-catch diagnostic preservation."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "tests/macos/retroarch_child_harness.swift"
CONSUMER = ROOT / "scripts/evidence/retroarch_child_result.py"
RECOVERY = ROOT / "scripts/evidence/retroarch_recovery.py"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("offline-module-unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class PrivateReceiptDiagnosticContract(unittest.TestCase):
    def test_outer_catch_projects_retained_identity_and_finite_failure_stage(self):
        source = HARNESS.read_text(encoding="utf-8")
        start = source.index("func nativePrivateRecoveryBatch(")
        end = source.index("\nfunc versionPrivateRouteReceipt", start)
        body = source[start:end]
        # This intentionally fails against the old unconditional null-identity catch.
        self.assertIn("privateDiagnosticContext", body)
        self.assertIn("privateDiagnosticContext.identity", body)
        self.assertIn("failureStage", body)
        self.assertIn("projectPrivateRouteDiagnostic", body)
        self.assertNotIn('"batch_id": NSNull(), "sequence": NSNull()', body[body.rfind("} catch {"):])
        self.assertNotIn('"blocker": "invalid-or-incomplete-private-route-receipt"', body[body.rfind("} catch {"):])
        helper_start = source.index("private func privateRouteDiagnosticIdentity")
        helper_end = source.index("\nprivate func projectPrivateRouteDiagnostic", helper_start)
        identity_helper = source[helper_start:helper_end]
        self.assertIn("uniqueFlatKeys(raw)", identity_helper)
        self.assertIn("strictJSONInteger(request[\"sequence\"])", identity_helper)
        self.assertIn('batchID.range(of: "^[a-f0-9]{32}$"', identity_helper)
        self.assertIn("SHA256.hash(data: raw)", identity_helper)
        self.assertLess(identity_helper.index('if schema == "genewhip-private-route-request.v2"'),
                        identity_helper.index('identity["request_version"] = schema'))
        self.assertLess(identity_helper.index('identity["request_version"] = schema'),
                        identity_helper.index('identity["dispatch_clearance_sha256"] = digest'))
        self.assertIn('digest.range(of: "^[0-9a-f]{64}$"', identity_helper)
        projector_start = source.index("private func projectPrivateRouteDiagnostic")
        projector_end = source.index("\nfunc nativePrivateRecoveryBatch", projector_start)
        projector = source[projector_start:projector_end]
        self.assertIn('identity["dispatch_clearance_sha256"] ?? NSNull()', projector)

    def test_stage_markers_and_outer_fallback_stay_before_or_outside_native_work(self):
        source = HARNESS.read_text(encoding="utf-8")
        start = source.index("func nativePrivateRecoveryBatch(")
        end = source.index("\nfunc versionPrivateRouteReceipt", start)
        body = source[start:end]
        markers = (".requestRead", ".requestDecode", ".authorization", ".pathReservationSource",
                   ".priorAudit", ".capabilityPreflight", ".sessionExecution",
                   ".receiptVersioning", ".receiptPersistence")
        for marker in markers:
            self.assertIn("failureStage = " + marker, body)
        self.assertLess(body.index("failureStage = .authorization"), body.index("ReviewedRouteAuthorization.validatePrivateRoute"))
        self.assertLess(body.index("failureStage = .priorAudit"), body.index("validPrivatePriorSessionAudit"))
        self.assertLess(body.index("failureStage = .capabilityPreflight"), body.index("privateSuccessorCapabilityPreflight"))
        catch = body[body.rfind("} catch {"):]
        self.assertIn("receiptPersistenceAttempted", catch)
        self.assertIn("projectPrivateRouteDiagnostic", catch)
        self.assertNotIn("NativeChildController.session", catch)
        self.assertNotIn("releasePrivateRouteReservation", catch)
        self.assertNotIn("private_no_session_cleanup", catch)
        projector = source[source.index("private func projectPrivateRouteDiagnostic"):start]
        self.assertIn('"launches": NSNull()', projector)
        self.assertIn('"key_events": NSNull()', projector)
        self.assertIn('"captures": NSNull()', projector)
        self.assertNotIn("stageFailure = stageFailureRecord", catch)

    def test_production_consumer_keeps_diagnostic_envelopes_fail_closed(self):
        consumer = load_module("fe0_child_result", CONSUMER)
        recovery = load_module("fe0_recovery", RECOVERY)
        run_patch = mock.patch.object(subprocess, "run", side_effect=AssertionError("subprocess-forbidden"))
        popen_patch = mock.patch.object(subprocess, "Popen", side_effect=AssertionError("subprocess-forbidden"))
        run_patch.start()
        popen_patch.start()
        self.addCleanup(popen_patch.stop)
        self.addCleanup(run_patch.stop)
        with tempfile.TemporaryDirectory(prefix="fe0-contract-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            expected = {
                "install_manifest_sha256": "1" * 64, "portable_marker_sha256": "2" * 64,
                "config_sha256": "3" * 64, "reservation_sha256": "4" * 64,
                "authority_sha256": "5" * 64, "review_sha256": "6" * 64,
                "readiness_sha256": "7" * 64, "source_sha256": "8" * 64,
            }
            def diagnostic(schema: str, identity: bool = True) -> dict:
                value = {"schema": schema, "policy": "D-22",
                    "batch_id": "a" * 32 if identity else None, "sequence": 1 if identity else None,
                    **expected, "expected": expected, "synthetic": True, "acceptance_eligible": False,
                    "native_activity": {"launches": None, "key_events": None, "captures": None,
                        "permission_queries": 0, "global_process_queries": 0},
                    "outcome": "no-go", "blocker": "diagnostic-authorization", "sessions": [],
                    "private_sessions": [], "stage_failure": None}
                if schema.endswith(".v2"):
                    value.update(request_version="genewhip-private-route-request.v2",
                        request_sha256="9" * 64, dispatch_clearance_sha256="a" * 64)
                return value

            control = diagnostic("genewhip-retroarch-private-route-receipt.v1")
            control["blocker"] = "permission-unavailable"
            control["native_activity"] = {"launches": 0, "key_events": 0, "captures": 0,
                "permission_queries": 0, "global_process_queries": 0}
            self.assertEqual(consumer.audit_private_route_receipt(control)["outcome"], "no-go")

            unknown = diagnostic("genewhip-retroarch-private-route-receipt.v1", identity=False)
            with self.assertRaises(consumer.CandidateError):
                consumer.audit_private_route_receipt(unknown)
            with self.assertRaises(consumer.CandidateError):
                consumer.audit_private_route_receipt({**control, "surprise": True})
            for activity in (
                {"launches": 0, "key_events": 0, "captures": 0, "permission_queries": 0,
                 "global_process_queries": 0},
                {"launches": None, "key_events": None, "captures": None, "permission_queries": 0,
                 "global_process_queries": 0},
            ):
                self.assertEqual(recovery.private_no_session_cleanup(None, activity, [],
                    "session-incomplete", synthetic=True), "unknown")
                self.assertEqual(recovery.private_no_session_cleanup(None, activity,
                    ["controller-error"], "session-incomplete", synthetic=True), "unknown")

            request = {"schema": "genewhip-private-route-request.v2",
                "batch_id": "a" * 32, "sequence": 1,
                "dispatch_clearance_sha256": "a" * 64,
                "runtime_dispatch": ["prelaunch", "runtime", "action-refresh"]}
            request_path = root / "request-1.json"
            bound = diagnostic("genewhip-retroarch-private-route-receipt.v2")
            bound["blocker"] = "permission-unavailable"
            bound["native_activity"] = {"launches": 0, "key_events": 0, "captures": 0,
                "permission_queries": 0, "global_process_queries": 0}

            def bind_request(value: dict) -> dict:
                raw = json.dumps(value, separators=(",", ":")).encode()
                request_path.write_bytes(raw)
                os.chmod(request_path, 0o600)
                receipt = dict(bound)
                receipt["request_sha256"] = hashlib.sha256(raw).hexdigest()
                return receipt

            valid_bound = bind_request(request)
            self.assertEqual(consumer.audit_private_route_receipt(valid_bound, private_root=root)["outcome"], "no-go")
            missing_batch = {key: value for key, value in request.items() if key != "batch_id"}
            missing_sequence = {key: value for key, value in request.items() if key != "sequence"}
            for changed_request in (
                missing_batch,
                missing_sequence,
                {**request, "batch_id": "b" * 32},
                {**request, "sequence": 2},
                {**request, "sequence": True},
                {**request, "dispatch_clearance_sha256": "bad"},
                {key: value for key, value in request.items() if key != "dispatch_clearance_sha256"},
            ):
                with self.subTest(request_identity=changed_request):
                    with self.assertRaises(consumer.CandidateError):
                        consumer.audit_private_route_receipt(bind_request(changed_request), private_root=root)
            for changes in ({"request_sha256": "b" * 64}, {"dispatch_clearance_sha256": "c" * 64}):
                with self.assertRaises(consumer.CandidateError):
                    consumer.audit_private_route_receipt({**valid_bound, **changes}, private_root=root)



def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--timeout-seconds", type=int, required=True)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1 <= args.timeout_seconds <= 60:
        parser.error("timeout must be between 1 and 60 seconds")
    if args.worker:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(PrivateReceiptDiagnosticContract)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    command = [sys.executable, "-I", str(Path(__file__).resolve()),
               "--timeout-seconds", str(args.timeout_seconds), "--worker"]
    try:
        completed = subprocess.run(command, cwd=ROOT, env={"PATH": os.defpath},
            capture_output=True, text=True, timeout=args.timeout_seconds, check=False)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        output = (stdout + stderr).replace(str(ROOT), "<repo>").replace(str(Path.home()), "<home>")
        print(output[-32768:], end="", file=sys.stderr)
        print("FAIL contract-deadline-exceeded", file=sys.stderr)
        return 124
    output = (completed.stdout + completed.stderr).replace(str(ROOT), "<repo>")
    output = output.replace(str(Path.home()), "<home>")
    print(output[-32768:], end="")
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
