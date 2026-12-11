#!/usr/bin/env python3
"""Bounded offline contracts for the test-only RetroArch input harness."""
from __future__ import annotations

import argparse
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from contextlib import redirect_stdout
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SWIFT_SOURCE = ROOT / "tests/macos/retroarch_input_harness.swift"
RESULT_SOURCE = ROOT / "scripts/evidence/retroarch_input_result.py"
PINNED_EVIDENCE = "afd2970bdff8c03a639ffcf4ff8fe4f9d15407060abdcc474b0a69061f22cbe4"
EXPECTED_EFFECTIVE_SETTINGS = {
    "input_driver", "input_player1_start", "input_player1_right", "input_keyboard",
    "hotkey_enable", "pause_on_unfocus", "autoconfig_enable", "remap_active",
    "override_active", "config_source",
}


def _detail_errors(result: Any, candidate: dict[str, Any]) -> list[str]:
    """Exercise receipt field rules with synthetic fixtures, never host proof."""
    try:
        result._audit_native_receipt_details(candidate)
        return []
    except result.EvidenceError as exc:
        return [str(exc)]


def _load_result_module():
    spec = importlib.util.spec_from_file_location("retroarch_input_result", RESULT_SOURCE)
    if spec is None or spec.loader is None:
        raise RuntimeError("result-module-unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _save_private_log(path: Path, content: bytes | str, limit: int = 2 * 1024 * 1024) -> None:
    raw = content.encode("utf-8", errors="replace") if isinstance(content, str) else content
    if len(raw) > limit:
        raw = raw[:limit] + b"\n[private-log-truncated-at-limit]\n"
    path.write_bytes(raw)
    os.chmod(path, 0o600)


class ContractChecks(unittest.TestCase):
    result: Any
    envelope: dict[str, Any]
    public: dict[str, Any]

    def _independent_settings_candidate(self) -> dict[str, Any]:
        candidate = self.result.synthetic_receipt_template()
        candidate["effective_settings"] = {
            name: "verified" for name in EXPECTED_EFFECTIVE_SETTINGS
        }
        candidate["activity"].update({"launches": 1, "key_events": 4})
        return candidate

    def test_offline_cli_reaches_sealed_zero_activity_disposition(self):
        self.assertEqual(self.public["outcome"], "no-go")
        self.assertEqual(self.public["blocker"], "authority-unavailable")
        self.assertEqual((self.public["launches"], self.public["start_presses"], self.public["d_presses"]), (0, 0, 0))
        self.assertEqual(self.envelope["activity"], {"native_calls": 0, "launches": 0, "key_events": 0})
        self.assertEqual(self.envelope["provenance"], "synthetic")
        self.assertEqual(self.envelope["production_evidence_sha256"], PINNED_EVIDENCE)
        self.assertEqual(self.envelope["source"]["candidate_source_sha256"], self.result.current_source_digest())
        self.assertEqual(set(self.envelope["scenario_matrix"]), {
            "authority-unavailable", "capability-unavailable", "permission-denied", "permission-unknown",
            "ambiguous-window-join", "pid-window-mismatch", "settings-incomplete", "focus-loss",
            "stale-capture", "void-post-not-delivery", "missing-receipt", "abnormal-exit",
            "deadline-overrun", "duplicate-claim", "reused-claim", "concurrent-claim",
            "oversized-input", "symlink-input", "duplicate-json-key", "unknown-json-key",
            "private-field-projection", "synthetic-positive-chain-not-promoted",
        })
        self.assertEqual(self.result.audit_private(self.envelope), [])

    def test_public_result_has_exact_allowlist_and_unknowns(self):
        self.assertEqual(set(self.public), self.result.PUBLIC_FIELDS)
        self.assertEqual(set(self.public["observations"]), self.result.OBSERVATION_FIELDS)
        self.assertEqual(set(self.public["receipts"]), self.result.RECEIPT_FIELDS)
        self.assertTrue(all(value == "unknown" for value in self.public["observations"].values()))
        self.assertIs(self.public["acceptance_credit"], False)
        self.assertEqual(self.result.project_private(self.envelope), self.public)

    def test_positive_synthetic_chain_cannot_become_host_pass(self):
        candidate = self.result.synthetic_success_envelope()
        errors = self.result.audit_private(candidate)
        self.assertIn("synthetic-pass-forbidden", errors)
        with self.assertRaises(self.result.EvidenceError):
            self.result.public_projection(candidate["result"])

    def test_independent_effective_settings_contract(self):
        self.assertEqual(self.result.REQUIRED_SETTINGS, EXPECTED_EFFECTIVE_SETTINGS)
        candidate = self.result.synthetic_receipt_template()
        candidate["effective_settings"] = {name: "verified" for name in EXPECTED_EFFECTIVE_SETTINGS}
        candidate["activity"].update({"launches": 1, "key_events": 4})
        self.assertEqual(set(candidate["effective_settings"]), EXPECTED_EFFECTIVE_SETTINGS)
        self.assertEqual(_detail_errors(self.result, candidate), [])

    def test_validator_cli_routes_shape_and_private_audit_modes(self):
        with tempfile.TemporaryDirectory(prefix="gw-09-14-cli-") as directory:
            root = Path(directory)
            public_path = root / "result.json"
            public_path.write_text(json.dumps(self.public, sort_keys=True), encoding="utf-8")
            os.chmod(public_path, 0o600)
            for argv in (
                ["retroarch_input_result.py", "--validate-result", str(public_path)],
                ["retroarch_input_result.py", "--audit-private", str(root / "receipt.json")],
            ):
                if "--audit-private" in argv:
                    private_path = Path(argv[-1])
                    private_path.write_text(json.dumps(self.envelope, sort_keys=True), encoding="utf-8")
                    os.chmod(private_path, 0o600)
                output = io.StringIO()
                with patch.object(sys, "argv", argv), redirect_stdout(output):
                    self.assertEqual(self.result._cli(), 0)
                self.assertIn("PASS input-audit", output.getvalue())

    def test_bool_is_not_an_integer_counter(self):
        candidate = dict(self.public)
        candidate["launches"] = False
        self.assertTrue(any("counter-range" in error for error in self.result.validate_record(candidate)))

    def test_unknown_public_field_is_rejected(self):
        candidate = dict(self.public)
        candidate["private_path"] = "private-locator"
        with self.assertRaises(self.result.EvidenceError):
            self.result.public_projection(candidate)

    def test_duplicate_json_keys_and_nonfinite_numbers_are_rejected(self):
        with self.assertRaises(self.result.EvidenceError):
            self.result.loads_strict(b'{"schema":1,"schema":1}')
        with self.assertRaises(self.result.EvidenceError):
            self.result.loads_strict(b'{"elapsed_ms":NaN}')

    def test_mismatched_pid_window_or_focus_never_audits(self):
        candidate = self.result.synthetic_receipt_template()
        candidate["identity"]["focused_pid"] += 1
        self.assertIn("window-focus-join", _detail_errors(self.result, candidate))
        candidate = self.result.synthetic_receipt_template()
        candidate["identity"]["capture_window_id"] += 1
        self.assertIn("window-focus-join", _detail_errors(self.result, candidate))
        candidate = self.result.synthetic_receipt_template()
        candidate["identity"]["ambiguous_window_join"] = True
        self.assertIn("window-focus-join", _detail_errors(self.result, candidate))

    def test_denied_or_unknown_permissions_fail_closed(self):
        for state in ("fail", "unknown"):
            candidate = self.result.synthetic_receipt_template()
            candidate["permission_receipts"]["event_posting"] = state
            self.assertIn("permission-unavailable", _detail_errors(self.result, candidate))

    def test_incomplete_effective_settings_and_missing_receipts_fail(self):
        candidate = self.result.synthetic_receipt_template()
        candidate["effective_settings"].pop("input_player1_start")
        self.assertIn("settings-incomplete", _detail_errors(self.result, candidate))
        candidate = self.result.synthetic_receipt_template()
        candidate["events"].pop()
        self.assertIn("event-chain-incomplete", _detail_errors(self.result, candidate))
        candidate = self.result.synthetic_receipt_template()
        candidate["events"] = list(reversed(candidate["events"]))
        self.assertIn("event-chain-incomplete", _detail_errors(self.result, candidate))

    def test_independent_contract_rejects_omitted_or_substituted_settings(self):
        for setting in sorted(EXPECTED_EFFECTIVE_SETTINGS):
            with self.subTest(omitted=setting):
                candidate = self._independent_settings_candidate()
                candidate["effective_settings"].pop(setting)
                self.assertIn("settings-incomplete", _detail_errors(self.result, candidate))

        candidate = self._independent_settings_candidate()
        candidate["effective_settings"].pop("input_player1_right")
        candidate["effective_settings"]["input_player1_a"] = "verified"
        self.assertIn("settings-incomplete", _detail_errors(self.result, candidate))

    def test_unknown_or_unavailable_right_setting_is_rejected(self):
        for value in ("unknown", "unavailable"):
            with self.subTest(value=value):
                candidate = self._independent_settings_candidate()
                candidate["effective_settings"]["input_player1_right"] = value
                self.assertIn("settings-incomplete", _detail_errors(self.result, candidate))
    def test_stale_capture_focus_loss_and_void_post_are_not_delivery(self):
        for field, value in (("captures_fresh", False), ("focus_retained", False), ("post_delivered", False)):
            candidate = self.result.synthetic_receipt_template()
            candidate[field] = value
            self.assertTrue(_detail_errors(self.result, candidate), field)

    def test_abnormal_exit_and_deadline_overrun_fail(self):
        candidate = self.result.synthetic_receipt_template()
        candidate["terminal"]["normal"] = False
        self.assertIn("terminal-invalid", _detail_errors(self.result, candidate))
        candidate = self.result.synthetic_receipt_template()
        candidate["result"]["elapsed_ms"] = 120001
        self.assertIn("duration-overrun", _detail_errors(self.result, candidate))

    def test_duplicate_reused_and_concurrent_claims_fail(self):
        candidate = self.result.synthetic_receipt_template()
        candidate["claim"]["exclusive"] = False
        with self.assertRaisesRegex(self.result.EvidenceError, "claim-invalid"):
            self.result._audit_claim(candidate)
        candidate = self.result.synthetic_receipt_template()
        candidate["claim"]["reused"] = True
        with self.assertRaisesRegex(self.result.EvidenceError, "claim-invalid"):
            self.result._audit_claim(candidate)
        candidate = self.result.synthetic_receipt_template()
        candidate["claim"]["concurrent"] = True
        with self.assertRaisesRegex(self.result.EvidenceError, "claim-invalid"):
            self.result._audit_claim(candidate)
        self.assertFalse(self.result.claim_directory_allows_existing(ROOT / "tests"))

    def test_symlink_and_oversized_private_inputs_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix="gw-09-14-reader-") as directory:
            root = Path(directory)
            target = root / "target.json"
            target.write_text("{}", encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(target)
            with self.assertRaises(self.result.EvidenceError):
                self.result.read_private(link)
            hardlink = root / "hardlink.json"
            os.link(target, hardlink)
            with self.assertRaises(self.result.EvidenceError):
                self.result.read_private(hardlink)
            private_ok = root / "private.json"
            private_ok.write_text("{}", encoding="utf-8")
            os.chmod(private_ok, 0o600)
            self.assertEqual(self.result.read_private(private_ok), {})
            oversized = root / "oversized.json"
            oversized.write_bytes(b" " * (2 * 1024 * 1024 + 1))
            with self.assertRaises(self.result.EvidenceError):
                self.result.read_private(oversized)

    def test_source_and_provenance_must_bind(self):
        candidate = self.result.synthetic_receipt_template()
        candidate["source"]["reviewed_source_sha256"] = "0" * 64
        with self.assertRaisesRegex(self.result.EvidenceError, "source-unreviewed"):
            self.result._audit_source_binding(candidate)
        candidate = self.result.synthetic_success_envelope()
        self.assertIn("synthetic-pass-forbidden", self.result.audit_private(candidate))


def _run_contract(timeout_seconds: int) -> int:
    if not SWIFT_SOURCE.is_file() or not RESULT_SOURCE.is_file():
        print("FAIL offline-preconditions:source-missing")
        return 1
    if timeout_seconds < 1 or timeout_seconds > 45:
        print("FAIL offline-preconditions:timeout-range")
        return 1
    root = Path(tempfile.mkdtemp(prefix="genewhip-09-14-contract-"))
    os.umask(0o077)
    os.chmod(root, 0o700)
    binary = root / "retroarch-input-harness"
    module_cache = root / "module-cache"
    receipt = root / "offline-receipt.json"
    request = root / "offline-request.json"
    compile_log = root / "compiler.log"
    harness_log = root / "harness.log"
    contracts_log = root / "contracts.log"
    started = time.monotonic()
    deadline = started + timeout_seconds

    def remaining() -> float:
        value = deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError
        return value

    try:
        try:
            compile_run = subprocess.run(
                ["swiftc", "-module-cache-path", str(module_cache), str(SWIFT_SOURCE), "-o", str(binary)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=remaining(), check=False,
            )
        except subprocess.TimeoutExpired as exc:
            _save_private_log(compile_log, exc.stdout or b"")
            print("FAIL offline-compile:timeout")
            return 1
        _save_private_log(compile_log, compile_run.stdout)
        if len(compile_run.stdout) > 8 * 1024 * 1024:
            print("FAIL offline-compile:output-limit")
            return 1
        if compile_run.returncode != 0:
            print("FAIL offline-compile:swiftc")
            return 1
        request_record = {
            "schema": 1, "mode": "offline", "authority": False, "source_reviewed": False,
            "native_capabilities": False, "permissions_available": False,
            "window_join_unambiguous": False, "effective_settings_complete": False,
            "process_lifetime_proven": False,
        }
        request_fd = os.open(request, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(request_fd, "wb") as request_file:
            request_file.write(json.dumps(request_record, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        os.chmod(request, 0o600)
        try:
            harness_run = subprocess.run(
                [str(binary), "--offline-contract", "--request", str(request), "--receipt", str(receipt)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=remaining(), check=False,
            )
        except subprocess.TimeoutExpired as exc:
            _save_private_log(harness_log, exc.stdout or b"", 64 * 1024)
            print("FAIL offline-harness:timeout")
            return 1
        _save_private_log(harness_log, harness_run.stdout, 64 * 1024)
        if len(harness_run.stdout) > 64 * 1024:
            print("FAIL offline-harness:output-limit")
            return 1
        if harness_run.returncode != 0 or not receipt.is_file():
            print("FAIL offline-harness:finite-disposition")
            return 1
        module = _load_result_module()
        envelope = module.read_private(receipt)
        public = envelope.get("result") if isinstance(envelope, dict) else None
        projected = module.project_private(envelope)
        if projected != public:
            print("FAIL offline-projection:allowlist")
            return 1
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ContractChecks)
        ContractChecks.result = module
        ContractChecks.envelope = envelope
        ContractChecks.public = public
        contract_stream = io.StringIO()
        result = unittest.TextTestRunner(stream=contract_stream, verbosity=2).run(suite)
        _save_private_log(contracts_log, contract_stream.getvalue())
        if result.failures or result.errors:
            print("FAIL offline-contract:assertions")
            return 1
        if time.monotonic() > deadline:
            print("FAIL offline-contract:timeout")
            return 1
        retained_outputs = (request, receipt, compile_log, harness_log, contracts_log)
        if sum(item.stat().st_size for item in retained_outputs if item.is_file()) > 64 * 1024 * 1024:
            print("FAIL offline-contract:output-limit")
            return 1
        print(f"PASS offline-contract scenarios={result.testsRun} native_calls=0 synthetic_only=true")
        print(f"PASS offline-receipt audit=valid outcome={public['outcome']} acceptance_credit=false")
        return 0
    except FileNotFoundError:
        print("FAIL offline-compiler:unavailable")
        return 1
    except subprocess.TimeoutExpired:
        print("FAIL offline-contract:timeout")
        return 1
    except TimeoutError:
        print("FAIL offline-contract:timeout")
        return 1
    except Exception:
        print("FAIL offline-contract:unexpected-error")
        return 1


def _run_closeout(summary: Path, timeout_seconds: int) -> int:
    if not summary.is_file():
        print("FAIL closeout:summary-missing")
        return 1
    # The final closeout invokes this same offline contract. Its 45-second bound
    # includes compilation, harness execution, audit, projection, and assertions.
    result = _run_contract(timeout_seconds)
    if result != 0:
        return result
    content = summary.read_text(encoding="utf-8")
    required = ("RETRO-01 remains open", "PRIV-01 remains open", "acceptance credit is false")
    if not all(line in content for line in required):
        print("FAIL closeout:required-disposition")
        return 1
    print("PASS closeout disposition=open-and-sanitized")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--check-closeout", type=Path)
    parser.add_argument("--timeout-seconds", type=int, default=45)
    args = parser.parse_args()
    if not args.offline and args.check_closeout is None:
        parser.error("select --offline or --check-closeout")
    if args.check_closeout is not None:
        return _run_closeout(args.check_closeout, args.timeout_seconds)
    return _run_contract(args.timeout_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
