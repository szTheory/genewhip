#!/usr/bin/env python3
"""Bounded offline contracts for successor authority and process admission."""
from __future__ import annotations

import argparse
import ast
import copy
import contextlib
import hashlib
import importlib.util
import inspect
import itertools
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from contextlib import redirect_stdout, redirect_stderr
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/evidence/retroarch_recovery.py"
HARNESS = ROOT / "tests/macos/retroarch_child_harness.swift"
DEADLINE: float | None = None
SWIFT_TEMP: tempfile.TemporaryDirectory[str] | None = None
SWIFT_BINARY: Path | None = None
CONTROLLER_ARTIFACT: Path | None = None
ACTIVE_TEST_RESULT: unittest.TestResult | None = None
CONTRACT_TIMED_OUT = False


def remaining() -> float:
    if DEADLINE is None:
        raise RuntimeError("offline-contract-deadline-not-started")
    value = DEADLINE - time.monotonic()
    if value <= 0:
        raise TimeoutError("offline-contract-deadline")
    return value


def contract_timeout() -> int:
    """Pass the remaining suite-wide budget into each production CLI/reader call."""
    value = remaining()
    if value < 1:
        raise TimeoutError("offline-contract-deadline")
    return int(value)


def bound_deadline(seconds: int = 60) -> None:
    """Start a local test window without ever extending the command-wide deadline."""
    global DEADLINE
    proposed = time.monotonic() + seconds
    DEADLINE = proposed if DEADLINE is None else min(DEADLINE, proposed)


def run_bounded_suite(suite: unittest.TestSuite, seconds: float, verbosity: int = 0):
    """Stop unittest iteration after the suite-wide alarm and report timeout distinctly."""
    global ACTIVE_TEST_RESULT, CONTRACT_TIMED_OUT
    prior_result = ACTIVE_TEST_RESULT
    prior_timed_out = CONTRACT_TIMED_OUT
    prior_alarm = signal.getsignal(signal.SIGALRM)
    prior_timer, prior_interval = signal.getitimer(signal.ITIMER_REAL)
    started = time.monotonic()
    CONTRACT_TIMED_OUT = False

    def deadline_alarm(_signum, _frame):
        global CONTRACT_TIMED_OUT
        CONTRACT_TIMED_OUT = True
        if ACTIVE_TEST_RESULT is not None:
            ACTIVE_TEST_RESULT.stop()
        raise TimeoutError("offline-contract-deadline")

    class BoundedRunner(unittest.TextTestRunner):
        def _makeResult(self):
            global ACTIVE_TEST_RESULT
            ACTIVE_TEST_RESULT = super()._makeResult()
            return ACTIVE_TEST_RESULT

    signal.signal(signal.SIGALRM, deadline_alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        result = BoundedRunner(verbosity=verbosity).run(suite)
        timed_out = CONTRACT_TIMED_OUT
        return result, (2 if timed_out else (0 if result.wasSuccessful() else 1)), timed_out
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, prior_alarm)
        elapsed = time.monotonic() - started
        restored_timer = max(0.0, prior_timer - elapsed) if prior_timer else 0.0
        signal.setitimer(signal.ITIMER_REAL, restored_timer, prior_interval)
        ACTIVE_TEST_RESULT = prior_result
        CONTRACT_TIMED_OUT = prior_timed_out


def recovery_module():
    spec = importlib.util.spec_from_file_location("retroarch_recovery", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    # Every contract gets an isolated, deliberately BLOCKED current-source review.
    # No selector depends on the canonical review artifact being present or final.
    module._review_fixture_temp = tempfile.TemporaryDirectory(prefix="gw09-review-fixture-")
    module.REVIEW = Path(module._review_fixture_temp.name) / "review.md"
    write_review_fixture(module, module.REVIEW)
    return module


def write_review_fixture(r, path: Path) -> None:
    """Create a temporary source-bound but BLOCKED review for receipt joins."""
    source = r.source_digests()
    text = "---\nverdict: BLOCKED\nhigh: 0\ncritical: 1\nnative_activity: none\nreviewed_source_sha256:\n" + \
        "".join(f"  {key}: {value}\n" for key, value in source.items()) + "---\n"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


def current_09_43_fixture(testcase, r, evidence: Path, *, route_number: int = 43) -> dict:
    """Create source-bound current authorization/repair fixtures for CLI contracts."""
    if route_number not in {43, 48}:
        raise AssertionError("fixture supports only the exact 09-43 or 09-48 route")
    consumer = r.child_consumer()
    phase = r.PHASE
    clearance_path = phase / f"09-{route_number}-CLEARANCE.json"
    readiness_path = phase / f"09-{route_number}-READINESS.json"
    review_path = phase / f"09-{route_number}-REVIEW.md"
    repair_path = phase / ("09-48-REPAIR.json" if route_number == 48 else
                           "09-43-REPAIR-TRACE-FIXTURE.json")
    paths = (clearance_path, readiness_path, review_path, repair_path)
    testcase.assertFalse(any(path.exists() or path.is_symlink() for path in paths),
        "the CLI trace must not overwrite current phase artifacts")
    owned = {}
    try:
        transcript_path = evidence / "contracts.txt"
        transcript_raw = b"Ran 1 test in 0.01s\n\nOK\n"
        r.write_bytes_exclusive(transcript_path, transcript_raw)
        source_commit = r._source_commit(r.ROOT, deadline=time.monotonic() + 30)
        inventory, _ = r._source_inventory(r.ROOT, r.SOURCES, source_commit,
            deadline=time.monotonic() + 30)
        source_set_id = r._source_set_sha256(inventory)
        archive_root = r.ROOT / "build/phase9-source-archive"
        archive_path = archive_root / source_set_id / "manifest.json"
        if archive_path.is_file():
            # A documentation-only commit can advance HEAD without changing the
            # committed source bytes. Verify the archive under its own source
            # identity, then require the exact current source-set key to match.
            archive_manifest = r.checked_json(archive_path)
            source_commit = r._source_commit(r.ROOT, archive_manifest.get("source_commit"),
                deadline=time.monotonic() + 30)
            inventory, _ = r._source_inventory(r.ROOT, r.SOURCES, source_commit,
                deadline=time.monotonic() + 30)
            testcase.assertEqual(r._source_set_sha256(inventory), source_set_id,
                "source archive key must still identify the exact current source bytes")
            archive = r.verify_private_source_archive(archive_path, source_root=r.ROOT, sources=r.SOURCES)
        else:
            archive = r.preserve_private_source_archive(source_root=r.ROOT, sources=r.SOURCES,
                source_commit=source_commit)
            archive_path = archive["manifest_path"]
        source = {item["path"]: item["sha256"] for item in inventory}
        controller = r.resolve_private_controller_binary()
        controller_path = controller["path"]
        manifest_path = controller_path.parent / "controller-build.json"
        controller_sha = controller["binary_sha256"]
        archive_raw = r.read_source(archive_path, limit=4 * 1024 * 1024)
        manifest_raw = r.read_source(manifest_path, limit=256 * 1024)
        review_identity = {"source_commit": source_commit,
            "source_set_id": archive["source_set_sha256"],
            "archive_manifest_sha256": r.digest(archive_raw),
            "controller_sha256": controller_sha,
            "controller_build_manifest_sha256": r.digest(manifest_raw),
            "contract_transcript_sha256": r.digest(transcript_raw)}
        review_raw = ("---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
            "".join(f"{key}: {value}\n" for key, value in review_identity.items()) +
            "reviewed_source_sha256:\n" +
            "".join(f"  {path}: {sha}\n" for path, sha in sorted(source.items())) +
            "---\nSynthetic CLI fixture; it is not a project review.\n").encode()
        review_artifacts = []
        for name in ("review.md", "security.md", "coverage.md"):
            path = evidence / name
            r.write_bytes_exclusive(path, review_raw)
            review_artifacts.append(path)
        d21_path, d22_path = phase / "09-22-AUTHORITY.json", r.PRIVATE_AUTHORITY
        config_path = evidence / "config-policy.txt"
        config_raw = consumer.private_config_bytes(r.PRIVATE_INSTALL_ROOT / "batch-config-policy")
        r.write_bytes_exclusive(config_path, config_raw)
        relative = lambda path: Path(path).relative_to(r.ROOT).as_posix()
        evidence_paths = {
            "source_archive": (relative(archive_path), r.digest(archive_raw)),
            "controller": (relative(controller_path), controller_sha),
            "build_manifest": (relative(manifest_path), r.digest(manifest_raw)),
            "transcript": (relative(transcript_path), r.digest(transcript_raw)),
            "code_review": (relative(review_artifacts[0]), r.digest(review_raw)),
            "security_review": (relative(review_artifacts[1]), r.digest(review_raw)),
            "coverage_review": (relative(review_artifacts[2]), r.digest(review_raw)),
            "d21_policy": (relative(d21_path), r.digest(r.read_source(d21_path))),
            "d22_authority": (relative(d22_path), r.digest(r.read_source(d22_path))),
            "config_policy": (relative(config_path), r.digest(config_raw))}
        clearance = {"schema": "phase9-private-dispatch-clearance.v1",
            "source_map": [{"path": path, "sha256": sha} for path, sha in sorted(source.items())],
            "source_commit": source_commit, "status": "conditional-launch-only",
            "acceptance_eligible": False,
            "runtime": {"permission": "not-observed", "child": "not-observed",
                "window": "not-observed", "session": "not-observed",
                "native_activity": "not-observed"}}
        clearance.update({key: {"path": path, "sha256": sha}
            for key, (path, sha) in evidence_paths.items()})
        clearance_raw = (json.dumps(clearance, sort_keys=True) + "\n").encode()
        r.write_bytes_exclusive(clearance_path, clearance_raw)
        owned[clearance_path] = clearance_raw
        r.write_bytes_exclusive(review_path, review_raw)
        owned[review_path] = review_raw
        original_ledger = r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024)
        reservation_path = r.PRIVATE_INSTALL_ROOT / "route-reservation.json"
        testcase.assertFalse(os.path.lexists(reservation_path))
        route = r.PrivateRouteContext(install_root=r.PRIVATE_INSTALL_ROOT,
            authority_path=r.PRIVATE_AUTHORITY, readiness_path=readiness_path,
            review_path=review_path, clearance_path=clearance_path,
            ledger_path=r.PRIVATE_BATCH_LEDGER)
        ready = r.prepare_successor_readiness(route=route)
        ready_raw = r.read_source(readiness_path, limit=256 * 1024)
        owned[readiness_path] = ready_raw
        testcase.assertEqual(r.verify_private_route_readiness(route), ready)
        testcase.assertTrue(r.private_route_uses_09_41_abort_binding(route))
        repair_seed = phase / ("09-46-REPAIR.json" if route_number == 48 else "09-41-REPAIR.json")
        repair = r.checked_json(repair_seed)
        repair["source_after_sha256"] = r.digest(json.dumps(source, sort_keys=True).encode())
        repair["review_sha256"] = r.digest(review_raw)
        repair["readiness_sha256"] = r.digest(ready_raw)
        repair["contract_sha256"] = r.private_batch_repair_contract_digest(ready)
        repair_raw = (json.dumps(repair, sort_keys=True) + "\n").encode()
        r.write_bytes_exclusive(repair_path, repair_raw)
        owned[repair_path] = repair_raw
        testcase.assertEqual(r.verify_private_batch_repair_record(repair_path, route)["status"],
                             "repair-record-verified")
        return {"route": route, "repair_path": repair_path, "owned": owned,
            "original_ledger": original_ledger, "reservation_path": reservation_path,
            "controller_path": controller_path, "controller_sha256": controller_sha,
            "source": source}
    except BaseException:
        for path, raw in owned.items():
            if os.path.lexists(path) and r.read_source(path, limit=512 * 1024) == raw:
                path.unlink()
        raise


def remove_current_09_43_fixture(r, fixture: dict) -> None:
    for path, expected in fixture["owned"].items():
        if not os.path.lexists(path):
            continue
        if r.read_source(path, limit=512 * 1024) != expected:
            raise AssertionError(f"fixture-owned artifact changed before cleanup: {path.name}")
        path.unlink()


@contextlib.contextmanager
def synthetic_reconciled_tail_sandbox(r):
    """Pin production sources while isolating route/install and Phase 9 proof files."""
    production_root, production_phase = ROOT, ROOT / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
    if r.ROOT != production_root or r.PHASE != production_phase:
        raise AssertionError("synthetic tail fixture must start with production roots pinned")
    with tempfile.TemporaryDirectory(prefix="gw09-reconciled-tail-") as temp, \
         tempfile.TemporaryDirectory(prefix=".09-35-synthetic-", dir=production_phase) as evidence_temp:
        yield Path(temp).resolve(), Path(evidence_temp), production_root, production_phase
        if r.ROOT != production_root or r.PHASE != production_phase:
            raise AssertionError("synthetic tail fixture changed production ROOT/PHASE")


def harness_binary() -> Path:
    """Resolve one validated source-bound controller, building only through production if absent."""
    global SWIFT_BINARY
    if SWIFT_BINARY is None:
        r = recovery_module()
        artifact = r.prepare_private_controller_build(timeout_seconds=min(45, remaining()))
        if CONTROLLER_ARTIFACT is not None:
            if CONTROLLER_ARTIFACT != artifact["path"]:
                raise AssertionError("controller artifact path is not the current source-bound build")
        SWIFT_BINARY = artifact["path"]
    return SWIFT_BINARY


def run_harness_recorded(command: list[str], *, timeout: float, cwd: Path = ROOT) -> object:
    """Use the unchanged production recorder and persist ownership outside test temp roots."""
    spec = importlib.util.spec_from_file_location(
        "phase5_process_recorder", ROOT / "scripts/evidence/phase5_process.py")
    recorder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(recorder)
    durable = ROOT / "build/phase9-private-route-process-receipts"
    durable.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(durable, 0o700)
    name = f"offline-hold-{uuid.uuid4().hex}.json"
    def owner(receipt: dict) -> None:
        recovery_module().write_exclusive(durable / name.replace(".json", "-owner.json"),
            {"pid": receipt["pid"], "pgid": receipt["pgid"], "status": "started",
             "process_group_cleanup": "pending"})
    with recorder.receipt_file(durable, Path(name)) as stream:
        result = recorder.run(command, cwd=cwd, timeout=min(timeout, 15), cap=256 * 1024,
            text=False, process_receipt_stream=stream, ownership_callback=owner)
    result.process_receipt_path = durable / name
    result.process_owner_path = durable / name.replace(".json", "-owner.json")
    return result


def fake_session_receipt(r, root: Path, batch_id: str) -> dict:
    """Provide only the request binding; Swift's shared fake boundary produces all session facts."""
    consumer = r.child_consumer()
    config_sha = hashlib.sha256(consumer.config_bytes()).hexdigest()
    r.write_bytes_exclusive(root / "retroarch.cfg", consumer.config_bytes())
    expected = {"app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
        "fixture_sha256": consumer.PINNED_ROM, "config_sha256": config_sha,
        "source_sha256": "b" * 64, "review_sha256": "c" * 64}
    request = {"decision_sha256": "a" * 64, "source_sha256": expected["source_sha256"],
        "review_sha256": expected["review_sha256"], "readiness_sha256": "d" * 64, "expected": expected}
    return {"synthetic": True, "request": request}


def bind_successor_outcome_reviews(r, phase: Path, result: dict, batches_raw: bytes) -> None:
    roster_hash = r.digest(json.dumps(result["public_roster"], sort_keys=True,
        separators=(",", ":")).encode())
    result["public_roster_sha256"] = roster_hash
    projection = dict(result); projection.pop("reviews", None)
    outcome_hash = r.digest(json.dumps(projection, sort_keys=True, separators=(",", ":")).encode())
    batch_hash = r.digest(batches_raw)
    reviews = {}
    for name in ("outcome", "security", "coverage", "privacy"):
        body = ("---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
            f"reviewed_outcome_sha256: {outcome_hash}\nreviewed_batches_sha256: {batch_hash}\n" +
            "reviewed_source_sha256:\n" + "".join(
                f"  {path}: {value}\n" for path, value in sorted(r.source_digests().items())))
        if name == "privacy":
            body += f"reviewed_public_roster_sha256: {roster_hash}\n"
        raw = (body + "---\n\nIndependent review passed.\n").encode()
        path = phase / f"{name}-review.md"
        path.write_bytes(raw); path.chmod(0o600)
        reviews[name] = r.digest(raw)
    result["reviews"] = reviews


class RecoveryContract(unittest.TestCase):
    def test_plan55_cleanup_cli_is_advertised_and_profile_is_explicit(self):
        """The cleanup gate must be a production CLI route bound to the exact profile and five-second cap."""
        help_result = subprocess.run([sys.executable, "-I", str(SCRIPT), "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=contract_timeout())
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("--cleanup-profile-consistency", help_result.stdout)
        self.assertIn("--stage", help_result.stdout)
        wrong_cap = subprocess.run([sys.executable, "-I", str(SCRIPT), "--private-route",
            "--cleanup-profile-consistency", "--reconciliation-profile", "09-55", "--stage", "pristine",
            "--timeout-seconds", "6"], cwd=ROOT, capture_output=True, text=True, timeout=contract_timeout())
        self.assertEqual(wrong_cap.returncode, 2)
        self.assertIn("five-second timeout", wrong_cap.stderr)

        # Nested review/readiness work must keep the original absolute deadline
        # when less than one second remains; it must not receive a fresh second.
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="phase9-private-09-55-fixture-deadline-", dir=ROOT / "build") as build_temp, \
             tempfile.TemporaryDirectory(prefix=".09-55-deadline-", dir=r.PHASE) as phase_temp:
            build_root, phase_root = Path(build_temp), Path(phase_temp)
            review_dir = build_root / "reviews"; review_dir.mkdir(mode=0o700)
            for name in ("contract-transcript.txt", "code-review.md", "security-review.md", "coverage-review.md"):
                path = review_dir / name; path.write_bytes(b"fixture\n"); path.chmod(0o600)
            profile = replace(r.PLAN55_RECONCILIATION_PROFILE, route=object(),
                review=phase_root / "09-55-REVIEW.md", readiness=phase_root / "09-55-READINESS.json",
                reconciliation=phase_root / "09-55-RECONCILIATION.json",
                boot_evidence=build_root / "boot-evidence.json", failure_receipt=build_root / "failure-receipt.json",
                review_dir=review_dir)
            for path in (profile.review, profile.readiness): path.write_bytes(b"fixture\n"); path.chmod(0o600)
            anchors = {"lease_present": True, "reconciliation_event_present": False,
                "original_digests": {"lease": r.PRIVATE_PLAN49_LEASE_SHA256}, "plan52_predecessors": {},
                "execution_roster": [{"latest_possible_ns": 1}], "ledger_prefix_sha256": "a" * 64,
                "prepared_event": {}, "plan55_spent_predecessors": {}}
            fake_now = [100.0]; nested_deadlines = []
            def reviewed(*_args, **kwargs):
                self.assertEqual(kwargs.get("deadline"), 105.0)
                self.assertEqual(kwargs.get("timeout_seconds"), 5)
                fake_now[0] = 104.25
                nested_deadlines.append(kwargs["deadline"])
                return {"review_sha256": "b" * 64, "eligibility_sha256": "c" * 64,
                    "source_commit": "d" * 40, "source_map_sha256": "e" * 64}
            def readiness_check(*_args, **kwargs):
                self.assertEqual(kwargs.get("deadline"), 105.0)
                self.assertEqual(kwargs.get("timeout_seconds"), 5)
                self.assertAlmostEqual(kwargs["deadline"] - fake_now[0], 0.75)
                nested_deadlines.append(kwargs["deadline"])
                fake_now[0] = 105.01
                return {"status": "verified"}
            stderr = io.StringIO()
            with patch.object(r, "PLAN55_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "private_route_context", return_value=object()), \
                 patch.object(r, "_plan55_historical_anchors", return_value=anchors), \
                 patch.object(r, "verify_plan52_reconciliation_review", side_effect=reviewed), \
                 patch.object(r, "verify_plan52_reconciliation_readiness", side_effect=readiness_check), \
                 patch.object(r.time, "monotonic", side_effect=lambda: fake_now[0]), \
                 patch.object(sys, "argv", ["retroarch_recovery.py", "--private-route",
                    "--cleanup-profile-consistency", "--reconciliation-profile", "09-55", "--stage", "capture",
                    "--timeout-seconds", "5"]), redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                self.assertEqual(r.main(), 2)
            self.assertEqual(nested_deadlines, [105.0, 105.0])
            self.assertIn("plan52-eligibility-deadline", stderr.getvalue())

    def test_successor_route_selectors_are_file_only_and_exclusive(self):
        """The new successor verifier selectors must be explicit CLI options."""
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=contract_timeout())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--verify-successor-route-inputs", result.stdout)
        self.assertIn("--verify-successor-outcome", result.stdout)
        conflict = subprocess.run([sys.executable, "-I", str(SCRIPT), "--private-route",
            "--verify-successor-route-inputs", "--verify-successor-outcome", "unused.json"],
            cwd=ROOT, capture_output=True, text=True, timeout=contract_timeout())
        self.assertEqual(conflict.returncode, 2)
        self.assertIn("not allowed with argument", conflict.stderr)
        private_dir = ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
        rejected = subprocess.run([sys.executable, "-I", str(SCRIPT), "--private-route",
            "--verify-successor-route-inputs", "--clearance-path", private_dir + "/09-48-CLEARANCE.json",
            "--readiness-path", private_dir + "/09-48-READINESS.json", "--review-path",
            private_dir + "/09-48-REVIEW.md", "--timeout-seconds", "60"], cwd=ROOT,
            capture_output=True, text=True, timeout=contract_timeout())
        self.assertEqual(rejected.returncode, 2)
        self.assertEqual(rejected.stderr.strip(), "recovery: RecoveryError: successor-route-inputs-rejected")
        self.assertNotIn(str(ROOT), rejected.stderr)

    def test_09_48_historical_supplement_preserves_unknowns_and_saved_bytes(self):
        from unittest.mock import patch
        r = recovery_module()
        path = r.PRIVATE_09_47_SUPPLEMENT
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        active_lease = r.PRIVATE_INSTALL_ROOT / "route-reservation.json"
        if os.path.lexists(active_lease):
            lease = r.checked_json(active_lease)
            self.assertEqual(lease.get("schema"), "genewhip-private-route-reservation.v1")
            self.assertEqual(lease.get("owner"), "9c8da2997f894f0ea2f2f6fe9e356095")
            self.assertEqual(lease.get("state"), "held")
            with self.assertRaisesRegex(r.RecoveryError, "dispatch-hold-historical-reservation-held"):
                r.verify_private_09_48_historical_supplement(timeout_seconds=60)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), before)
            return
        verified = r.verify_private_09_48_historical_supplement(timeout_seconds=60)
        self.assertEqual(verified["status"], "verified")
        self.assertEqual(verified["original_lease_release"], "released-exact-owned-lease")
        self.assertFalse(verified["acceptance_eligible"])
        self.assertEqual(verified["native_hold"], "preserved")
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), before)
        with tempfile.TemporaryDirectory(prefix="gw09-48-supplement-") as temp:
            altered = json.loads(path.read_text())
            altered["original_reap"] = "confirmed"
            copy_path = Path(temp) / "supplement.json"
            copy_path.write_text(json.dumps(altered))
            with patch.object(r, "PRIVATE_09_47_SUPPLEMENT", copy_path):
                with self.assertRaisesRegex(r.RecoveryError, "successor-historical-supplement-mismatch"):
                    r.verify_private_09_48_historical_supplement(timeout_seconds=60)

    def test_09_48_route_input_gate_requires_exact_tuple_and_ordered_file_checks(self):
        from unittest.mock import patch
        r = recovery_module()
        route = r.PrivateRouteContext(clearance_path=r.PRIVATE_09_48_CLEARANCE,
            readiness_path=r.PRIVATE_09_48_READINESS, review_path=r.PRIVATE_09_48_REVIEW)
        calls = []
        def call(name, result):
            def inner(*_args, **_kwargs):
                calls.append(name)
                return result
            return inner
        review = b"verdict: PASS\n"
        readiness = {"status": "conditional-launch-only", "acceptance_eligible": False,
            "native_activity": "none"}
        with patch.object(r, "verify_private_09_48_historical_supplement",
                          side_effect=call("history", {"status": "verified"})), \
             patch.object(r, "verify_dispatch_clearance",
                          side_effect=call("clearance", {"source_commit": "a" * 40,
                              "source_map": []})), \
             patch.object(r, "verify_successor_readiness", side_effect=call("readiness", readiness)), \
             patch.object(r, "read_source", side_effect=lambda path, **_kw:
                          review if path == route.review_path else b"readiness bytes"), \
             patch.object(r, "source_digests", return_value={"source.py": "b" * 64}), \
             patch.object(r, "review_source_digests", return_value={"source.py": "b" * 64}), \
             patch.object(r, "authoritative_review_verdict", return_value="PASS"), \
             patch.object(r, "verify_private_batch_repair_record",
                          side_effect=call("repair", {"status": "repair-record-verified"})):
            result = r.verify_private_successor_route_inputs(route)
        self.assertEqual(calls, ["history", "clearance", "readiness", "repair"])
        self.assertEqual(result["status"], "successor-route-inputs-verified")
        legacy = replace(route, clearance_path=r.PHASE / "09-46-CLEARANCE.json",
            readiness_path=r.PHASE / "09-46-READINESS.json", review_path=r.PHASE / "09-46-REVIEW.md")
        with self.assertRaisesRegex(r.RecoveryError, "successor-route-identity"):
            r.verify_private_successor_route_inputs(legacy)

    def test_09_48_unmocked_clearance_readiness_and_repair_consumer_composition(self):
        from unittest.mock import patch
        r = recovery_module()
        phase = r.PHASE
        canonical_paths = (phase / "09-48-CLEARANCE.json", phase / "09-48-READINESS.json",
            phase / "09-48-REVIEW.md", phase / "09-48-REPAIR.json")
        if any(path.exists() or path.is_symlink() for path in canonical_paths):
            self.assertTrue(all(path.is_file() and not path.is_symlink() for path in canonical_paths))
            snapshot = {path: r.read_source(path, limit=512 * 1024) for path in canonical_paths}
            result_path, batches_path = phase / "09-48-RESULT.json", phase / "09-48-BATCHES.json"
            result_raw, batches_raw = r.read_source(result_path, limit=512 * 1024), \
                r.read_source(batches_path, limit=512 * 1024)
            result, batches = r.checked_json(result_path), r.checked_json(batches_path)
            batch = batches["batches"][0]
            batch_root = r.PRIVATE_INSTALL_ROOT / "batches" / batch["batch_id"]
            request_raw = r.read_source(batch_root / "request-1.json", limit=256 * 1024)
            request = json.loads(request_raw)
            claim_raw = r.read_source(batch_root / "claims/claim-1.json", limit=64 * 1024)
            claim = json.loads(claim_raw)
            lease_path = r.PRIVATE_INSTALL_ROOT / "route-reservation.json"
            lease_raw = r.read_source(lease_path, limit=4096)
            lease = json.loads(lease_raw)
            self.assertEqual(batch["batch_id"], "9c8da2997f894f0ea2f2f6fe9e356095")
            self.assertEqual(batch["status"], "halted-partial")
            self.assertEqual(result["outcome"], "halted-partial")
            self.assertFalse(result["acceptance_eligible"])
            self.assertEqual(result["native_hold"], "preserved")
            self.assertEqual(result["cleanup"]["new_child"], "unknown")
            self.assertEqual(result["cleanup"]["reservation"], "held")
            self.assertEqual(result["activity"]["native_activity"], "occurred")
            self.assertEqual(result["activity"]["invocations"]["execute"], 1)
            self.assertEqual(result["activity"]["invocations"]["retry"], 0)
            self.assertEqual(result["activity"]["normal_exit"], "unknown")
            self.assertEqual(result["activity"]["original_reap"], "unknown")
            self.assertEqual(r.digest(result_raw), r.digest(result_path.read_bytes()))
            self.assertEqual(r.digest(batches_raw), result["batches_sha256"])
            self.assertEqual(r.digest(snapshot[canonical_paths[0]]), result["bindings"]["clearance_sha256"])
            self.assertEqual(r.digest(snapshot[canonical_paths[1]]), result["bindings"]["readiness_sha256"])
            self.assertEqual(r.digest(snapshot[canonical_paths[2]]), result["bindings"]["review_sha256"])
            self.assertEqual(r.digest(snapshot[canonical_paths[3]]), result["bindings"]["repair_sha256"])
            self.assertEqual(r.digest(request_raw), batch["request_sha256"])
            self.assertEqual(r.digest(claim_raw), batch["claim_sha256"])
            self.assertEqual(claim.get("state"), "consumed")
            self.assertEqual(lease, {"schema": "genewhip-private-route-reservation.v1",
                "owner": batch["batch_id"], "token": request["reservation_token"], "state": "held"})
            historical = r.verify_historical_private_dispatch_clearance(canonical_paths[0],
                result["bindings"]["clearance_sha256"], deadline=time.monotonic() + 60)
            self.assertEqual(historical["source_commit"], "cba09973ff60089ec8692c7a40594c991c8607f0")
            self.assertEqual(r.verify_successor_timeout_session_absence(batch_root), True)
            self.assertEqual({path: r.read_source(path, limit=512 * 1024) for path in canonical_paths}, snapshot)
            self.skipTest("retained reviewed 09-48 tuple and unresolved owned lease are verified byte-for-byte; "
                "pre-dispatch production composition is preserved under cba0997 evidence")
        with tempfile.TemporaryDirectory(prefix=".09-48-composition-", dir=r.PHASE) as temp:
            fixture = current_09_43_fixture(self, r, Path(temp), route_number=48)
            history_paths = (r.PRIVATE_09_47_SUPPLEMENT, r.PRIVATE_REBOOT_RECONCILIATION,
                r.PRIVATE_BATCH_LEDGER, r.PHASE / "09-46-RESULT.json",
                r.PHASE / "09-46-RECONCILIATION.json")
            history_before = {path: r.read_source(path, limit=4 * 1024 * 1024) for path in history_paths}
            try:
                consumed = r.verify_private_successor_route_inputs(fixture["route"], timeout_seconds=60)
                self.assertEqual(consumed["status"], "successor-route-inputs-verified")
                self.assertEqual(consumed["source_map"],
                    r.checked_json(fixture["route"].clearance_path)["source_map"])
                self.assertEqual(consumed["repair"]["status"], "repair-record-verified")
                self.assertFalse(consumed["acceptance_eligible"])
                self.assertEqual(consumed["native_hold"], "preserved")
                self.assertEqual({path: r.read_source(path, limit=4 * 1024 * 1024)
                    for path in history_paths}, history_before)
            finally:
                remove_current_09_43_fixture(r, fixture)

    def test_09_48_audit_and_integrate_cli_consume_exact_batch_operands(self):
        from unittest.mock import patch
        r = recovery_module()
        batch_id = "a" * 32
        route = r.PrivateRouteContext(clearance_path=r.PRIVATE_09_48_CLEARANCE,
            readiness_path=r.PRIVATE_09_48_READINESS, review_path=r.PRIVATE_09_48_REVIEW)
        batch_root = route.install_root / "batches" / batch_id
        batch = [{"batch_id": batch_id}]
        for name in ("execute", "audit", "integrate"):
            argv = r.private_successor_expected_gate_argv(name, route, batch)
            selector = {"execute": "--execute-batch", "audit": "--audit-batch",
                "integrate": "--integrate-desktop"}[name]
            expected_operand = str(batch_root / "request-1.json") if name == "execute" else str(batch_root)
            operand_index = argv.index(selector) + 1
            self.assertEqual(argv[operand_index], expected_operand)
            altered = list(argv); altered[operand_index] = str(batch_root / "other.json")
            self.assertNotEqual(altered, r.private_successor_expected_gate_argv(name, route, batch))
        audit_calls, integrate_calls = [], []
        with patch.object(r, "private_route_context", return_value=route), \
             patch.object(r, "audit_private_route_batch", side_effect=lambda path, _route:
                 (audit_calls.append(Path(path)) or {"status": "pass", "acceptance_eligible": True})), \
             patch.object(r, "integrate_private_route_desktop", side_effect=lambda path, _route:
                 (integrate_calls.append(Path(path)) or {"path": "evidence/phase9-retroarch-recovery.json",
                     "status": "pass", "acceptance_eligible": True})):
            for selector in ("--audit-batch", "--integrate-desktop"):
                output = io.StringIO()
                with redirect_stdout(output):
                    status = r.main(["--private-route", selector, str(batch_root),
                        "--clearance-path", str(route.clearance_path), "--readiness-path",
                        str(route.readiness_path), "--review-path", str(route.review_path),
                        "--timeout-seconds", "60"])
                self.assertEqual(status, 0, output.getvalue())
                self.assertEqual(json.loads(output.getvalue())["status"], "pass")
        self.assertEqual(audit_calls, [batch_root, batch_root])
        self.assertEqual(integrate_calls, [batch_root])

    def test_09_48_partial_request_claim_receipt_ledger_and_lease_digests_fail_individually(self):
        r = recovery_module()
        evidence = {name: (name + " evidence").encode() for name in
            ("request", "claim", "receipt", "ledger", "reservation")}
        batch = {f"{name}_sha256": r.digest(raw) for name, raw in evidence.items()}
        r.verify_successor_partial_artifact_digests(batch, evidence)
        for name in evidence:
            with self.subTest(name=name):
                changed = dict(evidence)
                changed[name] += b"tampered"
                with self.assertRaisesRegex(r.RecoveryError,
                        "successor-outcome-partial-evidence-drift:" + name):
                    r.verify_successor_partial_artifact_digests(batch, changed)

    def test_09_48_partial_claim_state_must_match_dispatch_and_cleanup(self):
        r = recovery_module()
        r.verify_successor_partial_claim_dispatch("available", 0, None, "none", "not-launched")
        r.verify_successor_partial_claim_dispatch("consumed", 1, "a" * 64, "occurred", "unknown")
        r.verify_successor_partial_claim_dispatch("available", 1, "a" * 64, "none", "not-launched",
            authenticated_preclaim_denial=True)
        for claim, execute, receipt, activity, child in (
                ("available", 1, "a" * 64, "none", "not-launched"),
                ("available", 1, "a" * 64, "occurred", "confirmed"),
                ("consumed", 0, None, "none", "not-launched"),
                ("consumed", 1, None, "unknown", "unknown"),
                ("available", 0, None, "occurred", "confirmed")):
            with self.subTest(claim=claim, execute=execute, receipt=receipt, activity=activity):
                with self.assertRaisesRegex(r.RecoveryError,
                        "successor-outcome-partial-claim-dispatch-mismatch"):
                    r.verify_successor_partial_claim_dispatch(claim, execute, receipt, activity, child)

    def test_09_48_preclaim_release_join_rejects_unproven_mutations(self):
        from unittest.mock import patch
        r = recovery_module()
        batch_id, token = "d" * 32, "e" * 32
        with tempfile.TemporaryDirectory(prefix=".09-48-preclaim-", dir=ROOT / "build") as temp:
            install = Path(temp) / "install"
            batch_root = install / "batches" / batch_id
            (batch_root / "claims").mkdir(mode=0o700, parents=True)
            route = r.PrivateRouteContext(install_root=install,
                clearance_path=r.PRIVATE_09_48_CLEARANCE, readiness_path=r.PRIVATE_09_48_READINESS,
                review_path=r.PRIVATE_09_48_REVIEW, ledger_path=install / "batch-ledger.json")
            lease_raw = (json.dumps({"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                "token": token, "state": "held"}, sort_keys=True) + "\n").encode()
            expected = {"source_sha256": "a" * 64, "reservation_sha256": r.digest(lease_raw)}
            request = {"schema": "genewhip-private-route-request.v2", "batch_id": batch_id,
                "sequence": 1, "private_root": str(batch_root), "reservation_token": token,
                "dispatch_clearance_sha256": "b" * 64, "expected": expected}
            request_raw = (json.dumps(request, sort_keys=True) + "\n").encode()
            claim_raw = (json.dumps({"schema": "private-route-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "available", "synthetic": False}, sort_keys=True) + "\n").encode()
            stage = {"schema": "private-route-diagnostic-failure.v1", "provenance": "audited-native",
                "sequence": 1, "stage": "authorization", "status": "authorization-denied",
                "launch_state": "not_invoked", "app_child_identity": "unknown",
                "app_child_activity": "unknown", "app_child_cleanup": "unknown",
                "synthetic": False, "acceptance_eligible": False}
            receipt = {"schema": "genewhip-retroarch-private-route-receipt.v2", "batch_id": batch_id,
                "sequence": 1, "request_version": request["schema"], "request_sha256": r.digest(request_raw),
                "dispatch_clearance_sha256": request["dispatch_clearance_sha256"], "expected": expected,
                "synthetic": False, "outcome": "no-go", "acceptance_eligible": False,
                "blocker": "diagnostic-authorization:authorization-denied", "stage_failure": stage,
                "native_activity": {"launches": 0, "key_events": 0, "captures": 0,
                    "permission_queries": 0, "global_process_queries": 0},
                "sessions": [], "private_sessions": []}
            receipt_raw = (json.dumps(receipt, sort_keys=True) + "\n").encode()
            for rel, raw in (("request-1.json", request_raw), ("claims/claim-1.json", claim_raw),
                             ("controller-receipt-1.json", receipt_raw)):
                target = batch_root / rel
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                target.write_bytes(raw); target.chmod(0o600)
            terminal = {"event": "audit", "batch_id": batch_id, "status": "no-go", "outcome": "no-go",
                "failure_class": "diagnostic-authorization:authorization-denied", "source_sha256": "a" * 64,
                "result_sha256": r.digest(receipt_raw), "cleanup_resolution": "not_needed",
                "cleanup_evidence_sha256": r.digest(receipt_raw), "launch_state": "not_invoked"}
            ledger_raw = (json.dumps({"schema": "phase9-private-route-batch-ledger.v1",
                "events": [terminal]}, sort_keys=True) + "\n").encode()
            route.ledger_path.write_bytes(ledger_raw); route.ledger_path.chmod(0o600)
            batch = {"batch_id": batch_id, "request_sha256": r.digest(request_raw),
                "claim_sha256": r.digest(claim_raw), "receipt_sha256": r.digest(receipt_raw),
                "ledger_sha256": r.digest(ledger_raw), "reservation_sha256": r.digest(lease_raw),
                "reservation_token_sha256": r.digest(token.encode()), "second_request_sha256": None,
                "second_claim_sha256": None, "second_receipt_sha256": None,
                "session1_audit_sha256": None, "session2_audit_sha256": None, "audit_sha256": None}
            real_consumer = r.child_consumer()
            class Consumer:
                def validate_private_route_diagnostic_failure(self, *args, **kwargs):
                    return real_consumer.validate_private_route_diagnostic_failure(*args, **kwargs)
                def audit_private_route_receipt(self, value, **kwargs):
                    return {"outcome": "no-go"}
                def audit_controller_process(self, *args, **kwargs):
                    return []
            with patch.object(r, "private_route_request_discriminator_valid", return_value=True), \
                 patch.object(r, "private_route_request_paths_match", return_value=True), \
                 patch.object(r, "child_consumer", return_value=Consumer()):
                r.verify_successor_preclaim_no_go(batch, route, deadline=time.monotonic() + 10)
                receipt_path = batch_root / "controller-receipt-1.json"
                claim_path = batch_root / "claims/claim-1.json"
                with self.subTest(mutation="missing-receipt"):
                    receipt_path.unlink()
                    with self.assertRaisesRegex(r.RecoveryError, "preclaim-artifact-unavailable"):
                        r.verify_successor_preclaim_no_go(batch, route, deadline=time.monotonic() + 10)
                    receipt_path.write_bytes(receipt_raw); receipt_path.chmod(0o600)
                with self.subTest(mutation="wrong-stage"):
                    bad_receipt = {**receipt, "stage_failure": {**stage, "stage": "session-execution"}}
                    bad_receipt_raw = (json.dumps(bad_receipt, sort_keys=True) + "\n").encode()
                    receipt_path.write_bytes(bad_receipt_raw); receipt_path.chmod(0o600)
                    batch["receipt_sha256"] = r.digest(bad_receipt_raw)
                    bad_terminal = {**terminal, "result_sha256": r.digest(bad_receipt_raw),
                        "cleanup_evidence_sha256": r.digest(bad_receipt_raw)}
                    ledger_raw = (json.dumps({"schema": "phase9-private-route-batch-ledger.v1",
                        "events": [bad_terminal]}, sort_keys=True) + "\n").encode()
                    route.ledger_path.write_bytes(ledger_raw); route.ledger_path.chmod(0o600)
                    batch["ledger_sha256"] = r.digest(ledger_raw)
                    with self.assertRaisesRegex(r.RecoveryError, "preclaim-denial-or-reap-unproven"):
                        r.verify_successor_preclaim_no_go(batch, route, deadline=time.monotonic() + 10)
                    receipt_path.write_bytes(receipt_raw); receipt_path.chmod(0o600)
                    batch["receipt_sha256"] = r.digest(receipt_raw)
                    route.ledger_path.write_bytes((json.dumps({"schema": "phase9-private-route-batch-ledger.v1",
                        "events": [terminal]}, sort_keys=True) + "\n").encode())
                    route.ledger_path.chmod(0o600); batch["ledger_sha256"] = r.digest(route.ledger_path.read_bytes())
                with self.subTest(mutation="consumed-claim"):
                    bad_claim = {"schema": "private-route-claim.v1", "batch_id": batch_id,
                        "sequence": 1, "state": "consumed", "synthetic": False}
                    bad_claim_raw = (json.dumps(bad_claim, sort_keys=True) + "\n").encode()
                    claim_path.write_bytes(bad_claim_raw); claim_path.chmod(0o600)
                    batch["claim_sha256"] = r.digest(bad_claim_raw)
                    with self.assertRaisesRegex(r.RecoveryError, "preclaim-request-claim-receipt-join"):
                        r.verify_successor_preclaim_no_go(batch, route, deadline=time.monotonic() + 10)
                    claim_path.write_bytes(claim_raw); claim_path.chmod(0o600)
                    batch["claim_sha256"] = r.digest(claim_raw)
                with self.subTest(mutation="contradictory-native-activity"):
                    bad_receipt = {**receipt, "native_activity": {**receipt["native_activity"], "launches": 1}}
                    bad_receipt_raw = (json.dumps(bad_receipt, sort_keys=True) + "\n").encode()
                    receipt_path.write_bytes(bad_receipt_raw); receipt_path.chmod(0o600)
                    batch["receipt_sha256"] = r.digest(bad_receipt_raw)
                    bad_terminal = {**terminal, "result_sha256": r.digest(bad_receipt_raw),
                        "cleanup_evidence_sha256": r.digest(bad_receipt_raw)}
                    route.ledger_path.write_bytes((json.dumps({"schema": "phase9-private-route-batch-ledger.v1",
                        "events": [bad_terminal]}, sort_keys=True) + "\n").encode())
                    route.ledger_path.chmod(0o600); batch["ledger_sha256"] = r.digest(route.ledger_path.read_bytes())
                    with self.assertRaisesRegex(r.RecoveryError, "preclaim-denial-or-reap-unproven"):
                        r.verify_successor_preclaim_no_go(batch, route, deadline=time.monotonic() + 10)
                    receipt_path.write_bytes(receipt_raw); receipt_path.chmod(0o600)
                    batch["receipt_sha256"] = r.digest(receipt_raw)
                    route.ledger_path.write_bytes((json.dumps({"schema": "phase9-private-route-batch-ledger.v1",
                        "events": [terminal]}, sort_keys=True) + "\n").encode())
                    route.ledger_path.chmod(0o600); batch["ledger_sha256"] = r.digest(route.ledger_path.read_bytes())
                reservation = install / "route-reservation.json"
                reservation.write_bytes(lease_raw); reservation.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-preclaim-release-not-proven"):
                    r.verify_successor_preclaim_no_go(batch, route, deadline=time.monotonic() + 10)

    def test_09_48_partial_activity_cannot_claim_no_launch_after_observed_activity(self):
        r = recovery_module()
        r.verify_successor_partial_activity_cleanup("occurred", "confirmed", True)
        r.verify_successor_partial_activity_cleanup("occurred", "unknown", False)
        for activity, child, reaped in (("occurred", "not-launched", False),
                ("occurred", "confirmed", False), ("unknown", "confirmed", True),
                ("none", "confirmed", True)):
            with self.subTest(activity=activity, child=child, reaped=reaped):
                with self.assertRaisesRegex(r.RecoveryError,
                        "successor-outcome-partial-activity-cleanup-mismatch"):
                    r.verify_successor_partial_activity_cleanup(activity, child, reaped)

    def test_09_48_timeout_partial_evidence_requires_child_identity_but_not_reap(self):
        r = recovery_module()
        verifier = getattr(r, "verify_successor_timeout_partial_evidence", None)
        self.assertIsNotNone(verifier, "saved timeout partials need an explicit evidence validator")
        batch_id = "a" * 32
        request = {"batch_id": batch_id, "sequence": 1, "policy": "D-22",
            "expected": {"source_sha256": "1" * 64, "readiness_sha256": "2" * 64,
                "review_sha256": "3" * 64, "app_sha256": "4" * 64,
                "module_sha256": "5" * 64, "fixture_sha256": "6" * 64,
                "config_sha256": "7" * 64, "reservation_sha256": "8" * 64}}
        claim = {"schema": "private-route-claim.v1", "batch_id": batch_id,
            "sequence": 1, "state": "consumed", "synthetic": False}
        controller = {"processes": [{"failure_type": "ValueError", "status": "failed",
            "process_group_cleanup": "confirmed", "wall_seconds": 300.0}]}
        owner = {"status": "started", "process_group_cleanup": "pending"}
        launch = {"schema": "private-route-launch-attempt.v1", "policy": "D-22",
            "sequence": 1, "claim_number": 1, **request["expected"]}
        owned = {"schema": "private-route-owned-process.v1", "policy": "D-22",
            "sequence": 1, "claim_number": 1, "pid": 123, "start_token": 456, "uid": 501,
            **request["expected"]}
        dispatches = [{"schema": "phase9-cleanup-dispatch-handshake.v1", "stage": "runtime",
            "status": "serviced", "child_identity_retained": True, "same_retained_window": True,
            "child_pid": 123, "child_start_token": 456, "child_uid": 501,
            "source_sha256": "1" * 64, "request_sha256": "9" * 64,
            "controller_sha256": "a" * 64, "acceptance_eligible": False} for _ in range(2)]
        launch["executable"] = owned["executable"] = "/private/RetroArch"
        launch["arguments"] = owned["arguments"] = ["--config", "private-config"]
        launch["deadline_ns"] = owned["deadline_ns"] = 1000
        owned["launched_at_ns"] = 999
        owner.update({"pid": 789, "pgid": 789})
        controller["processes"][0].update({"pid": 789, "pgid": 789})
        request_raw = json.dumps(request, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        for index, dispatch in enumerate(dispatches):
            dispatch.update({"request_sha256": r.digest(request_raw), "controller_pid": 789,
                "child_executable": "/private/RetroArch", "window_owner_pid": 123,
                "window_on_screen": True, "controller_sha256": "a" * 64,
                "window_id": 900,
                "nonce": f"{index + 1:032x}"})
        self.assertEqual(verifier(batch_id, request, claim, request_raw, "a" * 64,
            controller, owner, launch, owned,
            dispatches), {"native_activity": "occurred", "new_child": "unknown",
                "claim_state": "consumed", "controller_cleanup": "confirmed"})
        dispatches[1] = dict(dispatches[1], window_id=901)
        with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-timeout-dispatch-window-mismatch"):
            verifier(batch_id, request, claim, request_raw, "a" * 64, controller, owner,
                launch, owned, dispatches)
        dispatches[1] = dict(dispatches[1], window_id=900)
        dispatches[1] = dict(dispatches[1], status="failed")
        with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-timeout-dispatch-evidence"):
            verifier(batch_id, request, claim, request_raw, "a" * 64, controller, owner,
                launch, owned, dispatches)

    def test_09_48_timeout_partial_malformed_shapes_and_times_reject_finitely(self):
        r = recovery_module()
        batch_id = "a" * 32
        request = {"batch_id": batch_id, "sequence": 1, "policy": "D-22",
            "expected": {key: str(index) * 64 for index, key in enumerate(("source_sha256",
                "readiness_sha256", "review_sha256", "app_sha256", "module_sha256",
                "fixture_sha256", "config_sha256", "reservation_sha256"), 1)}}
        claim = {"schema": "private-route-claim.v1", "batch_id": batch_id,
            "sequence": 1, "state": "consumed", "synthetic": False}
        request_raw = json.dumps(request, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        controller = {"processes": [{"failure_type": "ValueError", "status": "failed",
            "process_group_cleanup": "confirmed", "wall_seconds": 300.0,
            "pid": 789, "pgid": 789}]}
        owner = {"status": "started", "process_group_cleanup": "pending", "pid": 789, "pgid": 789}
        launch = {"schema": "private-route-launch-attempt.v1", "policy": "D-22",
            "sequence": 1, "claim_number": 1, **request["expected"], "executable": "/private/RetroArch",
            "arguments": ["--config", "private-config"], "deadline_ns": 1000}
        owned = {"schema": "private-route-owned-process.v1", "policy": "D-22",
            "sequence": 1, "claim_number": 1, "pid": 123, "start_token": 456, "uid": 501,
            **request["expected"], "executable": "/private/RetroArch",
            "arguments": ["--config", "private-config"], "deadline_ns": 1000, "launched_at_ns": 999}
        launch["deadline_ns"] = owned["deadline_ns"]
        dispatches = [{"schema": "phase9-cleanup-dispatch-handshake.v1", "stage": "runtime",
            "status": "serviced", "child_identity_retained": True, "same_retained_window": True,
            "child_pid": 123, "child_start_token": 456, "child_uid": 501,
            "source_sha256": request["expected"]["source_sha256"],
            "request_sha256": r.digest(request_raw), "controller_sha256": "a" * 64,
            "controller_pid": 789, "child_executable": "/private/RetroArch",
            "window_owner_pid": 123, "window_on_screen": True, "window_id": 900,
            "nonce": f"{index + 1:032x}", "acceptance_eligible": False} for index in range(2)]

        def assert_finite(args, expected):
            try:
                r.verify_successor_timeout_partial_evidence(batch_id, request, claim, request_raw,
                    "a" * 64, *args)
            except Exception as exc:
                self.assertIs(type(exc), r.RecoveryError)
                self.assertEqual(str(exc), expected)
            else:
                self.fail("malformed timeout evidence was accepted")

        for malformed in (None, "process-row"):
            bad = {"processes": [malformed]}
            assert_finite((bad, owner, launch, owned, dispatches),
                "successor-outcome-timeout-controller-evidence")
        for malformed in (None, "dispatch-row"):
            rows = [dict(dispatches[0]), malformed]
            assert_finite((controller, owner, launch, owned, rows),
                "successor-outcome-timeout-dispatch-evidence")
        for field, value in (("launched_at_ns", True), ("launched_at_ns", 999.0),
                ("deadline_ns", True), ("deadline_ns", 1000.0)):
            bad_owned = dict(owned, **{field: value})
            bad_launch = dict(launch, deadline_ns=bad_owned["deadline_ns"])
            assert_finite((controller, owner, bad_launch, bad_owned, dispatches),
                "successor-outcome-timeout-child-identity")

    def test_09_48_timeout_partial_rejects_any_second_session_artifact(self):
        r = recovery_module()
        verifier = getattr(r, "verify_successor_timeout_session_absence", None)
        self.assertIsNotNone(verifier, "timeout partial must reject every second-session artifact")
        with tempfile.TemporaryDirectory(prefix=".09-48-timeout-session-", dir=r.ROOT / "build") as temp:
            root = Path(temp)
            self.assertTrue(verifier(root))
            (root / "session-2-launch-attempt.json").write_text("{}\n")
            with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-timeout-second-session"):
                verifier(root)
            (root / "session-2-launch-attempt.json").unlink()
            (root / f"session-2-cleanup-dispatch-runtime-{'a' * 32}.json").write_text("{}\n")
            with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-timeout-second-session"):
                verifier(root)
            (root / f"session-2-cleanup-dispatch-runtime-{'a' * 32}.json").unlink()
            diagnostics = root / "native-diagnostics"
            diagnostics.mkdir()
            for name in (".session-2-native-boundary-1.blob", "session-2-native-boundary-index.json"):
                (diagnostics / name).write_bytes(b"synthetic marker\n")
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-timeout-second-session"):
                    verifier(root)
                (diagnostics / name).unlink()

    def test_09_48_saved_partial_outcome_reopens_request_claim_ledger_and_lease(self):
        from unittest.mock import patch
        r = recovery_module()
        batch_id = "e" * 32
        with tempfile.TemporaryDirectory(prefix=".09-48-partial-", dir=r.PHASE) as phase_temp, \
             tempfile.TemporaryDirectory(prefix=".09-48-partial-root-", dir=ROOT / "build") as root_temp:
            phase = Path(phase_temp); project = Path(root_temp).resolve()
            install = project / "build/phase9-private-retroarch"
            batch_root = install / "batches" / batch_id
            (batch_root / "claims").mkdir(mode=0o700, parents=True)
            install.mkdir(mode=0o700, parents=True, exist_ok=True)
            token = "f" * 32
            route = r.PrivateRouteContext(install_root=install,
                clearance_path=phase / "09-48-CLEARANCE.json", readiness_path=phase / "09-48-READINESS.json",
                review_path=phase / "09-48-REVIEW.md", ledger_path=install / "batch-ledger.json")
            request = {"schema": "genewhip-private-route-request.v1", "policy": "D-22",
                "batch_id": batch_id, "sequence": 1, "first_audit_sha256": None,
                "private_root": str(batch_root), "config": str(batch_root / "retroarch.cfg"),
                "app": "private-app", "module": "module", "fixture": "fixture",
                "claim_root": str(batch_root / "claims"), "reservation_root": str(install),
                "reservation_owner": batch_id, "reservation_token": token,
                "authority": "D-22", "decision": {}, "expected": {}}
            request_raw = (json.dumps(request, sort_keys=True) + "\n").encode()
            (batch_root / "request-1.json").write_bytes(request_raw)
            claim = {"schema": "private-route-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "available", "synthetic": False}
            claim_raw = (json.dumps(claim, sort_keys=True) + "\n").encode()
            (batch_root / "claims/claim-1.json").write_bytes(claim_raw)
            lease = {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                "token": token, "state": "held"}
            lease_raw = (json.dumps(lease, sort_keys=True) + "\n").encode()
            (install / "route-reservation.json").write_bytes(lease_raw)
            ledger = {"schema": "phase9-private-route-batch-ledger.v1", "events": [{
                "event": "prepared", "batch_id": batch_id, "result_sha256": r.digest(request_raw)}]}
            ledger_raw = (json.dumps(ledger, sort_keys=True) + "\n").encode()
            (install / "batch-ledger.json").write_bytes(ledger_raw)
            fake_clearance = {"source_archive": {"sha256": "a" * 64},
                "controller": {"sha256": "b" * 64}}
            clearance_raw = (json.dumps(fake_clearance, sort_keys=True) + "\n").encode()
            route.clearance_path.write_bytes(clearance_raw)
            readiness_raw = b"readiness fixture\n"; route.readiness_path.write_bytes(readiness_raw)
            review_raw = ("---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
                "reviewed_source_sha256:\n" + "".join(
                    f"  {path}: {value}\n" for path, value in sorted(r.source_digests().items())) +
                "---\n\nSynthetic test review.\n").encode()
            route.review_path.write_bytes(review_raw)
            repair_raw = b"repair fixture\n"; (phase / "09-48-REPAIR.json").write_bytes(repair_raw)
            path_value = lambda path: path.relative_to(ROOT).as_posix()
            batch = {"batch_id": batch_id, "status": "halted-partial",
                "request_sha256": r.digest(request_raw), "claim_sha256": r.digest(claim_raw),
                "second_request_sha256": None, "second_claim_sha256": None,
                "receipt_sha256": None, "second_receipt_sha256": None,
                "ledger_sha256": r.digest(ledger_raw), "reservation_sha256": r.digest(lease_raw),
                "reservation_token_sha256": r.digest(token.encode()),
                "session1_audit_sha256": None, "session2_audit_sha256": None, "audit_sha256": None,
                "timeout_evidence": None}
            batch_doc = {"schema": "genewhip-phase9-plan48-batches.v1",
                "transcripts": [], "batches": [batch]}
            # A stopped prepare record has the five verified preflight gates followed by one failed prepare.
            transcript_names = ["successor-route-inputs", "readiness", "repair", "controller-admission",
                "capability", "prepare"]
            statuses = ["successor-route-inputs-verified", "conditional-launch-only",
                "repair-record-verified", "admitted", "capability-available", None]
            transcript_material = []
            for index, (name, status) in enumerate(zip(transcript_names, statuses)):
                stdout = ((json.dumps({"status": status}, sort_keys=True) + "\n").encode()
                    if status is not None else b"")
                stderr = b"" if status is not None else b"recovery: RecoveryError: prepare-failed\n"
                stdout_path, stderr_path = phase / f"stage-{index}.stdout", phase / f"stage-{index}.stderr"
                stdout_path.write_bytes(stdout); stderr_path.write_bytes(stderr)
                argv = r.private_successor_expected_gate_argv(name, route, [batch])
                argv = [str(phase / "09-48-REPAIR.json") if arg == str(r.PRIVATE_09_48_REPAIR) else arg
                    for arg in argv]
                item = {"name": name, "argv": argv,
                    "returncode": 0 if status is not None else 2,
                    "stdout_path": path_value(stdout_path), "stdout_sha256": r.digest(stdout),
                    "stderr_path": path_value(stderr_path), "stderr_sha256": r.digest(stderr),
                    "started_monotonic_ns": index * 100 + 1, "finished_monotonic_ns": index * 100 + 2}
                transcript_material.append(item)
            batch_doc["transcripts"] = transcript_material
            batches_raw = (json.dumps(batch_doc, sort_keys=True) + "\n").encode()
            batches_path = phase / "09-48-BATCHES.json"; batches_path.write_bytes(batches_raw)
            source_hash = r.digest(json.dumps(r.source_digests(), sort_keys=True).encode())
            roster = []
            result = {"schema": "genewhip-phase9-plan48-result.v1", "outcome": "halted-partial",
                "acceptance_eligible": False, "native_hold": "preserved", "blocker": "prepare-failed",
                "batches_path": path_value(batches_path), "batches_sha256": r.digest(batches_raw),
                "gate_prefix": [{"name": name, "transcript_index": index,
                    "status": "pass" if statuses[index] is not None else "fail"}
                    for index, name in enumerate(transcript_names)],
                "activity": {"invocations": {"admission": 1, "capability": 1, "prepare": 1,
                    "execute": 0, "retry": 0}, "native_activity": "none",
                    "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
                    "normal_exit": "unknown", "original_reap": "unknown"},
                "cleanup": {"historical_child": "unknown", "new_child": "not-launched",
                    "reservation": "held"},
                "bindings": {"source_sha256": source_hash, "archive_sha256": "a" * 64,
                    "clearance_sha256": r.digest(clearance_raw), "readiness_sha256": r.digest(readiness_raw),
                    "review_sha256": r.digest(review_raw), "repair_sha256": r.digest(repair_raw),
                    "controller_sha256": "b" * 64, "request_sha256": r.digest(request_raw),
                    "claim_sha256": r.digest(claim_raw)},
                "public_roster": roster, "public_roster_sha256": r.digest(b"[]"), "reviews": {}}
            result_path = phase / "09-48-RESULT.json"
            def write_bound_records():
                batches_path.write_bytes(batches_raw)
                result["batches_sha256"] = r.digest(batches_raw)
                bind_successor_outcome_reviews(r, phase, result, batches_raw)
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
            result_reviews = {name: phase / f"{name}-review.md" for name in
                ("outcome", "security", "coverage", "privacy")}
            with patch.object(r, "PHASE", phase), patch.object(r, "PRIVATE_INSTALL_ROOT", install), \
                 patch.object(r, "PRIVATE_09_48_CLEARANCE", route.clearance_path), \
                 patch.object(r, "PRIVATE_09_48_READINESS", route.readiness_path), \
                 patch.object(r, "PRIVATE_09_48_REVIEW", route.review_path), \
                 patch.object(r, "PRIVATE_09_48_REPAIR", phase / "09-48-REPAIR.json"), \
                 patch.object(r, "PRIVATE_09_48_RESULT_REVIEWS", result_reviews):
                write_bound_records()
                deadlines = []
                rooted_reader = r._read_rooted_source
                def read_with_deadline(*args, **kwargs):
                    deadlines.append(kwargs.get("deadline"))
                    return rooted_reader(*args, **kwargs)
                with patch.object(r, "_read_rooted_source", side_effect=read_with_deadline):
                    self.assertEqual(r.verify_private_successor_outcome(result_path, route)["outcome"],
                        "halted-partial")
                self.assertTrue(deadlines)
                self.assertEqual(len(set(deadlines)), 1)
                for path, expected, evidence_name in (
                        (batch_root / "request-1.json", request_raw, "request"),
                        (batch_root / "claims/claim-1.json", claim_raw, "claim"),
                        (install / "batch-ledger.json", ledger_raw, "ledger"),
                        (install / "route-reservation.json", lease_raw, "reservation")):
                    path.write_bytes(expected + b"mutated")
                    with self.assertRaisesRegex(r.RecoveryError,
                            "successor-outcome-partial-evidence-drift:" + evidence_name):
                        r.verify_private_successor_outcome(result_path, route)
                    path.write_bytes(expected)
                fake_receipt = b'{"batch_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}\n'
                receipt_path = batch_root / "controller-receipt-1.json"
                receipt_path.write_bytes(fake_receipt)
                batch["receipt_sha256"] = r.digest(fake_receipt)
                batches_raw = (json.dumps(batch_doc, sort_keys=True) + "\n").encode()
                write_bound_records()
                with self.assertRaisesRegex(r.RecoveryError,
                        "successor-outcome-partial-claim-dispatch-mismatch"):
                    r.verify_private_successor_outcome(result_path, route)
                receipt_path.unlink()
                batch["receipt_sha256"] = None
                batches_raw = (json.dumps(batch_doc, sort_keys=True) + "\n").encode()
                write_bound_records()
                result["cleanup"]["new_child"] = "confirmed"
                write_bound_records()
                with self.assertRaisesRegex(r.RecoveryError,
                        "successor-outcome-partial-claim-dispatch-mismatch"):
                    r.verify_private_successor_outcome(result_path, route)

    def test_09_48_saved_no_go_outcome_is_digest_and_prefix_bound(self):
        from unittest.mock import patch
        r = recovery_module()
        self.assertEqual(r.private_successor_gate_prefix_status(0,
            {"status": "no-go", "blocker": "capability-unavailable"}), "fail")
        self.assertEqual(r.private_successor_gate_prefix_status(0,
            {"status": "capability-available"}), "pass")
        with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-gate-prefix-after-stop"):
            r.require_successor_gate_prefix_stops([{"status": "pass"}, {"status": "fail"},
                {"status": "pass"}])
        with tempfile.TemporaryDirectory(prefix=".09-48-outcome-", dir=r.PHASE) as temp:
            phase = Path(temp)
            stdout_path, stderr_path = phase / "gate.stdout", phase / "gate.stderr"
            stdout_path.write_bytes(b"")
            stderr_path.write_bytes(b"recovery: RecoveryError: successor-route-inputs-missing\n")
            transcript = {"name": "successor-route-inputs", "argv": ["python3", "-I",
                "scripts/evidence/retroarch_recovery.py", "--private-route", "--verify-successor-route-inputs",
                "--clearance-path", str(phase / "09-48-CLEARANCE.json"), "--readiness-path",
                str(phase / "09-48-READINESS.json"), "--review-path", str(phase / "09-48-REVIEW.md"),
                "--timeout-seconds", "60"],
                "returncode": 2, "stdout_path": stdout_path.relative_to(r.ROOT).as_posix(),
                "stdout_sha256": r.digest(stdout_path.read_bytes()),
                "stderr_path": stderr_path.relative_to(r.ROOT).as_posix(),
                "stderr_sha256": r.digest(stderr_path.read_bytes()),
                "started_monotonic_ns": 100, "finished_monotonic_ns": 200}
            batches = {"schema": "genewhip-phase9-plan48-batches.v1", "transcripts": [transcript], "batches": []}
            batch_raw = (json.dumps(batches, sort_keys=True) + "\n").encode()
            batch_path = phase / "09-48-BATCHES.json"
            batch_path.write_bytes(batch_raw)
            source_hash = r.digest(json.dumps(r.source_digests(), sort_keys=True).encode())
            roster_hash = r.digest(b"[]")
            roster = []
            result = {"schema": "genewhip-phase9-plan48-result.v1", "outcome": "no-go",
                "acceptance_eligible": False, "native_hold": "preserved",
                "blocker": "successor-route-inputs-missing",
                "batches_path": batch_path.relative_to(r.ROOT).as_posix(),
                "batches_sha256": r.digest(batch_raw),
                "gate_prefix": [{"name": "successor-route-inputs", "transcript_index": 0, "status": "fail"}],
                "activity": {"invocations": {"admission": 0, "capability": 0, "prepare": 0,
                    "execute": 0, "retry": 0}, "native_activity": "none",
                    "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
                    "normal_exit": "unknown", "original_reap": "unknown"},
                "cleanup": {"historical_child": "unknown", "new_child": "not-launched", "reservation": "absent"},
                "bindings": {"source_sha256": source_hash, "archive_sha256": None, "clearance_sha256": None,
                    "readiness_sha256": None, "review_sha256": None, "repair_sha256": None,
                    "controller_sha256": None, "request_sha256": None, "claim_sha256": None},
                "public_roster": roster,
                "public_roster_sha256": r.digest(json.dumps(roster, sort_keys=True,
                    separators=(",", ":")).encode()), "reviews": {}}
            outcome_projection = dict(result)
            outcome_projection.pop("reviews")
            outcome_hash = r.digest(json.dumps(outcome_projection, sort_keys=True,
                separators=(",", ":")).encode())
            batch_hash = r.digest(batch_raw)
            result_reviews, review_paths = {}, {}
            for review_name in ("outcome", "security", "coverage", "privacy"):
                review_body = ("---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
                    f"reviewed_outcome_sha256: {outcome_hash}\nreviewed_batches_sha256: {batch_hash}\n")
                review_body += "reviewed_source_sha256:\n"
                review_body += "".join(f"  {path}: {value}\n" for path, value in sorted(r.source_digests().items()))
                if review_name == "privacy":
                    review_body += f"reviewed_public_roster_sha256: {roster_hash}\n"
                review_body += "---\n\nIndependent review passed.\n"
                review_path = phase / f"{review_name}-review.md"
                review_raw = review_body.encode()
                review_path.write_bytes(review_raw)
                review_paths[review_name] = review_path
                result_reviews[review_name] = r.digest(review_raw)
            result["reviews"] = result_reviews
            result_path = phase / "09-48-RESULT.json"
            result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
            route = r.PrivateRouteContext(clearance_path=phase / "09-48-CLEARANCE.json",
                readiness_path=phase / "09-48-READINESS.json", review_path=phase / "09-48-REVIEW.md")
            with patch.object(r, "PHASE", phase), patch.object(r, "PRIVATE_09_48_CLEARANCE", route.clearance_path), \
                 patch.object(r, "PRIVATE_09_48_READINESS", route.readiness_path), \
                 patch.object(r, "PRIVATE_09_48_REVIEW", route.review_path), \
                 patch.object(r, "PRIVATE_09_48_RESULT_REVIEWS", review_paths):
                self.assertEqual(r.verify_private_successor_outcome(result_path, route)["outcome"], "no-go")
                fake_partial = copy.deepcopy(result)
                fake_partial["outcome"] = "halted-partial"
                fake_partial["cleanup"] = {"historical_child": "unknown", "new_child": "unknown",
                    "reservation": "held"}
                result_path.write_text(json.dumps(fake_partial, sort_keys=True) + "\n")
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-partial-evidence-required"):
                    r.verify_private_successor_outcome(result_path, route)
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                changed_result = copy.deepcopy(result)
                changed_result["cleanup"]["reservation"] = "held"
                result_path.write_text(json.dumps(changed_result, sort_keys=True) + "\n")
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-review-binding:outcome"):
                    r.verify_private_successor_outcome(result_path, route)
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                result["public_roster"] = [{"path": "docs/delivery.md", "sha256": "a" * 64}]
                result["public_roster_sha256"] = r.digest(json.dumps(result["public_roster"],
                    sort_keys=True, separators=(",", ":")).encode())
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-public-roster-unapproved-path"):
                    r.verify_private_successor_outcome(result_path, route)
                result["public_roster"] = []
                result["public_roster_sha256"] = r.digest(b"[]")
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                privacy_path = review_paths["privacy"]
                original_privacy = privacy_path.read_bytes()
                privacy_path.write_bytes(original_privacy.replace(b"reviewed_public_roster_sha256:",
                    b"reviewed_public_roster_sha256: ", 1))
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-review-binding:privacy"):
                    r.verify_private_successor_outcome(result_path, route)
                privacy_path.write_bytes(original_privacy)
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                transcript["argv"] = ["python3", "--verify-repair-record"]
                batches["transcripts"][0] = transcript
                forged_raw = (json.dumps(batches, sort_keys=True) + "\n").encode()
                batch_path.write_bytes(forged_raw)
                result["batches_sha256"] = r.digest(forged_raw)
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-transcript-command"):
                    r.verify_private_successor_outcome(result_path, route)
                transcript["argv"] = ["python3", "-I", "scripts/evidence/retroarch_recovery.py", "--private-route",
                    "--verify-successor-route-inputs", "--clearance-path", str(route.clearance_path),
                    "--readiness-path", str(route.readiness_path), "--review-path", str(route.review_path),
                    "--timeout-seconds", "60"]
                batches["transcripts"][0] = transcript
                good_raw = (json.dumps(batches, sort_keys=True) + "\n").encode()
                batch_path.write_bytes(good_raw)
                result["batches_sha256"] = r.digest(good_raw)
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                self.assertEqual(r.verify_private_successor_outcome(result_path, route)["outcome"], "no-go")
                reordered = copy.deepcopy(batches)
                reordered["transcripts"][0]["name"] = "repair"
                reordered_raw = (json.dumps(reordered, sort_keys=True) + "\n").encode()
                batch_path.write_bytes(reordered_raw)
                result["batches_sha256"] = r.digest(reordered_raw)
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-transcript-order-or-shape"):
                    r.verify_private_successor_outcome(result_path, route)
                batch_path.write_bytes(batch_raw)
                result["batches_sha256"] = r.digest(batch_raw)
                result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
                stderr_path.write_bytes(b"changed\n")
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-transcript-drift"):
                    r.verify_private_successor_outcome(result_path, route)
                stderr_path.write_bytes(b"recovery: RecoveryError: successor-route-inputs-missing\n")
                stdout_path.write_bytes(b"changed output\n")
                with self.assertRaisesRegex(r.RecoveryError, "successor-outcome-transcript-drift"):
                    r.verify_private_successor_outcome(result_path, route)

    def test_bounded_runner_timeout_stops_later_tests(self):
        later_ran = []

        class TimeoutFixture(unittest.TestCase):
            def test_first_times_out(self):
                time.sleep(0.05)

            def test_second_must_not_run(self):
                later_ran.append(True)

        result, status, timed_out = run_bounded_suite(
            unittest.TestSuite([TimeoutFixture("test_first_times_out"),
                TimeoutFixture("test_second_must_not_run")]), 0.01)
        self.assertTrue(timed_out)
        self.assertEqual(status, 2)
        self.assertTrue(result.shouldStop)
        self.assertEqual(later_ran, [])
        self.assertIsNotNone(ACTIVE_TEST_RESULT)
        self.assertFalse(CONTRACT_TIMED_OUT)
        self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 0)

    def test_reboot_yearless_boot_requires_conservative_unique_year(self):
        from datetime import datetime, timedelta, timezone

        r = recovery_module()
        zone = timezone(timedelta(hours=-5))
        capture = datetime(2026, 11, 13, 17, 0, tzinfo=zone)
        parsed = r._parse_private_boot_minute(b"system boot Nov 13 15:45\n", capture)
        self.assertEqual(parsed, datetime(2026, 11, 13, 15, 45, tzinfo=zone))
        old_capture = datetime(2026, 11, 13, 17, 0, tzinfo=zone)
        with self.assertRaisesRegex(r.RecoveryError, "reboot-time-year-ambiguous"):
            r._parse_private_boot_minute(b"system boot Jan 01 15:45\n", old_capture)

    def test_reboot_reconciliation_contract_selector_exists(self):
        """The file-only selector stops before mutation when boot proof is missing."""
        lease = ROOT / "build/phase9-private-retroarch/route-reservation.json"
        before = hashlib.sha256(lease.read_bytes()).hexdigest()
        command = [sys.executable, "-I", str(SCRIPT),
            "--private-route", "--verify-reboot-reconciliation-inputs",
            "build/phase9-private-retroarch/batches/cae98d57c3a64526918b9d9ab94b82c4",
            "--clearance-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-46-CLEARANCE.json",
            "--readiness-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-46-READINESS.json",
            "--review-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-46-REVIEW.md",
            "--timeout-seconds", "60"]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=65)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("reboot reconciliation selectors require --boot-evidence", result.stderr)
        self.assertEqual(hashlib.sha256(lease.read_bytes()).hexdigest(), before)

    def test_successor_reboot_reconciliation_contract_selector_is_advertised(self):
        """The exact 09-48 contract suite has a dedicated test-runner selector."""
        result = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--successor-reboot-reconciliation-contract", result.stdout)

    def test_plan50_reconciliation_contract_selector_is_advertised(self):
        result = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--fresh-reboot-reconciliation-contract", result.stdout)

    def test_plan52_reconciliation_contract_selector_is_advertised(self):
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("09-52", result.stdout)

    def test_plan52_eligibility_is_file_only_and_preserves_exact_held_route(self):
        r = recovery_module()
        route = r._plan50_historical_route_context()
        batch = r.PRIVATE_INSTALL_ROOT / "batches" / r.PRIVATE_PLAN49_BATCH_ID
        anchors = r._plan52_historical_anchors(route, batch, deadline=time.monotonic()+5)
        protected = [r.PRIVATE_INSTALL_ROOT / "route-reservation.json", r.PRIVATE_BATCH_LEDGER,
            r.PHASE / "09-50-RECONCILIATION.json", r.ROOT / "build/phase9-private-09-50/boot-evidence.json",
            r.ROOT / "build/phase9-private-09-50/reviews/capture-claim.json",
            r.PHASE / "09-51-DISPOSITION.json", r.PHASE / "09-51-VERIFICATION-ADDENDUM.md"]
        before = {p.relative_to(r.ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in protected}
        profile = r.PLAN52_RECONCILIATION_PROFILE
        # The real 09-52 capture is already spent. Exercise the complete saved
        # output roster instead of treating its consumed evidence as pristine.
        stage = "disposition" if profile.boot_evidence.exists() else (
            "review" if profile.review_dir.exists() else "pristine")
        allow_outputs = ((profile.review, profile.readiness, profile.review_dir, profile.boot_evidence,
            profile.review_dir / "capture-claim.json", profile.review_dir / "capture-error.json",
            profile.review_dir / "contract-transcript.txt", profile.review_dir / "code-review.md",
            profile.review_dir / "security-review.md", profile.review_dir / "coverage-review.md")
            if stage == "disposition" else
            (profile.review_dir, profile.review_dir / "contract-transcript.txt") if stage == "review" else ())
        result = r.verify_plan52_reconciliation_eligibility(stage=stage, allow_outputs=allow_outputs)
        after = {p.relative_to(r.ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in protected}
        self.assertEqual(result["status"], "eligible-conditional")
        self.assertEqual(result["profile"], "09-52")
        self.assertEqual(result["execution_artifact_count"], len(anchors["execution_roster"]))
        self.assertEqual(result["latest_original_execution_ns"],
            max(row["latest_possible_ns"] for row in anchors["execution_roster"]))
        self.assertEqual(before, after)
        source = inspect.getsource(r.verify_plan52_reconciliation_eligibility) + \
            inspect.getsource(r._plan52_historical_anchors)
        for forbidden in ("subprocess", "os.kill", "ps ", "retroarch.app", "permission"):
            self.assertNotIn(forbidden, source.lower())

    def test_plan52_review_and_readiness_are_profile_isolated(self):
        r = recovery_module()
        with self.assertRaisesRegex(r.RecoveryError, "review-path-invalid"):
            r.verify_plan52_reconciliation_review(r.PRIVATE_PLAN50_RECONCILIATION_REVIEW)
        with self.assertRaisesRegex(r.RecoveryError, "readiness-path-invalid"):
            r.verify_plan52_reconciliation_readiness(r.PRIVATE_PLAN50_RECONCILIATION_READINESS)

    def test_plan52_capture_gate_fails_before_any_boot_command(self):
        from unittest.mock import patch
        r = recovery_module()
        profile = r.PLAN52_RECONCILIATION_PROFILE
        existing_boot_sha = hashlib.sha256(profile.boot_evidence.read_bytes()).hexdigest()
        with patch.object(r, "verify_plan50_reconciliation_readiness",
                side_effect=r.RecoveryError("reconciliation-readiness-missing")), \
             patch.object(r, "_run_plan50_boot_command") as command, \
             patch.object(r.subprocess, "run") as process:
            with self.assertRaisesRegex(r.RecoveryError, "readiness-missing"):
                r.capture_plan50_reboot_evidence(profile.boot_evidence, profile=profile)
        command.assert_not_called()
        process.assert_not_called()
        # The canonical 09-52 observation is consumed history and must remain
        # byte-identical when a new capture is denied at its readiness gate.
        self.assertTrue(profile.boot_evidence.exists())
        self.assertEqual(hashlib.sha256(profile.boot_evidence.read_bytes()).hexdigest(), existing_boot_sha)

    def test_plan52_boot_command_ignores_hostile_path_and_uses_controlled_environment(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        r = recovery_module()
        profile = r.PLAN52_RECONCILIATION_PROFILE
        with tempfile.TemporaryDirectory(prefix="gw09-plan52-hostile-path-") as temp:
            marker = Path(temp) / "substituted"
            hostile = Path(temp) / "bin"
            hostile.mkdir()
            for name in ("who", "last", "date"):
                executable = hostile / name
                executable.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
                executable.chmod(0o700)
            observed = []
            def no_exec(argv, **kwargs):
                observed.append((argv, kwargs))
                return SimpleNamespace(returncode=0)
            with patch.object(r.subprocess, "run", side_effect=no_exec):
                r._run_plan50_boot_command(r._plan50_boot_argv_by_name(profile)["who"], 1.0,
                    profile=profile)
                with self.assertRaisesRegex(r.RecoveryError, "not-allowlisted"):
                    r._run_plan50_boot_command(["who", "-b"], 1.0, profile=profile)
            self.assertEqual(len(observed), 1)
            argv, kwargs = observed[0]
            self.assertEqual(argv, ["/usr/bin/who", "-b"])
            self.assertEqual(kwargs["env"], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            self.assertFalse(marker.exists())

    def test_plan52_unexpected_cli_exception_is_typed_and_has_no_traceback(self):
        from unittest.mock import patch
        r = recovery_module()
        argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation-eligibility",
            "--reconciliation-profile", "09-52"]
        stderr = io.StringIO()
        with patch.object(sys, "argv", argv), \
             patch.object(r, "verify_plan52_reconciliation_eligibility", side_effect=RuntimeError("secret detail")), \
             redirect_stderr(stderr):
            self.assertEqual(r.main(), 2)
        self.assertEqual(stderr.getvalue().strip(), "recovery: RecoveryError: plan52-internal-failure")
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_plan55_unexpected_cli_exception_is_typed_and_has_no_traceback(self):
        from unittest.mock import patch
        r = recovery_module()
        argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation-eligibility",
            "--reconciliation-profile", "09-55"]
        stderr = io.StringIO()
        with patch.object(sys, "argv", argv), \
             patch.object(r, "verify_plan52_reconciliation_eligibility", side_effect=RuntimeError("secret detail")), \
             redirect_stderr(stderr):
            self.assertEqual(r.main(), 2)
        self.assertEqual(stderr.getvalue().strip(), "recovery: RecoveryError: plan55-internal-failure")
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_plan52_eligibility_authenticates_copied_held_route(self):
        import shutil
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="phase9-private-09-52-fixture-", dir=r.ROOT / "build") as temp:
            fixture_root = Path(temp)
            install = fixture_root / "install"
            install.mkdir(mode=0o700)
            (install / "batches").mkdir(mode=0o700)
            source_batch = r.PRIVATE_INSTALL_ROOT / "batches" / r.PRIVATE_PLAN49_BATCH_ID
            batch_root = install / "batches" / r.PRIVATE_PLAN49_BATCH_ID
            shutil.copytree(source_batch, batch_root, copy_function=shutil.copy2)
            shutil.copy2(r.PRIVATE_INSTALL_ROOT / "route-reservation.json", install / "route-reservation.json")
            ledger = fixture_root / "09-26-BATCH-LEDGER.json"
            shutil.copy2(r.PRIVATE_BATCH_LEDGER, ledger)
            route = r.PrivateRouteContext(install_root=install,
                clearance_path=r.PRIVATE_PLAN49_CLEARANCE, readiness_path=r.PRIVATE_PLAN49_READINESS,
                review_path=r.PRIVATE_PLAN49_SOURCE_REVIEW, ledger_path=ledger, synthetic=True,
                controller_runner=lambda *_args, **_kwargs: None,
                historical_install_root=install, historical_install_identity=r.PRIVATE_INSTALL_ROOT)
            output_root = fixture_root / "profile"
            profile = replace(r.PLAN52_RECONCILIATION_PROFILE, route=route,
                review=output_root / "09-52-REVIEW.md", readiness=output_root / "09-52-READINESS.json",
                reconciliation=output_root / "09-52-RECONCILIATION.json",
                boot_evidence=output_root / "boot-evidence.json", failure_receipt=output_root / "failure-receipt.json",
                review_dir=output_root / "reviews")
            result = r.verify_plan52_reconciliation_eligibility(profile=profile, route=route)
            self.assertEqual(result["status"], "eligible-conditional")
            anchors = r._plan52_historical_anchors(route, batch_root, deadline=time.monotonic()+30,
                profile=profile)
            self.assertTrue(anchors["lease_present"])
            self.assertEqual(len(anchors["execution_roster"]), 22)
            self.assertEqual(anchors["original_digests"]["lease"], r.PRIVATE_PLAN49_LEASE_SHA256)
            self.assertEqual(r.checked_json(install / "route-reservation.json")["state"], "held")

    def test_plan52_cli_lifecycle_and_fail_closed_synthetic_boundaries(self):
        import os
        import shutil
        from datetime import datetime, timedelta
        from types import SimpleNamespace
        from unittest.mock import patch
        r = recovery_module()
        source_lease_before = hashlib.sha256((r.PRIVATE_INSTALL_ROOT / "route-reservation.json").read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory(prefix="phase9-private-09-52-fixture-", dir=r.ROOT / "build") as fixture:
            fixture_root = Path(fixture)
            profile_root = fixture_root / "profile"
            review_dir = profile_root / "reviews"
            profile_root.mkdir(mode=0o700)
            review_dir.mkdir(mode=0o700)
            install = fixture_root / "install"
            install.mkdir(mode=0o700)
            (install / "batches").mkdir(mode=0o700)
            batch_source = r.PRIVATE_INSTALL_ROOT / "batches" / r.PRIVATE_PLAN49_BATCH_ID
            batch_root = install / "batches" / r.PRIVATE_PLAN49_BATCH_ID
            shutil.copytree(batch_source, batch_root, copy_function=shutil.copy2)
            shutil.copy2(r.PRIVATE_INSTALL_ROOT / "route-reservation.json", install / "route-reservation.json")
            ledger = fixture_root / "09-26-BATCH-LEDGER.json"
            shutil.copy2(r.PRIVATE_BATCH_LEDGER, ledger)
            route = r.PrivateRouteContext(install_root=install,
                clearance_path=r.PRIVATE_PLAN49_CLEARANCE, readiness_path=r.PRIVATE_PLAN49_READINESS,
                review_path=r.PRIVATE_PLAN49_SOURCE_REVIEW, ledger_path=ledger, synthetic=True,
                controller_runner=lambda *_args, **_kwargs: None,
                historical_install_root=install, historical_install_identity=r.PRIVATE_INSTALL_ROOT)
            profile = replace(r.PLAN52_RECONCILIATION_PROFILE, route=route,
                review=profile_root / "09-52-REVIEW.md", readiness=profile_root / "09-52-READINESS.json",
                reconciliation=profile_root / "09-52-RECONCILIATION.json",
                boot_evidence=profile_root / "boot-evidence.json", failure_receipt=profile_root / "failure-receipt.json",
                review_dir=review_dir)

            pristine = r.verify_plan52_reconciliation_eligibility(stage="pristine", profile=profile, route=route)
            self.assertEqual(pristine["status"], "eligible-conditional")
            for stage in ("disposition", "saved"):
                absent_boot = r.verify_plan52_reconciliation_eligibility(stage=stage, profile=profile, route=route)
                self.assertFalse(absent_boot["current_boot_observed"])
            def reject_changed_anchor(path, replacement):
                original = path.read_bytes()
                try:
                    path.write_bytes(replacement)
                    path.chmod(0o600)
                    with self.assertRaises(r.RecoveryError):
                        r.verify_plan52_reconciliation_eligibility(stage="pristine", profile=profile, route=route)
                finally:
                    path.write_bytes(original)
                    path.chmod(0o600)
            reject_changed_anchor(batch_root / "request-1.json",
                (batch_root / "request-1.json").read_bytes() + b" ")
            reject_changed_anchor(batch_root / "claims/claim-1.json",
                (batch_root / "claims/claim-1.json").read_bytes() + b" ")
            foreign_lease = json.loads((install / "route-reservation.json").read_bytes())
            foreign_lease["owner"] = "foreign-owner"
            reject_changed_anchor(install / "route-reservation.json",
                json.dumps(foreign_lease, sort_keys=True).encode() + b"\n")
            reject_changed_anchor(ledger, ledger.read_bytes() + b" ")
            with r.private_exact_batch_directory_fds(batch_root, route, profile.batch_id) as (install_fd, _batch_fd):
                with self.assertRaisesRegex(r.RecoveryError, "private-route-reservation-identity"):
                    r._validate_route_reservation_fd(install_fd, profile.batch_id, "0" * 32)
            deadline = time.monotonic() + 60
            commit = r._source_commit(r.ROOT, deadline=deadline)
            source_map = r.source_digests(deadline=deadline)
            source_rows = [{"path": path, "sha256": sha} for path, sha in sorted(source_map.items())]
            source_map_sha = r.digest(json.dumps(source_rows, sort_keys=True, separators=(",", ":")).encode())
            inventory, _ = r._source_inventory(r.ROOT, r.SOURCES, commit, deadline=deadline)
            source_set = r._source_set_sha256(inventory)
            archive_path = r.ROOT / "build/phase9-source-archive" / source_set / "manifest.json"
            if archive_path.exists():
                archive = r.verify_private_source_archive(archive_path, deadline=deadline)
            else:
                archive = r.preserve_private_source_archive(source_commit=commit)
                archive_path = archive["manifest_path"]
            archive_raw = archive_path.read_bytes()
            transcript_path = review_dir / "contract-transcript.txt"
            transcript = "\n".join(f"{name} (__main__.RecoveryContract.{name}) ... ok"
                for name in profile.contract_roster) + \
                f"\n\nRan {len(profile.contract_roster)} tests in 0.1s\n\nOK\n"
            transcript_path.write_text(transcript); transcript_path.chmod(0o600)
            roles = {}
            role_scopes = {"code": "plan52-offline-reconciliation-code",
                "security": "plan52-offline-reconciliation-asvs-l1",
                "coverage": "plan52-offline-reconciliation-coverage"}
            for role, verdict in (("code", "PASS"), ("security", "SECURED"), ("coverage", "PASS")):
                body = ("## Findings\nNone. The isolated Plan 09-52 fixture has no blocking findings.\n\n"
                    "## Evidence\nReviewed exact source bindings, copied held-route anchors, capture chronology, "
                    "durable transaction, pending recovery, and saved verifier. No native activity occurred.\n")
                if role == "coverage":
                    body += "\n" + "\n".join(profile.contract_roster)
                report = ("---\nreview_role: " + role + "\nreview_scope: " + role_scopes[role] +
                    "\nsource_commit: " + commit + "\nsource_map_sha256: " + source_map_sha +
                    "\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
                    ("security_verdict: SECURED\nasvs_level: L1\n" if role == "security" else "") +
                    "---\n\n" + body + "\n")
                report_path = review_dir / f"{role}-review.md"
                report_path.write_text(report); report_path.chmod(0o600)
                roles[role] = {"path": report_path.relative_to(r.ROOT).as_posix(),
                    "sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(), "verdict": verdict}
            eligibility = r.verify_plan52_reconciliation_eligibility(stage="readiness",
                profile=profile, route=route)
            review_envelope = {"schema": f"{profile.schema_prefix}-offline-review.v1", "profile": profile.profile,
                "scope": "capture-and-reconciliation-only", "status": "PASS", "source_commit": commit,
                "source_map": source_rows, "source_map_sha256": source_map_sha,
                "source_archive": {"path": archive_path.relative_to(r.ROOT).as_posix(),
                    "sha256": r.digest(archive_raw)},
                "tests": {"selector": "post-restart-reconciliation-contract", "status": "PASS",
                    "roster": list(profile.contract_roster), "transcript_path": transcript_path.relative_to(r.ROOT).as_posix(),
                    "transcript_sha256": r.digest(transcript.encode()), "skips": 0, "native_calls": 0},
                "roles": roles, "eligibility_sha256": eligibility["eligibility_sha256"],
                "native_activity": "none", "acceptance_eligible": False, "native_hold": "preserved"}
            profile.review.write_text("# Synthetic verifier input\n<!-- PLAN52_REVIEW_JSON_BEGIN -->\n" +
                json.dumps(review_envelope, sort_keys=True) + "\n<!-- PLAN52_REVIEW_JSON_END -->\n")
            profile.review.chmod(0o600)
            original_review = profile.review.read_bytes()
            changed_archive = dict(review_envelope)
            changed_archive["source_archive"] = dict(review_envelope["source_archive"], sha256="0" * 64)
            profile.review.write_text("# Synthetic verifier input\n<!-- PLAN52_REVIEW_JSON_BEGIN -->\n" +
                json.dumps(changed_archive, sort_keys=True) + "\n<!-- PLAN52_REVIEW_JSON_END -->\n")
            profile.review.chmod(0o600)
            with self.assertRaisesRegex(r.RecoveryError, "reconciliation-review-archive-digest"):
                r.verify_plan52_reconciliation_review(profile.review, profile=profile)
            profile.review.write_bytes(original_review)
            profile.review.chmod(0o600)
            review = r.verify_plan52_reconciliation_review(profile.review, profile=profile)
            self.assertEqual(review["status"], "verified")
            readiness = r.write_plan50_reconciliation_readiness(profile.readiness, profile=profile)
            self.assertEqual(readiness["status"], "verified")

            partial_root = fixture_root / "partial-capture"
            partial_review_dir = partial_root / "reviews"
            partial_root.mkdir(mode=0o700)
            partial_review_dir.mkdir(mode=0o700)
            partial_profile = replace(profile, review=partial_root / "09-52-REVIEW.md",
                readiness=partial_root / "09-52-READINESS.json",
                reconciliation=partial_root / "09-52-RECONCILIATION.json",
                boot_evidence=partial_root / "boot-evidence.json",
                failure_receipt=partial_root / "failure-receipt.json", review_dir=partial_review_dir)
            partial_transcript = partial_review_dir / "contract-transcript.txt"
            partial_transcript.write_bytes(transcript_path.read_bytes()); partial_transcript.chmod(0o600)
            partial_roles = {}
            for role in ("code", "security", "coverage"):
                source_report = review_dir / f"{role}-review.md"
                target_report = partial_review_dir / source_report.name
                target_report.write_bytes(source_report.read_bytes()); target_report.chmod(0o600)
                partial_roles[role] = dict(roles[role],
                    path=target_report.relative_to(r.ROOT).as_posix(),
                    sha256=r.digest(target_report.read_bytes()))
            partial_envelope = dict(review_envelope, roles=partial_roles)
            partial_envelope["tests"] = dict(review_envelope["tests"],
                transcript_path=partial_transcript.relative_to(r.ROOT).as_posix(),
                transcript_sha256=r.digest(partial_transcript.read_bytes()))
            partial_profile.review.write_text("# Synthetic verifier input\n<!-- PLAN52_REVIEW_JSON_BEGIN -->\n" +
                json.dumps(partial_envelope, sort_keys=True) + "\n<!-- PLAN52_REVIEW_JSON_END -->\n")
            partial_profile.review.chmod(0o600)
            self.assertEqual(r.verify_plan52_reconciliation_review(partial_profile.review,
                profile=partial_profile)["status"], "verified")
            self.assertEqual(r.write_plan50_reconciliation_readiness(partial_profile.readiness,
                profile=partial_profile)["status"], "verified")
            partial_calls = []
            def partial_command(argv, timeout, *, profile):
                partial_calls.append(argv)
                if len(partial_calls) == 2:
                    raise r.RecoveryError("synthetic second command interruption")
                return b"synthetic partial output\n", b"", 0
            partial_capture_argv = ["retroarch_recovery.py", "--private-route", "--capture-reboot-evidence",
                partial_profile.boot_evidence.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-52"]
            partial_stderr = io.StringIO()
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", partial_profile), \
                 patch.object(r, "_run_plan50_boot_command", side_effect=partial_command), \
                 patch.object(sys, "argv", partial_capture_argv), redirect_stdout(io.StringIO()), redirect_stderr(partial_stderr):
                self.assertEqual(r.main(), 2)
            partial_claim_path = partial_review_dir / "capture-claim.json"
            self.assertTrue(partial_claim_path.exists(), partial_stderr.getvalue())
            partial_claim = json.loads(partial_claim_path.read_bytes())
            self.assertEqual(partial_claim["state"], "consumed-before-first-command")
            self.assertTrue((partial_review_dir / "capture-error.json").is_file())
            self.assertTrue((partial_profile.boot_evidence.parent / "who.stdout").is_file())
            self.assertFalse((partial_profile.boot_evidence.parent / "last_reboot.stdout").exists())
            self.assertFalse(partial_profile.boot_evidence.exists())
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", partial_profile), \
                 patch.object(r, "_run_plan50_boot_command", side_effect=partial_command), \
                 patch.object(sys, "argv", partial_capture_argv), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(r.main(), 2)
            self.assertEqual(len(partial_calls), 2)

            while datetime.now().microsecond > 800_000:
                time.sleep(0.05)
            now = datetime.now().astimezone().replace(microsecond=0)
            boot_minute = (now - timedelta(minutes=3)).replace(second=0)
            boot_text = f"system boot {boot_minute.strftime('%b %d %H:%M')}\n".encode()
            calls = []
            def run(argv, timeout, *, profile):
                calls.append((argv, timeout))
                name = next(key for key, expected in r._plan50_boot_argv_by_name(profile).items() if expected == argv)
                raw = (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode() if name == "date" else boot_text
                return raw, b"", 0
            capture_argv = ["retroarch_recovery.py", "--private-route", "--capture-reboot-evidence",
                profile.boot_evidence.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-52"]
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "_run_plan50_boot_command", side_effect=run), \
                 patch.object(sys, "argv", capture_argv), redirect_stdout(io.StringIO()):
                self.assertEqual(r.main(), 0)
            self.assertEqual(len(calls), 3)
            self.assertTrue(all(0 < timeout <= 10 for _, timeout in calls))
            claim_path = review_dir / "capture-claim.json"
            self.assertEqual(json.loads(claim_path.read_bytes())["state"], "consumed-before-first-command")
            disposition_eligibility = r.verify_plan52_reconciliation_eligibility(
                stage="disposition", profile=profile, route=route)
            self.assertTrue(disposition_eligibility["current_boot_observed"])
            saved_without_disposition = r.verify_plan52_reconciliation_eligibility(
                stage="saved", profile=profile, route=route)
            self.assertFalse(saved_without_disposition["current_boot_observed"])

            chronology_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation-chronology",
                profile.boot_evidence.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-52"]
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(sys, "argv", chronology_argv), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(r.main(), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "chronology-later-than-original-execution")
            original_boot_record = profile.boot_evidence.read_bytes()
            original_boot_stat = profile.boot_evidence.stat()
            original_streams = {name: (profile.boot_evidence.parent / f"{name}.stdout").read_bytes()
                for name in ("who", "last_reboot", "date")}
            original_stream_stats = {name: (profile.boot_evidence.parent / f"{name}.stdout").stat()
                for name in ("who", "last_reboot", "date")}
            anchors_for_bounds = r._plan52_historical_anchors(route, batch_root,
                deadline=time.monotonic()+5, profile=profile)
            latest_bound = datetime.fromtimestamp(
                max(item["latest_possible_ns"] for item in anchors_for_bounds["execution_roster"])/1_000_000_000,
                tz=now.tzinfo)
            def assert_bad_chronology(who_minute, last_minute, date_value, blocker):
                altered = json.loads(original_boot_record)
                stream_values = {"who": f"system boot {who_minute.strftime('%b %d %H:%M')}\n".encode(),
                    "last_reboot": f"system boot {last_minute.strftime('%b %d %H:%M')}\n".encode(),
                    "date": date_value}
                try:
                    for name, raw in stream_values.items():
                        stream_path = profile.boot_evidence.parent / f"{name}.stdout"
                        stream_path.write_bytes(raw); stream_path.chmod(0o600)
                        altered["commands"][name]["stdout_sha256"] = r.digest(raw)
                    profile.boot_evidence.write_text(json.dumps(altered, sort_keys=True) + "\n")
                    profile.boot_evidence.chmod(0o600)
                    result = r.verify_plan50_reboot_chronology(profile.boot_evidence, profile=profile)
                    self.assertEqual(result["status"], "held-unresolved")
                    self.assertEqual(result["blocker"], blocker)
                    self.assertEqual(json.loads((install / "route-reservation.json").read_bytes())["state"], "held")
                finally:
                    profile.boot_evidence.write_bytes(original_boot_record); profile.boot_evidence.chmod(0o600)
                    os.utime(profile.boot_evidence, ns=(original_boot_stat.st_atime_ns,
                        original_boot_stat.st_mtime_ns))
                    for name, raw in original_streams.items():
                        stream_path = profile.boot_evidence.parent / f"{name}.stdout"
                        stream_path.write_bytes(raw); stream_path.chmod(0o600)
                        original_stat = original_stream_stats[name]
                        os.utime(stream_path, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
            assert_bad_chronology(latest_bound-timedelta(days=1), latest_bound-timedelta(days=1),
                (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode(), "boot-too-early")
            overlap_minute = latest_bound.replace(second=0, microsecond=0)
            assert_bad_chronology(overlap_minute, overlap_minute,
                (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode(), "boot-too-early")
            assert_bad_chronology(now+timedelta(minutes=2), now+timedelta(minutes=2),
                (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode(), "boot-malformed")
            assert_bad_chronology(now-timedelta(minutes=5), now-timedelta(minutes=4),
                (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode(), "boot-disagreeing")
            assert_bad_chronology(boot_minute, boot_minute,
                ((now-timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode(),
                "boot-contradictory")

            inputs_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation-inputs",
                batch_root.relative_to(r.ROOT).as_posix(), "--boot-evidence", profile.boot_evidence.relative_to(r.ROOT).as_posix(),
                "--reconciliation-review-path", profile.review.relative_to(r.ROOT).as_posix(),
                "--reconciliation-profile", "09-52"]
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(sys, "argv", inputs_argv), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(r.main(), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "verified")

            reconcile_argv = ["retroarch_recovery.py", "--private-route", "--reconcile-reboot-held-batch",
                batch_root.relative_to(r.ROOT).as_posix(), "--boot-evidence", profile.boot_evidence.relative_to(r.ROOT).as_posix(),
                "--reconciliation-path", profile.reconciliation.relative_to(r.ROOT).as_posix(),
                "--reconciliation-review-path", profile.review.relative_to(r.ROOT).as_posix(),
                "--reconciliation-profile", "09-52"]
            fixture_lease_path = install / "route-reservation.json"
            held_lease_bytes = fixture_lease_path.read_bytes()
            def assert_reconcile_denied(argv=reconcile_argv, *, preexisting_output=False,
                    expected_lease=held_lease_bytes):
                with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                     patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(r.main(), 2)
                self.assertEqual(profile.reconciliation.exists(), preexisting_output)
                self.assertEqual(fixture_lease_path.read_bytes(), expected_lease)
                self.assertEqual(r.checked_json(profile.readiness)["native_hold"], "preserved")
                self.assertEqual(r.checked_json(r.PRIVATE_PLAN49_RESULT)["native_hold"], "preserved")
            def reject_reconcile_mutation(path, changed):
                original = path.read_bytes()
                try:
                    path.write_bytes(changed); path.chmod(0o600)
                    assert_reconcile_denied(expected_lease=changed if path == fixture_lease_path else held_lease_bytes)
                finally:
                    path.write_bytes(original); path.chmod(0o600)
            roster_anchors = r._plan52_historical_anchors(route, batch_root,
                deadline=time.monotonic()+5, profile=profile)
            batch_prefix = batch_root.relative_to(r.ROOT)
            missing_artifact = next(r.ROOT / row["path"] for row in roster_anchors["execution_roster"]
                if Path(row["path"]).is_relative_to(batch_prefix))
            missing_artifact_bytes = missing_artifact.read_bytes()
            try:
                missing_artifact.unlink()
                assert_reconcile_denied()
            finally:
                missing_artifact.write_bytes(missing_artifact_bytes); missing_artifact.chmod(0o600)
            profile.reconciliation.write_bytes(b"{}\n"); profile.reconciliation.chmod(0o600)
            try:
                assert_reconcile_denied(preexisting_output=True)
            finally:
                profile.reconciliation.unlink()
            aliased_argv = list(reconcile_argv)
            aliased_argv[aliased_argv.index("--reconciliation-path") + 1] = \
                profile.boot_evidence.relative_to(r.ROOT).as_posix()
            assert_reconcile_denied(aliased_argv)
            original_readiness = profile.readiness.read_bytes()
            stale_readiness = json.loads(original_readiness)
            stale_readiness["review_sha256"] = "0" * 64
            reject_reconcile_mutation(profile.readiness,
                json.dumps(stale_readiness, sort_keys=True).encode() + b"\n")
            reject_reconcile_mutation(fixture_lease_path, b"{malformed lease\n")
            reject_reconcile_mutation(batch_root / "request-1.json",
                (batch_root / "request-1.json").read_bytes() + b" ")
            reject_reconcile_mutation(batch_root / "claims/claim-1.json",
                (batch_root / "claims/claim-1.json").read_bytes() + b" ")
            bad_archive_review = dict(review_envelope)
            bad_archive_review["source_archive"] = dict(review_envelope["source_archive"], sha256="0" * 64)
            reject_reconcile_mutation(profile.review,
                ("# Synthetic verifier input\n<!-- PLAN52_REVIEW_JSON_BEGIN -->\n" +
                 json.dumps(bad_archive_review, sort_keys=True) + "\n<!-- PLAN52_REVIEW_JSON_END -->\n").encode())
            reject_reconcile_mutation(ledger, ledger.read_bytes() + b" ")
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "append_private_batch_event_preserving_history",
                    side_effect=r.RecoveryError("fixture interruption before ledger append")), \
                 patch.object(sys, "argv", reconcile_argv), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(r.main(), 2)
            pending = r.checked_json(profile.reconciliation)
            self.assertEqual(pending["status"], "release-pending")
            self.assertEqual(json.loads((install / "route-reservation.json").read_bytes())["state"], "held")
            self.assertEqual(r.private_batch_ledger_events(ledger)[-1], pending["evidence"]["prepared_event"])
            saved_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation",
                profile.reconciliation.relative_to(r.ROOT).as_posix(), "--boot-evidence",
                profile.boot_evidence.relative_to(r.ROOT).as_posix(), "--reconciliation-review-path",
                profile.review.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-52"]
            def verify_pending_state(expected_lease):
                eligibility = r.verify_plan52_reconciliation_eligibility(stage="saved", profile=profile, route=route)
                self.assertEqual(eligibility["lease"], expected_lease)
                self.assertTrue(eligibility["current_boot_observed"])
                self.assertEqual(r.verify_plan52_reconciliation_review(profile.review,
                    allow_captured=True, profile=profile)["status"], "verified")
                self.assertEqual(r.verify_plan52_reconciliation_readiness(profile.readiness,
                    allow_captured=True, profile=profile)["status"], "verified")
                inputs = r.verify_plan52_reconciliation_inputs(batch_root, route,
                    boot_evidence_path=profile.boot_evidence, reconciliation_review_path=profile.review,
                    allow_released=True, expected_evidence=pending["evidence"], profile=profile)
                self.assertEqual(inputs["status"], "verified")
                with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                     patch.object(sys, "argv", saved_argv), redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(r.main(), 0)
                self.assertEqual(json.loads(output.getvalue())["status"], "verified-pending")
                return eligibility["eligibility_sha256"]
            held_pending_fingerprint = verify_pending_state("exact-owned-lease-held")
            real_write_replace = r.write_replace
            def interrupt_after_unlink(path, value):
                if path == profile.reconciliation:
                    raise r.RecoveryError("fixture interruption after exact lease unlink")
                return real_write_replace(path, value)
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "write_replace", side_effect=interrupt_after_unlink), \
                 patch.object(sys, "argv", reconcile_argv), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(r.main(), 2)
            pending = r.checked_json(profile.reconciliation)
            self.assertEqual(pending["status"], "release-pending")
            self.assertFalse((install / "route-reservation.json").exists())
            event = r._plan50_reconciliation_event(pending["evidence"], profile)
            self.assertEqual(r.private_batch_ledger_events(ledger)[-1], event)
            original_appended_ledger = ledger.read_bytes()
            parsed_ledger = json.loads(original_appended_ledger)
            for bad_event in ({**event, "status": "mismatched"}, event):
                mutated = dict(parsed_ledger)
                mutated["events"] = list(parsed_ledger["events"]) + [bad_event]
                ledger.write_text(json.dumps(mutated, sort_keys=True) + "\n")
                ledger.chmod(0o600)
                with self.assertRaises(r.RecoveryError):
                    r.verify_plan52_reconciliation_eligibility(stage="saved", profile=profile, route=route)
                self.assertFalse((install / "route-reservation.json").exists())
                self.assertEqual(r.checked_json(profile.reconciliation)["status"], "release-pending")
            ledger.write_bytes(original_appended_ledger)
            ledger.chmod(0o600)
            released_pending_fingerprint = verify_pending_state("exact-owned-lease-released")
            self.assertNotEqual(held_pending_fingerprint, released_pending_fingerprint)
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(sys, "argv", reconcile_argv), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(r.main(), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "reconciled-released")
            with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(sys, "argv", saved_argv), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(r.main(), 0)
            saved = json.loads(output.getvalue())
            self.assertEqual(saved["status"], "verified-released")
            released = r.verify_plan52_reconciliation_eligibility(stage="saved", profile=profile, route=route)
            self.assertEqual(released["lease"], "exact-owned-lease-released")
            self.assertTrue(released["current_boot_observed"])
            self.assertNotEqual(released_pending_fingerprint, released["eligibility_sha256"])
            self.assertEqual(saved["normal_exit"], "unknown")
            self.assertEqual(saved["original_reap"], "unknown")
            self.assertEqual(saved["native_hold"], "preserved")
            original_saved_boot = profile.boot_evidence.read_bytes()
            original_saved_boot_stat = profile.boot_evidence.stat()
            altered_saved_boot = json.loads(original_saved_boot)
            altered_saved_boot["capture_id"] = "b" * 32
            for command in altered_saved_boot["commands"].values():
                command["capture_id"] = "b" * 32
            profile.boot_evidence.write_text(json.dumps(altered_saved_boot, sort_keys=True) + "\n")
            profile.boot_evidence.chmod(0o600)
            try:
                self.assertFalse(r.verify_plan52_reconciliation_eligibility(
                    stage="saved", profile=profile, route=route)["current_boot_observed"])
            finally:
                profile.boot_evidence.write_bytes(original_saved_boot)
                profile.boot_evidence.chmod(0o600)
                os.utime(profile.boot_evidence, ns=(original_saved_boot_stat.st_atime_ns,
                    original_saved_boot_stat.st_mtime_ns))
            real_datetime = r._datetime.datetime
            class AdvancedClock(real_datetime):
                @classmethod
                def now(cls, tz=None):
                    return real_datetime.now(tz) + timedelta(minutes=15)
            with patch.object(r._datetime, "datetime", AdvancedClock):
                saved_record = r.checked_json(profile.reconciliation)
                saved_anchors = r._plan52_historical_anchors(route, batch_root,
                    deadline=time.monotonic()+30, allow_released=True,
                    expected_evidence=saved_record["evidence"], profile=profile)
                saved_review = r.verify_plan52_reconciliation_review(profile.review,
                    allow_captured=True, profile=profile)
                parsed_saved_boot = r._plan50_boot_inputs(profile.boot_evidence, saved_anchors,
                    saved_review, deadline=time.monotonic()+5, profile=profile, saved_verification=True)
                differing_boot_fields = [key for key in parsed_saved_boot
                    if saved_record["evidence"]["boot"].get(key) != parsed_saved_boot.get(key)]
                self.assertEqual(differing_boot_fields, [],
                    "saved boot fields differ: " + ", ".join(differing_boot_fields))
                aged_saved = r.verify_plan52_reconciliation_eligibility(
                    stage="saved", profile=profile, route=route)
                self.assertTrue(aged_saved["current_boot_observed"])
                with patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                     patch.object(sys, "argv", saved_argv), redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(r.main(), 0)
                self.assertEqual(json.loads(output.getvalue())["status"], "verified-released")
                anchors = r._plan52_historical_anchors(route, batch_root, deadline=time.monotonic()+30,
                    allow_released=True, expected_evidence=r.checked_json(profile.reconciliation)["evidence"],
                    profile=profile)
                review_facts = r.verify_plan52_reconciliation_review(profile.review,
                    allow_captured=True, profile=profile)
                with self.assertRaisesRegex(r.RecoveryError, "boot-contradictory"):
                    r._plan50_boot_inputs(profile.boot_evidence, anchors, review_facts,
                        deadline=time.monotonic()+5, profile=profile)
            self.assertEqual(hashlib.sha256((r.PRIVATE_INSTALL_ROOT / "route-reservation.json").read_bytes()).hexdigest(),
                source_lease_before)

    def test_plan52_cli_capture_claims_once_then_checks_full_roster_chronology_mocked_components(self):
        from datetime import datetime, timedelta
        from types import SimpleNamespace
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan52-capture-chain-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            build = root / "build/phase9-private-09-52"
            review_dir = build / "reviews"
            install = root / "build/phase9-private-retroarch"
            batch_root = install / "batches" / r.PLAN52_RECONCILIATION_PROFILE.batch_id
            ledger = phase / "09-26-BATCH-LEDGER.json"
            for path in (root, phase, build, review_dir, install, install/"batches", batch_root, batch_root/"claims"):
                path.mkdir(parents=True, mode=0o700, exist_ok=True)
                path.chmod(0o700)
            profile = replace(r.PLAN52_RECONCILIATION_PROFILE, review=phase / "09-52-REVIEW.md",
                readiness=phase / "09-52-READINESS.json", reconciliation=phase / "09-52-RECONCILIATION.json",
                boot_evidence=build / "boot-evidence.json", failure_receipt=build / "failure-receipt.json",
                review_dir=review_dir)
            now = datetime.now().astimezone().replace(microsecond=0)
            boot_minute = (now - timedelta(minutes=3)).replace(second=0)
            boot_bytes = f"system boot {boot_minute.strftime('%b %d %H:%M')}\n".encode()
            readiness_value = {"schema": "genewhip-phase9-plan52-capture-readiness.v1", "profile": "09-52",
                "status": "ready", "scope": "one-boot-observation-and-conditional-file-reconciliation",
                "review_sha256": "d"*64, "eligibility_sha256": "e"*64, "source_commit": "f"*40,
                "source_map_sha256": "a"*64, "capture_claim_path": profile.review_dir.relative_to(root).as_posix()+"/capture-claim.json",
                "capture_output_path": profile.boot_evidence.relative_to(root).as_posix(),
                "unused_capture_claim": True, "unused_capture_output": True, "native_activity": "none",
                "acceptance_eligible": False, "native_hold": "preserved"}
            profile.readiness.write_text(json.dumps(readiness_value, sort_keys=True, indent=2)+"\n")
            profile.readiness.chmod(0o600)
            readiness_binding = {"readiness_sha256": hashlib.sha256(profile.readiness.read_bytes()).hexdigest(),
                "review_sha256": "d"*64}
            token = "f"*32
            lease_path = install / "route-reservation.json"
            lease_path.write_text(json.dumps({"schema": "genewhip-private-route-reservation.v1",
                "owner": profile.batch_id, "token": token, "state": "held"}, sort_keys=True)+"\n")
            lease_path.chmod(0o600)
            lease_sha = hashlib.sha256(lease_path.read_bytes()).hexdigest()
            request_raw = (json.dumps({"reservation_token": token}, sort_keys=True)+"\n").encode()
            (batch_root/"request-1.json").write_bytes(request_raw); (batch_root/"request-1.json").chmod(0o600)
            prepared = {"event": "prepared", "batch_id": profile.batch_id, "status": "pending",
                "source_sha256": "1"*64, "result_sha256": hashlib.sha256(request_raw).hexdigest(),
                "launch_state": "not_invoked"}
            r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": [prepared]})
            route = r.PrivateRouteContext(install_root=install, clearance_path=phase/"09-48-CLEARANCE.json",
                readiness_path=phase/"09-48-READINESS.json", review_path=phase/"09-48-REVIEW.md", ledger_path=ledger)
            review_facts = {"status": "verified", "review_sha256": "d"*64, "eligibility_sha256": "e"*64,
                "source_commit": "f"*40, "source_map_sha256": "a"*64, "archive_sha256": "b"*64,
                "test_transcript_sha256": "c"*64, "role_report_sha256": {}}
            calls = []
            def eligibility(*, stage, **_kwargs):
                self.assertEqual(stage, "capture")
                return {"eligibility_sha256": "e"*64}
            def run(argv, timeout, *, profile):
                self.assertEqual(profile.profile, "09-52")
                claim = json.loads((review_dir/"capture-claim.json").read_bytes())
                self.assertEqual(claim["state"], "consumed-before-first-command")
                calls.append((argv, timeout))
                out = {"who": boot_bytes, "last_reboot": boot_bytes,
                    "date": (now.strftime("%Y-%m-%dT%H:%M:%S%z")+"\n").encode()}[next(
                        name for name, expected in r._plan50_boot_argv_by_name(profile).items() if expected == argv)]
                return out, b"", 0
            capture_argv = ["retroarch_recovery.py", "--private-route", "--capture-reboot-evidence",
                "build/phase9-private-09-52/boot-evidence.json", "--reconciliation-profile", "09-52"]
            chronology_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation-chronology",
                "build/phase9-private-09-52/boot-evidence.json", "--reconciliation-profile", "09-52"]
            anchors = {"execution_roster": [{"latest_possible_ns": int((boot_minute-timedelta(minutes=1)).timestamp()*1e9),
                    "artifact": f"fixture-{i}"} for i in range(22)],
                "original_digests": {"lease": lease_sha}, "ledger_prefix_sha256": "c"*64,
                "ledger": {"events": [prepared]}, "prepared_event": prepared, "lease_present": True}
            with patch.object(r, "ROOT", root), patch.object(r, "PHASE", phase), \
                 patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "PRIVATE_DISPATCH_CLEARANCE", phase / "09-48-CLEARANCE.json"), \
                 patch.object(r, "PRIVATE_SUCCESSOR_READINESS", phase / "09-48-READINESS.json"), \
                 patch.object(r, "PRIVATE_SUCCESSOR_REVIEW", phase / "09-48-REVIEW.md"), \
                 patch.object(r, "PRIVATE_INSTALL_ROOT", install), \
                 patch.object(r, "PRIVATE_BATCH_LEDGER", ledger), \
                 patch.object(r, "PRIVATE_PLAN49_LEASE_SHA256", lease_sha), \
                 patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_review", return_value=review_facts), \
                 patch.object(r, "verify_plan52_reconciliation_eligibility", side_effect=eligibility), \
                 patch.object(r, "_run_plan50_boot_command", side_effect=run), \
                 patch.object(sys, "argv", capture_argv), redirect_stdout(io.StringIO()):
                self.assertEqual(r.main(), 0)
            self.assertEqual([item[0] for item in calls], list(r._plan50_boot_argv_by_name(profile).values()))
            self.assertTrue(all(0 < timeout <= 10 for _, timeout in calls))
            saved = json.loads(profile.boot_evidence.read_bytes())
            self.assertEqual(saved["schema"], "genewhip-phase9-plan52-boot-evidence.v1")
            claim = json.loads((review_dir/"capture-claim.json").read_bytes())
            self.assertEqual(claim["eligibility_sha256"], "e"*64)
            stderr = io.StringIO()
            with patch.object(r, "ROOT", root), patch.object(r, "PHASE", phase), \
                 patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "PRIVATE_DISPATCH_CLEARANCE", phase / "09-48-CLEARANCE.json"), \
                 patch.object(r, "PRIVATE_SUCCESSOR_READINESS", phase / "09-48-READINESS.json"), \
                 patch.object(r, "PRIVATE_SUCCESSOR_REVIEW", phase / "09-48-REVIEW.md"), \
                 patch.object(r, "PRIVATE_INSTALL_ROOT", install), \
                 patch.object(r, "PRIVATE_BATCH_LEDGER", ledger), \
                 patch.object(r, "PRIVATE_PLAN49_LEASE_SHA256", lease_sha), \
                 patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_review", return_value=review_facts), \
                 patch.object(r, "verify_plan52_reconciliation_eligibility", side_effect=eligibility), \
                 patch.object(r, "_run_plan50_boot_command", side_effect=run), \
                 patch.object(sys, "argv", capture_argv), redirect_stderr(stderr):
                self.assertEqual(r.main(), 2)
            self.assertIn("capture-already-consumed", stderr.getvalue())
            self.assertEqual(len(calls), 3)
            with patch.object(r, "ROOT", root), patch.object(r, "PHASE", phase), \
                 patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "PRIVATE_DISPATCH_CLEARANCE", phase / "09-48-CLEARANCE.json"), \
                 patch.object(r, "PRIVATE_SUCCESSOR_READINESS", phase / "09-48-READINESS.json"), \
                 patch.object(r, "PRIVATE_SUCCESSOR_REVIEW", phase / "09-48-REVIEW.md"), \
                 patch.object(r, "PRIVATE_INSTALL_ROOT", install), \
                 patch.object(r, "PRIVATE_BATCH_LEDGER", ledger), \
                 patch.object(r, "PRIVATE_PLAN49_LEASE_SHA256", lease_sha), \
                 patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_review", return_value=review_facts), \
                 patch.object(r, "verify_plan52_reconciliation_eligibility", side_effect=eligibility), \
                 patch.object(r, "_plan52_historical_anchors", return_value=anchors), \
                 patch.object(sys, "argv", chronology_argv), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(r.main(), 0)
            chronology = json.loads(output.getvalue())
            self.assertEqual(chronology["status"], "chronology-later-than-original-execution")
            self.assertEqual(chronology["latest_original_execution_ns"],
                max(row["latest_possible_ns"] for row in anchors["execution_roster"]))

            def anchor_snapshot(*_args, **_kwargs):
                current = dict(anchors)
                current["lease_present"] = lease_path.exists()
                return current
            def run_cli(argv):
                output, errors = io.StringIO(), io.StringIO()
                with patch.object(r, "ROOT", root), patch.object(r, "PHASE", phase), \
                     patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                     patch.object(r, "PRIVATE_DISPATCH_CLEARANCE", phase/"09-48-CLEARANCE.json"), \
                     patch.object(r, "PRIVATE_SUCCESSOR_READINESS", phase/"09-48-READINESS.json"), \
                     patch.object(r, "PRIVATE_SUCCESSOR_REVIEW", phase/"09-48-REVIEW.md"), \
                     patch.object(r, "PRIVATE_INSTALL_ROOT", install), \
                     patch.object(r, "PRIVATE_BATCH_LEDGER", ledger), \
                     patch.object(r, "PRIVATE_PLAN49_LEASE_SHA256", lease_sha), \
                     patch.object(r, "private_route_context", return_value=route), \
                     patch.object(r, "verify_plan50_reconciliation_review", return_value=review_facts), \
                     patch.object(r, "verify_plan52_reconciliation_eligibility", side_effect=eligibility), \
                     patch.object(r, "_plan52_historical_anchors", side_effect=anchor_snapshot), \
                     redirect_stdout(output), redirect_stderr(errors):
                    status = r.main(argv)
                return status, output.getvalue(), errors.getvalue()
            rel = lambda path: path.relative_to(root).as_posix()
            inputs_argv = ["--private-route", "--verify-reboot-reconciliation-inputs", rel(batch_root),
                "--boot-evidence", rel(profile.boot_evidence), "--reconciliation-review-path", rel(profile.review),
                "--reconciliation-profile", "09-52"]
            status, stdout, stderr = run_cli(inputs_argv)
            self.assertEqual(status, 0, stderr)
            verified_inputs = json.loads(stdout)
            self.assertEqual(verified_inputs["status"], "verified")
            self.assertEqual(len(verified_inputs["execution_roster"]), 22)
            self.assertEqual(verified_inputs["boot"]["terminal_resolution"], "terminated-by-host-reboot")
            reconcile_argv = ["--private-route", "--reconcile-reboot-held-batch", rel(batch_root),
                "--boot-evidence", rel(profile.boot_evidence), "--reconciliation-path", rel(profile.reconciliation),
                "--reconciliation-review-path", rel(profile.review), "--reconciliation-profile", "09-52"]
            with patch.object(r, "_release_route_reservation_fd",
                    side_effect=r.RecoveryError("synthetic-release-interruption")):
                status, _, stderr = run_cli(reconcile_argv)
            self.assertEqual(status, 2, stderr)
            self.assertTrue(profile.reconciliation.exists(), stderr)
            pending = r.checked_json(profile.reconciliation)
            self.assertEqual(pending["status"], "release-pending")
            self.assertTrue(lease_path.exists())
            verify_argv = ["--private-route", "--verify-reboot-reconciliation", rel(profile.reconciliation),
                "--boot-evidence", rel(profile.boot_evidence), "--reconciliation-review-path", rel(profile.review),
                "--reconciliation-profile", "09-52"]
            status, stdout, stderr = run_cli(verify_argv)
            self.assertEqual(status, 0, stderr)
            self.assertEqual(json.loads(stdout)["status"], "verified-pending")
            self.assertTrue(lease_path.exists())
            status, stdout, stderr = run_cli(reconcile_argv)
            self.assertEqual(status, 0, stderr)
            self.assertEqual(json.loads(stdout)["status"], "reconciled-released")
            self.assertFalse(lease_path.exists())
            status, stdout, stderr = run_cli(verify_argv)
            self.assertEqual(status, 0, stderr)
            saved_disposition = json.loads(stdout)
            self.assertEqual(saved_disposition["status"], "verified-released")
            self.assertEqual(saved_disposition["normal_exit"], "unknown")
            self.assertEqual(saved_disposition["original_reap"], "unknown")
            self.assertFalse(saved_disposition["acceptance_eligible"])
            self.assertEqual(saved_disposition["native_hold"], "preserved")

    def test_plan55_cli_lifecycle_uses_spent_52_predecessor_and_saves_exact_release(self):
        """Run the complete 09-55 CLI path over a copied predecessor graph and lease."""
        import os
        import shutil
        from datetime import datetime, timedelta
        from unittest.mock import patch
        r = recovery_module()
        canonical_lease = (r.PRIVATE_INSTALL_ROOT / "route-reservation.json").read_bytes()
        canonical_ledger = r.PRIVATE_BATCH_LEDGER.read_bytes()
        canonical_capture = (r.ROOT / "build/phase9-private-09-52/boot-evidence.json").read_bytes()
        with tempfile.TemporaryDirectory(prefix="phase9-private-09-55-fixture-", dir=r.ROOT / "build") as temp:
            root = Path(temp)
            profile_root = Path(tempfile.mkdtemp(prefix=".09-55-fixture-", dir=r.PHASE))
            self.addCleanup(lambda: (shutil.rmtree(profile_root, ignore_errors=True),
                self.assertFalse(profile_root.exists(), "temporary 09-55 profile artifacts remained")))
            review_dir = root / "reviews"; review_dir.mkdir(mode=0o700)
            install = root / "install"; install.mkdir(mode=0o700); (install / "batches").mkdir(mode=0o700)
            batch_root = install / "batches" / r.PRIVATE_PLAN49_BATCH_ID
            shutil.copytree(r.PRIVATE_INSTALL_ROOT / "batches" / r.PRIVATE_PLAN49_BATCH_ID,
                batch_root, copy_function=shutil.copy2)
            shutil.copy2(r.PRIVATE_INSTALL_ROOT / "route-reservation.json", install / "route-reservation.json")
            ledger = root / "09-26-BATCH-LEDGER.json"; shutil.copy2(r.PRIVATE_BATCH_LEDGER, ledger)
            route = r.PrivateRouteContext(install_root=install, clearance_path=r.PRIVATE_PLAN49_CLEARANCE,
                readiness_path=r.PRIVATE_PLAN49_READINESS, review_path=r.PRIVATE_PLAN49_SOURCE_REVIEW,
                ledger_path=ledger, synthetic=True, controller_runner=lambda *_a, **_k: None,
                historical_install_root=install, historical_install_identity=r.PRIVATE_INSTALL_ROOT)
            profile = replace(r.PLAN55_RECONCILIATION_PROFILE, route=route,
                review=profile_root / "09-55-REVIEW.md", readiness=profile_root / "09-55-READINESS.json",
                reconciliation=profile_root / "09-55-RECONCILIATION.json",
                boot_evidence=root / "boot-evidence.json", failure_receipt=root / "failure-receipt.json",
                review_dir=review_dir)
            def cli(argv, *, stdout=None, stderr=None):
                captured_stdout = stdout or io.StringIO()
                captured_stderr = stderr or io.StringIO()
                with patch.object(r, "PLAN55_RECONCILIATION_PROFILE", profile), \
                     patch.object(sys, "argv", ["retroarch_recovery.py", *argv]), \
                     redirect_stdout(captured_stdout), redirect_stderr(captured_stderr):
                    status = r.main()
                cli.last_stdout = captured_stdout.getvalue()
                cli.last_stderr = captured_stderr.getvalue()
                return status
            def successful_stage(stage):
                started = time.monotonic()
                status = cli(["--private-route", "--cleanup-profile-consistency", "--reconciliation-profile",
                    "09-55", "--stage", stage, "--timeout-seconds", "5"])
                self.assertEqual(status, 0, cli.last_stderr)
                self.assertLessEqual(time.monotonic() - started, 5, f"{stage} consistency gate exceeded five seconds")
                value = json.loads(cli.last_stdout)
                self.assertEqual((value.get("status"), value.get("profile"), value.get("stage")),
                    ("eligible-conditional", "09-55", stage))
                return value
            def reject_stage(stage, expected):
                status = cli(["--private-route", "--cleanup-profile-consistency", "--reconciliation-profile",
                    "09-55", "--stage", stage, "--timeout-seconds", "5"])
                self.assertEqual(status, 2)
                self.assertIn(expected, cli.last_stderr)
            # The stage gate must reject missing current review/readiness and a foreign profile.
            successful_stage("pristine")
            profile.failure_receipt.write_text("unexpected pristine output\n"); profile.failure_receipt.chmod(0o600)
            reject_stage("pristine", "plan52-output-preexisting")
            profile.failure_receipt.unlink()
            self.assertEqual(cli(["--private-route", "--cleanup-profile-consistency", "--reconciliation-profile",
                "09-55", "--stage", "capture", "--timeout-seconds", "5"]), 2)
            foreign = replace(profile, profile="09-52", schema_prefix="genewhip-phase9-plan52")
            with patch.object(r, "PLAN55_RECONCILIATION_PROFILE", foreign), \
                 patch.object(sys, "argv", ["retroarch_recovery.py", "--private-route", "--cleanup-profile-consistency",
                    "--reconciliation-profile", "09-55", "--stage", "consumed", "--timeout-seconds", "5"]), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(r.main(), 2)
            deadline = time.monotonic() + 60
            commit = r._source_commit(r.ROOT, deadline=deadline)
            source_map = r.source_digests(deadline=deadline)
            rows = [{"path": k, "sha256": v} for k, v in sorted(source_map.items())]
            map_sha = r.digest(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode())
            inventory, _ = r._source_inventory(r.ROOT, r.SOURCES, commit, deadline=deadline)
            archive_path = r.ROOT / "build/phase9-source-archive" / r._source_set_sha256(inventory) / "manifest.json"
            if archive_path.exists():
                r.verify_private_source_archive(archive_path, deadline=deadline)
            else:
                archive = r.preserve_private_source_archive(source_commit=commit)
                archive_path = archive["manifest_path"]
            transcript = "\n".join(f"{name} (__main__.RecoveryContract.{name}) ... ok" for name in profile.contract_roster)
            transcript += f"\n\nRan {len(profile.contract_roster)} tests in 0.1s\n\nOK\n"
            transcript_path = review_dir / "contract-transcript.txt"
            transcript_path.write_text(transcript); transcript_path.chmod(0o600)
            roles = {}; scopes = {"code": "plan55-offline-reconciliation-code",
                "security": "plan55-offline-reconciliation-asvs-l1", "coverage": "plan55-offline-reconciliation-coverage"}
            for role, verdict in (("code", "PASS"), ("security", "SECURED"), ("coverage", "PASS")):
                body = "## Findings\nNone. Isolated 09-55 CLI lifecycle completed without native activity.\n"
                if role == "coverage": body += "\n" + "\n".join(profile.contract_roster)
                raw = ("---\nreview_role: " + role + "\nreview_scope: " + scopes[role] + "\nsource_commit: " +
                    commit + "\nsource_map_sha256: " + map_sha + "\nverdict: PASS\nhigh: 0\ncritical: 0\n"+
                    "native_activity: none\n" + ("security_verdict: SECURED\nasvs_level: L1\n" if role == "security" else "")+
                    "---\n\n" + body + "\n").encode()
                path = review_dir / f"{role}-review.md"; path.write_bytes(raw); path.chmod(0o600)
                roles[role] = {"path": path.relative_to(r.ROOT).as_posix(), "sha256": r.digest(raw), "verdict": verdict}
            successful_stage("review")
            unexpected_review = review_dir / "capture-error.json"
            unexpected_review.write_text("unexpected review-stage output\n"); unexpected_review.chmod(0o600)
            reject_stage("review", "plan52-review-directory-contents-invalid")
            unexpected_review.unlink()
            eligibility = r.verify_plan52_reconciliation_eligibility(stage="readiness", profile=profile, route=route)
            # Eligibility must be content-bound. A same-content copy with a new inode
            # has to project the identical spent-predecessor row, so a backup/restore
            # or volume migration cannot invalidate a valid readiness.
            spent = r._plan55_historical_anchors(route, profile,
                deadline=time.monotonic() + 30)["plan55_spent_predecessors"]
            self.assertTrue(spent)
            for row in spent:
                self.assertNotIn("device", row)
                self.assertNotIn("inode", row)
            original = r.ROOT / spent[0]["path"]
            copied = root / "copied-spent-predecessor.bin"
            shutil.copy2(original, copied)
            self.assertNotEqual(original.stat().st_ino, copied.stat().st_ino)
            projected = {"sha256": r.digest(copied.read_bytes()), "size": copied.stat().st_size,
                "mode": stat.S_IMODE(copied.stat().st_mode), "uid": copied.stat().st_uid,
                "links": copied.stat().st_nlink}
            self.assertEqual({k: v for k, v in spent[0].items() if k != "path"}, projected)
            envelope = {"schema": f"{profile.schema_prefix}-offline-review.v1", "profile": profile.profile,
                "scope": "capture-and-reconciliation-only", "status": "PASS", "source_commit": commit,
                "source_map": rows, "source_map_sha256": map_sha,
                "source_archive": {"path": archive_path.relative_to(r.ROOT).as_posix(), "sha256": r.digest(archive_path.read_bytes())},
                "tests": {"selector": "fresh-reboot-cleanup-contract", "status": "PASS",
                    "roster": list(profile.contract_roster), "transcript_path": transcript_path.relative_to(r.ROOT).as_posix(),
                    "transcript_sha256": r.digest(transcript.encode()), "skips": 0, "native_calls": 0},
                "roles": roles, "eligibility_sha256": eligibility["eligibility_sha256"],
                "native_activity": "none", "acceptance_eligible": False, "native_hold": "preserved"}
            self.assertEqual(envelope["tests"]["selector"], "fresh-reboot-cleanup-contract")
            profile.review.write_text("# Synthetic fixture\n<!-- PLAN55_REVIEW_JSON_BEGIN -->\n"+
                json.dumps(envelope, sort_keys=True)+"\n<!-- PLAN55_REVIEW_JSON_END -->\n"); profile.review.chmod(0o600)
            self.assertEqual(r.verify_plan52_reconciliation_review(profile.review, profile=profile)["status"], "verified")
            profile.boot_evidence.write_text("unexpected readiness-stage output\n"); profile.boot_evidence.chmod(0o600)
            self.assertEqual(cli(["--private-route", "--cleanup-profile-consistency", "--reconciliation-profile",
                "09-55", "--stage", "readiness", "--timeout-seconds", "5"]), 2)
            self.assertIn("plan52-output-preexisting", cli.last_stderr)
            profile.boot_evidence.unlink()
            successful_stage("readiness")
            self.assertEqual(r.write_plan50_reconciliation_readiness(profile.readiness, profile=profile)["status"], "verified")
            self.assertEqual(cli(["--private-route", "--verify-reconciliation-review",
                profile.review.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-55"]), 0)
            self.assertEqual(cli(["--private-route", "--verify-reconciliation-readiness",
                profile.readiness.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-55"]), 0)
            self.assertEqual(cli(["--private-route", "--cleanup-profile-consistency", "--reconciliation-profile",
                "09-55", "--stage", "consumed", "--timeout-seconds", "5"]), 2)
            profile.failure_receipt.write_text("unexpected capture-stage output\n"); profile.failure_receipt.chmod(0o600)
            reject_stage("capture", "plan52-output-preexisting")
            profile.failure_receipt.unlink()
            successful_stage("capture")
            now = datetime.now().astimezone().replace(microsecond=0)
            boot_minute = (now - timedelta(minutes=3)).replace(second=0)
            boot_text = f"system boot {boot_minute.strftime('%b %d %H:%M')}\n".encode()
            boot_calls = []
            def fake_boot(argv, timeout, *, profile):
                boot_calls.append(argv)
                name = next(k for k, expected in r._plan50_boot_argv_by_name(profile).items() if expected == argv)
                return ((now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode() if name == "date" else boot_text), b"", 0
            capture = ["--private-route", "--capture-reboot-evidence", profile.boot_evidence.relative_to(r.ROOT).as_posix(),
                "--reconciliation-profile", "09-55"]
            with patch.object(r, "_run_plan50_boot_command", side_effect=fake_boot):
                self.assertEqual(cli(capture), 0, cli.last_stderr)
                captured_boot = profile.boot_evidence.read_bytes()
                captured_claim_path = review_dir / "capture-claim.json"
                captured_claim = captured_claim_path.read_bytes()
                calls_before_repeat = len(boot_calls)
                self.assertEqual(cli(capture), 2)
                self.assertIn("plan55-capture-already-consumed", cli.last_stderr)
                self.assertEqual(len(boot_calls), calls_before_repeat,
                    "spent capture retry must fail before invoking a boot adapter")
                self.assertEqual(profile.boot_evidence.read_bytes(), captured_boot)
                self.assertEqual(captured_claim_path.read_bytes(), captured_claim)
            completed_boot_evidence = profile.boot_evidence.with_suffix(".completed")
            profile.boot_evidence.rename(completed_boot_evidence)
            self.assertEqual(cli(["--private-route", "--cleanup-profile-consistency", "--reconciliation-profile",
                "09-55", "--stage", "capture", "--timeout-seconds", "5"]), 2)
            self.assertIn("plan55-capture-already-consumed", cli.last_stderr)
            self.assertTrue((review_dir / "capture-claim.json").is_file())
            self.assertFalse(profile.boot_evidence.exists())
            completed_boot_evidence.rename(profile.boot_evidence)
            profile.failure_receipt.write_text("unexpected consumed-stage output\n"); profile.failure_receipt.chmod(0o600)
            reject_stage("consumed", "plan52-output-preexisting")
            profile.failure_receipt.unlink()
            successful_stage("consumed")
            chronology = ["--private-route", "--verify-reboot-reconciliation-chronology",
                profile.boot_evidence.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-55"]
            self.assertEqual(cli(chronology), 0)
            reconcile = ["--private-route", "--reconcile-reboot-held-batch",
                batch_root.relative_to(r.ROOT).as_posix(), "--boot-evidence", profile.boot_evidence.relative_to(r.ROOT).as_posix(),
                "--reconciliation-path", profile.reconciliation.relative_to(r.ROOT).as_posix(),
                "--reconciliation-review-path", profile.review.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-55"]
            with patch.object(r, "append_private_batch_event_preserving_history",
                    side_effect=r.RecoveryError("fixture pending interruption")):
                self.assertEqual(cli(reconcile), 2)
            self.assertEqual(r.checked_json(profile.reconciliation)["status"], "release-pending")
            profile.failure_receipt.write_text("unexpected pending-stage output\n"); profile.failure_receipt.chmod(0o600)
            reject_stage("pending", "plan52-output-preexisting")
            profile.failure_receipt.unlink()
            successful_stage("pending")
            self.assertEqual(cli(reconcile), 0)
            saved = ["--private-route", "--verify-reboot-reconciliation", profile.reconciliation.relative_to(r.ROOT).as_posix(),
                "--boot-evidence", profile.boot_evidence.relative_to(r.ROOT).as_posix(), "--reconciliation-review-path",
                profile.review.relative_to(r.ROOT).as_posix(), "--reconciliation-profile", "09-55"]
            self.assertEqual(cli(saved), 0); self.assertEqual(cli(saved), 0)
            saved_contract = json.loads(cli.last_stdout)
            expected_saved_contract = {"status": "verified-released", "reservation": "released-exact-owned-lease",
                "terminal_resolution": "terminated-by-host-reboot", "normal_exit": "unknown",
                "original_reap": "unknown", "acceptance_eligible": False, "native_hold": "preserved"}
            self.assertEqual({key: saved_contract.get(key) for key in expected_saved_contract}, expected_saved_contract)
            unexpected_saved = review_dir / "unexpected-saved.json"
            unexpected_saved.write_text("unexpected saved-stage output\n"); unexpected_saved.chmod(0o600)
            reject_stage("saved", "plan52-review-directory-contents-invalid")
            unexpected_saved.unlink()
            successful_stage("saved")
            # A 09-53-style consumer accepts only this exact saved cleanup contract.
            consumer = r.verify_plan50_reconciliation(profile.reconciliation, profile.boot_evidence,
                profile.review, route, profile=profile)
            self.assertEqual({key: consumer.get(key) for key in expected_saved_contract}, expected_saved_contract)
            saved_record = r.checked_json(profile.reconciliation)
            self.assertEqual((saved_record["status"], saved_record["lease_disposition"],
                saved_record["terminal_resolution"], saved_record["normal_exit"], saved_record["original_reap"],
                saved_record["native_hold"], saved_record["acceptance_eligible"]),
                ("reconciled-released", "verified-released", "terminated-by-host-reboot", "unknown", "unknown",
                 "preserved", False))
            # Simulate process restart by importing a fresh verifier module and advancing wall time.
            resume_snapshots = {path: (path.read_bytes(), path.stat().st_mtime_ns)
                for path in (profile.review, profile.readiness)}
            readiness_value = json.loads(resume_snapshots[profile.readiness][0])
            self.assertFalse(any(any(marker in key.lower() for marker in ("ttl", "expire", "acknowledg"))
                for key in readiness_value))
            resumed = recovery_module()
            resumed_route = resumed.PrivateRouteContext(install_root=install,
                clearance_path=resumed.PRIVATE_PLAN49_CLEARANCE, readiness_path=resumed.PRIVATE_PLAN49_READINESS,
                review_path=resumed.PRIVATE_PLAN49_SOURCE_REVIEW, ledger_path=ledger, synthetic=True,
                controller_runner=lambda *_a, **_k: None, historical_install_root=install,
                historical_install_identity=resumed.PRIVATE_INSTALL_ROOT)
            resumed_profile = replace(resumed.PLAN55_RECONCILIATION_PROFILE, route=resumed_route,
                review=profile.review, readiness=profile.readiness, reconciliation=profile.reconciliation,
                boot_evidence=profile.boot_evidence, failure_receipt=profile.failure_receipt, review_dir=review_dir)
            real_datetime = resumed._datetime.datetime
            class RestartedClock(real_datetime):
                @classmethod
                def now(cls, tz=None):
                    return real_datetime.now(tz) + timedelta(minutes=15)
            with patch.object(resumed._datetime, "datetime", RestartedClock):
                resumed_readiness = resumed.verify_plan52_reconciliation_readiness(resumed_profile.readiness,
                    timeout_seconds=60, allow_captured=True, profile=resumed_profile,
                    deadline=time.monotonic()+60)
                self.assertEqual(resumed_readiness["status"], "verified")
                resumed_saved = resumed.verify_plan50_reconciliation(resumed_profile.reconciliation,
                    resumed_profile.boot_evidence, resumed_profile.review, resumed_route, profile=resumed_profile)
                self.assertEqual({key: resumed_saved.get(key) for key in expected_saved_contract},
                    expected_saved_contract)
            self.assertEqual({path: (path.read_bytes(), path.stat().st_mtime_ns) for path in resume_snapshots},
                resume_snapshots)
            self.assertEqual(r.checked_json(r.PRIVATE_INSTALL_ROOT / "route-reservation.json"),
                json.loads(canonical_lease))
            self.assertEqual(r.PRIVATE_BATCH_LEDGER.read_bytes(), canonical_ledger)
            self.assertEqual((r.ROOT / "build/phase9-private-09-52/boot-evidence.json").read_bytes(), canonical_capture)

    def test_plan52_chronology_requires_strictly_later_boot(self):
        from datetime import datetime, timedelta
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan52-boot-") as temp:
            root = Path(temp) / "project"
            evidence_dir = root / "build/phase9-private-09-52"
            evidence_dir.mkdir(parents=True, mode=0o700)
            evidence_dir.chmod(0o700)
            original_root = r.ROOT
            r.ROOT = root
            profile = replace(r.PLAN52_RECONCILIATION_PROFILE, boot_evidence=evidence_dir / "boot-evidence.json")
            try:
                now = datetime.now().astimezone().replace(microsecond=0)
                boot_minute = (now - timedelta(minutes=3)).replace(second=0)
                boot_text = f"system boot {boot_minute.strftime('%b %d %H:%M')}\n".encode()
                date_text = (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode()
                capture_id = "a" * 32
                commands = {}
                values = {name: (boot_text if name != "date" else date_text, argv)
                    for name, argv in r._plan50_boot_argv_by_name(profile).items()}
                for name, (stdout, argv) in values.items():
                    row = {"argv": argv, "returncode": 0, "capture_id": capture_id,
                        "started_at": (now-timedelta(seconds=5)).isoformat(timespec="seconds"),
                        "finished_at": (now-timedelta(seconds=4)).isoformat(timespec="seconds")}
                    for stream, raw in (("stdout", stdout), ("stderr", b"")):
                        path = evidence_dir / f"{name}.{stream}"
                        path.write_bytes(raw); path.chmod(0o600)
                        row[stream+"_path"] = path.relative_to(root).as_posix()
                        row[stream+"_sha256"] = hashlib.sha256(raw).hexdigest()
                    commands[name] = row
                record = {"schema": "genewhip-phase9-plan52-boot-evidence.v1", "capture_id": capture_id,
                    "capture_time": now.isoformat(timespec="seconds"), "commands": commands}
                profile.boot_evidence.write_text(json.dumps(record, sort_keys=True)+"\n")
                profile.boot_evidence.chmod(0o600)
                latest = int((boot_minute-timedelta(seconds=1)).timestamp()*1_000_000_000)
                anchors = {"execution_roster": [{"latest_possible_ns": latest}], "original_digests": {},
                    "ledger_prefix_sha256": "b"*64, "ledger": {"events": [{}]}, "prepared_event": {}}
                review = {"review_sha256": "c"*64, "source_commit": "d"*40,
                    "source_map_sha256": "e"*64, "archive_sha256": "f"*64,
                    "test_transcript_sha256": "1"*64, "role_report_sha256": {}}
                passed = r._plan50_boot_inputs(profile.boot_evidence, anchors, review,
                    deadline=time.monotonic()+5, profile=profile)
                self.assertEqual(passed["terminal_resolution"], "terminated-by-host-reboot")
                self.assertEqual(passed["original_reap"], "unknown")
                anchors["execution_roster"][0]["latest_possible_ns"] = int(boot_minute.timestamp()*1_000_000_000)
                with self.assertRaisesRegex(r.RecoveryError, "boot-too-early"):
                    r._plan50_boot_inputs(profile.boot_evidence, anchors, review,
                        deadline=time.monotonic()+5, profile=profile)
            finally:
                r.ROOT = original_root

    def test_plan52_cli_release_and_saved_verifier_preserve_hold_and_unknowns(self):
        import os
        r = recovery_module()
        profile = r.PLAN52_RECONCILIATION_PROFILE
        from unittest.mock import patch
        with tempfile.TemporaryDirectory(prefix="gw09-plan52-transaction-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            install = root / "build/phase9-private-retroarch"
            batch_id = profile.batch_id
            batch = install / "batches" / batch_id
            for directory in (phase, install, install / "batches", batch, batch / "claims"):
                directory.mkdir(parents=True, mode=0o700, exist_ok=True)
                directory.chmod(0o700)
            profile = replace(profile, review=phase / "09-52-REVIEW.md",
                readiness=phase / "09-52-READINESS.json", reconciliation=phase / "09-52-RECONCILIATION.json",
                boot_evidence=root / "build/phase9-private-09-52/boot-evidence.json",
                failure_receipt=root / "build/phase9-private-09-52/failure-receipt.json",
                review_dir=root / "build/phase9-private-09-52/reviews")
            profile.review_dir.mkdir(parents=True, mode=0o700)
            profile.review_dir.chmod(0o700)
            ledger = phase / "09-26-BATCH-LEDGER.json"
            token = "f" * 32
            lease_path = install / "route-reservation.json"
            lease = {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                "token": token, "state": "held"}
            lease_path.write_text(json.dumps(lease, sort_keys=True) + "\n")
            lease_path.chmod(0o600)
            lease_sha = hashlib.sha256(lease_path.read_bytes()).hexdigest()
            (batch / "request-1.json").write_text(json.dumps({"reservation_token": token}, sort_keys=True) + "\n")
            (batch / "request-1.json").chmod(0o600)
            prepared = {"event": "prepared", "batch_id": batch_id, "status": "pending",
                "source_sha256": "1" * 64, "result_sha256": "2" * 64, "launch_state": "not_invoked"}
            r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": [prepared]})
            route = r.PrivateRouteContext(install_root=install, clearance_path=phase/"09-48-CLEARANCE.json",
                readiness_path=phase/"09-48-READINESS.json", review_path=phase/"09-48-REVIEW.md", ledger_path=ledger)
            evidence = {"schema": "genewhip-phase9-plan52-reconciliation-inputs.v1", "status": "verified",
                "batch_id": batch_id, "outcome": "no-go", "lease_present": True, "reservation_sha256": lease_sha,
                "request_sha256": "2"*64, "claim_sha256": "3"*64, "result_sha256": "4"*64,
                "batches_sha256": "5"*64, "source_archive_sha256": "6"*64, "review_sha256": "7"*64,
                "boot_sha256": "8"*64, "source_map_sha256": "9"*64, "ledger_prefix_sha256": "a"*64,
                "prepared_event": prepared, "ledger_prefix_event_count": 0, "execution_roster_sha256": "b"*64,
                "execution_roster": [], "test_transcript_sha256": "c"*64, "role_report_sha256": {},
                "terminal_resolution": "terminated-by-host-reboot", "original_normal_exit": "unknown",
                "original_reap": "unknown", "original_app_child_identity": "unknown",
                "original_app_child_activity": "unknown", "acceptance_eligible": False, "native_hold": "preserved"}
            def inputs(*_args, **_kwargs):
                current = dict(evidence)
                current["lease_present"] = lease_path.exists()
                return current
            reconcile_argv = ["retroarch_recovery.py", "--private-route", "--reconcile-reboot-held-batch",
                "build/phase9-private-retroarch/batches/" + batch_id, "--boot-evidence",
                "build/phase9-private-09-52/boot-evidence.json", "--reconciliation-path",
                ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-RECONCILIATION.json",
                "--reconciliation-review-path",
                ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-REVIEW.md",
                "--reconciliation-profile", "09-52"]
            verify_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation",
                ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-RECONCILIATION.json",
                "--boot-evidence", "build/phase9-private-09-52/boot-evidence.json",
                "--reconciliation-review-path",
                ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-REVIEW.md",
                "--reconciliation-profile", "09-52"]
            saved_output = io.StringIO()
            with patch.object(r, "ROOT", root), patch.object(r, "PHASE", phase), \
                 patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "PRIVATE_INSTALL_ROOT", install), \
                 patch.object(r, "PRIVATE_BATCH_LEDGER", ledger), \
                 patch.object(r, "PRIVATE_PLAN49_LEASE_SHA256", lease_sha), \
                 patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan52_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", reconcile_argv), redirect_stdout(io.StringIO()):
                self.assertEqual(r.main(), 0)
                value = r.checked_json(profile.reconciliation)
                self.assertEqual(value["status"], "reconciled-released")
                self.assertFalse(lease_path.exists())
                self.assertEqual(value["native_hold"], "preserved")
                self.assertFalse(value["acceptance_eligible"])
                self.assertEqual(value["normal_exit"], "unknown")
                self.assertEqual(value["original_reap"], "unknown")
            with patch.object(r, "ROOT", root), patch.object(r, "PHASE", phase), \
                 patch.object(r, "PLAN52_RECONCILIATION_PROFILE", profile), \
                 patch.object(r, "PRIVATE_INSTALL_ROOT", install), \
                 patch.object(r, "PRIVATE_BATCH_LEDGER", ledger), \
                 patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan52_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", verify_argv), redirect_stdout(saved_output):
                self.assertEqual(r.main(), 0)
                saved = json.loads(saved_output.getvalue())
                self.assertEqual(saved["status"], "verified-released")
                self.assertEqual(saved["normal_exit"], "unknown")
                self.assertEqual(saved["original_reap"], "unknown")

    def _plan50_actual_evidence_fingerprint(self, r):
        """Hash only retained 09-48/49/50 inputs and one-shot outputs, read-only."""
        route = r._plan50_historical_route_context()
        anchors = r._plan50_historical_anchors(route,
            r.PRIVATE_INSTALL_ROOT / "batches" / r.PRIVATE_PLAN50_BATCH_ID,
            deadline=time.monotonic() + 60)
        paths = [r.PRIVATE_INSTALL_ROOT / "route-reservation.json", r.PRIVATE_BATCH_LEDGER,
            r.PRIVATE_PLAN49_RESULT, r.PRIVATE_PLAN49_BATCHES, r.PRIVATE_PLAN49_CLEARANCE,
            r.PRIVATE_PLAN49_READINESS, r.PRIVATE_PLAN49_SOURCE_REVIEW, r.PRIVATE_PLAN49_REPAIR,
            r.PRIVATE_PLAN49_RECONCILIATION, r.PRIVATE_PLAN50_RECONCILIATION_REVIEW,
            r.PRIVATE_PLAN50_RECONCILIATION_READINESS, r.PRIVATE_PLAN50_RECONCILIATION,
            r.PRIVATE_PLAN50_BOOT_EVIDENCE, r.PRIVATE_PLAN50_FAILURE_RECEIPT,
            r.PRIVATE_PLAN50_REVIEW_DIR / "capture-claim.json",
            r.PRIVATE_PLAN50_REVIEW_DIR / "contract-transcript.txt",
            r.PRIVATE_PLAN50_REVIEW_DIR / "code-review.md",
            r.PRIVATE_PLAN50_REVIEW_DIR / "security-review.md",
            r.PRIVATE_PLAN50_REVIEW_DIR / "coverage-review.md"]
        paths.extend(r.PRIVATE_PLAN50_BOOT_EVIDENCE.parent / name for name in (
            "who.stdout", "who.stderr", "last_reboot.stdout", "last_reboot.stderr", "date.stdout", "date.stderr"))
        paths.extend(ROOT / row["path"] for row in anchors["execution_roster"])
        paths.extend((r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, r.PRIVATE_PLAN49_BOOT_EVIDENCE,
            r.PRIVATE_PLAN49_FAILURE_RECEIPT, r.PHASE / "09-49-SUMMARY.md"))
        clearance = json.loads(r.PRIVATE_PLAN49_CLEARANCE.read_bytes())
        archive = clearance["source_archive"]
        archive_manifest = ROOT / archive["path"]
        paths.append(archive_manifest)
        manifest = json.loads(archive_manifest.read_bytes())
        paths.extend(archive_manifest.parent / row["path"] for row in manifest["files"])
        paths.extend(ROOT / row["path"] for row in clearance["source_map"])
        return {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in paths if os.path.lexists(path)}

    @contextlib.contextmanager
    def _plan50_forbid_canonical_writers(self, r):
        """Admission-only tests may read pinned history but may not call any writer."""
        from unittest.mock import patch
        with contextlib.ExitStack() as stack:
            for name in ("write_bytes_exclusive", "write_exclusive", "_write_private_exclusive",
                         "_write_plan50_capture_file", "write_replace"):
                stack.enter_context(patch.object(r, name,
                    side_effect=AssertionError("canonical or profile writer called")))
            yield

    @contextlib.contextmanager
    def _plan50_fresh_output_profile(self, r, temp):
        """Give production readers a complete retained input graph and fresh, owned outputs."""
        profile = Path(temp) / "phase9-private-09-50"
        review_dir = profile / "reviews"
        profile.mkdir(mode=0o700)
        patches = contextlib.ExitStack()
        from unittest.mock import patch
        for name, value in {
            "PRIVATE_PLAN50_RECONCILIATION_REVIEW": Path(temp) / "09-50-REVIEW.md",
            "PRIVATE_PLAN50_RECONCILIATION_READINESS": Path(temp) / "09-50-READINESS.json",
            "PRIVATE_PLAN50_RECONCILIATION": Path(temp) / "09-50-RECONCILIATION.json",
            "PRIVATE_PLAN50_BOOT_EVIDENCE": profile / "boot-evidence.json",
            "PRIVATE_PLAN50_FAILURE_RECEIPT": profile / "failure-receipt.json",
            "PRIVATE_PLAN50_REVIEW_DIR": review_dir,
        }.items():
            patches.enter_context(patch.object(r, name, value))
        try:
            yield profile
        finally:
            patches.close()

    def test_plan50_eligibility_is_file_only_and_preserves_exact_held_route(self):
        from unittest.mock import patch
        r = recovery_module()
        lease = r.PRIVATE_INSTALL_ROOT / "route-reservation.json"
        ledger = r.PRIVATE_BATCH_LEDGER
        actual_before = self._plan50_actual_evidence_fingerprint(r)
        with tempfile.TemporaryDirectory(prefix="plan50-fresh-profile-", dir=r.PHASE) as temp:
            with self._plan50_forbid_canonical_writers(r), self._plan50_fresh_output_profile(r, temp):
                stdout = io.StringIO()
                with patch.object(r.subprocess, "run", side_effect=AssertionError("native-command-forbidden")), \
                     redirect_stdout(stdout):
                    status = r.main(["--private-route", "--verify-reboot-reconciliation-eligibility",
                        "--reconciliation-profile", "09-50"])
                self.assertEqual(status, 0)
                verdict = json.loads(stdout.getvalue())
                self.assertEqual(verdict["status"], "eligible-conditional")
                self.assertEqual(verdict["profile"], "09-50")
                self.assertEqual(verdict["old_boot_disposition"], "boot-too-early")
                self.assertFalse(verdict["current_boot_observed"])
                self.assertFalse(verdict["acceptance_eligible"])
                self.assertFalse(os.path.lexists(Path(temp) / "09-50-REVIEW.md"))
        self.assertEqual(actual_before, self._plan50_actual_evidence_fingerprint(r))

    def test_plan50_capture_gate_stops_before_native_command_without_review(self):
        from unittest.mock import patch
        r = recovery_module()
        actual_before = self._plan50_actual_evidence_fingerprint(r)
        with tempfile.TemporaryDirectory(prefix="plan50-fresh-capture-", dir=r.PHASE) as temp:
            with self._plan50_forbid_canonical_writers(r), self._plan50_fresh_output_profile(r, temp) as profile:
                stderr = io.StringIO()
                output = profile / "boot-evidence.json"
                claim = profile / "reviews/capture-claim.json"
                with patch.object(r.subprocess, "run", side_effect=AssertionError("native-command-forbidden")), \
                     redirect_stderr(stderr):
                    status = r.main(["--private-route", "--capture-reboot-evidence", str(output),
                        "--reconciliation-profile", "09-50"])
                self.assertEqual(status, 2)
                self.assertIn("plan50-", stderr.getvalue())
                self.assertFalse(os.path.lexists(output))
                self.assertFalse(os.path.lexists(claim))
        self.assertEqual(actual_before, self._plan50_actual_evidence_fingerprint(r))

    def test_plan50_capture_consumes_one_reviewed_claim_and_only_three_commands(self):
        from datetime import datetime, timedelta
        from types import SimpleNamespace
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan50-capture-") as temp:
            root = Path(temp) / "project"
            root.mkdir(mode=0o700)
            output = root / "build/phase9-private-09-50/boot-evidence.json"
            review_dir = root / "build/phase9-private-09-50/reviews"
            readiness_path = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-READINESS.json"
            readiness = {"readiness_sha256": "a"*64, "review_sha256": "b"*64}
            eligibility = {"eligibility_sha256": "c"*64}
            r.ROOT = root
            r.PHASE = readiness_path.parent
            r.PRIVATE_PLAN50_BOOT_EVIDENCE = output
            r.PRIVATE_PLAN50_REVIEW_DIR = review_dir
            r.PRIVATE_PLAN50_RECONCILIATION_READINESS = readiness_path
            r.PRIVATE_PLAN50_RECONCILIATION_REVIEW = readiness_path.with_name("09-50-REVIEW.md")
            review = {"status": "verified", "review_sha256": readiness["review_sha256"],
                "eligibility_sha256": eligibility["eligibility_sha256"], "source_commit": "d"*40,
                "source_map_sha256": "e"*64, "acceptance_eligible": False, "native_hold": "preserved"}
            readiness_record = {"schema": "genewhip-phase9-plan50-capture-readiness.v1", "profile": "09-50",
                "status": "ready", "scope": "one-boot-observation-and-conditional-file-reconciliation",
                "review_sha256": review["review_sha256"], "eligibility_sha256": review["eligibility_sha256"],
                "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
                "capture_claim_path": "build/phase9-private-09-50/reviews/capture-claim.json",
                "capture_output_path": "build/phase9-private-09-50/boot-evidence.json",
                "unused_capture_claim": True, "unused_capture_output": True, "native_activity": "none",
                "acceptance_eligible": False, "native_hold": "preserved"}
            readiness_path.parent.mkdir(parents=True, mode=0o700)
            readiness_path.write_text(json.dumps(readiness_record, sort_keys=True) + "\n")
            readiness_path.chmod(0o600)
            now = datetime.now().astimezone().replace(microsecond=0)
            boot = (now - timedelta(minutes=2)).strftime("system boot %b %d %H:%M\n")
            calls = []
            def run(argv, **kwargs):
                calls.append((argv, kwargs))
                stdout = {"who": boot.encode(), "last": (boot + "later line\n").encode(),
                    "date": (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode()}[argv[0]]
                kwargs["stdout"].write(stdout)
                kwargs["stderr"].write(b"")
                return SimpleNamespace(returncode=0)
            def eligible(**kwargs):
                if os.path.lexists(review_dir / "capture-claim.json"):
                    r._plan50_validate_review_directory(kwargs["allow_outputs"])
                return eligibility
            with patch.object(r, "verify_plan50_reconciliation_review", return_value=review), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility", side_effect=eligible), \
                 patch.object(r.subprocess, "run", side_effect=run):
                result = r.capture_plan50_reboot_evidence(output)
            self.assertEqual(result["status"], "captured")
            self.assertEqual([call[0] for call in calls], [["who", "-b"], ["last", "reboot"],
                ["date", "+%Y-%m-%dT%H:%M:%S%z"]])
            self.assertTrue(all(0 < call[1]["timeout"] <= 10 for call in calls))
            self.assertEqual(len(calls), 3)
            saved = json.loads(output.read_text())
            self.assertEqual(saved["schema"], "genewhip-phase9-plan50-boot-evidence.v1")
            self.assertEqual((root / saved["commands"]["last_reboot"]["stdout_path"]).read_bytes(), boot.encode())
            claim = json.loads((review_dir / "capture-claim.json").read_text())
            self.assertEqual(claim["state"], "consumed-before-first-command")

    def test_plan50_failed_capture_keeps_error_out_of_canonical_held_receipt(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan50-capture-failure-") as temp:
            root = Path(temp) / "project"
            root.mkdir(mode=0o700)
            output = root / "build/phase9-private-09-50/boot-evidence.json"
            review_dir = root / "build/phase9-private-09-50/reviews"
            r.ROOT = root
            r.PRIVATE_PLAN50_BOOT_EVIDENCE = output
            r.PRIVATE_PLAN50_REVIEW_DIR = review_dir
            r.PRIVATE_PLAN50_RECONCILIATION_READINESS = root / "09-50-READINESS.json"
            r.PRIVATE_PLAN50_FAILURE_RECEIPT = root / "build/phase9-private-09-50/failure-receipt.json"
            calls = []
            def malformed_date(argv, **kwargs):
                calls.append(argv)
                value = {"who": b"system boot Nov 14 00:00\n", "last": b"reboot time Nov 14 00:00\n",
                    "date": b"not a timestamp\n"}[argv[0]]
                kwargs["stdout"].write(value)
                kwargs["stderr"].write(b"")
                return SimpleNamespace(returncode=0)
            with patch.object(r, "verify_plan50_reconciliation_readiness",
                    return_value={"readiness_sha256": "a"*64, "review_sha256": "b"*64}), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility",
                    return_value={"eligibility_sha256": "c"*64}), \
                 patch.object(r.subprocess, "run", side_effect=malformed_date):
                with self.assertRaisesRegex(r.RecoveryError, "reboot-date-output-unparseable"):
                    r.capture_plan50_reboot_evidence(output)
            self.assertEqual(calls, [["who", "-b"], ["last", "reboot"],
                ["date", "+%Y-%m-%dT%H:%M:%S%z"]])
            self.assertTrue((review_dir / "capture-claim.json").exists())
            error_path = review_dir / "capture-error.json"
            self.assertTrue(error_path.exists())
            self.assertEqual(json.loads(error_path.read_text())["schema"],
                "genewhip-phase9-plan50-capture-failure.v1")
            self.assertTrue((root / "build/phase9-private-09-50/who.stdout").exists())
            self.assertTrue((root / "build/phase9-private-09-50/last_reboot.stdout").exists())
            self.assertFalse(r.PRIVATE_PLAN50_FAILURE_RECEIPT.exists())
            with patch.object(r, "verify_plan50_reconciliation_readiness",
                    return_value={"readiness_sha256": "a"*64, "review_sha256": "b"*64}), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility",
                    return_value={"eligibility_sha256": "c"*64}):
                with self.assertRaisesRegex(r.RecoveryError, "plan50-capture-already-consumed"):
                    r.capture_plan50_reboot_evidence(output)

    def test_plan50_capture_rejects_symlinked_build_parent_before_claim_or_command(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan50-symlink-") as temp:
            root = Path(temp) / "project"
            outside = Path(temp) / "outside"
            root.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            (root / "build").symlink_to(outside, target_is_directory=True)
            output = root / "build/phase9-private-09-50/boot-evidence.json"
            review_dir = root / "build/phase9-private-09-50/reviews"
            r.ROOT = root
            r.PHASE = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            r.PRIVATE_PLAN50_BOOT_EVIDENCE = output
            r.PRIVATE_PLAN50_REVIEW_DIR = review_dir
            r.PRIVATE_PLAN50_RECONCILIATION_READINESS = r.PHASE / "09-50-READINESS.json"
            r.PRIVATE_PLAN50_FAILURE_RECEIPT = root / "build/phase9-private-09-50/failure-receipt.json"
            calls = []
            with patch.object(r, "verify_plan50_reconciliation_readiness",
                    return_value={"readiness_sha256": "a"*64, "review_sha256": "b"*64}), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility",
                    return_value={"eligibility_sha256": "c"*64}), \
                 patch.object(r.subprocess, "run", side_effect=lambda *args, **kwargs: calls.append(args)):
                with self.assertRaises(OSError):
                    r.capture_plan50_reboot_evidence(output)
            self.assertEqual(calls, [])
            self.assertFalse((outside / "phase9-private-09-50/reviews/capture-claim.json").exists())

    def test_plan50_aggregate_capture_deadline_stops_before_retry(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan50-deadline-") as temp:
            root = Path(temp) / "project"
            root.mkdir(mode=0o700)
            output = root / "build/phase9-private-09-50/boot-evidence.json"
            review_dir = root / "build/phase9-private-09-50/reviews"
            readiness_path = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-READINESS.json"
            r.ROOT = root
            r.PHASE = readiness_path.parent
            r.PRIVATE_PLAN50_BOOT_EVIDENCE = output
            r.PRIVATE_PLAN50_REVIEW_DIR = review_dir
            r.PRIVATE_PLAN50_RECONCILIATION_READINESS = readiness_path
            r.PRIVATE_PLAN50_FAILURE_RECEIPT = root / "build/phase9-private-09-50/failure-receipt.json"
            clock = [100.0]
            r.time = SimpleNamespace(monotonic=lambda: clock[0])
            calls = []
            def slow_first_command(argv, timeout):
                calls.append((argv, timeout))
                clock[0] = 136.0
                return b"system boot Nov 14 00:00\n", b"", 0
            with patch.object(r, "verify_plan50_reconciliation_readiness",
                    return_value={"readiness_sha256": "a"*64, "review_sha256": "b"*64}), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility",
                    return_value={"eligibility_sha256": "c"*64}), \
                 patch.object(r, "_run_plan50_boot_command", side_effect=slow_first_command):
                with self.assertRaises(r.RecoveryError):
                    r.capture_plan50_reboot_evidence(output)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], ["who", "-b"])
            self.assertLessEqual(calls[0][1], 10)
            self.assertTrue((review_dir / "capture-claim.json").exists())
            self.assertFalse((review_dir / "capture-error.json").exists())
            self.assertFalse(output.exists())
            def oversized_output(argv, **kwargs):
                kwargs["stdout"].write(b"x" * (70 * 1024))
                kwargs["stderr"].write(b"y" * (70 * 1024))
                self.assertTrue(callable(kwargs["preexec_fn"]))
                return SimpleNamespace(returncode=0)
            with patch.object(r.subprocess, "run", side_effect=oversized_output):
                stdout, stderr, code = r._run_plan50_boot_command(["who", "-b"], 1.0)
            self.assertEqual((len(stdout), len(stderr), code), (64 * 1024, 64 * 1024, 0))

    def test_plan50_readiness_is_written_from_review_and_bound_to_unused_capture(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan50-readiness-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            phase.mkdir(parents=True, mode=0o700)
            profile = root / "build/phase9-private-09-50"
            values = {"ROOT": root, "PHASE": phase,
                "PRIVATE_PLAN50_RECONCILIATION": phase / "09-50-RECONCILIATION.json",
                "PRIVATE_PLAN50_RECONCILIATION_READINESS": phase / "09-50-READINESS.json",
                "PRIVATE_PLAN50_RECONCILIATION_REVIEW": phase / "09-50-REVIEW.md",
                "PRIVATE_PLAN50_BOOT_EVIDENCE": profile / "boot-evidence.json",
                "PRIVATE_PLAN50_FAILURE_RECEIPT": profile / "failure-receipt.json",
                "PRIVATE_PLAN50_REVIEW_DIR": profile / "reviews"}
            review = {"status": "verified", "review_sha256": "a"*64, "eligibility_sha256": "b"*64,
                "source_commit": "c"*40, "source_map_sha256": "d"*64, "acceptance_eligible": False,
                "native_hold": "preserved"}
            with patch.multiple(r, **values), \
                 patch.object(r, "verify_plan50_reconciliation_review", return_value=review), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility", return_value={"eligibility_sha256": "b"*64}):
                verdict = r.write_plan50_reconciliation_readiness(r.PRIVATE_PLAN50_RECONCILIATION_READINESS)
                self.assertEqual(verdict["status"], "verified")
                self.assertFalse(verdict["acceptance_eligible"])
                self.assertEqual(verdict["native_hold"], "preserved")
                record = json.loads(r.PRIVATE_PLAN50_RECONCILIATION_READINESS.read_text())
                self.assertTrue(record["unused_capture_claim"])
                self.assertTrue(record["unused_capture_output"])
                self.assertEqual(record["scope"], "one-boot-observation-and-conditional-file-reconciliation")
                with self.assertRaisesRegex(r.RecoveryError, "plan50-readiness-output-invalid-or-exists"):
                    r.write_plan50_reconciliation_readiness(r.PRIVATE_PLAN50_RECONCILIATION_READINESS)

    def test_plan49_historical_anchors_are_exact_and_read_only(self):
        r = recovery_module()
        route = r.PrivateRouteContext(install_root=r.PRIVATE_INSTALL_ROOT,
            clearance_path=r.PRIVATE_PLAN49_CLEARANCE, readiness_path=r.PRIVATE_PLAN49_READINESS,
            review_path=r.PRIVATE_PLAN49_SOURCE_REVIEW, ledger_path=r.PRIVATE_BATCH_LEDGER)
        route.validate()
        paths = (r.PRIVATE_PLAN49_RESULT, r.PRIVATE_PLAN49_BATCHES, r.PRIVATE_PLAN49_CLEARANCE,
            r.PRIVATE_PLAN49_READINESS, r.PRIVATE_PLAN49_SOURCE_REVIEW, r.PRIVATE_PLAN49_REPAIR,
            r.PRIVATE_INSTALL_ROOT / "route-reservation.json", route.ledger_path)
        before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
        facts = r._plan49_historical_anchors(route,
            r.PRIVATE_INSTALL_ROOT / "batches" / r.PRIVATE_PLAN49_BATCH_ID,
            deadline=time.monotonic() + 30)
        self.assertEqual(facts["timeout"]["claim_state"], "consumed")
        self.assertEqual(facts["lease"]["state"], "held")
        self.assertEqual(facts["result"]["activity"]["normal_exit"], "unknown")
        self.assertEqual(len(facts["execution_roster"]), 22)
        self.assertEqual(before, {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths})

    def test_plan49_reconciliation_review_selector_rejects_historical_review_path(self):
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), "--private-route",
            "--verify-reconciliation-review", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-REVIEW.md"],
            cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("plan49-review-path-invalid", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_plan49_cli_release_and_saved_verifier_preserve_hold_and_unknowns(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan49-transaction-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            install = root / "build/phase9-private-retroarch"
            batch_id = "9c8da2997f894f0ea2f2f6fe9e356095"
            batch_root = install / "batches" / batch_id
            for directory in (phase, install, install / "batches", batch_root, batch_root / "claims"):
                directory.mkdir(parents=True, mode=0o700, exist_ok=True)
                directory.chmod(0o700)
            values = {"ROOT": root, "PHASE": phase, "PRIVATE_INSTALL_ROOT": install,
                "PRIVATE_BATCH_LEDGER": phase / "09-26-BATCH-LEDGER.json",
                "PRIVATE_PLAN49_BATCH_ID": batch_id,
                "PRIVATE_PLAN49_RECONCILIATION": phase / "09-49-RECONCILIATION.json",
                "PRIVATE_PLAN49_RECONCILIATION_REVIEW": phase / "09-49-REVIEW.md",
                "PRIVATE_PLAN49_CLEARANCE": phase / "09-48-CLEARANCE.json",
                "PRIVATE_PLAN49_READINESS": phase / "09-48-READINESS.json",
                "PRIVATE_PLAN49_SOURCE_REVIEW": phase / "09-48-REVIEW.md"}
            for key, value in values.items():
                setattr(r, key, value)
            token = "f" * 32
            lease = {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                "token": token, "state": "held"}
            (install / "route-reservation.json").write_text(json.dumps(lease, sort_keys=True) + "\n")
            (install / "route-reservation.json").chmod(0o600)
            lease_sha = hashlib.sha256((install / "route-reservation.json").read_bytes()).hexdigest()
            r.PRIVATE_PLAN49_LEASE_SHA256 = lease_sha
            request = {"reservation_token": token}
            (batch_root / "request-1.json").write_text(json.dumps(request, sort_keys=True) + "\n")
            (batch_root / "request-1.json").chmod(0o600)
            prepared = {"event": "prepared", "batch_id": batch_id, "status": "pending",
                "source_sha256": "1" * 64, "result_sha256": "5cadd87aa9d4d606a9b7de71db836e589be49daf260f7b78a0f5cfdc4c9da1dd",
                "launch_state": "not_invoked"}
            ledger = {"schema": "phase9-private-route-batch-ledger.v1", "events": [prepared]}
            r.write_exclusive(r.PRIVATE_BATCH_LEDGER, ledger)
            evidence = {"schema": "genewhip-phase9-plan49-reconciliation-inputs.v1", "status": "verified",
                "batch_id": batch_id, "outcome": "no-go", "lease_present": True,
                "reservation_sha256": lease_sha, "request_sha256": "5cadd87aa9d4d606a9b7de71db836e589be49daf260f7b78a0f5cfdc4c9da1dd",
                "claim_sha256": "6" * 64, "result_sha256": "b" * 64, "batches_sha256": "c" * 64,
                "source_archive_sha256": "a" * 64, "review_sha256": "d" * 64, "boot_sha256": "8" * 64,
                "source_map_sha256": "7" * 64, "ledger_prefix_sha256": "9" * 64,
                "prepared_event": prepared, "ledger_prefix_event_count": 0,
                "execution_roster_sha256": "2" * 64, "execution_roster": [],
                "test_transcript_sha256": "3" * 64, "role_report_sha256": {},
                "terminal_resolution": "terminated-by-host-reboot", "original_normal_exit": "unknown",
                "original_reap": "unknown", "original_app_child_identity": "unknown",
                "original_app_child_activity": "unknown", "acceptance_eligible": False,
                "native_hold": "preserved"}
            route = r.PrivateRouteContext(install_root=install, clearance_path=phase / "09-48-CLEARANCE.json",
                readiness_path=phase / "09-48-READINESS.json", review_path=phase / "09-48-REVIEW.md",
                ledger_path=r.PRIVATE_BATCH_LEDGER)
            def inputs(*_args, **kwargs):
                current = dict(evidence)
                current["lease_present"] = (install / "route-reservation.json").exists()
                return current
            test_argv = ["retroarch_recovery.py", "--private-route", "--reconcile-reboot-held-batch",
                str(batch_root), "--boot-evidence", "build/phase9-private-09-49/boot-evidence.json",
                "--reconciliation-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-49-RECONCILIATION.json",
                "--reconciliation-review-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-49-REVIEW.md",
                "--timeout-seconds", "60"]
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan49_reconciliation_inputs", side_effect=inputs), \
                 patch.object(r, "_release_route_reservation_fd", side_effect=r.RecoveryError("synthetic release interruption")), \
                 patch.object(sys, "argv", test_argv):
                self.assertEqual(r.main(), 2)
            record = r.checked_json(r.PRIVATE_PLAN49_RECONCILIATION)
            self.assertEqual(record["status"], "release-pending")
            self.assertFalse(record["acceptance_eligible"])
            self.assertEqual(record["native_hold"], "preserved")
            self.assertEqual(record["normal_exit"], "unknown")
            self.assertEqual(record["original_reap"], "unknown")
            self.assertTrue((install / "route-reservation.json").exists())
            final_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation",
                ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-49-RECONCILIATION.json",
                "--boot-evidence", "build/phase9-private-09-49/boot-evidence.json",
                "--reconciliation-review-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-49-REVIEW.md",
                "--timeout-seconds", "60"]
            with patch.object(r, "verify_plan49_reconciliation_inputs", side_effect=inputs):
                pending = r.verify_plan49_reconciliation(r.PRIVATE_PLAN49_RECONCILIATION,
                    root / "build/phase9-private-09-49/boot-evidence.json",
                    r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, route)
            self.assertEqual(pending["status"], "verified-pending")
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan49_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", test_argv):
                self.assertEqual(r.main(), 0)
            self.assertFalse((install / "route-reservation.json").exists())
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan49_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", final_argv):
                self.assertEqual(r.main(), 0)

    def test_plan50_cli_release_and_saved_verifier_preserve_hold_and_unknowns(self):
        from unittest.mock import patch
        r = recovery_module()
        selectors = (
            ["--verify-reboot-reconciliation-inputs", "build/phase9-private-retroarch/batches/9c8da2997f894f0ea2f2f6fe9e356095"],
            ["--reconcile-reboot-held-batch", "build/phase9-private-retroarch/batches/9c8da2997f894f0ea2f2f6fe9e356095",
             "--reconciliation-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-RECONCILIATION.json"],
            ["--verify-reboot-reconciliation", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-RECONCILIATION.json"])
        for selector in selectors:
            argv = ["retroarch_recovery.py", "--private-route", *selector, "--boot-evidence",
                "build/phase9-private-09-50/boot-evidence.json", "--reconciliation-profile", "09-50"]
            stderr = io.StringIO()
            with patch.object(sys, "argv", argv), redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
                r.main()
            self.assertEqual(raised.exception.code, 2)
            self.assertIn("09-50 transaction selectors require --reconciliation-review-path", stderr.getvalue())
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self._plan50_cli_release_and_saved_verifier_preserve_hold_and_unknowns()

    def _plan50_cli_release_and_saved_verifier_preserve_hold_and_unknowns(self):
        from datetime import datetime, timedelta
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan50-transaction-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            install = root / "build/phase9-private-retroarch"
            batch_id = "9c8da2997f894f0ea2f2f6fe9e356095"
            batch_root = install / "batches" / batch_id
            for directory in (phase, install, install / "batches", batch_root, batch_root / "claims"):
                directory.mkdir(parents=True, mode=0o700, exist_ok=True)
                directory.chmod(0o700)
            values = {"ROOT": root, "PHASE": phase, "PRIVATE_INSTALL_ROOT": install,
                "PRIVATE_BATCH_LEDGER": phase / "09-26-BATCH-LEDGER.json",
                "PRIVATE_PLAN50_BATCH_ID": batch_id,
                "PRIVATE_PLAN50_RECONCILIATION": phase / "09-50-RECONCILIATION.json",
                "PRIVATE_PLAN50_RECONCILIATION_REVIEW": phase / "09-50-REVIEW.md",
                "PRIVATE_PLAN50_RECONCILIATION_READINESS": phase / "09-50-READINESS.json",
                "PRIVATE_PLAN50_BOOT_EVIDENCE": root / "build/phase9-private-09-50/boot-evidence.json",
                "PRIVATE_PLAN50_REVIEW_DIR": root / "build/phase9-private-09-50/reviews",
                "PRIVATE_PLAN50_FAILURE_RECEIPT": root / "build/phase9-private-09-50/failure-receipt.json",
                "PRIVATE_PLAN50_CLEARANCE": phase / "09-48-CLEARANCE.json",
                "PRIVATE_PLAN50_READINESS": phase / "09-48-READINESS.json",
                "PRIVATE_PLAN50_SOURCE_REVIEW": phase / "09-48-REVIEW.md"}
            for key, value in values.items():
                setattr(r, key, value)
            token = "f" * 32
            lease = {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                "token": token, "state": "held"}
            (install / "route-reservation.json").write_text(json.dumps(lease, sort_keys=True) + "\n")
            (install / "route-reservation.json").chmod(0o600)
            lease_sha = hashlib.sha256((install / "route-reservation.json").read_bytes()).hexdigest()
            r.PRIVATE_PLAN50_LEASE_SHA256 = lease_sha
            r.PRIVATE_PLAN49_LEASE_SHA256 = lease_sha
            request = {"reservation_token": token}
            (batch_root / "request-1.json").write_text(json.dumps(request, sort_keys=True) + "\n")
            (batch_root / "request-1.json").chmod(0o600)
            prepared = {"event": "prepared", "batch_id": batch_id, "status": "pending",
                "source_sha256": "1" * 64, "result_sha256": "5cadd87aa9d4d606a9b7de71db836e589be49daf260f7b78a0f5cfdc4c9da1dd",
                "launch_state": "not_invoked"}
            ledger = {"schema": "phase9-private-route-batch-ledger.v1", "events": [prepared]}
            r.write_exclusive(r.PRIVATE_BATCH_LEDGER, ledger)
            evidence = {"schema": "genewhip-phase9-plan50-reconciliation-inputs.v1", "status": "verified",
                "batch_id": batch_id, "outcome": "no-go", "lease_present": True,
                "reservation_sha256": lease_sha, "request_sha256": "5cadd87aa9d4d606a9b7de71db836e589be49daf260f7b78a0f5cfdc4c9da1dd",
                "claim_sha256": "6" * 64, "result_sha256": "b" * 64, "batches_sha256": "c" * 64,
                "source_archive_sha256": "a" * 64, "review_sha256": "d" * 64, "boot_sha256": "8" * 64,
                "source_map_sha256": "7" * 64, "ledger_prefix_sha256": "9" * 64,
                "prepared_event": prepared, "ledger_prefix_event_count": 0,
                "execution_roster_sha256": "2" * 64, "execution_roster": [],
                "test_transcript_sha256": "3" * 64, "role_report_sha256": {},
                "terminal_resolution": "terminated-by-host-reboot", "original_normal_exit": "unknown",
                "original_reap": "unknown", "original_app_child_identity": "unknown",
                "original_app_child_activity": "unknown", "acceptance_eligible": False,
                "native_hold": "preserved"}
            route = r.PrivateRouteContext(install_root=install, clearance_path=phase / "09-48-CLEARANCE.json",
                readiness_path=phase / "09-48-READINESS.json", review_path=phase / "09-48-REVIEW.md",
                ledger_path=r.PRIVATE_BATCH_LEDGER)
            def inputs(*_args, **kwargs):
                current = dict(evidence)
                current["lease_present"] = (install / "route-reservation.json").exists()
                return current
            readiness_binding = {"readiness_sha256": "8"*64, "review_sha256": "d"*64}
            eligibility_binding = {"eligibility_sha256": "e"*64}
            def boot_command(argv, **kwargs):
                now = datetime.now().astimezone()
                boot_text = (now - timedelta(minutes=3)).strftime("system boot %b %d %H:%M\n").encode()
                output = {"who": boot_text, "last": b"reboot time " + boot_text.split(b"system boot ", 1)[1],
                    "date": now.strftime("%Y-%m-%dT%H:%M:%S%z\n").encode()}[argv[0]]
                kwargs["stdout"].write(output)
                kwargs["stderr"].write(b"")
                return SimpleNamespace(returncode=0)
            eligibility_argv = ["retroarch_recovery.py", "--private-route",
                "--verify-reboot-reconciliation-eligibility", "--reconciliation-profile", "09-50"]
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility", return_value=eligibility_binding), \
                 patch.object(sys, "argv", eligibility_argv):
                self.assertEqual(r.main(), 0)
            capture_argv = ["retroarch_recovery.py", "--private-route", "--capture-reboot-evidence",
                "build/phase9-private-09-50/boot-evidence.json", "--reconciliation-profile", "09-50"]
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "private_route_paths", return_value=(phase / "09-48-CLEARANCE.json",
                    phase / "09-48-READINESS.json", phase / "09-48-REVIEW.md")), \
                 patch.object(r, "verify_plan50_reconciliation_readiness", return_value=readiness_binding), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility", return_value=eligibility_binding), \
                 patch.object(r.subprocess, "run", side_effect=boot_command), \
                 patch.object(sys, "argv", capture_argv):
                self.assertEqual(r.main(), 0)
            self.assertTrue(r.PRIVATE_PLAN50_BOOT_EVIDENCE.exists())
            chronology_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation-chronology",
                "build/phase9-private-09-50/boot-evidence.json", "--reconciliation-profile", "09-50"]
            with patch.object(r, "verify_plan50_reboot_chronology", return_value={"status": "eligible-conditional",
                    "acceptance_eligible": False, "native_hold": "preserved"}), \
                 patch.object(sys, "argv", chronology_argv):
                self.assertEqual(r.main(), 0)
            input_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation-inputs",
                str(batch_root), "--boot-evidence", "build/phase9-private-09-50/boot-evidence.json",
                "--reconciliation-review-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-REVIEW.md",
                "--reconciliation-profile", "09-50", "--timeout-seconds", "60"]
            test_argv = ["retroarch_recovery.py", "--private-route", "--reconcile-reboot-held-batch",
                str(batch_root), "--boot-evidence", "build/phase9-private-09-50/boot-evidence.json",
                "--reconciliation-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-RECONCILIATION.json",
                "--reconciliation-review-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-REVIEW.md",
                "--reconciliation-profile", "09-50", "--timeout-seconds", "60"]
            original_lease = (install / "route-reservation.json").read_bytes()
            for field, bad_value in (("owner", "f"*32), ("token", "e"*32)):
                mutated = dict(lease)
                mutated[field] = bad_value
                (install / "route-reservation.json").write_text(json.dumps(mutated, sort_keys=True) + "\n")
                (install / "route-reservation.json").chmod(0o600)
                with patch.object(r, "private_route_context", return_value=route), \
                     patch.object(r, "verify_plan50_reconciliation_inputs", side_effect=inputs), \
                     patch.object(sys, "argv", test_argv):
                    self.assertEqual(r.main(), 2, f"mutated {field} must stop before release")
                self.assertTrue((install / "route-reservation.json").exists())
                (install / "route-reservation.json").write_bytes(original_lease)
                (install / "route-reservation.json").chmod(0o600)
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", input_argv):
                self.assertEqual(r.main(), 0)
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_inputs", side_effect=inputs), \
                 patch.object(r, "_release_route_reservation_fd", side_effect=r.RecoveryError("synthetic release interruption")), \
                 patch.object(sys, "argv", test_argv):
                self.assertEqual(r.main(), 2)
            record = r.checked_json(r.PRIVATE_PLAN50_RECONCILIATION)
            self.assertEqual(record["status"], "release-pending")
            self.assertFalse(record["acceptance_eligible"])
            self.assertEqual(record["native_hold"], "preserved")
            self.assertEqual(record["normal_exit"], "unknown")
            self.assertEqual(record["original_reap"], "unknown")
            self.assertTrue((install / "route-reservation.json").exists())
            pending_raw = r.PRIVATE_PLAN50_RECONCILIATION.read_bytes()
            pending_value = json.loads(pending_raw)
            pending_value["acceptance_eligible"] = True
            r.PRIVATE_PLAN50_RECONCILIATION.write_text(json.dumps(pending_value, sort_keys=True) + "\n")
            r.PRIVATE_PLAN50_RECONCILIATION.chmod(0o600)
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", test_argv):
                self.assertEqual(r.main(), 2, "tampered pending record must not release")
            self.assertTrue((install / "route-reservation.json").exists())
            r.PRIVATE_PLAN50_RECONCILIATION.write_bytes(pending_raw)
            r.PRIVATE_PLAN50_RECONCILIATION.chmod(0o600)
            ledger_raw = r.PRIVATE_BATCH_LEDGER.read_bytes()
            ledger_value = json.loads(ledger_raw)
            ledger_value["events"].append(dict(ledger_value["events"][-1]))
            r.PRIVATE_BATCH_LEDGER.write_text(json.dumps(ledger_value, sort_keys=True) + "\n")
            r.PRIVATE_BATCH_LEDGER.chmod(0o600)
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", test_argv):
                self.assertEqual(r.main(), 2, "duplicate completion event must keep lease held")
            self.assertTrue((install / "route-reservation.json").exists())
            r.PRIVATE_BATCH_LEDGER.write_bytes(ledger_raw)
            r.PRIVATE_BATCH_LEDGER.chmod(0o600)
            final_argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation",
                ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-RECONCILIATION.json",
                "--boot-evidence", "build/phase9-private-09-50/boot-evidence.json",
                "--reconciliation-review-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-50-REVIEW.md",
                "--reconciliation-profile", "09-50", "--timeout-seconds", "60"]
            with patch.object(r, "verify_plan50_reconciliation_inputs", side_effect=inputs):
                pending = r.verify_plan50_reconciliation(r.PRIVATE_PLAN50_RECONCILIATION,
                    root / "build/phase9-private-09-50/boot-evidence.json",
                    r.PRIVATE_PLAN50_RECONCILIATION_REVIEW, route)
            self.assertEqual(pending["status"], "verified-pending")
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", test_argv):
                self.assertEqual(r.main(), 0)
            self.assertFalse((install / "route-reservation.json").exists())
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_inputs", side_effect=inputs), \
                 patch.object(sys, "argv", final_argv):
                self.assertEqual(r.main(), 0)


    def test_plan49_boot_proof_is_corroborated_and_strictly_after_execution(self):
        from datetime import datetime, timedelta
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan49-boot-") as temp:
            root = Path(temp) / "project"
            evidence_dir = root / "build/phase9-private-09-49"
            evidence_dir.mkdir(parents=True, mode=0o700)
            evidence_dir.chmod(0o700)
            r.ROOT = root
            r.PRIVATE_PLAN49_BOOT_EVIDENCE = evidence_dir / "boot-evidence.json"
            now = datetime.now().astimezone().replace(microsecond=0)
            boot_minute = (now - timedelta(minutes=3)).replace(second=0)
            boot_text = f"system boot {boot_minute.strftime('%b %d %H:%M')}\n".encode()
            date_text = (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode()
            capture_id = "a" * 32
            commands = {}
            values = {"who": (boot_text, ["who", "-b"]),
                "last_reboot": (boot_text, ["last", "reboot"]),
                "date": (date_text, ["date", "+%Y-%m-%dT%H:%M:%S%z"])}
            for name, (stdout, argv) in values.items():
                row = {"argv": argv, "returncode": 0, "capture_id": capture_id,
                    "started_at": (now-timedelta(seconds=5)).isoformat(timespec="seconds"),
                    "finished_at": (now-timedelta(seconds=4)).isoformat(timespec="seconds")}
                for stream, raw in (("stdout", stdout), ("stderr", b"")):
                    path = evidence_dir / f"{name}.{stream}"
                    path.write_bytes(raw); path.chmod(0o600)
                    row[stream+"_path"] = path.relative_to(root).as_posix()
                    row[stream+"_sha256"] = hashlib.sha256(raw).hexdigest()
                commands[name] = row
            record = {"schema": "genewhip-phase9-boot-evidence.v1", "capture_id": capture_id,
                "capture_time": now.isoformat(timespec="seconds"), "commands": commands}
            r.PRIVATE_PLAN49_BOOT_EVIDENCE.write_text(json.dumps(record, sort_keys=True) + "\n")
            r.PRIVATE_PLAN49_BOOT_EVIDENCE.chmod(0o600)
            latest = int((boot_minute-timedelta(seconds=1)).timestamp()*1_000_000_000)
            anchors = {"execution_roster": [{"latest_possible_ns": latest}],
                "original_digests": {}, "ledger_prefix_sha256": "b"*64,
                "ledger": {"events": [{}]}, "prepared_event": {}}
            review = {"review_sha256": "c"*64, "source_commit": "d"*40,
                "source_map_sha256": "e"*64, "archive_sha256": "f"*64,
                "test_transcript_sha256": "1"*64, "role_report_sha256": {}}
            result = r._plan49_boot_inputs(r.PRIVATE_PLAN49_BOOT_EVIDENCE, anchors, review,
                deadline=time.monotonic()+5)
            self.assertEqual(result["terminal_resolution"], "terminated-by-host-reboot")
            self.assertFalse(result["acceptance_eligible"])
            self.assertEqual(result["original_reap"], "unknown")
            anchors["execution_roster"][0]["latest_possible_ns"] = int(now.timestamp()*1_000_000_000)
            with self.assertRaisesRegex(r.RecoveryError, "boot-too-early"):
                r._plan49_boot_inputs(r.PRIVATE_PLAN49_BOOT_EVIDENCE, anchors, review,
                    deadline=time.monotonic()+5)
            anchors["execution_roster"][0]["latest_possible_ns"] = latest
            malformed = dict(record)
            malformed["capture_time"] = (now+timedelta(minutes=20)).isoformat(timespec="seconds")
            r.PRIVATE_PLAN49_BOOT_EVIDENCE.write_text(json.dumps(malformed, sort_keys=True)+"\n")
            with self.assertRaisesRegex(r.RecoveryError, "boot-contradictory"):
                r._plan49_boot_inputs(r.PRIVATE_PLAN49_BOOT_EVIDENCE, anchors, review,
                    deadline=time.monotonic()+5)
            r.PRIVATE_PLAN49_BOOT_EVIDENCE.write_bytes(b"{malformed\n")
            with self.assertRaisesRegex(r.RecoveryError, "boot-malformed"):
                r._plan49_boot_inputs(r.PRIVATE_PLAN49_BOOT_EVIDENCE, anchors, review,
                    deadline=time.monotonic()+5)
            conflicting = dict(record)
            wrong_boot = (boot_minute-timedelta(minutes=1)).strftime("system boot %b %d %H:%M\n").encode()
            wrong_path = evidence_dir / "last_reboot.stdout"
            wrong_path.write_bytes(wrong_boot); wrong_path.chmod(0o600)
            conflicting["commands"] = {**commands, "last_reboot": dict(commands["last_reboot"],
                stdout_sha256=hashlib.sha256(wrong_boot).hexdigest())}
            r.PRIVATE_PLAN49_BOOT_EVIDENCE.write_text(json.dumps(conflicting, sort_keys=True)+"\n")
            with self.assertRaisesRegex(r.RecoveryError, "boot-disagreeing"):
                r._plan49_boot_inputs(r.PRIVATE_PLAN49_BOOT_EVIDENCE, anchors, review,
                    deadline=time.monotonic()+5)

    def test_plan50_boot_proof_is_corroborated_and_strictly_after_execution(self):
        from datetime import datetime, timedelta
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan50-boot-") as temp:
            root = Path(temp) / "project"
            evidence_dir = root / "build/phase9-private-09-50"
            evidence_dir.mkdir(parents=True, mode=0o700)
            evidence_dir.chmod(0o700)
            r.ROOT = root
            r.PRIVATE_PLAN50_BOOT_EVIDENCE = evidence_dir / "boot-evidence.json"
            now = datetime.now().astimezone().replace(microsecond=0)
            boot_minute = (now - timedelta(minutes=3)).replace(second=0)
            boot_text = f"system boot {boot_minute.strftime('%b %d %H:%M')}\n".encode()
            date_text = (now.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n").encode()
            capture_id = "a" * 32
            commands = {}
            values = {"who": (boot_text, ["who", "-b"]),
                "last_reboot": (boot_text, ["last", "reboot"]),
                "date": (date_text, ["date", "+%Y-%m-%dT%H:%M:%S%z"])}
            for name, (stdout, argv) in values.items():
                row = {"argv": argv, "returncode": 0, "capture_id": capture_id,
                    "started_at": (now-timedelta(seconds=5)).isoformat(timespec="seconds"),
                    "finished_at": (now-timedelta(seconds=4)).isoformat(timespec="seconds")}
                for stream, raw in (("stdout", stdout), ("stderr", b"")):
                    path = evidence_dir / f"{name}.{stream}"
                    path.write_bytes(raw); path.chmod(0o600)
                    row[stream+"_path"] = path.relative_to(root).as_posix()
                    row[stream+"_sha256"] = hashlib.sha256(raw).hexdigest()
                commands[name] = row
            record = {"schema": "genewhip-phase9-plan50-boot-evidence.v1", "capture_id": capture_id,
                "capture_time": now.isoformat(timespec="seconds"), "commands": commands}
            r.PRIVATE_PLAN50_BOOT_EVIDENCE.write_text(json.dumps(record, sort_keys=True) + "\n")
            r.PRIVATE_PLAN50_BOOT_EVIDENCE.chmod(0o600)
            latest = int((boot_minute-timedelta(seconds=1)).timestamp()*1_000_000_000)
            anchors = {"execution_roster": [{"latest_possible_ns": latest}],
                "original_digests": {}, "ledger_prefix_sha256": "b"*64,
                "ledger": {"events": [{}]}, "prepared_event": {}}
            review = {"review_sha256": "c"*64, "source_commit": "d"*40,
                "source_map_sha256": "e"*64, "archive_sha256": "f"*64,
                "test_transcript_sha256": "1"*64, "role_report_sha256": {}}
            result = r._plan50_boot_inputs(r.PRIVATE_PLAN50_BOOT_EVIDENCE, anchors, review,
                deadline=time.monotonic()+5)
            self.assertEqual(result["terminal_resolution"], "terminated-by-host-reboot")
            self.assertFalse(result["acceptance_eligible"])
            self.assertEqual(result["original_reap"], "unknown")
            anchors["execution_roster"][0]["latest_possible_ns"] = int(now.timestamp()*1_000_000_000)
            with self.assertRaisesRegex(r.RecoveryError, "boot-too-early"):
                r._plan50_boot_inputs(r.PRIVATE_PLAN50_BOOT_EVIDENCE, anchors, review,
                    deadline=time.monotonic()+5)
            anchors["execution_roster"][0]["latest_possible_ns"] = latest
            malformed = dict(record)
            malformed["capture_time"] = (now+timedelta(minutes=20)).isoformat(timespec="seconds")
            r.PRIVATE_PLAN50_BOOT_EVIDENCE.write_text(json.dumps(malformed, sort_keys=True)+"\n")
            with self.assertRaisesRegex(r.RecoveryError, "boot-contradictory"):
                r._plan50_boot_inputs(r.PRIVATE_PLAN50_BOOT_EVIDENCE, anchors, review,
                    deadline=time.monotonic()+5)
            r.PRIVATE_PLAN50_BOOT_EVIDENCE.write_bytes(b"{malformed\n")
            with self.assertRaisesRegex(r.RecoveryError, "boot-malformed"):
                r._plan50_boot_inputs(r.PRIVATE_PLAN50_BOOT_EVIDENCE, anchors, review,
                    deadline=time.monotonic()+5)
            conflicting = dict(record)
            wrong_boot = (boot_minute-timedelta(minutes=1)).strftime("system boot %b %d %H:%M\n").encode()
            wrong_path = evidence_dir / "last_reboot.stdout"
            wrong_path.write_bytes(wrong_boot); wrong_path.chmod(0o600)
            conflicting["commands"] = {**commands, "last_reboot": dict(commands["last_reboot"],
                stdout_sha256=hashlib.sha256(wrong_boot).hexdigest())}
            r.PRIVATE_PLAN50_BOOT_EVIDENCE.write_text(json.dumps(conflicting, sort_keys=True)+"\n")
            with self.assertRaisesRegex(r.RecoveryError, "boot-disagreeing"):
                r._plan50_boot_inputs(r.PRIVATE_PLAN50_BOOT_EVIDENCE, anchors, review,
                    deadline=time.monotonic()+5)


    def test_plan49_review_envelope_binds_archive_tests_and_independent_roles(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan49-review-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            review_path = phase / "09-49-REVIEW.md"
            reports_dir = root / "build/phase9-private-09-49/reviews"
            archive_dir = root / "build/phase9-source-archive" / ("a"*64)
            reports_dir.mkdir(parents=True, mode=0o700)
            archive_dir.mkdir(parents=True, mode=0o700)
            r.ROOT = root
            r.PHASE = phase
            r.PRIVATE_PLAN49_RECONCILIATION_REVIEW = review_path
            r.PRIVATE_PLAN49_REVIEW_REPORTS = {role: reports_dir / f"{role}-review.md"
                for role in ("code", "security", "coverage")}
            source_rows = [{"path": "scripts/evidence/retroarch_recovery.py", "sha256": "1"*64}]
            source_map_sha = hashlib.sha256(json.dumps(source_rows, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest()
            archive_path = "build/phase9-source-archive/" + "a"*64 + "/manifest.json"
            archive_file = root / archive_path
            archive_file.write_text("{}\n"); archive_file.chmod(0o600)
            archive_sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
            transcript_path = root / "build/phase9-private-09-49/reviews/contract-transcript.txt"
            roster = list(r.PRIVATE_PLAN49_CONTRACT_ROSTER)
            transcript = "\n".join(f"{name} (__main__.RecoveryContract.{name}) ... ok" for name in roster) + \
                f"\n\nRan {len(roster)} tests in 0.1s\n\nOK\n"
            transcript_path.write_text(transcript); transcript_path.chmod(0o600)
            roles = {}
            valid_reports = {}
            role_scopes = {"code": "plan49-offline-reconciliation-code",
                "security": "plan49-offline-reconciliation-asvs-l1",
                "coverage": "plan49-offline-reconciliation-coverage"}
            for role, verdict in (("code", "PASS"), ("security", "SECURED"), ("coverage", "PASS")):
                body = ("## Findings\nNone. The exact offline Plan 09-49 slice has no blocking findings.\n\n"
                    "## Evidence\nReviewed boot-boundary validation, exact source map/archive, held lease, durable ledger "
                    "transaction, pending recovery, private receipt writes, release guard and native HOLD. The "
                    "join-path, join-ledger, review-blocked, malformed boot, timeout and child cases were checked. "
                    "No app, process, capability or native activity was used.\n\n"
                    "## Review boundaries\nThis review covers only the committed source and the offline contract roster; it grants no "
                    "acceptance or dispatch authority. " + ("Additional evidence: " * 40))
                if role == "coverage":
                    body += "\n\n" + "\n".join(roster)
                report = ("---\nreview_role: " + role + "\nreview_scope: " + role_scopes[role] +
                    "\nsource_commit: " + "2"*40 + "\nsource_map_sha256: " + source_map_sha +
                    "\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
                    ("security_verdict: SECURED\nasvs_level: L1\n" if role == "security" else "") +
                    "---\n\n" + body + "\n")
                valid_reports[role] = report
                path = r.PRIVATE_PLAN49_REVIEW_REPORTS[role]
                path.write_text(report); path.chmod(0o600)
                roles[role] = {"path": path.relative_to(root).as_posix(),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "verdict": verdict}
            envelope = {"schema": "genewhip-phase9-plan49-offline-review.v1",
                "scope": "offline-reconciliation-only", "status": "PASS", "source_commit": "2"*40,
                "source_map": source_rows, "source_map_sha256": source_map_sha,
                "source_archive": {"path": archive_path, "sha256": archive_sha},
                "tests": {"selector": "successor-reboot-reconciliation-contract", "status": "PASS",
                    "roster": roster, "transcript_path": transcript_path.relative_to(root).as_posix(),
                    "transcript_sha256": hashlib.sha256(transcript.encode()).hexdigest(), "skips": 0,
                    "native_calls": 0}, "roles": roles, "native_activity": "none",
                "acceptance_eligible": False, "native_hold": "preserved"}
            review_path.parent.mkdir(parents=True, mode=0o700)
            review_path.write_text("# Review\n<!-- PLAN49_REVIEW_JSON_BEGIN -->\n" +
                json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN49_REVIEW_JSON_END -->\n")
            review_path.chmod(0o600)
            with patch.object(r, "source_digests", return_value={source_rows[0]["path"]: source_rows[0]["sha256"]}), \
                 patch.object(r, "_source_commit", return_value="2"*40), \
                 patch.object(r, "verify_private_source_archive", return_value={"source_commit": "2"*40,
                    "files": source_rows}):
                verified = r.verify_plan49_reconciliation_review(review_path)
                self.assertEqual(verified["scope"], "offline-reconciliation-only")
                self.assertFalse(verified["acceptance_eligible"])
                self.assertEqual(verified["native_hold"], "preserved")
                valid_transcript = transcript
                transcript_path.write_text("\n".join(roster) + f"\nRan {len(roster)} tests in 0.1s\n\nOK\n")
                transcript_path.chmod(0o600)
                envelope["tests"]["transcript_sha256"] = hashlib.sha256(transcript_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN49_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN49_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError,
                        "plan49-review-test-transcript-outcome-(?:invalid|missing)"):
                    r.verify_plan49_reconciliation_review(review_path)
                failing_transcript = "\n".join(f"{name} (__main__.RecoveryContract.{name}) ... " +
                    ("FAIL" if index == 0 else "ok") for index, name in enumerate(roster)) + \
                    f"\n\nRan {len(roster)} tests in 0.1s\n\nOK\n"
                transcript_path.write_text(failing_transcript); transcript_path.chmod(0o600)
                envelope["tests"]["transcript_sha256"] = hashlib.sha256(transcript_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN49_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN49_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError, "plan49-review-test-transcript-not-passing"):
                    r.verify_plan49_reconciliation_review(review_path)
                transcript_path.write_text(valid_transcript); transcript_path.chmod(0o600)
                envelope["tests"]["transcript_sha256"] = hashlib.sha256(transcript_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN49_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN49_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                code_path = r.PRIVATE_PLAN49_REVIEW_REPORTS["code"]
                code_path.write_text("---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n---\n")
                code_path.chmod(0o600)
                envelope["roles"]["code"]["sha256"] = hashlib.sha256(code_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN49_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN49_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError, "plan49-review-role-field-invalid"):
                    r.verify_plan49_reconciliation_review(review_path)
                code_path.write_text(valid_reports["code"]); code_path.chmod(0o600)
                envelope["roles"]["code"]["sha256"] = hashlib.sha256(code_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN49_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN49_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                security_path = r.PRIVATE_PLAN49_REVIEW_REPORTS["security"]
                contradictory_security = valid_reports["security"].replace(
                    "security_verdict: SECURED\nasvs_level: L1",
                    "security_verdict: BLOCKED\nsecurity_verdict: SECURED\nasvs_level: L0\nasvs_level: L1")
                security_path.write_text(contradictory_security); security_path.chmod(0o600)
                envelope["roles"]["security"]["sha256"] = hashlib.sha256(
                    security_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN49_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN49_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError, "plan49-review-role-field-invalid"):
                    r.verify_plan49_reconciliation_review(review_path)
                security_path.write_text(valid_reports["security"]); security_path.chmod(0o600)
                envelope["roles"]["security"]["sha256"] = hashlib.sha256(
                    security_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN49_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN49_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                r.PRIVATE_PLAN49_REVIEW_REPORTS["security"].write_text("forged report\n")
                with self.assertRaisesRegex(r.RecoveryError, "plan49-review-role-report-invalid"):
                    r.verify_plan49_reconciliation_review(review_path)

    def test_plan50_review_envelope_binds_archive_tests_and_independent_roles(self):
        from unittest.mock import patch
        r = recovery_module()
        default_route = r._plan50_historical_route_context()
        self.assertEqual((default_route.clearance_path, default_route.readiness_path, default_route.review_path),
            (r.PRIVATE_PLAN49_CLEARANCE, r.PRIVATE_PLAN49_READINESS, r.PRIVATE_PLAN49_SOURCE_REVIEW))
        with tempfile.TemporaryDirectory(prefix="gw09-plan50-review-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            review_path = phase / "09-50-REVIEW.md"
            reports_dir = root / "build/phase9-private-09-50/reviews"
            archive_dir = root / "build/phase9-source-archive" / ("a"*64)
            reports_dir.mkdir(parents=True, mode=0o700)
            archive_dir.mkdir(parents=True, mode=0o700)
            r.ROOT = root
            r.PHASE = phase
            r.PRIVATE_PLAN50_RECONCILIATION_REVIEW = review_path
            r.PRIVATE_PLAN50_REVIEW_DIR = reports_dir
            r.PRIVATE_PLAN50_REVIEW_REPORTS = {role: reports_dir / f"{role}-review.md"
                for role in ("code", "security", "coverage")}
            source_rows = [{"path": "scripts/evidence/retroarch_recovery.py", "sha256": "1"*64}]
            source_map_sha = hashlib.sha256(json.dumps(source_rows, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest()
            archive_path = "build/phase9-source-archive/" + "a"*64 + "/manifest.json"
            archive_file = root / archive_path
            archive_file.write_text("{}\n"); archive_file.chmod(0o600)
            archive_sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
            transcript_path = root / "build/phase9-private-09-50/reviews/contract-transcript.txt"
            roster = list(r.PRIVATE_PLAN50_CONTRACT_ROSTER)
            transcript = "\n".join(f"{name} (__main__.RecoveryContract.{name}) ... ok" for name in roster) + \
                f"\n\nRan {len(roster)} tests in 0.1s\n\nOK\n"
            transcript_path.write_text(transcript); transcript_path.chmod(0o600)
            roles = {}
            valid_reports = {}
            role_scopes = {"code": "plan50-offline-reconciliation-code",
                "security": "plan50-offline-reconciliation-asvs-l1",
                "coverage": "plan50-offline-reconciliation-coverage"}
            for role, verdict in (("code", "PASS"), ("security", "SECURED"), ("coverage", "PASS")):
                body = ("## Findings\nNone. The exact offline Plan 09-50 slice has no blocking findings.\n\n"
                    "## Evidence\nReviewed boot-boundary validation, exact source map/archive, held lease, durable ledger "
                    "transaction, pending recovery, private receipt writes, release guard and native HOLD. The "
                    "join-path, join-ledger, review-blocked, malformed boot, timeout and child cases were checked. "
                    "No app, process, capability or native activity was used.\n\n"
                    "## Review boundaries\nThis review covers only the committed source and the offline contract roster; it grants no "
                    "acceptance or dispatch authority. " + ("Additional evidence: " * 40))
                if role == "coverage":
                    body += "\n\n" + "\n".join(roster)
                report = ("---\nreview_role: " + role + "\nreview_scope: " + role_scopes[role] +
                    "\nsource_commit: " + "2"*40 + "\nsource_map_sha256: " + source_map_sha +
                    "\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
                    ("security_verdict: SECURED\nasvs_level: L1\n" if role == "security" else "") +
                    "---\n\n" + body + "\n")
                valid_reports[role] = report
                path = r.PRIVATE_PLAN50_REVIEW_REPORTS[role]
                path.write_text(report); path.chmod(0o600)
                roles[role] = {"path": path.relative_to(root).as_posix(),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "verdict": verdict}
            r._plan50_validate_review_directory((reports_dir,))
            extra = reports_dir / "unexpected.txt"
            extra.write_text("unexpected\n"); extra.chmod(0o600)
            with self.assertRaisesRegex(r.RecoveryError, "plan50-review-directory-contents-invalid"):
                r._plan50_validate_review_directory((reports_dir,))
            extra.unlink()
            envelope = {"schema": "genewhip-phase9-plan50-offline-review.v1", "profile": "09-50",
                "eligibility_sha256": "9"*64, "scope": "capture-and-reconciliation-only", "status": "PASS", "source_commit": "2"*40,
                "source_map": source_rows, "source_map_sha256": source_map_sha,
                "source_archive": {"path": archive_path, "sha256": archive_sha},
                "tests": {"selector": "fresh-reboot-reconciliation-contract", "status": "PASS",
                    "roster": roster, "transcript_path": transcript_path.relative_to(root).as_posix(),
                    "transcript_sha256": hashlib.sha256(transcript.encode()).hexdigest(), "skips": 0,
                    "native_calls": 0}, "roles": roles, "native_activity": "none",
                "acceptance_eligible": False, "native_hold": "preserved"}
            review_path.parent.mkdir(parents=True, mode=0o700)
            review_path.write_text("# Review\n<!-- PLAN50_REVIEW_JSON_BEGIN -->\n" +
                json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN50_REVIEW_JSON_END -->\n")
            review_path.chmod(0o600)
            source_file = root / source_rows[0]["path"]
            source_file.parent.mkdir(parents=True, exist_ok=True)
            source_file.write_bytes(b"source")
            with patch.object(r, "verify_plan50_reconciliation_eligibility", return_value={"eligibility_sha256": "9"*64}), \
                 patch.object(r, "source_digests", return_value={source_rows[0]["path"]: source_rows[0]["sha256"]}), \
                 patch.object(r, "_source_commit", return_value="2"*40), \
                 patch.object(r, "_committed_source_bytes", side_effect=lambda *args, **kwargs: args[3]), \
                 patch.object(r, "verify_private_source_archive", return_value={"source_commit": "2"*40,
                    "files": source_rows}):
                isolated_profile = replace(r.PLAN50_RECONCILIATION_PROFILE, review=review_path,
                    readiness=phase / "09-50-READINESS.json", reconciliation=phase / "09-50-RECONCILIATION.json",
                    boot_evidence=root / "build/phase9-private-09-50/boot-evidence.json",
                    failure_receipt=root / "build/phase9-private-09-50/failure-receipt.json",
                    review_dir=reports_dir)
                verified = r.verify_plan50_reconciliation_review(review_path, profile=isolated_profile)
                self.assertEqual(verified["scope"], "capture-and-reconciliation-only")
                self.assertFalse(verified["acceptance_eligible"])
                self.assertEqual(verified["native_hold"], "preserved")
            route = r.PrivateRouteContext(install_root=root / "build/phase9-private-retroarch",
                clearance_path=phase / "09-48-CLEARANCE.json", readiness_path=phase / "09-48-READINESS.json",
                review_path=phase / "09-48-REVIEW.md", ledger_path=phase / "09-26-BATCH-LEDGER.json")
            readiness_path = phase / "09-50-READINESS.json"
            r.PRIVATE_PLAN50_RECONCILIATION_READINESS = readiness_path
            readiness_path.write_text("{}\n"); readiness_path.chmod(0o600)
            argv = ["retroarch_recovery.py", "--private-route", "--verify-reboot-reconciliation-eligibility",
                "--reconciliation-profile", "09-50"]
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "PLAN50_RECONCILIATION_PROFILE", isolated_profile), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility",
                    return_value={"status": "eligible-conditional", "acceptance_eligible": False,
                        "native_hold": "preserved"}) as eligibility_check, \
                 patch.object(r, "verify_plan50_reconciliation_review", return_value=verified) as review_check, \
                 patch.object(r, "verify_plan50_reconciliation_readiness", return_value={"status": "verified"}) as readiness_check:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(r.main(argv[1:]), 0)
                self.assertEqual(eligibility_check.call_args.kwargs["allow_outputs"],
                    (review_path, readiness_path, reports_dir))
                review_check.assert_called_once()
                readiness_check.assert_called_once()
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_plan50_reconciliation_eligibility", return_value={"eligibility_sha256": "9"*64}), \
                 patch.object(r, "source_digests", return_value={source_rows[0]["path"]: source_rows[0]["sha256"]}), \
                 patch.object(r, "_source_commit", return_value="2"*40), \
                 patch.object(r, "_committed_source_bytes", side_effect=lambda *args, **kwargs: args[3]), \
                 patch.object(r, "verify_private_source_archive", return_value={"source_commit": "2"*40, "files": source_rows}):
                valid_transcript = transcript
                transcript_path.write_text("\n".join(roster) + f"\nRan {len(roster)} tests in 0.1s\n\nOK\n")
                transcript_path.chmod(0o600)
                envelope["tests"]["transcript_sha256"] = hashlib.sha256(transcript_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN50_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN50_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError,
                        "plan50-test-outcome-(?:invalid|missing)"):
                    r.verify_plan50_reconciliation_review(review_path, profile=isolated_profile)
                failing_transcript = "\n".join(f"{name} (__main__.RecoveryContract.{name}) ... " +
                    ("FAIL" if index == 0 else "ok") for index, name in enumerate(roster)) + \
                    f"\n\nRan {len(roster)} tests in 0.1s\n\nOK\n"
                transcript_path.write_text(failing_transcript); transcript_path.chmod(0o600)
                envelope["tests"]["transcript_sha256"] = hashlib.sha256(transcript_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN50_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN50_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError, "plan50-test-transcript-not-passing"):
                    r.verify_plan50_reconciliation_review(review_path, profile=isolated_profile)
                transcript_path.write_text(valid_transcript); transcript_path.chmod(0o600)
                envelope["tests"]["transcript_sha256"] = hashlib.sha256(transcript_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN50_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN50_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                code_path = r.PRIVATE_PLAN50_REVIEW_REPORTS["code"]
                code_path.write_text("---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n---\n")
                code_path.chmod(0o600)
                envelope["roles"]["code"]["sha256"] = hashlib.sha256(code_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN50_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN50_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError, "plan49-review-role-field-invalid"):
                    r.verify_plan50_reconciliation_review(review_path, profile=isolated_profile)
                code_path.write_text(valid_reports["code"]); code_path.chmod(0o600)
                envelope["roles"]["code"]["sha256"] = hashlib.sha256(code_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN50_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN50_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                security_path = r.PRIVATE_PLAN50_REVIEW_REPORTS["security"]
                contradictory_security = valid_reports["security"].replace(
                    "security_verdict: SECURED\nasvs_level: L1",
                    "security_verdict: BLOCKED\nsecurity_verdict: SECURED\nasvs_level: L0\nasvs_level: L1")
                security_path.write_text(contradictory_security); security_path.chmod(0o600)
                envelope["roles"]["security"]["sha256"] = hashlib.sha256(
                    security_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN50_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN50_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                with self.assertRaisesRegex(r.RecoveryError, "plan49-review-role-field-invalid"):
                    r.verify_plan50_reconciliation_review(review_path, profile=isolated_profile)
                security_path.write_text(valid_reports["security"]); security_path.chmod(0o600)
                envelope["roles"]["security"]["sha256"] = hashlib.sha256(
                    security_path.read_bytes()).hexdigest()
                review_path.write_text("# Review\n<!-- PLAN50_REVIEW_JSON_BEGIN -->\n" +
                    json.dumps(envelope, sort_keys=True) + "\n<!-- PLAN50_REVIEW_JSON_END -->\n")
                review_path.chmod(0o600)
                r.PRIVATE_PLAN50_REVIEW_REPORTS["security"].write_text("forged report\n")
                with self.assertRaisesRegex(r.RecoveryError, "reconciliation-review-role-file-invalid"):
                    r.verify_plan50_reconciliation_review(review_path, profile=isolated_profile)


    def test_plan49_absent_boot_has_replayable_held_only_disposition(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan49-held-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            install = root / "build/phase9-private-retroarch"
            batch_id = "9c8da2997f894f0ea2f2f6fe9e356095"
            batch_root = install / "batches" / batch_id
            for directory in (phase, install, install / "batches", batch_root):
                directory.mkdir(parents=True, mode=0o700, exist_ok=True); directory.chmod(0o700)
            r.ROOT, r.PHASE = root, phase
            r.PRIVATE_INSTALL_ROOT = install
            r.PRIVATE_BATCH_LEDGER = phase / "09-26-BATCH-LEDGER.json"
            r.PRIVATE_PLAN49_BATCH_ID = batch_id
            r.PRIVATE_PLAN49_BOOT_EVIDENCE = root / "build/phase9-private-09-49/boot-evidence.json"
            r.PRIVATE_PLAN49_RECONCILIATION = phase / "09-49-RECONCILIATION.json"
            r.PRIVATE_PLAN49_RECONCILIATION_REVIEW = phase / "09-49-REVIEW.md"
            r.PRIVATE_PLAN49_FAILURE_RECEIPT = root / "build/phase9-private-09-49/failure-receipt.json"
            r.PRIVATE_PLAN49_LEASE_SHA256 = "a" * 64
            r.PRIVATE_PLAN49_LEDGER_SHA256 = "b" * 64
            r.PRIVATE_PLAN49_CLEARANCE = phase / "09-48-CLEARANCE.json"
            r.PRIVATE_PLAN49_READINESS = phase / "09-48-READINESS.json"
            r.PRIVATE_PLAN49_SOURCE_REVIEW = phase / "09-48-REVIEW.md"
            token = "c" * 32
            lease_raw = (json.dumps({"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                "token": token, "state": "held"}, sort_keys=True) + "\n").encode()
            lease_path = install / "route-reservation.json"
            lease_path.write_bytes(lease_raw); lease_path.chmod(0o600)
            r.PRIVATE_PLAN49_LEASE_SHA256 = hashlib.sha256(lease_raw).hexdigest()
            ledger_raw = b'{"schema":"phase9-private-route-batch-ledger.v1","events":[]}\n'
            r.PRIVATE_BATCH_LEDGER.write_bytes(ledger_raw); r.PRIVATE_BATCH_LEDGER.chmod(0o600)
            r.PRIVATE_PLAN49_LEDGER_SHA256 = hashlib.sha256(ledger_raw).hexdigest()
            route = r.PrivateRouteContext(install_root=install, clearance_path=phase/"09-48-CLEARANCE.json",
                readiness_path=phase/"09-48-READINESS.json", review_path=phase/"09-48-REVIEW.md",
                ledger_path=r.PRIVATE_BATCH_LEDGER)
            review = {"review_sha256": "d"*64, "source_commit": "e"*40,
                "source_map_sha256": "f"*64, "archive_sha256": "1"*64,
                "test_transcript_sha256": "2"*64, "role_report_sha256": {}}
            anchors = {"original_digests": {"result": "3"*64}, "ledger_prefix_sha256": "4"*64,
                "ledger": {"events": []}}
            with patch.object(r, "verify_plan49_reconciliation_review", return_value=review), \
                 patch.object(r, "_plan49_historical_anchors", return_value=anchors), \
                 patch.object(r, "_plan49_boot_inputs", side_effect=r.RecoveryError("boot-absent")):
                result = r._plan49_write_boot_held_unresolved(route, batch_root,
                    r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, "boot-absent", r.PRIVATE_PLAN49_RECONCILIATION)
                verified = r.verify_plan49_reconciliation(r.PRIVATE_PLAN49_RECONCILIATION,
                    r.PRIVATE_PLAN49_BOOT_EVIDENCE, r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, route)
            self.assertEqual(result["status"], "held-unresolved")
            self.assertEqual(verified["status"], "verified-held-unresolved")
            self.assertEqual(verified["reservation"], "held-exact-owned-lease")
            self.assertEqual(result["terminal_resolution"], "unknown")
            self.assertFalse(result["acceptance_eligible"])
            self.assertEqual(result["native_hold"], "preserved")
            self.assertEqual(hashlib.sha256(lease_path.read_bytes()).hexdigest(), r.PRIVATE_PLAN49_LEASE_SHA256)

    def test_plan49_join_blockers_are_finite_and_unknown_failures_do_not_publish(self):
        r = recovery_module()
        examples = {
            "path": "join-path", "digest": "join-digest", "owner": "join-owner",
            "token": "join-token", "request": "join-request", "claim": "join-claim",
            "controller-child": "join-child", "dispatch-window": "join-window",
            "ledger-digest": "join-ledger", "execution-time": "join-time",
        }
        for detail, expected in examples.items():
            with self.subTest(detail=detail):
                self.assertEqual(r._plan49_join_reason(r.RecoveryError("reboot-" + detail)), expected)
        self.assertIsNone(r._plan49_join_reason(r.RecoveryError("unexpected-implementation-failure")))

    def test_plan49_wrong_batch_root_is_held_and_replayed_without_opening_candidate(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan49-join-path-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            install = root / "build/phase9-private-retroarch"
            canonical = install / "batches" / r.PRIVATE_PLAN49_BATCH_ID
            for directory in (phase, install, install/"batches", canonical, canonical/"claims",
                    root/"build/phase9-source-archive", root/"build/phase9-private-09-49",
                    root/"build/phase9-private-09-49/reviews"):
                directory.mkdir(parents=True, mode=0o700, exist_ok=True); directory.chmod(0o700)
            r.ROOT, r.PHASE, r.PRIVATE_INSTALL_ROOT = root, phase, install
            r.PRIVATE_PLAN49_RECONCILIATION = phase / "09-49-RECONCILIATION.json"
            r.PRIVATE_PLAN49_FAILURE_RECEIPT = root / "build/phase9-private-09-49/failure-receipt.json"
            r.PRIVATE_PLAN49_REVIEW_ATTEMPT = root / "build/phase9-private-09-49/reviews/review-attempt.json"
            r.PRIVATE_PLAN49_BOOT_EVIDENCE = root / "build/phase9-private-09-49/boot-evidence.json"
            r.PRIVATE_PLAN49_RECONCILIATION_REVIEW = phase / "09-49-REVIEW.md"
            r.PRIVATE_PLAN49_CLEARANCE = phase / "09-48-CLEARANCE.json"
            r.PRIVATE_PLAN49_READINESS = phase / "09-48-READINESS.json"
            r.PRIVATE_PLAN49_SOURCE_REVIEW = phase / "09-48-REVIEW.md"
            r.PRIVATE_PLAN49_RESULT = phase / "09-48-RESULT.json"
            r.PRIVATE_PLAN49_BATCHES = phase / "09-48-BATCHES.json"
            r.PRIVATE_PLAN49_REPAIR = phase / "09-48-REPAIR.json"
            r.PRIVATE_BATCH_LEDGER = phase / "09-26-BATCH-LEDGER.json"
            r.PRIVATE_PLAN49_LEDGER_SHA256 = hashlib.sha256(b'{"events":[]}\n').hexdigest()
            r.PRIVATE_BATCH_LEDGER.write_bytes(b'{"events":[]}\n'); r.PRIVATE_BATCH_LEDGER.chmod(0o600)
            clearance = {"source_archive": {"path": "build/phase9-source-archive/" + "a"*64 + "/manifest.json",
                "sha256": "a"*64}, "source_map": []}
            clearance_raw = (json.dumps(clearance, sort_keys=True) + "\n").encode()
            r.PRIVATE_PLAN49_CLEARANCE.write_bytes(clearance_raw); r.PRIVATE_PLAN49_CLEARANCE.chmod(0o600)
            r.PRIVATE_PLAN49_CLEARANCE_SHA256 = hashlib.sha256(clearance_raw).hexdigest()
            r.PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256 = "a"*64
            for attr in ("PRIVATE_PLAN49_RESULT", "PRIVATE_PLAN49_BATCHES", "PRIVATE_PLAN49_READINESS",
                    "PRIVATE_PLAN49_SOURCE_REVIEW", "PRIVATE_PLAN49_REPAIR"):
                path = getattr(r, attr); path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                raw = b"{}\n"; path.write_bytes(raw); path.chmod(0o600)
                setattr(r, attr + "_SHA256", hashlib.sha256(raw).hexdigest())
            lease_raw = (json.dumps({"schema": "genewhip-private-route-reservation.v1",
                "owner": r.PRIVATE_PLAN49_BATCH_ID, "token": "c"*32, "state": "held"}, sort_keys=True) + "\n").encode()
            lease_path = install / "route-reservation.json"; lease_path.write_bytes(lease_raw); lease_path.chmod(0o600)
            r.PRIVATE_PLAN49_LEASE_SHA256 = hashlib.sha256(lease_raw).hexdigest()
            route = r.PrivateRouteContext(install_root=install, clearance_path=r.PRIVATE_PLAN49_CLEARANCE,
                readiness_path=r.PRIVATE_PLAN49_READINESS, review_path=r.PRIVATE_PLAN49_SOURCE_REVIEW,
                ledger_path=r.PRIVATE_BATCH_LEDGER)
            review = {"review_sha256": "d"*64, "source_commit": "e"*40,
                "source_map_sha256": "f"*64, "archive_sha256": "a"*64,
                "test_transcript_sha256": "2"*64, "role_report_sha256": {}}
            anchors = {"original_digests": {}, "ledger_prefix_sha256": "b"*64,
                "ledger": {"events": []}}
            candidate = root / "not-the-private-batch"
            self.assertFalse(candidate.exists())
            with patch.object(r, "verify_plan49_reconciliation_review", return_value=review), \
                 patch.object(r, "verify_historical_private_source_archive"), \
                 patch.object(r, "_plan49_historical_anchors", return_value=anchors):
                record = r._plan49_write_join_held_unresolved(route, candidate, r.PRIVATE_PLAN49_BOOT_EVIDENCE,
                    r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, "join-path", r.PRIVATE_PLAN49_RECONCILIATION)
                verified = r.verify_plan49_reconciliation(r.PRIVATE_PLAN49_RECONCILIATION,
                    r.PRIVATE_PLAN49_BOOT_EVIDENCE, r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, route)
            self.assertEqual(record["blocker"], "join-path")
            self.assertEqual(verified["status"], "verified-held-unresolved")
            self.assertEqual(verified["reservation"], "held-exact-owned-lease")
            self.assertFalse(candidate.exists())
            self.assertEqual(lease_path.read_bytes(), lease_raw)
            with self.assertRaisesRegex(r.RecoveryError, "plan49-ledger-prefix-unavailable"):
                r._plan49_verify_join_held({"blocker": "join-ledger"}, r.PRIVATE_PLAN49_BOOT_EVIDENCE,
                    r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, route)
            unsafe_parent = root / "redirect"
            target = root / "outside"; target.mkdir(mode=0o700)
            unsafe_parent.symlink_to(target, target_is_directory=True)
            with self.assertRaises((OSError, r.RecoveryError)):
                r._write_private_exclusive(unsafe_parent / "receipt.json", {"schema": "test"})
            self.assertFalse((target / "receipt.json").exists())

    def test_plan49_changed_ledger_prefix_stops_without_verified_held_record(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan49-ledger-stop-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            install = root / "build/phase9-private-retroarch"
            batch_id = "9c8da2997f894f0ea2f2f6fe9e356095"
            batch = install / "batches" / batch_id
            phase.mkdir(parents=True); install.mkdir(parents=True); batch.mkdir(parents=True)
            r.ROOT, r.PHASE, r.PRIVATE_INSTALL_ROOT, r.PRIVATE_PLAN49_BATCH_ID = root, phase, install, batch_id
            r.PRIVATE_PLAN49_RECONCILIATION = phase / "09-49-RECONCILIATION.json"
            route = r.PrivateRouteContext(install_root=install, clearance_path=phase/"09-48-CLEARANCE.json",
                readiness_path=phase/"09-48-READINESS.json", review_path=phase/"09-48-REVIEW.md",
                ledger_path=phase/"09-26-BATCH-LEDGER.json")
            with patch.object(r, "verify_plan49_reconciliation_inputs",
                    side_effect=r.RecoveryError("plan49-ledger-digest")), \
                 self.assertRaisesRegex(r.RecoveryError, "plan49-ledger-prefix-unavailable"):
                r.reconcile_plan49_reboot_held_batch(batch, route, root/"build/phase9-private-09-49/boot-evidence.json",
                    r.PRIVATE_PLAN49_RECONCILIATION, phase/"09-49-REVIEW.md")
            self.assertFalse(r.PRIVATE_PLAN49_RECONCILIATION.exists())

    def test_plan49_execution_timestamp_parse_errors_remain_blocking(self):
        r = recovery_module()
        self.assertGreater(r._plan49_execution_finished_ns(
            b'{"started_utc":"2026-11-14T00:00:00Z","finished_utc":"2026-11-14T00:00:01Z"}'), 0)
        for raw in (b'{"started_utc":"invalid","finished_utc":"invalid"}',
                b'{"started_utc":"2026-11-14T00:00:00","finished_utc":"2026-11-14T00:00:01"}',
                b'{"started_utc":"2026-11-14T00:00:02Z","finished_utc":"2026-11-14T00:00:01Z"}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(r.RecoveryError, "plan49-execution-time-invalid"):
                r._plan49_execution_finished_ns(raw)

    def test_plan49_boot_capture_uses_only_three_bounded_allowlisted_commands(self):
        from datetime import datetime, timedelta
        from types import SimpleNamespace
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan49-capture-") as temp:
            root = Path(temp) / "project"
            r.ROOT = root
            r.PRIVATE_PLAN49_BOOT_EVIDENCE = root / "build/phase9-private-09-49/boot-evidence.json"
            r.PRIVATE_PLAN49_RECONCILIATION_REVIEW = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-49-REVIEW.md"
            calls = []
            def run(argv, **kwargs):
                calls.append((argv, kwargs))
                now = datetime.now().astimezone()
                if argv == ["who", "-b"]:
                    stdout = f"system boot {(now-timedelta(minutes=2)).strftime('%b %d %H:%M')}\n".encode()
                elif argv == ["last", "reboot"]:
                    stdout = (f"system boot {(now-timedelta(minutes=2)).strftime('%b %d %H:%M')}\n"
                        "second row must be discarded\n").encode()
                else:
                    stdout = (now.strftime("%Y-%m-%dT%H:%M:%S%z")+"\n").encode()
                return SimpleNamespace(stdout=stdout, stderr=b"", returncode=0)
            with patch.object(r, "verify_plan49_reconciliation_review", return_value={"status":"verified"}), \
                 patch.object(r.subprocess, "run", side_effect=run):
                result = r.capture_private_reboot_evidence(r.PRIVATE_PLAN49_BOOT_EVIDENCE)
            self.assertEqual(result["status"], "captured")
            self.assertEqual([call[0] for call in calls], [["who", "-b"], ["last", "reboot"],
                ["date", "+%Y-%m-%dT%H:%M:%S%z"]])
            self.assertTrue(all(call[1]["timeout"] == 10 and call[1]["cwd"] == root for call in calls))
            record = json.loads(r.PRIVATE_PLAN49_BOOT_EVIDENCE.read_bytes())
            last_bytes = (root / record["commands"]["last_reboot"]["stdout_path"]).read_bytes()
            self.assertEqual(len(last_bytes.splitlines()), 1)

    def test_plan49_review_blocked_fallback_keeps_lease_and_forbids_boot_capture(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-plan49-review-blocked-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            install = root / "build/phase9-private-retroarch"
            batch_id = "9c8da2997f894f0ea2f2f6fe9e356095"
            batch_root = install / "batches" / batch_id
            for directory in (phase, install, install/"batches", batch_root):
                directory.mkdir(parents=True, mode=0o700, exist_ok=True); directory.chmod(0o700)
            r.ROOT, r.PHASE, r.PRIVATE_INSTALL_ROOT = root, phase, install
            r.PRIVATE_BATCH_LEDGER = phase / "09-26-BATCH-LEDGER.json"
            r.PRIVATE_PLAN49_BATCH_ID = batch_id
            r.PRIVATE_PLAN49_RECONCILIATION = phase / "09-49-RECONCILIATION.json"
            r.PRIVATE_PLAN49_RECONCILIATION_REVIEW = phase / "09-49-REVIEW.md"
            r.PRIVATE_PLAN49_REVIEW_ATTEMPT = root / "build/phase9-private-09-49/reviews/review-attempt.json"
            r.PRIVATE_PLAN49_FAILURE_RECEIPT = root / "build/phase9-private-09-49/failure-receipt.json"
            r.PRIVATE_PLAN49_BOOT_EVIDENCE = root / "build/phase9-private-09-49/boot-evidence.json"
            r.PRIVATE_PLAN49_CLEARANCE = phase / "09-48-CLEARANCE.json"
            r.PRIVATE_PLAN49_READINESS = phase / "09-48-READINESS.json"
            r.PRIVATE_PLAN49_SOURCE_REVIEW = phase / "09-48-REVIEW.md"
            lease_raw = b'{"schema":"genewhip-private-route-reservation.v1","owner":"' + batch_id.encode() + \
                b'","token":"' + b"c"*32 + b'","state":"held"}\n'
            lease_path = install / "route-reservation.json"; lease_path.write_bytes(lease_raw); lease_path.chmod(0o600)
            r.PRIVATE_PLAN49_LEASE_SHA256 = hashlib.sha256(lease_raw).hexdigest()
            ledger_raw = b'{"schema":"phase9-private-route-batch-ledger.v1","events":[]}\n'
            r.PRIVATE_BATCH_LEDGER.write_bytes(ledger_raw); r.PRIVATE_BATCH_LEDGER.chmod(0o600)
            r.PRIVATE_PLAN49_LEDGER_SHA256 = hashlib.sha256(ledger_raw).hexdigest()
            route = r.PrivateRouteContext(install_root=install, clearance_path=phase/"09-48-CLEARANCE.json",
                readiness_path=phase/"09-48-READINESS.json", review_path=phase/"09-48-REVIEW.md",
                ledger_path=r.PRIVATE_BATCH_LEDGER)
            review_error = r.RecoveryError("plan49-review-missing")
            attempt = {"schema": "genewhip-phase9-plan49-review-attempt.v1",
                "expected_review_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-49-REVIEW.md",
                "review_failure": "plan49-review-missing", "source_commit": "d"*40,
                "source_map_sha256": "e"*64, "source_archive": {"sha256":"f"*64},
                "tests": {"sha256":"1"*64}, "roles": {}, "observed_review": {"kind":"absent"}}
            anchors = {"original_digests": {"result": "a"*64}, "ledger_prefix_sha256": "b"*64,
                "ledger": {"events": []}}
            with patch.object(r, "verify_plan49_reconciliation_review", side_effect=review_error), \
                 patch.object(r, "_plan49_review_attempt_facts", return_value=attempt), \
                 patch.object(r, "_plan49_historical_anchors", return_value=anchors):
                record = r._plan49_write_review_blocked(route, batch_root,
                    r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, "plan49-review-missing",
                    r.PRIVATE_PLAN49_RECONCILIATION)
                verified = r._plan49_verify_review_blocked(record, r.PRIVATE_PLAN49_RECONCILIATION_REVIEW, route)
            self.assertEqual(record["blocker"], "review-blocked")
            self.assertEqual(verified["status"], "verified-held-unresolved")
            self.assertTrue(lease_path.exists())
            self.assertFalse(r.PRIVATE_PLAN49_BOOT_EVIDENCE.exists())
            self.assertFalse(record["acceptance_eligible"])

    def test_reboot_reconciliation_cli_releases_only_exact_synthetic_lease(self):
        """Exercise real CLI input, durable release and verifier paths on an isolated graph."""
        from unittest.mock import patch
        from datetime import datetime, timedelta, timezone

        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-reboot-contract-") as temp:
            root = Path(temp) / "project"
            phase = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            install = root / "build/phase9-private-retroarch"
            batch_id = "a" * 32
            batch_root = install / "batches" / batch_id
            for directory in (phase, install, install / "batches", batch_root, batch_root / "claims"):
                directory.mkdir(parents=True, mode=0o700, exist_ok=True)
                directory.chmod(0o700)
            r.ROOT, r.PHASE, r.PRIVATE_INSTALL_ROOT = root, phase, install
            r.PRIVATE_BATCH_LEDGER = phase / "09-26-BATCH-LEDGER.json"
            r.PRIVATE_REBOOT_BATCH_ID = batch_id
            r.PRIVATE_REBOOT_RESULT = phase / "09-44-RESULT.json"
            r.PRIVATE_REBOOT_BATCHES = phase / "09-44-BATCHES.json"
            r.PRIVATE_REBOOT_DISPOSITION = phase / "09-45-DISPOSITION.json"
            r.PRIVATE_REBOOT_RECONCILIATION = phase / "09-46-RECONCILIATION.json"
            route = r.PrivateRouteContext(install_root=install,
                clearance_path=phase / "09-46-CLEARANCE.json", readiness_path=phase / "09-46-READINESS.json",
                review_path=phase / "09-46-REVIEW.md", ledger_path=r.PRIVATE_BATCH_LEDGER,
                synthetic=True, controller_runner=lambda *_args, **_kwargs: self.fail("native adapter called"))
            route.validate()
            token = "b" * 32
            lease = {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                     "token": token, "state": "held"}
            lease_raw = json.dumps(lease, sort_keys=True).encode() + b"\n"
            lease_sha = hashlib.sha256(lease_raw).hexdigest()
            request = {"schema": "genewhip-private-route-request.v2", "batch_id": batch_id,
                "sequence": 1, "reservation_owner": batch_id, "reservation_root": str(install),
                "reservation_token": token, "expected": {"reservation_sha256": lease_sha,
                "source_sha256": "c" * 64}}
            request_raw = json.dumps(request, sort_keys=True).encode() + b"\n"
            request_sha = hashlib.sha256(request_raw).hexdigest()

            def put(path: Path, raw: bytes) -> str:
                path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                path.parent.chmod(0o700)
                r.write_bytes_exclusive(path, raw)
                path.chmod(0o600)
                return hashlib.sha256(raw).hexdigest()

            put(install / "route-reservation.json", lease_raw)
            put(batch_root / "request-1.json", request_raw)
            claim_raw = json.dumps({"schema": "private-route-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "available", "synthetic": False}, sort_keys=True).encode() + b"\n"
            put(batch_root / "claims/claim-1.json", claim_raw)
            owner_raw = json.dumps({"pid": 123, "pgid": 123, "status": "started",
                "process_group_cleanup": "pending"}, sort_keys=True).encode() + b"\n"
            owner_sha = put(batch_root / "controller-owner-1.json", owner_raw)
            process_raw = json.dumps({"processes": [{"pid": 123, "pgid": 123, "status": "completed",
                "returncode": 1, "process_group_cleanup": "confirmed", "wall_seconds": 0.1}]},
                sort_keys=True).encode() + b"\n"
            process_sha = put(batch_root / "controller-process-1.json", process_raw)
            receipt_raw = b'{"historical_identity":null}\n'
            receipt_sha = put(batch_root / "controller-receipt-1.json", receipt_raw)

            rel = lambda path: path.relative_to(root).as_posix()
            gate_rows = []
            refs = {}
            for i in range(1, 6):
                name = f"gates/{i:02d}"
                meta = b"{}\n"; out = b"gate output\n"; err = b""
                for suffix, raw in (("json", meta), ("stdout", out), ("stderr", err)):
                    path = root / f"build/phase9-private-09-44-gates/{name}.{suffix}"
                    sha = put(path, raw)
                    refs[rel(path)] = sha
                    if suffix == "json": meta_sha = sha
                    elif suffix == "stdout": out_sha = sha
                    else: err_sha = sha
                gate_rows.append({"name": f"gate-{i}", "metadata_path": rel(root / f"build/phase9-private-09-44-gates/{name}.json"),
                    "metadata_sha256": meta_sha, "stdout_path": rel(root / f"build/phase9-private-09-44-gates/{name}.stdout"),
                    "stdout_sha256": out_sha, "stderr_path": rel(root / f"build/phase9-private-09-44-gates/{name}.stderr"),
                    "stderr_sha256": err_sha, "returncode": 0})
            execute_meta = {"stdout_sha256": hashlib.sha256(b"execute output\n").hexdigest()}
            execute_meta_raw = json.dumps(execute_meta, sort_keys=True).encode() + b"\n"
            execute_meta_path = root / "build/phase9-private-09-44-gates/08-execute-batch.json"
            execute_meta_sha = put(execute_meta_path, execute_meta_raw)
            execute_stdout_path = execute_meta_path.with_suffix(".stdout")
            execute_stdout_sha = put(execute_stdout_path, b"execute output\n")
            execute_stderr_path = root / "build/phase9-private-09-44-gates/08-execute-batch.stderr"
            execute_stderr_sha = put(execute_stderr_path, b"failure\n")
            wrapper_path = root / "build/phase9-private-09-44-gates/wrapper.txt"
            wrapper_sha = put(wrapper_path, b"pre-popen failure\n")
            batch = {"batch_id": batch_id, "request_path": rel(batch_root / "request-1.json"),
                "request_sha256": request_sha, "reservation_sha256": lease_sha,
                "controller_receipt_path": rel(batch_root / "controller-receipt-1.json"),
                "controller_receipt_sha256": receipt_sha, "controller_process_receipt_path": rel(batch_root / "controller-process-1.json"),
                "controller_process_receipt_sha256": process_sha, "controller_receipt_batch_id": None,
                "controller_receipt_sequence": None, "controller_receipt_blocker": "invalid-or-incomplete-private-route-receipt",
                "controller_process_group_cleanup": "confirmed", "app_child_cleanup": "unknown",
                "reservation_state": "held", "execute_metadata_path": rel(execute_meta_path),
                "execute_metadata_sha256": execute_meta_sha, "execute_stderr_path": rel(execute_stderr_path),
                "execute_stderr_sha256": execute_stderr_sha}
            result = {"schema": "genewhip-phase9-plan44-result.v1", "plan": "09-44",
                "outcome": "halted-partial", "native_hold": "preserved", "acceptance_eligible": False,
                "retry_invocations": 0, "batch": batch, "pre_reservation_gates": gate_rows,
                "wrapper_pre_popen_failure": {"path": rel(wrapper_path), "sha256": wrapper_sha}}
            batches = {"schema": "genewhip-phase9-plan44-batches.v1", "batches": [dict(batch)]}
            result_raw = json.dumps(result, sort_keys=True).encode() + b"\n"
            batches_raw = json.dumps(batches, sort_keys=True).encode() + b"\n"
            result_sha = put(r.PRIVATE_REBOOT_RESULT, result_raw)
            batches_sha = put(r.PRIVATE_REBOOT_BATCHES, batches_raw)
            disposition = {"schema": "genewhip-phase9-held-batch-disposition.v1", "reservation_state": "held",
                "reservation_mutated": False, "historical_files_modified": False, "native_hold": "preserved",
                "app_child_identity": "unknown", "app_child_activity": "unknown", "app_child_cleanup": "unknown",
                "historical_files": {"result": {"path": rel(r.PRIVATE_REBOOT_RESULT), "sha256": result_sha},
                    "batches": {"path": rel(r.PRIVATE_REBOOT_BATCHES), "sha256": batches_sha},
                    "request": {"path": batch["request_path"], "sha256": request_sha},
                    "controller_receipt": {"path": batch["controller_receipt_path"], "sha256": receipt_sha},
                    "controller_process_receipt": {"path": batch["controller_process_receipt_path"], "sha256": process_sha}}}
            disposition_raw = json.dumps(disposition, sort_keys=True).encode() + b"\n"
            disposition_sha = put(r.PRIVATE_REBOOT_DISPOSITION, disposition_raw)

            prepared = {"event": "prepared", "batch_id": batch_id, "status": "pending",
                "source_sha256": request["expected"]["source_sha256"], "result_sha256": request_sha,
                "launch_state": "not_invoked"}
            prior = [{"event": "audit", "batch_id": f"{i:032x}"} for i in range(11)]
            prior[4] = {"event": "audit", "batch_id": "00000000000000000000000000000004",
                "status": "no-go", "failure_class": "launch_preparation", "source_sha256": "b" * 64,
                "result_sha256": "e" * 64, "cleanup_evidence_sha256": "e" * 64,
                "cleanup_resolution": "not_needed", "launch_state": "not_invoked"}
            ledger = {"schema": "phase9-private-route-batch-ledger.v1", "events": prior + [prepared]}
            put(r.PRIVATE_BATCH_LEDGER, json.dumps(ledger, sort_keys=True).encode() + b"\n")
            r.PRIVATE_REBOOT_RESULT_SHA256, r.PRIVATE_REBOOT_BATCHES_SHA256 = result_sha, batches_sha
            r.PRIVATE_REBOOT_DISPOSITION_SHA256, r.PRIVATE_REBOOT_REQUEST_SHA256 = disposition_sha, request_sha
            r.PRIVATE_REBOOT_LEASE_SHA256, r.PRIVATE_REBOOT_CONTROLLER_SHA256 = lease_sha, receipt_sha
            r.PRIVATE_REBOOT_PROCESS_SHA256 = process_sha

            now = datetime.now(timezone(timedelta(hours=-5)))
            boot_minute = datetime.fromtimestamp((int(now.timestamp()) // 60 + 2) * 60, now.tzinfo)
            capture = boot_minute + timedelta(minutes=2)
            boot_dir = root / "build/phase9-private-09-46"
            boot_dir.mkdir(parents=True, mode=0o700)
            boot_dir.chmod(0o700)
            commands = {}
            boot_stdout = {"who": f"system boot  {boot_minute.strftime('%b %d %H:%M')}\n".encode(),
                "last_reboot": f"reboot   ~  {boot_minute.strftime('%b %d %H:%M')}\n".encode(),
                "date": capture.strftime("%Y-%m-%dT%H:%M:%S%z\n").encode()}
            argv = {"who": ["who", "-b"], "last_reboot": ["last", "reboot"],
                "date": ["date", "+%Y-%m-%dT%H:%M:%S%z"]}
            capture_id = "d" * 32
            for name in argv:
                out_path, err_path = boot_dir / f"{name}.stdout", boot_dir / f"{name}.stderr"
                out_sha = put(out_path, boot_stdout[name]); err_sha = put(err_path, b"")
                started = capture - timedelta(seconds=2); finished = capture - timedelta(seconds=1)
                commands[name] = {"argv": argv[name], "returncode": 0, "capture_id": capture_id,
                    "started_at": started.isoformat(), "finished_at": finished.isoformat(),
                    "stdout_path": rel(out_path), "stdout_sha256": out_sha,
                    "stderr_path": rel(err_path), "stderr_sha256": err_sha}
            boot = {"schema": "genewhip-phase9-boot-evidence.v1", "capture_id": capture_id,
                "capture_time": capture.isoformat(), "commands": commands}
            boot_path = boot_dir / "boot-evidence.json"
            boot_sha = put(boot_path, json.dumps(boot, sort_keys=True).encode() + b"\n")
            early_ns = int((boot_minute - timedelta(minutes=1)).timestamp() * 1_000_000_000)
            for path in root.rglob("*"):
                if path.is_file() and path != boot_path:
                    os.utime(path, ns=(early_ns, early_ns), follow_symlinks=False)

            fake_datetime = type("FakeDateTime", (datetime,), {"now": classmethod(lambda cls, tz=None: capture)})
            cmd = ["--private-route", "--verify-reboot-reconciliation-inputs", rel(batch_root),
                "--clearance-path", rel(route.clearance_path), "--readiness-path", rel(route.readiness_path),
                "--review-path", rel(route.review_path), "--boot-evidence", rel(boot_path), "--timeout-seconds", "60"]
            reconcile_args = ["--private-route", "--reconcile-reboot-held-batch", rel(batch_root),
                "--clearance-path", rel(route.clearance_path), "--readiness-path", rel(route.readiness_path),
                "--review-path", rel(route.review_path), "--boot-evidence", rel(boot_path),
                "--reconciliation-path", rel(r.PRIVATE_REBOOT_RECONCILIATION), "--timeout-seconds", "60"]
            verify_args = ["--private-route", "--verify-reboot-reconciliation", rel(r.PRIVATE_REBOOT_RECONCILIATION),
                "--clearance-path", rel(route.clearance_path), "--readiness-path", rel(route.readiness_path),
                "--review-path", rel(route.review_path), "--boot-evidence", rel(boot_path), "--timeout-seconds", "60"]
            original_lease_sha = hashlib.sha256((install / "route-reservation.json").read_bytes()).hexdigest()
            original_ledger = r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024)
            claim_path = batch_root / "claims/claim-1.json"
            original_claim = claim_path.read_bytes()
            boot_original = boot_path.read_bytes()
            who_path = boot_dir / "who.stdout"
            who_original = who_path.read_bytes()
            with patch.object(r, "private_route_context", return_value=route), \
                 patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r._datetime, "datetime", fake_datetime), redirect_stdout(io.StringIO()):
                def rejected_file_change(path, changed):
                    original = path.read_bytes()
                    path.write_bytes(changed)
                    try:
                        self.assertEqual(r.main(cmd), 2, f"tampered evidence rejected: {path.name}")
                    finally:
                        path.write_bytes(original)

                wrong_who = b"system boot  Nov 12 15:45\n"
                who_path.write_bytes(wrong_who)
                boot_value = json.loads(boot_original)
                boot_value["commands"]["who"]["stdout_sha256"] = hashlib.sha256(wrong_who).hexdigest()
                boot_path.write_bytes(json.dumps(boot_value, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(cmd), 2, "two host boot observations must agree")
                who_path.write_bytes(who_original)
                boot_path.write_bytes(boot_original)

                # Both observations agreeing on an earlier minute still fail the
                # strict artifact-time comparison.
                last_path = boot_dir / "last_reboot.stdout"
                last_original = last_path.read_bytes()
                early_text = (boot_minute - timedelta(minutes=2)).strftime("%b %d %H:%M")
                for name, contents in (("who", f"system boot  {early_text}\n".encode()),
                                        ("last_reboot", f"reboot time  {early_text}\n".encode())):
                    output_path = boot_dir / f"{name}.stdout"
                    output_path.write_bytes(contents)
                    boot_value = json.loads(boot_original)
                    boot_value["commands"][name]["stdout_sha256"] = hashlib.sha256(contents).hexdigest()
                    boot_path.write_bytes(json.dumps(boot_value, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(cmd), 2, "an earlier reboot interval cannot settle later artifacts")
                who_path.write_bytes(who_original)
                last_path.write_bytes(last_original)
                boot_path.write_bytes(boot_original)

                # Equality at minute resolution is not strictly later.
                ledger_stat = r.PRIVATE_BATCH_LEDGER.stat()
                equal_ns = int(boot_minute.timestamp() * 1_000_000_000)
                os.utime(r.PRIVATE_BATCH_LEDGER, ns=(equal_ns, equal_ns))
                self.assertEqual(r.main(cmd), 2, "equal boot/artifact boundary must fail closed")
                os.utime(r.PRIVATE_BATCH_LEDGER, ns=(ledger_stat.st_atime_ns, ledger_stat.st_mtime_ns))

                # Missing transcript, date/zone contradiction, and exact graph
                # digest mismatches all stop before the lease transaction.
                missing_stream = boot_dir / "last_reboot.stderr"
                missing_bytes = missing_stream.read_bytes()
                missing_stream.unlink()
                self.assertEqual(r.main(cmd), 2, "missing boot transcript must fail closed")
                missing_stream.write_bytes(missing_bytes)
                date_path = boot_dir / "date.stdout"
                date_original = date_path.read_bytes()
                wrong_date = (capture + timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S%z\n").encode()
                date_path.write_bytes(wrong_date)
                boot_value = json.loads(boot_original)
                boot_value["commands"]["date"]["stdout_sha256"] = hashlib.sha256(wrong_date).hexdigest()
                boot_path.write_bytes(json.dumps(boot_value, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(cmd), 2, "date transcript must match the numeric-timezone capture")
                date_path.write_bytes(date_original)
                boot_path.write_bytes(boot_original)
                wrong_zone = capture.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S%z\n").encode()
                date_path.write_bytes(wrong_zone)
                boot_value = json.loads(boot_original)
                boot_value["commands"]["date"]["stdout_sha256"] = hashlib.sha256(wrong_zone).hexdigest()
                boot_path.write_bytes(json.dumps(boot_value, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(cmd), 2, "numeric timezone offset disagreement must fail closed")
                date_path.write_bytes(date_original)
                boot_path.write_bytes(boot_original)

                lease_path = install / "route-reservation.json"
                lease_original = lease_path.read_bytes()
                rejected_file_change(lease_path, json.dumps({"schema": "genewhip-private-route-reservation.v1",
                    "owner": batch_id, "token": "d" * 32, "state": "held"}, sort_keys=True).encode() + b"\n")
                receipt_path = batch_root / "controller-receipt-1.json"
                rejected_file_change(receipt_path, receipt_path.read_bytes() + b"tamper\n")
                rejected_file_change(r.PRIVATE_REBOOT_RESULT, r.PRIVATE_REBOOT_RESULT.read_bytes() + b"tamper\n")
                rejected_file_change(r.PRIVATE_REBOOT_DISPOSITION,
                    r.PRIVATE_REBOOT_DISPOSITION.read_bytes() + b"tamper\n")
                request_path = batch_root / "request-1.json"
                for field, value in (("reservation_owner", "f" * 32), ("reservation_root", str(root / "other")),
                                     ("reservation_token", "f" * 32)):
                    request_value = json.loads(request_raw)
                    request_value[field] = value
                    rejected_file_change(request_path,
                        json.dumps(request_value, sort_keys=True).encode() + b"\n")
                owner_path = batch_root / "controller-owner-1.json"
                process_path = batch_root / "controller-process-1.json"
                owner_value = json.loads(owner_path.read_bytes())
                owner_value["pid"] = 124
                rejected_file_change(owner_path, json.dumps(owner_value, sort_keys=True).encode() + b"\n")
                process_value = json.loads(process_path.read_bytes())
                process_value["processes"][0]["pgid"] = 124
                rejected_file_change(process_path, json.dumps(process_value, sort_keys=True).encode() + b"\n")
                self.assertEqual(hashlib.sha256(lease_path.read_bytes()).hexdigest(), original_lease_sha)

                # A no-follow path replacement cannot authenticate a request.
                request_path = batch_root / "request-1.json"
                request_backup = batch_root / "request-race-saved.json"
                os.replace(request_path, request_backup)
                request_path.symlink_to(request_backup.name)
                try:
                    self.assertEqual(r.main(cmd), 2, "symlinked request evidence must be rejected")
                finally:
                    request_path.unlink()
                    os.replace(request_backup, request_path)

                # Both route and ledger mutation locks fail closed before pending
                # persistence, leaving the exact lease unchanged.
                for lock_path in (r.PRIVATE_BATCH_LEDGER.with_suffix(".lock"),
                                  install / "route-reservation.lock"):
                    lock_path.write_bytes(b"contention\n")
                    self.assertEqual(r.main(reconcile_args), 2, "mutation lock contention blocks release")
                    lock_path.unlink()
                self.assertEqual(hashlib.sha256(lease_path.read_bytes()).hexdigest(), original_lease_sha)

                # Swap the batches parent immediately after it is opened. The
                # pinned traversal or later path revalidation must fail before
                # any pending record or lease release is published.
                original_open_child = r._open_archive_child_dir
                swapped = {"done": False}
                saved_batches = install / "batches-saved"
                def swap_batch_parent(parent_fd, name, *, create=False):
                    fd = original_open_child(parent_fd, name, create=create)
                    if name == "batches" and not swapped["done"]:
                        swapped["done"] = True
                        os.replace(install / "batches", saved_batches)
                        (install / "batches").mkdir(mode=0o700)
                    return fd
                with patch.object(r, "_open_archive_child_dir", side_effect=swap_batch_parent):
                    self.assertEqual(r.main(reconcile_args), 2, "replaced batches parent blocks release")
                self.assertTrue(swapped["done"])
                (install / "batches").rmdir()
                os.replace(saved_batches, install / "batches")
                self.assertTrue((install / "route-reservation.json").exists())
                self.assertFalse(r.PRIVATE_REBOOT_RECONCILIATION.exists())

                original_open_chain = r._open_dir_chain
                swapped_install = {"done": False}
                saved_install = root / "install-saved"
                def swap_install_parent(path):
                    fd = original_open_chain(path)
                    if Path(path) == install and not swapped_install["done"]:
                        swapped_install["done"] = True
                        os.replace(install, saved_install)
                        install.mkdir(mode=0o700)
                    return fd
                with patch.object(r, "_open_dir_chain", side_effect=swap_install_parent):
                    self.assertEqual(r.main(reconcile_args), 2, "replaced install root blocks release")
                self.assertTrue(swapped_install["done"])
                install.rmdir()
                os.replace(saved_install, install)
                self.assertTrue((install / "route-reservation.json").exists())
                self.assertFalse(r.PRIVATE_REBOOT_RECONCILIATION.exists())

                claim_path.write_bytes(json.dumps({"schema": "private-route-claim.v1", "batch_id": batch_id,
                    "sequence": 1, "state": "consumed", "synthetic": False}, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(cmd), 2, "reconciliation must not consume or relabel the claim")
                claim_path.write_bytes(original_claim)

                request_path = batch_root / "request-1.json"
                original_reader = r._read_rooted_source
                raced = {"done": False}
                def replace_artifact_during_open(read_root, relative, **kwargs):
                    if relative == rel(request_path) and not raced["done"]:
                        raced["done"] = True
                        backup = request_path.with_name("request-race-original.json")
                        replacement = request_path.with_name("request-race-replacement.json")
                        os.replace(request_path, backup)
                        replacement.write_bytes(request_raw)
                        replacement.chmod(0o600)
                        future = int((boot_minute + timedelta(minutes=2)).timestamp() * 1_000_000_000)
                        os.utime(replacement, ns=(future, future))
                        os.replace(replacement, request_path)
                        try:
                            return original_reader(read_root, relative, **kwargs)
                        finally:
                            os.replace(request_path, replacement)
                            os.replace(backup, request_path)
                            replacement.unlink()
                    return original_reader(read_root, relative, **kwargs)
                with patch.object(r, "_read_rooted_source", side_effect=replace_artifact_during_open):
                    self.assertEqual(r.main(cmd), 2, "replacement bytes must carry replacement timestamps")
                self.assertTrue(raced["done"])
                self.assertEqual(request_path.read_bytes(), request_raw)

                ledger_stat = r.PRIVATE_BATCH_LEDGER.stat()
                future_ns = int((boot_minute + timedelta(minutes=2)).timestamp() * 1_000_000_000)
                os.utime(r.PRIVATE_BATCH_LEDGER, ns=(future_ns, future_ns))
                self.assertEqual(r.main(cmd), 2, "boot interval must be later than the original ledger artifact")
                os.utime(r.PRIVATE_BATCH_LEDGER, ns=(ledger_stat.st_atime_ns, ledger_stat.st_mtime_ns))
                self.assertEqual(r.main(cmd), 0)
                original_write_exclusive = r.write_exclusive
                def fail_pending_write(path, value):
                    if Path(path) == r.PRIVATE_REBOOT_RECONCILIATION:
                        raise OSError("synthetic pending persistence failure")
                    return original_write_exclusive(path, value)
                with patch.object(r, "write_exclusive", side_effect=fail_pending_write):
                    self.assertEqual(r.main(reconcile_args), 2)
                self.assertTrue((install / "route-reservation.json").exists())
                self.assertEqual(hashlib.sha256((install / "route-reservation.json").read_bytes()).hexdigest(),
                    original_lease_sha)
                self.assertEqual(r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024), original_ledger)
                self.assertFalse(r.PRIVATE_REBOOT_RECONCILIATION.exists())

                with patch.object(r, "append_private_batch_event_preserving_history",
                        side_effect=r.RecoveryError("synthetic ledger append failure")):
                    self.assertEqual(r.main(reconcile_args), 2)
                self.assertTrue(r.PRIVATE_REBOOT_RECONCILIATION.exists())
                self.assertTrue((install / "route-reservation.json").exists())
                self.assertEqual(r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024), original_ledger)

                with patch.object(r, "_release_route_reservation_fd",
                        side_effect=r.RecoveryError("synthetic exact lease unlink failure")):
                    self.assertEqual(r.main(reconcile_args), 2)
                self.assertTrue((install / "route-reservation.json").exists())
                self.assertEqual(r.checked_json(r.PRIVATE_REBOOT_RECONCILIATION)["status"], "release-pending")
                self.assertEqual(r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)[-1]["event"],
                    "dispatch-hold-reboot-reconciled")
                pending_lease = lease_path.read_bytes()
                pending_ledger = r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024)
                lease_path.write_bytes(json.dumps({"schema": "genewhip-private-route-reservation.v1",
                    "owner": batch_id, "token": "e" * 32, "state": "held"}, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(reconcile_args), 2, "pending retry rejects a replaced lease")
                lease_path.write_bytes(pending_lease)
                ledger_value = json.loads(pending_ledger)
                ledger_value["events"][-1]["status"] = "tampered"
                r.PRIVATE_BATCH_LEDGER.write_bytes(json.dumps(ledger_value, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(reconcile_args), 2, "pending retry rejects ledger drift")
                r.PRIVATE_BATCH_LEDGER.write_bytes(pending_ledger)

                original_write_replace = r.write_replace
                def fail_final_promotion(path, value):
                    if Path(path) == r.PRIVATE_REBOOT_RECONCILIATION and \
                       value.get("status") == "reconciled-released":
                        raise OSError("synthetic final promotion failure")
                    return original_write_replace(path, value)
                with patch.object(r, "write_replace", side_effect=fail_final_promotion):
                    self.assertEqual(r.main(reconcile_args), 2)
                self.assertFalse((install / "route-reservation.json").exists())
                self.assertEqual(r.checked_json(r.PRIVATE_REBOOT_RECONCILIATION)["status"], "release-pending")
                settled_ledger = r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024)
                settled_value = json.loads(settled_ledger)
                settled_value["events"].pop()
                r.PRIVATE_BATCH_LEDGER.write_bytes(json.dumps(settled_value, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(verify_args), 2,
                    "pending promotion must reject a missing reconciliation ledger event")
                self.assertEqual(r.checked_json(r.PRIVATE_REBOOT_RECONCILIATION)["status"],
                    "release-pending", "missing ledger event must preserve pending HOLD")
                r.PRIVATE_BATCH_LEDGER.write_bytes(settled_ledger)
                settled_value = json.loads(settled_ledger)
                settled_value["events"][-1]["event"] = "wrong-reconciliation-event"
                r.PRIVATE_BATCH_LEDGER.write_bytes(json.dumps(settled_value, sort_keys=True).encode() + b"\n")
                self.assertEqual(r.main(verify_args), 2,
                    "pending promotion must reject a missing or mismatched ledger tail")
                self.assertEqual(r.checked_json(r.PRIVATE_REBOOT_RECONCILIATION)["status"],
                    "release-pending", "invalid ledger tail must preserve pending HOLD")
                r.PRIVATE_BATCH_LEDGER.write_bytes(settled_ledger)
                self.assertEqual(r.main(verify_args), 0, "file-only verifier settles exact pending release")
            self.assertFalse((install / "route-reservation.json").exists())
            self.assertEqual(len(r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)), 13)
            appended_ledger = r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024)
            ledger_close = original_ledger.rfind(b"]")
            self.assertGreaterEqual(ledger_close, 0)
            event_bytes = json.dumps(r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)[-1],
                sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual(appended_ledger[:ledger_close], original_ledger[:ledger_close])
            self.assertTrue(appended_ledger[ledger_close:].startswith(b"," + event_bytes + b"]"))
            record = r.checked_json(r.PRIVATE_REBOOT_RECONCILIATION)
            self.assertIn(rel(r.PRIVATE_BATCH_LEDGER),
                {entry["path"] for entry in record["evidence"]["artifact_roster"]})
            self.assertEqual(record["terminal_resolution"], "terminated-by-host-reboot")
            self.assertEqual(record["app_child_identity"], "unknown")
            self.assertEqual(record["app_child_activity"], "unknown")
            self.assertFalse(record["acceptance_eligible"])
            # Feed the completed synthetic transaction through the production
            # successor repair validator, including its immutable ledger prefix.
            review_raw, readiness_raw = b"synthetic review\n", b"synthetic readiness\n"
            put(route.review_path, review_raw); put(route.readiness_path, readiness_raw)
            put(route.clearance_path, b"synthetic clearance\n")
            source_map = {"synthetic": "5" * 64}
            current_source = hashlib.sha256(json.dumps(source_map, sort_keys=True).encode()).hexdigest()
            readiness = {"status": "conditional-private-route-only", "contract_result": "pass",
                "contract_sha256": "f" * 64}
            repair = {"schema": "phase9-private-route-repair.v6",
                "predecessor_batch_id": prior[4]["batch_id"],
                "predecessor_result_sha256": prior[4]["result_sha256"],
                "predecessor_cleanup_sha256": prior[4]["cleanup_evidence_sha256"],
                "predecessor_cleanup_resolution": "not_needed", "failure_class": "launch_preparation",
                "source_before_sha256": "b" * 64, "source_after_sha256": current_source,
                "correction_summary": "Synthetic reboot cleanup reconciliation.",
                "review_sha256": hashlib.sha256(review_raw).hexdigest(),
                "readiness_sha256": hashlib.sha256(readiness_raw).hexdigest(),
                "contract_sha256": "f" * 64,
                "reboot_reconciliation_path": rel(r.PRIVATE_REBOOT_RECONCILIATION),
                "reboot_reconciliation_sha256": hashlib.sha256(r.read_source(
                    r.PRIVATE_REBOOT_RECONCILIATION)).hexdigest(),
                "reboot_reconciliation_event_sha256": hashlib.sha256(json.dumps(
                    r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)[-1], sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest(),
                "reboot_ledger_prefix_sha256": record["evidence"]["ledger_prefix_sha256"],
                "reboot_ledger_prefix_event_count": 11}
            self.assertEqual(record["status"], "reconciled-released", record)
            self.assertTrue(r.private_route_uses_09_41_abort_binding(route))
            self.assertEqual(r.digest(json.dumps(r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)[:11],
                sort_keys=True, separators=(",", ":")).encode()), record["evidence"]["ledger_prefix_sha256"])
            r.validate_private_route_batch_repair_record(r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER),
                repair, route, readiness, current_source=current_source,
                review_sha=hashlib.sha256(review_raw).hexdigest(),
                readiness_sha=hashlib.sha256(readiness_raw).hexdigest())
            events_now = r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)
            # The real 09-43 predecessor has current-absence cleanup. The
            # reboot repair branch must carry that exact audited proof forward;
            # this helper seam preserves the immutable predecessor ledger row.
            absence_predecessor = dict(events_now[4], cleanup_resolution="current_absence_observed")
            with patch.object(r, "private_audited_predecessor_cleanup",
                              return_value={"schema": "synthetic-cleanup"}) as cleanup_resolver:
                self.assertEqual(r.private_reboot_predecessor_cleanup(absence_predecessor, route),
                    {"schema": "synthetic-cleanup"})
                cleanup_resolver.assert_called_once_with(absence_predecessor, route)
            repair_path = phase / "09-46-REPAIR.json"
            put(repair_path, json.dumps(repair, sort_keys=True).encode() + b"\n")
            repair_bytes = repair_path.read_bytes()
            events_now = r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)
            for kwargs in (
                    {"current_source": "0" * 64, "review_sha": repair["review_sha256"],
                     "readiness_sha": repair["readiness_sha256"]},
                    {"current_source": current_source, "review_sha": "0" * 64,
                     "readiness_sha": repair["readiness_sha256"]},
                    {"current_source": current_source, "review_sha": repair["review_sha256"],
                     "readiness_sha": "0" * 64}):
                with self.assertRaises(r.RecoveryError):
                    r.validate_private_route_batch_repair_record(events_now, repair, route, readiness,
                        current_source=kwargs["current_source"], review_sha=kwargs["review_sha"],
                        readiness_sha=kwargs["readiness_sha"])
            copied_route = replace(route, review_path=phase / "09-43-REVIEW.md")
            with self.assertRaises(r.RecoveryError):
                r.validate_private_route_batch_repair_record(events_now, repair, copied_route, readiness,
                    current_source=current_source, review_sha=repair["review_sha256"],
                    readiness_sha=repair["readiness_sha256"])
            missing_reconciliation = dict(repair)
            missing_reconciliation.pop("reboot_reconciliation_sha256")
            repair_path.write_bytes(json.dumps(missing_reconciliation, sort_keys=True).encode() + b"\n")
            app = root / "synthetic-app"; module = root / "build/phase9-regression/genewhip_libretro.dylib"
            fixture = root / "fixtures/independent-game-v2/game.bin"
            for path in (app, module, fixture):
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                put(path, b"synthetic artifact\n")
            install_record = {"synthetic": True, "manifest_file_sha256": "6" * 64,
                "portable_marker_sha256": "4" * 64}
            put(install / "install-record.json", json.dumps(install_record).encode() + b"\n")
            route = r.private_route_context(route)
            controller_sha = "9" * 64
            class RepairAdmissionReached(Exception):
                pass
            with patch.object(r, "verify_private_route_readiness", return_value=readiness), \
                 patch.object(r, "private_route_controller_identity", return_value=(controller_sha, "8" * 64)), \
                 patch.object(r, "child_consumer", return_value=SimpleNamespace(
                     private_config_bytes=lambda _root: b"synthetic config\n")), \
                 patch.object(r, "validate_private_install", return_value={"app_executable": str(app),
                     "manifest_sha256": "7" * 64, "manifest_file_sha256": "6" * 64}), \
                 patch.object(r, "source_digests", return_value=source_map):
                self.assertFalse(os.path.lexists(install / "route-reservation.json"))
                with patch.object(r, "source_digests", return_value={"synthetic": "0" * 64}):
                    with self.assertRaises(r.RecoveryError):
                        r.prepare_private_route_batch(repair_path, route)
                self.assertFalse(os.path.lexists(install / "route-reservation.json"),
                    "source drift must fail before reservation")
                put(phase / "09-43-REVIEW.md", b"different review bytes\n")
                with self.assertRaises(r.RecoveryError):
                    r.prepare_private_route_batch(repair_path,
                        replace(route, review_path=phase / "09-43-REVIEW.md"))
                self.assertFalse(os.path.lexists(install / "route-reservation.json"),
                    "review path drift must fail before reservation")
                with patch.object(r, "verify_private_route_readiness",
                                  return_value=dict(readiness, contract_sha256="0" * 64)):
                    with self.assertRaises(r.RecoveryError):
                        r.prepare_private_route_batch(repair_path, route)
                self.assertFalse(os.path.lexists(install / "route-reservation.json"),
                    "readiness drift must fail before reservation")
                with self.assertRaises(r.RecoveryError):
                    r.prepare_private_route_batch(repair_path, route)
                self.assertFalse(os.path.lexists(install / "route-reservation.json"),
                    "prepare must reject a missing reconciliation binding before reservation")
                repair_path.write_bytes(repair_bytes)
                prepared_batch = r.prepare_private_route_batch(repair_path, route)
            runner_calls = []
            route = replace(route, controller_runner=lambda *_a, **_k: runner_calls.append(True))
            original_discriminator = r.private_route_request_discriminator_valid
            class RepairAdmissionReached(Exception):
                pass
            with patch.object(r, "verify_private_route_readiness", return_value=readiness), \
                 patch.object(r, "private_route_request_discriminator_valid",
                    side_effect=lambda request, **kw: original_discriminator(
                        request, root=kw.get("root"), authenticate_clearance=False)), \
                 patch.object(r, "child_consumer", return_value=SimpleNamespace(
                     private_config_bytes=lambda _root: b"synthetic config\n")), \
                 patch.object(r, "validate_private_install", return_value={"app_executable": str(app),
                     "manifest_sha256": "7" * 64, "manifest_file_sha256": "6" * 64}), \
                 patch.object(r, "source_digests", return_value=source_map), \
                 patch.object(r, "private_route_controller_identity", side_effect=RepairAdmissionReached):
                repair_path.write_bytes(json.dumps(missing_reconciliation, sort_keys=True).encode() + b"\n")
                with self.assertRaises(r.RecoveryError):
                    r.execute_private_route_batch(Path(prepared_batch["request"]), route=route)
                repair_path.write_bytes(repair_bytes)
                missing_path = r.PRIVATE_REBOOT_RECONCILIATION.with_name("09-46-RECONCILIATION.saved")
                os.replace(r.PRIVATE_REBOOT_RECONCILIATION, missing_path)
                try:
                    with self.assertRaises((r.RecoveryError, OSError)):
                        r.execute_private_route_batch(Path(prepared_batch["request"]), route=route)
                finally:
                    os.replace(missing_path, r.PRIVATE_REBOOT_RECONCILIATION)
                with self.assertRaises(r.RecoveryError):
                    r.execute_private_route_batch(Path(prepared_batch["request"]), route=replace(
                        route, review_path=phase / "09-43-REVIEW.md"))
                request_path = Path(prepared_batch["request"])
                request_bytes = request_path.read_bytes()
                request_value = json.loads(request_bytes)
                request_value["reservation_token"] = "f" * 32
                request_path.write_bytes(json.dumps(request_value, sort_keys=True).encode() + b"\n")
                with self.assertRaises(r.RecoveryError):
                    r.execute_private_route_batch(request_path, route=route)
                request_path.write_bytes(request_bytes)
                with patch.object(r, "source_digests", return_value={"synthetic": "0" * 64}):
                    with self.assertRaises(r.RecoveryError):
                        r.execute_private_route_batch(request_path, route=route)
                changed_readiness = dict(readiness, contract_sha256="0" * 64)
                with patch.object(r, "verify_private_route_readiness", return_value=changed_readiness):
                    with self.assertRaises(r.RecoveryError):
                        r.execute_private_route_batch(request_path, route=route)
                with self.assertRaises(RepairAdmissionReached):
                    r.execute_private_route_batch(request_path, route=route)
            self.assertEqual(runner_calls, [], "successor admission validates repair before adapter dispatch")

    def test_private_route_diagnostic_receipt_contract(self):
        r = recovery_module()
        consumer = r.child_consumer()
        with tempfile.TemporaryDirectory(prefix="gw09-diagnostic-receipt-") as temp:
            root = Path(temp).resolve()
            root.chmod(0o700)
            expected = {key: f"{index + 1:x}" * 64 for index, key in enumerate((
                "app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
                "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
                "authority_sha256", "review_sha256", "readiness_sha256", "portable_marker_sha256",
                "source_sha256", "readiness_path", "review_path"))}
            request = {"schema": "genewhip-private-route-request.v2", "policy": "D-22",
                "batch_id": "a" * 32, "sequence": 1, "first_audit_sha256": None,
                "private_root": str(root), "config": str(root / "retroarch.cfg"),
                "app": "/unused/RetroArch", "module": "/unused/module", "fixture": "/unused/fixture",
                "claim_root": str(root / "claims"), "reservation_root": str(root),
                "reservation_owner": "a" * 32, "reservation_token": "synthetic-token",
                "authority": {}, "decision": {}, "expected": expected,
                "dispatch_clearance_path": "synthetic-clearance.json",
                "dispatch_clearance_sha256": "e" * 64,
                "runtime_dispatch": ["prelaunch", "runtime", "action-refresh"]}
            request_path = root / "request-1.json"
            r.write_bytes_exclusive(request_path, (json.dumps(request, sort_keys=True) + "\n").encode())
            receipt_path = root / "controller-receipt-1.json"
            command = [str(harness_binary()), "--private-route-diagnostic-catch-contract",
                "--request", str(request_path), "--receipt", str(receipt_path),
                "--project-root", str(root)]
            result = run_harness_recorded(command, timeout=min(15, remaining()))
            self.assertEqual(result.returncode, 1, result.stderr.decode(errors="replace"))
            receipt = json.loads(r.read_source(receipt_path, limit=256 * 1024))
            self.assertEqual(receipt.get("batch_id"), request["batch_id"], receipt)
            audited = consumer.audit_private_route_receipt(receipt, private_root=root)
            self.assertEqual(audited["outcome"], "no-go")
            self.assertFalse(audited["acceptance_eligible"])
            self.assertEqual(receipt["sequence"], request["sequence"])
            self.assertEqual(receipt["request_sha256"], r.digest(r.read_source(request_path)))
            self.assertEqual(receipt["dispatch_clearance_sha256"], request["dispatch_clearance_sha256"])
            self.assertEqual(receipt["blocker"], "diagnostic-authorization:unsafe-request")
            self.assertEqual(receipt["stage_failure"]["schema"], "private-route-diagnostic-failure.v1")
            self.assertEqual(receipt["stage_failure"]["stage"], "authorization")
            self.assertEqual(receipt["stage_failure"]["status"], "unsafe-request")
            self.assertEqual(receipt["stage_failure"]["launch_state"], "not_invoked")
            self.assertEqual(receipt["stage_failure"]["app_child_identity"], "unknown")
            self.assertEqual(receipt["stage_failure"]["app_child_activity"], "unknown")
            self.assertEqual(receipt["stage_failure"]["app_child_cleanup"], "unknown")
            self.assertEqual(receipt["native_activity"], {"launches": 0, "key_events": 0, "captures": 0,
                "permission_queries": 0, "global_process_queries": 0})

            # Exercise the production catch projection for the two stages where permission
            # evidence differs. These audited-native-shaped receipts are synthetic contract
            # fixtures; the harness asserts that the native-call spy remains unchanged.
            for stage, expected_queries in (("capability-preflight", None), ("session-execution", 1)):
                projection = run_harness_recorded([str(harness_binary()),
                    "--private-route-diagnostic-projection-contract", "--request", str(request_path),
                    f"--stage={stage}"], timeout=min(15, remaining()))
                self.assertEqual(projection.returncode, 0, projection.stderr.decode(errors="replace"))
                projected = json.loads(projection.stdout)
                self.assertEqual(projected["test_contract_fixture"], "synthetic")
                self.assertEqual(projected["test_contract_native_call_delta"], 0)
                projected_receipt = projected["receipt"]
                projected_activity = projected_receipt["native_activity"]
                self.assertEqual(projected_activity["permission_queries"], expected_queries)
                self.assertEqual(consumer.audit_private_route_receipt(projected_receipt,
                    private_root=root)["outcome"], "no-go")
                if stage == "capability-preflight":
                    self.assertEqual(projected_receipt["stage_failure"]["launch_state"], "not_invoked")
                else:
                    self.assertEqual(projected_receipt["stage_failure"]["launch_state"], "unknown")
                    self.assertIsNone(projected_activity["launches"])
                    self.assertIsNone(projected_activity["key_events"])
                    self.assertIsNone(projected_activity["captures"])

            after_session = copy.deepcopy(receipt)
            after_session["stage_failure"]["stage"] = "receipt-versioning"
            after_session["stage_failure"]["launch_state"] = "unknown"
            after_session["native_activity"].update({"launches": None, "key_events": None,
                "captures": None})
            with self.assertRaisesRegex(consumer.CandidateError, "private-route-diagnostic-blocker-join"):
                consumer.audit_private_route_receipt(after_session, private_root=root)
            after_session["blocker"] = "diagnostic-receipt-versioning:unsafe-request"
            self.assertEqual(consumer.audit_private_route_receipt(after_session,
                private_root=root)["outcome"], "no-go")
            impossible_no_launch = copy.deepcopy(after_session)
            impossible_no_launch["stage_failure"]["launch_state"] = "not_invoked"
            with self.assertRaisesRegex(consumer.CandidateError, "private-route-stage-failure"):
                consumer.audit_private_route_receipt(impossible_no_launch, private_root=root)

            legacy = copy.deepcopy(receipt)
            legacy["schema"] = "genewhip-retroarch-private-route-receipt.v1"
            for key in ("request_version", "request_sha256", "dispatch_clearance_sha256"):
                legacy.pop(key)
            self.assertEqual(consumer.audit_private_route_receipt(legacy)["outcome"], "no-go")

            changed = copy.deepcopy(request)
            changed["batch_id"] = "b" * 32
            r.write_replace(request_path, changed)
            with self.assertRaisesRegex(consumer.CandidateError, "private-route-v2-request-or-dispatch-join"):
                consumer.audit_private_route_receipt(receipt, private_root=root)

            malformed = copy.deepcopy(request)
            malformed["sequence"] = True
            r.write_replace(request_path, malformed)
            malformed_receipt_path = root / "malformed-receipt.json"
            malformed_result = run_harness_recorded([str(harness_binary()), "--private-route-diagnostic-catch-contract",
                "--request", str(request_path), "--receipt", str(malformed_receipt_path),
                "--project-root", str(root)],
                timeout=min(15, remaining()))
            self.assertEqual(malformed_result.returncode, 1, malformed_result.stderr.decode(errors="replace"))
            malformed_receipt = json.loads(r.read_source(malformed_receipt_path, limit=256 * 1024))
            self.assertIsNone(malformed_receipt["batch_id"])
            self.assertIsNone(malformed_receipt["sequence"])
            with self.assertRaisesRegex(consumer.CandidateError, "private-route-identity"):
                consumer.audit_private_route_receipt(malformed_receipt, private_root=root)

    def test_historical_dispatch_hold_cli_is_read_only_and_rejects_current_authority(self):
        r = recovery_module()
        output = io.StringIO()
        args = ["--private-route", "--verify-dispatch-hold-historical-facts",
                str(r.PHASE / "09-39-RECONCILIATION.json"), "--timeout-seconds", "60"]
        with redirect_stdout(output):
            try:
                status = r.main(args)
            except SystemExit as exc:
                status = exc.code
        self.assertEqual(status, 0)
        proof = json.loads(output.getvalue())
        self.assertEqual(proof["status"], "reconciled-released")
        self.assertEqual(proof["outcome"], "no-go")
        self.assertFalse(proof["acceptance_eligible"])
        self.assertEqual(proof["native_hold"], "preserved")
        with self.assertRaises(SystemExit):
            r.main([*args, "--readiness-path", "current-readiness.json"])

    def test_contract_group_partition_is_deterministic_and_complete(self):
        cases = [unittest.FunctionTestCase(lambda: None) for _ in range(7)]
        groups = [partition_contract_cases(cases, index, 3) for index in range(3)]
        self.assertEqual([case for group in groups for case in group], cases)
        self.assertEqual(len({id(case) for group in groups for case in group}), len(cases))
        with self.assertRaisesRegex(ValueError, "outside discovered roster"):
            partition_contract_cases(cases, 3, 3)

    def test_private_predispatch_ledger_accepts_only_exact_successor_chain(self):
        r = recovery_module()
        prepared31 = {"event": "prepared", "batch_id": r.PRIVATE_PREDISPATCH_BATCH_ID,
            "status": "pending", "launch_state": "not_invoked"}
        reconciled31 = {"event": "predispatch-reconciled", "batch_id": r.PRIVATE_PREDISPATCH_BATCH_ID,
            "status": "no-go", "outcome": "no-go", "launch_state": "not_invoked",
            "controller_dispatch": "not-reached", "acceptance_eligible": False,
            "evidence_sha256": "1" * 64}
        predecessor = {"event": "audit", "batch_id": r.PRIVATE_CONSUMER_CHAIN_PREDECESSOR_BATCH_ID,
            "status": "no-go", "outcome": "no-go", "failure_class": "session_timeout",
            "cleanup_resolution": "current_absence_observed"}
        prepared34 = {"event": "prepared", "batch_id": r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
            "status": "pending", "launch_state": "not_invoked"}
        reconciled34 = {"event": "predispatch-reconciled",
            "batch_id": r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID, "status": "no-go",
            "outcome": "no-go", "launch_state": "not_invoked", "controller_dispatch": "not-reached",
            "acceptance_eligible": False, "evidence_sha256": "2" * 64}
        exact = [predecessor, prepared31, reconciled31, prepared34, reconciled34]
        self.assertTrue(r.private_predispatch_reconciliation_chain_tail_valid(
            exact, prepared31, reconciled31))
        self.assertTrue(r.private_predispatch_reconciliation_chain_tail_valid(
            [prepared31, reconciled31], prepared31, reconciled31))
        invalid = (
            exact[:-1],
            [predecessor, reconciled31, prepared31, prepared34, reconciled34],
            [predecessor, prepared31, reconciled31, prepared34, reconciled34, {"event": "unknown"}],
            [predecessor, prepared31, reconciled31, prepared34, reconciled34, reconciled34],
            [{**predecessor, "batch_id": "f" * 32}, prepared31, reconciled31, prepared34, reconciled34],
        )
        for suffix in invalid:
            self.assertFalse(r.private_predispatch_reconciliation_chain_tail_valid(
                suffix, prepared31, reconciled31), suffix)

    def test_private_predispatch_fact_verifier_accepts_exact_synthetic_five_event_chain(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-ledger-tail-") as temp:
            root=Path(temp).resolve(); install=root/'install'; install.mkdir(mode=0o700)
            ledger=root/'ledger.json'
            route=r.PrivateRouteContext(install_root=install, ledger_path=ledger,
                synthetic=True, controller_runner=lambda *_a, **_k: None)
            facts={"result_sha256":"a"*64,"batches_sha256":"b"*64,"request_sha256":"c"*64,
                "claim_sha256":"d"*64,"ledger_event_sha256":"e"*64,"reservation_sha256":"f"*64,
                "reservation_token_sha256":"1"*64,"source_sha256":"2"*64}
            prepared31={"event":"prepared","batch_id":r.PRIVATE_PREDISPATCH_BATCH_ID,
                "status":"pending","result_sha256":"3"*64,"launch_state":"not_invoked"}
            reconciled31={"event":"predispatch-reconciled","batch_id":r.PRIVATE_PREDISPATCH_BATCH_ID,
                "status":"no-go","outcome":"no-go","launch_state":"not_invoked",
                "controller_dispatch":"not-reached","acceptance_eligible":False,
                "evidence_sha256":r.digest(json.dumps(facts,sort_keys=True,separators=(",",":")).encode())}
            predecessor={"event":"audit","batch_id":r.PRIVATE_CONSUMER_CHAIN_PREDECESSOR_BATCH_ID,
                "status":"no-go","outcome":"no-go","failure_class":"session_timeout",
                "cleanup_resolution":"current_absence_observed"}
            prepared34={"event":"prepared","batch_id":r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
                "status":"pending","launch_state":"not_invoked"}
            reconciled34={"event":"predispatch-reconciled",
                "batch_id":r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,"status":"no-go",
                "outcome":"no-go","launch_state":"not_invoked","controller_dispatch":"not-reached",
                "acceptance_eligible":False,"evidence_sha256":"4"*64}
            exact=[predecessor,prepared31,reconciled31,prepared34,reconciled34]
            record={"schema":"phase9-private-predispatch-reconciliation.v1",
                "batch_id":r.PRIVATE_PREDISPATCH_BATCH_ID,"status":"reconciled-released",
                "outcome":"no-go","acceptance_eligible":False,"native_hold":"preserved",
                "controller_dispatch":"not-reached","historical_terminal":"unknown",
                "historical_reap":"unknown","claim_state":"available",
                "reservation":"released-exact-owned-lease",**facts}
            record_path=root/'record.json'; r.write_exclusive(record_path,record)
            def verify(events):
                r.write_replace(ledger,{"schema":"phase9-private-route-batch-ledger.v1","events":events})
                with patch.object(r,"private_predispatch_inputs",return_value=facts):
                    return r.verify_private_predispatch_reconciliation_facts(record_path,route)
            self.assertEqual(verify(exact)["status"],"reconciled-released")
            self.assertEqual(verify([prepared31,reconciled31])["status"],"reconciled-released")
            invalid=(exact[:-1],[predecessor,reconciled31,prepared31,prepared34,reconciled34],
                exact+[{"event":"unknown"}],exact+[reconciled34],
                [{**predecessor,"batch_id":"5"*32},prepared31,reconciled31,prepared34,reconciled34],
                [predecessor,prepared31,prepared31,reconciled31,prepared34,reconciled34])
            for events in invalid:
                with self.assertRaisesRegex(r.RecoveryError,"predispatch-reconciliation-ledger-missing"):
                    verify(events)

    def test_dispatch_clearance_cli_is_a_file_only_selector(self):
        with tempfile.TemporaryDirectory(prefix="gw09-clearance-cli-", dir=ROOT / "build") as temp:
            candidate = Path(temp) / "clearance.json"
            candidate.write_text("{}", encoding="utf-8")
            run = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/evidence/retroarch_recovery.py"),
                                  "--verify-dispatch-clearance", candidate.relative_to(ROOT).as_posix()], cwd=ROOT,
                                 capture_output=True, timeout=10, check=False)
            combined = run.stdout + run.stderr
            self.assertNotIn(b"unrecognized arguments", combined)
            self.assertNotIn(b"usage: retroarch_recovery", combined)
            self.assertIn(b"dispatch-clearance", combined)

    def test_dispatch_clearance_joins_original_synthetic_bytes_and_unknown_runtime(self):
        r = recovery_module()
        consumer = r.child_consumer()
        with self.assertRaisesRegex(consumer.CandidateError, "private-route-receipt-schema-or-provenance"):
            consumer.audit_private_route_receipt({"schema": "genewhip-retroarch-private-route-receipt.v2",
                "policy": "D-22", "acceptance_eligible": False})
        with tempfile.TemporaryDirectory(prefix="gw09-dispatch-clearance-") as temp:
            root = Path(temp)
            from unittest.mock import patch
            artifact_paths = {name: f"{name}.bin" for name in (
                "source_archive", "controller", "build_manifest", "transcript", "code_review",
                "security_review", "coverage_review", "d21_policy", "d22_authority", "config_policy")}
            artifact_paths["source_archive"] = "archive/manifest.json"
            artifact_bytes = {name: ("synthetic-original:" + name).encode() for name in artifact_paths}
            artifact_bytes["controller"] = harness_binary().read_bytes()
            source_files = {Path(path).relative_to(ROOT).as_posix(): Path(path).read_bytes()
                            for path in r.SOURCES}
            source_map = {path: r.digest(raw) for path, raw in sorted(source_files.items())}
            source_commit = "a" * 40
            archive_inventory = [{"path": path, "sha256": r.digest(raw), "byte_count": len(raw)}
                                 for path, raw in sorted(source_files.items())]
            source_set_id = r._source_set_sha256(archive_inventory)
            archive_record = {"schema": "private-source-preservation.v1", "source_commit": source_commit,
                "source_set_sha256": source_set_id, "files": archive_inventory, "manifest_complete": True}
            artifact_bytes["source_archive"] = (json.dumps(archive_record, sort_keys=True, indent=2) + "\n").encode()
            artifact_bytes["build_manifest"] = json.dumps({"source_before_sha256": source_map,
                "source_after_sha256": source_map,
                "binary_sha256": r.digest(artifact_bytes["controller"])}).encode()
            artifact_bytes["transcript"] = b"Ran 60 tests in <elapsed>s\nOK\n"
            artifact_bytes["d21_policy"] = json.dumps(r.POLICY, sort_keys=True, separators=(",", ":")).encode()
            artifact_bytes["d22_authority"] = json.dumps(r.PRIVATE_ROUTE_POLICY, sort_keys=True,
                                                         separators=(",", ":")).encode()
            temp_install_root = root / "build/phase9-private-retroarch"
            artifact_bytes["config_policy"] = consumer.private_config_bytes(temp_install_root / "batch-config-policy")
            review_identity = {
                "source_commit": source_commit,
                "source_set_id": source_set_id,
                "archive_manifest_sha256": r.digest(artifact_bytes["source_archive"]),
                "controller_sha256": r.digest(artifact_bytes["controller"]),
                "controller_build_manifest_sha256": r.digest(artifact_bytes["build_manifest"]),
                "contract_transcript_sha256": r.digest(artifact_bytes["transcript"]),
            }
            review_bytes = ("---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
                "".join(f"{key}: {value}\n" for key, value in review_identity.items()) +
                "reviewed_source_sha256:\n" +
                "".join(f"  {path}: {sha}\n" for path, sha in sorted(source_map.items())) + "---\n").encode()
            for name in ("code_review", "security_review", "coverage_review"):
                artifact_bytes[name] = review_bytes
            for name, relpath in artifact_paths.items():
                (root / relpath).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                (root / relpath).write_bytes(artifact_bytes[name])
            for relative, raw in source_files.items():
                source_path = root / relative
                archive_path = root / "archive" / relative
                source_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                archive_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                source_path.write_bytes(raw)
                archive_path.write_bytes(raw)
            for name, source_path in (("d21_policy", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-22-AUTHORITY.json"),
                                      ("d22_authority", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-25-AUTHORITY.json")):
                (root / artifact_paths[name]).write_bytes((ROOT / source_path).read_bytes())
                artifact_bytes[name] = (root / artifact_paths[name]).read_bytes()
            # Swift's independent production gate reads the same canonical policy files from its project root.
            for relative in (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-22-AUTHORITY.json",
                             ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-25-AUTHORITY.json"):
                target = root / relative
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                target.write_bytes((ROOT / relative).read_bytes())
            record = {"schema": "phase9-private-dispatch-clearance.v1",
                "source_map": [{"path": path, "sha256": sha} for path, sha in sorted(source_map.items())],
                "source_commit": source_commit,
                "status": "conditional-launch-only", "acceptance_eligible": False,
                "runtime": {"permission": "not-observed", "child": "not-observed", "window": "not-observed",
                    "session": "not-observed", "native_activity": "not-observed"}}
            for name, relpath in artifact_paths.items():
                record[name] = {"path": relpath, "sha256": r.digest(artifact_bytes[name])}
            route_dir = root / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            route_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            record_path = route_dir / "09-48-CLEARANCE.json"
            request_path = root / "request.json"
            dispatch_route = r.PrivateRouteContext(install_root=temp_install_root,
                clearance_path=record_path, readiness_path=route_dir / "09-48-READINESS.json",
                review_path=route_dir / "09-48-REVIEW.md")
            def write_clearance_and_request(request_source=None):
                raw = (json.dumps(record, sort_keys=True) + "\n").encode()
                record_path.write_bytes(raw)
                batch_id = "a" * 32
                readiness_raw = b'{"schema":"phase9-private-dispatch-readiness.v1"}\n'
                dispatch_route.readiness_path.write_bytes(readiness_raw)
                dispatch_route.review_path.write_bytes(artifact_bytes["code_review"])
                root_batch = root / "build/phase9-private-retroarch/batches" / batch_id
                install_record = {"manifest_file_sha256": "5" * 64,
                    "portable_marker_sha256": "9" * 64}
                install = {"app_executable": str(root / "app/RetroArch"),
                    "manifest_sha256": "4" * 64}
                request = r.private_route_request_from_values(dispatch_route, batch_id=batch_id,
                    batch_root=root_batch, reservation_token="b" * 32,
                    reservation_sha="6" * 64,
                    config_raw=consumer.private_config_bytes(temp_install_root / "batch-config-policy"),
                    install=install, install_record=install_record,
                    app_sha="1" * 64, module_sha="2" * 64, fixture_sha="3" * 64,
                    source=source_map if request_source is None else request_source)
                request_path.write_text(json.dumps(request, sort_keys=True), encoding="utf-8")
                request_path.chmod(0o600)
            with patch.object(r, "ROOT", root), patch.object(r, "PHASE", route_dir), \
                 patch.object(r, "PRIVATE_09_48_CLEARANCE", record_path), \
                 patch.object(r, "PRIVATE_09_48_READINESS", dispatch_route.readiness_path), \
                 patch.object(r, "PRIVATE_09_48_REVIEW", dispatch_route.review_path), \
                 patch.object(r, "SOURCES", tuple(root / p for p in source_files)), \
                 patch.object(r, "PRIVATE_INSTALL_ROOT", temp_install_root), patch.object(r, "child_consumer",
                    return_value=consumer), patch.object(r, "verify_private_source_archive",
                    return_value=archive_record):
                write_clearance_and_request()
                clearance_value = r.verify_dispatch_clearance(record_path)
                self.assertEqual(clearance_value["acceptance_eligible"], False)
                self.assertEqual(clearance_value["source_map"], record["source_map"])
                successor_readiness = {"status": "conditional-launch-only", "acceptance_eligible": False,
                    "native_activity": "none"}
                with patch.object(r, "PRIVATE_09_48_CLEARANCE", record_path), \
                     patch.object(r, "PRIVATE_09_48_READINESS", dispatch_route.readiness_path), \
                     patch.object(r, "PRIVATE_09_48_REVIEW", dispatch_route.review_path), \
                     patch.object(r, "verify_private_09_48_historical_supplement",
                         return_value={"status": "verified"}), \
                     patch.object(r, "verify_successor_readiness", return_value=successor_readiness), \
                     patch.object(r, "verify_private_batch_repair_record",
                         return_value={"status": "repair-record-verified"}):
                    consumed = r.verify_private_successor_route_inputs(dispatch_route)
                self.assertEqual(consumed["source_map"], record["source_map"])
                valid_swift = run_harness_recorded([str(harness_binary()), "--successor-clearance-contract",
                    "--request", "request.json"], cwd=root.resolve(), timeout=remaining())
                self.assertEqual(valid_swift.returncode, 0, valid_swift.stdout + valid_swift.stderr)
                admission_swift = run_harness_recorded([str(harness_binary()), "--controller-admission-contract",
                    "--request", "request.json"], cwd=root.resolve(), timeout=remaining())
                self.assertEqual(admission_swift.returncode, 0, admission_swift.stdout + admission_swift.stderr)
                admission_proof = json.loads(admission_swift.stdout)
                self.assertEqual(admission_proof["schema"], "phase9-private-controller-admission.v1")
                self.assertEqual(admission_proof["dispatch_clearance_sha256"], r.digest(record_path.read_bytes()))
                self.assertEqual(admission_proof["controller_sha256"], r.digest(harness_binary().read_bytes()))
                self.assertEqual(admission_proof["native_calls"], 0)
                self.assertFalse(admission_proof["acceptance_eligible"])
                original_request_raw = request_path.read_bytes()
                alternate_clearance_path = root / "alternate-clearance.json"
                alternate_clearance_path.write_bytes(record_path.read_bytes())
                alternate_request = json.loads(original_request_raw)
                alternate_request["dispatch_clearance_path"] = "alternate-clearance.json"
                request_path.write_text(json.dumps(alternate_request, sort_keys=True), encoding="utf-8")
                request_path.chmod(0o600)
                changed_clearance_path_run = run_harness_recorded([str(harness_binary()),
                    "--successor-clearance-contract", "--request", "request.json"],
                    cwd=root.resolve(), timeout=remaining())
                self.assertNotEqual(changed_clearance_path_run.returncode, 0,
                    "v2 authorization must reject an alternate in-project clearance with identical bytes")
                request_path.write_bytes(original_request_raw); request_path.chmod(0o600)
                malformed_request = json.loads(original_request_raw)
                malformed_request["runtime_dispatch"] = [{"stage": "prelaunch"}, {"stage": "runtime"},
                    {"stage": "action-refresh"}]
                request_path.write_text(json.dumps(malformed_request, sort_keys=True), encoding="utf-8")
                request_path.chmod(0o600)
                malformed_run = run_harness_recorded([str(harness_binary()), "--controller-admission-contract",
                    "--request", "request.json"], cwd=root.resolve(), timeout=remaining())
                self.assertNotEqual(malformed_run.returncode, 0)
                request_path.write_bytes(original_request_raw); request_path.chmod(0o600)
                original_readiness = dispatch_route.readiness_path.read_bytes()
                dispatch_route.readiness_path.write_bytes(original_readiness + b" ")
                stale_readiness_run = run_harness_recorded([str(harness_binary()), "--controller-admission-contract",
                    "--request", "request.json"], cwd=root.resolve(), timeout=remaining())
                self.assertNotEqual(stale_readiness_run.returncode, 0)
                dispatch_route.readiness_path.write_bytes(original_readiness)
                for permission_result in ("true", "false", "error"):
                    receipt_path = root / f"hold-{permission_result}.json"
                    capability_run = run_harness_recorded([str(harness_binary()), "--dispatch-hold-contract",
                        "--request", "request.json", "--receipt", receipt_path.name,
                        "--permission", permission_result], cwd=root.resolve(), timeout=remaining())
                    capability_output = capability_run.stdout.decode(errors="replace") + \
                        capability_run.stderr.decode(errors="replace")
                    self.assertEqual(capability_run.returncode, 0, capability_output)
                    capability_record = json.loads(capability_run.stdout)
                    if permission_result == "true":
                        self.assertEqual(capability_record["outcome"], "capability-available")
                        self.assertFalse(receipt_path.exists())
                        self.assertEqual(capability_record["native_calls"], 0)
                    else:
                        self.assertEqual(capability_record["schema"], "private-native-dispatch-hold.v2")
                        self.assertEqual(capability_record["blocker"], "permission-unavailable" if
                            permission_result == "false" else "capability-preflight-error")
                        hold_audit = consumer.audit_private_dispatch_hold_v2(
                            receipt_path.read_bytes(), request_raw=request_path.read_bytes(),
                            controller_owner_raw=capability_run.process_owner_path.read_bytes(),
                            controller_process_raw=capability_run.process_receipt_path.read_bytes(),
                            expected_controller_sha256=r.digest(harness_binary().read_bytes()),
                            expected_synthetic=True)
                        self.assertFalse(hold_audit["acceptance_eligible"])
                        self.assertTrue(hold_audit["controller_reaped"])
                        self.assertNotIn(json.loads(request_path.read_bytes())["reservation_token"],
                                         json.dumps(hold_audit))
                original_review = artifact_bytes["code_review"]
                artifact_bytes["code_review"] = original_review.replace(
                    ("source_commit: " + source_commit).encode(), ("source_commit: " + "b" * 40).encode())
                (root / artifact_paths["code_review"]).write_bytes(artifact_bytes["code_review"])
                record["code_review"]["sha256"] = r.digest(artifact_bytes["code_review"])
                write_clearance_and_request()
                with self.assertRaisesRegex(r.RecoveryError, "dispatch-clearance-review-binding:code_review"):
                    r.verify_dispatch_clearance(record_path)
                rejected_swift = run_harness_recorded([str(harness_binary()), "--successor-clearance-contract",
                    "--request", "request.json"], cwd=root.resolve(), timeout=remaining())
                self.assertNotEqual(rejected_swift.returncode, 0)
                artifact_bytes["code_review"] = original_review
                (root / artifact_paths["code_review"]).write_bytes(original_review)
                record["code_review"]["sha256"] = r.digest(original_review)
                config_original = artifact_bytes["config_policy"]
                artifact_bytes["config_policy"] = config_original.replace(b'input_driver = "cocoa"',
                                                                           b'input_driver = "other"')
                (root / artifact_paths["config_policy"]).write_bytes(artifact_bytes["config_policy"])
                record["config_policy"]["sha256"] = r.digest(artifact_bytes["config_policy"])
                write_clearance_and_request()
                with self.assertRaisesRegex(r.RecoveryError, "dispatch-clearance-config-policy-content"):
                    r.verify_dispatch_clearance(record_path)
                rejected_swift = run_harness_recorded([str(harness_binary()), "--successor-clearance-contract",
                    "--request", "request.json"], cwd=root.resolve(), timeout=remaining())
                self.assertNotEqual(rejected_swift.returncode, 0)
                artifact_bytes["config_policy"] = config_original
                (root / artifact_paths["config_policy"]).write_bytes(config_original)
                record["config_policy"]["sha256"] = r.digest(config_original)
                write_clearance_and_request()
                archive_path = root / artifact_paths["source_archive"]
                archive_path.write_bytes(b"modified archived source bytes")
                with self.assertRaisesRegex(r.RecoveryError, "evidence-drift:source_archive"):
                    r.verify_dispatch_clearance(record_path)
                archive_path.write_bytes(artifact_bytes["source_archive"])
                record["runtime"]["child"] = "present"
                write_clearance_and_request()
                with self.assertRaisesRegex(r.RecoveryError, "runtime-must-be-unobserved"):
                    r.verify_dispatch_clearance(record_path)
                record["runtime"]["child"] = "not-observed"
                record["code_review"]["sha256"] = "0" * 64
                write_clearance_and_request()
                with self.assertRaisesRegex(r.RecoveryError, "evidence-drift:code_review"):
                    r.verify_dispatch_clearance(record_path)
                record["code_review"]["sha256"] = r.digest(artifact_bytes["code_review"])
                write_clearance_and_request()
                legacy_path = root / "legacy-09-28-remedy.json"
                legacy_path.write_bytes((ROOT / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-28-REMEDY.json").read_bytes())
                with self.assertRaisesRegex(r.RecoveryError, "schema-or-status"):
                    r.verify_dispatch_clearance(legacy_path)
                readiness_path = root / "09-30-READINESS.json"
                source_values = source_map
                with patch.object(r, "PRIVATE_DISPATCH_CLEARANCE", record_path), \
                     patch.object(r, "PRIVATE_SUCCESSOR_READINESS", readiness_path), \
                     patch.object(r, "source_digests", return_value=source_values):
                    ready = r.prepare_successor_readiness()
                    self.assertEqual(r.verify_successor_readiness(readiness_path), ready)
                    ready["runtime"]["child"] = "observed"
                    readiness_path.write_text(json.dumps(ready), encoding="utf-8")
                    with self.assertRaisesRegex(r.RecoveryError, "readiness-stale-or-overclaimed"):
                        r.verify_successor_readiness(readiness_path)

                omitted_source = "scripts/evidence/retroarch_recovery.py"
                self.assertIn(omitted_source, source_map)
                reduced_sources = {path: raw for path, raw in source_files.items() if path != omitted_source}
                reduced_map = {path: r.digest(raw) for path, raw in sorted(reduced_sources.items())}
                reduced_inventory = [{"path": path, "sha256": r.digest(raw), "byte_count": len(raw)}
                    for path, raw in sorted(reduced_sources.items())]
                reduced_set_id = r._source_set_sha256(reduced_inventory)
                reduced_archive = {"schema": "private-source-preservation.v1", "source_commit": source_commit,
                    "source_set_sha256": reduced_set_id, "files": reduced_inventory,
                    "manifest_complete": True}
                artifact_bytes["source_archive"] = (json.dumps(reduced_archive, sort_keys=True,
                    indent=2) + "\n").encode()
                artifact_bytes["build_manifest"] = json.dumps({"source_before_sha256": reduced_map,
                    "source_after_sha256": reduced_map,
                    "binary_sha256": r.digest(artifact_bytes["controller"])}).encode()
                reduced_review_identity = {
                    "source_commit": source_commit,
                    "source_set_id": reduced_set_id,
                    "archive_manifest_sha256": r.digest(artifact_bytes["source_archive"]),
                    "controller_sha256": r.digest(artifact_bytes["controller"]),
                    "controller_build_manifest_sha256": r.digest(artifact_bytes["build_manifest"]),
                    "contract_transcript_sha256": r.digest(artifact_bytes["transcript"]),
                }
                reduced_review = ("---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" +
                    "".join(f"{key}: {value}\n" for key, value in reduced_review_identity.items()) +
                    "reviewed_source_sha256:\n" +
                    "".join(f"  {path}: {sha}\n" for path, sha in sorted(reduced_map.items())) + "---\n").encode()
                artifact_bytes["code_review"] = reduced_review
                artifact_bytes["security_review"] = reduced_review
                artifact_bytes["coverage_review"] = reduced_review
                (root / artifact_paths["source_archive"]).write_bytes(artifact_bytes["source_archive"])
                (root / artifact_paths["build_manifest"]).write_bytes(artifact_bytes["build_manifest"])
                for name in ("code_review", "security_review", "coverage_review"):
                    (root / artifact_paths[name]).write_bytes(reduced_review)
                    record[name]["sha256"] = r.digest(reduced_review)
                record["source_map"] = [{"path": path, "sha256": sha}
                    for path, sha in sorted(reduced_map.items())]
                record["source_archive"]["sha256"] = r.digest(artifact_bytes["source_archive"])
                record["build_manifest"]["sha256"] = r.digest(artifact_bytes["build_manifest"])
                write_clearance_and_request(request_source=reduced_map)
                omitted_swift = run_harness_recorded([str(harness_binary()),
                    "--successor-clearance-contract", "--request", "request.json"],
                    cwd=root.resolve(), timeout=remaining())
                self.assertNotEqual(omitted_swift.returncode, 0,
                    "the Swift consumer must reject a self-consistent source map missing a canonical safety file")
                self.assertIn(b"stage=source-roster", omitted_swift.stderr,
                    "the Swift consumer must reject the omitted canonical path at the source-roster guard")

    def test_harness_binary_is_cached_only_after_compile_success_and_artifact_exists(self):
        import contextlib
        import importlib.machinery
        import io
        from types import SimpleNamespace
        from unittest.mock import patch
        global DEADLINE, SWIFT_BINARY, SWIFT_TEMP, CONTROLLER_ARTIFACT
        prior_deadline, prior_binary, prior_temp, prior_artifact = \
            DEADLINE, SWIFT_BINARY, SWIFT_TEMP, CONTROLLER_ARTIFACT
        bound_deadline(30)
        SWIFT_BINARY = None; SWIFT_TEMP = None; CONTROLLER_ARTIFACT = None

        class FakeLoader:
            def __init__(self, result): self.result = result
            def create_module(self, spec): return None
            def exec_module(self, module):
                module.receipt_file = lambda *_args, **_kwargs: contextlib.nullcontext(io.BytesIO())
                module.run = lambda *_args, **_kwargs: self.result

        try:
            for result, message in ((SimpleNamespace(returncode=1, stderr=b"compile failed"), "compile failed"),
                                    (SimpleNamespace(returncode=0, stderr=b""), "without producing a binary")):
                temp = tempfile.TemporaryDirectory(prefix="gw09-compile-cache-contract-")
                root = Path(temp.name)
                r = recovery_module()
                binary_path = root / "missing-child-harness"
                r.controller_compile_command = lambda _build: (["fake-swiftc"], binary_path)
                loader = FakeLoader(result)
                spec = importlib.machinery.ModuleSpec("phase5_process_recorder", loader)
                real_spec = importlib.util.spec_from_file_location
                def selective_spec(name, location, *args, **kwargs):
                    if name == "phase5_process_recorder":
                        return spec
                    return real_spec(name, location, *args, **kwargs)
                with patch("importlib.util.spec_from_file_location", side_effect=selective_spec):
                    with self.assertRaisesRegex(AssertionError, message):
                        harness_binary()
                self.assertIsNone(SWIFT_BINARY, "failed or incomplete compile must not poison process cache")
                temp.cleanup()
                if SWIFT_TEMP is not None:
                    SWIFT_TEMP.cleanup()
                    SWIFT_TEMP = None
        finally:
            if SWIFT_TEMP is not None and SWIFT_TEMP is not prior_temp:
                SWIFT_TEMP.cleanup()
            DEADLINE, SWIFT_BINARY, SWIFT_TEMP, CONTROLLER_ARTIFACT = \
                prior_deadline, prior_binary, prior_temp, prior_artifact

    def test_private_controller_compile_timeout_respects_requested_cap(self):
        r = recovery_module()
        cap = r.private_controller_compile_timeout
        self.assertEqual(cap(60, 90), 60)
        self.assertEqual(cap(60, 47.5), 47.5)
        self.assertEqual(cap(45, 90), 45)
        for requested, remaining in ((0, 10), (61, 10), (60, 0)):
            with self.subTest(requested=requested, remaining=remaining):
                with self.assertRaisesRegex(r.RecoveryError, "private-controller-build-timeout-range"):
                    cap(requested, remaining)

    def test_private_source_archive_preserves_committed_bytes_not_only_hashes(self):
        r = recovery_module()
        preserve = getattr(r, "preserve_private_source_archive", None)
        verify = getattr(r, "verify_private_source_archive", None)
        self.assertTrue(callable(preserve) and callable(verify),
                        "source archive must preserve and re-read committed source bytes")
        with tempfile.TemporaryDirectory(prefix="gw09-source-archive-") as temp:
            fixture_sources = (r.ROOT / "scripts/evidence/phase5_process.py",
                               r.ROOT / "scripts/evidence/retroarch_desktop.py")
            archive = Path(temp) / "archive"
            manifest = preserve(archive, source_root=r.ROOT, sources=fixture_sources)
            manifest_path = archive / manifest["source_set_sha256"] / "manifest.json"
            verified = verify(manifest_path, source_root=r.ROOT, sources=fixture_sources)
            self.assertTrue(verified["manifest_complete"])
            alias = Path(temp) / "archive-alias"
            alias.symlink_to(archive, target_is_directory=True)
            with self.assertRaises(OSError):
                verify(alias / manifest["source_set_sha256"] / "manifest.json",
                       source_root=r.ROOT, sources=fixture_sources)
            for source in fixture_sources:
                archived = archive / manifest["source_set_sha256"] / source.relative_to(r.ROOT)
                self.assertEqual(archived.read_bytes(), source.read_bytes())
            with self.assertRaisesRegex(r.RecoveryError, "source-archive-collision"):
                preserve(archive, source_root=r.ROOT, sources=fixture_sources)
            archived = archive / manifest["source_set_sha256"] / fixture_sources[0].relative_to(r.ROOT)
            archived.write_bytes(b"hash-only substitution")
            with self.assertRaisesRegex(r.RecoveryError, "source-archive-byte-mismatch"):
                verify(manifest_path, source_root=r.ROOT, sources=fixture_sources)

    def test_private_source_archive_rejects_stale_partial_link_and_racing_inputs(self):
        from unittest.mock import patch
        r = recovery_module()
        preserve = r.preserve_private_source_archive
        verify = r.verify_private_source_archive
        fixture_sources = (r.ROOT / "scripts/evidence/phase5_process.py",
                           r.ROOT / "scripts/evidence/retroarch_desktop.py")
        with tempfile.TemporaryDirectory(prefix="gw09-source-archive-mutations-") as temp:
            root = Path(temp); archive_root = root / "archive"
            target_parent = root / "redirect-target"
            target_parent.mkdir(mode=0o700)
            alias_parent = root / "redirect"
            alias_parent.symlink_to(target_parent, target_is_directory=True)
            with self.assertRaises(OSError):
                preserve(alias_parent / "archive", source_root=r.ROOT, sources=fixture_sources)
            with self.assertRaisesRegex(r.RecoveryError, "source-commit-bytes-mismatch"):
                preserve(archive_root, source_root=r.ROOT, sources=fixture_sources, source_commit="0" * 40)
            deadline = time.monotonic() + 60
            original = r._source_inventory(r.ROOT, fixture_sources,
                r._source_commit(r.ROOT, deadline=deadline), deadline=deadline)
            changed_inventory = ([*original[0][:-1], {**original[0][-1], "sha256": "f" * 64}], original[1])
            with patch.object(r, "_source_inventory", side_effect=[original, changed_inventory]):
                with self.assertRaisesRegex(r.RecoveryError, "source-mutated-during-archive"):
                    preserve(root / "race-archive", source_root=r.ROOT, sources=fixture_sources)
            manifest = preserve(archive_root, source_root=r.ROOT, sources=fixture_sources)
            manifest_path = archive_root / manifest["source_set_sha256"] / "manifest.json"
            contents = json.loads(manifest_path.read_bytes())
            contents["manifest_complete"] = False
            manifest_path.write_text(json.dumps(contents), encoding="utf-8")
            with self.assertRaisesRegex(r.RecoveryError, "source-archive-manifest-invalid"):
                verify(manifest_path, source_root=r.ROOT, sources=fixture_sources)
            manifest_path.write_bytes(json.dumps({key: manifest[key] for key in
                ("schema", "source_commit", "source_set_sha256", "files", "manifest_complete")},
                sort_keys=True).encode())
            target = archive_root / manifest["source_set_sha256"] / fixture_sources[0].relative_to(r.ROOT)
            target.unlink(); target.symlink_to(fixture_sources[0])
            with self.assertRaisesRegex(r.RecoveryError, "source-archive-(?:file-unsafe|special-file)"):
                verify(manifest_path, source_root=r.ROOT, sources=fixture_sources)

    def test_capture_remedy_binds_real_review_verdict_transcript_and_finite_privacy_roster(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-remedy-verifier-") as temp:
            root = Path(temp) / "project"
            root.mkdir(mode=0o700)
            root = root.resolve()
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Offline Contract"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "offline@example.invalid"], check=True)
            source = root / "src" / "probe.py"; source.parent.mkdir()
            source.write_text("VALUE = 1\n", encoding="utf-8")
            process_copy = root / "scripts" / "evidence" / "phase5_process.py"
            process_copy.parent.mkdir(parents=True)
            process_copy.write_bytes((r.ROOT / "scripts/evidence/phase5_process.py").read_bytes())
            r.ROOT = root
            r.SOURCES = (source, process_copy)
            phase = root / ".planning" / "phases" / "GW-09-steam-deck-prerelease-and-measured-delivery"
            phase.mkdir(parents=True)
            r.PHASE = phase
            for name in r.CAPTURE_REMEDY_PUBLIC_PATHS:
                output = root / name
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text("Public phase evidence: offline scope and HOLD.\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "src/probe.py",
                "scripts/evidence/phase5_process.py"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture source"], check=True)
            commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                check=True, capture_output=True, text=True).stdout.strip()
            inventory, _ = r._source_inventory(root, r.SOURCES, commit,
                deadline=time.monotonic() + 30)
            source_map = {item["path"]: item["sha256"] for item in inventory}
            archive = r.preserve_private_source_archive(source_root=root, sources=r.SOURCES)
            manifest_path = root / "build/phase9-source-archive" / archive["source_set_sha256"] / "manifest.json"
            transcript_output = "Ran 5 tests in 1.0s\n\nOK\n"
            transcript = {"schema": "phase9-offline-contract.v1", "source_commit": commit,
                "source_files": source_map, "command": ["python3", "-I",
                    "tests/evidence/retroarch_recovery_contract.py", "--private-route",
                    "--offline-contract", "--timeout-seconds", "60"], "returncode": 0,
                "test_count": 5, "output": transcript_output,
                "output_sha256": hashlib.sha256(transcript_output.encode()).hexdigest(),
                "native_activity": "none"}
            transcript_raw = json.dumps(transcript, sort_keys=True, separators=(",", ":")).encode()
            private_dir = root / "build" / "phase9-private-capture-remedy"
            private_dir.mkdir(parents=True, mode=0o700)
            r.write_bytes_exclusive(private_dir / "09-28-CONTRACT-TRANSCRIPT.json", transcript_raw)
            reviews = {}
            for name in ("code", "security", "validation"):
                review_path = phase / f"09-28-{name.upper()}-REVIEW.md" if name != "validation" else phase / "09-28-VALIDATION-AUDIT.md"
                if name == "code": review_path = phase / "09-28-CODE-REVIEW.md"
                if name == "security": review_path = phase / "09-28-SECURITY-REVIEW.md"
                frontmatter = "---\nverdict: PASS\nsource_commit: " + commit + \
                    "\nhigh: 0\ncritical: 0\nreviewed_source_sha256:\n" + \
                    "".join(f"  {path}: {sha}\n" for path, sha in sorted(source_map.items())) + "---\n\nReview passed.\n"
                review_path.write_text(frontmatter, encoding="utf-8")
                reviews[name] = {"sha256": r.digest(review_path.read_bytes()), "verdict": "pass"}
            roster = [{"path": name, "sha256": r.digest((root / name).read_bytes())}
                      for name in r.CAPTURE_REMEDY_PUBLIC_PATHS]
            record = {"schema": "phase9-capture-remedy.v1", "status": "offline-remedy-reviewed",
                "native_dispatch": "hold", "acceptance_eligible": False, "source_commit": commit,
                "source_set_sha256": archive["source_set_sha256"],
                "source_archive_manifest_sha256": r.digest(manifest_path.read_bytes()),
                "source_archive_complete": True, "source_files": source_map,
                "contract_transcript_sha256": r.digest(transcript_raw), "reviews": reviews,
                "runtime_blockers": ["native route remains held"],
                "historical_preservation": {"consumed_claims_preserved": True,
                    "missing_source_history_preserved": True, "original_terminal_unknown_preserved": True,
                    "native_hold_preserved": True, "private_history_hygiene_failure_preserved": True},
                "preserved_requirements": ["RETRO-01", "PRIV-01", "ADOPT-01", "REL-05", "CI-02"],
                "new_public_roster": roster}
            remedy_path = phase / "09-28-REMEDY.json"
            remedy_path.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")
            self.assertEqual(r.verify_capture_remedy(remedy_path)["status"], "offline-remedy-reviewed")
            self.assertEqual(r.verify_capture_remedy(remedy_path.relative_to(root))["status"],
                             "offline-remedy-reviewed", "documented relative CLI paths stay rooted")
            import contextlib
            import io
            from unittest.mock import patch
            with patch.object(sys, "argv", [str(SCRIPT), "--verify-capture-remedy",
                    remedy_path.relative_to(root).as_posix(), "--timeout-seconds", "60"]), \
                    contextlib.redirect_stdout(io.StringIO()) as cli_output:
                self.assertEqual(r.main(), 0, "offline verification must not fall into native selectors")
            self.assertEqual(json.loads(cli_output.getvalue())["native_dispatch"], "hold")
            with self.assertRaises(r.RecoveryError):
                r.verify_capture_remedy(Path("../outside-remedy.json"))
            forged = copy.deepcopy(record); forged["reviews"]["code"]["verdict"] = "blocked"
            remedy_path.write_text(json.dumps(forged, sort_keys=True), encoding="utf-8")
            with self.assertRaisesRegex(r.RecoveryError, "review-source-or-verdict"):
                r.verify_capture_remedy(remedy_path)
            forged = copy.deepcopy(record); forged["new_public_roster"] = []
            remedy_path.write_text(json.dumps(forged, sort_keys=True), encoding="utf-8")
            with self.assertRaisesRegex(r.RecoveryError, "public-roster-invalid"):
                r.verify_capture_remedy(remedy_path)
            blocked_output = "Ran 4 tests in 1.0s\n\nFAILED (failures=1)\n"
            blocked_transcript = transcript | {"returncode": 1, "test_count": 4,
                "output": blocked_output, "output_sha256": hashlib.sha256(blocked_output.encode()).hexdigest()}
            blocked_raw = json.dumps(blocked_transcript, sort_keys=True, separators=(",", ":")).encode()
            (private_dir / "09-28-CONTRACT-TRANSCRIPT.json").write_bytes(blocked_raw)
            blocked = copy.deepcopy(record)
            blocked["status"] = "offline-remedy-blocked"
            blocked["contract_transcript_sha256"] = r.digest(blocked_raw)
            for name in ("code", "security", "validation"):
                review_path = phase / ("09-28-CODE-REVIEW.md" if name == "code" else
                    "09-28-SECURITY-REVIEW.md" if name == "security" else "09-28-VALIDATION-AUDIT.md")
                frontmatter = "---\nverdict: BLOCKED\nsource_commit: " + commit + \
                    "\nhigh: 1\ncritical: 0\nreviewed_source_sha256:\n" + \
                    "".join(f"  {path}: {sha}\n" for path, sha in sorted(source_map.items())) + "---\n\nBlocked.\n"
                review_path.write_text(frontmatter, encoding="utf-8")
                blocked["reviews"][name] = {"sha256": r.digest(review_path.read_bytes()), "verdict": "blocked"}
            blocked["new_public_roster"] = [{"path": name, "sha256": r.digest((root / name).read_bytes())}
                for name in r.CAPTURE_REMEDY_PUBLIC_PATHS]
            remedy_path.write_text(json.dumps(blocked, sort_keys=True), encoding="utf-8")
            verified_block = r.verify_capture_remedy(remedy_path)
            self.assertEqual(verified_block["status"], "offline-remedy-blocked")
            self.assertTrue(verified_block["reviews_pending"])

    def test_private_dispatch_guard_fails_before_readiness_or_native_boundary(self):
        r = recovery_module()
        guard = getattr(r, "require_private_capture_dispatch_clearance", None)
        self.assertTrue(callable(guard), "native capture route must have a production fail-closed guard")
        with self.assertRaisesRegex(r.RecoveryError, "capture-dispatch-held"):
            guard()
        with self.assertRaisesRegex(r.RecoveryError, "capture-dispatch-held"):
            r.prepare_private_install(Path("/unqueried/RetroArch.app"))
        with self.assertRaisesRegex(r.RecoveryError, "capture-dispatch-held"):
            r.reconcile_private_timeout_cleanup(Path("/unqueried/batch"))
        with self.assertRaisesRegex(r.RecoveryError, "capture-dispatch-held"):
            r.prepare_private_readiness(61)
        with self.assertRaisesRegex(r.RecoveryError, "capture-dispatch-held"):
            r.execute_private_route_batch(Path("/unqueried/request-1.json"), controller_timeout=0)
        with tempfile.TemporaryDirectory(prefix="gw09-dispatch-state-") as temp:
            path = Path(temp) / "remedy.json"
            path.write_text(json.dumps({"schema": "phase9-capture-remedy.v1",
                "status": "offline-remedy-reviewed", "native_dispatch": "hold",
                "acceptance_eligible": False}), encoding="utf-8")
            with self.assertRaisesRegex(r.RecoveryError, "capture-dispatch-held"):
                guard(path)
            path.write_text(json.dumps({"schema": "phase9-capture-remedy.v1",
                "status": "offline-remedy-reviewed", "native_dispatch": "allow",
                "acceptance_eligible": False}), encoding="utf-8")
            with self.assertRaisesRegex(r.RecoveryError, "capture-dispatch-held"):
                guard(path)

    def test_swift_private_dispatch_guard_rejects_before_call_spies(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-native-hold-") as temp:
            root = Path(temp); root.chmod(0o700)
            request = root / "request.json"
            r.write_bytes_exclusive(request, b"{}\n")
            binary = harness_binary()
            run = run_harness_recorded([str(binary), "--native-private-recovery-session",
                "--request", str(request), "--receipt", str(root / "receipt.json")], timeout=remaining())
            output = run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace")
            self.assertEqual(run.returncode, 0, output)
            receipt = json.loads((root / "receipt.json").read_bytes())
            self.assertEqual(receipt["schema"], "private-native-dispatch-hold.v1")
            self.assertEqual(receipt["blocker"], "capture-dispatch-held")
            self.assertEqual(receipt["native_calls"], 0)
            self.assertEqual(receipt["native_call_spy_delta"], 0)
            self.assertEqual(receipt["native_activity"], {"permission_queries": 0, "launches": 0,
                "key_events": 0, "captures": 0, "global_process_queries": 0})

    def test_private_deadline_disposition_is_strictly_audited_as_no_go(self):
        consumer = recovery_module().child_consumer()
        audit = getattr(consumer, "audit_private_deadline_disposition", None)
        self.assertTrue(callable(audit),
                        "private deadline disposition consumer must be wired before cleanup proof is accepted")
        report = {"schema": "private-owned-lifecycle-deadline.v1", "sequence": 1,
            "request_sha256": "a" * 64, "source_sha256": "b" * 64, "pid": 4242,
            "uid": os.getuid(), "start_token": 77, "executable_sha256": "c" * 64,
            "window_id": 88, "launched_at_ns": 10, "work_deadline_ns": 100,
            "session_deadline_ns": 110, "trigger": "operation-deadline",
            "cleanup_started_ns": 101, "release_edges": [],
            "normal_close": {"attempted_ns": 102, "returned": True, "identity_validated": True},
            "terminal": {"observed_ns": 103, "reason": "exit", "status": 0,
                "wait_reaped": True, "cleanup_confirmed": True},
            "trace_index_sha256": "d" * 64, "synthetic": True, "acceptance_eligible": False}
        audited = audit(report, sequence=1, synthetic=True)
        self.assertEqual(audited["outcome"], "no-go")
        self.assertFalse(audited["acceptance_eligible"])
        armed_release = copy.deepcopy(report)
        armed_release["release_edges"] = [{"code": "d", "due_ns": 105, "attempted_ns": 102,
            "released": True, "identity_validated": True}]
        self.assertTrue(audit(armed_release, sequence=1, synthetic=True)["cleanup_confirmed"],
                        "a completed identity-validated release within its hard bound settles cleanup")
        for field, invalid in (("due_ns", None), ("attempted_ns", None),
                               ("released", False), ("identity_validated", False)):
            unresolved_edge = copy.deepcopy(armed_release)
            unresolved_edge["release_edges"][0][field] = invalid
            disposition = audit(unresolved_edge, sequence=1, synthetic=True)
            self.assertFalse(disposition["cleanup_confirmed"],
                f"terminal/reap proof cannot hide unresolved key-release field {field}")
        with self.assertRaisesRegex(consumer.CandidateError, "request-source-join"):
            audit(report, sequence=1, synthetic=True, request_sha256="e" * 64)
        with self.assertRaisesRegex(consumer.CandidateError, "request-source-join"):
            audit(report, sequence=1, synthetic=True, source_sha256="f" * 64)
        for field, invalid in (("trace_index_sha256", "not-a-sha256"),
                               ("normal_close", None), ("terminal", None), ("trigger", None)):
            altered = copy.deepcopy(report)
            altered[field] = invalid
            with self.assertRaises(consumer.CandidateError, msg=field):
                audit(altered, sequence=1, synthetic=True)
        report_without_trace_index = copy.deepcopy(report)
        report_without_trace_index["trace_index_sha256"] = None
        self.assertEqual(audit(report_without_trace_index, sequence=1, synthetic=True)["outcome"], "no-go")
        unresolved = copy.deepcopy(report)
        unresolved["normal_close"] = {"attempted_ns": 102, "returned": False, "identity_validated": False}
        unresolved["terminal"] = {"observed_ns": 103, "reason": "unknown", "status": None,
            "wait_reaped": False, "cleanup_confirmed": False}
        unresolved_audit = audit(unresolved, sequence=1, synthetic=True)
        self.assertEqual(unresolved_audit["outcome"], "no-go")
        self.assertFalse(unresolved_audit["cleanup_confirmed"])
        reordered = copy.deepcopy(report)
        reordered["normal_close"]["attempted_ns"] = 99
        with self.assertRaisesRegex(consumer.CandidateError, "monotonic-order"):
            audit(reordered, sequence=1, synthetic=True)
        close_without_identity = copy.deepcopy(report)
        close_without_identity["normal_close"]["identity_validated"] = False
        with self.assertRaisesRegex(consumer.CandidateError, "close-return-without-identity"):
            audit(close_without_identity, sequence=1, synthetic=True)
        normal_exit_unknown_status = copy.deepcopy(report)
        normal_exit_unknown_status["terminal"]["status"] = None
        with self.assertRaisesRegex(consumer.CandidateError, "terminal-contradiction"):
            audit(normal_exit_unknown_status, sequence=1, synthetic=True)
        duplicate_release = copy.deepcopy(report)
        duplicate_release["release_edges"] = [
            {"code": "d", "due_ns": 10, "attempted_ns": 11, "released": True, "identity_validated": True},
            {"code": "d", "due_ns": 12, "attempted_ns": 13, "released": True, "identity_validated": True}]
        with self.assertRaisesRegex(consumer.CandidateError, "duplicate-release"):
            audit(duplicate_release, sequence=1, synthetic=True)
        early_release = copy.deepcopy(report)
        early_release["release_edges"] = [{"code": "d", "due_ns": 110,
            "attempted_ns": 60, "released": True, "identity_validated": True}]
        self.assertEqual(audit(early_release, sequence=1, synthetic=True)["outcome"], "no-go",
                         "release may happen before its latest permitted deadline")
        late_release = copy.deepcopy(early_release)
        late_release["release_edges"][0]["attempted_ns"] = 111
        late_release["normal_close"]["attempted_ns"] = 112
        late_release["terminal"]["observed_ns"] = 113
        with self.assertRaisesRegex(consumer.CandidateError, "release-after-due"):
            audit(late_release, sequence=1, synthetic=True)

    def test_private_dispatch_hold_v2_is_request_controller_and_zero_activity_bound(self):
        r = recovery_module()
        consumer = r.child_consumer()
        expected = {"app_sha256": "a" * 64, "module_sha256": "b" * 64,
            "fixture_sha256": "c" * 64, "config_sha256": "d" * 64,
            "install_manifest_sha256": "e" * 64, "install_manifest_file_sha256": "f" * 64,
            "reservation_sha256": "1" * 64, "authority_sha256": "2" * 64,
            "review_sha256": "3" * 64, "readiness_sha256": "4" * 64,
            "portable_marker_sha256": "5" * 64, "source_sha256": "6" * 64,
            "readiness_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-READINESS.json",
            "review_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-REVIEW.md"}
        batch_id, controller_sha, controller_pid = "a" * 32, "7" * 64, 4242
        request = {"schema": "genewhip-private-route-request.v2", "policy": "D-22",
            "batch_id": batch_id, "sequence": 1, "first_audit_sha256": None,
            "private_root": "/private/tmp/batch", "config": "/private/tmp/batch/retroarch.cfg",
            "app": "/private/tmp/app", "module": "build/phase9-regression/genewhip_libretro.dylib",
            "fixture": "fixtures/independent-game-v2/game.bin", "claim_root": "/private/tmp/batch/claims",
            "reservation_root": "/private/tmp/install", "reservation_owner": batch_id,
            "reservation_token": "8" * 32, "authority": r.PRIVATE_ROUTE_POLICY,
            "decision": r.PRIVATE_ROUTE_POLICY | expected, "expected": expected,
            "dispatch_clearance_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-CLEARANCE.json",
            "dispatch_clearance_sha256": "9" * 64,
            "runtime_dispatch": ["prelaunch", "runtime", "action-refresh"]}
        request_raw = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        receipt = {"schema": "private-native-dispatch-hold.v2", "policy": "D-22",
            "batch_id": batch_id, "sequence": 1, "request_sha256": r.digest(request_raw),
            "expected": expected, "dispatch_clearance_sha256": request["dispatch_clearance_sha256"],
            "controller_pid": controller_pid, "controller_sha256": controller_sha,
            "native_calls": 0, "native_call_spy_delta": 0,
            "native_activity": {"permission_queries": 0, "launches": 0, "key_events": 0,
                "captures": 0, "global_process_queries": 0},
            "outcome": "no-go", "blocker": "permission-unavailable",
            "synthetic": True, "acceptance_eligible": False}
        owner = {"pid": controller_pid, "pgid": controller_pid,
            "status": "started", "process_group_cleanup": "pending"}
        process = {"processes": [{"pid": controller_pid, "pgid": controller_pid,
            "status": "completed", "returncode": 0, "process_group_cleanup": "confirmed",
            "wall_seconds": 0.25}]}
        def audit(value=receipt, raw=request_raw, owner_value=owner, process_value=process):
            return consumer.audit_private_dispatch_hold_v2(
                json.dumps(value, sort_keys=True, separators=(",", ":")).encode(),
                request_raw=raw,
                controller_owner_raw=json.dumps(owner_value, sort_keys=True, separators=(",", ":")).encode(),
                controller_process_raw=json.dumps(process_value, sort_keys=True, separators=(",", ":")).encode(),
                expected_controller_sha256=controller_sha, expected_synthetic=True)
        audited = audit()
        self.assertEqual(audited["outcome"], "no-go")
        self.assertTrue(audited["controller_reaped"])
        self.assertFalse(audited["acceptance_eligible"])
        self.assertNotIn(request["reservation_token"], json.dumps(audited))
        mutations = []
        for field, invalid in (("native_calls", True), ("native_call_spy_delta", 1),
                               ("controller_pid", True), ("controller_sha256", "0" * 64),
                               ("acceptance_eligible", True)):
            altered = copy.deepcopy(receipt); altered[field] = invalid
            mutations.append((altered, request_raw, owner, process))
        altered = copy.deepcopy(receipt); altered["native_activity"]["permission_queries"] = 1
        mutations.append((altered, request_raw, owner, process))
        altered_request = copy.deepcopy(request)
        altered_request["runtime_dispatch"] = [{"stage": "prelaunch"}, {"stage": "runtime"},
            {"stage": "action-refresh"}]
        altered_raw = json.dumps(altered_request, sort_keys=True, separators=(",", ":")).encode()
        altered_receipt = copy.deepcopy(receipt); altered_receipt["request_sha256"] = r.digest(altered_raw)
        mutations.append((altered_receipt, altered_raw, owner, process))
        altered_owner = copy.deepcopy(owner); altered_owner["pid"] += 1
        mutations.append((receipt, request_raw, altered_owner, process))
        altered_process = copy.deepcopy(process); altered_process["processes"][0]["returncode"] = True
        mutations.append((receipt, request_raw, owner, altered_process))
        for altered, raw, owner_value, process_value in mutations:
            with self.subTest(request_changed=raw != request_raw, receipt=altered):
                with self.assertRaises(consumer.CandidateError):
                    audit(altered, raw, owner_value, process_value)
        with self.assertRaisesRegex(consumer.CandidateError, "duplicate-json-key"):
            consumer.audit_private_dispatch_hold_v2(
                json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode(),
                request_raw=b'{"schema":"one","schema":"two"}',
                controller_owner_raw=json.dumps(owner).encode(),
                controller_process_raw=json.dumps(process).encode(),
                expected_controller_sha256=controller_sha, expected_synthetic=True)

    def test_only_exact_09_38_legacy_dispatch_hold_is_compatible(self):
        r = recovery_module()
        consumer = r.child_consumer()
        root = r.PRIVATE_INSTALL_ROOT / "batches" / r.PRIVATE_DISPATCH_HOLD_BATCH_ID
        request_raw = (root / "request-1.json").read_bytes()
        receipt_raw = (root / "controller-receipt-1.json").read_bytes()
        owner_raw = (root / "controller-owner-1.json").read_bytes()
        process_raw = (root / "controller-process-1.json").read_bytes()
        proof = consumer.audit_private_dispatch_hold_v1_09_38(receipt_raw,
            request_raw=request_raw, controller_owner_raw=owner_raw,
            controller_process_raw=process_raw)
        self.assertEqual(proof["batch_id"], r.PRIVATE_DISPATCH_HOLD_BATCH_ID)
        self.assertEqual(proof["native_activity"], "none")
        self.assertTrue(proof["controller_reaped"])
        self.assertNotIn(json.loads(request_raw)["reservation_token"], json.dumps(proof))
        with self.assertRaisesRegex(consumer.CandidateError, "immutable-bytes"):
            consumer.audit_private_dispatch_hold_v1_09_38(receipt_raw + b" ",
                request_raw=request_raw, controller_owner_raw=owner_raw,
                controller_process_raw=process_raw)
        altered_owner = json.loads(owner_raw); altered_owner["pgid"] += 1
        with self.assertRaisesRegex(consumer.CandidateError, "owner"):
            consumer.audit_private_dispatch_hold_v1_09_38(receipt_raw,
                request_raw=request_raw,
                controller_owner_raw=json.dumps(altered_owner, sort_keys=True).encode(),
                controller_process_raw=process_raw)

    def test_dispatch_hold_disposition_is_pending_atomic_retryable_and_owner_bound(self):
        from unittest.mock import patch
        r = recovery_module()
        batch_id = r.PRIVATE_DISPATCH_HOLD_BATCH_ID
        with tempfile.TemporaryDirectory(prefix="gw09-dispatch-hold-transaction-") as temp:
            temp_root = Path(temp).resolve()

            def make_case(name):
                project = temp_root / name
                install = project / "build/phase9-private-retroarch"
                batch_root = install / "batches" / batch_id
                batch_root.mkdir(mode=0o700, parents=True)
                for directory in (install, install / "batches", batch_root):
                    directory.chmod(0o700)
                ledger = project / "09-26-BATCH-LEDGER.json"
                output = project / "09-39-RECONCILIATION.json"
                route = r.PrivateRouteContext(install_root=install, ledger_path=ledger,
                    synthetic=True, controller_runner=lambda *_a, **_k: None)
                lease_cm = r.acquire_route_reservation(install, batch_id)
                token = lease_cm.__enter__()
                lease = {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                    "token": token, "state": "held"}
                prepared = {"event": "prepared", "batch_id": batch_id, "status": "pending",
                    "source_sha256": "1" * 64, "result_sha256": "2" * 64, "launch_state": "not_invoked"}
                r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1",
                    "events": [prepared]})
                facts = {"result_sha256": "3" * 64, "batches_sha256": "4" * 64,
                    "request_sha256": "5" * 64, "claim_sha256": "6" * 64,
                    "receipt_sha256": "7" * 64, "owner_sha256": "8" * 64,
                    "process_sha256": "9" * 64, "transcript_sha256": "a" * 64,
                    "source_archive_sha256": "b" * 64, "source_commit": "c" * 40,
                    "source_set_id": "d" * 64, "controller_sha256": "e" * 64,
                    "prepared_event_sha256": r.digest(json.dumps(prepared, sort_keys=True,
                        separators=(",", ":")).encode()),
                    "reservation_sha256": r.digest((json.dumps(lease, sort_keys=True) + "\n").encode()),
                    "reservation_token_sha256": r.digest(token.encode()), "source_sha256": "1" * 64,
                    "current_source_sha256": "f" * 64, "current_clearance_sha256": "0" * 64,
                    "current_readiness_sha256": "1" * 64, "current_review_sha256": "2" * 64,
                    "current_controller_sha256": "3" * 64, "reservation_token": token}
                return route, install, ledger, output, lease, facts

            route, install, ledger, output, lease, facts = make_case("release-retry")
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts), \
                 patch.object(r, "_release_route_reservation_fd", side_effect=OSError("injected unlink failure")):
                first = r.reconcile_private_dispatch_hold_reservation(
                    install / "batches" / batch_id, route, output)
            self.assertEqual(first["status"], "release-pending")
            self.assertEqual(r.checked_json(install / "route-reservation.json"), lease)
            self.assertNotIn(lease["token"], json.dumps(first))
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts):
                retried = r.reconcile_private_dispatch_hold_reservation(
                    install / "batches" / batch_id, route, output)
                verified = r.verify_private_dispatch_hold_reconciliation(output, route)
            self.assertEqual(retried["status"], "reconciled-released")
            self.assertEqual(verified["status"], "reconciled-released")
            self.assertFalse((install / "route-reservation.json").exists())
            events = r.private_batch_ledger_events(ledger)
            self.assertEqual(sum(item.get("event") == "dispatch-hold-reconciled" for item in events), 1)

            route_write, install_write, ledger_write, output_write, lease_write, facts_write = make_case("record-write-retry")
            real_write_replace = r.write_replace
            pending_write_failures = 0
            def fail_pending_record_once(path, value, **kwargs):
                nonlocal pending_write_failures
                if Path(path) == output_write and value.get("status") == "release-pending" and \
                   pending_write_failures == 0:
                    pending_write_failures += 1
                    raise OSError("injected pending-record write failure")
                return real_write_replace(path, value, **kwargs)
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts_write), \
                 patch.object(r, "write_replace", side_effect=fail_pending_record_once):
                write_failed = r.reconcile_private_dispatch_hold_reservation(
                    install_write / "batches" / batch_id, route_write, output_write)
            self.assertEqual(write_failed["status"], "held-unresolved")
            self.assertEqual(r.checked_json(install_write / "route-reservation.json"), lease_write)
            self.assertEqual(sum(item.get("event") == "dispatch-hold-reconciled"
                for item in r.private_batch_ledger_events(ledger_write)), 1)
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts_write):
                write_retry = r.reconcile_private_dispatch_hold_reservation(
                    install_write / "batches" / batch_id, route_write, output_write)
            self.assertEqual(write_retry["status"], "reconciled-released")
            self.assertFalse((install_write / "route-reservation.json").exists())

            route_promote, install_promote, ledger_promote, output_promote, lease_promote, facts_promote = make_case("promotion-retry")
            promote_failures = 0
            def fail_promotion_once(path, value, **kwargs):
                nonlocal promote_failures
                if Path(path) == output_promote and value.get("status") == "reconciled-released" and \
                   promote_failures == 0:
                    promote_failures += 1
                    raise OSError("injected final promotion failure")
                return real_write_replace(path, value, **kwargs)
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts_promote), \
                 patch.object(r, "write_replace", side_effect=fail_promotion_once):
                promotion_failed = r.reconcile_private_dispatch_hold_reservation(
                    install_promote / "batches" / batch_id, route_promote, output_promote)
            self.assertEqual(promotion_failed["status"], "release-pending")
            self.assertFalse((install_promote / "route-reservation.json").exists())
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts_promote):
                promotion_retry = r.reconcile_private_dispatch_hold_reservation(
                    install_promote / "batches" / batch_id, route_promote, output_promote)
            self.assertEqual(promotion_retry["status"], "reconciled-released")
            self.assertEqual(sum(item.get("event") == "dispatch-hold-reconciled"
                for item in r.private_batch_ledger_events(ledger_promote)), 1)

            route_ledger, install_ledger, ledger_path, output_ledger, lease_ledger, facts_ledger = make_case("ledger-replacement")
            input_calls = 0
            def replace_ledger_during_final_input(*_args, **_kwargs):
                nonlocal input_calls
                input_calls += 1
                if input_calls == 4:
                    changed = r.private_batch_ledger_events(ledger_path)
                    changed.append({"event": "unexpected", "batch_id": batch_id})
                    r.write_replace(ledger_path, {"schema": "phase9-private-route-batch-ledger.v1",
                        "events": changed})
                return facts_ledger
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds",
                    side_effect=replace_ledger_during_final_input):
                ledger_held = r.reconcile_private_dispatch_hold_reservation(
                    install_ledger / "batches" / batch_id, route_ledger, output_ledger)
            self.assertEqual(ledger_held["status"], "release-pending")
            self.assertEqual(r.checked_json(install_ledger / "route-reservation.json"), lease_ledger)
            self.assertNotIn(lease_ledger["token"], json.dumps(ledger_held))

            route2, install2, ledger2, output2, lease2, facts2 = make_case("foreign-replacement")
            real_release = r._release_route_reservation_fd
            foreign = {"schema": "genewhip-private-route-reservation.v1", "owner": "f" * 32,
                "token": "e" * 32, "state": "held"}
            def replace_then_release(root_fd, owner, token, **kwargs):
                r.write_replace(install2 / "route-reservation.json", foreign)
                return real_release(root_fd, owner, token, **kwargs)
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts2), \
                 patch.object(r, "_release_route_reservation_fd", side_effect=replace_then_release):
                held = r.reconcile_private_dispatch_hold_reservation(
                    install2 / "batches" / batch_id, route2, output2)
            self.assertEqual(held["status"], "release-pending")
            self.assertEqual(r.checked_json(install2 / "route-reservation.json"), foreign)
            self.assertNotIn(lease2["token"], json.dumps(held))

            import threading
            from concurrent.futures import ThreadPoolExecutor
            route_race, install_race, ledger_race, output_race, lease_race, facts_race = make_case("competing-retry")
            unresolved = {"schema": "phase9-private-dispatch-hold-reconciliation.v1",
                "batch_id": batch_id, "status": "held-unresolved", "outcome": "no-go",
                "acceptance_eligible": False, "native_hold": "preserved", "reservation": "held-unresolved"}
            r.write_exclusive(output_race, unresolved)
            loser_at_route_lock = threading.Event()
            winner_finished = threading.Event()
            role = threading.local()
            real_route_lock = r._route_reservation_mutation_lock_fd
            real_write_replace = r.write_replace
            def competing_route_lock(install_fd):
                if getattr(role, "name", None) == "loser":
                    loser_at_route_lock.set()
                    if not winner_finished.wait(10):
                        raise OSError("winner did not publish release-pending state in time")
                    raise OSError("injected competing invocation lock contention")
                return real_route_lock(install_fd)
            def fail_winner_promotion_once(path, value, **kwargs):
                if Path(path) == output_race and value.get("status") == "reconciled-released":
                    raise OSError("injected post-unlink promotion failure")
                return real_write_replace(path, value, **kwargs)
            def invoke_competing_call(name):
                role.name = name
                return r.reconcile_private_dispatch_hold_reservation(
                    install_race / "batches" / batch_id, route_race, output_race)
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts_race), \
                 patch.object(r, "_route_reservation_mutation_lock_fd",
                    side_effect=competing_route_lock), \
                 patch.object(r, "write_replace", side_effect=fail_winner_promotion_once):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    loser_future = pool.submit(invoke_competing_call, "loser")
                    self.assertTrue(loser_at_route_lock.wait(10),
                        "loser must snapshot held-unresolved before winner mutates the transaction")
                    winner_future = pool.submit(invoke_competing_call, "winner")
                    winner = winner_future.result(timeout=20)
                    self.assertEqual(winner["status"], "release-pending")
                    winner_finished.set()
                    loser = loser_future.result(timeout=10)
            winner_pending = r.checked_json(output_race)
            self.assertEqual(loser, winner_pending,
                "a stale held-unresolved snapshot must not overwrite the competing release-pending record")
            self.assertFalse((install_race / "route-reservation.json").exists())
            with patch.object(r, "verify_private_route_readiness", return_value={}), \
                 patch.object(r, "_private_dispatch_hold_inputs_from_fds", return_value=facts_race):
                retried_race = r.reconcile_private_dispatch_hold_reservation(
                    install_race / "batches" / batch_id, route_race, output_race)
            self.assertEqual(retried_race["status"], "reconciled-released")
            self.assertEqual(sum(item.get("event") == "dispatch-hold-reconciled"
                for item in r.private_batch_ledger_events(ledger_race)), 1)

    def test_dispatch_hold_exact_09_38_suffix_uses_authenticated_leaf_facts(self):
        from unittest.mock import patch
        r = recovery_module()
        readiness_path = r.PHASE / "09-39-READINESS.json"
        clearance_path = r.PHASE / "09-39-CLEARANCE.json"
        review_path = r.PHASE / "09-39-REVIEW.md"
        route = r.PrivateRouteContext(readiness_path=readiness_path,
            clearance_path=clearance_path, review_path=review_path) if readiness_path.exists() else \
            r.PrivateRouteContext()
        batch_root = route.install_root / "batches" / r.PRIVATE_DISPATCH_HOLD_BATCH_ID
        reconciliation_path = r.PHASE / "09-39-RECONCILIATION.json"
        if reconciliation_path.exists():
            # Authenticate the immutable 09-38 leaf from the archived 09-39
            # source identity, independently of today's current readiness.
            events = r.private_batch_ledger_events(route.ledger_path, deadline=DEADLINE)
            prepared_indexes = [i for i, event in enumerate(events)
                if event.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and event.get("event") == "prepared"]
            reconciled_indexes = [i for i, event in enumerate(events)
                if event.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and
                   event.get("event") == "dispatch-hold-reconciled"]
            self.assertEqual(len(prepared_indexes), 1)
            self.assertEqual(len(reconciled_indexes), 1)
            self.assertEqual(prepared_indexes[0] + 1, reconciled_indexes[0])
            def verify_copied_ledger(value):
                with tempfile.TemporaryDirectory(prefix=".09-47-historical-ledger-", dir=r.PHASE) as temp:
                    copied = Path(temp) / "ledger.json"
                    r.write_exclusive(copied, {"schema": "phase9-private-route-batch-ledger.v1", "events": value})
                    return r.verify_private_dispatch_hold_historical_facts(
                        reconciliation_path, replace(route, ledger_path=copied), timeout_seconds=contract_timeout())
            historical = verify_copied_ledger(events)
            self.assertEqual(historical["status"], "reconciled-released")
            proof = r.checked_json(reconciliation_path, deadline=DEADLINE)

            original_rooted_read = r._read_rooted_source
            readiness_relative = r.private_route_relative_path(r.PRIVATE_09_39_READINESS)
            def replace_historical_readiness(root, relative, **kwargs):
                raw = original_rooted_read(root, relative, **kwargs)
                return raw + b" " if relative == readiness_relative else raw
            with patch.object(r, "_read_rooted_source", side_effect=replace_historical_readiness):
                with self.assertRaises(r.RecoveryError):
                    verify_copied_ledger(events)

            with tempfile.TemporaryDirectory(prefix=".09-41-historical-ledger-", dir=r.PHASE) as temp:
                bad_ledger = Path(temp) / "ledger.json"
                corrupted = json.loads(json.dumps(events))
                corrupted[reconciled_indexes[0]]["evidence_sha256"] = "0" * 64
                r.write_exclusive(bad_ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": corrupted})
                with self.assertRaises(r.RecoveryError):
                    r.verify_private_dispatch_hold_historical_facts(
                        reconciliation_path, replace(route, ledger_path=bad_ledger), timeout_seconds=contract_timeout())
        else:
            # Before Task 3, use the leaf verifier with only the not-yet-built
            # current authorization selector supplied by the harness.
            with patch.object(r, "verify_private_route_readiness",
                    return_value=r.checked_json(route.readiness_path)):
                proof = r.verify_private_dispatch_hold_inputs(batch_root, route)
        events = r.private_batch_ledger_events(route.ledger_path, deadline=DEADLINE)
        prepared = {"event": "prepared", "batch_id": r.PRIVATE_DISPATCH_HOLD_BATCH_ID,
            "status": "pending", "source_sha256": proof["source_sha256"],
            "result_sha256": proof["request_sha256"], "launch_state": "not_invoked"}
        if reconciliation_path.exists():
            prepared_index = next(i for i, item in enumerate(events)
                if item.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and item.get("event") == "prepared")
            reconciled_index = next(i for i, item in enumerate(events)
                if item.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and
                   item.get("event") == "dispatch-hold-reconciled")
            self.assertEqual(events[prepared_index], prepared)
            expected_event = events[reconciled_index]
        else:
            self.assertEqual(events[-1], prepared)
            expected_event = r._dispatch_hold_ledger_event(proof)
        candidate = events if reconciliation_path.exists() else [*events, expected_event]
        self.assertTrue(r.private_dispatch_hold_reconciliation_chain_tail_valid(
            candidate[:reconciled_index + 1] if reconciliation_path.exists() else candidate,
            prepared, expected_event))
        for invalid in (candidate[:-1], [*candidate[:-1], {**expected_event, "acceptance_eligible": True}],
                [*candidate, expected_event], [*candidate[:-2], expected_event, candidate[-2]]):
            self.assertFalse(r.private_dispatch_hold_reconciliation_chain_tail_valid(
                invalid, prepared, expected_event))

    def test_historical_ledger_binding_append_only_tail(self):
        r = recovery_module()
        if not r.PRIVATE_DISPATCH_HOLD_RECONCILIATION.exists():
            self.skipTest("saved historical facts unavailable")
        route = r.private_route_context()
        events = r.private_batch_ledger_events(route.ledger_path, deadline=DEADLINE)
        original_reconciled = next(i for i, event in enumerate(events)
            if event.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and
               event.get("event") == "dispatch-hold-reconciled")
        continuation = events[original_reconciled + 1:]
        self.assertEqual([item.get("event") for item in continuation],
            ["prepared", "dispatch-hold-reboot-reconciled"])
        self.assertTrue(all(item.get("batch_id") == r.PRIVATE_REBOOT_BATCH_ID for item in continuation))
        from unittest.mock import patch
        original_manifest = r._private_manifest
        observed_deadlines = []
        def capture_manifest_deadline(root, **kwargs):
            observed_deadlines.append(kwargs.get("deadline"))
            return original_manifest(root, **kwargs)
        with tempfile.TemporaryDirectory(prefix=".09-47-append-tail-", dir=r.PHASE) as temp:
            ledger = Path(temp) / "ledger.json"
            r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": events})
            with patch.object(r, "_private_manifest", side_effect=capture_manifest_deadline):
                proof = r.verify_private_dispatch_hold_historical_facts(
                    r.PRIVATE_DISPATCH_HOLD_RECONCILIATION, replace(route, ledger_path=ledger),
                    timeout_seconds=contract_timeout())
        self.assertTrue(observed_deadlines)
        self.assertTrue(all(isinstance(value, float) and value <= DEADLINE for value in observed_deadlines))
        self.assertEqual(proof["status"], "reconciled-released")
        self.assertEqual(proof["native_hold"], "preserved")

    def test_historical_ledger_binding_rejects_original_mutations(self):
        r = recovery_module()
        if not r.PRIVATE_DISPATCH_HOLD_RECONCILIATION.exists():
            self.skipTest("saved historical facts unavailable")
        route = r.private_route_context()
        events = r.private_batch_ledger_events(route.ledger_path, deadline=DEADLINE)
        prepared_index = next(i for i, event in enumerate(events)
            if event.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and event.get("event") == "prepared")
        reconciled_index = next(i for i, event in enumerate(events)
            if event.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and
               event.get("event") == "dispatch-hold-reconciled")
        malformed = {
            "missing-prepared": events[:prepared_index] + events[prepared_index + 1:],
            "missing-reconciled": events[:reconciled_index] + events[reconciled_index + 1:],
            "duplicate-prepared": events + [events[prepared_index]],
            "duplicate-reconciled": events + [events[reconciled_index]],
            "prepared-batch-id": [({**event, "batch_id": "0" * 32} if i == prepared_index else event)
                for i, event in enumerate(events)],
            "reconciled-batch-id": [({**event, "batch_id": "0" * 32} if i == reconciled_index else event)
                for i, event in enumerate(events)],
            "reversed-pair": events[:prepared_index] + [events[reconciled_index], events[prepared_index]] +
                events[reconciled_index + 1:],
            "inserted-between": events[:prepared_index + 1] + [{"event": "retained-continuation",
                "batch_id": "0" * 32}] + events[prepared_index + 1:]}
        for name, changed in malformed.items():
            with self.subTest(mutation=name):
                with tempfile.TemporaryDirectory(prefix=".09-47-structure-", dir=r.PHASE) as temp:
                    ledger = Path(temp) / "ledger.json"
                    r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": changed})
                    with self.assertRaises(r.RecoveryError):
                        r.verify_private_dispatch_hold_historical_facts(
                            r.PRIVATE_DISPATCH_HOLD_RECONCILIATION, replace(route, ledger_path=ledger),
                            timeout_seconds=contract_timeout())
        for index, key, value in ((prepared_index, "status", "accepted"),
                (prepared_index, "launch_state", "invoked"),
                (prepared_index, "source_sha256", "0" * 64),
                (prepared_index, "result_sha256", "0" * 64),
                (reconciled_index, "status", "pass"),
                (reconciled_index, "evidence_sha256", "0" * 64)):
            with self.subTest(index=index, key=key):
                changed = json.loads(json.dumps(events))
                changed[index][key] = value
                with tempfile.TemporaryDirectory(prefix=".09-47-mutated-ledger-", dir=r.PHASE) as temp:
                    ledger = Path(temp) / "ledger.json"
                    r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": changed})
                    with self.assertRaises(r.RecoveryError):
                        r.verify_private_dispatch_hold_historical_facts(
                            r.PRIVATE_DISPATCH_HOLD_RECONCILIATION, replace(route, ledger_path=ledger),
                            timeout_seconds=contract_timeout())
        from unittest.mock import patch
        rooted_read = r._read_rooted_source
        repair_path = r.private_route_relative_path(r.PRIVATE_09_39_REPAIR)
        with patch.object(r, "_read_rooted_source", side_effect=lambda root, relative, **kwargs:
                rooted_read(root, relative, **kwargs) + (b" " if relative == repair_path else b"")):
            with self.assertRaises(r.RecoveryError):
                r.verify_private_dispatch_hold_historical_facts(r.PRIVATE_DISPATCH_HOLD_RECONCILIATION, route,
                    timeout_seconds=contract_timeout())
        record_relative = r.private_route_relative_path(r.PRIVATE_DISPATCH_HOLD_RECONCILIATION)
        with patch.object(r, "_read_rooted_source", side_effect=lambda root, relative, **kwargs:
                rooted_read(root, relative, **kwargs) + (b" " if relative == record_relative else b"")):
            with self.assertRaises(r.RecoveryError):
                r.verify_private_dispatch_hold_historical_facts(r.PRIVATE_DISPATCH_HOLD_RECONCILIATION, route,
                    timeout_seconds=contract_timeout())
        archive_read = r._archive_file_read
        archive_changed = False
        def alter_archive_bytes(parent_fd, name, *, limit, deadline):
            nonlocal archive_changed
            raw = archive_read(parent_fd, name, limit=limit, deadline=deadline)
            if not archive_changed:
                archive_changed = True
                return raw + b" "
            return raw
        with patch.object(r, "_archive_file_read", side_effect=alter_archive_bytes):
            with self.assertRaises(r.RecoveryError):
                r.verify_private_dispatch_hold_historical_facts(r.PRIVATE_DISPATCH_HOLD_RECONCILIATION, route,
                    timeout_seconds=contract_timeout())

    def test_historical_ledger_supplement_cli_is_offline_and_immutable(self):
        from unittest.mock import patch
        r = recovery_module()
        private = ROOT / "build/phase9-private-09-47"
        private.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="supplement-contract-", dir=private) as temp:
            output_path = Path(temp) / "09-47-RESULT.json"
            fifo = Path(temp) / "bounded-json-fifo"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(r.RecoveryError, "unsafe-record"):
                r.checked_json(fifo, deadline=DEADLINE)
            original_output = r.PRIVATE_PLAN47_RESULT
            route = r.private_route_context()
            def private_digest(path):
                return hashlib.sha256(r.read_source(path, deadline=DEADLINE)).hexdigest()
            ledger_before = private_digest(route.ledger_path)
            inputs = r._private_historical_supplement_paths()
            before = {path: private_digest(path) for path in inputs}
            prohibited = ("verify_private_controller_admission", "preflight_private_successor_capability",
                "prepare_private_route_batch", "execute_private_route_batch",
                "reconcile_private_dispatch_hold_reservation")
            patches = [patch.object(r, name, side_effect=AssertionError("prohibited call: " + name))
                for name in prohibited]
            with patch.object(r, "PRIVATE_PLAN47_RESULT", output_path), contextlib.ExitStack() as stack:
                mocks = [stack.enter_context(item) for item in patches]
                output = io.StringIO()
                with redirect_stdout(output):
                    status = r.main(["--private-route", "--record-historical-ledger-supplement",
                        str(output_path), "--timeout-seconds", str(contract_timeout())])
                self.assertEqual(status, 0)
                recorded = json.loads(output.getvalue())
                self.assertEqual(recorded["schema"], "genewhip-phase9-plan47-offline-ledger-result.v1")
                self.assertFalse(recorded["acceptance_eligible"])
                self.assertEqual(recorded["native_hold"], "preserved")
                self.assertEqual(recorded["invocations"], {"admission": 0, "capability": 0,
                    "prepare": 0, "execute": 0, "retry": 0})
                self.assertEqual(r.main(["--private-route", "--verify-historical-ledger-supplement",
                    str(output_path), "--timeout-seconds", str(contract_timeout())]), 0)
                self.assertFalse(any(mock.call_count for mock in mocks))
                self.assertEqual(private_digest(route.ledger_path), ledger_before)
                self.assertEqual({path: private_digest(path) for path in inputs}, before)
                self.assertNotEqual(original_output, output_path)
                original_read = r.read_source
                def tamper_original_result(path, *args, **kwargs):
                    raw = original_read(path, *args, **kwargs)
                    return raw + b" " if Path(path) == r.PRIVATE_09_46_RESULT else raw
                with patch.object(r, "read_source", side_effect=tamper_original_result):
                    with self.assertRaisesRegex(r.RecoveryError, "original-no-go-binding"):
                        r._private_historical_supplement_evidence(timeout_seconds=contract_timeout())
                forged = json.loads(r.read_source(output_path, deadline=DEADLINE))
                forged["acceptance_eligible"] = True
                r.write_replace(output_path, forged)
                with self.assertRaises(r.RecoveryError):
                    r.verify_private_historical_ledger_supplement(output_path, timeout_seconds=contract_timeout())
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                r.main(["--offline-contract", "--historical-ledger-binding-contract", "--dispatch-hold-contract"])

    def test_abort_repair_schema_is_bound_only_to_explicit_09_41_route(self):
        r = recovery_module()
        current = r.PrivateRouteContext(clearance_path=r.PHASE / "09-41-CLEARANCE.json",
            readiness_path=r.PHASE / "09-41-READINESS.json",
            review_path=r.PHASE / "09-41-REVIEW.md")
        self.assertTrue(r.private_route_uses_09_41_abort_binding(current))
        successor = replace(current, clearance_path=r.PHASE / "09-43-CLEARANCE.json",
            readiness_path=r.PHASE / "09-43-READINESS.json", review_path=r.PHASE / "09-43-REVIEW.md")
        self.assertTrue(r.private_route_uses_09_41_abort_binding(successor))
        next_successor = replace(current, clearance_path=r.PRIVATE_09_48_CLEARANCE,
            readiness_path=r.PRIVATE_09_48_READINESS, review_path=r.PRIVATE_09_48_REVIEW)
        self.assertTrue(r.private_route_uses_09_41_abort_binding(next_successor))
        with self.assertRaisesRegex(r.RecoveryError, "private-route-repair-route-unrecognized"):
            r.private_route_uses_09_41_abort_binding(r.PrivateRouteContext())
        legacy_39 = replace(current, clearance_path=r.PRIVATE_09_39_CLEARANCE,
            readiness_path=r.PRIVATE_09_39_READINESS, review_path=r.PRIVATE_09_39_REVIEW)
        self.assertFalse(r.private_route_uses_09_41_abort_binding(legacy_39))
        self.assertTrue(r.private_route_uses_09_41_abort_binding(replace(current, synthetic=True)))
        with self.assertRaisesRegex(r.RecoveryError, "private-route-repair-route-unrecognized"):
            r.private_route_uses_09_41_abort_binding(
                replace(current, readiness_path=r.PRIVATE_SUCCESSOR_READINESS))

    def test_copied_current_artifacts_cannot_select_legacy_v4_routes(self):
        from unittest.mock import patch
        r = recovery_module()
        current_clearance = r.read_source(r.PHASE / "09-41-CLEARANCE.json", limit=256 * 1024)
        current_readiness = r.read_source(r.PHASE / "09-41-READINESS.json", limit=256 * 1024)
        current_review = r.read_source(r.PHASE / "09-41-REVIEW.md", limit=256 * 1024)
        current_repair = r.read_source(r.PHASE / "09-41-REPAIR.json", limit=256 * 1024)
        with tempfile.TemporaryDirectory(prefix=".09-43-legacy-copy-", dir=r.PHASE) as temp:
            phase = Path(temp)
            paths = {}
            for version in ("09-30", "09-39"):
                paths[version] = (
                    phase / f"{version}-CLEARANCE.json",
                    phase / f"{version}-READINESS.json",
                    phase / f"{version}-REVIEW.md",
                    phase / f"{version}-REPAIR.json")
                for path, raw in zip(paths[version],
                        (current_clearance, current_readiness, current_review, current_repair)):
                    r.write_bytes_exclusive(path, raw)
            with patch.object(r, "PHASE", phase), \
                 patch.object(r, "PRIVATE_DISPATCH_CLEARANCE", paths["09-30"][0]), \
                 patch.object(r, "PRIVATE_SUCCESSOR_READINESS", paths["09-30"][1]), \
                 patch.object(r, "PRIVATE_SUCCESSOR_REVIEW", paths["09-30"][2]), \
                 patch.object(r, "PRIVATE_09_39_CLEARANCE", paths["09-39"][0]), \
                 patch.object(r, "PRIVATE_09_39_READINESS", paths["09-39"][1]), \
                 patch.object(r, "PRIVATE_09_39_REVIEW", paths["09-39"][2]), \
                 patch.object(r, "PRIVATE_09_39_REPAIR", paths["09-39"][3]):
                route_30 = replace(r.PrivateRouteContext(), clearance_path=paths["09-30"][0],
                    readiness_path=paths["09-30"][1], review_path=paths["09-30"][2])
                route_39 = replace(r.PrivateRouteContext(), clearance_path=paths["09-39"][0],
                    readiness_path=paths["09-39"][1], review_path=paths["09-39"][2])
                for version, route, expected_error in (
                        ("09-30", route_30, "private-route-repair-route-unrecognized"),
                        ("09-39", route_39, "private-route-legacy-v4-authentication-failed")):
                    with self.subTest(version=version):
                        with self.assertRaisesRegex(r.RecoveryError, expected_error):
                            r.private_route_uses_09_41_abort_binding(route)

    def test_unrecognized_nonsynthetic_current_route_cannot_fall_back_to_v4_repair(self):
        r = recovery_module()
        unknown = r.PrivateRouteContext(clearance_path=r.PHASE / "09-43-alt-CLEARANCE.json",
            readiness_path=r.PHASE / "09-43-alt-READINESS.json",
            review_path=r.PHASE / "09-43-alt-REVIEW.md")
        events = r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)
        current_source = r.digest(json.dumps(r.source_digests(), sort_keys=True).encode())
        with self.assertRaisesRegex(r.RecoveryError, "private-route-repair-route-unrecognized"):
            r.validate_private_route_batch_repair_record(events,
                {"schema": "phase9-private-route-repair.v4"}, unknown,
                r.checked_json(r.PHASE / "09-41-READINESS.json"), current_source=current_source,
                review_sha="0" * 64, readiness_sha="0" * 64)

    def test_09_40_abort_authenticates_original_09_41_binding_separately_from_09_43_current(self):
        from unittest.mock import patch
        r = recovery_module()
        route = r.PrivateRouteContext(clearance_path=r.PHASE / "09-43-CLEARANCE.json",
            readiness_path=r.PHASE / "09-43-READINESS.json", review_path=r.PHASE / "09-43-REVIEW.md")
        original = r.checked_json(r.PRIVATE_09_40_PREPARATION_ABORT_RESULT)
        current = {"clearance_path": "09-43-CLEARANCE.json", "acceptance_eligible": False}
        with patch.object(r, "_private_09_40_abort_current_binding", return_value=current):
            verified = r.verify_private_preparation_abort_record(r.PRIVATE_09_40_PREPARATION_ABORT_RESULT,
                route)
        self.assertEqual(verified["status"], "verified")
        self.assertEqual(original["current_reviewed_verifier"],
            r._private_09_40_abort_original_09_41_binding())
        with patch.object(r, "PRIVATE_09_41_ABORT_CLEARANCE_SHA256", "0" * 64):
            with self.assertRaises(r.RecoveryError):
                r._private_09_40_abort_original_09_41_binding()

    def test_exact_09_43_synthetic_fixture_selects_abort_bound_v5(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-v5-route-") as temp:
            route = r.PrivateRouteContext(install_root=Path(temp), synthetic=True,
                controller_runner=lambda *_args, **_kwargs: None,
                clearance_path=r.PHASE / "09-43-CLEARANCE.json",
                readiness_path=r.PHASE / "09-43-READINESS.json",
                review_path=r.PHASE / "09-43-REVIEW.md")
            route.validate()
            self.assertTrue(r.private_route_uses_09_41_abort_binding(route))

    def test_09_43_exact_route_cli_gate_trace(self):
        """Trace the five 09-44 read-only CLI gates through exact current paths."""
        from contextlib import redirect_stderr, redirect_stdout

        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-43-cli-gates-", dir=r.ROOT / "build") as temp:
            fixture = current_09_43_fixture(self, r, Path(temp))
            route, repair_path = fixture["route"], fixture["repair_path"]
            clearance_path, readiness_path, review_path = (
                route.clearance_path, route.readiness_path, route.review_path)
            cli_paths = ["--clearance-path", str(clearance_path),
                "--readiness-path", str(readiness_path), "--review-path", str(review_path),
                "--timeout-seconds", "60"]

            def run_gate(name, selector, *, current=True):
                stdout, stderr = io.StringIO(), io.StringIO()
                argv = ["--private-route", *selector,
                    *(cli_paths if current else ["--timeout-seconds", "60"])]
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    status = r.main(argv)
                self.assertEqual(status, 0, f"{name}: {stderr.getvalue()}")
                return json.loads(stdout.getvalue())

            try:
                readiness_gate = run_gate("readiness", ["--verify-readiness"])
                self.assertFalse(readiness_gate["acceptance_eligible"])
                repair_gate = run_gate("repair", ["--verify-repair-record", str(repair_path)])
                self.assertEqual(repair_gate["status"], "repair-record-verified")
                history_gate = run_gate("historical-facts",
                    ["--verify-dispatch-hold-historical-facts",
                     str(r.PRIVATE_DISPATCH_HOLD_RECONCILIATION)], current=False)
                self.assertEqual(history_gate["status"], "reconciled-released")
                abort_gate = run_gate("preparation-abort",
                    ["--verify-preparation-abort-record",
                     str(r.PRIVATE_09_40_PREPARATION_ABORT_RESULT)])
                self.assertEqual(abort_gate["status"], "verified")
                admission_gate = run_gate("controller-admission", ["--verify-controller-admission"])
                self.assertEqual(admission_gate["status"], "admitted")
                self.assertEqual(admission_gate["native_calls"], 0)
                self.assertFalse(os.path.lexists(fixture["reservation_path"]))
                self.assertEqual(r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024),
                                 fixture["original_ledger"])
            finally:
                remove_current_09_43_fixture(r, fixture)

    def test_both_roots_dispatch_hold_repair_v5_exact_09_43_abort_chain(self):
        """Verify exact 09-43 v5 repair and preparation on same/separate temp roots."""
        from unittest.mock import patch

        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-43-v5-fixture-",
                                         dir=r.ROOT / "build") as fixture_temp, \
             tempfile.TemporaryDirectory(prefix="gw09-43-v5-roots-") as roots_temp:
            evidence = Path(fixture_temp)
            roots = Path(roots_temp)
            fixture = current_09_43_fixture(self, r, evidence)
            route, repair_path = fixture["route"], fixture["repair_path"]
            source_install = r.PRIVATE_INSTALL_ROOT
            controller = fixture["controller_path"]
            active_patches = []
            try:
                def copy_historical_batches(root):
                    batches = root / "batches"
                    batches.mkdir(mode=0o700, exist_ok=True)
                    for batch_id in (r.PRIVATE_PREDISPATCH_BATCH_ID,
                                     r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
                                     r.PRIVATE_DISPATCH_HOLD_BATCH_ID):
                        shutil.copytree(source_install / "batches" / batch_id,
                                        batches / batch_id, copy_function=shutil.copy2)

                def prepare_root(name, *, separate):
                    project = roots / name
                    project.mkdir(mode=0o700)
                    app = project / "source/RetroArch.app/Contents/MacOS/RetroArch"
                    app.parent.mkdir(mode=0o700, parents=True)
                    app.write_bytes(b"synthetic app")
                    app.chmod(0o700)
                    resources = app.parent.parent / "Resources"
                    resources.mkdir(mode=0o700)
                    (resources / "NOTICE").write_bytes(b"synthetic notice\n")
                    install_root = project / "build/phase9-private-retroarch"
                    install_root.parent.mkdir(mode=0o700)
                    install_record = r.prepare_private_install(app.parents[2], install_root,
                        synthetic=True)
                    r.write_exclusive(install_root / "install-record.json", install_record)
                    module_dir = project / "build/phase9-regression"
                    module_dir.mkdir(mode=0o700)
                    (module_dir / "genewhip_libretro.dylib").write_bytes(b"synthetic module")
                    fixture_dir = project / "fixtures/independent-game-v2"
                    fixture_dir.mkdir(mode=0o700, parents=True)
                    (fixture_dir / "game.bin").write_bytes(b"synthetic fixture")
                    if separate:
                        historical_root = project / "historical-install"
                        historical_root.mkdir(mode=0o700)
                        copy_historical_batches(historical_root)
                    else:
                        historical_root = install_root
                        copy_historical_batches(install_root)
                    ledger = install_root / "batch-ledger.json"
                    r.write_bytes_exclusive(ledger, fixture["original_ledger"])
                    active_route = replace(route, install_root=install_root, ledger_path=ledger,
                        synthetic=True, controller_runner=lambda *_args, **_kwargs: None,
                        historical_install_root=historical_root,
                        historical_install_identity=source_install)
                    self.assertTrue(r.private_route_uses_09_41_abort_binding(active_route))
                    # The pinned 09-39 dispatch reconciliation authenticates the
                    # immutable historical route. For this synthetic exact-09-43
                    # trace, regenerate a current reconciliation against copied
                    # historical batch inputs and a private ledger, keeping every
                    # production verifier and consumer real.
                    events = json.loads(fixture["original_ledger"])["events"]
                    events = [event for event in events if not (
                        event.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and
                        event.get("event") == "dispatch-hold-reconciled")]
                    r.write_replace(ledger, {"schema": "phase9-private-route-batch-ledger.v1",
                        "events": events})
                    rec31 = evidence / "09-33-reconciliation.json"
                    rec34 = evidence / "09-37-reconciliation.json"
                    rec38 = evidence / f"09-43-{name}-dispatch-hold-reconciliation.json"
                    if not rec31.exists():
                        r.write_bytes_exclusive(rec31, r.read_source(
                            r.PRIVATE_PREDISPATCH_RECONCILIATION))
                        r.write_bytes_exclusive(rec34, r.read_source(
                            r.PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION))
                    with patch.object(r, "PRIVATE_PREDISPATCH_RECONCILIATION", rec31), \
                         patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", rec34), \
                         patch.object(r, "PRIVATE_DISPATCH_HOLD_RECONCILIATION", rec38):
                        old_batch = historical_root / "batches" / r.PRIVATE_DISPATCH_HOLD_BATCH_ID
                        historical_request = r.checked_json(old_batch / "request-1.json")
                        r.write_exclusive(historical_root / "route-reservation.json", {
                            "schema": "genewhip-private-route-reservation.v1",
                            "owner": r.PRIVATE_DISPATCH_HOLD_BATCH_ID,
                            "token": historical_request["reservation_token"], "state": "held"})
                        self.assertEqual(r.verify_private_dispatch_hold_inputs(
                            old_batch, active_route)["status"], "reconciliable-no-go")
                        self.assertEqual(r.reconcile_private_dispatch_hold_reservation(
                            old_batch, active_route, rec38)["status"], "reconciled-released")
                        self.assertEqual(r.verify_private_dispatch_hold_reconciliation(
                            rec38, active_route)["status"], "reconciled-released")
                    repair = r.checked_json(repair_path)
                    ledger_events = r.private_batch_ledger_events(ledger)
                    prepared38 = next(event for event in ledger_events if
                        event.get("batch_id") == r.PRIVATE_DISPATCH_HOLD_BATCH_ID and
                        event.get("event") == "prepared")
                    reconciled38 = ledger_events[-1]
                    rec38_record = r.checked_json(rec38)
                    relative = lambda path: Path(path).relative_to(r.ROOT).as_posix()
                    repair.update({
                        "predispatch_reconciliation_path": relative(rec31),
                        "predispatch_reconciliation_sha256": r.digest(rec31.read_bytes()),
                        "consumer_predispatch_reconciliation_path": relative(rec34),
                        "consumer_predispatch_reconciliation_sha256": r.digest(rec34.read_bytes()),
                        "dispatch_hold_prepared_event_sha256": r.digest(json.dumps(
                            prepared38, sort_keys=True, separators=(",", ":")).encode()),
                        "dispatch_hold_reconciliation_event_sha256": r.digest(json.dumps(
                            reconciled38, sort_keys=True, separators=(",", ":")).encode()),
                        "dispatch_hold_reconciliation_path": relative(rec38),
                        "dispatch_hold_reconciliation_sha256": r.digest(rec38.read_bytes()),
                        "dispatch_hold_source_archive_sha256": rec38_record["source_archive_sha256"],
                        "dispatch_hold_source_commit": rec38_record["source_commit"],
                        "dispatch_hold_source_set_id": rec38_record["source_set_id"]})
                    repair_raw = (json.dumps(repair, sort_keys=True) + "\n").encode()
                    repair_path.write_bytes(repair_raw)
                    repair_path.chmod(0o600)
                    fixture["owned"][repair_path] = repair_raw
                    for attribute, value in (
                            ("PRIVATE_PREDISPATCH_RECONCILIATION", rec31),
                            ("PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", rec34),
                            ("PRIVATE_DISPATCH_HOLD_RECONCILIATION", rec38)):
                        patcher = patch.object(r, attribute, value)
                        patcher.start()
                        active_patches.append(patcher)
                    self.assertEqual(r.verify_private_batch_repair_record(
                        repair_path, active_route)["status"], "repair-record-verified")
                    prepared = r.prepare_private_route_batch(repair_path, active_route)
                    self.assertEqual(prepared["status"], "prepared")
                    self.assertTrue(prepared["synthetic"])
                    request_path = Path(prepared["request"])
                    request = r.checked_json(request_path)
                    self.assertEqual(request["dispatch_clearance_path"],
                        r.private_route_relative_path(route.clearance_path))
                    self.assertEqual(request["expected"]["readiness_path"],
                        r.private_route_relative_path(route.readiness_path))
                    self.assertEqual(request["expected"]["review_path"],
                        r.private_route_relative_path(route.review_path))
                    lease = r.checked_json(install_root / "route-reservation.json")
                    self.assertEqual(lease["owner"], prepared["batch_id"])

                    request_raw = r.read_source(request_path, limit=256 * 1024)
                    admitted = run_harness_recorded([str(controller),
                        "--controller-admission-contract", "--request", str(request_path)],
                        cwd=ROOT, timeout=remaining())
                    self.assertEqual(admitted.returncode, 0,
                        admitted.stdout.decode(errors="replace") +
                        admitted.stderr.decode(errors="replace"))
                    proof = json.loads(admitted.stdout)
                    self.assertEqual(proof["schema"], "phase9-private-controller-admission.v1")
                    self.assertEqual(proof["request_sha256"], r.digest(request_raw))
                    self.assertEqual(proof["native_calls"], 0)
                    receipt = r.checked_json(admitted.process_receipt_path)
                    self.assertTrue(receipt["processes"])
                    self.assertTrue(all(item.get("process_group_cleanup") == "confirmed"
                                        for item in receipt["processes"]))
                    self.assertEqual(r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024),
                                     fixture["original_ledger"])
                    self.assertFalse(os.path.lexists(source_install / "route-reservation.json"))

                prepare_root("same-root", separate=False)
                prepare_root("separate-root", separate=True)
            finally:
                for patcher in reversed(active_patches):
                    patcher.stop()
                remove_current_09_43_fixture(r, fixture)

    def test_private_preparation_abort_record_is_source_bound_and_read_only(self):
        """Record the immutable pre-request stop without creating route or ledger evidence."""
        from unittest.mock import patch

        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix=".09-41-preparation-abort-", dir=r.PHASE) as temp:
            root = Path(temp); root.chmod(0o700)
            evidence = root / "original-evidence"; evidence.mkdir(mode=0o700)
            for name in r.PRIVATE_09_40_PREPARATION_ABORT_EVIDENCE_SHA256:
                raw = r.read_source(r.PRIVATE_09_40_PREPARATION_ABORT_EVIDENCE / name, limit=1024 * 1024)
                r.write_bytes_exclusive(evidence / name, raw)
            output = root / "09-40-RESULT.json"
            readiness = r.checked_json(r.PHASE / "09-39-READINESS.json")
            argv_base = ["--private-route", "--clearance-path",
                str(r.PHASE / "09-39-CLEARANCE.json"), "--readiness-path",
                str(r.PHASE / "09-39-READINESS.json"), "--review-path",
                str(r.PHASE / "09-39-REVIEW.md"), "--timeout-seconds", "60"]
            record_args = [*argv_base, "--record-preparation-abort", str(output)]
            verify_args = [*argv_base, "--verify-preparation-abort-record", str(output)]
            with patch.object(r, "PRIVATE_09_40_PREPARATION_ABORT_EVIDENCE", evidence), \
                 patch.object(r, "verify_private_route_readiness", return_value=readiness):
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(r.main(record_args), 0)
                record_raw = r.read_source(output, limit=256 * 1024)
                record = json.loads(record_raw, object_pairs_hook=r._unique)
                self.assertEqual(record["schema"], "phase9-preparation-aborted-before-request.v1")
                self.assertEqual(record["outcome"], "no-go")
                self.assertFalse(record["acceptance_eligible"])
                self.assertEqual(record["prepare_invocations"], 1)
                self.assertEqual(record["execute_invocations"], 0)
                self.assertEqual(record["prepare_returncode"], 2)
                self.assertEqual(record["request"], "not-created")
                self.assertEqual(record["batch"], "not-created")
                self.assertEqual(record["claim"], "not-created")
                self.assertEqual(record["prepared_event"], "not-appended")
                self.assertEqual(record["current_reviewed_verifier"]["clearance_path"],
                    r.PRIVATE_09_39_CLEARANCE.relative_to(r.ROOT).as_posix())
                self.assertNotIn("batch_id", record)
                self.assertNotIn("request_id", record)
                self.assertNotIn("reservation_token", json.dumps(record))
                self.assertEqual(sorted(item.name for item in root.iterdir()),
                                 ["09-40-RESULT.json", "original-evidence"])
                for _ in range(2):
                    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        self.assertEqual(r.main(verify_args), 0)
                    self.assertEqual(r.read_source(output, limit=256 * 1024), record_raw)

                for name in ("prepare-batch.json", "prepare-batch.stderr",
                             "partial-prepare-hash-audit.json"):
                    evidence_path = evidence / name
                    original_bytes = evidence_path.read_bytes()
                    evidence_path.write_bytes(original_bytes + b" ")
                    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        self.assertEqual(r.main(verify_args), 2, name)
                    evidence_path.write_bytes(original_bytes)

                original_archived_source = r._private_09_40_abort_archived_source
                def reordered_source(*args, **kwargs):
                    raw = original_archived_source(*args, **kwargs)
                    return raw.replace(b"batch_root.mkdir", b"batch_root.make", 1)
                with patch.object(r, "_private_09_40_abort_archived_source",
                                  side_effect=reordered_source):
                    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        self.assertEqual(r.main(verify_args), 2)

                forged = dict(record); forged["outcome"] = "pass"
                r.write_replace(output, forged)
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(r.main(verify_args), 2)
                r.write_replace(output, record)

                transcript = evidence / "capability-preflight-corrected.stdout"
                original_transcript = transcript.read_bytes()
                transcript.write_bytes(original_transcript + b" ")
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(r.main(verify_args), 2)
                transcript.write_bytes(original_transcript)
                self.assertEqual(r.read_source(output, limit=256 * 1024), record_raw)

    def test_private_trace_consumer_accepts_truthful_incomplete_snapshot_but_rejects_mutations(self):
        r = recovery_module()
        consumer = r.child_consumer()
        audit = getattr(consumer, "audit_private_trace_index", None)
        self.assertTrue(callable(audit), "sealed accepted trace bytes must be audited by the production consumer")
        with tempfile.TemporaryDirectory(prefix="gw09-trace-consumer-") as temp:
            root = Path(temp); root.chmod(0o700)
            native = root / "native-diagnostics"; native.mkdir(mode=0o700)
            record = {"schema": "private-native-boundary.v1", "sequence": 1, "event_index": 1,
                "call_index": 1, "stage": "screenshot-preparation", "phase": "entered",
                "monotonic_timestamp_ns": 10, "synthetic": True, "acceptance_eligible": False}
            blob = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
            r.write_bytes_exclusive(native / ".session-1-native-boundary-1.blob", blob)
            index = {"schema": "private-native-boundary-index.v1", "sequence": 1,
                "records": [{"event_index": 1, "blob": ".session-1-native-boundary-1.blob",
                    "sha256": hashlib.sha256(blob).hexdigest(), "byte_count": len(blob)}],
                "reserved_events": 2, "call_count": 1, "pending_at_seal": 0, "failed": True,
                "complete": False, "sealed": True, "synthetic": True, "acceptance_eligible": False}
            raw = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
            r.write_bytes_exclusive(native / "session-1-native-boundary-index.json", raw)
            audited = audit(index, root=root, sequence=1, synthetic=True,
                expected_sha256=hashlib.sha256(raw).hexdigest())
            self.assertFalse(audited["complete"])
            self.assertEqual(audited["accepted_records"], 1)
            for field, invalid in (("sealed", False), ("complete", True), ("pending_at_seal", -1),
                                   ("synthetic", False)):
                changed = copy.deepcopy(index); changed[field] = invalid
                changed_raw = json.dumps(changed, sort_keys=True, separators=(",", ":")).encode()
                (native / "session-1-native-boundary-index.json").write_bytes(changed_raw)
                with self.assertRaises(consumer.CandidateError, msg=field):
                    audit(changed, root=root, sequence=1, synthetic=True,
                        expected_sha256=hashlib.sha256(changed_raw).hexdigest())
            unaccounted = copy.deepcopy(index); unaccounted["failed"] = False
            unaccounted_raw = json.dumps(unaccounted, sort_keys=True, separators=(",", ":")).encode()
            (native / "session-1-native-boundary-index.json").write_bytes(unaccounted_raw)
            with self.assertRaisesRegex(consumer.CandidateError, "without-pending-or-failure"):
                audit(unaccounted, root=root, sequence=1, synthetic=True,
                    expected_sha256=hashlib.sha256(unaccounted_raw).hexdigest())
            (native / "session-1-native-boundary-index.json").write_bytes(raw)
            altered_blob = native / ".session-1-native-boundary-1.blob"
            altered_blob.write_bytes(blob + b" ")
            with self.assertRaisesRegex(consumer.CandidateError, "blob-digest"):
                audit(index, root=root, sequence=1, synthetic=True,
                    expected_sha256=hashlib.sha256(raw).hexdigest())
        with tempfile.TemporaryDirectory(prefix="gw09-trace-late-callback-") as temp:
            root = Path(temp); root.chmod(0o700)
            native = root / "native-diagnostics"; native.mkdir(mode=0o700)
            rows = []
            for event_index, phase, timestamp in ((1, "deadline", 10), (2, "callback", 11)):
                record = {"schema": "private-native-boundary.v1", "sequence": 1,
                    "event_index": event_index, "call_index": 1, "stage": "screenshot-preparation",
                    "phase": phase, "monotonic_timestamp_ns": timestamp,
                    "synthetic": True, "acceptance_eligible": False}
                blob = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
                name = f".session-1-native-boundary-{event_index}.blob"
                r.write_bytes_exclusive(native / name, blob)
                rows.append({"event_index": event_index, "blob": name,
                    "sha256": hashlib.sha256(blob).hexdigest(), "byte_count": len(blob)})
            index = {"schema": "private-native-boundary-index.v1", "sequence": 1, "records": rows,
                "reserved_events": 2, "call_count": 1, "pending_at_seal": 0, "failed": False,
                "complete": True, "sealed": True, "synthetic": True, "acceptance_eligible": False}
            raw = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
            r.write_bytes_exclusive(native / "session-1-native-boundary-index.json", raw)
            with self.assertRaisesRegex(consumer.CandidateError, "late-callback"):
                audit(index, root=root, sequence=1, synthetic=True,
                    expected_sha256=hashlib.sha256(raw).hexdigest())

    def test_private_deadline_join_rejects_pid_start_window_and_source_substitution(self):
        consumer = recovery_module().child_consumer()
        identity_audit = getattr(consumer, "audit_private_deadline_identity", None)
        self.assertTrue(callable(identity_audit), "deadline reports must join the owned child and retained window")
        report = {"pid": 42, "uid": os.getuid(), "start_token": 71, "window_id": 99,
            "launched_at_ns": 100, "executable_sha256": hashlib.sha256(b"/owned/RetroArch").hexdigest()}
        private = {"pid": 42, "uid": os.getuid(), "start_token": 71, "window_id": 99}
        owned = {"pid": 42, "uid": os.getuid(), "start_token": 71, "launched_at_ns": 100,
            "executable": "/owned/RetroArch"}
        identity_audit(report, private, owned)
        for field, replacement in (("pid", 43), ("start_token", 72), ("window_id", 100), ("launched_at_ns", 101)):
            changed = copy.deepcopy(report); changed[field] = replacement
            with self.assertRaises(consumer.CandidateError, msg=field):
                identity_audit(changed, private, owned)

    def test_private_diagnostics_directory_is_owned_private_and_not_a_link(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-diagnostics-directory-") as temp:
            root = Path(temp)
            path = root / "native-diagnostics"
            self.assertFalse(r.private_diagnostics_directory_safe(path))
            path.mkdir(mode=0o700)
            self.assertTrue(r.private_diagnostics_directory_safe(path))
            path.chmod(0o755)
            self.assertFalse(r.private_diagnostics_directory_safe(path))
            path.rmdir()
            path.symlink_to(root, target_is_directory=True)
            self.assertFalse(r.private_diagnostics_directory_safe(path))
            path.unlink()
            path.write_bytes(b"not a directory")
            self.assertFalse(r.private_diagnostics_directory_safe(path))

    def test_native_cli_pumps_main_runloop_for_queued_framework_callbacks(self):
        binary = harness_binary()
        run = subprocess.run([str(binary), "--main-runloop-pump-contract"], cwd=ROOT,
                            capture_output=True, timeout=remaining(), check=False)
        self.assertEqual(run.returncode, 0,
            run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace"))
        self.assertIn(b"queued_main_callback=true", run.stdout)
        self.assertIn(b"cleanup_dispatch_handshake=true", run.stdout)
        self.assertIn(b"main_thread_execution=true", run.stdout)
        self.assertIn(b"native_calls=0", run.stdout)

    def test_native_callback_start_is_bounded_and_diagnostics_seal_after_timeout(self):
        binary = harness_binary()
        with tempfile.TemporaryDirectory(prefix="gw09-native-start-boundary-") as temp:
            root = Path(temp); root.chmod(0o700)
            run = subprocess.run([str(binary), "--native-call-start-contract", "--root", str(root)],
                cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            output = run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace")
            self.assertEqual(run.returncode, 0, output + " files=" + repr(sorted(entry.name for entry in root.iterdir())))
            for claim in ("blocking_start_bounded=true", "earlier_lookup_deadline=true",
                          "late_worker_sealed=true", "callback_joined=true", "cap=true",
                          "writer_failure_stops_start=true", "trace_failure_cleanup=true",
                          "blocked_writer_timeout_unblocked=true", "blocked_session_cleanup=true",
                          "blocked_publication_cleanup=true", "accepted_snapshot_immutable=true",
                          "capture_preparation_bounded=true", "window_snapshot_bounded=true", "preparation_identity_rechecked=true",
                          "held_key_released=true", "postseal_publication=false",
                          "queued_expiry_denied=true", "native_calls=0"):
                self.assertIn(claim, output)
            indexes = [root / f"session-{sequence}-native-boundary-index.json" for sequence in range(1, 5)]
            indexes.append(root / "blocked-writer" / "session-5-native-boundary-index.json")
            indexes += [root / directory / f"session-{sequence}-native-boundary-index.json"
                        for directory, sequence in (("blocked-first-owner", 6), ("blocked-after-key", 7),
                            ("blocked-first-publication", 6), ("blocked-publication-after-key", 7),
                            ("blocked-image-preparation-1", 11), ("blocked-image-preparation-2", 12),
                            ("blocked-window-snapshot-1", 21), ("blocked-window-snapshot-2", 22))]
            referenced = set()
            for path in indexes:
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                index = json.loads(path.read_bytes())
                self.assertEqual(index["schema"], "private-native-boundary-index.v1")
                self.assertIs(index["sealed"], True)
                self.assertIs(index["synthetic"], True)
                self.assertIs(index["acceptance_eligible"], False)
                self.assertLessEqual(index["reserved_events"], 320)
                for entry in index["records"]:
                    name = f".session-{index['sequence']}-native-boundary-{entry['event_index']}.blob"
                    self.assertEqual(entry["blob"], name)
                    blob = path.parent / name
                    raw = blob.read_bytes()
                    self.assertEqual(blob.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["sha256"])
                    self.assertEqual(len(raw), entry["byte_count"])
                    self.assertLessEqual(len(raw), 2048)
                    record = json.loads(raw)
                    self.assertEqual(record["event_index"], entry["event_index"])
                    self.assertIs(record["synthetic"], True)
                    self.assertIs(record["acceptance_eligible"], False)
                    referenced.add(blob)
            self.assertNotIn(root / "unaccepted-scratch.json", referenced)
            self.assertGreaterEqual(len(referenced), 6)

    def test_schema_valid_fabricated_projection_cannot_pass_without_native_ledger_proof(self):
        r = recovery_module()
        desktop_spec = importlib.util.spec_from_file_location(
            "acceptance_projection_contract_desktop", ROOT / "scripts/evidence/retroarch_desktop.py")
        desktop = importlib.util.module_from_spec(desktop_spec); desktop_spec.loader.exec_module(desktop)
        record = json.loads((ROOT / "evidence/phase9-retroarch-desktop.json").read_bytes())
        audit_sha, capture_one, capture_two = "a" * 64, "b" * 64, "c" * 64
        base_session = {"provenance": "audited-native", "app_sha256": record["app"]["executable_sha256"],
            "module_sha256": record["fixture"]["module_sha256"],
            "config_sha256": "d" * 64, "fixture_sha256": record["fixture"]["rom_sha256"],
            "duration_ms": 1000, "title_removed": True, "marker_start": 0, "marker_end": 1,
            "event_edges": ["start-down", "start-up", "right-down", "right-up"], "released": True,
            "normal_exit_reason": "exit", "normal_exit_status": 0, "wait_reaped": True,
            "same_window_owner": True, "same_window_identity": True, "audit_sha256": audit_sha}
        sessions = [{**base_session, "sequence": 1, "capture_sha256": capture_one},
                    {**base_session, "sequence": 2, "capture_sha256": capture_two}]
        record.update(status="pass", route_status="pass", acceptance_route="child-trial")
        record["child_trial"] = {"schema": "genewhip-retroarch-child-trial.v1", "status": "pass",
            "acceptance_eligible": True, "blocker": None, "provenance": "audited-native", "focus": "unknown",
            "source_sha256": "e" * 64, "review_sha256": "f" * 64,
            "audit_sha256": audit_sha, "companion_sha256": record["private_proofs"]["companion_report_sha256"],
            "sessions": sessions}
        self.assertEqual(desktop.validate_record(record) + desktop.require_pass(record), [])
        with tempfile.TemporaryDirectory(prefix="gw09-fabricated-public-pass-") as temp:
            root = Path(temp); root.chmod(0o700)
            projection = root / "projection.json"
            ledger = root / "ledger.json"
            r.write_exclusive(projection, record)
            r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": []})
            with self.assertRaisesRegex(r.RecoveryError, "no-native-passing-batch"):
                r.verify_private_route_acceptance(output_path=projection, ledger_path=ledger)
            tampered = dict(record, status="no-go")
            r.write_replace(projection, tampered)
            with self.assertRaisesRegex(r.RecoveryError, "no-native-passing-batch"):
                r.verify_private_route_acceptance(output_path=projection, ledger_path=ledger)

    def test_audited_pair_projection_normalizes_edges_and_requires_exact_public_bytes(self):
        from unittest.mock import patch
        r = recovery_module()
        base = json.loads((ROOT / "evidence/phase9-retroarch-desktop.json").read_bytes())
        consumer = r.child_consumer()
        audit_sha = "a" * 64
        report = {"callback_counts": {"video": 4, "input_poll": 4, "input_state": 64, "audio_batch": 4},
                  "pcm_frames": 3200, "library_sha256": consumer.PINNED_MODULE}
        with tempfile.TemporaryDirectory(prefix="gw09-projection-contract-") as temp:
            root = Path(temp); root.chmod(0o700)
            for sequence in (1, 2):
                session = {"sequence": sequence, "provenance": "audited-native",
                    "app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
                    "config_sha256": "b" * 64, "fixture_sha256": consumer.PINNED_ROM,
                    "duration_ms": 1000, "title_removed": True, "marker_start": 0, "marker_end": sequence,
                    "event_edges": ["enter-down", "enter-up", "d-down", "d-up"], "released": True,
                    "capture_sha256": ("c" if sequence == 1 else "d") * 64,
                    "normal_exit_reason": "exit", "normal_exit_status": 0, "wait_reaped": True,
                    "same_window_owner": True, "same_window_identity": True}
                r.write_exclusive(root / f"controller-receipt-{sequence}.json", {"sessions": [session]})
            audit = {"status": "pass", "acceptance_eligible": True, "synthetic": False,
                     "audit_sha256": audit_sha, "sessions": []}
            receipt = {"source_sha256": "e" * 64, "review_sha256": "f" * 64}
            with patch.object(r, "private_route_companion_report", return_value=(report, "1" * 64)):
                projection = r.private_route_expected_projection(root, audit, receipt)
            desktop_spec = importlib.util.spec_from_file_location(
                "audited_pair_projection_desktop", ROOT / "scripts/evidence/retroarch_desktop.py")
            desktop = importlib.util.module_from_spec(desktop_spec); desktop_spec.loader.exec_module(desktop)
            self.assertEqual(desktop.validate_record(projection) + desktop.require_pass(projection), [])
            self.assertEqual(projection["child_trial"]["sessions"][0]["event_edges"],
                             ["start-down", "start-up", "right-down", "right-up"])
            self.assertEqual({item["audit_sha256"] for item in projection["child_trial"]["sessions"]}, {audit_sha})
            expected_raw = (json.dumps(projection, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()
            r.require_private_route_projection_bytes(expected_raw, expected_raw)
            with self.assertRaisesRegex(r.RecoveryError, "projection-mismatch"):
                r.require_private_route_projection_bytes(expected_raw + b" ", expected_raw)
            projection_path, ledger_path = root / "projection.json", root / "ledger.json"
            r.write_exclusive(projection_path, projection)
            r.write_exclusive(ledger_path, {"schema": "phase9-private-route-batch-ledger.v1", "events": []})
            with self.assertRaisesRegex(r.RecoveryError, "no-native-passing-batch"):
                r.verify_private_route_acceptance(output_path=projection_path, ledger_path=ledger_path)

    def test_acceptance_rejects_stale_source_review_and_readiness_bindings(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-acceptance-bindings-") as temp:
            project = Path(temp); project.chmod(0o700)
            source_app = project / "source/RetroArch.app"
            executable = source_app / "Contents/MacOS/RetroArch"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"synthetic executable"); executable.chmod(0o755)
            (source_app / "Contents/Resources").mkdir()
            (source_app / "Contents/Resources/NOTICE").write_bytes(b"synthetic notice")
            install_root = project / "build/phase9-private-retroarch"
            install_root.parent.mkdir(mode=0o700)
            install = r.prepare_private_install(source_app, install_root, synthetic=True)
            r.write_exclusive(install_root / "install-record.json", install)
            module_path = project / "build/phase9-regression/genewhip_libretro.dylib"
            module_path.parent.mkdir(parents=True); module_path.write_bytes(b"module fixture")
            fixture_path = project / "fixtures/independent-game-v2/game.bin"
            fixture_path.parent.mkdir(parents=True); fixture_path.write_bytes(b"ROM fixture")
            authority, review, readiness = (project / "authority.json", project / "review.md", project / "readiness.json")
            r.write_exclusive(authority, r.PRIVATE_ROUTE_POLICY)
            for path, value in ((review, b"review bytes"), (readiness, b"readiness bytes")):
                path.write_bytes(value); path.chmod(0o600)
            batch_id = "a" * 32
            batch_root = install_root / "batches" / batch_id
            batch_root.mkdir(parents=True, mode=0o700)
            route = r.PrivateRouteContext(install_root=install_root, authority_path=authority,
                readiness_path=readiness, review_path=review, ledger_path=project / "ledger.json",
                synthetic=True, controller_runner=lambda *args, **kwargs: None)
            validated_install = r.validate_private_install(install, root=install_root, allow_synthetic=True)
            consumer = r.child_consumer()
            expected = {"source_sha256": r.digest(json.dumps(r.source_digests(), sort_keys=True).encode()),
                "review_sha256": r.digest(review.read_bytes()), "readiness_sha256": r.digest(readiness.read_bytes()),
                "authority_sha256": r.digest(authority.read_bytes()), "install_manifest_sha256": validated_install["manifest_sha256"],
                "install_manifest_file_sha256": install["manifest_file_sha256"],
                "app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
                "fixture_sha256": consumer.PINNED_ROM}
            request = {"schema": "genewhip-private-route-request.v1",
                       "private_root": str(batch_root), "module": module_path.as_posix(),
                       "fixture": fixture_path.as_posix(), "expected": expected}
            request_path = batch_root / "request-1.json"
            r.write_exclusive(request_path, request)
            with patch.object(r, "verify_private_readiness", return_value={}):
                r.verify_private_route_acceptance_bindings(batch_root, route)
                for field in ("source_sha256", "review_sha256", "readiness_sha256"):
                    changed = dict(expected, **{field: "0" * 64})
                    r.write_replace(request_path, {**request, "expected": changed})
                    with self.assertRaisesRegex(r.RecoveryError, "current-binding-mismatch"):
                        r.verify_private_route_acceptance_bindings(batch_root, route)
                r.write_replace(request_path, request)

    def test_private_acceptance_requires_recomputed_raw_companion_bytes(self):
        from unittest.mock import patch
        r = recovery_module()
        report, raw_sha = r.private_route_companion_report()
        self.assertEqual(raw_sha, hashlib.sha256(
            (ROOT / "build/phase9-regression/libretro-route.json").read_bytes()).hexdigest())
        self.assertEqual(report["library_sha256"], r.child_consumer().PINNED_MODULE)
        path = ROOT / "build/phase9-regression/libretro-route.json"
        original_read_source = r.read_source
        def missing(path_arg, *args, **kwargs):
            if Path(path_arg) == path:
                raise FileNotFoundError("fixture missing")
            return original_read_source(path_arg, *args, **kwargs)
        with patch.object(r, "read_source", side_effect=missing):
            with self.assertRaisesRegex(r.RecoveryError, "companion-report-unavailable"):
                r.private_route_companion_report()
        altered = dict(report, library_sha256="0" * 64)
        altered_raw = json.dumps(altered, sort_keys=True, indent=2).encode() + b"\n"
        def tampered(path_arg, *args, **kwargs):
            if Path(path_arg) == path:
                return altered_raw
            return original_read_source(path_arg, *args, **kwargs)
        with patch.object(r, "read_source", side_effect=tampered):
            with self.assertRaisesRegex(r.RecoveryError, "companion-report-not-current-qualified-pass"):
                r.private_route_companion_report()

    def test_private_route_policy_selects_owned_child_without_global_admission(self):
        r = recovery_module()
        self.assertTrue(hasattr(r, "PRIVATE_ROUTE_POLICY"),
                        "D-22 production policy must exist before private-route admission")
        self.assertEqual(r.PRIVATE_ROUTE_POLICY["admission"], "direct-owned-child")

    def test_private_install_manifest_and_reservation_refuse_drift_and_contention(self):
        import shutil
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-route-") as temp:
            base = Path(temp); base.chmod(0o700)
            source = base / "source" / "RetroArch.app"
            (source / "Contents/MacOS").mkdir(parents=True)
            (source / "Contents/Resources").mkdir()
            (source / "Contents/MacOS/RetroArch").write_bytes(b"synthetic executable")
            (source / "Contents/Resources/notice.txt").write_bytes(b"license notice")
            self.assertIn(".", {entry["path"] for entry in r._private_manifest(source)["entries"]},
                          "the app-root mode, flags and xattrs belong to the copy manifest")
            expired_destination = base / "expired-private-install"
            from unittest.mock import patch
            with patch.object(r.time, "monotonic", side_effect=[0.0, 0.0, 2.0]):
                with self.assertRaisesRegex(r.RecoveryError, "private-install-deadline"):
                    r.prepare_private_install(source, expired_destination, copier=shutil.copytree,
                                              synthetic=True, timeout_seconds=1)
            self.assertFalse((expired_destination / "install/RetroArch.app").exists(),
                             "an expired manifest deadline must stop before copying any app bytes")
            destination = base / "private-install"
            record = r.prepare_private_install(source, destination, copier=shutil.copytree, synthetic=True)
            self.assertEqual(record["native_activity"], "none")
            self.assertFalse(record["acceptance_eligible"])
            self.assertEqual((destination / "install/portable.txt").read_bytes(), b"\n")
            self.assertFalse((destination / "install/RetroArch.app/portable.txt").exists())
            self.assertNotEqual(record["source_manifest_sha256"], "")
            valid_private_copy = {**record, "synthetic": False}
            self.assertEqual(r.validate_private_install(valid_private_copy, root=destination)["status"], "valid")
            (destination / "install/portable.txt").write_bytes(b"changed")
            with self.assertRaisesRegex(r.RecoveryError, "private-install-marker-drift"):
                r.validate_private_install(valid_private_copy, root=destination)
            with self.assertRaisesRegex(r.RecoveryError, "private-install-record-invalid"):
                r.validate_private_install(record, root=destination)
            (destination / "install/portable.txt").write_bytes(b"\n")
            (destination / "install/RetroArch.app/Contents/Resources/notice.txt").write_bytes(b"changed")
            nonSynthetic = {**record, "synthetic": False}
            with self.assertRaisesRegex(r.RecoveryError, "private-install-drift"):
                r.validate_private_install(nonSynthetic, root=destination)

            reservation_root = base / "reservation"
            reservation_root.mkdir(mode=0o700)
            owner = "a" * 32
            with r.acquire_route_reservation(reservation_root, owner) as token:
                self.assertEqual(len(r.validate_route_reservation(reservation_root, owner, token)), 64)
                with self.assertRaises(FileExistsError):
                    with r.acquire_route_reservation(reservation_root, "b" * 32):
                        self.fail("contending reservation must never enter")
            with self.assertRaisesRegex(r.RecoveryError, "cleanup-unconfirmed"):
                r.release_route_reservation(reservation_root, owner, token,
                                            owned_terminal=False, controller_reaped=False)
            r.release_route_reservation(reservation_root, owner, token,
                                        owned_terminal=True, controller_reaped=True)
            self.assertFalse((reservation_root / "route-reservation.json").exists())

    def test_route_lease_release_serializes_stale_reconciliation_from_successor(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-route-lease-race-") as temp:
            root = Path(temp); root.chmod(0o700)
            owner, successor = "a" * 32, "b" * 32
            with r.acquire_route_reservation(root, owner) as old_token:
                pass
            entered = threading.Event(); continue_release = threading.Event(); result = []
            original = r._unlink_route_reservation_locked
            def held_unlink(path, lease_owner, lease_token):
                entered.set()
                self.assertTrue(continue_release.wait(timeout=2), "release lock should stay held through unlink")
                return original(path, lease_owner, lease_token)
            def release_old():
                try:
                    r.release_route_reservation(root, owner, old_token,
                        owned_terminal=True, controller_reaped=True)
                    result.append("released")
                except Exception as exc:
                    result.append(type(exc).__name__)
            with patch.object(r, "_unlink_route_reservation_locked", side_effect=held_unlink):
                thread = threading.Thread(target=release_old); thread.start()
                self.assertTrue(entered.wait(timeout=2))
                with self.assertRaises(FileExistsError):
                    with r.acquire_route_reservation(root, successor):
                        self.fail("route mutation lock must serialize create against release")
                continue_release.set(); thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
                self.assertEqual(result, ["released"])
            with r.acquire_route_reservation(root, successor) as successor_token:
                pass
            with self.assertRaisesRegex(r.RecoveryError, "owner-mismatch"):
                r.release_route_reservation(root, owner, old_token,
                    owned_terminal=True, controller_reaped=True)
            self.assertEqual(r.checked_json(root / "route-reservation.json")["owner"], successor)
            self.assertEqual(r.checked_json(root / "route-reservation.json")["token"], successor_token)

    def test_current_absence_apply_orders_no_go_before_release_and_retries_safely(self):
        from unittest.mock import patch
        r = recovery_module()
        digest = lambda value: hashlib.sha256(value).hexdigest()
        with tempfile.TemporaryDirectory(prefix="gw09-timeout-apply-") as temp:
            install = Path(temp) / "install"; install.mkdir(mode=0o700)
            batches = install / "batches"; batches.mkdir(mode=0o700)
            batch_id = "c" * 32; batch = batches / batch_id; batch.mkdir(mode=0o700)
            source_sha = "d" * 64
            with r.acquire_route_reservation(install, batch_id) as token:
                lease_sha = r.validate_route_reservation(install, batch_id, token)
            request = {"batch_id": batch_id, "reservation_owner": batch_id,
                "reservation_root": str(install), "reservation_token": token,
                "expected": {"source_sha256": source_sha, "reservation_sha256": lease_sha}}
            request_path = batch / "request-1.json"; r.write_exclusive(request_path, request)
            claim_path = batch / "claims/claim-1.json"; claim_path.parent.mkdir(mode=0o700)
            r.write_exclusive(claim_path, {"schema": "private-route-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "consumed", "synthetic": False})
            record = {"schema": "genewhip-private-timeout-cleanup.v1", "batch_id": batch_id,
                **{key: digest(key.encode()) for key in ("source_sha256", "request_sha256", "claim_sha256", "owned_child_sha256",
                    "controller_process_sha256", "controller_owner_sha256", "controller_wrapper_sha256",
                    "close_admission_sha256", "close_result_sha256", "close_receipt_sha256", "close_owner_sha256",
                    "close_source_sha256", "close_binary_sha256", "close_review_sha256")},
                "target_pid": 12345, "current_state": "absent", "normal_quit_returned": True,
                "controller_group_cleanup": "confirmed", "historical_terminal": "unknown", "historical_reap": "unknown",
                "claim_state": "consumed", "acceptance_eligible": False,
                "cleanup_resolution": "current_absence_observed"}
            record["source_sha256"] = source_sha
            record["request_sha256"] = digest(request_path.read_bytes())
            record["claim_sha256"] = digest(claim_path.read_bytes())
            record_sha = digest(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
            ledger = Path(temp) / "batch-ledger.json"
            r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": [{
                "event": "prepared", "batch_id": batch_id, "status": "pending",
                "source_sha256": source_sha, "result_sha256": digest(request_path.read_bytes()),
                "launch_state": "not_invoked"}]})
            with patch.object(r, "finalize_private_batch_event", side_effect=r.RecoveryError("ledger-write-failed")):
                with self.assertRaisesRegex(r.RecoveryError, "ledger-write-failed"):
                    r.apply_private_timeout_reconciliation(batch, install, request, record, ledger)
            self.assertEqual(r.private_batch_ledger_events(ledger)[0]["status"], "pending")
            self.assertTrue((install / "route-reservation.json").exists(), "append failure must retain lease")
            with patch.object(r, "release_route_reservation_after_current_absence",
                              side_effect=r.RecoveryError("release-interrupted")):
                with self.assertRaisesRegex(r.RecoveryError, "release-interrupted"):
                    r.apply_private_timeout_reconciliation(batch, install, request, record, ledger)
            terminal = r.private_batch_ledger_events(ledger)[0]
            self.assertEqual(terminal["cleanup_resolution"], "current_absence_observed")
            self.assertEqual(terminal["result_sha256"], record_sha)
            self.assertTrue((install / "route-reservation.json").exists(), "release failure must retain lease")
            result = r.apply_private_timeout_reconciliation(batch, install, request, record, ledger)
            self.assertEqual(result["outcome"], "no-go")
            self.assertFalse((install / "route-reservation.json").exists())

    def test_swift_private_install_manifest_rechecks_complete_bundle_tree(self):
        global DEADLINE
        bound_deadline()
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-tree-") as temp:
            root = Path(temp); root.chmod(0o700)
            app = root / "RetroArch.app"
            (app / "Contents/Resources").mkdir(parents=True)
            (app / "Contents/Resources/notice.txt").write_bytes(b"notice")
            manifest = r._private_manifest(app)
            manifest_path = root / "install-manifest.json"
            r.write_exclusive(manifest_path, manifest)
            binary = harness_binary()
            args = [str(binary), "--private-install-manifest-contract", "--app", str(app),
                "--manifest", str(manifest_path), "--tree", manifest["tree_sha256"],
                "--manifest-sha", r.digest(manifest_path.read_bytes())]
            clean = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertEqual(clean.returncode, 0, clean.stdout.decode(errors="replace") + clean.stderr.decode(errors="replace"))
            app.chmod(0o700)
            root_drift = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertNotEqual(root_drift.returncode, 0, "app-root metadata must be bound to the manifest")
            app.chmod(manifest["entries"][0]["mode"] if manifest["entries"][0]["path"] == "." else 0o755)
            (app / "Contents/Resources/notice.txt").write_bytes(b"changed")
            drift = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertNotEqual(drift.returncode, 0, "per-interaction manifest binding must detect bundle drift")

    def test_private_install_copy_rejects_partial_link_signature_and_quarantine_loss(self):
        import shutil
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-copy-mutations-") as temp:
            base = Path(temp); base.chmod(0o700)

            def fixture(name, *, safe_link=False, signature=False, quarantine=False):
                case = base / name
                source = case / "source/RetroArch.app"
                (source / "Contents/MacOS").mkdir(parents=True)
                executable = source / "Contents/MacOS/RetroArch"
                executable.write_bytes(b"synthetic executable")
                resources = source / "Contents/Resources"
                resources.mkdir()
                (resources / "NOTICE").write_bytes(b"retained notice")
                if safe_link:
                    os.symlink("NOTICE", resources / "notice-link")
                if signature:
                    signature_dir = source / "Contents/_CodeSignature"
                    signature_dir.mkdir()
                    (signature_dir / "CodeResources").write_bytes(b"signature resources")
                if quarantine:
                    import ctypes
                    libc = ctypes.CDLL(None, use_errno=True)
                    value = b"0081;00000000;Genewhip;"
                    if libc.setxattr(os.fsencode(resources / "NOTICE"), b"com.apple.quarantine",
                                     value, len(value), 0, 1) != 0:
                        raise OSError(ctypes.get_errno(), "could not seed quarantine xattr")
                return case, source, case / "private-install"

            def rejected(name, *, safe_link=False, signature=False, quarantine=False,
                         copier=None, error="private-install-manifest-mismatch"):
                case, source, destination = fixture(name, safe_link=safe_link,
                    signature=signature, quarantine=quarantine)
                with self.assertRaisesRegex(r.RecoveryError, error):
                    r.prepare_private_install(source, destination, copier=copier or shutil.copytree,
                                              synthetic=True)
                self.assertFalse((destination / "install-manifest.json").exists(), name)
                self.assertFalse((destination / "install/portable.txt").exists(), name)
                self.assertFalse((destination / "logs").exists(), name)
                return case, source, destination

            def omit_notice(source, destination):
                shutil.copytree(source, destination, symlinks=True, copy_function=shutil.copy2)
                (destination / "Contents/Resources/NOTICE").unlink()
            rejected("missing-member", copier=omit_notice)

            def partial_copy(source, destination):
                destination.mkdir(parents=True)
                (destination / "Contents").mkdir()
            rejected("partial-copy", copier=partial_copy)

            def change_link(source, destination):
                shutil.copytree(source, destination, symlinks=True, copy_function=shutil.copy2)
                link = destination / "Contents/Resources/notice-link"
                link.unlink()
                os.symlink("missing-notice", link)
            rejected("changed-link", safe_link=True, copier=change_link)

            case, source, destination = fixture("escaping-link")
            os.symlink("../../../outside", source / "Contents/Resources/escape")
            with self.assertRaisesRegex(r.RecoveryError, "private-install-link-escape"):
                r.prepare_private_install(source, destination, copier=shutil.copytree, synthetic=True)
            self.assertFalse((destination / "install/RetroArch.app").exists())

            def remove_signature(source, destination):
                shutil.copytree(source, destination, symlinks=True, copy_function=shutil.copy2)
                shutil.rmtree(destination / "Contents/_CodeSignature")
            rejected("signature-resource-loss", signature=True, copier=remove_signature)

            def remove_quarantine(source, destination):
                shutil.copytree(source, destination, symlinks=True, copy_function=shutil.copy2)
                import ctypes
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.removexattr(os.fsencode(destination / "Contents/Resources/NOTICE"),
                                    b"com.apple.quarantine", 1) != 0:
                    raise OSError(ctypes.get_errno(), "could not remove copied quarantine xattr")
            rejected("quarantine-loss", quarantine=True, copier=remove_quarantine)

    def test_private_install_deadline_rechecks_after_each_durable_tail_operation(self):
        import shutil
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-install-tail-deadline-") as temp:
            base = Path(temp); base.chmod(0o700)
            source = base / "source/RetroArch.app"
            (source / "Contents/MacOS").mkdir(parents=True)
            (source / "Contents/MacOS/RetroArch").write_bytes(b"synthetic executable")
            (source / "Contents/Resources").mkdir()
            (source / "Contents/Resources/NOTICE").write_bytes(b"notice")

            for stage in ("manifest", "marker", "logs", "final-read"):
                destination = base / stage
                clock = {"now": 1.0}
                def advance():
                    clock["now"] = 62.0

                with patch.object(r.time, "monotonic", side_effect=lambda: clock["now"]):
                    if stage == "manifest":
                        original = r.write_exclusive
                        def slow_manifest(path, value):
                            result = original(path, value)
                            if path == destination / "install-manifest.json":
                                advance()
                            return result
                        writer_patch = patch.object(r, "write_exclusive", side_effect=slow_manifest)
                    elif stage == "marker":
                        original = r.write_bytes_exclusive
                        def slow_marker(path, value):
                            result = original(path, value)
                            if path == destination / "install/portable.txt":
                                advance()
                            return result
                        writer_patch = patch.object(r, "write_bytes_exclusive", side_effect=slow_marker)
                    elif stage == "logs":
                        original = Path.mkdir
                        def slow_logs(path, *args, **kwargs):
                            result = original(path, *args, **kwargs)
                            if path == destination / "logs":
                                advance()
                            return result
                        writer_patch = patch.object(Path, "mkdir", slow_logs)
                    else:
                        original = r.read_source
                        def slow_final_read(path, *args, **kwargs):
                            result = original(path, *args, **kwargs)
                            if path == destination / "install-manifest.json":
                                advance()
                            return result
                        writer_patch = patch.object(r, "read_source", side_effect=slow_final_read)
                    with writer_patch, self.assertRaisesRegex(r.RecoveryError, "private-install-deadline"):
                        r.prepare_private_install(source, destination, copier=shutil.copytree,
                                                  synthetic=True, timeout_seconds=60)
                self.assertTrue((destination / "install-manifest.json").exists())
                self.assertEqual((destination / "install/portable.txt").exists(), stage != "manifest")
                self.assertEqual((destination / "logs").exists(), stage in {"logs", "final-read"})

    def test_private_config_is_complete_and_private_receipt_rejects_synthetic_pass(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-config-") as temp:
            raw = r.child_consumer().private_config_bytes(Path(temp) / "owned")
            text = raw.decode()
            for setting in ("config_save_on_exit", "remap_save_on_exit", "input_remap_binds_enable",
                            "rgui_config_directory", "input_remapping_directory", "joypad_autoconfig_dir",
                            "savefile_directory", "savestate_directory", "system_directory",
                            "screenshot_directory", "cache_directory", "playlist_directory",
                            "recording_config_directory", "recording_output_directory", "cheat_database_path", "content_history_path",
                            "core_options_path", "log_dir"):
                self.assertIn(setting + " =", text)
            self.assertIn('input_remap_binds_enable = "false"', text)
            for unsupported in ("config_directory", "override_directory", "input_config_override_enable",
                                "config_save_on_startup"):
                self.assertNotIn(unsupported, {line.split(" =", 1)[0] for line in text.splitlines()})
            for target in ("rgui_config_directory", "input_remapping_directory",
                           "joypad_autoconfig_dir", "recording_output_directory"):
                value = next(line.split(' = "', 1)[1][:-1] for line in text.splitlines()
                             if line.startswith(target + " = "))
                self.assertTrue(value.startswith(str((Path(temp) / "owned").resolve()) + "/"), (target, value))
            self.assertNotIn("#include", text.lower())
            fake = {"schema": "genewhip-retroarch-private-route-receipt.v1", "policy": "D-22",
                "batch_id": "a" * 32, "sequence": 1, "install_manifest_sha256": "b" * 64,
                "config_sha256": "c" * 64, "reservation_sha256": "d" * 64,
                "authority_sha256": "e" * 64, "review_sha256": "f" * 64,
                "readiness_sha256": "1" * 64, "source_sha256": "2" * 64,
                "synthetic": True, "acceptance_eligible": True, "native_activity": {},
                "outcome": "pass", "blocker": None, "sessions": [], "private_sessions": []}
            consumer = r.child_consumer()
            with self.assertRaisesRegex(consumer.CandidateError,
                                       "private-route-receipt-schema-or-provenance"):
                consumer.audit_private_route_receipt(fake)

    def test_private_child_shared_session_produces_only_synthetic_nonacceptance_receipt(self):
        import shutil
        global DEADLINE
        bound_deadline()
        r = recovery_module()
        consumer = r.child_consumer()
        with tempfile.TemporaryDirectory(prefix="gw09-private-session-") as temp:
            base = Path(temp); base.chmod(0o700)
            batch = "e" * 32
            install_root = base / "build/phase9-private-retroarch"
            (install_root / "batches").mkdir(parents=True, mode=0o700)
            root = install_root / "batches" / batch; root.mkdir(mode=0o700)
            install_app = install_root / "install/RetroArch.app/Contents/MacOS"
            install_app.mkdir(parents=True, mode=0o700)
            module_path = base / "build/phase9-regression/genewhip_libretro.dylib"
            module_path.parent.mkdir(parents=True)
            shutil.copy2(ROOT / consumer.MODULE_PATH, module_path)
            fixture_path = base / "fixtures/independent-game-v2/game.bin"
            fixture_path.parent.mkdir(parents=True)
            shutil.copy2(ROOT / "fixtures/independent-game-v2/game.bin", fixture_path)
            request_path = root / "request.json"
            config = consumer.private_config_bytes(root)
            r.write_bytes_exclusive(root / "retroarch.cfg", config)
            expected = {"policy": "D-22", "app_sha256": consumer.PINNED_APP,
                "module_sha256": consumer.PINNED_MODULE, "fixture_sha256": consumer.PINNED_ROM,
                "config_sha256": hashlib.sha256(config).hexdigest(),
                "source_sha256": "a" * 64, "review_sha256": "b" * 64,
                "authority_sha256": "1" * 64, "readiness_sha256": "2" * 64,
                "install_manifest_sha256": "c" * 64, "install_manifest_file_sha256": "e" * 64,
                "portable_marker_sha256": hashlib.sha256(b"\n").hexdigest(),
                "reservation_sha256": "d" * 64}
            request = {"schema": "private-route-session-contract.v1", "batch_id": batch,
                "config": str(root / "retroarch.cfg"), "app": str(install_app / "RetroArch"),
                "module": module_path.as_posix(),
                "fixture": fixture_path.as_posix(),
                "expected": {key: value for key, value in expected.items() if key != "policy"},
                "authority": r.PRIVATE_ROUTE_POLICY,
                "decision": r.PRIVATE_ROUTE_POLICY | {key: value for key, value in expected.items() if key != "policy"}}
            r.write_exclusive(request_path, request)
            run = subprocess.run([str(harness_binary()), "--private-route-session-contract",
                                  "--root", str(root), "--request", str(request_path)],
                                 cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            output = run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace")
            self.assertEqual(run.returncode, 0, output)
            self.assertIn("global_process_queries=0", output)
            self.assertIn("project_root=true batch_root_rejected=true", output)
            dispatch_records = sorted(root.glob("session-1-cleanup-dispatch-*.json"))
            self.assertGreaterEqual(len(dispatch_records), 4, "request-scoped dispatch receipts must be retained")
            dispatch_values = [r.checked_json(path) for path in dispatch_records]
            request_sha = hashlib.sha256(request_path.read_bytes()).hexdigest()
            self.assertTrue(all(item.get("schema") == "phase9-cleanup-dispatch-handshake.v1" and
                item.get("status") == "serviced" and item.get("request_sha256") == request_sha and
                item.get("executed_on_main_thread") is True and item.get("acceptance_eligible") is False
                for item in dispatch_values), dispatch_values)
            self.assertIn("prelaunch", {item.get("stage") for item in dispatch_values})
            self.assertIn("key-start-execution", {item.get("stage") for item in dispatch_values})
            self.assertIn("key-right-execution", {item.get("stage") for item in dispatch_values})
            self.assertEqual(len({item.get("nonce") for item in dispatch_values}), len(dispatch_values))
            receipt = r.checked_json(root / "controller-receipt-1.json")
            self.assertEqual(receipt["synthetic"], True)
            self.assertEqual(len(receipt["sessions"]), 1)
            self.assertEqual(len(receipt["private_sessions"]), 1)
            private = receipt["private_sessions"][0]
            self.assertEqual(len(private.get("events", [])), 4, private)
            self.assertEqual(len(private.get("capture_sha256", [])), 4, private)
            self.assertEqual(len(private.get("capture_timestamps_ns", [])), 4, private)
            self.assertEqual(private.get("capture_window_ids"), [private.get("window_id")] * 4, private)
            self.assertEqual(len(private.get("capture_receipts", [])), 4, private)
            self.assertEqual([event.get("edge") for event in private["events"]],
                ["enter-down", "enter-up", "d-down", "d-up"], private["events"])
            self.assertTrue(consumer.private_route_event_releases_valid(private["events"]), private["events"])
            self.assertTrue(all(event.get("pid") == private["pid"] and
                event.get("start_token") == private["start_token"] for event in private["events"]), private["events"])
            audited = consumer.audit_private_route_receipt(receipt, private_root=root)
            self.assertTrue(audited["synthetic"])
            self.assertFalse(audited["acceptance_eligible"])

    def test_private_two_session_outer_tracer_audits_then_rejects_synthetic_acceptance(self):
        import shutil
        import signal
        from types import SimpleNamespace
        global DEADLINE
        bound_deadline()
        retained = recovery_module()
        retained_paths = (retained.PHASE / "09-48-CLEARANCE.json",
            retained.PHASE / "09-48-READINESS.json", retained.PHASE / "09-48-REVIEW.md",
            retained.PHASE / "09-48-REPAIR.json")
        if any(path.exists() or path.is_symlink() for path in retained_paths):
            self.assertTrue(all(path.is_file() and not path.is_symlink() for path in retained_paths))
            retained_bytes = {path: retained.read_source(path, limit=512 * 1024) for path in retained_paths}
            result_path = retained.PHASE / "09-48-RESULT.json"
            batches_path = retained.PHASE / "09-48-BATCHES.json"
            result_raw = retained.read_source(result_path, limit=512 * 1024)
            batches_raw = retained.read_source(batches_path, limit=512 * 1024)
            result, batches = retained.checked_json(result_path), retained.checked_json(batches_path)
            batch = batches["batches"][0]
            batch_root = retained.PRIVATE_INSTALL_ROOT / "batches" / batch["batch_id"]
            request_raw = retained.read_source(batch_root / "request-1.json", limit=256 * 1024)
            request = json.loads(request_raw)
            claim_raw = retained.read_source(batch_root / "claims/claim-1.json", limit=64 * 1024)
            claim = json.loads(claim_raw)
            lease_path = retained.PRIVATE_INSTALL_ROOT / "route-reservation.json"
            lease_raw = retained.read_source(lease_path, limit=4096)
            lease = json.loads(lease_raw)
            self.assertEqual(batch["batch_id"], "9c8da2997f894f0ea2f2f6fe9e356095")
            self.assertEqual(batch["status"], "halted-partial")
            self.assertFalse(result["acceptance_eligible"])
            self.assertEqual(result["native_hold"], "preserved")
            self.assertEqual(result["cleanup"]["new_child"], "unknown")
            self.assertEqual(result["cleanup"]["reservation"], "held")
            self.assertEqual(result["activity"]["native_activity"], "occurred")
            self.assertEqual(result["activity"]["invocations"]["execute"], 1)
            self.assertEqual(result["activity"]["invocations"]["retry"], 0)
            self.assertEqual(result["activity"]["normal_exit"], "unknown")
            self.assertEqual(result["activity"]["original_reap"], "unknown")
            self.assertEqual(retained.digest(result_raw), retained.digest(result_path.read_bytes()))
            self.assertEqual(retained.digest(batches_raw), result["batches_sha256"])
            for path, binding in zip(retained_paths, ("clearance_sha256", "readiness_sha256",
                                                       "review_sha256", "repair_sha256")):
                self.assertEqual(retained.digest(retained_bytes[path]), result["bindings"][binding])
            self.assertEqual(retained.digest(request_raw), batch["request_sha256"])
            self.assertEqual(retained.digest(claim_raw), batch["claim_sha256"])
            self.assertEqual(claim.get("state"), "consumed")
            self.assertEqual(lease, {"schema": "genewhip-private-route-reservation.v1",
                "owner": batch["batch_id"], "token": request["reservation_token"], "state": "held"})
            historical = retained.verify_historical_private_dispatch_clearance(retained_paths[0],
                result["bindings"]["clearance_sha256"], deadline=time.monotonic() + 60)
            self.assertEqual(historical["source_commit"], "cba09973ff60089ec8692c7a40594c991c8607f0")
            self.assertEqual({path: retained.read_source(path, limit=512 * 1024)
                for path in retained_paths}, retained_bytes)
            self.skipTest("the exact reviewed successor tuple is retained and its route lease is consumed/held; "
                "the two-session synthetic outer tracer cannot acquire or overwrite that route")
        r = recovery_module()
        consumer = r.child_consumer()
        with tempfile.TemporaryDirectory(prefix="gw09-private-outer-trace-") as temp:
            project = Path(temp); project.chmod(0o700)
            install_root = project / "build/phase9-private-retroarch"
            install_root.parent.mkdir(mode=0o700)
            source_app = project / "source/RetroArch.app"
            executable = source_app / "Contents/MacOS/RetroArch"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"synthetic private RetroArch executable")
            executable.chmod(0o755)
            (source_app / "Contents/Resources").mkdir()
            (source_app / "Contents/Resources/NOTICE").write_bytes(b"synthetic retained notice\n")
            install_record = r.prepare_private_install(source_app, install_root, synthetic=True)
            r.write_exclusive(install_root / "install-record.json", install_record)
            module = project / "build/phase9-regression/genewhip_libretro.dylib"
            module.parent.mkdir(parents=True)
            shutil.copy2(ROOT / consumer.MODULE_PATH, module)
            fixture = project / "fixtures/independent-game-v2/game.bin"
            fixture.parent.mkdir(parents=True)
            shutil.copy2(ROOT / "fixtures/independent-game-v2/game.bin", fixture)

            if CONTROLLER_ARTIFACT is not None:
                # The complete suite already receives the exact source-bound build.
                artifact = r.resolve_private_controller_binary()
            else:
                # Plan execution prebuilds this exact-source controller; resolve it once rather than
                # compiling a duplicate and consuming the suite-wide deadline.
                artifact = r.resolve_private_controller_binary()
            binary = artifact["path"]
            binary_sha = artifact["binary_sha256"]

            authority = project / "authority.json"
            review = project / "review.md"
            readiness_path = project / "readiness.json"
            ledger = project / "batch-ledger.json"
            r.write_exclusive(authority, r.PRIVATE_ROUTE_POLICY)
            authority_sha = r.digest(authority.read_bytes())
            policy_sha = r.digest(json.dumps(r.PRIVATE_ROUTE_POLICY, sort_keys=True,
                separators=(",", ":")).encode())
            contract_report = SimpleNamespace(returncode=0, stdout=b"Ran 31 tests in 1.0s\n", stderr=b"OK\n")
            transcript_sha = r.digest(r.private_contract_transcript_bytes(contract_report))
            source_hashes = r.source_digests()
            review_text = "---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" + \
                f"private_policy_sha256: {policy_sha}\nprivate_authority_sha256: {authority_sha}\n" + \
                f"controller_compile_command_sha256: {r._private_compile_command_sha()}\n" + \
                f"controller_build_manifest_sha256: {artifact['manifest_sha256']}\n" + \
                f"compiled_harness_sha256: {binary_sha}\nprivate_contract_transcript_sha256: {transcript_sha}\n" + \
                "reviewed_source_sha256:\n" + "".join(f"  {name}: {sha}\n" for name, sha in source_hashes.items()) + \
                "---\nSynthetic fixture for the temporary offline tracer only.\n"
            review.write_text(review_text, encoding="utf-8"); review.chmod(0o600)
            config_policy_sha = r.digest(consumer.private_config_bytes(install_root / "batch-config-policy"))
            readiness = {"schema": "genewhip-retroarch-private-readiness.v1",
                "status": "conditional-private-route-only", "native_activity": "none",
                "acceptance_eligible": False, "private_install": "not-prepared",
                "permissions": "not-queried", "owned_child": "not-launched", "window": "not-observed",
                "focus": "unknown", "authority_sha256": authority_sha, "policy_sha256": policy_sha,
                "review_sha256": r.digest(review.read_bytes()), "source_sha256": source_hashes,
                "compiled_harness_sha256": binary_sha,
                "controller_compile_command_sha256": r._private_compile_command_sha(),
                "controller_build_manifest_sha256": artifact["manifest_sha256"],
                "controller_process_receipt_sha256": artifact["manifest"]["process_receipt_sha256"],
                "contract_sha256": r.digest(r.read_source(r.CONTRACT)),
                "contract_transcript_sha256": transcript_sha, "contract_result": "pass",
                "config_policy_sha256": config_policy_sha,
                "historical_09_19": r.PRIVATE_ROUTE_POLICY["historical_09_19"],
                "limits": {"max_sessions_per_batch": 2, "session_deadline_ms_inclusive": 120000,
                    "max_key_hold_ms": 1000, "permission_changes_allowed": False,
                    "unowned_termination_allowed": False, "global_process_enumeration": False}}
            r.write_exclusive(readiness_path, readiness)

            controller_fault_local = threading.local()
            def run_synthetic_controller(helper_binary, request_path, receipt_path, project_root, *, timeout):
                process_spec = importlib.util.spec_from_file_location(
                    "phase5_process_recorder", ROOT / "scripts/evidence/phase5_process.py")
                process_recorder = importlib.util.module_from_spec(process_spec)
                process_spec.loader.exec_module(process_recorder)
                request = r.checked_json(request_path)
                sequence = request["sequence"]
                selected_fault = getattr(controller_fault_local, "by_sequence", {}).get(sequence, "none")
                controller_invocations.append((request["batch_id"], sequence, selected_fault))
                command = [str(helper_binary), "--offline-private-recovery-session",
                    "--request", str(request_path), "--receipt", str(receipt_path),
                    "--project-root", str(project_root), "--fault",
                    "none" if selected_fault == "inject-unsettled-key-release" else selected_fault]
                durable_root = ROOT / "build/phase9-private-route-process-receipts"
                durable_root.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.chmod(durable_root, 0o700)
                durable_name = f"controller-{uuid.uuid4().hex}.json"
                def record_owner(receipt):
                    r.write_exclusive(request_path.parent / f"controller-owner-{sequence}.json",
                        {"pid": receipt["pid"], "pgid": receipt["pgid"], "status": "started",
                         "process_group_cleanup": "pending"})
                with process_recorder.receipt_file(durable_root, Path(durable_name)) as receipt_stream:
                    process = process_recorder.run(command, cwd=ROOT, timeout=timeout, cap=1024 * 1024,
                        process_receipt_stream=receipt_stream, ownership_callback=record_owner)
                process_receipt = json.loads((durable_root / durable_name).read_text(encoding="utf-8"))
                r.write_exclusive(request_path.parent / f"controller-process-{sequence}.json", process_receipt)
                owner_path = request_path.parent / f"controller-owner-{sequence}.json"
                if owner_path.is_file():
                    r.write_bytes_exclusive(durable_root / durable_name.replace(".json", "-owner.json"),
                        r.read_source(owner_path, limit=64 * 1024))
                if process.returncode != 0 and receipt_path.is_file():
                    r.write_bytes_exclusive(durable_root / durable_name.replace(".json", "-failed-receipt.json"),
                        r.read_source(receipt_path, limit=256 * 1024))
                self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
                self.assertEqual(process_receipt["processes"][0]["process_group_cleanup"], "confirmed",
                                 "owned controller process group must be gone")
                if selected_fault == "inject-unsettled-key-release":
                    raw_receipt = r.checked_json(receipt_path)
                    private_facts = raw_receipt["private_sessions"][0]
                    disposition = private_facts["deadline_disposition"]
                    disposition["release_edges"] = [{"code": "d", "due_ns": None,
                        "attempted_ns": None, "released": None, "identity_validated": None}]
                    private_facts["failure"] = "key-release-unconfirmed"
                    raw_receipt["outcome"] = "no-go"
                    raw_receipt["blocker"] = "session-incomplete"
                    r.write_replace(receipt_path, raw_receipt)
                    r.write_replace(request_path.parent / f"session-{sequence}-lifecycle-deadline.json",
                                    disposition)

            controller_invocations = []
            successor_evidence_dir = tempfile.TemporaryDirectory(prefix=".09-48-outer-fixture-", dir=r.PHASE)
            self.addCleanup(successor_evidence_dir.cleanup)
            successor_fixture = current_09_43_fixture(self, r, Path(successor_evidence_dir.name), route_number=48)
            self.addCleanup(remove_current_09_43_fixture, r, successor_fixture)
            successor_clearance = successor_fixture["route"].clearance_path
            successor_readiness = successor_fixture["route"].readiness_path
            successor_review = successor_fixture["route"].review_path
            history_before = r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024)
            ledger.write_bytes(history_before); ledger.chmod(0o600)
            route = r.PrivateRouteContext(install_root=install_root,
                authority_path=successor_fixture["route"].authority_path,
                readiness_path=successor_readiness, review_path=successor_review,
                clearance_path=successor_clearance, ledger_path=ledger, synthetic=True,
                controller_runner=run_synthetic_controller, controller_binary=binary,
                historical_install_root=install_root, historical_install_identity=r.PRIVATE_INSTALL_ROOT)
            prepared = r.prepare_private_route_batch(repair_path=r.PRIVATE_09_48_REPAIR, route=route)
            self.assertEqual(prepared["status"], "prepared")
            self.assertTrue(prepared["synthetic"])
            batch_root = Path(prepared["request"]).parent
            result = r.execute_private_route_batch(Path(prepared["request"]), controller_timeout=60, route=route)
            self.assertEqual(result["status"], "no-go", result)
            self.assertTrue(result["synthetic"])
            self.assertFalse(result["acceptance_eligible"])
            self.assertEqual(result["session_count"], 2)
            for sequence in (1, 2):
                receipt = r.checked_json(batch_root / f"controller-receipt-{sequence}.json")
                strict = consumer.audit_private_route_receipt(receipt, private_root=batch_root)
                self.assertEqual(strict["outcome"], "session-pass")
                self.assertTrue(strict["synthetic"])
                self.assertTrue(strict["deadline_cleanup_confirmed"])
                self.assertTrue((batch_root / f"session-{sequence}-audit.json").is_file())
                if sequence == 1:
                    legacy_receipt = copy.deepcopy(receipt)
                    legacy_receipt["private_sessions"][0].pop("deadline_disposition")
                    legacy_audit = consumer.audit_private_route_receipt(legacy_receipt,
                        private_root=batch_root)
                    self.assertEqual(legacy_audit["outcome"], "session-pass")
                    self.assertIsNone(legacy_audit["deadline_cleanup_confirmed"],
                                      "legacy receipt behavior stays unchanged without deadline evidence")
            request2 = r.checked_json(batch_root / "request-2.json")
            self.assertEqual(request2["sequence"], 2)
            self.assertEqual(request2["first_audit_sha256"], r.digest(
                (batch_root / "session-1-audit.json").read_bytes()))
            ledger_events = r.private_batch_ledger_events(ledger)
            historical_events = json.loads(history_before, object_pairs_hook=r._unique)["events"]
            self.assertEqual(ledger_events[:-1], historical_events,
                "the synthetic successor must preserve its exact predecessor ledger prefix")
            self.assertEqual(len(ledger_events), len(historical_events) + 1)
            self.assertEqual(ledger_events[-1]["status"], "no-go")
            self.assertEqual(ledger_events[-1]["failure_class"], "synthetic-proof-ineligible")
            self.assertEqual(r.read_source(r.PRIVATE_BATCH_LEDGER, limit=4 * 1024 * 1024), history_before)
            self.assertFalse((install_root / "route-reservation.json").exists())
            self.assertEqual(r.audit_private_route_batch(batch_root, route)["status"], "no-go")
            with self.assertRaisesRegex(r.RecoveryError, "private-route-synthetic-integration-rejected"):
                r.integrate_private_route_desktop(batch_root, route)

            # A terminal child receipt does not release the route lease if the
            # structured deadline report still has an unsettled key obligation.
            controller_fault_local.by_sequence = {1: "inject-unsettled-key-release"}
            # Isolate the full project graph, preserving the canonical relative
            # paths checked by the production Swift request validator.
            held_project = project / "held-run"
            held_project.mkdir(mode=0o700)
            held_install_root = held_project / "build/phase9-private-retroarch"
            held_install_root.parent.mkdir(mode=0o700)
            held_install_record = r.prepare_private_install(source_app, held_install_root, synthetic=True)
            r.write_exclusive(held_install_root / "install-record.json", held_install_record)
            held_module = held_project / "build/phase9-regression/genewhip_libretro.dylib"
            held_module.parent.mkdir(mode=0o700)
            shutil.copy2(module, held_module)
            held_fixture = held_project / "fixtures/independent-game-v2/game.bin"
            held_fixture.parent.mkdir(mode=0o700, parents=True)
            shutil.copy2(fixture, held_fixture)
            held_authority = held_project / "authority.json"
            held_review = held_project / "review.md"
            shutil.copy2(authority, held_authority)
            shutil.copy2(review, held_review)
            held_readiness_path = held_project / "readiness.json"
            held_readiness = r.checked_json(readiness_path)
            held_readiness["config_policy_sha256"] = r.digest(
                consumer.private_config_bytes(held_install_root / "batch-config-policy"))
            r.write_exclusive(held_readiness_path, held_readiness)
            held_ledger_path = held_project / "batch-ledger.json"
            held_route = r.PrivateRouteContext(install_root=held_install_root, authority_path=held_authority,
                readiness_path=held_readiness_path, review_path=held_review, ledger_path=held_ledger_path,
                synthetic=True, controller_runner=run_synthetic_controller, controller_binary=binary)
            held_prepared = r.prepare_private_route_batch(route=held_route)
            held_root = Path(held_prepared["request"]).parent
            invocation_count = len(controller_invocations)
            held_result = r.execute_private_route_batch(Path(held_prepared["request"]),
                controller_timeout=60, route=held_route)
            self.assertEqual(held_result["status"], "no-go", held_result)
            self.assertEqual(held_result["cleanup_resolution"], "unknown", held_result)
            held_receipt = r.checked_json(held_root / "controller-receipt-1.json")
            held_session = held_receipt["private_sessions"][0]
            self.assertTrue(held_session["cleanup_confirmed"], "terminal/reap evidence stays truthful")
            self.assertTrue(held_receipt["sessions"][0]["wait_reaped"])
            held_audit = consumer.audit_private_route_receipt(held_receipt, private_root=held_root)
            self.assertEqual(held_audit["outcome"], "no-go")
            self.assertFalse(held_audit["deadline_cleanup_confirmed"])
            self.assertFalse((held_root / "request-2.json").exists(), "unsettled key release must block session two")
            self.assertFalse((held_root / "controller-receipt-2.json").exists())
            self.assertEqual(len(controller_invocations), invocation_count + 1,
                             "the no-go reducer must stop after the first controller invocation")
            self.assertTrue((held_install_root / "route-reservation.json").exists(),
                            "unsettled release must retain the route lease")
            held_ledger = r.private_batch_ledger_events(held_ledger_path)
            held_event = next(event for event in held_ledger
                if event.get("event") == "audit" and event.get("batch_id") == held_root.name)
            self.assertEqual(held_event["cleanup_resolution"], "unknown")

            original_receipt2 = r.checked_json(batch_root / "controller-receipt-2.json")
            invalid_activity = (
                ("launches", 2), ("key_events", 5), ("captures", 3),
                ("key_events", None), ("launches", True), ("key_events", 4.0),
                ("captures", 4.0), ("permission_queries", 1), ("permission_queries", True),
                ("global_process_queries", 1), ("global_process_queries", False),
            )
            for field, forged_count in invalid_activity:
                tampered = copy.deepcopy(original_receipt2)
                tampered["native_activity"][field] = forged_count
                r.write_replace(batch_root / "controller-receipt-2.json", tampered)
                with self.assertRaises(Exception, msg=f"forged successful {field}={forged_count} must fail"):
                    consumer.audit_private_route_receipt(tampered, private_root=batch_root)
            no_session_without_proof = copy.deepcopy(original_receipt2)
            no_session_without_proof.update(outcome="no-go", blocker="session-incomplete",
                sessions=[], private_sessions=[], stage_failure=None)
            with self.assertRaisesRegex(consumer.CandidateError, "private-route-no-session-activity-without-proof"):
                consumer.audit_private_route_receipt(no_session_without_proof, private_root=batch_root)
            permission_no_session = copy.deepcopy(no_session_without_proof)
            permission_no_session["blocker"] = "permission-unavailable"
            permission_no_session["native_activity"] = {"launches": 0, "key_events": 0,
                "captures": 0, "permission_queries": 0, "global_process_queries": 0}
            self.assertEqual(consumer.audit_private_route_receipt(permission_no_session,
                private_root=batch_root)["outcome"], "no-go")
            stage_shapes = {
                "not_invoked": ("claim_consumed", "launch_preparation"),
                "invoked": ("launch_attempt_persist", "launch_invoked"),
                "started": ("launch_invoked", "ownership_persist"),
                "unknown": ("session_started", "claim_observed"),
            }
            allowed_activity = {
                "not_invoked": {(0, 0, 0)},
                "invoked": {(None, None, None)},
                "started": {(launch, events, captures) for launch in (1, None)
                            for events in (0, None) for captures in (0, None)},
                "unknown": {(None, None, None)},
            }
            for launch_state, (completed_stage, failed_stage) in stage_shapes.items():
                for values in itertools.product((None, 0, 1, 4), (None, 0, 4), (None, 0, 4)):
                    case = copy.deepcopy(no_session_without_proof)
                    case["stage_failure"] = {"schema": "child-stage-failure.v1",
                        "provenance": "offline-synthetic", "sequence": 2, "claim_observation": "consumed",
                        "completed_stage": completed_stage, "failed_stage": failed_stage,
                        "failed_operation": "file_sync", "error_code": "io_error", "errno": 5,
                        "output_state": "incomplete", "launch_state": launch_state,
                        "ownership_state": "unknown", "terminal_state": "unknown", "cleanup_state": "unknown",
                        "secondary_diagnostics": [], "synthetic": True, "acceptance_eligible": False}
                    case["native_activity"] = {"launches": values[0], "key_events": values[1],
                        "captures": values[2], "permission_queries": 0, "global_process_queries": 0}
                    if values in allowed_activity[launch_state]:
                        self.assertEqual(consumer.audit_private_route_receipt(case,
                            private_root=batch_root)["outcome"], "no-go",
                                         (launch_state, values))
                    else:
                        with self.assertRaises(consumer.CandidateError, msg=(launch_state, values)):
                            consumer.audit_private_route_receipt(case, private_root=batch_root)
            r.write_replace(batch_root / "controller-receipt-2.json", original_receipt2)

            fault_names = ("ownership-drift", "pid-drift", "uid-drift", "start-drift", "executable-drift",
                "ownership-persist-failure", "missing-window", "ambiguous-window", "stale-capture",
                "capture-failure", "held-key", "late-callback", "session-timeout", "abnormal-exit",
                "blocked-capture-preparation", "blocked-capture-preparation-first",
                "unreaped-child", "writer-failure", "launch-timeout", "start-not-advanced",
                "baseline-not-ready", "main-queue-callback-timeout")
            fault_cases = []
            for fault_name in fault_names:
                scenario = project / "fault-runs" / fault_name
                scenario.chmod(0o700) if scenario.exists() else None
                scenario.mkdir(mode=0o700, parents=True, exist_ok=True)
                fault_install = scenario / "build/phase9-private-retroarch"
                fault_install.parent.mkdir(mode=0o700)
                fault_install_record = r.prepare_private_install(source_app, fault_install, synthetic=True)
                r.write_exclusive(fault_install / "install-record.json", fault_install_record)
                fault_module = scenario / "build/phase9-regression/genewhip_libretro.dylib"
                fault_module.parent.mkdir(parents=True)
                shutil.copy2(ROOT / consumer.MODULE_PATH, fault_module)
                fault_fixture = scenario / "fixtures/independent-game-v2/game.bin"
                fault_fixture.parent.mkdir(parents=True)
                shutil.copy2(ROOT / "fixtures/independent-game-v2/game.bin", fault_fixture)
                fault_readiness_path = scenario / "readiness.json"
                fault_readiness = dict(readiness)
                fault_readiness["config_policy_sha256"] = r.digest(
                    consumer.private_config_bytes(fault_install / "batch-config-policy"))
                r.write_exclusive(fault_readiness_path, fault_readiness)
                fault_ledger = scenario / "batch-ledger.json"
                fault_route = r.PrivateRouteContext(install_root=fault_install, authority_path=authority,
                    readiness_path=fault_readiness_path, review_path=review, ledger_path=fault_ledger,
                    synthetic=True, controller_runner=run_synthetic_controller, controller_binary=binary)
                fault_prepared = r.prepare_private_route_batch(route=fault_route)
                self.assertEqual(fault_prepared["status"], "prepared", fault_name)
                fault_cases.append((fault_name, fault_route, fault_prepared, fault_ledger))

            def run_fault_case(case):
                fault_name, fault_route, fault_prepared, fault_ledger = case
                if fault_name == "blocked-capture-preparation-first":
                    controller_fault_local.by_sequence = {1: "blocked-capture-preparation"}
                else:
                    controller_fault_local.by_sequence = {2: fault_name}
                try:
                    fault_result = r.execute_private_route_batch(Path(fault_prepared["request"]),
                        controller_timeout=60, route=fault_route)
                except Exception as exc:
                    raise self.failureException(f"{fault_name}: outer strict audit refused fault receipt: {exc}") from exc
                self.assertEqual(fault_result["status"], "no-go", (fault_name, fault_result))
                self.assertTrue(fault_result["synthetic"], fault_name)
                self.assertFalse(fault_result["acceptance_eligible"], fault_name)
                fault_root = Path(fault_prepared["request"]).parent
                expected_failed_sequence = 1 if fault_name == "blocked-capture-preparation-first" else 2
                self.assertTrue((fault_root / f"controller-receipt-{expected_failed_sequence}.json").is_file(), fault_name)
                self.assertEqual(r.audit_private_route_batch(fault_root, fault_route)["status"], "no-go", fault_name)
                fault_events = r.private_batch_ledger_events(fault_ledger)
                self.assertEqual(len(fault_events), 1, fault_name)
                self.assertEqual(fault_events[0]["status"], "no-go", fault_name)
                if fault_name in {"blocked-capture-preparation", "blocked-capture-preparation-first"}:
                    failed_sequence = 1 if fault_name.endswith("-first") else 2
                    dispatch_records = sorted(fault_root.glob(
                        f"session-{failed_sequence}-cleanup-dispatch-*.json"))
                    dispatch_values = [r.checked_json(path) for path in dispatch_records]
                    self.assertIn("prelaunch", {item.get("stage") for item in dispatch_values}, fault_name)
                    self.assertIn("runtime", {item.get("stage") for item in dispatch_values}, fault_name)
                    self.assertTrue(all(item.get("executed_on_main_thread") is True and
                        item.get("status") == "serviced" for item in dispatch_values), fault_name)
                    failed_receipt = r.checked_json(fault_root / f"controller-receipt-{failed_sequence}.json")
                    self.assertEqual(consumer.audit_private_route_receipt(failed_receipt,
                        private_root=fault_root)["outcome"], "no-go")
                    self.assertEqual(len(failed_receipt["private_sessions"]), 1)
                    disposition = failed_receipt["private_sessions"][0]["deadline_disposition"]
                    self.assertTrue(disposition["synthetic"])
                    self.assertFalse(disposition["acceptance_eligible"])
                    self.assertEqual(disposition["trigger"], "session-deadline")
                    self.assertTrue(disposition["normal_close"]["returned"])
                    self.assertTrue(disposition["normal_close"]["identity_validated"])
                    self.assertTrue(disposition["terminal"]["wait_reaped"])
                    self.assertTrue(disposition["terminal"]["cleanup_confirmed"])
                    self.assertTrue((fault_root / f"session-{failed_sequence}-lifecycle-deadline.json").is_file())
                    self.assertFalse((fault_root / "evidence/phase9-retroarch-recovery.json").exists())
                    batch_calls = [item for item in controller_invocations if item[0] == fault_root.name]
                    self.assertEqual([item[1] for item in batch_calls],
                                     [1] if failed_sequence == 1 else [1, 2])
                    if failed_sequence == 1:
                        self.assertFalse((fault_root / "request-2.json").exists())
                        self.assertFalse((fault_root / "claims/claim-2.json").exists())
                if fault_name in {"writer-failure", "launch-timeout"}:
                    stage = r.checked_json(fault_root / "session-2-stage-failure.json")
                    self.assertEqual(stage["launch_state"], "not_invoked")
                    self.assertEqual(stage["cleanup_state"], "not_needed")
                if fault_name == "ownership-persist-failure":
                    stage = r.checked_json(fault_root / "session-2-stage-failure.json")
                    self.assertEqual(stage["launch_state"], "started")
                    self.assertEqual(stage["cleanup_state"], "unknown")
                    self.assertTrue((fault_route.install_root / "route-reservation.json").exists())
                if fault_name in {"ownership-drift", "pid-drift", "uid-drift", "start-drift",
                                  "executable-drift", "ownership-persist-failure", "late-callback",
                                  "session-timeout", "unreaped-child"}:
                    self.assertTrue((fault_route.install_root / "route-reservation.json").exists(),
                                    f"{fault_name} has unresolved cleanup and must retain its lease")
                if fault_name in {"held-key", "capture-failure"}:
                    failed_receipt = r.checked_json(fault_root / "controller-receipt-2.json")
                    activity = failed_receipt["native_activity"]
                    self.assertIsNone(activity["key_events"], fault_name)
                    self.assertIsNone(activity["captures"], fault_name)
                    self.assertEqual(failed_receipt["outcome"], "no-go", fault_name)
                    private_facts = failed_receipt["private_sessions"][0]
                    if fault_name == "held-key":
                        self.assertEqual([event["edge"] for event in private_facts["events"][:2]],
                                         ["enter-down", "enter-up"])
                        self.assertGreater(private_facts["events"][1]["timestamp_ns"] -
                                           private_facts["events"][0]["timestamp_ns"], 1_000_000_000)
                    else:
                        self.assertTrue((fault_root / "session-2-after-start.png").is_file())
                if fault_name == "start-not-advanced":
                    failed = r.checked_json(fault_root / "controller-receipt-2.json")
                    facts = failed["private_sessions"][0]
                    self.assertEqual([event["edge"] for event in facts["events"]],
                                     ["enter-down", "enter-up"])
                    self.assertEqual(len(facts["capture_sha256"]), 2)
                    self.assertTrue((fault_root / "session-2-baseline.png").is_file())
                    self.assertTrue((fault_root / "session-2-after-start.png").is_file())
                    self.assertFalse((fault_root / "session-2-right-held.png").exists())
                    self.assertFalse((fault_root / "session-2-after-release.png").exists())
                if fault_name == "baseline-not-ready":
                    failed = r.checked_json(fault_root / "controller-receipt-2.json")
                    facts = failed["private_sessions"][0]
                    self.assertEqual(facts["events"], [])
                    self.assertEqual(len(facts["capture_sha256"]), 1)
                    self.assertTrue((fault_root / "session-2-baseline.png").is_file())
                    self.assertFalse((fault_root / "session-2-after-start.png").exists())
                    self.assertFalse((fault_root / "session-2-right-held.png").exists())
                    self.assertFalse((fault_root / "session-2-after-release.png").exists())
                if fault_name == "main-queue-callback-timeout":
                    failed = r.checked_json(fault_root / "controller-receipt-2.json")
                    self.assertEqual(failed["outcome"], "no-go")
                    self.assertTrue(failed["synthetic"])
                    self.assertFalse(failed["acceptance_eligible"])
                    self.assertEqual(failed["native_activity"], {"launches": 1, "key_events": None,
                        "captures": None, "permission_queries": 0, "global_process_queries": 0})
                    facts = failed["private_sessions"][0]
                    self.assertEqual(facts["failure"], "session-incomplete")
                    self.assertEqual(facts["events"], [])
                    self.assertEqual(facts["capture_sha256"], [])
                    self.assertFalse((fault_root / "session-2-baseline.png").exists())
                    self.assertTrue((fault_root / "controller-process-2.json").is_file())
                    self.assertEqual(r.checked_json(fault_root / "controller-process-2.json")
                                     ["processes"][0]["process_group_cleanup"], "confirmed")
                with self.assertRaises(r.RecoveryError):
                    r.integrate_private_route_desktop(fault_root, fault_route)
                return fault_name

            self.assertEqual({run_fault_case(case) for case in fault_cases}, set(fault_names))
            receipt2_path = batch_root / "controller-receipt-2.json"
            receipt2 = r.checked_json(receipt2_path)
            receipt2["sessions"][0].pop("install_manifest_file_sha256")
            r.write_replace(receipt2_path, receipt2)
            with self.assertRaisesRegex(Exception, "private-route-session-schema"):
                r.audit_private_route_batch(batch_root, route)
            invocation_count = len(controller_invocations)
            with self.assertRaisesRegex(r.RecoveryError, "private-route-batch-repair-gate"):
                r.prepare_private_route_batch(route=route)
            self.assertEqual(len(controller_invocations), invocation_count,
                             "a false repair gate must stop in outer preparation before controller invocation")

    def test_private_second_session_audit_binds_first_controller_receipt_bytes(self):
        global DEADLINE
        bound_deadline()
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-prior-") as temp:
            root = Path(temp); root.chmod(0o700)
            batch = "a" * 32
            receipt_path = root / "controller-receipt-1.json"
            binding = {key: chr(code) * 64 for key, code in (
                ("install_manifest_sha256", 101), ("config_sha256", 102),
                ("reservation_sha256", 103), ("authority_sha256", 104),
                ("review_sha256", 105), ("readiness_sha256", 106), ("source_sha256", 107))}
            receipt = {"schema": "genewhip-retroarch-private-route-receipt.v1", "policy": "D-22",
                "batch_id": batch, "sequence": 1, **binding, "synthetic": False,
                "acceptance_eligible": False, "native_activity": {"launches": 1,
                    "key_events": 4, "captures": 4, "permission_queries": 1, "global_process_queries": 0},
                "outcome": "session-pass", "blocker": None,
                "sessions": [{"normal_exit_reason": "exit", "normal_exit_status": 0,
                    "wait_reaped": True, "same_window_owner": True, "same_window_identity": True}],
                "private_sessions": [{"termination_reason": "exit", "termination_status": 0,
                    "cleanup_confirmed": True, "failure": None}], "expected": binding,
                "stage_failure": None}
            r.write_exclusive(receipt_path, receipt)
            receipt_raw = receipt_path.read_bytes()
            receipt_sha = r.digest(receipt_path.read_bytes())
            r.write_exclusive(root / "session-1-audit.json", {
                "schema": "private-route-session-audit.v1", "policy": "D-22", "batch_id": batch,
                "sequence": 1, "outcome": "session-pass", "synthetic": False,
                "acceptance_eligible": False, "controller_receipt_sha256": receipt_sha,
                "source_sha256": "b" * 64, "review_sha256": "c" * 64,
                "readiness_sha256": "d" * 64})
            r.write_exclusive(root / "controller-owner-1.json", {"pid": 123, "pgid": 123,
                "status": "started", "process_group_cleanup": "pending"})
            r.write_exclusive(root / "controller-process-1.json", {"processes": [{"pid": 123,
                "pgid": 123, "returncode": 0, "status": "completed",
                "process_group_cleanup": "confirmed", "wall_seconds": 0.1}]})
            binary = harness_binary()
            args = [str(binary), "--private-prior-audit-contract", "--root", str(root), "--batch", batch,
                "--source", "b" * 64, "--review", "c" * 64, "--readiness", "d" * 64]
            passed = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertEqual(passed.returncode, 0, passed.stdout.decode(errors="replace") + passed.stderr.decode(errors="replace"))
            receipt_path.write_bytes(receipt_raw + b" ")
            stale = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertNotEqual(stale.returncode, 0, "prior audit must join the exact controller receipt")
            failed_receipt = json.loads(receipt_raw)
            failed_receipt.update(outcome="no-go", blocker="session-incomplete", sessions=[], private_sessions=[])
            r.write_replace(receipt_path, failed_receipt)
            failed_raw = receipt_path.read_bytes()
            prior_audit = r.checked_json(root / "session-1-audit.json")
            prior_audit["controller_receipt_sha256"] = r.digest(failed_raw)
            r.write_replace(root / "session-1-audit.json", prior_audit)
            failed_first = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertNotEqual(failed_first.returncode, 0, "a rehashed no-go first receipt cannot authorize retry")
            r.write_replace(receipt_path, receipt)
            prior_audit["controller_receipt_sha256"] = r.digest(receipt_path.read_bytes())
            r.write_replace(root / "session-1-audit.json", prior_audit)
            controller_process = r.checked_json(root / "controller-process-1.json")
            controller_process["processes"][0]["process_group_cleanup"] = "unknown"
            r.write_replace(root / "controller-process-1.json", controller_process)
            unreaped = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertNotEqual(unreaped.returncode, 0, "unreaped controller must block retry")

    def test_private_event_release_state_matches_down_and_up_edges(self):
        consumer = recovery_module().child_consumer()
        events = [{"edge": edge, "released": released} for edge, released in
                  (("enter-down", False), ("enter-up", True), ("d-down", False), ("d-up", True))]
        validator = getattr(consumer, "private_route_event_releases_valid", lambda _: False)
        self.assertTrue(validator(events), "the production auditor must recognize down=false/up=true receipts")
        events[0]["released"] = True
        self.assertFalse(consumer.private_route_event_releases_valid(events),
                         "a down receipt must preserve the held-key state until its matching up edge")

    def test_private_second_session_gate_requires_reaudited_clean_first_close(self):
        r = recovery_module()
        batch = "a" * 32
        receipt = {"schema": "genewhip-retroarch-private-route-receipt.v1", "policy": "D-22",
            "batch_id": batch, "sequence": 1, "synthetic": False, "acceptance_eligible": False,
            "outcome": "session-pass", "blocker": None, "stage_failure": None,
            "source_sha256": "b" * 64, "review_sha256": "c" * 64, "readiness_sha256": "d" * 64,
            "sessions": [{"sequence": 1, "normal_exit_reason": "exit", "normal_exit_status": 0,
                "wait_reaped": True, "same_window_owner": True, "same_window_identity": True}],
            "private_sessions": [{"cleanup_confirmed": True, "termination_reason": "exit",
                "termination_status": 0, "failure": None}]}
        raw = json.dumps(receipt, sort_keys=True).encode()
        audit = {"schema": "private-route-session-audit.v1", "policy": "D-22", "batch_id": batch,
            "sequence": 1, "outcome": "session-pass", "synthetic": False,
            "acceptance_eligible": False, "controller_receipt_sha256": hashlib.sha256(raw).hexdigest(),
            "source_sha256": receipt["source_sha256"], "review_sha256": receipt["review_sha256"],
            "readiness_sha256": receipt["readiness_sha256"]}
        gate = getattr(r, "validate_private_first_session_gate", lambda *_: False)
        self.assertTrue(gate(receipt, audit, raw, []),
                        "session two needs exact receipt/audit bindings and positive first-session cleanup")
        bad = {**receipt, "sessions": [{**receipt["sessions"][0], "normal_exit_status": 1}]}
        self.assertFalse(gate(bad, audit, raw, []), "abnormal first exit must block session two")
        self.assertFalse(gate(receipt, audit, raw, ["controller-unreaped"]),
                         "unreaped controller must block session two")

    def test_private_session_audit_writer_is_idempotent_and_rejects_drift(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-audit-") as temp:
            root = Path(temp); root.chmod(0o700)
            record = {"schema": "private-route-session-audit.v1", "policy": "D-22",
                "batch_id": "a" * 32, "sequence": 1, "outcome": "session-pass",
                "synthetic": False, "acceptance_eligible": False}
            persist = getattr(r, "persist_private_session_audit", lambda *_: False)
            self.assertTrue(persist(root, 1, record), "first audit write should persist atomically")
            self.assertTrue(persist(root, 1, record), "repeat verification must preserve the same audit")
            with self.assertRaisesRegex(r.RecoveryError, "private-session-audit-drift"):
                persist(root, 1, {**record, "outcome": "no-go"})

    def test_private_readiness_accepts_unittest_report_on_stderr(self):
        from types import SimpleNamespace
        r = recovery_module()
        checker = getattr(r, "private_contract_transcript_passed", lambda _: False)
        self.assertTrue(checker(SimpleNamespace(returncode=0, stdout=b"", stderr=b"Ran 26 tests\\n\\nOK\\n")),
                        "unittest's canonical report is emitted on stderr")
        self.assertFalse(checker(SimpleNamespace(returncode=1, stdout=b"Ran 26 tests\\n", stderr=b"OK\\n")))

    def test_private_contract_transcript_digest_normalizes_only_elapsed_time(self):
        from types import SimpleNamespace
        r = recovery_module()
        normalize = getattr(r, "private_contract_transcript_bytes", lambda _: b"")
        first = SimpleNamespace(stdout=b"", stderr=b"Ran 26 tests in 14.2s\\n\\nOK\\n")
        second = SimpleNamespace(stdout=b"", stderr=b"Ran 26 tests in 16.7s\\n\\nOK\\n")
        self.assertTrue(normalize(first), "the canonical transcript must not be empty")
        self.assertEqual(normalize(first), normalize(second),
                         "readiness must bind a stable summary across equivalent bounded runs")
        drift = SimpleNamespace(stdout=b"", stderr=b"Ran 25 tests in 14.2s\\n\\nOK\\n")
        self.assertNotEqual(normalize(first), normalize(drift), "the normalized transcript retains test coverage")

    def test_private_later_batch_requires_classified_repair_and_fresh_evidence(self):
        r = recovery_module()
        validate = getattr(r, "validate_private_batch_repair_gate", lambda *_: False)
        current_source, prior_source = "a" * 64, "b" * 64
        review_sha, readiness_sha, contract_sha = "c" * 64, "d" * 64, "e" * 64
        readiness = {"status": "conditional-private-route-only", "contract_result": "pass",
                     "contract_sha256": contract_sha}
        self.assertTrue(validate([], None, current_source, readiness, review_sha, readiness_sha),
                        "a first private batch needs no repair record")
        previous = {"event": "audit", "batch_id": "f" * 32, "status": "no-go",
            "failure_class": "session-incomplete", "source_sha256": prior_source,
            "result_sha256": "1" * 64, "cleanup_evidence_sha256": "1" * 64,
            "cleanup_resolution": "confirmed", "launch_state": "started"}
        self.assertFalse(validate([previous], None, current_source, readiness, review_sha, readiness_sha),
                         "a later batch cannot bypass the classified repair gate")
        repair = {"schema": "phase9-private-route-repair.v1", "predecessor_batch_id": previous["batch_id"],
            "predecessor_result_sha256": previous["result_sha256"],
            "predecessor_cleanup_sha256": previous["cleanup_evidence_sha256"],
            "predecessor_cleanup_resolution": "confirmed", "failure_class": "session-incomplete",
            "source_before_sha256": prior_source, "source_after_sha256": current_source,
            "correction_summary": "Fix source-bound session failure and rerun offline controls.",
            "review_sha256": review_sha, "readiness_sha256": readiness_sha,
            "contract_sha256": contract_sha}
        self.assertTrue(validate([previous], repair, current_source, readiness, review_sha, readiness_sha))
        self.assertFalse(validate([previous], {**repair, "correction_summary": " "},
                                  current_source, readiness, review_sha, readiness_sha))
        self.assertFalse(validate([previous], {**repair, "source_after_sha256": prior_source},
                                  current_source, readiness, review_sha, readiness_sha))
        successor_readiness = {"schema": "phase9-private-dispatch-readiness.v1",
            "status": "conditional-launch-only", "acceptance_eligible": False,
            "native_activity": "none", "permissions": "not-queried", "owned_child": "not-launched",
            "window": "not-observed", "focus": "unknown",
            "runtime": {"dispatch": "not-observed", "child": "not-observed", "window": "not-observed"},
            "transcript_sha256": contract_sha}
        self.assertTrue(validate([previous], repair, current_source, successor_readiness,
                                 review_sha, readiness_sha),
                        "successor readiness binds its passing contract transcript directly")
        for mutation in ({"status": "blocked"}, {"acceptance_eligible": True},
                         {"permissions": "queried"}, {"transcript_sha256": "0" * 64},
                         {"runtime": {"dispatch": "pass", "child": "not-observed", "window": "not-observed"}}):
            self.assertFalse(validate([previous], repair, current_source,
                {**successor_readiness, **mutation}, review_sha, readiness_sha),
                f"successor repair rejects readiness overclaim or transcript drift: {mutation}")
        current_cleanup = {"schema": "genewhip-private-timeout-cleanup.v1", "batch_id": previous["batch_id"],
            **{key: hashlib.sha256(key.encode()).hexdigest() for key in ("source_sha256", "request_sha256", "claim_sha256", "owned_child_sha256",
                "controller_process_sha256", "controller_owner_sha256", "controller_wrapper_sha256",
                "close_admission_sha256", "close_result_sha256", "close_receipt_sha256", "close_owner_sha256",
                "close_source_sha256", "close_binary_sha256", "close_review_sha256")},
            "target_pid": 54524, "current_state": "absent", "normal_quit_returned": True,
            "controller_group_cleanup": "confirmed", "historical_terminal": "unknown", "historical_reap": "unknown",
            "claim_state": "consumed", "acceptance_eligible": False,
            "cleanup_resolution": "current_absence_observed"}
        current_cleanup["source_sha256"] = prior_source
        cleanup_sha = hashlib.sha256(json.dumps(current_cleanup, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        reconciled_previous = {**previous, "status": "no-go", "outcome": "no-go",
            "failure_class": "session_timeout", "cleanup_resolution": "current_absence_observed",
            "result_sha256": cleanup_sha, "cleanup_evidence_sha256": cleanup_sha,
            "current_absence_reconciliation_sha256": cleanup_sha}
        reconciled_repair = {**repair, "predecessor_result_sha256": cleanup_sha,
            "predecessor_cleanup_sha256": cleanup_sha,
            "predecessor_cleanup_resolution": "current_absence_observed",
            "failure_class": "session_timeout"}
        self.assertFalse(validate([reconciled_previous], reconciled_repair, current_source, readiness,
                                  review_sha, readiness_sha), "lease repair cannot trust a digest label alone")
        self.assertTrue(validate([reconciled_previous], reconciled_repair, current_source, readiness,
                                 review_sha, readiness_sha, current_cleanup))

    def test_private_route_repair_gate_contract_reconciled_tail(self):
        """Exercise production prepare on an isolated audit/prepared/reconciled ledger tail."""
        from unittest.mock import patch
        r = recovery_module()
        self.assertEqual(r.private_route_controller_identity({
            "schema": "phase9-private-dispatch-readiness.v1", "controller_sha256": "a" * 64,
            "build_manifest_sha256": "b" * 64}), ("a" * 64, "b" * 64))
        self.assertEqual(r.private_route_controller_identity({
            "schema": "genewhip-retroarch-private-readiness.v1", "compiled_harness_sha256": "c" * 64,
            "controller_build_manifest_sha256": "d" * 64}), ("c" * 64, "d" * 64))
        for invalid_readiness in (
            {"schema": "phase9-private-dispatch-readiness.v1", "controller_sha256": "a" * 64,
             "build_manifest_sha256": "b" * 64, "compiled_harness_sha256": "c" * 64},
            {"schema": "phase9-private-dispatch-readiness.v1", "controller_sha256": "bad",
             "build_manifest_sha256": "b" * 64},
            {"schema": "unknown.v1", "compiled_harness_sha256": "c" * 64,
             "controller_build_manifest_sha256": "d" * 64}):
            with self.assertRaises(r.RecoveryError):
                r.private_route_controller_identity(invalid_readiness)
        with synthetic_reconciled_tail_sandbox(r) as (project, phase, production_root, production_phase):
            project.chmod(0o700)
            source_app = project / "source/RetroArch.app"
            executable = source_app / "Contents/MacOS/RetroArch"
            executable.parent.mkdir(parents=True, mode=0o700)
            executable.write_bytes(b"synthetic RetroArch executable"); executable.chmod(0o700)
            (source_app / "Contents/Resources").mkdir(mode=0o700)
            (source_app / "Contents/Resources/NOTICE").write_bytes(b"synthetic notice\n")
            install_root = project / "build/phase9-private-retroarch"
            install_root.parent.mkdir(mode=0o700)
            install_record = r.prepare_private_install(source_app, install_root, synthetic=True)
            r.write_exclusive(install_root / "install-record.json", install_record)
            module = project / "build/phase9-regression/genewhip_libretro.dylib"
            module.parent.mkdir(parents=True, mode=0o700); module.write_bytes(b"synthetic module")
            fixture = project / "fixtures/independent-game-v2/game.bin"
            fixture.parent.mkdir(parents=True, mode=0o700); fixture.write_bytes(b"synthetic fixture")
            authority = project / "authority.json"
            review = project / "review.md"
            readiness_path = project / "readiness.json"
            ledger = project / "batch-ledger.json"
            r.write_exclusive(authority, r.PRIVATE_ROUTE_POLICY)
            review.write_bytes(b"reviewed synthetic source\n"); review.chmod(0o600)
            readiness_path.write_bytes(b"conditional synthetic readiness\n"); readiness_path.chmod(0o600)
            route = r.PrivateRouteContext(install_root=install_root, authority_path=authority,
                readiness_path=readiness_path, review_path=review, ledger_path=ledger,
                synthetic=True, controller_runner=lambda *args, **kwargs: self.fail("controller must not run"))
            predecessor = "a" * 32
            predispatch = r.PRIVATE_PREDISPATCH_BATCH_ID
            previous_source, previous_result = "c" * 64, "d" * 64
            reconciliation_path = phase / "09-33-RECONCILIATION.json"
            (install_root / "batches").mkdir(mode=0o700)
            pre_root = install_root / "batches" / predispatch
            pre_root.mkdir(mode=0o700)
            for directory in ("claims", "config", "home", "overrides", "remaps", "autoconfig", "savefiles",
                "states", "system", "screenshots", "cache", "playlists", "recordings", "cheats", "history",
                "core-options", "logs"):
                (pre_root / directory).mkdir(mode=0o700)
            config = r.child_consumer().private_config_bytes(pre_root)
            r.write_bytes_exclusive(pre_root / "retroarch.cfg", config)
            request = {"schema": "genewhip-private-route-request.v2", "policy": "D-22",
                "batch_id": predispatch, "sequence": 1, "first_audit_sha256": None,
                "private_root": str(pre_root), "config": str(pre_root / "retroarch.cfg"),
                "app": "synthetic-app", "module": "synthetic-module", "fixture": "synthetic-fixture",
                "claim_root": str(pre_root / "claims"), "reservation_root": str(install_root),
                "reservation_owner": predispatch, "reservation_token": "1" * 32,
                "authority": r.PRIVATE_ROUTE_POLICY, "decision": {},
                "expected": {"source_sha256": "e" * 64, "reservation_sha256": "f" * 64}}
            request_raw = (json.dumps(request, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()
            r.write_bytes_exclusive(pre_root / "request-1.json", request_raw)
            claim = {"schema": "private-route-claim.v1", "batch_id": predispatch,
                "sequence": 1, "state": "available", "synthetic": False}
            claim_raw = (json.dumps(claim, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()
            r.write_bytes_exclusive(pre_root / "claims/claim-1.json", claim_raw)
            request_sha, claim_sha = r.digest(request_raw), r.digest(claim_raw)
            pre_source = request["expected"]["source_sha256"]
            result = {"schema": "genewhip-phase9-plan31-result.v1", "batch_id": predispatch,
                "status": "no-go-before-controller-dispatch", "acceptance_eligible": False,
                "batch_request_sha256": request_sha,
                "source": {"source_sha256": pre_source},
                "attempts": [
                    {"path_form": "relative", "outcome": "rejected-before-request-read",
                     "error": "private-route-request-root", "permission_query": False,
                     "controller_invoked": False, "claim_consumed": False, "app_launched": False, "input_sent": False},
                    {"path_form": "absolute", "outcome": "rejected-before-controller",
                     "error": "private-route-request-stale-or-malformed", "preflight": "fresh-readiness-check-passed",
                     "permission_query": False, "controller_invoked": False, "claim_consumed": False,
                     "app_launched": False, "input_sent": False}],
                "runtime": {"claim_state": "available", "reservation_state": "held-unresolved",
                    "controller_receipt": "absent"}, "historical_terminal_and_reap": "unknown"}
            batches = {"schema": "genewhip-phase9-plan31-batches.v1",
                "native_hold": "preserved-until-complete-accepted-conjunction", "batches": [{
                    "batch_id": predispatch, "request_sha256": request_sha,
                    "reservation_sha256": "f" * 64, "status": "no-go-before-controller-dispatch",
                    "claim_state": "available", "controller_dispatch": "not-reached", "native_activity": "none",
                    "reservation_state": "held"}]}
            result_path, batches_path = phase / "09-31-RESULT.json", phase / "09-31-BATCHES.json"
            r.write_exclusive(result_path, result); r.write_exclusive(batches_path, batches)
            original_constants = {name: getattr(r, name) for name in (
                "PRIVATE_PREDISPATCH_RESULT", "PRIVATE_PREDISPATCH_BATCHES",
                "PRIVATE_PREDISPATCH_RESULT_SHA256", "PRIVATE_PREDISPATCH_BATCHES_SHA256",
                "PRIVATE_PREDISPATCH_RECONCILIATION")}
            r.PRIVATE_PREDISPATCH_RESULT, r.PRIVATE_PREDISPATCH_BATCHES = result_path, batches_path
            r.PRIVATE_PREDISPATCH_RESULT_SHA256 = r.digest(result_path.read_bytes())
            r.PRIVATE_PREDISPATCH_BATCHES_SHA256 = r.digest(batches_path.read_bytes())
            r.PRIVATE_PREDISPATCH_RECONCILIATION = reconciliation_path
            prepared_event = {"event": "prepared", "batch_id": predispatch, "status": "pending",
                "source_sha256": pre_source, "result_sha256": request_sha, "launch_state": "not_invoked"}
            facts = {"result_sha256": r.PRIVATE_PREDISPATCH_RESULT_SHA256,
                "batches_sha256": r.PRIVATE_PREDISPATCH_BATCHES_SHA256, "request_sha256": request_sha,
                "claim_sha256": claim_sha,
                "ledger_event_sha256": r.digest(json.dumps(prepared_event, sort_keys=True,
                    separators=(",", ":")).encode()), "reservation_sha256": request["expected"]["reservation_sha256"],
                "reservation_token_sha256": r.digest(request["reservation_token"].encode()),
                "source_sha256": pre_source}
            reconciliation_record = {"schema": "phase9-private-predispatch-reconciliation.v1",
                "batch_id": predispatch, "status": "reconciled-released", "outcome": "no-go",
                "acceptance_eligible": False, "native_hold": "preserved", "controller_dispatch": "not-reached",
                "historical_terminal": "unknown", "historical_reap": "unknown", "claim_state": "available",
                "reservation": "released-exact-owned-lease", **facts}
            r.write_exclusive(reconciliation_path, reconciliation_record)
            audit = {"event": "audit", "batch_id": predecessor, "status": "no-go", "outcome": "no-go",
                "failure_class": "controller-error", "source_sha256": previous_source,
                "result_sha256": previous_result, "cleanup_evidence_sha256": previous_result,
                "cleanup_resolution": "confirmed", "launch_state": "started"}
            reconciliation_event = {"event": "predispatch-reconciled", "batch_id": predispatch,
                "status": "no-go", "outcome": "no-go", "launch_state": "not_invoked",
                "controller_dispatch": "not-reached", "acceptance_eligible": False,
                "evidence_sha256": r.digest(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode())}
            r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1",
                                       "events": [audit, prepared_event, reconciliation_event]})
            current_source = r.digest(json.dumps(r.source_digests(), sort_keys=True).encode())
            repair = {"schema": "phase9-private-route-repair.v2",
                "predecessor_batch_id": predecessor, "predecessor_result_sha256": previous_result,
                "predecessor_cleanup_sha256": previous_result,
                "predecessor_cleanup_resolution": "confirmed",
                "failure_class": "controller-error", "source_before_sha256": previous_source,
                "source_after_sha256": current_source,
                "correction_summary": "Correct the exact reconciled ledger tail using production validation.",
                "review_sha256": r.digest(review.read_bytes()),
                "readiness_sha256": r.digest(readiness_path.read_bytes()), "contract_sha256": "2" * 64,
                "predispatch_batch_id": predispatch,
                "predispatch_prepared_event_sha256": r.digest(json.dumps(prepared_event, sort_keys=True,
                    separators=(",", ":")).encode()),
                "predispatch_reconciliation_event_sha256": r.digest(json.dumps(reconciliation_event,
                    sort_keys=True, separators=(",", ":")).encode()),
                "predispatch_reconciliation_path": reconciliation_path.relative_to(r.ROOT).as_posix(),
                "predispatch_reconciliation_sha256": r.digest(reconciliation_path.read_bytes())}
            repair_path = phase / "09-35-REPAIR.json"
            r.write_exclusive(repair_path, repair)
            readiness = {"schema": "genewhip-retroarch-private-readiness.v1",
                         "compiled_harness_sha256": "0" * 64,
                         "controller_build_manifest_sha256": "1" * 64,
                         "status": "conditional-private-route-only", "contract_result": "pass",
                         "contract_sha256": repair["contract_sha256"]}
            before_negative = ledger.read_bytes()
            batch_entries = {path.name for path in (install_root / "batches").iterdir()}
            bad_records = []
            for label, mutate in (
                ("missing-reconciliation", lambda value: value.pop("predispatch_reconciliation_path")),
                ("wrong-batch", lambda value: value.__setitem__("predispatch_batch_id", "9" * 32)),
                ("stale-reconciliation", lambda value: value.__setitem__("predispatch_reconciliation_sha256", "9" * 64)),
                ("blank-correction", lambda value: value.__setitem__("correction_summary", "  ")),
            ):
                candidate = copy.deepcopy(repair)
                mutate(candidate)
                candidate_path = phase / f"09-35-REPAIR-{label}.json"
                r.write_exclusive(candidate_path, candidate)
                bad_records.append(candidate_path)
                with patch.object(r, "verify_private_route_readiness", return_value=readiness):
                    with self.assertRaises(r.RecoveryError, msg=label):
                        r.prepare_private_route_batch(candidate_path, route)
            duplicate_path = phase / "09-35-REPAIR-duplicate-key.json"
            duplicate_path.write_bytes(b'{"schema":"phase9-private-route-repair.v2","schema":"duplicate"}\n')
            bad_records.append(duplicate_path)
            with patch.object(r, "verify_private_route_readiness", return_value=readiness):
                with self.assertRaises(r.RecoveryError, msg="duplicate-json-key"):
                    r.prepare_private_route_batch(duplicate_path, route)
            self.assertEqual(ledger.read_bytes(), before_negative)
            self.assertEqual({path.name for path in (install_root / "batches").iterdir()}, batch_entries)
            self.assertFalse((install_root / "route-reservation.json").exists())
            # A started timeout cannot be reclassified as ordinary confirmed cleanup
            # to bypass the original current-absence evidence join.
            original_ledger = checked_ledger = r.checked_json(ledger)
            relabeled_ledger = copy.deepcopy(checked_ledger)
            relabeled_ledger["events"][0]["failure_class"] = "session_timeout"
            relabeled_ledger["events"][0]["cleanup_resolution"] = "confirmed"
            relabeled_repair = copy.deepcopy(repair)
            relabeled_repair["failure_class"] = "session_timeout"
            relabeled_repair["predecessor_cleanup_resolution"] = "confirmed"
            relabeled_path = phase / "09-35-REPAIR-relabeled-cleanup.json"
            r.write_exclusive(relabeled_path, relabeled_repair)
            r.write_replace(ledger, relabeled_ledger)
            try:
                with patch.object(r, "verify_private_route_readiness", return_value=readiness):
                    with self.assertRaises(r.RecoveryError, msg="started-timeout-cleanup-relabel"):
                        r.prepare_private_route_batch(relabeled_path, route)
            finally:
                r.write_replace(ledger, original_ledger)
            self.assertFalse((install_root / "route-reservation.json").exists())

            # Replace the just-acquired lease during claim publication. The final
            # production recheck must reject before appending a prepared ledger event.
            original_write = r.write_exclusive
            foreign_lease = {"schema": "genewhip-private-route-reservation.v1",
                "owner": "9" * 32, "token": "8" * 32, "state": "held"}
            def replace_lease_after_claim(path, value, *args, **kwargs):
                result = original_write(path, value, *args, **kwargs)
                candidate_path = Path(path)
                if candidate_path.name == "claim-1.json" and candidate_path.parent.parent.parent == install_root / "batches":
                    r.write_replace(install_root / "route-reservation.json", foreign_lease)
                return result
            with patch.object(r, "verify_private_route_readiness", return_value=readiness), \
                 patch.object(r, "write_exclusive", side_effect=replace_lease_after_claim):
                with self.assertRaisesRegex(r.RecoveryError, "private-route-reservation-identity"):
                    r.prepare_private_route_batch(repair_path, route)
            self.assertEqual(ledger.read_bytes(), before_negative)
            self.assertEqual(r.checked_json(install_root / "route-reservation.json"), foreign_lease)
            r._release_route_reservation(install_root, foreign_lease["owner"], foreign_lease["token"])
            untouched = [repair_path, ledger, result_path, batches_path, reconciliation_path,
                pre_root / "request-1.json", pre_root / "claims/claim-1.json",
                install_root / "install-record.json", authority, review, readiness_path]
            before = {path: path.read_bytes() for path in untouched}
            with patch.object(r, "verify_private_route_readiness", return_value=readiness), \
                 patch.object(r, "prepare_private_route_batch",
                              side_effect=AssertionError("read-only verifier called preparation")), \
                 patch.object(r, "private_route_context", return_value=route):
                verified = r.verify_private_batch_repair_record(repair_path, route)
                self.assertEqual(r.main(["--private-route", "--verify-repair-record", str(repair_path)]), 0)
            self.assertEqual(verified["status"], "repair-record-verified")
            self.assertFalse(verified["acceptance_eligible"])
            self.assertEqual(before, {path: path.read_bytes() for path in untouched})
            self.assertFalse((install_root / "route-reservation.json").exists())
            original_ledger_bytes = ledger.read_bytes()
            original_events = r.checked_json(ledger)
            tail_mutations = (
                ("reordered", [original_events["events"][0], original_events["events"][2],
                    original_events["events"][1]]),
                ("duplicate", original_events["events"] + [original_events["events"][-1]]),
                ("extra", original_events["events"] + [{"event": "unknown", "batch_id": "7" * 32}]),
            )
            for label, events in tail_mutations:
                r.write_replace(ledger, {"schema": original_events["schema"], "events": events})
                with patch.object(r, "verify_private_route_readiness", return_value=readiness):
                    with self.assertRaises(r.RecoveryError, msg=label):
                        r.verify_private_batch_repair_record(repair_path, route)
                ledger.write_bytes(original_ledger_bytes)
            self.assertEqual(ledger.read_bytes(), original_ledger_bytes)

            def verify_cli(record=repair_path):
                with patch.object(r, "verify_private_route_readiness", return_value=readiness), \
                     patch.object(r, "private_route_context", return_value=route), \
                     redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    return r.main(["--private-route", "--verify-repair-record", str(record)])

            review_bytes = review.read_bytes()
            review.write_bytes(review_bytes + b"# stale review binding\n")
            try:
                self.assertEqual(verify_cli(), 2, "stale-review")
            finally:
                review.write_bytes(review_bytes)
            readiness_bytes = readiness_path.read_bytes()
            readiness_path.write_bytes(readiness_bytes + b"# stale readiness binding\n")
            try:
                self.assertEqual(verify_cli(), 2, "stale-readiness")
            finally:
                readiness_path.write_bytes(readiness_bytes)
            stale_contract = copy.deepcopy(repair)
            stale_contract["contract_sha256"] = "9" * 64
            stale_contract_path = phase / "09-35-REPAIR-stale-contract.json"
            r.write_exclusive(stale_contract_path, stale_contract)
            self.assertEqual(verify_cli(stale_contract_path), 2, "stale-contract")

            lease_path = install_root / "route-reservation.json"
            foreign = {"schema": "genewhip-private-route-reservation.v1",
                "owner": "6" * 32, "token": "5" * 32, "state": "held"}
            r.write_exclusive(lease_path, foreign)
            try:
                with patch.object(r, "verify_private_route_readiness", return_value=readiness):
                    with self.assertRaisesRegex(r.RecoveryError, "private-route-repair-reservation-held"):
                        r.verify_private_batch_repair_record(repair_path, route)
            finally:
                r._release_route_reservation(install_root, foreign["owner"], foreign["token"])

            original_reconciliation_bytes = reconciliation_path.read_bytes()
            original_acquire = r.acquire_route_reservation
            @contextlib.contextmanager
            def drift_after_acquire(root, owner):
                with original_acquire(root, owner) as token:
                    changed = copy.deepcopy(r.checked_json(reconciliation_path))
                    changed["status"] = "reconciliation-drift-after-first-gate"
                    r.write_replace(reconciliation_path, changed)
                    try:
                        yield token
                    finally:
                        reconciliation_path.write_bytes(original_reconciliation_bytes)
            with patch.object(r, "verify_private_route_readiness", return_value=readiness), \
                 patch.object(r, "acquire_route_reservation", side_effect=drift_after_acquire):
                with self.assertRaises(r.RecoveryError, msg="between-gates-evidence-drift"):
                    r.prepare_private_route_batch(repair_path, route)
            self.assertEqual(reconciliation_path.read_bytes(), original_reconciliation_bytes)
            self.assertFalse(lease_path.exists(), "failed exact recheck releases only its unlaunched lease")
            actual = "prepared"
            try:
                with patch.object(r, "verify_private_route_readiness", return_value=readiness):
                    prepared_result = r.prepare_private_route_batch(repair_path, route)
            except r.RecoveryError as exc:
                actual = str(exc)
            self.assertEqual(actual, "prepared",
                             "production preparation must admit the exact reconciled-tail repair record")
            self.assertEqual(prepared_result["status"], "prepared")
            self.assertEqual(len(r.private_batch_ledger_events(ledger)), 4)
            self.assertTrue((install_root / "route-reservation.json").exists())
            new_batch_root = Path(prepared_result["request"]).parent
            self.assertTrue((new_batch_root / "request-1.json").is_file())
            self.assertEqual(prepared_result["acceptance_eligible"], False)
            # Regression RED: the real execute consumer receives the exact successor
            # readiness schema and must get as far as the injected synthetic boundary.
            class SyntheticBoundaryReached(Exception):
                pass
            controller = project / "controller"
            controller.write_bytes(b"successor-bound controller")
            controller.chmod(0o700)
            execute_route = replace(route, controller_binary=controller,
                controller_runner=lambda *_args, **_kwargs: (_ for _ in ()).throw(SyntheticBoundaryReached()))
            successor_readiness = {"schema": "phase9-private-dispatch-readiness.v1",
                "status": "conditional-launch-only", "acceptance_eligible": False,
                "controller_sha256": r.digest(controller.read_bytes()),
                "build_manifest_sha256": "a" * 64,
                "transcript_sha256": repair["contract_sha256"]}
            with patch.object(r, "verify_private_route_readiness", return_value=successor_readiness):
                with self.assertRaises(SyntheticBoundaryReached):
                    r.execute_private_route_batch(new_batch_root / "request-1.json", route=execute_route)
            for name, value in original_constants.items():
                setattr(r, name, value)

    def test_private_timeout_current_absence_reconciliation_preserves_historical_unknowns(self):
        r = recovery_module()
        validate_record = getattr(r, "validate_private_timeout_reconciliation_record", lambda *_args, **_kwargs: False)
        digest = lambda text: hashlib.sha256(text.encode()).hexdigest()
        record = {"schema": "genewhip-private-timeout-cleanup.v1", "batch_id": "f" * 32,
            **{key: digest(key) for key in ("source_sha256", "request_sha256", "claim_sha256", "owned_child_sha256",
                "controller_process_sha256", "controller_owner_sha256", "controller_wrapper_sha256",
                "close_admission_sha256", "close_result_sha256", "close_receipt_sha256", "close_owner_sha256",
                "close_source_sha256", "close_binary_sha256", "close_review_sha256")},
            "target_pid": 54524, "current_state": "absent", "normal_quit_returned": True,
            "controller_group_cleanup": "confirmed", "historical_terminal": "unknown", "historical_reap": "unknown",
            "claim_state": "consumed", "acceptance_eligible": False,
            "cleanup_resolution": "current_absence_observed"}
        expected = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertTrue(validate_record(record, batch_id="f" * 32, expected_sha=expected))
        for mutation in ({"historical_terminal": "exit"}, {"historical_reap": "confirmed"},
                         {"claim_state": "available"}, {"current_state": "live"},
                         {"normal_quit_returned": False}, {"controller_group_cleanup": "unknown"},
                         {"acceptance_eligible": True}, {"target_pid": True}):
            changed = {**record, **mutation}
            self.assertFalse(validate_record(changed, batch_id="f" * 32, expected_sha=expected), mutation)
        self.assertFalse(validate_record(record, batch_id="e" * 32, expected_sha=expected),
                         "reconciliation must be joined to its exact predecessor batch")

    def test_timeout_reconciliation_pins_and_semantic_joins_fail_closed(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-timeout-pins-") as temp:
            root = Path(temp); root.chmod(0o700)
            item = root / "receipt.json"; item.write_bytes(b"actual receipt")
            item.chmod(0o600)
            sha = hashlib.sha256(item.read_bytes()).hexdigest()
            self.assertTrue(r.private_timeout_artifact_pins_match(root, {"receipt.json": sha}))
            item.write_bytes(b"changed receipt")
            self.assertFalse(r.private_timeout_artifact_pins_match(root, {"receipt.json": sha}))
            self.assertFalse(r.private_timeout_artifact_pins_match(root, {"../escape": sha}))
        project = Path("/reviewed/project"); batch = project / "build/phase9-private-retroarch/batches" / ("a" * 32)
        child = {"schema": "private-route-owned-process.v1", "sequence": 1, "pid": 123,
            "start_token": 456, "uid": 501, "launched_at_ns": 1000, "deadline_ns": 120000001000,
            "executable": str(project / "build/phase9-private-retroarch/install/RetroArch.app/Contents/MacOS/RetroArch"),
            "arguments": ["--config", str(batch / "retroarch.cfg"), "--libretro",
                str(project / "build/phase9-regression/genewhip_libretro.dylib"),
                str(project / "fixtures/independent-game-v2/game.bin")]}
        keys = ("source_sha256", "review_sha256", "readiness_sha256", "config_sha256", "install_manifest_sha256",
            "install_manifest_file_sha256", "app_sha256", "module_sha256", "fixture_sha256", "authority_sha256",
            "reservation_sha256", "portable_marker_sha256")
        for key in keys: child[key] = hashlib.sha256(key.encode()).hexdigest()
        request = {"schema": "genewhip-private-route-request.v1", "policy": "D-22", "batch_id": batch.name,
            "sequence": 1, "private_root": str(batch), "claim_root": str(batch / "claims"),
            "reservation_root": str(project / "build/phase9-private-retroarch"), "reservation_owner": batch.name,
            "app": child["executable"], "config": str(batch / "retroarch.cfg"),
            "module": child["arguments"][3], "fixture": child["arguments"][4],
            "expected": {key: child[key] for key in keys}}
        claim = {"schema": "private-route-claim.v1", "batch_id": batch.name,
            "sequence": 1, "state": "consumed", "synthetic": False}
        close = {"target_pid": 123}
        join = r.private_timeout_request_child_join
        self.assertTrue(join(request, claim, child, close, batch, project))
        self.assertFalse(join({**request, "batch_id": "b" * 32}, claim, child, close, batch, project))
        self.assertFalse(join(request, {**claim, "state": "available"}, child, close, batch, project))
        self.assertFalse(join(request, claim, {**child, "start_token": True}, close, batch, project))
        self.assertFalse(join(request, claim, child, {"target_pid": 124}, batch, project))

        process = {"processes": [{"failure_type": "KeyboardInterrupt", "pid": 1, "pgid": 1,
            "process_group_cleanup": "confirmed", "status": "failed", "wall_seconds": 299.9}]}
        owner = {"pid": 1, "pgid": 1, "status": "started", "process_group_cleanup": "pending"}
        wrapper = {"processes": [{"failure_type": "ValueError", "pid": 2, "pgid": 2,
            "process_group_cleanup": "confirmed", "status": "failed", "wall_seconds": 300.4}]}
        wrapper_owner = {"pid": 2, "pgid": 2, "status": "started", "process_group_cleanup": "pending"}
        close_receipt = {"pid": 3, "pgid": 3, "status": "completed", "process_group_cleanup": "confirmed", "returncode": 0}
        close_wrapper = {"processes": [close_receipt]}
        close_owner = {"pid": 3, "pgid": 3, "status": "started", "process_group_cleanup": "pending"}
        cleanup_join = r.private_timeout_cleanup_receipts_join
        self.assertTrue(cleanup_join(process, owner, wrapper, wrapper_owner, close_receipt, close_wrapper, close_owner))
        self.assertFalse(cleanup_join(process, {**owner, "pid": 4}, wrapper, wrapper_owner,
                                      close_receipt, close_wrapper, close_owner))
        self.assertFalse(cleanup_join(process, owner, {"processes": [{**wrapper["processes"][0],
            "process_group_cleanup": "unknown"}]}, wrapper_owner, close_receipt, close_wrapper, close_owner))
        self.assertFalse(cleanup_join(process, owner, wrapper, wrapper_owner,
                                      {**close_receipt, "returncode": 1}, close_wrapper, close_owner))

    def test_private_batch_terminal_audit_replay_is_idempotent_and_receipt_bound(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-ledger-") as temp:
            ledger = Path(temp) / "ledger.json"
            original = r.PRIVATE_BATCH_LEDGER
            r.PRIVATE_BATCH_LEDGER = ledger
            try:
                event = {"event": "prepared", "batch_id": "f" * 32, "status": "pending",
                         "source_sha256": "a" * 64, "result_sha256": "b" * 64,
                         "launch_state": "not_invoked"}
                r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": [event]})
                r.finalize_private_batch_event("f" * 32, "pass", None, "a" * 64, "c" * 64,
                                               "confirmed", "started")
                r.finalize_private_batch_event("f" * 32, "pass", None, "a" * 64, "c" * 64,
                                               "confirmed", "started")
                self.assertEqual(r.private_batch_ledger_events()[0]["result_sha256"], "c" * 64)
                with self.assertRaisesRegex(r.RecoveryError, "private-batch-ledger-terminal-replay"):
                    r.finalize_private_batch_event("f" * 32, "pass", None, "a" * 64, "d" * 64,
                                                   "confirmed", "started")
            finally:
                r.PRIVATE_BATCH_LEDGER = original

    def test_private_empty_session_receipt_does_not_accept_unknown_child_state(self):
        r = recovery_module()
        unknown_stage = {"schema": "child-stage-failure.v1", "provenance": "audited-native",
            "sequence": 1, "claim_observation": "consumed", "completed_stage": "session_started",
            "failed_stage": "launch_attempt_persist", "failed_operation": "write",
            "error_code": "unknown", "errno": None, "output_state": "unknown",
            "launch_state": "unknown", "ownership_state": "unknown", "terminal_state": "unknown",
            "cleanup_state": "unknown", "secondary_diagnostics": [], "synthetic": False,
            "acceptance_eligible": False}
        self.assertTrue(r.child_consumer().validate_private_stage_failure(unknown_stage, 1))
        self.assertEqual(r.private_no_session_cleanup(unknown_stage,
            {"launches": 0, "key_events": 0, "captures": 0}, []), "unknown",
            "an unknown child state must override zero-looking counters")
        zero_activity = {"launches": 0, "key_events": 0, "captures": 0,
            "permission_queries": 1, "global_process_queries": 0}
        self.assertEqual(r.private_no_session_cleanup(None, zero_activity, [], "permission-unavailable"),
                         "unknown", "zero counters do not prove prelaunch or child cleanup")
        self.assertEqual(r.private_no_session_cleanup(None, zero_activity, [], "session-incomplete"),
                         "unknown", "zero-looking counters after an uncertain path are not cleanup proof")
        self.assertEqual(r.private_no_session_cleanup(None,
            {"launches": 0, "key_events": 0, "captures": 0}, ["controller-process-unreaped"]), "unknown")
        receipt = {"schema": "genewhip-retroarch-private-route-receipt.v1", "policy": "D-22",
            "batch_id": "a" * 32, "sequence": 1,
            "install_manifest_sha256": "1" * 64, "portable_marker_sha256": "2" * 64,
            "config_sha256": "3" * 64, "reservation_sha256": "4" * 64,
            "authority_sha256": "5" * 64, "review_sha256": "6" * 64,
            "readiness_sha256": "7" * 64, "source_sha256": "8" * 64,
            "expected": {"install_manifest_sha256": "1" * 64, "portable_marker_sha256": "2" * 64,
                "config_sha256": "3" * 64, "reservation_sha256": "4" * 64,
                "authority_sha256": "5" * 64, "review_sha256": "6" * 64,
                "readiness_sha256": "7" * 64, "source_sha256": "8" * 64},
            "synthetic": True, "acceptance_eligible": False,
            "native_activity": {"launches": None, "key_events": None, "captures": None,
                "permission_queries": 1, "global_process_queries": 0},
            "outcome": "no-go", "blocker": "session-incomplete", "sessions": [],
            "private_sessions": [], "stage_failure": {"schema": "child-stage-failure.v1",
                "launch_state": "unknown", "cleanup_state": "unknown"}}
        consumer = r.child_consumer()
        with self.assertRaisesRegex(consumer.CandidateError, "private-route-stage-failure"):
            consumer.audit_private_route_receipt(receipt)

    def test_readiness_and_execution_share_canonical_controller_build_identity(self):
        r = recovery_module()
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        consumers = {node.name: node for node in ast.walk(tree)
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and
                     node.name in {"prepare_private_readiness", "execute_private_route_batch"}}
        self.assertEqual(set(consumers), {"prepare_private_readiness", "execute_private_route_batch"})
        for consumer in consumers.values():
            calls = [node for node in ast.walk(consumer) if isinstance(node, ast.Call) and
                     isinstance(node.func, ast.Name)]
            self.assertTrue(any(call.func.id == "resolve_private_controller_binary" for call in calls),
                            consumer.name)
        with tempfile.TemporaryDirectory(prefix="gw09-build-identity-a-") as first, \
             tempfile.TemporaryDirectory(prefix="gw09-build-identity-b-") as second:
            first_command, first_binary = r.controller_compile_command(Path(first))
            second_command, second_binary = r.controller_compile_command(Path(second))
        self.assertEqual(first_binary.name, "child-harness")
        self.assertEqual(second_binary.name, "child-harness")
        self.assertEqual([Path(part).name if part.startswith((first,)) else part
                          for part in first_command],
                         [Path(part).name if part.startswith((second,)) else part
                          for part in second_command])

    def test_private_controller_resolver_rejects_artifact_mutation(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-sealed-controller-") as temp:
            prior_parent = r.PRIVATE_CONTROLLER_PARENT
            r.PRIVATE_CONTROLLER_PARENT = Path(temp) / "controller"
            r.PRIVATE_CONTROLLER_PARENT.mkdir(mode=0o700)
            source = r.source_digests()
            root = r._private_controller_root(source)
            root.mkdir(mode=0o700)
            binary = b"sealed controller bytes"
            binary_path = root / "child-harness"
            r.write_bytes_exclusive(binary_path, binary)
            binary_path.chmod(0o700)
            process = {"processes": [{"pid": 123, "pgid": 123, "status": "completed",
                "returncode": 0, "process_group_cleanup": "confirmed"}]}
            owner = {"pid": 123, "pgid": 123, "status": "started"}
            r.write_exclusive(root / "controller-process.json", process)
            r.write_exclusive(root / "controller-owner.json", owner)
            command, _ = r.controller_compile_command(root / "compile-work")
            manifest = {"schema": "genewhip-phase9-private-controller-build.v1",
                "source_before_sha256": source, "source_after_sha256": source,
                "source_set_sha256": r.digest(json.dumps(source, sort_keys=True, separators=(",", ":")).encode()),
                "harness_source_sha256": source[r.HARNESS.relative_to(r.ROOT).as_posix()],
                "compile_command_sha256": r._private_compile_command_sha(), "compile_argv": command,
                "output_basename": "child-harness",
                "binary_sha256": r.digest(binary),
                "process_receipt_sha256": r.digest((root / "controller-process.json").read_bytes()),
                "owner_receipt_sha256": r.digest((root / "controller-owner.json").read_bytes()), "native_activity": "none"}
            r.write_exclusive(root / "controller-build.json", manifest)
            try:
                resolved = r.resolve_private_controller_binary()
                self.assertEqual(resolved["path"], binary_path)
                self.assertEqual(resolved["binary_sha256"], r.digest(binary))
                binary_path.write_bytes(b"changed")
                with self.assertRaisesRegex(r.RecoveryError, "private-controller-artifact-hash-mismatch"):
                    r.resolve_private_controller_binary()
            finally:
                r.PRIVATE_CONTROLLER_PARENT = prior_parent

    def test_private_artifact_and_readiness_seals_reject_postwrite_deadline_expiry(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-deadline-seals-") as temp:
            root = Path(temp)
            state = {"now": 1.0}
            def clock():
                return state["now"]
            for name, code in (("controller-build.json", "private-controller-build-deadline"),
                               ("readiness.json", "private-readiness-deadline")):
                target = root / name
                replace = name == "readiness.json"
                if replace:
                    r.write_exclusive(target, {"status": "prior"})
                writer_name = "write_replace" if replace else "write_exclusive"
                original_write = getattr(r, writer_name)
                def slow_write(path, value):
                    original_write(path, value)
                    state["now"] = 3.0
                with patch.object(r, writer_name, side_effect=slow_write):
                    with self.assertRaisesRegex(r.RecoveryError, code):
                        r._deadline_write(target, {"status": "pass"}, 2.0, code,
                                          clock=clock, replace=replace)
                self.assertFalse(target.exists(), "expired authoritative output must be invalidated")
                state["now"] = 2.0
                with self.assertRaisesRegex(r.RecoveryError, code):
                    r._deadline_write(target, {"status": "pass"}, 2.0, code,
                                      clock=clock, replace=replace)
                self.assertFalse(target.exists(), "expired-before-write must not create output")
                state["now"] = 1.0

    def test_existing_private_controller_artifact_branch_checks_deadline_after_resolution(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-existing-controller-deadline-") as temp:
            parent = Path(temp) / "controller"
            parent.mkdir(mode=0o700)
            artifact_root = parent / "existing"
            artifact_root.mkdir(mode=0o700)
            prior_parent = r.PRIVATE_CONTROLLER_PARENT
            r.PRIVATE_CONTROLLER_PARENT = parent
            state = {"now": 0.0}
            def resolve_late():
                state["now"] = 1.0
                return {"path": artifact_root / "child-harness"}
            try:
                with patch.object(r, "_private_controller_root", return_value=artifact_root), \
                     patch.object(r, "resolve_private_controller_binary", side_effect=resolve_late), \
                     patch.object(r, "controller_compile_command") as compile_command:
                    with self.assertRaisesRegex(r.RecoveryError, "private-controller-build-deadline"):
                        r.prepare_private_controller_build(1, _clock=lambda: state["now"])
                    compile_command.assert_not_called()
            finally:
                r.PRIVATE_CONTROLLER_PARENT = prior_parent

    def test_private_readiness_preparation_fails_closed_before_artifact_or_process_work(self):
        from unittest.mock import patch
        r = recovery_module()
        with patch.object(r, "resolve_private_controller_binary") as binary, \
             patch.object(r.subprocess, "run") as process:
            with self.assertRaisesRegex(r.RecoveryError, "capture-dispatch-held"):
                r.prepare_private_readiness(60)
            binary.assert_not_called()
            process.assert_not_called()

    def test_prelaunch_classification_binds_request_claim_and_exact_native_artifact_inventory(self):
        r = recovery_module()
        consumer = r.child_consumer()
        batch_id = "a" * 32
        with tempfile.TemporaryDirectory(prefix="gw09-prelaunch-classifier-") as temp:
            root = Path(temp) / f"genewhip-phase9-recovery-{batch_id}"
            root.mkdir(mode=0o700)
            claims = root / "claims"
            claims.mkdir(mode=0o700)
            config = consumer.config_bytes()
            (root / "retroarch.cfg").write_bytes(config)
            (root / "retroarch.cfg").chmod(0o600)
            readiness = {"review_sha256": "c" * 64}
            expected = {"app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
                "fixture_sha256": consumer.PINNED_ROM, "config_sha256": hashlib.sha256(config).hexdigest(),
                "source_sha256": consumer.source_digest(), "review_sha256": readiness["review_sha256"]}
            request = {"schema": "child-recovery-request.v1", "batch_id": batch_id, "sequence": 1,
                "first_audit_sha256": None, "private_root": str(root), "config": str(root / "retroarch.cfg"),
                "app": consumer.APP.as_posix(), "module": (r.ROOT / consumer.MODULE_PATH).as_posix(),
                "fixture": (r.ROOT / "fixtures/independent-game-v2/game.bin").as_posix(),
                "claim_root": str(claims), "decision": r.POLICY | expected, "expected": expected,
                "decision_sha256": hashlib.sha256(r.AUTHORITY.read_bytes()).hexdigest(),
                "source_sha256": expected["source_sha256"], "review_sha256": expected["review_sha256"],
                "readiness_sha256": "d" * 64}
            claim = {"schema": "recovery-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "available", "synthetic": False}
            (claims / "claim-1.json").write_text(json.dumps(claim), encoding="utf-8")
            (claims / "claim-1.json").chmod(0o600)
            (root / "request-1.json").write_text(json.dumps(request), encoding="utf-8")
            (root / "request-1.json").chmod(0o600)
            for name in ("execute-wrapper.log", "prelaunch-classification.json",
                         "prelaunch-readiness.json", "prelaunch-review.md"):
                (root / name).write_bytes(b"offline fixture\n")
                (root / name).chmod(0o600)
            r.validate_prelaunch_batch_identity(root, batch_id, request, readiness, "d" * 64)

            mutations = (
                ("batch_id", "b" * 32), ("sequence", True), ("private_root", str(root.parent)),
                ("config", str(root / "other.cfg")), ("claim_root", str(root.parent / "claims")),
                ("app", "/wrong/app"), ("module", "/wrong/module"), ("fixture", "/wrong/fixture"),
                ("source_sha256", "e" * 64), ("review_sha256", "f" * 64),
                ("readiness_sha256", "e" * 64), ("decision_sha256", "f" * 64),
                ("first_audit_sha256", "a" * 64),
            )
            for key, value in mutations:
                changed = copy.deepcopy(request)
                changed[key] = value
                with self.subTest(request_field=key), self.assertRaisesRegex(
                        r.RecoveryError, "prelaunch-request-or-claim-identity"):
                    r.validate_prelaunch_batch_identity(root, batch_id, changed, readiness, "d" * 64)
            changed = copy.deepcopy(request)
            changed["expected"]["config_sha256"] = "e" * 64
            with self.assertRaisesRegex(r.RecoveryError, "prelaunch-request-or-claim-identity"):
                r.validate_prelaunch_batch_identity(root, batch_id, changed, readiness, "d" * 64)

            (claims / "claim-1.json").write_text(json.dumps({**claim, "state": "consumed"}), encoding="utf-8")
            (claims / "claim-1.json").chmod(0o600)
            with self.assertRaisesRegex(r.RecoveryError, "prelaunch-request-or-claim-identity"):
                r.validate_prelaunch_batch_identity(root, batch_id, request, readiness, "d" * 64)
            (claims / "claim-1.json").write_text(json.dumps(claim), encoding="utf-8")
            (claims / "claim-1.json").chmod(0o600)

            (claims / "claim-2.json").write_text("{}", encoding="utf-8")
            (claims / "claim-2.json").chmod(0o600)
            with self.assertRaisesRegex(r.RecoveryError, "prelaunch-claim-inventory-invalid"):
                r.validate_prelaunch_batch_identity(root, batch_id, request, readiness, "d" * 64)
            (claims / "claim-2.json").unlink()
            (root / "controller-process-2.json").write_text("{}", encoding="utf-8")
            (root / "controller-process-2.json").chmod(0o600)
            with self.assertRaisesRegex(r.RecoveryError, "prelaunch-native-artifact-inventory"):
                r.validate_prelaunch_batch_identity(root, batch_id, request, readiness, "d" * 64)

    def test_status_identity_drift_and_incomplete_snapshots_fail_closed(self):
        """Changed PID/UID/start/path snapshots never authorize absence."""
        # Swift's production query compares two complete snapshots; every identity
        # field participates in equality, and incomplete visibility stays unknown.
        with tempfile.TemporaryDirectory(prefix="gw09-admission-drift-") as temp:
            os.chmod(temp, 0o700)
            run = subprocess.run([str(harness_binary()), "--admission-contract", "--root", temp], cwd=ROOT,
                                 capture_output=True, timeout=remaining(), check=False)
            self.assertEqual(run.returncode, 0, run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace"))
            self.assertIn(b"identity-drift=incomplete", run.stdout)
            self.assertIn(b"truncated=incomplete", run.stdout)
            self.assertIn(b"sole-owned=exact-only", run.stdout)
            self.assertIn(b"native_calls=0", run.stdout)

    def test_policy_is_successor_scoped_and_preserves_historical_unknowns(self):
        r = recovery_module()
        policy = r.POLICY
        self.assertEqual(policy["max_sessions_per_batch"], 2)
        self.assertEqual(policy["session_deadline_ms_inclusive"], 120000)
        self.assertEqual(policy["max_key_hold_ms"], 1000)
        self.assertIsNone(policy["cumulative_batch_limit"])
        self.assertEqual(policy["historical_09_19"]["claim"], "spent")
        self.assertFalse(policy["historical_09_19"]["absence_proves_historical_cleanup"])
        self.assertEqual(policy["historical_09_19"]["launch_terminal_cleanup"], "unknown")
        self.assertFalse(policy["permission_changes_allowed"])
        self.assertFalse(policy["unowned_termination_allowed"])

    def test_later_batch_requires_classified_failure_corrected_source_and_fresh_bindings(self):
        r = recovery_module()
        readiness = {"contract_sha256": "e" * 64, "contract_result": "pass"}
        r.validate_repair_gate([], None, "a" * 64, readiness, "c" * 64, "d" * 64)
        prepared = [{"event": "prepared", "batch_id": "batch-1", "source_sha256": "a" * 64}]
        with self.assertRaisesRegex(r.RecoveryError, "predecessor-not-classified-failure"):
            r.validate_repair_gate(prepared, None, "b" * 64, readiness, "c" * 64, "d" * 64)
        failed = [{"event": "audit", "batch_id": "batch-1", "status": "no-go",
                   "source_sha256": "a" * 64, "result_sha256": "f" * 64, "failure_class": "session_execution",
                   "cleanup_resolution": "confirmed", "cleanup_evidence_sha256": "f" * 64,
                   "launch_state": "started"}]
        with self.assertRaisesRegex(r.RecoveryError, "predecessor-repair-review-readiness-gates"):
            r.validate_repair_gate(failed, None, "b" * 64, readiness, "c" * 64, "d" * 64)
        repair = {"schema": "phase9-recovery-repair.v1", "predecessor_batch_id": "batch-1",
            "predecessor_result_sha256": "f" * 64, "predecessor_cleanup_sha256": "f" * 64,
            "predecessor_cleanup_resolution": "confirmed", "failure_class": "session_execution",
            "source_before_sha256": "a" * 64, "source_after_sha256": "b" * 64,
            "correction_summary": "Correct the source-bound failure before a fresh attempt.",
            "review_sha256": "c" * 64, "readiness_sha256": "d" * 64, "contract_sha256": "e" * 64}
        r.validate_repair_gate(failed, repair, "b" * 64, readiness, "c" * 64, "d" * 64)
        no_child = [{**failed[0], "cleanup_resolution": "not_needed", "launch_state": "not_invoked"}]
        no_child_repair = {**repair, "predecessor_cleanup_resolution": "not_needed"}
        r.validate_repair_gate(no_child, no_child_repair, "b" * 64, readiness, "c" * 64, "d" * 64)
        offline_prelaunch = [{"event": "offline-prelaunch-classification", "status": "no-go",
            "batch_id": "batch-1", "failure_class": "source-bound-controller-binary-mismatch",
            "evidence_kind": "offline-source-and-wrapper-error-analysis", "source_sha256": "a" * 64,
            "result_sha256": "f" * 64, "cleanup_resolution": "not_needed",
            "cleanup_evidence_sha256": "f" * 64, "launch_state": "not_invoked"}]
        offline_repair = {**repair, "predecessor_cleanup_resolution": "not_needed",
                          "failure_class": "source-bound-controller-binary-mismatch"}
        r.validate_repair_gate(offline_prelaunch, offline_repair, "b" * 64, readiness, "c" * 64, "d" * 64)
        unknown_prelaunch_cleanup = [{**offline_prelaunch[0], "cleanup_resolution": "unknown",
            "cleanup_evidence_sha256": None}]
        with self.assertRaisesRegex(r.RecoveryError, "predecessor-owned-cleanup-unconfirmed"):
            r.validate_repair_gate(unknown_prelaunch_cleanup, offline_repair, "b" * 64,
                                   readiness, "c" * 64, "d" * 64)
        with self.assertRaisesRegex(r.RecoveryError, "predecessor-not-classified-failure"):
            r.validate_repair_gate([{**offline_prelaunch[0], "failure_class": "unclassified"}],
                                   offline_repair, "b" * 64, readiness, "c" * 64, "d" * 64)
        for cleanup in (None, "unknown"):
            without_cleanup = [{**failed[0], "cleanup_resolution": cleanup,
                "cleanup_evidence_sha256": None if cleanup is None else failed[0]["cleanup_evidence_sha256"]}]
            with self.assertRaisesRegex(r.RecoveryError, "predecessor-owned-cleanup-unconfirmed"):
                r.validate_repair_gate(without_cleanup, repair, "b" * 64, readiness, "c" * 64, "d" * 64)
        with self.assertRaisesRegex(r.RecoveryError, "predecessor-owned-cleanup-unconfirmed"):
            r.validate_repair_gate([{**failed[0], "cleanup_resolution": "not_needed",
                "launch_state": "unknown"}], repair, "b" * 64, readiness, "c" * 64, "d" * 64)
        with self.assertRaisesRegex(r.RecoveryError, "predecessor-repair-review-readiness-gates"):
            r.validate_repair_gate(failed, {**repair, "source_after_sha256": "a" * 64}, "a" * 64,
                                   readiness, "c" * 64, "d" * 64)

    def test_production_swift_admission_gate_with_explicit_fake_status(self):
        with tempfile.TemporaryDirectory(prefix="gw09-admission-") as temp:
            os.chmod(temp, 0o700)
            binary = harness_binary()
            io_root = Path(temp) / "io"
            io_root.mkdir(mode=0o700)
            run = subprocess.run([str(binary), "--admission-contract", "--root", str(io_root)], cwd=ROOT,
                                 capture_output=True, timeout=remaining(), check=False)
            self.assertEqual(run.returncode, 0, run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace"))
            self.assertIn(b"absent=complete-only", run.stdout)
            self.assertIn(b"native_calls=0", run.stdout)
            self.assertEqual(json.loads((io_root / "session-1.json").read_text()), {
                "acceptance_eligible": False, "schema": "recovery-offline-session.v1", "sequence": 1, "synthetic": True})

    def test_no_launch_admission_query_contract_and_sdk_uid_scope(self):
        binary = harness_binary()
        run = subprocess.run([str(binary), "--admission-query-contract"], cwd=ROOT,
                             capture_output=True, timeout=remaining(), check=False)
        output = run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace")
        self.assertEqual(run.returncode, 0, output)
        self.assertIn("permission_queries=0", output)
        self.assertIn("launches=0", output)
        self.assertIn("key_events=0", output)
        self.assertIn("captures=0", output)
        self.assertIn("termination_attempts=0", output)
        self.assertIn("native_calls=0", output)
        self.assertIn("zombie=SZOMB-coherent-pid-uid-start-status-only", output)
        source = HARNESS.read_text(encoding="utf-8")
        self.assertIn("proc_listpids(UInt32(PROC_UID_ONLY), UInt32(uid), nil, 0)", source)
        self.assertIn("boundedUIDProcessList(DarwinUIDProcessList(uid: currentUID)", source)
        self.assertIn("MemoryLayout<proc_bsdinfo>.size", source)
        self.assertIn("info.pbi_uid", source)
        self.assertIn("info.pbi_start_tvsec", source)
        self.assertIn("info.pbi_status", source)
        self.assertIn("classifyAdmissionProcess", source)
        self.assertIn("UInt32(SZOMB)", source)

    def test_synthetic_proof_cannot_be_audited_as_acceptance(self):
        r = recovery_module()
        with self.assertRaises(r.RecoveryError):
            # Explicitly synthetic results remain ineligible even when marked pass.
            r.audit_synthetic({"synthetic": True, "acceptance_eligible": True, "outcome": "pass"})

    def test_strict_json_rejects_duplicate_fields(self):
        r = recovery_module()
        with self.assertRaises(r.RecoveryError):
            r._unique([("status", "absent"), ("status", "present")])
        receipt = {"schema": "recovery-native-session.v1", "outcome": "session-pass", "blocker": None,
            "sessions": [], "private_sessions": [], "acceptance_eligible": False, "synthetic": False,
            "native_activity": {"launches": 1, "key_events": 4, "captures": 4}, "stage_failure": None,
            "batch_id": "a" * 32, "sequence": 1, "decision_sha256": "b" * 64,
            "source_sha256": "c" * 64, "review_sha256": "d" * 64,
            "readiness_sha256": "e" * 64, "expected": {}}
        r.validate_recovery_receipt_shape(receipt, "a" * 32, 1)
        with self.assertRaisesRegex(r.RecoveryError, "native-session-schema-or-provenance"):
            r.validate_recovery_receipt_shape(receipt | {"unexpected": True}, "a" * 32, 1)
        with self.assertRaisesRegex(r.RecoveryError, "native-session-schema-or-provenance"):
            r.validate_recovery_receipt_shape(receipt, "f" * 32, 1)
        for invalid_sequence in (True, 1.0):
            with self.assertRaisesRegex(r.RecoveryError, "native-session-schema-or-provenance"):
                r.validate_recovery_receipt_shape(receipt | {"sequence": invalid_sequence}, "a" * 32, 1)
        for invalid_counter in (False, 0.0, 5):
            invalid_activity = {"launches": invalid_counter, "key_events": 0, "captures": 0}
            with self.assertRaisesRegex(r.RecoveryError, "native-session-activity-schema"):
                r.validate_recovery_receipt_shape(receipt | {"native_activity": invalid_activity}, "a" * 32, 1)
        with tempfile.TemporaryDirectory(prefix="gw09-bool-activity-") as temp:
            base = Path(temp); os.chmod(base, 0o700)
            batch = "a" * 32
            root = base / f"genewhip-phase9-recovery-{batch}"; root.mkdir(mode=0o700)
            ledger_path = base / "ledger.json"
            original_ledger = r.BATCH_LEDGER
            original_readiness = r.READINESS
            try:
                r.BATCH_LEDGER = ledger_path
                r.READINESS = base / "offline-readiness-fixture.json"
                r.write_bytes_exclusive(r.READINESS, b"reviewed offline readiness fixture\n")
                r.write_exclusive(ledger_path, {"schema": "phase9-recovery-batch-ledger.v1", "events": [
                    {"event": "prepared", "batch_id": batch, "source_sha256": "b" * 64}]})
                malformed_receipt = receipt | {"outcome": "no-go", "blocker": "session-incomplete",
                    "native_activity": {"launches": False, "key_events": 0, "captures": 0}}
                r.write_exclusive(root / "controller-receipt-1.json", malformed_receipt)
                r.record_batch_audit(root, {"status": "no-go"})
                event = r.ledger_events()[-1]
                self.assertEqual((event["status"], event["launch_state"], event["cleanup_resolution"]),
                                 ("blocked", "unknown", "unknown"))

                valid_stage = {"schema": "child-stage-failure.v1", "provenance": "native-diagnostic",
                    "sequence": 1, "claim_observation": "consumed", "completed_stage": "launch_invoked",
                    "failed_stage": "ownership_persist", "failed_operation": "ownership_observation",
                    "error_code": "identity_unconfirmed", "errno": None, "output_state": "durable",
                    "launch_state": "started", "ownership_state": "confirmed", "terminal_state": "terminated",
                    "cleanup_state": "confirmed", "secondary_diagnostics": [], "synthetic": False,
                    "acceptance_eligible": False}
                consumer = r.child_consumer()
                def write_bound_no_go(case_root, case_batch, activity, embedded):
                    config_raw = consumer.config_bytes()
                    r.write_bytes_exclusive(case_root / "retroarch.cfg", config_raw)
                    source_sha = consumer.source_digest()
                    review_sha = r.digest(r.REVIEW.read_bytes())
                    readiness_sha = r.digest(r.READINESS.read_bytes())
                    decision_sha = r.digest(r.AUTHORITY.read_bytes())
                    expected = {"app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
                        "fixture_sha256": consumer.PINNED_ROM, "config_sha256": r.digest(config_raw),
                        "source_sha256": source_sha, "review_sha256": review_sha}
                    request = {"schema": "child-recovery-request.v1", "batch_id": case_batch, "sequence": 1,
                        "first_audit_sha256": None, "private_root": str(case_root),
                        "config": str(case_root / "retroarch.cfg"), "app": consumer.APP.as_posix(),
                        "module": (ROOT / consumer.MODULE_PATH).as_posix(),
                        "fixture": (ROOT / "fixtures/independent-game-v2/game.bin").as_posix(),
                        "claim_root": str(case_root / "claims"), "decision": r.POLICY | expected,
                        "expected": expected, "decision_sha256": decision_sha, "source_sha256": source_sha,
                        "review_sha256": review_sha, "readiness_sha256": readiness_sha}
                    r.write_exclusive(case_root / "request-1.json", request)
                    (case_root / "claims").mkdir(mode=0o700)
                    r.write_exclusive(case_root / "claims/claim-1.json", {"schema": "recovery-claim.v1",
                        "batch_id": case_batch, "sequence": 1, "state": "consumed", "synthetic": False})
                    case_receipt = {"schema": "recovery-native-session.v1", "outcome": "no-go",
                        "blocker": "session-incomplete", "sessions": [], "private_sessions": [],
                        "acceptance_eligible": False, "synthetic": False, "native_activity": activity,
                        "stage_failure": embedded, "batch_id": case_batch, "sequence": 1,
                        "decision_sha256": decision_sha, "source_sha256": source_sha,
                        "review_sha256": review_sha, "readiness_sha256": readiness_sha, "expected": expected}
                    r.write_exclusive(case_root / "controller-receipt-1.json", case_receipt)
                cases = [
                    # A stage's cleanup flags alone do not prove an owned child was reaped.
                    ("stage-only-cleanup-claim", valid_stage, valid_stage,
                     {"launches": 1, "key_events": 4, "captures": 4},
                     "no-go", "started", "unknown"),
                    ("missing", valid_stage, None, {"launches": 1, "key_events": 4, "captures": 4},
                     "blocked", "unknown", "unknown"),
                    ("mismatch", {**valid_stage, "cleanup_state": "unknown"}, valid_stage,
                     {"launches": 1, "key_events": 4, "captures": 4}, "blocked", "unknown", "unknown"),
                    ("wrong-sequence", {**valid_stage, "sequence": 2},
                     {**valid_stage, "sequence": 2}, {"launches": 1, "key_events": 4, "captures": 4},
                     "blocked", "unknown", "unknown"),
                    ("activity-contradiction", {**valid_stage, "completed_stage": "claim_consumed",
                     "failed_stage": "launch_preparation", "failed_operation": "launch_preparation",
                     "error_code": "launch_preparation_failed", "output_state": "absent",
                     "launch_state": "not_invoked", "ownership_state": "unknown", "terminal_state": "unknown",
                     "cleanup_state": "not_needed"},
                     {**valid_stage, "completed_stage": "claim_consumed", "failed_stage": "launch_preparation",
                     "failed_operation": "launch_preparation", "error_code": "launch_preparation_failed",
                     "output_state": "absent", "launch_state": "not_invoked", "ownership_state": "unknown",
                     "terminal_state": "unknown", "cleanup_state": "not_needed"},
                     {"launches": 1, "key_events": 4, "captures": 4}, "blocked", "unknown", "unknown"),
                    ("explicit-no-child", {**valid_stage, "completed_stage": "claim_consumed",
                     "failed_stage": "launch_preparation", "failed_operation": "launch_preparation",
                     "error_code": "launch_preparation_failed", "output_state": "absent",
                     "launch_state": "not_invoked", "ownership_state": "unknown", "terminal_state": "unknown",
                     "cleanup_state": "not_needed"},
                     {**valid_stage, "completed_stage": "claim_consumed", "failed_stage": "launch_preparation",
                     "failed_operation": "launch_preparation", "error_code": "launch_preparation_failed",
                     "output_state": "absent", "launch_state": "not_invoked", "ownership_state": "unknown",
                     "terminal_state": "unknown", "cleanup_state": "not_needed"},
                     {"launches": None, "key_events": None, "captures": None}, "no-go", "not_invoked", "not_needed"),
                    ("zero-activity-without-stage", None, None,
                     {"launches": 0, "key_events": 0, "captures": 0}, "no-go", "not_invoked", "unknown"),
                ]
                for index, (label, embedded, durable, activity, expected_status, expected_launch, expected_cleanup) in enumerate(cases):
                    case_batch = f"{index + 1:032x}"
                    case_root = base / f"genewhip-phase9-recovery-{case_batch}"
                    case_root.mkdir(mode=0o700)
                    prior_events = r.ledger_events()
                    prior_events.append({"event": "prepared", "batch_id": case_batch, "source_sha256": "b" * 64})
                    r.write_replace(ledger_path, {"schema": "phase9-recovery-batch-ledger.v1", "events": prior_events})
                    write_bound_no_go(case_root, case_batch, activity, embedded)
                    if durable is not None:
                        r.write_exclusive(case_root / "session-1-stage-failure.json", durable)
                    r.record_batch_audit(case_root, {"status": "no-go"})
                    case_event = r.ledger_events()[-1]
                    self.assertEqual((case_event["status"], case_event["launch_state"], case_event["cleanup_resolution"]),
                        (expected_status, expected_launch, expected_cleanup), label)
            finally:
                r.BATCH_LEDGER = original_ledger
                r.READINESS = original_readiness

    def test_audit_ledger_replay_is_idempotent_and_records_typed_failure(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-ledger-") as temp:
            base = Path(temp)
            os.chmod(base, 0o700)
            root = base / ("genewhip-phase9-recovery-" + "9" * 32)
            root.mkdir(mode=0o700)
            ledger = base / "ledger.json"
            r.BATCH_LEDGER = ledger
            batch_id = root.name.removeprefix("genewhip-phase9-recovery-")
            r.write_exclusive(ledger, {"schema": "phase9-recovery-batch-ledger.v1", "events": [
                {"event": "prepared", "batch_id": batch_id, "source_sha256": "a" * 64}]})
            r.write_exclusive(root / "controller-receipt-1.json", {
                "outcome": "no-go", "blocker": "session-incomplete",
                "stage_failure": {"failed_stage": "launch_attempt_persist"}})
            result = {"status": "no-go"}
            r.record_batch_audit(root, result)
            first = r.checked_json(ledger)
            r.record_batch_audit(root, result)
            second = r.checked_json(ledger)
            self.assertEqual(first, second)
            self.assertEqual(len(second["events"]), 2)
            self.assertEqual(second["events"][-1]["failure_class"], "launch_attempt_persist")
            self.assertEqual(second["events"][-1]["cleanup_resolution"], "unknown")

    def test_concurrent_batch_preparation_has_one_ledger_winner(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-preparation-race-") as temp:
            base = Path(temp)
            os.chmod(base, 0o700)
            r.BATCH_LEDGER = base / "ledger.json"
            readiness = {"contract_sha256": "f" * 64, "contract_result": "pass"}
            barrier = threading.Barrier(2)
            def prepare(batch_id: str) -> str:
                barrier.wait(timeout=remaining())
                event = {"event": "prepared", "batch_id": batch_id, "source_sha256": "a" * 64}
                try:
                    r.append_ledger_event(event, before_append=lambda events: r.validate_repair_gate(
                        events, None, "a" * 64, readiness))
                    return "prepared"
                except r.RecoveryError:
                    return "denied"
            with ThreadPoolExecutor(max_workers=2) as workers:
                futures = [workers.submit(prepare, "batch-a"), workers.submit(prepare, "batch-b")]
                outcomes = sorted(future.result(timeout=remaining()) for future in futures)
            self.assertEqual(outcomes, ["denied", "prepared"])
            self.assertEqual(len(r.checked_json(r.BATCH_LEDGER)["events"]), 1)

    def test_private_reader_rejects_symlinks_and_insecure_modes(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-private-reader-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            value = root / "record.json"
            r.write_exclusive(value, {"status": "pass"})
            value.chmod(0o644)
            with self.assertRaisesRegex(r.RecoveryError, "unsafe-record"):
                r.checked_json(value)
            value.unlink()
            target = root / "target.json"
            r.write_exclusive(target, {"status": "pass"})
            value.symlink_to(target)
            with self.assertRaises((OSError, r.RecoveryError)):
                r.checked_json(value)

    def test_batch_auditor_rejects_malicious_root_links_and_modes(self):
        r = recovery_module()
        parent = Path(tempfile.gettempdir()).resolve()
        name = "genewhip-phase9-recovery-" + uuid.uuid4().hex
        root = parent / name
        target = parent / (name + "-target")
        with tempfile.TemporaryDirectory(prefix="gw09-root-target-") as temp:
            os.chmod(temp, 0o700)
            target.mkdir(mode=0o700)
            try:
                root.mkdir(mode=0o700)
                self.assertEqual(r.audit_batch_root(root)["status"], "no-go")
                root.chmod(0o755)
                with self.assertRaisesRegex(r.RecoveryError, "unsafe-batch-root"):
                    r.audit_batch_root(root)
                root.rmdir()
                root.symlink_to(target, target_is_directory=True)
                with self.assertRaisesRegex(r.RecoveryError, "unsafe-batch-root"):
                    r.audit_batch_root(root)
            finally:
                if root.is_symlink(): root.unlink()
                elif root.exists(): root.rmdir()
                if target.exists(): target.rmdir()

    def test_readiness_rejects_stale_source_review_binary_and_config_bindings(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-readiness-contract-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            source = r.source_digests()
            source_entries = "".join(f"  {key}: {value}\n" for key, value in source.items())
            manifest_block = "reviewed_source_sha256:\n" + source_entries
            first_entry = source_entries.splitlines(keepends=True)[0]
            first_path = first_entry.strip().split(": ", 1)[0]
            duplicate_conflicting = f"  {first_path}: {'0' * 64}\n"
            duplicate_malformed = f"  {first_path}: not-a-digest\n"
            manifest = "---\nverdict: PASS\nhigh: 0\ncritical: 0\nnative_activity: none\n" + \
                manifest_block + "---\n"
            review_path = root / "review.md"
            review_path.write_text(manifest, encoding="utf-8")
            review_path.chmod(0o600)
            readiness_path = root / "readiness.json"
            self.addCleanup(setattr, r, "REVIEW", r.REVIEW)
            self.addCleanup(setattr, r, "READINESS", r.READINESS)
            r.REVIEW = review_path
            r.READINESS = readiness_path
            consumer = r.child_consumer()
            artifacts = {"app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
                "fixture_sha256": consumer.PINNED_ROM, "scenario_sha256": consumer.PINNED_SCENARIO,
                "fixture_source_sha256": consumer.PINNED_FIXTURE_SOURCE, "companion_sha256": consumer.PINNED_COMPANION,
                "production_evidence_sha256": consumer.PINNED_PRODUCTION_EVIDENCE,
                "config_sha256": r.digest(consumer.config_bytes())}
            record = {"schema": r.SCHEMA, "status": "conditional-current-admission-only", "native_activity": "none",
                "acceptance_eligible": False, "actual_admission": "not-queried", "permissions": "not-queried",
                "cleanup": "not-queried", "authority_sha256": r.digest(r.AUTHORITY.read_bytes()),
                "review_sha256": r.digest(review_path.read_bytes()), "source_sha256": source,
                "compiled_harness_sha256": "1" * 64, "contract_sha256": r.digest(r.CONTRACT.read_bytes()),
                "reviewed_source_set_sha256": r.digest(json.dumps(source, sort_keys=True).encode()),
                "contract_result": "pass", "artifact_identities": artifacts,
                "historical_external_claim_bytes": "unverified_and_unaccessed", "historical_cleanup": "unknown",
                "commands": ["swiftc -Onone <offline harness>",
                    "python3 -I tests/evidence/retroarch_recovery_contract.py --offline-contract --timeout-seconds 60"]}
            r.write_exclusive(readiness_path, record)
            self.assertEqual(r.verify_readiness(), record)
            for invalid_review in (
                manifest.replace("verdict: PASS", "verdict: BLOCKED") + "\nHistorical note: VERDICT: PASS\n",
                manifest.replace("verdict: PASS", "verdict: PASS\nverdict: BLOCKED"),
                manifest.replace("verdict: PASS", "verdict: PASS\nverdict: APPROVED"),
                manifest.replace("verdict: PASS\n", ""),
                manifest.replace("verdict: PASS", "verdict: APPROVED"),
                manifest.replace("critical: 0", "critical: 3"),
                manifest.replace("critical: 0", "critical: 0\ncritical: false"),
                manifest.replace("critical: 0", "critical: 0\ncritical: 0.0"),
                manifest.replace("critical: 0", 'critical: 0\ncritical: "0"'),
                manifest.replace("critical: 0", "critical: -1"),
                manifest.replace("high: 0\n", ""),
                manifest.replace("high: 0", "high: true"),
                manifest.replace("high: 0", "high: 0.0"),
                manifest.replace("high: 0", 'high: "0"'),
                manifest.replace("high: 0", "high: -1"),
                manifest.replace("native_activity: none", "native_activity: none\nnative_activity: queried"),
                manifest[:-4] + manifest_block + "---\n",
                manifest[:-4] + manifest_block.replace(first_entry, duplicate_conflicting, 1) + "---\n",
                manifest.replace(source_entries, source_entries + first_entry, 1),
                manifest.replace(source_entries, source_entries + duplicate_conflicting, 1),
                manifest.replace(source_entries, source_entries + duplicate_malformed, 1),
                manifest.replace(source_entries, source_entries + "  unexpected/path.json: " + "0" * 64 + "\n", 1),
                manifest.replace(source_entries, source_entries + "  malformed entry\n", 1),
                manifest.replace(manifest_block, "") + manifest_block,
            ):
                review_path.write_text(invalid_review, encoding="utf-8")
                review_path.chmod(0o600)
                r.write_replace(readiness_path, record | {"review_sha256": r.digest(review_path.read_bytes())})
                with self.assertRaises(r.RecoveryError):
                    r.verify_readiness()
            review_path.write_text(manifest, encoding="utf-8")
            review_path.chmod(0o600)
            record["review_sha256"] = r.digest(review_path.read_bytes())
            r.write_replace(readiness_path, record)
            self.assertEqual(r.authoritative_review_verdict(manifest), "PASS")
            stale_records = []
            stale_source = json.loads(json.dumps(record)); stale_source["source_sha256"][next(iter(source))] = "0" * 64
            stale_records.append(stale_source)
            stale_review = json.loads(json.dumps(record)); stale_review["review_sha256"] = "0" * 64
            stale_records.append(stale_review)
            stale_binary = json.loads(json.dumps(record)); stale_binary["compiled_harness_sha256"] = "stale"
            stale_records.append(stale_binary)
            stale_config = json.loads(json.dumps(record)); stale_config["artifact_identities"]["config_sha256"] = "0" * 64
            stale_records.append(stale_config)
            stale_authority = json.loads(json.dumps(record)); stale_authority["authority_sha256"] = "0" * 64
            stale_records.append(stale_authority)
            stale_contract = json.loads(json.dumps(record)); stale_contract["contract_sha256"] = "0" * 64
            stale_records.append(stale_contract)
            for field, value in (("schema", "unknown"), ("status", "pass"),
                                 ("permissions", "queried"), ("cleanup", "confirmed"),
                                 ("contract_result", "fail"),
                                 ("historical_external_claim_bytes", "verified"),
                                 ("historical_cleanup", "confirmed"),
                                 ("actual_admission", "absent"),
                                 ("native_activity", "queried"),
                                 ("acceptance_eligible", True),
                                 ("commands", [])):
                stale = json.loads(json.dumps(record)); stale[field] = value; stale_records.append(stale)
            stale_extra = json.loads(json.dumps(record)); stale_extra["unexpected"] = False
            stale_records.append(stale_extra)
            for stale in stale_records:
                r.write_replace(readiness_path, stale)
                with self.assertRaises(r.RecoveryError):
                    r.verify_readiness()
            original_authority = r.AUTHORITY
            altered_authority = root / "authority.json"
            altered_authority.write_text(json.dumps({**r.POLICY, "permission_changes_allowed": True}), encoding="utf-8")
            altered_record = json.loads(json.dumps(record))
            altered_record["authority_sha256"] = r.digest(altered_authority.read_bytes())
            r.AUTHORITY = altered_authority
            try:
                r.write_replace(readiness_path, altered_record)
                with self.assertRaises(r.RecoveryError):
                    r.verify_readiness()
            finally:
                r.AUTHORITY = original_authority

    def test_successor_claim_writer_and_consumer_are_exclusive_and_non_reusable(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-batch-") as temp:
            parent = Path(temp)
            os.chmod(parent, 0o700)
            batch_id = "1" * 32
            claims = parent / "claims"
            claims.mkdir(mode=0o700)
            claim = claims / "claim-1.json"
            r.write_exclusive(claim, {"schema": "recovery-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "available", "synthetic": False})
            self.assertEqual(r.checked_json(claim)["state"], "available")
            with self.assertRaises(FileExistsError):
                r.write_exclusive(claim, {"schema": "recovery-claim.v1"})
            binary = harness_binary()
            run = subprocess.run([str(binary), "--claim-contract", "--root", str(parent), "--batch", batch_id],
                                 cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertEqual(run.returncode, 0, run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace"))
            self.assertEqual(r.checked_json(claim)["state"], "consumed")
            self.assertIn(b"consumed-once", run.stdout)

            race_root = parent / "claim-race"
            (race_root / "claims").mkdir(parents=True, mode=0o700)
            race_claim = race_root / "claims/claim-1.json"
            r.write_exclusive(race_claim, {"schema": "recovery-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "available", "synthetic": False})
            barrier = threading.Barrier(2)
            def consume_race_claim():
                barrier.wait(timeout=remaining())
                return subprocess.run([str(binary), "--claim-contract", "--root", str(race_root), "--batch", batch_id],
                    cwd=ROOT, capture_output=True, timeout=remaining(), check=False).returncode
            with ThreadPoolExecutor(max_workers=2) as workers:
                futures = [workers.submit(consume_race_claim) for _ in range(2)]
                race_results = sorted(future.result(timeout=remaining()) for future in futures)
            self.assertEqual(race_results, [0, 1])
            self.assertEqual(r.checked_json(race_claim)["state"], "consumed")

            invalid_root = parent / "claim-extra-field"
            (invalid_root / "claims").mkdir(parents=True, mode=0o700)
            invalid_claim = invalid_root / "claims/claim-1.json"
            r.write_exclusive(invalid_claim, {"schema": "recovery-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "available", "synthetic": False, "extra": 1})
            invalid_run = subprocess.run([str(binary), "--claim-contract", "--root", str(invalid_root), "--batch", batch_id],
                cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertNotEqual(invalid_run.returncode, 0)
            self.assertEqual(r.checked_json(invalid_claim)["state"], "available")
            for name, sequence_value in (("claim-boolean", True), ("claim-fraction", 1.0)):
                strict_root = parent / name
                (strict_root / "claims").mkdir(parents=True, mode=0o700)
                strict_claim = strict_root / "claims/claim-1.json"
                r.write_exclusive(strict_claim, {"schema": "recovery-claim.v1", "batch_id": batch_id,
                    "sequence": sequence_value, "state": "available", "synthetic": False})
                strict_run = subprocess.run([str(binary), "--claim-contract", "--root", str(strict_root), "--batch", batch_id],
                    cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
                self.assertNotEqual(strict_run.returncode, 0, name)
                self.assertEqual(r.checked_json(strict_claim)["state"], "available")

            # Exercise the production claim -> runAfterClaim -> exclusive-writer boundary,
            # then pass its real receipt bytes through the strict Python session audit.
            fake_batch = "2" * 32
            fake_root = parent / f"genewhip-phase9-recovery-{fake_batch}"
            fake_root.mkdir(mode=0o700)
            (fake_root / "claims").mkdir(mode=0o700)
            r.write_exclusive(fake_root / "claims/claim-1.json", {"schema": "recovery-claim.v1",
                "batch_id": fake_batch, "sequence": 1, "state": "available", "synthetic": False})
            payload = fake_session_receipt(r, fake_root, fake_batch)
            payload_path = fake_root / "fake-session-payload.json"
            r.write_exclusive(payload_path, payload)
            for invalid_sequence in (True, 1.0):
                r.write_replace(payload_path, payload | {"sequence": invalid_sequence})
                malformed_run = subprocess.run([str(binary), "--successor-session-contract", "--root", str(fake_root),
                    "--batch", fake_batch, "--payload", str(payload_path)], cwd=ROOT, capture_output=True,
                    timeout=remaining(), check=False)
                self.assertNotEqual(malformed_run.returncode, 0, "malformed fake sequence must fail closed")
                self.assertEqual(r.checked_json(fake_root / "claims/claim-1.json")["state"], "available")
                self.assertFalse((fake_root / "controller-receipt-1.json").exists())
                self.assertFalse((fake_root / "session-1-launch-attempt.json").exists())
            r.write_replace(payload_path, payload)
            session_run = subprocess.run([str(binary), "--successor-session-contract", "--root", str(fake_root),
                                          "--batch", fake_batch, "--payload", str(payload_path)], cwd=ROOT, capture_output=True,
                                         timeout=remaining(), check=False)
            self.assertEqual(session_run.returncode, 0,
                             session_run.stdout.decode(errors="replace") + session_run.stderr.decode(errors="replace"))
            self.assertIn(b"native_calls=0", session_run.stdout)
            self.assertEqual(r.checked_json(fake_root / "claims/claim-1.json")["state"], "consumed")
            receipt = r.checked_json(fake_root / "controller-receipt-1.json")
            self.assertEqual(receipt["schema"], "recovery-native-session.v1")
            audit = r.audit_session_evidence(receipt, fake_root, 1)
            self.assertEqual(audit["status"], "PASS", audit["errors"])
            self.assertEqual(receipt["sessions"][0]["normal_exit_status"], 0)
            consumer = r.child_consumer()
            public = receipt["sessions"][0]
            private = receipt["private_sessions"][0]
            numeric_records = {
                "public_session": copy.deepcopy(public),
                "private_session": copy.deepcopy(private),
                "launch_attempt": r.checked_json(fake_root / "session-1-launch-attempt.json"),
                "owned_process": r.checked_json(fake_root / "session-1-owned-process.json"),
                "controller_owner": {"pid": 1, "pgid": 1},
                "controller_process": {"pid": 1, "pgid": 1, "returncode": 0},
                "launch_failure": {"sequence": 1, "claim_number": 1, "pid": 1,
                    "start_token": 1, "termination_status": 0},
            }
            numeric_records["event"] = private["events"][0]
            numeric_records["capture_receipt"] = private["capture_receipts"][0]
            for numeric_schema, numeric_record in numeric_records.items():
                for numeric_field in consumer.NUMERIC_RECORD_FIELDS[numeric_schema]:
                    original_value = numeric_record[numeric_field]
                    if original_value is None:
                        continue
                    for invalid_value in (False if original_value == 0 else True, float(original_value)):
                        changed = dict(numeric_record); changed[numeric_field] = invalid_value
                        self.assertFalse(consumer.numeric_record_valid(changed, numeric_schema),
                            f"{numeric_schema}.{numeric_field} must reject {invalid_value!r}")
            numeric_arrays = {
                "capture_timestamps_ns": private["capture_timestamps_ns"],
                "capture_window_ids": private["capture_window_ids"],
                "session_durations_ms": [public["duration_ms"], 1],
            }
            for numeric_schema, numeric_values in numeric_arrays.items():
                for index, original_value in enumerate(numeric_values):
                    for invalid_value in (False if original_value == 0 else True, float(original_value)):
                        changed = list(numeric_values); changed[index] = invalid_value
                        self.assertFalse(consumer.numeric_array_valid(changed, numeric_schema),
                            f"{numeric_schema}[{index}] must reject {invalid_value!r}")
            # Mutate both sides of joined owner fields to the same bool; plain
            # Python equality would otherwise accept True == 1.
            for private_field, owned_field in (("pid", "pid"), ("uid", "uid"),
                                                ("start_token", "start_token"),
                                                ("session_start_ns", "launched_at_ns")):
                changed_private = dict(private); changed_private[private_field] = 1
                changed_owned = dict(numeric_records["owned_process"]); changed_owned[owned_field] = 1
                self.assertEqual(changed_private[private_field], changed_owned[owned_field])
                changed_private[private_field] = True; changed_owned[owned_field] = True
                self.assertFalse(consumer.numeric_record_valid(changed_private, "private_session"), private_field)
                self.assertFalse(consumer.numeric_record_valid(changed_owned, "owned_process"), owned_field)
            changed_attempt = dict(numeric_records["launch_attempt"]); changed_attempt["deadline_ns"] = True
            changed_owned = dict(numeric_records["owned_process"]); changed_owned["deadline_ns"] = True
            self.assertFalse(consumer.numeric_record_valid(changed_attempt, "launch_attempt"), "attempt deadline")
            self.assertFalse(consumer.numeric_record_valid(changed_owned, "owned_process"), "owned deadline")
            edge_public, edge_private = copy.deepcopy(public), copy.deepcopy(private)
            edge_private["elapsed_ns"] = 120_000_000_000
            edge_public["duration_ms"] = 120000
            self.assertEqual(consumer.audit_private_session(edge_public, edge_private, fake_root, 1)["status"], "PASS")
            edge_private["elapsed_ns"] += 1
            self.assertIn("inclusive-deadline", consumer.audit_private_session(
                edge_public, edge_private, fake_root, 1)["errors"])

            hold_public, hold_private = copy.deepcopy(public), copy.deepcopy(private)
            start = hold_private["session_start_ns"]
            hold_private["events"][0]["timestamp_ns"] = start + 10
            hold_private["events"][1]["timestamp_ns"] = start + 1_000_000_010
            hold_private["events"][2]["timestamp_ns"] = start + 1_000_000_020
            hold_private["events"][3]["timestamp_ns"] = start + 2_000_000_020
            hold_private["capture_timestamps_ns"] = [start + 5, start + 1_000_000_015,
                start + 1_000_000_025, start + 2_000_000_025]
            hold_private["elapsed_ns"] = 2_100_000_000
            hold_public["duration_ms"] = 2100
            self.assertEqual(consumer.audit_private_session(hold_public, hold_private, fake_root, 1)["status"], "PASS")
            hold_private["events"][1]["timestamp_ns"] += 1
            hold_private["events"][2]["timestamp_ns"] += 1
            hold_private["events"][3]["timestamp_ns"] += 1
            hold_private["capture_timestamps_ns"][1] += 1
            hold_private["capture_timestamps_ns"][2] += 1
            hold_private["capture_timestamps_ns"][3] += 1
            self.assertIn("key-hold-limit", consumer.audit_private_session(
                hold_public, hold_private, fake_root, 1)["errors"])
            for mutation, expected_error in (("terminal_status", "normal-exit"),
                                             ("cleanup", "cleanup-flag"),
                                             ("uid", "child-user-identity"),
                                             ("pid", "event-target-or-release"),
                                             ("start_token", "event-target-or-release"),
                                             ("executable", "child-executable")):
                bad_public, bad_private = copy.deepcopy(public), copy.deepcopy(private)
                if mutation == "terminal_status": bad_private["termination_status"] = 1
                elif mutation == "cleanup": bad_private["cleanup_confirmed"] = False
                elif mutation == "uid": bad_private["uid"] += 1
                elif mutation == "pid": bad_private["pid"] += 1
                elif mutation == "start_token": bad_private["start_token"] += 1
                elif mutation == "executable": bad_private["executable"] += ".other"
                self.assertIn(expected_error,
                    consumer.audit_private_session(bad_public, bad_private, fake_root, 1)["errors"], mutation)
            bool_exit_public, bool_exit_private = copy.deepcopy(public), copy.deepcopy(private)
            bool_exit_private["termination_status"] = False
            bool_exit_public["normal_exit_status"] = False
            self.assertIn("normal-exit", consumer.audit_private_session(
                bool_exit_public, bool_exit_private, fake_root, 1)["errors"])
            bool_duration_public, bool_duration_private = copy.deepcopy(public), copy.deepcopy(private)
            bool_duration_public["duration_ms"] = False
            self.assertIn("inclusive-deadline", consumer.audit_private_session(
                bool_duration_public, bool_duration_private, fake_root, 1)["errors"])
            fractional_duration_public, fractional_duration_private = copy.deepcopy(public), copy.deepcopy(private)
            fractional_duration_public["duration_ms"] = float(public["duration_ms"])
            self.assertIn("inclusive-deadline", consumer.audit_private_session(
                fractional_duration_public, fractional_duration_private, fake_root, 1)["errors"])
            bad_time_public, bad_time_private = copy.deepcopy(public), copy.deepcopy(private)
            bad_time_private["events"][0]["timestamp_ns"] = True
            self.assertIn("event-target-or-release", consumer.audit_private_session(
                bad_time_public, bad_time_private, fake_root, 1)["errors"])
            bad_public, bad_private = copy.deepcopy(public), copy.deepcopy(private)
            bad_public["sequence"] = True
            self.assertIn("claim-order", consumer.audit_private_session(
                bad_public, bad_private, fake_root, 1)["errors"])
            bad_public, bad_private = copy.deepcopy(public), copy.deepcopy(private)
            bad_private["claim_number"] = 1.0
            self.assertIn("claim-order", consumer.audit_private_session(
                bad_public, bad_private, fake_root, 1)["errors"])
            first_audit = {"schema": "recovery-session-audit.v1", "batch_id": fake_batch,
                "sequence": 1, "outcome": "pass", "synthetic": False, "acceptance_eligible": False,
                "audit_sha256": hashlib.sha256(json.dumps(audit, sort_keys=True).encode()).hexdigest(),
                "controller_receipt_sha256": r.digest((fake_root / "controller-receipt-1.json").read_bytes()),
                "source_sha256": "b" * 64, "review_sha256": "c" * 64, "readiness_sha256": "d" * 64}
            r.write_exclusive(fake_root / "session-1-audit.json", first_audit)
            first_receipt_path = fake_root / "controller-receipt-1.json"
            first_receipt_bytes = first_receipt_path.read_bytes()
            positive_gate = subprocess.run([str(binary), "--valid-prior-audit-contract", "--root", str(fake_root),
                "--batch", fake_batch, "--source", "b" * 64, "--review", "c" * 64, "--readiness", "d" * 64],
                cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertEqual(positive_gate.returncode, 0,
                positive_gate.stdout.decode(errors="replace") + positive_gate.stderr.decode(errors="replace"))
            self.assertIn(b"durable-positive-proof-admitted", positive_gate.stdout)
            first_receipt = r.checked_json(first_receipt_path)
            first_receipt["sequence"] = True
            r.write_replace(first_receipt_path, first_receipt)
            receipt_drift = subprocess.run([str(binary), "--valid-prior-audit-contract", "--root", str(fake_root),
                "--batch", fake_batch, "--source", "b" * 64, "--review", "c" * 64, "--readiness", "d" * 64],
                cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertNotEqual(receipt_drift.returncode, 0, "prior-audit must bind original receipt bytes")
            first_receipt_path.write_bytes(first_receipt_bytes)

            # Prove invalid audit variants stop before claim consumption or the
            # same shared controller/session callback.
            r.write_exclusive(fake_root / "claims/claim-2.json", {"schema": "recovery-claim.v1",
                "batch_id": fake_batch, "sequence": 2, "state": "available", "synthetic": False})
            second_payload_path = fake_root / "fake-session-payload-2.json"
            second_request = dict(payload["request"])
            for label, changed in (("nonpass", {**first_audit, "outcome": "no-go"}),
                                   ("misbound-batch", {**first_audit, "batch_id": "f" * 32}),
                                   ("misbound-source", {**first_audit, "source_sha256": "f" * 64}),
                                   ("extra-field", {**first_audit, "unexpected": True})):
                r.write_replace(fake_root / "session-1-audit.json", changed)
                second_request["first_audit_sha256"] = r.digest((fake_root / "session-1-audit.json").read_bytes())
                r.write_exclusive(second_payload_path, {"synthetic": True, "request": dict(second_request),
                    "sequence": 2})
                denied = subprocess.run([str(binary), "--successor-session-contract", "--root", str(fake_root),
                    "--batch", fake_batch, "--payload", str(second_payload_path)], cwd=ROOT, capture_output=True,
                    timeout=remaining(), check=False)
                self.assertNotEqual(denied.returncode, 0, label)
                self.assertEqual(r.checked_json(fake_root / "claims/claim-2.json")["state"], "available", label)
                self.assertFalse((fake_root / "controller-receipt-2.json").exists(), label)
                self.assertFalse((fake_root / "session-2-launch-attempt.json").exists(), label)
                second_payload_path.unlink()

            # A strict audit of the real shared fake-session engine and its bound
            # persisted audit admits the second claim through that same gate.
            r.write_replace(fake_root / "session-1-audit.json", first_audit)
            second_request["first_audit_sha256"] = r.digest((fake_root / "session-1-audit.json").read_bytes())
            second_payload = {"synthetic": True, "request": second_request, "sequence": 2}
            r.write_exclusive(second_payload_path, second_payload)
            second_run = subprocess.run([str(binary), "--successor-session-contract", "--root", str(fake_root),
                "--batch", fake_batch, "--payload", str(second_payload_path)], cwd=ROOT, capture_output=True,
                timeout=remaining(), check=False)
            self.assertEqual(second_run.returncode, 0,
                second_run.stdout.decode(errors="replace") + second_run.stderr.decode(errors="replace"))
            second_receipt = r.checked_json(fake_root / "controller-receipt-2.json")
            self.assertEqual(r.audit_session_evidence(second_receipt, fake_root, 2)["status"], "PASS")
            with self.assertRaisesRegex(r.RecoveryError, "synthetic-or-untrusted-batch"):
                r.audit_synthetic(receipt)

            competing_root = parent / "fake-session-competing-child"
            competing_root.mkdir(mode=0o700)
            (competing_root / "claims").mkdir(mode=0o700)
            competing_batch = "4" * 32
            r.write_exclusive(competing_root / "claims/claim-1.json", {"schema": "recovery-claim.v1",
                "batch_id": competing_batch, "sequence": 1, "state": "available", "synthetic": False})
            competing_payload = fake_session_receipt(r, competing_root, competing_batch)
            competing_payload["sole_owner_results"] = [True, False]
            competing_path = competing_root / "payload.json"
            r.write_exclusive(competing_path, competing_payload)
            competing_run = subprocess.run([str(binary), "--successor-session-contract", "--root", str(competing_root),
                "--batch", competing_batch, "--payload", str(competing_path)], cwd=ROOT, capture_output=True,
                timeout=remaining(), check=False)
            self.assertEqual(competing_run.returncode, 0,
                competing_run.stdout.decode(errors="replace") + competing_run.stderr.decode(errors="replace"))
            competing_receipt = r.checked_json(competing_root / "controller-receipt-1.json")
            self.assertEqual(competing_receipt["private_sessions"][0]["capture_sha256"], [])
            self.assertEqual(competing_receipt["private_sessions"][0]["events"], [])
            self.assertEqual(r.audit_session_evidence(competing_receipt, competing_root, 1)["status"], "FAIL")
            self.assertFalse((competing_root / "claims/claim-2.json").exists())
            self.assertFalse((competing_root / "controller-receipt-2.json").exists())

            failed_root = parent / "fake-session-failed-capture"
            failed_root.mkdir(mode=0o700)
            (failed_root / "claims").mkdir(mode=0o700)
            failed_batch = "3" * 32
            r.write_exclusive(failed_root / "claims/claim-1.json", {"schema": "recovery-claim.v1",
                "batch_id": failed_batch, "sequence": 1, "state": "available", "synthetic": False})
            failed_payload = fake_session_receipt(r, failed_root, failed_batch)
            failed_payload["fail_capture"] = True
            failed_payload_path = failed_root / "fake-session-payload.json"
            r.write_exclusive(failed_payload_path, failed_payload)
            failed_run = subprocess.run([str(binary), "--successor-session-contract", "--root", str(failed_root),
                "--batch", failed_batch, "--payload", str(failed_payload_path)], cwd=ROOT, capture_output=True,
                timeout=remaining(), check=False)
            self.assertEqual(failed_run.returncode, 0,
                failed_run.stdout.decode(errors="replace") + failed_run.stderr.decode(errors="replace"))
            self.assertIn(b"native_calls=0", failed_run.stdout)
            failed_receipt = r.checked_json(failed_root / "controller-receipt-1.json")
            self.assertEqual(r.checked_json(failed_root / "claims/claim-1.json")["state"], "consumed")
            failed_private = failed_receipt["private_sessions"][0]
            self.assertEqual(failed_private["failure"], "session-incomplete")
            self.assertTrue(failed_private["cleanup_confirmed"])
            self.assertEqual(r.audit_session_evidence(failed_receipt, failed_root, 1)["status"], "FAIL")
            self.assertFalse((failed_root / "claims/claim-2.json").exists())
            self.assertFalse((failed_root / "controller-receipt-2.json").exists())
            self.assertEqual(consumer.audit_private_session_cleanup(
                failed_receipt["sessions"][0], failed_private, failed_root, 1), [])
            failed_public_nonzero = copy.deepcopy(failed_receipt["sessions"][0])
            failed_private_nonzero = copy.deepcopy(failed_private)
            failed_public_nonzero["normal_exit_status"] = 17
            failed_private_nonzero["termination_status"] = 17
            self.assertEqual(consumer.audit_private_session_cleanup(
                failed_public_nonzero, failed_private_nonzero, failed_root, 1), [],
                "a failed nonzero exit can still prove owned-child cleanup")
            for public_mutation in ({"wait_reaped": False}, {"normal_exit_status": 18}):
                bad_public = dict(failed_public_nonzero) | public_mutation
                self.assertIn("public-terminal-join", consumer.audit_private_session_cleanup(
                    bad_public, failed_private_nonzero, failed_root, 1))
            missing_terminal = copy.deepcopy(failed_private)
            missing_terminal["termination_reason"] = None
            missing_terminal["termination_status"] = None
            self.assertIn("owned-child-terminal-or-reap-unconfirmed",
                consumer.audit_private_session_cleanup(
                    failed_receipt["sessions"][0], missing_terminal, failed_root, 1))

            # A nonpassing session can prove cleanup only through the durable
            # launch-attempt/owned-process tuple and normal terminal receipt.
            cleanup_root = fake_root
            cleanup_receipt_path = cleanup_root / "controller-receipt-1.json"
            cleanup_receipt = r.checked_json(cleanup_receipt_path)
            source_sha = consumer.source_digest()
            review_sha = r.digest(r.REVIEW.read_bytes())
            prior_readiness = r.READINESS
            r.READINESS = parent / "offline-readiness-fixture.json"
            r.write_bytes_exclusive(r.READINESS, b"reviewed offline readiness fixture\n")
            readiness_sha = r.digest(r.READINESS.read_bytes())
            decision_sha = r.digest(r.AUTHORITY.read_bytes())
            expected = dict(cleanup_receipt["expected"])
            expected["source_sha256"] = source_sha; expected["review_sha256"] = review_sha
            cleanup_receipt.update({"outcome": "no-go", "blocker": "session-incomplete", "synthetic": False,
                "decision_sha256": decision_sha, "source_sha256": source_sha, "review_sha256": review_sha,
                "readiness_sha256": readiness_sha, "expected": expected})
            cleanup_request = {"schema": "child-recovery-request.v1", "batch_id": fake_batch,
                "sequence": 1, "first_audit_sha256": None, "private_root": str(cleanup_root),
                "config": str(cleanup_root / "retroarch.cfg"), "app": consumer.APP.as_posix(),
                "module": (ROOT / consumer.MODULE_PATH).as_posix(),
                "fixture": (ROOT / "fixtures/independent-game-v2/game.bin").as_posix(),
                "claim_root": str(cleanup_root / "claims"), "decision": r.POLICY | expected,
                "expected": expected, "decision_sha256": decision_sha, "source_sha256": source_sha,
                "review_sha256": review_sha, "readiness_sha256": readiness_sha}
            r.write_exclusive(cleanup_root / "request-1.json", cleanup_request)
            r.write_replace(cleanup_receipt_path, cleanup_receipt)
            cleanup_ledger_path = parent / "cleanup-ledger.json"
            prior_batch_ledger = r.BATCH_LEDGER
            try:
                r.BATCH_LEDGER = cleanup_ledger_path
                r.write_exclusive(cleanup_ledger_path, {"schema": "phase9-recovery-batch-ledger.v1", "events": [
                    {"event": "prepared", "batch_id": fake_batch, "source_sha256": source_sha}]})
                r.record_batch_audit(cleanup_root, {"status": "no-go"}, sequence=1)
                self.assertEqual(r.ledger_events()[-1]["cleanup_resolution"], "confirmed")
                owned_path = cleanup_root / "session-1-owned-process.json"
                owned_bytes = owned_path.read_bytes()
                owned = r.checked_json(owned_path); owned["pid"] += 10
                r.write_replace(owned_path, owned)
                r.record_batch_audit(cleanup_root, {"status": "no-go"}, sequence=1)
                self.assertEqual(r.ledger_events()[-1]["cleanup_resolution"], "unknown")
                owned_path.unlink()
                r.record_batch_audit(cleanup_root, {"status": "no-go"}, sequence=1)
                self.assertEqual(r.ledger_events()[-1]["cleanup_resolution"], "unknown")
                owned_path.write_bytes(owned_bytes)
            finally:
                r.BATCH_LEDGER = prior_batch_ledger
                r.READINESS = prior_readiness

            failure_root = parent / "failure-receipt"
            failure_root.mkdir(mode=0o700)
            failure_request = {"expected": {"source_sha256": "b" * 64, "review_sha256": "c" * 64},
                "decision_sha256": "a" * 64, "source_sha256": "b" * 64, "review_sha256": "c" * 64,
                "readiness_sha256": "d" * 64}
            failure_request_path = failure_root / "request-1.json"
            r.write_exclusive(failure_request_path, failure_request)
            failure_receipt_path = failure_root / "controller-receipt-1.json"
            failure_run = subprocess.run([str(binary), "--failure-receipt-contract", "--root", str(failure_root),
                "--batch", fake_batch, "--request", str(failure_request_path), "--receipt", str(failure_receipt_path)],
                cwd=ROOT, capture_output=True, timeout=remaining(), check=False)
            self.assertEqual(failure_run.returncode, 0,
                failure_run.stdout.decode(errors="replace") + failure_run.stderr.decode(errors="replace"))
            failure_receipt = r.checked_json(failure_receipt_path)
            self.assertEqual(failure_receipt["batch_id"], fake_batch)
            self.assertEqual(failure_receipt["source_sha256"], "b" * 64)
            self.assertEqual(failure_receipt["native_activity"], {"launches": None, "key_events": None, "captures": None})
            self.assertEqual(failure_receipt["stage_failure"]["failed_stage"], "launch_attempt_persist")
            self.assertEqual(failure_receipt["stage_failure"]["secondary_diagnostics"][0]["operation"], "file_close")

    def test_strict_native_auditor_rejects_synthetic_session_values(self):
        r = recovery_module()
        consumer = r.child_consumer()
        with tempfile.TemporaryDirectory(prefix="gw09-audit-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            report = consumer.audit_private_session({"synthetic": True}, {"synthetic": True}, root, 1)
            self.assertNotEqual(report.get("status"), "PASS")
            self.assertIn("public-session-schema", report.get("errors", []))

    def test_sequence_two_rejects_malformed_prior_audit_in_swift_gate(self):
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-prior-audit-") as temp:
            root = Path(temp)
            os.chmod(root, 0o700)
            r.write_bytes_exclusive(root / "session-1-audit.json", b'{"outcome":"pass","synthetic":false}\n')
            binary = harness_binary()
            run = subprocess.run([str(binary), "--prior-audit-contract", "--root", str(root), "--batch", "1" * 32,
                                  "--source", "a" * 64, "--review", "b" * 64, "--readiness", "c" * 64],
                                 cwd=ROOT, capture_output=True, timeout=10, check=False)
            self.assertEqual(run.returncode, 0, run.stdout.decode(errors="replace") + run.stderr.decode(errors="replace"))
            self.assertIn(b"malformed-proof-rejected", run.stdout)

    def test_private_route_review_binding_contract_and_path_isolation(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-review-binding-") as temp:
            project = Path(temp).resolve(); project.chmod(0o700)
            phase = project / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            phase.mkdir(mode=0o700, parents=True)
            clear, ready, review = (phase / "09-33-CLEARANCE.json", phase / "09-33-READINESS.json",
                                    phase / "09-33-REVIEW.md")
            legacy_review = phase / "09-30-REVIEW.md"
            clear.write_bytes(b"clearance bytes"); ready.write_bytes(b"readiness bytes")
            review.write_bytes(b"review bytes"); legacy_review.write_bytes(b"old review bytes")
            authority = phase / "09-22-AUTHORITY.json"
            r.write_exclusive(authority, r.PRIVATE_ROUTE_POLICY)
            source = project / "source.c"; source.write_bytes(b"source")
            install_root = project / "build/phase9-private-retroarch"
            install_root.mkdir(mode=0o700, parents=True)
            app = install_root / "install/RetroArch.app/Contents/MacOS/RetroArch"
            app.parent.mkdir(mode=0o700, parents=True); app.write_bytes(b"app")
            install_record = {"schema": "test", "manifest_file_sha256": "f" * 64,
                              "portable_marker_sha256": "p" * 64}
            r.write_exclusive(install_root / "install-record.json", install_record)
            module = project / "build/phase9-regression/genewhip_libretro.dylib"
            fixture = project / "fixtures/independent-game-v2/game.bin"
            module.parent.mkdir(mode=0o700, parents=True); module.write_bytes(b"module")
            fixture.parent.mkdir(mode=0o700, parents=True); fixture.write_bytes(b"fixture")
            binary = project / "controller"; binary.write_bytes(b"controller"); binary.chmod(0o700)
            ledger = project / "batch-ledger.json"
            controller_invocations = []
            original_consumer = r.child_consumer()
            def child_consumer():
                return original_consumer
            route = r.PrivateRouteContext(install_root=install_root, authority_path=authority,
                readiness_path=ready, review_path=review, clearance_path=clear, ledger_path=ledger,
                synthetic=True, controller_runner=lambda *args, **kwargs:
                    controller_invocations.append((args, kwargs)), controller_binary=binary)
            validate_path_set = r.private_route_paths
            def resolve_paths(*, clearance_path=None, readiness_path=None, review_path=None):
                def resolve(value, default):
                    if value is None:
                        return default
                    path = Path(value)
                    return path if path.is_absolute() else project / path
                return (resolve(clearance_path, clear), resolve(readiness_path, ready),
                        resolve(review_path, review))
            def validate_install(_record, *, root, allow_synthetic):
                self.assertEqual(root, install_root); self.assertTrue(allow_synthetic)
                return {"app_executable": str(app), "manifest_sha256": "m" * 64}
            def verify_readiness(_route):
                return {"schema": "genewhip-retroarch-private-readiness.v1",
                        "compiled_harness_sha256": r.digest(binary.read_bytes()),
                        "controller_build_manifest_sha256": "b" * 64}
            with patch.object(r, "ROOT", project), patch.object(r, "PHASE", phase), \
                 patch.object(r, "SOURCES", (source,)), patch.object(r, "child_consumer", side_effect=child_consumer), \
                 patch.object(r, "private_route_paths", side_effect=resolve_paths), \
                 patch.object(r, "private_route_context", side_effect=lambda _route=None: route), \
                 patch.object(r, "validate_private_install", side_effect=validate_install), \
                 patch.object(r, "verify_private_route_readiness", side_effect=verify_readiness), \
                 patch.object(r, "verify_dispatch_clearance", return_value={"status": "conditional-launch-only"}):
                def capture_explicit_paths(selected):
                    return replace(route, clearance_path=selected.clearance_path,
                        readiness_path=selected.readiness_path, review_path=selected.review_path)
                explicit = (clear, ready, review)
                def prepare_readiness(_timeout, selected):
                    self.assertEqual((selected.clearance_path, selected.readiness_path,
                                      selected.review_path), explicit)
                    return {"status": "conditional-launch-only"}
                with patch.object(r, "private_route_context", side_effect=capture_explicit_paths), \
                     patch.object(r, "prepare_successor_readiness", side_effect=prepare_readiness), \
                     redirect_stdout(io.StringIO()):
                    prepared = r.main(["--private-route", "--prepare-readiness", "--clearance-path",
                        clear.relative_to(project).as_posix(), "--readiness-path", ready.relative_to(project).as_posix(),
                        "--review-path", review.relative_to(project).as_posix()])
                self.assertEqual(prepared, 0, "prepare-readiness must pass explicit 09-33 paths through production CLI")
                def verify_successor(readiness_path, clearance_path):
                    self.assertEqual((readiness_path, clearance_path), (ready, clear))
                    return {"status": "conditional-launch-only"}
                with patch.object(r, "private_route_context", side_effect=capture_explicit_paths), \
                     patch.object(r, "verify_successor_readiness", side_effect=verify_successor), \
                     redirect_stdout(io.StringIO()):
                    verified = r.main(["--private-route", "--verify-readiness", "--clearance-path",
                        clear.relative_to(project).as_posix(), "--readiness-path", ready.relative_to(project).as_posix(),
                        "--review-path", review.relative_to(project).as_posix()])
                self.assertEqual(verified, 0, "verify-readiness must pass explicit 09-33 paths through production CLI")
                output = io.StringIO()
                with redirect_stdout(output):
                    prepared_status = r.main(["--private-route", "--prepare-batch", "--clearance-path",
                        clear.relative_to(project).as_posix(), "--readiness-path", ready.relative_to(project).as_posix(),
                        "--review-path", review.relative_to(project).as_posix()])
                self.assertEqual(prepared_status, 0, output.getvalue())
                request_path = Path(json.loads(output.getvalue())["request"])
                request = r.checked_json(request_path)
                expected = request["expected"]
                self.assertEqual(request["schema"], "genewhip-private-route-request.v2")
                self.assertEqual(request["dispatch_clearance_path"], clear.relative_to(project).as_posix())
                self.assertEqual(expected["readiness_path"], ready.relative_to(project).as_posix())
                self.assertEqual(expected["review_path"], review.relative_to(project).as_posix())
                with self.assertRaisesRegex(r.RecoveryError, "outside-phase"):
                    validate_path_set(clearance_path=clear, readiness_path=ready,
                                      review_path=project / "outside-review.md")
                link_review = phase / "linked-review.md"; link_review.symlink_to(review)
                with self.assertRaisesRegex(r.RecoveryError, "path-symlink"):
                    validate_path_set(clearance_path=clear, readiness_path=ready, review_path=link_review)
                with self.assertRaisesRegex(r.RecoveryError, "not-distinct"):
                    validate_path_set(clearance_path=clear, readiness_path=clear, review_path=review)

                def stop_at_reservation(*_args, **_kwargs):
                    raise r.RecoveryError("test-reached-reservation")
                path_args = ["--private-route", "--execute-batch", str(request_path), "--clearance-path",
                    clear.relative_to(project).as_posix(), "--readiness-path", ready.relative_to(project).as_posix(),
                    "--review-path", review.relative_to(project).as_posix()]
                with patch.object(r, "validate_route_reservation", side_effect=stop_at_reservation) as reservation:
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        result = r.main(path_args)
                    self.assertNotEqual(result, 0)
                    self.assertIn("test-reached-reservation", err.getvalue())
                    reservation.assert_called_once()

                mismatched = dict(expected, review_sha256="0" * 64)
                r.write_replace(request_path, {**request, "expected": mismatched,
                    "decision": r.PRIVATE_ROUTE_POLICY | mismatched})
                with patch.object(r, "validate_route_reservation", side_effect=stop_at_reservation) as reservation:
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        result = r.main(path_args)
                    self.assertNotEqual(result, 0)
                    self.assertIn("private-route-review-digest-mismatch", err.getvalue())
                    reservation.assert_not_called()

                r.write_replace(request_path, request)
                review.write_bytes(b"review drift")
                with patch.object(r, "validate_route_reservation", side_effect=stop_at_reservation) as reservation:
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        result = r.main(path_args)
                    self.assertNotEqual(result, 0)
                    self.assertIn("private-route-review-digest-mismatch", err.getvalue())
                    reservation.assert_not_called()
                self.assertEqual(legacy_review.read_bytes(), b"old review bytes")

                # Explicit substitution is rejected while the request still names 09-33 paths.
                review.write_bytes(b"review bytes")
                r.write_replace(request_path, request)
                substituted_args = [*path_args[:-1], legacy_review.relative_to(project).as_posix()]
                substituted_route = replace(route, review_path=legacy_review)
                err = io.StringIO()
                with patch.object(r, "private_route_context", side_effect=lambda _route=None: substituted_route), \
                     redirect_stdout(io.StringIO()), redirect_stderr(err):
                    result = r.main(substituted_args)
                self.assertNotEqual(result, 0)
                self.assertIn("private-route-request-paths-mismatch", err.getvalue())
                missing_review = phase / "09-33-MISSING-REVIEW.md"
                missing_route = replace(route, review_path=missing_review)
                missing_request = dict(request)
                missing_expected = dict(request["expected"], review_path=missing_review.relative_to(project).as_posix())
                missing_request["expected"] = missing_expected
                missing_request["decision"] = r.PRIVATE_ROUTE_POLICY | missing_expected
                r.write_replace(request_path, missing_request)
                with patch.object(r, "private_route_context", side_effect=lambda _route=None: missing_route), \
                     patch.object(r, "private_route_paths", side_effect=resolve_paths), \
                     patch.object(r, "validate_route_reservation", side_effect=stop_at_reservation) as reservation:
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        result = r.main(["--private-route", "--execute-batch", str(request_path),
                            "--clearance-path", clear.relative_to(project).as_posix(), "--readiness-path",
                            ready.relative_to(project).as_posix(), "--review-path",
                            missing_review.relative_to(project).as_posix()])
                    self.assertNotEqual(result, 0)
                    self.assertIn("No such file", err.getvalue())
                    reservation.assert_not_called()
                r.write_replace(request_path, request)
                self.assertEqual(controller_invocations, [], "all synthetic rejection paths stay outside controller entry")

                # Audit consumes the same immutable paths and rejects a substituted review
                # before inspecting any receipt or entering a frontend/native adapter.
                with patch.object(r, "private_route_context", side_effect=lambda _route=None: route), \
                     patch.object(r, "private_route_paths", side_effect=resolve_paths):
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        result = r.main(["--private-route", "--audit-batch", str(request_path.parent),
                            "--clearance-path", clear.relative_to(project).as_posix(), "--readiness-path",
                            ready.relative_to(project).as_posix(), "--review-path", review.relative_to(project).as_posix()])
                    self.assertNotEqual(result, 0)
                    self.assertIn("controller-receipt-1.json", err.getvalue(),
                                  "matching paths must pass before receipt-dependent audit")
                    substituted_route = replace(route, review_path=legacy_review)
                    with patch.object(r, "private_route_context",
                                      side_effect=lambda _route=None: substituted_route):
                        err = io.StringIO()
                        with redirect_stdout(io.StringIO()), redirect_stderr(err):
                            result = r.main(["--private-route", "--audit-batch", str(request_path.parent),
                                "--clearance-path", clear.relative_to(project).as_posix(), "--readiness-path",
                                ready.relative_to(project).as_posix(), "--review-path",
                                legacy_review.relative_to(project).as_posix()])
                        self.assertNotEqual(result, 0)
                        self.assertIn("private-route-request-paths-mismatch", err.getvalue())

                observed_routes = []
                def fake_audit(_root, selected_route):
                    observed_routes.append(selected_route)
                    return {"status": "pass", "acceptance_eligible": True}
                def fake_integrate(_root, selected_route):
                    observed_routes.append(selected_route)
                    return {"status": "pass", "acceptance_eligible": True}
                with patch.object(r, "private_route_context", side_effect=lambda _route=None: route), \
                     patch.object(r, "private_route_paths", side_effect=resolve_paths), \
                     patch.object(r, "audit_private_route_batch", side_effect=fake_audit), \
                     patch.object(r, "integrate_private_route_desktop", side_effect=fake_integrate), \
                     redirect_stdout(io.StringIO()):
                    self.assertEqual(r.main(["--private-route", "--integrate-desktop", str(request_path.parent),
                        "--clearance-path", clear.relative_to(project).as_posix(), "--readiness-path",
                        ready.relative_to(project).as_posix(), "--review-path", review.relative_to(project).as_posix()]), 0)
                    self.assertEqual(len(observed_routes), 2)
                    self.assertTrue(all(item.review_path == review and item.readiness_path == ready and
                                        item.clearance_path == clear for item in observed_routes))
                acceptance_routes = []
                with patch.object(r, "private_route_context", side_effect=lambda _route=None: route), \
                     patch.object(r, "private_route_paths", side_effect=resolve_paths), \
                     patch.object(r, "verify_private_route_acceptance", side_effect=lambda **kwargs:
                         (acceptance_routes.append(kwargs["route"]) or {"status": "pass"})), \
                     redirect_stdout(io.StringIO()):
                    self.assertEqual(r.main(["--private-route", "--verify-acceptance", "--clearance-path",
                        clear.relative_to(project).as_posix(), "--readiness-path", ready.relative_to(project).as_posix(),
                        "--review-path", review.relative_to(project).as_posix()]), 0)
                    self.assertEqual(acceptance_routes, [route])

                # Legacy v1 compares the current consolidated review directly, without aliasing
                # readiness's distinct code_review_sha256 member.
                legacy_route = replace(route, readiness_path=project / "legacy-readiness.json",
                    review_path=legacy_review, clearance_path=r.PRIVATE_DISPATCH_CLEARANCE)
                legacy_route.readiness_path.write_bytes(b"legacy readiness bytes")
                request["schema"] = "genewhip-private-route-request.v1"
                request.pop("dispatch_clearance_path", None); request.pop("dispatch_clearance_sha256", None)
                request.pop("runtime_dispatch", None)
                request["expected"]["review_sha256"] = r.digest(legacy_review.read_bytes())
                request["expected"]["readiness_sha256"] = r.digest(legacy_route.readiness_path.read_bytes())
                request["expected"].pop("readiness_path", None); request["expected"].pop("review_path", None)
                request["decision"] = r.PRIVATE_ROUTE_POLICY | request["expected"]
                r.write_replace(request_path, request)
                with patch.object(r, "private_route_context", side_effect=lambda _route=None: legacy_route), \
                     patch.object(r, "private_route_paths", side_effect=lambda **_kwargs:
                         (r.PRIVATE_DISPATCH_CLEARANCE, ready, legacy_review)), \
                     patch.object(r, "validate_route_reservation", side_effect=stop_at_reservation) as reservation:
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        result = r.main(["--private-route", "--execute-batch", str(request_path)])
                    self.assertNotEqual(result, 0)
                    self.assertIn("test-reached-reservation", err.getvalue())
                    reservation.assert_called_once()

    def test_private_consumer_predispatch_input_verifier_is_exact_and_read_only(self):
        from unittest.mock import patch
        r = recovery_module()
        with tempfile.TemporaryDirectory(prefix="gw09-consumer-predispatch-") as temp, \
             tempfile.TemporaryDirectory(prefix=".09-36-evidence-", dir=r.PHASE) as evidence_temp:
            project = Path(temp).resolve(); project.chmod(0o700)
            install = project / "build/phase9-private-retroarch"
            batch_id = "238cbb7650404ffa973651c7745ab033"
            actual_result = json.loads((r.PHASE / "09-34-RESULT.json").read_bytes())
            actual_batches = json.loads((r.PHASE / "09-34-BATCHES.json").read_bytes())
            actual_attempt = actual_batches["batches"][0]["execute_attempt"]
            actual_trace = r.PRIVATE_CONSUMER_PREDISPATCH_TRACE.read_bytes()
            archive_root = project / "source-archive-copy"
            archive_root.mkdir(mode=0o700)
            archive_source_dir = ROOT / "build/phase9-source-archive" / actual_result["source"]["source_set_id"]
            archive_copy_dir = archive_root / "build/phase9-source-archive" / actual_result["source"]["source_set_id"]
            archive_copy_dir.parent.mkdir(mode=0o700, parents=True)
            shutil.copytree(archive_source_dir, archive_copy_dir)
            batch = install / "batches" / batch_id
            install_source = project / "source/RetroArch.app/Contents/MacOS/RetroArch"
            install_source.parent.mkdir(mode=0o700, parents=True)
            install_source.write_bytes(b"synthetic app"); install_source.chmod(0o700)
            (install_source.parent.parent / "Resources").mkdir(mode=0o700)
            (install_source.parent.parent / "Resources/NOTICE").write_bytes(b"synthetic notice\n")
            install.parent.mkdir(mode=0o700, parents=True)
            install_record = r.prepare_private_install(install_source.parents[2], install, synthetic=True)
            r.write_exclusive(install / "install-record.json", install_record)
            module = project / "build/phase9-regression/genewhip_libretro.dylib"
            fixture = project / "fixtures/independent-game-v2/game.bin"
            module.parent.mkdir(mode=0o700, parents=True); module.write_bytes(b"synthetic module")
            fixture.parent.mkdir(mode=0o700, parents=True); fixture.write_bytes(b"synthetic fixture")
            (install / "batches").mkdir(mode=0o700)
            for directory in (batch, *(batch / name for name in (
                    "claims", "config", "home", "overrides", "remaps", "autoconfig", "savefiles", "states",
                    "system", "screenshots", "cache", "playlists", "recordings", "cheats", "history",
                    "core-options", "logs"))):
                directory.mkdir(mode=0o700, parents=True)
            authority = project / "authority.json"; r.write_exclusive(authority, r.PRIVATE_ROUTE_POLICY)
            readiness = Path(evidence_temp) / "readiness.json"; readiness.write_bytes(b"readiness bytes\n")
            review = Path(evidence_temp) / "review.md"; review.write_bytes(b"review bytes\n")
            clearance = Path(evidence_temp) / "clearance.json"; r.write_exclusive(clearance, {"synthetic": True})
            ledger = project / "batch-ledger.json"
            route = r.PrivateRouteContext(install_root=install, authority_path=authority,
                readiness_path=readiness, review_path=review, clearance_path=clearance, ledger_path=ledger,
                synthetic=True, controller_runner=lambda *_a, **_k: None)
            token = "a" * 32
            lease = {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                     "token": token, "state": "held"}
            lease_sha = r.digest((json.dumps(lease, sort_keys=True) + "\n").encode())
            config_raw = r.child_consumer().private_config_bytes(batch)
            r.write_bytes_exclusive(batch / "retroarch.cfg", config_raw)
            install_validated = r.validate_private_install(install_record, root=install, allow_synthetic=True)
            expected = {"app_sha256": r.digest(install_source.read_bytes()),
                "module_sha256": r.digest(module.read_bytes()), "fixture_sha256": r.digest(fixture.read_bytes()),
                "config_sha256": r.digest(config_raw), "install_manifest_sha256": install_validated["manifest_sha256"],
                "install_manifest_file_sha256": install_record["manifest_file_sha256"],
                "reservation_sha256": lease_sha, "authority_sha256": r.digest(authority.read_bytes()),
                "review_sha256": r.digest((r.PHASE / "09-35-REVIEW.md").read_bytes()),
                "readiness_sha256": r.digest((r.PHASE / "09-35-READINESS.json").read_bytes()),
                "portable_marker_sha256": install_record["portable_marker_sha256"],
                "source_sha256": actual_result["source"]["source_sha256"],
                "readiness_path": (r.PHASE / "09-35-READINESS.json").relative_to(r.ROOT).as_posix(),
                "review_path": (r.PHASE / "09-35-REVIEW.md").relative_to(r.ROOT).as_posix()}
            request = {"schema": "genewhip-private-route-request.v2", "policy": "D-22", "batch_id": batch_id,
                "sequence": 1, "first_audit_sha256": None, "private_root": str(batch),
                "config": str(batch / "retroarch.cfg"), "app": install_validated["app_executable"],
                "module": module.as_posix(), "fixture": fixture.as_posix(), "claim_root": str(batch / "claims"),
                "reservation_root": str(install), "reservation_owner": batch_id, "reservation_token": token,
                "authority": r.PRIVATE_ROUTE_POLICY, "decision": r.PRIVATE_ROUTE_POLICY | expected,
                "expected": expected, "dispatch_clearance_path": (r.PHASE / "09-35-CLEARANCE.json").relative_to(r.ROOT).as_posix(),
                "dispatch_clearance_sha256": r.digest((r.PHASE / "09-35-CLEARANCE.json").read_bytes()),
                "runtime_dispatch": ["prelaunch", "runtime", "action-refresh"]}
            request_raw = (json.dumps(request, sort_keys=True, indent=2) + "\n").encode()
            request_sha = r.digest(request_raw)
            r.write_bytes_exclusive(batch / "request-1.json", request_raw)
            claim = {"schema": "private-route-claim.v1", "batch_id": batch_id, "sequence": 1,
                     "state": "available", "synthetic": True}
            claim_raw = (json.dumps(claim, sort_keys=True, indent=2) + "\n").encode()
            r.write_bytes_exclusive(batch / "claims/claim-1.json", claim_raw)
            reservation = {**lease, "sha256": lease_sha}
            r.write_bytes_exclusive(install / "route-reservation.json",
                (json.dumps(lease, sort_keys=True) + "\n").encode())
            event = {"event": "prepared", "batch_id": batch_id, "status": "pending",
                     "result_sha256": request_sha, "launch_state": "not_invoked"}
            ledger = project / "batch-ledger.json"
            r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": [event]})
            result = {"schema": "genewhip-phase9-plan34-result.v1", "status": "no-go-before-controller-dispatch",
                "acceptance_eligible": False,
                "source": actual_result["source"],
                "preparation": {"batch_id": batch_id, "request_sha256": request_sha},
                "execution": {"error": "KeyError:compiled_harness_sha256", "controller_dispatch": "not-reached",
                    "permission_gate": "not-reached", "process_status_query": "not-performed",
                    "transcript_sha256": r.digest(actual_trace)},
                "reservation": {"state": "held-unresolved"}, "claim_state": "available"}
            self.assertNotIn("batch_id", result)
            self.assertEqual(result["preparation"]["batch_id"], batch_id)
            batch_record = {"batch_id": batch_id, "request_sha256": request_sha,
                "controller_dispatch": "not-reached", "cleanup": {"status": "unresolved"},
                "execute_attempt": actual_attempt, "pinned_artifacts": {
                    "app_sha256": expected["app_sha256"], "module_sha256": expected["module_sha256"],
                    "fixture_sha256": expected["fixture_sha256"], "config_sha256": expected["config_sha256"],
                    "install_manifest_sha256": expected["install_manifest_sha256"],
                    "install_manifest_file_sha256": expected["install_manifest_file_sha256"]},
                "claim": {"sequence": 1, "state": "available", "sha256": r.digest(claim_raw)},
                "reservation": {"owner_matches_batch": True, "state": "held-unresolved",
                    "sha256": lease_sha, "token_sha256": r.digest(token.encode())}}
            batches = {"schema": "genewhip-phase9-plan34-batches.v1",
                "native_hold": "preserved-until-complete-accepted-conjunction", "batches": [batch_record]}
            result_path, batches_path, trace_path = Path(evidence_temp) / "result.json", Path(evidence_temp) / "batches.json", Path(evidence_temp) / "trace.txt"
            result_path.write_text(json.dumps(result, sort_keys=True) + "\n")
            batches_path.write_text(json.dumps(batches, sort_keys=True) + "\n")
            trace_path.write_bytes(actual_trace)
            result_sha, batches_sha, trace_sha = (r.digest(path.read_bytes()) for path in
                (result_path, batches_path, trace_path))
            with patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RESULT", result_path), \
                 patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_BATCHES", batches_path), \
                 patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_TRACE", trace_path), \
                 patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RESULT_SHA256", result_sha), \
                 patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_BATCHES_SHA256", batches_sha), \
                 patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_TRACE_SHA256", trace_sha), \
                 patch.object(r, "PRIVATE_CONSUMER_SOURCE_ARCHIVE_ROOT", archive_root), \
                 patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID", batch_id), \
                 patch.object(r, "verify_dispatch_clearance", return_value={"status": "conditional-launch-only"}), \
                 patch.object(r, "private_route_context", return_value=route):
                request_value = r.checked_json(batch / "request-1.json")
                self.assertEqual(route.authority_path, authority)
                self.assertEqual(request_value["expected"]["authority_sha256"],
                    r.digest(r.read_source(route.authority_path)))
                self.assertEqual(request_value["dispatch_clearance_path"],
                    (r.PHASE / "09-35-CLEARANCE.json").relative_to(r.ROOT).as_posix())
                self.assertNotEqual(request_value["expected"]["readiness_path"],
                    r.private_route_relative_path(route.readiness_path))
                self.assertFalse(r.private_route_request_paths_match(request_value, route))
                self.assertTrue(r.private_route_request_discriminator_valid(request_value, root=batch,
                    authenticate_clearance=False))
                before = {p: p.read_bytes() for p in (result_path, batches_path, trace_path,
                    batch / "request-1.json", batch / "claims/claim-1.json", batch / "retroarch.cfg",
                    install / "route-reservation.json", ledger)}
                facts = r.verify_private_consumer_predispatch_inputs(batch, route)
                self.assertEqual(facts["status"], "reconciliable-no-dispatch")
                self.assertEqual(facts["reservation_token_sha256"], r.digest(token.encode()))
                self.assertEqual(before, {p: p.read_bytes() for p in before})
                request_file, claim_file, config_file = batch / "request-1.json", batch / "claims/claim-1.json", batch / "retroarch.cfg"
                original_request, original_claim, original_config = (request_file.read_bytes(), claim_file.read_bytes(),
                    config_file.read_bytes())
                request_value["expected"]["module_sha256"] = "0" * 64
                r.write_replace(request_file, request_value)
                with self.assertRaisesRegex(r.RecoveryError, "request-claim-join"):
                    r.verify_private_consumer_predispatch_inputs(batch, route)
                request_file.write_bytes(original_request)
                claim_value = r.checked_json(claim_file); claim_value["state"] = "consumed"
                r.write_replace(claim_file, claim_value)
                with self.assertRaisesRegex(r.RecoveryError, "request-claim-join"):
                    r.verify_private_consumer_predispatch_inputs(batch, route)
                claim_file.write_bytes(original_claim)
                config_file.write_bytes(b"config mutation")
                with self.assertRaisesRegex(r.RecoveryError, "config-drift"):
                    r.verify_private_consumer_predispatch_inputs(batch, route)
                config_file.write_bytes(original_config)
                extra = batch / "unexpected.json"; r.write_bytes_exclusive(extra, b"x")
                with self.assertRaisesRegex(r.RecoveryError, "inventory"):
                    r.verify_private_consumer_predispatch_inputs(batch, route)
                extra.unlink()
                duplicate = b'{"schema":"duplicate","schema":"duplicate"}\n'
                request_file.write_bytes(duplicate)
                with self.assertRaises((r.RecoveryError, ValueError)):
                    r.verify_private_consumer_predispatch_inputs(batch, route)
                request_file.write_bytes(original_request)
                original_batch = batch.with_name(batch.name + "-held")
                batch.rename(original_batch); batch.symlink_to(original_batch, target_is_directory=True)
                try:
                    with self.assertRaises(r.RecoveryError):
                        r.verify_private_consumer_predispatch_inputs(batch, route)
                finally:
                    batch.unlink(); original_batch.rename(batch)
                archived_source = archive_copy_dir / "scripts/evidence/retroarch_recovery.py"
                archived_source_raw = archived_source.read_bytes()
                archived_source.write_bytes(archived_source_raw + b"\n# tampered\n")
                with self.assertRaisesRegex(r.RecoveryError, "archive-byte-drift"):
                    r.verify_private_consumer_predispatch_inputs(batch, route)
                archived_source.write_bytes(archived_source_raw)
                with patch.object(r, "private_route_paths", return_value=(route.clearance_path,
                        route.readiness_path, route.review_path)), \
                     redirect_stdout(io.StringIO()):
                    cli_result = r.main(["--private-route", "--verify-consumer-predispatch-inputs", str(batch)])
                self.assertEqual(cli_result, 0)
                link = project / "batch-link"; link.symlink_to(batch, target_is_directory=True)
                self.assertEqual(r.private_route_cli_path(link), link)
                with self.assertRaisesRegex(r.RecoveryError, "outside-project"):
                    r.private_route_cli_path(os.path.relpath(batch, ROOT))
                cli_verify_spy = unittest.mock.Mock()
                with patch.object(r, "private_route_paths", return_value=(route.clearance_path,
                        route.readiness_path, route.review_path)), patch.object(r, "verify_private_consumer_predispatch_inputs",
                        cli_verify_spy), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    rejected = r.main(["--private-route", "--verify-consumer-predispatch-inputs",
                        os.path.relpath(batch, ROOT)])
                self.assertEqual(rejected, 2)
                cli_verify_spy.assert_not_called()
                original_trace = trace_path.read_bytes()
                trace_path.write_text("changed trace\n")
                with self.assertRaisesRegex(r.RecoveryError, "immutable-evidence-drift"):
                    r.verify_private_consumer_predispatch_inputs(batch, route)
                trace_path.write_bytes(original_trace)
                output = Path(evidence_temp) / "reconciliation.json"
                # A record-write failure must occur before exact lease unlink so
                # the held reservation remains attributable and retryable.
                failure_output = Path(evidence_temp) / "record-write-failure.json"
                original_ledger_bytes = ledger.read_bytes()
                original_lease_bytes = (install / "route-reservation.json").read_bytes()
                real_write_exclusive = r.write_exclusive
                output_write_attempts = 0
                def fail_final_record_once(path, value, **kwargs):
                    nonlocal output_write_attempts
                    if Path(path) == failure_output and output_write_attempts == 0:
                        output_write_attempts += 1
                        raise OSError("injected reconciliation record write failure")
                    return real_write_exclusive(path, value, **kwargs)
                with patch.object(r, "verify_private_route_readiness", return_value={}), \
                     patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", failure_output), \
                     patch.object(r, "write_exclusive", side_effect=fail_final_record_once):
                    write_failed = r.reconcile_private_consumer_predispatch_reservation(batch, route)
                self.assertEqual(write_failed["status"], "held-unresolved")
                self.assertEqual((install / "route-reservation.json").read_bytes(), original_lease_bytes)
                self.assertEqual(r.checked_json(failure_output)["status"], "held-unresolved")
                failure_output.unlink()
                r.write_replace(ledger, json.loads(original_ledger_bytes))
                r.write_replace(install / "route-reservation.json", lease)
                original_lease_bytes = (install / "route-reservation.json").read_bytes()
                fault_output = Path(evidence_temp) / "unlink-failure.json"
                real_release_for_fault = r._release_route_reservation_fd
                release_faults = 0
                def fail_release_once(*args, **kwargs):
                    nonlocal release_faults
                    if release_faults == 0:
                        release_faults += 1
                        raise OSError("injected exact lease unlink failure")
                    return real_release_for_fault(*args, **kwargs)
                with patch.object(r, "verify_private_route_readiness", return_value={}), \
                     patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", fault_output), \
                     patch.object(r, "_release_route_reservation_fd", side_effect=fail_release_once):
                    release_failed = r.reconcile_private_consumer_predispatch_reservation(batch, route)
                self.assertEqual(release_failed["status"], "held-unresolved")
                self.assertEqual(r.checked_json(fault_output)["status"], "release-pending")
                self.assertEqual((install / "route-reservation.json").read_bytes(), original_lease_bytes)
                with patch.object(r, "verify_private_route_readiness", return_value={}), \
                     patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", fault_output):
                    release_retry = r.reconcile_private_consumer_predispatch_reservation(batch, route)
                self.assertEqual(release_retry["status"], "reconciled-released", release_retry)
                self.assertFalse((install / "route-reservation.json").exists())
                fault_output.unlink()
                r.write_replace(ledger, json.loads(original_ledger_bytes))
                r.write_replace(install / "route-reservation.json", lease)
                promotion_output = Path(evidence_temp) / "promotion-failure.json"
                real_write_replace = r.write_replace
                promotion_faults = 0
                def fail_final_promotion_once(path, value, **kwargs):
                    nonlocal promotion_faults
                    if Path(path) == promotion_output and value.get("status") == "reconciled-released" and \
                       promotion_faults == 0:
                        promotion_faults += 1
                        raise OSError("injected final record promotion failure")
                    return real_write_replace(path, value, **kwargs)
                with patch.object(r, "verify_private_route_readiness", return_value={}), \
                     patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", promotion_output), \
                     patch.object(r, "write_replace", side_effect=fail_final_promotion_once):
                    promotion_failed = r.reconcile_private_consumer_predispatch_reservation(batch, route)
                self.assertEqual(promotion_failed["status"], "held-unresolved")
                self.assertEqual(r.checked_json(promotion_output)["status"], "release-pending")
                self.assertFalse((install / "route-reservation.json").exists())
                self.assertEqual(r.verify_private_consumer_predispatch_reconciliation(promotion_output, route)["status"],
                                 "reconciled-released")
                promotion_output.unlink()
                r.write_replace(ledger, json.loads(original_ledger_bytes))
                r.write_replace(install / "route-reservation.json", lease)
                with patch.object(r, "verify_private_route_readiness", return_value={}), \
                     patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", output), \
                     patch.object(r, "private_route_paths", return_value=(route.clearance_path,
                        route.readiness_path, route.review_path)), redirect_stdout(io.StringIO()) as cli_out:
                    cli_result = r.main(["--private-route", "--reconcile-consumer-predispatch-reservation",
                                         str(batch)])
                    record = json.loads(cli_out.getvalue())
                self.assertEqual(cli_result, 0)
                self.assertEqual(record["status"], "reconciled-released", record)
                self.assertNotIn(token, json.dumps(record))
                self.assertFalse((install / "route-reservation.json").exists())
                with patch.object(r, "private_route_paths", return_value=(route.clearance_path,
                        route.readiness_path, route.review_path)), redirect_stdout(io.StringIO()) as verify_out:
                    verify_cli = r.main(["--private-route", "--verify-consumer-predispatch-reconciliation",
                        output.relative_to(r.ROOT).as_posix()])
                    verified = json.loads(verify_out.getvalue())
                self.assertEqual(verify_cli, 0)
                self.assertEqual(verified["status"], "reconciled-released")

                # Repeat from the exact prepared state and replace the lease after
                # final proof but before descriptor-relative release.
                r.write_replace(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": [event]})
                r.write_bytes_exclusive(install / "route-reservation.json",
                    (json.dumps(lease, sort_keys=True) + "\n").encode())
                output.unlink()
                foreign = {"schema": "genewhip-private-route-reservation.v1", "owner": "9" * 32,
                           "token": "8" * 32, "state": "held"}
                original_release = r._release_route_reservation_fd
                def replace_before_unlink(install_fd, owner, selected_token, **kwargs):
                    r.write_replace(install / "route-reservation.json", foreign)
                    return original_release(install_fd, owner, selected_token, **kwargs)
                with patch.object(r, "verify_private_route_readiness", return_value={}), \
                     patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", output), \
                     patch.object(r, "_release_route_reservation_fd", side_effect=replace_before_unlink):
                    held = r.reconcile_private_consumer_predispatch_reservation(batch, route)
                self.assertEqual(held["status"], "held-unresolved")
                self.assertEqual(r.checked_json(install / "route-reservation.json"), foreign)
                self.assertNotIn(token, json.dumps(held))

                # A ledger replacement in the final check/release window must
                # leave the exact lease held for later attribution.
                r.write_replace(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": [event]})
                r.write_replace(install / "route-reservation.json", lease)
                output.unlink()
                original_inputs = r._private_consumer_predispatch_inputs_from_fds
                rechecks = 0
                def replace_ledger_during_final_check(*args, **kwargs):
                    nonlocal rechecks
                    value = original_inputs(*args, **kwargs)
                    rechecks += 1
                    if rechecks == 2:
                        changed_events = r.private_batch_ledger_events(ledger)
                        changed_events.append({"event": "unexpected", "batch_id": batch_id})
                        r.write_replace(ledger, {"schema": "phase9-private-route-batch-ledger.v1",
                                                 "events": changed_events})
                    return value
                with patch.object(r, "verify_private_route_readiness", return_value={}), \
                     patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", output), \
                     patch.object(r, "_private_consumer_predispatch_inputs_from_fds",
                                  side_effect=replace_ledger_during_final_check):
                    ledger_held = r.reconcile_private_consumer_predispatch_reservation(batch, route)
                self.assertEqual(ledger_held["status"], "held-unresolved")
                self.assertEqual(r.checked_json(install / "route-reservation.json"), lease)
                self.assertNotIn(token, json.dumps(ledger_held))

    def test_private_consumer_chained_repair_prepare_and_execute_tracer(self):
        from unittest.mock import patch
        r = recovery_module()
        # Independently authenticate the exact original e4 current-absence cleanup.
        production_events = r.private_batch_ledger_events(r.PRIVATE_BATCH_LEDGER)
        e4_event = next(event for event in production_events if event.get("batch_id") ==
                        "e4eaa12bc24141f19eec5d96c76324ed")
        e4_cleanup = r.private_audited_predecessor_cleanup(e4_event, r.PrivateRouteContext())
        with tempfile.TemporaryDirectory(prefix="gw09-consumer-chain-") as temp, \
             tempfile.TemporaryDirectory(prefix=".09-36-chain-", dir=r.PHASE) as evidence_dir:
            project = Path(temp).resolve(); project.chmod(0o700)
            evidence = Path(evidence_dir)
            install_source = project / "source/RetroArch.app/Contents/MacOS/RetroArch"
            install_source.parent.mkdir(mode=0o700, parents=True)
            install_source.write_bytes(b"synthetic app"); install_source.chmod(0o700)
            (install_source.parent.parent / "Resources").mkdir(mode=0o700)
            (install_source.parent.parent / "Resources/NOTICE").write_bytes(b"synthetic notice\n")
            install = project / "build/phase9-private-retroarch"
            install.parent.mkdir(mode=0o700, parents=True)
            install_record = r.prepare_private_install(install_source.parents[2], install, synthetic=True)
            r.write_exclusive(install / "install-record.json", install_record)
            module = project / "build/phase9-regression/genewhip_libretro.dylib"
            fixture = project / "fixtures/independent-game-v2/game.bin"
            module.parent.mkdir(mode=0o700, parents=True); module.write_bytes(b"synthetic module")
            fixture.parent.mkdir(mode=0o700, parents=True); fixture.write_bytes(b"synthetic fixture")
            controller = project / "controller"; controller.write_bytes(b"synthetic controller"); controller.chmod(0o700)
            authority = evidence / "authority.json"; r.write_exclusive(authority, r.PRIVATE_ROUTE_POLICY)
            clearance = evidence / "clearance.json"; r.write_exclusive(clearance, {"synthetic": True})
            readiness_path = evidence / "readiness.json"; readiness_path.write_bytes(b"readiness bytes\n")
            review = evidence / "review.md"; review.write_bytes(b"review bytes\n")
            ledger = project / "batch-ledger.json"
            route = r.PrivateRouteContext(install_root=install, authority_path=authority,
                readiness_path=readiness_path, review_path=review, clearance_path=clearance,
                ledger_path=ledger, synthetic=True, controller_runner=lambda *_a, **_k: None,
                controller_binary=controller)
            successor = {"schema": "phase9-private-dispatch-readiness.v1",
                "status": "conditional-launch-only", "acceptance_eligible": False, "native_activity": "none",
                "permissions": "not-queried", "owned_child": "not-launched", "window": "not-observed",
                "focus": "unknown", "runtime": {"dispatch": "not-observed", "child": "not-observed",
                    "window": "not-observed"}, "controller_sha256": r.digest(controller.read_bytes()),
                "build_manifest_sha256": "a" * 64, "transcript_sha256": "f" * 64}
            predecessor = e4_event
            facts31 = {"result_sha256":"8"*64,"batches_sha256":"9"*64,"request_sha256":"1"*64,
                "claim_sha256":"2"*64,"ledger_event_sha256":"3"*64,"reservation_sha256":"4"*64,
                "reservation_token_sha256":"5"*64,"source_sha256":"d"*64}
            prep31 = {"event": "prepared", "batch_id": r.PRIVATE_PREDISPATCH_BATCH_ID,
                "status": "pending", "source_sha256": "d" * 64, "result_sha256": facts31["request_sha256"],
                "launch_state": "not_invoked"}
            rec31 = {"event": "predispatch-reconciled", "batch_id": r.PRIVATE_PREDISPATCH_BATCH_ID,
                "status": "no-go", "outcome": "no-go", "launch_state": "not_invoked",
                "controller_dispatch": "not-reached", "acceptance_eligible": False,
                "evidence_sha256": r.digest(json.dumps(facts31, sort_keys=True, separators=(",", ":")).encode())}
            prep34 = {"event": "prepared", "batch_id": r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
                "status": "pending", "source_sha256": "e" * 64, "result_sha256": "3" * 64,
                "launch_state": "not_invoked"}
            facts34 = {"source_archive_sha256": "4" * 64, "source_commit": "5" * 40,
                "source_set_id": "6" * 64}
            rec34 = {"event": "predispatch-reconciled", "batch_id": r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
                "status": "no-go", "outcome": "no-go", "launch_state": "not_invoked",
                "controller_dispatch": "not-reached", "acceptance_eligible": False,
                "evidence_sha256": "7" * 64}
            events = [predecessor, prep31, rec31, prep34, rec34]
            r.write_exclusive(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": events})
            rec31_path = evidence / "09-33-RECONCILIATION.json"
            rec34_path = evidence / "09-37-RECONCILIATION.json"
            r.write_exclusive(rec31_path, {"schema": "phase9-private-predispatch-reconciliation.v1",
                "batch_id": r.PRIVATE_PREDISPATCH_BATCH_ID, "status": "reconciled-released",
                "outcome": "no-go", "acceptance_eligible": False, "native_hold": "preserved",
                "controller_dispatch": "not-reached", "historical_terminal": "unknown",
                "historical_reap": "unknown", "claim_state": "available",
                "reservation": "released-exact-owned-lease", **facts31})
            r.write_exclusive(rec34_path, {"schema": "phase9-private-consumer-predispatch-reconciliation.v1",
                "batch_id": r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID, "status": "reconciled-released",
                "outcome": "no-go", "acceptance_eligible": False, "native_hold": "preserved",
                "controller_dispatch": "not-reached", "historical_terminal": "unknown",
                "historical_reap": "unknown", "claim_state": "available",
                "reservation": "released-exact-owned-lease", **facts34})
            path31, path34 = rec31_path.relative_to(r.ROOT).as_posix(), rec34_path.relative_to(r.ROOT).as_posix()
            sha31, sha34 = r.digest(rec31_path.read_bytes()), r.digest(rec34_path.read_bytes())
            current_source = r.digest(json.dumps(r.source_digests(), sort_keys=True).encode())
            review_sha, readiness_sha = r.digest(review.read_bytes()), r.digest(readiness_path.read_bytes())
            repair = {"schema": "phase9-private-route-repair.v3", "predecessor_batch_id": predecessor["batch_id"],
                "predecessor_result_sha256": predecessor["result_sha256"],
                "predecessor_cleanup_sha256": predecessor["cleanup_evidence_sha256"],
                "predecessor_cleanup_resolution": predecessor["cleanup_resolution"],
                "failure_class": predecessor["failure_class"],
                "source_before_sha256": predecessor["source_sha256"], "source_after_sha256": current_source,
                "correction_summary": "Correct the exact successor consumer readiness schema.",
                "review_sha256": review_sha, "readiness_sha256": readiness_sha,
                "contract_sha256": "f" * 64,
                "predispatch_batch_id": r.PRIVATE_PREDISPATCH_BATCH_ID,
                "predispatch_prepared_event_sha256": r.digest(json.dumps(prep31, sort_keys=True,
                    separators=(",", ":")).encode()),
                "predispatch_reconciliation_event_sha256": r.digest(json.dumps(rec31, sort_keys=True,
                    separators=(",", ":")).encode()), "predispatch_reconciliation_path": path31,
                "predispatch_reconciliation_sha256": sha31,
                "consumer_predispatch_batch_id": r.PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
                "consumer_predispatch_prepared_event_sha256": r.digest(json.dumps(prep34, sort_keys=True,
                    separators=(",", ":")).encode()),
                "consumer_predispatch_reconciliation_event_sha256": r.digest(json.dumps(rec34, sort_keys=True,
                    separators=(",", ":")).encode()), "consumer_predispatch_reconciliation_path": path34,
                "consumer_predispatch_reconciliation_sha256": sha34,
                "consumer_predispatch_source_archive_sha256": facts34["source_archive_sha256"],
                "consumer_predispatch_source_commit": facts34["source_commit"],
                "consumer_predispatch_source_set_id": facts34["source_set_id"]}
            repair_path = evidence / "09-36-REPAIR.json"; r.write_exclusive(repair_path, repair)
            prep_calls, execute_calls = [], []
            def verify34(path, selected, *, new_reservation=None):
                self.assertEqual(path, rec34_path); self.assertIs(selected, route)
                prep_calls.append(new_reservation)
                return {"status": "reconciled-released"}
            class SyntheticControllerBoundary(Exception): pass
            def controller_runner(*_args, **_kwargs):
                execute_calls.append(True)
                raise SyntheticControllerBoundary()
            route = replace(route, controller_runner=controller_runner)
            def validate_exact_repair_suffix(candidate_events):
                r.write_replace(ledger, {"schema": "phase9-private-route-batch-ledger.v1",
                    "events": candidate_events})
                with patch.object(r, "PRIVATE_PREDISPATCH_RECONCILIATION", rec31_path), \
                     patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", rec34_path), \
                     patch.object(r, "private_predispatch_inputs", return_value=facts31), \
                     patch.object(r, "verify_private_consumer_predispatch_reconciliation", side_effect=verify34), \
                     patch.object(r, "private_audited_predecessor_cleanup", return_value=e4_cleanup):
                    return r.validate_private_route_batch_repair_record(candidate_events, repair, route, successor,
                        current_source=current_source, review_sha=review_sha, readiness_sha=readiness_sha)
            validate_exact_repair_suffix(events)
            for invalid in (events[:-1], [predecessor, rec31, prep31, prep34, rec34],
                    events + [{"event": "unknown"}], events + [rec34],
                    [{**predecessor, "batch_id": "9" * 32}, *events[1:]]):
                with self.assertRaises(r.RecoveryError):
                    validate_exact_repair_suffix(invalid)
            r.write_replace(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": events})
            bad_e4 = dict(predecessor, current_absence_reconciliation_sha256="0" * 64)
            r.write_replace(ledger, {"schema": "phase9-private-route-batch-ledger.v1",
                "events": [bad_e4, prep31, rec31, prep34, rec34]})
            with patch.object(r, "PRIVATE_PREDISPATCH_RECONCILIATION", rec31_path), \
                 patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", rec34_path), \
                 patch.object(r, "verify_private_route_readiness", return_value=successor), \
                 patch.object(r, "verify_private_predispatch_reconciliation_facts", return_value={}), \
                 patch.object(r, "verify_private_consumer_predispatch_reconciliation", side_effect=verify34), \
                 patch.object(r, "private_audited_predecessor_cleanup", return_value=e4_cleanup), \
                 patch.object(r, "verify_dispatch_clearance", return_value={"status": "conditional-launch-only"}):
                with self.assertRaisesRegex(r.RecoveryError, "private-route-batch-repair-gate"):
                    r.prepare_private_route_batch(repair_path, route)
            self.assertFalse((install / "route-reservation.json").exists(),
                "stale e4 cleanup proof blocks before new lease acquisition")
            r.write_replace(ledger, {"schema": "phase9-private-route-batch-ledger.v1", "events": events})
            prep_calls.clear()
            bad = list(events); bad[1], bad[3] = bad[3], bad[1]
            for invalid in (bad, events + [rec34], [*events[:-1], {**rec34, "batch_id": "9" * 32}]):
                with patch.object(r, "verify_private_predispatch_reconciliation_facts", return_value={}), \
                     patch.object(r, "verify_private_consumer_predispatch_reconciliation", side_effect=verify34), \
                     patch.object(r, "private_route_context", return_value=route):
                    with self.assertRaises(r.RecoveryError):
                        r.validate_private_route_batch_repair_record(invalid, repair, route, successor,
                            current_source=current_source, review_sha=review_sha, readiness_sha=readiness_sha)
            with patch.object(r, "PRIVATE_PREDISPATCH_RECONCILIATION", rec31_path), \
                 patch.object(r, "PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION", rec34_path), \
                 patch.object(r, "verify_private_route_readiness", return_value=successor), \
                 patch.object(r, "verify_private_predispatch_reconciliation_facts", return_value={}), \
                 patch.object(r, "verify_private_consumer_predispatch_reconciliation", side_effect=verify34), \
                 patch.object(r, "private_audited_predecessor_cleanup", return_value=e4_cleanup) as e4_verify, \
                 patch.object(r, "verify_dispatch_clearance", return_value={"status": "conditional-launch-only"}):
                prepared = r.prepare_private_route_batch(repair_path, route)
                self.assertEqual(prepared["status"], "prepared")
                self.assertEqual(len(prep_calls), 2, "repair suffix is revalidated before and after lease acquisition")
                self.assertEqual(e4_verify.call_count, 2, "authenticated e4 cleanup is recomputed at both gates")
                request_path = Path(prepared["request"])
                prepared_event = r.private_batch_ledger_events(ledger)[-1]
                prepared_request = r.checked_json(request_path)
                self.assertEqual(prepared_event["source_sha256"],
                    prepared_request["expected"]["source_sha256"])
                with patch.object(r, "verify_private_route_readiness", return_value=successor):
                    with self.assertRaises(SyntheticControllerBoundary):
                        r.execute_private_route_batch(request_path, route=route)
            self.assertEqual(execute_calls, [True], "real execute consumer reaches injected controller once")

    def test_private_route_predispatch_reconciliation_contract_and_mutations(self):
        from unittest.mock import patch

        def make_case(base: Path, fault: str | None = None):
            r = recovery_module()
            project = base / "project"; project.mkdir(mode=0o700, parents=True)
            phase = project / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
            phase.mkdir(mode=0o700, parents=True)
            install_root = project / "build/phase9-private-retroarch"
            install_root.mkdir(mode=0o700, parents=True)
            batch_id = "3645c6271143435497bf70f647be0ba0"
            (install_root / "batches").mkdir(mode=0o700)
            batch_root = install_root / "batches" / batch_id
            batch_root.mkdir(mode=0o700)
            for name in ("claims", "config", "home", "overrides", "remaps", "autoconfig", "savefiles",
                         "states", "system", "screenshots", "cache", "playlists", "recordings", "cheats",
                         "history", "core-options", "logs"):
                (batch_root / name).mkdir(mode=0o700)
            r.write_bytes_exclusive(batch_root / "retroarch.cfg", b"config")
            route = r.PrivateRouteContext(install_root=install_root, authority_path=phase / "authority.json",
                readiness_path=phase / "09-33-READINESS.json", review_path=phase / "09-33-REVIEW.md",
                clearance_path=phase / "09-33-CLEARANCE.json", ledger_path=project / "ledger.json",
                synthetic=True, controller_runner=lambda *_args, **_kwargs: None)
            source_sha = "a" * 64
            with r.acquire_route_reservation(install_root, batch_id) as token:
                pass
            lease_sha = r.validate_route_reservation(install_root, batch_id, token)
            request = {"schema": "genewhip-private-route-request.v2", "batch_id": batch_id,
                "reservation_owner": batch_id, "reservation_token": token,
                "reservation_root": str(install_root), "expected": {
                    "reservation_sha256": lease_sha, "source_sha256": source_sha}}
            claim = {"schema": "private-route-claim.v1", "batch_id": batch_id,
                "sequence": 1, "state": "available", "synthetic": False}
            if fault == "owner-mismatch":
                request["reservation_owner"] = "b" * 32
            if fault == "wrong-reservation-token":
                request["reservation_token"] = "0" * 32
            if fault == "claim-consumed":
                claim["state"] = "consumed"
            r.write_exclusive(batch_root / "request-1.json", request)
            r.write_exclusive(batch_root / "claims/claim-1.json", claim)
            if fault in {"controller-artifact", "batches-parent-swap-race"}:
                (batch_root / "controller-receipt-1.json").write_bytes(b"unexpected")
            request_sha = r.digest((batch_root / "request-1.json").read_bytes())
            event = {"event": "prepared", "batch_id": batch_id, "status": "pending",
                "source_sha256": source_sha, "result_sha256": request_sha, "launch_state": "not_invoked"}
            if fault == "ledger-invoked":
                event["launch_state"] = "invoked"
            ledger_events = [] if fault == "ledger-missing" else \
                [event, event] if fault == "ledger-duplicate" else [event]
            r.write_exclusive(route.ledger_path, {"schema": "phase9-private-route-batch-ledger.v1",
                "events": ledger_events})
            self.assertEqual(r.private_batch_ledger_events(route.ledger_path), ledger_events, fault)
            attempts = [{"path_form": "relative", "outcome": "rejected-before-request-read",
                "error": "private-route-request-root", "permission_query": False,
                "controller_invoked": False, "claim_consumed": False, "app_launched": False, "input_sent": False},
                {"path_form": "absolute", "outcome": "rejected-before-controller",
                "error": "private-route-request-stale-or-malformed", "preflight": "fresh-readiness-check-passed",
                "permission_query": False, "controller_invoked": False, "claim_consumed": False,
                "app_launched": False, "input_sent": False}]
            if fault == "controller-invoked":
                attempts[1]["controller_invoked"] = True
            result = {"schema": "genewhip-phase9-plan31-result.v1", "status": "no-go-before-controller-dispatch",
                "acceptance_eligible": False, "batch_id": batch_id, "batch_request_sha256": request_sha,
                "source": {"source_sha256": source_sha}, "attempts": attempts,
                "runtime": {"claim_state": "available", "reservation_state": "held-unresolved",
                    "controller_receipt": "absent"}, "historical_terminal_and_reap": "unknown"}
            batch = {"batch_id": batch_id, "request_sha256": request_sha,
                "reservation_sha256": lease_sha, "status": "no-go-before-controller-dispatch",
                "acceptance_eligible": False, "claim_state": "available", "reservation_state": "held",
                "controller_dispatch": "not-reached", "native_activity": "none"}
            if fault == "wrong-reservation-digest":
                batch["reservation_sha256"] = "b" * 64
            result_path = phase / "09-31-RESULT.json"
            batches_path = phase / "09-31-BATCHES.json"
            r.write_exclusive(result_path, result)
            r.write_exclusive(batches_path, {"schema": "genewhip-phase9-plan31-batches.v1",
                "native_hold": "preserved-until-complete-accepted-conjunction", "batches": [batch]})
            r.ROOT = project; r.PHASE = phase
            r.PRIVATE_INSTALL_ROOT = install_root
            r.PRIVATE_PREDISPATCH_RESULT = result_path
            r.PRIVATE_PREDISPATCH_BATCHES = batches_path
            r.PRIVATE_PREDISPATCH_RESULT_SHA256 = r.digest(result_path.read_bytes())
            r.PRIVATE_PREDISPATCH_BATCHES_SHA256 = r.digest(batches_path.read_bytes())
            if fault == "request-drift":
                request_path = batch_root / "request-1.json"
                request_path.write_bytes(request_path.read_bytes() + b" ")
            elif fault == "result-drift":
                result_path.write_bytes(result_path.read_bytes() + b" ")
            elif fault == "batch-record-drift":
                batches_path.write_bytes(batches_path.read_bytes() + b" ")
            elif fault == "extra-artifact":
                (batch_root / "unexpected.json").write_bytes(b"unexpected")
            elif fault == "missing-artifact":
                (batch_root / "cache").rmdir()
            elif fault == "artifact-directory-symlink":
                (batch_root / "empty-target").mkdir(mode=0o700)
                (batch_root / "config").rmdir()
                (batch_root / "config").symlink_to(batch_root / "empty-target", target_is_directory=True)
            elif fault == "readiness-failure":
                pass
            r.PRIVATE_PREDISPATCH_RECONCILIATION = phase / "09-33-RECONCILIATION.json"
            r.PRIVATE_DISPATCH_CLEARANCE = route.clearance_path
            r.PRIVATE_SUCCESSOR_READINESS = route.readiness_path
            r.PRIVATE_SUCCESSOR_REVIEW = route.review_path
            if fault == "batches-parent-symlink":
                detached_batches = project / "detached-batches"
                os.rename(install_root / "batches", detached_batches)
                (install_root / "batches").symlink_to(detached_batches, target_is_directory=True)
            return r, route, batch_root

        with tempfile.TemporaryDirectory(prefix="gw09-predispatch-") as temp:
            base = Path(temp); base.chmod(0o700)
            r, route, batch_root = make_case(base / "pass")
            with patch.object(r, "private_route_context", side_effect=lambda _route=None: route), \
                 patch.object(r, "verify_private_route_readiness", return_value={}), \
                 redirect_stdout(io.StringIO()):
                result = r.main(["--private-route", "--reconcile-predispatch-reservation", str(batch_root)])
            self.assertEqual(result, 0)
            reconciliation = r.checked_json(r.PRIVATE_PREDISPATCH_RECONCILIATION)
            self.assertEqual(reconciliation["status"], "reconciled-released", reconciliation)
            self.assertNotIn("reservation_token", reconciliation)
            self.assertEqual(reconciliation["reservation_token_sha256"],
                r.digest(r.checked_json(batch_root / "request-1.json")["reservation_token"].encode()))
            self.assertFalse(reconciliation["acceptance_eligible"])
            self.assertEqual(reconciliation["historical_terminal"], "unknown")
            self.assertEqual(reconciliation["historical_reap"], "unknown")
            self.assertFalse((route.install_root / "route-reservation.json").exists())
            self.assertEqual(r.checked_json(batch_root / "claims/claim-1.json")["state"], "available")
            self.assertEqual(r.checked_json(batch_root / "request-1.json")["batch_id"],
                             "3645c6271143435497bf70f647be0ba0")
            with patch.object(r, "private_route_context", side_effect=lambda _route=None: route), \
                 patch.object(r, "verify_private_route_readiness", return_value={}), \
                 redirect_stdout(io.StringIO()):
                verified = r.main(["--private-route", "--verify-predispatch-reconciliation",
                                   str(r.PRIVATE_PREDISPATCH_RECONCILIATION)])
            self.assertEqual(verified, 0)

            for index, fault in enumerate(("controller-invoked", "owner-mismatch", "claim-consumed",
                                           "wrong-reservation-token", "wrong-reservation-digest",
                                           "ledger-invoked", "ledger-missing", "ledger-duplicate",
                                           "request-drift", "result-drift", "batch-record-drift",
                                           "controller-artifact", "extra-artifact", "missing-artifact",
                                           "artifact-directory-symlink", "batches-parent-symlink",
                                           "batches-parent-swap-race", "request-token-missing-at-reread",
                                           "readiness-failure")):
                with self.subTest(fault=fault):
                    r2, route2, root2 = make_case(base / f"fault-{index}", fault)
                    output_path = r2.PRIVATE_PREDISPATCH_RECONCILIATION
                    readiness_patch = patch.object(r2, "verify_private_route_readiness",
                        side_effect=r2.RecoveryError("test-readiness-stale")) if fault == "readiness-failure" else \
                        patch.object(r2, "verify_private_route_readiness", return_value={})
                    original_open_child = r2._open_archive_child_dir
                    original_archive_read = r2._archive_file_read
                    request_reads = 0
                    def read_with_missing_token_at_reread(parent_fd, name, *, limit, deadline):
                        nonlocal request_reads
                        if name == "request-1.json":
                            request_reads += 1
                            if fault == "request-token-missing-at-reread" and request_reads == 3:
                                changed = r2.checked_json(root2 / "request-1.json")
                                changed.pop("reservation_token")
                                return json.dumps(changed, sort_keys=True).encode()
                        return original_archive_read(parent_fd, name, limit=limit, deadline=deadline)
                    swapped = False
                    def open_child_with_race(parent_fd, name, *, create=False):
                        nonlocal swapped
                        descriptor = original_open_child(parent_fd, name, create=create)
                        if fault == "batches-parent-swap-race" and name == root2.name and not swapped:
                            import shutil
                            install = route2.install_root
                            detached = install.parent / "detached-batches"
                            shadow = install.parent / "shadow-batches"
                            os.rename(install / "batches", detached)
                            shutil.copytree(detached, shadow, copy_function=shutil.copy2)
                            (shadow / root2.name / "controller-receipt-1.json").unlink()
                            (install / "batches").symlink_to(shadow, target_is_directory=True)
                            swapped = True
                        return descriptor
                    with patch.object(r2, "private_route_context", side_effect=lambda _route=None: route2), \
                         readiness_patch, \
                         patch.object(r2, "_archive_file_read", side_effect=read_with_missing_token_at_reread), \
                         patch.object(r2, "_open_archive_child_dir", side_effect=open_child_with_race), \
                         redirect_stdout(io.StringIO()):
                        status = r2.main(["--private-route", "--reconcile-predispatch-reservation", str(root2)])
                    self.assertEqual(status, 0, fault)
                    if fault == "batches-parent-swap-race":
                        self.assertTrue(swapped, "the deterministic batch-parent replacement must execute")
                    if fault == "request-token-missing-at-reread":
                        self.assertEqual(request_reads, 3, "token corruption must occur after initial evidence validation")
                    held = r2.checked_json(output_path)
                    self.assertEqual(held["status"], "held-unresolved", fault)
                    self.assertFalse(held["acceptance_eligible"], fault)
                    self.assertTrue((route2.install_root / "route-reservation.json").exists(), fault)
                    self.assertEqual(r2.checked_json(root2 / "request-1.json").get("reservation_owner"),
                                     "b" * 32 if fault == "owner-mismatch" else "3645c6271143435497bf70f647be0ba0",
                                     fault)
                    self.assertEqual(r2.checked_json(root2 / "claims/claim-1.json")["state"],
                                     "consumed" if fault == "claim-consumed" else "available", fault)

def flatten_contract_suite(suite: unittest.TestSuite) -> list[unittest.TestCase]:
    cases: list[unittest.TestCase] = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            cases.extend(flatten_contract_suite(item))
        else:
            cases.append(item)
    return cases


def partition_contract_cases(cases: list[unittest.TestCase], index: int, count: int) -> list[unittest.TestCase]:
    if type(index) is not int or type(count) is not int or count < 1 or not 0 <= index < count or \
       count > len(cases):
        raise ValueError("contract group index/count outside discovered roster")
    start = len(cases) * index // count
    end = len(cases) * (index + 1) // count
    return cases[start:end]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--private-route", action="store_true")
    parser.add_argument("--readiness-gate-contract", action="store_true")
    parser.add_argument("--private-route-review-binding-contract", action="store_true")
    parser.add_argument("--private-route-predispatch-reconciliation-contract", action="store_true")
    parser.add_argument("--private-route-diagnostic-receipt-contract", action="store_true")
    parser.add_argument("--private-route-repair-gate-contract", action="store_true")
    parser.add_argument("--private-route-consumer-contract", action="store_true")
    parser.add_argument("--private-route-consumer-predispatch-contract", action="store_true")
    parser.add_argument("--private-route-consumer-chain-contract", action="store_true")
    parser.add_argument("--dispatch-hold-contract", action="store_true")
    parser.add_argument("--historical-ledger-binding-contract", action="store_true")
    parser.add_argument("--historical-successor-gates-contract", action="store_true")
    parser.add_argument("--historical-successor-v5-contract", action="store_true")
    parser.add_argument("--historical-abort-binding-contract", action="store_true")
    parser.add_argument("--successor-acceptance-contract", action="store_true")
    parser.add_argument("--post-acquisition-lease-contract", action="store_true")
    parser.add_argument("--reboot-reconciliation-contract", action="store_true")
    parser.add_argument("--successor-reboot-reconciliation-contract", action="store_true")
    parser.add_argument("--fresh-reboot-reconciliation-contract", action="store_true")
    parser.add_argument("--post-restart-reconciliation-contract", action="store_true")
    parser.add_argument("--fresh-reboot-cleanup-contract", action="store_true")
    parser.add_argument("--controller-artifact", type=Path)
    parser.add_argument("--contract-group-index", type=int)
    parser.add_argument("--contract-group-count", type=int)
    parser.add_argument("--offline-contract", action="store_true")
    parser.add_argument("--timeout-seconds", type=int, default=60)
    args = parser.parse_args()
    global CONTROLLER_ARTIFACT
    CONTROLLER_ARTIFACT = args.controller_artifact
    if not args.offline_contract or not 1 <= args.timeout_seconds <= 60:
        parser.error("use --offline-contract with --timeout-seconds 1..60")
    suite_selectors = (args.readiness_gate_contract, args.private_route_review_binding_contract,
        args.private_route_predispatch_reconciliation_contract, args.private_route_diagnostic_receipt_contract,
        args.private_route_repair_gate_contract, args.private_route_consumer_contract,
        args.private_route_consumer_predispatch_contract, args.private_route_consumer_chain_contract,
        args.dispatch_hold_contract, args.historical_ledger_binding_contract,
        args.historical_successor_gates_contract, args.historical_successor_v5_contract,
        args.historical_abort_binding_contract, args.post_acquisition_lease_contract,
        args.reboot_reconciliation_contract, args.successor_acceptance_contract,
        args.successor_reboot_reconciliation_contract, args.fresh_reboot_reconciliation_contract,
        args.post_restart_reconciliation_contract, args.fresh_reboot_cleanup_contract)
    if sum(bool(value) for value in suite_selectors) > 1:
        parser.error("select exactly one contract suite")
    global DEADLINE
    bound_deadline(args.timeout_seconds)
    if args.historical_ledger_binding_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_bounded_runner_timeout_stops_later_tests"),
            RecoveryContract("test_dispatch_hold_exact_09_38_suffix_uses_authenticated_leaf_facts"),
            RecoveryContract("test_historical_ledger_binding_append_only_tail"),
            RecoveryContract("test_historical_ledger_binding_rejects_original_mutations"),
            RecoveryContract("test_historical_ledger_supplement_cli_is_offline_and_immutable")])
    elif args.reboot_reconciliation_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_reboot_yearless_boot_requires_conservative_unique_year"),
            RecoveryContract("test_reboot_reconciliation_contract_selector_exists"),
            RecoveryContract("test_reboot_reconciliation_cli_releases_only_exact_synthetic_lease")])
    elif args.fresh_reboot_reconciliation_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_plan50_reconciliation_contract_selector_is_advertised"),
            RecoveryContract("test_plan50_eligibility_is_file_only_and_preserves_exact_held_route"),
            RecoveryContract("test_plan50_capture_gate_stops_before_native_command_without_review"),
            RecoveryContract("test_plan50_capture_consumes_one_reviewed_claim_and_only_three_commands"),
            RecoveryContract("test_plan50_failed_capture_keeps_error_out_of_canonical_held_receipt"),
            RecoveryContract("test_plan50_capture_rejects_symlinked_build_parent_before_claim_or_command"),
            RecoveryContract("test_plan50_aggregate_capture_deadline_stops_before_retry"),
            RecoveryContract("test_plan50_readiness_is_written_from_review_and_bound_to_unused_capture"),
            RecoveryContract("test_plan50_boot_proof_is_corroborated_and_strictly_after_execution"),
            RecoveryContract("test_plan50_review_envelope_binds_archive_tests_and_independent_roles"),
            RecoveryContract("test_plan50_cli_release_and_saved_verifier_preserve_hold_and_unknowns"),
            RecoveryContract("test_plan49_historical_anchors_are_exact_and_read_only"),
            RecoveryContract("test_plan49_reconciliation_review_selector_rejects_historical_review_path"),
            RecoveryContract("test_plan49_boot_proof_is_corroborated_and_strictly_after_execution"),
            RecoveryContract("test_plan49_absent_boot_has_replayable_held_only_disposition"),
            RecoveryContract("test_plan49_boot_capture_uses_only_three_bounded_allowlisted_commands"),
            RecoveryContract("test_plan49_wrong_batch_root_is_held_and_replayed_without_opening_candidate"),
            RecoveryContract("test_plan49_changed_ledger_prefix_stops_without_verified_held_record"),
            RecoveryContract("test_plan49_execution_timestamp_parse_errors_remain_blocking"),
        ])
    elif args.post_restart_reconciliation_contract:
        suite = unittest.TestSuite([RecoveryContract(name) for name in (
            "test_plan52_reconciliation_contract_selector_is_advertised",
            "test_plan52_eligibility_is_file_only_and_preserves_exact_held_route",
            "test_plan52_review_and_readiness_are_profile_isolated",
            "test_plan52_capture_gate_fails_before_any_boot_command",
            "test_plan52_boot_command_ignores_hostile_path_and_uses_controlled_environment",
            "test_plan52_unexpected_cli_exception_is_typed_and_has_no_traceback",
            "test_plan52_eligibility_authenticates_copied_held_route",
            "test_plan52_cli_lifecycle_and_fail_closed_synthetic_boundaries",
            "test_plan52_chronology_requires_strictly_later_boot",
            "test_plan52_cli_release_and_saved_verifier_preserve_hold_and_unknowns",
            "test_plan50_reconciliation_contract_selector_is_advertised",
            "test_plan50_boot_proof_is_corroborated_and_strictly_after_execution",
            "test_plan49_boot_proof_is_corroborated_and_strictly_after_execution",
            "test_plan49_execution_timestamp_parse_errors_remain_blocking")])
    elif args.successor_reboot_reconciliation_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_successor_reboot_reconciliation_contract_selector_is_advertised"),
            RecoveryContract("test_plan49_historical_anchors_are_exact_and_read_only"),
            RecoveryContract("test_plan49_reconciliation_review_selector_rejects_historical_review_path"),
            RecoveryContract("test_plan49_cli_release_and_saved_verifier_preserve_hold_and_unknowns"),
            RecoveryContract("test_plan49_boot_proof_is_corroborated_and_strictly_after_execution"),
            RecoveryContract("test_plan49_review_envelope_binds_archive_tests_and_independent_roles"),
            RecoveryContract("test_plan49_absent_boot_has_replayable_held_only_disposition"),
            RecoveryContract("test_plan49_boot_capture_uses_only_three_bounded_allowlisted_commands"),
            RecoveryContract("test_plan49_review_blocked_fallback_keeps_lease_and_forbids_boot_capture"),
            RecoveryContract("test_plan49_join_blockers_are_finite_and_unknown_failures_do_not_publish"),
            RecoveryContract("test_plan49_wrong_batch_root_is_held_and_replayed_without_opening_candidate"),
            RecoveryContract("test_plan49_changed_ledger_prefix_stops_without_verified_held_record"),
            RecoveryContract("test_plan49_execution_timestamp_parse_errors_remain_blocking"),
            RecoveryContract("test_09_48_timeout_partial_malformed_shapes_and_times_reject_finitely"),
            RecoveryContract("test_09_48_timeout_partial_evidence_requires_child_identity_but_not_reap")])
    elif args.private_route_diagnostic_receipt_contract:
        suite = unittest.TestSuite([RecoveryContract("test_private_route_diagnostic_receipt_contract")])
    elif args.historical_abort_binding_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_abort_repair_schema_is_bound_only_to_explicit_09_41_route"),
            RecoveryContract("test_unrecognized_nonsynthetic_current_route_cannot_fall_back_to_v4_repair"),
            RecoveryContract("test_copied_current_artifacts_cannot_select_legacy_v4_routes"),
            RecoveryContract("test_exact_09_43_synthetic_fixture_selects_abort_bound_v5"),
            RecoveryContract("test_09_40_abort_authenticates_original_09_41_binding_separately_from_09_43_current")])
    elif args.historical_successor_v5_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_both_roots_dispatch_hold_repair_v5_exact_09_43_abort_chain")])
    elif args.successor_acceptance_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_successor_route_selectors_are_file_only_and_exclusive"),
            RecoveryContract("test_09_48_historical_supplement_preserves_unknowns_and_saved_bytes"),
            RecoveryContract("test_09_48_route_input_gate_requires_exact_tuple_and_ordered_file_checks"),
            RecoveryContract("test_09_48_unmocked_clearance_readiness_and_repair_consumer_composition"),
            RecoveryContract("test_09_48_audit_and_integrate_cli_consume_exact_batch_operands"),
            RecoveryContract("test_09_48_partial_request_claim_receipt_ledger_and_lease_digests_fail_individually"),
            RecoveryContract("test_09_48_partial_claim_state_must_match_dispatch_and_cleanup"),
            RecoveryContract("test_09_48_preclaim_release_join_rejects_unproven_mutations"),
            RecoveryContract("test_09_48_partial_activity_cannot_claim_no_launch_after_observed_activity"),
            RecoveryContract("test_09_48_saved_partial_outcome_reopens_request_claim_ledger_and_lease"),
            RecoveryContract("test_09_48_timeout_partial_evidence_requires_child_identity_but_not_reap"),
            RecoveryContract("test_09_48_timeout_partial_rejects_any_second_session_artifact"),
            RecoveryContract("test_09_48_saved_no_go_outcome_is_digest_and_prefix_bound"),
            RecoveryContract("test_abort_repair_schema_is_bound_only_to_explicit_09_41_route"),
            RecoveryContract("test_private_consumer_chained_repair_prepare_and_execute_tracer"),
            RecoveryContract("test_private_two_session_outer_tracer_audits_then_rejects_synthetic_acceptance"),
            RecoveryContract("test_dispatch_clearance_joins_original_synthetic_bytes_and_unknown_runtime")])
    elif args.historical_successor_gates_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_09_43_exact_route_cli_gate_trace")])
    elif args.post_acquisition_lease_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_abort_repair_schema_is_bound_only_to_explicit_09_41_route"),
            RecoveryContract("test_both_roots_dispatch_hold_repair_v5_exact_09_43_abort_chain"),
            RecoveryContract("test_private_preparation_abort_record_is_source_bound_and_read_only")])
    elif args.dispatch_hold_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_dispatch_clearance_joins_original_synthetic_bytes_and_unknown_runtime"),
            RecoveryContract("test_private_dispatch_hold_v2_is_request_controller_and_zero_activity_bound"),
            RecoveryContract("test_only_exact_09_38_legacy_dispatch_hold_is_compatible"),
            RecoveryContract("test_dispatch_hold_disposition_is_pending_atomic_retryable_and_owner_bound"),
            RecoveryContract("test_dispatch_hold_exact_09_38_suffix_uses_authenticated_leaf_facts"),
            RecoveryContract("test_both_roots_dispatch_hold_repair_v5_exact_09_43_abort_chain")])
    elif args.private_route_consumer_chain_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_private_consumer_chained_repair_prepare_and_execute_tracer")])
    elif args.private_route_consumer_predispatch_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_private_consumer_predispatch_input_verifier_is_exact_and_read_only")])
    elif args.private_route_consumer_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_successor_claim_writer_and_consumer_are_exclusive_and_non_reusable")])
    elif args.private_route_repair_gate_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_private_route_repair_gate_contract_reconciled_tail")])
    elif args.fresh_reboot_cleanup_contract:
        profile = recovery_module().PLAN55_RECONCILIATION_PROFILE
        suite = unittest.TestSuite(RecoveryContract(name) for name in profile.contract_roster)
    elif args.private_route_review_binding_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_private_route_review_binding_contract_and_path_isolation")])
    elif args.private_route_predispatch_reconciliation_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_private_route_predispatch_reconciliation_contract_and_mutations")])
    elif args.readiness_gate_contract:
        suite = unittest.TestSuite([
            RecoveryContract("test_dispatch_clearance_cli_is_a_file_only_selector"),
            RecoveryContract("test_dispatch_clearance_joins_original_synthetic_bytes_and_unknown_runtime"),
            RecoveryContract("test_private_later_batch_requires_classified_repair_and_fresh_evidence")])
    else:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(RecoveryContract)
    if suite.countTestCases() == 0:
        parser.error("readiness gate contract discovered no tests")
    if (args.contract_group_index is None) != (args.contract_group_count is None):
        parser.error("use --contract-group-index and --contract-group-count together")
    if args.contract_group_index is not None:
        cases = flatten_contract_suite(suite)
        try:
            grouped = partition_contract_cases(cases, args.contract_group_index, args.contract_group_count)
        except ValueError as exc:
            parser.error(str(exc))
        roster = [f"{case.__class__.__name__}.{case._testMethodName}" for case in grouped]
        print("CONTRACT_GROUP index=" + str(args.contract_group_index) + "/" +
            str(args.contract_group_count) + " tests=" + str(len(roster)) +
            " roster=" + json.dumps(roster, separators=(",", ":")), flush=True)
        suite = unittest.TestSuite(grouped)
    _result, status, _timed_out = run_bounded_suite(suite, args.timeout_seconds, verbosity=2)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
