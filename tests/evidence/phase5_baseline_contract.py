#!/usr/bin/env python3
"""Versioned Phase 5 record and control-tracer contract."""
from __future__ import annotations

import importlib.util
import errno
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "phase5_records", ROOT / "tools/evidence/phase5_records.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("phase5 evidence record parser unavailable")
records = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(records)
BASELINE_SPEC = importlib.util.spec_from_file_location(
    "phase5_baseline", ROOT / "scripts/evidence/phase5_baseline.py")
if BASELINE_SPEC is None or BASELINE_SPEC.loader is None:
    raise RuntimeError("phase5 baseline tracer unavailable")
baseline = importlib.util.module_from_spec(BASELINE_SPEC)
BASELINE_SPEC.loader.exec_module(baseline)
REPORT_SPEC = importlib.util.spec_from_file_location(
    "phase4_report", ROOT / "scripts/evidence/phase4_report.py")
if REPORT_SPEC is None or REPORT_SPEC.loader is None:
    raise RuntimeError("phase5 safe test diagnostic policy unavailable")
report = importlib.util.module_from_spec(REPORT_SPEC)
REPORT_SPEC.loader.exec_module(report)

SAFE_FAILURE_DIAGNOSTIC_METHODS = frozenset(
    method for method in report.SAFE_CTEST_DIAGNOSTIC_METHODS
    if method.startswith("BaselineRecordContract."))
SAFE_PROCESS_SUBCASES = frozenset({"success", "stdout-cap", "timeout-direct",
    "timeout-descendant", "exact-1023", "exact-1024", "stderr-cap"})
SAFE_PROCESS_STATES = frozenset({"not-launched", "started", "completed", "failed", "missing"})
SAFE_PROCESS_CLEANUP = frozenset({"not-launched", "pending", "confirmed", "unconfirmed", "missing"})
SAFE_PROCESS_RETURNS = frozenset({"zero", "nonzero", "signaled", "missing"})
SAFE_PROCESS_ERRORS = frozenset({"AssertionError", "PermissionError", "FileNotFoundError",
    "TimeoutExpired", "OSError", "RuntimeError", "ValueError", "TypeError", "KeyError",
    "IndexError", "other", "missing"})
SAFE_PROCESS_FAILURES = frozenset({"output-byte-cap", "timeout", "cleanup-unconfirmed", "other", "none"})
SAFE_PROCESS_CLEANUP_REASONS = frozenset({"group-inactive", "group-observer-cleanup-unconfirmed",
    "group-status-budget-exhausted", "group-cleanup-os-error", "cleanup-permission-denied",
    "group-leader-reap-unconfirmed", "group-leader-wait-unconfirmed", "group-reported-active",
    "group-signal-permission-denied", "group-signal-visible", "group-status-unavailable",
    "cleanup-unclassified", "not-observed", "missing", "other"})
SAFE_PROCESS_CLEANUP_ATTEMPTS = frozenset(str(value) for value in range(17)) | frozenset({"other"})
SAFE_OBSERVER_FAILURE_STAGES = frozenset({
    "spawn", "pipe", "setup", "selector", "select", "read", "deadline",
    "byte-limit", "wait", "nonzero-exit", "parse", "observer-cleanup",
    "none", "missing", "other",
})
SAFE_CLEANUP_SIGNAL_PHASES = frozenset({
    "sigterm", "sigkill", "status-probe", "other", "none", "missing",
})
SAFE_OBSERVER_RETURN_CATEGORIES = frozenset({"zero", "nonzero", "signaled", "missing", "other"})
SAFE_OBSERVER_ERROR_CATEGORIES = frozenset({
    "permission", "not-found", "interrupted", "timeout", "io", "other", "none", "missing",
})


def safe_process_diagnostic(subcase, runs, start, error):
    """Project one newly-created bounded process receipt to fixed public enums."""
    subcase = subcase if subcase in SAFE_PROCESS_SUBCASES else "other"
    row = runs[-1] if isinstance(runs, list) and len(runs) > start else {}
    if not isinstance(row, dict):
        row = {}
    raw_error = str(error) if error is not None else ""
    failure = ("output-byte-cap" if raw_error == "bounded process output byte cap" else
        "timeout" if raw_error == "bounded process timeout" else
        "cleanup-unconfirmed" if raw_error == "bounded process cleanup unconfirmed: non-qualifying" else
        "other" if raw_error else "none")
    exc_name = type(error).__name__ if error is not None else "missing"
    if exc_name == "ProcessCaptureError":
        exc_name = "ValueError"
    returncode = row.get("returncode")
    return_category = ("missing" if type(returncode) is not int else
        "zero" if returncode == 0 else "signaled" if returncode < 0 else "nonzero")
    cleanup_reason = row.get("cleanup_reason")
    cleanup_reason = cleanup_reason if cleanup_reason in SAFE_PROCESS_CLEANUP_REASONS else (
        "other" if cleanup_reason else "missing")
    status_observation = row.get("cleanup_status_observation")
    status_observation = status_observation if status_observation in SAFE_PROCESS_CLEANUP_REASONS else (
        "other" if status_observation else "missing")
    cleanup_attempts = row.get("cleanup_observation_attempts", 0)
    cleanup_attempts = (str(cleanup_attempts) if type(cleanup_attempts) is int and
        0 <= cleanup_attempts <= 16 else "other")
    observer_stage = row.get("observer_failure_stage")
    observer_stage = (observer_stage if observer_stage in SAFE_OBSERVER_FAILURE_STAGES else
                      ("other" if observer_stage else "missing"))
    signal_phase = row.get("cleanup_signal_phase")
    signal_phase = (signal_phase if signal_phase in SAFE_CLEANUP_SIGNAL_PHASES else
                    ("other" if signal_phase else "missing"))
    observer_return = row.get("observer_return_category")
    observer_return = (observer_return if observer_return in SAFE_OBSERVER_RETURN_CATEGORIES else
                       ("other" if observer_return else "missing"))
    observer_error = row.get("observer_error_category")
    observer_error = (observer_error if observer_error in SAFE_OBSERVER_ERROR_CATEGORIES else
                      ("other" if observer_error else "missing"))
    return {"subcase": subcase,
        "exception": exc_name if exc_name in SAFE_PROCESS_ERRORS else "other",
        "status": row.get("status") if row.get("status") in SAFE_PROCESS_STATES else "missing",
        "cleanup": row.get("process_group_cleanup") if row.get("process_group_cleanup") in SAFE_PROCESS_CLEANUP else "missing",
        "cleanup_error": row.get("cleanup_error") if row.get("cleanup_error") in SAFE_PROCESS_ERRORS else "missing",
        "return_category": return_category,
        "failure_category": failure,
        "cleanup_reason": cleanup_reason,
        "status_observation": status_observation,
        "cleanup_attempts": cleanup_attempts,
        "observer_failure_stage": observer_stage,
        "cleanup_signal_phase": signal_phase,
        "observer_return_category": observer_return,
        "observer_error_category": observer_error}


def row(**changes):
    value = {
        "schema": "genewhip-phase5-evidence-v1",
        "fixture_id": "genewhip-independent-game-v2",
        "title_id": "genewhip-independent-game-v2",
        "source_revision": "a" * 40,
        "source_sha256": "1" * 64,
        "build_configuration_sha256": "2" * 64,
        "toolchain_sha256": "3" * 64,
        "rom_sha256": "4" * 64,
        "notices_sha256": "9" * 64,
        "reference_evidence_sha256": "a" * 64,
        "profile": "VA3-NTSC-U",
        "scenario_sha256": "5" * 64,
        "input_sha256": "6" * 64,
        "oracle_sha256": "7" * 64,
        "client_sha256": "8" * 64,
        "run_id": "control-title-no-start-01",
        "case_id": "title-no-start",
        "stage": "core",
        "outcome": "pass",
        "reason": "unchanged admitted control title-no-start case passed",
        "observations": {"fields": 11, "stop_reason": 0, "unsupported": 0,
                          "fault_address": 0, "source_predicate": "title-no-start"},
    }
    value.update(changes)
    return value


def run_retained(process, command, *, label, diagnostic_case=None,
                 diagnostic_subcase=None, **kwargs):
    import time
    runs = []
    start = len(runs)
    destination = Path(f"build/v02/baseline-process-controls/control-{time.monotonic_ns()}.json")
    if diagnostic_case is not None:
        diagnostic_case._phase5_process_diagnostic = safe_process_diagnostic(
            diagnostic_subcase, runs, start, None)
    try:
        process.process_boundary().require_host_process_context()
        with process.receipt_file(ROOT, destination) as stream:
            try:
                return process.run(command, runs=runs, **kwargs)
            finally:
                stream.write(json.dumps({"test": label, "processes": runs},
                                        sort_keys=True, indent=2) + "\n")
    finally:
        if diagnostic_case is not None:
            diagnostic_case._phase5_process_diagnostic = safe_process_diagnostic(
                diagnostic_subcase, runs, start, sys.exc_info()[1])


class BaselineRecordContract(unittest.TestCase):
    def run_control(self, process, command, *, diagnostic_subcase=None, **kwargs):
        return run_retained(process, command, label=self.id().split(".")[-1],
            diagnostic_case=self, diagnostic_subcase=diagnostic_subcase, **kwargs)

    def _load_game(self, name):
        spec = importlib.util.spec_from_file_location(name, ROOT / "tests/fixtures/phase5_game.py")
        game = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(game)
        return game

    def _assert_lifecycle_report(self, label, state, value, actual, fault):
        self.assertEqual(value["schema"], "synthetic-report-v1", label)
        self.assertEqual(value["repetitions"], [1, 2], label)
        self.assertEqual(actual["cases"][0]["case_id"], "case-one", label)
        state["stage"] = "validate_report"
        if fault == "validate_report": raise RuntimeError("synthetic report validation failure")

    def _assert_lifecycle_handoff(self, label, state, path, report_value, fault):
        self.assertEqual(path.name, "phase5-failure-inventory.json", label)
        self.assertEqual(report_value["schema"], "synthetic-report-v1", label)
        state["stage"] = "validate_handoff"
        if fault == "validate_handoff": raise RuntimeError("synthetic handoff validation failure")

    def test_collection_closes_all_reservations_on_success_and_failure(self):
        """Synthetic collect lifecycle proof; no child or admission code is launched."""
        game = self._load_game("phase5_game_lifecycle_contract")
        digest = "a" * 64
        identity_names = ("admission_eligibility", "admission_validator", "baseline_validator",
                          "client", "cmake_configuration", "cmake_source", "consumer",
                          "consumer_adapter", "process_helper", "control_runner",
                          "current_reference", "manifest", "reference_report", "runner")
        cases = [{"fixture_id": "synthetic-control", "kind": "control", "case_id": "case-one",
                  "rom": {"path": "fixtures/rom.bin", "sha256": digest},
                  "scenario": {"path": "fixtures/scenario.json", "sha256": digest},
                  "oracle": {"path": "fixtures/oracle.json", "sha256": digest},
                  "source": {"path": "src/synthetic.c", "sha256": digest}}]
        roster = {"client": {"path": "build/client", "sha256": digest},
                  "cmake_configuration": {"path": "build/config", "sha256": digest},
                  "cases": cases,
                  "reference_report": {"path": "evidence/reference.json", "sha256": digest},
                  **{name: {"path": f"synthetic/{name}", "sha256": digest} for name in identity_names}}
        # Keep all paths synthetic. The production roster validator and row projector are
        # deliberately represented by argument-checking callbacks; collection and owned I/O stay real.
        all_outputs = None
        original_close = game.OutputReservations.close
        original_write = game.OutputReservations.write
        original_unlink = os.unlink
        runs = []

        def exercise(label="success", *, fault=None, replacement=None, close_error=False,
                     candidate_fault=None):
            with tempfile.TemporaryDirectory(prefix="gw-phase5-lifecycle-") as temporary:
                root = Path(temporary).resolve()
                active_cases = [dict(cases[0])]
                active_cases[0]["scenario"] = dict(cases[0]["scenario"])
                active_cases[0]["rom"] = dict(cases[0]["rom"])
                if candidate_fault:
                    active_cases[0].update(kind="candidate", title_id="synthetic-title",
                        profile="synthetic-profile", input_sha256=digest, input_events=[],
                        input_program={})
                    active_cases[0]["fixture_id"] = "synthetic-candidate"
                active_roster = dict(roster, cases=active_cases)
                roster_path = root / "roster.json"
                roster_path.write_text(json.dumps(active_roster))
                client = root / "build/phase5/tools/session/gw_headless"
                client.parent.mkdir(parents=True)
                client.write_bytes(b"synthetic client")
                rom = root / "fixtures/rom.bin"
                rom.parent.mkdir(parents=True)
                rom.write_bytes(b"synthetic rom")
                scenario_file = root / "fixtures/scenario.json"
                scenario_file.write_text(
                    "{" if candidate_fault == "malformed-scenario" else
                    '{"budget":{"boot_fields":"invalid"}}' if candidate_fault == "malformed-budget" else
                    '{"budget":{"boot_fields":5}}' if candidate_fault else "{}")
                (root / "fixtures/oracle.json").write_text("{}")
                (root / "fixtures").mkdir(exist_ok=True)
                screening = root / "fixtures/candidate-screening-v2.json"
                screening.write_text("{" if fault == "screening" else '{"candidates":[]}')
                report_path = root / "evidence/custom-report.json"
                expected = game.expected_outputs(root, active_roster)
                expected_all = set(expected + [report_path,
                    root / "evidence/phase5-baseline-process.json",
                    root / "evidence/phase5-failure-inventory.json"])
                state = {"stage": "setup", "calls": [], "writes": [], "closed": [],
                         "unlink": [], "replacement": None}

                def file_identity(path):
                    path = Path(path)
                    if path == client: return roster["client"]
                    if path == rom: return active_cases[0]["rom"]
                    stat = path.stat()
                    return {"path": path.relative_to(root).as_posix(), "bytes": stat.st_size,
                            "sha256": __import__("hashlib").sha256(path.read_bytes()).hexdigest()}

                process = SimpleNamespace()
                def public(value):
                    if state["stage"] == "setup": self.fail(f"{label}: public called before collection")
                    state["calls"].append(("public", value))
                    if fault == "public" and state["stage"] == "project_records":
                        state["stage"] = "public-failed"
                        raise RuntimeError("synthetic public callback failure")
                    if fault == "inventory-public" and isinstance(value, dict) and value.get("schema") == "genewhip-phase5-failure-inventory-v1":
                        state["stage"] = "inventory-public"
                        raise RuntimeError("synthetic inventory public callback failure")
                process.public = public

                def project_records(actual_roster, receipts):
                    self.assertEqual(actual_roster, active_roster)
                    self.assertEqual(len(receipts["processes"]), 2)
                    state["stage"] = "project_records"
                    if fault == "project_records": raise RuntimeError("synthetic projection failure")
                    return [{"kind": "control", "outcome": "pass", "observations": {"synthetic": True},
                             "fixture_id": active_cases[0]["fixture_id"], "case_id": active_cases[0]["case_id"],
                             "repetition": rep, "stage": "load", "reason": "synthetic"} for rep in (1, 2)]

                module = SimpleNamespace(
                    ROSTER_IDENTITIES=tuple(identity_names), REPORT_SCHEMA="synthetic-report-v1",
                    validate_roster=lambda actual: self.assertEqual(actual, active_roster),
                    file_identity=file_identity, process_tools=lambda: process,
                    project_records=project_records, digest=lambda data: __import__("hashlib").sha256(data).hexdigest(),
                    validate_report=lambda report, actual: self._assert_lifecycle_report(
                        label, state, report, actual, fault),
                    validate_handoff=lambda path, report: self._assert_lifecycle_handoff(
                        label, state, path, report, fault))

                def fake_run(command, *, cwd, timeout):
                    index = len([call for call in state["calls"] if call[0] == "run"])
                    rep = index + 1
                    state["stage"] = "dispatch"
                    if candidate_fault:
                        trace_path = root / f"build/phase5/baseline-synthetic-candidate-case-one-{rep}.jsonl"
                        self.assertEqual(command, [client.relative_to(root).as_posix(),
                            rom.relative_to(root).as_posix(), "--fields", "5", "--peek", "0xff0000", "1",
                            "--dump-instruction-trace", trace_path.relative_to(root).as_posix()])
                        self.assertEqual(cwd, root)
                        self.assertGreater(timeout, 0)
                        self.assertLessEqual(timeout, 600)
                        state["calls"].append(("run", command))
                        if candidate_fault in ("oversized-trace", "malformed-trace"):
                            data = b" " * 1048577 if candidate_fault == "oversized-trace" else b"{\n"
                            os.write(game_reservation_fd(state, trace_path), data)
                        return SimpleNamespace(returncode=0, stdout='{"fields":5}\n', stderr="synthetic stderr")
                    self.assertEqual(command, ["python3", "-I", "tests/fixtures/phase4_game.py",
                        client.relative_to(root).as_posix(), "--report",
                        f"build/phase5/control-repetition-{rep}.json"])
                    self.assertEqual(cwd, root)
                    self.assertGreater(timeout, 0)
                    self.assertLessEqual(timeout, 600)
                    state["calls"].append(("run", command))
                    if fault == "run": raise RuntimeError("synthetic process boundary failure")
                    path = expected[rep - 1]
                    payload = {"rom_sha256": digest, "scenario_sha256": digest,
                               "oracle_sha256": digest, "source_sha256": digest,
                               "client_sha256": [digest], "build_configuration_sha256": digest,
                               "visual_observations": {"title_to_play_field_10_changed": True,
                                   "start_idle_to_moved_marker_field_19_changed": True},
                               "results": [{"id": "case-one"}]}
                    if fault == "malformed" and rep == 1: payload = b"{"
                    if fault == "cap" and rep == 1: payload = b" " * 1048577
                    if fault == "identity-mismatch" and rep == 1: payload["rom_sha256"] = "b" * 64
                    if fault == "predicate-mismatch" and rep == 1: payload["visual_observations"] = {}
                    if fault == "result-mismatch" and rep == 1: payload["results"] = [{"id": "wrong"}]
                    if isinstance(payload, bytes):
                        os.write(game_reservation_fd(state, path), payload)
                    else:
                        fd = game_reservation_fd(state, path)
                        os.write(fd, json.dumps(payload).encode())
                    if fault == "path-after" and rep == 1:
                        entry = root / "replacement-entry"
                        entry.write_bytes(b"after-dispatch replacement")
                        os.replace(entry, path)
                        info = os.lstat(path)
                        state["replacement"] = (path, "nonempty", (info.st_dev, info.st_ino), path.read_bytes())
                    return SimpleNamespace(returncode=1 if fault == "nonzero" else 0,
                                           stdout="synthetic stdout", stderr="synthetic stderr")

                def record_close(owner):
                    files = dict(owner.files)
                    directories = list(owner.directories)
                    self.assertEqual(set(files), expected_all, label)
                    fds = {entry[0] for entry in files.values()} | set(directories)
                    self.assertTrue(fds)
                    for fd in fds: os.fstat(fd)
                    snapshots = []
                    for path, (fd, parent_fd, leaf) in files.items():
                        held = os.fstat(fd)
                        visible = os.lstat(path)
                        visible_identity = (visible.st_dev, visible.st_ino, stat.S_IFMT(visible.st_mode))
                        if stat.S_ISLNK(visible.st_mode):
                            link_text = os.readlink(path)
                            target = Path(link_text)
                            if not target.is_absolute(): target = path.parent / target
                            entry_state = ("symlink", link_text, target.read_bytes())
                        else:
                            entry_state = ("regular", path.read_bytes())
                        if state["replacement"] and path == state["replacement"][0]:
                            self.assertNotEqual((held.st_dev, held.st_ino),
                                                (visible.st_dev, visible.st_ino), label)
                        else:
                            self.assertEqual((held.st_dev, held.st_ino),
                                             (visible.st_dev, visible.st_ino), label)
                        snapshots.append((fd, (held.st_dev, held.st_ino), path,
                                          visible_identity, entry_state))
                    state["closed"].append((files, directories, snapshots, fds))
                    try:
                        original_close(owner)
                    finally:
                        for fd in fds:
                            with self.assertRaises(OSError) as error: os.fstat(fd)
                            self.assertEqual(error.exception.errno, errno.EBADF)
                        self.assertFalse(owner.files)
                        self.assertFalse(owner.directories)
                    for _fd, held_identity, path, before_identity, before_state in snapshots:
                        after = os.lstat(path)
                        after_identity = (after.st_dev, after.st_ino, stat.S_IFMT(after.st_mode))
                        self.assertEqual(after_identity, before_identity, f"{label}: {path}")
                        if stat.S_ISLNK(after.st_mode):
                            after_link = os.readlink(path)
                            target = Path(after_link)
                            if not target.is_absolute(): target = path.parent / target
                            after_state = ("symlink", after_link, target.read_bytes())
                        else:
                            after_state = ("regular", path.read_bytes())
                        self.assertEqual(after_state, before_state, f"{label}: {path}")
                        if not (state["replacement"] and path == state["replacement"][0]):
                            self.assertEqual(after_identity[:2], held_identity, f"{label}: {path}")
                    if close_error and sys.exc_info()[0] is None:
                        raise OSError("synthetic post-close failure")

                def write(owner, path, data):
                    state["writes"].append(Path(path))
                    state["stage"] = "write:" + Path(path).name
                    if fault == "write:" + Path(path).name:
                        raise OSError("synthetic publication failure")
                    original_write(owner, path, data)

                original_validate = game.OutputReservations.validate
                def validate(owner, path):
                    if fault == "final-identity" and len(state["writes"]) == 3:
                        state["stage"] = "final-identity"
                        raise RuntimeError("synthetic final identity validation failure")
                    original_validate(owner, path)

                original_dumps = json.dumps
                def scoped_dumps(value, *args, **kwargs):
                    schema = value.get("schema") if isinstance(value, dict) else None
                    target = {"serialize:process": "genewhip-phase5-process-v1",
                              "serialize:report": "synthetic-report-v1",
                              "serialize:inventory": "genewhip-phase5-failure-inventory-v1"}.get(fault)
                    if target and schema == target:
                        state["stage"] = "serialization"
                        raise RuntimeError("synthetic targeted serialization failure")
                    return original_dumps(value, *args, **kwargs)

                real_os_write = os.write
                def scoped_os_write(fd, data):
                    target = root / "evidence/phase5-baseline-process.json"
                    owner = state.get("owner")
                    if fault == "os-write" and owner and owner.files[target][0] == fd:
                        state["stage"] = "descriptor-write"
                        raise OSError("synthetic descriptor write failure")
                    return real_os_write(fd, data)

                def forbid_unlink(path, *args, **kwargs):
                    state["unlink"].append(path)
                    raise AssertionError("collector attempted unlink")

                def game_reservation_fd(state, path):
                    # Set by the reservation wrapper after production reserve_outputs returns.
                    return state["owner"].files[path][0]

                def reserve(*args, **kwargs):
                    owner = original_reserve(*args, **kwargs)
                    state["owner"] = owner
                    if replacement:
                        path = expected[0]
                        temp_entry = root / "replacement-entry"
                        temp_entry.write_bytes(replacement[1])
                        if replacement[0] == "symlink":
                            target_path = root / "owned-replacement-target"
                            target_path.write_bytes(replacement[1])
                            original_unlink(path)
                            path.symlink_to(target_path)
                        else:
                            os.replace(temp_entry, path)
                        info = os.lstat(path)
                        state["replacement"] = (path, replacement[0], (info.st_dev, info.st_ino),
                            os.readlink(path) if os.path.islink(path) else path.read_bytes())
                    state["stage"] = "reserved"
                    return owner

                original_reserve = game.reserve_outputs
                def admission(fixture_id):
                    self.assertEqual(fixture_id, active_cases[0]["fixture_id"])
                    state["stage"] = "admission"
                    if fault == "admission": raise RuntimeError("synthetic admission failure")
                    return rom

                def remaining(_start):
                    if fault == "remaining":
                        state["stage"] = "remaining"
                        raise RuntimeError("synthetic timing failure")
                    return 10

                def identity(path):
                    if fault == "rom-identity" and Path(path) == rom:
                        return {"sha256": "b" * 64}
                    return file_identity(path)

                original_read_text = Path.read_text
                def scoped_read_text(path, *args, **kwargs):
                    path = Path(path)
                    if candidate_fault and path == scenario_file:
                        state["stage"] = "candidate-scenario-read"
                    if candidate_fault == "malformed-trace" and path.name.endswith(".jsonl"):
                        state["stage"] = "candidate-trace-read"
                    return original_read_text(path, *args, **kwargs)

                original_stat = Path.stat
                def scoped_stat(path, *args, **kwargs):
                    path = Path(path)
                    if candidate_fault == "oversized-trace" and path.name.endswith(".jsonl"):
                        state["stage"] = "candidate-trace-size"
                    return original_stat(path, *args, **kwargs)

                with mock.patch.object(game, "ROOT", root), mock.patch.object(game, "CLIENT", client), \
                     mock.patch.object(game, "ROSTER", roster_path), mock.patch.object(game, "REPORT", report_path), \
                     mock.patch.object(game, "load_baseline", return_value=module), \
                     mock.patch.object(game, "admitted", side_effect=admission), \
                     mock.patch.object(game, "remaining", side_effect=remaining), \
                     mock.patch.object(game, "reserve_outputs", side_effect=reserve), \
                     mock.patch.object(game.OutputReservations, "close", new=record_close), \
                     mock.patch.object(game.OutputReservations, "write", new=write), \
                     mock.patch.object(game.OutputReservations, "validate", new=validate), \
                     mock.patch.object(game.json, "dumps", side_effect=scoped_dumps), \
                     mock.patch.object(Path, "read_text", new=scoped_read_text), \
                     mock.patch.object(Path, "stat", new=scoped_stat), \
                     mock.patch("os.unlink", side_effect=forbid_unlink), \
                     mock.patch("os.write", side_effect=scoped_os_write), \
                     mock.patch.object(process, "run", side_effect=fake_run, create=True), \
                     mock.patch.object(module, "file_identity", side_effect=identity):
                    try:
                        result = game.collect()
                    except BaseException as error:
                        if fault is None and not close_error: raise
                        expected_errors = {"admission": RuntimeError, "rom-identity": ValueError, "nonzero": ValueError,
                            "malformed": json.JSONDecodeError, "screening": json.JSONDecodeError,
                            "os-write": OSError, "cap": ValueError,
                            "identity-mismatch": ValueError, "predicate-mismatch": ValueError,
                            "result-mismatch": ValueError, "path-before": ValueError,
                            "path-after": ValueError, "final-identity": RuntimeError,
                            "validate_report": RuntimeError, "validate_handoff": RuntimeError,
                            "malformed-scenario": json.JSONDecodeError,
                            "malformed-budget": ValueError, "oversized-trace": ValueError,
                            "malformed-trace": json.JSONDecodeError}
                        expected_error = expected_errors.get(fault,
                            OSError if (fault and fault.startswith("write:")) or close_error else RuntimeError)
                        self.assertIsInstance(error, expected_error, f"{label}: {error!r}")
                        expected_stages = {None: "validate_handoff", "admission": "admission", "rom-identity": "admission",
                            "remaining": "remaining", "run": "dispatch", "nonzero": "dispatch",
                            "malformed": "dispatch", "cap": "dispatch",
                            "identity-mismatch": "dispatch", "predicate-mismatch": "dispatch",
                            "result-mismatch": "dispatch", "path-before": "admission",
                            "path-after": "dispatch", "project_records": "project_records",
                            "public": "public-failed", "screening": "validate_report",
                            "inventory-public": "inventory-public", "serialize:process": "serialization",
                            "serialize:report": "serialization", "serialize:inventory": "serialization",
                            "validate_report": "validate_report", "validate_handoff": "validate_handoff",
                            "final-identity": "final-identity", "os-write": "descriptor-write",
                            "write:phase5-baseline-process.json": "write:phase5-baseline-process.json",
                            "write:custom-report.json": "write:custom-report.json",
                            "write:phase5-failure-inventory.json": "write:phase5-failure-inventory.json",
                            "malformed-scenario": "candidate-scenario-read",
                            "malformed-budget": "candidate-scenario-read",
                            "oversized-trace": "candidate-trace-size",
                            "malformed-trace": "candidate-trace-read"}
                        self.assertEqual(state["stage"], expected_stages.get(fault, "reserved"), label)
                        result = None
                    # Descriptor checks happen inside close before later filesystem calls.
                    self.assertEqual(len(state["closed"]), 1, label)
                    self.assertEqual(state["unlink"], [])
                    if result is not None:
                        self.assertEqual(state["writes"], [root / "evidence/phase5-baseline-process.json",
                            report_path, root / "evidence/phase5-failure-inventory.json"])
                        self.assertEqual(result, json.loads(report_path.read_text()))
                        receipt_doc = json.loads((root / "evidence/phase5-baseline-process.json").read_text())
                        inventory_doc = json.loads((root / "evidence/phase5-failure-inventory.json").read_text())
                        self.assertEqual(receipt_doc["schema"], "genewhip-phase5-process-v1")
                        self.assertEqual(inventory_doc["schema"], "genewhip-phase5-failure-inventory-v1")
                        self.assertEqual(inventory_doc["baseline_sha256"],
                            __import__("hashlib").sha256(game.canonical(result)).hexdigest())
                    if state["replacement"]:
                        path, kind, inode, payload = state["replacement"]
                        info = os.lstat(path)
                        self.assertEqual((info.st_dev, info.st_ino), inode)
                        self.assertEqual(os.readlink(path) if kind == "symlink" else path.read_bytes(), payload)
                    else:
                        for path in expected_all:
                            info = os.lstat(path)
                            self.assertTrue(__import__("stat").S_ISREG(info.st_mode))
                    return state, result

        # First RED exposed an identity assertion in this harness (the collector loads
        # the JSON roster into a distinct, equal mapping); the later GREEN uses equality.
        state, result = exercise()
        self.assertIsInstance(result, dict)
        self.assertEqual(len([call for call in state["calls"] if call[0] == "run"]), 2)
        self.assertEqual([Path(p).name for p in state["writes"]], [
            "phase5-baseline-process.json", "custom-report.json", "phase5-failure-inventory.json"])
        for family, faults in (("admission", ("admission", "rom-identity")),
            ("execution", ("remaining", "run", "nonzero", "malformed", "cap",
                           "identity-mismatch", "predicate-mismatch", "result-mismatch",
                           "path-before", "path-after")),
            ("projection", ("project_records", "public", "serialize:process",
                             "validate_report", "screening", "inventory-public",
                             "serialize:report", "serialize:inventory", "validate_handoff",
                             "final-identity")),
            ("publication", ("write:phase5-baseline-process.json", "write:custom-report.json",
                              "write:phase5-failure-inventory.json", "os-write"))):
            for fault in faults:
                replacement_case = ("empty", b"") if fault == "path-before" else None
                with self.subTest(family=family, fault=fault):
                    exercise(fault, fault=fault, replacement=replacement_case)
        for kind, data in (("empty", b""), ("nonempty", b"kept bytes"),
                           ("symlink", b"linked target")):
            with self.subTest(family="replacement", kind=kind):
                exercise("path-before", fault="path-before", replacement=(kind, data))
        with self.subTest(family="close", outcome="success"):
            exercise("close-success", close_error=True)
        with self.subTest(family="close", outcome="active-error"):
            exercise("admission", fault="admission", close_error=True)
        for candidate_fault in ("malformed-scenario", "malformed-budget",
                                "oversized-trace", "malformed-trace"):
            with self.subTest(family="candidate", fault=candidate_fault):
                state, result = exercise(candidate_fault, fault=candidate_fault,
                                         candidate_fault=candidate_fault)
                self.assertIsNone(result)
                expected_runs = 0 if candidate_fault in ("malformed-scenario", "malformed-budget") else 1
                self.assertEqual(len([call for call in state["calls"] if call[0] == "run"]), expected_runs)

    def test_collection_reserves_all_destinations_before_admission(self):
        game = self._load_game("phase5_game_complete_preflight")
        roster = {"client": {"sha256": "a" * 64}, "cases": [
            {"fixture_id": "synthetic", "kind": "control", "case_id": "x",
             "rom": {"sha256": "b" * 64}}]}
        roles = ["report", "phase5-baseline-process.json", "phase5-failure-inventory.json",
                 "control-repetition-1.json"]
        for role in roles:
            with self.subTest(role=role), tempfile.TemporaryDirectory(prefix="gw-phase5-complete-preflight-") as temp:
                root = Path(temp).resolve()
                roster_path = root / "roster.json"
                roster_path.write_text(json.dumps(roster))
                report_path = root / "evidence/custom-report.json"
                target = {"report": report_path,
                    "phase5-baseline-process.json": root / "evidence/phase5-baseline-process.json",
                    "phase5-failure-inventory.json": root / "evidence/phase5-failure-inventory.json",
                    "control-repetition-1.json": root / "build/phase5/control-repetition-1.json"}[role]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"preserve exact bytes")
                client = root / "client"
                module = SimpleNamespace(validate_roster=mock.Mock(),
                    file_identity=mock.Mock(return_value=roster["client"]), process_tools=mock.Mock())
                admission = mock.Mock()
                with mock.patch.object(game, "ROOT", root), mock.patch.object(game, "CLIENT", client), \
                     mock.patch.object(game, "ROSTER", roster_path), mock.patch.object(game, "REPORT", report_path), \
                     mock.patch.object(game, "load_baseline", return_value=module), mock.patch.object(game, "admitted", admission):
                    with self.assertRaises((FileExistsError, ValueError)):
                        game.collect()
                self.assertEqual(target.read_bytes(), b"preserve exact bytes")
                self.assertEqual(admission.call_count, 0)
                self.assertEqual(module.process_tools.call_count, 1)

    def test_collection_rejects_output_aliases(self):
        game = self._load_game("phase5_game_alias_preflight")
        with tempfile.TemporaryDirectory(prefix="gw-phase5-alias-") as temp:
            root = Path(temp).resolve()
            roster = {"client": {"sha256": "a" * 64}, "cases": [
                {"fixture_id": "synthetic", "kind": "control", "case_id": "x",
                 "rom": {"sha256": "b" * 64}}]}
            roster_path = root / "roster.json"
            roster_path.write_text(json.dumps(roster))
            output = root / "build/phase5/control-repetition-1.json"
            module = SimpleNamespace(validate_roster=mock.Mock(),
                file_identity=mock.Mock(return_value=roster["client"]), process_tools=mock.Mock())
            admission = mock.Mock()
            with mock.patch.object(game, "ROOT", root), mock.patch.object(game, "CLIENT", root / "client"), \
                 mock.patch.object(game, "ROSTER", roster_path), mock.patch.object(game, "REPORT", output), \
                 mock.patch.object(game, "load_baseline", return_value=module), mock.patch.object(game, "admitted", admission):
                with self.assertRaises(ValueError): game.collect()
            self.assertEqual(admission.call_count, 0)
            with self.assertRaises(ValueError):
                game.reserve_outputs(root, roster, output)
            target = root / "evidence/phase5-baseline-process.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"preserve")
            with self.assertRaises((FileExistsError, ValueError)):
                game.reserve_outputs(root, roster, root / "evidence" / ".." / "evidence" / target.name)
            self.assertEqual(target.read_bytes(), b"preserve")
            link = root / "selected-report.json"
            link.symlink_to(target)
            (root / "evidence/phase5-failure-inventory.json").write_bytes(b"inventory")
            fake_base = SimpleNamespace(loader=SimpleNamespace(exec_module=lambda module: None))
            with mock.patch.object(game, "ROOT", root), mock.patch.object(game, "CLIENT", root / "client"), \
                 mock.patch.object(game, "ROSTER", root / "roster.json"), \
                 mock.patch.object(game, "REPORT", root / "old-report.json"), \
                 mock.patch.object(game, "collect", return_value={"records": [], "collection": {"elapsed_seconds": 0}}), \
                 mock.patch("importlib.util.spec_from_file_location", return_value=fake_base), \
                 mock.patch("importlib.util.module_from_spec", return_value=SimpleNamespace(loader=fake_base.loader)), \
                 mock.patch.object(sys, "argv", ["phase5_game.py", "--collect", "client", "--output", str(link)]):
                self.assertEqual(game.main(), 0)
                self.assertEqual(game.REPORT, link)
                self.assertTrue(link.is_symlink())

    def test_collection_final_outputs_use_owned_descriptors(self):
        game = self._load_game("phase5_game_owned_publication")
        with tempfile.TemporaryDirectory(prefix="gw-phase5-owned-publication-") as temp:
            root = Path(temp).resolve()
            roster = {"cases": [{"fixture_id": "synthetic", "kind": "control", "case_id": "x"}]}
            report = root / "evidence/report.json"
            held = game.reserve_outputs(root, roster, report)
            try:
                data = b'{"owned":true}\n'
                held.write(report, data)
                self.assertEqual(report.read_bytes(), data)
                original = held.files[report][0]
                replacement = root / "replacement"
                replacement.write_bytes(b"replacement survives")
                report.unlink()
                report.symlink_to(replacement)
                with self.assertRaises(ValueError): held.write(report, b"must not redirect")
                self.assertEqual(replacement.read_bytes(), b"replacement survives")
                self.assertEqual(os.fstat(original).st_size, len(data))
            finally:
                held.close()
            with self.assertRaises(OSError): os.fstat(original)

    def test_preflight_rejects_existing_report_and_trace_outputs(self):
        spec = importlib.util.spec_from_file_location(
            "phase5_game", ROOT / "tests/fixtures/phase5_game.py")
        game = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(game)
        roster = {
            "client": {"sha256": "a" * 64},
            "cases": [
                {"fixture_id": "synthetic-control", "kind": "control", "case_id": "control",
                 "rom": {"sha256": "b" * 64}},
                {"fixture_id": "synthetic-candidate", "kind": "candidate", "case_id": "a",
                 "rom": {"sha256": "c" * 64}},
                {"fixture_id": "synthetic-candidate", "kind": "candidate", "case_id": "b",
                 "rom": {"sha256": "c" * 64}},
            ],
        }
        expected_outputs = [
            ROOT / "build/phase5/control-repetition-1.json",
            ROOT / "build/phase5/control-repetition-2.json",
            ROOT / "build/phase5/baseline-synthetic-candidate-a-1.jsonl",
            ROOT / "build/phase5/baseline-synthetic-candidate-a-2.jsonl",
            ROOT / "build/phase5/baseline-synthetic-candidate-b-1.jsonl",
            ROOT / "build/phase5/baseline-synthetic-candidate-b-2.jsonl",
        ]

        for destination_index, as_symlink in ((0, False), (0, True), (2, False), (2, True), (5, True)):
            with self.subTest(destination=destination_index, symlink=as_symlink), \
                    tempfile.TemporaryDirectory(prefix="gw-phase5-output-reservation-") as temp:
                root = Path(temp).resolve()
                outputs = [root / path.relative_to(ROOT) for path in expected_outputs]
                output = outputs[destination_index]
                output.parent.mkdir(parents=True, exist_ok=True)
                target = root / "preserve-target.bin"
                target.write_bytes(b"preserve target bytes")
                if as_symlink:
                    output.symlink_to(target)
                else:
                    output.write_bytes(b"pre-existing output bytes")
                roster_path = root / "roster.json"
                roster_path.write_text(json.dumps(roster))
                client = root / "build/phase5/tools/session/gw_headless"
                child = mock.Mock(return_value=SimpleNamespace(returncode=1, stdout="", stderr=""))
                process = SimpleNamespace(run=child)
                def file_identity(path):
                    return roster["client"] if Path(path) == client else roster["cases"][0]["rom"]
                module = SimpleNamespace(
                    validate_roster=mock.Mock(), file_identity=file_identity,
                    process_tools=mock.Mock(return_value=process))
                admission = mock.Mock(return_value=root / "unused.rom")
                with mock.patch.object(game, "ROOT", root), \
                        mock.patch.object(game, "CLIENT", client), \
                        mock.patch.object(game, "ROSTER", roster_path), \
                        mock.patch.object(game, "REPORT", root / "evidence/report.json"), \
                        mock.patch.object(game, "load_baseline", return_value=module), \
                        mock.patch.object(game, "admitted", admission):
                    with self.assertRaises((FileExistsError, ValueError)):
                        game.collect()

                self.assertTrue(output.is_symlink() if as_symlink else output.is_file())
                if as_symlink:
                    self.assertEqual(output.resolve(), target)
                    self.assertEqual(target.read_bytes(), b"preserve target bytes")
                else:
                    self.assertEqual(output.read_bytes(), b"pre-existing output bytes")
                self.assertEqual(child.call_count, 0)
                self.assertEqual(admission.call_count, 0)
                self.assertTrue(all(path.is_file() and path.stat().st_size == 0
                                    for index, path in enumerate(outputs)
                                    if index < destination_index))
                self.assertFalse(any(path.exists() or path.is_symlink() for index, path in enumerate(outputs)
                                     if index > destination_index))

        with tempfile.TemporaryDirectory(prefix="gw-phase5-output-reservation-clean-") as temp:
            root = Path(temp).resolve()
            outputs = [root / path.relative_to(ROOT) for path in expected_outputs]
            held = game.reserve_outputs(root, roster, root / "evidence/report.json")
            self.assertTrue(all(path.is_file() and path.stat().st_size == 0 for path in outputs))
            held.close()

    def test_failed_admission_cleans_owned_empty_reservations(self):
        spec = importlib.util.spec_from_file_location(
            "phase5_game", ROOT / "tests/fixtures/phase5_game.py")
        game = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(game)
        roster = {"client": {"sha256": "a" * 64}, "cases": [
            {"fixture_id": "synthetic-control", "kind": "control", "case_id": "control",
             "rom": {"sha256": "b" * 64}},
            {"fixture_id": "synthetic-candidate", "kind": "candidate", "case_id": "a",
             "rom": {"sha256": "c" * 64}},
        ]}
        expected = game.expected_outputs(Path("/synthetic-root"), roster)

        for preserve in (None, "nonempty", "symlink"):
            with self.subTest(preserve=preserve), tempfile.TemporaryDirectory(
                    prefix="gw-phase5-failed-admission-") as temp:
                root = Path(temp).resolve()
                outputs = [root / path.relative_to(Path("/synthetic-root")) for path in expected]
                roster_path = root / "roster.json"
                roster_path.write_text(json.dumps(roster))
                client = root / "build/phase5/tools/session/gw_headless"
                child = mock.Mock()
                process = SimpleNamespace(run=child)
                module = SimpleNamespace(validate_roster=mock.Mock(),
                    file_identity=mock.Mock(return_value=roster["client"]),
                    process_tools=mock.Mock(return_value=process))
                target = root / "preserve-target.bin"
                target.write_bytes(b"target")

                def fail_admission(_fixture_id):
                    if preserve == "nonempty":
                        outputs[0].write_bytes(b"keep these bytes")
                    elif preserve == "symlink":
                        outputs[0].unlink()
                        outputs[0].symlink_to(target)
                    raise RuntimeError("admission failed")

                with mock.patch.object(game, "ROOT", root), \
                        mock.patch.object(game, "CLIENT", client), \
                        mock.patch.object(game, "ROSTER", roster_path), \
                        mock.patch.object(game, "REPORT", root / "evidence/report.json"), \
                        mock.patch.object(game, "load_baseline", return_value=module), \
                        mock.patch.object(game, "admitted", side_effect=fail_admission):
                    with self.assertRaisesRegex(RuntimeError, "admission failed"):
                        game.collect()

                self.assertEqual(child.call_count, 0)
                if preserve is None:
                    self.assertTrue(all(path.is_file() and path.stat().st_size == 0 for path in outputs))
                    with self.assertRaises((FileExistsError, ValueError)):
                        game.reserve_outputs(root, roster)
                    self.assertTrue(all(path.is_file() and path.stat().st_size == 0 for path in outputs))
                else:
                    self.assertEqual(outputs[0].is_symlink(), preserve == "symlink")
                    if preserve == "symlink":
                        self.assertEqual(outputs[0].resolve(), target)
                        self.assertEqual(target.read_bytes(), b"target")
                    else:
                        self.assertEqual(outputs[0].read_bytes(), b"keep these bytes")
                    self.assertTrue(all(path.is_file() and path.stat().st_size == 0 for path in outputs[1:]))

    def test_failed_reservation_preserves_empty_replacement(self):
        game = baseline.load_module("phase5_game_empty_replacement", ROOT / "tests/fixtures/phase5_game.py")
        roster = {"client": {"sha256": "a" * 64}, "cases": [
            {"fixture_id": "synthetic-control", "kind": "control", "case_id": "control",
             "rom": {"sha256": "b" * 64}},
            {"fixture_id": "synthetic-candidate", "kind": "candidate", "case_id": "a",
             "rom": {"sha256": "c" * 64}},
        ]}
        expected = game.expected_outputs(Path("/synthetic-root"), roster)
        with tempfile.TemporaryDirectory(prefix="gw-phase5-empty-replacement-") as temp:
            root = Path(temp).resolve()
            outputs = [root / path.relative_to(Path("/synthetic-root")) for path in expected]
            roster_path = root / "roster.json"
            roster_path.write_text(json.dumps(roster))
            client = root / "build/phase5/tools/session/gw_headless"
            process = SimpleNamespace(run=mock.Mock())
            module = SimpleNamespace(validate_roster=mock.Mock(),
                file_identity=mock.Mock(return_value=roster["client"]),
                process_tools=mock.Mock(return_value=process))
            original_unlink = os.unlink
            original_identity = {}
            replacement_identity = {}
            delete_calls = []

            def fail_admission(_fixture_id):
                with outputs[0].open("rb") as held_original:
                    original_identity.update({
                        "device": os.fstat(held_original.fileno()).st_dev,
                        "inode": os.fstat(held_original.fileno()).st_ino})
                    original_unlink(outputs[0])
                    outputs[0].write_bytes(b"")
                    replaced = outputs[0].stat()
                    replacement_identity.update(device=replaced.st_dev, inode=replaced.st_ino)
                    self.assertNotEqual((original_identity["device"], original_identity["inode"]),
                                        (replacement_identity["device"], replacement_identity["inode"]))
                    raise RuntimeError("admission failed")

            with mock.patch.object(game, "ROOT", root), \
                    mock.patch.object(game, "CLIENT", client), \
                    mock.patch.object(game, "ROSTER", roster_path), \
                    mock.patch.object(game, "REPORT", root / "evidence/report.json"), \
                    mock.patch.object(game, "load_baseline", return_value=module), \
                    mock.patch.object(game, "admitted", side_effect=fail_admission), \
                    mock.patch.object(game.os, "unlink", side_effect=lambda *a, **k: delete_calls.append((a, k))):
                with self.assertRaisesRegex(RuntimeError, "admission failed"):
                    game.collect()

            self.assertEqual(delete_calls, [])
            self.assertEqual(process.run.call_count, 0)
            self.assertTrue(outputs[0].is_file())
            self.assertEqual(outputs[0].stat().st_size, 0)
            self.assertEqual((outputs[0].stat().st_dev, outputs[0].stat().st_ino),
                             (replacement_identity["device"], replacement_identity["inode"]))
            self.assertTrue(all(path.is_file() and path.stat().st_size == 0 for path in outputs[1:]))
            with self.assertRaises((FileExistsError, ValueError)):
                game.reserve_outputs(root, roster)

        with tempfile.TemporaryDirectory(prefix="gw-phase5-partial-reservation-") as temp:
            root = Path(temp).resolve()
            outputs = [root / path.relative_to(Path("/synthetic-root")) for path in expected]
            outputs[1].parent.mkdir(parents=True, exist_ok=True)
            outputs[1].write_bytes(b"pre-existing collision")
            real_open = os.open
            real_unlink = os.unlink
            first_fd = None
            original_identity = {}
            replacement_identity = {}
            delete_calls = []

            def fail_late_open(path, flags, *args, **kwargs):
                nonlocal first_fd
                if kwargs.get("dir_fd") is not None and path == outputs[1].name:
                    self.assertIsNotNone(first_fd)
                    original = os.fstat(first_fd)
                    original_identity.update(device=original.st_dev, inode=original.st_ino)
                    real_unlink(outputs[0])
                    outputs[0].write_bytes(b"")
                    replacement = outputs[0].stat()
                    replacement_identity.update(device=replacement.st_dev, inode=replacement.st_ino)
                    self.assertNotEqual((original_identity["device"], original_identity["inode"]),
                                        (replacement_identity["device"], replacement_identity["inode"]))
                fd = real_open(path, flags, *args, **kwargs)
                if kwargs.get("dir_fd") is not None and path == outputs[0].name:
                    first_fd = fd
                return fd

            with mock.patch.object(game.os, "open", side_effect=fail_late_open), \
                    mock.patch.object(game.os, "unlink", side_effect=lambda *a, **k: delete_calls.append((a, k))):
                with self.assertRaises(ValueError):
                    game.reserve_outputs(root, roster)

            self.assertEqual(delete_calls, [])
            self.assertTrue(outputs[0].is_file())
            self.assertEqual(outputs[0].stat().st_size, 0)
            self.assertEqual((outputs[0].stat().st_dev, outputs[0].stat().st_ino),
                             (replacement_identity["device"], replacement_identity["inode"]))
            self.assertEqual(outputs[1].read_bytes(), b"pre-existing collision")

        with tempfile.TemporaryDirectory(prefix="gw-phase5-reservation-fstat-failure-") as temp:
            root = Path(temp).resolve()
            real_open = os.open
            real_fstat = os.fstat
            opened_fds = []

            def record_open(path, flags, *args, **kwargs):
                fd = real_open(path, flags, *args, **kwargs)
                if kwargs.get("dir_fd") is not None and flags & os.O_CREAT:
                    opened_fds.append(fd)
                return fd

            def fail_fstat(_fd):
                raise OSError("injected metadata failure")

            with mock.patch.object(game.os, "open", side_effect=record_open), \
                    mock.patch.object(game.os, "fstat", side_effect=fail_fstat):
                with self.assertRaisesRegex(OSError, "injected metadata failure"):
                    game.reserve_outputs(root, roster)

            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError):
                real_fstat(opened_fds[0])

    def test_tracer_diagnostic_rom_rejects_outside_symlink(self):
        with tempfile.TemporaryDirectory(prefix="gw-phase5-build-input-") as temp:
            root = Path(temp).resolve()
            build = root / "build/desktop"
            client = build / "tools/session/gw_headless"
            client.parent.mkdir(parents=True)
            client.write_bytes(b"selected client")
            (build / "CMakeCache.txt").write_text("selected build")
            diagnostic = build / "diagnostic.bin"
            diagnostic.write_bytes(b"exact generated diagnostic")
            with mock.patch.object(baseline, "ROOT", root):
                self.assertEqual(baseline.diagnostic_rom_path(client), Path("build/desktop/diagnostic.bin"))
                diagnostic.unlink()
                with self.assertRaisesRegex(ValueError, "tracer diagnostic ROM is missing"):
                    baseline.diagnostic_rom_path(client)
                escaped = root.parent / (root.name + "-outside-diagnostic.bin")
                escaped.write_bytes(b"outside")
                self.addCleanup(lambda: escaped.unlink(missing_ok=True))
                diagnostic.symlink_to(escaped)
                with self.assertRaisesRegex(ValueError, "tracer diagnostic ROM is outside"):
                    baseline.diagnostic_rom_path(client)

    def test_tracer_diagnostic_rom_is_selected_build_input(self):
        with tempfile.TemporaryDirectory(prefix="gw-phase5-build-input-") as temp:
            root = Path(temp).resolve()
            build = root / "build/desktop"
            client = build / "tools/session/gw_headless"
            client.parent.mkdir(parents=True)
            client.write_bytes(b"selected client")
            (build / "CMakeCache.txt").write_text("selected build")
            diagnostic = build / "diagnostic.bin"
            diagnostic.write_bytes(b"exact generated diagnostic")
            with mock.patch.object(baseline, "ROOT", root):
                self.assertEqual(baseline.diagnostic_rom_path(client), Path("build/desktop/diagnostic.bin"))
                diagnostic.unlink()
                with self.assertRaisesRegex(ValueError, "tracer diagnostic ROM is missing"):
                    baseline.diagnostic_rom_path(client)

    def test_control_admission_preserves_existing_file_and_symlink(self):
        spec = importlib.util.spec_from_file_location("phase5_game", ROOT / "tests/fixtures/phase5_game.py")
        game = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(game)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            old_path = root / "build/phase5/control-admission-manifest.json"
            old_path.parent.mkdir(parents=True)
            rom = root / "control.bin"
            rom.write_bytes(b"test ROM")
            target = root / "preserve.txt"
            target.write_text("preserve target")
            for symlink in (False, True):
                if symlink:
                    old_path.symlink_to(target)
                else:
                    old_path.write_text("preserve file")
                runner = mock.Mock(return_value=SimpleNamespace(returncode=0, stdout=str(rom), stderr=""))
                module = SimpleNamespace(process_tools=lambda: SimpleNamespace(run=runner))
                with mock.patch.object(game, "ROOT", root), mock.patch.object(game, "load_baseline", return_value=module):
                    self.assertEqual(game.admitted("genewhip-independent-game-v2"), rom)
                command = runner.call_args.args[0]
                self.assertEqual(command[command.index("--manifest") + 1], "fixtures/manifest.json")
                self.assertEqual(old_path.read_text(), "preserve target" if symlink else "preserve file")
                self.assertEqual(old_path.is_symlink(), symlink)
                self.assertEqual(target.read_text(), "preserve target")
                old_path.unlink()

    def test_valid_record_round_trips(self):
        value = row()
        self.assertEqual(records.validate_record(value), value)

    def test_status_only_pass_is_rejected(self):
        value = row()
        del value["observations"]
        with self.assertRaisesRegex(ValueError, "observations"):
            records.validate_record(value)

    def test_wrong_identity_is_rejected_by_case_key(self):
        value = row()
        other = row(rom_sha256="9" * 64)
        self.assertNotEqual(records.case_key(value), records.case_key(other))

    def test_reordered_stage_history_is_rejected(self):
        document = {"schema": records.SCHEMA, "records": [
            row(stage=stage) for stage in ("build", "documentary", "reference", "core")
        ]}
        with self.assertRaisesRegex(ValueError, "in order"):
            records.validate_dataset(document)

    def test_empty_denominator_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-empty"):
            records.validate_dataset({"schema": records.SCHEMA, "records": []})

    def test_duplicate_stage_identity_is_rejected(self):
        duplicate = row(stage="documentary")
        document = {"schema": records.SCHEMA, "records": [
            duplicate, dict(duplicate), row(stage="reference"), row(stage="core")
        ]}
        with self.assertRaisesRegex(ValueError, "duplicate case/stage"):
            records.validate_dataset(document)

    def test_identity_mutation_between_stages_is_rejected(self):
        document = {"schema": records.SCHEMA, "records": [
            row(stage=stage) for stage in records.STAGES
        ]}
        document["records"][2]["source_revision"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "identity changed"):
            records.validate_dataset(document)

    def test_historical_infrastructure_spellings_convert_explicitly(self):
        self.assertEqual(records.convert_historical_status(1, "infrastructure_error"),
                         "infrastructure-error")
        self.assertEqual(records.convert_historical_status("phase4-v1", "infrastructure-error"),
                         "infrastructure-error")

    def test_unknown_historical_pair_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "schema/status"):
            records.convert_historical_status(2, "infrastructure_error")

    def test_historical_spelling_is_bound_to_its_source_schema(self):
        with self.assertRaisesRegex(ValueError, "schema/status"):
            records.convert_historical_status(1, "infrastructure-error")

    def test_tracer_output_is_confined_to_dedicated_build_path(self):
        self.assertEqual(baseline.tracer_output_path(Path("build/phase5/phase5-tracer.json")),
                         ROOT / "build/phase5/phase5-tracer.json")
        with self.assertRaisesRegex(ValueError, "build/phase5/phase5-tracer.json"):
            baseline.tracer_output_path(ROOT / "docs/overwrite.md")

    def roster(self):
        identity = lambda name: {"path": name, "sha256": "a" * 64, "bytes": 1}
        source_cases = json.loads((ROOT / "fixtures/independent-game-v2/scenario.json").read_text())["cases"]
        cases = []
        for fixture, kind, ids in (
            ("synthetic-control", "control", [c["id"] for c in source_cases]),
            ("synthetic-a", "candidate", ["a", "b", "c"]),
            ("synthetic-b", "candidate", ["a", "b", "c"]),
        ):
            for case_id in ids:
                case = {"fixture_id": fixture, "title_id": fixture, "case_id": case_id,
                        "kind": kind, "profile": "VA3-NTSC-U", "input_sha256": "a" * 64,
                        "input_events": [], "input_program": {"kind": "synthetic"}}
                for name in ("source", "build", "toolchain", "rom", "scenario", "oracle", "reference_evidence",
                             "admission", "recipe", "materials", "notices", "route_input_schedule",
                             "route_input_program", "reference_script", "reference_executable", "reference_build"):
                    case[name] = identity("synthetic/" + name)
                if kind == "control":
                    source = next(c for c in source_cases if c["id"] == case_id)
                    case.update(expectations=source["expect"], fields=source["frames"])
                cases.append(case)
        return {"schema": baseline.ROSTER_SCHEMA, "case_count": 12, "repetitions": [1, 2],
                "stages": list(baseline.STAGES), "cases": cases,
                **{name: identity("synthetic/" + name) for name in baseline.ROSTER_IDENTITIES}}

    def report(self):
        roster = self.roster()
        proofs = []
        for case in roster["cases"]:
            for rep in (1, 2):
                observation = None
                if case["kind"] == "control":
                    e = case["expectations"]
                    observation = {"id": case["case_id"], "outcome": "pass", "fields": case["fields"],
                        "unsupported": 0, "play_state": e["play_state"], "position": e["position_min"],
                        "psg": e["psg_writes"], "ac_range": 100 if e["psg_writes"] else 0,
                        "machine_digest": "a" * 16}
                proofs.append({"fixture_id": case["fixture_id"], "case_id": case["case_id"],
                    "repetition": rep, "client_sha256": roster["client"]["sha256"], "returncode": 0 if observation else 1,
                    "observation": observation, "rejection": None if observation else "invalid-rom",
                    "requested_fields": 60, "command": ["synthetic-unit-process"], "wall_seconds": .01})
        self.receipts = {"context": "synthetic-unit", "processes": proofs}
        return roster, {"schema": baseline.REPORT_SCHEMA, "repetitions": [1, 2],
                        "roster_sha256": baseline.digest(baseline.canonical(roster)),
                        "collection": {name + "_sha256": roster[name]["sha256"] for name in baseline.ROSTER_IDENTITIES},
                        "records": baseline.project_records(roster, self.receipts)}

    def validate(self, report, roster):
        return baseline.validate_report(report, roster, synthetic=True, receipts=self.receipts)

    def test_exact_full_denominator_and_two_720_field_control_passes(self):
        roster, report = self.report()
        self.assertEqual(len(self.validate(report, roster)["records"]), 120)

    def test_report_binds_roster_and_production_admission_identity(self):
        roster, report = self.report()
        del roster["consumer_adapter"]
        with self.assertRaisesRegex(ValueError, "consumer_adapter identity"):
            self.validate(report, roster)
        roster, report = self.report()
        roster["consumer_adapter"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "roster identity differs"):
            self.validate(report, roster)

    def test_missing_and_duplicate_rows_fail_at_named_denominator_assertion(self):
        roster, report = self.report()
        with self.assertRaisesRegex(ValueError, "120-row"):
            self.validate({**report, "records": report["records"][:-1]}, roster)
        duplicate = list(report["records"])
        duplicate[-1] = dict(duplicate[-2])
        with self.assertRaisesRegex(ValueError, "120-row"):
            self.validate({**report, "records": duplicate}, roster)

    def test_unsupported_stage_cannot_be_laundered_as_a_pass(self):
        roster, report = self.report()
        row = next(r for r in report["records"] if r["kind"] == "candidate")
        row.update(outcome="pass", reached=False, observations=None)
        with self.assertRaisesRegex(ValueError, "pass row lacks observable evidence"):
            self.validate(report, roster)

    def test_unsupported_row_cannot_claim_reached_even_with_identity_intact(self):
        roster, report = self.report()
        report["records"][0].update(outcome="unsupported", reached=True, observations={"verified": True})
        with self.assertRaisesRegex(ValueError, "cannot be marked reached"):
            self.validate(report, roster)

    def test_row_identity_mutations_rejected(self):
        for key in ("title_id", "kind", "profile", "scenario_sha256", "oracle_sha256", "input_sha256",
                    "rom_sha256", "client_sha256", "cmake_configuration_sha256"):
            with self.subTest(key=key):
                roster, report = self.report()
                report["records"][60][key] = "forged"
                with self.assertRaisesRegex(ValueError, "identity or named predicate"):
                    self.validate(report, roster)

    def test_actual_failed_load_cannot_become_verified_false_pass(self):
        roster, report = self.report()
        report["records"][60].update(outcome="pass", reached=True, observations={"verified": False})
        with self.assertRaisesRegex(ValueError, "identity or named predicate"):
            self.validate(report, roster)

    def test_self_consistent_status_reason_observation_forgery_rejected(self):
        roster, report = self.report()
        report["records"][60].update(outcome="pass", reached=True,
            reason="public core loaded admitted ROM", observations={"fields": 60, "stop_reason": 0})
        with self.assertRaisesRegex(ValueError, "identity or named predicate"):
            self.validate(report, roster)

    def test_every_control_case_requires_named_predicates(self):
        for index in range(0, 12, 2):
            roster, report = self.report()
            self.receipts["processes"][index]["observation"]["play_state"] = -1
            with self.assertRaisesRegex(ValueError, "control named source-state"):
                self.validate(report, roster)

    def test_collection_identities_bound(self):
        roster, report = self.report()
        report["collection"]["manifest_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "collection identity"):
            self.validate(report, roster)

    def test_selected_wrong_client_rejected_before_admission_or_execution(self):
        from unittest.mock import patch
        game = baseline.load_module("baseline_game_test", ROOT / "tests/fixtures/phase5_game.py")
        roster = self.roster()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "roster.json"
            path.write_text(json.dumps(roster))
            with patch.object(game, "ROSTER", path), patch.object(game, "load_baseline", return_value=baseline), \
                    patch.object(baseline, "validate_roster", return_value=roster), \
                    patch.object(baseline, "file_identity", return_value={"sha256": "wrong-client"}), \
                    patch.object(game, "admitted") as admission:
                with self.assertRaisesRegex(ValueError, "before execution"):
                    game.collect()
                admission.assert_not_called()

    def test_collection_failure_diagnostics_expose_only_enum_fields(self):
        game = baseline.load_module("baseline_game_failure_diagnostics", ROOT / "tests/fixtures/phase5_game.py")

        class SanitizedFailure(ValueError):
            process_receipt = {
                "failure_type": "ValueError",
                "process_group_cleanup": "unconfirmed",
                "cleanup_error": "PermissionError",
                "command": ["/private/path/PRIVATE_SENTINEL"],
            }

        error = SanitizedFailure("MESSAGE_SENTINEL synthetic-private-location")
        label = game.sanitized_failure_label(error)
        self.assertEqual(label, "other failure_type=ValueError "
                         "process_group_cleanup=unconfirmed cleanup_error=PermissionError")
        self.assertNotIn("PRIVATE_SENTINEL", label)
        self.assertNotIn("MESSAGE_SENTINEL", label)
        self.assertNotIn("synthetic-private-location", label)

    def test_skip_or_unsupported_cannot_be_laundered_with_coherent_pass(self):
        for stage in ("boot", "interaction", "sustained", "completion"):
            roster, report = self.report()
            row = next(r for r in report["records"] if r["kind"] == "candidate" and r["stage"] == stage)
            row.update(outcome="pass", reached=True, reason="source predicate passed",
                       observations={"fields": 720, "play_state": 1, "unsupported": 0})
            with self.assertRaisesRegex(ValueError, "identity or named predicate"):
                self.validate(report, roster)

    def test_observable_core_stop_is_failure_not_infrastructure_or_unsupported(self):
        case = next(c for c in self.roster()["cases"] if c["kind"] == "candidate")
        proof = {"returncode": 0, "requested_fields": 60,
                 "observation": {"fields": 60, "stop_reason": 4, "unsupported": 1,
                                 "instruction_address": 4096, "opcode": 1234, "fault_address": 4096, "ram_fnv1a64": "a" * 16}}
        self.assertEqual(baseline.stage_evidence(case, "boot", proof)[:2], ("fail", True))
        self.assertEqual(baseline.stage_evidence(case, "interaction", proof)[:2], ("skipped", False))

    def test_synthetic_context_cannot_claim_actual_process(self):
        roster, report = self.report()
        self.receipts["context"] = "actual-public-client"
        with self.assertRaisesRegex(ValueError, "context differs"):
            self.validate(report, roster)

    def test_current_roster_cannot_be_substituted_with_self_claimed_hash(self):
        roster = self.roster()
        from unittest.mock import patch
        with patch.object(baseline, "freeze_roster", return_value={"different": "source bytes"}):
            with self.assertRaisesRegex(ValueError, "current bytes or source cases"):
                baseline.validate_roster(roster)

    def test_private_evidence_rejected_without_echo(self):
        for key in ("reason", "observations", "command"):
            for marker in ("/" + "Users" + "/fixture-owner/private",
                           "api" + "_key=fixture-sentinel-value", "-----BEGIN " + "PRIVATE KEY-----"):
                roster, report = self.report()
                report["records"][60][key] = marker
                with self.assertRaisesRegex(ValueError, "privacy rejection") as error:
                    self.validate(report, roster)
                self.assertNotIn(marker, str(error.exception))

    def test_real_process_output_cap_timeout_and_status(self):
        process = baseline.process_tools()
        process.process_boundary().require_host_process_context()
        result = self.run_control(process, [sys.executable, "-c", "print(42)"],
                                  diagnostic_subcase="success", cwd=ROOT)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "42"))
        for subcase, script, kwargs, message in (
            ("stdout-cap", "import os; os.write(1,b'x'*8192)", {"cap": 1024}, "output byte cap"),
            ("timeout-direct", "import time; time.sleep(5)", {"timeout": .1}, "timeout"),
            ("timeout-descendant", "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(5)'])",
             {"timeout": .1}, "timeout")):
            with self.assertRaisesRegex(ValueError, message):
                self.run_control(process, [sys.executable, "-c", script],
                                 diagnostic_subcase=subcase, cwd=ROOT, **kwargs)
        for count in (1023, 1024):
            subcase = f"exact-{count}"
            result = self.run_control(process,
                [sys.executable, "-c", f"import os; os.write(1,b'x'*{count})"],
                diagnostic_subcase=subcase, cwd=ROOT, cap=1024)
            self.assertEqual(len(result.stdout), count)
        with self.assertRaisesRegex(ValueError, "output byte cap"):
            self.run_control(process, [sys.executable, "-c", "import os; os.write(2,b'x'*1025)"],
                diagnostic_subcase="stderr-cap", cwd=ROOT, cap=1024)

    def test_dependent_process_terminated_even_after_parent_exits(self):
        import time
        process = baseline.process_tools()
        process.process_boundary().require_host_process_context()
        with tempfile.TemporaryDirectory() as temp:
            ready, late = Path(temp) / "ready", Path(temp) / "late"
            child = ("from pathlib import Path; import time; "
                     f"Path({str(ready)!r}).touch(); time.sleep(.3); Path({str(late)!r}).touch()")
            parent = ("import subprocess,sys,time; from pathlib import Path; "
                      f"subprocess.Popen([sys.executable,'-c',{child!r}],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); "
                      f"p=Path({str(ready)!r}); "
                      "exec('for i in range(100):\\n if p.exists(): break\\n time.sleep(.01)'); "
                      "assert p.exists()")
            result = self.run_control(process, [sys.executable, "-c", parent], cwd=ROOT, timeout=2)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(ready.exists())
            time.sleep(.4)
            self.assertFalse(late.exists(), "dependent process survived process-group cleanup")

    def test_handoff_private_injection_has_named_rejection(self):
        roster, report = self.report()
        failures = [r for r in report["records"] if r["kind"] == "candidate" and r["outcome"] != "pass"]
        document = {"schema": "genewhip-phase5-failure-inventory-v1",
                    "baseline_sha256": baseline.digest(baseline.canonical(report)), "records": failures,
                    "note": "to" + "ken=synthetic-privacy-sentinel"}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "handoff.json"
            path.write_text(json.dumps(document))
            with self.assertRaisesRegex(ValueError, "privacy rejection"):
                baseline.validate_handoff(path, report, synthetic=True)

    def test_failure_handoff_keeps_every_candidate_fail_skip_and_unknown(self):
        roster, report = self.report()
        failures = [row for row in report["records"] if row["kind"] == "candidate"
                    and row["outcome"] in ("fail", "unsupported", "skipped", "unknown", "infrastructure-error")]
        handoff = {"schema": "genewhip-phase5-failure-inventory-v1",
                   "baseline_sha256": baseline.digest(baseline.canonical(report)), "records": failures}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "handoff.json"
            path.write_text(json.dumps(handoff))
            baseline.validate_handoff(path, report, synthetic=True)
            handoff["records"].pop()
            path.write_text(json.dumps(handoff))
            with self.assertRaisesRegex(ValueError, "every candidate failure/skip/unknown"):
                baseline.validate_handoff(path, report, synthetic=True)


def emit_safe_failure_diagnostics(result):
    for kind, rows in (("failure", result.failures), ("error", result.errors)):
        for test, error in rows:
            method = f"{test.__class__.__name__}.{test._testMethodName}"
            if method in SAFE_FAILURE_DIAGNOSTIC_METHODS:
                if method == "BaselineRecordContract.test_real_process_output_cap_timeout_and_status":
                    details = getattr(test, "_phase5_process_diagnostic", None)
                    if isinstance(details, dict):
                        fields = (details.get("subcase"), details.get("exception"),
                            details.get("status"), details.get("cleanup"),
                            details.get("cleanup_error"), details.get("return_category"),
                            details.get("failure_category"), details.get("cleanup_reason"),
                            details.get("status_observation"), details.get("cleanup_attempts"),
                            details.get("observer_failure_stage"), details.get("cleanup_signal_phase"),
                            details.get("observer_return_category"), details.get("observer_error_category"))
                        allowed = (SAFE_PROCESS_SUBCASES, SAFE_PROCESS_ERRORS,
                            SAFE_PROCESS_STATES, SAFE_PROCESS_CLEANUP,
                            SAFE_PROCESS_ERRORS, SAFE_PROCESS_RETURNS, SAFE_PROCESS_FAILURES,
                            SAFE_PROCESS_CLEANUP_REASONS, SAFE_PROCESS_CLEANUP_REASONS,
                            SAFE_PROCESS_CLEANUP_ATTEMPTS, SAFE_OBSERVER_FAILURE_STAGES,
                            SAFE_CLEANUP_SIGNAL_PHASES, SAFE_OBSERVER_RETURN_CATEGORIES,
                            SAFE_OBSERVER_ERROR_CATEGORIES)
                        if all(value in choices for value, choices in zip(fields, allowed)):
                            print(f"GENEWHIP_TEST_RESULT:{method}:{kind}:process:" +
                                  ":".join(fields), file=sys.stderr)
                            continue
                print(f"GENEWHIP_TEST_RESULT:{method}:{kind}", file=sys.stderr)


def main() -> int:
    arguments = sys.argv[1:]
    allowed_offline = {
        "BaselineRecordContract.test_collection_reserves_all_destinations_before_admission",
        "BaselineRecordContract.test_collection_rejects_output_aliases",
        "BaselineRecordContract.test_collection_final_outputs_use_owned_descriptors",
        "BaselineRecordContract.test_collection_closes_all_reservations_on_success_and_failure",
        "BaselineRecordContract.test_preflight_rejects_existing_report_and_trace_outputs",
        "BaselineRecordContract.test_failed_admission_cleans_owned_empty_reservations",
        "BaselineRecordContract.test_failed_reservation_preserves_empty_replacement",
    }
    if len(arguments) == 1 and arguments[0] in allowed_offline:
        suite = unittest.defaultTestLoader.loadTestsFromName(arguments[0], sys.modules[__name__])
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        emit_safe_failure_diagnostics(result)
        return 0 if result.wasSuccessful() else 1
    if arguments == ["BaselineRecordContract.test_preflight_rejects_existing_report_and_trace_outputs"]:
        suite = unittest.defaultTestLoader.loadTestsFromName(
            arguments[0], sys.modules[__name__])
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        emit_safe_failure_diagnostics(result)
        return 0 if result.wasSuccessful() else 1
    if arguments == ["BaselineRecordContract.test_failed_admission_cleans_owned_empty_reservations"]:
        suite = unittest.defaultTestLoader.loadTestsFromName(
            arguments[0], sys.modules[__name__])
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        emit_safe_failure_diagnostics(result)
        return 0 if result.wasSuccessful() else 1
    if arguments == ["BaselineRecordContract.test_failed_reservation_preserves_empty_replacement"]:
        suite = unittest.defaultTestLoader.loadTestsFromName(
            arguments[0], sys.modules[__name__])
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        emit_safe_failure_diagnostics(result)
        return 0 if result.wasSuccessful() else 1
    if arguments == ["--self-test", "--host-process-context"]:
        import os
        os.environ["GENEWHIP_PROCESS_CONTEXT"] = "host-cleanup-v1"
        arguments = ["--self-test"]
    if arguments == ["--self-test"]:
        baseline.process_tools().process_boundary().require_host_process_context()
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BaselineRecordContract)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        emit_safe_failure_diagnostics(result)
        return 0 if result.wasSuccessful() else 1
    if len(sys.argv) == 2 and sys.argv[1] == "--tracer":
        print("--tracer requires a built gw_headless path", file=sys.stderr)
        return 2
    if len(sys.argv) == 3 and sys.argv[1] == "--tracer":
        process = baseline.process_tools()
        process.process_boundary().require_host_process_context()
        return run_retained(process, [sys.executable, str(ROOT / "scripts/evidence/phase5_baseline.py"),
                    "--tracer", sys.argv[2], "--output",
                    str(ROOT / "build/phase5/phase5-tracer.json")], cwd=ROOT,
                   timeout=300, label="tracer-wrapper").returncode
    if len(sys.argv) == 3 and sys.argv[1] == "--validate":
        return run_retained(baseline.process_tools(), [sys.executable, str(ROOT / "scripts/evidence/phase5_baseline.py"),
                    "--validate", sys.argv[2]], cwd=ROOT, label="validate-wrapper").returncode
    print("usage: phase5_baseline_contract.py --self-test | --tracer HEADLESS", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
