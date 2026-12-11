#!/usr/bin/env python3
"""Offline contract for complete Phase 6 host attempt history and process roster."""
import copy
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
VALIDATOR_PATH = ROOT / "scripts/evidence/phase6_routes.py"
SPEC = importlib.util.spec_from_file_location("phase6_routes_roster_contract", VALIDATOR_PATH)
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)
ROUTES = (
    ("recursion94", "full-route"),
    ("recursion94", "withhold-first-plate"),
    ("recursion94", "withhold-final-b"),
    ("tank-battle", "full-route"),
    ("tank-battle", "withhold-early-hit"),
    ("tank-battle", "withhold-late-hit"),
)


class HostProcessRosterContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="phase6-host-roster-contract-")
        self.root = pathlib.Path(self.temp.name).resolve()
        self.fixture_serial = 0
        self.addCleanup(self.temp.cleanup)

    def process(self, pid, *, status="completed", return_code=0, cleanup="confirmed"):
        if status == "exception":
            reconciliation = {"confirmed": True, "matching_processes": [], "method": "synthetic", "pgid": pid}
            return {"status": "exception", "pid": pid, "pgid": pid,
                    "process_group_cleanup": cleanup, "cleanup_reconciliation": reconciliation}
        return {"status": status, "pid": pid, "pgid": pid, "return_code": return_code,
                "process_group_cleanup": cleanup, "bound_violation": False,
                "wall_seconds": 0.25, "stdout_bytes": 10, "stderr_bytes": 0,
                "report_bytes": 32}

    def write_attempt_receipt(self, report, attempt, *, include_ref=False):
        directory = self.root / attempt["attempt_directory"]
        directory.mkdir(parents=True, exist_ok=True)
        receipt = {"processes": [attempt["process"]]}
        if attempt["status"] == "incomplete-failed":
            receipt["cleanup_reconciliation"] = copy.deepcopy(attempt["process"]["cleanup_reconciliation"])
        path = directory / "process.json"
        path.write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")
        if include_ref:
            attempt["process_receipt"] = {"path": path.relative_to(self.root).as_posix(),
                                          "sha256": VALIDATOR.digest(path)}

    def make_report(self, backend):
        self.fixture_serial += 1
        owned = self.root / "evidence" / f"owned-{backend}-{self.fixture_serial}"
        owned.mkdir(parents=True, exist_ok=True)
        report = {
            "schema": "genewhip-phase6-host-v1", "backend": backend,
            "candidate_sha256": VALIDATOR.canonical_digest({}),
            "resources": {"owned_directory": owned.relative_to(self.root).as_posix()},
            "runs": [], "attempts": [], "controls": {}, "processes": [],
        }
        pid = 40000
        for index, (fixture, case) in enumerate(ROUTES):
            attempt_number = 4 if backend == "native" and index == 0 else 1
            attempt = {"fixture": fixture, "case": case, "status": "pass", "attempt_number": 1,
                       "attempt_directory": (owned / f"{fixture}-{case}-attempt{attempt_number}").relative_to(self.root).as_posix(),
                       "process": self.process(pid)}
            attempt["attempt_number"] = attempt_number
            pid += 1
            self.write_attempt_receipt(report, attempt)
            report["attempts"].append(attempt)
            report["runs"].append({"fixture": fixture, "case": case, "status": "pass",
                                   "process": copy.deepcopy(attempt["process"])})
        if backend == "native":
            extras = [
                ("incomplete-failed", "exception", None, "confirmed-after-reconciliation"),
                ("fail", "completed", 1, "confirmed"),
                ("fail", "completed", 1, "confirmed"),
            ]
            for offset, (attempt_status, process_status, rc, cleanup) in enumerate(extras, start=1):
                fixture, case = ROUTES[0]
                attempt = {"fixture": fixture, "case": case, "status": attempt_status,
                           "attempt_number": offset, "attempt_directory":
                           (owned / f"{fixture}-{case}-attempt{offset}").relative_to(self.root).as_posix(),
                           "process": self.process(pid, status=process_status, return_code=rc, cleanup=cleanup)}
                pid += 1
                self.write_attempt_receipt(report, attempt)
                report["attempts"].append(attempt)
            report["attempts"].sort(key=lambda item: (item["fixture"], item["case"], item["attempt_number"]))
        controls_process = self.process(pid)
        control_dir = owned / "controls-attempt1"
        control_dir.mkdir()
        control_receipt = control_dir / "process.json"
        control_receipt.write_text(json.dumps({"processes": [controls_process]}, sort_keys=True), encoding="utf-8")
        report["controls"] = {"outcome": "pass", "process": controls_process,
                              "process_receipt": {"path": control_receipt.relative_to(self.root).as_posix(),
                                                  "sha256": VALIDATOR.digest(control_receipt)}}
        report["processes"] = [copy.deepcopy(item["process"]) for item in report["attempts"]]
        report["processes"].append(copy.deepcopy(controls_process))
        return report

    def invoke(self, report, expected_reason):
        candidate = {}
        with mock.patch.object(VALIDATOR, "ROOT", self.root):
            if expected_reason == "host-identity":
                VALIDATOR._validate_host_process_history(report)
            else:
                with self.assertRaises(VALIDATOR.Invalid) as history_error:
                    VALIDATOR._validate_host_process_history(report)
                self.assertEqual(str(history_error.exception), expected_reason)
            with self.assertRaises(VALIDATOR.Invalid) as caught:
                VALIDATOR.validate_host_report(report, candidate)
        self.assertEqual(str(caught.exception), expected_reason)

    def refresh_receipts(self, report):
        for attempt in report["attempts"]:
            directory = self.root / attempt["attempt_directory"]
            receipt = {"processes": [attempt["process"]]}
            if attempt["status"] == "incomplete-failed":
                receipt["cleanup_reconciliation"] = copy.deepcopy(attempt["process"]["cleanup_reconciliation"])
            (directory / "process.json").write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")

    def test_complete_software_and_native_histories_pass_early_consumer_gate(self):
        for backend, count in (("software", 7), ("native", 10)):
            with self.subTest(backend=backend):
                report = self.make_report(backend)
                self.assertEqual(len(report["processes"]), count)
                with mock.patch.object(VALIDATOR, "ROOT", self.root):
                    VALIDATOR._validate_host_selected_process_accounting(report, report["runs"])
                self.invoke(report, "host-identity")
                report["processes"].reverse()
                with mock.patch.object(VALIDATOR, "ROOT", self.root):
                    VALIDATOR._validate_host_selected_process_accounting(report, report["runs"])
                self.invoke(report, "host-identity")

    def test_aggregate_mutations_reject(self):
        for backend in ("software", "native"):
            report = self.make_report(backend)
            for mutate in (
                lambda r: r["processes"].append(copy.deepcopy(r["processes"][0])),
                lambda r: r["processes"].pop(),
                lambda r: r["processes"].__setitem__(-1, self.process(99999)),
                lambda r: r.__setitem__("processes", None),
                lambda r: r["processes"].append(None),
                lambda r: r["processes"].append(7),
                lambda r: r["processes"].append("bad"),
                lambda r: r["processes"].append([]),
                lambda r: r["processes"].append({}),
                lambda r: r["processes"].append({"pid": "bad"}),
            ):
                mutated = copy.deepcopy(report)
                mutate(mutated)
                self.invoke(mutated, "host-process-roster")

    def test_non_string_run_and_attempt_route_identities_reject(self):
        for backend in ("software", "native"):
            for collection in ("runs", "attempts"):
                for field in ("fixture", "case"):
                    for malformed in ([], {}):
                        report = self.make_report(backend)
                        target = report[collection][0]
                        target[field] = copy.deepcopy(malformed)
                        expected = "host-process-roster" if collection == "runs" else "host-attempt-process"
                        with self.subTest(backend=backend, collection=collection, field=field,
                                          malformed=type(malformed).__name__):
                            self.invoke(report, expected)

    def test_attempt_lifecycle_and_selected_run_mutations_reject(self):
        report = self.make_report("native")
        first_pass_index = next(index for index, attempt in enumerate(report["attempts"])
                                if attempt["status"] == "pass")
        mutations = []
        row = copy.deepcopy(report); row["attempts"][first_pass_index] = None; mutations.append((row, "host-attempt-process"))
        row = copy.deepcopy(report); row["attempts"][first_pass_index]["status"] = "mystery"; mutations.append((row, "host-attempt-process"))
        row = copy.deepcopy(report); row["attempts"][first_pass_index]["process"]["pid"] = True; mutations.append((row, "host-attempt-process"))
        row = copy.deepcopy(report); row["attempts"][first_pass_index]["process"]["pgid"] = row["attempts"][first_pass_index + 1]["process"]["pid"]; mutations.append((row, "host-attempt-process"))
        row = copy.deepcopy(report); row["attempts"][first_pass_index]["process"]["return_code"] = True; mutations.append((row, "host-attempt-process"))
        row = copy.deepcopy(report); row["attempts"][first_pass_index]["process"]["process_group_cleanup"] = "unconfirmed"; mutations.append((row, "host-attempt-process"))
        row = copy.deepcopy(report); row["attempts"][first_pass_index]["status"] = "fail"; mutations.append((row, "host-attempt-process"))
        row = copy.deepcopy(report); row["attempts"][first_pass_index]["process"]["return_code"] = 1; mutations.append((row, "host-attempt-process"))
        row = copy.deepcopy(report); row["runs"][0]["process"] = copy.deepcopy(row["attempts"][1]["process"]); mutations.append((row, "host-process-roster"))
        row = copy.deepcopy(report); row["attempts"].append(copy.deepcopy(row["attempts"][0])); mutations.append((row, "host-process-roster"))
        for index, (mutated, reason) in enumerate(mutations):
            with self.subTest(index=index, reason=reason, attempts=len(mutated["attempts"])):
                self.invoke(mutated, reason)

    def test_exception_reconciliation_requires_matching_confirmed_empty_group(self):
        for mutation in ("confirmed", "pgid", "matching_processes", "receipt"):
            report = self.make_report("native")
            attempt = next(item for item in report["attempts"] if item["status"] == "incomplete-failed")
            if mutation == "receipt":
                (self.root / attempt["attempt_directory"] / "process.json").write_text(
                    json.dumps({"processes": [attempt["process"]], "cleanup_reconciliation": {"confirmed": False}}))
            elif mutation == "matching_processes":
                attempt["process"]["cleanup_reconciliation"]["matching_processes"] = [{"pid": 2}]
                self.refresh_receipts(report)
            else:
                attempt["process"]["cleanup_reconciliation"][mutation] = False if mutation == "confirmed" else 2
                self.refresh_receipts(report)
            self.invoke(report, "host-attempt-process")

    def test_attempt_receipt_binding_and_owned_paths_reject(self):
        for mutation in ("missing", "malformed", "oversized", "symlink", "escape", "duplicate-directory",
                         "missing-controls", "owned-symlink", "attempt-symlink", "wrong-ref", "digest-mismatch",
                         "wrong-process"):
            report = self.make_report("software")
            attempt = report["attempts"][0]
            process_path = self.root / attempt["attempt_directory"] / "process.json"
            reason = "host-attempt-binding"
            if mutation == "missing": process_path.unlink()
            elif mutation == "malformed": process_path.write_text("not json")
            elif mutation == "oversized": process_path.write_text(" " * (16 * 1024 * 1024 + 1))
            elif mutation == "symlink":
                process_path.unlink(); process_path.symlink_to(self.root / "elsewhere")
            elif mutation == "escape": attempt["attempt_directory"] = "../outside"
            elif mutation == "duplicate-directory": report["attempts"][1]["attempt_directory"] = attempt["attempt_directory"]; reason = "host-process-roster"
            elif mutation == "missing-controls": report["controls"] = None; reason = "host-process-roster"
            elif mutation == "owned-symlink":
                link = self.root / "evidence" / "owned-link"
                link.symlink_to(self.root / report["resources"]["owned_directory"], target_is_directory=True)
                report["resources"]["owned_directory"] = link.relative_to(self.root).as_posix()
            elif mutation == "attempt-symlink":
                link = self.root / report["resources"]["owned_directory"] / "attempt-link"
                link.symlink_to(self.root / attempt["attempt_directory"], target_is_directory=True)
                attempt["attempt_directory"] = link.relative_to(self.root).as_posix()
            elif mutation == "wrong-ref":
                attempt["process_receipt"] = {"path": "evidence/elsewhere/process.json", "sha256": "0" * 64}
            elif mutation == "digest-mismatch":
                attempt["process_receipt"] = {"path": process_path.relative_to(self.root).as_posix(), "sha256": "0" * 64}
            elif mutation == "wrong-process":
                receipt = {"processes": [self.process(99998)]}
                process_path.write_text(json.dumps(receipt), encoding="utf-8")
            with self.subTest(mutation=mutation): self.invoke(report, reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
