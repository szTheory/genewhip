#!/usr/bin/env python3
"""Strict private-receipt audit and fixed public projection for Plan 09-14."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 1
PINNED_EVIDENCE = "afd2970bdff8c03a639ffcf4ff8fe4f9d15407060abdcc474b0a69061f22cbe4"
PUBLIC_FIELDS = {
    "schema", "outcome", "blocker", "launches", "start_presses", "d_presses",
    "elapsed_ms", "d_hold_ms", "observations", "receipts", "proof_sha256",
    "preserved_evidence_sha256", "acceptance_credit",
}
OBSERVATION_FIELDS = {"baseline", "start", "right_current", "right_latch", "release", "normal_exit"}
RECEIPT_FIELDS = {"requests", "target_focus", "settings", "events", "captures", "terminal", "preservation"}
STATUSES = {"pass", "fail", "unknown"}
OUTCOMES = {"no-go", "diagnostic-incomplete", "diagnostic-pass"}
BLOCKERS = {
    "authority-unavailable", "source-unreviewed", "offline-check-failed",
    "capability-unavailable", "permission-unavailable", "identity-unverified",
    "window-join-unavailable", "settings-unavailable", "lifetime-unavailable",
    "private-output-unavailable", "instance-present", "claim-used", "launch-failed",
    "baseline-invalid", "start-unobserved", "right-unobserved", "release-unobserved",
    "stale-observation", "receipt-missing", "abnormal-close", "timeout",
    "preservation-failed", "none",
}
PRIVATE_FIELDS = {
    "schema", "provenance", "source", "decision", "claim", "activity", "result",
    "production_evidence_sha256", "scenario_matrix", "identity", "effective_settings",
    "permission_receipts", "events", "captures", "captures_fresh", "focus_retained", "post_delivered",
    "terminal", "preservation", "proof_sha256",
}
REAL_SOURCE_FILES = (
    "tests/macos/retroarch_input_harness.swift",
    "scripts/evidence/retroarch_input_result.py",
    "tests/evidence/retroarch_input_contract.py",
)
REQUIRED_SETTINGS = {
    "input_driver", "input_player1_start", "input_player1_right", "input_keyboard",
    "hotkey_enable", "pause_on_unfocus", "autoconfig_enable", "remap_active",
    "override_active", "config_source",
}
REQUIRED_EVENT_SEQUENCE = ("start-down", "start-up", "d-down", "d-up")
REQUIRED_EVENT_NAMES = set(REQUIRED_EVENT_SEQUENCE)


class EvidenceError(ValueError):
    pass


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("duplicate-key")
        result[key] = value
    return result


def loads_strict(raw: bytes) -> Any:
    try:
        return json.loads(
            raw,
            object_pairs_hook=_unique_pairs,
            parse_constant=lambda _value: (_ for _ in ()).throw(EvidenceError("non-finite-number")),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise EvidenceError("record-json") from exc


def _read_nofollow(path: str | os.PathLike[str], *, limit: int = 2 * 1024 * 1024,
                   private: bool = False) -> bytes:
    target = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise EvidenceError("record-open") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise EvidenceError("record-file-type-link-or-size")
        if private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise EvidenceError("private-file-owner-or-mode")
        chunks: list[bytes] = []
        consumed = 0
        while True:
            block = os.read(fd, min(65536, limit + 1 - consumed))
            if not block:
                break
            chunks.append(block)
            consumed += len(block)
            if consumed > limit:
                raise EvidenceError("record-too-large")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_private(path: str | os.PathLike[str]) -> dict[str, Any]:
    record = loads_strict(_read_nofollow(path, private=True))
    if not isinstance(record, dict):
        raise EvidenceError("private-record-object")
    return record


def read_public(path: str | os.PathLike[str]) -> dict[str, Any]:
    record = loads_strict(_read_nofollow(path, private=False))
    if not isinstance(record, dict):
        raise EvidenceError("public-record-object")
    return record


def _keys(value: Any, expected: set[str], name: str) -> None:
    if not isinstance(value, dict) or set(value) != expected:
        raise EvidenceError(f"{name}-keys")


def _digest(value: Any, name: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise EvidenceError(f"{name}-digest")


def _counter(value: Any, name: str) -> None:
    if type(value) is not int or value < 0 or value > 1:
        raise EvidenceError(f"{name}-counter-range")


def _duration(value: Any, name: str) -> None:
    if value is not None and (type(value) is not int or value < 0):
        raise EvidenceError(f"{name}-duration")


def _status(value: Any, name: str) -> None:
    if value not in STATUSES:
        raise EvidenceError(f"{name}-status")


def validate_record(record: dict[str, Any], *, provenance: str | None = None) -> list[str]:
    """Validate only the public schema and its internally consistent claims."""
    try:
        _keys(record, PUBLIC_FIELDS, "result")
        if type(record["schema"]) is not int or record["schema"] != SCHEMA:
            raise EvidenceError("result-schema")
        if record["outcome"] not in OUTCOMES or record["blocker"] not in BLOCKERS:
            raise EvidenceError("result-enum")
        for key in ("launches", "start_presses", "d_presses"):
            _counter(record[key], key)
        _duration(record["elapsed_ms"], "elapsed-ms")
        _duration(record["d_hold_ms"], "d-hold-ms")
        if record["elapsed_ms"] is not None and record["elapsed_ms"] > 120000:
            raise EvidenceError("duration-overrun")
        if record["d_hold_ms"] is not None and record["d_hold_ms"] > 1000:
            raise EvidenceError("hold-overrun")
        _keys(record["observations"], OBSERVATION_FIELDS, "observations")
        _keys(record["receipts"], RECEIPT_FIELDS, "receipts")
        for key, value in record["observations"].items():
            _status(value, f"observation-{key}")
        for key, value in record["receipts"].items():
            _status(value, f"receipt-{key}")
        _digest(record["proof_sha256"], "proof", nullable=True)
        _digest(record["preserved_evidence_sha256"], "preserved-evidence", nullable=True)
        if record["preserved_evidence_sha256"] != PINNED_EVIDENCE:
            raise EvidenceError("preserved-evidence-identity")
        if type(record["acceptance_credit"]) is not bool or record["acceptance_credit"] is not False:
            raise EvidenceError("acceptance-credit")
        if record["outcome"] == "no-go":
            if any(record[key] != 0 for key in ("launches", "start_presses", "d_presses")):
                raise EvidenceError("no-go-with-activity")
        elif record["outcome"] == "diagnostic-pass":
            if provenance == "synthetic":
                raise EvidenceError("synthetic-pass-forbidden")
            if record["blocker"] != "none":
                raise EvidenceError("pass-blocker")
            if not all(value == "pass" for value in record["observations"].values()) or \
                    not all(value == "pass" for value in record["receipts"].values()):
                raise EvidenceError("pass-with-incomplete-receipts")
            if (record["launches"], record["start_presses"], record["d_presses"]) != (1, 1, 1):
                raise EvidenceError("pass-counts")
            if record["elapsed_ms"] is None or record["d_hold_ms"] is None:
                raise EvidenceError("pass-duration-missing")
            if record["proof_sha256"] is None:
                raise EvidenceError("pass-proof-missing")
        return []
    except (EvidenceError, KeyError, TypeError) as exc:
        return [str(exc) or "invalid-record"]


def public_projection(record: dict[str, Any], *, provenance: str | None = None,
                      proof_verified: bool = False) -> dict[str, Any]:
    if not isinstance(record, dict) or set(record) != PUBLIC_FIELDS:
        raise EvidenceError("projection-keys")
    if record.get("outcome") == "diagnostic-pass" and not proof_verified:
        raise EvidenceError("private-proof-required")
    errors = validate_record(record, provenance=provenance)
    if errors:
        raise EvidenceError(",".join(errors))
    # Rebuild in schema order so serialization is deterministic.
    projected = {key: record[key] for key in (
        "schema", "outcome", "blocker", "launches", "start_presses", "d_presses",
        "elapsed_ms", "d_hold_ms", "observations", "receipts", "proof_sha256",
        "preserved_evidence_sha256", "acceptance_credit",
    )}
    return projected


def project_private(record: dict[str, Any]) -> dict[str, Any]:
    errors = audit_private(record)
    if errors:
        raise EvidenceError(",".join(errors))
    return public_projection(record["result"], provenance=record["provenance"], proof_verified=True)


def current_source_digest() -> str:
    digest = hashlib.sha256()
    for relative in REAL_SOURCE_FILES:
        path = ROOT / relative
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
        digest.update(b"\n")
    return digest.hexdigest()


def _default_result(blocker: str = "authority-unavailable") -> dict[str, Any]:
    return {
        "schema": 1, "outcome": "no-go", "blocker": blocker,
        "launches": 0, "start_presses": 0, "d_presses": 0,
        "elapsed_ms": 0, "d_hold_ms": 0,
        "observations": {name: "unknown" for name in (
            "baseline", "start", "right_current", "right_latch", "release", "normal_exit",
        )},
        "receipts": {name: "unknown" for name in (
            "requests", "target_focus", "settings", "events", "captures", "terminal", "preservation",
        )},
        "proof_sha256": None,
        "preserved_evidence_sha256": PINNED_EVIDENCE,
        "acceptance_credit": False,
    }


def _empty_private() -> dict[str, Any]:
    return {
        "schema": 1,
        "provenance": "synthetic",
        "source": {"candidate_source_sha256": current_source_digest(),
                   "reviewed_source_sha256": None, "source_current": False},
        "decision": {"choice": None, "decision_scope": "native-diagnostic-only", "max_sessions": 0,
                     "max_session_ms": 120000, "retry": False, "permission_changes": False,
                     "acceptance_credit": False},
        "claim": {"exclusive": True, "reused": False, "concurrent": False},
        "activity": {"native_calls": 0, "launches": 0, "key_events": 0},
        "result": _default_result(),
        "production_evidence_sha256": PINNED_EVIDENCE,
        "scenario_matrix": [],
        "identity": {"pid": None, "focused_pid": None, "window_id": None,
                     "capture_window_id": None, "owner_pid": None, "ambiguous_window_join": False},
        "effective_settings": {},
        "permission_receipts": {"accessibility": "unknown", "event_posting": "unknown", "screen_capture": "unknown"},
        "events": [], "captures": [],
        "captures_fresh": False, "focus_retained": False, "post_delivered": False,
        "terminal": {"pid": None, "wait_completed": False, "normal": False,
                      "termination_reason": "unknown", "status": None},
        "preservation": {"entry_sha256": None, "exit_sha256": None, "unchanged": None},
        "proof_sha256": None,
    }


def _synthetic_zero_envelope() -> dict[str, Any]:
    value = _empty_private()
    value["scenario_matrix"] = [
        "authority-unavailable", "capability-unavailable", "permission-denied", "permission-unknown",
        "ambiguous-window-join", "pid-window-mismatch", "settings-incomplete", "focus-loss",
        "stale-capture", "void-post-not-delivery", "missing-receipt", "abnormal-exit",
        "deadline-overrun", "duplicate-claim", "reused-claim", "concurrent-claim",
        "oversized-input", "symlink-input", "duplicate-json-key", "unknown-json-key",
        "private-field-projection",
    ]
    value["result"]["blocker"] = "authority-unavailable"
    return value


def synthetic_success_envelope() -> dict[str, Any]:
    """Build a deliberately synthetic complete chain to test the no-promotion gate."""
    value = synthetic_receipt_template()
    value["result"]["outcome"] = "diagnostic-pass"
    value["result"]["blocker"] = "none"
    value["result"]["launches"] = 1
    value["result"]["start_presses"] = 1
    value["result"]["d_presses"] = 1
    value["result"]["elapsed_ms"] = 8000
    value["result"]["d_hold_ms"] = 300
    value["result"]["observations"] = {name: "pass" for name in OBSERVATION_FIELDS}
    value["result"]["receipts"] = {name: "pass" for name in RECEIPT_FIELDS}
    return value


def synthetic_receipt_template() -> dict[str, Any]:
    """Mock receipt shape for negative tests; no field is host evidence."""
    reviewed = current_source_digest()
    value = _empty_private()
    value["source"] = {"candidate_source_sha256": reviewed,
                       "reviewed_source_sha256": None, "source_current": False}
    value["claim"] = {"exclusive": True, "reused": False, "concurrent": False}
    value["activity"] = {"native_calls": 0, "launches": 0, "key_events": 0}
    value["identity"] = {"pid": 4201, "focused_pid": 4201, "window_id": 7,
                         "capture_window_id": 7, "owner_pid": 4201, "ambiguous_window_join": False}
    value["effective_settings"] = {name: "verified" for name in REQUIRED_SETTINGS}
    value["permission_receipts"] = {"accessibility": "pass", "event_posting": "pass", "screen_capture": "pass"}
    value["events"] = [
        {"name": name, "monotonic_ns": index * 1_000_000 + 1, "issued": True, "observed": True}
        for index, name in enumerate(("start-down", "start-up", "d-down", "d-up"))
    ]
    value["captures"] = [
        {"name": name, "monotonic_ns": index * 2_000_000 + 2, "window_id": 7, "owner_pid": 4201,
         "sha256": f"{index + 1:x}" * 64, "fresh": True}
        for index, name in enumerate(("baseline", "start", "right-held", "release"))
    ]
    value["captures_fresh"] = True
    value["focus_retained"] = True
    value["post_delivered"] = True
    value["terminal"] = {"pid": 4201, "wait_completed": True, "normal": True,
                         "termination_reason": "exit", "status": 0}
    value["preservation"] = {"entry_sha256": PINNED_EVIDENCE, "exit_sha256": PINNED_EVIDENCE,
                             "unchanged": True}
    value["result"] = _default_result("none")
    value["result"].update({
        "outcome": "diagnostic-pass", "launches": 1, "start_presses": 1, "d_presses": 1,
        "elapsed_ms": 8000, "d_hold_ms": 300, "proof_sha256": "b" * 64,
        "observations": {name: "pass" for name in OBSERVATION_FIELDS},
        "receipts": {name: "pass" for name in RECEIPT_FIELDS},
    })
    value["production_evidence_sha256"] = PINNED_EVIDENCE
    return value


def claim_directory_allows_existing(path: Path) -> bool:
    return not path.exists() and not path.is_symlink()


def _audit_source_binding(record: dict[str, Any]) -> None:
    _keys(record["source"], {"candidate_source_sha256", "reviewed_source_sha256", "source_current"}, "source")
    if record["source"].get("source_current") is not True or \
            record["source"].get("reviewed_source_sha256") != current_source_digest() or \
            record["source"].get("candidate_source_sha256") != current_source_digest():
        raise EvidenceError("source-unreviewed")


def _audit_decision_binding(record: dict[str, Any]) -> None:
    _keys(record["decision"], {
        "choice", "decision_scope", "max_sessions", "max_session_ms", "retry",
        "permission_changes", "acceptance_credit", "reviewed_source_sha256",
        "private_user_receipt_sha256",
    }, "decision")
    decision = record["decision"]
    expected_sessions = 1 if decision.get("choice") == "authorize-native-once" else 0
    if decision.get("choice") not in {"authorize-native-once", "remain-offline"} or \
            decision.get("decision_scope") != "native-diagnostic-only" or \
            type(decision.get("max_sessions")) is not int or decision["max_sessions"] != expected_sessions or \
            type(decision.get("max_session_ms")) is not int or decision["max_session_ms"] != 120000 or \
            decision.get("retry") is not False or decision.get("permission_changes") is not False or \
            decision.get("acceptance_credit") is not False or \
            decision.get("reviewed_source_sha256") != record["source"]["reviewed_source_sha256"]:
        raise EvidenceError("decision-invalid")
    _digest(decision.get("private_user_receipt_sha256"), "decision-receipt")


def _audit_claim(record: dict[str, Any]) -> None:
    _keys(record["claim"], {"exclusive", "reused", "concurrent"}, "claim")
    claim = record["claim"]
    if claim.get("exclusive") is not True or claim.get("reused") is not False or \
            claim.get("concurrent") is not False:
        raise EvidenceError("claim-invalid")


def _audit_native_receipt_details(record: dict[str, Any]) -> None:
    """Audit native receipt joins; tests may pass synthetic fixtures only."""
    identity = record["identity"]
    if identity.get("ambiguous_window_join") is not False or \
            identity.get("pid") is None or identity.get("pid") != identity.get("owner_pid") or \
            identity.get("pid") != identity.get("focused_pid") or \
            identity.get("window_id") is None or identity.get("window_id") != identity.get("capture_window_id"):
        raise EvidenceError("window-focus-join")
    if not REQUIRED_SETTINGS.issubset(record["effective_settings"]) or \
            any(value in {None, "", "unknown", "unavailable"} for value in record["effective_settings"].values()):
        raise EvidenceError("settings-incomplete")
    if not isinstance(record["permission_receipts"], dict) or \
            set(record["permission_receipts"]) != {"accessibility", "event_posting", "screen_capture"} or \
            any(value != "pass" for value in record["permission_receipts"].values()):
        raise EvidenceError("permission-unavailable")
    if not record["captures_fresh"] or not record["focus_retained"]:
        raise EvidenceError("capture-or-focus-invalid")
    if not record["post_delivered"]:
        raise EvidenceError("post-not-observed")
    if [event.get("name") for event in record["events"]] != list(REQUIRED_EVENT_SEQUENCE) or \
            len(record["events"]) != len(REQUIRED_EVENT_NAMES) or \
            any(event.get("issued") is not True or event.get("observed") is not True for event in record["events"]):
        raise EvidenceError("event-chain-incomplete")
    event_times = [event.get("monotonic_ns") for event in record["events"]]
    if any(type(value) is not int for value in event_times) or event_times != sorted(event_times):
        raise EvidenceError("event-order-invalid")
    captures = record["captures"]
    if len(captures) != 4 or [c.get("name") for c in captures] != ["baseline", "start", "right-held", "release"]:
        raise EvidenceError("capture-chain-incomplete")
    for capture in captures:
        _digest(capture.get("sha256"), "capture")
        if capture.get("window_id") != identity["window_id"] or capture.get("owner_pid") != identity["pid"] or \
                capture.get("fresh") is not True:
            raise EvidenceError("capture-identity-invalid")
    capture_times = [capture.get("monotonic_ns") for capture in captures]
    if any(type(value) is not int for value in capture_times) or capture_times != sorted(capture_times):
        raise EvidenceError("capture-order-invalid")
    terminal = record["terminal"]
    if terminal.get("wait_completed") is not True or terminal.get("normal") is not True or \
            terminal.get("termination_reason") != "exit" or terminal.get("status") != 0 or \
            terminal.get("pid") != identity["pid"]:
        raise EvidenceError("terminal-invalid")
    if record["result"]["elapsed_ms"] is None or record["result"]["elapsed_ms"] > 120000 or \
            record["result"]["d_hold_ms"] is None or record["result"]["d_hold_ms"] > 1000:
        raise EvidenceError("duration-overrun")
    preservation = record["preservation"]
    if preservation.get("unchanged") is not True or \
            preservation.get("entry_sha256") != PINNED_EVIDENCE or \
            preservation.get("exit_sha256") != PINNED_EVIDENCE:
        raise EvidenceError("preservation-failed")
    if any(record["activity"][key] != value for key, value in {"launches": 1, "key_events": 4}.items()):
        raise EvidenceError("activity-result-mismatch")


def audit_private(record: dict[str, Any]) -> list[str]:
    """Check receipt joins and order; synthetic data is never host capability."""
    try:
        _keys(record, PRIVATE_FIELDS, "private")
        if type(record["schema"]) is not int or record["schema"] != SCHEMA:
            raise EvidenceError("private-schema")
        if record["provenance"] not in {"synthetic", "real"}:
            raise EvidenceError("provenance-invalid")
        if not isinstance(record["scenario_matrix"], list) or \
                len(record["scenario_matrix"]) > 64 or \
                any(not isinstance(item, str) or len(item) > 80 for item in record["scenario_matrix"]):
            raise EvidenceError("scenario-matrix-shape")
        if record["production_evidence_sha256"] != PINNED_EVIDENCE:
            raise EvidenceError("production-source-changed")
        if not isinstance(record["activity"], dict) or set(record["activity"]) != {"native_calls", "launches", "key_events"}:
            raise EvidenceError("activity-shape")
        if any(type(v) is not int or v < 0 for v in record["activity"].values()):
            raise EvidenceError("activity-count")
        errors = validate_record(record["result"], provenance=record["provenance"])
        if errors:
            raise EvidenceError(errors[0])
        if record["provenance"] == "synthetic":
            _keys(record["source"], {
                "candidate_source_sha256", "reviewed_source_sha256", "source_current",
            }, "source")
            _keys(record["decision"], {
                "choice", "decision_scope", "max_sessions", "max_session_ms", "retry",
                "permission_changes", "acceptance_credit",
            }, "decision")
            _keys(record["claim"], {"exclusive", "reused", "concurrent"}, "claim")
            if record["result"]["outcome"] == "diagnostic-pass":
                raise EvidenceError("synthetic-pass-forbidden")
            if any(record["activity"].values()):
                raise EvidenceError("synthetic-activity")
            if record["result"]["outcome"] != "no-go":
                raise EvidenceError("synthetic-disposition")
            if record["decision"].get("choice") is not None:
                raise EvidenceError("synthetic-authority")
            if record["source"].get("candidate_source_sha256") != current_source_digest():
                raise EvidenceError("source-unreviewed")
            return []

        _audit_source_binding(record)
        _audit_decision_binding(record)
        _audit_claim(record)
        _keys(record["identity"], {
            "pid", "focused_pid", "window_id", "capture_window_id", "owner_pid", "ambiguous_window_join",
        }, "identity")
        _keys(record["terminal"], {"pid", "wait_completed", "normal", "termination_reason", "status"}, "terminal")
        _keys(record["preservation"], {"entry_sha256", "exit_sha256", "unchanged"}, "preservation")
        if record["result"]["outcome"] == "no-go":
            if any(record["activity"].values()):
                raise EvidenceError("no-go-with-activity")
            return []
        if record["result"]["outcome"] != "diagnostic-pass":
            raise EvidenceError("diagnostic-incomplete-not-acceptance")
        _audit_native_receipt_details(record)
        # This version has no verified native receipt bundle producer. Keep the
        # pass state unreachable until original private receipts are audited.
        raise EvidenceError("receipt-missing")
        return []
    except (EvidenceError, KeyError, TypeError, AttributeError) as exc:
        return [str(exc) or "invalid-private-record"]


def _cli() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--validate-result", type=Path)
    group.add_argument("--audit-private", type=Path)
    args = parser.parse_args()
    try:
        record = read_public(args.validate_result) if args.validate_result is not None else read_private(args.audit_private)
        if args.validate_result is not None:
            errors = validate_record(record)
            if not errors:
                errors = []
        else:
            errors = audit_private(record)
        if errors:
            print(f"FAIL input-audit code={errors[0]}")
            return 1
        print("PASS input-audit")
        return 0
    except EvidenceError as exc:
        print(f"FAIL input-audit code={exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
