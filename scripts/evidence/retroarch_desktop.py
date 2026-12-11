#!/usr/bin/env python3
"""Validate and project privacy-bounded desktop RetroArch evidence."""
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
SCHEMA = "genewhip-retroarch-desktop.v3"
SOURCE = "a15194ed9c6f49dc3c2432c095117f91a6fe1d54"
FIXTURE = "genewhip-independent-game-v2"
ALLOWED = {
    "schema", "status", "route_status", "subject_source_sha", "evidence_writer_sha", "release_source_sha", "release",
    "fixture_id", "fixture", "host", "app", "build", "key_mapping", "cli_attempts",
    "acceptance_trial", "gui_trials",
    "frontend", "companion", "frontend_recording", "action_sound", "physical_device",
    "private_proofs",
    "pid_trial", "child_trial", "acceptance_route",
}
OUTCOMES = {"pass", "fail", "unknown"}
PID_TRIAL_BLOCKERS = {
    "source-unreviewed", "pinned-module-unavailable", "app-identity-mismatch",
    "effective-settings-unavailable", "normal-app-exit-status-unavailable",
    "native-adapter-not-built", "readiness-unavailable", "permission-unavailable",
    "private-output-unavailable", "claim-used", "invalid-receipt", "deadline",
}
CHILD_TRIAL_BLOCKERS = {
    "authority-unavailable", "source-unreviewed", "permission-unavailable", "private-output-unavailable",
    "claim-used", "invalid-receipt", "identity-mismatch", "fixture-not-observed", "abnormal-child-close",
    "interfering-app-instance",
    "deadline", "cleanup-unconfirmed", "audit-incomplete", "companion-mismatch",
}
CHILD_SESSION_FIELDS = {
    "sequence", "provenance", "app_sha256", "module_sha256", "config_sha256", "fixture_sha256",
    "duration_ms", "title_removed", "marker_start", "marker_end", "event_edges", "released",
    "capture_sha256", "normal_exit_reason", "normal_exit_status", "wait_reaped", "same_window_owner",
    "same_window_identity", "audit_sha256",
}


class EvidenceError(ValueError):
    pass


def _keys(value: Any, expected: set[str], name: str) -> None:
    if not isinstance(value, dict) or set(value) != expected:
        raise EvidenceError(f"{name}-keys")


def _digest(value: Any, name: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise EvidenceError(f"{name}-digest")


def _outcome(value: Any, name: str) -> None:
    if value not in OUTCOMES:
        raise EvidenceError(f"{name}-outcome")


def _safe_json(path: str | os.PathLike[str]) -> dict[str, Any]:
    target = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(target, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 256 * 1024:
            raise EvidenceError("record-file-type-link-or-size")
        chunks: list[bytes] = []
        remaining = 256 * 1024 + 1
        while remaining:
            block = os.read(fd, min(8192, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
        if len(raw) > 256 * 1024:
            raise EvidenceError("record-too-large")
    finally:
        os.close(fd)
    try:
        value = json.loads(raw, object_pairs_hook=_unique_pairs,
                           parse_constant=lambda _value: (_ for _ in ()).throw(EvidenceError("non-finite-number")))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError("record-json") from exc
    if not isinstance(value, dict):
        raise EvidenceError("record-object")
    return value


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("duplicate-key")
        result[key] = value
    return result


def validate_record(record: dict[str, Any]) -> list[str]:
    """Return finite rejection reasons; an empty list means schema-valid only."""
    try:
        required_fields = ALLOWED - {"pid_trial", "child_trial", "acceptance_route"}
        if not isinstance(record, dict) or not required_fields.issubset(record) or not set(record).issubset(ALLOWED):
            raise EvidenceError("record-keys")
        if record["schema"] != SCHEMA or record["fixture_id"] != FIXTURE:
            raise EvidenceError("schema-or-fixture-identity")
        if "acceptance_route" in record and record["acceptance_route"] not in {"legacy-gui", "child-trial"}:
            raise EvidenceError("acceptance-route")
        _outcome(record["status"], "status")
        _outcome(record["route_status"], "route-status")
        if record["subject_source_sha"] != SOURCE or record["release_source_sha"] != SOURCE:
            raise EvidenceError("source-identity")
        if not isinstance(record["evidence_writer_sha"], str) or not re.fullmatch(r"[0-9a-f]{40}", record["evidence_writer_sha"]):
            raise EvidenceError("evidence-writer-identity")
        _keys(record["release"], {"tag", "source_sha", "archive_sha256", "linux_module_sha256"}, "release")
        if record["release"] != {
            "tag": "v0.3.0", "source_sha": SOURCE,
            "archive_sha256": "964382c780325d8d9fedcd1fd6bc29c2f2475aa3ec070bc5c1bc98e7874ffc1b",
            "linux_module_sha256": "234027315e2bc32870b6ca9b336ffa4ec3f531e20d19b88bae6b2dd63d88e0c2",
        }:
            raise EvidenceError("release-asset-identity")
        _keys(record["fixture"], {"module_sha256", "rom_sha256", "scenario_sha256", "fixture_source_sha256"}, "fixture")
        for key in record["fixture"]:
            _digest(record["fixture"][key], f"fixture-{key}")
        _keys(record["host"], {"os", "architecture", "os_version"}, "host")
        _keys(record["app"], {"name", "version", "executable_sha256"}, "app")
        _digest(record["app"]["executable_sha256"], "app-executable")
        _keys(record["build"], {"source_sha", "architecture", "generator", "compiler", "compiler_version", "configuration"}, "build")
        if record["build"]["source_sha"] != SOURCE or record["build"]["architecture"] != record["host"]["architecture"]:
            raise EvidenceError("build-source-or-architecture")
        if record["app"]["name"] != "RetroArch" or not isinstance(record["app"]["version"], str):
            raise EvidenceError("app-identity")
        if record["host"]["os"] != "macOS" or record["host"]["architecture"] != "arm64":
            raise EvidenceError("host-identity")
        _keys(record["key_mapping"], {"start", "right", "b"}, "key-mapping")
        if record["key_mapping"] != {"start": "enter", "right": "right", "b": "x"}:
            raise EvidenceError("key-mapping-identity")
        _keys(record["cli_attempts"], {"first", "second"}, "cli-attempts")
        launch_keys = {"module_sha256", "rom_sha256", "config_sha256", "load", "visible_progress", "close", "relaunch", "exit", "reason"}
        for name, launch in record["cli_attempts"].items():
            _keys(launch, launch_keys, f"cli-attempt-{name}")
            for digest_key in ("module_sha256", "rom_sha256", "config_sha256"):
                _digest(launch[digest_key], f"cli-{name}-{digest_key}")
            if launch["module_sha256"] != record["fixture"]["module_sha256"] or \
                    launch["rom_sha256"] != record["fixture"]["rom_sha256"]:
                raise EvidenceError(f"cli-{name}-content-identity")
            for outcome_key in ("load", "visible_progress", "close", "relaunch", "exit"):
                _outcome(launch[outcome_key], f"cli-{name}-{outcome_key}")
        first, second = record["cli_attempts"]["first"], record["cli_attempts"]["second"]
        if any(first[key] != second[key] for key in ("module_sha256", "rom_sha256", "config_sha256")):
            raise EvidenceError("cli-attempt-identity-mismatch")
        if record["acceptance_trial"] not in {"original", "remapped"}:
            raise EvidenceError("acceptance-trial")
        _keys(record["gui_trials"], {"original", "remapped"}, "gui-trials")
        gui_launch_keys = {
            "module_sha256", "rom_sha256", "config_sha256", "config_selection", "core_selection",
            "content_selection", "load", "visible_progress", "checkpoint", "close", "relaunch", "exit", "reason",
        }
        for trial_name, expected_right in (("original", "right"), ("remapped", "d")):
            trial = record["gui_trials"][trial_name]
            if trial is None:
                if trial_name == "original" or record["acceptance_trial"] == trial_name:
                    raise EvidenceError(f"gui-{trial_name}-missing")
                continue
            _keys(trial, {"launch_method", "key_mapping", "launches", "reason"}, f"gui-trial-{trial_name}")
            expected_launch_method = "menu-selection" if trial_name == "original" else "command-line"
            if trial["launch_method"] != expected_launch_method:
                raise EvidenceError(f"gui-{trial_name}-launch-method")
            _keys(trial["key_mapping"], {"start", "right", "b"}, f"gui-{trial_name}-key-mapping")
            if trial["key_mapping"] != {"start": "enter", "right": expected_right, "b": "x"}:
                raise EvidenceError(f"gui-{trial_name}-key-mapping-identity")
            if not isinstance(trial["reason"], str) or not trial["reason"]:
                raise EvidenceError(f"gui-{trial_name}-reason")
            launches = trial["launches"]
            if not isinstance(launches, dict) or "first" not in launches or \
                    not set(launches).issubset({"first", "second"}) or len(launches) > 2 or \
                    (trial_name == "original" and set(launches) != {"first", "second"}):
                raise EvidenceError("gui-trial-attempt-limit")
            for attempt_name, launch in launches.items():
                _keys(launch, gui_launch_keys, f"gui-{trial_name}-{attempt_name}")
                for digest_key in ("module_sha256", "rom_sha256", "config_sha256"):
                    _digest(launch[digest_key], f"gui-{trial_name}-{attempt_name}-{digest_key}")
                if launch["module_sha256"] != record["fixture"]["module_sha256"] or \
                        launch["rom_sha256"] != record["fixture"]["rom_sha256"]:
                    raise EvidenceError(f"gui-{trial_name}-{attempt_name}-content-identity")
                for outcome_key in ("config_selection", "core_selection", "content_selection", "load",
                                    "visible_progress", "checkpoint", "close", "relaunch", "exit"):
                    _outcome(launch[outcome_key], f"gui-{trial_name}-{attempt_name}-{outcome_key}")
                if not isinstance(launch["reason"], str) or not launch["reason"]:
                    raise EvidenceError(f"gui-{trial_name}-{attempt_name}-reason")
            if "second" in launches and any(
                    launches["first"][key] != launches["second"][key]
                    for key in ("module_sha256", "rom_sha256", "config_sha256")):
                raise EvidenceError("gui-trial-identity-mismatch")
        if record["gui_trials"]["original"]["key_mapping"] != record["key_mapping"]:
            raise EvidenceError("gui-original-key-mapping-mismatch")
        selected_trial = record["gui_trials"][record["acceptance_trial"]]
        if "second" not in selected_trial["launches"]:
            raise EvidenceError("acceptance-trial-incomplete")
        _keys(record["frontend"], {"input_observation", "video_progress", "checkpoint", "input_timing", "reason"}, "frontend")
        for key in ("input_observation", "video_progress", "checkpoint", "input_timing"):
            _outcome(record["frontend"][key], f"frontend-{key}")
        _keys(record["companion"], {"provenance", "route_status", "video_callbacks", "input_poll_callbacks", "input_state_callbacks", "audio_batch_callbacks", "stereo_audio_frames", "module_sha256"}, "companion")
        if record["companion"]["provenance"] != "companion-host-callbacks" or \
                record["companion"]["route_status"] != "pass":
            raise EvidenceError("companion-provenance")
        _outcome(record["companion"]["route_status"], "companion-route-status")
        for key in ("video_callbacks", "input_poll_callbacks", "input_state_callbacks", "audio_batch_callbacks", "stereo_audio_frames"):
            if type(record["companion"][key]) is not int or record["companion"][key] < 0:
                raise EvidenceError(f"companion-{key}")
        _digest(record["companion"]["module_sha256"], "companion-module")
        if record["companion"]["module_sha256"] != record["fixture"]["module_sha256"]:
            raise EvidenceError("companion-module-mismatch")
        _keys(record["frontend_recording"], {"support", "capture", "audio_output", "reason"}, "frontend-recording")
        for key in ("support", "capture", "audio_output"):
            _outcome(record["frontend_recording"][key], f"frontend-recording-{key}")
        for group in ("action_sound", "physical_device"):
            _keys(record[group], {"status", "reason"}, group)
            _outcome(record[group]["status"], group)
            if not isinstance(record[group]["reason"], str) or not record[group]["reason"]:
                raise EvidenceError(f"{group}-reason")
        for group in (record["frontend"], record["frontend_recording"]):
            if not isinstance(group["reason"], str) or not group["reason"]:
                raise EvidenceError("unknown-reason")
        _keys(record["private_proofs"], {
            "first_launch_sha256", "relaunch_sha256", "gui_original_first_sha256",
            "gui_original_relaunch_sha256", "gui_remapped_first_sha256", "gui_remapped_relaunch_sha256",
            "companion_report_sha256",
        }, "private-proofs")
        proof_values = []
        for key, digest in record["private_proofs"].items():
            if key.startswith("gui_remapped_") and digest is None:
                continue
            _digest(digest, key)
            proof_values.append(digest)
        remapped = record["gui_trials"]["remapped"]
        expected_remap_first = remapped is not None
        expected_remap_relaunch = remapped is not None and "second" in remapped["launches"]
        if (record["private_proofs"]["gui_remapped_first_sha256"] is not None) != expected_remap_first or \
                (record["private_proofs"]["gui_remapped_relaunch_sha256"] is not None) != expected_remap_relaunch:
            raise EvidenceError("gui-remapped-proof-presence")
        if len(set(proof_values)) != len(proof_values):
            raise EvidenceError("private-proof-reused")
        if "pid_trial" in record:
            trial = record["pid_trial"]
            _keys(trial, {"schema", "status", "acceptance_eligible", "blocker", "source_sha256",
                          "review_sha256", "private_proof_sha256", "focus", "sessions"}, "pid-trial")
            if trial["schema"] != "genewhip-retroarch-pid-trial.v1" or trial["status"] not in {"no-go", "diagnostic-incomplete", "pass"}:
                raise EvidenceError("pid-trial-schema-or-status")
            if type(trial["acceptance_eligible"]) is not bool:
                raise EvidenceError("pid-trial-acceptance-boolean")
            if trial["blocker"] not in PID_TRIAL_BLOCKERS:
                raise EvidenceError("pid-trial-blocker")
            _digest(trial["source_sha256"], "pid-trial-source")
            for name in ("review_sha256", "private_proof_sha256"):
                if trial[name] is not None:
                    _digest(trial[name], f"pid-trial-{name}")
            if trial["focus"] != "unknown" or not isinstance(trial["sessions"], list) or len(trial["sessions"]) > 2:
                raise EvidenceError("pid-trial-focus-or-sessions")
            if trial["status"] != "pass" and (trial["acceptance_eligible"] or trial["sessions"]):
                raise EvidenceError("pid-trial-no-go-credit")
            if trial["acceptance_eligible"] and (trial["status"] != "pass" or len(trial["sessions"]) != 2):
                raise EvidenceError("pid-trial-pass-without-two-sessions")
            if trial["status"] == "pass":
                raise EvidenceError("pid-trial-pass-evidence-schema-unavailable")
        if "child_trial" in record:
            trial = record["child_trial"]
            _keys(trial, {"schema", "status", "acceptance_eligible", "blocker", "provenance", "focus",
                          "source_sha256", "review_sha256", "audit_sha256", "companion_sha256", "sessions"}, "child-trial")
            if trial["schema"] != "genewhip-retroarch-child-trial.v1" or trial["status"] not in {"no-go", "diagnostic-incomplete", "pass"}:
                raise EvidenceError("child-trial-schema-or-status")
            if type(trial["acceptance_eligible"]) is not bool:
                raise EvidenceError("child-trial-acceptance-boolean")
            if trial["blocker"] is not None and trial["blocker"] not in CHILD_TRIAL_BLOCKERS:
                raise EvidenceError("child-trial-blocker")
            if trial["provenance"] not in {"offline-synthetic", "audited-native"}:
                raise EvidenceError("child-trial-provenance")
            if trial["focus"] != "unknown" or not isinstance(trial["sessions"], list) or len(trial["sessions"]) > 2:
                raise EvidenceError("child-trial-focus-or-sessions")
            for name in ("source_sha256", "review_sha256", "audit_sha256", "companion_sha256"):
                _digest(trial[name], f"child-trial-{name}")
            if trial["provenance"] != "audited-native" and (trial["acceptance_eligible"] or trial["status"] == "pass"):
                raise EvidenceError("child-trial-synthetic-promotion")
            if trial["status"] != "pass" and (trial["acceptance_eligible"] or trial["sessions"]):
                raise EvidenceError("child-trial-no-go-credit")
            if trial["status"] == "pass" or trial["acceptance_eligible"]:
                if trial["provenance"] != "audited-native" or not trial["acceptance_eligible"] or len(trial["sessions"]) != 2:
                    raise EvidenceError("child-trial-session-schema")
                for index, session in enumerate(trial["sessions"], start=1):
                    _keys(session, CHILD_SESSION_FIELDS, "child-session")
                    if session["sequence"] != index or session["provenance"] != "audited-native":
                        raise EvidenceError("child-session-sequence-or-provenance")
                    for name in ("app_sha256", "module_sha256", "config_sha256", "fixture_sha256", "capture_sha256", "audit_sha256"):
                        _digest(session[name], f"child-session-{name}")
                    if session["app_sha256"] != record["app"]["executable_sha256"] or \
                            session["module_sha256"] != record["fixture"]["module_sha256"] or \
                            session["fixture_sha256"] != record["fixture"]["rom_sha256"] or \
                            session["audit_sha256"] != trial["audit_sha256"]:
                        raise EvidenceError("child-session-identity")
                    if type(session["duration_ms"]) is not int or not 1 <= session["duration_ms"] <= 120000:
                        raise EvidenceError("child-session-duration")
                    if session["title_removed"] is not True or session["marker_start"] != 0 or \
                            type(session["marker_end"]) is not int or not 1 <= session["marker_end"] <= 39 or \
                            session["event_edges"] != ["start-down", "start-up", "right-down", "right-up"] or \
                            session["released"] is not True:
                        raise EvidenceError("child-session-input-progress")
                    if session["normal_exit_reason"] != "exit" or session["normal_exit_status"] != 0 or \
                            session["wait_reaped"] is not True or session["same_window_owner"] is not True or \
                            session["same_window_identity"] is not True:
                        raise EvidenceError("child-session-lifecycle-or-window")
                first, second = trial["sessions"]
                if any(first[key] != second[key] for key in ("app_sha256", "module_sha256", "config_sha256", "fixture_sha256")):
                    raise EvidenceError("child-session-pair-identity")
                if record.get("acceptance_route") != "child-trial":
                    raise EvidenceError("child-trial-not-selected")
        serialized = json.dumps(record, ensure_ascii=True)
        if re.search(r"/Users/|/home/[^/]+/|@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|(?:password|token|secret)\s*[:=]", serialized, re.I):
            raise EvidenceError("private-data-pattern")
        return []
    except (EvidenceError, KeyError, TypeError) as exc:
        return [str(exc) or "invalid-record"]


def public_projection(observation: dict[str, Any]) -> dict[str, Any]:
    """Return only fields admitted by the public schema."""
    if not isinstance(observation, dict):
        raise EvidenceError("observation-object")
    projected = {key: observation[key] for key in ALLOWED if key in observation}
    errors = validate_record(projected)
    if errors:
        raise EvidenceError(",".join(errors))
    return projected


def require_pass(record: dict[str, Any]) -> list[str]:
    errors = validate_record(record)
    if errors:
        return errors
    if record["status"] != "pass" or record["route_status"] != "pass":
        return ["desktop-route-not-pass"]
    if record.get("acceptance_route") == "child-trial":
        trial = record.get("child_trial")
        if not isinstance(trial, dict) or trial["status"] != "pass" or \
                trial["acceptance_eligible"] is not True or trial["provenance"] != "audited-native" or \
                len(trial["sessions"]) != 2:
            return ["child-trial-not-pass"]
        if record["companion"]["route_status"] != "pass" or any(
                record["companion"][key] <= 0 for key in
                ("video_callbacks", "input_poll_callbacks", "input_state_callbacks", "audio_batch_callbacks", "stereo_audio_frames")):
            return ["companion-callback-route-not-pass"]
        if trial["companion_sha256"] != record["private_proofs"]["companion_report_sha256"]:
            return ["child-trial-companion-proof-mismatch"]
        return []
    if "pid_trial" in record and (
        record["pid_trial"]["status"] != "pass" or
        record["pid_trial"]["acceptance_eligible"] is not True or
        len(record["pid_trial"]["sessions"]) != 2
    ):
        return ["pid-trial-not-pass"]
    if "child_trial" in record and (
        record["child_trial"]["status"] != "pass" or
        record["child_trial"]["acceptance_eligible"] is not True or
        record["child_trial"]["provenance"] != "audited-native" or
        len(record["child_trial"]["sessions"]) != 2
    ):
        return ["child-trial-not-pass"]
    if record["frontend"]["input_observation"] != "pass":
        return ["frontend-input-not-pass"]
    if record["frontend"]["video_progress"] != "pass" or record["frontend"]["checkpoint"] != "pass":
        return ["frontend-progress-or-checkpoint-not-pass"]
    active = record["gui_trials"][record["acceptance_trial"]]["launches"]
    first, second = active["first"], active["second"]
    common = ("config_selection", "core_selection", "content_selection", "load", "visible_progress",
              "checkpoint", "close", "exit")
    if any(first[key] != "pass" for key in common) or \
            any(second[key] != "pass" for key in common + ("relaunch",)):
        return ["frontend-lifecycle-not-pass"]
    companion = record["companion"]
    if companion["route_status"] != "pass" or companion["video_callbacks"] <= 0 or \
            companion["input_poll_callbacks"] <= 0 or companion["audio_batch_callbacks"] <= 0 or \
            companion["stereo_audio_frames"] <= 0:
        return ["companion-callback-route-not-pass"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate", required=True, metavar="FILE")
    parser.add_argument("--require-pass", action="store_true")
    args = parser.parse_args(argv)
    try:
        record = _safe_json(args.validate)
        errors = require_pass(record) if args.require_pass else validate_record(record)
    except (OSError, EvidenceError) as exc:
        errors = [str(exc)]
    if errors:
        print("FAIL: " + ", ".join(errors))
        return 1
    print("PASS: desktop evidence schema and requested outcome validated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
