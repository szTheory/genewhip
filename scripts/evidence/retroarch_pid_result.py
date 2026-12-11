#!/usr/bin/env python3
"""Offline-first audit and no-go projection for the Phase 9 PID route.

This candidate intentionally cannot create a macOS/native adapter. It records the
reviewed D-18 scope and fails closed because effective settings are unavailable
and a LaunchServices-created GUI app's normal exit status cannot be proven by the
available documented ownership surface.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
CONTEXT = PHASE / "09-CONTEXT.md"
D18_PLAN = ROOT / ".planning/quick/261109-tde-record-d-18-for-the-user-approved-phase-/261109-tde-PLAN.md"
HARNESS = ROOT / "tests/macos/retroarch_pid_harness.swift"
CONTRACT = ROOT / "tests/evidence/retroarch_pid_contract.py"
DESKTOP = ROOT / "scripts/evidence/retroarch_desktop.py"
DESKTOP_TEST = ROOT / "tests/evidence/retroarch_desktop_contract.py"
PUBLIC_EVIDENCE = ROOT / "evidence/phase9-retroarch-desktop.json"
PINNED_EVIDENCE_SHA = "afd2970bdff8c03a639ffcf4ff8fe4f9d15407060abdcc474b0a69061f22cbe4"
PINNED_SOURCE = "a15194ed9c6f49dc3c2432c095117f91a6fe1d54"
PINNED_MODULE = "5cb9ed77f0e4a6847027ae840963d547842b7dd9509d98d7485444827869213d"
PINNED_ROM = "7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb"
PINNED_SCENARIO = "c702dd10287a9363405fd9269e05989954eb447d0973246bb59a10f74920dbb2"
PINNED_FIXTURE_SOURCE = "b74cd12ec371767e8fb338feca808e59e63f569eb93298bb2470d20f8e4e9cfe"
PINNED_APP_EXECUTABLE = "ed90b54434a2899de0ddbfed59f335255fb462c8691bd970a1a761ebb5656d65"
PINNED_COMPANION_REPORT = "a8946828e411595f8f4b1d148151faea522608156425b5c48666f48066f13ddb"
APP_EXECUTABLE = Path("/Applications/RetroArch.app/Contents/MacOS/RetroArch")
LOCAL_EVENT_HEADER = Path("/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX26.5.sdk/usr/include/sys/event.h")
LOCAL_KQUEUE_MANPAGE = Path("/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX26.5.sdk/usr/share/man/man2/kqueue.2")
MODULE_CANDIDATES = (
    "build/phase8-sanitized/genewhip_libretro.dylib",
    "build/retroarch-cli-production/genewhip_libretro.dylib",
    "build/phase8/genewhip_libretro.dylib",
    "build/phase9-regression/genewhip_libretro.dylib",
)
SOURCE_PATHS = (
    "tests/macos/retroarch_pid_harness.swift",
    "scripts/evidence/retroarch_pid_result.py",
    "tests/evidence/retroarch_pid_contract.py",
    "scripts/evidence/retroarch_desktop.py",
    "tests/evidence/retroarch_desktop_contract.py",
)
PUBLIC_FIELDS = {
    "schema", "scope", "outcome", "blocker", "acceptance_eligible", "native_calls",
    "launches", "key_events", "captures", "focus", "window_capture", "app_terminal",
    "session_limit", "sessions", "source_sha256", "review_sha256", "proof_sha256",
    "preserved_evidence_sha256", "blockers",
}
PUBLIC_SCHEMA = "genewhip-retroarch-pid-result.v1"
PID_TRIAL_SCHEMA = "genewhip-retroarch-pid-trial.v1"
BLOCKERS = {
    "source-unreviewed", "pinned-module-unavailable", "app-identity-mismatch",
    "fixture-identity-mismatch",
    "effective-settings-unavailable", "normal-app-exit-status-unavailable",
    "native-adapter-not-built", "readiness-unavailable", "permission-unavailable",
    "private-output-unavailable", "claim-used", "invalid-receipt", "deadline",
}
RESULT_PATH = PHASE / "09-15-RESULT.json"
REASSESSMENT_EVIDENCE_PATH = PHASE / "09-16-EVIDENCE.json"
REASSESSMENT_READINESS_PATH = PHASE / "09-16-READINESS.md"
REASSESSMENT_REVIEW_PATH = PHASE / "09-16-REVIEW.md"
CAPABILITY_PATH = PHASE / "09-17-CAPABILITY.md"
CAPABILITY_SCHEMA = "genewhip-retroarch-capability.v1"
REASSESSMENT_HISTORY_PATHS = (
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-CONTEXT.md", CONTEXT),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-06-SUMMARY.md", PHASE / "09-06-SUMMARY.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-07-SUMMARY.md", PHASE / "09-07-SUMMARY.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-08-SUMMARY.md", PHASE / "09-08-SUMMARY.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-13-PLAN.md", PHASE / "09-13-PLAN.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-13-RESULT.json", PHASE / "09-13-RESULT.json"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-13-SUMMARY.md", PHASE / "09-13-SUMMARY.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-DECISION.json", PHASE / "09-14-DECISION.json"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-PLAN.md", PHASE / "09-14-PLAN.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-READINESS.md", PHASE / "09-14-READINESS.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-RESULT.json", PHASE / "09-14-RESULT.json"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-14-SUMMARY.md", PHASE / "09-14-SUMMARY.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-READINESS.md", PHASE / "09-15-READINESS.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-REVIEW.md", PHASE / "09-15-REVIEW.md"),
    (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-15-RESULT.json", RESULT_PATH),
)
PRIVATE_ROOT = Path(tempfile.gettempdir()) / f"genewhip-phase9-pid-v1-{os.getuid()}"
REQUEST_FIELDS = {
    "schema", "mode", "scope", "approved_boundary", "source_reviewed", "module_matched",
    "effective_settings_proven", "normal_exit_status_observable",
}
RECEIPT_FIELDS = {
    "schema", "provenance", "scope", "outcome", "blocker", "activity", "focus",
    "window_capture", "app_terminal", "acceptance_eligible",
}


class EvidenceError(ValueError):
    pass


class Deadline:
    def __init__(self, seconds: int):
        if type(seconds) is not int or not 1 <= seconds <= 60:
            raise EvidenceError("timeout-range")
        self.end = time.monotonic() + seconds

    def remaining(self) -> float:
        value = self.end - time.monotonic()
        if value <= 0:
            raise EvidenceError("deadline")
        return value


_ACTIVE_DEADLINE: Deadline | None = None


def _check_deadline() -> None:
    if _ACTIVE_DEADLINE is not None:
        _ACTIVE_DEADLINE.remaining()


def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("duplicate-key")
        result[key] = value
    return result


def loads_strict(raw: bytes | str) -> Any:
    try:
        return json.loads(
            raw, object_pairs_hook=unique_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(EvidenceError("non-finite-number")),
        )
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise EvidenceError("record-json") from exc


def read_bounded(path: str | os.PathLike[str], *, limit: int = 2 * 1024 * 1024,
                 private: bool = False) -> bytes:
    _check_deadline()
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
        remaining = limit + 1
        while remaining:
            _check_deadline()
            block = os.read(fd, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
        if len(raw) > limit:
            raise EvidenceError("record-too-large")
        return raw
    finally:
        os.close(fd)


def read_json(path: str | os.PathLike[str], *, private: bool = False,
              limit: int = 2 * 1024 * 1024) -> dict[str, Any]:
    value = loads_strict(read_bounded(path, limit=limit, private=private))
    if not isinstance(value, dict):
        raise EvidenceError("record-object")
    return value


def digest_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def file_digest(path: Path) -> str | None:
    _check_deadline()
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return None
        return digest_bytes(read_bounded(path, limit=160 * 1024 * 1024))
    except (OSError, EvidenceError):
        return None


def source_inventory() -> list[dict[str, Any]]:
    """Canonical relative-path/hash list; unavailable bytes remain explicit."""
    entries: list[dict[str, Any]] = []
    paths: list[tuple[str, Path]] = [(relative, ROOT / relative) for relative in SOURCE_PATHS]
    paths += [
        ("fixtures/independent-game-v2/game.bin", ROOT / "fixtures/independent-game-v2/game.bin"),
        ("fixtures/independent-game-v2/scenario.json", ROOT / "fixtures/independent-game-v2/scenario.json"),
        ("fixtures/independent-game-v2/src/game.s", ROOT / "fixtures/independent-game-v2/src/game.s"),
        ("evidence/phase9-retroarch-desktop.json", PUBLIC_EVIDENCE),
        ("external/RetroArch.app/Contents/MacOS/RetroArch", APP_EXECUTABLE),
        (".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-CONTEXT.md", CONTEXT),
        (".planning/quick/261109-tde-record-d-18-for-the-user-approved-phase-/261109-tde-PLAN.md", D18_PLAN),
    ]
    paths += [(relative, ROOT / relative) for relative in MODULE_CANDIDATES]
    for relative, path in paths:
        entries.append({"path": relative, "sha256": file_digest(path)})
    return entries


def canonical_digest(entries: list[dict[str, Any]]) -> str:
    raw = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return digest_bytes(raw)


def assessment() -> dict[str, Any]:
    evidence = read_json(PUBLIC_EVIDENCE)
    inventory = source_inventory()
    app = next(row for row in inventory if row["path"].endswith("RetroArch"))
    rom = next(row for row in inventory if row["path"] == "fixtures/independent-game-v2/game.bin")
    modules = [row for row in inventory if row["path"] in MODULE_CANDIDATES]
    exact_module_found = any(row["sha256"] == PINNED_MODULE for row in modules)
    app_match = app["sha256"] == evidence.get("app", {}).get("executable_sha256")
    rom_match = rom["sha256"] == PINNED_ROM == evidence.get("fixture", {}).get("rom_sha256")
    scenario = next(row for row in inventory if row["path"] == "fixtures/independent-game-v2/scenario.json")
    fixture_source = next(row for row in inventory if row["path"] == "fixtures/independent-game-v2/src/game.s")
    fixture_identity_match = (
        rom_match and scenario["sha256"] == PINNED_SCENARIO and
        fixture_source["sha256"] == PINNED_FIXTURE_SOURCE
    )
    blockers: list[str] = []
    if not app_match:
        blockers.append("app-identity-mismatch")
    if not exact_module_found:
        blockers.append("pinned-module-unavailable")
    if not fixture_identity_match:
        blockers.append("fixture-identity-mismatch")
    # The only source-grounded exit observation in this route is the open launcher
    # child. The GUI RetroArch process is a separate LaunchServices-created process.
    blockers.append("normal-app-exit-status-unavailable")
    # No retained runtime-effective settings receipt or verified effective config exists.
    blockers.append("effective-settings-unavailable")
    blockers = list(dict.fromkeys(blockers))
    return {
        "source_sha256": canonical_digest(inventory),
        "inventory": inventory,
        "app_identity_match": app_match,
        "rom_identity_match": rom_match,
        "fixture_identity_match": fixture_identity_match,
        "module_identity_match": exact_module_found,
        "effective_settings_proven": False,
        "normal_exit_status_observable": False,
        "native_allowed": False,
        "blockers": blockers,
    }


def _reassessment_inventory() -> list[dict[str, Any]]:
    """Read only the compiled source paths and fixed Phase 9 history paths."""
    entries = source_inventory()
    entries.extend({"path": relative, "sha256": file_digest(path)}
                   for relative, path in REASSESSMENT_HISTORY_PATHS)
    deduped: dict[str, dict[str, Any]] = {}
    for entry in entries:
        deduped[entry["path"]] = {
            "path": entry["path"], "present": entry["sha256"] is not None,
            "sha256": entry["sha256"],
        }
    return [deduped[path] for path in sorted(deduped)]


def _readiness_source_digest(text: str) -> str | None:
    values = re.findall(r'(?m)^\s*"reviewed_source_sha256":\s*"([0-9a-f]{64})"\s*,?\s*$', text)
    return values[0] if len(values) == 1 else None


def _reassessment_inventory_and_blockers_match(
        evidence: dict[str, Any], inventory: list[dict[str, Any]], blockers: list[str]) -> bool:
    """Require exact current fixed-path records and the full expected blocker set."""
    return evidence.get("inventory") == inventory and evidence.get("blockers") == blockers


def _expected_reassessment_blockers(current: dict[str, Any], inventory: list[dict[str, Any]],
                                    report_reference: Any, previous_source: str | None) -> list[str]:
    entries = {entry["path"]: entry for entry in inventory}
    blockers = list(current["blockers"])
    fixture_sources = (
        ("fixtures/independent-game-v2/game.bin", PINNED_ROM),
        ("fixtures/independent-game-v2/scenario.json", PINNED_SCENARIO),
        ("fixtures/independent-game-v2/src/game.s", PINNED_FIXTURE_SOURCE),
    )
    if any(entries.get(path, {}).get("sha256") != expected for path, expected in fixture_sources):
        blockers.append("fixture-identity-mismatch")
    if entries.get("evidence/phase9-retroarch-desktop.json", {}).get("sha256") != PINNED_EVIDENCE_SHA:
        blockers.append("production-evidence-identity-mismatch")
    if report_reference != PINNED_COMPANION_REPORT:
        blockers.append("companion-report-reference-mismatch")
    app_sha = entries.get("external/RetroArch.app/Contents/MacOS/RetroArch", {}).get("sha256")
    if app_sha != PINNED_APP_EXECUTABLE and "app-identity-mismatch" not in blockers:
        blockers.append("app-identity-mismatch")
    if current["app_identity_match"] is False:
        blockers.append("app-identity-mismatch")
    if previous_source != current["source_sha256"]:
        blockers.append("stale-09-15-readiness")
    return list(dict.fromkeys(blockers))


def _offline_output(path: Path, raw: bytes) -> None:
    allowed = {REASSESSMENT_EVIDENCE_PATH, REASSESSMENT_READINESS_PATH, CAPABILITY_PATH}
    if path not in allowed or path.is_symlink():
        raise EvidenceError("reassessment-output-path-not-allowlisted")
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise EvidenceError("reassessment-output-file-type-link")
    fd, temporary = tempfile.mkstemp(prefix=".09-16-reassessment-", dir=PHASE)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def capability_assessment() -> dict[str, Any]:
    """Return the fixed-path, offline capability decision; never probe native APIs."""
    current = assessment()
    upstream = [
        {
            "name": "RetroArch configuration and input/remapping source",
            "revision": "v1.22.2 (release tag; installed-build source provenance is not retained)",
            "urls": [
                "https://github.com/libretro/RetroArch/tree/v1.22.2",
                "https://raw.githubusercontent.com/libretro/RetroArch/v1.22.2/configuration.c",
                "https://raw.githubusercontent.com/libretro/RetroArch/v1.22.2/input/input_driver.c",
                "https://raw.githubusercontent.com/libretro/RetroArch/v1.22.2/input/input_remapping.c",
            ],
            "finding": "The source defines configuration and input/remapping paths, but does not establish the installed app's build provenance or runtime-effective values.",
        },
        {
            "name": "Apple process lifecycle APIs",
            "revision": "Apple Developer Documentation (live documentation; no versioned SDK contract captured)",
            "urls": [
                "https://developer.apple.com/documentation/appkit/nsrunningapplication/terminate()",
                "https://developer.apple.com/documentation/appkit/nsrunningapplication/terminated",
                "https://developer.apple.com/documentation/appkit/nsworkspace/didterminateapplicationnotification",
                "https://developer.apple.com/documentation/foundation/process/terminationstatus",
            ],
            "finding": "NSRunningApplication termination and NSWorkspace notifications establish termination observation only; Foundation.Process terminationStatus applies to the owned child launcher, not the LaunchServices-created GUI app.",
        },
        {
            "name": "Darwin process kqueue status",
            "revision": "Local macOS SDK header/man page plus Apple XNU main (not matched to the host kernel build)",
            "urls": [
                "https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/kqueue.2.html",
                "https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/event.h",
                "https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_event.c",
            ],
            "finding": "The local SDK header allows NOTE_EXITSTATUS when the caller may signal the target PID; the local man page documents it as child-only. The available sources therefore do not establish a version-matched, non-child normal-exit receipt and its status decoding for this app.",
        },
    ]
    settings = [
        ("effective_input_driver", "unknown", "No runtime-effective receipt or installed-build source fingerprint."),
        ("keyboard_enabled", "unknown", "No runtime-effective receipt or installed-build source fingerprint."),
        ("start_binding", "unknown", "Config/source declarations cannot prove the selected runtime bind."),
        ("right_binding", "unknown", "Config/source declarations cannot prove the selected runtime bind."),
        ("hotkey_and_modifier_interactions", "unknown", "Effective hotkey binds and keyboard event composition are unobserved."),
        ("pause_behavior", "unknown", "Effective pause/menu behavior is unobserved."),
        ("autoconfiguration", "unknown", "Effective autoconfig policy and loaded profile are unobserved."),
        ("remap_and_override_precedence", "unknown", "No immutable complete input/configuration dependency receipt exists."),
        ("configuration_input_set", "unknown", "Post-exit configuration bytes and absent logs do not establish startup/runtime inputs."),
    ]
    header_sha = file_digest(LOCAL_EVENT_HEADER)
    manpage_sha = file_digest(LOCAL_KQUEUE_MANPAGE)
    local_sources = [
        {
            "label": "macOS SDK 26.5 usr/include/sys/event.h",
            "sha256": header_sha,
            "expected_sha256": "b09a4fdd9e88a5c1c9a29bded36a6f8b96b39a3054f0075a07c19da587f0e062",
            "relevant_declaration": "NOTE_EXITSTATUS is available when the caller is allowed to signal the target PID.",
        },
        {
            "label": "macOS SDK 26.5 usr/share/man/man2/kqueue.2",
            "sha256": manpage_sha,
            "expected_sha256": "48302f5a7c664d9323dca51593253a30e7263161a6ea514fcb89cdcedd03d2a4",
            "relevant_declaration": "NOTE_EXITSTATUS is documented as valid only for child processes.",
        },
    ]
    blockers = list(current["blockers"])
    if any(item["sha256"] != item["expected_sha256"] for item in local_sources):
        blockers.append("source-unreviewed")
    # Keep only the blockers proven by current source/evidence. A stale predecessor
    # readiness is not a current capability blocker or authority source.
    for blocker in ("effective-settings-unavailable", "normal-app-exit-status-unavailable"):
        if blocker not in blockers:
            blockers.append(blocker)
    return {
        "schema": CAPABILITY_SCHEMA,
        "conclusion": "NO-GO",
        "adapter_status": "not-built",
        "native_allowed": False,
        "acceptance_eligible": False,
        "candidate_source_sha256": current["source_sha256"],
        "source_inventory_sha256": current["source_sha256"],
        "source_inventory": current["inventory"],
        "identities": {
            "app_executable_match": current["app_identity_match"],
            "fixture_rom_match": current["rom_identity_match"],
            "fixture_scenario_match": next(row["sha256"] for row in current["inventory"] if row["path"] == "fixtures/independent-game-v2/scenario.json") == PINNED_SCENARIO,
            "fixture_source_match": next(row["sha256"] for row in current["inventory"] if row["path"] == "fixtures/independent-game-v2/src/game.s") == PINNED_FIXTURE_SOURCE,
            "pinned_module_match": current["module_identity_match"],
            "pinned_module_sha256": PINNED_MODULE,
            "pinned_module_locator": "build/phase9-regression/genewhip_libretro.dylib",
            "fixture_rom_sha256": PINNED_ROM,
            "fixture_scenario_sha256": PINNED_SCENARIO,
            "fixture_source_sha256": PINNED_FIXTURE_SOURCE,
            "companion_report_sha256": PINNED_COMPANION_REPORT,
            "production_evidence_sha256": PINNED_EVIDENCE_SHA,
        },
        "effective_settings": [
            {"setting": name, "status": status, "evidence": evidence}
            for name, status, evidence in settings
        ],
        "lifecycle_candidates": [
            {
                "mechanism": "NSRunningApplication.terminated / NSWorkspace termination notification",
                "status": "insufficient",
                "reason": "Neither provides a process exit status or a normal-versus-abnormal classification.",
            },
            {
                "mechanism": "Foundation.Process terminationStatus",
                "status": "not-applicable",
                "reason": "Foundation owns only /usr/bin/open; it does not own the separate RetroArch app process.",
            },
            {
                "mechanism": "EVFILT_PROC NOTE_EXIT | NOTE_EXITSTATUS",
                "status": "unresolved-source-conflict" if header_sha == local_sources[0]["expected_sha256"] and manpage_sha == local_sources[1]["expected_sha256"] else "source-drift-unreviewed",
                "reason": "The verified local SDK header and man page disagree on non-child exit-status availability; exact XNU build and status semantics are not bound to the target environment.",
            },
        ],
        "selected_lifecycle_mechanism": None,
        "later_preflight_only": [
            "nonprompting event-post permission/capability",
            "nonprompting screen-capture permission/capability",
            "fresh PID/start identity and exactly one same-PID on-screen window",
            "actual process-exit filter attachment eligibility for the launched app, if a source-qualified mechanism is established",
        ],
        "runtime_receipts_required": [
            "effective driver, keyboard enablement, Start/Right binds, hotkey/modifier and pause state, autoconfig and remap/override inputs before any key",
            "input-driven fixture captures, normal app close/status, and separately reaped launcher within each session deadline",
        ],
        "blockers": list(dict.fromkeys(blockers)),
        "activity": {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0},
        "upstream_sources": upstream,
        "local_sources": local_sources,
        "predecessor_readiness": "09-15 is stale history only; it does not affect current module identity or authority.",
    }


def _capability_errors(value: dict[str, Any]) -> list[str]:
    expected = capability_assessment()
    if value != expected:
        return ["capability-record-stale-or-promoting"]
    if value.get("conclusion") != "NO-GO" or value.get("native_allowed") is not False or \
            value.get("acceptance_eligible") is not False or value.get("adapter_status") != "not-built":
        return ["capability-disposition-invalid"]
    if value.get("activity") != {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0}:
        return ["capability-activity-not-zero"]
    return []


def _write_capabilities() -> int:
    value = capability_assessment()
    raw = (
        "# Plan 09-17 capability assessment\n\n"
        "Offline source and owned-evidence assessment only. No native API, app, process, window, permission, input, or capture activity occurred.\n\n"
        "```json\n" + json.dumps(value, sort_keys=True, indent=2) + "\n```\n"
    ).encode("utf-8")
    _offline_output(CAPABILITY_PATH, raw)
    print("PASS pid-capability status=NO-GO native_calls=0 launches=0 key_events=0 captures=0")
    return 0


def _assert_capabilities() -> int:
    raw = read_bounded(CAPABILITY_PATH, limit=2 * 1024 * 1024)
    text = raw.decode("utf-8")
    matches = re.findall(r"(?s)```json\n(.*?)\n```", text)
    if len(matches) != 1:
        raise EvidenceError("capability-json-block")
    value = loads_strict(matches[0])
    if not isinstance(value, dict) or _capability_errors(value):
        raise EvidenceError("capability-record-stale-or-promoting")
    print("PASS pid-capability-assert status=NO-GO native_allowed=false")
    return 0


def _reassess_known_evidence() -> int:
    current = assessment()
    inventory = _reassessment_inventory()
    by_path = {entry["path"]: entry for entry in inventory}
    previous_raw = read_bounded(PHASE / "09-15-READINESS.md", limit=2 * 1024 * 1024)
    previous_source = _readiness_source_digest(previous_raw.decode("utf-8", "replace"))
    review_raw: bytes | None = None
    try:
        review_raw = read_bounded(REASSESSMENT_REVIEW_PATH, limit=2 * 1024 * 1024)
    except (OSError, EvidenceError):
        pass
    review_sha = digest_bytes(review_raw) if review_raw is not None else None
    public_evidence = read_json(PUBLIC_EVIDENCE)
    companion_sha = public_evidence.get("private_proofs", {}).get("companion_report_sha256")
    if not isinstance(companion_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", companion_sha):
        companion_sha = None
    blockers = list(current["blockers"])
    fixture_sources = (
        ("fixtures/independent-game-v2/game.bin", PINNED_ROM),
        ("fixtures/independent-game-v2/scenario.json", PINNED_SCENARIO),
        ("fixtures/independent-game-v2/src/game.s", PINNED_FIXTURE_SOURCE),
    )
    fixture_match = all(by_path.get(path, {}).get("sha256") == expected for path, expected in fixture_sources)
    app_sha = by_path.get("external/RetroArch.app/Contents/MacOS/RetroArch", {}).get("sha256")
    app_match = current["app_identity_match"] and app_sha == PINNED_APP_EXECUTABLE
    production_evidence_sha = by_path.get("evidence/phase9-retroarch-desktop.json", {}).get("sha256")
    production_evidence_match = production_evidence_sha == PINNED_EVIDENCE_SHA
    companion_match = companion_sha == PINNED_COMPANION_REPORT
    if not fixture_match:
        blockers.append("fixture-identity-mismatch")
    if not production_evidence_match:
        blockers.append("production-evidence-identity-mismatch")
    if not companion_match:
        blockers.append("companion-report-reference-mismatch")
    if not app_match and "app-identity-mismatch" not in blockers:
        blockers.append("app-identity-mismatch")
    if current["app_identity_match"] is False:
        blockers.append("app-identity-mismatch")
    if previous_source != current["source_sha256"]:
        blockers.append("stale-09-15-readiness")
    if review_sha is None:
        blockers.append("independent-review-unavailable")
    blockers = list(dict.fromkeys(blockers))
    evidence = {
        "schema": "genewhip-phase9-offline-reassessment.v1",
        "source_sha256": current["source_sha256"],
        "review_sha256": review_sha,
        "status": "NO-GO",
        "native_allowed": False,
        "acceptance_eligible": False,
        "inventory": inventory,
        "prerequisites": {
            "app_identity_match": app_match,
            "fixture_identity_match": fixture_match,
            "pinned_module_match": current["module_identity_match"],
            "production_evidence_identity_match": production_evidence_match,
            "effective_settings_proven": False,
            "normal_exit_status_observable": False,
            "companion_report_reference_sha256": companion_sha,
            "companion_report_reference_match": companion_match,
            "prior_readiness_source_sha256": previous_source,
            "prior_readiness_stale": previous_source != current["source_sha256"],
        },
        "blockers": blockers,
        "activity": {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0},
    }
    readiness = {
        "reviewed_source_sha256": current["source_sha256"],
        "review_sha256": review_sha,
        "status": "NO-GO",
        "native_allowed": False,
        "acceptance_eligible": False,
        "blockers": blockers,
        "activity": evidence["activity"],
        "effective_settings_proven": False,
        "normal_exit_status_observable": False,
        "permission_preflight": "not-run",
        "session_cap": 0,
        "retries": False,
        "prior_09_15_readiness": "stale" if previous_source != current["source_sha256"] else "source-match-only",
        "authority": "separate-applicable-authority-required-before-any-native-activity",
    }
    evidence_raw = json.dumps(evidence, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    readiness_raw = (
        "# Plan 09-16 readiness\n\n"
        "The 09-15 readiness was stale. This fresh source-bound offline disposition is NO-GO; "
        "no native activity or acceptance is authorized or recorded. D-18 still requires a fresh "
        "independent final-source review/readiness binding and separately applicable authority.\n\n"
        "```json\n" + json.dumps(readiness, sort_keys=True, indent=2) + "\n```\n"
    ).encode("utf-8")
    _offline_output(REASSESSMENT_EVIDENCE_PATH, evidence_raw)
    _offline_output(REASSESSMENT_READINESS_PATH, readiness_raw)
    print("PASS pid-reassessment status=NO-GO native_calls=0 launches=0 key_events=0 captures=0 acceptance_eligible=false")
    return 0


def _assert_reassessment() -> int:
    evidence = read_json(REASSESSMENT_EVIDENCE_PATH)
    readiness_raw = read_bounded(REASSESSMENT_READINESS_PATH, limit=2 * 1024 * 1024)
    readiness_text = readiness_raw.decode("utf-8")
    current = assessment()
    inventory = _reassessment_inventory()
    entries_by_path = {entry["path"]: entry for entry in inventory}
    digests_by_path = {path: entry["sha256"] for path, entry in entries_by_path.items()}
    review_raw = read_bounded(REASSESSMENT_REVIEW_PATH, limit=2 * 1024 * 1024)
    review_text = review_raw.decode("utf-8")
    review_source = re.findall(r"(?m)^reviewed_source_sha256:\s*([0-9a-f]{64})\s*$", review_text)
    activity = {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0}
    required_blockers = set(current["blockers"]) | {
        "stale-09-15-readiness", "normal-app-exit-status-unavailable",
        "effective-settings-unavailable",
    }
    if digests_by_path.get("fixtures/independent-game-v2/game.bin") != PINNED_ROM or \
            digests_by_path.get("fixtures/independent-game-v2/scenario.json") != PINNED_SCENARIO or \
            digests_by_path.get("fixtures/independent-game-v2/src/game.s") != PINNED_FIXTURE_SOURCE:
        required_blockers.add("fixture-identity-mismatch")
    if digests_by_path.get("evidence/phase9-retroarch-desktop.json") != PINNED_EVIDENCE_SHA:
        required_blockers.add("production-evidence-identity-mismatch")
    report_reference = read_json(PUBLIC_EVIDENCE).get("private_proofs", {}).get("companion_report_sha256")
    if report_reference != PINNED_COMPANION_REPORT:
        required_blockers.add("companion-report-reference-mismatch")
    app_sha = next((entry["sha256"] for entry in inventory if entry["path"] == "external/RetroArch.app/Contents/MacOS/RetroArch"), None)
    if app_sha != PINNED_APP_EXECUTABLE:
        required_blockers.add("app-identity-mismatch")
    previous_source = _readiness_source_digest(
        read_bounded(PHASE / "09-15-READINESS.md", limit=2 * 1024 * 1024).decode("utf-8", "replace")
    )
    expected_blockers = _expected_reassessment_blockers(
        current, inventory, report_reference, previous_source
    )
    if evidence.get("schema") != "genewhip-phase9-offline-reassessment.v1" or \
            evidence.get("source_sha256") != current["source_sha256"] or \
            evidence.get("review_sha256") != digest_bytes(review_raw) or \
            evidence.get("status") != "NO-GO" or evidence.get("native_allowed") is not False or \
            evidence.get("acceptance_eligible") is not False or evidence.get("activity") != activity or \
            not _reassessment_inventory_and_blockers_match(evidence, inventory, expected_blockers) or \
            not required_blockers.issubset(set(evidence.get("blockers", []))):
        raise EvidenceError("reassessment-evidence-stale-or-promoting")
    if review_source != [current["source_sha256"]] or "native_allowed: false" not in review_text or \
            "risk acceptance: none" not in review_text.lower():
        raise EvidenceError("reassessment-review-not-source-bound-no-risk-acceptance")
    if '"reviewed_source_sha256": "' + current["source_sha256"] + '"' not in readiness_text or \
            '"review_sha256": "' + digest_bytes(review_raw) + '"' not in readiness_text or \
            '"status": "NO-GO"' not in readiness_text or '"native_allowed": false' not in readiness_text:
        raise EvidenceError("reassessment-readiness-stale-or-promoting")
    print("PASS pid-reassessment source-bound no-go native_calls=0 launches=0 keys=0 captures=0")
    return 0


def _decision_identity_bindings(current: dict[str, Any]) -> dict[str, Any]:
    inventory = current["inventory"]
    return {
        "app_executable_sha256": next(entry["sha256"] for entry in inventory if entry["path"].endswith("RetroArch")),
        "pinned_module_sha256": PINNED_MODULE,
        "module_candidate_inventory_sha256": canonical_digest(
            [entry for entry in inventory if entry["path"] in MODULE_CANDIDATES]
        ),
        "fixture_rom_sha256": next(
            entry["sha256"] for entry in inventory
            if entry["path"] == "fixtures/independent-game-v2/game.bin"
        ),
        "scenario_sha256": next(
            entry["sha256"] for entry in inventory
            if entry["path"] == "fixtures/independent-game-v2/scenario.json"
        ),
        # This no-go route has no verified effective configuration receipt.
        "effective_config_sha256": None,
        "companion_report_sha256": read_json(PUBLIC_EVIDENCE).get("private_proofs", {}).get(
            "companion_report_sha256"
        ),
    }


def no_go_result(*, source_sha256: str, review_sha256: str | None,
                 blockers: list[str], proof_sha256: str | None = None) -> dict[str, Any]:
    primary = _primary_blocker(blockers)
    return {
        "schema": PUBLIC_SCHEMA,
        "scope": "pid+same-window-object",
        "outcome": "no-go",
        "blocker": primary,
        "acceptance_eligible": False,
        "native_calls": 0,
        "launches": 0,
        "key_events": 0,
        "captures": 0,
        "focus": "unknown",
        "window_capture": "not-run",
        "app_terminal": "not-observed",
        "session_limit": {"max_sessions": 2, "max_session_ms": 120000, "retry": False},
        "sessions": [],
        "source_sha256": source_sha256,
        "review_sha256": review_sha256,
        "proof_sha256": proof_sha256,
        "preserved_evidence_sha256": PINNED_EVIDENCE_SHA,
        "blockers": blockers,
    }


def _primary_blocker(blockers: list[str]) -> str:
    priority = ("app-identity-mismatch", "pinned-module-unavailable",
                "effective-settings-unavailable", "normal-app-exit-status-unavailable",
                "native-adapter-not-built", "source-unreviewed")
    return next((item for item in priority if item in blockers),
                "normal-app-exit-status-unavailable")


def _digest(value: Any, name: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise EvidenceError(f"{name}-digest")


def validate_public_result(value: dict[str, Any]) -> list[str]:
    try:
        if not isinstance(value, dict) or set(value) != PUBLIC_FIELDS:
            raise EvidenceError("public-result-keys")
        if value["schema"] != PUBLIC_SCHEMA or value["scope"] != "pid+same-window-object":
            raise EvidenceError("public-result-schema-scope")
        if value["outcome"] != "no-go":
            raise EvidenceError("public-result-outcome")
        if type(value["acceptance_eligible"]) is not bool:
            raise EvidenceError("acceptance-boolean")
        for key in ("native_calls", "launches", "key_events", "captures"):
            if type(value[key]) is not int or value[key] < 0:
                raise EvidenceError(f"{key}-counter")
        _digest(value["source_sha256"], "source")
        _digest(value["review_sha256"], "review", nullable=True)
        _digest(value["proof_sha256"], "proof", nullable=True)
        _digest(value["preserved_evidence_sha256"], "preservation")
        if value["blocker"] not in BLOCKERS:
            raise EvidenceError("result-blocker-enum")
        if value["focus"] != "unknown":
            raise EvidenceError("focus-claim-forbidden")
        if value["app_terminal"] not in {"not-observed", "normal", "abnormal", "unknown"}:
            raise EvidenceError("app-terminal-enum")
        if value["window_capture"] not in {"not-run", "same-object-pass", "fail", "unknown"}:
            raise EvidenceError("window-capture-enum")
        _exact(value["session_limit"], {"max_sessions", "max_session_ms", "retry"}, "session-limit")
        if value["session_limit"] != {"max_sessions": 2, "max_session_ms": 120000, "retry": False}:
            raise EvidenceError("session-limit-policy")
        if not isinstance(value["sessions"], list) or len(value["sessions"]) > 2:
            raise EvidenceError("session-count")
        if not isinstance(value["blockers"], list) or \
                any(item not in BLOCKERS for item in value["blockers"]):
            raise EvidenceError("blockers-enum")
        if not value["blockers"]:
            raise EvidenceError("no-go-blocker-required")
        if value["acceptance_eligible"] or any(value[key] != 0 for key in ("native_calls", "launches", "key_events", "captures")):
            raise EvidenceError("no-go-activity-or-credit")
        if value["sessions"] or value["window_capture"] != "not-run" or value["app_terminal"] != "not-observed":
            raise EvidenceError("no-go-session-claim")
        return []
    except (EvidenceError, KeyError, TypeError) as exc:
        return [str(exc) or "invalid-result"]


def _exact(value: Any, fields: set[str], name: str) -> None:
    if not isinstance(value, dict) or set(value) != fields:
        raise EvidenceError(f"{name}-keys")


def public_projection(value: dict[str, Any]) -> dict[str, Any]:
    errors = validate_public_result(value)
    if errors:
        raise EvidenceError(",".join(errors))
    return {key: value[key] for key in sorted(PUBLIC_FIELDS)}


def audit_receipt(receipt: dict[str, Any]) -> list[str]:
    try:
        _exact(receipt, RECEIPT_FIELDS, "receipt")
        if receipt["schema"] != 1 or receipt["scope"] != "pid-window-v1":
            raise EvidenceError("receipt-schema-scope")
        if receipt["provenance"] != "offline-synthetic":
            raise EvidenceError("receipt-provenance")
        _exact(receipt["activity"], {"native_calls", "launches", "key_events", "captures"}, "activity")
        if any(type(receipt["activity"][key]) is not int or receipt["activity"][key] != 0
               for key in receipt["activity"]):
            raise EvidenceError("offline-activity-not-zero")
        if receipt["outcome"] != "no-go" or receipt["acceptance_eligible"] is not False:
            raise EvidenceError("offline-receipt-promotion")
        if receipt["focus"] != "unknown" or receipt["window_capture"] != "not-run":
            raise EvidenceError("offline-window-or-focus-claim")
        if receipt["app_terminal"] != "not-observed" or receipt["blocker"] not in BLOCKERS:
            raise EvidenceError("offline-terminal-or-blocker")
        return []
    except (EvidenceError, KeyError, TypeError) as exc:
        return [str(exc) or "invalid-receipt"]


def _write_private(path: Path, value: dict[str, Any]) -> None:
    _check_deadline()
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    _check_deadline()


def _private_root(create: bool = False) -> Path:
    if create:
        try:
            os.mkdir(PRIVATE_ROOT, 0o700)
        except FileExistsError:
            pass
    st = PRIVATE_ROOT.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise EvidenceError("private-root-owner-mode")
    fd = os.open(PRIVATE_ROOT, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(fd)
        if not stat.S_ISDIR(opened.st_mode) or opened.st_ino != st.st_ino or opened.st_dev != st.st_dev:
            raise EvidenceError("private-root-race")
    finally:
        os.close(fd)
    return PRIVATE_ROOT


def _replace_private(path: Path, value: dict[str, Any]) -> None:
    _check_deadline()
    root = _private_root(create=True)
    if path.parent != root:
        raise EvidenceError("private-output-path")
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise EvidenceError("private-output-existing-file")
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    fd, temporary = tempfile.mkstemp(prefix=".candidate-", dir=root)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _check_deadline()
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _review_binding(path: Path) -> tuple[dict[str, Any], str]:
    if path.absolute() != (PHASE / "09-15-REVIEW.md").absolute():
        raise EvidenceError("review-path-not-allowlisted")
    raw = read_bounded(path, limit=2 * 1024 * 1024)
    text = raw.decode("utf-8")
    parts = text.split("---", 2)
    if len(parts) < 3:
        raise EvidenceError("review-source-binding-missing")
    header = parts[1]
    keys: set[str] = set()
    for line in header.splitlines():
        key_match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_-]*):", line)
        if key_match:
            key = key_match.group(1)
            if key in keys:
                raise EvidenceError("review-duplicate-metadata")
            keys.add(key)
    digest_matches = re.findall(r"(?m)^reviewed_source_sha256:\s*([0-9a-f]{64})\s*$", header)
    if len(digest_matches) != 1:
        raise EvidenceError("review-source-binding-missing-or-duplicate")
    current = assessment()
    if digest_matches[0] != current["source_sha256"]:
        raise EvidenceError("review-source-stale")
    if not _review_report_is_clean(header, text):
        raise EvidenceError("review-not-pass-or-no-go")
    return current, digest_bytes(raw)


def _d18_source() -> tuple[str, str, str]:
    context_raw = read_bounded(CONTEXT, limit=2 * 1024 * 1024)
    text = context_raw.decode("utf-8")
    lines = text.splitlines(keepends=True)
    start = next((i for i, line in enumerate(lines) if line.startswith("### D-18 ")), None)
    if start is None:
        raise EvidenceError("d18-source-missing")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("### ")), len(lines))
    section = "".join(lines[start:end]).strip()
    plan_raw = read_bounded(D18_PLAN, limit=2 * 1024 * 1024)
    plan_text = plan_raw.decode("utf-8")
    objective_match = re.search(r"(?s)<objective>\s*(.*?)\s*</objective>", plan_text)
    if not objective_match:
        raise EvidenceError("d18-user-scope-source-missing")
    response = objective_match.group(1).strip()
    if "Yeah, follow your recommendations" not in response or \
            "Yeah, follow your recommendations" not in section or not section.startswith("### D-18 "):
        raise EvidenceError("d18-user-scope-source-missing")
    sources = json.dumps({
        "context_sha256": digest_bytes(context_raw),
        "decision_plan_sha256": digest_bytes(plan_raw),
        "scope_sha256": digest_bytes(section.encode("utf-8")),
        "response_sha256": digest_bytes(response.encode("utf-8")),
    }, sort_keys=True, separators=(",", ":"))
    return section, response, sources


def _review_report_is_clean(header: str, text: str) -> bool:
    seen: set[str] = set()
    for line in header.splitlines():
        key_match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_-]*):", line)
        if key_match:
            key = key_match.group(1)
            if key in seen:
                return False
            seen.add(key)
    status = re.search(r"(?m)^status:\s*([a-z_-]+)\s*$", header)
    counts = {}
    for name in ("critical", "warning", "info", "necessity", "total"):
        values = re.findall(rf"(?m)^\s*{name}:\s*(\d+)\s*$", header)
        if len(values) != 1:
            return False
        counts[name] = int(values[0])
    if not status or status.group(1) not in {"clean", "pass", "passed", "approved"}:
        return False
    if any(counts.values()):
        return False
    review_list = re.search(r"(?ms)^files_reviewed_list:\s*\n((?:[ \t]+-\s*[^\n]+\n?)+)", header)
    if not review_list:
        return False
    reviewed = {line.strip()[1:].strip() for line in review_list.group(1).splitlines()
                if line.strip().startswith("-")}
    if not set(SOURCE_PATHS).issubset(reviewed):
        return False
    review_markers = re.findall(r"(?m)^REVIEW:\s*(PASS|FAIL)\s*$", text)
    native_values = re.findall(r"(?m)^native_allowed:\s*(true|false)\s*$", text)
    return review_markers == ["PASS"] and native_values == ["false"]


def _offline_contract(timeout: int, deadline: Deadline | None = None) -> int:
    deadline = deadline or Deadline(timeout)
    swiftc = shutil.which("swiftc")
    if not swiftc or not HARNESS.is_file():
        print("FAIL pid-offline-contract:swift-compiler-unavailable")
        return 1
    with tempfile.TemporaryDirectory(prefix="genewhip-09-15-") as temporary:
        os.chmod(temporary, 0o700)
        root = Path(temporary)
        binary = root / "retroarch-pid-harness"
        request = root / "request.json"
        receipt = root / "receipt.json"
        request_value = {
            "schema": 1, "mode": "offline", "scope": "pid-window-v1",
            "approved_boundary": True, "source_reviewed": True, "module_matched": False,
            "effective_settings_proven": False, "normal_exit_status_observable": False,
        }
        request.write_text(json.dumps(request_value, sort_keys=True), encoding="utf-8")
        request.chmod(0o600)
        compile_run = subprocess.run(
            [swiftc, str(HARNESS), "-o", str(binary)], cwd=ROOT, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=deadline.remaining(), check=False,
        )
        if compile_run.returncode != 0:
            print("FAIL pid-offline-contract:swift-compile")
            return 1
        binary_sha = file_digest(binary)
        if binary_sha is None:
            print("FAIL pid-offline-contract:binary-fingerprint")
            return 1
        run = subprocess.run(
            [str(binary), "--reduce-request", str(request), "--receipt", str(receipt)],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=deadline.remaining(), check=False,
        )
        if run.returncode != 0 or b"PASS pid-receipt" not in run.stdout:
            print("FAIL pid-offline-contract:swift-reducer")
            return 1
        bad_request = root / "duplicate-request.json"
        bad_receipt = root / "duplicate-receipt.json"
        bad_request.write_text(request.read_text(encoding="utf-8").replace('"schema": 1', '"schema": 1, "schema": 1', 1), encoding="utf-8")
        bad_request.chmod(0o600)
        duplicate = subprocess.run(
            [str(binary), "--reduce-request", str(bad_request), "--receipt", str(bad_receipt)],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=deadline.remaining(), check=False,
        )
        if duplicate.returncode == 0 or bad_receipt.exists():
            print("FAIL pid-offline-contract:duplicate-request-accepted")
            return 1
        raw_receipt = read_bounded(receipt, private=True)
        parsed = loads_strict(raw_receipt)
        if not isinstance(parsed, dict) or audit_receipt(parsed):
            print("FAIL pid-offline-contract:receipt-audit")
            return 1
        state = assessment()
        result = no_go_result(source_sha256=state["source_sha256"], review_sha256=None,
                              blockers=state["blockers"], proof_sha256=digest_bytes(raw_receipt))
        if validate_public_result(result):
            print("FAIL pid-offline-contract:public-projection")
            return 1
        desktop_module = _load_module(DESKTOP, "retroarch_desktop_candidate")
        original = desktop_module._safe_json(PUBLIC_EVIDENCE)
        if desktop_module.validate_record(original) or desktop_module.require_pass(original) != ["desktop-route-not-pass"]:
            print("FAIL pid-offline-contract:desktop-disposition")
            return 1
        candidate = dict(original)
        candidate["pid_trial"] = pid_trial_projection(result)
        if desktop_module.validate_record(candidate) or desktop_module.require_pass(candidate) != ["desktop-route-not-pass"]:
            print("FAIL pid-offline-contract:pid-desktop-projection")
            return 1
        current = assessment()
        _replace_private(PRIVATE_ROOT / "offline-build.json", {
            "schema": "pid-offline-build.v1", "source_sha256": current["source_sha256"],
            "binary_sha256": binary_sha,
        })
    print("PASS pid-offline-contract native_calls=0 launches=0 key_events=0 captures=0 acceptance_eligible=false binary_sha256=" + binary_sha)
    return 0


def _load_module(path: Path, name: str):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise EvidenceError("module-unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def pid_trial_projection(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": PID_TRIAL_SCHEMA,
        "status": "no-go",
        "acceptance_eligible": False,
        "blocker": result["blocker"],
        "source_sha256": result["source_sha256"],
        "review_sha256": result["review_sha256"],
        "private_proof_sha256": result["proof_sha256"],
        "focus": "unknown",
        "sessions": [],
    }


def _prepare_private(review_path: Path, readiness_path: Path) -> int:
    expected_readiness = PHASE / "09-15-READINESS.md"
    if readiness_path.absolute() != expected_readiness.absolute():
        raise EvidenceError("readiness-output-path-not-allowlisted")
    if readiness_path.is_symlink():
        raise EvidenceError("readiness-output-symlink")
    if readiness_path.exists():
        existing = readiness_path.lstat()
        if not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1 or existing.st_uid != os.getuid():
            raise EvidenceError("readiness-output-file-type-owner")
    current, review_sha = _review_binding(review_path)
    root = _private_root(create=True)
    build = read_json(root / "offline-build.json", private=True)
    if build.get("schema") != "pid-offline-build.v1" or build.get("source_sha256") != current["source_sha256"]:
        raise EvidenceError("offline-build-source-stale")
    _digest(build.get("binary_sha256"), "offline-build")
    approved_scope, approval_text, approval_sources = _d18_source()
    approval_provenance = json.loads(approval_sources)
    decision = {
        "schema": "d18-pid-decision.v1", "scope": "pid+same-window-object",
        "choice": "user-approved-pid-fixture", "approval_provenance": "D-18 context and decision plan source text",
        "approval_text": approval_text, "approval_context_sha256": approval_provenance["context_sha256"],
        "approval_plan_sha256": approval_provenance["decision_plan_sha256"],
        "approved_scope": approved_scope,
        "approved_scope_sha256": approval_provenance["scope_sha256"],
        "approval_text_sha256": approval_provenance["response_sha256"],
        "max_sessions": 2, "max_session_ms": 120000, "max_hold_ms": 1000,
        "retry": False, "permission_changes": False,
        "session_two_condition": "complete-first-pass-and-clean-relaunch",
        "focus_claim": "unmeasured",
        "binary_sha256": build["binary_sha256"],
        **_decision_identity_bindings(current),
        "source_sha256": current["source_sha256"], "review_sha256": review_sha,
        "native_allowed": False,
    }
    readiness = {
        "schema": "pid-readiness.v1", "source_sha256": current["source_sha256"],
        "review_sha256": review_sha, "binary_sha256": build["binary_sha256"],
        "status": "no-go", "native_allowed": False,
        "blockers": current["blockers"], "max_sessions": 0,
        "actual_app_identity_match": current["app_identity_match"],
        "actual_pinned_module_match": current["module_identity_match"],
        "effective_settings_proven": False, "normal_exit_status_observable": False,
        "permission_preflight": "not-run",
    }
    try:
        _write_private(root / "decision.json", decision)
        _write_private(root / "readiness.json", readiness)
        _write_private(root / "claim.json", {"schema": 1, "reserved": True, "sessions_used": 0, "max_sessions": 2})
    except OSError as exc:
        raise EvidenceError("private-output-unavailable") from exc
    readiness_public = {
        "reviewed_source_sha256": current["source_sha256"],
        "review_sha256": review_sha,
        "binary_sha256": build["binary_sha256"],
        "candidate_files": [entry for entry in current["inventory"] if entry["path"] in SOURCE_PATHS],
        "app_executable_sha256": next(entry["sha256"] for entry in current["inventory"] if entry["path"].endswith("RetroArch")),
        "module_candidates": [entry for entry in current["inventory"] if entry["path"] in MODULE_CANDIDATES],
        "fixture_identity": [entry for entry in current["inventory"] if entry["path"].startswith("fixtures/independent-game-v2/")],
        "companion_report_sha256": read_json(PUBLIC_EVIDENCE).get("private_proofs", {}).get("companion_report_sha256"),
        "effective_settings_proven": False,
        "effective_configuration_sha256": None,
        "status": "NO-GO",
        "native_allowed": False,
        "blockers": current["blockers"],
        "session_cap": 2,
        "session_limit_ms": 120000,
        "retries": False,
        "permission_preflight": "not-run",
        "activity": {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0},
    }
    readiness_raw = (
        "# Plan 09-15 readiness\n\n"
        "This is a source-bound no-go. The reviewed route remains conditional; no native API was called.\n\n"
        "```json\n" + json.dumps(readiness_public, sort_keys=True, indent=2) + "\n```\n",
    )[0].encode("utf-8")
    fd, temp_name = tempfile.mkstemp(prefix=".09-15-readiness-", dir=PHASE)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(readiness_raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, readiness_path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    print("PASS pid-private-preparation native_allowed=false blockers=" + ",".join(current["blockers"]))
    return 0


def _audit_readiness() -> tuple[dict[str, Any], str]:
    root = _private_root()
    decision = read_json(root / "decision.json", private=True)
    readiness = read_json(root / "readiness.json", private=True)
    claim = read_json(root / "claim.json", private=True)
    build = read_json(root / "offline-build.json", private=True)
    current, review_sha = _review_binding(PHASE / "09-15-REVIEW.md")
    _exact(decision, {
        "schema", "scope", "choice", "approval_provenance", "approval_text", "approval_context_sha256",
        "approval_plan_sha256", "approved_scope", "approved_scope_sha256", "approval_text_sha256",
        "max_sessions", "max_session_ms", "max_hold_ms", "binary_sha256", "retry", "permission_changes",
        "session_two_condition", "focus_claim", "app_executable_sha256", "pinned_module_sha256",
        "module_candidate_inventory_sha256", "fixture_rom_sha256", "scenario_sha256",
        "effective_config_sha256", "companion_report_sha256", "source_sha256", "review_sha256", "native_allowed",
    }, "decision")
    _exact(readiness, {
        "schema", "source_sha256", "review_sha256", "binary_sha256", "status", "native_allowed", "blockers",
        "max_sessions", "actual_app_identity_match", "actual_pinned_module_match",
        "effective_settings_proven", "normal_exit_status_observable", "permission_preflight",
    }, "readiness")
    _exact(claim, {"schema", "reserved", "sessions_used", "max_sessions"}, "claim")
    for record in (decision, readiness):
        if record.get("source_sha256") != current["source_sha256"]:
            raise EvidenceError("readiness-source-stale")
        if record.get("review_sha256") != review_sha:
            raise EvidenceError("readiness-review-stale")
    _exact(build, {"schema", "source_sha256", "binary_sha256"}, "offline-build")
    if build.get("schema") != "pid-offline-build.v1" or build.get("source_sha256") != current["source_sha256"]:
        raise EvidenceError("readiness-build-source-stale")
    _digest(build.get("binary_sha256"), "readiness-build")
    if build["binary_sha256"] != decision.get("binary_sha256") or build["binary_sha256"] != readiness.get("binary_sha256"):
        raise EvidenceError("readiness-binary-stale")
    expected_identities = _decision_identity_bindings(current)
    if any(decision.get(key) != value for key, value in expected_identities.items()):
        raise EvidenceError("readiness-decision-identity-stale")
    if decision.get("schema") != "d18-pid-decision.v1" or decision.get("choice") != "user-approved-pid-fixture":
        raise EvidenceError("decision-scope")
    if decision.get("max_sessions") != 2 or decision.get("max_session_ms") != 120000 or decision.get("retry") is not False:
        raise EvidenceError("decision-limits")
    if decision.get("max_hold_ms") != 1000 or decision.get("permission_changes") is not False or \
            decision.get("session_two_condition") != "complete-first-pass-and-clean-relaunch" or \
            decision.get("focus_claim") != "unmeasured":
        raise EvidenceError("decision-scope-limits")
    scope_text, response_text, source_json = _d18_source()
    approval_sources = json.loads(source_json)
    if decision.get("approved_scope") != scope_text or \
            decision.get("approved_scope_sha256") != approval_sources["scope_sha256"] or \
            decision.get("approval_text") != response_text or \
            decision.get("approval_text_sha256") != approval_sources["response_sha256"] or \
            decision.get("approval_context_sha256") != approval_sources["context_sha256"] or \
            decision.get("approval_plan_sha256") != approval_sources["decision_plan_sha256"] or \
            decision.get("approval_provenance") != "D-18 context and decision plan source text":
        raise EvidenceError("decision-approval-provenance")
    if decision.get("native_allowed") is not False or readiness.get("native_allowed") is not False:
        raise EvidenceError("native-readiness-must-fail-closed")
    if readiness.get("status") != "no-go" or not readiness.get("blockers"):
        raise EvidenceError("readiness-no-go-missing")
    if readiness.get("blockers") != current["blockers"] or \
            any(item not in BLOCKERS for item in readiness.get("blockers", [])):
        raise EvidenceError("readiness-blockers-stale-or-invalid")
    if readiness.get("max_sessions") != 0 or readiness.get("permission_preflight") != "not-run":
        raise EvidenceError("readiness-activity-policy")
    if claim.get("schema") != 1 or claim.get("reserved") is not True or \
            claim.get("sessions_used") != 0 or claim.get("max_sessions") != 2:
        raise EvidenceError("claim-state")
    return readiness, review_sha


def _audit_private() -> tuple[dict[str, Any], str]:
    root = _private_root()
    readiness, review_sha = _audit_readiness()
    public = no_go_result(source_sha256=assessment()["source_sha256"], review_sha256=review_sha,
                          blockers=readiness["blockers"])
    errors = validate_public_result(public)
    if errors:
        raise EvidenceError(",".join(errors))
    return public, review_sha


def _atomic_public_write(path: Path, value: dict[str, Any]) -> None:
    if path.absolute() != RESULT_PATH.absolute() or path.is_symlink():
        raise EvidenceError("public-result-path-not-allowlisted")
    raw = json.dumps(public_projection(value), sort_keys=True, separators=(",", ":")).encode()
    fd, temp_name = tempfile.mkstemp(prefix=".09-15-result-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _privacy_check(value: dict[str, Any]) -> None:
    encoded = json.dumps(value, sort_keys=True)
    if re.search(r"/Users/|/home/[^/]+/|@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|(?:password|token|secret)\s*[:=]", encoded, re.I):
        raise EvidenceError("private-data-pattern")
    def has_private_key(node: Any) -> bool:
        if isinstance(node, dict):
            return any(key.lower() in {"pid", "argv", "private_path", "raw_receipt"} or has_private_key(child)
                       for key, child in node.items())
        if isinstance(node, list):
            return any(has_private_key(child) for child in node)
        return False
    if any(token in encoded for token in ("/Applications/", "RetroArch.app")) or has_private_key(value):
        raise EvidenceError("public-private-field")


def _assert_disposition() -> int:
    public = read_json(RESULT_PATH)
    current = assessment()
    readiness, review_sha = _audit_readiness()
    evidence_sha = file_digest(PUBLIC_EVIDENCE)
    desktop = _load_module(DESKTOP, "retroarch_desktop_assert")
    record = desktop._safe_json(PUBLIC_EVIDENCE)
    observed = desktop.require_pass(record)
    errors = _disposition_errors(public, current["source_sha256"], review_sha,
                                 evidence_sha, observed, readiness["blockers"])
    if errors:
        print("FAIL pid-disposition:" + ",".join(errors))
        return 1
    print("PASS pid-disposition acceptance_eligible=" + str(public["acceptance_eligible"]).lower() +
          " production=desktop-route-not-pass")
    return 0


def _disposition_errors(public: dict[str, Any], source_sha: str, review_sha: str,
                        evidence_sha: str | None, production_outcome: list[str],
                        expected_blockers: list[str]) -> list[str]:
    errors = validate_public_result(public)
    if errors:
        return errors
    if public["source_sha256"] != source_sha:
        return ["disposition-source-stale"]
    if public["review_sha256"] != review_sha:
        return ["disposition-review-stale"]
    if evidence_sha is None or evidence_sha != PINNED_EVIDENCE_SHA or \
            public["preserved_evidence_sha256"] != evidence_sha:
        return ["disposition-preservation-mismatch"]
    if public["blockers"] != expected_blockers or public["blocker"] != _primary_blocker(expected_blockers):
        return ["disposition-blocker-mismatch"]
    if public["acceptance_eligible"] or public["outcome"] != "no-go" or \
            production_outcome != ["desktop-route-not-pass"]:
        return ["disposition-contradiction"]
    return []


def _integration_errors(actual: Any, expected: dict[str, Any]) -> list[str]:
    if not isinstance(actual, dict):
        return ["integration-result-object"]
    errors = validate_public_result(actual)
    if errors:
        return errors
    if actual != expected:
        return ["integration-result-stale-or-contradictory"]
    return []


def _verify_closeout() -> int:
    public = read_json(RESULT_PATH)
    if validate_public_result(public):
        raise EvidenceError("closeout-public-result-invalid")
    current = assessment()
    readiness, review_sha = _audit_readiness()
    if _closeout_binding_errors(public, current["source_sha256"], review_sha):
        raise EvidenceError("closeout-source-or-review-stale")
    if public["outcome"] != "no-go" or public["native_calls"] or public["launches"] or public["key_events"]:
        raise EvidenceError("closeout-no-go-activity")
    current_sha = file_digest(PUBLIC_EVIDENCE)
    if current_sha != PINNED_EVIDENCE_SHA or public["preserved_evidence_sha256"] != current_sha:
        raise EvidenceError("closeout-production-preservation")
    if public["focus"] != "unknown" or public["acceptance_eligible"]:
        raise EvidenceError("closeout-focus-or-acceptance")
    if public["blockers"] != readiness["blockers"] or public["blocker"] != _primary_blocker(readiness["blockers"]):
        raise EvidenceError("closeout-blocker-mismatch")
    _privacy_check(public)
    print("PASS pid-closeout no-go native_calls=0 launches=0 key_events=0 history=preserved")
    return 0


def _closeout_binding_errors(public: dict[str, Any], source_sha: str, review_sha: str) -> list[str]:
    errors = validate_public_result(public)
    if errors:
        return errors
    if public["source_sha256"] != source_sha:
        return ["closeout-source-stale"]
    if public["review_sha256"] != review_sha:
        return ["closeout-review-stale"]
    return []


def _verify_desktop(timeout: int, deadline: Deadline | None = None) -> int:
    deadline = deadline or Deadline(timeout)
    test = subprocess.run(
        [sys.executable, "-I", str(DESKTOP_TEST)], cwd=ROOT, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=deadline.remaining(), check=False,
    )
    if test.returncode != 0:
        print("FAIL pid-desktop-contract")
        return 1
    validator = subprocess.run(
        [sys.executable, "-I", str(DESKTOP), "--validate", str(PUBLIC_EVIDENCE)],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=deadline.remaining(), check=False,
    )
    if validator.returncode != 0:
        print("FAIL pid-desktop-schema")
        return 1
    print("PASS pid-desktop-contract and production schema")
    return 0


def _cli(argv: list[str] | None = None) -> int:
    global _ACTIVE_DEADLINE
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--offline-contract", action="store_true")
    modes.add_argument("--prepare-private", action="store_true")
    modes.add_argument("--audit-readiness", action="store_true")
    modes.add_argument("--execute-approved", action="store_true")
    modes.add_argument("--audit-private", action="store_true")
    modes.add_argument("--publish-result", metavar="FILE")
    modes.add_argument("--integrate-desktop", metavar="FILE")
    modes.add_argument("--verify-closeout", action="store_true")
    modes.add_argument("--verify-desktop", action="store_true")
    modes.add_argument("--assert-disposition", action="store_true")
    modes.add_argument("--reassess-known-evidence", action="store_true")
    modes.add_argument("--assert-reassessment", action="store_true")
    modes.add_argument("--assess-capabilities", action="store_true")
    modes.add_argument("--assert-capabilities", action="store_true")
    parser.add_argument("--review")
    parser.add_argument("--readiness")
    parser.add_argument("--timeout-seconds", type=int, default=60)
    args = parser.parse_args(argv)
    try:
        deadline = Deadline(args.timeout_seconds)
        _ACTIVE_DEADLINE = deadline
        def done(code: int) -> int:
            deadline.remaining()
            global _ACTIVE_DEADLINE
            _ACTIVE_DEADLINE = None
            return code
        if args.offline_contract:
            return done(_offline_contract(args.timeout_seconds, deadline))
        if args.prepare_private:
            if not args.review or not args.readiness:
                raise EvidenceError("review-and-readiness-required")
            return done(_prepare_private(Path(args.review), Path(args.readiness)))
        if args.audit_readiness:
            readiness, _ = _audit_readiness()
            print("PASS pid-readiness status=no-go native_allowed=false blockers=" + ",".join(readiness["blockers"]))
            return done(0)
        if args.execute_approved:
            capability_code = _assert_capabilities()
            if capability_code != 0:
                return done(capability_code)
            capability = capability_assessment()
            if capability["conclusion"] == "NO-GO":
                print("PASS pid-execution-disposition status=NO-GO native_calls=0 launches=0 keys=0 captures=0 permission_preflight=not-run")
                return done(0)
            readiness, _ = _audit_readiness()
            if readiness["native_allowed"] is not True:
                print("PASS pid-execution-disposition no-go launches=0 keys=0 permission_preflight=not-run")
                return done(0)
            # Native adapters are intentionally absent from this candidate; a future implementation
            # must receive its own independent review and source-specific readiness binding.
            raise EvidenceError("native-adapter-not-built")
        if args.audit_private:
            public, _ = _audit_private()
            print("PASS pid-private-audit no-go launches=0 keys=0 acceptance_eligible=false")
            return done(0 if not validate_public_result(public) else 1)
        if args.publish_result:
            public, _ = _audit_private()
            _atomic_public_write(Path(args.publish_result), public)
            print("PASS pid-result-published outcome=no-go acceptance_eligible=false")
            return done(0)
        if args.integrate_desktop:
            requested_artifact = Path(args.integrate_desktop)
            if requested_artifact.absolute() != PUBLIC_EVIDENCE.absolute() or requested_artifact.is_symlink():
                raise EvidenceError("desktop-integration-path-not-allowlisted")
            public = read_json(RESULT_PATH)
            expected, _ = _audit_private()
            errors = _integration_errors(public, expected)
            if errors:
                raise EvidenceError(",".join(errors))
            if public["acceptance_eligible"] is not True:
                if file_digest(PUBLIC_EVIDENCE) != PINNED_EVIDENCE_SHA:
                    raise EvidenceError("desktop-history-changed")
                print("PASS pid-integration-skipped no-go keeps-production-artifact-unchanged")
                return done(0)
            raise EvidenceError("accepted-pid-integration-not-implemented")
        if args.verify_closeout:
            return done(_verify_closeout())
        if args.verify_desktop:
            return done(_verify_desktop(args.timeout_seconds, deadline))
        if args.assert_disposition:
            return done(_assert_disposition())
        if args.reassess_known_evidence:
            return done(_reassess_known_evidence())
        if args.assert_reassessment:
            return done(_assert_reassessment())
        if args.assess_capabilities:
            return done(_write_capabilities())
        if args.assert_capabilities:
            return done(_assert_capabilities())
    except (OSError, EvidenceError, subprocess.TimeoutExpired) as exc:
        _ACTIVE_DEADLINE = None
        print("FAIL pid-result:" + (str(exc) if isinstance(exc, EvidenceError) else "bounded-operation-failed"))
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli())
