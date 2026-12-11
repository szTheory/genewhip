#!/usr/bin/env python3
"""Offline, bounded inspection of the spent Phase 9 Plan 09-50 profile.

This module intentionally has no dependency on retroarch_recovery.py and has no
process, permission, capture, reservation, or cleanup adapter.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).absolute().parents[2]
PHASE_REL = ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
PHASE = ROOT / PHASE_REL
PRIVATE = "build/phase9-private-09-50"
RECORD_REL = PHASE_REL + "/09-51-DISPOSITION.json"
BATCH_ID = "9c8da2997f894f0ea2f2f6fe9e356095"
LEASE_REL = "build/phase9-private-retroarch/route-reservation.json"
LEDGER_REL = PHASE_REL + "/09-26-BATCH-LEDGER.json"
EXPECTED = {
    "09-48-RESULT.json": "b1b9451f2e58845fc6a87dd4e7c787aec525949f62e13a2b78ac2906c0183cc3",
    "09-48-BATCHES.json": "50043a0d6b1cf0d0e2f7be801bcf86bf0fa331d1ede422fc7080cdb2ae82189d",
    "09-49-RECONCILIATION.json": "b46bcdf61dfba3a00b89e1f8095a82fe703bf34a9dcc583c121b1146e5118343",
    "09-50-RECONCILIATION.json": "bc6cff1ec51cca955e6772acac0965eda9ec7476fa4d7b1de97b2b73b6bfdc21",
}
LEASE_SHA256 = "ee07144be2980501531deb485013b827f2dde2ea2e9bfb22b16de9e35afeb1fc"
REVIEW_SHA256 = "65bb6c1aee0e28f53d7ae2cb77e0f5cd79acc28929168dc92a53b13620e41de8"
SOURCE_COMMIT = "7df48ea309ff491cd5581898cae13dec821e2beb"
SOURCE_MAP_SHA256 = "90b5e09eb27607fcc199a158754170d9e7e2f38bae397f7041700a2be38ea443"
ARCHIVE_SHA256 = "53f1ad4bf5cc65d84fab82888c238c7329c1b8a310b6ae634f7f4011b7eb66ab"
TRANSCRIPT_SHA256 = "3c70fc1abf6ee80a96a619be70c2e0638b57762652a85690165707d5d873a0fd"
ADDENDUM_SHA256 = "b91996332aa495544809a004a7ad0e8ebd8fd6d658e314658915a61f280b33ec"
ROLE_SHA256 = {
    "code": "e9a60d7e2039d5f7d99fe5259a52851531f5ae52bf6aa8390d7f643a1ca7267d",
    "security": "cf3a9c1663445f9a54c35cb8cd0a9dea3c8e49905b7ec6712a60519655744368",
    "coverage": "08f9d397f7fe87c6ce0e9d8d568be69dfb50889dfe767a2e4101e9a8a04ee6c9",
}
TEST_ROSTER = (
    "test_plan50_reconciliation_contract_selector_is_advertised",
    "test_plan50_eligibility_is_file_only_and_preserves_exact_held_route",
    "test_plan50_capture_gate_stops_before_native_command_without_review",
    "test_plan50_capture_consumes_one_reviewed_claim_and_only_three_commands",
    "test_plan50_failed_capture_keeps_error_out_of_canonical_held_receipt",
    "test_plan50_capture_rejects_symlinked_build_parent_before_claim_or_command",
    "test_plan50_aggregate_capture_deadline_stops_before_retry",
    "test_plan50_readiness_is_written_from_review_and_bound_to_unused_capture",
    "test_plan50_boot_proof_is_corroborated_and_strictly_after_execution",
    "test_plan50_review_envelope_binds_archive_tests_and_independent_roles",
    "test_plan50_cli_release_and_saved_verifier_preserve_hold_and_unknowns",
    "test_plan49_historical_anchors_are_exact_and_read_only",
    "test_plan49_reconciliation_review_selector_rejects_historical_review_path",
    "test_plan49_boot_proof_is_corroborated_and_strictly_after_execution",
    "test_plan49_absent_boot_has_replayable_held_only_disposition",
    "test_plan49_boot_capture_uses_only_three_bounded_allowlisted_commands",
    "test_plan49_wrong_batch_root_is_held_and_replayed_without_opening_candidate",
    "test_plan49_changed_ledger_prefix_stops_without_verified_held_record",
    "test_plan49_execution_timestamp_parse_errors_remain_blocking",
)
CAPTURE_CLAIM_REL = PRIVATE + "/reviews/capture-claim.json"
BOOT_REL = PRIVATE + "/boot-evidence.json"
FAILURE_REL = PRIVATE + "/failure-receipt.json"
RAW_REL = tuple(PRIVATE + "/" + n for n in (
    "who.stdout", "who.stderr", "last_reboot.stdout", "last_reboot.stderr", "date.stdout", "date.stderr"))
REVIEW_REL = PHASE_REL + "/09-50-REVIEW.md"
RECORD_SCHEMA = "genewhip-phase9-plan51-file-only-disposition.v1"
MAX_FILE = 4 * 1024 * 1024


class InspectionError(Exception):
    pass


def _deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise InspectionError("deadline-exceeded")


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InspectionError("duplicate-json-key")
        result[key] = value
    return result


def _json(raw: bytes) -> Any:
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > 128:
                raise InspectionError("json-nesting-limit")
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                raise InspectionError("invalid-json")
    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=lambda _: (_ for _ in ()).throw(
            InspectionError("non-finite-json-number")))
    except RecursionError as exc:
        raise InspectionError("json-nesting-limit") from exc
    except (ValueError, UnicodeDecodeError) as exc:
        if isinstance(exc, InspectionError):
            raise
        raise InspectionError("invalid-json") from exc


def _relative(relative: str) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative or relative.startswith("/"):
        raise InspectionError("unsafe-path")
    parts = relative.split("/")
    if any(part in ("", ".", "..") for part in parts) or not re.fullmatch(r"[A-Za-z0-9._/-]+", relative):
        raise InspectionError("unsafe-path")
    return Path(*parts)


def _open_parent(rel: Path, relative: str, deadline: float) -> tuple[int, str]:
    """Traverse beneath ROOT with directory descriptors; never resolve a second path."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | \
        getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(ROOT, flags)
    except OSError as exc:
        raise InspectionError("unsafe-root") from exc
    try:
        root_info = os.fstat(fd)
        if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.getuid():
            raise InspectionError("unsafe-root")
        for part in rel.parts[:-1]:
            _deadline(deadline)
            try:
                child = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                raise InspectionError("unsafe-path-component:" + relative) from exc
            info = os.fstat(child)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                os.close(child)
                raise InspectionError("unsafe-path-component:" + relative)
            os.close(fd)
            fd = child
        return fd, rel.parts[-1]
    except BaseException:
        os.close(fd)
        raise


def _read(relative: str, deadline: float, limit: int = MAX_FILE) -> tuple[bytes, os.stat_result]:
    """Read one owned regular file without following any path component."""
    _deadline(deadline)
    rel = _relative(relative)
    parent_fd, leaf = _open_parent(rel, relative, deadline)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | \
        getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(leaf, flags, dir_fd=parent_fd)
    except OSError as exc:
        os.close(parent_fd)
        raise InspectionError("unreadable-prerequisite:" + relative) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise InspectionError("unsafe-file:" + relative)
        entry = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        if (entry.st_dev, entry.st_ino) != (info.st_dev, info.st_ino):
            raise InspectionError("file-changed-during-open:" + relative)
        if info.st_size < 0 or info.st_size > limit:
            raise InspectionError("file-size-limit:" + relative)
        chunks: list[bytes] = []
        read_size = 0
        while True:
            _deadline(deadline)
            block = os.read(fd, min(65536, limit + 1 - read_size))
            if not block:
                break
            chunks.append(block)
            read_size += len(block)
            if read_size > limit:
                raise InspectionError("file-size-limit:" + relative)
        raw = b"".join(chunks)
        if len(raw) != info.st_size:
            raise InspectionError("file-changed-during-read:" + relative)
        return raw, info
    finally:
        os.close(fd)
        os.close(parent_fd)


def _read_json(relative: str, deadline: float, limit: int = MAX_FILE) -> tuple[Any, bytes, os.stat_result]:
    raw, info = _read(relative, deadline, limit)
    return _json(raw), raw, info


def _phase_bytes(name: str, deadline: float) -> tuple[bytes, os.stat_result]:
    return _read(PHASE_REL + "/" + name, deadline, 1024 * 1024)


def _review_payload(raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8", "strict")
    start, end = "<!-- PLAN50_REVIEW_JSON_BEGIN -->", "<!-- PLAN50_REVIEW_JSON_END -->"
    if text.count(start) != 1 or text.count(end) != 1:
        raise InspectionError("review-envelope-markers-invalid")
    return _json(text.split(start, 1)[1].split(end, 1)[0].strip().encode())


def _literal_allowlist(deadline: float) -> Any:
    raw, _ = _read("scripts/evidence/retroarch_recovery.py", deadline, 2 * 1024 * 1024)
    try:
        tree = ast.parse(raw)
        node = next(n for n in tree.body if isinstance(n, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "_PRIVATE_TIMEOUT_RECONCILIATIONS"
            for target in n.targets))
        return ast.literal_eval(node.value)
    except (SyntaxError, StopIteration, ValueError, TypeError) as exc:
        raise InspectionError("current-absence-allowlist-unreadable") from exc


def bootstrap(deadline: float) -> dict[str, Any]:
    records: dict[str, Any] = {}
    roster: dict[str, str] = {}
    for name, expected_hash in EXPECTED.items():
        raw, _ = _phase_bytes(name, deadline)
        if _digest(raw) != expected_hash:
            raise InspectionError("pinned-record-drift:" + name)
        records[name] = _json(raw)
        roster[PHASE_REL + "/" + name] = expected_hash
    held = records["09-48-RESULT.json"]
    r49 = records["09-49-RECONCILIATION.json"]
    r50 = records["09-50-RECONCILIATION.json"]
    if held.get("cleanup", {}).get("reservation") != "held":
        raise InspectionError("exact-lease-not-held")
    if any(r.get("status") != "held-unresolved" or r.get("blocker") != "boot-too-early"
           for r in (r49, r50)):
        raise InspectionError("historical-held-state-contradiction")
    lease_raw, _ = _read(LEASE_REL, deadline, 4096)
    if _digest(lease_raw) != LEASE_SHA256:
        raise InspectionError("exact-lease-drift")
    roster[LEASE_REL] = _digest(lease_raw)
    claim, claim_raw, _ = _read_json(CAPTURE_CLAIM_REL, deadline, 64 * 1024)
    boot_raw, boot_info = _read(BOOT_REL, deadline, 256 * 1024)
    if claim.get("schema") != "genewhip-phase9-plan50-capture-claim.v1" or \
       claim.get("profile") != "09-50" or claim.get("state") != "consumed-before-first-command" or \
       claim.get("output_path") != BOOT_REL or claim.get("acceptance_eligible") is not False or \
       claim.get("native_hold") != "preserved":
        raise InspectionError("capture-claim-not-consumed")
    roster[CAPTURE_CLAIM_REL] = _digest(claim_raw)
    roster[BOOT_REL] = _digest(boot_raw)
    review_raw, _ = _phase_bytes("09-50-REVIEW.md", deadline)
    review = _review_payload(review_raw)
    recon = r50.get("evidence", {})
    if _digest(review_raw) != REVIEW_SHA256 or recon.get("review_sha256") != REVIEW_SHA256 or \
       review.get("status") != "PASS" or review.get("profile") != "09-50" or \
       review.get("scope") != "capture-and-reconciliation-only" or \
       review.get("acceptance_eligible") is not False or review.get("native_hold") != "preserved":
        raise InspectionError("source-review-binding-invalid")
    if recon.get("reason") != "boot-too-early" or recon.get("observed_boot", {}).get("sha256") != _digest(boot_raw):
        raise InspectionError("historical-boot-binding-invalid")
    if boot_info.st_size != recon["observed_boot"].get("size") or \
       boot_info.st_mtime_ns != recon["observed_boot"].get("mtime_ns") or \
       boot_info.st_nlink != recon["observed_boot"].get("nlink"):
        raise InspectionError("historical-boot-metadata-drift")
    allowlist = _literal_allowlist(deadline)
    supported = BATCH_ID in allowlist if isinstance(allowlist, (set, tuple, list, dict)) else False
    if supported:
        raise InspectionError("current-absence-route-newly-supported")
    return {
        "status": "held-unsupported-inspection-only",
        "historical_integrity": True,
        "profile_consumed": True,
        "historical_blocker": "boot-too-early",
        "reservation": "held",
        "live_verification_eligible": False,
        "current_absence_route_supported": False,
        "native_dispatch_allowed": False,
        "acceptance_eligible": False,
        "native_hold": "preserved",
        "finite_input_sha256": dict(sorted(roster.items())),
    }


def _prefix_digest(events: list[Any]) -> str:
    return _digest(json.dumps(events, sort_keys=True, separators=(",", ":")).encode())


def historical(deadline: float) -> dict[str, Any]:
    boot = bootstrap(deadline)
    phase_records: dict[str, Any] = {}
    roster = dict(boot["finite_input_sha256"])
    for name in ("09-50-REVIEW.md", "09-50-READINESS.json", "09-50-RECONCILIATION.json"):
        raw, _ = _phase_bytes(name, deadline)
        roster[PHASE_REL + "/" + name] = _digest(raw)
        if name.endswith(".json"):
            phase_records[name] = _json(raw)
    review_raw, _ = _phase_bytes("09-50-REVIEW.md", deadline)
    review = _review_payload(review_raw)
    recon = phase_records["09-50-RECONCILIATION.json"]
    evidence = recon["evidence"]
    if recon.get("schema") != "genewhip-phase9-plan50-reconciliation.v1" or \
       recon.get("batch_id") != BATCH_ID or recon.get("status") != "held-unresolved" or \
       recon.get("blocker") != "boot-too-early" or recon.get("lease_disposition") != "held-exact-owned-lease" or \
       recon.get("terminal_resolution") != "unknown" or recon.get("normal_exit") != "unknown" or \
       recon.get("original_reap") != "unknown" or recon.get("acceptance_eligible") is not False or \
       recon.get("native_hold") != "preserved":
        raise InspectionError("saved-held-record-contradictory")
    if evidence.get("schema") != "genewhip-phase9-plan50-held-evidence.v1" or \
       evidence.get("reason") != "boot-too-early" or evidence.get("source_commit") != SOURCE_COMMIT or \
       evidence.get("source_map_sha256") != SOURCE_MAP_SHA256 or \
       evidence.get("source_archive_sha256") != ARCHIVE_SHA256 or \
       evidence.get("test_transcript_sha256") != TRANSCRIPT_SHA256 or \
       evidence.get("review_sha256") != REVIEW_SHA256:
        raise InspectionError("saved-held-evidence-binding-invalid")
    if evidence.get("original_digests") != evidence.get("original_digests_before") or \
       evidence.get("original_digests") != evidence.get("original_digests_after"):
        raise InspectionError("original-evidence-boundaries-disagree")

    # Authenticated source map and byte archive. The manifest is finite and each
    # archive member is opened by its manifest path without extraction.
    manifest_rel = "build/phase9-source-archive/3cc4e0bc168e4335c7c2351f056393ce34c04242f8fc1e6a84c9b234fd700649/manifest.json"
    manifest_raw, _ = _read(manifest_rel, deadline, 256 * 1024)
    if _digest(manifest_raw) != ARCHIVE_SHA256:
        raise InspectionError("source-archive-manifest-drift")
    manifest = _json(manifest_raw)
    source_rows = review.get("source_map")
    if not isinstance(source_rows, list) or _digest(json.dumps(source_rows, sort_keys=True, separators=(",", ":")).encode()) != SOURCE_MAP_SHA256:
        raise InspectionError("source-map-digest-invalid")
    archive_members = manifest.get("files")
    if not manifest.get("manifest_complete") or manifest.get("source_commit") != SOURCE_COMMIT or \
       not isinstance(archive_members, list) or [x.get("path") for x in archive_members] != [x.get("path") for x in source_rows]:
        raise InspectionError("source-archive-roster-invalid")
    archive_root = manifest_rel.rsplit("/", 1)[0]
    archived_hashes: dict[str, str] = {}
    current_matches = True
    for row, archived in zip(source_rows, archive_members):
        _deadline(deadline)
        rel = row.get("path")
        digest = row.get("sha256")
        if not isinstance(rel, str) or not re.fullmatch(r"[A-Za-z0-9._/-]+", rel) or \
           digest != archived.get("sha256") or archived.get("byte_count", -1) < 0:
            raise InspectionError("source-map-member-invalid")
        raw, _ = _read(archive_root + "/" + rel, deadline, max(archived["byte_count"], 1))
        if len(raw) != archived["byte_count"] or _digest(raw) != digest:
            raise InspectionError("source-archive-member-drift:" + rel)
        archived_hashes[rel] = digest
        current_raw, _ = _read(rel, deadline, max(archived["byte_count"] * 2, 1))
        if _digest(current_raw) != digest:
            current_matches = False
        roster["current/" + rel] = _digest(current_raw)
        roster[archive_root + "/" + rel] = _digest(raw)
    roster[manifest_rel] = _digest(manifest_raw)

    transcript_rel = PRIVATE + "/reviews/contract-transcript.txt"
    transcript_raw, _ = _read(transcript_rel, deadline, 2 * 1024 * 1024)
    if _digest(transcript_raw) != TRANSCRIPT_SHA256:
        raise InspectionError("test-transcript-drift")
    roster[transcript_rel] = _digest(transcript_raw)
    transcript_text = transcript_raw.decode("utf-8", "strict")
    roster_expected = review.get("tests", {}).get("roster")
    if not isinstance(roster_expected, list) or tuple(roster_expected) != TEST_ROSTER or \
       review.get("tests", {}).get("status") != "PASS" or review.get("tests", {}).get("skips") != 0 or \
       review.get("tests", {}).get("native_calls") != 0 or "Ran 19 tests" not in transcript_text or "\nOK\n" not in transcript_text:
        raise InspectionError("test-transcript-roster-or-status-invalid")
    positions = [transcript_text.find(name) for name in TEST_ROSTER]
    if any(position < 0 for position in positions) or positions != sorted(positions):
        raise InspectionError("test-transcript-order-invalid")
    if evidence.get("test_transcript_sha256") != _digest(transcript_raw):
        raise InspectionError("reconciliation-transcript-binding-invalid")
    for role, expected in ROLE_SHA256.items():
        rel = PRIVATE + "/reviews/" + role + "-review.md"
        raw, _ = _read(rel, deadline, 256 * 1024)
        text = raw.decode("utf-8", "strict")
        if _digest(raw) != expected or evidence.get("role_report_sha256", {}).get(role) != expected:
            raise InspectionError("review-role-drift:" + role)
        if role == "code" and not re.search(r"(?m)^verdict:\s*PASS\s*$", text):
            raise InspectionError("review-role-spoofed:code")
        if role == "security" and (not re.search(r"(?m)^verdict:\s*PASS\s*$", text) or
                                    not re.search(r"(?m)^security_verdict:\s*SECURED\s*$", text)):
            raise InspectionError("review-role-spoofed:security")
        if role == "coverage" and not re.search(r"(?m)^verdict:\s*PASS\s*$", text):
            raise InspectionError("review-role-spoofed:coverage")
        if not re.search(r"(?m)^review_role:\s*" + re.escape(role) + r"\s*$", text) or \
           not re.search(r"(?m)^source_commit:\s*" + re.escape(SOURCE_COMMIT) + r"\s*$", text) or \
           not re.search(r"(?m)^source_map_sha256:\s*" + re.escape(SOURCE_MAP_SHA256) + r"\s*$", text):
            raise InspectionError("review-role-binding-invalid:" + role)
        roster[rel] = _digest(raw)

    claim, claim_raw, _ = _read_json(CAPTURE_CLAIM_REL, deadline, 64 * 1024)
    readiness = phase_records["09-50-READINESS.json"]
    if claim.get("state") != "consumed-before-first-command" or claim.get("output_path") != BOOT_REL or \
       claim.get("acceptance_eligible") is not False or claim.get("native_hold") != "preserved":
        raise InspectionError("capture-claim-binding-invalid")
    readiness_raw, _ = _phase_bytes("09-50-READINESS.json", deadline)
    if claim.get("readiness_sha256") != _digest(readiness_raw):
        raise InspectionError("capture-claim-readiness-binding-invalid")
    reviewed_eligibility = review.get("eligibility_sha256")
    if claim.get("review_sha256") != REVIEW_SHA256 or readiness.get("review_sha256") != REVIEW_SHA256 or \
       not isinstance(reviewed_eligibility, str) or len(reviewed_eligibility) != 64 or \
       readiness.get("eligibility_sha256") != reviewed_eligibility or \
       claim.get("eligibility_sha256") != reviewed_eligibility:
        raise InspectionError("capture-claim-review-binding-invalid")
    roster[CAPTURE_CLAIM_REL] = _digest(claim_raw)
    boot_raw, boot_info = _read(BOOT_REL, deadline, 256 * 1024)
    observed = evidence.get("observed_boot", {})
    if _digest(boot_raw) != observed.get("sha256") or len(boot_raw) != observed.get("size") or \
       boot_info.st_mtime_ns != observed.get("mtime_ns") or boot_info.st_nlink != observed.get("nlink"):
        raise InspectionError("boot-output-binding-invalid")
    boot_value = _json(boot_raw)
    if not isinstance(boot_value, dict) or boot_value.get("schema") != "genewhip-phase9-plan50-boot-evidence.v1":
        raise InspectionError("boot-output-invalid")
    command_roster = {"who": ["who", "-b"], "last_reboot": ["last", "reboot"],
                      "date": ["date", "+%Y-%m-%dT%H:%M:%S%z"]}
    commands = boot_value.get("commands")
    if not isinstance(commands, dict) or set(commands) != set(command_roster):
        raise InspectionError("boot-command-roster-invalid")
    for command_name, argv in command_roster.items():
        row = commands[command_name]
        if not isinstance(row, dict) or row.get("argv") != argv or type(row.get("returncode")) is not int or \
           row.get("returncode") != 0 or row.get("capture_id") != boot_value.get("capture_id"):
            raise InspectionError("boot-command-binding-invalid:" + command_name)
        for stream in ("stdout", "stderr"):
            rel = PRIVATE + "/" + command_name + "." + stream
            stream_raw, _ = _read(rel, deadline, 128 * 1024)
            if row.get(stream + "_path") != rel or row.get(stream + "_sha256") != _digest(stream_raw):
                raise InspectionError("boot-stream-binding-invalid:" + command_name + ":" + stream)
            if stream == "stderr" and stream_raw:
                raise InspectionError("boot-stderr-not-empty:" + command_name)
            roster[rel] = _digest(stream_raw)
    roster[BOOT_REL] = _digest(boot_raw)
    failure_raw, _ = _read(FAILURE_REL, deadline, 512 * 1024)
    if _digest(failure_raw) != evidence.get("failure_receipt_sha256"):
        raise InspectionError("failure-receipt-binding-invalid")
    failure = _json(failure_raw)
    if failure.get("reason") != "boot-too-early" or failure.get("batch_id") != BATCH_ID or \
       failure.get("pending") is not False or failure.get("reconciliation_event_present") is not False or \
       failure.get("source_commit") != SOURCE_COMMIT or failure.get("source_map_sha256") != SOURCE_MAP_SHA256 or \
       failure.get("source_archive_sha256") != ARCHIVE_SHA256 or \
       failure.get("test_transcript_sha256") != TRANSCRIPT_SHA256 or \
       failure.get("review_sha256") != REVIEW_SHA256 or \
       failure.get("role_report_sha256") != ROLE_SHA256 or \
       failure.get("profile") != "exact-09-50-reboot-reconciliation" or \
       failure.get("observed_boot") != evidence.get("observed_boot") or \
       failure.get("lease_before_sha256") != LEASE_SHA256 or failure.get("lease_after_sha256") != LEASE_SHA256 or \
       failure.get("ledger_prefix_sha256") != evidence.get("ledger_prefix_sha256") or \
       failure.get("ledger_before_sha256") != evidence.get("ledger_sha256") or \
       failure.get("ledger_after_sha256") != evidence.get("ledger_sha256"):
        raise InspectionError("failure-receipt-status-invalid")
    roster[FAILURE_REL] = _digest(failure_raw)
    for rel in RAW_REL:
        raw, _ = _read(rel, deadline, 128 * 1024)
        roster[rel] = _digest(raw)

    # Verify each pinned original anchor and the historical ledger prefix. New
    # append-only ledger events are retained and reported, never removed.
    anchor_paths = {
        "result": PHASE_REL + "/09-48-RESULT.json",
        "batches": PHASE_REL + "/09-48-BATCHES.json",
        "clearance": PHASE_REL + "/09-48-CLEARANCE.json",
        "readiness": PHASE_REL + "/09-48-READINESS.json",
        "source_review": PHASE_REL + "/09-48-REVIEW.md",
        "repair": PHASE_REL + "/09-48-REPAIR.json",
        "request": "build/phase9-private-retroarch/batches/" + BATCH_ID + "/request-1.json",
        "claim": "build/phase9-private-retroarch/batches/" + BATCH_ID + "/claims/claim-1.json",
        "lease": LEASE_REL,
    }
    original = evidence["original_digests"]
    for key, rel in anchor_paths.items():
        raw, _ = _read(rel, deadline, 512 * 1024)
        if _digest(raw) != original.get(key):
            raise InspectionError("original-anchor-drift:" + key)
        roster[rel] = _digest(raw)
    ledger_raw, _ = _read(LEDGER_REL, deadline, 4 * 1024 * 1024)
    ledger_value = _json(ledger_raw)
    events = ledger_value.get("events") if isinstance(ledger_value, dict) else None
    count = evidence.get("ledger_prefix_event_count")
    if not isinstance(events, list) or not isinstance(count, int) or count < 1 or len(events) < count:
        raise InspectionError("historical-ledger-prefix-missing")
    prefix = events[:count]
    if _prefix_digest(prefix) != evidence.get("ledger_prefix_sha256"):
        raise InspectionError("historical-ledger-prefix-drift")
    roster[LEDGER_REL] = _digest(ledger_raw)

    # The saved addendum is prose describing the contemporaneous saved-verifier
    # PASS; there is no independent machine-readable transcript for that verifier.
    addendum_rel = PHASE_REL + "/09-50-VERIFICATION-ADDENDUM.md"
    addendum_raw, _ = _phase_bytes("09-50-VERIFICATION-ADDENDUM.md", deadline)
    addendum_text = addendum_raw.decode("utf-8", "strict")
    if _digest(addendum_raw) != ADDENDUM_SHA256 or "saved-disposition verifier" not in addendum_text or \
       "verified-held-unresolved" not in addendum_text:
        raise InspectionError("saved-verifier-addendum-binding-invalid")
    roster[addendum_rel] = _digest(addendum_raw)
    if not isinstance(review.get("source_map"), list):
        raise InspectionError("source-map-missing")
    return {
        "status": "historical-bytes-verified",
        "recorded_verifier_result": "reported-by-pinned-addendum",
        "recorded_verifier_source": addendum_rel,
        "independent_machine_readable_verifier_transcript": "absent; not reconstructed from prose",
        "source_commit": SOURCE_COMMIT,
        "historical_source_archive_sha256": ARCHIVE_SHA256,
        "current_source_matches_historical_map": current_matches,
        "historical_blocker": "boot-too-early",
        "reservation": "held",
        "normal_exit": "unknown",
        "original_reap": "unknown",
        "terminal_resolution": "unknown",
        "fresh_chronology_verified": False,
        "fresh_native_cleanup_verified": False,
        "native_dispatch_allowed": False,
        "acceptance_eligible": False,
        "native_hold": "preserved",
        "finite_input_sha256": dict(sorted(roster.items())),
    }


def _disposition(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": RECORD_SCHEMA,
        "status": "historical-bytes-verified-held-unsupported",
        "historical_result": "historical-bytes-verified",
        "recorded_verifier_result": "reported-by-pinned-addendum",
        "freshness": {"profile_consumed": True, "live_verification_eligible": False,
                      "fresh_chronology_verified": False, "fresh_native_cleanup_verified": False},
        "historical_source_commit": SOURCE_COMMIT,
        "historical_source_archive_sha256": ARCHIVE_SHA256,
        "current_source_matches_historical_map": report["current_source_matches_historical_map"],
        "finite_input_sha256": report["finite_input_sha256"],
        "exact_lease": "held",
        "current_absence_route_supported": False,
        "unsupported_batch_id": BATCH_ID,
        "unsupported_prerequisites": ["reviewed normal-close evidence graph", "normal_quit_returned=true",
                                      "allowlisted exact current-absence route"],
        "normal_exit": "unknown",
        "original_reap": "unknown",
        "terminal_resolution": "unknown",
        "native_dispatch_allowed": False,
        "acceptance_eligible": False,
        "native_hold": "preserved",
    }


def _record(path_arg: str, deadline: float) -> dict[str, Any]:
    if path_arg != RECORD_REL:
        raise InspectionError("record-path-not-allowlisted")
    report = historical(deadline)
    output = _disposition(report)
    rel = _relative(path_arg)
    # The parent is opened component-by-component and retained through creation.
    parent_fd, leaf = _open_parent(rel, path_arg, deadline)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | \
        getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(leaf, flags, 0o600, dir_fd=parent_fd)
    except FileExistsError as exc:
        os.close(parent_fd)
        raise InspectionError("record-already-exists") from exc
    except OSError as exc:
        os.close(parent_fd)
        raise InspectionError("record-create-failed") from exc
    raw = (json.dumps(output, sort_keys=True, indent=2) + "\n").encode()
    try:
        offset = 0
        while offset < len(raw):
            _deadline(deadline)
            written = os.write(fd, raw[offset:])
            if written <= 0:
                raise InspectionError("record-write-incomplete")
            offset += written
        os.fsync(fd)
    finally:
        os.close(fd)
        os.close(parent_fd)
    return {"status": "record-created", "path": path_arg, "sha256": _digest(raw), "record": output}


def _verify_record(path_arg: str, deadline: float) -> dict[str, Any]:
    if path_arg != RECORD_REL:
        raise InspectionError("record-path-not-allowlisted")
    report = historical(deadline)
    raw, _ = _read(path_arg, deadline, 256 * 1024)
    record = _json(raw)
    expected = _disposition(report)
    if record != expected:
        raise InspectionError("disposition-record-drift")
    return {"status": "verified-file-only-disposition", "record_sha256": _digest(raw), "record": record}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--bootstrap", action="store_true")
    modes.add_argument("--historical", action="store_true")
    modes.add_argument("--record", metavar="PATH")
    modes.add_argument("--verify-record", metavar="PATH")
    parser.add_argument("--timeout-seconds", type=int, required=True)
    args = parser.parse_args(argv)
    if args.timeout_seconds < 1 or (args.bootstrap and args.timeout_seconds > 5) or \
       (not args.bootstrap and args.timeout_seconds > 60):
        print("timeout-bound-invalid", file=sys.stderr)
        return 2
    deadline = time.monotonic() + args.timeout_seconds
    try:
        if args.bootstrap:
            result = bootstrap(deadline)
        elif args.historical:
            result = historical(deadline)
        elif args.record is not None:
            result = _record(args.record, deadline)
        else:
            result = _verify_record(args.verify_record, deadline)
        _deadline(deadline)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except InspectionError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (OSError, KeyError, TypeError, ValueError, UnicodeError) as exc:
        print("verification-failed:" + type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
