#!/usr/bin/env python3
"""Offline-only candidate auditor for the Phase 9 owned-child proposal.

The command surface intentionally contains no native execution mode. Process,
event, capture, permission, and clock seams are represented by value protocols;
only the contract uses fake values. Native activity remains outside this plan.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
READINESS19 = PHASE / "09-19-READINESS.md"
REVIEW19 = PHASE / "09-19-REVIEW.md"
RESULT19 = PHASE / "09-19-RESULT.json"
HARNESS = ROOT / "tests/macos/retroarch_child_harness.swift"
CONTRACT = ROOT / "tests/evidence/retroarch_child_contract.py"
RESULT = ROOT / "scripts/evidence/retroarch_child_result.py"
SOURCES = (
    HARNESS, RESULT, CONTRACT,
    ROOT / "scripts/evidence/retroarch_desktop.py",
    ROOT / "scripts/evidence/phase5_process.py",
    ROOT / "tests/evidence/retroarch_desktop_contract.py",
    ROOT / "tests/evidence/retroarch_pid_contract.py",
)
MODULE_PATH = "build/phase9-regression/genewhip_libretro.dylib"
PINNED_MODULE = "5cb9ed77f0e4a6847027ae840963d547842b7dd9509d98d7485444827869213d"
PINNED_APP = "ed90b54434a2899de0ddbfed59f335255fb462c8691bd970a1a761ebb5656d65"
PINNED_ROM = "7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb"
PINNED_SCENARIO = "c702dd10287a9363405fd9269e05989954eb447d0973246bb59a10f74920dbb2"
PINNED_FIXTURE_SOURCE = "b74cd12ec371767e8fb338feca808e59e63f569eb93298bb2470d20f8e4e9cfe"
PINNED_COMPANION = "a8946828e411595f8f4b1d148151faea522608156425b5c48666f48066f13ddb"
PINNED_PRODUCTION_EVIDENCE = "afd2970bdff8c03a639ffcf4ff8fe4f9d15407060abdcc474b0a69061f22cbe4"
PRIVATE_ROOT = Path(tempfile.gettempdir()) / f"genewhip-phase9-pid-v1-{os.getuid()}"
PRIVATE_CLAIM = PRIVATE_ROOT / "claim.json"
RUN_ROOT = PRIVATE_ROOT / "plan19-run"
CONTROLLER_BINARY = Path(tempfile.gettempdir()) / f"genewhip-phase9-child-controller-v1-{os.getuid()}"
APP = Path("/Applications/RetroArch.app/Contents/MacOS/RetroArch")
PROPOSED_CONFIG_HYPOTHESIS = {
    "config_save_on_exit": "false",
    "input_driver": "cocoa (candidate only; confirm exact driver selection in matching build before launch)",
    "input_player1_start": "enter",
    "input_player1_right": "d",
    "input_autodetect_enable": "false",
    "input_remap_binds_enable": "false",
    "input_enable_hotkey_btn": "nul (joypad binding only)",
    "input_pause_toggle": "nul",
    "input_menu_toggle": "nul",
    "input_exit_emulator": "nul",
    "input_remapping_directory": "isolated empty private directory",
    "joypad_autoconfig_dir": "isolated empty private directory",
}
PROPOSED_CONFIG_POLICY = [
    "No config include is admitted; v1.22.2 parser/include behavior must be source-traced before run.",
    "All save/state/remap/override outputs point into a fresh owner-only private directory.",
    "These settings are hypotheses for a future controlled config, not proof of effective runtime settings.",
]
PROPOSED_ARGV = ["--config <private-isolated-config>", "--libretro <pinned-module>", "<admitted-fixture>"]
SCHEMA = "genewhip-retroarch-child-candidate.v1"
PUBLIC_FIELDS = {"schema", "outcome", "blocker", "native_allowed", "acceptance_eligible",
                 "native_calls", "launches", "key_events", "captures", "focus",
                 "app_terminal", "module_status", "app_status", "settings_proof",
                 "fixture_status", "companion_status", "production_evidence_status",
                 "proof_strategy", "source_sha256", "review_sha256", "proof_sha256"}


class CandidateError(ValueError):
    pass


class Deadline:
    def __init__(self, seconds: int):
        if type(seconds) is not int or not 1 <= seconds <= 60:
            raise CandidateError("timeout-range")
        self.end = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self.end - time.monotonic()
        if left <= 0:
            raise CandidateError("deadline")
        return left


def digest_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def file_status(path: Path, expected_sha256: str) -> str:
    """Check one canonical file; absence, type, and byte mismatch stay distinct."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 2 * 1024 * 1024 * 1024:
            return "unsafe-file"
        h = hashlib.sha256()
        remaining = info.st_size
        while remaining:
            block = os.read(fd, min(1024 * 1024, remaining))
            if not block:
                return "short-read"
            h.update(block)
            remaining -= len(block)
        return "match" if h.hexdigest() == expected_sha256 else "mismatch"
    finally:
        os.close(fd)


def source_digest() -> str:
    h = hashlib.sha256()
    for path in SOURCES:
        rel = path.relative_to(ROOT).as_posix().encode()
        raw = read_bounded(path)
        h.update(len(rel).to_bytes(4, "big") + rel + len(raw).to_bytes(8, "big") + raw)
    return h.hexdigest()


def read_bounded(path: Path, limit: int = 2 * 1024 * 1024, *, private: bool = False) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise CandidateError("unsafe-or-oversized-file")
        if private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise CandidateError("private-receipt-permissions")
        out = bytearray()
        while len(out) <= limit:
            part = os.read(fd, min(65536, limit + 1 - len(out)))
            if not part:
                break
            out.extend(part)
        if len(out) > limit:
            raise CandidateError("file-too-large")
        return bytes(out)
    finally:
        os.close(fd)


def read_private_child(root: Path, name: str, limit: int) -> bytes:
    if Path(name).name != name or name in {".", ".."}:
        raise CandidateError("private-receipt-name")
    dfd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                  getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        directory = os.fstat(dfd)
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or stat.S_IMODE(directory.st_mode) != 0o700:
            raise CandidateError("private-directory-permissions")
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or \
                    stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > limit:
                raise CandidateError("private-receipt-permissions")
            output = bytearray()
            while len(output) <= limit:
                part = os.read(fd, min(65536, limit + 1 - len(output)))
                if not part:
                    break
                output.extend(part)
            if len(output) > limit:
                raise CandidateError("file-too-large")
            return bytes(output)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def strict_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CandidateError("duplicate-json-key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(CandidateError("nonfinite-json")))


def write_planning_record(path: Path, value: dict[str, Any]) -> bytes:
    """Atomically replace only a regular fixed-path planning record, never follow links."""
    if path.parent != PHASE or path.name not in {"09-18-OFFLINE-PROOF.json", "09-18-CONTRACT-RESULT.json", "09-19-RESULT.json"}:
        raise CandidateError("planning-output-path")
    owned_schemas = {
        "09-18-OFFLINE-PROOF.json": ("child-offline-proof.v1", {"schema", "candidate_source_sha256", "swift_binary_sha256", "receipt_sha256", "public", "activity", "contract_result_sha256"}),
        "09-18-CONTRACT-RESULT.json": ("child-contract-result.v1", {"schema", "command", "status", "tests", "failures", "errors", "skipped", "native_calls", "launches", "key_events", "captures", "source_sha256"}),
        "09-19-RESULT.json": ("genewhip-retroarch-child-result.v1", {
            "schema", "outcome", "blocker", "native_allowed", "acceptance_eligible", "native_calls", "controller_invocations", "launches", "launch_attempts",
            "key_events", "captures", "focus", "app_terminal", "settings_proof", "proof_strategy",
            "source_sha256", "review_sha256", "proof_sha256", "decision_sha256", "sessions_used", "max_sessions",
            "audit_sha256", "readiness_sha256", "session_durations_ms", "cleanup_status", "companion_status",
            "production_consumer", "activity_status",
        }),
    }
    expected_schema, expected_fields = owned_schemas[path.name]
    if not isinstance(value, dict) or set(value) != expected_fields or value.get("schema") != expected_schema:
        raise CandidateError("planning-output-record-shape")
    parent = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    temp_name = f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    if len(raw) > 2 * 1024 * 1024:
        os.close(parent)
        raise CandidateError("planning-output-too-large")
    fd = -1
    try:
        try:
            existing = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1 or existing.st_uid != os.getuid():
                raise CandidateError("planning-output-unsafe-existing")
            old_fd = os.open(path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                             getattr(os, "O_NONBLOCK", 0), dir_fd=parent)
            try:
                old_info = os.fstat(old_fd)
                if not stat.S_ISREG(old_info.st_mode) or old_info.st_nlink != 1 or old_info.st_uid != os.getuid() or old_info.st_size > 2 * 1024 * 1024:
                    raise CandidateError("planning-output-unsafe-existing")
                old_raw = bytearray()
                while len(old_raw) <= 2 * 1024 * 1024:
                    chunk = os.read(old_fd, min(65536, 2 * 1024 * 1024 + 1 - len(old_raw)))
                    if not chunk:
                        break
                    old_raw.extend(chunk)
                old = strict_json(bytes(old_raw))
                legacy_proof_fields = {"schema", "candidate_source_sha256", "swift_binary_sha256", "receipt_sha256", "public", "activity", "duration_ms"}
                allowed_old_fields = (legacy_proof_fields, expected_fields) if path.name == "09-18-OFFLINE-PROOF.json" else (expected_fields,)
                if not isinstance(old, dict) or old.get("schema") != expected_schema or set(old) not in allowed_old_fields:
                    raise CandidateError("planning-output-unowned-record")
            finally:
                os.close(old_fd)
        except FileNotFoundError:
            pass
        fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                     0o600, dir_fd=parent)
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise CandidateError("planning-output-write")
            view = view[count:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp_name, path.name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
        return raw
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_name, dir_fd=parent)
        except FileNotFoundError:
            pass
        os.close(parent)


def normal_exit(reason: str, status: int | None) -> bool:
    return reason == "exit" and type(status) is int and status == 0


def exact_integer(value: Any, *, minimum: int = 0, maximum: int | None = None) -> bool:
    return type(value) is int and value >= minimum and (maximum is None or value <= maximum)


NUMERIC_RECORD_FIELDS = {
    "public_session": {"sequence": (1, 2, False), "duration_ms": (0, 120_000, False),
        "marker_start": (-1, 39, False), "marker_end": (-1, 39, False),
        "normal_exit_status": (0, (1 << 31) - 1, True)},
    "private_session": {"pid": (1, (1 << 31) - 1, True), "uid": (0, (1 << 32) - 1, True),
        "start_token": (1, (1 << 64) - 1, True), "window_id": (1, (1 << 64) - 1, True),
        "elapsed_ns": (0, 120_000_000_000, True), "claim_number": (1, 2, False),
        "session_start_ns": (0, (1 << 64) - 1, True), "termination_status": (0, (1 << 31) - 1, True)},
    "launch_attempt": {"sequence": (1, 2, False), "claim_number": (1, 2, False),
        "deadline_ns": (0, (1 << 64) - 1, False)},
    "owned_process": {"sequence": (1, 2, False), "claim_number": (1, 2, False),
        "pid": (1, (1 << 31) - 1, False), "uid": (0, (1 << 32) - 1, False),
        "start_token": (1, (1 << 64) - 1, False), "launched_at_ns": (0, (1 << 64) - 1, False),
        "deadline_ns": (0, (1 << 64) - 1, False)},
    "event": {"pid": (1, (1 << 31) - 1, False), "start_token": (1, (1 << 64) - 1, False),
        "timestamp_ns": (0, (1 << 64) - 1, False)},
    "capture_receipt": {"owner_pid": (1, (1 << 31) - 1, False),
        "owner_start_token": (1, (1 << 64) - 1, False), "window_id": (1, (1 << 64) - 1, False)},
    "launch_failure": {"sequence": (1, 2, False), "claim_number": (1, 2, False),
        "pid": (1, (1 << 31) - 1, True), "start_token": (1, (1 << 64) - 1, True),
        "termination_status": (0, (1 << 31) - 1, True)},
    "controller_owner": {"pid": (1, (1 << 31) - 1, False), "pgid": (1, (1 << 31) - 1, False)},
    "controller_process": {"pid": (1, (1 << 31) - 1, False), "pgid": (1, (1 << 31) - 1, False),
        "returncode": (-(1 << 31), (1 << 31) - 1, False)},
}

NUMERIC_ARRAY_FIELDS = {
    "capture_timestamps_ns": (0, (1 << 64) - 1),
    "capture_window_ids": (1, (1 << 64) - 1),
    "session_durations_ms": (0, 120_000),
}


def numeric_record_valid(record: Any, schema: str) -> bool:
    fields = NUMERIC_RECORD_FIELDS[schema]
    if not isinstance(record, dict):
        return False
    for key, (minimum, maximum, nullable) in fields.items():
        value = record.get(key)
        if value is None and nullable:
            continue
        if not exact_integer(value, minimum=minimum, maximum=maximum):
            return False
    return True


def numeric_array_valid(values: Any, schema: str) -> bool:
    minimum, maximum = NUMERIC_ARRAY_FIELDS[schema]
    return isinstance(values, list) and all(exact_integer(value, minimum=minimum, maximum=maximum) for value in values)


def decode_png_rgb(raw: bytes, *, max_pixels: int = 4_000_000) -> tuple[int, int, bytes]:
    """Decode a bounded, non-interlaced 8-bit RGB/RGBA PNG and verify every CRC."""
    if not raw.startswith(b"\x89PNG\r\n\x1a\n") or len(raw) > 16 * 1024 * 1024:
        raise CandidateError("png-signature-or-size")
    pos, width, height, color_type, depth, interlace = 8, 0, 0, -1, -1, -1
    compressed = bytearray()
    saw_header = saw_end = False
    while pos < len(raw):
        if len(raw) - pos < 12:
            raise CandidateError("png-truncated-chunk")
        size = int.from_bytes(raw[pos:pos + 4], "big")
        kind = raw[pos + 4:pos + 8]
        end = pos + 12 + size
        if size > len(raw) or end > len(raw):
            raise CandidateError("png-chunk-size")
        data = raw[pos + 8:pos + 8 + size]
        crc = int.from_bytes(raw[pos + 8 + size:end], "big")
        if zlib.crc32(kind + data) & 0xffffffff != crc:
            raise CandidateError("png-crc")
        if kind == b"IHDR":
            if saw_header or pos != 8 or size != 13:
                raise CandidateError("png-header")
            width, height = struct.unpack(">II", data[:8])
            depth, color_type, compression, filtering, interlace = data[8:]
            if depth != 8 or color_type not in (2, 6) or compression != 0 or filtering != 0 or interlace != 0:
                raise CandidateError("png-format")
            if width < 40 or height < 16 or width * height > max_pixels:
                raise CandidateError("png-geometry")
            saw_header = True
        elif kind == b"IDAT":
            if not saw_header or saw_end:
                raise CandidateError("png-idat-order")
            compressed.extend(data)
            if len(compressed) > 16 * 1024 * 1024:
                raise CandidateError("png-data-size")
        elif kind == b"IEND":
            if size != 0 or not saw_header or saw_end or end != len(raw):
                raise CandidateError("png-end")
            saw_end = True
            pos = end
            break
        elif kind[:1].isupper() and kind not in (b"PLTE",):
            raise CandidateError("png-unknown-critical-chunk")
        pos = end
    if not saw_end:
        raise CandidateError("png-no-end")
    channels = 4 if color_type == 6 else 3
    stride = width * channels
    try:
        inflater = zlib.decompressobj()
        filtered = inflater.decompress(bytes(compressed), (stride + 1) * height + 1)
        if inflater.unconsumed_tail or not inflater.eof:
            raise CandidateError("png-deflate-size")
    except zlib.error as exc:
        raise CandidateError("png-deflate") from exc
    if len(filtered) != (stride + 1) * height:
        raise CandidateError("png-decoded-size")
    pixels = bytearray(stride * height)
    offset = 0
    for y in range(height):
        method = filtered[offset]
        offset += 1
        if method > 4:
            raise CandidateError("png-filter")
        row = bytearray(filtered[offset:offset + stride])
        offset += stride
        prior = pixels[(y - 1) * stride:y * stride] if y else bytearray(stride)
        for x in range(stride):
            left = row[x - channels] if x >= channels else 0
            above = prior[x]
            upper_left = prior[x - channels] if x >= channels else 0
            if method == 1:
                row[x] = (row[x] + left) & 255
            elif method == 2:
                row[x] = (row[x] + above) & 255
            elif method == 3:
                row[x] = (row[x] + ((left + above) // 2)) & 255
            elif method == 4:
                p = left + above - upper_left
                pa, pb, pc = abs(p-left), abs(p-above), abs(p-upper_left)
                predictor = left if pa <= pb and pa <= pc else above if pb <= pc else upper_left
                row[x] = (row[x] + predictor) & 255
        pixels[y * stride:(y + 1) * stride] = row
    if color_type == 6:
        rgb = bytearray(width * height * 3)
        for i in range(width * height):
            rgb[3*i:3*i+3] = pixels[4*i:4*i+3]
        return width, height, bytes(rgb)
    return width, height, bytes(pixels)


def source_image_observation(raw: bytes) -> dict[str, int | bool]:
    """Independently recompute fixture title and marker position from captured bytes."""
    width, height, rgb = decode_png_rgb(raw)
    def pixel(x: int, y: int) -> tuple[int, int, int]:
        i = (y * width + x) * 3
        return rgb[i], rgb[i + 1], rgb[i + 2]
    title_white = 0
    for y in range(max(1, height // 8)):
        for x in range(width):
            r, g, b = pixel(x, y)
            title_white += int(r > 190 and g > 190 and b > 190)
    # Genesis palette entry 2 is $00e0: strong green. Source game.s writes
    # the marker at VRAM row 0xc280 (scanline 40); allow the same crop/scale
    # tolerance used by the controller while keeping the independent decoder.
    y0, y1 = int(height * 0.12), int(height * 0.31)
    counts = [0] * width
    for y in range(y0, y1):
        for x in range(width):
            r, g, b = pixel(x, y)
            if g > 150 and r < 90 and b < 90:
                counts[x] += 1
    best_start = best_end = -1
    best_count = x = 0
    min_cluster = max(2, width // 320)
    while x < width:
        while x < width and counts[x] == 0:
            x += 1
        start = x
        total = 0
        while x < width and counts[x] > 0:
            total += counts[x]
            x += 1
        if x - start >= min_cluster and total > best_count:
            best_start, best_end, best_count = start, x, total
    center = (best_start + best_end - 1) / 2 if best_start >= 0 and best_count >= 8 else -1.0
    column = -1 if center < 0 else int(center * 40 / width + 0.5)
    return {"width": width, "height": height, "title_white_pixels": title_white,
            "marker_column": column, "marker_present": center >= 0}


def audit_private_session(public: dict[str, Any], private: dict[str, Any], root: Path,
                          sequence: int) -> dict[str, Any]:
    """Recompute one native receipt from owner-only original bytes; never trust its pass flags."""
    errors: list[str] = []
    if set(private) != {"pid", "uid", "start_token", "executable", "window_id", "capture_sha256", "events",
                       "capture_timestamps_ns", "session_start_ns", "capture_window_ids", "capture_receipts", "elapsed_ns", "failure",
                       "termination_reason", "termination_status", "cleanup_confirmed", "claim_number"}:
        errors.append("private-session-schema")
    if set(public) != {"sequence", "provenance", "app_sha256", "module_sha256", "config_sha256",
                       "fixture_sha256", "duration_ms", "title_removed", "marker_start", "marker_end",
                       "event_edges", "released", "capture_sha256", "normal_exit_reason",
                       "normal_exit_status", "wait_reaped", "same_window_owner", "same_window_identity",
                       "audit_sha256"}:
        errors.append("public-session-schema")
    if not numeric_record_valid(public, "public_session") or not numeric_record_valid(private, "private_session"):
        errors.append("numeric-field-schema")
    pid, token, window = private.get("pid"), private.get("start_token"), private.get("window_id")
    if not exact_integer(pid, minimum=1) or not exact_integer(token, minimum=1) or not exact_integer(window, minimum=1):
        errors.append("child-or-window-identity")
    if not exact_integer(private.get("uid")) or private.get("uid") != os.getuid():
        errors.append("child-user-identity")
    if private.get("executable") != APP.as_posix():
        errors.append("child-executable")
    if not exact_integer(private.get("claim_number"), minimum=1, maximum=2) or private["claim_number"] != sequence or \
            not exact_integer(public.get("sequence"), minimum=1, maximum=2) or public["sequence"] != sequence:
        errors.append("claim-order")
    if public.get("provenance") != "audited-native" or public.get("app_sha256") != PINNED_APP or \
            public.get("module_sha256") != PINNED_MODULE or public.get("fixture_sha256") != PINNED_ROM or \
            not isinstance(public.get("config_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", public["config_sha256"]):
        errors.append("artifact-identity")
    elapsed = private.get("elapsed_ns")
    if not exact_integer(elapsed, minimum=1, maximum=120_000_000_000) or \
            not exact_integer(public.get("duration_ms")) or public["duration_ms"] != (elapsed // 1_000_000):
        errors.append("inclusive-deadline")
    try:
        attempt = strict_json(read_private_child(root, f"session-{sequence}-launch-attempt.json", 32 * 1024))
        owned = strict_json(read_private_child(root, f"session-{sequence}-owned-process.json", 32 * 1024))
        expected_args = ["--config", str(root / "retroarch.cfg"), "--libretro",
                         str(ROOT / MODULE_PATH), str(ROOT / "fixtures/independent-game-v2/game.bin")]
        common_identity = {"sequence": sequence, "claim_number": sequence, "executable": APP.as_posix(),
                           "app_sha256": PINNED_APP, "module_sha256": PINNED_MODULE,
                           "config_sha256": public.get("config_sha256"), "fixture_sha256": PINNED_ROM,
                           "arguments": expected_args}
        if not isinstance(attempt, dict) or set(attempt) != {"schema", "sequence", "claim_number", "executable",
                "arguments", "app_sha256", "module_sha256", "config_sha256", "fixture_sha256", "deadline_ns"} or \
                not numeric_record_valid(attempt, "launch_attempt") or \
                attempt.get("schema") != "child-launch-attempt.v1" or any(attempt.get(k) != v for k, v in common_identity.items()) or \
                attempt.get("deadline_ns") != private.get("session_start_ns", -120_000_000_000) + 120_000_000_000:
            errors.append("launch-attempt-identity")
        if not isinstance(owned, dict) or set(owned) != {"schema", "sequence", "claim_number", "pid", "uid", "start_token",
                "executable", "app_sha256", "module_sha256", "config_sha256", "fixture_sha256", "arguments",
                "launched_at_ns", "deadline_ns"} or owned.get("schema") != "child-owned-process.v1" or \
                not numeric_record_valid(owned, "owned_process") or \
                any(owned.get(k) != v for k, v in common_identity.items()) or owned.get("pid") != pid or \
                owned.get("uid") != private.get("uid") or \
                owned.get("start_token") != token or owned.get("launched_at_ns") != private.get("session_start_ns") or \
                owned.get("deadline_ns") != private.get("session_start_ns", -120_000_000_000) + 120_000_000_000:
            errors.append("owned-process-identity")
    except (CandidateError, OSError, json.JSONDecodeError):
        errors.append("durable-launch-proof-missing")
    if private.get("failure") is not None:
        errors.append("session-failure")
    if private.get("cleanup_confirmed") is not True:
        errors.append("cleanup-flag")
    if not normal_exit(private.get("termination_reason"), private.get("termination_status")):
        errors.append("normal-exit")
    events = private.get("events")
    expected = ["enterDown", "enterUp", "dDown", "dUp"]
    if not isinstance(events, list) or len(events) != 4:
        errors.append("event-count")
        events = []
    if [event.get("edge") for event in events if isinstance(event, dict)] != expected:
        errors.append("event-order")
    event_times: list[int] = []
    for event in events:
        if not isinstance(event, dict) or set(event) != {"edge", "pid", "start_token", "timestamp_ns", "released"} or \
                not numeric_record_valid(event, "event") or event.get("pid") != pid or event.get("start_token") != token or \
                event.get("released") is not True or not exact_integer(event.get("timestamp_ns")):
            errors.append("event-target-or-release")
            continue
        event_times.append(event["timestamp_ns"])
    session_start = private.get("session_start_ns")
    if len(event_times) == 4 and (not (event_times[0] <= event_times[1] <= event_times[2] <= event_times[3]) or
                                  not exact_integer(session_start) or not exact_integer(elapsed) or event_times[0] < session_start or
                                  event_times[-1] - session_start > elapsed):
        errors.append("event-time-order")
    if len(event_times) == 4 and any(event_times[b] - event_times[a] > 1_000_000_000 for a, b in ((0, 1), (2, 3))):
        errors.append("key-hold-limit")
    capture_names = [f"session-{sequence}-baseline.png", f"session-{sequence}-after-start.png",
                     f"session-{sequence}-right-held.png", f"session-{sequence}-after-release.png"]
    hashes = private.get("capture_sha256")
    stamps, windows = private.get("capture_timestamps_ns"), private.get("capture_window_ids")
    capture_receipts = private.get("capture_receipts")
    observations: list[dict[str, Any]] = []
    if not isinstance(hashes, list) or len(hashes) != 4 or not numeric_array_valid(stamps, "capture_timestamps_ns") or \
            len(stamps) != 4 or not numeric_array_valid(windows, "capture_window_ids") or len(windows) != 4 or \
            not all(x == window for x in windows) or not isinstance(capture_receipts, list) or \
            len(capture_receipts) != 4 or any(not isinstance(item, dict) or set(item) != {
                "owner_pid", "owner_start_token", "window_id", "on_screen", "same_retained_window", "fresh"} or
                not numeric_record_valid(item, "capture_receipt") or item.get("owner_pid") != pid or \
                item.get("owner_start_token") != token or item.get("window_id") != window or
                item.get("on_screen") is not True or item.get("same_retained_window") is not True or item.get("fresh") is not True
                for item in capture_receipts):
        errors.append("capture-count-or-window")
    else:
        for i, name in enumerate(capture_names):
            try:
                raw = read_private_child(root, name, limit=16 * 1024 * 1024)
                actual_hash = digest_bytes(raw)
                if hashes[i] != actual_hash:
                    errors.append("capture-original-byte-hash")
                observations.append(source_image_observation(raw))
            except (CandidateError, OSError):
                errors.append("capture-original-byte-invalid")
                observations = []
                break
        start_ns = private.get("session_start_ns")
        if len(stamps) == 4 and numeric_array_valid(stamps, "capture_timestamps_ns") and exact_integer(start_ns):
            if stamps != sorted(stamps) or stamps[0] >= event_times[0] or stamps[1] <= event_times[1] or \
                    stamps[2] <= event_times[2] or stamps[2] >= event_times[3] or stamps[3] <= event_times[3] or \
                    stamps[0] < start_ns or stamps[-1] - start_ns > elapsed:
                errors.append("capture-time-join")
        else:
            errors.append("capture-time-schema")
    if len(observations) == 4:
        title_removed = observations[0]["title_white_pixels"] > 0 and \
            observations[1]["title_white_pixels"] * 2 < observations[0]["title_white_pixels"]
        marker_start, marker_end = observations[1]["marker_column"], observations[3]["marker_column"]
        if not title_removed or marker_start != 0 or not 1 <= marker_end <= 39:
            errors.append("source-image-behavior")
        if public.get("title_removed") is not title_removed or not exact_integer(public.get("marker_start")) or \
                not exact_integer(public.get("marker_end")) or public.get("marker_start") != marker_start or \
                public.get("marker_end") != marker_end:
            errors.append("public-image-claim-mismatch")
        joined = hashlib.sha256("".join(hashes).encode()).hexdigest()
        if public.get("capture_sha256") != joined:
            errors.append("public-capture-digest-mismatch")
    if public.get("normal_exit_reason") != private.get("termination_reason") or \
            not exact_integer(public.get("normal_exit_status")) or \
            public.get("normal_exit_status") != private.get("termination_status") or public.get("wait_reaped") is not True:
        errors.append("public-terminal-join")
    if public.get("same_window_owner") is not True or public.get("same_window_identity") is not True or \
            public.get("released") is not True or public.get("event_edges") != ["start-down", "start-up", "right-down", "right-up"]:
        errors.append("public-private-join")
    return {"status": "PASS" if not errors else "FAIL", "errors": sorted(set(errors)),
            "audit_sha256": digest_bytes(json.dumps({"public": public, "private": private,
                    "image_observations": observations, "errors": sorted(set(errors))}, sort_keys=True,
                    separators=(",", ":")).encode()), "image_observations": observations}


def audit_private_session_cleanup(public: Any, private: Any, root: Path, sequence: int) -> list[str]:
    """Validate the owned-child tuple and terminal proof needed for a safe retry.

    Visual/session behavior may fail while cleanup is still confirmed, so this
    keeps the ownership, durable launch proof, and terminal joins from the full
    audit while allowing unrelated image-behavior findings.
    """
    if not isinstance(public, dict) or not isinstance(private, dict):
        return ["cleanup-session-schema"]
    report = audit_private_session(public, private, root, sequence)
    gameplay_only = {"session-failure", "normal-exit", "event-count", "event-order", "capture-count-or-window",
        "capture-original-byte-hash", "capture-original-byte-invalid", "capture-time-join",
        "capture-time-schema", "source-image-behavior", "public-image-claim-mismatch", "public-private-join",
        "public-capture-digest-mismatch", "inclusive-deadline", "key-hold-limit"}
    errors = sorted(set(report["errors"]) - gameplay_only)
    if not exact_integer(private.get("pid"), minimum=1) or not exact_integer(private.get("start_token"), minimum=1):
        errors.append("owned-child-identity-unconfirmed")
    terminal_reason = private.get("termination_reason")
    terminal_status = private.get("termination_status")
    if private.get("cleanup_confirmed") is not True or terminal_reason not in {"exit", "uncaughtSignal"} or \
            not exact_integer(terminal_status, maximum=(1 << 31) - 1):
        errors.append("owned-child-terminal-or-reap-unconfirmed")
    return sorted(set(errors))


def original_allowance() -> tuple[dict[str, Any], bytes]:
    """Read, never recreate/reset, the original 09-18 durable two-session claim."""
    raw = read_private_child(PRIVATE_ROOT, "claim.json", 16 * 1024)
    claim = strict_json(raw)
    if not isinstance(claim, dict) or set(claim) != {"schema", "reserved", "sessions_used", "max_sessions"} or \
            claim.get("schema") != 1 or claim.get("reserved") is not True or \
            type(claim.get("sessions_used")) is not int or not 0 <= claim["sessions_used"] <= 2 or \
            type(claim.get("max_sessions")) is not int or claim["max_sessions"] != 2:
        raise CandidateError("original-allowance-invalid")
    return claim, raw


def private_write_once(name: str, raw: bytes) -> Path:
    if Path(name).name != name or len(raw) > 128 * 1024:
        raise CandidateError("private-output-name-or-size")
    dfd = os.open(RUN_ROOT, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                  getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(dfd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise CandidateError("private-directory-permissions")
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=dfd)
        try:
            view = memoryview(raw)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise CandidateError("private-output-write")
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(dfd)
        return RUN_ROOT / name
    finally:
        os.close(dfd)


def private_mkdir_once(name: str) -> Path:
    if Path(name).name != name:
        raise CandidateError("private-directory-name")
    dfd = os.open(RUN_ROOT, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                  getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(dfd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise CandidateError("private-directory-permissions")
        os.mkdir(name, mode=0o700, dir_fd=dfd)
        child = os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                        getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
        try:
            child_info = os.fstat(child)
            if not stat.S_ISDIR(child_info.st_mode) or child_info.st_uid != os.getuid() or stat.S_IMODE(child_info.st_mode) != 0o700:
                raise CandidateError("private-directory-permissions")
        finally:
            os.close(child)
        os.fsync(dfd)
        return RUN_ROOT / name
    finally:
        os.close(dfd)


def config_bytes() -> bytes:
    root = str(RUN_ROOT)
    values = {
        "config_save_on_exit": "false", "input_driver": "cocoa",
        "input_player1_start": "enter", "input_player1_right": "d",
        "input_autodetect_enable": "false", "input_remap_binds_enable": "false",
        "input_enable_hotkey": "nul", "input_exit_emulator": "nul",
        "input_pause_toggle": "nul", "input_menu_toggle": "nul",
        "input_remapping_directory": root + "/remaps", "joypad_autoconfig_dir": root + "/autoconfig",
        "savefile_directory": root + "/savefiles", "savestate_directory": root + "/states",
        "system_directory": root + "/system", "screenshot_directory": root + "/screenshots",
        "cache_directory": root + "/cache", "core_options_path": root + "/core-options.cfg",
        "content_history_path": root + "/content-history.lpl", "playlist_directory": root + "/playlists",
        "recording_config_directory": root + "/recordings", "cheat_database_path": root + "/cheats",
    }
    raw = "".join(f'{key} = "{value}"\n' for key, value in values.items()).encode()
    if b"#include" in raw.lower() or len(raw) > 16 * 1024:
        raise CandidateError("config-policy")
    return raw


def private_config_bytes(config_root: Path) -> bytes:
    """D-22 config: every known mutable output is rooted beside the private app copy."""
    root = config_root.resolve(strict=False).as_posix()
    directories = {
        "rgui_config_directory": "overrides",
        "input_remapping_directory": "remaps",
        "joypad_autoconfig_dir": "autoconfig",
        "savefile_directory": "savefiles",
        "savestate_directory": "states",
        "system_directory": "system",
        "screenshot_directory": "screenshots",
        "cache_directory": "cache",
        "playlist_directory": "playlists",
        "recording_config_directory": "recordings",
        "recording_output_directory": "recordings",
        "cheat_database_path": "cheats/cheats.cfg",
        "content_history_path": "history/content-history.lpl",
        "core_options_path": "core-options/core-options.cfg",
        "log_dir": "logs",
        "input_autodetect_enable": "false",
        "input_remap_binds_enable": "false",
        "config_save_on_exit": "false",
        "remap_save_on_exit": "false",
    }
    rows = ["# D-22 private route: all configured writable paths are owned by this run.",
            'input_driver = "cocoa"', 'input_player1_start = "enter"',
            'input_player1_right = "d"', 'input_enable_hotkey_btn = "nul"',
            'input_pause_toggle = "nul"', 'input_menu_toggle = "nul"',
            'input_exit_emulator = "nul"']
    for key, value in directories.items():
        rendered = value if value == "false" else f"{root}/{value}"
        rows.append(f'{key} = "{rendered}"')
    raw = ("\n".join(rows) + "\n").encode()
    if b"#include" in raw.lower() or len(raw) > 16 * 1024:
        raise CandidateError("private-config-policy")
    return raw


def _audit_private_route_session(public: dict, private: dict, root: Path, expected: dict,
                                 sequence: int, *, allow_incomplete: bool = False) -> str:
    public_fields = {"sequence", "provenance", "app_sha256", "module_sha256", "config_sha256",
        "fixture_sha256", "duration_ms", "title_removed", "marker_start", "marker_end",
        "event_edges", "released", "capture_sha256", "normal_exit_reason", "normal_exit_status",
        "wait_reaped", "same_window_owner", "same_window_identity", "audit_sha256", "policy",
        "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
        "authority_sha256", "review_sha256", "readiness_sha256", "source_sha256", "portable_marker_sha256"}
    private_fields = {"pid", "uid", "start_token", "executable", "window_id", "capture_sha256",
        "events", "capture_timestamps_ns", "session_start_ns", "capture_window_ids",
        "capture_receipts", "elapsed_ns", "failure", "termination_reason", "termination_status",
        "cleanup_confirmed", "claim_number", "policy", "app_sha256", "module_sha256",
        "config_sha256", "fixture_sha256", "install_manifest_sha256",
        "install_manifest_file_sha256", "reservation_sha256", "authority_sha256",
        "review_sha256", "readiness_sha256", "source_sha256", "portable_marker_sha256"}
    private_shape = set(private) == private_fields or set(private) == private_fields | {"deadline_disposition"}
    if set(public) != public_fields or not private_shape:
        raise CandidateError("private-route-session-schema")
    hashes = {"app_sha256": "app_sha256", "module_sha256": "module_sha256",
        "fixture_sha256": "fixture_sha256", "config_sha256": "config_sha256",
        "install_manifest_sha256": "install_manifest_sha256",
        "install_manifest_file_sha256": "install_manifest_file_sha256",
        "reservation_sha256": "reservation_sha256", "authority_sha256": "authority_sha256",
        "review_sha256": "review_sha256", "readiness_sha256": "readiness_sha256",
        "source_sha256": "source_sha256", "portable_marker_sha256": "portable_marker_sha256"}
    for field, expected_key in hashes.items():
        if public.get(field) != expected.get(expected_key) or private.get(field) != expected.get(expected_key):
            raise CandidateError("private-route-session-binding:" + field)
    pid, uid, token, window = (private.get("pid"), private.get("uid"),
                               private.get("start_token"), private.get("window_id"))
    identity_ok = exact_integer(pid, minimum=1) and exact_integer(uid) and uid == os.getuid() and \
       exact_integer(token, minimum=1)
    common_ok = public.get("sequence") == sequence and private.get("claim_number") == sequence and \
       public.get("provenance") == "audited-native" and private.get("policy") == "D-22"
    if not identity_ok or not common_ok:
        raise CandidateError("private-route-owned-child-or-terminal")
    if allow_incomplete:
        explicit_failure = isinstance(private.get("failure"), str) and bool(private["failure"])
        terminal_failure = public.get("normal_exit_reason") != "exit" or \
            public.get("normal_exit_status") != 0 or public.get("wait_reaped") is not True or \
            private.get("cleanup_confirmed") is not True
        if not (explicit_failure or terminal_failure) or \
           public.get("normal_exit_reason") != private.get("termination_reason") or \
           public.get("normal_exit_status") != private.get("termination_status") or \
           public.get("wait_reaped") is not private.get("cleanup_confirmed"):
            raise CandidateError("private-route-incomplete-session-disposition")
        window_present = exact_integer(window, minimum=1)
        if window is not None and not window_present and window != 0:
            raise CandidateError("private-route-window-identity")
        if public.get("same_window_owner") is not window_present or \
           public.get("same_window_identity") is not window_present:
            raise CandidateError("private-route-window-identity")
    elif not exact_integer(window, minimum=1) or private.get("failure") is not None or \
       public.get("normal_exit_reason") != "exit" or public.get("normal_exit_status") != 0 or \
       public.get("wait_reaped") is not True or private.get("termination_reason") != "exit" or \
       private.get("termination_status") != 0 or private.get("cleanup_confirmed") is not True or \
       public.get("same_window_owner") is not True or public.get("same_window_identity") is not True:
        raise CandidateError("private-route-owned-child-or-terminal")
    elapsed = private.get("elapsed_ns")
    if not exact_integer(elapsed, minimum=0 if allow_incomplete else 1,
                         maximum=122_000_000_000 if allow_incomplete else 120_000_000_000) or \
       public.get("duration_ms") != elapsed // 1_000_000 or \
       private.get("termination_reason") != public.get("normal_exit_reason"):
        raise CandidateError("private-route-session-deadline")
    if len(root.parents) < 2:
        raise CandidateError("private-route-executable")
    executable = (root.parents[1] / "install/RetroArch.app/Contents/MacOS/RetroArch").as_posix()
    if private.get("executable") != executable:
        raise CandidateError("private-route-executable")
    project_root = root.parents[3] if len(root.parents) > 3 else ROOT
    args = ["--config", str(root / "retroarch.cfg"), "--libretro",
            (project_root / "build/phase9-regression/genewhip_libretro.dylib").as_posix(),
            (project_root / "fixtures/independent-game-v2/game.bin").as_posix()]
    attempt = strict_json(read_private_child(root, f"session-{sequence}-launch-attempt.json", 64 * 1024))
    owned = strict_json(read_private_child(root, f"session-{sequence}-owned-process.json", 64 * 1024))
    context = {key: expected[key] for key in ("install_manifest_sha256", "install_manifest_file_sha256",
        "reservation_sha256", "authority_sha256", "review_sha256", "readiness_sha256", "source_sha256",
        "portable_marker_sha256")}
    attempt_required = {"schema", "policy", "sequence", "claim_number", "executable", "arguments",
        "app_sha256", "module_sha256", "config_sha256", "fixture_sha256", "deadline_ns"} | set(context)
    if not isinstance(attempt, dict) or set(attempt) != attempt_required or \
       attempt.get("schema") != "private-route-launch-attempt.v1" or attempt.get("policy") != "D-22" or \
       attempt.get("sequence") != sequence or attempt.get("claim_number") != sequence or \
       attempt.get("executable") != executable or attempt.get("arguments") != args or \
       attempt.get("config_sha256") != expected.get("config_sha256") or \
       any(attempt.get(key) != value for key, value in context.items()) or \
       attempt.get("deadline_ns") != private.get("session_start_ns", -1) + 120_000_000_000:
        raise CandidateError("private-route-launch-attempt")
    owned_required = {"schema", "policy", "sequence", "claim_number", "pid", "uid", "start_token",
        "executable", "app_sha256", "module_sha256", "config_sha256", "fixture_sha256",
        "arguments", "launched_at_ns", "deadline_ns"} | set(context)
    if not isinstance(owned, dict) or set(owned) != owned_required or \
       owned.get("schema") != "private-route-owned-process.v1" or owned.get("policy") != "D-22" or \
       owned.get("sequence") != sequence or owned.get("claim_number") != sequence or \
       owned.get("pid") != pid or owned.get("uid") != uid or owned.get("start_token") != token or \
       owned.get("executable") != executable or owned.get("arguments") != args or \
       owned.get("app_sha256") != expected.get("app_sha256") or \
       owned.get("module_sha256") != expected.get("module_sha256") or \
       owned.get("config_sha256") != expected.get("config_sha256") or \
       owned.get("fixture_sha256") != expected.get("fixture_sha256") or \
       any(owned.get(key) != value for key, value in context.items()) or \
       owned.get("launched_at_ns") != private.get("session_start_ns") or \
       owned.get("deadline_ns") != attempt.get("deadline_ns"):
        raise CandidateError("private-route-owned-process")
    events = private.get("events")
    captures = private.get("capture_sha256")
    timestamps = private.get("capture_timestamps_ns")
    capture_windows = private.get("capture_window_ids")
    frame_receipts = private.get("capture_receipts")
    expected_edges = ["enter-down", "enter-up", "d-down", "d-up"]
    if not isinstance(events, list) or len(events) > 4 or \
       [event.get("edge") for event in events] != expected_edges[:len(events)] or \
       (not allow_incomplete and not private_route_event_releases_valid(events)) or \
       any(event.get("pid") != pid or event.get("start_token") != token
           for event in events) or not isinstance(captures, list) or len(captures) > 4 or \
       (not allow_incomplete and len(captures) != 4) or \
       not isinstance(timestamps, list) or len(timestamps) != len(captures) or \
       not isinstance(capture_windows, list) or len(capture_windows) != len(captures) or \
       not isinstance(frame_receipts, list) or len(frame_receipts) != len(captures):
        raise CandidateError("private-route-events-or-captures")
    if allow_incomplete and (len(captures) > 4 or capture_windows != [window] * len(captures)):
        raise CandidateError("private-route-events-or-captures")
    if not allow_incomplete and capture_windows != [window] * 4:
        raise CandidateError("private-route-events-or-captures")
    expected_release = {"enter-down": False, "enter-up": True, "d-down": False, "d-up": True}
    if any(event.get("released") is not expected_release[event["edge"]] for event in events):
        raise CandidateError("private-route-event-release-state")
    event_ns = [event.get("timestamp_ns") for event in events]
    minimum_timestamp = 0 if allow_incomplete else 1
    if any(not exact_integer(value, minimum=1) for value in event_ns) or \
       any(not exact_integer(value, minimum=minimum_timestamp) for value in timestamps) or \
       (not allow_incomplete and (not (timestamps[0] < event_ns[0] <= event_ns[1] < timestamps[1] <
            event_ns[2] < timestamps[2] < event_ns[3] < timestamps[3]) or \
       event_ns[1] - event_ns[0] > 1_000_000_000 or event_ns[3] - event_ns[2] > 1_000_000_000)):
        raise CandidateError("private-route-event-timing")
    for receipt in frame_receipts:
        if not isinstance(receipt, dict) or set(receipt) != {"owner_pid", "owner_start_token", "window_id",
                "on_screen", "same_retained_window", "fresh"} or receipt.get("owner_pid") != pid or \
           receipt.get("owner_start_token") != token or receipt.get("window_id") != window or \
           any(type(receipt.get(key)) is not bool for key in ("on_screen", "same_retained_window", "fresh")) or \
           (not allow_incomplete and (receipt.get("on_screen") is not True or \
           receipt.get("same_retained_window") is not True or receipt.get("fresh") is not True)):
            raise CandidateError("private-route-window-receipt")
    suffixes = ("baseline", "after-start", "right-held", "after-release")
    observations = []
    for index, suffix in enumerate(suffixes[:len(captures)]):
        raw = read_private_child(root, f"session-{sequence}-{suffix}.png", 16 * 1024 * 1024)
        if digest_bytes(raw) != captures[index]:
            raise CandidateError("private-route-capture-byte-join")
        observations.append(source_image_observation(raw))
    if not allow_incomplete and (observations[0]["title_white_pixels"] <= 0 or observations[1]["title_white_pixels"] * 2 >= observations[0]["title_white_pixels"] or \
       observations[1]["marker_column"] != 0 or observations[2]["marker_column"] != 0 or \
       not 1 <= observations[3]["marker_column"] <= 39):
        raise CandidateError("private-route-fixture-progress")
    if public.get("capture_sha256") != hashlib.sha256("".join(captures).encode()).hexdigest() or \
       public.get("event_edges") != [event.get("edge") for event in events] or \
       (not allow_incomplete and (public.get("marker_start") != 0 or \
       public.get("marker_end") != observations[3]["marker_column"] or \
       public.get("title_removed") is not True or public.get("event_edges") != expected_edges or \
       public.get("released") is not True)):
        raise CandidateError("private-route-public-projection")
    return "no-go" if allow_incomplete else "session-pass"


def private_route_event_releases_valid(events: list) -> bool:
    """A down edge stays held; its matching up edge proves release."""
    expected = (("enter-down", False), ("enter-up", True), ("d-down", False), ("d-up", True))
    return isinstance(events, list) and len(events) == len(expected) and all(
        isinstance(event, dict) and event.get("edge") == edge and event.get("released") is released
        for event, (edge, released) in zip(events, expected))


def validate_private_stage_failure(value: object, sequence: int, *, allow_synthetic: bool = False) -> bool:
    fields = {"schema", "provenance", "sequence", "claim_observation", "completed_stage", "failed_stage",
        "failed_operation", "error_code", "errno", "output_state", "launch_state", "ownership_state",
        "terminal_state", "cleanup_state", "secondary_diagnostics", "synthetic", "acceptance_eligible"}
    stages = ["session_started", "claim_observed", "claim_consumed", "launch_preparation",
        "launch_attempt_persist", "launch_invoked", "ownership_persist", "session_complete",
        "failure_report", "controller_report"]
    expected_provenance = "offline-synthetic" if allow_synthetic else "audited-native"
    return isinstance(value, dict) and set(value) == fields and \
        value.get("schema") == "child-stage-failure.v1" and value.get("provenance") == expected_provenance and \
        value.get("sequence") == sequence and value.get("synthetic") is allow_synthetic and \
        value.get("acceptance_eligible") is False and value.get("claim_observation") in {"not_observed", "consumed", "unknown"} and \
        value.get("completed_stage") in stages and value.get("failed_stage") in stages and \
        stages.index(value["completed_stage"]) < stages.index(value["failed_stage"]) and \
        value.get("launch_state") in {"unknown", "not_invoked", "invoked", "started"} and \
        value.get("ownership_state") in {"unknown", "confirmed"} and \
        value.get("terminal_state") in {"unknown", "terminated"} and \
        value.get("cleanup_state") in {"unknown", "not_needed", "confirmed"} and \
        isinstance(value.get("secondary_diagnostics"), list) and len(value["secondary_diagnostics"]) <= 8


def validate_private_route_diagnostic_failure(value: object, sequence: int, *,
                                              allow_synthetic: bool = False) -> bool:
    fields = {"schema", "provenance", "sequence", "stage", "status", "launch_state",
              "app_child_identity", "app_child_activity", "app_child_cleanup", "synthetic",
              "acceptance_eligible"}
    stages = {"request-read", "request-decode", "authorization", "path-reservation-source",
              "prior-audit", "capability-preflight", "session-execution", "receipt-versioning",
              "receipt-persistence"}
    if not isinstance(value, dict) or set(value) != fields or \
       value.get("schema") != "private-route-diagnostic-failure.v1" or \
       value.get("provenance") != ("offline-synthetic" if allow_synthetic else "audited-native") or \
       not exact_integer(value.get("sequence"), minimum=1, maximum=2) or \
       value.get("sequence") != sequence or value.get("stage") not in stages or \
       not isinstance(value.get("status"), str) or \
       not re.fullmatch(r"[a-z0-9_-]{1,64}", value["status"]) or \
       type(value.get("synthetic")) is not bool or value["synthetic"] is not allow_synthetic or \
       value.get("acceptance_eligible") is not False or \
       any(value.get(field) != "unknown" for field in
           ("app_child_identity", "app_child_activity", "app_child_cleanup")):
        return False
    prelaunch = value["stage"] in {"request-read", "request-decode", "authorization",
        "path-reservation-source", "prior-audit", "capability-preflight"}
    return value.get("launch_state") == ("not_invoked" if prelaunch else "unknown")


def audit_private_deadline_disposition(value: object, *, sequence: int,
                                      synthetic: bool | None = None,
                                      request_sha256: str | None = None,
                                      source_sha256: str | None = None) -> dict:
    """Validate the private owned-lifecycle disposition; this can only establish no-go."""
    fields = {"schema", "sequence", "request_sha256", "source_sha256", "pid", "uid",
              "start_token", "executable_sha256", "window_id", "launched_at_ns",
              "work_deadline_ns", "session_deadline_ns", "trigger", "cleanup_started_ns",
              "release_edges", "normal_close", "terminal", "trace_index_sha256",
              "synthetic", "acceptance_eligible"}
    if not isinstance(value, dict) or set(value) != fields or \
       value.get("schema") != "private-owned-lifecycle-deadline.v1" or \
       not exact_integer(value.get("sequence"), minimum=1, maximum=2) or value["sequence"] != sequence or \
       type(value.get("synthetic")) is not bool or (synthetic is not None and value["synthetic"] != synthetic) or \
       value.get("acceptance_eligible") is not False or \
       value.get("trigger") not in {"work-complete", "operation-deadline", "key-deadline", "session-deadline"}:
        raise CandidateError("private-deadline-schema-or-disposition")
    for key in ("request_sha256", "source_sha256", "executable_sha256"):
        if not isinstance(value.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", value[key]):
            raise CandidateError("private-deadline-binding:" + key)
    if request_sha256 is not None and value["request_sha256"] != request_sha256 or \
       source_sha256 is not None and value["source_sha256"] != source_sha256:
        raise CandidateError("private-deadline-request-source-join")
    for key in ("pid", "uid", "start_token", "launched_at_ns", "work_deadline_ns", "session_deadline_ns"):
        if not exact_integer(value.get(key), minimum=1):
            raise CandidateError("private-deadline-identity-or-clock:" + key)
    if value.get("window_id") is not None and not exact_integer(value["window_id"], minimum=1):
        raise CandidateError("private-deadline-identity-or-clock:window_id")
    if value.get("trace_index_sha256") is not None and (not isinstance(value["trace_index_sha256"], str) or
            not re.fullmatch(r"[0-9a-f]{64}", value["trace_index_sha256"])):
        raise CandidateError("private-deadline-trace-index")
    if value["work_deadline_ns"] > value["session_deadline_ns"] or \
       (value.get("cleanup_started_ns") is not None and not exact_integer(value["cleanup_started_ns"], minimum=1)):
        raise CandidateError("private-deadline-clock-order")
    edges = value.get("release_edges")
    if not isinstance(edges, list) or len(edges) > 4:
        raise CandidateError("private-deadline-release-shape")
    for edge in edges:
        if not isinstance(edge, dict) or set(edge) != {"code", "due_ns", "attempted_ns", "released", "identity_validated"} or \
           edge.get("code") not in {"enter", "d"} or \
           any(item is not None and not exact_integer(item, minimum=1) for item in (edge.get("due_ns"), edge.get("attempted_ns"))) or \
           any(item is not None and type(item) is not bool for item in (edge.get("released"), edge.get("identity_validated"))):
            raise CandidateError("private-deadline-release-entry")
    if len({edge["code"] for edge in edges}) != len(edges):
        raise CandidateError("private-deadline-duplicate-release")
    close = value.get("normal_close")
    if not isinstance(close, dict) or set(close) != {"attempted_ns", "returned", "identity_validated"} or \
       (close["attempted_ns"] is not None and not exact_integer(close["attempted_ns"], minimum=1)) or \
       any(item is not None and type(item) is not bool for item in (close["returned"], close["identity_validated"])):
        raise CandidateError("private-deadline-close-shape")
    terminal = value.get("terminal")
    if not isinstance(terminal, dict) or set(terminal) != {"observed_ns", "reason", "status", "wait_reaped", "cleanup_confirmed"} or \
       (terminal["observed_ns"] is not None and not exact_integer(terminal["observed_ns"], minimum=1)) or \
       (terminal["reason"] is not None and terminal["reason"] not in {"exit", "signal", "unknown"}) or \
       (terminal["status"] is not None and not exact_integer(terminal["status"], minimum=-255, maximum=255)) or \
       any(item is not None and type(item) is not bool for item in (terminal["wait_reaped"], terminal["cleanup_confirmed"])):
        raise CandidateError("private-deadline-terminal-shape")
    cleanup_start, close_at, terminal_at = (value.get("cleanup_started_ns"), close["attempted_ns"], terminal["observed_ns"])
    release_times = [edge["attempted_ns"] for edge in edges if edge["attempted_ns"] is not None]
    if close_at is not None and ((cleanup_start is not None and close_at < cleanup_start) or
                                 any(item > close_at for item in release_times)) or \
       terminal_at is not None and ((cleanup_start is not None and terminal_at < cleanup_start) or
                                    (close_at is not None and terminal_at < close_at) or
                                    any(item > terminal_at for item in release_times)):
        raise CandidateError("private-deadline-monotonic-order")
    if close["returned"] is True and (close_at is None or close["identity_validated"] is not True):
        raise CandidateError("private-deadline-close-return-without-identity")
    if (terminal["reason"] == "exit" and terminal["status"] is None) or \
       (terminal["wait_reaped"] is True and terminal_at is None) or \
       (terminal["cleanup_confirmed"] is True and terminal["wait_reaped"] is not True):
        raise CandidateError("private-deadline-terminal-contradiction")
    launched = value["launched_at_ns"]
    ordered_times = [value.get("cleanup_started_ns"), close_at, terminal_at, *release_times]
    ordered_times.extend(edge["due_ns"] for edge in edges if edge["due_ns"] is not None)
    if value["session_deadline_ns"] < launched or \
       (value["work_deadline_ns"] < launched) or any(item < launched for item in ordered_times if item is not None):
        raise CandidateError("private-deadline-before-launch")
    if any(edge["attempted_ns"] is not None and edge["due_ns"] is not None and
           edge["attempted_ns"] > edge["due_ns"] for edge in edges):
        raise CandidateError("private-deadline-release-after-due")
    release_edges_complete = all(
        exact_integer(edge["due_ns"], minimum=1) and
        exact_integer(edge["attempted_ns"], minimum=1) and
        edge["released"] is True and edge["identity_validated"] is True and
        edge["attempted_ns"] <= edge["due_ns"]
        for edge in edges)
    return {"outcome": "no-go", "acceptance_eligible": False,
            "synthetic": value["synthetic"], "cleanup_confirmed": terminal["cleanup_confirmed"] is True and
            terminal["wait_reaped"] is True and release_edges_complete}


def audit_private_trace_index(value: object, *, root: Path, sequence: int,
                              synthetic: bool, expected_sha256: str) -> dict:
    """Audit the sealed accepted subset; incomplete snapshots remain no-go."""
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise CandidateError("private-trace-index-digest")
    index_path = root / "native-diagnostics" / f"session-{sequence}-native-boundary-index.json"
    index_raw = read_private_child(root / "native-diagnostics", index_path.name, 256 * 1024)
    if digest_bytes(index_raw) != expected_sha256 or not isinstance(value, dict) or strict_json(index_raw) != value:
        raise CandidateError("private-trace-index-drift")
    fields = {"schema", "sequence", "records", "reserved_events", "call_count", "pending_at_seal",
        "failed", "complete", "sealed", "synthetic", "acceptance_eligible"}
    if set(value) != fields or value.get("schema") != "private-native-boundary-index.v1" or \
       value.get("sequence") != sequence or value.get("sealed") is not True or \
       value.get("synthetic") is not synthetic or value.get("acceptance_eligible") is not False:
        raise CandidateError("private-trace-index-schema-or-provenance")
    reserved, calls, pending, records = (value.get("reserved_events"), value.get("call_count"),
                                          value.get("pending_at_seal"), value.get("records"))
    if not exact_integer(reserved, minimum=0, maximum=320) or not exact_integer(calls, minimum=0, maximum=64) or \
       not exact_integer(pending, minimum=0, maximum=320) or type(value.get("failed")) is not bool or \
       type(value.get("complete")) is not bool or not isinstance(records, list) or len(records) > 320:
        raise CandidateError("private-trace-index-bounds")
    complete = value["failed"] is False and pending == 0 and len(records) == reserved
    if value["complete"] is not complete:
        raise CandidateError("private-trace-index-completeness-contradiction")
    if not complete and value["failed"] is False and pending == 0:
        raise CandidateError("private-trace-incomplete-without-pending-or-failure")
    stages = {"ownership-validation", "window-selection", "shareable-content", "screenshot-image",
        "screenshot-preparation", "window-snapshot", "normal-close", "child-finish",
        "blocking-start-contract", "content-filter-init", "stream-configuration-init", "stream-width-set",
        "stream-height-set", "capture-image-invocation", "capture-callback", "png-encoding", "pixel-extraction",
        "cleanup-dispatch"}
    phases = {"start-entered", "start-returned", "callback", "deadline", "entered", "returned", "skipped"}
    previous_index = previous_time = 0
    seen_blobs = set()
    calls_seen: dict[int, list[tuple[int, str]]] = {}
    for item in records:
        if not isinstance(item, dict) or set(item) != {"event_index", "blob", "sha256", "byte_count"}:
            raise CandidateError("private-trace-index-entry")
        event_index, blob = item["event_index"], item["blob"]
        if not exact_integer(event_index, minimum=1, maximum=reserved) or event_index <= previous_index or \
           blob != f".session-{sequence}-native-boundary-{event_index}.blob" or blob in seen_blobs or \
           not isinstance(item["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) or \
           not exact_integer(item["byte_count"], minimum=1, maximum=2048):
            raise CandidateError("private-trace-index-entry-binding")
        previous_index = event_index; seen_blobs.add(blob)
        raw = read_private_child(root / "native-diagnostics", blob, 2048)
        if len(raw) != item["byte_count"] or digest_bytes(raw) != item["sha256"]:
            raise CandidateError("private-trace-blob-digest")
        record = strict_json(raw)
        record_fields = {"schema", "sequence", "event_index", "call_index", "stage", "phase",
            "monotonic_timestamp_ns", "synthetic", "acceptance_eligible"}
        call_index = record.get("call_index") if isinstance(record, dict) else None
        timestamp = record.get("monotonic_timestamp_ns") if isinstance(record, dict) else None
        if not isinstance(record, dict) or set(record) != record_fields or \
           record.get("schema") != "private-native-boundary.v1" or record.get("sequence") != sequence or \
           record.get("event_index") != event_index or record.get("stage") not in stages or \
           record.get("phase") not in phases or record.get("synthetic") is not synthetic or \
           record.get("acceptance_eligible") is not False or \
           (call_index is not None and not exact_integer(call_index, minimum=1, maximum=64)) or \
           not exact_integer(timestamp, minimum=1) or timestamp < previous_time:
            raise CandidateError("private-trace-record-schema-or-order")
        previous_time = timestamp
        if call_index is not None:
            calls_seen.setdefault(call_index, []).append((timestamp, record["phase"]))
    for events in calls_seen.values():
        deadline_at = min((timestamp for timestamp, phase in events if phase == "deadline"), default=None)
        if deadline_at is not None and any(phase == "callback" and timestamp > deadline_at for timestamp, phase in events):
            raise CandidateError("private-trace-late-callback")
    return {"complete": complete, "accepted_records": len(records),
            "acceptance_eligible": False, "synthetic": synthetic}


def audit_private_deadline_identity(report: dict, private_session: dict, owned: dict) -> None:
    """Bind lifecycle chronology to the exact owned child, start identity and retained window."""
    for key in ("pid", "uid", "start_token", "window_id"):
        if report.get(key) != private_session.get(key):
            raise CandidateError("private-deadline-owned-identity-join:" + key)
    if report.get("launched_at_ns") != owned.get("launched_at_ns") or \
       report.get("pid") != owned.get("pid") or report.get("uid") != owned.get("uid") or \
       report.get("start_token") != owned.get("start_token") or \
       report.get("executable_sha256") != digest_bytes(str(owned.get("executable", "")).encode()):
        raise CandidateError("private-deadline-owned-process-join")


def audit_private_route_receipt(receipt: dict, *, private_root: Path | None = None) -> dict:
    """Strictly separate D-22 native receipts from legacy and synthetic evidence."""
    base_required = {"schema", "policy", "batch_id", "sequence", "install_manifest_sha256",
                "config_sha256", "reservation_sha256", "authority_sha256", "review_sha256",
                "readiness_sha256", "source_sha256", "portable_marker_sha256", "synthetic", "acceptance_eligible",
                "native_activity", "outcome", "blocker", "sessions", "private_sessions",
                "expected", "stage_failure"}
    schema = receipt.get("schema") if isinstance(receipt, dict) else None
    if schema == "genewhip-retroarch-private-route-receipt.v1":
        required = base_required
    elif schema == "genewhip-retroarch-private-route-receipt.v2":
        required = base_required | {"request_version", "request_sha256", "dispatch_clearance_sha256"}
    else:
        raise CandidateError("private-route-receipt-schema-or-provenance")
    if not isinstance(receipt, dict) or set(receipt) != required or \
       receipt.get("policy") != "D-22" or type(receipt.get("synthetic")) is not bool or \
       receipt.get("acceptance_eligible") is not False:
        raise CandidateError("private-route-receipt-schema-or-provenance")
    if not isinstance(receipt.get("batch_id"), str) or \
       not re.fullmatch(r"[a-f0-9]{32}", receipt["batch_id"]) or \
       not exact_integer(receipt.get("sequence"), minimum=1, maximum=2):
        raise CandidateError("private-route-identity")
    if schema.endswith(".v2"):
        if receipt.get("request_version") != "genewhip-private-route-request.v2" or private_root is None or \
           not isinstance(receipt.get("request_sha256"), str) or \
           not re.fullmatch(r"[0-9a-f]{64}", receipt["request_sha256"]) or \
           not isinstance(receipt.get("dispatch_clearance_sha256"), str) or \
           not re.fullmatch(r"[0-9a-f]{64}", receipt["dispatch_clearance_sha256"]):
            raise CandidateError("private-route-v2-request-binding")
        request_raw = read_private_child(private_root,
            f"request-{receipt.get('sequence')}.json", 256 * 1024)
        request = strict_json(request_raw)
        if digest_bytes(request_raw) != receipt["request_sha256"] or \
           not isinstance(request, dict) or request.get("schema") != receipt["request_version"] or \
           request.get("batch_id") != receipt["batch_id"] or \
           not exact_integer(request.get("sequence"), minimum=1, maximum=2) or \
           request.get("sequence") != receipt["sequence"] or \
           request.get("dispatch_clearance_sha256") != receipt["dispatch_clearance_sha256"] or \
           not isinstance(request.get("runtime_dispatch"), list) or len(request["runtime_dispatch"]) < 3:
            raise CandidateError("private-route-v2-request-or-dispatch-join")
    for key in ("install_manifest_sha256", "config_sha256", "reservation_sha256", "authority_sha256",
                "review_sha256", "readiness_sha256", "source_sha256", "portable_marker_sha256"):
        if not isinstance(receipt.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", receipt[key]):
            raise CandidateError("private-route-binding:" + key)
    if receipt.get("outcome") not in {"no-go", "session-pass", "pass"} or \
       not isinstance(receipt.get("native_activity"), dict) or \
       set(receipt["native_activity"]) != {"launches", "key_events", "captures", "permission_queries", "global_process_queries"}:
        raise CandidateError("private-route-disposition")
    if not isinstance(receipt.get("sessions"), list) or not isinstance(receipt.get("private_sessions"), list):
        raise CandidateError("private-route-session-shape")
    expected = receipt.get("expected")
    if not isinstance(expected, dict) or any(receipt.get(field) != expected.get(field) for field in
            ("install_manifest_sha256", "config_sha256", "reservation_sha256", "authority_sha256",
             "review_sha256", "readiness_sha256", "source_sha256", "portable_marker_sha256")):
        raise CandidateError("private-route-envelope-join")
    stage_failure = receipt.get("stage_failure")
    diagnostic_failure = isinstance(stage_failure, dict) and \
        stage_failure.get("schema") == "private-route-diagnostic-failure.v1"
    if stage_failure is not None:
        valid_failure = (validate_private_route_diagnostic_failure(stage_failure, receipt["sequence"],
            allow_synthetic=receipt["synthetic"]) if diagnostic_failure else
            validate_private_stage_failure(stage_failure, receipt["sequence"],
                allow_synthetic=receipt["synthetic"]))
        if not valid_failure:
            raise CandidateError("private-route-stage-failure")
        if diagnostic_failure and receipt.get("blocker") != \
           f"diagnostic-{stage_failure['stage']}:{stage_failure['status']}":
            raise CandidateError("private-route-diagnostic-blocker-join")
    activity = receipt["native_activity"]
    expected_permission_queries = 0 if receipt["synthetic"] else 1
    if diagnostic_failure:
        diagnostic_stage = stage_failure["stage"]
        if diagnostic_stage in {"request-read", "request-decode", "authorization",
                                "path-reservation-source", "prior-audit"}:
            expected_permission_queries = 0
        elif diagnostic_stage == "capability-preflight" and not receipt["synthetic"]:
            expected_permission_queries = None
    permission_valid = (activity.get("permission_queries") is None if expected_permission_queries is None else
        exact_integer(activity.get("permission_queries"), minimum=expected_permission_queries,
                      maximum=expected_permission_queries))
    if not exact_integer(activity.get("global_process_queries"), minimum=0, maximum=0) or not permission_valid:
        raise CandidateError("private-route-activity-permission-or-global-query")
    counters = {name: activity.get(name) for name in ("launches", "key_events", "captures")}
    if receipt["outcome"] in {"session-pass", "pass"}:
        if any(not exact_integer(counters[name], minimum=expected, maximum=expected)
               for name, expected in (("launches", 1), ("key_events", 4), ("captures", 4))):
            raise CandidateError("private-route-success-activity-counts")
    else:
        typed_failure = stage_failure is not None or any(
            isinstance(item, dict) and isinstance(item.get("failure"), str) and item["failure"]
            for item in receipt["private_sessions"])
        for name, value in counters.items():
            if value is None:
                if not typed_failure:
                    raise CandidateError("private-route-unknown-activity-without-failure")
            elif not exact_integer(value, minimum=0, maximum=1 if name == "launches" else 4):
                raise CandidateError("private-route-activity-count-range")
        if receipt["sessions"]:
            if counters["launches"] != 1:
                raise CandidateError("private-route-session-launch-count")
            private_session = receipt["private_sessions"][0] if receipt["private_sessions"] else None
            if not isinstance(private_session, dict):
                raise CandidateError("private-route-session-activity-join")
            for name, facts_name in (("key_events", "events"), ("captures", "capture_sha256")):
                value = counters[name]
                if value is not None and value != len(private_session.get(facts_name, [])):
                    raise CandidateError("private-route-session-activity-join")
        elif stage_failure is not None:
            launch_state = stage_failure.get("launch_state")
            if diagnostic_failure:
                if launch_state == "not_invoked" and any(value != 0 for value in counters.values()):
                    raise CandidateError("private-route-stage-activity-join")
                if launch_state == "unknown" and any(value is not None for value in counters.values()):
                    raise CandidateError("private-route-stage-activity-join")
            elif (launch_state == "not_invoked" and counters["launches"] != 0) or \
               (launch_state == "invoked" and counters["launches"] is not None) or \
               (launch_state == "started" and counters["launches"] not in {1, None}) or \
               (launch_state == "not_invoked" and
                (counters["key_events"] != 0 or counters["captures"] != 0)):
                raise CandidateError("private-route-stage-activity-join")
            if launch_state == "unknown" and any(value is not None for value in counters.values()):
                raise CandidateError("private-route-stage-activity-join")
            if launch_state == "invoked" and any(
                    counters[name] is not None for name in ("key_events", "captures")):
                raise CandidateError("private-route-stage-activity-join")
            if launch_state == "started":
                can_prove_no_session_events = stage_failure.get("failed_stage") == "ownership_persist"
                for name in ("key_events", "captures"):
                    value = counters[name]
                    if value is not None and not (can_prove_no_session_events and value == 0):
                        raise CandidateError("private-route-stage-activity-join")
        elif receipt.get("blocker") == "permission-unavailable":
            if any(not exact_integer(counters[name], minimum=0, maximum=0) for name in counters):
                raise CandidateError("private-route-prelaunch-activity-join")
        else:
            raise CandidateError("private-route-no-session-activity-without-proof")
    if not receipt.get("sessions") and receipt.get("outcome") in {"session-pass", "pass"}:
        raise CandidateError("private-route-empty-session-success")
    deadline_cleanup_confirmed: bool | None = None
    if receipt["sessions"]:
        if private_root is None or len(receipt["sessions"]) != 1 or len(receipt["private_sessions"]) != 1:
            raise CandidateError("private-route-native-audit-root-or-count")
        incomplete = receipt.get("outcome") == "no-go"
        trace_complete: bool | None = None
        disposition = receipt["private_sessions"][0].get("deadline_disposition")
        if disposition is not None:
            if private_root is None:
                raise CandidateError("private-deadline-report-root-missing")
            report_name = f"session-{receipt['sequence']}-lifecycle-deadline.json"
            report_raw = read_private_child(private_root, report_name, 16 * 1024)
            if strict_json(report_raw) != disposition:
                raise CandidateError("private-deadline-report-file-drift")
            request_raw = read_private_child(private_root, f"request-{receipt['sequence']}.json", 256 * 1024)
            deadline_audit = audit_private_deadline_disposition(disposition, sequence=receipt["sequence"],
                synthetic=receipt["synthetic"], request_sha256=digest_bytes(request_raw),
                source_sha256=receipt.get("source_sha256"))
            if not deadline_audit["cleanup_confirmed"] and receipt.get("outcome") in {"pass", "session-pass"}:
                raise CandidateError("private-deadline-unconfirmed-key-cleanup-cannot-pass")
            deadline_cleanup_confirmed = deadline_audit["cleanup_confirmed"]
            private_session = receipt["private_sessions"][0]
            owned_raw = read_private_child(private_root, f"session-{receipt['sequence']}-owned-process.json", 64 * 1024)
            owned = strict_json(owned_raw)
            audit_private_deadline_identity(disposition, private_session, owned)
            trace_sha = disposition.get("trace_index_sha256")
            if trace_sha is None:
                if receipt["synthetic"] is not True:
                    raise CandidateError("private-deadline-trace-index-missing")
            else:
                trace_path = private_root / "native-diagnostics" / f"session-{receipt['sequence']}-native-boundary-index.json"
                trace_value = strict_json(read_private_child(private_root / "native-diagnostics", trace_path.name, 256 * 1024))
                trace_audit = audit_private_trace_index(trace_value, root=private_root, sequence=receipt["sequence"],
                    synthetic=receipt["synthetic"], expected_sha256=trace_sha)
                trace_complete = trace_audit["complete"]
        audited_session = _audit_private_route_session(receipt["sessions"][0], receipt["private_sessions"][0],
                                     private_root, expected, receipt["sequence"], allow_incomplete=incomplete)
        if incomplete and audited_session != "no-go":
            raise CandidateError("private-route-incomplete-session-disposition")
        if trace_complete is False and receipt.get("outcome") != "no-go":
            raise CandidateError("private-route-incomplete-trace-cannot-pass")
    if receipt["synthetic"] and (receipt["acceptance_eligible"] or
                                  receipt["outcome"] not in {"no-go", "session-pass"}):
        raise CandidateError("synthetic-private-route-eligibility")
    return {"status": "interpreted", "outcome": receipt["outcome"],
            "acceptance_eligible": False, "synthetic": receipt["synthetic"],
            "deadline_cleanup_confirmed": deadline_cleanup_confirmed}


def audit_private_dispatch_hold_v2(receipt_raw: bytes, *, request_raw: bytes,
        controller_owner_raw: bytes, controller_process_raw: bytes,
        expected_controller_sha256: str, expected_synthetic: bool) -> dict:
    """Authenticate a typed pre-boundary no-go receipt against request and reaped helper."""
    receipt = strict_json(receipt_raw)
    request = strict_json(request_raw)
    owner = strict_json(controller_owner_raw)
    process_receipt = strict_json(controller_process_raw)
    receipt_fields = {"schema", "policy", "batch_id", "sequence", "request_sha256", "expected",
        "dispatch_clearance_sha256", "controller_pid", "controller_sha256", "native_calls",
        "native_call_spy_delta", "native_activity", "outcome", "blocker", "synthetic",
        "acceptance_eligible"}
    expected_fields = {"app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
        "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
        "authority_sha256", "review_sha256", "readiness_sha256", "portable_marker_sha256",
        "source_sha256", "readiness_path", "review_path"}
    request_fields = {"schema", "policy", "batch_id", "sequence", "first_audit_sha256",
        "private_root", "config", "app", "module", "fixture", "claim_root", "reservation_root",
        "reservation_owner", "reservation_token", "authority", "decision", "expected",
        "dispatch_clearance_path", "dispatch_clearance_sha256", "runtime_dispatch"}
    activity_fields = {"permission_queries", "launches", "key_events", "captures", "global_process_queries"}
    if not isinstance(receipt, dict) or set(receipt) != receipt_fields or \
       receipt.get("schema") != "private-native-dispatch-hold.v2" or receipt.get("policy") != "D-22" or \
       receipt.get("outcome") != "no-go" or receipt.get("acceptance_eligible") is not False or \
       type(receipt.get("synthetic")) is not bool or receipt.get("synthetic") is not expected_synthetic or \
       not isinstance(receipt.get("blocker"), str) or not receipt["blocker"]:
        raise CandidateError("dispatch-hold-v2-schema-or-disposition")
    batch_id, sequence = receipt.get("batch_id"), receipt.get("sequence")
    if not isinstance(batch_id, str) or not re.fullmatch(r"[a-f0-9]{32}", batch_id) or \
       not exact_integer(sequence, minimum=1, maximum=2):
        raise CandidateError("dispatch-hold-v2-identity")
    for key in ("request_sha256", "dispatch_clearance_sha256", "controller_sha256"):
        if not isinstance(receipt.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", receipt[key]):
            raise CandidateError("dispatch-hold-v2-binding:" + key)
    permission_queries = 0 if expected_synthetic else 1
    if not isinstance(expected_controller_sha256, str) or \
       not re.fullmatch(r"[0-9a-f]{64}", expected_controller_sha256) or \
       receipt["controller_sha256"] != expected_controller_sha256 or \
       not exact_integer(receipt.get("controller_pid"), minimum=1, maximum=(1 << 31) - 1) or \
       not exact_integer(receipt.get("native_calls"), minimum=0, maximum=0) or \
       not exact_integer(receipt.get("native_call_spy_delta"), minimum=permission_queries,
                         maximum=permission_queries):
        raise CandidateError("dispatch-hold-v2-controller-or-native-call-join")
    activity = receipt.get("native_activity")
    if not isinstance(activity, dict) or set(activity) != activity_fields or any(
            not exact_integer(activity.get(key), minimum=permission_queries if key == "permission_queries" else 0,
                              maximum=permission_queries if key == "permission_queries" else 0)
            for key in activity_fields):
        raise CandidateError("dispatch-hold-v2-native-activity")
    expected = receipt.get("expected")
    if not isinstance(expected, dict) or set(expected) != expected_fields:
        raise CandidateError("dispatch-hold-v2-expected-schema")
    for key in expected_fields - {"readiness_path", "review_path"}:
        if not isinstance(expected.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", expected[key]):
            raise CandidateError("dispatch-hold-v2-expected-binding:" + key)
    for key in ("readiness_path", "review_path"):
        value = expected.get(key)
        if not isinstance(value, str) or not value or Path(value).is_absolute() or \
           ".." in Path(value).parts or "\\" in value:
            raise CandidateError("dispatch-hold-v2-expected-path:" + key)
    if not isinstance(request, dict):
        raise CandidateError("dispatch-hold-v2-request-schema-or-join")
    authority, decision = request.get("authority"), request.get("decision")
    if set(request) != request_fields or \
       request.get("schema") != "genewhip-private-route-request.v2" or request.get("policy") != "D-22" or \
       request.get("batch_id") != batch_id or request.get("sequence") != sequence or \
       request.get("expected") != expected or request.get("dispatch_clearance_sha256") != \
       receipt["dispatch_clearance_sha256"] or \
       request.get("runtime_dispatch") != ["prelaunch", "runtime", "action-refresh"] or \
       request.get("reservation_owner") != batch_id or not isinstance(request.get("reservation_token"), str) or \
       not re.fullmatch(r"[a-f0-9]{32}", request["reservation_token"]) or \
       not isinstance(authority, dict) or authority.get("schema") != "genewhip-phase9-private-route-authority.v1" or \
       authority.get("decision") != "D-22" or not isinstance(decision, dict) or \
       decision != authority | expected:
        raise CandidateError("dispatch-hold-v2-request-schema-or-join")
    if digest_bytes(request_raw) != receipt["request_sha256"]:
        raise CandidateError("dispatch-hold-v2-request-bytes")
    if not isinstance(owner, dict) or set(owner) != {"pid", "pgid", "status", "process_group_cleanup"} or \
       not exact_integer(owner.get("pid"), minimum=1, maximum=(1 << 31) - 1) or \
       owner.get("pid") != receipt["controller_pid"] or owner.get("pgid") != receipt["controller_pid"] or \
       owner.get("status") != "started" or owner.get("process_group_cleanup") != "pending" or \
       not isinstance(process_receipt, dict) or set(process_receipt) != {"processes"} or \
       not isinstance(process_receipt.get("processes"), list) or len(process_receipt["processes"]) != 1:
        raise CandidateError("dispatch-hold-v2-controller-owner")
    process = process_receipt["processes"][0]
    if not isinstance(process, dict) or \
       not exact_integer(process.get("pid"), minimum=1, maximum=(1 << 31) - 1) or \
       not exact_integer(process.get("pgid"), minimum=1, maximum=(1 << 31) - 1) or \
       process.get("pid") != receipt["controller_pid"] or process.get("pgid") != receipt["controller_pid"] or \
       process.get("status") != "completed" or not exact_integer(process.get("returncode"), minimum=0, maximum=0) or \
       process.get("process_group_cleanup") != "confirmed" or \
       type(process.get("wall_seconds")) not in (float, int) or not 0 <= process["wall_seconds"] <= 60:
        raise CandidateError("dispatch-hold-v2-controller-process")
    return {"schema": receipt["schema"], "batch_id": batch_id, "sequence": sequence,
        "request_sha256": receipt["request_sha256"], "controller_sha256": receipt["controller_sha256"],
        "outcome": "no-go", "acceptance_eligible": False,
        "native_activity": "none" if permission_queries == 0 else "permission-preflight-only",
        "controller_reaped": True, "synthetic": expected_synthetic}


def audit_private_dispatch_hold_v1_09_38(receipt_raw: bytes, *, request_raw: bytes,
        controller_owner_raw: bytes, controller_process_raw: bytes) -> dict[str, Any]:
    """Narrow compatibility adapter for the one immutable 09-38 unbound receipt."""
    batch_id = "9d331c39e1f1447980a3c48d869a456f"
    request_sha = "3ca45a9b89ae5401723f1a05720089b5516aa5603f9f48547a646d458c8dd0ce"
    receipt_sha = "4d0022b110526cd1fe1695d7f4d415e5edb378711543d7707f1ca09af70e2325"
    process_sha = "84def7a2bbdf6fd48be618606945aeffe980a5478266e454873cc863db8cf70f"
    receipt = strict_json(receipt_raw)
    request = strict_json(request_raw)
    owner = strict_json(controller_owner_raw)
    process_receipt = strict_json(controller_process_raw)
    if digest_bytes(receipt_raw) != receipt_sha or digest_bytes(request_raw) != request_sha or \
       digest_bytes(controller_process_raw) != process_sha:
        raise CandidateError("dispatch-hold-v1-09-38-immutable-bytes")
    receipt_fields = {"schema", "blocker", "outcome", "native_calls", "native_call_spy_delta",
                      "native_activity", "acceptance_eligible"}
    if not isinstance(receipt, dict) or set(receipt) != receipt_fields or receipt != {
            "schema": "private-native-dispatch-hold.v1", "blocker": "capture-dispatch-held",
            "outcome": "no-go", "native_calls": 0, "native_call_spy_delta": 0,
            "native_activity": {"permission_queries": 0, "launches": 0, "key_events": 0,
                "captures": 0, "global_process_queries": 0}, "acceptance_eligible": False}:
        raise CandidateError("dispatch-hold-v1-09-38-receipt")
    expected = request.get("expected") if isinstance(request, dict) else None
    if not isinstance(request, dict) or request.get("schema") != "genewhip-private-route-request.v2" or \
       request.get("policy") != "D-22" or request.get("batch_id") != batch_id or \
       request.get("sequence") != 1 or request.get("reservation_owner") != batch_id or \
       request.get("dispatch_clearance_path") != ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-37-CLEARANCE.json" or \
       request.get("dispatch_clearance_sha256") != "c5d30aae62a7d9c51547e7f497ccd1deb84a09a21ef1813856ceb3997035fb60" or \
       not isinstance(expected, dict) or expected.get("readiness_path") != ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-37-READINESS.json" or \
       expected.get("review_path") != ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-37-REVIEW.md" or \
       request.get("runtime_dispatch") != ["prelaunch", "runtime", "action-refresh"]:
        raise CandidateError("dispatch-hold-v1-09-38-request")
    authority, decision = request.get("authority"), request.get("decision")
    if not isinstance(authority, dict) or authority.get("schema") != "genewhip-phase9-private-route-authority.v1" or \
       authority.get("decision") != "D-22" or not isinstance(decision, dict) or decision != authority | expected or \
       not isinstance(request.get("reservation_token"), str) or \
       not re.fullmatch(r"[a-f0-9]{32}", request["reservation_token"]):
        raise CandidateError("dispatch-hold-v1-09-38-request-authority")
    if not isinstance(owner, dict) or set(owner) != {"pid", "pgid", "status", "process_group_cleanup"} or \
       not exact_integer(owner.get("pid"), minimum=1, maximum=(1 << 31) - 1) or \
       owner.get("pgid") != owner.get("pid") or owner.get("status") != "started" or \
       owner.get("process_group_cleanup") != "pending" or \
       not isinstance(process_receipt, dict) or set(process_receipt) != {"processes"} or \
       not isinstance(process_receipt.get("processes"), list) or len(process_receipt["processes"]) != 1:
        raise CandidateError("dispatch-hold-v1-09-38-owner")
    process = process_receipt["processes"][0]
    if not isinstance(process, dict) or process.get("pid") != owner["pid"] or \
       process.get("pgid") != owner["pid"] or process.get("status") != "completed" or \
       not exact_integer(process.get("returncode"), minimum=0, maximum=0) or \
       process.get("process_group_cleanup") != "confirmed" or \
       type(process.get("wall_seconds")) not in (int, float) or not 0 <= process["wall_seconds"] <= 60:
        raise CandidateError("dispatch-hold-v1-09-38-process")
    return {"schema": receipt["schema"], "batch_id": batch_id, "sequence": 1,
        "request_sha256": request_sha, "outcome": "no-go", "acceptance_eligible": False,
        "native_activity": "none", "controller_reaped": True, "synthetic": False}


def prepare_isolated_config() -> str:
    claim, _ = original_allowance()
    if claim["sessions_used"] != 0:
        raise CandidateError("original-allowance-used")
    root_fd = os.open(PRIVATE_ROOT, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                      getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(root_fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise CandidateError("private-directory-permissions")
        os.mkdir(RUN_ROOT.name, mode=0o700, dir_fd=root_fd)
        os.fsync(root_fd)
    finally:
        os.close(root_fd)
    for name in ("remaps", "autoconfig", "cache", "playlists", "recordings", "cheats",
                 "savefiles", "states", "system", "screenshots"):
        private_mkdir_once(name)
    config_path = RUN_ROOT / "retroarch.cfg"
    private_write_once(config_path.name, config_bytes())
    return digest_bytes(read_private_child(RUN_ROOT, config_path.name, 16 * 1024))


def validate_private_output_gate() -> None:
    """Prove the durable allowance root and every future O_EXCL output is clear preflight."""
    root_fd = os.open(RUN_ROOT, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                      getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(root_fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise CandidateError("private-directory-permissions")
        original_allowance()
        read_private_child(RUN_ROOT, "retroarch.cfg", 16 * 1024)
        required_dirs = ("remaps", "autoconfig", "cache", "playlists", "recordings", "cheats",
                         "savefiles", "states", "system", "screenshots")
        for name in required_dirs:
            dfd = os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                          getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), dir_fd=root_fd)
            try:
                dinfo = os.fstat(dfd)
                if not stat.S_ISDIR(dinfo.st_mode) or dinfo.st_uid != os.getuid() or stat.S_IMODE(dinfo.st_mode) != 0o700 or os.listdir(dfd):
                    raise CandidateError("private-output-directory-not-empty")
            finally:
                os.close(dfd)
        outputs = ["request.json", "controller-receipt.json"]
        outputs.extend(("controller-process.json", "controller-owner.json"))
        for name in ("core-options.cfg", "content-history.lpl"):
            try:
                os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise CandidateError("private-output-path-occupied")
        for session in (1, 2):
            outputs.extend((f"session-{session}-launch-attempt.json", f"session-{session}-owned-process.json"))
            outputs.append(f"session-{session}-launch-failure.json")
            outputs.append(f"session-{session}-stage-failure.json")
            outputs.extend(f"session-{session}-{suffix}.png" for suffix in
                           ("baseline", "after-start", "right-held", "after-release"))
        for name in outputs:
            try:
                os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise CandidateError("private-output-path-occupied")
    finally:
        os.close(root_fd)


def audit_private_output_inventory() -> tuple[str, list[str]]:
    allowed_dirs = {"remaps", "autoconfig", "cache", "playlists", "recordings", "cheats",
                    "savefiles", "states", "system", "screenshots"}
    allowed_files = {"retroarch.cfg", "request.json", "controller-receipt.json",
                     "core-options.cfg", "content-history.lpl", "controller-process.json", "controller-owner.json"}
    for sequence in (1, 2):
        allowed_files.add(f"session-{sequence}-launch-attempt.json")
        allowed_files.add(f"session-{sequence}-owned-process.json")
        allowed_files.add(f"session-{sequence}-launch-failure.json")
        allowed_files.add(f"session-{sequence}-stage-failure.json")
        allowed_files.update(f"session-{sequence}-{suffix}.png" for suffix in
                             ("baseline", "after-start", "right-held", "after-release"))
    root_fd = os.open(RUN_ROOT, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                      getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    errors: list[str] = []
    digest_rows: list[tuple[str, int, str]] = []
    total = 0
    try:
        root_stat = os.fstat(root_fd)
        if not stat.S_ISDIR(root_stat.st_mode) or root_stat.st_uid != os.getuid() or stat.S_IMODE(root_stat.st_mode) != 0o700:
            return "", ["private-directory-permissions"]
        for name in os.listdir(root_fd):
            info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                if name not in allowed_dirs or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    errors.append("private-output-unexpected-directory")
                    continue
                dfd = os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                              getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), dir_fd=root_fd)
                try:
                    for child_name in os.listdir(dfd):
                        child_info = os.stat(child_name, dir_fd=dfd, follow_symlinks=False)
                        if not stat.S_ISREG(child_info.st_mode) or child_info.st_nlink != 1 or child_info.st_uid != os.getuid() or \
                                stat.S_IMODE(child_info.st_mode) != 0o600 or child_info.st_size > 16 * 1024 * 1024:
                            errors.append("private-output-file-unsafe")
                            continue
                        total += child_info.st_size
                        if total > 64 * 1024 * 1024:
                            errors.append("private-output-total-size")
                            break
                        raw = read_private_child(RUN_ROOT / name, child_name, 16 * 1024 * 1024)
                        digest_rows.append((f"{name}/{child_name}", len(raw), digest_bytes(raw)))
                finally:
                    os.close(dfd)
            elif stat.S_ISREG(info.st_mode):
                if name not in allowed_files or info.st_nlink != 1 or info.st_uid != os.getuid() or \
                        stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 16 * 1024 * 1024:
                    errors.append("private-output-file-unsafe")
                    continue
                total += info.st_size
                if total > 64 * 1024 * 1024:
                    errors.append("private-output-total-size")
                    break
                raw = read_private_child(RUN_ROOT, name, 16 * 1024 * 1024)
                digest_rows.append((name, len(raw), digest_bytes(raw)))
            else:
                errors.append("private-output-special-file")
    finally:
        os.close(root_fd)
    digest_rows.sort()
    return digest_bytes(json.dumps(digest_rows, separators=(",", ":")).encode()), sorted(set(errors))


def validate_native_activity(activity: Any) -> list[str]:
    if not isinstance(activity, dict) or set(activity) != {"native_calls", "controller_invocations", "launches", "launch_attempts", "key_events", "captures", "permission_queries", "app_identity_queries"} or \
            any(type(v) is not int or v < 0 for k, v in activity.items() if k not in {"launches", "launch_attempts"}) or \
            any(v is not None and (type(v) is not int or v < 0) for k, v in activity.items() if k in {"launches", "launch_attempts"}):
        return ["activity-schema"]
    errors = []
    if activity["controller_invocations"] > 1 or activity["native_calls"] < activity["controller_invocations"] + activity["permission_queries"] + activity["app_identity_queries"]:
        errors.append("native-activity-accounting")
    if activity["launch_attempts"] is not None and activity["launch_attempts"] > 2 or \
            activity["launches"] is not None and activity["launch_attempts"] is not None and activity["launches"] > activity["launch_attempts"]:
        errors.append("launch-attempt-accounting")
    if activity["permission_queries"] == 0 and activity["native_calls"] != 0:
        errors.append("native-activity-accounting")
    return errors


def audit_controller_process(root: Path = RUN_ROOT, suffix: str = "") -> list[str]:
    try:
        owner = strict_json(read_private_child(root, f"controller-owner{suffix}.json", 16 * 1024))
        recorded = strict_json(read_private_child(root, f"controller-process{suffix}.json", 32 * 1024))
    except (CandidateError, OSError, json.JSONDecodeError):
        return ["controller-process-receipt-missing"]
    if not isinstance(owner, dict) or set(owner) != {"pid", "pgid", "status", "process_group_cleanup"} or \
            not numeric_record_valid(owner, "controller_owner") or \
            owner["pgid"] != owner["pid"] or \
            owner.get("status") != "started" or owner.get("process_group_cleanup") != "pending":
        return ["controller-owner-receipt-invalid"]
    if not isinstance(recorded, dict) or set(recorded) != {"processes"} or not isinstance(recorded["processes"], list) or len(recorded["processes"]) != 1:
        return ["controller-process-receipt-invalid"]
    process = recorded["processes"][0]
    if not isinstance(process, dict) or not numeric_record_valid(process, "controller_process") or \
            process.get("pid") != owner["pid"] or \
            process.get("pgid") != owner["pgid"] or process.get("status") != "completed" or \
            type(process.get("returncode")) is not int or \
            process.get("process_group_cleanup") != "confirmed" or type(process.get("wall_seconds")) not in (float, int) or \
            not 0 <= process["wall_seconds"] <= 300:
        return ["controller-terminal-or-cleanup-unconfirmed"]
    return []


def audit_launch_failure(root: Path, sequence: int) -> dict[str, Any]:
    failure = strict_json(read_private_child(root, f"session-{sequence}-launch-failure.json", 32 * 1024))
    required = {"schema", "sequence", "claim_number", "failure", "pid", "start_token", "executable",
                "cleanup_confirmed", "termination_reason", "termination_status"}
    if not isinstance(failure, dict) or set(failure) != required or failure.get("schema") != "child-launch-failure.v1" or \
            not numeric_record_valid(failure, "launch_failure") or failure["sequence"] != sequence or \
            failure["claim_number"] != sequence or \
            failure.get("executable") != APP.as_posix() or failure.get("failure") not in {
                "process-creation-failed", "child-identity-unconfirmed"} or type(failure.get("cleanup_confirmed")) is not bool:
        raise CandidateError("launch-failure-receipt-invalid")
    if failure["failure"] == "process-creation-failed" and (failure.get("pid") is not None or
            failure.get("start_token") is not None or failure.get("cleanup_confirmed") is not True or
            failure.get("termination_reason") is not None or failure.get("termination_status") is not None):
        raise CandidateError("launch-failure-creation-claim-mismatch")
    if failure["failure"] == "child-identity-unconfirmed" and (type(failure.get("pid")) is not int or failure["pid"] <= 0 or
            failure.get("termination_reason") not in {"exit", "uncaughtSignal", None}):
        raise CandidateError("launch-failure-identity-claim-mismatch")
    if (failure.get("termination_reason") is None) != (failure.get("termination_status") is None):
        raise CandidateError("launch-failure-terminal-status-mismatch")
    return failure


def audit_stage_failure(root: Path, sequence: int, name: str = "stage-failure.json") -> dict[str, Any]:
    """Validate a finite diagnostic record. It is deliberately never acceptance evidence."""
    failure = strict_json(read_private_child(root, name, 32 * 1024))
    fields = {"schema", "provenance", "sequence", "claim_observation", "completed_stage", "failed_stage",
              "failed_operation", "error_code", "errno", "output_state", "launch_state", "ownership_state",
              "terminal_state", "cleanup_state", "secondary_diagnostics", "synthetic", "acceptance_eligible"}
    stages = ["session_started", "claim_observed", "claim_consumed", "launch_preparation", "launch_attempt_persist", "launch_invoked",
              "ownership_persist", "session_complete", "failure_report", "controller_report"]
    operations = {"open_exclusive", "write", "file_sync", "file_close", "directory_sync", "directory_close",
                  "process_launch", "cleanup_observation", "claim_observation", "ownership_observation",
                  "launch_preparation"}
    errors = {"permission_denied": {13}, "already_exists": {17}, "file_too_large": {27},
              "interrupted": {4}, "invalid_operation": {22}, "io_error": {5}, "link_rejected": {40},
              "descriptor_limit": {23, 24}, "not_found": {2}, "memory_unavailable": {12},
              "storage_full": {28}, "read_only": {30}, "process_failed": set(),
              "claim_unavailable": set(), "claim_mismatch": set(), "launch_preparation_failed": set(),
              "identity_unconfirmed": set(), "unknown": set()}
    if not isinstance(failure, dict) or set(failure) != fields or failure.get("schema") != "child-stage-failure.v1":
        raise CandidateError("stage-failure-schema")
    if not isinstance(failure.get("provenance"), str) or failure.get("provenance") not in {"offline-synthetic", "native-diagnostic", "audited-native"} or \
            type(failure.get("synthetic")) is not bool or \
            failure["synthetic"] != (failure["provenance"] == "offline-synthetic") or \
            type(failure.get("acceptance_eligible")) is not bool or \
            failure["acceptance_eligible"] is not False:
        raise CandidateError("stage-failure-synthetic-promotion")
    if type(failure.get("sequence")) is not int or failure["sequence"] != sequence or \
            not isinstance(failure.get("claim_observation"), str) or \
            failure.get("claim_observation") not in {"not_observed", "consumed", "unknown"} or \
            not isinstance(failure.get("completed_stage"), str) or not isinstance(failure.get("failed_stage"), str) or \
            failure.get("completed_stage") not in stages or failure.get("failed_stage") not in stages or \
            stages.index(failure["completed_stage"]) >= stages.index(failure["failed_stage"]):
        raise CandidateError("stage-failure-order")
    completed = failure["completed_stage"]
    claim = failure["claim_observation"]
    if (completed in {"claim_consumed", "launch_attempt_persist", "launch_invoked", "ownership_persist",
                      "session_complete", "failure_report", "controller_report"} and claim != "consumed") or \
            (completed == "claim_observed" and claim not in {"unknown", "not_observed", "consumed"}) or \
            (failure["failed_stage"] == "claim_observed" and claim not in {"unknown", "not_observed"}):
        raise CandidateError("stage-failure-claim-consistency")
    if not isinstance(failure.get("failed_operation"), str) or failure.get("failed_operation") not in operations or \
            not isinstance(failure.get("error_code"), str) or failure.get("error_code") not in errors:
        raise CandidateError("stage-failure-enum")
    err = failure.get("errno")
    if err is not None and (type(err) is not int or err not in errors[failure["error_code"]]):
        raise CandidateError("stage-failure-errno")
    if failure.get("error_code") == "unknown" and err is not None:
        raise CandidateError("stage-failure-errno")
    if not isinstance(failure.get("output_state"), str) or failure.get("output_state") not in {"absent", "incomplete", "durable", "unknown"}:
        raise CandidateError("stage-failure-output")
    for key, allowed in (("launch_state", {"unknown", "not_invoked", "invoked", "started"}),
                         ("ownership_state", {"unknown", "confirmed"}),
                         ("terminal_state", {"unknown", "terminated"}),
                         ("cleanup_state", {"unknown", "not_needed", "confirmed"})):
        if not isinstance(failure.get(key), str) or failure.get(key) not in allowed:
            raise CandidateError("stage-failure-knowledge")
    if failure["launch_state"] == "not_invoked" and (failure["ownership_state"] != "unknown" or
            failure["terminal_state"] != "unknown" or failure["cleanup_state"] not in {"unknown", "not_needed"}) or \
            failure["ownership_state"] == "confirmed" and failure["launch_state"] != "started" or \
            failure["cleanup_state"] == "confirmed" and failure["terminal_state"] != "terminated":
        raise CandidateError("stage-failure-knowledge-contradiction")
    secondary = failure.get("secondary_diagnostics")
    if not isinstance(secondary, list) or len(secondary) > 8 or any(
            not isinstance(item, dict) or set(item) != {"operation", "error_code", "errno"} or
            not isinstance(item.get("operation"), str) or not isinstance(item.get("error_code"), str) or
            item.get("operation") not in operations or item.get("error_code") not in errors or
            (item.get("errno") is not None and (type(item.get("errno")) is not int or
             item["errno"] not in errors[item["error_code"]])) or
            (item.get("error_code") == "unknown" and item.get("errno") is not None)
            for item in secondary):
        raise CandidateError("stage-failure-secondary")
    return failure


def validate_stage_failure_sequence(failures: list[dict[str, Any]], successful_sessions: int,
                                   claims_used: int) -> list[str]:
    """Bind each diagnostic to the next session and prohibit later consumed claims."""
    if not failures:
        return []
    if len(failures) != 1:
        return ["multiple-stage-failure-receipts"]
    sequence = failures[0]["sequence"]
    errors = []
    if sequence != successful_sessions + 1:
        errors.append("stage-failure-session-sequence")
    if claims_used > sequence:
        errors.append("stage-failure-followed-by-consumed-claim")
    return errors


def audit_private_receipt() -> dict[str, Any]:
    raw = read_private_child(RUN_ROOT, "controller-receipt.json", 2 * 1024 * 1024)
    receipt = strict_json(raw)
    required = {"schema", "outcome", "blocker", "sessions", "private_sessions", "activity",
                "native_preflight", "acceptance_eligible", "focus", "settings_proof", "proof_strategy",
                "decision_sha256", "source_sha256", "review_sha256", "readiness_sha256", "expected"}
    if not isinstance(receipt, dict) or set(receipt) != required or receipt.get("schema") != "child-native-receipt.v1":
        raise CandidateError("native-receipt-schema")
    errors: list[str] = []
    decision = read_bounded(PHASE / "09-18-DECISION.json")
    readiness = read_bounded(READINESS19, limit=128 * 1024)
    review = read_bounded(REVIEW19, limit=128 * 1024)
    if receipt.get("decision_sha256") != digest_bytes(decision) or _decision_errors():
        errors.append("decision-source")
    if receipt.get("source_sha256") != source_digest():
        errors.append("source-stale")
    if receipt.get("review_sha256") != digest_bytes(review) or f"reviewed_source_sha256: {source_digest()}" not in review.decode("utf-8") or "REVIEW: PASS" not in review.decode("utf-8"):
        errors.append("review-source")
    if receipt.get("readiness_sha256") != digest_bytes(readiness):
        errors.append("readiness-source")
    expected = receipt.get("expected")
    if not isinstance(expected, dict) or set(expected) != {"app_sha256", "module_sha256", "fixture_sha256", "config_sha256", "source_sha256", "review_sha256"} or \
            expected.get("app_sha256") != PINNED_APP or expected.get("module_sha256") != PINNED_MODULE or \
            expected.get("fixture_sha256") != PINNED_ROM or expected.get("source_sha256") != receipt.get("source_sha256") or \
            expected.get("review_sha256") != receipt.get("review_sha256") or \
            not re.fullmatch(r"[0-9a-f]{64}", str(expected.get("config_sha256", ""))):
        errors.append("artifact-pin-join")
    activity = receipt.get("activity")
    errors.extend(validate_native_activity(activity))
    errors.extend(audit_controller_process())
    if not isinstance(activity, dict):
        activity = {}
    sessions, private_sessions = receipt.get("sessions"), receipt.get("private_sessions")
    audits: list[dict[str, Any]] = []
    if not isinstance(sessions, list) or not isinstance(private_sessions, list) or len(sessions) != len(private_sessions) or len(sessions) > 2:
        errors.append("session-pairing")
        sessions, private_sessions = [], []
    for sequence, (public, private) in enumerate(zip(sessions, private_sessions), 1):
        audits.append(audit_private_session(public, private, RUN_ROOT, sequence))
        if audits[-1]["status"] != "PASS":
            errors.extend(audits[-1]["errors"])
    failure_receipts: list[dict[str, Any]] = []
    stage_failure_receipts: list[dict[str, Any]] = []
    invalid_stage_failure = False
    for sequence in (1, 2):
        stage_path = RUN_ROOT / f"session-{sequence}-stage-failure.json"
        if stage_path.exists():
            if sequence != len(private_sessions) + 1:
                errors.append("stage-failure-session-sequence")
            if (RUN_ROOT / f"session-{sequence}-launch-failure.json").exists():
                errors.append("multiple-failure-receipts")
            try:
                stage_failure_receipts.append(audit_stage_failure(RUN_ROOT, sequence, stage_path.name))
            except (CandidateError, OSError, json.JSONDecodeError):
                errors.append("stage-failure-receipt-invalid")
                invalid_stage_failure = True
    try:
        claim, _ = original_allowance()
        if claim["sessions_used"] < len(private_sessions):
            errors.append("allowance-session-join")
        errors.extend(validate_stage_failure_sequence(stage_failure_receipts, len(private_sessions),
                                                      claim["sessions_used"]))
        for stage in stage_failure_receipts:
            if stage["claim_observation"] == "consumed" and stage["sequence"] > claim["sessions_used"] or \
                    stage["claim_observation"] == "not_observed" and stage["sequence"] <= claim["sessions_used"]:
                errors.append("stage-failure-claim-join")
        for sequence in range(len(private_sessions) + 1, claim["sessions_used"] + 1):
            stage_path = RUN_ROOT / f"session-{sequence}-stage-failure.json"
            launch_path = RUN_ROOT / f"session-{sequence}-launch-failure.json"
            try:
                if stage_path.exists() and launch_path.exists():
                    raise CandidateError("multiple-failure-receipts")
                if stage_path.exists():
                    continue
                else:
                    failure_receipts.append(audit_launch_failure(RUN_ROOT, sequence))
            except (CandidateError, OSError, json.JSONDecodeError):
                errors.append("launch-failure-receipt-invalid")
    except (CandidateError, OSError, json.JSONDecodeError):
        errors.append("allowance-unavailable")
    if invalid_stage_failure:
        errors.append("stage-failure-receipt-invalid")
    if stage_failure_receipts:
        failed = stage_failure_receipts[0]
        launch_state = failed["launch_state"]
        expected_attempts = (len(private_sessions) + 1 if launch_state in {"invoked", "started"} else
                             len(private_sessions) if launch_state == "not_invoked" else None)
        expected_launches = (len(private_sessions) + 1 if launch_state == "started" else
                             len(private_sessions) if launch_state == "not_invoked" else None)
        if activity.get("launch_attempts") != expected_attempts or activity.get("launches") != expected_launches:
            errors.append("stage-failure-activity-join")
    elif activity and (activity["launches"] != len(private_sessions) or activity["launch_attempts"] is None or
                     activity["launch_attempts"] < activity["launches"] or
                     activity["captures"] != len(private_sessions) * 4 or
                     activity["key_events"] != len(private_sessions) * 4):
        errors.append("activity-session-join")
    eligible = len(audits) == 2 and all(item["status"] == "PASS" for item in audits) and \
        receipt.get("outcome") == "pass" and receipt.get("acceptance_eligible") is True and \
        activity.get("launches") == 2 and activity.get("key_events") == 8 and activity.get("captures") == 8
    if receipt.get("acceptance_eligible") is not eligible:
        errors.append("acceptance-conjunction")
    if receipt.get("focus") != "unknown" or receipt.get("settings_proof") != "unknown" or \
            receipt.get("proof_strategy") != "controlled-config-observed-behavior":
        errors.append("unobserved-state-promotion")
    inventory_sha, inventory_errors = audit_private_output_inventory()
    errors.extend(inventory_errors)
    audit_sha = digest_bytes(json.dumps({"sessions": audits, "stage_failures": stage_failure_receipts,
                                        "private_inventory_sha256": inventory_sha},
                                        sort_keys=True, separators=(",", ":")).encode())
    return {"status": "PASS" if not errors else "FAIL", "eligible": eligible,
            "errors": sorted(set(errors)), "receipt_sha256": digest_bytes(raw),
            "audit_sha256": audit_sha, "private_inventory_sha256": inventory_sha,
            "native_calls": activity.get("native_calls", 0), "controller_invocations": activity.get("controller_invocations", 0),
            "launches": activity.get("launches", 0), "launch_attempts": activity.get("launch_attempts", 0),
            "key_events": activity.get("key_events", 0), "captures": activity.get("captures", 0),
            "session_durations_ms": [session.get("duration_ms") for session in sessions],
            "cleanup_status": "unknown" if stage_failure_receipts or any(not item.get("cleanup_confirmed") for item in failure_receipts) else
                "confirmed" if audits or failure_receipts else "not-needed",
            "sessions": audits, "stage_failures": stage_failure_receipts}


def result_record(*, blocker: str | None, audit: dict[str, Any] | None,
                  readiness_raw: bytes | None, native_allowed: bool = False) -> dict[str, Any]:
    counters = audit or {}
    try:
        claim, _ = original_allowance()
        used = claim["sessions_used"]
    except (CandidateError, OSError, json.JSONDecodeError):
        used = None
    sessions = counters.get("sessions", [])
    eligible = bool(counters.get("eligible", False))
    activity_known = audit is not None and audit.get("status") == "PASS"
    activity = {name: counters.get(name) if activity_known else None
                for name in ("native_calls", "controller_invocations", "launches", "launch_attempts", "key_events", "captures")}
    return {
        "schema": "genewhip-retroarch-child-result.v1", "outcome": "pass" if eligible else "no-go",
        "blocker": blocker if blocker is not None else (None if eligible else "audit-incomplete"),
        "native_allowed": native_allowed, "acceptance_eligible": eligible,
        **activity, "focus": "unknown", "app_terminal": "normal" if sessions and all(
            item.get("status") == "PASS" for item in sessions) else "unknown",
        "settings_proof": "unknown", "proof_strategy": "controlled-config-observed-behavior",
        "source_sha256": source_digest(), "review_sha256": digest_bytes(read_bounded(REVIEW19)) if REVIEW19.exists() else None,
        "proof_sha256": counters.get("audit_sha256"),
        "decision_sha256": digest_bytes(read_bounded(PHASE / "09-18-DECISION.json")),
        "sessions_used": used, "max_sessions": 2,
        "audit_sha256": counters.get("audit_sha256"),
        "readiness_sha256": digest_bytes(readiness_raw) if readiness_raw else None,
        "session_durations_ms": counters.get("session_durations_ms", []), "cleanup_status": counters.get("cleanup_status", "unknown"),
        "companion_status": "not-verified", "production_consumer": "not-run",
        "activity_status": "audited" if activity_known else "unknown",
    }


def verify_result_record() -> dict[str, Any]:
    raw = read_bounded(RESULT19)
    value = strict_json(raw)
    expected = {"schema", "outcome", "blocker", "native_allowed", "acceptance_eligible", "native_calls", "controller_invocations", "launches", "launch_attempts",
                "key_events", "captures", "focus", "app_terminal", "settings_proof", "proof_strategy",
                "source_sha256", "review_sha256", "proof_sha256", "decision_sha256", "sessions_used", "max_sessions",
                "audit_sha256", "readiness_sha256", "session_durations_ms", "cleanup_status", "companion_status",
                "production_consumer", "activity_status"}
    if not isinstance(value, dict) or set(value) != expected or value.get("schema") != "genewhip-retroarch-child-result.v1":
        raise CandidateError("result-schema")
    used = value.get("sessions_used")
    used_invalid = (type(used) is not int or not 0 <= used <= 2) and not (value.get("outcome") == "no-go" and used is None)
    durations = value.get("session_durations_ms")
    if value.get("outcome") not in {"pass", "no-go"} or type(value.get("acceptance_eligible")) is not bool or \
            used_invalid or not exact_integer(value.get("max_sessions"), minimum=1, maximum=2) or \
            value["max_sessions"] != 2 or not isinstance(durations, list) or \
            not numeric_array_valid(durations, "session_durations_ms") or \
            (used is not None and len(durations) > used) or (value.get("outcome") == "pass" and len(durations) != 2):
        raise CandidateError("result-disposition")
    if value["activity_status"] not in {"zero", "audited", "unknown"}:
        raise CandidateError("result-activity-status")
    for key in ("native_calls", "controller_invocations", "launches", "launch_attempts", "key_events", "captures"):
        counter = value.get(key)
        if value["activity_status"] == "unknown":
            if counter is not None:
                raise CandidateError("result-unknown-counters")
        elif type(counter) is not int or counter < 0 or (value["activity_status"] == "zero" and counter != 0):
            raise CandidateError("result-counters")
    if value["acceptance_eligible"] and (value["outcome"] != "pass" or value["production_consumer"] != "pass" or
                                         value["companion_status"] != "match" or value["launches"] != 2 or value["launch_attempts"] != 2 or
                                         value["key_events"] != 8 or value["captures"] != 8):
        raise CandidateError("result-acceptance-without-conjunction")
    if not value["acceptance_eligible"] and value["outcome"] == "pass":
        raise CandidateError("result-pass-without-eligibility")
    return value


def publish_current_result() -> dict[str, Any]:
    bundle = plan19_readiness_record()
    readiness_raw = bundle.get("raw") if isinstance(bundle, dict) else None
    audit = None
    blocker = None
    try:
        audit = audit_private_receipt()
        if audit["status"] != "PASS":
            blocker = ",".join(audit["errors"]) or "audit-incomplete"
    except (CandidateError, OSError, json.JSONDecodeError) as exc:
        blocker = str(exc)
    value = result_record(blocker=blocker, audit=audit, readiness_raw=readiness_raw,
                          native_allowed=not bundle.get("missing") and not _plan19_readiness_errors(bundle))
    write_planning_record(RESULT19, value)
    return value


def verify_desktop() -> None:
    spec = importlib.util.spec_from_file_location("retroarch_desktop_for_verify", ROOT / "scripts/evidence/retroarch_desktop.py")
    if spec is None or spec.loader is None:
        raise CandidateError("desktop-consumer-unavailable")
    consumer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(consumer)
    record = strict_json(read_bounded(ROOT / "evidence/phase9-retroarch-desktop.json", limit=256 * 1024))
    errors = consumer.validate_record(record)
    if errors:
        raise CandidateError("desktop-validation:" + ",".join(errors))


def verify_closeout() -> dict[str, Any]:
    value = verify_result_record()
    if value.get("source_sha256") != source_digest() or value.get("decision_sha256") != digest_bytes(read_bounded(PHASE / "09-18-DECISION.json")):
        raise CandidateError("closeout-source-or-decision-stale")
    return value


def assert_disposition() -> dict[str, Any]:
    value = verify_closeout()
    if not value["acceptance_eligible"] and value["outcome"] != "no-go":
        raise CandidateError("disposition-not-no-go")
    if value["acceptance_eligible"] and value["production_consumer"] != "pass":
        raise CandidateError("eligible-without-production-consumer")
    return value


def execute_native_once(controller_timeout: int, readiness_bundle: dict[str, Any]) -> int:
    if os.environ.get("GENEWHIP_PROCESS_CONTEXT") != "host-cleanup-v1":
        raise CandidateError("host-process-context-required")
    claim, claim_raw = original_allowance()
    readiness = readiness_bundle["record"]
    if claim["sessions_used"] != 0 or digest_bytes(claim_raw) != readiness["allowance_sha256"]:
        raise CandidateError("original-allowance-stale-or-used")
    if file_status(APP, PINNED_APP) != "match" or file_status(ROOT / MODULE_PATH, PINNED_MODULE) != "match":
        raise CandidateError("pinned-app-or-module-stale")
    if file_status(ROOT / "fixtures/independent-game-v2/game.bin", PINNED_ROM) != "match":
        raise CandidateError("pinned-fixture-stale")
    if file_status(CONTROLLER_BINARY, readiness["compiled_candidate_sha256"]) != "match":
        raise CandidateError("controller-binary-stale")
    config_raw = read_private_child(RUN_ROOT, "retroarch.cfg", 16 * 1024)
    config_sha = digest_bytes(config_raw)
    if config_raw != config_bytes() or config_sha != readiness["config_sha256"]:
        raise CandidateError("controlled-config-stale")
    validate_private_output_gate()
    decision_raw = read_bounded(PHASE / "09-18-DECISION.json")
    decision_record = strict_json(decision_raw)
    review_raw = read_bounded(REVIEW19, limit=128 * 1024)
    source_sha = source_digest()
    review_sha = digest_bytes(review_raw)
    expected = {"app_sha256": PINNED_APP, "module_sha256": PINNED_MODULE,
                "fixture_sha256": PINNED_ROM, "config_sha256": config_sha,
                "source_sha256": source_sha, "review_sha256": review_sha}
    decision = {"selection": "approve-reviewed-route", "direct_child_launch": True,
                "settings_proof_amendment": "controlled-config-observed-behavior", "max_sessions": 2,
                "session_limit_ms": 120000, "no_retries": True, "permission_changes_allowed": False,
                **expected}
    root = str(RUN_ROOT)
    request = {"schema": "child-native-request.v1", "private_root": root,
               "claim": str(PRIVATE_CLAIM), "config": str(RUN_ROOT / "retroarch.cfg"),
               "app": APP.as_posix(), "module": (ROOT / MODULE_PATH).as_posix(),
               "fixture": (ROOT / "fixtures/independent-game-v2/game.bin").as_posix(),
               "decision": decision, "expected": expected,
               "decision_sha256": digest_bytes(decision_raw), "source_sha256": source_sha,
               "review_sha256": review_sha, "readiness_sha256": digest_bytes(readiness_bundle["raw"])}
    request_path = private_write_once("request.json", (json.dumps(request, sort_keys=True, separators=(",", ":")) + "\n").encode())
    # One subprocess call only. Its internal native preflight and any admitted
    # sessions are inseparable; no permission/app query is made here.
    try:
        helper_spec = importlib.util.spec_from_file_location("genewhip_child_process_capture", ROOT / "scripts/evidence/phase5_process.py")
        if helper_spec is None or helper_spec.loader is None:
            raise CandidateError("host-process-recorder-unavailable")
        helper = importlib.util.module_from_spec(helper_spec)
        helper_spec.loader.exec_module(helper)
        command = [str(CONTROLLER_BINARY), "--native-once", "--request", str(request_path),
                   "--receipt", str(RUN_ROOT / "controller-receipt.json")]
        runs: list[dict[str, Any]] = []
        def record_controller_owner(receipt: dict[str, Any]) -> None:
            private_write_once("controller-owner.json", (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode())
        with helper.receipt_file(RUN_ROOT, Path("controller-process.json")) as process_receipt_stream:
            result = helper.run(command, cwd=ROOT, timeout=controller_timeout, cap=64 * 1024,
                                runs=runs, text=False, process_receipt_stream=process_receipt_stream,
                                ownership_callback=record_controller_owner)
    except CandidateError:
        raise
    except Exception as exc:
        raise CandidateError("native-controller-failed-with-receipt-no-retry") from exc
    if result.returncode != 0:
        # Preserve and audit the receipt even when the controller reports failure.
        try:
            audit = audit_private_receipt()
            publish_current_result()
            return 0 if audit["status"] == "PASS" else 1
        except (CandidateError, OSError, json.JSONDecodeError):
            raise CandidateError("native-controller-failed-receipt-preserved")
    audit = audit_private_receipt()
    if audit["status"] != "PASS":
        publish_current_result()
        raise CandidateError("native-receipt-audit:" + ",".join(audit["errors"]))
    if audit["eligible"]:
        integrate_desktop()
    else:
        value = result_record(blocker="native-preflight-or-session-no-go", audit=audit,
                              readiness_raw=readiness_bundle["raw"], native_allowed=True)
        write_planning_record(RESULT19, value)
    return 0


def integrate_desktop() -> dict[str, Any]:
    audit = audit_private_receipt()
    if audit["status"] != "PASS" or not audit["eligible"]:
        raise CandidateError("desktop-integration-requires-audited-acceptance")
    evidence_path = ROOT / "evidence/phase9-retroarch-desktop.json"
    raw = read_bounded(evidence_path, limit=256 * 1024)
    if digest_bytes(raw) != PINNED_PRODUCTION_EVIDENCE:
        raise CandidateError("desktop-evidence-source-changed")
    record = strict_json(raw)
    if record.get("private_proofs", {}).get("companion_report_sha256") != PINNED_COMPANION or \
            record.get("companion", {}).get("route_status") != "pass" or any(
                type(record.get("companion", {}).get(key)) is not int or record["companion"][key] <= 0
                for key in ("video_callbacks", "input_poll_callbacks", "input_state_callbacks", "audio_batch_callbacks", "stereo_audio_frames")):
        raise CandidateError("companion-mismatch")
    native_raw = read_private_child(RUN_ROOT, "controller-receipt.json", 2 * 1024 * 1024)
    native = strict_json(native_raw)
    global_audit = audit["audit_sha256"]
    sessions = []
    for session in native["sessions"]:
        sessions.append({key: session[key] for key in (
            "sequence", "provenance", "app_sha256", "module_sha256", "config_sha256", "fixture_sha256",
            "duration_ms", "title_removed", "marker_start", "marker_end", "event_edges", "released",
            "capture_sha256", "normal_exit_reason", "normal_exit_status", "wait_reaped",
            "same_window_owner", "same_window_identity") } | {"audit_sha256": global_audit})
    record["status"] = "pass"
    record["route_status"] = "pass"
    record["acceptance_route"] = "child-trial"
    record["child_trial"] = {
        "schema": "genewhip-retroarch-child-trial.v1", "status": "pass", "acceptance_eligible": True,
        "blocker": None, "provenance": "audited-native", "focus": "unknown",
        "source_sha256": source_digest(), "review_sha256": digest_bytes(read_bounded(REVIEW19)),
        "audit_sha256": global_audit, "companion_sha256": PINNED_COMPANION, "sessions": sessions,
    }
    spec = importlib.util.spec_from_file_location("retroarch_desktop_for_integration", ROOT / "scripts/evidence/retroarch_desktop.py")
    if spec is None or spec.loader is None:
        raise CandidateError("desktop-consumer-unavailable")
    consumer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(consumer)
    projected = consumer.public_projection(record)
    errors = consumer.require_pass(projected)
    if errors:
        raise CandidateError("desktop-require-pass:" + ",".join(errors))
    updated = (json.dumps(projected, indent=2, ensure_ascii=True, sort_keys=True) + "\n").encode()
    if len(updated) > 256 * 1024:
        raise CandidateError("desktop-output-size")
    directory = os.open(evidence_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                        getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    temp = f".{evidence_path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    try:
        existing = os.open(evidence_path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
        try:
            info = os.fstat(existing)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or digest_bytes(os.read(existing, 256 * 1024 + 1)) != PINNED_PRODUCTION_EVIDENCE:
                raise CandidateError("desktop-evidence-source-changed")
        finally:
            os.close(existing)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644, dir_fd=directory)
        try:
            view = memoryview(updated)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise CandidateError("desktop-evidence-write")
                view = view[count:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, evidence_path.name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temp, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.close(directory)
    result = result_record(blocker=None, audit=audit, readiness_raw=read_bounded(READINESS19, 128 * 1024), native_allowed=True)
    result.update({"outcome": "pass", "blocker": None, "acceptance_eligible": True,
                   "companion_status": "match", "production_consumer": "pass"})
    write_planning_record(RESULT19, result)
    return {"sha256": digest_bytes(updated), "audit_sha256": global_audit}


def assessment() -> dict[str, Any]:
    module = file_status(ROOT / MODULE_PATH, PINNED_MODULE)
    app_status = file_status(APP, PINNED_APP)
    fixture_paths = ("fixtures/independent-game-v2/game.bin", "fixtures/independent-game-v2/scenario.json",
                     "fixtures/independent-game-v2/src/game.s")
    fixture_pins = (PINNED_ROM, PINNED_SCENARIO, PINNED_FIXTURE_SOURCE)
    fixture_statuses = [file_status(ROOT / path, pin) for path, pin in zip(fixture_paths, fixture_pins)]
    fixture_status = "match" if all(x == "match" for x in fixture_statuses) else (
        "absent" if "absent" in fixture_statuses else "unavailable-or-mismatch")
    public_evidence = file_status(ROOT / "evidence/phase9-retroarch-desktop.json", PINNED_PRODUCTION_EVIDENCE)
    companion_status = "unknown"
    if public_evidence == "match":
        try:
            evidence = json.loads(read_bounded(ROOT / "evidence/phase9-retroarch-desktop.json", 8 * 1024 * 1024))
            companion_status = "match" if evidence.get("private_proofs", {}).get("companion_report_sha256") == PINNED_COMPANION else "mismatch"
        except (CandidateError, OSError, json.JSONDecodeError, AttributeError):
            companion_status = "unreadable"
    return {
        "native_allowed": False,
        "activity": {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0},
        "module_status": module,
        "app_status": app_status,
        "fixture_status": fixture_status,
        "companion_status": companion_status,
        "production_evidence_status": public_evidence,
        "settings_proof": "unknown",
        "proof_strategy": "controlled-config-observed-behavior-proposed",
        "historical_route": "09-15-and-09-17-direct-executable-rejected",
        "blockers": ["prospective-direct-child-decision-required", "effective-settings-unobserved",
                     "runtime-input-response-unobserved", "normal-app-exit-unobserved"],
    }


def audit_synthetic(value: dict[str, Any]) -> list[str]:
    positive = ("normal_exit", "start_seen", "right_moved", "effective_settings", "acceptance_eligible",
                "settings_proven", "native_allowed", "input_delivered", "capture_fresh")
    if value.get("provenance") == "offline-synthetic" and any(value.get(k) is True for k in positive):
        return ["synthetic-proof-promotion"]
    return []


def synthetic_projection(receipt_raw: bytes) -> dict[str, Any]:
    """Traverse the real desktop projection with a complete but ineligible fake receipt."""
    receipt = strict_json(receipt_raw)
    if receipt.get("provenance") != "offline-synthetic" or receipt.get("acceptance_eligible") is not False:
        raise CandidateError("synthetic-receipt-promotion")
    spec = importlib.util.spec_from_file_location("retroarch_desktop_for_child_contract", ROOT / "scripts/evidence/retroarch_desktop.py")
    if spec is None or spec.loader is None:
        raise CandidateError("desktop-consumer-unavailable")
    consumer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(consumer)
    public = strict_json(read_bounded(ROOT / "evidence/phase9-retroarch-desktop.json", limit=256 * 1024))
    public["status"] = "pass"
    public["route_status"] = "pass"
    public["acceptance_route"] = "child-trial"
    public["child_trial"] = {
        "schema": "genewhip-retroarch-child-trial.v1", "status": "diagnostic-incomplete",
        "acceptance_eligible": False, "blocker": "audit-incomplete", "provenance": "offline-synthetic",
        "focus": "unknown", "source_sha256": source_digest(),
        "review_sha256": digest_bytes(b"offline-synthetic-review"),
        "audit_sha256": digest_bytes(receipt_raw), "companion_sha256": PINNED_COMPANION, "sessions": [],
    }
    projected = consumer.public_projection(public)
    if consumer.require_pass(projected) != ["child-trial-not-pass"]:
        raise CandidateError("synthetic-proof-promotion")
    return projected


def public_candidate() -> dict[str, Any]:
    state = assessment()
    return {
        "schema": SCHEMA, "outcome": "decision-required", "blocker": "prospective-direct-child-decision-required",
        "native_allowed": False, "acceptance_eligible": False,
        "native_calls": 0, "launches": 0, "key_events": 0, "captures": 0,
        "focus": "unknown", "app_terminal": "not-observed",
        "module_status": state["module_status"], "app_status": state["app_status"],
        "fixture_status": state["fixture_status"], "companion_status": state["companion_status"],
        "production_evidence_status": state["production_evidence_status"],
        "settings_proof": "unknown", "proof_strategy": state["proof_strategy"],
        "source_sha256": source_digest(), "review_sha256": None, "proof_sha256": None,
    }


def validate_public(value: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if set(value) - PUBLIC_FIELDS:
        errors.append("private-field")
    if set(value) != PUBLIC_FIELDS or value.get("schema") != SCHEMA:
        errors.append("schema")
    for field in ("native_calls", "launches", "key_events", "captures"):
        if type(value.get(field)) is not int or value[field] != 0:
            errors.append("activity-counter")
            break
    if value.get("native_allowed") is not False or value.get("acceptance_eligible") is not False:
        errors.append("promotion")
    if value.get("settings_proof") != "unknown" or value.get("app_terminal") != "not-observed":
        errors.append("proof-promotion")
    for field in ("source_sha256", "review_sha256", "proof_sha256"):
        if value.get(field) is not None and not re.fullmatch(r"[0-9a-f]{64}", str(value[field])):
            errors.append("digest")
    return sorted(set(errors))


def readiness_record() -> dict[str, Any]:
    paths = {"readiness": PHASE / "09-18-READINESS.md", "review": PHASE / "09-18-REVIEW.md",
             "proof": PHASE / "09-18-OFFLINE-PROOF.json", "contract": PHASE / "09-18-CONTRACT-RESULT.json"}
    if any(not path.exists() for path in paths.values()):
        return {"missing": True}
    raw = {name: read_bounded(path) for name, path in paths.items()}
    readiness = raw["readiness"].decode("utf-8")
    review = raw["review"].decode("utf-8")
    proof = strict_json(raw["proof"])
    contract = strict_json(raw["contract"])
    def marker(name: str, source: str) -> str | None:
        match = re.search(rf"^{re.escape(name)}:\s*([0-9a-f]{{64}})\s*$", source, re.MULTILINE)
        return match.group(1) if match else None
    return {"readiness": readiness, "review": review, "proof": proof, "contract": contract,
            "source_sha256": source_digest(), "readiness_source_sha256": marker("candidate_source_sha256", readiness),
            "readiness_proof_sha256": marker("offline_proof_sha256", readiness),
            "readiness_binary_sha256": marker("compiled_candidate_sha256", readiness),
            "readiness_contract_sha256": marker("contract_test_sha256", readiness),
            "readiness_review_sha256": marker("review_sha256", readiness),
            "review_source_sha256": marker("candidate_source_sha256", review),
            "review_proof_sha256": marker("offline_proof_sha256", review),
            "review_binary_sha256": marker("compiled_candidate_sha256", review),
            "review_contract_sha256": marker("contract_test_sha256", review),
            "review_sha256": digest_bytes(raw["review"]), "proof_sha256": digest_bytes(raw["proof"]),
            "contract_sha256": digest_bytes(raw["contract"])}


def _readiness_errors(record: dict[str, Any]) -> list[str]:
    if record.get("missing"):
        return ["readiness-missing"]
    errors: list[str] = []
    proof, contract = record.get("proof", {}), record.get("contract", {})
    if record.get("readiness_source_sha256") != record.get("source_sha256") or proof.get("candidate_source_sha256") != record.get("source_sha256"):
        errors.append("stale-source")
    if record.get("readiness_proof_sha256") != record.get("proof_sha256"):
        errors.append("stale-proof")
    if record.get("readiness_review_sha256") != record.get("review_sha256"):
        errors.append("stale-review")
    if record.get("readiness_contract_sha256") != record.get("contract_sha256") or proof.get("contract_result_sha256") != record.get("contract_sha256"):
        errors.append("stale-contract")
    binary = proof.get("swift_binary_sha256")
    if not isinstance(binary, str) or not re.fullmatch(r"[0-9a-f]{64}", binary):
        errors.append("binary-digest")
    if record.get("readiness_binary_sha256") != binary or record.get("review_binary_sha256") != binary:
        errors.append("stale-binary")
    if record.get("review_source_sha256") != record.get("source_sha256") or record.get("review_proof_sha256") != record.get("proof_sha256") or record.get("review_contract_sha256") != record.get("contract_sha256"):
        errors.append("review-binding")
    if set(proof) != {"schema", "candidate_source_sha256", "swift_binary_sha256", "receipt_sha256", "public", "activity", "contract_result_sha256"} or proof.get("schema") != "child-offline-proof.v1":
        errors.append("proof-schema")
    if set(contract) != {"schema", "command", "status", "tests", "failures", "errors", "skipped", "native_calls", "launches", "key_events", "captures", "source_sha256"} or contract.get("schema") != "child-contract-result.v1":
        errors.append("contract-schema")
    if validate_public(proof.get("public", {})):
        errors.append("public-projection-invalid")
    if proof.get("public") != public_candidate():
        errors.append("public-projection-stale")
    if not re.fullmatch(r"[0-9a-f]{64}", str(proof.get("receipt_sha256", ""))) or not re.fullmatch(r"[0-9a-f]{64}", str(binary or "")):
        errors.append("proof-digest-invalid")
    activity = proof.get("activity", {})
    if not isinstance(activity, dict) or set(activity) != {"native_calls", "launches", "key_events", "captures"} or any(type(v) is not int or v != 0 for v in activity.values()):
        errors.append("proof-activity")
    current = assessment()
    if any(current.get(k) != "match" for k in ("module_status", "app_status", "fixture_status", "companion_status", "production_evidence_status")):
        errors.append("pinned-identity-not-match")
    if contract.get("schema") != "child-contract-result.v1" or contract.get("status") != "PASS" or contract.get("source_sha256") != record.get("source_sha256"):
        errors.append("contract-not-passing")
    if type(contract.get("tests")) is not int or contract.get("tests", 0) <= 0 or any(type(contract.get(k)) is not int or contract[k] != 0 for k in ("failures", "errors", "skipped")):
        errors.append("contract-counts")
    if any(type(contract.get(k)) is not int or contract[k] != 0 for k in ("native_calls", "launches", "key_events", "captures")):
        errors.append("contract-activity")
    if "REVIEW: PASS" not in record.get("review", "") or "native_allowed: false" not in record.get("review", ""):
        errors.append("review-not-passing-or-promoting")
    if "native_allowed: false" not in record.get("readiness", "") or "native activity: 0" not in record.get("readiness", ""):
        errors.append("readiness-promotes-or-activity")
    if "effective settings remain unknown" not in record.get("readiness", "").lower():
        errors.append("settings-claim")
    return sorted(set(errors))


def _decision_errors() -> list[str]:
    path = PHASE / "09-18-DECISION.json"
    if not path.exists():
        return ["decision-pending"]
    try:
        raw = read_bounded(path)
        decision = strict_json(raw)
        # D-19 is historical authority, not current source authorization. Verify
        # its immutable decision bundle by the identities recorded in that
        # decision; current Plan19 readiness binds the evolving source separately.
        history = {
            "readiness_sha256": read_bounded(PHASE / "09-18-READINESS.md"),
            "review_sha256": read_bounded(PHASE / "09-18-REVIEW.md"),
            "offline_proof_sha256": read_bounded(PHASE / "09-18-OFFLINE-PROOF.json"),
            "contract_sha256": read_bounded(PHASE / "09-18-CONTRACT-RESULT.json"),
        }
    except (OSError, CandidateError, json.JSONDecodeError, UnicodeDecodeError):
        return ["decision-invalid"]
    expected_keys = {"schema", "selection", "authority", "authority_sha256", "amendments", "identities",
                     "d18_allowance", "activity", "native_allowed", "acceptance_eligible"}
    if not isinstance(decision, dict) or set(decision) != expected_keys or decision.get("schema") != "genewhip-retroarch-child-decision.v1":
        return ["decision-schema"]
    expected_authority = {
        "user_authorization": "continue until end of milestone in gsd-autonomous do whatever it takes i authorize u be efficient",
        "user_decision_context": 'idk what u mean plz unblock urself lessons learned if u need to reconsider ur approach from scratch or figure out what is the core of the blocker either accept or reroute change idk how these "pinned modules" are getting lost',
        "user_preference": "Yeah, follow your recommendations.",
        "delegated_selection": "I am exercising delegated choice after the offline candidate passes review: select the narrow direct-child + isolated-config + observed Start/Right behavior route, and explicitly amend D-18's pre-key effective-settings proof criterion. Preserve same app/module/fixture and original two-session/120s/no-retry/no-permission-change limits. Do NOT run any native action in Plan 09-18. Finish candidate, tests, independent source-bound review, readiness and decision package; tell me when ready.",
    }
    authority_digest = digest_bytes(json.dumps(expected_authority, sort_keys=True, separators=(",", ":")).encode())
    if decision.get("selection") != "approve-reviewed-route" or decision.get("authority") != expected_authority or decision.get("authority_sha256") != authority_digest:
        return ["decision-authority"]
    identities = decision.get("identities", {})
    expected_ids = {"candidate_source_sha256": identities.get("candidate_source_sha256"),
                    "review_sha256": digest_bytes(history["review_sha256"]),
                    "readiness_sha256": digest_bytes(history["readiness_sha256"]),
                    "offline_proof_sha256": digest_bytes(history["offline_proof_sha256"]),
                    "compiled_candidate_sha256": identities.get("compiled_candidate_sha256"), "module_sha256": PINNED_MODULE,
                    "app_sha256": PINNED_APP, "fixture_sha256": PINNED_ROM}
    try:
        historical_proof = strict_json(history["offline_proof_sha256"])
        historical_contract = strict_json(history["contract_sha256"])
        historical_review = history["review_sha256"].decode("utf-8")
        historical_readiness = history["readiness_sha256"].decode("utf-8")
    except (CandidateError, json.JSONDecodeError, UnicodeDecodeError):
        return ["decision-history-invalid"]
    def historical_marker(name: str, body: str) -> str | None:
        match = re.search(rf"^{re.escape(name)}:\s*([0-9a-f]{{64}})\s*$", body, re.MULTILINE)
        return match.group(1) if match else None
    if decision.get("identities") != expected_ids or \
            historical_proof.get("candidate_source_sha256") != expected_ids["candidate_source_sha256"] or \
            historical_proof.get("swift_binary_sha256") != expected_ids["compiled_candidate_sha256"] or \
            historical_proof.get("contract_result_sha256") != digest_bytes(history["contract_sha256"]) or \
            historical_marker("candidate_source_sha256", historical_review) != expected_ids["candidate_source_sha256"] or \
            historical_marker("compiled_candidate_sha256", historical_review) != expected_ids["compiled_candidate_sha256"] or \
            historical_marker("candidate_source_sha256", historical_readiness) != expected_ids["candidate_source_sha256"]:
        return ["decision-stale-identities"]
    if decision.get("amendments") != {"direct_child_launch": True, "settings_proof": "controlled-config-observed-behavior"}:
        return ["decision-amendment"]
    if decision.get("d18_allowance") != {"max_sessions": 2, "session_limit_ms": 120000, "max_key_hold_ms": 1000,
                                         "no_retries": True, "second_session_only_after_first_pass": True,
                                         "permission_changes_allowed": False, "historical_return_cause_in_scope": False}:
        return ["decision-d18-scope"]
    if decision.get("activity") != {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0} or decision.get("native_allowed") is not False or decision.get("acceptance_eligible") is not False:
        return ["decision-promotes-or-activity"]
    return []


def _swift_contract(deadline: Deadline) -> tuple[str, str]:
    with tempfile.TemporaryDirectory(prefix="genewhip-child-offline-") as temp:
        build_dir = Path(temp)
        binary = build_dir / "child-harness"
        module_cache = build_dir / "module-cache"
        module_cache.mkdir(mode=0o700)
        compile_result = subprocess.run(["swiftc", "-O", "-module-cache-path", str(module_cache), str(HARNESS), "-o", str(binary)],
                                        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        timeout=deadline.remaining(), check=False)
        if compile_result.returncode:
            raise CandidateError("swift-compile-failed:" + compile_result.stderr.decode("utf-8", "replace")[-1000:])
        build_sha = digest_bytes(binary.read_bytes())
        request = build_dir / "request.json"
        receipt = build_dir / "receipt.json"
        scenarios = {
            "valid-synthetic": "offline-synthetic", "wrong-pid": "process-identity-mismatch",
            "missing-start": "process-identity-mismatch", "wrong-executable": "process-identity-mismatch",
            "signal-close": "abnormal-child-close", "nonzero-close": "abnormal-child-close",
            "edge-order": "event-edge-order-or-target", "release-failed": "unreleased-key",
            "wrong-window-owner": "window-or-capture-identity", "replaced-window": "window-or-capture-identity",
            "stale-capture": "window-or-capture-identity", "pid-reuse": "event-edge-order-or-target", "deadline": "abnormal-child-close",
            "deadline-cleanup": "child-cleanup-unconfirmed", "start-identity-cleanup-failed": "child-cleanup-unconfirmed",
            "permission-denied": "permission-unavailable", "second-after-failure": "second-session-prohibited",
            "bounded-capture-timeout": "session-deadline",
        }
        receipt_digests = []
        for index, (scenario, expected_blocker) in enumerate(scenarios.items()):
            deadline.remaining()
            request = build_dir / f"request-{index}.json"
            receipt = build_dir / f"receipt-{index}.json"
            request_data = (json.dumps({"schema": 1, "mode": "offline", "scope": "pid-window-v1",
                                       "route_selected": False, "review_bound": False,
                                       "settings_proof": "unknown", "synthetic": True,
                                       "scenario": scenario}, separators=(",", ":"))).encode()
            fd = os.open(request, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(request_data)
                stream.flush()
                os.fsync(stream.fileno())
            proc = subprocess.run([str(binary), "--offline-contract", "--request", str(request), "--receipt", str(receipt)],
                                  cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=deadline.remaining(), check=False)
            if proc.returncode or b"PASS child-receipt" not in proc.stdout:
                raise CandidateError("swift-offline-reducer-failed:" + proc.stderr.decode("utf-8", "replace")[-1000:])
            receipt_raw = read_bounded(receipt, private=True)
            receipt_obj = strict_json(receipt_raw)
            expected_activity = {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0}
            if receipt_obj.get("activity") != expected_activity or receipt_obj.get("acceptance_eligible") is not False or receipt_obj.get("blocker") != expected_blocker or receipt_obj.get("provenance") != "offline-synthetic":
                raise CandidateError("swift-receipt-invalid:" + scenario)
            projected = synthetic_projection(receipt_raw)
            if projected.get("acceptance_route") != "child-trial" or projected["child_trial"]["status"] != "diagnostic-incomplete":
                raise CandidateError("synthetic-desktop-projection-invalid:" + scenario)
            receipt_digests.append({"scenario": scenario, "receipt_sha256": digest_bytes(receipt_raw), "blocker": expected_blocker})
        receipt_sha = digest_bytes(json.dumps(receipt_digests, sort_keys=True, separators=(",", ":")).encode())
        return build_sha, receipt_sha


def offline_contract(timeout: int, output_dir: Path | None = None) -> int:
    deadline = Deadline(timeout)
    build_sha, proof_sha = _swift_contract(deadline)
    deadline.remaining()
    public = public_candidate()
    if validate_public(public):
        raise CandidateError("candidate-public-schema-invalid")
    if assessment()["native_allowed"] or audit_synthetic({"provenance": "offline-synthetic", "right_moved": True}) != ["synthetic-proof-promotion"]:
        raise CandidateError("offline-boundary-invalid")
    # This manifest contains only digests and synthetic disposition, never runtime identities.
    report = {"schema": "child-offline-proof.v1", "candidate_source_sha256": public["source_sha256"],
              "swift_binary_sha256": build_sha, "receipt_sha256": proof_sha, "public": public,
              "activity": {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0},
              "contract_result_sha256": None}
    if output_dir is not None:
        resolved = output_dir.resolve(strict=True)
        temp_root = Path(tempfile.gettempdir()).resolve()
        if resolved == temp_root or temp_root not in resolved.parents or not resolved.is_dir() or stat.S_IMODE(resolved.stat().st_mode) != 0o700:
            raise CandidateError("offline-output-directory")
        raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
        fd = os.open(resolved / "child-offline-proof.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            view = memoryview(raw)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise CandidateError("offline-output-write")
                view = view[count:]
            os.fsync(fd)
        finally:
            os.close(fd)
    else:
        write_planning_record(PHASE / "09-18-OFFLINE-PROOF.json", report)
    print("PASS child-offline-contract synthetic_chain=end-to-end native_calls=0 launches=0 key_events=0 captures=0")
    return 0


def verify_readiness() -> int:
    # Plan 09-19 carries a fresh, source-bound preflight disposition. The
    # historical D-18 readiness remains immutable and is verified through
    # _decision_errors(); do not compare its source digest to this later
    # controller revision.
    current = plan19_readiness_record()
    if not current.get("missing"):
        errors = _plan19_readiness_errors(current)
        if errors:
            raise CandidateError("plan19-readiness:" + ",".join(errors))
        record = current["record"]
        print(f"PASS plan19-readiness status={record['status']} native_allowed={str(record['native_allowed']).lower()} blocker={','.join(record['blockers']) or 'none'} activity=0")
        return 0
    record = readiness_record()
    errors = _readiness_errors(record)
    if errors:
        raise CandidateError("readiness:" + ",".join(errors))
    print("PASS child-readiness native_allowed=false activity=0")
    return 0


def plan19_readiness_record() -> dict[str, Any]:
    if not READINESS19.is_file() or READINESS19.is_symlink():
        return {"missing": True}
    raw = read_bounded(READINESS19, limit=128 * 1024)
    text = raw.decode("utf-8")
    blocks = re.findall(r"(?s)```json\n(.*?)\n```", text)
    if len(blocks) != 1:
        raise CandidateError("plan19-readiness-json-block")
    record = strict_json(blocks[0].encode())
    if not isinstance(record, dict):
        raise CandidateError("plan19-readiness-object")
    return {"raw": raw, "text": text, "record": record}


def _plan19_readiness_errors(bundle: dict[str, Any]) -> list[str]:
    if bundle.get("missing"):
        return ["plan19-readiness-missing"]
    record = bundle.get("record", {})
    required = {"schema", "status", "blockers", "decision_sha256", "source_sha256", "review_sha256",
                "compiled_candidate_sha256", "offline_contract_sha256", "module_sha256", "app_sha256",
                "fixture_sha256", "allowance_sha256", "config_sha256", "native_allowed", "activity"}
    if set(record) != required or record.get("schema") != "genewhip-retroarch-child-readiness.v1":
        return ["plan19-readiness-schema"]
    errors: list[str] = []
    if record.get("status") not in {"GO", "NO-GO"} or not isinstance(record.get("blockers"), list) or \
            any(not isinstance(x, str) or not re.fullmatch(r"[a-z0-9-]{1,80}", x) for x in record.get("blockers", [])):
        errors.append("plan19-readiness-disposition")
    for key in ("decision_sha256", "source_sha256", "review_sha256", "compiled_candidate_sha256",
                "offline_contract_sha256", "allowance_sha256", "config_sha256"):
        if not isinstance(record.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", record[key]):
            errors.append("plan19-readiness-digest")
    if record.get("module_sha256") != PINNED_MODULE or record.get("app_sha256") != PINNED_APP or record.get("fixture_sha256") != PINNED_ROM:
        errors.append("plan19-readiness-pin-mismatch")
    if file_status(CONTROLLER_BINARY, record.get("compiled_candidate_sha256", "")) != "match":
        errors.append("plan19-controller-binary-mismatch")
    try:
        config_raw = read_private_child(RUN_ROOT, "retroarch.cfg", 16 * 1024)
        if config_raw != config_bytes() or digest_bytes(config_raw) != record.get("config_sha256"):
            errors.append("plan19-config-mismatch")
    except (CandidateError, OSError):
        errors.append("plan19-config-unavailable")
    if record.get("decision_sha256") != digest_bytes(read_bounded(PHASE / "09-18-DECISION.json")) or _decision_errors():
        errors.append("plan19-decision-invalid")
    try:
        claim, claim_raw = original_allowance()
        if digest_bytes(claim_raw) != record.get("allowance_sha256") or claim["sessions_used"] != 0:
            errors.append("original-allowance-stale-or-used")
    except (CandidateError, OSError, json.JSONDecodeError):
        errors.append("original-allowance-unavailable")
    if record.get("source_sha256") != source_digest():
        errors.append("plan19-source-stale")
    if not REVIEW19.is_file() or REVIEW19.is_symlink():
        errors.append("plan19-review-missing")
    else:
        review_raw = read_bounded(REVIEW19, limit=128 * 1024)
        review = review_raw.decode("utf-8")
        if digest_bytes(review_raw) != record.get("review_sha256") or \
                f"reviewed_source_sha256: {record.get('source_sha256')}" not in review or \
                "REVIEW: PASS" not in review:
            errors.append("plan19-review-stale-or-failed")
    if record.get("status") == "GO":
        if record.get("blockers") or record.get("native_allowed") is not True or \
                record.get("activity") != {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0}:
            errors.append("plan19-go-inconsistent")
    elif record.get("native_allowed") is not False or not record.get("blockers") or \
            record.get("activity") != {"native_calls": 0, "launches": 0, "key_events": 0, "captures": 0}:
        errors.append("plan19-no-go-inconsistent")
    return sorted(set(errors))


def execute_approved(controller_timeout: int) -> int:
    if type(controller_timeout) is not int or not 1 <= controller_timeout <= 300:
        raise CandidateError("controller-timeout-range")
    bundle = plan19_readiness_record()
    errors = _plan19_readiness_errors(bundle)
    if errors or bundle.get("record", {}).get("status") != "GO":
        blocker = ",".join(errors or bundle["record"].get("blockers", ["readiness-no-go"]))
        try:
            current_used = original_allowance()[0]["sessions_used"]
        except (CandidateError, OSError, json.JSONDecodeError):
            current_used = None
            blocker = ",".join(filter(None, (blocker, "original-allowance-unavailable")))
        result = {
            "schema": "genewhip-retroarch-child-result.v1", "outcome": "no-go", "blocker": blocker,
            "native_allowed": False, "acceptance_eligible": False,
            "native_calls": 0, "controller_invocations": 0, "launches": 0, "launch_attempts": 0, "key_events": 0, "captures": 0,
            "focus": "unknown", "app_terminal": "not-observed",
            "settings_proof": "unknown", "proof_strategy": "controlled-config-observed-behavior",
            "source_sha256": source_digest(), "review_sha256": None,
            "proof_sha256": None, "decision_sha256": digest_bytes(read_bounded(PHASE / "09-18-DECISION.json")),
            "sessions_used": current_used, "max_sessions": 2,
            "audit_sha256": None, "readiness_sha256": digest_bytes(bundle["raw"]) if bundle.get("raw") else None,
            "session_durations_ms": [], "cleanup_status": "not-started", "companion_status": "not-verified",
            "production_consumer": "not-run",
            "activity_status": "zero",
        }
        write_planning_record(RESULT19, result)
        print(f"PASS child-execution-disposition status=NO-GO blocker={blocker} native_calls=0 launches=0 key_events=0 captures=0 permission_preflight=not-run")
        return 0
    try:
        return execute_native_once(controller_timeout, bundle)
    except (CandidateError, OSError, subprocess.TimeoutExpired) as exc:
        request_was_written = (RUN_ROOT / "request.json").exists()
        if request_was_written:
            result = result_record(blocker=str(exc), audit=None, readiness_raw=bundle.get("raw"), native_allowed=True)
            print(f"PASS child-execution-disposition status=NO-GO blocker={str(exc)} activity=unknown no_retry=true")
        else:
            try:
                used = original_allowance()[0]["sessions_used"]
            except (CandidateError, OSError, json.JSONDecodeError):
                used = None
            result = {
                "schema": "genewhip-retroarch-child-result.v1", "outcome": "no-go", "blocker": str(exc),
                "native_allowed": False, "acceptance_eligible": False,
                "native_calls": 0, "controller_invocations": 0, "launches": 0, "launch_attempts": 0, "key_events": 0, "captures": 0,
                "focus": "unknown", "app_terminal": "not-observed", "settings_proof": "unknown",
                "proof_strategy": "controlled-config-observed-behavior", "source_sha256": source_digest(),
                "review_sha256": digest_bytes(read_bounded(REVIEW19)) if REVIEW19.exists() else None,
                "proof_sha256": None, "decision_sha256": digest_bytes(read_bounded(PHASE / "09-18-DECISION.json")),
                "sessions_used": used, "max_sessions": 2, "audit_sha256": None,
                "readiness_sha256": digest_bytes(bundle["raw"]), "session_durations_ms": [],
                "cleanup_status": "not-started", "companion_status": "not-verified",
                "production_consumer": "not-run", "activity_status": "zero",
            }
            print(f"PASS child-execution-disposition status=NO-GO blocker={str(exc)} native_calls=0 launches=0 key_events=0 captures=0")
        write_planning_record(RESULT19, result)
        return 0


def cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--offline-contract", action="store_true")
    mode.add_argument("--verify-readiness", action="store_true")
    mode.add_argument("--verify-decision", action="store_true")
    mode.add_argument("--verify-plan19-readiness", action="store_true")
    mode.add_argument("--execute-approved", action="store_true")
    mode.add_argument("--audit-private", action="store_true")
    mode.add_argument("--publish-result", action="store_true")
    mode.add_argument("--integrate-desktop", action="store_true")
    mode.add_argument("--verify-closeout", action="store_true")
    mode.add_argument("--verify-desktop", action="store_true")
    mode.add_argument("--assert-disposition", action="store_true")
    mode.add_argument("--prepare-private-config", action="store_true")
    parser.add_argument("--timeout-seconds", type=int, default=60)
    parser.add_argument("--controller-timeout-seconds", type=int, default=300)
    parser.add_argument("--offline-output-dir", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.offline_contract:
            return offline_contract(args.timeout_seconds, args.offline_output_dir)
        if args.verify_readiness:
            return verify_readiness()
        if args.verify_decision:
            errors = _decision_errors()
            if errors:
                raise CandidateError("decision:" + ",".join(errors))
            print("PASS child-decision source-bound native_allowed=false activity=0")
            return 0
        if args.verify_plan19_readiness:
            bundle = plan19_readiness_record()
            errors = _plan19_readiness_errors(bundle)
            if errors:
                raise CandidateError("plan19-readiness:" + ",".join(errors))
            record = bundle["record"]
            print(f"PASS plan19-readiness status={record['status']} native_allowed={str(record['native_allowed']).lower()} blocker={','.join(record['blockers']) or 'none'}")
            return 0
        if args.execute_approved:
            return execute_approved(args.controller_timeout_seconds)
        if args.audit_private:
            audit = audit_private_receipt()
            if audit["status"] != "PASS":
                raise CandidateError("private-audit:" + ",".join(audit["errors"]))
            print(f"PASS child-private-audit eligible={str(audit['eligible']).lower()} native_calls={audit['native_calls']} launches={audit['launches']} key_events={audit['key_events']} captures={audit['captures']} audit_sha256={audit['audit_sha256']}")
            return 0
        if args.publish_result:
            result = publish_current_result()
            print(f"PASS child-result-publication outcome={result['outcome']} eligible={str(result['acceptance_eligible']).lower()} native_calls={result['native_calls']} launches={result['launches']} key_events={result['key_events']} captures={result['captures']}")
            return 0
        if args.integrate_desktop:
            integrated = integrate_desktop()
            print(f"PASS child-desktop-integration evidence_sha256={integrated['sha256']} audit_sha256={integrated['audit_sha256']}")
            return 0
        if args.verify_closeout:
            value = verify_closeout()
            print(f"PASS child-closeout outcome={value['outcome']} eligible={str(value['acceptance_eligible']).lower()} native_calls={value['native_calls']}")
            return 0
        if args.verify_desktop:
            verify_desktop()
            print("PASS child-desktop-valid legacy-record-preserved")
            return 0
        if args.assert_disposition:
            value = assert_disposition()
            print(f"PASS child-disposition outcome={value['outcome']} eligible={str(value['acceptance_eligible']).lower()} production_consumer={value['production_consumer']}")
            return 0
        if args.prepare_private_config:
            config_sha = prepare_isolated_config()
            print(f"PASS child-private-config sha256={config_sha} native_calls=0 launches=0 key_events=0 captures=0")
            return 0
        return offline_contract(args.timeout_seconds)
    except (CandidateError, OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print("FAIL child-result:" + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(cli())
