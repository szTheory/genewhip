#!/usr/bin/env python3
"""Bounded audit of exact public release and CI artifact bytes."""
from __future__ import annotations

import time
import argparse
import gzip
import hashlib
import json
import os
import re
import stat
import tarfile
import zipfile
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

MAX_OBJECT_BYTES = 2 * 1024 * 1024
MAX_INVENTORY_BYTES = 16 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024
MAX_TOTAL_AUDIT_BYTES = 16 * 1024 * 1024
EXPECTED_MEMBERS = {
    "LIBRETRO-HEADER-LICENSE.txt", "LICENSE", "genewhip_libretro.info", "genewhip_libretro.so"
}
SENSITIVE_PATTERNS = (
    re.compile(rb"/(?:Users|home)/[^/\s\x00]+(?:/[^\s\x00]*)?", re.I),
    re.compile(rb"[A-Z]:\\(?:Users|Documents and Settings)\\[^\s\x00]+", re.I),
    re.compile(rb"(?:password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*[^\s\x00]+", re.I),
    re.compile(rb"(?:\.sav|\.srm|\.state[0-9]*|\.rom|\.bin)(?:\b|\x00)", re.I),
)
PINNED_ARTIFACTS = {
    "13518875320": ("libretro-identity-42245809297-1", 337, "4ee89f298f6c069bc90bd884d27ccf7ed63ddd62e9da291dad116021894948d3"),
    "13518455579": ("libretro-input-42245809297-1", 62152, "0b74824d6c5bbd66f7a0e004ca1e65a7519dd74d86eceb632b5dbb2ebabf124f"),
    "13518431408": ("release-input-42245809297-1", 1450615, "7d310bb54790fab22d2ed16925942e43f6886aeb7a816e19c1d26d074edb4904"),
    "13518197434": ("safety-evidence-42245809297-1", 12818, "cbe337de50cc7b66022618c1766c64f21694d0ad77e354eefb46154cc83427c2"),
    "13518170727": ("libretro-route-42245809297-1", 2017, "1cba0d6112faaf480fd30e5f34b38c5cd31d7b8cb07c3e0047b950945a4eda7b"),
    "13517976536": ("release-identity-42245809297-1", 337, "2f231f50da3133cc81d2d86e6e8c8bc16765ccee1696114736fcafbea0a19086"),
    "13517873420": ("phase4-host-evidence-42245809297-1", 10644, "90cad4465604b60aaffc9a762f4760ad97bd00dcee488f0a260c5df9ea8fbcf3"),
    "13517821463": ("ci-package-memory-42245809297-1", 1361, "fbbae6c8c10a5bc73886af4e7f265a25054c97c315d365fbcf142d3cb9f0b452"),
    "13521594435": ("libretro-adoption-42255702598-1", 1187, "e7851f916f49e3e909cc0a2d7f34770d8686081c29da03138a1937082dfe0d5e"),
}
PINNED_LOGS = {
    "127987598499": ("qualification-product-smoke", "qualification"), "127987598789": ("qualification-phase7-fast", "qualification"),
    "127987598833": ("qualification-gameplay", "qualification"), "127987598936": ("qualification-safety", "qualification"),
    "127987598964": ("qualification-libretro", "qualification"), "127987598990": ("qualification-performance", "qualification"),
    "127987599145": ("qualification-desktop", "qualification"), "127987599180": ("qualification-package", "qualification"),
    "127990178138": ("qualification-attestation", "qualification"), "127995124506": ("qualification-required-ci", "qualification"),
    "127996655657": ("publisher-promote", "publisher"), "128022194267": ("adoption-adopt", "adoption"),
}
ALLOWED_FIXTURES = {
    "independent-game-v2.bin": ("genewhip-independent-game-v2", "7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb", "MIT", "fixtures/manifest.json"),
    "raster-toy.bin": ("genewhip-raster-toy-v1", "fded06ae78eb1177f5e65ac43a849092bf1b6458fd39d59d78c6a191889865ab", "project-mit", "fixtures/raster-toy/NOTICES.md"),
    "diagnostic.bin": ("genewhip-diagnostic-v1", "411191ba90be4a31898f90401c159022df724419129ab10da3c8c6478e045e9a", "MIT", "fixtures/manifest.json"),
}

MAX_MEMBER_BYTES = 8 * 1024 * 1024
# Exact member-name rosters captured from the pinned artifact identities. A
# digest match alone is not a semantic classification of an unexpected member.
EXPECTED_ZIP_MEMBERS = {
    "13517821463": {"desktop-e6b2db97231d40b6ae2ff29cb7280bc1/summary.json", "sdk-67fe1c7499be4d1aa4f31d5b6eb9caec/summary.json"},
    "13517873420": {"host-evidence.json", "phase4-host-live.json", "phase4-host-sessions.json"},
    "13517976536": {"_ci-identity.json"},
    "13518170727": {"libretro-route.json"},
    "13518197434": {"native/ctest-junit.xml", "native/safety-completion.json", "native/safety-config.json", "native/safety-contract.json", "production/ctest-junit.xml", "production/safety-completion.json", "production/safety-config.json", "production/safety-contract.json", "safety-complete.json", "safety-run.json", "sanitizer/ctest-junit.xml", "sanitizer/safety-completion.json", "sanitizer/safety-config.json", "sanitizer/safety-contract.json", "source-revision.txt", "toolchain.txt"},
    "13518431408": {"SHA256SUMS", "genewhip-0.1.0-playable-preview-macos-arm64-a15194ed9c6f.tar.gz", "genewhip-0.1.0-sdk-diagnostic-darwin-arm64-a15194ed9c6f.tar.gz", "genewhip-0.1.0-playable-preview-macos-arm64-a15194ed9c6f.tar.gz.qualification.json", "genewhip-0.1.0-playable-preview-macos-arm64-a15194ed9c6f.tar.gz.sha256", "genewhip-0.1.0-sdk-diagnostic-darwin-arm64-a15194ed9c6f.tar.gz.qualification.json", "genewhip-0.1.0-sdk-diagnostic-darwin-arm64-a15194ed9c6f.tar.gz.sha256", "inventory.json"},
    "13518455579": {"SHA256SUMS", "genewhip-0.3.0-linux-x86_64-libretro.tar.gz", "genewhip-0.3.0-linux-x86_64-libretro.tar.gz.qualification.json", "genewhip-0.3.0-linux-x86_64-libretro.tar.gz.sha256", "inventory.json"},
    "13518875320": {"_ci-identity.json"},
    "13521594435": {"libretro-adoption.json"},
}


def bounded_local_read(path, *, limit):
    """Read a cached exact artifact through no-follow descriptors, within a cap."""
    path = Path(path)
    dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    fd = None
    try:
        fd = os.open(path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_size > limit:
            raise AuditError("cached input unsafe or oversized")
        chunks = []
        total = 0
        while True:
            block = os.read(fd, min(65536, limit + 1 - total))
            if not block:
                break
            total += len(block)
            if total > limit:
                raise AuditError("cached input oversized")
            chunks.append(block)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or total != after.st_size:
            raise AuditError("cached input changed during read")
        return b"".join(chunks)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dir_fd)
SKIPPED_QUALIFICATION_JOBS = [
    {"job_id": "127987600937", "name": "v02-benchmark-recursion94", "status": "skipped"},
    {"job_id": "127987601027", "name": "v02-runtime", "status": "skipped"},
    {"job_id": "127987601060", "name": "v02-benchmark-control", "status": "skipped"},
    {"job_id": "127987601164", "name": "extended", "status": "skipped"},
    {"job_id": "127987603018", "name": "v02-release-qualification", "status": "skipped"},
    {"job_id": "127987603119", "name": "v02-benchmark-tank-battle", "status": "skipped"},
    {"job_id": "127987603940", "name": "v02-package", "status": "skipped"},
]


class AuditError(Exception):
    pass


def remaining_byte_budget(consumed):
    return max(0, MAX_TOTAL_AUDIT_BYTES - consumed)


def audit_inventory(items, expected, *, deadline):
    """Inspect every exact inventory member without retaining sensitive matches."""
    findings = []
    seen = {}
    normalized = []
    total_bytes = 0
    expanded_bytes = 0
    identities = set()
    admitted_fixtures = []
    for item in items:
        if time.monotonic() > deadline:
            findings.append({"category": "deadline_exceeded"})
            break
        name = item.get("name")
        data = item.get("data")
        identity = item.get("identity")
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            findings.append({"category": "invalid_member_name"})
            continue
        if name in seen:
            findings.append({"category": "duplicate_member"})
            continue
        seen[name] = True
        if not isinstance(data, bytes) or len(data) > MAX_OBJECT_BYTES:
            findings.append({"category": "object_unreadable_or_oversized"})
            continue
        total_bytes += len(data)
        if total_bytes > MAX_INVENTORY_BYTES:
            findings.append({"category": "inventory_oversized"})
            break
        if not isinstance(identity, (tuple, list)) or len(identity) != 3 or any(v in (None, "") for v in identity):
            findings.append({"category": "identity_incomplete"})
        else:
            identities.add(tuple(identity))
        digest = hashlib.sha256(data).hexdigest()
        if item.get("sha256") not in (None, digest):
            findings.append({"category": "digest_mismatch"})
        if item.get("kind") == "archive":
            try:
                archive_review = inspect_archive(data, findings, deadline,
                                                 decompressed_cap=max(0, MAX_TOTAL_AUDIT_BYTES - total_bytes - expanded_bytes))
                admitted_fixtures.extend(archive_review["admitted_fixtures"])
                archive_members = archive_review["members"]
                expanded_bytes += archive_review["decompressed_bytes"]
                if total_bytes + expanded_bytes > MAX_TOTAL_AUDIT_BYTES:
                    findings.append({"category": "aggregate_audit_cap_exceeded"})
            except (tarfile.TarError, OSError, EOFError, AuditError):
                findings.append({"category": "archive_unreadable"})
                archive_members = []
        else:
            inspect_bytes(data, findings)
            archive_members = []
        normalized.append({"name": name, "kind": item.get("kind", "bytes"),
                           "identity": list(identity) if isinstance(identity, (tuple, list)) else None,
                           "sha256": digest, "size": len(data), "archive_members": archive_members})
    if len(identities) > 1:
        findings.append({"category": "identity_conflict"})
    expected_set = set(expected)
    if not expected_set:
        findings.append({"category": "expected_roster_empty"})
    if set(seen) != expected_set:
        findings.append({"category": "roster_incomplete_or_unexpected"})
    normalized.sort(key=lambda row: row["name"])
    digest = hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    findings = sorted({f["category"]: f for f in findings}.values(), key=lambda f: f["category"])
    complete = not findings and len(normalized) == len(expected_set)
    return {"status": "complete" if complete else "incomplete", "findings": findings,
            "coverage": {"expected_count": len(expected_set), "inspected_count": len(normalized),
                         "byte_count": total_bytes, "expanded_byte_count": expanded_bytes}, "inventory_digest": digest, "items": normalized,
            "admitted_public_fixtures": sorted(admitted_fixtures, key=lambda x: (x["fixture_id"], x["archive_member"]))}


def inspect_bytes(data, findings):
    path_patterns = (SENSITIVE_PATTERNS[0], SENSITIVE_PATTERNS[1])
    for pattern in path_patterns:
        for match in pattern.finditer(data):
            marker = match.group(0).lower()
            # Public GitHub-hosted runner paths are generic, ephemeral paths.
            parts = marker.split(b"/")
            if len(parts) > 2 and parts[2] in (b"runner", b"runneradmin", b"actions"):
                continue
            findings.append({"category": "personal_path_marker"})
            return
    credential = SENSITIVE_PATTERNS[2]
    for match in credential.finditer(data):
        marker = match.group(0)
        if re.search(rb"(?:password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*(?:\*{3,}|<masked>|\$\{[^}]+\})", marker, re.I):
            continue
        value = marker.rsplit(b":", 1)[-1].rsplit(b"=", 1)[-1].strip().lower()
        if value in (b"bearer", b"basic", b"token", b"none", b"read", b"write"):
            continue
        findings.append({"category": "credential_marker"})
        return
    # Payload identity checks happen on archive member names and digests. Searching
    # arbitrary machine code for the string '.bin' creates false positives.


def fixture_member(name, data, findings):
    leaf = Path(name).name
    actual = hashlib.sha256(data).hexdigest()
    expected = ALLOWED_FIXTURES.get(leaf)
    if not expected or expected[1] != actual:
        findings.append({"category": "unclassified_content_payload"})
        return None
    return {"fixture_id": expected[0], "archive_member": name, "size": len(data), "sha256": actual,
            "rights": expected[2], "provenance": expected[3]}


def inspect_archive(data, findings, deadline, *, require_release_roster=True, decompressed_cap=MAX_DECOMPRESSED_BYTES):
    # Bound decompression before tarfile parses member headers.
    with gzip.GzipFile(fileobj=__import__("io").BytesIO(data), mode="rb") as compressed:
        expanded = compressed.read(min(MAX_DECOMPRESSED_BYTES, decompressed_cap) + 1)
    if len(expanded) > min(MAX_DECOMPRESSED_BYTES, decompressed_cap):
        findings.append({"category": "archive_oversized"})
        return {"members": [], "admitted_fixtures": [], "decompressed_bytes": len(expanded)}
    seen = set()
    total = 0
    rows = []
    fixtures = []
    with tarfile.open(fileobj=__import__("io").BytesIO(expanded), mode="r:") as tf:
        for member in tf:
            if time.monotonic() > deadline:
                raise AuditError("deadline")
            name = member.name
            unsafe_name = name.startswith("/") or "\\" in name or ".." in Path(name).parts or (require_release_roster and "/" in name)
            if name in seen or (require_release_roster and name not in EXPECTED_MEMBERS) or not member.isfile() or unsafe_name:
                findings.append({"category": "archive_member_invalid"})
                continue
            seen.add(name)
            if member.size < 0 or member.size > MAX_MEMBER_BYTES:
                findings.append({"category": "archive_member_oversized"})
                continue
            total += member.size
            if total > MAX_INVENTORY_BYTES:
                findings.append({"category": "archive_oversized"})
                break
            stream = tf.extractfile(member)
            if stream is None:
                findings.append({"category": "archive_member_unreadable"})
                continue
            payload = stream.read(MAX_MEMBER_BYTES + 1)
            if len(payload) != member.size:
                findings.append({"category": "archive_member_size_mismatch"})
            inspect_bytes(payload, findings)
            member_digest = hashlib.sha256(payload).hexdigest()
            row = {"name": name, "size": len(payload), "sha256": member_digest, "type": "regular"}
            if name.lower().endswith((".bin", ".rom", ".srm", ".sav")):
                fixture = fixture_member(name, payload, findings)
                if fixture:
                    fixtures.append(fixture)
                    row["fixture_id"] = fixture["fixture_id"]
            rows.append(row)
    if require_release_roster and seen != EXPECTED_MEMBERS:
        findings.append({"category": "archive_roster_incomplete"})
    return {"members": sorted(rows, key=lambda x: x["name"]), "admitted_fixtures": fixtures,
            "decompressed_bytes": len(expanded)}


def inspect_zip(payload, findings, deadline, *, expected_names=None, decompressed_cap=MAX_DECOMPRESSED_BYTES):
    members = []
    fixtures = []
    decompressed_total = 0
    seen = set()
    try:
        with zipfile.ZipFile(__import__("io").BytesIO(payload)) as archive:
            for info in archive.infolist():
                if time.monotonic() > deadline:
                    raise AuditError("deadline")
                name = info.filename
                mode = info.external_attr >> 16
                if (name in seen or name.startswith("/") or "\\" in name or ".." in Path(name).parts
                        or (mode and stat.S_ISLNK(mode)) or info.file_size > MAX_MEMBER_BYTES
                        or (expected_names is not None and name not in expected_names)):
                    findings.append({"category": "artifact_member_invalid"})
                    continue
                decompressed_total += info.file_size
                if decompressed_total > min(MAX_DECOMPRESSED_BYTES, decompressed_cap):
                    findings.append({"category": "artifact_decompression_cap"})
                    break
                seen.add(name)
                if info.is_dir():
                    continue
                data = archive.read(info)
                if len(data) != info.file_size:
                    findings.append({"category": "artifact_member_size_mismatch"})
                    continue
                row = {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                if name.endswith(".tar.gz"):
                    nested = inspect_archive(data, findings, deadline, require_release_roster=False,
                                             decompressed_cap=max(0, min(MAX_DECOMPRESSED_BYTES, decompressed_cap) - decompressed_total))
                    fixtures.extend(nested["admitted_fixtures"])
                    row["archive_members"] = nested["members"]
                    decompressed_total += nested["decompressed_bytes"]
                    if decompressed_total > min(MAX_DECOMPRESSED_BYTES, decompressed_cap):
                        findings.append({"category": "artifact_decompression_cap"})
                        break
                else:
                    inspect_bytes(data, findings)
                    if name.lower().endswith((".bin", ".rom", ".srm", ".sav")):
                        fixture = fixture_member(name, data, findings)
                        if fixture:
                            fixtures.append(fixture)
                            row["fixture_id"] = fixture["fixture_id"]
                members.append(row)
    except (zipfile.BadZipFile, RuntimeError, ValueError) as exc:
        raise AuditError("artifact archive invalid") from exc
    if expected_names is not None and seen != expected_names:
        findings.append({"category": "artifact_roster_incomplete_or_unexpected"})
    return {"members": sorted(members, key=lambda x: x["name"]), "admitted_fixtures": fixtures,
            "decompressed_bytes": decompressed_total}


def atomic_write(path, report, *, before_replace=None):
    path = Path(path)
    parent = path.parent
    parent_info = parent.lstat()
    if not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode):
        raise AuditError("unsafe output directory")
    dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    temp_name = "." + path.name + "." + next(tempfile._get_candidate_names()) + ".tmp"
    payload = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    fd = None
    try:
        try:
            current = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            current = None
        if current and (not stat.S_ISREG(current.st_mode) or current.st_uid != os.getuid()):
            raise AuditError("refusing foreign or non-regular output")
        fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
        with os.fdopen(fd, "wb", closefd=True) as output:
            fd = None
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        if before_replace:
            before_replace()
        os.replace(temp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except Exception as exc:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(temp_name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        if isinstance(exc, AuditError):
            raise
        raise AuditError("atomic report write failed") from exc
    finally:
        os.close(dir_fd)


def bounded_get(url, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AuditError("deadline")
    request = Request(url, headers={"User-Agent": "Genewhip-Phase9-public-byte-audit/1"})
    with urlopen(request, timeout=min(10, remaining)) as response:
        if response.status != 200:
            raise AuditError("http_status")
        length = response.headers.get("Content-Length")
        if length and int(length) > MAX_OBJECT_BYTES:
            raise AuditError("object_oversized")
        chunks = []
        total = 0
        while True:
            if time.monotonic() > deadline:
                raise AuditError("deadline")
            chunk = response.read(min(65536, MAX_OBJECT_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_OBJECT_BYTES:
                raise AuditError("object_oversized")
            chunks.append(chunk)
        return b"".join(chunks)


def publication_audit(root, deadline, evidence_dir=None):
    release_path = root / "evidence/phase9-release.json"
    ci_path = root / "evidence/phase9-ci-comparison.json"
    release = json.loads(release_path.read_text())
    ci = json.loads(ci_path.read_text())
    expected_names = {asset["name"] for asset in release["release"]["assets"]}
    items = []
    errors = []
    identity = (release["source_sha"], release["qualification"]["run_id"],
                release["qualification"]["run_attempt"])
    for asset in sorted(release["release"]["assets"], key=lambda a: a["name"]):
        if asset["name"] not in expected_names or not asset["url"].startswith(release["release"]["release_url"].replace("/tag/", "/download/") + "/"):
            errors.append({"category": "asset_provenance_mismatch", "name": asset["name"]})
            continue
        try:
            data = bounded_get(asset["url"], deadline)
            items.append({"name": asset["name"], "kind": "archive" if asset["name"].endswith(".tar.gz") else "text",
                          "identity": identity, "sha256": asset["sha256"], "data": data})
        except Exception:
            errors.append({"category": "public_asset_unavailable", "name": asset["name"]})
    run_ids = [release["qualification"]["run_id"], release["publisher"]["run_id"], release["adoption"]["adoption_run_id"]]
    result = audit_inventory(items, expected_names, deadline=deadline)
    result["findings"] = sorted(result["findings"] + errors, key=lambda f: (f["category"], f.get("name", "")))
    result["provenance"] = {"repository": release["repository"], "tag": release["release_tag"], "source_sha": release["source_sha"],
                           "qualification_run": str(release["qualification"]["run_id"]), "publisher_run": str(release["publisher"]["run_id"]),
                           "adoption_run": str(release["adoption"]["adoption_run_id"])}
    result["ci_summary"] = {"decision": ci["decision"], "workflow_changed": ci["candidate_assessment"]["workflow_changed"],
                             "unknowns_preserved": sorted(set(ci["before"]["observations"][0]["unknowns"]))}
    result["coverage"]["asset_expected_count"] = len(expected_names)
    result["coverage"]["hosted_runs_expected"] = len(run_ids)
    evidence_dir = evidence_dir or (root / "build/phase9-publication-audit")
    hosted_findings = []
    artifact_rows = []
    log_rows = []
    hosted_fixtures = []
    aggregate_bytes = result["coverage"]["byte_count"] + result["coverage"]["expanded_byte_count"]
    log_representations = "GitHub connector decoded job-log text; UTF-8 re-encoding preserves delivered BOM. Digest is for delivered text bytes, not original compressed log bytes."
    for artifact_id, (name, size, expected_digest) in sorted(PINNED_ARTIFACTS.items()):
        path = evidence_dir / "artifacts" / (artifact_id + ".zip")
        try:
            data = bounded_local_read(path, limit=MAX_OBJECT_BYTES)
            actual_digest = hashlib.sha256(data).hexdigest()
            if len(data) != size or actual_digest != expected_digest:
                hosted_findings.append({"category": "hosted_artifact_identity_mismatch", "artifact_id": artifact_id})
                continue
            findings = []
            aggregate_bytes += len(data)
            archive_review = inspect_zip(data, findings, deadline, expected_names=EXPECTED_ZIP_MEMBERS[artifact_id],
                                         decompressed_cap=remaining_byte_budget(aggregate_bytes))
            members = archive_review["members"]
            hosted_fixtures.extend({**x, "artifact_id": artifact_id} for x in archive_review["admitted_fixtures"])
            artifact_rows.append({"artifact_id": artifact_id, "name": name, "size": len(data), "sha256": actual_digest,
                                  "decompressed_bytes": archive_review["decompressed_bytes"],
                                  "member_count": len(members), "members": members,
                                  "finding_categories": sorted({x["category"] for x in findings})})
            hosted_findings.extend({"category": x["category"], "artifact_id": artifact_id} for x in findings)
            aggregate_bytes += archive_review["decompressed_bytes"]
        except (OSError, AuditError):
            hosted_findings.append({"category": "hosted_artifact_unavailable", "artifact_id": artifact_id})
    for job_id, (name, run_kind) in sorted(PINNED_LOGS.items()):
        path = evidence_dir / "logs" / (job_id + ".log")
        try:
            remaining = remaining_byte_budget(aggregate_bytes)
            if remaining <= 0:
                raise AuditError("aggregate byte cap")
            data = bounded_local_read(path, limit=min(MAX_OBJECT_BYTES, remaining))
            aggregate_bytes += len(data)
            if aggregate_bytes > MAX_TOTAL_AUDIT_BYTES:
                raise AuditError("aggregate byte cap")
            findings = []
            inspect_bytes(data, findings)
            run_id = {"qualification": "42245809297", "publisher": "42248415370", "adoption": "42255702598"}[run_kind]
            log_rows.append({"job_id": job_id, "name": name, "run_kind": run_kind, "run_id": run_id, "attempt": 1,
                             "representation": log_representations, "size": len(data),
                             "sha256": hashlib.sha256(data).hexdigest(),
                             "finding_categories": sorted({x["category"] for x in findings})})
            hosted_findings.extend({"category": x["category"], "job_id": job_id} for x in findings)
        except (OSError, AuditError):
            hosted_findings.append({"category": "hosted_log_unavailable", "job_id": job_id})
    result["hosted_artifacts"] = artifact_rows
    result["hosted_logs"] = log_rows
    result["admitted_public_fixtures"] = sorted(result["admitted_public_fixtures"] + hosted_fixtures,
                                               key=lambda x: (x["fixture_id"], x.get("artifact_id", ""), x["archive_member"]))
    result["hosted_run_inventory"] = [
        {"run_id": "42245809297", "attempt": 1, "kind": "qualification", "workflow": ".github/workflows/ci.yml", "artifact_count": 8,
         "jobs": [{"job_id": job_id, "name": name, "status": "success"} for job_id, (name, run_kind) in sorted(PINNED_LOGS.items()) if run_kind == "qualification"] + sorted(SKIPPED_QUALIFICATION_JOBS, key=lambda j: j["job_id"])},
        {"run_id": "42248415370", "attempt": 1, "kind": "publisher", "workflow": ".github/workflows/release.yml", "artifact_count": 0,
         "jobs": [{"job_id": "127996655657", "name": "promote", "status": "success"}],
         "no_artifact_reason": "successful promote job; artifact endpoint returned an empty list"},
        {"run_id": "42255702598", "attempt": 1, "kind": "adoption", "workflow": "szTheory/genewhip/.github/workflows/libretro-adoption.yml@refs/heads/main", "artifact_count": 1,
         "jobs": [{"job_id": "128022194267", "name": "adopt", "status": "success"}]},
    ]
    result["findings"] = sorted(result["findings"] + hosted_findings, key=lambda f: (f["category"], f.get("artifact_id", ""), f.get("job_id", "")))
    required_artifacts_complete = {row["artifact_id"] for row in artifact_rows} == set(PINNED_ARTIFACTS)
    required_logs_complete = {row["job_id"] for row in log_rows} == set(PINNED_LOGS)
    result["coverage"]["hosted_artifact_count"] = len(artifact_rows)
    result["coverage"]["hosted_artifact_expected"] = len(PINNED_ARTIFACTS)
    result["coverage"]["hosted_log_count"] = len(log_rows)
    result["coverage"]["hosted_log_expected"] = len(PINNED_LOGS)
    audit_bytes = (result["coverage"]["byte_count"] + result["coverage"]["expanded_byte_count"] +
                   sum(row["size"] + row.get("decompressed_bytes", 0) for row in artifact_rows) +
                   sum(row["size"] for row in log_rows))
    result["coverage"]["total_audited_bytes"] = audit_bytes
    result["coverage"]["total_audit_byte_cap"] = MAX_TOTAL_AUDIT_BYTES
    if audit_bytes > MAX_TOTAL_AUDIT_BYTES:
        hosted_findings.append({"category": "aggregate_audit_cap_exceeded"})
        result["findings"] = sorted(result["findings"] + [{"category": "aggregate_audit_cap_exceeded"}], key=lambda f: (f["category"], f.get("artifact_id", ""), f.get("job_id", "")))
    result["coverage"]["hosted_run_byte_coverage"] = "complete" if required_artifacts_complete and required_logs_complete else "incomplete"
    result["status"] = "complete" if audit_bytes <= MAX_TOTAL_AUDIT_BYTES and result["coverage"]["hosted_run_byte_coverage"] == "complete" and not result["findings"] else "incomplete"
    result["privacy_requirement"] = "closed" if result["status"] == "complete" else "open"
    return result


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--publication-audit", action="store_true")
    group.add_argument("--verify-report", action="store_true")
    parser.add_argument("--timeout-seconds", type=float, required=True)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args()
    if not 0 < args.timeout_seconds <= 60:
        parser.error("timeout must be in (0, 60]")
    report_path = args.root / "evidence/phase9-publication-audit.json"
    deadline = time.monotonic() + args.timeout_seconds
    try:
        if args.publication_audit:
            report = publication_audit(args.root, deadline, args.evidence_dir)
            atomic_write(report_path, report)
        else:
            report = json.loads(report_path.read_text())
            current = publication_audit(args.root, deadline, args.evidence_dir)
            if not isinstance(report.get("inventory_digest"), str) or len(report["inventory_digest"]) != 64:
                raise AuditError("report invalid")
            if current != report:
                raise AuditError("report does not match independently recomputed byte inventory")
            if report.get("status") != "complete" or report.get("privacy_requirement") != "closed":
                raise AuditError("privacy audit incomplete")
        print(json.dumps({"status": report["status"], "coverage": report["coverage"], "finding_categories": sorted({f["category"] for f in report["findings"]})}))
        return 0 if report["status"] == "complete" and not report["findings"] else 2
    except (AuditError, OSError, ValueError, KeyError, TypeError):
        print(json.dumps({"status": "incomplete", "reason": "audit_or_report_incomplete"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
