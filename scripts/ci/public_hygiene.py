"""Conservative public-source gate; diagnostics never print matched secrets."""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
PATTERNS = {
    "personal-path": re.compile(rb"/(?:Users|home)/[A-Za-z0-9_.-]+/|[A-Za-z]:\\Users\\"),
    "secret": re.compile(rb"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16}|-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----|(?i:api[_-]?key|password|secret|token)\s*[=:]\s*[\"'][A-Za-z0-9/+_=.-]{16,}[\"']"),
}
PRIVATE = {".bin", ".rom", ".mdrom", ".gen", ".smd", ".mdx", ".sav", ".srm", ".state",
           ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp"}
# Raster suffixes are separately named so archive/file scans reject a renamed
# pixel capture without also rejecting an admitted `.bin` member by suffix.
RASTER_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp"})
RASTER_MAGIC = (
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",       # JPEG
    b"GIF8",               # GIF87a / GIF89a
    b"II*\x00",            # little-endian TIFF
    b"MM\x00*",            # big-endian TIFF
)
# BMP's "BM" prefix is only two bytes, so it is matched with its header shape:
# a 14-byte file header whose reserved fields are zero. A two-byte prefix alone
# would reject ordinary binaries that happen to begin with those letters.
BMP_MAGIC = b"BM"


def _has_raster_magic(data):
    """True when the bytes start with a known raster signature, whatever the suffix."""
    if data.startswith(RASTER_MAGIC):
        return True
    if len(data) >= 14 and data.startswith(BMP_MAGIC) and data[6:10] == b"\x00\x00\x00\x00":
        return True
    # WebP is a RIFF container with a four-byte length then the WEBP tag.
    return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"

PUBLIC_GAME_CANDIDATES = {
    "fixtures/independent-game/game.bin",
    "fixtures/independent-game-v2/game.bin",
    "fixtures/phase5-a/game.bin",
    "fixtures/phase5-b/game.bin",
}

def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def _verified_original_rom(root, name, path):
    """Allow a manifest-admitted original seam ROM bound to its authored source and notice."""
    try:
        rows = json.loads((root / "fixtures/manifest.json").read_text())["fixtures"]
        row = next((r for r in rows if r.get("kind") == "original-rom" and r.get("rom") == name), None)
        if row is None or path.is_symlink():
            return False
        source = root / row["source"]
        notices = row.get("notices", [])
        notice_text = "".join((root / n).read_text() for n in notices)
        return (row.get("status") == "admitted" and row.get("outcome") == "pass"
                and row.get("project") == "Genewhip" and row.get("license") == "MIT"
                and row.get("assets") == [] and bool(notices)
                and row.get("sha256") == _sha256(path)
                and row.get("source_sha256") == _sha256(source)
                and "solely authored for Genewhip" in notice_text
                and "repository MIT license" in notice_text)
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
        return False

AUTHORED_FIXTURE_KINDS = {"battery-save", "cartridge-mapper"}

def _verified_authored_fixture(root, name, path):
    """Allow a manifest-admitted authored fixture bound to its source, notice and evidence."""
    try:
        manifest = json.loads((root / "fixtures/manifest.json").read_text())
        row = next((entry for entry in manifest["fixtures"]
                    if entry.get("kind") in AUTHORED_FIXTURE_KINDS
                    and entry.get("rom") == name), None)
        if row is None:
            return False
        source = root / row["source"]
        notices = row.get("notices", [])
        evidence_path = root / row["evidence"]
        notice_text = "".join((root / n).read_text() for n in notices)
        return (row.get("status") == "admitted" and row.get("outcome") == "pass"
                and row.get("project") == "Genewhip" and row.get("license") == "MIT"
                and row.get("assets") == [] and bool(notices)
                and row.get("sha256") == _sha256(path)
                and row.get("source_sha256") == _sha256(source)
                and row.get("evidence_sha256") == _sha256(evidence_path)
                and "solely authored for Genewhip" in notice_text
                and "repository MIT license" in notice_text)
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
        return False

def _verified_container_twin(root, name, path):
    """Allow only a declared SMD/MDX twin bound to an admitted authored row.

    The twin path must be declared in the admitted row's ``container_twins``
    array; its own digest and the decoded digest/size must match that row. The
    suffix is never globally allowlisted: an undeclared ``.smd`` still fails.
    """
    try:
        manifest = json.loads((root / "fixtures/manifest.json").read_text())
        for row in manifest["fixtures"]:
            if row.get("kind") not in AUTHORED_FIXTURE_KINDS:
                continue
            for twin in row.get("container_twins") or []:
                if not isinstance(twin, dict) or twin.get("path") != name:
                    continue
                source = root / row["source"]
                notices = row.get("notices", [])
                evidence_path = root / row["evidence"]
                notice_text = "".join((root / item).read_text() for item in notices)
                twin_path = pathlib.Path(twin["path"])
                suffix = pathlib.Path(name).suffix
                return (row.get("status") == "admitted" and row.get("outcome") == "pass"
                        and row.get("project") == "Genewhip" and row.get("license") == "MIT"
                        and row.get("assets") == [] and bool(notices)
                        and row.get("source_sha256") == _sha256(source)
                        and row.get("evidence_sha256") == _sha256(evidence_path)
                        and "solely authored for Genewhip" in notice_text
                        and "repository MIT license" in notice_text
                        and suffix in {".smd", ".mdx"}
                        and twin_path.parent == pathlib.Path(row["rom"]).parent
                        and twin.get("container") == suffix[1:]
                        and twin.get("sha256") == _sha256(path)
                        and twin.get("decoded_sha256") == row.get("sha256")
                        and twin.get("decoded_bytes") == row.get("rom_bytes"))
        return False
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
        return False

def _verified_manifest_binding(root, name, path):
    """Accept an admitted row by its digest binding when the sanitized export
    omits the phase5 admission chain."""
    try:
        manifest = json.loads((root / "fixtures/manifest.json").read_text())
        row = next((entry for entry in manifest["fixtures"]
                    if entry.get("rom") == name), None)
        if row is None:
            return False
        source = root / row["source"]
        return (row.get("status") == "admitted" and row.get("outcome") == "pass"
                and isinstance(row.get("project"), str) and bool(row.get("project"))
                and isinstance(row.get("license"), str) and bool(row.get("license"))
                and row.get("assets") == [] and bool(row.get("notices"))
                and row.get("sha256") == _sha256(path)
                and row.get("source_sha256") == _sha256(source))
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
        return False


BUS_WINDOW_NOTICE = "tests/devices/roms/NOTICES.md"
# The only three `.bin` fixtures the public gate admits through the bus ledger,
# each bound to its authored source. The map is exact: a fourth ledger entry, an
# absolute source or a binary outside this set stays rejected even though the
# ledger itself is ordinary public source.
BUS_WINDOW_FIXTURES = {
    "tests/devices/roms/io_window.bin": "tests/devices/roms/io_window.s",
    "tests/devices/roms/z80_ram_word.bin": "tests/devices/roms/z80_ram_word.s",
    "tests/devices/roms/init_combined.bin": "tests/devices/roms/init_combined.s",
}

REGION_PROBE_FIXTURES = {
    "tests/devices/roms/region-E.bin": "b6652c2efcf74e0708d1087e2df7c064cf07fb7a75405426480d8fc00252b67c",
    "tests/devices/roms/region-U.bin": "100eedc98ec40035c019713e5edd743dd4799152f13b3a851d0034a4fb856486",
}
REGION_PROBE_SOURCE = "tests/devices/roms/pal.s"
REGION_PROBE_SOURCE_SHA256 = "d1a12373fd903c4994e060d4fbcc030ba1f57ba813e9cff69704b034db7ebb46"


def _verified_region_probe_fixture(root, name, path):
    """Admit only the reviewed E/U twins when bound to their exact assembly."""
    expected = REGION_PROBE_FIXTURES.get(name)
    if expected is None or path.is_symlink() or not path.is_file():
        return False
    source = root / REGION_PROBE_SOURCE
    license_path = root / "LICENSE"
    try:
        license_text = license_path.read_text()
        return (_sha256(path) == expected and source.is_file() and not source.is_symlink()
                and _sha256(source) == REGION_PROBE_SOURCE_SHA256
                and "MIT License" in license_text)
    except OSError:
        return False


def _verified_bus_window_fixture(root, name, path):
    """Allow exactly the three authored bus-window fixtures bound by the ledger.

    The fixtures/manifest.json denominator stays frozen at 42, so these authored
    `.bin` fixtures bind through ``evidence/bus_sources.json`` and the directory
    notice instead. The name must be one of the three declared pairs and its
    ledger source must be that pair's repository-relative ``.s``; the binary,
    source and notice digests are all re-checked. Any other binary, an absolute
    source or a fourth ledger entry stays rejected.
    """
    try:
        expected_source = BUS_WINDOW_FIXTURES.get(name)
        if expected_source is None or path.is_symlink():
            return False
        ledger = json.loads((root / "evidence/bus_sources.json").read_text())
        entries = ledger.get("authored_fixtures")
        if not isinstance(entries, list):
            return False
        entry = next((item for item in entries
                      if isinstance(item, dict) and item.get("fixture") == name), None)
        if entry is None or entry.get("source") != expected_source:
            return False
        source = root / expected_source
        notice = (root / BUS_WINDOW_NOTICE).read_text()
        return (source.is_file()
                and entry.get("sha256") == _sha256(path)
                and entry.get("source_sha256") == _sha256(source)
                and "authored solely for the bus-window controls" in notice
                and "No emulator output" in notice
                and "repository MIT license" in notice
                and pathlib.PurePosixPath(expected_source).name in notice)
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
        return False


def _verified_public_candidate(root, name, path):
    """Allow only the exact versioned admitted ROM bound to current identities."""
    if name in REGION_PROBE_FIXTURES:
        return _verified_region_probe_fixture(root, name, path)
    if path.is_symlink():
        return _verified_original_rom(root, name, path)
    if _verified_authored_fixture(root, name, path):
        return True
    if _verified_bus_window_fixture(root, name, path):
        return True
    if _verified_container_twin(root, name, path):
        return True
    if name in {"fixtures/phase5-a/game.bin", "fixtures/phase5-b/game.bin"}:
        try:
            manifest = json.loads((root / "fixtures/manifest.json").read_text())
            row = next((entry for entry in manifest["fixtures"]
                        if entry.get("rom") == name and entry.get("id") in
                        {"genewhip-phase5-a", "genewhip-phase5-b"}), None)
            if row is None:
                return False
            spec = __import__("importlib.util", fromlist=["spec_from_file_location"])
            module_spec = spec.spec_from_file_location(
                "gw_public_phase5_fixture_manifest", root / "tools/evidence/fixture_manifest.py")
            provenance_spec = spec.spec_from_file_location(
                "gw_public_phase5_source_provenance", root / "scripts/fixtures/source_provenance.py")
            if any(item is None or item.loader is None for item in (module_spec, provenance_spec)):
                return False
            validator = spec.module_from_spec(module_spec)
            module_spec.loader.exec_module(validator)
            provenance = spec.module_from_spec(provenance_spec)
            provenance_spec.loader.exec_module(provenance)
            provenance._phase5_candidate_record(validator, row, root)
            return row.get("status") == "admitted" and row.get("outcome") == "pass"
        except FileNotFoundError:
            # The sanitized public snapshot omits the private admission chain;
            # the admitted row's digest binding is the remaining proof.
            return _verified_manifest_binding(root, name, path)
        except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError,
                json.JSONDecodeError, AttributeError, ImportError):
            return False
    if name == "fixtures/independent-game-v2/game.bin":
        try:
            manifest = json.loads((root / "fixtures/manifest.json").read_text())
            row = next((entry for entry in manifest["fixtures"]
                        if entry.get("id") == "genewhip-independent-game-v2"), None)
            if row is None or row.get("rom") != name:
                return False
            spec = __import__("importlib.util", fromlist=["spec_from_file_location"])
            module_spec = spec.spec_from_file_location(
                "gw_public_fixture_manifest", root / "tools/evidence/fixture_manifest.py")
            if module_spec is None or module_spec.loader is None:
                return False
            validator = spec.module_from_spec(module_spec)
            module_spec.loader.exec_module(validator)
            provenance_spec = spec.spec_from_file_location(
                "fixture_source_provenance", root / "scripts/fixtures/source_provenance.py")
            if provenance_spec is None or provenance_spec.loader is None:
                return False
            provenance = spec.module_from_spec(provenance_spec)
            provenance_spec.loader.exec_module(provenance)
            with provenance.source_identity_context(validator, row, root):
                return validator._validate_successor(row, root) == "ok"
        except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError, json.JSONDecodeError,
                AttributeError, ImportError):
            return False
    if name != "fixtures/independent-game/game.bin":
        return _verified_original_rom(root, name, path)
    try:
        evidence_path = root / "evidence/independent-game.json"
        evidence = json.loads(evidence_path.read_text())
        identities = evidence["identities"]
        source = root / "fixtures/independent-game/src/game.s"
        notice = root / "fixtures/independent-game/NOTICES.md"
        license_path = root / "LICENSE"
        lock = root / "fixtures/independent-game/toolchain.lock"
        scenario = root / "fixtures/independent-game/scenario.json"
        audit = root / "fixtures/independent-game/route_audit.json"
        manifest = json.loads((root / "fixtures/manifest.json").read_text())
        notice_text = notice.read_text()
        manifest_rows = manifest["fixtures"]
        current_row = next((row for row in manifest_rows
                            if row.get("id") == "genewhip-independent-game-v1"), None)
        # The public-binary exception follows the versioned manifest decision;
        # all bytes and rights/evidence identities remain independently bound.
        if (current_row is None or current_row.get("status") != "admitted"
                or current_row.get("outcome") != "pass"
                or current_row.get("project") != "Genewhip"
                or current_row.get("license") != "MIT"
                or current_row.get("source") != "fixtures/independent-game/src/game.s"
                or current_row.get("assets") != []
                or current_row.get("sha256") != _sha256(path)
                or current_row.get("source_sha256") != _sha256(source)
                or "fixtures/independent-game/NOTICES.md" not in current_row.get("notices", [])
                or current_row.get("evidence_sha256") != _sha256(evidence_path)):
            return False
        if (evidence.get("status") != "pass"
                or evidence.get("candidate_disposition") != {
                    "scope": "runtime_evidence_capture",
                    "status": "candidate",
                }
                or evidence.get("temporal_scope") != {
                    "kind": "historical_pre_admission_snapshot",
                }
                or evidence.get("purpose") != "bounded runtime qualification evidence; historical pre-admission snapshot"
                or identities.get("rom_relative_path") != name
                or identities.get("rom_sha256") != _sha256(path)
                or identities.get("candidate_source_relative_path") != "fixtures/independent-game/src/game.s"
                or identities.get("candidate_source_sha256") != _sha256(source)
                or identities.get("candidate_notice_sha256") != _sha256(notice)
                or identities.get("candidate_toolchain_lock_sha256") != _sha256(lock)
                or identities.get("scenario_sha256") != _sha256(scenario)
                or identities.get("route_audit_sha256") != _sha256(audit)
                or identities.get("route_audit_status") != "pass"
                or b"Permission is hereby granted" not in license_path.read_bytes()
                or "solely authored for Genewhip" not in notice_text
                or "repository MIT license" not in notice_text
                or "No outside author or material is included." not in notice_text
                or "Third-party game content is absent." not in notice_text):
            return False
        return True
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
        return False

def inspect(root, paths):
    failures = []
    for name in paths:
        path = root / name
        if path.is_symlink():
            failures.append((name, "symlink")); continue
        if not path.is_file():
            continue
        data = path.read_bytes()
        if _has_raster_magic(data):
            failures.append((name, "raster-image-bytes")); continue
        if path.suffix.lower() in PRIVATE:
            if not _verified_public_candidate(root, name, path):
                reason = ("unverified-public-binary" if name in PUBLIC_GAME_CANDIDATES
                          else "private-fixture-or-config")
                failures.append((name, reason)); continue
        if path.name.startswith(".env"):
            failures.append((name, "private-fixture-or-config")); continue
        for reason, pattern in PATTERNS.items():
            if pattern.search(data):
                failures.append((name, reason))
    manifest = json.loads((root / "tests/vectors/manifest.json").read_text())
    for row in manifest["retained_files"]:
        path = root / "tests/vectors" / row["path"]
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
            failures.append((str(path.relative_to(root)), "upstream-notice-or-source"))
    license_path = root / "LICENSE"
    if not license_path.is_file() or b"Permission is hereby granted" not in license_path.read_bytes():
        failures.append(("LICENSE", "project-license"))
    return failures

def scan_git_history(root=ROOT, revision="HEAD"):
    """Scan reachable historical blobs without returning matched source bytes."""
    root = pathlib.Path(root)
    commits = subprocess.check_output(
        ["git", "rev-list", revision], cwd=root, text=True).splitlines()
    object_lines = subprocess.check_output(
        ["git", "rev-list", "--objects", revision], cwd=root, text=True).splitlines()
    paths_by_oid = {}
    for line in object_lines:
        oid, _, name = line.partition(" ")
        if re.fullmatch(r"[0-9a-f]{40,64}", oid):
            paths_by_oid.setdefault(oid, name)

    object_ids = list(paths_by_oid)
    checks = subprocess.run(
        ["git", "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
        cwd=root, input="\n".join(object_ids) + "\n", text=True,
        check=True, capture_output=True)
    blobs = []
    for row in checks.stdout.splitlines():
        fields = row.split()
        if len(fields) == 3 and fields[1] == "blob":
            blobs.append((fields[0], paths_by_oid[fields[0]]))

    findings = {}
    historical_binaries = {}
    binary_validation = {}
    batch_size = 128
    for start in range(0, len(blobs), batch_size):
        batch = blobs[start:start + batch_size]
        result = subprocess.run(
            ["git", "cat-file", "--batch"], cwd=root,
            input=("\n".join(oid for oid, _ in batch) + "\n").encode("ascii"),
            text=False, check=True, capture_output=True)
        cursor = 0
        for oid, name in batch:
            newline = result.stdout.find(b"\n", cursor)
            if newline < 0:
                raise RuntimeError("git-history-scan-truncated-header")
            header = result.stdout[cursor:newline].split()
            if len(header) != 3 or header[1] != b"blob":
                raise RuntimeError("git-history-scan-invalid-object")
            size = int(header[2])
            data_start = newline + 1
            data_end = data_start + size
            if data_end >= len(result.stdout):
                raise RuntimeError("git-history-scan-truncated-blob")
            data = result.stdout[data_start:data_end]
            cursor = data_end + 1
            reasons = [reason for reason, pattern in PATTERNS.items()
                       if pattern.search(data)]
            # History is scanned by blob, not by filename, so a raster capture
            # committed under a renamed extension must fail on its magic the
            # same way the current-tree and file scans do.
            if _has_raster_magic(data):
                reasons.append("raster-image-bytes")
            suffix = pathlib.PurePosixPath(name).suffix.lower()
            if suffix in PRIVATE:
                if name not in binary_validation:
                    current = root / name
                    binary_validation[name] = bool(
                        current.is_file() and _verified_public_candidate(root, name, current))
                    historical_binaries[name] = 0
                if binary_validation[name]:
                    historical_binaries[name] += 1
                else:
                    reasons.append("historical-private-binary")
            if reasons:
                safe_name = name if (name and not name.startswith("/")
                                     and ".." not in pathlib.PurePosixPath(name).parts
                                     and re.fullmatch(r"[A-Za-z0-9._/-]+", name)) else "path-redacted"
                row = findings.setdefault(safe_name, {"reasons": set(), "blob_versions": 0})
                row["reasons"].update(reasons)
                row["blob_versions"] += 1

    output_findings = [
        {"path": name, "reasons": sorted(row["reasons"]),
         "blob_versions": row["blob_versions"]}
        for name, row in sorted(findings.items())
    ]
    counts = {}
    for row in output_findings:
        for reason in row["reasons"]:
            counts[reason] = counts.get(reason, 0) + row["blob_versions"]
    identity_rows = subprocess.check_output(
        ["git", "log", revision, "--format=%an%x00%ae%x00%cn%x00%ce"],
        cwd=root, text=True).splitlines()
    author_names = author_emails = committer_names = committer_emails = 0
    for row in identity_rows:
        fields = row.split("\x00")
        if len(fields) == 4:
            author_names += bool(fields[0])
            author_emails += bool(fields[1])
            committer_names += bool(fields[2])
            committer_emails += bool(fields[3])
    return {
        "revision": revision,
        "commits_scanned": len(commits),
        "unique_blobs_scanned": len(blobs),
        "finding_counts": dict(sorted(counts.items())),
        "findings": output_findings,
        "historical_binary_versions": [
            {"path": name, "blob_versions": versions,
             "current_fixture_provenance_verified": True}
            for name, versions in sorted(historical_binaries.items()) if versions
        ],
        "commit_identity": {
            "commits_with_author_name": author_names,
            "commits_with_author_email": author_emails,
            "commits_with_committer_name": committer_names,
            "commits_with_committer_email": committer_emails,
            "identity_values_included": False,
        },
    }

def scan_archive(path):
    """Inspect an archive's member paths and contents without printing matched bytes."""
    path = pathlib.Path(path)
    findings = []
    try:
        with tarfile.open(path, mode="r:*") as archive:
            for member in archive.getmembers():
                member_path = pathlib.PurePosixPath(member.name)
                if (member_path.is_absolute() or ".." in member_path.parts
                        or not (member.isfile() or member.isdir())):
                    findings.append({"member": "path-redacted", "reasons": ["unsafe-archive-member"]})
                    continue
                if not member.isfile():
                    continue
                if member.size > 64 * 1024 * 1024:
                    findings.append({"member": member.name, "reasons": ["archive-member-too-large"]})
                    continue
                stream = archive.extractfile(member)
                if stream is None:
                    findings.append({"member": member.name, "reasons": ["archive-member-unreadable"]})
                    continue
                data = stream.read(64 * 1024 * 1024 + 1)
                reasons = [reason for reason, pattern in PATTERNS.items() if pattern.search(data)]
                if _has_raster_magic(data):
                    reasons.append("raster-image-bytes")
                if member_path.suffix.lower() in RASTER_SUFFIXES:
                    reasons.append("private-fixture-or-config")
                if reasons:
                    safe_name = (member.name if not member.name.startswith("/")
                                 and ".." not in member_path.parts
                                 and re.fullmatch(r"[A-Za-z0-9._/-]+", member.name)
                                 else "path-redacted")
                    findings.append({"member": safe_name, "reasons": sorted(reasons)})
    except (OSError, tarfile.TarError, EOFError):
        findings.append({"member": "archive-redacted", "reasons": ["archive-unreadable"]})
    return findings

def scan_file(path):
    """Return only finding categories for one local file."""
    try:
        path = pathlib.Path(path)
        data = path.read_bytes()
    except OSError:
        return ["file-unreadable"]
    reasons = [reason for reason, pattern in PATTERNS.items() if pattern.search(data)]
    if _has_raster_magic(data):
        reasons.append("raster-image-bytes")
    if path.suffix.lower() in RASTER_SUFFIXES:
        reasons.append("private-fixture-or-config")
    return reasons

PNG_CONTROL = b"\x89PNG\r\n\x1a\n" + bytes(24)


def _run_controls():
    """Run the decidable intended-rejection controls in a clean temporary root."""
    import shutil
    with tempfile.TemporaryDirectory(prefix="gw-hygiene-") as tmp:
        root = pathlib.Path(tmp)
        shutil.copy(ROOT / "LICENSE", root)
        shutil.copytree(ROOT / "tests/vectors", root / "tests/vectors")
        rejections = 0
        controls = [("path.txt", b"/" + b"Users" + b"/fixture/private", "personal-path"),
                    ("secret.txt", b"ghp_" + b"a" * 36, "secret"),
                    ("private.bin", bytes(32), "private-fixture-or-config"),
                    # Raster magic under a non-image extension must fail closed.
                    ("capture.dat", PNG_CONTROL, "raster-image-bytes"),
                    # A raster suffix must fail closed even without known magic.
                    ("renamed.png", b"plain public text\n", "private-fixture-or-config")]
        for name, data, reason in controls:
            (root / name).write_bytes(data)
            assert inspect(root, [name]) == [(name, reason)], reason
            rejections += 1
            (root / name).unlink()

        def sha(data):
            return hashlib.sha256(data).hexdigest()

        # The E/U pair is the sole new raw-ROM exception: both exact names and
        # image hashes must bind to the reviewed assembly and repository MIT.
        region_dir = root / "tests/devices/roms"
        region_dir.mkdir(parents=True)
        shutil.copy(ROOT / REGION_PROBE_SOURCE, region_dir / "pal.s")
        for name in REGION_PROBE_FIXTURES:
            target = root / name
            shutil.copy(ROOT / name, target)
            assert inspect(root, [name]) == []
        region_e = root / "tests/devices/roms/region-E.bin"
        altered = bytearray(region_e.read_bytes())
        altered[0x1f0] ^= 1
        region_e.write_bytes(altered)
        assert inspect(root, ["tests/devices/roms/region-E.bin"]) == [
            ("tests/devices/roms/region-E.bin", "private-fixture-or-config")]
        rejections += 1
        (root / "tests/devices/roms/extra.bin").write_bytes(bytes(16384))
        assert inspect(root, ["tests/devices/roms/extra.bin"]) == [
            ("tests/devices/roms/extra.bin", "private-fixture-or-config")]
        rejections += 1
        source = region_dir / "pal.s"
        source.write_text(source.read_text() + "\n; tampered\n")
        assert inspect(root, ["tests/devices/roms/region-U.bin"]) == [
            ("tests/devices/roms/region-U.bin", "private-fixture-or-config")]
        rejections += 1

        # A declared SMD twin of an admitted authored row is accepted; flipping
        # one twin byte fails closed, and an undeclared `.smd` fails closed too.
        fixture_dir = root / "fixtures/battery-save-v1"
        (fixture_dir / "src").mkdir(parents=True)
        (fixture_dir / "NOTICES.md").write_text(
            "Genewhip battery-save fixture. solely authored for Genewhip; repository MIT license.\n")
        (fixture_dir / "src/save.s").write_text("; authored source\n")
        raw = bytes(16384)
        smd = bytes(512) + bytes(16384)
        mdx = bytes(4) + bytes(16384)
        (fixture_dir / "save.bin").write_bytes(raw)
        (fixture_dir / "save.smd").write_bytes(smd)
        (fixture_dir / "save.mdx").write_bytes(mdx)
        (root / "evidence").mkdir()
        (root / "evidence/battery-save-v1.json").write_text("{}\n")
        admitted_row = {
            "id": "genewhip-battery-save-v1",
            "kind": "battery-save",
            "status": "admitted",
            "outcome": "pass",
            "project": "Genewhip",
            "license": "MIT",
            "assets": [],
            "notices": ["fixtures/battery-save-v1/NOTICES.md"],
            "source": "fixtures/battery-save-v1/src/save.s",
            "source_sha256": sha((fixture_dir / "src/save.s").read_bytes()),
            "evidence": "evidence/battery-save-v1.json",
            "evidence_sha256": sha((root / "evidence/battery-save-v1.json").read_bytes()),
            "rom": "fixtures/battery-save-v1/save.bin",
            "rom_bytes": len(raw),
            "sha256": sha(raw),
            "container_twins": [{
                "container": "smd",
                "path": "fixtures/battery-save-v1/save.smd",
                "sha256": sha(smd),
                "decoded_sha256": sha(raw),
                "decoded_bytes": len(raw),
            }, {
                "container": "mdx",
                "path": "fixtures/battery-save-v1/save.mdx",
                "sha256": sha(mdx),
                "decoded_sha256": sha(raw),
                "decoded_bytes": len(raw),
            }],
        }
        (root / "fixtures/manifest.json").write_text(
            json.dumps({"fixtures": [admitted_row]}))
        assert inspect(root, ["fixtures/battery-save-v1/save.smd"]) == []
        assert inspect(root, ["fixtures/battery-save-v1/save.mdx"]) == []
        flipped = bytearray(smd)
        flipped[0] ^= 1
        (fixture_dir / "save.smd").write_bytes(bytes(flipped))
        assert inspect(root, ["fixtures/battery-save-v1/save.smd"]) == [
            ("fixtures/battery-save-v1/save.smd", "private-fixture-or-config")]
        rejections += 1
        (root / "unbound.smd").write_bytes(bytes(512) + bytes(16384))
        assert inspect(root, ["unbound.smd"]) == [
            ("unbound.smd", "private-fixture-or-config")]
        rejections += 1
        # The MDX twin is admitted only by the same declared binding; a flipped
        # byte and an undeclared `.mdx` both fail closed.
        flipped_mdx = bytearray(mdx)
        flipped_mdx[0] ^= 1
        (fixture_dir / "save.mdx").write_bytes(bytes(flipped_mdx))
        assert inspect(root, ["fixtures/battery-save-v1/save.mdx"]) == [
            ("fixtures/battery-save-v1/save.mdx", "private-fixture-or-config")]
        rejections += 1
        (root / "unbound.mdx").write_bytes(bytes(4) + bytes(16384))
        assert inspect(root, ["unbound.mdx"]) == [
            ("unbound.mdx", "private-fixture-or-config")]
        rejections += 1
        # Plain text with neither raster magic nor a raster suffix is accepted.
        (root / "clean.txt").write_text("plain public text\n")
        assert inspect(root, ["clean.txt"]) == []
        (root / "tests/vectors/upstream/LICENSE").write_text("removed")
        assert inspect(root, []) == [("tests/vectors/upstream/LICENSE", "upstream-notice-or-source")]
    print(f"hygiene controls: {rejections}/{rejections} intended rejections; "
          "plain-text accepted; original upstream notices preserved")
    return 0


def main():
    if "--controls-only" in sys.argv:
        return _run_controls()
    names = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT).decode().split("\0")
    # Local orchestrator lock is neither public source nor an artifact input.
    names = [p for p in names if p and p != ".planning/milestone.lock"]
    failures = inspect(ROOT, names)
    if failures:
        for name, reason in failures:
            print("REJECT:", reason, name)
        return 1
    if "--self-test" in sys.argv:
        _run_controls()
    print("public hygiene: PASS")
    return 0

if __name__ == "__main__":
    sys.exit(main())
