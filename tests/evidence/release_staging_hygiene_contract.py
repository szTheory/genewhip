#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fail-closed hygiene gate over the release staging set and the public denominator.

Reuses ``scripts/ci/public_hygiene.py`` (``scan_archive`` and ``scan_file``)
rather than defining a second scanner. Synthetic controls prove each rule is
live: a clean archive and sidecar are accepted, while a PNG-magic archive
member, a personal path in a sidecar and a raster-suffixed upload are rejected.

With ``--staging DIR`` every file under a real release staging directory is
scanned, archives through ``scan_archive`` and everything else through
``scan_file``. A missing or unreadable staging directory is itself a failure, so
the gate can never pass by silently skipping the scan.

The contract also checks the public denominator statement in
``docs/compatibility.md``: 43 of 43 named cases unknown with the separate
42-row authored-fixture denominator, grounded against the public summary
artifact and the manifest, and naming no commercial title.

Run isolated with ``-I``. Standard library only.
"""
from __future__ import annotations

import argparse
import importlib.util
import io
import json
import pathlib
import re
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
SENTENCE = ("43 of 43 named cases are unknown (reason: private-rom-not-available); "
            "the authored-fixture denominator is 42 and is separate and public.")
ARCHIVE_SUFFIXES = (".tar.gz", ".tgz", ".tar")
PNG_MAGIC = b"\x89PNG\r\n\x1a\n" + bytes(24)
PUBLIC_TITLE_MARKERS = ("Tank Battle", "RECURSION94")


def _load_hygiene(root):
    spec = importlib.util.spec_from_file_location(
        "release_staging_public_hygiene", root / "scripts/ci/public_hygiene.py")
    if spec is None or spec.loader is None:
        raise SystemExit(f"FAIL: cannot load scanner from {root}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_archive(path, members):
    with tarfile.open(path, "w:gz") as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def _check_personal_path(hygiene, directory):
    """A sidecar containing a personal home path must fail closed."""
    personal = directory / "personal.txt"
    personal.write_bytes(b"/" + b"Users" + b"/fixture/private/file\n")
    reasons = hygiene.scan_file(personal)
    personal.unlink()
    if "personal-path" not in reasons:
        raise SystemExit(f"FAIL: personal path in a sidecar was accepted: {reasons}")
    print("PASS: a personal path in a staging sidecar is rejected")


def _synthetic_controls(hygiene):
    with tempfile.TemporaryDirectory(prefix="gw-staging-hygiene-") as tmp:
        directory = pathlib.Path(tmp)
        clean = directory / "clean.tar.gz"
        _write_archive(clean, [("notes.txt", b"public notes\n"),
                               ("sidecar.json", b"{}\n")])
        dirty = directory / "dirty.tar.gz"
        _write_archive(dirty, [("capture.dat", PNG_MAGIC),
                               ("notes.txt", b"public notes\n")])

        if hygiene.scan_archive(clean) != []:
            raise SystemExit("FAIL: the clean archive was rejected")
        dirty_findings = hygiene.scan_archive(dirty)
        if not any("raster-image-bytes" in row["reasons"] for row in dirty_findings):
            raise SystemExit(f"FAIL: the PNG-magic archive member was accepted: {dirty_findings}")
        print("PASS: clean archive accepted; PNG-magic member rejected")

        sidecar = directory / "sidecar.txt"
        sidecar.write_text("public sidecar\n")
        if hygiene.scan_file(sidecar) != []:
            raise SystemExit("FAIL: the clean sidecar was rejected")
        sidecar.unlink()
        _check_personal_path(hygiene, directory)

        upload = directory / "upload.png"
        upload.write_text("plain public text\n")
        upload_reasons = hygiene.scan_file(upload)
        upload.unlink()
        if "private-fixture-or-config" not in upload_reasons:
            raise SystemExit(f"FAIL: a raster-suffixed upload was accepted: {upload_reasons}")
        print("PASS: a raster-suffixed upload is rejected by suffix")


def _scan_staging(hygiene, staging):
    staging = pathlib.Path(staging)
    if not staging.is_dir():
        raise SystemExit(f"FAIL: staging directory missing or unreadable: {staging}")
    findings = []
    for path in sorted(staging.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(staging).as_posix()
        if path.name.lower().endswith(ARCHIVE_SUFFIXES):
            for row in hygiene.scan_archive(path):
                findings.append((relative, row["member"], row["reasons"]))
        else:
            reasons = hygiene.scan_file(path)
            if reasons:
                findings.append((relative, None, reasons))
    if findings:
        for relative, member, reasons in findings:
            where = f"{relative}:{member}" if member else relative
            print("REJECT:", ",".join(sorted(reasons)), where)
        raise SystemExit(f"FAIL: {len(findings)} hygiene finding(s) in the staging set")
    print(f"PASS: staging set scanned with no findings: {staging}")


def _check_denominator(root):
    document = (root / "docs/compatibility.md").read_text()
    if SENTENCE not in document:
        raise SystemExit("FAIL: docs/compatibility.md is missing the 43/43-and-42 denominator statement")
    summary = json.loads((root / "evidence/phase15-rebaseline-summary.json").read_text())
    if summary["denominator"]["named_cases"] != 43:
        raise SystemExit("FAIL: the public summary denominator is not 43 named cases")
    if summary["counts"].get("unknown") != 43 or sum(summary["counts"].values()) != 43:
        raise SystemExit("FAIL: the public summary does not report 43 of 43 unknown")
    for row in summary["sanitized_cases"]:
        if not re.fullmatch(r"case-\d{3}", row["case_id"]):
            raise SystemExit(f"FAIL: a public case id is not sanitized: {row['case_id']}")
    manifest = json.loads((root / "fixtures/manifest.json").read_text())
    if len(manifest["fixtures"]) != 42:
        raise SystemExit("FAIL: the authored-fixture denominator is not 42")
    paragraph = next((block for block in document.split("\n\n") if SENTENCE in block), "")
    for marker in PUBLIC_TITLE_MARKERS:
        if marker in paragraph:
            raise SystemExit(f"FAIL: the denominator statement names a title: {marker}")
    if "`genewhip-" in paragraph:
        raise SystemExit("FAIL: the denominator statement names a fixture identity")
    print("PASS: the 43/43-and-42 denominator is grounded and names no title")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--staging", default=None,
                        help="real release staging directory to scan fail-closed")
    args = parser.parse_args()
    root = pathlib.Path(args.root).resolve()
    hygiene = _load_hygiene(root)
    _synthetic_controls(hygiene)
    if args.staging is not None:
        _scan_staging(hygiene, args.staging)
    _check_denominator(root)
    print("release staging hygiene: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
