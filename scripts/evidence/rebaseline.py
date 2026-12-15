#!/usr/bin/env python3
"""Bounded re-baseline harness for the private 2026-12-10 observations.

The harness reads a private index, assembles one ``genewhip-bootcheck-v1``
record per named case, validates every record with the committed validator, and
projects a public aggregate through an explicit allowlist. It uses only the
Python standard library.

When the private commercial ROMs are absent (the only state this workspace can
honestly observe), each case yields ``outcome: unknown`` with reason
``private-rom-not-available``, null fixture and input digests, and
``rebaseline.disposition: unknown``. The harness refuses to emit any other
disposition while the ROM is missing; no run row is fabricated.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile

MAX_INDEX_BYTES = 1024 * 1024
MAX_ROM_BYTES = 4 * 1024 * 1024  # matches the core's GW_MAX_ROM_SIZE
PROFILE = "va3-ntsc-u-v1"
CANDIDATE_DESCRIPTOR = "genewhip-candidate-v0.5"
ROM_FIELDS = 300
ROW_TIMEOUT_SECONDS = 120
INPUT_NONE_DESCRIPTOR = {"program": "none"}
DISPOSITIONS = ("reproduced", "resolved", "changed-cause", "not-reproduced", "unknown")
PRIOR_OBSERVATIONS = (
    "working-control", "core-black-frames", "black-on-launch",
    "content-load-rejection", "partial-render", "progression-stall",
    "region-warning",
)
CASE_KEYS = frozenset({
    "case_id", "private_title", "prior_observation", "rom_filename", "disposition",
})
CASE_ID_RE = re.compile(r"^case-[0-9]{3}$")


class Invalid(ValueError):
    """A configuration, index or record that does not satisfy the contract."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(encoded)


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def read_bounded(path: pathlib.Path) -> bytes:
    """Read one bounded, regular file without executing or following a FIFO."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise Invalid("file-unreadable") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise Invalid("file-not-regular")
        chunks = []
        remaining = MAX_INDEX_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as error:
        raise Invalid("file-unreadable") from error
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    if len(raw) > MAX_INDEX_BYTES:
        raise Invalid("file-too-large")
    if not raw:
        raise Invalid("file-empty")
    return raw


def public_path(value: object) -> bool:
    """A repository-relative path with no absolute, parent or drive segment."""
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("/") or "\\" in value or ":" in value:
        return False
    return ".." not in pathlib.PurePosixPath(value).parts


def git_identity(root: pathlib.Path) -> tuple[str, str]:
    revision = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True).stdout.strip()
    changes = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain"],
        capture_output=True, text=True, check=True).stdout
    return revision, ("clean" if not changes.strip() else "dirty")


def host_identity() -> str:
    uname = getattr(os, "uname", None)
    system = uname().sysname if uname else sys.platform
    machine = uname().machine if uname else "unknown"
    return canonical_sha256({
        "os": system,
        "arch": machine,
        "host_class": "desktop",
        "build_configuration": "Release",
    })


def source_identity(revision: str, state: str) -> str:
    return canonical_sha256({
        "candidate": CANDIDATE_DESCRIPTOR,
        "revision": revision,
        "state": state,
    })


def build_identity(headless: pathlib.Path | None) -> str:
    if headless is not None and headless.is_file():
        return sha256_file(headless)
    return canonical_sha256({"candidate": CANDIDATE_DESCRIPTOR})


def load_index(path: pathlib.Path) -> list[dict]:
    raw = read_bounded(path)
    try:
        index = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise Invalid("index-json") from error
    if not isinstance(index, dict):
        raise Invalid("index-not-object")
    if index.get("schema") != "genewhip-phase15-rebaseline-index-v1":
        raise Invalid("index-schema")
    if not public_path(index.get("source_note")):
        raise Invalid("index-source-note")
    cases = index.get("cases")
    if not isinstance(cases, list) or not cases:
        raise Invalid("index-empty")
    seen = set()
    for case in cases:
        validate_case(case)
        if case["case_id"] in seen:
            raise Invalid(f"duplicate-case-{case['case_id']}")
        seen.add(case["case_id"])
    return cases


def validate_case(case: object) -> None:
    if not isinstance(case, dict):
        raise Invalid("case-not-object")
    extra = sorted(set(case) - CASE_KEYS)
    missing = sorted(CASE_KEYS - set(case))
    if missing:
        raise Invalid(f"case-missing-{missing[0]}")
    if extra:
        raise Invalid(f"case-extra-{extra[0]}")
    if not isinstance(case["case_id"], str) or not CASE_ID_RE.fullmatch(case["case_id"]):
        raise Invalid("case-id")
    if not isinstance(case["private_title"], str) or not case["private_title"].strip():
        raise Invalid("case-title")
    if case["prior_observation"] not in PRIOR_OBSERVATIONS:
        raise Invalid("case-prior-observation")
    if not public_path(case["rom_filename"]):
        raise Invalid("case-rom-filename")
    if case["disposition"] not in DISPOSITIONS:
        raise Invalid("case-disposition")


def resolve_rom(case: dict, rom_dir: pathlib.Path | None) -> pathlib.Path | None:
    """Resolve a regular, non-symlink ROM under ``rom_dir`` or return None.

    Missing files, empty directories, symlinks (including in-root symlinks)
    and any path that escapes the supplied root all map to the absent-ROM path
    rather than crashing.
    """
    if rom_dir is None or not public_path(case["rom_filename"]):
        return None
    raw = rom_dir / case["rom_filename"]
    try:
        if stat.S_ISLNK(os.lstat(raw).st_mode):
            return None
    except OSError:
        return None
    candidate = raw.resolve()
    try:
        candidate.relative_to(rom_dir.resolve())
    except ValueError:
        return None
    try:
        mode = os.lstat(candidate).st_mode
    except OSError:
        return None
    if not stat.S_ISREG(mode):
        return None
    return candidate


def parse_observation(text: str) -> dict | None:
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("REJECT:"):
            line = line[len("REJECT:"):].strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("schema") == "genewhip-observation-v1":
            return record
    return None


def run_rom(headless: pathlib.Path | None, rom: pathlib.Path) -> dict:
    """Run gw_headless once over a bounded field count and return the typed load.

    The typed load object is the core's authoritative stage and reason. A
    successful load is not visible progression; the caller keeps the record at
    outcome unknown and reached_stage load.
    """
    if headless is None or not headless.is_file():
        raise Invalid("rom-present-needs-headless")
    try:
        result = subprocess.run(
            [str(headless), str(rom), "--fields", str(ROM_FIELDS), "--peek", "0", "2"],
            capture_output=True, text=True, timeout=ROW_TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired as error:
        raise Invalid("rom-run-timeout") from error
    observation = parse_observation(result.stdout) or parse_observation(result.stderr)
    if observation is None or not isinstance(observation.get("load"), dict):
        raise Invalid("rom-observation-missing")
    return observation


def build_rom_record(case: dict, rom: pathlib.Path, observation: dict,
                     revision: str, state: str, build_id: str, host_id: str,
                     source_id: str) -> dict:
    """A ROM-present record that stays at load stage and never claims a pass."""
    load = observation["load"]
    if rom.stat().st_size > MAX_ROM_BYTES:
        # Bound the hashed source: a file the core rejects as input-too-large
        # must not stream an unbounded amount of data before a record exists.
        raise Invalid("rom-too-large")
    record = build_record(case, revision, state, build_id, host_id, source_id)
    record["fixture"]["sha256"] = sha256_file(rom)
    record["input"]["sha256"] = canonical_sha256(INPUT_NONE_DESCRIPTOR)
    record["reason"] = load["reason"]
    record["reached_stage"] = "load"
    record["observation"] = {"sha256": canonical_sha256(load)}
    return record


def build_record(case: dict, revision: str, state: str, build_id: str,
                 host_id: str, source_id: str) -> dict:
    return {
        "schema": "genewhip-bootcheck-v1",
        "visibility": "private",
        "outcome": "unknown",
        "reason": "private-rom-not-available",
        "reached_stage": "load",
        "fixture": {"id": case["case_id"], "sha256": None},
        "source": {"revision": revision, "state": state},
        "build": {"identity": build_id},
        "profile": PROFILE,
        "input": {"program": "none", "sha256": None},
        "settings": {
            "diagnostics": False,
            "audio_rate_hz": 0,
            "save_profile": "none",
            "mapper_profile": "none",
            "reset_policy": "deterministic-zero",
        },
        "host": {"identity": host_id},
        "rebaseline": {
            "disposition": case["disposition"],
            "prior_observation": case["prior_observation"],
        },
        "identities": {"source_sha256": source_id, "candidate_sha256": build_id},
    }


def project_public(records: list[dict]) -> dict:
    """Project the public aggregate through an explicit key allowlist."""
    counts = {disposition: 0 for disposition in DISPOSITIONS}
    sanitized = []
    for record in records:
        disposition = record["rebaseline"]["disposition"]
        counts[disposition] += 1
        sanitized.append({
            "case_id": record["fixture"]["id"],
            "disposition": disposition,
        })
    return {
        "schema": "genewhip-phase15-rebaseline-summary-v1",
        "denominator": {"named_cases": len(records)},
        "counts": counts,
        "sanitized_cases": sanitized,
    }


def validate_records(records: list[dict], bootcheck: pathlib.Path) -> None:
    with tempfile.TemporaryDirectory(prefix="gw-rebaseline-validate-") as directory:
        paths = []
        for record in records:
            path = pathlib.Path(directory) / f"{record['fixture']['id']}.json"
            path.write_text(json.dumps(record, sort_keys=True))
            paths.append(str(path))
        result = subprocess.run(
            [sys.executable, "-I", str(bootcheck), "--validate", *paths],
            capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise Invalid(f"record-validation: {result.stderr.strip()}")


def write_json(path: pathlib.Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def self_test(headless: pathlib.Path | None, bootcheck: pathlib.Path,
              root: pathlib.Path) -> None:
    """Prove the ROM-present path on the lawful authored control.

    Builds a temporary one-case index pointing at the admitted control, runs
    the ROM-present path twice, validates the record, asserts the digest binds
    to the manifest row and that the record is deterministic. It never writes
    into the tracked ledger.
    """
    if headless is None or not headless.is_file():
        raise Invalid("self-test-needs-headless")
    manifest = json.loads((root / "fixtures" / "manifest.json").read_text())
    row = next((entry for entry in manifest.get("fixtures", [])
                if entry.get("id") == "genewhip-triage-control-v1"), None)
    if row is None:
        raise Invalid("self-test-manifest-row")
    rom_dir = root / "fixtures" / "triage-controls"
    case = {
        "case_id": "case-001",
        "private_title": "authored-control",
        "prior_observation": "working-control",
        "rom_filename": "control.bin",
        "disposition": "unknown",
    }
    rom = resolve_rom(case, rom_dir)
    if rom is None:
        raise Invalid("self-test-control-missing")
    revision, state = git_identity(root)
    build_id = build_identity(headless)
    host_id = host_identity()
    source_id = source_identity(revision, state)
    first = build_rom_record(case, rom, run_rom(headless, rom),
                             revision, state, build_id, host_id, source_id)
    second = build_rom_record(case, rom, run_rom(headless, rom),
                              revision, state, build_id, host_id, source_id)
    if json.dumps(first, sort_keys=True) != json.dumps(second, sort_keys=True):
        raise Invalid("self-test-nondeterministic")
    if first["fixture"]["sha256"] != row.get("sha256"):
        raise Invalid("self-test-digest")
    if first["outcome"] != "unknown" or first["reached_stage"] != "load":
        raise Invalid("self-test-outcome")
    validate_records([first], bootcheck)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=pathlib.Path, default=None)
    parser.add_argument("--record-dir", type=pathlib.Path, default=None)
    parser.add_argument("--public-summary", type=pathlib.Path, default=None)
    parser.add_argument("--headless", type=pathlib.Path, default=None)
    parser.add_argument("--bootcheck", type=pathlib.Path, required=True)
    parser.add_argument("--dry-run", action="store_true",
                        help="assemble and print records without writing them")
    parser.add_argument("--write", action="store_true",
                        help="write one private record per case to --record-dir")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--case", default=None, help="one sanitized case id")
    parser.add_argument("--expect-count", type=int, default=None,
                        help="require exactly this many index cases (contract mode)")
    parser.add_argument("--rom-dir", type=pathlib.Path, default=None)
    parser.add_argument("--self-test", action="store_true",
                        help="prove the ROM-present path on the authored control")
    args = parser.parse_args(argv)

    root = pathlib.Path(__file__).resolve().parents[2]
    try:
        if args.self_test:
            self_test(args.headless, args.bootcheck, root)
            print("rebaseline: pass")
            return 0
        if args.index is None:
            raise Invalid("index-required")
        cases = load_index(args.index)
        if args.expect_count is not None:
            if args.expect_count < 2:
                raise Invalid("expect-count-too-small")
            if len(cases) != args.expect_count:
                raise Invalid(f"index-count-{len(cases)}-expected-{args.expect_count}")
        if args.case is not None:
            cases = [case for case in cases if case["case_id"] == args.case]
            if not cases:
                raise Invalid("case-not-found")
        if args.limit is not None:
            cases = cases[:args.limit]

        revision, state = git_identity(root)
        build_id = build_identity(args.headless)
        host_id = host_identity()
        source_id = source_identity(revision, state)
        records = []
        for case in cases:
            rom = resolve_rom(case, args.rom_dir)
            if rom is None:
                if case["disposition"] != "unknown":
                    raise Invalid(f"disposition-guard-{case['case_id']}")
                records.append(build_record(case, revision, state, build_id,
                                            host_id, source_id))
            else:
                records.append(build_rom_record(
                    case, rom, run_rom(args.headless, rom),
                    revision, state, build_id, host_id, source_id))

        validate_records(records, args.bootcheck)

        if args.write:
            if args.record_dir is None:
                raise Invalid("write-requires-record-dir")
            for record in records:
                write_json(args.record_dir / f"{record['fixture']['id']}.json", record)
        if args.dry_run or not args.write:
            for record in records:
                print(json.dumps(record, sort_keys=True))
        if args.public_summary is not None:
            write_json(args.public_summary, project_public(records))
    except Invalid as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1
    print("rebaseline: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
