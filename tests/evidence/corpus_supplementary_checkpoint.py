#!/usr/bin/env python3
"""Validate and publish the Phase 12 supplementary checkpoint references.

The Phase 10 battery-save and Phase 11 Sega mapper checkpoints are immutable
Phase 12 inputs. This tool references each committed record by repository-relative
path and SHA-256, asserts its fixture, ROM and source identities against the
Phase 12 corpus registry and the admitted fixture manifest, and re-runs the
record's own capture-and-compare path (`phase10_save_checkpoint.py`, which has no
``--check`` flag and compares against the committed record without rewriting it)
and the mapper ``--check`` command. Nothing tracked is rewritten.

Both rows are labelled ``role: supplementary`` with
``excluded_from_playable_denominator: true``; the playable denominator stays 3.
A non-pass RetroArch lane keeps its reason (and human check where one exists) and
is never promoted to pass. ``--check`` re-reads the referenced records and
rejects a mutated stable field, so the binding is falsifiable.

Records carry repository-relative paths and digests only: no ROM bytes, save
bytes, absolute home paths, emails or personal names.
"""
import argparse
import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DEFAULT = ROOT / "evidence" / "phase12-supplementary-checkpoints.json"
REGISTRY_DEFAULT = ROOT / "evidence" / "phase12-corpus.json"
MANIFEST_PATH = ROOT / "fixtures" / "manifest.json"
SCHEMA = "genewhip-phase12-supplementary-checkpoints-v1"
PLAYABLE_DENOMINATOR = 3
EXPECTED_FIXTURES = ("genewhip-battery-save-v1", "genewhip-sega-mapper-v1")
ALLOWED_LANES = {"pass", "human-only", "unknown", "skipped"}
STABLE_KEYS = (
    "checkpoint_record",
    "checkpoint_record_sha256",
    "checkpoint_schema",
    "fixture_id",
    "fixture_rom_sha256",
    "fixture_profile",
    "fixture_oracle",
    "source_revision",
    "source_state",
    "core_identity",
    "input_identity",
    "host",
    "retroarch",
    "visible_review_status",
)


class PrivacyError(ValueError):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot read {path}: {error}")


def display(path):
    path = Path(path)
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def assert_public(value):
    if isinstance(value, str):
        if "/Users/" in value or "/home/" in value or "/private/var/" in value \
                or "@" in value:
            raise PrivacyError("public evidence privacy rejection")
    elif isinstance(value, dict):
        for key, item in value.items():
            assert_public(key)
            assert_public(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            assert_public(item)


def load_registry(path):
    registry = read_json(path)
    if registry.get("schema") != "genewhip-phase12-corpus-v1":
        raise SystemExit("registry schema is not genewhip-phase12-corpus-v1")
    rows = [row for row in registry["rows"] if row.get("role") == "supplementary"]
    found = {row["fixture_id"] for row in rows}
    if found != set(EXPECTED_FIXTURES):
        raise SystemExit("supplementary registry rows are not the expected two: "
                         + ", ".join(sorted(found)))
    return {row["fixture_id"]: row for row in rows}


def load_manifest():
    manifest = read_json(MANIFEST_PATH)
    return {row["id"]: row for row in manifest["fixtures"]}


def validate_retroarch(retroarch):
    if not isinstance(retroarch, dict):
        raise ValueError("retroarch lane is missing")
    status = retroarch.get("status")
    if status not in ALLOWED_LANES:
        raise ValueError(f"retroarch status {status!r} is outside {sorted(ALLOWED_LANES)}")
    if status != "pass":
        if not str(retroarch.get("reason") or "").strip():
            raise ValueError("a non-pass RetroArch lane must record a reason")
        return
    if not (retroarch.get("screenshot_sha256") or retroarch.get("human_observation")
            or retroarch.get("observation")):
        raise ValueError("a pass lane requires a screenshot hash or recorded human observation")


def validate_checkpoint(registry_row, manifest_row, record):
    """Assert the committed record is current, bound and honest."""
    fixture_id = registry_row["fixture_id"]
    fixture = record.get("fixture") or {}
    if fixture.get("id") != fixture_id:
        raise ValueError(f"{fixture_id}: checkpoint fixture id is {fixture.get('id')!r}")
    rom_sha = fixture.get("rom_sha256")
    if rom_sha != registry_row["rom_sha256"]:
        raise ValueError(f"{fixture_id}: checkpoint ROM SHA-256 differs from the registry")
    if rom_sha != manifest_row["sha256"]:
        raise ValueError(f"{fixture_id}: checkpoint ROM SHA-256 differs from the manifest")
    if registry_row["source_sha256"] != manifest_row["source_sha256"]:
        raise ValueError(f"{fixture_id}: registry source SHA-256 differs from the manifest")

    if not record.get("source_revision") or not record.get("source_state"):
        raise ValueError(f"{fixture_id}: missing source identity")
    core = record.get("core_build") or record.get("core") or {}
    if not core.get("identity"):
        raise ValueError(f"{fixture_id}: missing core build identity")
    if not record.get("host") or not all(
            record["host"].get(key) for key in ("system", "release", "machine")):
        raise ValueError(f"{fixture_id}: missing host identity")
    if not fixture:
        raise ValueError(f"{fixture_id}: missing fixture identity")

    if fixture_id == "genewhip-battery-save-v1":
        schedule = record.get("input_schedule") or {}
        if not isinstance(schedule.get("fields"), int) or "events" not in schedule:
            raise ValueError(f"{fixture_id}: missing input identity")
        oracle = (fixture.get("oracle") or {})
        if not oracle.get("oracle_id"):
            raise ValueError(f"{fixture_id}: missing authored oracle identity")
        oracle_identity = {"oracle_id": oracle["oracle_id"],
                           "schema": oracle.get("schema")}
        input_identity = {"kind": "save-continuation-reference",
                          "fields": schedule["fields"], "events": schedule["events"]}
    else:
        schedule = record.get("input") or {}
        if "events" not in schedule or "schedule" not in schedule:
            raise ValueError(f"{fixture_id}: missing input identity")
        oracle = record.get("oracle") or {}
        if not oracle.get("oracle_id") or not oracle.get("sha256"):
            raise ValueError(f"{fixture_id}: missing authored oracle identity")
        oracle_identity = {"oracle_id": oracle["oracle_id"], "sha256": oracle["sha256"]}
        input_identity = {"kind": "mapper-reference",
                          "events": schedule["events"], "schedule": schedule["schedule"]}

    retroarch = record.get("retroarch") or {}
    validate_retroarch(retroarch)
    review = record.get("visible_review") or {}
    if not review.get("status"):
        raise ValueError(f"{fixture_id}: missing human review state")

    return {
        "fixture_id": fixture_id,
        "checkpoint_record": registry_row["checkpoint"]["record"],
        "checkpoint_record_sha256": sha256_file(ROOT / registry_row["checkpoint"]["record"]),
        "checkpoint_schema": record.get("schema"),
        "fixture_rom_sha256": rom_sha,
        "fixture_profile": fixture.get("profile"),
        "fixture_oracle": oracle_identity,
        "source_revision": record["source_revision"],
        "source_state": record["source_state"],
        "core_identity": {key: core.get(key) for key in
                          ("identity", "identity_source_revision", "identity_source_state")},
        "input_identity": input_identity,
        "host": record["host"],
        "retroarch": retroarch,
        "visible_review_status": review["status"],
    }


def run(command, label):
    result = subprocess.run([str(item) for item in command], cwd=ROOT,
                            capture_output=True, text=True, timeout=180)
    if result.returncode != 0:
        raise SystemExit(f"{label} failed ({result.returncode}):\n"
                         f"{result.stdout}\n{result.stderr}")
    print(f"{label}: pass")
    return result


def run_checkpoint_commands(rows, manifest_rows, headless, desktop):
    for label, path in (("headless", headless), ("desktop", desktop)):
        if not Path(path).is_file():
            raise SystemExit(f"missing {label}: {path}")
    battery = rows["genewhip-battery-save-v1"]
    mapper = rows["genewhip-sega-mapper-v1"]
    run([sys.executable, "-I", ROOT / "tests/evidence/phase10_save_checkpoint.py",
         "--headless", headless, "--desktop", desktop,
         "--fixture", ROOT / battery["rom"]], "battery-save capture-and-compare")
    run([sys.executable, "-I", ROOT / "tests/evidence/mapper_visible_checkpoint.py",
         "--check", "--headless", headless, "--desktop", desktop,
         "--fixture", ROOT / mapper["rom"],
         "--oracle", ROOT / "fixtures/sega-mapper-v1/oracle.json"],
        "sega-mapper checkpoint check")


def build_document(rows, manifest_rows):
    records = []
    for fixture_id in EXPECTED_FIXTURES:
        row = rows[fixture_id]
        record = read_json(ROOT / row["checkpoint"]["record"])
        stable = validate_checkpoint(row, manifest_rows[fixture_id], record)
        stable.update({
            "title": row["title"],
            "role": "supplementary",
            "excluded_from_playable_denominator": True,
        })
        records.append(stable)
    document = {
        "schema": SCHEMA,
        "version": 1,
        "playable_denominator": PLAYABLE_DENOMINATOR,
        "supplementary_count": len(records),
        "rows": sorted(records, key=lambda item: item["fixture_id"]),
    }
    assert_public(document)
    return document


def check_document(document, rows, manifest_rows):
    if document.get("schema") != SCHEMA:
        raise SystemExit(f"reference schema is not {SCHEMA}")
    if document.get("playable_denominator") != PLAYABLE_DENOMINATOR:
        raise SystemExit("the playable denominator is not 3")
    recorded = {row.get("fixture_id"): row for row in document.get("rows", [])}
    if set(recorded) != set(EXPECTED_FIXTURES):
        raise SystemExit("reference rows are not the expected supplementary two")
    for fixture_id in EXPECTED_FIXTURES:
        row = recorded[fixture_id]
        if row.get("role") != "supplementary" or \
                row.get("excluded_from_playable_denominator") is not True:
            raise SystemExit(f"{fixture_id}: row is not supplementary/excluded")
        record = read_json(ROOT / rows[fixture_id]["checkpoint"]["record"])
        stable = validate_checkpoint(rows[fixture_id], manifest_rows[fixture_id], record)
        for key in STABLE_KEYS:
            if row.get(key) != stable[key]:
                raise SystemExit(f"{fixture_id}: stable field {key} drifted from the checkpoint")
        if len(str(row.get("checkpoint_record_sha256"))) != 64:
            raise SystemExit(f"{fixture_id}: checkpoint record digest is not a SHA-256")
    # Falsifiability: a mutated stable field must be rejected by the validator.
    probe_row = rows[EXPECTED_FIXTURES[0]]
    probe_record = read_json(ROOT / probe_row["checkpoint"]["record"])
    mutated = copy.deepcopy(probe_record)
    mutated["fixture"]["rom_sha256"] = "0" * 64
    try:
        validate_checkpoint(probe_row, manifest_rows[EXPECTED_FIXTURES[0]], mutated)
    except ValueError:
        pass
    else:
        raise SystemExit("mutated checkpoint record was not rejected")
    assert_public(document)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true",
                      help="validate, run the checkpoint checks and write the reference")
    mode.add_argument("--check", action="store_true",
                      help="re-read and compare the reference against the checkpoints")
    parser.add_argument("--registry", type=Path, default=REGISTRY_DEFAULT)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    parser.add_argument("--record", type=Path, default=None,
                        help="reference document override for --check (defaults to --out)")
    parser.add_argument("--headless", type=Path, default=None)
    parser.add_argument("--desktop", type=Path, default=None)
    args = parser.parse_args()

    rows = load_registry(args.registry)
    manifest_rows = load_manifest()

    if args.write:
        if args.headless is None or args.desktop is None:
            raise SystemExit("--write requires --headless and --desktop")
        run_checkpoint_commands(rows, manifest_rows, args.headless.resolve(),
                                args.desktop.resolve())
        document = build_document(rows, manifest_rows)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
        print(f"wrote {display(args.out)}")
        return

    reference = args.record if args.record is not None else args.out
    document = read_json(reference)
    check_document(document, rows, manifest_rows)
    print(f"check: supplementary references match their committed checkpoints "
          f"({display(reference)})")


if __name__ == "__main__":
    main()
