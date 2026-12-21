#!/usr/bin/env python3
"""Aggregate and validate the Phase 12 combined corpus checkpoint record.

``--aggregate`` binds the three playable per-fixture checkpoint records, their
three stock RetroArch records and the supplementary reference file into
``evidence/phase12-corpus-checkpoint.json`` by repository-relative path and
SHA-256. The aggregate is written atomically and refuses to replace different
committed bytes unless ``--refresh`` is given; an identical aggregate is left
untouched. ``--check`` is read-only and validates the bindings and the review
contract:

* a ``pass`` RetroArch lane requires ``checkpoint_verified``, a screenshot
  hash, a replay identity and ``screenshot.max_frames`` equal to the named
  checkpoint field;
* a non-pass lane requires a reason and a ``human_check`` and is never
  promoted to ``pass``;
* while ``visible_review.status`` is ``pending`` no human observation is
  required; once it is ``confirmed`` every playable row whose RetroArch lane is
  not ``pass`` must carry a ``human_observation`` with the checkpoint field, an
  observed screenshot SHA-256, the core/ROM identities and a ``confirmed``
  signal.

The record carries digests and repository-relative paths only: no ROM/save
bytes, screenshots, absolute home paths, emails or personal names.
"""
import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "genewhip-phase12-corpus-checkpoint-v1"
VISIBLE_SCHEMA = "genewhip-phase12-visible-checkpoint-v1"
RETROARCH_SCHEMA = "genewhip-phase12-retroarch-checkpoint-v1"
SUPPLEMENTARY_SCHEMA = "genewhip-phase12-supplementary-checkpoints-v1"
REGISTRY_DEFAULT = ROOT / "evidence" / "phase12-corpus.json"
RECORD_DEFAULT = ROOT / "evidence" / "phase12-corpus-checkpoint.json"
PLAYABLE_DENOMINATOR = 3
ALLOWED_RETROARCH_STATUSES = {"pass", "human-only", "unknown"}
REQUIRED_CONFIRMATION = "confirmed"


class RecordError(RuntimeError):
    pass


def display(path):
    path = Path(path)
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def sha256_file(path):
    digest = hashlib.sha256(Path(path).read_bytes())
    return digest.hexdigest()


def assert_public(value):
    if isinstance(value, str):
        if "/Users/" in value or "/home/" in value or "/private/var/" in value \
                or "@" in value:
            raise RecordError("public evidence privacy rejection")
    elif isinstance(value, dict):
        for key, item in value.items():
            assert_public(key)
            assert_public(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            assert_public(item)


def load_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise RecordError(f"cannot read {path}: {error}")


def load_registry(path):
    registry = load_json(path)
    if registry.get("schema") != "genewhip-phase12-corpus-v1":
        raise RecordError("registry schema is not genewhip-phase12-corpus-v1")
    return registry


def playable_rows(registry):
    return [row for row in registry["rows"] if row["role"] == "playable"]


def checkpoint_name(row):
    checkpoint = row["checkpoint"]
    title = row["title"]
    field = checkpoint.get("capture_field")
    attempt_tick = checkpoint.get("capture_attempt_tick")
    if attempt_tick:
        return (f"{title} attempt {attempt_tick['attempt']} terminal "
                f"field {field}")
    return f"{title} field {field}"


def row_binding(registry, checkpoint_doc, checkpoint_path, retroarch_doc,
                retroarch_path):
    checkpoint = registry["checkpoint"]
    retroarch = registry["retroarch"]
    record_fixture = checkpoint_doc.get("fixture", {})
    if record_fixture.get("id") != registry["fixture_id"]:
        raise RecordError(f"{registry['fixture_id']}: checkpoint fixture mismatch")
    if record_fixture.get("rom_sha256") != registry["rom_sha256"]:
        raise RecordError(f"{registry['fixture_id']}: checkpoint ROM mismatch")
    field = checkpoint.get("capture_field")
    if retroarch_doc.get("checkpoint_field") != field:
        raise RecordError(f"{registry['fixture_id']}: retroarch field mismatch")
    if retroarch_doc.get("rom_sha256") != registry["rom_sha256"]:
        raise RecordError(f"{registry['fixture_id']}: retroarch ROM mismatch")
    status = retroarch_doc.get("status")
    if status not in ALLOWED_RETROARCH_STATUSES:
        raise RecordError(f"{registry['fixture_id']}: invalid retroarch status")
    ident = checkpoint_doc.get("input", {})
    return {
        "fixture_id": registry["fixture_id"],
        "title": registry["title"],
        "checkpoint_name": checkpoint_name(registry),
        "checkpoint_field": field,
        "checkpoint_record": display(checkpoint_path),
        "checkpoint_sha256": sha256_file(checkpoint_path),
        "retroarch_record": display(retroarch_path),
        "retroarch_sha256": sha256_file(retroarch_path),
        "retroarch_status": status,
        "identities": {
            "source": {"revision": checkpoint_doc.get("source_revision"),
                       "state": checkpoint_doc.get("source_state")},
            "core": checkpoint_doc.get("core_build", {}),
            "fixture": {"id": record_fixture.get("id"),
                        "path": record_fixture.get("path"),
                        "rom_sha256": record_fixture.get("rom_sha256"),
                        "rom_size": record_fixture.get("rom_size")},
            "input": {"mode": ident.get("mode"),
                      "positive_sha256": ident.get("positive_sha256"),
                      "control_sha256": ident.get("control_sha256"),
                      "positive_compiled_sha256": ident.get("positive_compiled_sha256"),
                      "control_compiled_sha256": ident.get("control_compiled_sha256")},
            "host": checkpoint_doc.get("host", {}),
        },
    }


def write_record(document, out, refresh=False):
    """Write the record atomically, refusing to overwrite different committed bytes.

    Returns ``True`` when the committed file changed and ``False`` when the
    aggregate already matched the committed bytes.
    """
    out = Path(out)
    assert_public(document)
    payload = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    out.parent.mkdir(parents=True, exist_ok=True)
    existing = out.read_bytes() if out.is_file() else None
    if existing == payload:
        return False
    if existing is not None and not refresh:
        raise RecordError("output drift; re-run with --refresh")
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(dir=out.parent, prefix=".corpus-checkpoint-",
                                         delete=False) as stream:
            temp_name = stream.name
            stream.write(payload)
        os.replace(temp_name, out)
        temp_name = None
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return True


def aggregate(inputs, out, registry_path=REGISTRY_DEFAULT, refresh=False):
    registry = load_registry(registry_path)
    expected = {row["fixture_id"]: row for row in playable_rows(registry)}
    checkpoints, retroarchs, supplementary_path, supplementary_doc = {}, {}, None, None
    for path in inputs:
        document = load_json(path)
        schema = document.get("schema")
        if schema == VISIBLE_SCHEMA:
            fixture = document.get("fixture", {}).get("id")
            if fixture in checkpoints:
                raise RecordError(f"duplicate checkpoint record for {fixture}")
            checkpoints[fixture] = (path, document)
        elif schema == RETROARCH_SCHEMA:
            fixture = document.get("fixture_id")
            if fixture in retroarchs:
                raise RecordError(f"duplicate retroarch record for {fixture}")
            retroarchs[fixture] = (path, document)
        elif schema == SUPPLEMENTARY_SCHEMA:
            if supplementary_path is not None:
                raise RecordError("duplicate supplementary reference")
            supplementary_path, supplementary_doc = path, document
        else:
            raise RecordError(f"{path}: unknown evidence schema {schema}")
    missing = sorted(set(expected) - set(checkpoints))
    if missing:
        raise RecordError("missing checkpoint records: " + ", ".join(missing))
    missing = sorted(set(expected) - set(retroarchs))
    if missing:
        raise RecordError("missing retroarch records: " + ", ".join(missing))
    unknown = sorted(set(checkpoints) - set(expected))
    if unknown:
        raise RecordError("checkpoint records outside the playable roster: "
                          + ", ".join(unknown))
    if supplementary_path is None:
        raise RecordError("missing supplementary reference")

    rows = [row_binding(expected[fixture], checkpoints[fixture][1],
                        checkpoints[fixture][0], retroarchs[fixture][1],
                        retroarchs[fixture][0])
            for fixture in sorted(expected)]
    supplementary = []
    for row in supplementary_doc.get("rows", []):
        supplementary.append({
            "fixture_id": row["fixture_id"],
            "checkpoint_record": row["checkpoint_record"],
            "checkpoint_record_sha256": row["checkpoint_record_sha256"],
            "excluded_from_playable_denominator":
                row.get("excluded_from_playable_denominator", True),
            "retroarch_status": (row.get("retroarch") or {}).get("status"),
            "visible_review_status": row.get("visible_review_status"),
            "reference": display(supplementary_path),
            "reference_sha256": sha256_file(supplementary_path),
        })
    document = {
        "schema": SCHEMA,
        "playable_denominator": PLAYABLE_DENOMINATOR,
        "playable_rows": rows,
        "supplementary_rows": supplementary,
        "visible_review": {
            "status": "pending",
            "required": "human",
            "resume_signal": REQUIRED_CONFIRMATION,
        },
    }
    changed = write_record(document, out, refresh)
    print(f"{'wrote' if changed else 'unchanged'} {display(out)} playable={len(rows)} "
          f"supplementary={len(supplementary)}")
    return document


def validate_retroarch(binding, document, record_dir):
    status = document.get("status")
    if status not in ALLOWED_RETROARCH_STATUSES:
        raise RecordError(f"{binding['fixture_id']}: invalid retroarch status")
    if document.get("checkpoint_field") != binding["checkpoint_field"]:
        raise RecordError(f"{binding['fixture_id']}: retroarch checkpoint field mismatch")
    if document.get("rom_sha256") != binding["identities"]["fixture"]["rom_sha256"]:
        raise RecordError(f"{binding['fixture_id']}: retroarch ROM identity mismatch")
    if status == "pass":
        screenshot = document.get("screenshot") or {}
        replay = (document.get("input") or {}).get("replay_sha256")
        if (document.get("checkpoint_verified") is not True or not screenshot.get("sha256")
                or screenshot.get("max_frames") != binding["checkpoint_field"]
                or not replay):
            raise RecordError(f"{binding['fixture_id']}: RetroArch pass violates the "
                              "checkpoint invariant")
    elif not document.get("reason") or not document.get("human_check"):
        raise RecordError(f"{binding['fixture_id']}: a non-pass RetroArch lane "
                          "requires a reason and human_check")
    del record_dir


def validate_human_observations(document):
    review = document.get("visible_review") or {}
    status = review.get("status")
    if status not in ("pending", "confirmed"):
        raise RecordError("visible_review status is not pending or confirmed")
    if review.get("resume_signal") != REQUIRED_CONFIRMATION:
        raise RecordError("visible_review resume signal is not confirmed")
    if status == "pending":
        return
    for row in document["playable_rows"]:
        if row["retroarch_status"] == "pass":
            continue
        observation = row.get("human_observation")
        if not isinstance(observation, dict):
            raise RecordError(f"{row['fixture_id']}: confirmed review requires a "
                              "human_observation")
        if observation.get("checkpoint_field") != row["checkpoint_field"]:
            raise RecordError(f"{row['fixture_id']}: observation checkpoint mismatch")
        if observation.get("observed_signal") != REQUIRED_CONFIRMATION:
            raise RecordError(f"{row['fixture_id']}: observation signal is not confirmed")
        if not observation.get("observed_at"):
            raise RecordError(f"{row['fixture_id']}: observation has no date")
        for key in ("screenshot_sha256", "core_sha256", "rom_sha256"):
            if len(str(observation.get(key) or "")) != 64:
                raise RecordError(f"{row['fixture_id']}: observation {key} is not "
                                  "a SHA-256 digest")


def check(document, fixture_id=None):
    if document.get("schema") != SCHEMA:
        raise RecordError(f"record schema is not {SCHEMA}")
    if document.get("playable_denominator") != PLAYABLE_DENOMINATOR:
        raise RecordError("playable denominator is not 3")
    rows = document.get("playable_rows") or []
    if len(rows) != PLAYABLE_DENOMINATOR:
        raise RecordError("record does not contain three playable rows")
    fixtures = {row["fixture_id"] for row in rows}
    if len(fixtures) != PLAYABLE_DENOMINATOR:
        raise RecordError("playable rows are not distinct")
    if fixture_id is not None and fixture_id not in fixtures:
        raise RecordError(f"{fixture_id}: fixture is not in the combined record")
    for row in rows:
        for key in ("checkpoint_record", "checkpoint_sha256", "retroarch_record",
                    "retroarch_sha256"):
            if not row.get(key):
                raise RecordError(f"{row.get('fixture_id')}: missing {key}")
        checkpoint_path = ROOT / row["checkpoint_record"]
        retroarch_path = ROOT / row["retroarch_record"]
        if sha256_file(checkpoint_path) != row["checkpoint_sha256"]:
            raise RecordError(f"{row['fixture_id']}: checkpoint record digest drifted")
        if sha256_file(retroarch_path) != row["retroarch_sha256"]:
            raise RecordError(f"{row['fixture_id']}: retroarch record digest drifted")
        checkpoint_doc = load_json(checkpoint_path)
        if checkpoint_doc.get("fixture", {}).get("id") != row["fixture_id"]:
            raise RecordError(f"{row['fixture_id']}: checkpoint record fixture mismatch")
        if checkpoint_doc.get("registry_row", {}).get("checkpoint", {}) \
                .get("capture_field") != row["checkpoint_field"]:
            raise RecordError(f"{row['fixture_id']}: named checkpoint field mismatch")
        validate_retroarch(row, load_json(retroarch_path), retroarch_path.parent)
    for row in document.get("supplementary_rows") or []:
        if row.get("excluded_from_playable_denominator") is False:
            raise RecordError("a supplementary reference is counted in the denominator")
        if not row.get("checkpoint_record") or not row.get("checkpoint_record_sha256"):
            raise RecordError("supplementary reference is incomplete")
    validate_human_observations(document)
    assert_public(document)
    print(f"check: combined checkpoint is valid "
          f"({len(rows)} playable, {len(document.get('supplementary_rows') or [])} "
          f"supplementary, review={(document.get('visible_review') or {}).get('status')})")
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--aggregate", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--inputs", type=Path, nargs="+", default=None)
    parser.add_argument("--out", type=Path, default=RECORD_DEFAULT)
    parser.add_argument("--fixture-id", default=None)
    parser.add_argument("--registry", type=Path, default=REGISTRY_DEFAULT)
    parser.add_argument("--refresh", action="store_true",
                        help="replace a drifted aggregate (aggregate mode only)")
    args = parser.parse_args()
    try:
        if args.aggregate:
            if not args.inputs:
                raise RecordError("--aggregate requires --inputs")
            aggregate(args.inputs, args.out, args.registry, args.refresh)
            return 0
        if args.refresh:
            raise RecordError("--refresh is valid only with --aggregate")
        if args.fixture_id is not None and args.inputs:
            raise RecordError("--inputs is valid only with --aggregate")
        check(load_json(args.out), args.fixture_id)
        return 0
    except RecordError as error:
        print(f"corpus-checkpoint: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
