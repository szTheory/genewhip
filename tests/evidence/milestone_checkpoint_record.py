#!/usr/bin/env python3
"""Aggregate and validate the Phase 13 milestone play checkpoint.

``--aggregate`` binds every committed Phase 10, 11, 12 and 13 checkpoint
record by repository-relative path and SHA-256 and writes the combined
``evidence/phase13-milestone-checkpoint.json`` plus its human-readable
Markdown roster. ``--check`` re-reads every source record, rebuilds the
expected record in memory and rejects:

* a changed source record digest or an identity mismatch;
* a missing phase, playable fixture or supplementary fixture;
* a Phase 12 stock-RetroArch lane promoted from ``unknown`` to ``pass``;
* a downloaded-release block that does not equal the committed adoption
  record or the committed Phase 10/11 save and mapper checkpoint values;
* a missing identity field, a missing or stale input record, or a privacy
  violation (absolute home path, email-like token or private bytes).

The record carries digests and repository-relative paths only. It never
contains ROM or save bytes, screenshots, absolute home paths, emails or
personal names.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "genewhip-phase13-milestone-checkpoint-v1"
RECORD_DEFAULT = ROOT / "evidence" / "phase13-milestone-checkpoint.json"
MARKDOWN_DEFAULT = (ROOT / ".planning" / "phases"
                    / "GW-13-v0-4-prerelease-and-milestone-play-checkpoint"
                    / "13-MILESTONE-PLAY-CHECKPOINT.md")

PHASE10 = ROOT / "evidence" / "phase10-save-checkpoint.json"
PHASE11 = ROOT / "evidence" / "sega-mapper-checkpoint.json"
PHASE12 = ROOT / "evidence" / "phase12-corpus-checkpoint.json"
PHASE12_REGISTRY = ROOT / "evidence" / "phase12-corpus.json"
PHASE12_SUPPLEMENTARY = ROOT / "evidence" / "phase12-supplementary-checkpoints.json"
RELEASE = ROOT / "evidence" / "phase13-release.json"
ADOPTION = ROOT / "evidence" / "phase13-adoption.json"
ADOPTION_MACOS = ROOT / "evidence" / "phase13-adoption-macos.json"
ADOPTION_LINUX = ROOT / "evidence" / "phase13-adoption-linux.json"

PHASE_ORDER = ["10", "11", "12", "13"]
SUPPLEMENTARY_FIXTURES = {"genewhip-battery-save-v1", "genewhip-sega-mapper-v1"}
PLAYABLE_FIXTURES = {"genewhip-independent-game-v2", "genewhip-phase5-a",
                     "genewhip-phase5-b"}
ALLOWED_RETROARCH_STATUSES = {"pass", "human-only", "unknown", "skipped"}
EXPECTED_RETROARCH_STATUS = {"10": "skipped", "11": "human-only", "12": "unknown",
                             "13": "not_applicable"}
REQUIRED_PHASE12_STATUS = {"unknown", "human-only"}
ASSET_COUNT = 11
PRIVATE_TOKENS = ("/Users/", "/home/", "/private/var/", "\\Users\\", "@")


class RecordError(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise RecordError(reason)


def display(path):
    path = Path(path)
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except (ValueError, OSError):
        return path.as_posix()


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def binding(path):
    return {"path": display(path), "sha256": sha256_file(path)}


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RecordError(f"cannot read {display(path)}: {error}")


def assert_public(value):
    if isinstance(value, str):
        for token in PRIVATE_TOKENS:
            if token in value:
                raise RecordError("public evidence privacy rejection")
    elif isinstance(value, dict):
        for key, item in value.items():
            assert_public(key)
            assert_public(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            assert_public(item)


def fixture_ref(document):
    fixture = document.get("fixture") or {}
    require(fixture.get("id"), "checkpoint fixture identity is missing")
    require(len(str(fixture.get("rom_sha256") or "")) == 64,
            f"{fixture.get('id')}: fixture digest is not a SHA-256")
    row = {"id": fixture["id"], "path": fixture.get("path"),
           "rom_sha256": fixture["rom_sha256"],
           "rom_size": fixture.get("rom_size")}
    if fixture.get("profile"):
        row["profile"] = fixture["profile"]
    return row


def phase_row(phase, title, checkpoints, retroarch, extra=None, bound=()):
    records = {}
    for path in bound:
        entry = binding(path)
        records[entry["path"]] = entry["sha256"]
    for checkpoint in checkpoints:
        for entry in checkpoint["checkpoint_records"]:
            records[entry["path"]] = entry["sha256"]
    revisions = []
    for checkpoint in checkpoints:
        if checkpoint["source_revision"] not in revisions:
            revisions.append(checkpoint["source_revision"])
    row = {
        "phase": phase,
        "title": title,
        "checkpoint_records": [{"path": path, "sha256": records[path]}
                               for path in sorted(records)],
        "source_revisions": revisions,
        "checkpoints": checkpoints,
        "retroarch_status": retroarch["status"],
        "retroarch": retroarch,
    }
    if extra:
        row.update(extra)
    return row


def phase10_row():
    document = load_json(PHASE10)
    require(document.get("schema") == "genewhip-phase10-save-checkpoint-v1",
            "phase 10 checkpoint schema mismatch")
    require(document.get("retroarch", {}).get("status") == "skipped",
            "phase 10 RetroArch lane is no longer the recorded skip")
    checkpoint = {
        "kind": "save-continuation",
        "name": "Battery Save v1 field 7 fresh-process save continuation",
        "checkpoint_records": [binding(PHASE10)],
        "source_revision": document.get("source_revision"),
        "source_state": document.get("source_state"),
        "core": document.get("core_build") or {},
        "fixtures": [fixture_ref(document)],
        "input_schedule": document.get("input_schedule") or {},
        "host": document.get("host") or {},
        "retroarch_status": document["retroarch"]["status"],
    }
    retroarch = {"status": document["retroarch"]["status"],
                 "reason": document["retroarch"].get("reason")}
    return phase_row("10", "Battery-Backed SRAM", [checkpoint], retroarch,
                     extra={"visible_review_status":
                            (document.get("visible_review") or {}).get("status")})


def phase11_row():
    document = load_json(PHASE11)
    require(document.get("schema") == "genewhip-sega-mapper-checkpoint-v1",
            "phase 11 checkpoint schema mismatch")
    require(document.get("retroarch", {}).get("status") == "human-only",
            "phase 11 RetroArch lane is no longer the recorded human-only lane")
    checkpoint = {
        "kind": "mapper-page-holds",
        "name": "Sega Mapper v1 page 0 and page 1 field holds",
        "checkpoint_records": [binding(PHASE11)],
        "source_revision": document.get("source_revision"),
        "source_state": document.get("source_state"),
        "core": document.get("core") or {},
        "fixtures": [fixture_ref(document)],
        "input_schedule": document.get("input") or {},
        "host": document.get("host") or {},
        "retroarch_status": document["retroarch"]["status"],
    }
    retroarch = {"status": document["retroarch"]["status"],
                 "reason": document["retroarch"].get("reason"),
                 "human_check": document["retroarch"].get("human_check")}
    return phase_row("11", "Named Cartridge Mapper", [checkpoint], retroarch,
                     extra={"visible_review_status":
                            (document.get("visible_review") or {}).get("status")})


def supplementary_identity(fixture_id):
    if fixture_id == "genewhip-battery-save-v1":
        document = load_json(PHASE10)
        return {
            "source_revision": document.get("source_revision"),
            "source_state": document.get("source_state"),
            "core": document.get("core_build") or {},
            "fixtures": [fixture_ref(document)],
            "input_schedule": document.get("input_schedule") or {},
            "host": document.get("host") or {},
        }
    if fixture_id == "genewhip-sega-mapper-v1":
        document = load_json(PHASE11)
        return {
            "source_revision": document.get("source_revision"),
            "source_state": document.get("source_state"),
            "core": document.get("core") or {},
            "fixtures": [fixture_ref(document)],
            "input_schedule": document.get("input") or {},
            "host": document.get("host") or {},
        }
    raise RecordError(f"unknown supplementary fixture {fixture_id}")


def phase12_row():
    corpus = load_json(PHASE12)
    require(corpus.get("schema") == "genewhip-phase12-corpus-checkpoint-v1",
            "phase 12 checkpoint schema mismatch")
    registry = load_json(PHASE12_REGISTRY)
    require(registry.get("schema") == "genewhip-phase12-corpus-v1",
            "phase 12 corpus registry schema mismatch")
    require(registry.get("playable_denominator") == 3,
            "phase 12 playable denominator is not 3")
    playable = corpus.get("playable_rows") or []
    require(len(playable) == 3, "phase 12 checkpoint does not contain three rows")
    require({row["fixture_id"] for row in playable} == PLAYABLE_FIXTURES,
            "phase 12 playable roster changed")

    checkpoints, lanes = [], []
    for row in sorted(playable, key=lambda item: item["fixture_id"]):
        checkpoint_path = ROOT / row["checkpoint_record"]
        retroarch_path = ROOT / row["retroarch_record"]
        require(sha256_file(checkpoint_path) == row["checkpoint_sha256"],
                f"{row['fixture_id']}: checkpoint record digest drifted")
        require(sha256_file(retroarch_path) == row["retroarch_sha256"],
                f"{row['fixture_id']}: retroarch record digest drifted")
        retroarch = load_json(retroarch_path)
        status = retroarch.get("status")
        require(status in REQUIRED_PHASE12_STATUS,
                f"{row['fixture_id']}: stock-RetroArch status is not unknown/human-only")
        require(retroarch.get("checkpoint_verified") is not True,
                f"{row['fixture_id']}: stock-RetroArch lane claims a verified checkpoint")
        require(retroarch.get("reason") and retroarch.get("human_check"),
                f"{row['fixture_id']}: stock-RetroArch lane lacks a reason or human check")
        checkpoints.append({
            "kind": "playable",
            "name": row["checkpoint_name"],
            "checkpoint_field": row["checkpoint_field"],
            "checkpoint_records": [binding(checkpoint_path), binding(retroarch_path)],
            "source_revision": row["identities"]["source"]["revision"],
            "source_state": row["identities"]["source"]["state"],
            "core": row["identities"]["core"],
            "fixtures": [row["identities"]["fixture"]],
            "input_schedule": row["identities"]["input"],
            "host": row["identities"]["host"],
            "retroarch_status": status,
        })
        lanes.append({
            "fixture_id": row["fixture_id"],
            "checkpoint_field": row["checkpoint_field"],
            "retroarch_record": row["retroarch_record"],
            "retroarch_sha256": row["retroarch_sha256"],
            "status": status,
            "checkpoint_verified": retroarch.get("checkpoint_verified"),
            "reason": retroarch["reason"],
            "human_check": retroarch["human_check"],
            "screenshot_sha256": (retroarch.get("screenshot") or {}).get("sha256"),
        })

    supplementary_doc = load_json(PHASE12_SUPPLEMENTARY)
    require(supplementary_doc.get("schema")
            == "genewhip-phase12-supplementary-checkpoints-v1",
            "phase 12 supplementary reference schema mismatch")
    supplementary_rows = corpus.get("supplementary_rows") or []
    require(len(supplementary_rows) == 2,
            "phase 12 checkpoint does not carry two supplementary references")
    require({row["fixture_id"] for row in supplementary_rows}
            == SUPPLEMENTARY_FIXTURES,
            "phase 12 supplementary roster changed")
    supp_by_id = {row["fixture_id"]: row for row in supplementary_doc["rows"]}
    supplementary = []
    for row in sorted(supplementary_rows, key=lambda item: item["fixture_id"]):
        require(row.get("excluded_from_playable_denominator") is not False,
                f"{row['fixture_id']}: supplementary fixture counted in the denominator")
        checkpoint_path = ROOT / row["checkpoint_record"]
        require(sha256_file(checkpoint_path) == row["checkpoint_record_sha256"],
                f"{row['fixture_id']}: supplementary record digest drifted")
        reference = supp_by_id.get(row["fixture_id"])
        require(reference is not None,
                f"{row['fixture_id']}: supplementary reference is missing")
        require(reference.get("checkpoint_record") == row["checkpoint_record"],
                f"{row['fixture_id']}: supplementary path mismatch")
        require(reference.get("checkpoint_record_sha256")
                == row["checkpoint_record_sha256"],
                f"{row['fixture_id']}: supplementary digest mismatch")
        require((reference.get("retroarch") or {}).get("status")
                == row["retroarch_status"],
                f"{row['fixture_id']}: supplementary RetroArch status mismatch")
        require(row.get("reference_sha256") == sha256_file(PHASE12_SUPPLEMENTARY),
                f"{row['fixture_id']}: supplementary reference file drifted")
        identity = supplementary_identity(row["fixture_id"])
        checkpoints.append({
            "kind": "supplementary",
            "name": row["fixture_id"],
            "checkpoint_records": [binding(checkpoint_path), binding(PHASE12_SUPPLEMENTARY)],
            "source_revision": identity["source_revision"],
            "source_state": identity["source_state"],
            "core": identity["core"],
            "fixtures": identity["fixtures"],
            "input_schedule": identity["input_schedule"],
            "host": identity["host"],
            "retroarch_status": row["retroarch_status"],
            "excluded_from_playable_denominator": True,
        })
        supplementary.append({
            "fixture_id": row["fixture_id"],
            "checkpoint_record": row["checkpoint_record"],
            "checkpoint_record_sha256": row["checkpoint_record_sha256"],
            "retroarch_status": row["retroarch_status"],
            "excluded_from_playable_denominator": True,
        })

    reasons = {lane["reason"] for lane in lanes}
    require(len(reasons) == 1, "phase 12 stock-RetroArch reasons diverged")
    retroarch = {
        "status": "unknown",
        "reason": lanes[0]["reason"],
        "visible_review_status": (corpus.get("visible_review") or {}).get("status"),
        "lanes": lanes,
    }
    row = phase_row("12", "Broader Playable Corpus and Real-Time Gate",
                    checkpoints, retroarch,
                    extra={"supplementary_fixtures": supplementary,
                           "playable_denominator": 3,
                           "visible_review_status":
                           (corpus.get("visible_review") or {}).get("status")},
                    bound=[PHASE12, PHASE12_REGISTRY])
    return row


def phase13_row():
    release = load_json(RELEASE)
    adoption = load_json(ADOPTION)
    macos = load_json(ADOPTION_MACOS)
    linux = load_json(ADOPTION_LINUX)
    require(release.get("schema") == "genewhip-v04-delivery-v1",
            "phase 13 release schema mismatch")
    require(adoption.get("schema") == "genewhip-v04-adoption-v1",
            "phase 13 adoption schema mismatch")
    require(macos.get("schema") == "genewhip-v04-adoption-macos-v1",
            "phase 13 macOS adoption schema mismatch")
    require(linux.get("schema") == "genewhip-v04-adoption-linux-v1",
            "phase 13 Linux adoption schema mismatch")
    checkpoint = {
        "kind": "downloaded-release",
        "name": "v0.4.0 downloaded save continuation and mapper page holds",
        "checkpoint_records": [binding(ADOPTION), binding(RELEASE),
                               binding(ADOPTION_MACOS), binding(ADOPTION_LINUX)],
        "source_revision": release.get("source_sha"),
        "source_state": "published-release",
        "core": {
            "linux_module_sha256": linux.get("module_sha256"),
            "macos_desktop_runner_sha256":
                (macos.get("runners") or {}).get("desktop", {}).get("sha256"),
            "macos_headless_runner_sha256":
                (macos.get("runners") or {}).get("headless", {}).get("sha256"),
        },
        "fixtures": [
            {"id": macos["fixtures"]["battery_save"]["id"],
             "path": macos["fixtures"]["battery_save"]["member"],
             "rom_sha256": macos["fixtures"]["battery_save"]["sha256"]},
            {"id": macos["fixtures"]["sega_mapper"]["id"],
             "path": macos["fixtures"]["sega_mapper"]["member"],
             "rom_sha256": macos["fixtures"]["sega_mapper"]["sha256"]},
        ],
        "input_schedule": {
            "macos_save": (macos.get("save") or {}).get("inputs"),
            "macos_mapper": (macos.get("mapper") or {}).get("inputs"),
            "linux": linux.get("inputs"),
        },
        "host": {"macos": macos.get("host"), "linux": linux.get("host")},
        "retroarch_status": "not_applicable",
    }
    retroarch = {
        "status": "not_applicable",
        "reason": ("the downloaded-release checkpoint uses the macOS Desktop "
                   "runner and the hosted Linux libretro_host lane; no stock "
                   "RetroArch lane is claimed"),
    }
    return phase_row("13", "v0.4 Prerelease and Milestone Play Checkpoint",
                     [checkpoint], retroarch)


def release_block():
    release = load_json(RELEASE)
    adoption = load_json(ADOPTION)
    macos = load_json(ADOPTION_MACOS)
    linux = load_json(ADOPTION_LINUX)

    require(release.get("release_tag") == "v0.4.0",
            "release tag is not v0.4.0")
    require(release.get("outcome") == "qualified",
            "release record is not qualified")
    require(release.get("downloaded_bytes") == "verified",
            "release record does not report verified downloaded bytes")
    require(release.get("release_signature_status") == "unsigned_and_unnotarized",
            "release signature status changed")
    source_sha = release.get("source_sha")
    require(source_sha, "release source revision is missing")
    for label, document in (("adoption", adoption), ("macOS adoption", macos),
                            ("Linux adoption", linux)):
        require(document.get("source_sha") == source_sha,
                f"{label} source revision mismatch")
    digests = release.get("asset_digests") or {}
    require(len(digests) == ASSET_COUNT,
            f"release record does not carry {ASSET_COUNT} asset digests")
    require(adoption.get("asset_digests") == digests,
            "combined adoption asset digests differ from the release record")
    require(macos.get("asset_digests") == digests,
            "macOS adoption asset digests differ from the release record")
    require(linux.get("asset_digests") == digests,
            "Linux adoption asset digests differ from the release record")

    require(release.get("qualification") == adoption.get("qualification"),
            "qualification run identity mismatch")
    require(release.get("publisher") == adoption.get("publisher"),
            "publisher run identity mismatch")
    require(adoption.get("adoption_outcome") == "pass",
            "combined adoption is not pass")
    lanes = adoption.get("lanes") or {}
    require(lanes.get("macos", {}).get("outcome") == "pass",
            "macOS adoption lane is not pass")
    require(lanes.get("linux", {}).get("outcome") == "pass",
            "Linux adoption lane is not pass")
    require(macos.get("outcome") == "pass", "macOS adoption record is not pass")
    require(linux.get("outcome") == "pass", "Linux adoption record is not pass")

    save = dict(lanes["macos"]["save"])
    mapper = dict(lanes["macos"]["mapper"])
    phase10 = load_json(PHASE10)
    phase11 = load_json(PHASE11)
    require(save["fresh_field_sha256"] == phase10["captures"]["fresh"]["sha256"],
            "downloaded save fresh field does not match the Phase 10 checkpoint")
    require(save["continued_field_sha256"]
            == phase10["captures"]["continued"]["sha256"],
            "downloaded save continued field does not match the Phase 10 checkpoint")
    require(save["sram_word"] == {"fresh": 1, "continued": 2},
            "downloaded save SRAM word progression changed")
    require(save["container_sha256"]["fresh"]
            == phase10["fixture"]["container_sha256"]["process-a"],
            "downloaded fresh save container does not match Phase 10")
    require(save["container_sha256"]["continued"]
            == phase10["fixture"]["container_sha256"]["process-b"],
            "downloaded continued save container does not match Phase 10")
    require(save["save_size"] == 8192, "downloaded save payload is not 8192 bytes")
    desktop_run = (phase11.get("desktop_runs") or [{}])[0]
    require(mapper["page0"]["fnv1a64"] == desktop_run.get("field3_hash"),
            "downloaded mapper page 0 does not match the Phase 11 checkpoint")
    require(mapper["page1"]["fnv1a64"] == desktop_run.get("field11_hash"),
            "downloaded mapper page 1 does not match the Phase 11 checkpoint")
    require(mapper["page0"]["sha256"] == phase11["captures"]["page0"]["sha256"],
            "downloaded mapper page-0 capture does not match Phase 11")
    require(mapper["page1"]["sha256"] == phase11["captures"]["page1"]["sha256"],
            "downloaded mapper page-1 capture does not match Phase 11")
    require(mapper.get("pages_distinct") is True,
            "downloaded mapper pages are not distinct")

    return {
        "release_tag": release["release_tag"],
        "version": release.get("version"),
        "repository": release.get("repository"),
        "release_url": (release.get("release") or {}).get("release_url"),
        "source_sha": source_sha,
        "release_signature_status": release["release_signature_status"],
        "downloaded_bytes": release["downloaded_bytes"],
        "qualification": release["qualification"],
        "publisher": release["publisher"],
        "adoption_record": binding(ADOPTION),
        "adoption_outcome": adoption["adoption_outcome"],
        "adoption_lanes": {"macos": lanes["macos"]["outcome"],
                           "linux": lanes["linux"]["outcome"]},
        "asset_digests": digests,
        "assets": [{"name": row["name"], "sha256": row["sha256"],
                    "url": row.get("url")}
                   for row in (release.get("release") or {}).get("assets") or []],
        "downloaded_digests": {
            "macos_desktop_archive_sha256":
                (macos.get("downloaded_archive") or {}).get("sha256"),
            "macos_desktop_runner_sha256":
                (macos.get("runners") or {}).get("desktop", {}).get("sha256"),
            "macos_headless_runner_sha256":
                (macos.get("runners") or {}).get("headless", {}).get("sha256"),
            "linux_module_sha256": linux.get("module_sha256"),
            "linux_module_archive_sha256":
                (linux.get("module_archive") or {}).get("sha256"),
        },
        "fixtures": [
            {"id": macos["fixtures"]["battery_save"]["id"],
             "member": macos["fixtures"]["battery_save"]["member"],
             "sha256": macos["fixtures"]["battery_save"]["sha256"]},
            {"id": macos["fixtures"]["sega_mapper"]["id"],
             "member": macos["fixtures"]["sega_mapper"]["member"],
             "sha256": macos["fixtures"]["sega_mapper"]["sha256"]},
        ],
        "save_checkpoint": save,
        "mapper_checkpoint": mapper,
        "linux_lane": lanes["linux"],
        "hosts": {"macos": macos.get("host"), "linux": linux.get("host")},
    }


def build_record():
    phases = [phase10_row(), phase11_row(), phase12_row(), phase13_row()]
    generated = {}
    for row in phases:
        for entry in row["checkpoint_records"]:
            generated[entry["path"]] = entry["sha256"]
    record = {
        "schema": SCHEMA,
        "repository": "szTheory/genewhip",
        "phases": phases,
        "downloaded_release": release_block(),
        "generated_from": [{"path": path, "sha256": generated[path]}
                           for path in sorted(generated)],
    }
    assert_public(record)
    return record


def _text(value):
    if value is None:
        return "not recorded"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple)):
        return ", ".join(f"`{_text(item)}`" for item in value) or "none"
    if isinstance(value, dict):
        return ", ".join(f"{key}={_text(value[key])}"
                         for key in sorted(value)) or "none"
    return str(value)


def _digest(value):
    return f"`{value}`" if value else "not recorded"


def render_markdown(record):
    lines = [
        "# Phase 13 Milestone Play Checkpoint",
        "",
        f"**Schema:** `{record['schema']}`",
        f"**Repository:** `{record['repository']}`",
        "",
        "This roster is generated from the committed phase checkpoint records and "
        "the published v0.4.0 release/adoption records. Every source record is bound "
        "by repository-relative path and SHA-256 in "
        "`evidence/phase13-milestone-checkpoint.json`; the record carries digests and "
        "identities only, never ROM, save or screenshot bytes, home paths or emails.",
        "",
        "## Bound source records",
        "",
        "| Record | SHA-256 |",
        "|---|---|",
    ]
    for entry in record["generated_from"]:
        lines.append(f"| `{entry['path']}` | `{entry['sha256']}` |")
    lines.append("")

    for row in record["phases"]:
        lines.extend([
            f"## Phase {row['phase']} — {row['title']}",
            "",
            f"**RetroArch lane:** `{row['retroarch_status']}` — "
            f"{_text((row.get('retroarch') or {}).get('reason'))}",
            "",
        ])
        for checkpoint in row["checkpoints"]:
            core = checkpoint.get("core") or {}
            core_identity = core.get("identity")
            if not core_identity:
                core_identity = ", ".join(
                    f"{key}={_digest(value)}"
                    for key, value in sorted(core.items()) if value)
            lines.extend([
                f"### {checkpoint['name']}",
                "",
                "| Field | Value |",
                "|---|---|",
                f"| Kind | `{checkpoint['kind']}` |",
                f"| Source revision | `{_text(checkpoint.get('source_revision'))}` "
                f"(`{_text(checkpoint.get('source_state'))}`) |",
                f"| Core identity | {core_identity or 'not recorded'} |",
                f"| Fixtures | "
                + ", ".join(f"`{fixture['id']}` ({_digest(fixture.get('rom_sha256'))})"
                            for fixture in checkpoint["fixtures"]) + " |",
                f"| Input identity | {_text(checkpoint.get('input_schedule'))} |",
                f"| Host identity | {_text(checkpoint.get('host'))} |",
                f"| Stock RetroArch | `{checkpoint.get('retroarch_status')}` |",
                f"| Bound records | "
                + ", ".join(f"`{entry['path']}`" for entry in checkpoint["checkpoint_records"])
                + " |",
                "",
            ])
        if row["phase"] == "12":
            lines.extend([
                "### Phase 12 stock-RetroArch lanes",
                "",
                "| Fixture | Field | Status | Reason | Human check |",
                "|---|---:|---|---|---|",
            ])
            for lane in row["retroarch"]["lanes"]:
                lines.append(
                    f"| `{lane['fixture_id']}` | {lane['checkpoint_field']} | "
                    f"`{lane['status']}` | {lane['reason']} | {lane['human_check']} |")
            lines.extend([
                "",
                f"Phase 12 `visible_review.status` remains "
                f"`{row['visible_review_status']}`; no lane is promoted to `pass`.",
                "",
                "### Phase 12 supplementary fixtures",
                "",
                "| Fixture | Record | Status | Denominator |",
                "|---|---|---|---|",
            ])
            for supplementary in row["supplementary_fixtures"]:
                lines.append(
                    f"| `{supplementary['fixture_id']}` | "
                    f"`{supplementary['checkpoint_record']}` | "
                    f"`{supplementary['retroarch_status']}` | excluded |")
            lines.append("")

    release = record["downloaded_release"]
    lines.extend([
        "## Downloaded release checkpoint",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Release | `{release['release_tag']}` |",
        f"| Source revision | `{release['source_sha']}` |",
        f"| Release URL | {release.get('release_url')} |",
        f"| Qualification | `{release['qualification'].get('workflow')}` run "
        f"`{release['qualification'].get('run_id')}` attempt "
        f"`{release['qualification'].get('run_attempt')}` |",
        f"| Publisher | `{release['publisher'].get('workflow')}` run "
        f"`{release['publisher'].get('run_id')}` attempt "
        f"`{release['publisher'].get('run_attempt')}` |",
        f"| Downloaded bytes | `{release['downloaded_bytes']}` |",
        f"| Adoption | `{release['adoption_outcome']}` (macOS "
        f"`{release['adoption_lanes']['macos']}`, Linux "
        f"`{release['adoption_lanes']['linux']}`) |",
        f"| Signature | `{release['release_signature_status']}` |",
        f"| macOS host | {_text(release['hosts']['macos'])} |",
        f"| Linux host | {_text(release['hosts']['linux'])} |",
        "",
        "### Downloaded digests",
        "",
        "| Identity | SHA-256 |",
        "|---|---|",
    ])
    for key in sorted(release["downloaded_digests"]):
        lines.append(f"| `{key}` | {_digest(release['downloaded_digests'][key])} |")
    lines.extend([
        "",
        "### Published asset digests",
        "",
        "| Asset | SHA-256 |",
        "|---|---|",
    ])
    for name in sorted(release["asset_digests"]):
        lines.append(f"| `{name}` | `{release['asset_digests'][name]}` |")
    lines.extend([
        "",
        "### Downloaded save continuation",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Fresh field-7 SHA-256 | `{release['save_checkpoint']['fresh_field_sha256']}` |",
        f"| Continued field-7 SHA-256 | "
        f"`{release['save_checkpoint']['continued_field_sha256']}` |",
        f"| SRAM word | fresh "
        f"`{release['save_checkpoint']['sram_word']['fresh']}`, continued "
        f"`{release['save_checkpoint']['sram_word']['continued']}` |",
        f"| Save payload | `{release['save_checkpoint']['save_size']}` bytes |",
        "",
        "### Downloaded mapper page holds",
        "",
        "| Page | Field | FNV-1a 64 | Capture SHA-256 |",
        "|---|---:|---|---|",
        f"| page 0 | {release['mapper_checkpoint']['page0']['field']} | "
        f"`{release['mapper_checkpoint']['page0']['fnv1a64']}` | "
        f"`{release['mapper_checkpoint']['page0']['sha256']}` |",
        f"| page 1 | {release['mapper_checkpoint']['page1']['field']} | "
        f"`{release['mapper_checkpoint']['page1']['fnv1a64']}` | "
        f"`{release['mapper_checkpoint']['page1']['sha256']}` |",
        "",
        "## Retained unknowns",
        "",
        "- The Phase 12 desktop stock-RetroArch lane remains `unknown` with its "
        "recorded reason and human check; `visible_review.status` is `pending` and "
        "no lane is promoted to `pass`.",
        "- Physical Steam Deck, SteamOS, Flatpak and ES-DE acceptance remain unknown; "
        "the macOS Desktop adoption is not Deck evidence.",
        "- Sega CD and 32X, machine snapshots, whole-game and commercial compatibility, "
        "and unmeasured host platforms remain unknown or out of scope.",
        "- The v0.4.0 prerelease is unsigned and unnotarized and may be mutable unless "
        "GitHub reports otherwise.",
        "",
    ])
    return "\n".join(lines)


def write_markdown(record, path):
    text = render_markdown(record)
    for token in PRIVATE_TOKENS:
        require(token not in text, "checkpoint Markdown privacy rejection")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _require_identity(checkpoint):
    label = checkpoint.get("name") or checkpoint.get("kind") or "checkpoint"
    require(checkpoint.get("source_revision"), f"{label}: source revision is missing")
    core = checkpoint.get("core") or {}
    require(core.get("identity") or core.get("linux_module_sha256"),
            f"{label}: core identity is missing")
    fixtures = checkpoint.get("fixtures") or []
    require(fixtures, f"{label}: fixture identity is missing")
    for fixture in fixtures:
        require(fixture.get("id"), f"{label}: fixture id is missing")
        require(len(str(fixture.get("rom_sha256") or "")) == 64,
                f"{label}: fixture digest is missing")
    require(checkpoint.get("input_schedule") is not None,
            f"{label}: input identity is missing")
    require(checkpoint.get("host"), f"{label}: host identity is missing")
    for entry in checkpoint.get("checkpoint_records") or []:
        path = ROOT / entry["path"]
        require(path.is_file(), f"{label}: bound record {entry['path']} is missing")
        require(sha256_file(path) == entry["sha256"],
                f"{label}: bound record {entry['path']} drifted")


def check(record, markdown_path=None):
    require(record.get("schema") == SCHEMA, f"record schema is not {SCHEMA}")
    phases = record.get("phases") or []
    require([row.get("phase") for row in phases] == PHASE_ORDER,
            "record does not contain exactly the four phase rows in order")
    for row in phases:
        require(row.get("checkpoint_records"), f"phase {row['phase']}: no bound records")
        require(row.get("source_revisions"), f"phase {row['phase']}: no source revision")
        for entry in row["checkpoint_records"]:
            path = ROOT / entry["path"]
            require(path.is_file(),
                    f"phase {row['phase']}: bound record {entry['path']} is missing")
            require(sha256_file(path) == entry["sha256"],
                    f"phase {row['phase']}: bound record {entry['path']} drifted")
        checkpoints = row.get("checkpoints") or []
        require(checkpoints, f"phase {row['phase']}: no checkpoints")
        for checkpoint in checkpoints:
            _require_identity(checkpoint)
        expected = EXPECTED_RETROARCH_STATUS[row["phase"]]
        if row["phase"] == "12":
            require(row.get("retroarch_status") in REQUIRED_PHASE12_STATUS,
                    "Phase 12 RetroArch status was promoted")
            require(len(row.get("supplementary_fixtures") or []) == 2,
                    "Phase 12 supplementary fixtures were dropped")
            require({item["fixture_id"] for item in row["supplementary_fixtures"]}
                    == SUPPLEMENTARY_FIXTURES,
                    "Phase 12 supplementary fixture roster changed")
            for lane in (row.get("retroarch") or {}).get("lanes") or []:
                require(lane.get("status") in REQUIRED_PHASE12_STATUS,
                        "Phase 12 stock-RetroArch lane was promoted")
                require(lane.get("checkpoint_verified") is not True,
                        "Phase 12 stock-RetroArch lane claims a verified checkpoint")
                require(lane.get("reason") and lane.get("human_check"),
                        "Phase 12 stock-RetroArch lane lost its reason or human check")
        else:
            require(row.get("retroarch_status") == expected,
                    f"phase {row['phase']}: RetroArch status changed")

    release = record.get("downloaded_release") or {}
    require(release.get("release_tag") == "v0.4.0",
            "downloaded release tag is not v0.4.0")
    require(release.get("source_sha"), "downloaded release source is missing")
    require(len(release.get("asset_digests") or {}) == ASSET_COUNT,
            f"downloaded release does not carry {ASSET_COUNT} asset digests")
    for key in ("qualification", "publisher"):
        identity = release.get(key) or {}
        require(identity.get("run_id") and identity.get("run_attempt"),
                f"downloaded release {key} identity is missing")
    for key in ("save_checkpoint", "mapper_checkpoint"):
        require(release.get(key), f"downloaded release {key} is missing")

    expected = build_record()
    require(record.get("phases") == expected["phases"],
            "record phases do not reproduce from the committed source records")
    require(record.get("downloaded_release") == expected["downloaded_release"],
            "downloaded-release block does not reproduce from the committed records")
    require(record.get("generated_from") == expected["generated_from"],
            "bound source-record roster does not reproduce")

    assert_public(record)
    if markdown_path is not None:
        text = Path(markdown_path).read_text(encoding="utf-8")
        for token in PRIVATE_TOKENS:
            require(token not in text, "checkpoint Markdown privacy rejection")
        require(text == render_markdown(record),
                "checkpoint Markdown does not reproduce from the record")
    print(f"check: milestone checkpoint is valid ({len(phases)} phases, "
          f"{len(release['asset_digests'])} release assets, "
          f"adoption={release.get('adoption_outcome')})")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aggregate", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--record", type=Path, default=RECORD_DEFAULT)
    parser.add_argument("--markdown", type=Path, default=None)
    args = parser.parse_args()
    if not args.aggregate and not args.check:
        parser.error("one of --aggregate or --check is required")
    try:
        if args.aggregate:
            record = build_record()
            Path(args.record).parent.mkdir(parents=True, exist_ok=True)
            Path(args.record).write_text(
                json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            if args.markdown is not None:
                write_markdown(record, args.markdown)
            print(f"wrote {display(args.record)} phases={len(record['phases'])} "
                  f"assets={len(record['downloaded_release']['asset_digests'])}")
        if args.check:
            check(load_json(args.record), args.markdown)
        return 0
    except RecordError as error:
        print(f"milestone-checkpoint: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
