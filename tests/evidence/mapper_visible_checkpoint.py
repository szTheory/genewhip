#!/usr/bin/env python3
"""Capture the Phase 11 Sega mapper visible checkpoint from real processes.

Two headless runs render the authored mapper fixture's page-0 hold (field 3) and
page-1 hold (field 11) into per-field dumps; the desktop runner renders the same
fixture for 16 fields and prints its field hashes. The two holds must differ in
both hash and bottom-left pixel, and the mapper-off control must stop unsupported
at the 0xA130F3 page write before any later field is produced.

`--write` records `evidence/sega-mapper-checkpoint.json` and the human-readable
`11-MAPPER-CHECKPOINT.md`. `--check` re-captures into memory and compares the
stable fields with the committed record without rewriting any tracked file.

The private stock RetroArch lane stays human-only or unknown with an explicit
reason; a lane that was not run is never recorded as a pass. Records carry
repository-relative paths and digests only: no ROM bytes, save bytes, absolute
home paths, emails or personal names.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE0_FIELDS = 4
PAGE1_FIELDS = 12
DESKTOP_FIELDS = 16
PAGE0_SEQUENCE = 3
PAGE1_SEQUENCE = 11
PEEK_ADDRESS = "0x00FF0010"
REQUIRED_CONFIRMATION = "confirmed"
EXPECTED_CONTROL = {"unsupported": 1, "stop_reason": 3, "fault_address": 10563827}
RECORD_DEFAULT = ROOT / "evidence" / "sega-mapper-checkpoint.json"
MARKDOWN_DEFAULT = (ROOT / ".planning" / "phases" / "11-named-cartridge-mapper"
                    / "11-MAPPER-CHECKPOINT.md")
RETROARCH_HUMAN_CHECK = ("load fixtures/sega-mapper-v1/mapper.bin, hold page 0 and "
                         "page 1, and confirm the backdrop changes")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def json_lines(text):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except ValueError:
                continue


def run(command, env, timeout=60):
    return subprocess.run([str(item) for item in command], capture_output=True,
                          env=env, timeout=timeout)


def git_identity():
    revision = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
    changes = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"],
                             capture_output=True, text=True, check=True).stdout
    return revision, ("clean" if not changes.strip() else "dirty")


def core_build_identity(desktop, headless):
    build = Path(desktop).resolve().parent.parent.parent
    candidates = sorted(build.glob("evidence-*/identity.h"))
    record = {"headless_sha256": sha256_file(headless),
              "desktop_sha256": sha256_file(desktop),
              "identity": None, "identity_file": None}
    if candidates:
        text = candidates[-1].read_text()

        def grab(name):
            match = re.search(r'#define\s+' + name + r'\s+"([^"]*)"', text)
            return match.group(1) if match else None

        record["identity"] = grab("GW_CONFIGURATION")
        record["identity_source_revision"] = grab("GW_SOURCE_REVISION")
        record["identity_source_state"] = grab("GW_SOURCE_STATE")
        record["identity_file"] = candidates[-1].relative_to(build).as_posix()
    return record


def display(path):
    """Repository-relative display path when the target is under the root."""
    path = Path(path)
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def read_capture(dump_dir, sequence):
    metadata = json.loads((dump_dir / f"field-{sequence}.json").read_text())
    width = int(metadata["width"])
    height = int(metadata["height"])
    data = (dump_dir / f"field-{sequence}.bin").read_bytes()
    if len(data) != width * height * 4:
        raise SystemExit(f"field-{sequence}.bin is not a {width}x{height} XRGB8888 dump")
    offset = (height - 1) * width * 4
    pixel = int.from_bytes(data[offset:offset + 4], "little") & 0xFFFFFF
    return {
        "field_file": f"field-{sequence}.bin",
        "field_sequence": sequence,
        "width": width,
        "height": height,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "pixel": pixel,
    }


def field_hashes(result):
    """Map every per-field sequence to its emitted FNV-1a64 hash."""
    hashes = {}
    for record in json_lines(result.stdout.decode(errors="replace")):
        if "sequence" in record and "fnv1a64" in record:
            hashes[int(record["sequence"])] = record["fnv1a64"]
    return hashes


def final_record(result):
    final = None
    for record in json_lines(result.stdout.decode(errors="replace")):
        if "fields" in record:
            final = record
    return final or {}


def retroarch_lane():
    executable = shutil.which("retroarch") or shutil.which("RetroArch")
    application = Path("/Applications/RetroArch.app")
    if not executable and not application.exists():
        return {"lane": "private-stock-retroarch", "status": "human-only",
                "reason": "private stock RetroArch route is not automatable in this environment",
                "human_check": RETROARCH_HUMAN_CHECK}
    return {"lane": "private-stock-retroarch", "status": "unknown",
            "reason": ("a RetroArch executable is present but no automated mapper route "
                       "is configured; manual review required"),
            "human_check": RETROARCH_HUMAN_CHECK}


def confirmed_review(path):
    """Carry a prior confirmation only when it used the documented token."""
    try:
        previous = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    review = previous.get("visible_review") or {}
    if (review.get("status") == "confirmed"
            and review.get("resume_signal") == REQUIRED_CONFIRMATION
            and review.get("user_signal") == REQUIRED_CONFIRMATION):
        return review
    return None


def stable_evidence(record):
    """Host-independent fields a fresh capture must reproduce exactly."""
    captures = {}
    for name, capture in (record.get("captures") or {}).items():
        captures[name] = {key: capture.get(key)
                          for key in ("field_file", "field_sequence", "width", "height",
                                      "bytes", "sha256", "pixel")}
    return {
        "fixture": record.get("fixture"),
        "oracle": record.get("oracle"),
        "input": record.get("input"),
        "runs": record.get("runs"),
        "captures": captures,
        "desktop_runs": record.get("desktop_runs"),
        "controls": record.get("controls"),
    }


def compare_committed(record, committed_path):
    """Fail on drift from the committed capture instead of rewriting it."""
    try:
        committed = json.loads(Path(committed_path).read_text())
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot read committed checkpoint: {error}")
    fresh, anchored = stable_evidence(record), stable_evidence(committed)
    drift = sorted(key for key in fresh if fresh[key] != anchored.get(key))
    if drift:
        raise SystemExit("committed checkpoint evidence drifted: " + ", ".join(drift))


def capture(headless, desktop, fixture, artifact_dir=None):
    """Run both capture modes and return the record without writing anything."""
    env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
    revision, state = git_identity()
    oracle_data = json.loads((fixture.parent / "oracle.json").read_text())

    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        page_args = [
            ("page0", PAGE0_FIELDS, PAGE0_SEQUENCE),
            ("page1", PAGE1_FIELDS, PAGE1_SEQUENCE),
        ]
        captures, runs = {}, []
        for name, fields, sequence in page_args:
            dump = scratch / name
            dump.mkdir()
            result = run([headless, fixture, "--fields", fields, "--mapper", "sega",
                          "--dump-fields", dump, "--peek", PEEK_ADDRESS, "2"], env)
            if result.returncode != 0:
                raise SystemExit(f"headless {name} run failed: "
                                 + result.stderr.decode(errors="replace"))
            final = final_record(result)
            hashes = field_hashes(result)
            if sequence not in hashes:
                raise SystemExit(f"headless {name} run emitted no field-{sequence} hash")
            capture_record = read_capture(dump, sequence)
            if artifact_dir is not None:
                artifact_dir.mkdir(parents=True, exist_ok=True)
                persisted = artifact_dir / f"field-{sequence}.bin"
                shutil.copyfile(dump / f"field-{sequence}.bin", persisted)
                capture_record["artifact"] = display(persisted)
            captures[name] = capture_record
            runs.append({
                "id": f"headless-{name}",
                "fields": fields,
                "field_sequence": sequence,
                "field_hash": hashes[sequence],
                "ram_fnv1a64": final.get("ram_fnv1a64"),
                "peek": final.get("peek"),
                "page": "page 0" if sequence == PAGE0_SEQUENCE else "page 1",
            })

        if captures["page0"]["pixel"] == captures["page1"]["pixel"]:
            raise SystemExit("page-0 and page-1 bottom-left pixels are equal")
        if not (captures["page0"]["pixel"] and captures["page1"]["pixel"]):
            raise SystemExit("a captured page pixel is zero")
        if captures["page0"]["sha256"] == captures["page1"]["sha256"]:
            raise SystemExit("page-0 and page-1 field dumps are identical")
        if runs[0]["field_hash"] == runs[1]["field_hash"]:
            raise SystemExit("page-0 and page-1 final field hashes are equal")

        desktop_result = run([desktop, "--fields", DESKTOP_FIELDS, "--mapper", "sega",
                              "--print-field-hashes", fixture], env)
        if desktop_result.returncode != 0:
            raise SystemExit("desktop capture run failed: "
                             + desktop_result.stderr.decode(errors="replace"))
        hashes = field_hashes(desktop_result)
        if PAGE0_SEQUENCE not in hashes or PAGE1_SEQUENCE not in hashes:
            raise SystemExit("desktop run did not emit field-3 and field-11 hashes")
        if hashes[PAGE0_SEQUENCE] == hashes[PAGE1_SEQUENCE]:
            raise SystemExit("desktop page-0 and page-1 field hashes are equal")
        desktop_runs = [{
            "id": "desktop-page-holds",
            "fields": DESKTOP_FIELDS,
            "exit": desktop_result.returncode,
            "field3_hash": hashes[PAGE0_SEQUENCE],
            "field11_hash": hashes[PAGE1_SEQUENCE],
            "field_hashes": [{"sequence": sequence, "fnv1a64": hashes[sequence]}
                             for sequence in sorted(hashes)],
        }]

        # Mapper off stops unsupported at the 0xA130F3 page write before any
        # later field is produced; this is the failure direction, not a pass.
        off = run([headless, fixture, "--fields", PAGE0_FIELDS, "--mapper", "none",
                   "--peek", PEEK_ADDRESS, "2"], env)
        off_final = final_record(off)
        control = {
            "id": "mapper-off",
            "fields": PAGE0_FIELDS,
            "exit": off.returncode,
            "unsupported": off_final.get("unsupported"),
            "stop_reason": off_final.get("stop_reason"),
            "fault_address": off_final.get("fault_address"),
            "reached_fields": off_final.get("fields"),
        }
        for key, expected in EXPECTED_CONTROL.items():
            if control.get(key) != expected:
                raise SystemExit(f"mapper-off control {key} is {control.get(key)!r}, "
                                 f"expected {expected!r}")

    return {
        "schema": "genewhip-sega-mapper-checkpoint-v1",
        "source_revision": revision,
        "source_state": state,
        "core": core_build_identity(desktop, headless),
        "fixture": {
            "id": "genewhip-sega-mapper-v1",
            "path": display(fixture),
            "rom_sha256": sha256_file(fixture),
            "rom_size": fixture.stat().st_size,
            "profile": "GW_MAPPER_PROFILE_SEGA_512K_8BANK",
        },
        "oracle": {
            "path": display(fixture.parent / "oracle.json"),
            "sha256": sha256_file(fixture.parent / "oracle.json"),
            "oracle_id": oracle_data.get("oracle_id"),
        },
        "input": {
            "ports": ["gamepad", "gamepad"],
            "events": [],
            "schedule": [
                {"field": PAGE0_SEQUENCE, "hold": "page 0"},
                {"field": PAGE1_SEQUENCE, "hold": "page 1"},
            ],
            "note": "no scheduled input; the guest selects pages from its own code",
        },
        "host": {
            "system": os.uname().sysname,
            "release": os.uname().release,
            "machine": os.uname().machine,
        },
        "runs": runs,
        "captures": captures,
        "desktop_runs": desktop_runs,
        "controls": [control],
        "retroarch": retroarch_lane(),
        "visible_review": None,
    }


def render_markdown(record, record_path):
    page0, page1 = record["captures"]["page0"], record["captures"]["page1"]
    review = record["visible_review"]
    confirmed = review.get("status") == "confirmed"
    lines = [
        "# Phase 11 Named Cartridge Mapper Checkpoint",
        "",
        ("Status: **confirmed** (human review, " + review.get("confirmed", "recorded") + ")"
         if confirmed else "Status: **pending human review**"),
        "",
        "## Exact identities",
        "",
        f"- Source revision: `{record['source_revision']}` ({record['source_state']})",
        f"- Core build identity: `{record['core'].get('identity')}`",
        f"- Fixture: `{record['fixture']['id']}`, ROM SHA-256 `{record['fixture']['rom_sha256']}`",
        f"- Oracle: `{record['oracle']['oracle_id']}`, SHA-256 `{record['oracle']['sha256']}`",
        f"- Host: {record['host']['system']} {record['host']['release']} {record['host']['machine']}",
        f"- Input schedule: field {PAGE0_SEQUENCE} holds page 0, field {PAGE1_SEQUENCE} holds "
        "page 1; no input events",
        "",
        "## Page holds",
        "",
        "| Hold | Field | Dump SHA-256 | Bottom-left pixel | Final FNV-1a64 |",
        "|---|---|---|---|---|",
        f"| page 0 | {page0['field_sequence']} | `{page0['sha256']}` | "
        f"`0x{page0['pixel']:06x}` | `{record['runs'][0]['field_hash']}` |",
        f"| page 1 | {page1['field_sequence']} | `{page1['sha256']}` | "
        f"`0x{page1['pixel']:06x}` | `{record['runs'][1]['field_hash']}` |",
        "",
        "## Desktop field hashes",
        "",
        "| Run | Fields | Field-3 hash | Field-11 hash |",
        "|---|---|---|---|",
    ]
    for entry in record["desktop_runs"]:
        lines.append(f"| {entry['id']} | {entry['fields']} | `{entry['field3_hash']}` | "
                     f"`{entry['field11_hash']}` |")
    lines += [
        "",
        "## Mapper-off control",
        "",
        "| Control | Unsupported | Stop reason | Fault address | Fields reached |",
        "|---|---|---|---|---|",
    ]
    for control in record["controls"]:
        lines.append(f"| {control['id']} | {control['unsupported']} | "
                     f"{control['stop_reason']} | `0x{control['fault_address']:06x}` | "
                     f"{control['reached_fields']} |")
    lines += [
        "",
        "## Human confirmation",
        "",
        "View the page-0 and page-1 field dumps side by side (field "
        f"{PAGE0_SEQUENCE} and field {PAGE1_SEQUENCE} from the two headless runs, or the same",
        "holds in the SDL3 window). Confirm the backdrop visibly changes when slot 1 selects",
        f"page 0 versus page 1, then reply with the exact token `{REQUIRED_CONFIRMATION}`.",
        "",
        "## Private RetroArch lane",
        "",
        f"{record['retroarch']['status']}: {record['retroarch']['reason']}",
        "",
        f"Instruction: {record['retroarch']['human_check']}.",
        "",
    ]
    if confirmed:
        lines += [
            "The user confirmed the visible page difference on "
            + str(review.get("confirmed", "recorded")) + ".",
            "",
        ]
    else:
        lines += [
            "Pending. Until the human confirmation above is recorded, this checkpoint stays",
            "incomplete even though the automated capture passed. The private RetroArch lane",
            "is never promoted to pass unless it was actually run and observed.",
            "",
        ]
    lines += [
        f"_Committed record: `{display(record_path)}`_",
        "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true",
                      help="write the committed JSON and Markdown records")
    mode.add_argument("--check", action="store_true",
                      help="re-capture and compare against the committed record")
    parser.add_argument("--record", type=Path, default=RECORD_DEFAULT)
    parser.add_argument("--headless", required=True, type=Path)
    parser.add_argument("--desktop", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--oracle", type=Path, default=None)
    args = parser.parse_args()

    headless = args.headless.resolve()
    desktop = args.desktop.resolve()
    fixture = args.fixture.resolve()
    for label, path in (("headless", headless), ("desktop", desktop), ("fixture", fixture)):
        if not path.is_file():
            raise SystemExit(f"missing {label}: {path}")
    if args.oracle is not None and \
            args.oracle.resolve() != (fixture.parent / "oracle.json").resolve():
        raise SystemExit("--oracle must name the fixture's committed oracle.json")

    if args.check:
        record = capture(headless, desktop, fixture)
        compare_committed(record, args.record)
        print(f"check: committed checkpoint matches fresh capture ({display(args.record)})")
        return

    record_path = args.record.resolve()
    artifact_dir = Path(desktop).resolve().parent.parent.parent / "sega-mapper-checkpoint"
    record = capture(headless, desktop, fixture, artifact_dir=artifact_dir)
    record["visible_review"] = confirmed_review(record_path) or {
        "status": "pending",
        "required": "human",
        "resume_signal": REQUIRED_CONFIRMATION,
        "note": "phase exit must confirm the page-0/page-1 backdrop change",
    }

    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    markdown_path = MARKDOWN_DEFAULT
    markdown_path.write_text(render_markdown(record, record_path))
    print(f"wrote {display(record_path)}")
    print(f"wrote {display(markdown_path)}")
    print(f"page 0 pixel: 0x{record['captures']['page0']['pixel']:06x}")
    print(f"page 1 pixel: 0x{record['captures']['page1']['pixel']:06x}")


if __name__ == "__main__":
    main()
