#!/usr/bin/env python3
"""Capture the Phase 10 battery-save checkpoint from two real processes.

Runs the headless client twice (a missing save, then process A's container) to
produce deterministic per-field dumps, then runs the desktop runner twice with
the same save flags to record its field hashes. Mutation controls prove the
typed rejections stay fresh. The private RetroArch lane is recorded as skipped,
unknown or pass; it is never silently counted as a pass.

Everything is written with repository-relative names and digests only. ROM
bytes, save bytes and host home paths never enter the public record.

The capture is written under the build directory and compared with the committed
`evidence/phase10-save-checkpoint.json`; this script never rewrites tracked
evidence or planning files. A human confirmation is only carried forward when it
recorded the exact resume signal the checkpoint asks the human to type.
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
FIELDS = 8
FINAL_SEQUENCE = FIELDS - 1
HEADER_SIZE = 36
PAYLOAD_SIZE = 8192
CONTAINER_SIZE = HEADER_SIZE + PAYLOAD_SIZE
MARKER_ADDRESS = "0x00ff0010"
REQUIRED_CONFIRMATION = "confirmed"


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


def field_observation(stdout):
    """Return (final field hash, final sequence, peek marker, final line)."""
    field_hash = None
    sequence = None
    final = None
    for record in json_lines(stdout):
        if "fnv1a64" in record and "sequence" in record:
            field_hash = record["fnv1a64"]
            sequence = record["sequence"]
        if "fields" in record and "ram_fnv1a64" in record:
            final = record
    marker = final.get("peek") if final else None
    return field_hash, sequence, marker, final


def sram_word(container):
    payload = Path(container).read_bytes()[HEADER_SIZE:]
    if len(payload) != PAYLOAD_SIZE:
        raise ValueError("container payload is not 8192 bytes")
    return int.from_bytes(payload[0:2], "big")


def run(command, env, timeout=60):
    return subprocess.run([str(item) for item in command], capture_output=True,
                          env=env, timeout=timeout)


def git_identity():
    revision = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
    changes = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"],
                             capture_output=True, text=True, check=True).stdout
    return revision, ("clean" if not changes.strip() else "dirty")


def core_build_identity(desktop):
    build = Path(desktop).resolve().parent.parent.parent
    candidates = sorted(build.glob("evidence-*/identity.h"))
    record = {
        "headless_sha256": None,
        "desktop_sha256": None,
    }
    if candidates:
        text = candidates[-1].read_text()

        def grab(name):
            match = re.search(r'#define\s+' + name + r'\s+"([^"]*)"', text)
            return match.group(1) if match else None

        record["identity"] = grab("GW_CONFIGURATION")
        record["identity_source_revision"] = grab("GW_SOURCE_REVISION")
        record["identity_source_state"] = grab("GW_SOURCE_STATE")
        record["identity_file"] = candidates[-1].relative_to(build).as_posix()
    else:
        record["identity"] = None
        record["identity_file"] = None
    return record


def display(path):
    """Repository-relative display path when the target is under the root."""
    path = Path(path)
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def confirmed_review(path):
    """Carry a prior confirmation only when it used the documented token.

    A stored "confirmed" status is not by itself proof that the blocking human
    gate was satisfied: only the exact resume signal the checkpoint asks the
    human to type is accepted. Anything else is treated as unconfirmed so a
    stale record can never keep reporting confirmed.
    """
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
                          for key in ("field_file", "field_sequence", "bytes", "sha256")}
    return {
        "fixture": record.get("fixture"),
        "runs": record.get("runs"),
        "captures": captures,
        "desktop_runs": record.get("desktop_runs"),
        "controls": record.get("controls"),
    }


def compare_committed(record, committed_path):
    """Fail on drift from the committed capture instead of rewriting it."""
    try:
        committed = json.loads(Path(committed_path).read_text())
    except (OSError, ValueError):
        return
    fresh, anchored = stable_evidence(record), stable_evidence(committed)
    drift = sorted(key for key in fresh if fresh[key] != anchored.get(key))
    if drift:
        raise SystemExit("committed checkpoint evidence drifted: " + ", ".join(drift))


def retroarch_lane():
    app = Path("/Applications/RetroArch.app")
    destination = os.environ.get("GENEWHIP_RETROARCH_SRM")
    if not app.exists():
        return {"lane": "private-stock-retroarch", "status": "unavailable",
                "reason": "stock RetroArch application is not present on this host"}
    if not destination:
        return {"lane": "private-stock-retroarch", "status": "skipped",
                "reason": "no pre-existing .srm destination was designated "
                          "(set GENEWHIP_RETROARCH_SRM); the private lane was not launched"}
    return {"lane": "private-stock-retroarch", "status": "unknown",
            "reason": "a .srm destination was designated but this bounded capture "
                      "does not drive the private RetroArch UI; manual review required"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", required=True, type=Path)
    parser.add_argument("--desktop", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    args = parser.parse_args()

    headless = args.headless.resolve()
    desktop = args.desktop.resolve()
    fixture = args.fixture.resolve()
    for label, path in (("headless", headless), ("desktop", desktop), ("fixture", fixture)):
        if not path.is_file():
            raise SystemExit(f"missing {label}: {path}")

    env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
    revision, state = git_identity()
    build = core_build_identity(desktop)
    build["headless_sha256"] = sha256_file(headless)
    build["desktop_sha256"] = sha256_file(desktop)
    artifact_dir = Path(desktop).resolve().parent.parent.parent / "phase10-save-checkpoint"
    artifact_dir.mkdir(parents=True, exist_ok=True)

    def artifact_path(name):
        path = artifact_dir / name
        try:
            return path.relative_to(ROOT).as_posix()
        except ValueError:
            return path.as_posix()

    fixture_sha = sha256_file(fixture)
    controls = []
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)

        # Headless process A: missing save, fresh state, writes container A.
        a_dir = scratch / "headless-fresh"
        a_dir.mkdir()
        a_save = a_dir / "save.gwsave"
        a_dump = a_dir / "fields"
        a_dump.mkdir()
        a_result = run([headless, fixture, "--fields", FIELDS, "--save-profile", "sram-8k",
                        "--save", a_save, "--dump-fields", a_dump,
                        "--peek", MARKER_ADDRESS, "2"], env)
        if a_result.returncode != 0:
            raise SystemExit("headless fresh run failed: " + a_result.stderr.decode(errors="replace"))
        a_hash, a_seq, a_marker, a_final = field_observation(a_result.stdout.decode())
        a_word = sram_word(a_save)
        a_container_sha = sha256_file(a_save)
        a_capture = a_dump / f"field-{FINAL_SEQUENCE}.bin"
        if not a_capture.is_file():
            raise SystemExit("headless fresh run produced no final field dump")

        # Headless process B: only process A's container bytes, continued state.
        b_dir = scratch / "headless-continued"
        b_dir.mkdir()
        b_save = b_dir / "save.gwsave"
        shutil.copyfile(a_save, b_save)
        b_dump = b_dir / "fields"
        b_dump.mkdir()
        b_result = run([headless, fixture, "--fields", FIELDS, "--save-profile", "sram-8k",
                        "--save", b_save, "--dump-fields", b_dump,
                        "--peek", MARKER_ADDRESS, "2"], env)
        if b_result.returncode != 0:
            raise SystemExit("headless continued run failed: " + b_result.stderr.decode(errors="replace"))
        b_hash, b_seq, b_marker, b_final = field_observation(b_result.stdout.decode())
        b_word = sram_word(b_save)
        b_container_sha = sha256_file(b_save)
        b_capture = b_dump / f"field-{FINAL_SEQUENCE}.bin"
        if not b_capture.is_file():
            raise SystemExit("headless continued run produced no final field dump")
        if a_hash == b_hash:
            raise SystemExit("headless fresh and continued field hashes are equal")

        # Desktop process A then B, same flags, to record host-process hashes.
        desktop_runs = []
        for index, seed in enumerate(("missing", "process-a-container")):
            run_dir = scratch / f"desktop-{index}"
            run_dir.mkdir()
            save = run_dir / "save.gwsave"
            if seed == "process-a-container":
                shutil.copyfile(desktop_runs[0]["_save"], save)
            result = run([desktop, "--fields", FIELDS, "--save-profile", "sram-8k",
                          "--save", save, "--print-field-hashes", fixture], env)
            if result.returncode != 0:
                raise SystemExit(f"desktop run {index} failed: " + result.stderr.decode(errors="replace"))
            observed, sequence, marker, final = field_observation(result.stdout.decode())
            desktop_runs.append({
                "id": f"desktop-{index}",
                "seed": seed,
                "field_hash": observed,
                "field_sequence": sequence,
                "sram_word": sram_word(save),
                "ram_marker": int(marker, 16) if marker else None,
                "final_fields": final.get("fields") if final else None,
                "container_sha256": sha256_file(save),
                "_save": save,
            })
        if desktop_runs[0]["field_hash"] == desktop_runs[1]["field_hash"]:
            raise SystemExit("desktop fresh and continued field hashes are equal")

        # Typed negative controls on copies of process A's container.
        good = a_save.read_bytes()
        foreign = bytearray(good)
        foreign[20] ^= 0xFF  # ROM digest field, header stays valid
        mutants = {
            "foreign": bytes(foreign),
            "truncated": good[:100],
            "oversized": good + b"\x00",
            "corrupt-magic": b"XXXX" + good[4:],
        }
        for name, data in mutants.items():
            control_dir = scratch / f"control-{name}"
            control_dir.mkdir()
            save = control_dir / "save.gwsave"
            save.write_bytes(data)
            result = run([headless, fixture, "--fields", FIELDS, "--save-profile", "sram-8k",
                          "--save", save, "--peek", MARKER_ADDRESS, "2"], env)
            observed, sequence, marker, final = field_observation(result.stdout.decode())
            rejection = next((line for line in result.stderr.decode(errors="replace").splitlines()
                              if line.startswith("SAVE: reject")), None)
            controls.append({
                "id": name,
                "exit": result.returncode,
                "rejection": rejection,
                "state": ("fresh" if observed == a_hash else
                          "continued" if observed == b_hash else "unknown"),
                "field_hash": observed,
                "ram_marker": int(marker, 16) if marker else None,
                "matches_fresh": observed == a_hash,
            })
            if result.returncode != 0 or not rejection or observed != a_hash:
                raise SystemExit(f"negative control {name} did not stay fresh and rejected")

        # Drop private temp-only save paths before serializing the record.
        for run_record in desktop_runs:
            run_record.pop("_save", None)

        # Preserve the two final-field dumps for the human checkpoint. The build
        # directory is local and gitignored; no ROM or save bytes are copied.
        persisted_fresh = artifact_dir / "fresh-field-7.bin"
        persisted_continued = artifact_dir / "continued-field-7.bin"
        shutil.copyfile(a_capture, persisted_fresh)
        shutil.copyfile(b_capture, persisted_continued)

        # Hermetic capture: keep the record in the build directory and compare
        # it with the committed evidence instead of rewriting tracked files.
        output = artifact_dir / "phase10-save-checkpoint.json"
        checkpoint = artifact_dir / "10-SAVE-CHECKPOINT.md"
        committed_record = ROOT / "evidence" / "phase10-save-checkpoint.json"
        record = {
            "schema": "genewhip-phase10-save-checkpoint-v1",
            "source_revision": revision,
            "source_state": state,
            "core_build": build,
            "fixture": {
                "id": "genewhip-battery-save-v1",
                "rom_sha256": fixture_sha,
                "rom_size": fixture.stat().st_size,
                "profile": "sram-8k-16bit",
                "plugin": "GW_SAVE_PROFILE_SRAM_8K_16BIT",
                "container_header_bytes": HEADER_SIZE,
                "container_size": CONTAINER_SIZE,
                "container_sha256": {
                    "process-a": a_container_sha,
                    "process-b": b_container_sha,
                },
                "oracle": json.loads((fixture.parent / "oracle.json").read_text()),
            },
            "host": {
                "system": os.uname().sysname,
                "release": os.uname().release,
                "machine": os.uname().machine,
            },
            "input_schedule": {"fields": FIELDS, "events": [], "ports": ["gamepad", "gamepad"]},
            "runs": [
                {
                    "id": "headless-fresh",
                    "seed": "missing",
                    "field_hash": a_hash,
                    "field_sequence": a_seq,
                    "sram_word": a_word,
                    "ram_marker": int(a_marker, 16) if a_marker else None,
                    "final_fields": a_final.get("fields") if a_final else None,
                    "container_sha256": a_container_sha,
                },
                {
                    "id": "headless-continued",
                    "seed": "process-a-container",
                    "field_hash": b_hash,
                    "field_sequence": b_seq,
                    "sram_word": b_word,
                    "ram_marker": int(b_marker, 16) if b_marker else None,
                    "final_fields": b_final.get("fields") if b_final else None,
                    "container_sha256": b_container_sha,
                },
            ],
            "captures": {
                "fresh": {
                    "field_file": f"field-{FINAL_SEQUENCE}.bin",
                    "artifact": artifact_path(persisted_fresh.name),
                    "field_sequence": FINAL_SEQUENCE,
                    "bytes": a_capture.stat().st_size,
                    "sha256": sha256_file(a_capture),
                },
                "continued": {
                    "field_file": f"field-{FINAL_SEQUENCE}.bin",
                    "artifact": artifact_path(persisted_continued.name),
                    "field_sequence": FINAL_SEQUENCE,
                    "bytes": b_capture.stat().st_size,
                    "sha256": sha256_file(b_capture),
                },
            },
            "desktop_runs": desktop_runs,
            "controls": controls,
            "renderer_lane": {
                "status": "unavailable",
                "reason": "desktop --dump-fields is a route-capture directory that "
                          "requires a route plan, capture identity and audio dump; the "
                          "headless field dumps are the deterministic capture",
            },
            "retroarch": retroarch_lane(),
            "visible_review": confirmed_review(output) or {
                "status": "pending",
                "required": "human",
                "resume_signal": "confirmed",
                "note": "Task 4 checkpoint must confirm the captured save-driven difference",
            },
        }

        compare_committed(record, committed_record)
        output.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        checkpoint.write_text(render_markdown(record, output, committed_record))

    print(f"wrote {display(output)}")
    print(f"wrote {display(checkpoint)}")
    print(f"fresh field hash : {a_hash}")
    print(f"continued hash   : {b_hash}")


def render_markdown(record, output_path, committed_path):
    fresh, continued = record["runs"]
    capture_fresh = record["captures"]["fresh"]
    capture_continued = record["captures"]["continued"]
    review = record["visible_review"]
    confirmed = review.get("status") == "confirmed"
    lines = [
        "# Phase 10 Save Checkpoint",
        "",
        ("Status: **confirmed** (human review, " + review.get("confirmed", "recorded") + ")"
         if confirmed else "Status: **pending human review**"),
        "",
        "## Exact identities",
        "",
        f"- Source revision: `{record['source_revision']}` ({record['source_state']})",
        f"- Core build identity: `{record['core_build'].get('identity')}`",
        f"- Fixture: `{record['fixture']['id']}`, ROM SHA-256 `{record['fixture']['rom_sha256']}`",
        f"- Host: {record['host']['system']} {record['host']['release']} {record['host']['machine']}",
        f"- Input schedule: {record['input_schedule']['fields']} fields, no scheduled input events",
        "",
        "## Captured state fresh versus continued",
        "",
        "| Run | Seed | SRAM word | RAM marker | Final field FNV-1a64 | Final dump SHA-256 |",
        "|---|---|---|---|---|---|",
        f"| fresh | {fresh['seed']} | {fresh['sram_word']} | {fresh['ram_marker']} | "
        f"`{fresh['field_hash']}` | `{capture_fresh['sha256']}` |",
        f"| continued | {continued['seed']} | {continued['sram_word']} | {continued['ram_marker']} | "
        f"`{continued['field_hash']}` | `{capture_continued['sha256']}` |",
        "",
        "The fresh process starts with SRAM word 0, writes word 1 with marker 0 and a red",
        "CRAM entry 0 backdrop. The continued process loads only the exported container,",
        "reads word 1, writes word 2 with marker 1 and a green backdrop. The final-field",
        "dumps above differ, so the captured image changes when a prior save is loaded.",
        "",
        f"- Fresh dump: `{capture_fresh.get('artifact')}`",
        f"- Continued dump: `{capture_continued.get('artifact')}`",
        "",
        "## Desktop field hashes",
        "",
        "| Run | Seed | SRAM word | Final field FNV-1a64 |",
        "|---|---|---|---|",
    ]
    for entry in record["desktop_runs"]:
        lines.append(f"| {entry['id']} | {entry['seed']} | {entry['sram_word']} | "
                     f"`{entry['field_hash']}` |")
    lines += [
        "",
        "## Negative controls",
        "",
        "| Control | Exit | Typed status | State |",
        "|---|---|---|---|",
    ]
    for control in record["controls"]:
        lines.append(f"| {control['id']} | {control['exit']} | `{control['rejection']}` | "
                     f"{control['state']} |")
    if confirmed:
        review_text = [
            f"Confirmed by the user on {review.get('confirmed', 'recorded')} after a "
            "side-by-side render of fresh versus continued field 7. The user's signal was "
            f"\"{review.get('user_signal', 'confirmed')}\" Rendered colors: red fresh, "
            "green continued.",
        ]
    else:
        review_text = [
            "Pending. A human must compare the two captured final-field dumps named above,",
            "confirm the CRAM entry 0 backdrop differs between fresh and continued, and then",
            "type `confirmed` at the Task 4 checkpoint. Until then this checkpoint remains",
            "incomplete even though the automated capture passed.",
        ]
    lines += [
        "",
        "## Private RetroArch lane",
        "",
        f"{record['retroarch']['status']}: {record['retroarch']['reason']}",
        "",
        "## Renderer lane",
        "",
        f"{record['renderer_lane']['status']}: {record['renderer_lane']['reason']}",
        "",
        "## Review",
        "",
        *review_text,
        "",
        f"_Capture (not committed): `{display(output_path)}`_",
        f"_Committed reference compared: `{display(committed_path)}`_",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    main()
