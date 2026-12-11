#!/usr/bin/env python3
"""Capture or honestly decline the Phase 12 stock RetroArch checkpoint.

A ``pass`` requires all of: a non-empty screenshot, a replay supplied with
``--play-replay`` whose SHA-256 matches the expected replay identity, and a
``--max-frames`` equal to the fixture's named checkpoint field, so
``checkpoint_verified`` proves the replay reached that field. A screenshot
taken without a verified replay (a boot, title or idle frame) is recorded
``unknown`` with a reason and a ``human_check``; it is never a ``pass``. An
absent application or display is ``human-only``.

``--write`` records ``evidence/phase12-<fixture>-retroarch.json``; ``--check``
validates the committed record and its pass invariant without launching the
application. Records carry repository-relative paths and digests only: no
screenshot bytes, ROM bytes, absolute home paths, emails or personal names.
"""
import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DEFAULT = ROOT / "evidence" / "phase12-corpus.json"
STOCK_APP = Path("/Applications/RetroArch.app/Contents/MacOS/RetroArch")
ALLOWED_STATUSES = {"pass", "human-only", "unknown"}
RECORD_SCHEMA = "genewhip-phase12-retroarch-checkpoint-v1"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def display(path):
    path = Path(path)
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def safe_display(path):
    text = display(path)
    if "/Users/" in text or "/home/" in text or "/private/var/" in text:
        return Path(path).name
    return text


def load_registry(path):
    registry = json.loads(Path(path).read_text())
    if registry.get("schema") != "genewhip-phase12-corpus-v1":
        raise SystemExit("registry schema is not genewhip-phase12-corpus-v1")
    return registry


def select_row(registry, fixture_id):
    for row in registry["rows"]:
        if row["fixture_id"] == fixture_id:
            return row
    raise SystemExit(f"fixture {fixture_id} is not in the registry")


def resolve_app(explicit):
    if explicit:
        candidate = Path(explicit)
        if candidate.is_file():
            return candidate
        raise SystemExit(f"supplied app is not a file: {explicit}")
    if STOCK_APP.is_file():
        return STOCK_APP
    for name in ("retroarch", "RetroArch"):
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def app_label(app):
    if app == STOCK_APP:
        return "RetroArch.app/Contents/MacOS/RetroArch"
    return Path(app).name


def human_instruction(row):
    return (f"Load {row['rom']} with the project libretro core in stock RetroArch, "
            f"drive the fixture to its named field-{row['retroarch']['checkpoint_field']} "
            "checkpoint, and record the observed screenshot SHA-256 in the phase-exit "
            "human_observation block")


def host_identity():
    return {"system": os.uname().sysname, "release": os.uname().release,
            "machine": os.uname().machine}


def launch(app, command, timeout):
    """Run the application in its own group; kill the whole group on timeout."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               stdin=subprocess.DEVNULL, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate()
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return process.returncode, stdout, stderr, timed_out


def capture_row(row, args):
    retroarch = row["retroarch"]
    checkpoint_field = retroarch.get("checkpoint_field")
    if checkpoint_field is None:
        raise SystemExit("row has no RetroArch checkpoint field")
    max_frames = args.max_frames if args.max_frames is not None else checkpoint_field
    if max_frames != checkpoint_field:
        raise SystemExit("--max-frames must equal the row's named checkpoint field")
    app = resolve_app(args.app)
    core = Path(args.core).resolve()
    rom = ROOT / row["rom"]
    if not core.is_file():
        raise SystemExit(f"missing libretro core: {core}")
    base = {
        "schema": RECORD_SCHEMA,
        "fixture_id": row["fixture_id"],
        "checkpoint_field": checkpoint_field,
        "max_frames": max_frames,
        "core_sha256": sha256_file(core),
        "rom_sha256": row["rom_sha256"],
        "host_identity": host_identity(),
    }
    if app is None:
        return {
            **base,
            "status": "human-only",
            "checkpoint_verified": False,
            "reason": "stock RetroArch application is not present on this host",
            "human_check": human_instruction(row),
        }
    if not rom.is_file():
        raise SystemExit(f"missing fixture ROM: {rom}")

    scratch = Path(args.scratch) if args.scratch else Path(
        tempfile.mkdtemp(prefix="gw-phase12-retroarch-"))
    scratch.mkdir(parents=True, exist_ok=True)
    shot = scratch / f"{row['fixture_id'].replace('genewhip-', '')}-field{checkpoint_field}.png"
    if shot.exists():
        shot.unlink()
    shape = [app_label(app), "-L", display(core), row["rom"],
             f"--max-frames={max_frames}", "--max-frames-ss",
             f"--max-frames-ss-path={safe_display(shot)}"]
    command = [str(app), "-L", str(core), str(rom), f"--max-frames={max_frames}",
               "--max-frames-ss", f"--max-frames-ss-path={shot}"]
    replay_identity = None
    if args.replay:
        replay_path = Path(args.replay).resolve()
        if not replay_path.is_file():
            raise SystemExit(f"missing replay: {replay_path}")
        replay_identity = sha256_file(replay_path)
        command.append(f"--play-replay={replay_path}")
        shape.append(f"--play-replay={display(replay_path)}")

    returncode, _, stderr, timed_out = launch(app, command, args.timeout)
    screenshot = None
    if shot.is_file() and shot.stat().st_size > 0:
        screenshot = {"path": safe_display(shot), "bytes": shot.stat().st_size,
                      "sha256": sha256_file(shot), "max_frames": max_frames}

    expected = args.expected_replay_sha256 or retroarch.get("replay_sha256")
    checkpoint_verified = bool(
        args.replay and replay_identity and expected
        and replay_identity == expected and max_frames == checkpoint_field)
    record = {
        **base,
        "app_executable": app_label(app),
        "app_sha256": sha256_file(app),
        "command": shape,
        "checkpoint_verified": checkpoint_verified,
        "input": {"kind": "replay" if args.replay else "none",
                  "replay_sha256": replay_identity},
        "screenshot": screenshot,
    }
    if checkpoint_verified and screenshot is not None:
        record["status"] = "pass"
        return record
    if timed_out:
        record.update({
            "status": "unknown",
            "reason": "stock app produced no screenshot within the bounded timeout",
            "human_check": human_instruction(row),
        })
    elif screenshot is not None:
        record.update({
            "status": "unknown",
            "reason": "stock app produced a boot/title/idle screenshot; no input replay "
                      "matching the named checkpoint",
            "human_check": human_instruction(row),
        })
    else:
        detail = stderr.decode(errors="replace").strip().splitlines()[-1:] or [""]
        record.update({
            "status": "human-only",
            "reason": "stock app could not start a display session "
                      f"(exit {returncode}: {detail[0][:120]})",
            "human_check": human_instruction(row),
        })
    return record


def validate_record(record, row, args):
    if record.get("schema") != RECORD_SCHEMA:
        raise SystemExit("retroarch record schema mismatch")
    if record.get("fixture_id") != row["fixture_id"]:
        raise SystemExit("retroarch record fixture mismatch")
    checkpoint_field = row["retroarch"].get("checkpoint_field")
    if record.get("checkpoint_field") != checkpoint_field:
        raise SystemExit("retroarch record checkpoint field mismatch")
    if record.get("status") not in ALLOWED_STATUSES:
        raise SystemExit("retroarch record status is outside pass/human-only/unknown")
    if record.get("rom_sha256") != row["rom_sha256"]:
        raise SystemExit("retroarch record ROM identity mismatch")
    if args.core:
        core = Path(args.core).resolve()
        if not core.is_file() or record.get("core_sha256") != sha256_file(core):
            raise SystemExit("retroarch record core identity mismatch")
    if not record.get("core_sha256"):
        raise SystemExit("retroarch record lacks a core identity")
    if record["status"] == "pass":
        screenshot = record.get("screenshot") or {}
        if (record.get("checkpoint_verified") is not True or not screenshot.get("sha256")
                or screenshot.get("max_frames") != checkpoint_field
                or not (record.get("input") or {}).get("replay_sha256")):
            raise SystemExit("retroarch pass violates the checkpoint invariant")
    else:
        if not record.get("reason") or not record.get("human_check"):
            raise SystemExit("a non-pass lane requires a reason and human_check")
    text = json.dumps(record)
    if "/Users/" in text or "@" in text:
        raise SystemExit("retroarch record carries private content")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--fixture-id", required=True)
    parser.add_argument("--core", required=True, type=Path)
    parser.add_argument("--app", default=None)
    parser.add_argument("--replay", default=None)
    parser.add_argument("--expected-replay-sha256", default=None)
    parser.add_argument("--record", type=Path, default=None)
    parser.add_argument("--registry", type=Path, default=REGISTRY_DEFAULT)
    parser.add_argument("--max-frames", type=int, default=None)
    parser.add_argument("--scratch", type=Path, default=None)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--recheck-screenshot", action="store_true")
    args = parser.parse_args()

    registry = load_registry(args.registry)
    row = select_row(registry, args.fixture_id)
    record_path = args.record or ROOT / "evidence" / (
        f"phase12-{args.fixture_id.replace('genewhip-', '')}-retroarch.json")

    if args.check:
        try:
            record = json.loads(Path(record_path).read_text())
        except (OSError, ValueError) as error:
            raise SystemExit(f"cannot read retroarch record: {error}")
        validate_record(record, row, args)
        print(f"check: retroarch record is valid ({display(record_path)}) "
              f"status={record['status']}")
        return

    record = capture_row(row, args)
    validate_record(record, row, args)
    Path(record_path).parent.mkdir(parents=True, exist_ok=True)
    Path(record_path).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"wrote {display(record_path)} status={record['status']}")


if __name__ == "__main__":
    main()
