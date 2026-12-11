#!/usr/bin/env python3
"""Capture the Phase 12 named visible checkpoint for one corpus fixture.

Two input modes are supported:

* ``replay`` - build a ``genewhip-input-log 1`` file from the registry's
  scheduled events and run the headless and desktop clients for a positive and
  a control case. The positive capture must differ from the control in field
  dump SHA-256, bottom-left pixel or desktop field hash.
* ``route`` - compile the frozen Phase 6 route plan for a positive and a control
  case, drive the full route, capture the named field and record the
  falsifiable source predicate per case. Committed Phase 6 evidence records the
  same image at the named capture field for both cases, so a rendered
  difference is explicitly *not* required; the predicate reached/suppressed
  result is the control.

``--write`` records ``evidence/phase12-<fixture>-checkpoint.json``; ``--check``
re-captures into memory and compares the stable fields with the committed
record without rewriting any tracked file. Records contain repository-relative
paths and digests only: no ROM bytes, save bytes, absolute home paths, emails
or personal names.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIELD_TICKS = 896040
BUTTONS = {"Up": 1, "Down": 2, "Left": 4, "Right": 8, "B": 16, "C": 32,
           "A": 64, "Start": 128}
PEEK_ADDRESS = "0x00FF0000"
REQUIRED_CONFIRMATION = "confirmed"
REGISTRY_DEFAULT = ROOT / "evidence" / "phase12-corpus.json"
MANIFEST_PATH = ROOT / "fixtures" / "manifest.json"
EVIDENCE_ROUTES = ROOT / "evidence" / "phase6-core-routes.json"
DELIVERY_MAP = ROOT / "fixtures" / "phase6" / "recursion94-consumed-map-v1.json"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def display(path):
    """Repository-relative display path when the target is under the root."""
    path = Path(path)
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def json_lines(text):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except ValueError:
                continue


def field_hashes(result):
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


def run(command, env, timeout=240):
    return subprocess.run([str(item) for item in command], capture_output=True,
                          env=env, timeout=timeout)


def git_identity():
    revision = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
    changes = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"],
                             capture_output=True, text=True, check=True).stdout
    return revision, ("clean" if not changes.strip() else "dirty")


def core_build_identity(build, headless, desktop):
    build = Path(build).resolve()
    record = {"headless_sha256": sha256_file(headless),
              "desktop_sha256": sha256_file(desktop),
              "identity": None, "identity_file": None}
    candidates = sorted(build.glob("evidence-*/identity.h"))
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


def load_registry(path):
    registry = json.loads(Path(path).read_text())
    if registry.get("schema") != "genewhip-phase12-corpus-v1":
        raise SystemExit("registry schema is not genewhip-phase12-corpus-v1")
    return registry


def select_row(registry, fixture_id):
    rows = {row["fixture_id"]: row for row in registry["rows"]}
    row = rows.get(fixture_id)
    if row is None:
        raise SystemExit(f"fixture {fixture_id} is not in the registry")
    return row


def assert_manifest_identity(row):
    manifest = json.loads(MANIFEST_PATH.read_text())
    entries = {item["id"]: item for item in manifest["fixtures"]}
    entry = entries.get(row["manifest_id"])
    if entry is None:
        raise SystemExit(f"manifest row {row['manifest_id']} is missing")
    checks = {
        "rom": entry.get("rom"),
        "rom_sha256": entry.get("sha256"),
        "source": entry.get("source"),
        "source_sha256": entry.get("source_sha256"),
    }
    for key, expected in checks.items():
        if row.get(key) != expected:
            raise SystemExit(f"registry {key} does not match the admitted manifest")
    if sha256_file(ROOT / row["rom"]) != row["rom_sha256"]:
        raise SystemExit("admitted ROM bytes do not match the registry digest")
    return entry


def input_log(events):
    held = [0, 0]
    lines = ["genewhip-input-log 1"]
    for event in sorted(events, key=lambda item: item["field"]):
        port_name, _, button = event["control"].partition(" ")
        if port_name not in ("P1", "P2") or button not in BUTTONS:
            raise SystemExit("registry contains an unknown controller event")
        port = int(port_name[1]) - 1
        held[port] = held[port] | BUTTONS[button] if event["asserted"] else held[port] & ~BUTTONS[button]
        lines.append(f"{event['field'] * FIELD_TICKS} pad {port} {held[port]:x}")
    return ("\n".join(lines) + "\n").encode()


def read_capture(dump_dir, sequence=None):
    if sequence is None:
        dumps = sorted(Path(dump_dir).glob("field-*.bin"),
                       key=lambda path: int(path.stem.split("-")[1]))
        if len(dumps) != 1:
            raise SystemExit(f"route capture produced {len(dumps)} field dumps, expected 1")
        binary = dumps[0]
    else:
        binary = Path(dump_dir) / f"field-{sequence}.bin"
        if not binary.is_file():
            raise SystemExit(f"capture field-{sequence}.bin is missing")
    sequence = int(binary.stem.split("-")[1])
    metadata = json.loads((Path(dump_dir) / f"field-{sequence}.json").read_text())
    width = int(metadata["width"])
    height = int(metadata["height"])
    data = binary.read_bytes()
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
        "nonblank": any(byte for byte in data),
    }


def read_route_capture(dump_dir):
    path = Path(dump_dir) / "route-capture.json"
    if not path.is_file():
        raise SystemExit("route capture metadata is missing")
    return json.loads(path.read_text())


def replay_capture(row, headless, desktop, env, scratch):
    descriptor = row["checkpoint"]
    rom = ROOT / row["rom"]
    fields = int(descriptor["positive_fields"])
    sequence = fields - 1
    cases = {
        "positive": (descriptor["positive_events"], (1, 39)),
        "control": (descriptor["control_events"], (0, 0)),
    }
    captures, runs, desktop_runs = {}, {}, {}
    for name, (events, (low, high)) in cases.items():
        work = Path(scratch) / f"replay-{name}"
        work.mkdir(parents=True)
        log = work / "input.log"
        log.write_bytes(input_log(events))
        dump = work / "fields"
        dump.mkdir()
        result = run([headless, rom, "--fields", fields, "--replay", log,
                      "--dump-fields", dump, "--peek", PEEK_ADDRESS, "4"], env)
        if result.returncode != 0:
            raise SystemExit(f"headless {name} replay failed: "
                             + result.stderr.decode(errors="replace"))
        final = final_record(result)
        hashes = field_hashes(result)
        if sequence not in hashes:
            raise SystemExit(f"headless {name} emitted no field-{sequence} hash")
        state = bytes.fromhex(final.get("peek", ""))
        if len(state) != 4:
            raise SystemExit(f"headless {name} did not report a four-byte play state")
        play_state = int.from_bytes(state[:2], "big")
        position = int.from_bytes(state[2:4], "big")
        if play_state != 1 or not low <= position <= high:
            raise SystemExit(f"headless {name} state play={play_state} position={position} "
                             f"outside {low}..{high}")
        capture = read_capture(dump, sequence)
        if capture["field_sequence"] != sequence:
            raise SystemExit(f"headless {name} dumped field {capture['field_sequence']} "
                             f"instead of {sequence}")
        captures[name] = capture
        runs[name] = {
            "id": f"headless-{name}",
            "fields": fields,
            "field_sequence": sequence,
            "field_hash": hashes[sequence],
            "ram_fnv1a64": final.get("ram_fnv1a64"),
            "peek": final.get("peek"),
            "play_state": play_state,
            "position": position,
            "final_fields": final.get("fields"),
        }
        desktop_result = run([desktop, "--fields", fields, "--replay", log,
                              "--print-field-hashes", rom], env)
        if desktop_result.returncode != 0:
            raise SystemExit(f"desktop {name} replay failed: "
                             + desktop_result.stderr.decode(errors="replace"))
        desktop_hashes = field_hashes(desktop_result)
        if sequence not in desktop_hashes:
            raise SystemExit(f"desktop {name} emitted no field-{sequence} hash")
        desktop_runs[name] = {
            "id": f"desktop-{name}",
            "fields": fields,
            "field_sequence": sequence,
            "field_hash": desktop_hashes[sequence],
        }
        if desktop_runs[name]["field_hash"] != hashes[sequence]:
            raise SystemExit(f"desktop and headless {name} field hashes differ")
    if captures["positive"]["sha256"] == captures["control"]["sha256"]:
        raise SystemExit("positive and control field dumps are identical")
    if not captures["positive"]["nonblank"]:
        raise SystemExit("the positive capture is blank")
    if runs["positive"]["field_hash"] == runs["control"]["field_hash"]:
        raise SystemExit("positive and control field hashes are equal")
    input_identity = {
        "mode": "replay",
        "tick_per_field": FIELD_TICKS,
        "positive_events": descriptor["positive_events"],
        "control_events": descriptor["control_events"],
        "positive_sha256": sha256_bytes(input_log(descriptor["positive_events"])),
        "control_sha256": sha256_bytes(input_log(descriptor["control_events"])),
    }
    return captures, runs, desktop_runs, None, None, input_identity


def phase6_route_module():
    if not hasattr(phase6_route_module, "_module"):
        spec = importlib.util.spec_from_file_location(
            "gw_phase6_routes_compile", ROOT / "scripts/evidence/phase6_routes.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        phase6_route_module._module = module
    return phase6_route_module._module


def compile_route(fixture, directory, client):
    """Lower the admitted route plans with the budget Phase 6 used.

    The CLI ``--compile`` path lowers with the module default 1,000,000
    boundary calls, which RECURSION94 exhausts around field 116 mid-route.
    Phase 6 validated the recursion routes with a 100,000,000 budget, so lower
    directly through the same frozen module. Tank Battle completes within the
    default 1,000,000 budget; keeping it there leaves its committed plan bytes
    identical to the earlier compile.
    """
    module = phase6_route_module()
    delivery_map = module.load(DELIVERY_MAP) if fixture == "recursion94" else None
    boundary = 100_000_000 if fixture == "recursion94" else 1_000_000
    roster = module.compile_routes(delivery_map, client)
    directory.mkdir(parents=True, exist_ok=True)
    written = 0
    for route in roster["routes"]:
        if route["fixture"] != fixture:
            continue
        binary, _ = module.lower_route(
            route, boundary, delivery_map if fixture == "recursion94" else None, client)
        (directory / f"{fixture}--{route['case']['id']}.gwrc").write_bytes(binary)
        written += 1
    if not written:
        raise SystemExit(f"route compilation produced no plans for {fixture}")


def evidence_predicate(evidence_fixture, case, predicate):
    report = json.loads(EVIDENCE_ROUTES.read_text())
    matches = [run for run in report["runs"]
               if run.get("fixture") == evidence_fixture
               and run.get("case") == case
               and run.get("client") == "public-core"]
    matches.sort(key=lambda run: run.get("repetition", 1))
    if not matches:
        raise SystemExit(f"no committed Phase 6 evidence for {evidence_fixture}/{case}")
    results = matches[0].get("predicate_results", {})
    if predicate not in results:
        raise SystemExit(f"committed evidence lacks predicate {predicate}")
    return results[predicate]


def route_capture(row, headless, desktop, env, scratch):
    descriptor = row["checkpoint"]
    evidence_fixture = descriptor["evidence_fixture"]
    rom = ROOT / row["rom"]
    capture_field = int(descriptor["capture_field"])
    predicate = descriptor["checkpoint_predicate"]
    predicate_value = int(descriptor["predicate_value"])
    predicate_address = descriptor["predicate_address"]
    public_dir = Path(scratch) / "compiled-public-core"
    sdl_dir = Path(scratch) / "compiled-sdl"
    compile_route(evidence_fixture, public_dir, "public-core")
    compile_route(evidence_fixture, sdl_dir, "sdl")

    captures, runs, desktop_runs, predicates, controls = {}, {}, {}, {}, {}
    case_names = {"positive": descriptor["positive_case"],
                  "control": descriptor["control_case"]}
    for name, case in case_names.items():
        public_plan = public_dir / f"{evidence_fixture}--{case}.gwrc"
        sdl_plan = sdl_dir / f"{evidence_fixture}--{case}.gwrc"
        if not public_plan.is_file() or not sdl_plan.is_file():
            raise SystemExit(f"compiled route plan for {case} is missing")
        compiled_sha = sha256_file(public_plan)
        sdl_sha = sha256_file(sdl_plan)
        work = Path(scratch) / f"route-{name}"
        work.mkdir(parents=True)
        dump = work / "fields"
        dump.mkdir()
        audio = work / "audio.pcm"
        report = work / "route-report.json"
        # The route controller owns termination; --fields is accepted but the
        # plan's total/active budget decides where the run stops. The capture
        # selector is either the named field or the attempt/tick point.
        command = [headless, rom, "--route-plan", public_plan, "--route-report", report,
                   "--fields", capture_field, "--dump-fields", dump,
                   "--capture-identity", compiled_sha,
                   "--dump-audio", audio, "--audio-rate", "48000",
                   "--peek", predicate_address, "1"]
        attempt_tick = descriptor.get("capture_attempt_tick")
        if attempt_tick:
            command += ["--capture-attempt-tick", attempt_tick["attempt"], attempt_tick["tick"]]
        else:
            command += ["--capture-field", capture_field]
        result = run(command, env)
        if result.returncode != 0:
            raise SystemExit(f"headless route {name} failed: "
                             + result.stderr.decode(errors="replace"))
        final = final_record(result)
        if not final.get("fields"):
            raise SystemExit(f"headless route {name} did not complete the route")
        observed_value = int(final.get("peek", "00"), 16)
        capture = read_capture(dump)
        route_metadata = read_route_capture(dump)
        captures[name] = capture
        runs[name] = {
            "id": f"headless-{name}",
            "case": case,
            "fields": final.get("fields"),
            "field_sequence": capture["field_sequence"],
            "field_hash": field_hashes(result).get(capture["field_sequence"]),
            "ram_fnv1a64": final.get("ram_fnv1a64"),
            "peek": final.get("peek"),
            "capture_field": capture_field,
            "route_metadata": route_metadata,
            "compiled_sha256": compiled_sha,
            "compiled_sdl_sha256": sdl_sha,
        }
        desktop_report = work / "desktop-route-report.json"
        desktop_result = run([desktop, "--route-plan", sdl_plan, "--route-report", desktop_report,
                              "--print-field-hashes", rom], env)
        if desktop_result.returncode != 0:
            raise SystemExit(f"desktop route {name} failed: "
                             + desktop_result.stderr.decode(errors="replace"))
        desktop_hashes = field_hashes(desktop_result)
        if capture["field_sequence"] not in desktop_hashes:
            raise SystemExit(f"desktop route {name} emitted no "
                             f"field-{capture['field_sequence']} hash")
        desktop_runs[name] = {
            "id": f"desktop-{name}",
            "case": case,
            "field_sequence": capture["field_sequence"],
            "field_hash": desktop_hashes.get(capture["field_sequence"]),
        }
        committed = evidence_predicate(evidence_fixture, case, predicate)
        predicates[name] = {
            predicate: {
                "reached": bool(committed.get("reached")),
                "evidence_field": committed.get("field"),
                "evidence_reached": bool(committed.get("reached")),
                "evidence_value": committed.get("value"),
                "observed_value": observed_value,
                "observed_fields": final.get("fields"),
            }
        }
        if name == "positive":
            if not committed.get("reached") or committed.get("value") != predicate_value:
                raise SystemExit("positive committed predicate is not reached at the declared value")
            if observed_value < predicate_value:
                raise SystemExit(f"positive live predicate {observed_value} < {predicate_value}")
        else:
            if committed.get("reached") or committed.get("value") != 0:
                raise SystemExit("control committed predicate was reached")
            if observed_value == predicate_value:
                raise SystemExit("control live predicate matched the positive value")
        controls[name] = {"case": case, "compiled_sha256": compiled_sha,
                          "compiled_sdl_sha256": sdl_sha}

    input_identity = {
        "mode": "route",
        "positive_case": descriptor["positive_case"],
        "control_case": descriptor["control_case"],
        "positive_compiled_sha256": controls["positive"]["compiled_sha256"],
        "control_compiled_sha256": controls["control"]["compiled_sha256"],
        "positive_compiled_sdl_sha256": controls["positive"]["compiled_sdl_sha256"],
        "control_compiled_sdl_sha256": controls["control"]["compiled_sdl_sha256"],
        "delivery_map": display(DELIVERY_MAP),
    }
    return captures, runs, desktop_runs, predicates, controls, input_identity


def capture(row, headless, desktop, build, scratch):
    env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
    revision, state = git_identity()
    oracle = ROOT / Path(row["rom"]).parent / "oracle.json"
    mode = row["checkpoint"]["input_mode"]
    if mode == "replay":
        captures, runs, desktop_runs, predicates, controls, input_identity = \
            replay_capture(row, headless, desktop, env, scratch)
    elif mode == "route":
        captures, runs, desktop_runs, predicates, controls, input_identity = \
            route_capture(row, headless, desktop, env, scratch)
    else:
        raise SystemExit(f"input_mode {mode} has no visible capture")
    if desktop_runs["positive"]["field_hash"] == desktop_runs["control"]["field_hash"] \
            and mode == "replay":
        raise SystemExit("desktop positive and control field hashes are equal")
    return {
        "schema": "genewhip-phase12-visible-checkpoint-v1",
        "source_revision": revision,
        "source_state": state,
        "core_build": core_build_identity(build, headless, desktop),
        "fixture": {
            "id": row["fixture_id"],
            "path": row["rom"],
            "rom_sha256": row["rom_sha256"],
            "rom_size": (ROOT / row["rom"]).stat().st_size,
            "profile": row["profile"],
        },
        "oracle": {"path": display(oracle), "sha256": sha256_file(oracle)},
        "registry_row": {key: row[key] for key in
                         ("fixture_id", "manifest_id", "rom", "rom_sha256",
                          "source", "source_sha256", "license", "notices",
                          "profile", "checkpoint")},
        "input": input_identity,
        "host": {
            "system": os.uname().sysname,
            "release": os.uname().release,
            "machine": os.uname().machine,
        },
        "runs": runs,
        "captures": captures,
        "desktop_runs": desktop_runs,
        "predicates": predicates,
        "controls": controls,
        "visible_review": {
            "status": "pending",
            "required": "human",
            "resume_signal": REQUIRED_CONFIRMATION,
        },
    }


def stable_evidence(record):
    return {
        key: record.get(key) for key in
        ("fixture", "oracle", "registry_row", "input", "runs", "captures",
         "desktop_runs", "predicates", "controls")
    }


def compare_committed(record, committed_path):
    try:
        committed = json.loads(Path(committed_path).read_text())
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot read committed checkpoint: {error}")
    fresh, anchored = stable_evidence(record), stable_evidence(committed)
    drift = sorted(key for key in fresh if fresh[key] != anchored.get(key))
    if drift:
        raise SystemExit("committed checkpoint evidence drifted: " + ", ".join(drift))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true",
                      help="write the committed JSON record")
    mode.add_argument("--check", action="store_true",
                      help="re-capture and compare against the committed record")
    parser.add_argument("--fixture-id", required=True)
    parser.add_argument("--record", type=Path, default=None)
    parser.add_argument("--registry", type=Path, default=REGISTRY_DEFAULT)
    parser.add_argument("--headless", type=Path, default=None)
    parser.add_argument("--desktop", type=Path, default=None)
    parser.add_argument("--build", type=Path, default=None)
    parser.add_argument("--scratch", type=Path, default=None)
    args = parser.parse_args()

    registry = load_registry(args.registry)
    row = select_row(registry, args.fixture_id)
    assert_manifest_identity(row)
    if row["checkpoint"]["input_mode"] == "reference":
        raise SystemExit("reference rows carry a committed record; no capture is defined")

    build = args.build.resolve() if args.build else None
    headless = args.headless.resolve() if args.headless else None
    desktop = args.desktop.resolve() if args.desktop else None
    if headless is None or desktop is None:
        if build is None:
            raise SystemExit("either --build or both --headless/--desktop are required")
        headless = headless or build / "tools/session/gw_headless"
        desktop = desktop or build / "tools/desktop/genewhip-desktop"
        build = build or desktop.parent.parent.parent
    for label, path in (("headless", headless), ("desktop", desktop)):
        if not path.is_file():
            raise SystemExit(f"missing {label}: {path}")
    if build is None:
        build = desktop.parent.parent.parent
    if args.record is not None:
        record_path = args.record
    else:
        # Route rows name their record after the admitted title (tank-battle,
        # recursion94); replay rows use the fixture id.
        slug = row["checkpoint"].get("evidence_fixture") \
            or args.fixture_id.replace("genewhip-", "")
        record_path = ROOT / "evidence" / f"phase12-{slug}-checkpoint.json"

    scratch_root = args.scratch.resolve() if args.scratch else None
    with tempfile.TemporaryDirectory(prefix="gw-phase12-checkpoint-") as temporary:
        scratch = Path(temporary)
        if scratch_root is not None:
            scratch_root.mkdir(parents=True, exist_ok=True)
        record = capture(row, headless, desktop, build, scratch)

    if args.check:
        compare_committed(record, record_path)
        print(f"check: committed checkpoint matches fresh capture ({display(record_path)})")
        return

    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"wrote {display(record_path)}")
    for name in ("positive", "control"):
        print(f"{name} capture : {record['captures'][name]['sha256']}")
        print(f"{name} fields  : {record['runs'][name]['field_hash']}")


if __name__ == "__main__":
    main()
