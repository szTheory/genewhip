"""Integration contract: headless observation line and boot-check record.

Runs the real headless binary, parses one genewhip-observation-v1 line, checks
the VDP payload dimensions, assembles a genewhip-bootcheck-v1 record from the
line and the repository identities, and validates it with bootcheck.py
--validate --require-public. Also checks the machine-NULL rejected-open path
still emits a structured load object.
"""
import argparse
import hashlib
import json
import pathlib
import platform
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
ROM = ROOT / "tests" / "devices" / "roms" / "ports.bin"
SCHEMA = "genewhip-observation-v1"

# The ten API 8 fields emitted additively inside the vdp object. Each is a pure
# read of a gw_vdp_observation member under the unchanged
# genewhip-observation-v1 schema, so a frozen Phase 14 JSONL record keeps
# classifying without them.
V8_KEYS = (
    "field_parity", "display_height", "vint_pending", "vint_counter",
    "hint_pending", "hint_counter", "hv_h", "hv_v",
    "sprite_overflow_entries", "dma_bytes_remaining",
)

FAILURES = []


def check(name, condition, detail=""):
    if not condition:
        raise AssertionError(f"{name}: {detail}")


def check_v8_keys(vdp):
    for key in V8_KEYS:
        check(f"v8-{key}-present", key in vdp, "missing from vdp")
        value = vdp[key]
        check(f"v8-{key}-integer", isinstance(value, int) and not isinstance(value, bool),
              f"got {type(value).__name__} {value!r}")


def mutation_control(vdp):
    """Drop one v8 key and require the same helper to fail by that key's name."""
    mutant = dict(vdp)
    mutant.pop("sprite_overflow_entries")
    try:
        check_v8_keys(mutant)
    except AssertionError as error:
        check("v8-mutation-named",
              str(error).startswith("v8-sprite_overflow_entries-present:"), str(error))
        print("mutation control: PASS (dropped v8 key failed by name)")
        return
    check("v8-mutation-control", False, "dropping a v8 key did not fail")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def run(command, **kwargs):
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=True,
                          timeout=kwargs.pop("timeout", 60), **kwargs)


def observation_lines(stdout):
    records = []
    for line in stdout.splitlines():
        if line.startswith("{"):
            try:
                records.append((line, json.loads(line)))
            except json.JSONDecodeError:
                continue
    return records


def record_from_observation(line, observation):
    manifest = json.loads((ROOT / "fixtures" / "manifest.json").read_text())
    relative = "tests/devices/roms/ports.bin"
    row = next(item for item in manifest["fixtures"] if item.get("rom") == relative)
    revision = run(["git", "rev-parse", "HEAD"]).stdout.strip()
    status = run(["git", "status", "--porcelain"]).stdout
    headless_sha = sha256_bytes(pathlib.Path(args.headless).read_bytes())
    source_sha = sha256_bytes((ROOT / "include" / "genewhip" / "genewhip.h").read_bytes())
    return {
        "schema": "genewhip-bootcheck-v1",
        "visibility": "public",
        "outcome": "unknown",
        "reason": "pipeline-integration",
        "reached_stage": "boot",
        "fixture": {"id": row["id"], "sha256": row["sha256"]},
        "source": {"revision": revision, "state": "clean" if not status.strip() else "dirty"},
        "build": {"identity": headless_sha},
        "profile": "va3-ntsc-u-v1",
        "input": {"program": "none", "sha256": sha256_bytes(b"")},
        "settings": {
            "diagnostics": False,
            "audio_rate_hz": 0,
            "save_profile": "none",
            "mapper_profile": "none",
            "reset_policy": "deterministic-zero",
        },
        "host": {"identity": sha256_bytes(platform.platform().encode("utf-8"))},
        "observation": {"sha256": sha256_bytes((line + "\n").encode("utf-8"))},
        "identities": {"source_sha256": source_sha, "candidate_sha256": headless_sha},
    }


def main():
    global args
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", required=True, type=pathlib.Path)
    parser.add_argument("--bootcheck", required=True, type=pathlib.Path)
    args = parser.parse_args()
    try:
        result = run([str(args.headless), str(ROM), "--fields", "2"])
        check("observation-line", SCHEMA in result.stdout, result.stderr[-1000:])
        records = observation_lines(result.stdout)
        parsed = [(line, item) for line, item in records if item.get("schema") == SCHEMA]
        check("one-observation", len(parsed) == 1, f"found {len(parsed)}")
        line, observation = parsed[0]
        check("vdp-present", isinstance(observation.get("vdp"), dict),
              "machine observation must carry vdp")
        check("sealed-load", observation["load"]["reason"] == "none",
              observation["load"]["reason"])
        vdp = observation["vdp"]
        check("observation-schema", observation.get("schema") == SCHEMA,
              observation.get("schema"))
        check("registers", len(vdp["registers"]) == 24, len(vdp["registers"]))
        check("cram", len(vdp["cram"]) == 64, len(vdp["cram"]))
        check("vsram", len(vdp["vsram"]) == 40, len(vdp["vsram"]))
        check("cram-digest", len(vdp["cram_fnv1a64"]) == 16, vdp["cram_fnv1a64"])
        check("vsram-digest", len(vdp["vsram_fnv1a64"]) == 16, vdp["vsram_fnv1a64"])
        check_v8_keys(vdp)
        mutation_control(vdp)

        record = record_from_observation(line, observation)
        with tempfile.TemporaryDirectory(prefix="gw-observation-contract-") as directory:
            directory = pathlib.Path(directory)
            record_path = directory / "record.json"
            record_path.write_text(json.dumps(record, sort_keys=True) + "\n")
            validated = run([sys.executable, "-I", str(args.bootcheck),
                             "--validate", str(record_path), "--require-public"])
            check("record-validates", validated.returncode == 0,
                  f"exit {validated.returncode}: {validated.stderr}")
            check("record-pass-line", "pass" in validated.stdout, validated.stdout)

            small = directory / "small.bin"
            small.write_bytes(b"\x00\x00\x00\x00")
            rejected = run([str(args.headless), str(small), "--fields", "1"])
            check("reject-exit", rejected.returncode == 1, rejected.returncode)
            first = rejected.stderr.splitlines()[0] if rejected.stderr else ""
            check("reject-prefix", first.startswith("REJECT: "), first)
            load = json.loads(first[len("REJECT: "):])
            check("reject-schema", load.get("schema") == SCHEMA, load.get("schema"))
            check("reject-stage", load["load"]["stage"] == "cartridge",
                  load["load"]["stage"])
            check("reject-reason", load["load"]["reason"] == "input-too-small",
                  load["load"]["reason"])
    except AssertionError as error:
        print(f"FAIL: observation emission contract: {error}", file=sys.stderr)
        return 1
    except Exception as error:  # noqa: BLE001 - report and fail the contract
        print(f"FAIL: observation emission contract: {type(error).__name__}: {error}",
              file=sys.stderr)
        return 1
    print("observation_emission_contract: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
