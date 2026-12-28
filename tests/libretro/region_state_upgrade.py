#!/usr/bin/env python3
"""v0.9.1 save-state upgrade proof through the built libretro module.

v0.9.1 ran every title as NTSC-U. The probe rebuilds such a state for a Europe
header from current code, and its API-12 projection must equal the digest
recorded from v0.9.1. The same bytes are then offered to the module under
genewhip_region auto and U. A Japan header copy is a behaviour control only: it
has no v0.9.1 digest. State bytes live in a temporary directory.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
RECORD = ROOT / "evidence/region_legacy.json"


class UpgradeError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise UpgradeError(message)


def load_projection():
    spec = importlib.util.spec_from_file_location(
        "gw_region_probe_contract",
        ROOT / "tests/evidence/region_probe_contract.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.project_api12


def run(command):
    result = subprocess.run([str(part) for part in command], check=False,
                            capture_output=True, text=True, timeout=30)
    require(result.returncode == 0,
            f"{pathlib.Path(command[0]).name} exit {result.returncode}: "
            f"{result.stderr.strip()}")
    return result


def old_state(probe, project, image, scratch, name):
    current = scratch / f"{name}-current.state"
    run([probe, "--save-upgrade", image, current])
    projected = project(current.read_bytes())
    path = scratch / f"{name}-api12.state"
    path.write_bytes(projected)
    return path, projected


def drive_module(host, library, image, state, reason):
    result = run([host, "region-option-state", library, image, state])
    expected = ("PASS: region-option-state refused under auto "
                f"reason={reason}; restored under U")
    require(expected in result.stdout.splitlines(),
            f"host did not report {expected!r}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", type=pathlib.Path, required=True)
    parser.add_argument("--library", type=pathlib.Path, required=True)
    parser.add_argument("--probe", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)
    try:
        baseline = json.loads(RECORD.read_text())["baseline_e"]
        pinned = baseline["state"]
        image = ROOT / baseline["fixture"]
        europe = image.read_bytes()
        require(hashlib.sha256(europe).hexdigest() == baseline["fixture_sha256"],
                "Europe fixture digest differs from the record")
        project = load_projection()
        with tempfile.TemporaryDirectory(prefix="genewhip-region-upgrade-") as temporary:
            scratch = pathlib.Path(temporary)
            state, data = old_state(args.probe, project, image, scratch, "europe")
            require(len(data) == pinned["size"] == 537041, "state size differs")
            require(int.from_bytes(data[4:6], "little") == pinned["format_version"],
                    "state format version differs")
            require(int.from_bytes(data[12:16], "little") == pinned["behaviour_revision"],
                    "state behaviour revision differs")
            require(int.from_bytes(data[48:56], "little") == pinned["save_tick"],
                    "state save tick differs")
            digest = hashlib.sha256(data).hexdigest()
            require(digest == pinned["sha256"],
                    f"state digest {digest} differs from the v0.9.1 record")
            drive_module(args.host, args.library, image, state,
                         "behaviour-revision")

            japan = scratch / "region-J.bin"
            patched = bytearray(europe)
            patched[0x1F0:0x1F3] = b"J  "
            japan.write_bytes(bytes(patched))
            state, _ = old_state(args.probe, project, japan, scratch, "japan")
            drive_module(args.host, args.library, japan, state,
                         "config-identity")
    except (UpgradeError, AssertionError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("PASS: v0.9.1 Europe and Japan states are refused under auto and "
          "restore under U")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
