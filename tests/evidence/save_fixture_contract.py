#!/usr/bin/env python3
"""Independent admission test for the authored battery-save fixture.

Verifies the committed fixture against two clean builds through its pinned
assembler in a temporary directory, then parses the 16 KiB ROM directly,
validates the authored oracle and scenario, loads the real manifest row and runs
the production battery-save validator. The clean builds never replace the
committed save.bin or evidence record: drift fails instead of being repaired. In
a copied tree it also mutates the real row and fixture and asserts the validator
rejects each mutant with its precise reason.

Only repository-relative paths and generated temporary paths are used; the test
never prints home paths, ROM bytes or save bytes.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

FIXTURE_ID = "genewhip-battery-save-v1"
EXTRA_MEMORY = b"RA\xe0\x20\x00\x20\x00\x00\x00\x20\x1f\xff"
FORBIDDEN_ORACLE_TOKENS = ("genewhip", "emulator", "capture", "runtime", "stdout")
EXPECTED_STATES = {
    "fresh": {"sram_word": 1, "ram_marker": 0, "cram_entry0": "0x000e"},
    "continued": {"sram_word": 2, "ram_marker": 1, "cram_entry0": "0x00e0"},
    "residue": {"sram_word": 3, "ram_marker": 2, "cram_entry0": "0x0e00"},
}


class ContractError(AssertionError):
    pass


def check(condition, name):
    if not condition:
        raise ContractError(name)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def nested_keys(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from nested_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from nested_keys(item)


def check_rom(rom):
    check(len(rom) == 0x4000, "ROM is exactly 16 KiB")
    stack, pc = struct.unpack_from(">II", rom)
    check(0x00ff0000 <= stack <= 0x01000000, "initial stack is inside work RAM")
    check(pc >= 0x200 and pc < len(rom) and not pc & 1, "reset vector is valid")
    check(rom[0x100:0x104] == b"SEGA", "SEGA header signature")
    check(struct.unpack_from(">I", rom, 0x1a0)[0] == 0, "ROM start field")
    check(struct.unpack_from(">I", rom, 0x1a4)[0] == len(rom) - 1, "ROM end field")
    check(struct.unpack_from(">I", rom, 0x1a8)[0] == 0x00ff0000, "RAM start field")
    check(struct.unpack_from(">I", rom, 0x1ac)[0] == 0x00ffffff, "RAM end field")
    check(rom[0x1b0:0x1bc] == EXTRA_MEMORY, "exact RA/E0/20 extra-memory header")
    check(rom[0x1f0:0x1f3] == b"JUE", "JUE region declaration")


def check_oracle(oracle):
    check(oracle.get("oracle_id") == "authored-save-state-table-v1", "authored oracle id")
    check(oracle.get("states") == EXPECTED_STATES, "authored per-state table")
    for key in nested_keys(oracle):
        lowered = str(key).casefold()
        check(not any(token in lowered for token in FORBIDDEN_ORACLE_TOKENS),
              f"oracle field {key!r} names a runtime-derived source")


def check_scenario(scenario):
    check(scenario.get("scenario_id") == "three-run-save-continuation-v1", "scenario id")
    runs = scenario.get("runs")
    check(isinstance(runs, list) and [run.get("id") for run in runs]
          == ["process-a", "process-b", "process-c"], "scenario names A, B and C")
    check([run.get("seed") for run in runs]
          == ["missing-save", "process-a-container", "process-b-container"],
          "each process starts from the previous container")
    check([run.get("expect_state") for run in runs]
          == ["fresh", "continued", "residue"], "three-state progression")
    for run in runs:
        expected = EXPECTED_STATES[run["expect_state"]]
        check(run.get("expect_sram_word") == expected["sram_word"], "scenario SRAM word")
        check(run.get("expect_ram_marker") == expected["ram_marker"], "scenario RAM marker")
        check(run.get("expect_cram_entry0") == expected["cram_entry0"], "scenario CRAM color")
        check(run.get("expect_rejection") is None, "clean runs have no rejection")
    controls = scenario.get("controls")
    check(isinstance(controls, list), "scenario controls")
    check({control.get("id") for control in controls}
          == {"missing", "foreign", "truncated", "oversized"}, "four typed controls")
    for control in controls:
        check(control.get("expect_state") == "fresh", "negative controls stay fresh")
        check(control.get("expect_sram_word") == EXPECTED_STATES["fresh"]["sram_word"],
              "negative controls stay at the fresh word")
        rejection = control.get("expect_rejection")
        if control["id"] == "missing":
            check(rejection is None, "a missing save is not a typed rejection")
        else:
            check(isinstance(rejection, str) and rejection, "typed controls name a rejection")


def load_admission(root):
    spec = importlib.util.spec_from_file_location(
        "gw_battery_save_admission", root / "tools/evidence/fixture_manifest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", type=pathlib.Path)
    args = parser.parse_args(argv[1:])
    root = args.root.resolve()
    fixture = root / "fixtures/battery-save-v1"

    # Compare two clean builds with the committed bytes and evidence without
    # rewriting them; only build.sh --verify-reproducible may update the record.
    subprocess.run(["bash", str(fixture / "build.sh"), "--check"],
                   cwd=root, check=True)
    rom = (fixture / "save.bin").read_bytes()
    check_rom(rom)
    oracle = json.loads((fixture / "oracle.json").read_text())
    check_oracle(oracle)
    scenario = json.loads((fixture / "scenario.json").read_text())
    check_scenario(scenario)

    admission = load_admission(root)
    document = json.loads((root / "fixtures/manifest.json").read_text())
    row = next((item for item in document["fixtures"] if item.get("id") == FIXTURE_ID), None)
    check(row is not None, "manifest contains the battery-save row")
    result = admission._validate_battery_save(row, root)
    check(result == "ok", f"real admitted battery-save row ({result})")

    with tempfile.TemporaryDirectory(prefix="genewhip-battery-save-admission-") as temporary:
        copied = pathlib.Path(temporary)
        pristine = rom

        def run_case(name, mutate):
            case_root = copied / name
            target = case_root / "fixtures/battery-save-v1"
            target.parent.mkdir(parents=True)
            shutil.copytree(fixture, target)
            (case_root / "evidence").mkdir()
            shutil.copyfile(root / "evidence/battery-save-v1.json",
                            case_root / "evidence/battery-save-v1.json")
            variant = copy.deepcopy(row)
            mutate(case_root, variant)
            return admission._validate_battery_save(variant, case_root)

        check(run_case("pristine", lambda _root, _row: None) == "ok",
              "copied admitted row is accepted")

        def flip_rom_byte(case_root, _row):
            path = case_root / "fixtures/battery-save-v1/save.bin"
            data = bytearray(pristine)
            data[0x210] ^= 1
            path.write_bytes(bytes(data))

        check(run_case("flipped-rom", flip_rom_byte) == "content",
              "flipped ROM byte is rejected as content")

        def rewrite_header(case_root, variant):
            path = case_root / "fixtures/battery-save-v1/save.bin"
            data = bytearray(pristine)
            data[0x1bb] ^= 1
            rom_bytes = bytes(data)
            path.write_bytes(rom_bytes)
            variant["sha256"] = hashlib.sha256(rom_bytes).hexdigest()
            evidence_path = case_root / "evidence/battery-save-v1.json"
            evidence = json.loads(evidence_path.read_text())
            evidence["rom_sha256"] = variant["sha256"]
            evidence_path.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n")
            variant["evidence_sha256"] = digest(evidence_path)

        check(run_case("wrong-header", rewrite_header) == "content",
              "wrong extra-memory header is rejected as content")

        def emulator_oracle(case_root, _row):
            path = case_root / "fixtures/battery-save-v1/oracle.json"
            value = json.loads(path.read_text())
            value["states"]["fresh"]["sram_word"] = 99
            path.write_text(json.dumps(value, indent=2) + "\n")

        check(run_case("emulator-oracle", emulator_oracle) == "oracle",
              "emulator-derived oracle is rejected as oracle")

        def remove_notice(case_root, _row):
            (case_root / "fixtures/battery-save-v1/NOTICES.md").unlink()

        check(run_case("missing-notice", remove_notice) == "notice",
              "missing notice is rejected as notice")

        def flip_twin_byte(case_root, _row):
            path = case_root / "fixtures/battery-save-v1/save.smd"
            data = bytearray(path.read_bytes())
            data[600] ^= 1
            path.write_bytes(bytes(data))

        check(run_case("flipped-twin", flip_twin_byte) == "container-twin",
              "flipped SMD twin byte is rejected as container-twin")

        def twin_of(variant, container):
            return next(entry for entry in variant["container_twins"]
                        if entry.get("container") == container)

        def flip_container_digest(_case_root, variant):
            entry = twin_of(variant, "smd")
            entry["sha256"] = ("0" if entry["sha256"][0] != "0" else "1") + entry["sha256"][1:]

        check(run_case("flipped-digest", flip_container_digest) == "container-twin",
              "flipped container digest is rejected as container-twin")

        def wrong_decoded_digest(_case_root, variant):
            twin_of(variant, "mdx")["decoded_sha256"] = "0" * 64

        check(run_case("wrong-decoded", wrong_decoded_digest) == "container-twin",
              "wrong decoded digest is rejected as container-twin")

        def wrong_format(_case_root, variant):
            twin_of(variant, "smd")["format"] = "mdx"

        check(run_case("wrong-format", wrong_format) == "container-twin",
              "wrong format is rejected as container-twin")

        def missing_raw(_case_root, variant):
            del twin_of(variant, "mdx")["raw"]

        check(run_case("missing-raw", missing_raw) == "container-twin",
              "missing raw reference is rejected as container-twin")

    print("PASS: save_fixture_contract")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except ContractError as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
