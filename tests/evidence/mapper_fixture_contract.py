#!/usr/bin/env python3
"""Independent admission test for the authored Sega mapper fixture.

Runs `build.sh --check` to prove the committed 1 MiB ROM and evidence match two
clean builds, then parses the ROM, oracle and scenario directly, loads the real
manifest row and runs the production cartridge-mapper validator. In a copied
tree it mutates the row, fixture and evidence and asserts the validator rejects
each mutant with its precise reason, including header, page-marker and oracle
content mutations whose digests were refreshed so they reach the intended check.

Only repository-relative paths and generated temporary paths are used; the test
never prints home paths, ROM bytes or pixel dumps.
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

FIXTURE_ID = "genewhip-sega-mapper-v1"
ROM_SIZE = 0x100000
PAGE_MARKERS = ((0x000400, 0x06EC), (0x080400, 0x0224))
EXPECTED_PAGES = {
    "0": {"marker_word": "0x06ec", "cram_entry0": "0x06ec", "ram_marker": 0},
    "1": {"marker_word": "0x0224", "cram_entry0": "0x0224", "ram_marker": 1},
}
FORBIDDEN_ORACLE_TOKENS = ("genewhip", "emulator", "capture", "runtime", "stdout")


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
    check(len(rom) == ROM_SIZE, "ROM is exactly 1 MiB")
    stack, pc = struct.unpack_from(">II", rom)
    check(0x00ff0000 <= stack <= 0x01000000, "initial stack is inside work RAM")
    check(pc >= 0x200 and pc < len(rom) and not pc & 1, "reset vector is valid")
    check(rom[0x100:0x108] == b"SEGA SSF", "SEGA SSF mapper marker")
    check(struct.unpack_from(">I", rom, 0x1a0)[0] == 0, "ROM start field")
    check(struct.unpack_from(">I", rom, 0x1a4)[0] == 0x003FFFFF, "ROM end field")
    check(struct.unpack_from(">I", rom, 0x1a8)[0] == 0x00ff0000, "RAM start field")
    check(struct.unpack_from(">I", rom, 0x1ac)[0] == 0x00ffffff, "RAM end field")
    check(rom[0x1b0:0x1bc] == b" " * 12, "twelve-space no-extra-memory header")
    check(rom[0x1f0:0x1f3] == b"JUE", "JUE region declaration")
    for offset, marker in PAGE_MARKERS:
        check(struct.unpack_from(">H", rom, offset)[0] == marker, f"page marker at {offset:#x}")


def check_oracle(oracle):
    check(oracle.get("schema") == "genewhip-sega-mapper-oracle-v1", "oracle schema")
    check(oracle.get("oracle_id") == "authored-mapper-page-table-v1", "authored oracle id")
    check(oracle.get("pages") == EXPECTED_PAGES, "authored page table")
    for key in nested_keys(oracle):
        lowered = str(key).casefold()
        check(not any(token in lowered for token in FORBIDDEN_ORACLE_TOKENS),
              f"oracle field {key!r} names a runtime-derived source")


def check_scenario(scenario):
    check(scenario.get("schema") == "genewhip-sega-mapper-scenario-v1", "scenario schema")
    check(scenario.get("scenario_id") == "sega-mapper-page-alternation-v1", "scenario id")
    check(scenario.get("fixture_id") == FIXTURE_ID, "scenario fixture id")
    check(scenario.get("mapper_profile") == "sega-512k-8bank", "scenario mapper profile")
    runs = scenario.get("runs")
    check(isinstance(runs, list) and [run.get("id") for run in runs] == ["page-0", "page-1"],
          "scenario names page-0 and page-1")
    check([run.get("field") for run in runs] == [3, 11], "scenario field observations")
    check([run.get("expect_page") for run in runs] == ["page 0", "page 1"], "scenario pages")
    check([run.get("expect_cram_entry0") for run in runs] == ["0x06ec", "0x0224"],
          "scenario CRAM colors")
    check([run.get("expect_ram_marker") for run in runs] == [0, 1], "scenario RAM markers")
    controls = scenario.get("controls")
    check(isinstance(controls, list), "scenario controls")
    check({control.get("id") for control in controls}
          == {"wrong-bank", "no-bank-write", "mapper-off", "page-out-of-range"},
          "four negative controls")
    for control in controls:
        check(isinstance(control.get("expect_failure"), str) and control["expect_failure"],
              "every control names an expected failure direction")


def load_admission(root):
    spec = importlib.util.spec_from_file_location(
        "gw_cartridge_mapper_admission", root / "tools/evidence/fixture_manifest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", type=pathlib.Path)
    args = parser.parse_args(argv[1:])
    root = args.root.resolve()
    fixture = root / "fixtures/sega-mapper-v1"

    # Compare two clean builds with the committed bytes and evidence without
    # rewriting them; only build.sh --verify-reproducible may update the record.
    subprocess.run(["bash", str(fixture / "build.sh"), "--check"],
                   cwd=root, check=True)
    rom = (fixture / "mapper.bin").read_bytes()
    check_rom(rom)
    check_oracle(json.loads((fixture / "oracle.json").read_text()))
    check_scenario(json.loads((fixture / "scenario.json").read_text()))

    admission = load_admission(root)
    document = json.loads((root / "fixtures/manifest.json").read_text())
    row = next((item for item in document["fixtures"] if item.get("id") == FIXTURE_ID), None)
    check(row is not None, "manifest contains the cartridge-mapper row")
    result = admission._validate_cartridge_mapper(row, root)
    check(result == "ok", f"real admitted cartridge-mapper row ({result})")

    with tempfile.TemporaryDirectory(prefix="genewhip-mapper-admission-") as temporary:
        copied = pathlib.Path(temporary)

        def run_case(name, mutate):
            case_root = copied / name
            target = case_root / "fixtures/sega-mapper-v1"
            target.parent.mkdir(parents=True)
            shutil.copytree(fixture, target)
            (case_root / "evidence").mkdir()
            shutil.copyfile(root / "evidence/sega-mapper-v1.json",
                            case_root / "evidence/sega-mapper-v1.json")
            variant = copy.deepcopy(row)
            mutate(case_root, variant)
            return admission._validate_cartridge_mapper(variant, case_root)

        check(run_case("pristine", lambda _root, _row: None) == "ok",
              "copied admitted row is accepted")

        check(admission._validate_cartridge_mapper(None, root) == "admission",
              "missing row is rejected as admission")

        check(run_case("wrong-id", lambda _root, r: r.update(id="genewhip-other")) == "admission",
              "wrong id is rejected as admission")
        check(run_case("wrong-kind", lambda _root, r: r.update(kind="battery-save")) == "admission",
              "wrong kind is rejected as admission")
        check(run_case("candidate", lambda _root, r: r.update(status="candidate")) == "admission",
              "non-admitted status is rejected as admission")
        check(run_case("failed", lambda _root, r: r.update(outcome="fail")) == "admission",
              "non-pass outcome is rejected as admission")
        check(run_case("non-mit", lambda _root, r: r.update(license="GPL-3.0")) == "notice",
              "non-MIT license is rejected as notice")
        check(run_case("assets", lambda _root, r: r.update(assets=["logo.png"])) == "notice",
              "non-empty assets are rejected as notice")
        check(run_case("unsafe-path", lambda _root, r: r.update(source="../mapper.s")) == "path",
              "unsafe path is rejected as path")

        def remove_notice(case_root, _row):
            (case_root / "fixtures/sega-mapper-v1/NOTICES.md").unlink()

        check(run_case("missing-notice", remove_notice) == "notice",
              "missing notice is rejected as notice")

        check(run_case("wrong-size", lambda _root, r: r.update(rom_bytes=ROM_SIZE + 1)) == "content",
              "wrong ROM size is rejected as content")

        def flipped_byte(case_root, _row):
            path = case_root / "fixtures/sega-mapper-v1/mapper.bin"
            data = bytearray(rom)
            data[0x210] ^= 1
            path.write_bytes(bytes(data))

        check(run_case("flipped-byte", flipped_byte) == "content",
              "flipped ROM byte is rejected as content")

        def refresh_rom(variant, case_root, data):
            rom_bytes = bytes(data)
            (case_root / "fixtures/sega-mapper-v1/mapper.bin").write_bytes(rom_bytes)
            variant["sha256"] = hashlib.sha256(rom_bytes).hexdigest()
            evidence_path = case_root / "evidence/sega-mapper-v1.json"
            evidence = json.loads(evidence_path.read_text())
            evidence["rom_sha256"] = variant["sha256"]
            evidence_path.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n")
            variant["evidence_sha256"] = digest(evidence_path)

        def rom_mutant(offset, name, expected):
            def mutate(case_root, variant):
                data = bytearray(rom)
                data[offset] ^= 1
                refresh_rom(variant, case_root, data)
            check(run_case(name, mutate) == expected, f"{name} is rejected as {expected}")

        rom_mutant(0x100, "wrong-marker", "content")
        rom_mutant(0x1a3, "wrong-rom-end", "content")
        rom_mutant(0x1a9, "wrong-work-ram", "content")
        rom_mutant(0x1b0, "non-space-extra-memory", "content")
        rom_mutant(0x1f0, "missing-jue", "content")
        rom_mutant(0x401, "wrong-page-marker", "content")

        def wrong_oracle_color(case_root, _row):
            path = case_root / "fixtures/sega-mapper-v1/oracle.json"
            value = json.loads(path.read_text())
            value["pages"]["0"]["cram_entry0"] = "0x1234"
            path.write_text(json.dumps(value, indent=2) + "\n")

        check(run_case("wrong-oracle-color", wrong_oracle_color) == "oracle",
              "wrong oracle color is rejected as oracle")

        def runtime_oracle(case_root, _row):
            path = case_root / "fixtures/sega-mapper-v1/oracle.json"
            value = json.loads(path.read_text())
            value["runtime_capture"] = {}
            path.write_text(json.dumps(value, indent=2) + "\n")

        check(run_case("runtime-oracle", runtime_oracle) == "oracle",
              "runtime-named oracle key is rejected as oracle")

        check(run_case("source-digest", lambda _root, r: r.update(source_sha256="0" * 64)) == "source",
              "source digest mismatch is rejected as source")
        check(run_case("build-digest", lambda _root, r: r["build"].update(sha256="0" * 64)) == "build",
              "build digest mismatch is rejected as build")

        def assembler_mutant(case_root, _row):
            path = case_root / "fixtures/sega-mapper-v1/toolchain.lock"
            value = json.loads(path.read_text())
            value["assembler"]["executable"]["sha256"] = "0" * 64
            path.write_text(json.dumps(value, indent=2) + "\n")

        check(run_case("assembler-digest", assembler_mutant) == "build",
              "assembler digest mismatch is rejected as build")

        def evidence_change(field, value):
            def mutate(case_root, variant):
                evidence_path = case_root / "evidence/sega-mapper-v1.json"
                evidence = json.loads(evidence_path.read_text())
                evidence[field] = value
                evidence_path.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n")
                variant["evidence_sha256"] = digest(evidence_path)
            return mutate

        check(run_case("notice-digest", evidence_change("notice_sha256", "0" * 64)) == "evidence",
              "notice digest mismatch is rejected as evidence")
        check(run_case("toolchain-digest", evidence_change("toolchain_lock_sha256", "0" * 64)) == "evidence",
              "toolchain digest mismatch is rejected as evidence")
        check(run_case("clean-builds", evidence_change("clean_builds", "fail: differ")) == "evidence",
              "non-pass clean_builds is rejected as evidence")

        def stale_evidence(case_root, _row):
            path = case_root / "evidence/sega-mapper-v1.json"
            value = json.loads(path.read_text())
            value["rom_sha256"] = "0" * 64
            path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")

        check(run_case("evidence-digest", stale_evidence) == "evidence",
              "evidence digest mismatch is rejected as evidence")

        def missing_evidence(case_root, _row):
            (case_root / "evidence/sega-mapper-v1.json").unlink()

        check(run_case("missing-evidence", missing_evidence) == "evidence",
              "missing evidence is rejected as evidence")

    print("PASS: mapper_fixture_contract")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except ContractError as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
