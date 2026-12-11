#!/usr/bin/env python3
"""End-to-end headless Sega mapper scenario contract.

Runs the authored 1 MiB fixture twice with --mapper sega: once for four fields
and once for twelve. It asserts that field 3 (page 0) and field 11 (page 1) have
different hashes and different non-zero bottom-left pixels, that the peek marker
at 0x00ff0010 is 0 then 1, and that the oracle's authored page table matches.

Negative directions are exercised explicitly: a designed wrong-bank expectation
(field 11 as page 0) must fail the authored page predicate, and a no-bank-write
mutant assembled from a temporary copy of the source with both 0xa130f3 page
writes replaced by nops must produce identical field hashes and pixels. A
mapper-off run must stop with an unsupported address at the 0xa130f3 write, an
unknown --mapper value must exit with the usage status, and the scenario must
record all four control ids.

Only repository-relative paths and temporary paths are used; the harness never
prints home paths, ROM bytes or pixel dumps.
"""
import argparse
import json
import pathlib
import re
import struct
import subprocess
import sys
import tempfile

PEEK_ADDRESS = "0x00ff0010"
FAULT_A130F3 = 0xA130F3
CONTROL_IDS = {"wrong-bank", "no-bank-write", "mapper-off", "page-out-of-range"}


class ContractError(AssertionError):
    pass


def check(condition, name):
    if not condition:
        raise ContractError(name)


def parse_stdout(text):
    fields, final = [], None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if "peek" in record:
            final = record
        elif "fnv1a64" in record:
            fields.append(record)
    check(final is not None, "headless printed a final peek line")
    return fields, final


def run_sega(headless, fixture, fields, dump_dir):
    command = [str(headless), str(fixture), "--fields", str(fields), "--mapper", "sega",
               "--dump-fields", str(dump_dir), "--peek", PEEK_ADDRESS, "2"]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    check(result.returncode == 0, "mapper sega run exited zero")
    parsed, final = parse_stdout(result.stdout)
    check(len(parsed) == fields, f"mapper sega run printed {fields} field lines")
    check(parsed[0]["sequence"] == 0, "field sequences start at zero")
    return parsed, final


def bottom_left_pixel(dump_dir, sequence):
    binary = dump_dir / f"field-{sequence}.bin"
    metadata = dump_dir / f"field-{sequence}.json"
    check(binary.is_file() and metadata.is_file(), f"field {sequence} dump exists")
    meta = json.loads(metadata.read_text())
    width, height, row_bytes = meta["width"], meta["height"], meta["row_bytes"]
    data = binary.read_bytes()
    check(len(data) == width * 4 * height, f"field {sequence} dump size")
    offset = (height - 1) * row_bytes
    return struct.unpack_from("<I", data, offset)[0]


def make_page_predicate(scenario):
    """Map a field observation to the authored oracle page from the scenario."""
    observed = {run["field"]: run["expect_page"] for run in scenario["runs"]}
    return lambda field, page: observed.get(field) == page


def no_bank_write_source(source):
    """Replace each 0xa130f3 page write with nops, preserving instruction size."""
    instruction = re.compile(r"^\s*move\.b\s+#\d+\s*,\s*0x00[aA]130[fF]3\b.*$")
    lines, replaced = [], 0
    for line in source.splitlines(keepends=True):
        if instruction.match(line):
            newline = "\n" if line.endswith("\n") else ""
            indent = line[:len(line) - len(line.lstrip())]
            lines.append("".join(f"{indent}nop{newline}" for _ in range(4)))
            replaced += 1
        else:
            lines.append(line)
    check(replaced == 2, "mutant replaced both 0xa130f3 page writes")
    return "".join(lines)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", required=True, type=pathlib.Path)
    parser.add_argument("--fixture", required=True, type=pathlib.Path)
    parser.add_argument("--oracle", required=True, type=pathlib.Path)
    parser.add_argument("--scenario", type=pathlib.Path)
    args = parser.parse_args(argv[1:])

    headless = args.headless.resolve()
    fixture = args.fixture.resolve()
    oracle = json.loads(args.oracle.resolve().read_text())
    scenario_path = (args.scenario.resolve() if args.scenario
                     else fixture.parent / "scenario.json")
    scenario = json.loads(scenario_path.read_text())
    root = fixture.parents[2]

    check(oracle.get("schema") == "genewhip-sega-mapper-oracle-v1", "oracle schema")
    check(oracle.get("oracle_id") == "authored-mapper-page-table-v1", "oracle id")
    check(oracle.get("pages", {}).get("0") ==
          {"marker_word": "0x06ec", "cram_entry0": "0x06ec", "ram_marker": 0},
          "oracle page 0 table")
    check(oracle.get("pages", {}).get("1") ==
          {"marker_word": "0x0224", "cram_entry0": "0x0224", "ram_marker": 1},
          "oracle page 1 table")
    check(oracle.get("observations", {}).get("field_3") == "page 0", "oracle field 3 observation")
    check(oracle.get("observations", {}).get("field_11") == "page 1", "oracle field 11 observation")

    check(scenario.get("scenario_id") == "sega-mapper-page-alternation-v1", "scenario id")
    check({control.get("id") for control in scenario.get("controls", [])} == CONTROL_IDS,
          "scenario records the four negative controls")

    page_of = make_page_predicate(scenario)
    check(page_of(3, "page 0") is True and page_of(11, "page 1") is True,
          "authored page predicate accepts the oracle pages")
    check(page_of(11, "page 0") is False,
          "wrong-bank expectation (field 11 as page 0) fails the page predicate")
    print("negative control (wrong bank): PASS")

    with tempfile.TemporaryDirectory(prefix="genewhip-mapper-scenario-") as temporary:
        temp = pathlib.Path(temporary)
        dir0 = temp / "four"
        dir1 = temp / "twelve"
        dir0.mkdir()
        dir1.mkdir()

        fields0, final0 = run_sega(headless, fixture, 4, dir0)
        fields1, final1 = run_sega(headless, fixture, 12, dir1)

        check(int(final0["peek"], 16) == 0, "four-field peek marker is page 0 (0000)")
        check(int(final1["peek"], 16) == 1, "twelve-field peek marker is page 1 (0001)")
        check(fields0[3]["fnv1a64"] != fields1[11]["fnv1a64"],
              "field 3 and field 11 hashes differ")

        pixel0 = bottom_left_pixel(dir0, 3)
        pixel1 = bottom_left_pixel(dir1, 11)
        check(pixel0 != pixel1, "field 3 and field 11 bottom-left pixels differ")
        check(pixel0 != 0 and pixel1 != 0, "page pixels are non-zero")

        # No-bank-write mutant: both 0xa130f3 page writes become nops, so every
        # field keeps the page-0 color. The distinct-color assertion must fail.
        mutant_source = temp / "mapper_no_bank_write.s"
        mutant_source.write_text(
            no_bank_write_source((fixture.parent / "src/mapper.s").read_text()))
        assembler = subprocess.run(["bash", str(root / "scripts/fixtures/m68k-as.sh")],
                                   capture_output=True, text=True, check=True).stdout.strip()
        check(pathlib.Path(assembler).is_file(), "pinned assembler resolved for the mutant")
        obj = temp / "mapper_no_bank_write.o"
        subprocess.run([assembler, "-o", str(obj), str(mutant_source)], check=True)
        mutant = temp / "mapper_no_bank_write.bin"
        subprocess.run(["python3", "-I", str(root / "scripts/fixtures/original_rom.py"),
                        "extract", str(obj), str(mutant), "0x100000"], check=True)
        check(mutant.stat().st_size == 0x100000, "mutant image is exactly 1 MiB")

        mutant_dir = temp / "mutant"
        mutant_dir.mkdir()
        mutant_fields, mutant_final = run_sega(headless, mutant, 12, mutant_dir)
        # The first field captures the pre-program state; every subsequent field
        # keeps the single page-0 color because the bank writes are gone.
        mutant_hashes = {field["fnv1a64"] for field in mutant_fields[1:]}
        check(len(mutant_hashes) == 1, "no-bank-write mutant fields are identical")
        check(mutant_fields[3]["fnv1a64"] == mutant_fields[11]["fnv1a64"],
              "no-bank-write mutant field 3 equals field 11")
        mutant_pixel3 = bottom_left_pixel(mutant_dir, 3)
        mutant_pixel11 = bottom_left_pixel(mutant_dir, 11)
        check(mutant_pixel3 == mutant_pixel11 and mutant_pixel3 != 0,
              "no-bank-write mutant page pixels are identical")
        check(int(mutant_final["peek"], 16) == 1, "mutant still writes the RAM marker")
        print("negative control (no bank write): PASS")

    # Mapper-off negative control: the 0xa130f3 write stops unsupported.
    off = subprocess.run([str(headless), str(fixture), "--fields", "2", "--mapper", "none",
                          "--peek", PEEK_ADDRESS, "2"], capture_output=True, text=True, check=False)
    check(off.returncode in (0, 1), "mapper-off run terminated normally")
    _, final_off = parse_stdout(off.stdout)
    check(final_off["unsupported"] == 1, "mapper-off reports an unsupported stop")
    check(final_off["stop_reason"] == 3, "mapper-off stop_reason is UNSUPPORTED_ADDRESS")
    check(final_off["fault_address"] == FAULT_A130F3, "mapper-off fault address is 0xa130f3")

    # Unknown mapper selection uses the usage path.
    bogus = subprocess.run([str(headless), str(fixture), "--fields", "2", "--mapper", "bogus"],
                           capture_output=True, text=True, check=False)
    check(bogus.returncode == 2, "unknown --mapper value exits with usage status 2")

    print("PASS: mapper_scenario_contract")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except ContractError as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
