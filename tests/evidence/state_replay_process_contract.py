#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""PROOF-02: a state crosses a real process boundary and continues identically.

Process A runs the committed raster-toy fixture to a computed mid-field tick,
writes the validated state to a temporary path and prints the eight-field
transcript that follows the save. Process B starts from only those bytes,
restores them through the public loader and prints the same transcript. The two
transcripts must be identical line for line.

The address report is supporting evidence, not the proof. Two separate processes
under address-space layout randomisation (the default on macOS and the Linux
lanes) report different machine and ROM addresses; if they coincide the lane is
reported as a skip (exit 77, CTest's SKIP convention) with a message naming the
ASLR assumption, so a no-ASLR host is neither a false pass nor a false failure.
The pointer-capture refusal below is the real control and always runs.

``--emit-pointer`` writes a state whose ``rom_digest`` header field holds the ROM
pointer, with the CRC repaired and nothing else changed. The loader must refuse it
at ``GW_STATE_REASON_ROM_IDENTITY`` and leave the destination byte-identical, so
ROM identity is proven to be a digest and never a pointer.

Only repository-relative names and temporary paths are used; the harness never
prints home paths, ROM bytes, state bytes or PCM bytes, and the temporary
directory is removed on every path.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile

# The raster-toy PROOF-01 save point: eight whole fields plus 12,345 ticks into
# the ninth field (GW_FIELD_TICKS is 896,040), so the save is mid-field and the
# run-to-target flag can reach it exactly.
SAVE_TICK = 8 * 896040 + 12345
FIELDS = 8


class ContractError(AssertionError):
    pass


def check(condition, name):
    if not condition:
        raise ContractError(name)


def run_helper(helper, arguments):
    """Invoke the helper, assert a zero exit, and split its JSON lines."""
    try:
        result = subprocess.run([str(helper), *arguments], capture_output=True,
                                text=True, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        raise ContractError("helper timed out: %s" % arguments[0])
    check(result.returncode == 0, "helper exited zero (%s)" % arguments[0])
    fields, summary, constants = [], None, None
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if "constants" in record:
            constants = record
        elif "summary" in record:
            summary = record
        elif "field" in record:
            fields.append(record)
    return fields, summary, constants


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", required=True, type=pathlib.Path)
    parser.add_argument("--fixture", required=True, type=pathlib.Path)
    args = parser.parse_args(argv[1:])

    helper = args.helper.resolve()
    fixture = args.fixture.resolve()

    _, _, constants = run_helper(helper, ["--constants"])
    check(constants is not None, "helper printed the constants line")
    error_state = constants["error_state"]
    reason_none = constants["reason_none"]
    reason_rom_identity = constants["reason_rom_identity"]
    check(error_state != 0 and reason_rom_identity != reason_none,
          "the constants name distinct enum values")

    with tempfile.TemporaryDirectory(prefix="genewhip-state-replay-") as temporary:
        root = pathlib.Path(temporary)
        for name in ("a", "b", "pointer"):
            (root / name).mkdir()
        state = root / "a" / "state.bin"

        # Process A: save and continue.
        a_fields, a_summary, _ = run_helper(
            helper, ["--emit", str(fixture), str(SAVE_TICK), str(state)])
        check(state.is_file(), "process A wrote the state file")
        check(len(a_fields) == FIELDS, "process A printed eight field lines")
        check(a_summary is not None and a_summary["mode"] == "emit",
              "process A printed an emit summary")
        check(a_summary["fields"] == FIELDS,
              "process A summary reports eight fields")
        check(a_summary["status"] == 0, "process A save status is GW_OK")
        check(a_summary["reason"] == reason_none,
              "process A save reason is NONE")

        # Process B: restore only A's bytes and continue.
        b_fields, b_summary, _ = run_helper(
            helper, ["--consume", str(fixture), str(state)])
        check(len(b_fields) == FIELDS, "process B printed eight field lines")
        check(b_summary is not None and b_summary["mode"] == "consume",
              "process B printed a consume summary")
        check(b_summary["fields"] == FIELDS,
              "process B summary reports eight fields")
        check(b_summary["status"] == 0, "process B load status is GW_OK")
        check(b_summary["reason"] == reason_none,
              "process B load reason is NONE")
        check(b_summary["dest_unchanged"] == 0,
              "process B destination changed on success")
        check(a_fields == b_fields,
              "the two processes' field transcripts are identical")
        check(a_summary["tick"] == b_summary["tick"],
              "the two processes report the same save tick")

        # Pointer capture: the ROM pointer in the digest field must be refused
        # before the guard, with the destination byte-identical and no field run.
        pointer = root / "pointer" / "state.bin"
        _, p_summary, _ = run_helper(
            helper, ["--emit-pointer", str(fixture), str(SAVE_TICK), str(pointer)])
        check(pointer.is_file(), "the pointer state file was written")
        check(p_summary is not None and p_summary["mode"] == "emit-pointer",
              "the pointer emit printed an emit-pointer summary")
        p_fields, pc_summary, _ = run_helper(
            helper, ["--consume", str(fixture), str(pointer)])
        check(pc_summary is not None, "the refused consume printed a summary")
        check(pc_summary["status"] == error_state, "pointer capture was accepted")
        check(pc_summary["reason"] == reason_rom_identity,
              "the pointer state is refused at ROM identity")
        check(pc_summary["dest_unchanged"] == 1,
              "the refused pointer state left the destination unchanged")
        check(len(p_fields) == 0 and pc_summary["fields"] == 0,
              "the refused consume printed no field lines")

        # Address control: supporting evidence only, meaningful with ASLR enabled
        # (the default on macOS and the Linux lanes). Coincident addresses are an
        # environment skip, not a proof failure: the pointer-capture refusal above
        # is the real control and has already run.
        if a_summary["machine"] == b_summary["machine"]:
            print("SKIP: state_replay_process_contract: control invalid: process "
                  "addresses coincide (address-space layout randomisation is "
                  "disabled on this host; the pointer-capture refusal is the "
                  "proof)", file=sys.stderr)
            return 77
        print("addresses: A machine=%s rom=%s; B machine=%s rom=%s"
              % (a_summary["machine"], a_summary["rom"],
                 b_summary["machine"], b_summary["rom"]))

    print("PASS: state_replay_process_contract")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except ContractError as error:
        print("FAIL: %s" % error, file=sys.stderr)
        sys.exit(1)
