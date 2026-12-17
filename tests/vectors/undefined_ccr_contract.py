#!/usr/bin/env python3
"""Defined-CCR mask and divergence-class contract.

Proves, against the committed manifest and the real adapter:
  * every forms entry carries exactly `defined_ccr.mask_for(name)`, the upper SR
    bits are always set, BCD forms are 0xFFF5, DIVS/DIVU are 0xFFF3 and CHK is
    0xFFF8;
  * a widened mask is rejected by `inventory.validate_manifest` before any lane;
  * a v4 record whose expected SR differs only in the masked N bit is
    `PASS undefined-bit`, while a defined Z-bit difference is `register mismatch`;
  * `run_vectors.undefined_ccr_report` is a pure, independent nested object with
    integer counts and a hex mask, never a view of a classification counter.

No corpus lane is invoked here: the real post-flip lane report is asserted in
plan 23-08.
"""
import copy
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import defined_ccr  # noqa: E402
import inventory  # noqa: E402
import protocol_contract  # noqa: E402
import run_vectors  # noqa: E402

MASK_PATTERN = re.compile(r"^0x[0-9A-Fa-f]{4}$")
SR = 17


def check_manifest(manifest):
    seen = {}
    for entry in manifest["files"]:
        for name, policy in entry["forms"].items():
            if not isinstance(policy.get("defined_ccr"), int):
                raise RuntimeError("defined_ccr is not an integer: %s:%s"
                                   % (entry["path"], name))
            mask = policy["defined_ccr"]
            if mask != defined_ccr.mask_for(name):
                raise RuntimeError("defined_ccr disagrees with the table: %s:%s"
                                   % (entry["path"], name))
            if (mask & 0xFFE0) != 0xFFE0:
                raise RuntimeError("upper SR bits cleared: %s:%s" % (entry["path"], name))
            if name in defined_ccr.BCD_FORMS and mask != defined_ccr.BCD_MASK:
                raise RuntimeError("BCD mask is not 0xFFF5: %s:%s" % (entry["path"], name))
            if name == "DIVS" and mask != defined_ccr.DIVS_MASK:
                raise RuntimeError("DIVS mask is not 0xFFF3: %s:%s" % (entry["path"], name))
            if name == "DIVU" and mask != defined_ccr.DIVS_MASK:
                raise RuntimeError("DIVU mask is not 0xFFF3: %s:%s" % (entry["path"], name))
            if name == "CHK" and mask != defined_ccr.CHK_MASK:
                raise RuntimeError("CHK mask is not 0xFFF8: %s:%s" % (entry["path"], name))
            previous = seen.get(name)
            if previous is not None and previous != mask:
                raise RuntimeError("defined_ccr inconsistent for " + name)
            seen[name] = mask
    if "DIVS" not in seen:
        raise RuntimeError("DIVS form missing from the manifest")
    if "DIVU" not in seen:
        raise RuntimeError("DIVU form missing from the manifest")
    if "CHK" not in seen:
        raise RuntimeError("CHK form missing from the manifest")
    if not any(name in seen for name in defined_ccr.BCD_FORMS):
        raise RuntimeError("BCD form missing from the manifest")


def check_widening_rejected(manifest):
    # Each family with a non-default mask: widening it to the full SR must be
    # rejected before any lane runs, whether BCD, DIVS/DIVU or CHK.
    for name in tuple(defined_ccr.BCD_FORMS) + ("DIVS", "DIVU", "CHK"):
        document = copy.deepcopy(manifest)
        found = False
        for entry in document["files"]:
            for form, policy in entry["forms"].items():
                if form == name:
                    policy["defined_ccr"] = 0xFFFF
                    found = True
        if not found:
            raise RuntimeError("form missing from the manifest: " + name)
        try:
            inventory.validate_manifest(document)
        except ValueError:
            continue
        raise RuntimeError("validate_manifest accepted a widened %s mask" % name)


def check_adapter(runner):
    initial = protocol_contract.state(usp=0x12345678)
    masked_n = list(initial)
    masked_n[SR] = initial[SR] ^ 0x0008  # N only, masked out by 0xFFF5
    defined_z = list(initial)
    defined_z[SR] = initial[SR] ^ 0x0004  # Z only, defined
    chk_defined_n = list(initial)
    chk_defined_n[SR] = initial[SR] ^ 0x0008  # N only, defined by 0xFFF8
    chk_masked_c = list(initial)
    chk_masked_c[SR] = initial[SR] ^ 0x0001  # C only, masked out by 0xFFF8
    chk_defined_x = list(initial)
    chk_defined_x[SR] = initial[SR] ^ 0x0010  # X only, defined by 0xFFF8
    parsed = protocol_contract.adapter(runner, [
        protocol_contract.nop(initial=initial, final=masked_n, mask=defined_ccr.BCD_MASK),
        protocol_contract.nop(initial=initial, final=defined_z, mask=defined_ccr.BCD_MASK),
        protocol_contract.nop(initial=initial, final=chk_defined_n, mask=defined_ccr.CHK_MASK),
        protocol_contract.nop(initial=initial, final=chk_masked_c, mask=defined_ccr.CHK_MASK),
        protocol_contract.nop(initial=initial, final=chk_defined_x, mask=defined_ccr.CHK_MASK),
    ])
    if parsed[0][2] != "PASS undefined-bit":
        raise RuntimeError("masked N-only difference was not PASS undefined-bit: %r"
                           % (parsed[0],))
    if parsed[1][2] != "register mismatch":
        raise RuntimeError("defined Z-bit difference was not register mismatch: %r"
                           % (parsed[1],))
    if parsed[2][2] != "register mismatch":
        raise RuntimeError("CHK-mask N-only difference was not register mismatch: %r"
                           % (parsed[2],))
    if parsed[3][2] != "PASS undefined-bit":
        raise RuntimeError("CHK-mask C-only difference was not PASS undefined-bit: %r"
                           % (parsed[3],))
    if parsed[4][2] != "register mismatch":
        raise RuntimeError("CHK-mask defined X-bit difference was not register mismatch: %r"
                           % (parsed[4],))


def check_report():
    cells = {"v1/ABCD.json.bin": {"ABCD.reg": {"compared": 16, "diverged": 3,
                                               "mask": "0xFFF5"}}}
    report = run_vectors.undefined_ccr_report(cells)
    if set(report) != {"v1/ABCD.json.bin"}:
        raise RuntimeError("undefined_ccr report is not keyed by source")
    forms = report["v1/ABCD.json.bin"]
    if set(forms) != {"ABCD.reg"}:
        raise RuntimeError("undefined_ccr report is not keyed by form")
    cell = forms["ABCD.reg"]
    if not isinstance(cell["compared"], int) or not isinstance(cell["diverged"], int):
        raise RuntimeError("undefined_ccr counts are not integers: %r" % (cell,))
    if not MASK_PATTERN.match(cell["mask"]):
        raise RuntimeError("undefined_ccr mask is not 0x-prefixed hex: %r" % (cell,))
    if not 0 <= cell["diverged"] <= cell["compared"]:
        raise RuntimeError("undefined_ccr diverged is out of range: %r" % (cell,))
    # Independent structure: mutating a source cell cannot change the report.
    if cell is cells["v1/ABCD.json.bin"]["ABCD.reg"]:
        raise RuntimeError("undefined_ccr report aliases its input cell")
    cells["v1/ABCD.json.bin"]["ABCD.reg"]["compared"] = 99
    if report["v1/ABCD.json.bin"]["ABCD.reg"]["compared"] != 16:
        raise RuntimeError("undefined_ccr report is a view of the input cells")
    empty = run_vectors.undefined_ccr_report({})
    if empty != {}:
        raise RuntimeError("undefined_ccr report is not empty for no cells")


def main():
    if len(sys.argv) < 2:
        raise RuntimeError("usage: undefined_ccr_contract.py <cpu_vector_runner>")
    runner = sys.argv[1]
    manifest = json.loads((ROOT / "manifest.json").read_text())
    inventory.validate_manifest(manifest)
    check_manifest(manifest)
    check_widening_rejected(manifest)
    check_adapter(runner)
    check_report()
    print("vector_undefined_ccr: PASS (exact family masks, widening rejected, "
          "masked-only PASS undefined-bit, separate pure divergence object)")


if __name__ == "__main__":
    main()
