#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Headless region admission and rejection contract for authored region fixtures.

The two admitted ``genewhip-triage-region-*`` fixtures differ from the admitted
``genewhip-triage-control-v1`` image only in the three region bytes at
``[0x1F0,0x1F3)``. This contract proves, end-to-end through the built
``gw_headless``:

* the PAL fixture (``"E  "``, Europe) now loads with status 0, reason ``none``
  and the manifest ``region-pal-timing-unmodeled`` notice label; the headless
  record carries no flags field, so the typed notice bit is proved separately by
  the C API ``region_notice_contract``;
* the SECAM fixture (``"8  "``) is still refused at the cartridge stage with the
  typed ``region-profile-unsupported`` reason and status 5;
* the byte-isolation relation to the control holds for both fixtures; and
* the ``JUE`` control still loads with status 0.

It also compares each row's ``expect`` claim against the observed result
(threat T-19-02): a manifest edit that claims the wrong outcome, reason or
load-time stage for either region fixture now fails here instead of passing on
the row's admission outcome alone.

Run isolated with ``-I``. Prints one pass line on success; returns 1 with a
clear message on the first failure. The standard library only.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True

PAL_ID = "genewhip-triage-region-pal-v1"
SECAM_ID = "genewhip-triage-region-secam-v1"
CONTROL_ID = "genewhip-triage-control-v1"
PAL_REGION = b"E  "
SECAM_REGION = b"8  "
CONTROL_REGION = b"JUE"
PAL_NOTICE = "region-pal-timing-unmodeled"
REGION_START = 0x1F0
REGION_END = 0x1F3
EXPECTED_SIZE = 1024
EXPECTED_STATUS = 5
HEADLESS_FIELDS = 1
# The manifest ``expect`` vocabulary names a runtime phase (``load``, ``boot``,
# ``interaction``, ``sustained``, ``completion``), while the core load object
# names the rejection stage (``cartridge`` or ``config``). Both core stages are
# load-time rejections, so this mapping lets the contract compare the claimed
# phase against the observed stage without a second hardcoded copy of the claim.
EXPECT_STAGE_BY_LOAD_STAGE = {"cartridge": "load", "config": "load"}
EXPECT_KEYS = {"outcome", "reason", "stage"}


class ContractError(AssertionError):
    """A violation of the region rejection contract."""


def check(condition, name):
    if not condition:
        raise ContractError(name)


def read_manifest(root):
    manifest = json.loads((root / "fixtures/manifest.json").read_text(encoding="utf-8"))
    return {row.get("id"): row for row in manifest.get("fixtures", [])}


def reject_load(headless, image):
    proc = subprocess.run(
        [str(headless), str(image), "--fields", str(HEADLESS_FIELDS)],
        capture_output=True, text=True, timeout=60, check=False)
    check(proc.returncode == 1,
          f"{image.name}: headless exit {proc.returncode}, expected 1: "
          f"{proc.stderr.strip()[:120]}")
    reject = next((line for line in proc.stderr.splitlines()
                   if line.startswith("REJECT: ")), None)
    check(reject is not None, f"{image.name}: no REJECT line on stderr")
    try:
        record = json.loads(reject[len("REJECT: "):])
    except json.JSONDecodeError as error:
        raise ContractError(f"{image.name}: REJECT payload is not JSON: {error}") from error
    load = record.get("load")
    check(isinstance(load, dict), f"{image.name}: rejection has no load object")
    return load


def accept_load(headless, image):
    """Return the core's typed load object from the observation record.

    The final ``{fields, ram_fnv1a64}`` line carries no ``load`` key; select the
    ``genewhip-observation-v1`` record that does, matching the rule the header
    classifier contract uses.
    """
    proc = subprocess.run(
        [str(headless), str(image), "--fields", str(HEADLESS_FIELDS)],
        capture_output=True, text=True, timeout=60, check=False)
    check(proc.returncode == 0,
          f"{image.name}: control headless exit {proc.returncode}, expected 0: "
          f"{proc.stderr.strip()[:120]}")
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (record.get("schema") == "genewhip-observation-v1"
                and isinstance(record.get("load"), dict)):
            return record["load"]
    raise ContractError(f"{image.name}: no typed load object from gw_headless")


def check_manifest_reject_expect(fixture_id, row, load):
    """Cross-check a rejecting row's claimed outcome against the observation.

    A row that claims a non-``unsupported`` outcome, or that names a different
    reason or load-time stage, fails here instead of passing on the row's
    admission outcome alone (threat T-19-02).
    """
    expect = row.get("expect")
    check(isinstance(expect, dict), f"{fixture_id}: manifest expect is missing")
    check(set(expect) == EXPECT_KEYS,
          f"{fixture_id}: manifest expect keys {sorted(expect)} != {sorted(EXPECT_KEYS)}")
    check(expect.get("outcome") == "unsupported",
          f"{fixture_id}: manifest expect outcome {expect.get('outcome')!r} "
          "!= unsupported")
    check(expect.get("reason") == load.get("reason"),
          f"{fixture_id}: manifest expect reason {expect.get('reason')!r} "
          f"!= observed {load.get('reason')!r}")
    observed_stage = EXPECT_STAGE_BY_LOAD_STAGE.get(load.get("stage"))
    check(observed_stage is not None,
          f"{fixture_id}: observed load stage {load.get('stage')!r} "
          "is not a load-time stage")
    check(expect.get("stage") == observed_stage,
          f"{fixture_id}: manifest expect stage {expect.get('stage')!r} "
          f"!= observed load-time stage {observed_stage!r}")


def check_manifest_admit_expect(fixture_id, row):
    """Cross-check the PAL row's admitted-with-notice claim.

    The headless ``genewhip-observation-v1`` load object has no flags field, so
    the notice is named by the manifest reason label; the typed flag bit itself
    is proved by the C API ``region_notice_contract``. The observed core reason
    stays ``none`` on this admitted load.
    """
    expect = row.get("expect")
    check(isinstance(expect, dict), f"{fixture_id}: manifest expect is missing")
    check(set(expect) == EXPECT_KEYS,
          f"{fixture_id}: manifest expect keys {sorted(expect)} != {sorted(EXPECT_KEYS)}")
    check(expect.get("outcome") == "pass",
          f"{fixture_id}: manifest expect outcome {expect.get('outcome')!r} != pass")
    check(expect.get("reason") == PAL_NOTICE,
          f"{fixture_id}: manifest expect reason {expect.get('reason')!r} "
          f"!= {PAL_NOTICE!r}")
    check(expect.get("stage") == "load",
          f"{fixture_id}: manifest expect stage {expect.get('stage')!r} != load")


def check_byte_isolation(root, fixture_id, image, expected_region):
    control = (root / "fixtures/triage-controls/control.bin").read_bytes()
    mutant = image.read_bytes()
    check(len(mutant) == len(control),
          f"{fixture_id}: length {len(mutant)} != control length {len(control)}")
    check(mutant[:REGION_START] == control[:REGION_START],
          f"{fixture_id}: bytes before [0x1F0,0x1F3) differ from the control")
    check(mutant[REGION_END:] == control[REGION_END:],
          f"{fixture_id}: bytes after [0x1F0,0x1F3) differ from the control")
    check(mutant[REGION_START:REGION_END] == expected_region,
          f"{fixture_id}: region bytes {mutant[REGION_START:REGION_END]!r} "
          f"!= expected {expected_region!r}")


def check_rejected_fixture(root, rows, headless, fixture_id, expected_region):
    row = rows.get(fixture_id)
    check(isinstance(row, dict), f"{fixture_id}: manifest row missing")
    image = root / row["rom"]
    check(image.is_file(), f"{fixture_id}: fixture {row['rom']} is missing")
    load = reject_load(headless, image)
    check(load.get("stage") == "cartridge",
          f"{fixture_id}: load stage {load.get('stage')!r} != cartridge")
    check(load.get("reason") == "region-profile-unsupported",
          f"{fixture_id}: load reason {load.get('reason')!r} != region-profile-unsupported")
    check(load.get("status") == EXPECTED_STATUS,
          f"{fixture_id}: load status {load.get('status')!r} != {EXPECTED_STATUS}")
    check(load.get("observed_size") == EXPECTED_SIZE,
          f"{fixture_id}: observed size {load.get('observed_size')!r} != {EXPECTED_SIZE}")
    check_manifest_reject_expect(fixture_id, row, load)
    check_byte_isolation(root, fixture_id, image, expected_region)
    return load


def check_admitted_fixture(root, rows, headless, fixture_id, expected_region):
    row = rows.get(fixture_id)
    check(isinstance(row, dict), f"{fixture_id}: manifest row missing")
    image = root / row["rom"]
    check(image.is_file(), f"{fixture_id}: fixture {row['rom']} is missing")
    load = accept_load(headless, image)
    check(load.get("status") == 0,
          f"{fixture_id}: admitted load status {load.get('status')!r} != 0")
    check(load.get("stage") == "cartridge",
          f"{fixture_id}: admitted load stage {load.get('stage')!r} != cartridge")
    check(load.get("reason") == "none",
          f"{fixture_id}: admitted load reason {load.get('reason')!r} != none")
    check(load.get("observed_size") == EXPECTED_SIZE,
          f"{fixture_id}: admitted observed size {load.get('observed_size')!r} "
          f"!= {EXPECTED_SIZE}")
    check_manifest_admit_expect(fixture_id, row)
    check_byte_isolation(root, fixture_id, image, expected_region)
    return load


def check_control(root, rows, headless):
    row = rows.get(CONTROL_ID)
    check(isinstance(row, dict), f"{CONTROL_ID}: manifest row missing")
    image = root / row["rom"]
    control = image.read_bytes()
    check(control[REGION_START:REGION_END] == CONTROL_REGION,
          f"{CONTROL_ID}: control region bytes "
          f"{control[REGION_START:REGION_END]!r} != {CONTROL_REGION!r}")
    load = accept_load(headless, image)
    check(load.get("status") == 0,
          f"{CONTROL_ID}: control load status {load.get('status')!r} != 0")
    return load


def run_checks(root, headless):
    rows = read_manifest(root)
    pal = check_admitted_fixture(root, rows, headless, PAL_ID, PAL_REGION)
    secam = check_rejected_fixture(root, rows, headless, SECAM_ID, SECAM_REGION)
    control = check_control(root, rows, headless)
    return pal, secam, control


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=pathlib.Path,
                        help="repository root")
    parser.add_argument("--headless", required=True, type=pathlib.Path,
                        help="built gw_headless binary")
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    headless = arguments.headless.resolve()
    try:
        check(headless.is_file(), f"headless binary is missing: {headless}")
        run_checks(root, headless)
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("region_contract: PASS (PAL admitted with the notice, SECAM rejected, JUE control accepted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
