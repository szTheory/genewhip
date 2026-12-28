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
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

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


def json_lines(text):
    records = []
    for line in text.splitlines():
        if line.startswith("{"):
            records.append(json.loads(line))
    return records


def run_timed(headless, image, audio_path, region=None, timing=True):
    command = [str(headless), str(image), "--fields", "4", "--audio-rate", "48000",
               "--dump-audio", str(audio_path), "--peek", "0xFF0000", "4"]
    if timing:
        command.append("--print-timing")
    if region is not None:
        command.extend(["--region", region])
    proc = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
    check(proc.returncode == 0,
          f"{image.name}: timed run exit {proc.returncode}: {proc.stderr.strip()[:160]}")
    records = json_lines(proc.stdout)
    fields = [r for r in records if "sequence" in r]
    timing_rows = [r for r in records if r.get("schema") == "genewhip-timing-v1"]
    observation = next((r for r in records if r.get("schema") == "genewhip-observation-v1"), None)
    final = next((r for r in records if "ram_fnv1a64" in r and "peek" in r), None)
    audio = next((r for r in records if "audio_rate_hz" in r), None)
    check(observation is not None and final is not None and audio is not None,
          f"{image.name}: missing observation, final or audio record")
    return proc, fields, timing_rows, observation, final, audio


def check_timed_twins(root, headless):
    evidence = json.loads((root / "evidence/region_timing.json").read_text(encoding="utf-8"))
    rows = {row["fixture"]: row for row in evidence["rows"] if row.get("fixture")}
    expected = {
        "region-E.bin": ("E", 53203424, 313, 1070460, 0xC0, True,
                         "b6652c2efcf74e0708d1087e2df7c064cf07fb7a75405426480d8fc00252b67c",
                         4281844, ["95a9a4f747ee0b25", "df1e64b432dd2325",
                                   "df1e64b432dd2325", "df1e64b432dd2325"],
                         3863, "c1b64eb3acbcbee9",
                         "43561f269a252f817de2dfff9595aa4688ca2b65afec76fa92b761726a47ff52"),
        "region-U.bin": ("U", 53693175, 262, 896040, 0x80, False,
                         "100eedc98ec40035c019713e5edd743dd4799152f13b3a851d0034a4fb856486",
                         3584196, ["b24a561a899e7b25", "6a8a05d08abb2325",
                                   "6a8a05d08abb2325", "6a8a05d08abb2325"],
                         3204, "c48a8cc8bdd796b9",
                         "4a0ff4969d4bc109a5b536e3697e59fa347f6a389fbfbe30c73871d6ccf0a39b"),
    }
    with tempfile.TemporaryDirectory(prefix="genewhip-region-contract-") as directory:
        work = pathlib.Path(directory)
        outputs = {}
        for name, (profile, hz, lines, period, bits, pal, digest, final_tick,
                   pixel_hashes, pcm_frames, pcm_hash, pcm_sha256) in expected.items():
            image = root / "tests/devices/roms" / name
            check(image.is_file(), f"{name}: authored twin is missing")
            check(hashlib.sha256(image.read_bytes()).hexdigest() == digest,
                  f"{name}: authored twin digest changed")
            proc, fields, timing_rows, observation, final, audio = run_timed(
                headless, image, work / f"{name}.pcm")
            check(len(timing_rows) == 1, f"{name}: timing report missing or duplicated")
            timing = timing_rows[0]
            check((timing.get("profile"), timing.get("master_hz"), timing.get("line_ticks"),
                   timing.get("lines_per_field"), timing.get("field_ticks"), timing.get("ready")) ==
                  (profile, hz, 3420, lines, period, True),
                  f"{name}: selected timing tuple differs from independent target")
            check(timing.get("reason") == "declaration" and timing.get("load_flags") == (1 if name == "region-E.bin" else 0),
                  f"{name}: declaration reason or typed load flags differ")
            check([r.get("sequence") for r in fields] == list(range(4)),
                  f"{name}: field sequences differ")
            check([r.get("end_tick") for r in fields] == [i * period + 766080 for i in range(4)],
                  f"{name}: first or later field boundary differs")
            check([r.get("fnv1a64") for r in fields] == pixel_hashes,
                  f"{name}: delivered pixel hashes differ")
            check(all((r.get("width"), r.get("height")) == (256, 224) for r in fields),
                  f"{name}: delivered geometry differs")
            check(observation["vdp"]["status"]["pal"] is pal,
                  f"{name}: PAL status differs")
            peek = bytes.fromhex(final.get("peek", ""))
            check(len(peek) == 4 and peek[0] & 0xC0 == bits,
                  f"{name}: guest region bits differ")
            actual_tick = observation["tick"]
            check(actual_tick == final_tick,
                  f"{name}: final actual tick differs from the independent control")
            expected_frames = actual_tick * 48000 // hz
            check(expected_frames == pcm_frames and audio.get("frames") == pcm_frames and
                  audio.get("fnv1a64") == pcm_hash and audio.get("complete") is True and
                  (work / f"{name}.pcm").stat().st_size == expected_frames * 4,
                  f"{name}: PCM count or byte length differs")
            check(hashlib.sha256((work / f"{name}.pcm").read_bytes()).hexdigest() == pcm_sha256,
                  f"{name}: PCM bytes differ")
            outputs[name] = (fields, timing, observation, final, audio, proc.stdout)

        # The explicit NTSC-U override is the established API-12 E trajectory.
        e_image = root / "tests/devices/roms/region-E.bin"
        old_fields = [766080, 1662120, 2558160, 3454200]
        old_hashes = ["b24a561a899e7b25", "6a8a05d08abb2325",
                      "6a8a05d08abb2325", "6a8a05d08abb2325"]
        proc, fields, timing_rows, observation, final, audio = run_timed(
            headless, e_image, work / "forced-U.pcm", region="U")
        check([r["end_tick"] for r in fields] == old_fields and
              [r["fnv1a64"] for r in fields] == old_hashes,
              "explicit U on E changed the established NTSC field trajectory or pixels")
        check(observation["tick"] == 3584196 and audio.get("frames") == 3204 and
              audio.get("fnv1a64") == "c48a8cc8bdd796b9" and
              hashlib.sha256((work / "forced-U.pcm").read_bytes()).hexdigest() ==
              "4a0ff4969d4bc109a5b536e3697e59fa347f6a389fbfbe30c73871d6ccf0a39b",
              "explicit U on E changed the established NTSC final tick or PCM output")
        check(timing_rows[0].get("profile") == "U" and timing_rows[0].get("reason") == "explicit" and
              timing_rows[0].get("load_flags") == 1 and observation["vdp"]["status"]["pal"] is False,
              "explicit U on E lost its override or E admission notice")

        # Default output remains the original field JSON first, with no timing row.
        proc, fields, timing_rows, _, _, _ = run_timed(
            headless, root / "tests/devices/roms/region-U.bin", work / "default.pcm", timing=False)
        check(not timing_rows and proc.stdout.splitlines()[0].startswith('{"sequence":'),
              "default output gained a timing line or changed its first record")

        # Mutations stay private: declarations exercise precedence and malformed refusal.
        base = (root / "tests/devices/roms/region-U.bin").read_bytes()
        for declaration, profile, hz, period, bits in (
            (b"EJU", "U", 53693175, 896040, 0x80),
            (b"JE ", "J", 53693175, 896040, 0x00),
            (b"   ", "U", 53693175, 896040, 0x80),
        ):
            mutated = bytearray(base)
            mutated[0x1F0:0x1F3] = declaration
            misleading = work / f"misleading-{declaration.hex()}.rom"
            misleading.write_bytes(mutated)
            _, _, timing_rows, _, final, _ = run_timed(
                headless, misleading, work / f"mutant-{declaration.hex()}.pcm")
            peek = bytes.fromhex(final.get("peek", ""))
            check(timing_rows[0].get("profile") == profile and
                  timing_rows[0].get("master_hz") == hz and len(peek) == 4 and peek[0] & 0xC0 == bits,
                  f"declaration {declaration!r}: precedence or guest mask differs")
        malformed = bytearray(base)
        malformed[0x1F0:0x1F3] = b"X  "
        malformed_path = work / "not-region-e.rom"
        malformed_path.write_bytes(malformed)
        for forced in (None, "E"):
            command = [str(headless), str(malformed_path), "--fields", "1"]
            if forced:
                command.extend(["--region", forced])
            rejected = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
            check(rejected.returncode == 1 and "region-profile-unsupported" in rejected.stderr,
                  f"malformed declaration was not a typed refusal (forced={forced})")
        invalid = subprocess.run([str(headless), str(e_image), "--fields", "1", "--region", "PAL"],
                                 capture_output=True, text=True, timeout=60, check=False)
        check(invalid.returncode == 2 and "usage:" in invalid.stderr,
              "unknown --region value was not rejected as usage")

        # A deliberately bounded guest reaches the same sticky stop used by
        # session_contract; the opt-in headless guard preserves the final record.
        stopped = bytearray(1024)
        stopped[0:8] = bytes.fromhex("00ff000000000200")
        stopped[0x1F0:0x1F3] = b"U  "
        stopped[0x200:0x208] = bytes.fromhex("527900ff0000c0c1")
        stopped_path = work / "sticky-stop.bin"
        stopped_path.write_bytes(stopped)
        guarded = subprocess.run([str(headless), str(stopped_path), "--fields", "4",
                                  "--peek", "0xFF0000", "4", "--stop-on-unsupported"], capture_output=True,
                                 text=True, timeout=60, check=False)
        check(guarded.returncode == 0, f"sticky-stop guard exit {guarded.returncode}: {guarded.stderr}")
        guarded_records = json_lines(guarded.stdout)
        stop_observation = next((r for r in guarded_records
                                 if r.get("schema") == "genewhip-observation-v1"), None)
        check(stop_observation is not None and stop_observation.get("fields") == 1 and
              guarded_records[-1].get("unsupported") == 1 and
              not any("sequence" in r for r in guarded_records),
              "sticky-stop guard did not stop after one bounded attempt and preserve final output")
        return outputs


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
        check_timed_twins(root, headless)
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("region_contract: PASS (PAL admitted with the notice, SECAM rejected, JUE control accepted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
