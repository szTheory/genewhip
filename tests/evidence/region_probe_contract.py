#!/usr/bin/env python3
"""Independent API-13 observation and source-bound region target contract."""
import copy
import csv
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import argparse
import zlib
from fractions import Fraction

ROOT = pathlib.Path(__file__).resolve().parents[2]
LEDGER = ROOT / "evidence/region_timing.json"
E_FIXTURE = "tests/devices/roms/region-E.bin"
U_FIXTURE = "tests/devices/roms/region-U.bin"
ASSEMBLY = "tests/devices/roms/pal.s"
PAL_CONTROLS = {
    "A10001.GUEST_REGION_MASK.PAL_E": (
        "The API 12 silent-E control failed: E observed NTSC-U bits 0x80 instead of independently expected PAL-E 0xC0.",
        "API 13 silent-E observations report guest bits 0xC0 under mask 0xC0 for four fields; explicit-U E remains U."),
    "GW_MASTER_HZ.PAL": (
        "The API 12 E baseline ran at the NTSC 53,693,175 Hz rate. Substituting that rate fails the independent PAL clock control.",
        "API 13 timing query reports the nominal PAL value 53,203,424 Hz; this is a sourced nominal query value, not a measured oscillator."),
    "GW_LINES_PER_FIELD.PAL_V28": (
        "API 12 E followed the 262-line NTSC cadence. The pre-scheduler API 13 build refused silent E execution before the 313-line wrap control.",
        "API 13 E probe crosses the V28 0x102 to 0x1CA jump, wraps at 313 lines, and field-stops at 1,070,460 ticks; 312-line manual discrepancy remains unknown.")}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_targets(doc):
    values = doc["target_values"]
    assert values["a10001_upper_bits"] == {
        "NTSC-J": "0x00", "NTSC-U": "0x80", "PAL-Europe": "0xc0", "mask": "0xc0"}
    assert values["clock_hz"] == {"NTSC": 53693175, "PAL": 53203424}
    assert values["line_ticks"] == 3420 and values["active_lines"] == 224
    assert values["field_lines"] == {"NTSC-V28": 262, "PAL-V28": 313}
    assert values["field_ticks"] == {"NTSC-V28": 896040, "PAL-V28": 1070460}
    assert 262 * values["line_ticks"] == values["field_ticks"]["NTSC-V28"]
    assert 313 * values["line_ticks"] == values["field_ticks"]["PAL-V28"]
    assert Fraction(values["clock_hz"]["PAL"], values["clock_hz"]["NTSC"]) == Fraction(53203424, 53693175)
    assert values["counter"]["NTSC-V28"] == {
        "ranges": [[0, 234], [485, 511]], "counts": [235, 27], "total": 262}
    assert values["counter"]["PAL-V28"] == {
        "ranges": [[0, 258], [458, 511]], "counts": [259, 54], "total": 313}
    rows = {row["constant"]: row for row in doc["rows"]}
    assert rows["GW_MASTER_HZ.PAL"]["status"] == "modeled"
    assert rows["A10001.GUEST_REGION_MASK.PAL_E"]["status"] == "modeled"
    assert rows["GW_LINES_PER_FIELD.PAL_V28"]["status"] == "modeled"
    assert rows["GW_LINES_PER_FIELD.PAL_MANUAL_CONFLICT"]["status"] == "declared-unknown"
    assert rows["A10001.GUEST_REGION_MASK.PAL_E"]["fixture"] == E_FIXTURE
    for name in ("GW_MASTER_HZ.PAL", "A10001.GUEST_REGION_MASK.PAL_E",
                 "GW_LINES_PER_FIELD.PAL_V28"):
        row = rows[name]
        assert row["fixture"] == E_FIXTURE
        assert row["fixture_digest"] == hashlib.sha256((ROOT / E_FIXTURE).read_bytes()).hexdigest()
        assert set(row["control"]) == {"failing_before", "passing_after"}
        assert (row["control"]["failing_before"], row["control"]["passing_after"]) == PAL_CONTROLS[name]
    assert "312" in rows["GW_LINES_PER_FIELD.PAL_MANUAL_CONFLICT"]["citation"]
    assert "313" in rows["GW_LINES_PER_FIELD.PAL_MANUAL_CONFLICT"]["citation"]
    return rows


def validate_desktop_pacing_source(source):
    required = (
        "GW_PROFILE_AUTO", "gw_session_field_period_ns(&r.session.timing, &period_ns)",
        "next_ns += period_ns", "pacing_generation++", "--region", "--print-timing")
    missing = [token for token in required if token not in source]
    assert not missing, f"desktop timing consumer is not bound to selected session timing: {missing}"
    assert "GW_API_VERSION, GW_PROFILE_AUTO," in source, "desktop configuration must default to AUTO"
    assert source.count("gw_session_field_period_ns(&r.session.timing, &period_ns)") >= 3, \
        "initial and replacement pacing must use the selected tuple"
    assert "GW_FIELD_TICKS" not in source and "GW_MASTER_HZ" not in source, \
        "desktop pacing must not use the old fixed NTSC constants"


def validate_desktop_pacing_controls():
    source = (ROOT / "tools/desktop/main_sdl.c").read_text()
    session = (ROOT / "tools/session/session.c").read_text()
    headless = (ROOT / "tools/headless/main.c").read_text()
    validate_desktop_pacing_source(source)
    assert "gw_session_field_period_ns" in session and "timing->field_ticks" in session and \
        "timing->master_hz" in session, "offline host period helper must use the selected tuple"
    assert "gw_session_print_timing(&session, stdout)" in headless and \
        "gw_session_print_timing(&r.session, stdout)" in source, \
        "headless and desktop must share timing report formatting"
    mutants = (
        source.replace("GW_PROFILE_AUTO", "GW_PROFILE_VA3_NTSC_U", 1),
        source.replace("gw_session_field_period_ns(&r.session.timing, &period_ns)",
                       "period_ns = ((uint64_t)GW_FIELD_TICKS * UINT64_C(1000000000)) / GW_MASTER_HZ", 1),
    )
    for mutant in mutants:
        try:
            validate_desktop_pacing_source(mutant)
        except AssertionError:
            pass
        else:
            raise AssertionError("fixed NTSC period or explicit-U desktop default passed source guard")


def validate_libretro_timing_source(source):
    required = (
        "config.profile = GW_PROFILE_AUTO;",
        "gw_get_timing(candidate, &timing)",
        "selected_timing = timing;",
        "(double)selected_timing.master_hz / (double)selected_timing.field_ticks",
        "field_ticks = (uint64_t)selected_timing.field_ticks;",
        "selected_timing.profile == GW_PROFILE_VA3_PAL_E",
    )
    missing = [token for token in required if token not in source]
    assert not missing, f"Libretro timing is not bound to the admitted profile: {missing}"
    assert "GW_LOAD_FLAG_REGION_PAL_NOTICE" not in source and \
        "GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED" not in source and \
        "region_pal_notice" not in source and \
        "region_pal_timing_unmodeled" not in source, \
        "an advisory flag must not substitute for selected Libretro timing"


def validate_libretro_timing_controls():
    source = (ROOT / "src/libretro/adapter.c").read_text()
    validate_libretro_timing_source(source)
    mutants = (
        source.replace("config.profile = GW_PROFILE_AUTO;",
                       "config.profile = GW_PROFILE_VA3_NTSC_U;", 1),
        source.replace(
            "(double)selected_timing.master_hz / (double)selected_timing.field_ticks",
            "(double)GW_MASTER_HZ / (double)GW_FIELD_TICKS", 1),
        source.replace("selected_timing.profile == GW_PROFILE_VA3_PAL_E",
                       "typed_load_result.flags & GW_LOAD_FLAG_REGION_PAL_NOTICE", 1),
        source.replace("selected_timing.profile == GW_PROFILE_VA3_PAL_E",
                       "typed_load_result.flags & GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED", 1),
        source.replace("field_ticks = (uint64_t)selected_timing.field_ticks;",
                       "field_ticks = (uint64_t)GW_FIELD_TICKS;", 1),
    )
    for mutant in mutants:
        try:
            validate_libretro_timing_source(mutant)
        except AssertionError:
            pass
        else:
            raise AssertionError("explicit-U, fixed-clock, or notice-based Libretro mutant passed")


def validate_inventory_source(source):
    required = (
        "Libretro AV, region and field delivery",
        "selected_timing` from `gw_get_timing(candidate, &timing)",
        "first and later AV queries and `retro_run` targets follow that tuple",
        "Desktop pacing",
        "gw_session_field_period_ns(&r.session.timing, &period_ns)",
        "Session and route execution",
        "session->timing.field_ticks",
        "Diagnostic and historical evidence",
        "Historical benchmark and archive pins retain their fixed NTSC target",
        "The advisory is not a timing",
        "stale-clock and notice-substitution negative controls",
    )
    missing = [token for token in required if token not in source]
    assert not missing, f"region timing inventory is stale or unbound: {missing}"
    forbidden = (
        "adapter explicitly selects U",
        "FPS remains NTSC even for an E declaration",
        "desktop runner currently requests NTSC-U",
    )
    assert not any(token in source for token in forbidden), \
        "stale explicit-U consumer description remains in the inventory"


def validate_inventory_controls():
    inventory = (ROOT / "docs/policy/region-timing-inventory.md").read_text()
    validate_inventory_source(inventory)
    stale = inventory.replace(
        "first and later AV queries and `retro_run` targets follow that tuple",
        "the notice selects the PAL frame rate", 1)
    try:
        validate_inventory_source(stale)
    except AssertionError:
        pass
    else:
        raise AssertionError("notice-substitution inventory mutant passed")


def state_crc(data):
    return zlib.crc32(data[:32] + data[36:]) & 0xffffffff


def fnv64(data):
    value = 0xcbf29ce484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return value


def project_api12(data):
    projected = bytearray(data)
    assert int.from_bytes(projected[16:20], "little") == 13
    assert int.from_bytes(projected[32:36], "little") == state_crc(projected)
    projected[16:20] = (12).to_bytes(4, "little")
    projected[32:36] = state_crc(projected).to_bytes(4, "little")
    return bytes(projected)


def validate_observation(row):
    profile, index, start, end, actual, overshoot, sequence, pad, pixel, counter = row
    index = int(index)
    period = 1070460 if profile == "silent-E" else 896040
    base_color = "00ff00" if profile == "silent-E" else "ff0000"
    expected_pixel = "0000ff" if index == 1 else base_color
    assert int(start) == index * period
    assert int(end) == index * period + 766080
    assert int(actual) >= int(end) and int(overshoot) == int(actual) - int(end)
    assert int(sequence) == index and int(counter) == index
    assert pad == ("6f" if index == 1 else ("00" if index == 0 else "7f"))
    assert pixel == expected_pixel


def validate_audio_e_observation(row, prior_count):
    assert len(row) == 14, f"audio-E field record must have 14 fields: {row}"
    profile, index, start, end, actual, overshoot, first, produced, total, lost, bits, pad, pixel, counter = row
    assert profile == "audio-E"
    index = int(index)
    start, end, actual, overshoot = map(int, (start, end, actual, overshoot))
    first, produced, total, lost = map(int, (first, produced, total, lost))
    counter = int(counter)
    expected_total = (actual // 53203424) * 48000 + ((actual % 53203424) * 48000) // 53203424
    assert start == index * 1070460 and end == start + 766080
    assert actual >= end and overshoot == actual - end
    assert total == expected_total and first == prior_count
    assert produced == expected_total - prior_count and lost == 0
    assert bits == "c0" and counter == index
    assert pad == ("00" if index == 0 else ("6f" if index == 1 else "7f"))
    assert pixel == ("00ff00" if index in (0, 2, 3) else "0000ff")
    return expected_total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--helper", required=True)
    parser.add_argument("--archive-state")
    parser.add_argument("--phase51-helper")
    args = parser.parse_args()
    helper = pathlib.Path(args.helper).resolve()
    validate_desktop_pacing_controls()
    validate_libretro_timing_controls()
    validate_inventory_controls()
    e_path, u_path = ROOT / E_FIXTURE, ROOT / U_FIXTURE
    doc = json.loads(LEDGER.read_text())
    spec = importlib.util.spec_from_file_location(
        "gw_region_evidence_authority", ROOT / "tests/evidence/evidence_authority.py")
    authority = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(authority)
    authority.validate_ledger(doc)
    rows = validate_targets(doc)
    legacy = json.loads((ROOT / "evidence/region_legacy.json").read_text())
    assert rows["A10001.GUEST_REGION_MASK"]["fixture_digest"] == sha(u_path)
    assert rows["A10001.GUEST_REGION_MASK"]["fixture"] == U_FIXTURE
    assert rows["A10001.GUEST_REGION_MASK.PAL_E"]["fixture_digest"] == sha(e_path)
    assert rows["GW_LINE_TICKS"]["fixture_digest"] == sha(u_path)
    assert sha(ROOT / ASSEMBLY) == "d1a12373fd903c4994e060d4fbcc030ba1f57ba813e9cff69704b034db7ebb46"
    policy = (ROOT / "docs/policy/region-timing-checklist.md").read_text()
    expected_matrix = {
        "0": "unsupported", "1": "NTSC-J", "2": "unsupported", "3": "NTSC-J",
        "4": "NTSC-U", "5": "NTSC-U", "6": "NTSC-U", "7": "NTSC-U",
        "8": "unsupported", "9": "NTSC-J", "A": "unsupported", "B": "NTSC-J",
        "C": "NTSC-U", "D": "NTSC-U", "E": "PAL Europe", "F": "NTSC-U"}
    for nibble, result in expected_matrix.items():
        assert f"| `{nibble}` | {result} |" in policy, nibble
    for term in ("U before J", "U, then J, then E", "lowercase `c` and `f`",
                 "Malformed content is rejected before override"):
        assert term in policy, term
    e, u = e_path.read_bytes(), u_path.read_bytes()
    assert len(e) == len(u) == 16384 and [i for i, pair in enumerate(zip(e, u)) if pair[0] != pair[1]] == [0x1f0]
    assert e[0x1f0] == ord("E") and u[0x1f0] == ord("U")
    result = subprocess.run([str(helper), str(e_path), str(u_path)], cwd=ROOT,
                            check=False, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise AssertionError(f"region probe failed ({result.returncode}): {result.stderr}")
    assert "silent AUTO E runs PAL cadence" in result.stdout
    assert "Audio-enabled AUTO E retains the PAL admission notice" in result.stdout
    observed = [line.split(",") for line in result.stdout.splitlines()
                if line.startswith(("silent-E,", "silent-U,"))]
    assert len(observed) == 8, f"four E and four U field records required, got {len(observed)}"
    for row in observed:
        validate_observation(row)
    audio_observed = [line.split(",") for line in result.stdout.splitlines()
                      if line.startswith("audio-E,")]
    assert len(audio_observed) == 4, "four audio-enabled E field records required"
    prior_count = 0
    for index, row in enumerate(audio_observed):
        assert int(row[1]) == index, "audio-E field observations must be ordered once"
        prior_count = validate_audio_e_observation(row, prior_count)
    bad_count = audio_observed[0].copy()
    bad_count[7] = str(int(bad_count[7]) + 1)
    try:
        validate_audio_e_observation(bad_count, 0)
    except AssertionError:
        pass
    else:
        raise AssertionError("altered PAL PCM count was accepted")
    assert (int(audio_observed[0][8]) !=
            (int(audio_observed[0][4]) // 53693175) * 48000 +
            ((int(audio_observed[0][4]) % 53693175) * 48000) // 53693175), \
        "NTSC denominator substitution must change the PAL PCM count"
    for altered in (audio_observed[1:], audio_observed[:2] + audio_observed[1:]):
        try:
            assert len(altered) == 4
            expected_prior = 0
            for index, row in enumerate(altered):
                assert int(row[1]) == index
                expected_prior = validate_audio_e_observation(row, expected_prior)
        except AssertionError:
            pass
        else:
            raise AssertionError("missing or duplicate audio-E field observation was accepted")
    tampered_observation = observed[0].copy()
    tampered_observation[3] = str(int(tampered_observation[3]) + 3420)
    try:
        validate_observation(tampered_observation)
    except AssertionError:
        pass
    else:
        raise AssertionError("mismatched runtime field-end observation was accepted")

    # Preserve the independent explicit-U audio route and refuse audio-enabled
    # E before mutating its state. Its notice remains distinct from readiness.
    assert "Audio-enabled explicit-U E/U stay 80/896040" in result.stdout
    assert "PCM=801" in result.stdout

    # Recreate the archive-pinned state and the canonical six-field transcript.
    # State bytes and comparison captures live only under this temporary root.
    with tempfile.TemporaryDirectory(prefix="genewhip-region-contract-") as temporary:
        scratch = pathlib.Path(temporary)
        state = scratch / "legacy-u.state"
        uninterrupted_dir = scratch / "uninterrupted"
        restored_dir = scratch / "restored"
        uninterrupted_dir.mkdir()
        restored_dir.mkdir()
        expected_state = legacy["baseline"]["state"]
        live_state = scratch / "live-u-api13.state"
        subprocess.run([str(helper), "--save-two", str(u_path), str(live_state)],
                       check=True, timeout=30, capture_output=True)
        live_bytes = live_state.read_bytes()
        assert len(live_bytes) == expected_state["size"] == 537041
        assert int.from_bytes(live_bytes[16:20], "little") == 13
        assert int.from_bytes(live_bytes[32:36], "little") == state_crc(live_bytes)
        projected_live = project_api12(live_bytes)
        assert hashlib.sha256(projected_live).hexdigest() == expected_state["sha256"]
        if args.archive_state:
            state = pathlib.Path(args.archive_state).resolve()
            assert state.stat().st_size == expected_state["size"] == 537041
            assert sha(state) == expected_state["sha256"]
            assert state.read_bytes() == projected_live, "API 13 projection differs from archived bytes"
        else:
            state = live_state
        subprocess.run([str(helper), "--consume-two", str(u_path), str(state)],
                       check=True, timeout=30, capture_output=True)
        subprocess.run([str(helper), "--consume-two-auto", str(u_path), str(state)],
                       check=True, timeout=30, capture_output=True)
        subprocess.run([str(helper), "--reject-wrong-rom", str(e_path), str(state)],
                       check=True, timeout=30, capture_output=True)
        for profile in ("3", "4"):
            subprocess.run([str(helper), "--reject-profile", str(u_path), str(state), profile],
                           check=True, timeout=30, capture_output=True)
        e_state = scratch / "silent-e.state"
        subprocess.run([str(helper), "--save-two-e", str(e_path), str(e_state)],
                       check=True, timeout=30, capture_output=True, text=True)
        e_bytes = e_state.read_bytes()
        assert len(e_bytes) == 537041
        assert int.from_bytes(e_bytes[12:16], "little") == 2
        subprocess.run([str(helper), "--consume-two-e", str(e_path), str(e_state)],
                       check=True, timeout=30, capture_output=True)
        subprocess.run([str(helper), "--reject-profile", str(u_path), str(state), "4"],
                       check=True, timeout=30, capture_output=True)

        # Preserve the silent E trajectory above as its own control. Separately
        # save before any run at every supported fixture rate and compare a
        # fresh current execution with a restore of those exact bytes.
        prerun_states = {}
        for rate in (0, 8000, 22050, 44100, 48000, 192000):
            current_state = scratch / f"current-e-prerun-{rate}.state"
            current_save = subprocess.run(
                [str(helper), "--save-prerun", str(e_path), str(rate), str(current_state)],
                check=True, timeout=30, capture_output=True, text=True)
            current_row = current_save.stdout.strip().split(",")
            assert len(current_row) == 9 and current_row[0] == "prerun"
            assert tuple(map(int, current_row[1:8])) == (rate, 4, 112, 2, 0, 0, 0)
            assert int(current_row[8]) == 1, "current E profile must be ready at every tested rate"

            admitted_state = current_state
            if args.phase51_helper:
                old_state = scratch / f"phase51-e-prerun-{rate}.state"
                old_save = subprocess.run(
                    [str(pathlib.Path(args.phase51_helper).resolve()), "--save-prerun",
                     str(e_path), str(rate), str(old_state)], check=True, timeout=30,
                    capture_output=True, text=True)
                old_row = old_save.stdout.strip().split(",")
                assert len(old_row) == 9 and old_row[0] == "prerun"
                assert tuple(map(int, old_row[1:8])) == (rate, 4, 112, 2, 0, 0, 0)
                assert int(old_row[8]) == (1 if rate == 0 else 0), \
                    "Phase 51 E readiness guard changed"
                old_bytes = old_state.read_bytes()
                current_bytes = current_state.read_bytes()
                assert old_bytes == current_bytes, \
                    f"Phase 51 E pre-run bytes differ at {rate} Hz"
                admitted_state = old_state
                prerun_states[rate] = old_state
            else:
                prerun_states[rate] = current_state

            restored = subprocess.run(
                [str(helper), "--restore-prerun", str(e_path), str(rate), str(admitted_state)],
                check=True, timeout=30, capture_output=True, text=True)
            restored_row = restored.stdout.strip().split(",")
            assert len(restored_row) == 4 and restored_row[:3] == [
                "prerun-continue", str(rate), "2"]
            assert int(restored_row[3]) == 112

        mismatched_source = prerun_states[48000]
        refusal = subprocess.run(
            [str(helper), "--reject-prerun-rate", str(e_path), "44100",
             str(mismatched_source)], check=True, timeout=30, capture_output=True, text=True)
        refusal_row = refusal.stdout.strip().split(",")
        assert refusal_row == ["prerun-refusal", "44100", "11", "0"], \
            "pre-run E state at a different rate must refuse atomically as config identity"

        run = subprocess.run([str(helper), "--trajectory", str(u_path), str(uninterrupted_dir)],
                             check=True, timeout=30, capture_output=True, text=True)
        auto_dir = scratch / "auto-uninterrupted"
        auto_dir.mkdir()
        auto_run = subprocess.run([str(helper), "--trajectory-auto", str(u_path), str(auto_dir)],
                                  check=True, timeout=30, capture_output=True, text=True)
        assert auto_run.stdout == run.stdout, "AUTO U trajectory differs from explicit U"
        transcript = run.stdout.encode("utf-8")
        expected_replay = legacy["continuation"]
        rows_text = list(csv.reader(run.stdout.splitlines()))
        assert len(rows_text) == expected_replay["fields"] == 6
        assert [int(row[0]) for row in rows_text] == list(range(6))
        assert [row[9] for row in rows_text] == expected_replay["field_state_body_fnv1a64"]
        assert [int(row[10]) for row in rows_text] == expected_replay["inspection_sequence"]
        projected_rows = []
        for index, row in enumerate(rows_text):
            projected = project_api12((uninterrupted_dir / f"field-{index}.state").read_bytes())
            legacy_row = list(row)
            legacy_row[8] = f"{fnv64(projected):016x}"
            legacy_row[11] = f"{int.from_bytes(projected[32:36], 'little'):08x}"
            projected_rows.append(legacy_row)
        assert [row[11] for row in projected_rows] == expected_replay["crc32"]
        projected_transcript = "".join(",".join(row) + "\n" for row in projected_rows).encode()
        assert hashlib.sha256(projected_transcript).hexdigest() == expected_replay["canonical_transcript_sha256"]
        restored = subprocess.run([str(helper), "--trajectory-restore", str(u_path),
                                   str(state), str(restored_dir)], check=True,
                                  timeout=30, capture_output=True, text=True)
        auto_restored_dir = scratch / "auto-restored"
        auto_restored_dir.mkdir()
        auto_restored = subprocess.run([str(helper), "--trajectory-restore-auto", str(u_path),
                                        str(state), str(auto_restored_dir)], check=True,
                                       timeout=30, capture_output=True, text=True)
        assert auto_restored.stdout == restored.stdout, "AUTO U restore differs from explicit U"
        restored_rows = list(csv.reader(restored.stdout.splitlines()))
        assert len(restored_rows) == 6
        for index, (straight, resumed) in enumerate(zip(rows_text, restored_rows)):
            assert straight[:8] == resumed[:8], f"field {index}: output trajectory changed"
            if index == 0:
                assert straight[10] == resumed[10] and straight[8] != resumed[8]
                uninterrupted = (uninterrupted_dir / "field-0.state").read_bytes()
                restored_state = (restored_dir / "field-0.state").read_bytes()
                expected_differences = {
                    133395 + (y * 320 + x) * 4 + 2
                    for y in range(224) for x in range(256)}
                expected_differences.update(range(32, 36))  # CRC covers the expected body difference.
                actual_differences = {i for i, (a, b) in enumerate(zip(uninterrupted, restored_state)) if a != b}
                assert actual_differences == expected_differences
                pixel_differences = expected_differences - set(range(32, 36))
                assert all(uninterrupted[i] == 0xff and restored_state[i] == 0
                           for i in pixel_differences)
                assert uninterrupted[32:36] != restored_state[32:36]
            else:
                assert straight == resumed, f"field {index}: state body/header diverged after first swap"
                assert ((uninterrupted_dir / f"field-{index}.state").read_bytes()[64:] ==
                        (restored_dir / f"field-{index}.state").read_bytes()[64:])

    golden = ROOT / "tests/evidence/state_golden.txt"
    expected_golden = "777ac42090985b477575d16fc039c98b343ee80a1ad22fe9305ef510e638256d"
    golden_bytes = golden.read_bytes()
    def valid_golden_pin(data):
        return hashlib.sha256(data).hexdigest() == expected_golden
    assert valid_golden_pin(golden_bytes), "raster-toy golden pin identity changed"
    assert not valid_golden_pin(golden_bytes + b"altered"), "altered raster-toy pin was accepted"

    inventory = (ROOT / "docs/policy/region-timing-inventory.md").read_text()
    required_inventory_rows = (
        "Master tick scheduler", "68000 and Z80 timing", "VDP counters, FIFO and interrupts",
        "Rendering and field publication", "Audio and PCM conversion", "State reconstruction",
        "Libretro AV, region and field delivery", "Desktop pacing",
        "Session and route execution", "Diagnostic and historical evidence",
        "Checked non-consumers")
    def validate_inventory(text):
        missing = [row for row in required_inventory_rows if f"| {row} |" not in text]
        assert not missing, f"inventory rows missing: {missing}"
        for path in ("include/genewhip/genewhip.h", "src/core.c", "src/vdp.c", "src/z80_bus.c",
                     "src/audio_out.c", "src/state.c", "src/io.c", "src/libretro/adapter.c",
                     "src/render.c", "tools/desktop/main_sdl.c", "tools/session/session.c",
                     "tools/session/route_controller.c", "tools/headless/main.c",
                     "tools/evidence/core_benchmark.c"):
            assert (ROOT / path).is_file(), path
    validate_inventory(inventory)
    try:
        validate_inventory(inventory.replace("| Audio and PCM conversion |", "| Missing audio row |", 1))
    except AssertionError:
        pass
    else:
        raise AssertionError("missing inventory row was accepted")

    # Negative controls are independent of the C implementation and constants.
    changed = copy.deepcopy(doc)
    changed["target_values"]["clock_hz"]["NTSC"] += 1
    try:
        validate_targets(changed)
    except AssertionError:
        pass
    else:
        raise AssertionError("altered clock target was accepted")
    changed = copy.deepcopy(doc)
    changed["rows"] = [row for row in changed["rows"]
                       if row["constant"] != "GW_MASTER_HZ.PAL"]
    try:
        validate_targets(changed)
    except (AssertionError, KeyError):
        pass
    else:
        raise AssertionError("missing PAL clock row was accepted")
    for name, field in (("GW_MASTER_HZ.PAL", "citation"),
                        ("A10001.GUEST_REGION_MASK.PAL_E", "fixture_digest"),
                        ("GW_LINES_PER_FIELD.PAL_V28", "status")):
        changed = copy.deepcopy(doc)
        row = next(row for row in changed["rows"] if row["constant"] == name)
        row[field] = "" if field == "citation" else "tampered"
        try:
            if field == "citation":
                authority.validate_ledger(changed)
            elif field == "fixture_digest":
                validate_targets(changed)
            else:
                validate_targets(changed)
        except (AssertionError, ValueError):
            pass
        else:
            raise AssertionError(f"mutated PAL {field} for {name} was accepted")
    for name in PAL_CONTROLS:
        for side in ("failing_before", "passing_after"):
            changed = copy.deepcopy(doc)
            row = next(row for row in changed["rows"] if row["constant"] == name)
            row["control"][side] += " tampered"
            try:
                validate_targets(changed)
            except AssertionError:
                pass
            else:
                raise AssertionError(f"mutated {side} control for {name} was accepted")
    changed = copy.deepcopy(doc)
    changed["target_values"]["field_lines"]["PAL-V28"] = 312
    try:
        validate_targets(changed)
    except AssertionError:
        pass
    else:
        raise AssertionError("312-line substitution was accepted")
    changed = copy.deepcopy(doc)
    changed["target_values"]["counter"]["PAL-V28"]["ranges"] = [[0, 258], [459, 511]]
    try:
        validate_targets(changed)
    except AssertionError:
        pass
    else:
        raise AssertionError("missing counter jump entry was accepted")
    changed = copy.deepcopy(doc)
    changed["target_values"]["a10001_upper_bits"]["NTSC-U"] = "0xc0"
    try:
        validate_targets(changed)
    except AssertionError:
        pass
    else:
        raise AssertionError("swapped guest bits were accepted")
    missing_citation = copy.deepcopy(doc)
    missing_citation["rows"][0]["citation"] = ""
    try:
        authority.validate_ledger(missing_citation)
    except ValueError:
        pass
    else:
        raise AssertionError("missing citation was accepted")
    tampered = bytearray(u)
    tampered[0x1f0] ^= 1
    assert hashlib.sha256(tampered).hexdigest() != rows["A10001.GUEST_REGION_MASK"]["fixture_digest"]
    assert "control" in rows["GW_LINES_PER_FIELD.NTSC_V28"]
    print("region_probe_contract: API 13 PAL/NTSC, archived U replay, pre-run E restore, identity refusal and negative controls pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
