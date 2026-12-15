#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Headless contract for the admitted triage controls and sprite fixtures.

Loads the four admitted original-rom rows, runs the headless binary once per ROM
with a bounded 300-field run and a two-byte peek (so the final line carries the
stop fields), and asserts the intended outcome through the observation contract.
Only repository-relative paths and the generated headless binary are used; no
ROM bytes, pixel dumps or home paths are printed.
"""
import argparse
import json
import pathlib
import struct
import subprocess
import sys

CONTROL = "genewhip-triage-control-v1"
DISPLAY_DISABLED = "genewhip-triage-display-disabled-v1"
CRAM_BLACK = "genewhip-triage-cram-black-v1"
UNSUPPORTED = "genewhip-triage-unsupported-mode-v1"
DISPLAY_ENABLE = "genewhip-triage-display-enable-before-vblank-v1"
DISPLAY_ENABLE_MISSING = "genewhip-triage-display-enable-before-vblank-missing-v1"
SPRITE_VISIBLE = "genewhip-triage-sprite-visible-v1"
SPRITE_OFFSCREEN = "genewhip-triage-sprite-offscreen-v1"
SPRITE_OVERFLOW = "genewhip-triage-sprite-overflow-line-v1"
SPRITE_OVERFLOW_CONTROL = "genewhip-triage-sprite-overflow-line-control-v1"
SPRITE_PALETTE_TRANSPARENT = "genewhip-triage-sprite-palette-transparent-v1"
SPRITE_PALETTE_VISIBLE = "genewhip-triage-sprite-palette-visible-v1"
PROGRESSION_STATIC_FRAME = "genewhip-triage-progression-static-frame-v1"
PROGRESSION_ADVANCE = "genewhip-triage-progression-advance-v1"
PROGRESSION_STRIPED = "genewhip-triage-progression-striped-v1"
PROGRESSION_CPU_STOPPED = "genewhip-triage-progression-cpu-stopped-v1"
EXPECT = {
    CONTROL: {"outcome": "pass", "reason": "visible-progression", "stage": "boot"},
    DISPLAY_DISABLED: {"outcome": "fail", "reason": "display-disabled", "stage": "boot"},
    CRAM_BLACK: {"outcome": "fail", "reason": "cram-black", "stage": "boot"},
    UNSUPPORTED: {"outcome": "unsupported", "reason": "vdp-mode-unsupported", "stage": "boot"},
    DISPLAY_ENABLE: {"outcome": "unknown", "reason": "no-black-frame-hypothesis", "stage": "boot"},
    DISPLAY_ENABLE_MISSING: {"outcome": "fail", "reason": "display-disabled", "stage": "boot"},
    SPRITE_VISIBLE: {"outcome": "unknown", "reason": "no-sprite-defect-observed", "stage": "boot"},
    SPRITE_OFFSCREEN: {"outcome": "fail", "reason": "sprite-clipped", "stage": "boot"},
    SPRITE_OVERFLOW: {"outcome": "fail", "reason": "sprite-overflow", "stage": "boot"},
    SPRITE_OVERFLOW_CONTROL: {"outcome": "unknown", "reason": "no-sprite-defect-observed", "stage": "boot"},
    SPRITE_PALETTE_TRANSPARENT: {"outcome": "unknown", "reason": "sprite-palette-transparent", "stage": "boot"},
    SPRITE_PALETTE_VISIBLE: {"outcome": "unknown", "reason": "no-sprite-defect-observed", "stage": "boot"},
    PROGRESSION_STATIC_FRAME: {"outcome": "unknown", "reason": "static-frame", "stage": "boot"},
    PROGRESSION_ADVANCE: {"outcome": "unknown", "reason": "no-stall-observed", "stage": "boot"},
    PROGRESSION_STRIPED: {"outcome": "unknown", "reason": "striped-frame", "stage": "boot"},
    PROGRESSION_CPU_STOPPED: {"outcome": "unknown", "reason": "cpu-stopped", "stage": "boot"},
}
FIELDS = 300
STOP_UNSUPPORTED_STATE = 4
STOP_CPU_STOPPED = 1
UNSUPPORTED_MODE_FAULT = 0x80000C02
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
# Declared progression-detector policy constants (evidence/progression-protocol.json).
STATIC_RUN = 120
STRIPE_WINDOW = 60
STRIPE_SET_MAX = 4
STRIPE_MIN_CHANGES = 8


class ContractError(AssertionError):
    pass


def check(condition, name):
    if not condition:
        raise ContractError(name)


def fnv1a64_zeros(length):
    value = FNV_OFFSET
    for _ in range(length):
        value = (value * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return value


def parse_stdout(text):
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            raise ContractError(f"unexpected stdout line: {line[:80]!r}")
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise ContractError(f"stdout line is not JSON: {error}") from error
    fields = [r for r in records if "sequence" in r]
    observations = [r for r in records if r.get("schema") == "genewhip-observation-v1"]
    finals = [r for r in records if "fields" in r and "ram_fnv1a64" in r and "sequence" not in r]
    return fields, observations, finals


def run_headless_fields(headless, rom, fields):
    proc = subprocess.run(
        [str(headless), str(rom), "--fields", str(fields), "--peek", "0", "2"],
        capture_output=True, text=True, check=False)
    field_lines, observations, finals = parse_stdout(proc.stdout)
    return proc, field_lines, observations, finals


def run_headless(headless, rom):
    return run_headless_fields(headless, rom, FIELDS)


def check_headers(name, data):
    check(len(data) == 1024, f"{name}: ROM is not 1024 bytes")
    check(data[0x100:0x110] == b"SEGA MEGA DRIVE ", f"{name}: missing standard header")
    check(b"SEGA SSF" not in data, f"{name}: mapper-selecting SSF marker present")
    check(data[0x1b0:0x1bc] in (b"\x00" * 12, b" " * 12),
          f"{name}: extra-memory header bytes present")


def observation_of(observations, name):
    check(len(observations) == 1, f"{name}: expected one observation line")
    record = observations[0]
    check(isinstance(record.get("load"), dict), f"{name}: observation has no load object")
    check(isinstance(record.get("vdp"), dict), f"{name}: observation has no vdp object")
    return record


def check_typed_load(name, observation):
    load = observation["load"]
    check(load["status"] == 0, f"{name}: typed load status {load['status']} != GW_OK")
    check(load["stage"] == "cartridge",
          f"{name}: typed load stage {load['stage']!r} != cartridge")


def check_no_unsupported_stop(name, final):
    # The stated requirement is "no unsupported stop"; a benign terminal
    # GW_STOP_CPU_STOPPED is not a failure of that requirement.
    unsupported_reasons = {2, 3, 4}  # GW_STOP_UNSUPPORTED_{INSTRUCTION,ADDRESS,STATE}
    check(final.get("unsupported") == 0, f"{name}: unsupported stop reported")
    reason = final.get("stop_reason")
    check(reason not in unsupported_reasons,
          f"{name}: unsupported stop_reason {reason}")


def check_control(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(counters["display_enabled_lines"] == 224, f"{name}: expected 224 enabled lines")
    layers = counters["plane_a_pixels"] + counters["plane_b_pixels"] + counters["sprite_pixels"]
    check(layers > 0, f"{name}: no visible layer pixels")
    check(len({field["fnv1a64"] for field in fields}) >= 2,
          f"{name}: no field-hash transition within {FIELDS} fields")


def check_display_disabled(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(fields, f"{name}: no field line")
    check(vdp["display_enabled"] == 0, f"{name}: display is enabled")
    check(counters["display_disabled_lines"] == 224, f"{name}: expected 224 disabled lines")
    check(counters["display_enabled_lines"] == 0, f"{name}: expected 0 enabled lines")


def check_cram_black(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(counters["plane_a_pixels"] == 0 and counters["plane_b_pixels"] == 0
          and counters["sprite_pixels"] == 0, f"{name}: layer pixels are not zero")
    zero_hashes = {fnv1a64_zeros(field["width"] * field["height"] * 4)
                   for field in fields}
    check(any(field["fnv1a64"] == f"{value:016x}" for field in fields for value in zero_hashes),
          f"{name}: no field is uniformly black")


def check_sprite_visible(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(counters["sprite_drawn"] >= 2, f"{name}: fewer than two drawn sprites")
    check(counters["sprite_pixels"] > 0, f"{name}: no sprite pixels")
    check(counters["sprite_clipped"] == 0, f"{name}: unexpected sprite clipping")
    check(counters["sprite_overflow_lines"] == 0, f"{name}: unexpected sprite overflow")
    check(counters["plane_a_pixels"] > 0, f"{name}: plane A is empty")


def check_sprite_offscreen(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(counters["sprite_drawn"] == 0, f"{name}: an off-screen sprite was drawn")
    check(counters["sprite_clipped"] > 0, f"{name}: no horizontal clipping reported")
    check(counters["sprite_overflow_lines"] == 0, f"{name}: unexpected sprite overflow")
    check(counters["sprite_pixels"] == 0, f"{name}: off-screen sprites wrote pixels")
    check(counters["plane_a_pixels"] > 0, f"{name}: plane A is empty")


def check_sprite_overflow_line(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(counters["sprite_overflow_lines"] > 0, f"{name}: no per-line overflow")
    check(counters["sprite_clipped"] > 0, f"{name}: the dropped sprite is not clipped")
    check(counters["sprite_drawn"] == 160, f"{name}: drawn {counters['sprite_drawn']} != 160")
    check(counters["plane_a_pixels"] > 0, f"{name}: plane A is empty")


def check_sprite_overflow_line_control(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(counters["sprite_overflow_lines"] == 0, f"{name}: unexpected per-line overflow")
    check(counters["sprite_clipped"] == 0, f"{name}: unexpected sprite clipping")
    check(counters["sprite_drawn"] == 160, f"{name}: drawn {counters['sprite_drawn']} != 160")
    check(counters["plane_a_pixels"] > 0, f"{name}: plane A is empty")


def check_sprite_palette_transparent(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(counters["sprite_drawn"] > 0, f"{name}: the opaque tile colour did not draw")
    check(counters["sprite_pixels"] > 0, f"{name}: no sprite pixels")
    check(counters["sprite_overflow_lines"] == 0, f"{name}: unexpected sprite overflow")
    check(all(word == 0 for word in vdp["cram"][16:64]),
          f"{name}: upper CRAM is not all zero")
    check(counters["plane_a_pixels"] > 0, f"{name}: plane A is empty")


def check_sprite_palette_visible(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    counters = vdp["counters"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(counters["sprite_drawn"] > 0, f"{name}: no drawn sprites")
    check(counters["sprite_pixels"] > 0, f"{name}: no sprite pixels")
    check(any(word != 0 for word in vdp["cram"][16:64]),
          f"{name}: upper CRAM is all zero")
    check(counters["plane_a_pixels"] > 0, f"{name}: plane A is empty")


def field_hashes(fields):
    return [field["fnv1a64"] for field in fields]


def zero_field_hash(field):
    return f"{fnv1a64_zeros(field['width'] * field['height'] * 4):016x}"


def check_newest_non_black(name, fields):
    # Every progression fixture's newest sampled field must be visibly non-black,
    # so the render-failure guard cannot fire on the fixture it is meant to drive.
    check(fields, f"{name}: no field line")
    check(fields[-1].get("fnv1a64") != zero_field_hash(fields[-1]),
          f"{name}: newest field hash equals the zero hash")


def trailing_run(fields):
    hashes = field_hashes(fields)
    run = 1
    for index in range(len(hashes) - 1, 0, -1):
        if hashes[index] == hashes[index - 1]:
            run += 1
        else:
            break
    return run


def check_progression_static_frame(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(vdp["counters"]["plane_a_pixels"] > 0, f"{name}: plane A is empty")
    check_newest_non_black(name, fields)
    check(len(set(field_hashes(fields))) <= 2, f"{name}: more than two field hashes")
    check(trailing_run(fields) >= STATIC_RUN,
          f"{name}: trailing run {trailing_run(fields)} below {STATIC_RUN}")


def check_progression_advance(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(vdp["counters"]["plane_a_pixels"] > 0, f"{name}: plane A is empty")
    check_newest_non_black(name, fields)
    check(trailing_run(fields) < STATIC_RUN,
          f"{name}: trailing run {trailing_run(fields)} reaches {STATIC_RUN}")
    window = field_hashes(fields)[-STRIPE_WINDOW:]
    check(len(set(window)) > STRIPE_SET_MAX,
          f"{name}: trailing window distinct set {len(set(window))} <= {STRIPE_SET_MAX}")
    check(final.get("stop_reason") == 0, f"{name}: stop_reason {final.get('stop_reason')}")
    check(final.get("ram_fnv1a64") != f"{fnv1a64_zeros(65536):016x}",
          f"{name}: work RAM equals the all-zero digest")


def check_progression_striped(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(vdp["counters"]["plane_a_pixels"] > 0, f"{name}: plane A is empty")
    check_newest_non_black(name, fields)
    window = field_hashes(fields)[-STRIPE_WINDOW:]
    check(len(set(window)) <= 2, f"{name}: trailing window distinct set {len(set(window))}")
    changes = sum(1 for a, b in zip(window, window[1:]) if a != b)
    check(changes >= STRIPE_MIN_CHANGES,
          f"{name}: trailing window changes {changes} below {STRIPE_MIN_CHANGES}")
    check(trailing_run(fields) < STATIC_RUN,
          f"{name}: trailing run {trailing_run(fields)} reaches {STATIC_RUN}")
    check(final.get("stop_reason") == 0, f"{name}: stop_reason {final.get('stop_reason')}")
    check(final.get("ram_fnv1a64") != f"{fnv1a64_zeros(65536):016x}",
          f"{name}: work RAM equals the all-zero digest")


def check_progression_cpu_stopped(name, fields, observation, final):
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, final)
    vdp = observation["vdp"]
    check(vdp["has_field"] == 1, f"{name}: no completed field")
    check(fields, f"{name}: no field line")
    check(vdp["counters"]["plane_a_pixels"] > 0, f"{name}: plane A is empty")
    check_newest_non_black(name, fields)
    check(final.get("stop_reason") == STOP_CPU_STOPPED,
          f"{name}: stop_reason {final.get('stop_reason')}")
    check(trailing_run(fields) >= STATIC_RUN,
          f"{name}: trailing run {trailing_run(fields)} below {STATIC_RUN}")
    check(final.get("ram_fnv1a64") == f"{fnv1a64_zeros(65536):016x}",
          f"{name}: halted CPU wrote work RAM")


def check_unsupported(name, proc, fields, observation, finals):
    vdp = observation["vdp"]
    check(vdp["has_field"] == 0, f"{name}: an unsupported stop published a field")
    check(finals, f"{name}: no final line")
    final = finals[-1]
    check(final.get("stop_reason") == STOP_UNSUPPORTED_STATE,
          f"{name}: stop_reason is {final.get('stop_reason')}")
    check(final.get("fault_address") == UNSUPPORTED_MODE_FAULT,
          f"{name}: fault_address is {final.get('fault_address')}")
    check(fields == [], f"{name}: an unsupported stop printed field lines")


def check_interrupt_vectors(name, data):
    """Every level-4/5/6 vector target is even, inside the image and non-zero."""
    for offset in (0x70, 0x74, 0x78):
        target = struct.unpack_from(">I", data, offset)[0]
        check(target % 2 == 0, f"{name}: vector at 0x{offset:02x} is odd")
        check(target < 0x400, f"{name}: vector target 0x{target:x} is outside the image")
        check(any(data[target:target + 16]),
              f"{name}: vector target 0x{target:x} holds no handler bytes")


def check_display_enable_checkpoint(root, rows):
    path = root / "fixtures/triage-controls/display-enable-checkpoint.json"
    record = json.loads(path.read_text())
    check(record.get("schema") == "genewhip-triage-checkpoint-v1",
          "checkpoint: unexpected schema")
    check(record.get("fixture_id") == DISPLAY_ENABLE, "checkpoint: fixture_id mismatch")
    check(record.get("manifest_expect") == rows[DISPLAY_ENABLE].get("expect"),
          "checkpoint: manifest_expect differs from the admitted row")
    # checkpoint_expected is the named display-enable-from-vint record; it is
    # deliberately distinct from the manifest admission expect and must be
    # pinned so the two records cannot silently drift or contradict.
    checkpoint_expected = record.get("checkpoint_expected", {})
    check(set(checkpoint_expected) == {"outcome", "reason", "reached_stage"},
          "checkpoint: checkpoint_expected keys mismatch")
    check(checkpoint_expected.get("outcome") == "pass",
          "checkpoint: checkpoint_expected outcome is not pass")
    check(checkpoint_expected.get("reason") == "visible-progression",
          "checkpoint: checkpoint_expected reason mismatch")
    check(checkpoint_expected.get("reached_stage") == "boot",
          "checkpoint: checkpoint_expected reached_stage mismatch")
    check(checkpoint_expected != record.get("manifest_expect"),
          "checkpoint: checkpoint_expected must record the named transition, "
          "distinct from the manifest admission expect")
    check(record.get("input_program") == "none", "checkpoint: input_program is not none")
    check(record.get("field_bound") == FIELDS, "checkpoint: field_bound mismatch")
    transition = record.get("named_visible_transition", {})
    check(transition.get("type") == "display-enable-from-vint",
          "checkpoint: transition type mismatch")
    check(transition.get("from") == "display-disabled-after-field-0",
          "checkpoint: transition source mismatch")
    check(transition.get("to") == "display-enabled", "checkpoint: transition target mismatch")
    signals = record.get("required_signals", [])
    for signal in ("field-0-black-hash", "field-0-224-disabled-lines",
                   "newest-224-enabled-lines", "newest-2560-plane-a-pixels",
                   "newest-non-black-hash"):
        check(signal in signals, f"checkpoint: required signal {signal} missing")
    check(record.get("non_pass_cases") == ["boot", "logo", "title-screen",
                                           "120-frames", "non-crash"],
          "checkpoint: non_pass_cases differ from the enumerated set")
    check(record.get("reset_policy") == "deterministic-zero",
          "checkpoint: reset_policy mismatch")
    check(isinstance(record.get("reconciliation"), str) and record["reconciliation"],
          "checkpoint: reconciliation note missing")


def check_display_enable(headless, rom, name):
    # One field: the newest completed field is field 0, legitimately black.
    proc, fields, observations, finals = run_headless_fields(headless, rom, 1)
    check(proc.returncode == 0, f"{name}: one-field headless exit {proc.returncode}")
    check(len(fields) == 1, f"{name}: one-field run printed {len(fields)} field lines")
    check(finals, f"{name}: one-field run has no final line")
    field0 = fields[0]
    check(field0.get("sequence") == 0, f"{name}: one-field sequence {field0.get('sequence')}")
    zero = fnv1a64_zeros(field0["width"] * field0["height"] * 4)
    check(field0.get("fnv1a64") == f"{zero:016x}", f"{name}: field 0 is not uniformly black")
    observation = observation_of(observations, name)
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, finals[-1])
    counters = observation["vdp"]["counters"]
    check(counters["display_disabled_lines"] == 224,
          f"{name}: field 0 disabled lines {counters['display_disabled_lines']}")
    check(counters["display_enabled_lines"] == 0,
          f"{name}: field 0 enabled lines {counters['display_enabled_lines']}")
    check(counters["plane_a_pixels"] == 0,
          f"{name}: field 0 plane-A pixels {counters['plane_a_pixels']}")

    # At the bound: the newest field is display-enabled and visible.
    proc, fields, observations, finals = run_headless_fields(headless, rom, FIELDS)
    check(proc.returncode == 0, f"{name}: bound headless exit {proc.returncode}")
    check(len(fields) == FIELDS, f"{name}: bound run printed {len(fields)} field lines")
    check(finals, f"{name}: bound run has no final line")
    newest = fields[-1]
    zero = fnv1a64_zeros(newest["width"] * newest["height"] * 4)
    check(newest.get("fnv1a64") != f"{zero:016x}",
          f"{name}: newest field hash equals the zero hash")
    observation = observation_of(observations, name)
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, finals[-1])
    counters = observation["vdp"]["counters"]
    check(counters["display_enabled_lines"] == 224,
          f"{name}: newest enabled lines {counters['display_enabled_lines']}")
    check(counters["display_disabled_lines"] == 0,
          f"{name}: newest disabled lines {counters['display_disabled_lines']}")
    check(counters["plane_a_pixels"] == 2560,
          f"{name}: newest plane-A pixels {counters['plane_a_pixels']}")


def check_display_enable_missing(headless, rom, name):
    proc, fields, observations, finals = run_headless_fields(headless, rom, FIELDS)
    check(proc.returncode == 0, f"{name}: headless exit {proc.returncode}")
    check(len(fields) == FIELDS, f"{name}: printed {len(fields)} field lines")
    check(finals, f"{name}: no final line")
    newest = fields[-1]
    zero = fnv1a64_zeros(newest["width"] * newest["height"] * 4)
    check(newest.get("fnv1a64") == f"{zero:016x}",
          f"{name}: newest field is not uniformly black")
    observation = observation_of(observations, name)
    check_typed_load(name, observation)
    check_no_unsupported_stop(name, finals[-1])
    counters = observation["vdp"]["counters"]
    check(counters["display_disabled_lines"] == 224,
          f"{name}: newest disabled lines {counters['display_disabled_lines']}")
    check(counters["display_enabled_lines"] == 0,
          f"{name}: newest enabled lines {counters['display_enabled_lines']}")
    check(counters["plane_a_pixels"] == 0,
          f"{name}: newest plane-A pixels {counters['plane_a_pixels']}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--headless", required=True, type=pathlib.Path)
    parser.add_argument("--root", required=True, type=pathlib.Path)
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        manifest = json.loads((root / "fixtures/manifest.json").read_text())
        rows = {row.get("id"): row for row in manifest.get("fixtures", [])}
        roms = {}
        for fixture_id, expected in EXPECT.items():
            row = rows.get(fixture_id)
            check(isinstance(row, dict), f"{fixture_id}: manifest row missing")
            check(isinstance(row.get("rightsholder"), str) and row["rightsholder"],
                  f"{fixture_id}: rightsholder missing")
            check(row.get("expect") == expected,
                  f"{fixture_id}: expect {row.get('expect')!r} != {expected!r}")
            rom = root / row["rom"]
            data = rom.read_bytes()
            check_headers(fixture_id, data)
            roms[fixture_id] = rom

        for fixture_id in (DISPLAY_ENABLE, DISPLAY_ENABLE_MISSING):
            check_interrupt_vectors(fixture_id, roms[fixture_id].read_bytes())
        check_display_enable_checkpoint(root, rows)

        runs = {}
        for fixture_id in (CONTROL, DISPLAY_DISABLED, CRAM_BLACK, UNSUPPORTED,
                           SPRITE_VISIBLE, SPRITE_OFFSCREEN, SPRITE_OVERFLOW,
                           SPRITE_OVERFLOW_CONTROL, SPRITE_PALETTE_TRANSPARENT,
                           SPRITE_PALETTE_VISIBLE, PROGRESSION_STATIC_FRAME,
                           PROGRESSION_ADVANCE, PROGRESSION_STRIPED,
                           PROGRESSION_CPU_STOPPED):
            runs[fixture_id] = run_headless(args.headless, roms[fixture_id])

        for fixture_id, (proc, fields, observations, finals) in runs.items():
            if fixture_id == UNSUPPORTED:
                # The unsupported stop may exit nonzero; parse the observation
                # and final records that were still emitted.
                check_unsupported(fixture_id, proc, fields, observation_of(observations, fixture_id), finals)
                continue
            check(proc.returncode == 0, f"{fixture_id}: headless exit {proc.returncode}")
            check(finals, f"{fixture_id}: no final line")
            observation = observation_of(observations, fixture_id)
            if fixture_id == CONTROL:
                check_control(fixture_id, fields, observation, finals[-1])
            elif fixture_id == DISPLAY_DISABLED:
                check_display_disabled(fixture_id, fields, observation, finals[-1])
            elif fixture_id == CRAM_BLACK:
                check_cram_black(fixture_id, fields, observation, finals[-1])
            elif fixture_id == SPRITE_VISIBLE:
                check_sprite_visible(fixture_id, fields, observation, finals[-1])
            elif fixture_id == SPRITE_OFFSCREEN:
                check_sprite_offscreen(fixture_id, fields, observation, finals[-1])
            elif fixture_id == SPRITE_OVERFLOW:
                check_sprite_overflow_line(fixture_id, fields, observation, finals[-1])
            elif fixture_id == SPRITE_OVERFLOW_CONTROL:
                check_sprite_overflow_line_control(fixture_id, fields, observation, finals[-1])
            elif fixture_id == SPRITE_PALETTE_TRANSPARENT:
                check_sprite_palette_transparent(fixture_id, fields, observation, finals[-1])
            elif fixture_id == SPRITE_PALETTE_VISIBLE:
                check_sprite_palette_visible(fixture_id, fields, observation, finals[-1])
            elif fixture_id == PROGRESSION_STATIC_FRAME:
                check_progression_static_frame(fixture_id, fields, observation, finals[-1])
            elif fixture_id == PROGRESSION_ADVANCE:
                check_progression_advance(fixture_id, fields, observation, finals[-1])
            elif fixture_id == PROGRESSION_STRIPED:
                check_progression_striped(fixture_id, fields, observation, finals[-1])
            elif fixture_id == PROGRESSION_CPU_STOPPED:
                check_progression_cpu_stopped(fixture_id, fields, observation, finals[-1])

        check_display_enable(args.headless, roms[DISPLAY_ENABLE], DISPLAY_ENABLE)
        check_display_enable_missing(args.headless, roms[DISPLAY_ENABLE_MISSING],
                                      DISPLAY_ENABLE_MISSING)
    except (ContractError, OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("triage_fixture_contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
