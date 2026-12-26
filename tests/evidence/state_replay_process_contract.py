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
import hashlib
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


def run_profile(helper, mode, fixture, profile, checkpoint, state, artifacts):
    check(hashlib.sha256(fixture.read_bytes()).hexdigest() ==
          "7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb",
          "pinned authored fixture digest before each child run")
    command = ["--%s-profile" % mode, str(fixture), profile, checkpoint,
               str(state), str(artifacts)]
    try:
        result = subprocess.run([str(helper), *command], capture_output=True,
                                text=True, check=False, timeout=90)
    except subprocess.TimeoutExpired:
        raise ContractError("profile helper timed out: %s %s %s" %
                            (mode, profile, checkpoint))
    check(result.returncode == 0, "profile helper exited zero (%s %s %s)" %
          (mode, profile, checkpoint))
    records = []
    for line in result.stdout.splitlines():
        if line.strip().startswith("{"):
            records.append(json.loads(line))
    return records


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_profile_bounds(helper, game, root):
    state = root / "bounds.state"
    artifacts = root / "bounds"
    artifacts.mkdir()
    state.write_bytes(bytes(537042))
    bad_inputs = [
        ("--consume-profile", str(artifacts), "state file size"),
        ("--emit-profile", str(artifacts) + "/" + "a" * 1024,
         "profile artifact directory fits"),
    ]
    for mode, directory, expected in bad_inputs:
        result = subprocess.run(
            [str(helper), mode, str(game), "E", "field", str(state), directory],
            capture_output=True, text=True, timeout=30)
        check(result.returncode != 0 and expected in result.stderr,
              "profile helper refuses oversized state or artifact path")
        check(state.stat().st_size == 537042 and not any(artifacts.iterdir()),
              "invalid input leaves the target and artifact directory untouched")


def profile_pair(helper, fixture, root, profile, checkpoint):
    pair = root / (profile.lower() + "-" + checkpoint)
    emit_dir, consume_dir = pair / "emit", pair / "consume"
    emit_dir.mkdir(parents=True)
    consume_dir.mkdir()
    state = pair / "checkpoint.state"
    emitted = run_profile(helper, "emit", fixture, profile, checkpoint,
                          state, emit_dir)
    check(state.is_file() and state.stat().st_size == 537041,
          "profile emitter wrote exact saved state bytes")
    saved_before = file_digest(state)
    consumed = run_profile(helper, "consume", fixture, profile, checkpoint,
                           state, consume_dir)
    saved_sha = file_digest(state)
    check(saved_before == saved_sha,
          "consume child did not alter the exact state bytes it received")
    emit_checkpoint = next((row for row in emitted if "checkpoint" in row), None)
    restore = next((row for row in consumed if "restored" in row), None)
    check(emit_checkpoint is not None and restore is not None,
          "both fresh helper processes report checkpoint metadata")
    check(emit_checkpoint["tick"] == restore["tick"] and
          emit_checkpoint["pending_tick"] == restore["pending_tick"] and
          emit_checkpoint["release_tick"] == restore["release_tick"],
          "fresh child restores exact tick and pending event timestamp")
    check(emit_checkpoint["profile"] == restore["profile"] == profile and
          emit_checkpoint["kind"] == restore["kind"] == checkpoint,
          "separate children preserve profile and checkpoint identity")
    expected_period = 1070460 if profile == "E" else 896040
    check(emit_checkpoint["period"] == restore["period"] == expected_period,
          "profile pair uses its independently pinned field period")
    check(emit_checkpoint["queue_before_read"] > 0 and
          emit_checkpoint["first_index_before_read"] > 0,
          "saved checkpoint contains queued PCM at a positive index")
    clock = 53203424 if profile == "E" else 53693175
    check(emit_checkpoint["first_index_before_read"] +
          emit_checkpoint["queue_before_read"] ==
          emit_checkpoint["tick"] * 48000 // clock,
          "checkpoint queue endpoint matches independent profile frame-count oracle")
    check(restore["queue_before_read"] == emit_checkpoint["queue_before_read"] and
          restore["first_index_before_read"] == emit_checkpoint["first_index_before_read"],
          "restored PCM queue count/index %s/%s match saved %s/%s" %
          (restore["queue_before_read"], restore["first_index_before_read"],
           emit_checkpoint["queue_before_read"],
           emit_checkpoint["first_index_before_read"]))
    check((emit_dir / "checkpoint.pcm").read_bytes() ==
          (consume_dir / "checkpoint.pcm").read_bytes(),
          "retained checkpoint PCM bytes match before continuation")
    effect_rows = [row for row in emitted if "effects" in row]
    restored_effect_rows = [row for row in consumed if "effects" in row]
    check(len(effect_rows) == 1 and effect_rows[0]["remaining_events"] == 1,
          "future press is consumed while its scheduled release remains queued")
    check(restored_effect_rows == effect_rows,
          "restored pending event produces the same guest-visible position and latch")
    check(effect_rows[0]["position"] > 0 and effect_rows[0]["psg_latch"] != 0,
          "pending input changes guest position and PSG action latch")
    event_control = next((row for row in emitted if "event_control" in row), None)
    check(event_control is not None and
          event_control["position"] != event_control["control_position"] and
          event_control["action_latch"] == 1 and
          event_control["control_action_latch"] == 0,
          "omitting the pending event is detected by both guest-visible words")
    emit_fields = [row for row in emitted if "field" in row]
    consume_fields = [row for row in consumed if "field" in row]
    check(len(emit_fields) == len(consume_fields) == FIELDS,
          "both children publish all eight continuation fields")
    check(all(a == b for a, b in zip(emit_fields, consume_fields)),
          "field metadata, pixels, PCM counts and indices match")
    prior_index = emit_checkpoint["first_index_before_read"] + \
        emit_checkpoint["queue_before_read"]
    for row in emit_fields:
        check(row["end_tick"] - row["start_tick"] == 224 * 3420,
              "field output spans exactly 224 active lines")
        check(row["sequence"] == row["start_tick"] // expected_period and
              row["parity"] == row["sequence"] % 2,
              "field sequence and parity agree with independently computed profile grid")
        check(row["stop_reason"] != 0 and row["lost"] == 0,
              "field stop and loss counters are valid")
        expected_frames = row["actual_tick"] * 48000 // clock
        check(row["first_index"] == prior_index and
              row["first_index"] + row["pcm_frames"] == expected_frames,
              "PCM first index and cumulative frame count match independent clock oracle")
        prior_index = expected_frames
    for index in range(FIELDS):
        for suffix in ("pixels", "pcm"):
            check((emit_dir / ("field-%d.%s" % (index, suffix))).read_bytes() ==
                  (consume_dir / ("field-%d.%s" % (index, suffix))).read_bytes(),
                  "exact %s bytes match at field %d" % (suffix, index))
        if index == 0:
            pcm = (emit_dir / "field-0.pcm").read_bytes()
            check(any(pcm), "audible control contains at least one nonzero PCM byte")
    emit_sram = next(row for row in emitted if "sram" in row)
    consume_sram = next(row for row in consumed if "sram" in row)
    check(emit_sram == consume_sram,
          "complete public SRAM readback digest is stable after continuation")

    # The serialized state includes one active VDP buffer. A first continuation
    # may differ while the restored machine completes its first swap; all later
    # snapshots must converge exactly. Preserve the first difference as measured
    # evidence, and require exact equality from the second swap onward.
    state_equal = []
    state_difference_counts = []
    state_span = next((row for row in emitted if "state_span" in row), None)
    check(state_span is not None, "helper reports roster-derived pixel span")
    for index in range(FIELDS):
        left = (emit_dir / ("field-%d.state" % index)).read_bytes()
        right = (consume_dir / ("field-%d.state" % index)).read_bytes()
        state_equal.append(left == right)
        state_difference_counts.append(sum(a != b for a, b in zip(left, right)))
    if not state_equal[0]:
        left = (emit_dir / "field-0.state").read_bytes()
        right = (consume_dir / "field-0.state").read_bytes()
        pixel_start = state_span["pixel_offset"]
        pixel_end = pixel_start + state_span["pixel_bytes"]
        prior_front = (emit_dir / "prior-front.bin").read_bytes()
        destination_inactive = (consume_dir / "destination-inactive.bin").read_bytes()
        check(len(prior_front) == len(destination_inactive) == state_span["pixel_bytes"],
              "first-swap source front and destination initialization have full roster width")
        mismatches = [i for i, (a, b) in enumerate(zip(left, right)) if a != b]
        check(all(32 <= i < 36 or pixel_start <= i < pixel_end for i in mismatches),
              "first-swap state difference is limited to CRC and active roster buffer")
        pixel_mismatches = [i for i in mismatches if pixel_start <= i < pixel_end]
        check(bool(pixel_mismatches), "first-swap exception is caused by pixel bytes")
        check(all(left[i] == prior_front[i - pixel_start] and
                  right[i] == destination_inactive[i - pixel_start] == 0
                  for i in pixel_mismatches),
              "each first-swap difference matches prior front versus zero destination initialization")
        check(all(32 <= i < 36 for i in mismatches if i < pixel_start),
              "no non-pixel canonical state field differs on first swap")
    check(all(state_equal[1:]),
          "canonical state is byte-identical after the first swap")
    check(any(row["pcm_frames"] > 0 for row in emit_fields),
          "continuation includes non-empty PCM")
    print("profile pair %s/%s: 1 pair, 8 fields, checkpoint=%s, "
          "first-swap-diff-bytes=%d, subsequent-state-mismatches=0" %
          (profile, checkpoint, saved_sha, state_difference_counts[0]))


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
        print("address control: independent process addresses differ")

        # Phase 52 profile-specific evidence uses only the pinned authored game.
        # Its bytes and all state/PCM/pixel artifacts remain inside this task's
        # temporary directory; stdout carries metadata and digests only.
        game = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / \
            "independent-game-v2" / "game.bin"
        check(game.is_file(), "pinned authored profile fixture exists")
        check(hashlib.sha256(game.read_bytes()).hexdigest() ==
              "7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb",
              "authored profile fixture digest is pinned before each run")
        profile_root = root / "profiles"
        profile_root.mkdir()
        check_profile_bounds(helper, game, profile_root)
        for profile in ("E", "U"):
            for checkpoint in ("field", "mid"):
                profile_pair(helper, game, profile_root, profile, checkpoint)

    print("PASS: state_replay_process_contract")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except ContractError as error:
        print("FAIL: %s" % error, file=sys.stderr)
        sys.exit(1)
