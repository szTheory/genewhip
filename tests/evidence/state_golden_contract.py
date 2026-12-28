#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""PROOF-05: pin the raster-toy golden state and prove the pin can fail.

The golden state is a generated digest, never committed bytes. This contract
runs the hooks-free cross-process helper to the computed mid-field save point,
hashes the emitted state bytes and, separately, the canonical per-field
continuation transcript that follows the save.

The two digests are separate on purpose. ``state_sha256`` covers the saved
bytes; ``trajectory_sha256`` covers the continued pictures and PCM. A rendering
or PCM change that leaves the saved bytes byte-identical still moves the
trajectory digest, so an un-bumped behaviour change is caught rather than
silently accepted (see ``docs/state.md``, the bump procedure).

The pin's identity fields are not literals: ``format_version``,
``total_size`` and ``behaviour_revision`` are decoded from the emitted state
header and checked against the compiled constants in ``src/state.h`` and the
``tests/evidence/state_size.txt`` pin. The save tick is read from the header at
``GW_STATE_OFF_EMULATED_TICK``, not from the helper summary line (whose ``tick``
is the machine tick after the eight-field continuation).

``--check`` proves every invariant falsifiable: a changed hex character in
either digest, a changed identity field, a removed key and a real second emit at
a different tick each fail by name. ``--update`` re-pins deliberately and is
mutually exclusive with ``--check``, so a copied lane invocation that adds
``--update`` is a usage error rather than a silent re-pin. A re-pin that moves
``state_sha256`` or ``trajectory_sha256`` must either move
``behaviour_revision`` or carry an explicit ``--reason``, so an un-bumped
re-pin cannot happen by accident. The lane never uses ``--update``. Standard
library only; run isolated with ``-I``.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import zlib

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
MANIFEST = "fixtures/manifest.json"
STATE_HEADER = "src/state.h"
STATE_SIZE_PIN = "tests/evidence/state_size.txt"

FIXTURE_ID = "genewhip-raster-toy-v1"
DEFAULT_FIXTURE = "fixtures/raster-toy/toy.bin"
DEFAULT_HELPER = "build/ci/native/state_replay_process"
DEFAULT_PIN = "tests/evidence/state_golden.txt"

# The raster-toy PROOF-01 save point: eight whole fields plus 12,345 ticks into
# the ninth field (GW_FIELD_TICKS is 896,040). FIELDS matches the helper's fixed
# continuation depth.
SAVE_TICK = 8 * 896040 + 12345
FIELDS = 8
FIELD_TICKS = 896040

# The pin keys, in file order. Every one is required exactly once; an unknown or
# duplicated key is refused by name.
PIN_KEYS = (
    "fixture",
    "fixture_sha256",
    "tick",
    "fields",
    "format_version",
    "total_size",
    "behaviour_revision",
    "state_sha256",
    "trajectory_sha256",
)

# State header offsets are read from the named GW_STATE_OFF_* constants in
# src/state.h by state_offsets(), not duplicated as literals. The reader decodes
# little-endian by hand so it stays independent of the writer's code path, while
# the offsets themselves track the header layout.


class ContractError(Exception):
    pass


def check(condition, message):
    if not condition:
        raise ContractError(message)


def read(root, relative):
    return (pathlib.Path(root) / relative).read_text(encoding="utf-8")


def resolve(relative, base):
    path = pathlib.Path(relative)
    return path if path.is_absolute() else (pathlib.Path(base) / path)


def read_u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], "little")


def read_u32(data, offset):
    return int.from_bytes(data[offset:offset + 4], "little")


def read_u64(data, offset):
    return int.from_bytes(data[offset:offset + 8], "little")


def parse_pin_text(text):
    """Parse the key=value pin, refusing a malformed, unknown, duplicate or
    missing key by name."""
    values = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([a-z0-9_]+)=(.*)", line)
        check(match is not None, "pin-format: malformed line %r" % line)
        key, value = match.group(1), match.group(2)
        check(key in PIN_KEYS, "pin-format: unknown key %s" % key)
        check(key not in values, "pin-format: duplicate key %s" % key)
        values[key] = value
    for key in PIN_KEYS:
        check(key in values, "pin-format: missing key %s" % key)
    return values


def run_helper(helper, arguments):
    """Invoke the helper, assert a zero exit, and split its JSON lines."""
    try:
        result = subprocess.run([str(helper), *arguments], capture_output=True,
                                text=True, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        raise ContractError("helper timed out: %s" % arguments[0])
    check(result.returncode == 0, "helper exited zero (%s)" % arguments[0])
    fields, summary = [], None
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if "summary" in record:
            summary = record
        elif "field" in record:
            fields.append(record)
    return fields, summary


def emit(helper, fixture, tick, state_path):
    """Run the helper to `tick`, save to `state_path`, return (bytes, fields)."""
    fields, summary = run_helper(
        helper, ["--emit", str(fixture), str(tick), str(state_path)])
    check(state_path.is_file(), "the helper wrote the state file")
    check(summary is not None and summary.get("mode") == "emit",
          "the helper printed an emit summary")
    check(summary.get("status") == 0, "the helper save status is GW_OK")
    return state_path.read_bytes(), fields


def digest_trajectory(fields):
    """SHA-256 over the canonical per-field continuation transcript."""
    transcript = "\n".join(
        json.dumps(field, sort_keys=True, separators=(",", ":"))
        for field in fields)
    return hashlib.sha256(transcript.encode()).hexdigest()


def manifest_digest():
    """The admitted digest of the golden fixture, and the fixture's own digest."""
    manifest = json.loads(read(ROOT, MANIFEST))
    rows = [row for row in manifest["fixtures"]
            if row.get("id") == FIXTURE_ID]
    check(len(rows) == 1,
          "manifest-row: expected exactly one %s row" % FIXTURE_ID)
    return rows[0]["sha256"]


def compiled_identity():
    """The compiled constants the pin's identity fields are bound to."""
    header = read(ROOT, STATE_HEADER)
    version = re.search(
        r"#define\s+GW_STATE_FORMAT_VERSION\s+UINT32_C\((\d+)\)", header)
    check(version is not None,
          "constant-missing: GW_STATE_FORMAT_VERSION is not defined")
    revision = re.search(
        r"#define\s+GW_STATE_BEHAVIOUR_REVISION\s+UINT32_C\((\d+)\)", header)
    check(revision is not None,
          "constant-missing: GW_STATE_BEHAVIOUR_REVISION is not defined")
    sizes = re.findall(r"^size=(\d+)$", read(ROOT, STATE_SIZE_PIN),
                       re.MULTILINE)
    check(len(sizes) == 1,
          "pin-format: expected exactly one size= line in state_size.txt")
    return int(version.group(1)), int(sizes[0]), int(revision.group(1))


def live_api_version():
    header = read(ROOT, "include/genewhip/genewhip.h")
    match = re.search(r"#define\s+GW_API_VERSION\s+UINT32_C\((\d+)\)", header)
    check(match is not None, "constant-missing: GW_API_VERSION is not defined")
    return int(match.group(1))


def validate_crc(data):
    actual = (zlib.crc32(data[:32] + data[36:]) & 0xffffffff)
    check(read_u32(data, 32) == actual, "live-checksum: API 13 CRC-32 is invalid")


def api12_projection(data):
    """Use the region evidence projection after validating current API bytes."""
    validate_crc(data)
    check(read_u32(data, 16) == live_api_version() == 13,
          "live-api: state API word does not match the API 13 public header")
    spec = importlib.util.spec_from_file_location(
        "gw_region_probe_contract", ROOT / "tests/evidence/region_probe_contract.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    projected = module.project_api12(data)
    check(read_u32(projected, 16) == 12, "archived-header: projection is not API 12")
    validate_crc(projected)
    return projected


def state_offsets():
    """The header offsets, read from the named GW_STATE_OFF_* constants.

    Parsing src/state.h instead of duplicating literals makes the offsets
    self-checking: a moved layout either parses to its new value or fails as
    ``offset-missing``, never silently reads the wrong bytes.
    """
    header = read(ROOT, STATE_HEADER)
    names = {
        "format_version": "GW_STATE_OFF_FORMAT_VERSION",
        "total_size": "GW_STATE_OFF_TOTAL_SIZE",
        "behaviour_revision": "GW_STATE_OFF_BEHAVIOUR_REVISION",
        "emulated_tick": "GW_STATE_OFF_EMULATED_TICK",
    }
    offsets = {}
    for key, define in names.items():
        match = re.search(r"#define\s+%s\s+(\d+)u" % define, header)
        check(match is not None, "offset-missing: %s is not defined" % define)
        offsets[key] = int(match.group(1))
    return offsets


def observe(fixture, data, fields):
    """Compute every pinned value from the emitted state and the constants."""
    check(len(data) >= 64, "the emitted state is at least 64 bytes")
    check(data[0:4] == b"GWST", "state-magic: the emitted state is not GWST")
    check(len(fields) == FIELDS,
          "transcript-field-count: %d field lines, expected %d"
          % (len(fields), FIELDS))

    offsets = state_offsets()
    header_version = read_u16(data, offsets["format_version"])
    header_total_size = read_u32(data, offsets["total_size"])
    header_revision = read_u32(data, offsets["behaviour_revision"])
    header_tick = read_u64(data, offsets["emulated_tick"])

    constant_version, pinned_size, constant_revision = compiled_identity()
    check(header_version == constant_version,
          "identity-drift: header format_version %d != GW_STATE_FORMAT_VERSION "
          "%d" % (header_version, constant_version))
    check(header_revision == constant_revision,
          "identity-drift: header behaviour_revision %d != "
          "GW_STATE_BEHAVIOUR_REVISION %d"
          % (header_revision, constant_revision))
    check(header_total_size == pinned_size,
          "identity-drift: header total_size %d != state_size.txt %d"
          % (header_total_size, pinned_size))
    check(len(data) == pinned_size,
          "identity-drift: emitted %d bytes != state_size.txt %d"
          % (len(data), pinned_size))

    fixture_digest = hashlib.sha256(pathlib.Path(fixture).read_bytes()).hexdigest()
    manifest = manifest_digest()
    check(fixture_digest == manifest,
          "fixture-drift: %s sha256 %s != manifest %s"
          % (fixture, fixture_digest, manifest))

    relative = pathlib.Path(fixture).resolve().relative_to(ROOT).as_posix()

    return {
        "fixture": relative,
        "fixture_sha256": manifest,
        "tick": header_tick,
        "fields": len(fields),
        "format_version": header_version,
        "total_size": header_total_size,
        "behaviour_revision": header_revision,
        # The golden remains pinned to the historical API 12 header convention.
        "state_sha256": hashlib.sha256(api12_projection(data)).hexdigest(),
        "trajectory_sha256": digest_trajectory(fields),
    }


def check_pin(values, observed):
    """Every pin value equals the freshly observed value, by name."""
    for key in PIN_KEYS:
        expected = observed[key]
        if isinstance(expected, int):
            try:
                actual = int(values[key])
            except ValueError:
                raise ContractError(
                    "pin-value: %s is not an integer: %r" % (key, values[key]))
            check(actual == expected,
                  "pin-mismatch: %s is %s, expected %d"
                  % (key, values[key], expected))
        else:
            check(values[key] == expected,
                  "pin-mismatch: %s is %s, expected %s"
                  % (key, values[key], expected))


def evaluate(text, observed):
    check_pin(parse_pin_text(text), observed)


def render_pin(observed):
    return "\n".join("%s=%s" % (key, observed[key]) for key in PIN_KEYS) + "\n"


def write_pin(path, observed):
    text = render_pin(observed)
    pathlib.Path(path).write_text(text, encoding="utf-8")
    for line in text.splitlines():
        print(line)


def _rewrite(text, old, new):
    check(old in text, "control setup: %r is absent from the pin" % old)
    return text.replace(old, new, 1)


def _require_rejection(work, text, observed, token, label):
    """Stage a modified pin copy and require the named refusal."""
    path = pathlib.Path(work) / ("pin-control-%s.txt" % label)
    path.write_text(text, encoding="utf-8")
    try:
        evaluate(path.read_text(encoding="utf-8"), observed)
    except ContractError as error:
        check(str(error).startswith(token),
              "control %s was rejected for the wrong reason: %s"
              % (label, error))
    else:
        raise ContractError("control %s was not rejected" % label)
    print("control ok: %s" % label)


def run_controls(work, pin_text, observed, helper, fixture, data):
    state_hex = observed["state_sha256"]
    state_changed = state_hex[:-1] + ("0" if state_hex[-1] != "0" else "1")
    _require_rejection(
        work,
        _rewrite(pin_text, "state_sha256=%s" % state_hex,
                 "state_sha256=%s" % state_changed),
        observed, "pin-mismatch: state_sha256", "state_sha256")

    trajectory_hex = observed["trajectory_sha256"]
    trajectory_changed = (trajectory_hex[:-1]
                          + ("0" if trajectory_hex[-1] != "0" else "1"))
    _require_rejection(
        work,
        _rewrite(pin_text, "trajectory_sha256=%s" % trajectory_hex,
                 "trajectory_sha256=%s" % trajectory_changed),
        observed, "pin-mismatch: trajectory_sha256", "trajectory_sha256")

    revision = observed["behaviour_revision"]
    _require_rejection(
        work,
        _rewrite(pin_text, "behaviour_revision=%d" % revision,
                 "behaviour_revision=%d" % (revision + 1)),
        observed, "pin-mismatch: behaviour_revision", "behaviour_revision")

    size = observed["total_size"]
    _require_rejection(
        work,
        _rewrite(pin_text, "total_size=%d" % size, "total_size=%d" % (size + 1)),
        observed, "pin-mismatch: total_size", "total_size")

    removed = "\n".join(
        line for line in pin_text.splitlines()
        if not line.startswith("trajectory_sha256=")) + "\n"
    _require_rejection(work, removed, observed,
                       "pin-format: missing key trajectory_sha256",
                       "missing-key")

    # Update guard: a digest move without a behaviour bump must be refused unless
    # --reason acknowledges it, and a refused update must leave the pin untouched.
    update_text = _rewrite(pin_text, "state_sha256=%s" % state_hex,
                           "state_sha256=%s" % state_changed)
    update_path = pathlib.Path(work) / "pin-update-guard.txt"
    update_path.write_text(update_text, encoding="utf-8")
    try:
        repin(update_path, observed, None)
    except ContractError as error:
        check(str(error).startswith("update-refused:"),
              "control update-guard was rejected for the wrong reason: %s" % error)
    else:
        raise ContractError("control update-guard was not rejected")
    check(update_path.read_text(encoding="utf-8") == update_text,
          "control update-guard left the pin unchanged")
    print("control ok: update-guard")

    # Acknowledged re-pin: --reason lets the same digest move through, proving the
    # guard gates the acknowledgement rather than blocking every re-pin.
    acknowledged = pathlib.Path(work) / "pin-update-ack.txt"
    acknowledged.write_text(update_text, encoding="utf-8")
    repin(acknowledged, observed, "control: acknowledged re-pin")
    check(acknowledged.read_text(encoding="utf-8") == render_pin(observed),
          "control update-acknowledged wrote the freshly observed pin")
    print("control ok: update-acknowledged")

    # A real rechecksummed body mutation must still move the historical byte pin.
    mutated = bytearray(data)
    mutated[64] ^= 1
    mutated[32:36] = (zlib.crc32(mutated[:32] + mutated[36:]) & 0xffffffff).to_bytes(4, "little")
    validate_crc(mutated)
    changed = dict(observed)
    changed["state_sha256"] = hashlib.sha256(api12_projection(mutated)).hexdigest()
    try:
        evaluate(pin_text, changed)
    except ContractError as error:
        check(str(error).startswith("pin-mismatch: state_sha256"),
              "control rechecksummed-body was rejected for the wrong reason: %s" % error)
    else:
        raise ContractError("control rechecksummed-body was not rejected")
    print("control ok: rechecksummed-body")

    # Real-input control: a second emit one field later must move both digests,
    # proving the pin is sensitive to a changed trajectory, not only to a
    # corrupted pin file.
    shifted_data, shifted_fields = emit(
        helper, fixture, SAVE_TICK + FIELD_TICKS, pathlib.Path(work) / "shifted.bin")
    shifted = observe(fixture, shifted_data, shifted_fields)
    check(shifted["state_sha256"] != observed["state_sha256"],
          "control invalid: a changed tick left state_sha256 identical")
    check(shifted["trajectory_sha256"] != observed["trajectory_sha256"],
          "control invalid: a changed tick left trajectory_sha256 identical")
    print("control ok: changed-tick")


def repin(pin, observed, reason):
    """Write the pin, refusing an un-bumped digest move unless acknowledged.

    The committed pin is the baseline. When it already exists and either digest
    moves while ``behaviour_revision`` is unchanged, the caller must pass
    ``--reason``: a routine lane can then never silently re-pin a behaviour
    change that forgot its bump. A first pin (no committed file) has no baseline
    and is written without an acknowledgement.
    """
    if pin.is_file():
        committed = parse_pin_text(pin.read_text(encoding="utf-8"))
        moved = (committed["state_sha256"] != observed["state_sha256"] or
                 committed["trajectory_sha256"] != observed["trajectory_sha256"])
        bumped = (int(committed["behaviour_revision"])
                  != observed["behaviour_revision"])
        if moved and not bumped and not reason:
            raise ContractError(
                "update-refused: state_sha256 or trajectory_sha256 moved but "
                "behaviour_revision is still %s; bump GW_STATE_BEHAVIOUR_REVISION "
                "or pass --reason" % observed["behaviour_revision"])
    write_pin(pin, observed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", default=DEFAULT_HELPER,
                        help="state_replay_process helper (default: %(default)s)")
    parser.add_argument("--fixture", default=DEFAULT_FIXTURE,
                        help="golden fixture (default: %(default)s)")
    parser.add_argument("--pin", default=DEFAULT_PIN,
                        help="golden pin file (default: %(default)s)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true",
                      help="check the committed pin plus the controls")
    mode.add_argument("--update", action="store_true",
                      help="re-pin deliberately. A re-pin that moves a digest "
                           "without moving behaviour_revision requires --reason, "
                           "so an un-bumped re-pin cannot happen by accident")
    parser.add_argument("--reason", default=None,
                        help="why an --update moves a digest without bumping "
                             "behaviour_revision (required for such a re-pin)")
    args = parser.parse_args(argv)

    helper = resolve(args.helper, ROOT)
    fixture = resolve(args.fixture, ROOT)
    pin = resolve(args.pin, ROOT)

    try:
        with tempfile.TemporaryDirectory(
                prefix="genewhip-state-golden-") as directory:
            work = pathlib.Path(directory)
            data, fields = emit(helper, fixture, SAVE_TICK, work / "state.bin")
            observed = observe(fixture, data, fields)
            if args.update:
                repin(pin, observed, args.reason)
                print("PASS: state_golden_contract (re-pinned)")
                return 0
            pin_text = pin.read_text(encoding="utf-8")
            evaluate(pin_text, observed)
            run_controls(work, pin_text, observed, helper, fixture, data)
        print("PASS: state_golden_contract (tick %d, %d fields, %d bytes)"
              % (observed["tick"], observed["fields"],
                 observed["total_size"]))
        return 0
    except ContractError as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: unexpected: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
