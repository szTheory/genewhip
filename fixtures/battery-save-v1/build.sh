#!/bin/bash
# SPDX-License-Identifier: MIT
# Build the authored battery-save fixture through the pinned m68k assembler.
# `--verify-reproducible` performs two clean assemblies, checks every header,
# vector and extra-memory field, then updates the committed save.bin and
# evidence record. `--check` performs the same clean builds and validation in a
# temporary directory but never writes: it fails if the committed save.bin or
# evidence record has drifted from the clean build.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
FIXTURE="$ROOT/fixtures/battery-save-v1"
LOCK="$FIXTURE/toolchain.lock"
PINNED_LOCK="$ROOT/fixtures/independent-game-v2/toolchain.lock"
SOURCE="$FIXTURE/src/save.s"
NOTICES="$FIXTURE/NOTICES.md"
ORACLE="$FIXTURE/oracle.json"
SCENARIO="$FIXTURE/scenario.json"
OUTPUT="$FIXTURE/save.bin"
EVIDENCE="$ROOT/evidence/battery-save-v1.json"
EXTRACTOR="$ROOT/scripts/fixtures/original_rom.py"

blocked() { printf 'BLOCKED: %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
  --verify-reproducible) MODE=update ;;
  --check) MODE=check ;;
  *) printf 'BLOCKED: usage: %s --verify-reproducible|--check\n' "$0" >&2; exit 2 ;;
esac

[ -f "$SOURCE" ] || blocked 'authored save source is missing'
[ -f "$LOCK" ] || blocked 'toolchain.lock is missing'
[ -f "$PINNED_LOCK" ] || blocked 'the pinned successor toolchain lock is missing'
[ -f "$NOTICES" ] || blocked 'NOTICES.md is missing'
[ -f "$ORACLE" ] || blocked 'oracle.json is missing'
[ -f "$SCENARIO" ] || blocked 'scenario.json is missing'

grep -q 'SPDX-License-Identifier: MIT' "$SOURCE" \
  || blocked 'authored source lacks the SPDX MIT header'
grep -q 'solely authored for Genewhip' "$NOTICES" \
  || blocked 'authorship notice missing'
grep -q 'repository MIT license' "$NOTICES" \
  || blocked 'repository MIT grant missing'
grep -qi 'no bundled assets' "$NOTICES" \
  || blocked 'no-assets notice missing'
grep -q 'Status: admitted' "$NOTICES" \
  || blocked 'admitted fixture notice missing'

AS=$(bash "$ROOT/scripts/fixtures/m68k-as.sh") || blocked 'pinned M68K assembler is unavailable'
[ -x "$AS" ] || blocked 'pinned M68K assembler path is not executable'
EXPECTED=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["assembler"]["executable"]["sha256"])' "$LOCK") \
  || blocked 'cannot read assembler.executable.sha256 from toolchain.lock'
PINNED=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["assembler"]["executable"]["sha256"])' "$PINNED_LOCK") \
  || blocked 'cannot read the pinned successor assembler identity'
[ "$EXPECTED" = "$PINNED" ] \
  || blocked 'battery-save assembler identity differs from the pinned successor lock'
[ "$(shasum -a 256 "$AS" | awk '{print $1}')" = "$EXPECTED" ] \
  || blocked 'assembler identity differs from the battery-save toolchain lock'

TMP=$(mktemp -d "${TMPDIR:-/tmp}/genewhip-battery-save-v1.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

# Two clean assemblies in separate directories. original_rom.py rejects a
# non-ELF32 big-endian m68k object, more than one .text section, unresolved text
# relocations and a .text image that is not exactly 16 KiB.
for n in one two; do
  mkdir "$TMP/$n"
  (cd "$TMP/$n" && "$AS" -o save.o "$SOURCE")
  python3 -I "$EXTRACTOR" extract "$TMP/$n/save.o" "$TMP/$n/save.bin" 0x4000
done

python3 -I - "$TMP/one/save.bin" "$TMP/two/save.bin" "$ORACLE" "$SCENARIO" <<'PY'
import hashlib, json, pathlib, struct, sys

one_path, two_path, oracle_path, scenario_path = map(pathlib.Path, sys.argv[1:])
one, two = (path.read_bytes() for path in (one_path, two_path))
if hashlib.sha256(one).digest() != hashlib.sha256(two).digest():
    raise SystemExit("BLOCKED: clean ROM builds differ")
if len(one) != 0x4000:
    raise SystemExit(f"BLOCKED: fixture ROM is not exactly 16 KiB ({len(one)} bytes)")

sp, pc = struct.unpack_from(">II", one)
if not 0x00ff0000 <= sp <= 0x01000000:
    raise SystemExit("BLOCKED: initial stack is outside work RAM")
if pc < 0x200 or pc >= len(one) or pc & 1:
    raise SystemExit("BLOCKED: reset vector is invalid")
if one[0x100:0x104] != b"SEGA":
    raise SystemExit("BLOCKED: console header signature missing")
if struct.unpack_from(">I", one, 0x1a0)[0] != 0 or struct.unpack_from(">I", one, 0x1a4)[0] != len(one) - 1:
    raise SystemExit("BLOCKED: ROM header bounds mismatch")
if struct.unpack_from(">I", one, 0x1a8)[0] != 0x00ff0000 or struct.unpack_from(">I", one, 0x1ac)[0] != 0x00ffffff:
    raise SystemExit("BLOCKED: work RAM header fields mismatch")
if one[0x1b0:0x1bc] != b"RA\xe0\x20\x00\x20\x00\x00\x00\x20\x1f\xff":
    raise SystemExit("BLOCKED: extra-memory header is not the exact RA/E0/20 profile")
if one[0x1f0:0x1f3] != b"JUE":
    raise SystemExit("BLOCKED: expected JUE region declaration missing")

expected_states = {
    "fresh": {"sram_word": 1, "ram_marker": 0, "cram_entry0": "0x000e"},
    "continued": {"sram_word": 2, "ram_marker": 1, "cram_entry0": "0x00e0"},
    "residue": {"sram_word": 3, "ram_marker": 2, "cram_entry0": "0x0e00"},
}
oracle = json.loads(oracle_path.read_text())
if oracle.get("oracle_id") != "authored-save-state-table-v1" or oracle.get("states") != expected_states:
    raise SystemExit("BLOCKED: oracle is not the authored per-state table")

def keys(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from keys(item)

for key in keys(oracle):
    lowered = str(key).casefold()
    if any(token in lowered for token in ("genewhip", "emulator", "capture", "runtime", "stdout")):
        raise SystemExit("BLOCKED: oracle field names a runtime-derived source")

scenario = json.loads(scenario_path.read_text())
if scenario.get("scenario_id") != "three-run-save-continuation-v1":
    raise SystemExit("BLOCKED: scenario id is not the authored continuation scenario")
runs = scenario.get("runs")
if not isinstance(runs, list) or [run.get("id") for run in runs] != ["process-a", "process-b", "process-c"]:
    raise SystemExit("BLOCKED: scenario must name process A, B and C")
if [run.get("expect_state") for run in runs] != ["fresh", "continued", "residue"]:
    raise SystemExit("BLOCKED: scenario progression is not fresh -> continued -> residue")
if [run.get("seed") for run in runs] != ["missing-save", "process-a-container", "process-b-container"]:
    raise SystemExit("BLOCKED: scenario does not chain each process from the previous container")
controls = scenario.get("controls")
if not isinstance(controls, list) or {control.get("id") for control in controls} != {
        "missing", "foreign", "truncated", "oversized"}:
    raise SystemExit("BLOCKED: scenario must record the four typed negative controls")
for control in controls:
    if control.get("expect_state") != "fresh":
        raise SystemExit("BLOCKED: every negative control must stay fresh")
    rejection = control.get("expect_rejection")
    if control["id"] == "missing":
        if rejection is not None:
            raise SystemExit("BLOCKED: a missing save must not be a typed rejection")
    elif not isinstance(rejection, str) or not rejection:
        raise SystemExit("BLOCKED: typed negative controls need an explicit rejection")
print("PASS: two clean builds match; 16 KiB structure, vectors, headers, save profile, oracle and scenario valid")
PY

if [ "$MODE" = check ]; then
  # Hermetic admission check: compare the clean build against the committed
  # artifacts without replacing them. Drift is a failure, never a silent repair.
  [ -f "$OUTPUT" ] || blocked 'committed save.bin is missing; run build.sh --verify-reproducible manually'
  [ -f "$EVIDENCE" ] || blocked 'committed evidence record is missing; run build.sh --verify-reproducible manually'
  cmp -s "$TMP/one/save.bin" "$OUTPUT" \
    || blocked 'committed save.bin differs from a clean build; run build.sh --verify-reproducible manually'
  python3 -I - "$SOURCE" "$FIXTURE/build.sh" "$NOTICES" "$LOCK" "$AS" "$TMP/one/save.bin" "$EVIDENCE" <<'PY'
import hashlib, json, pathlib, sys

source, build, notices, lock, assembler, rom, evidence = map(pathlib.Path, sys.argv[1:])
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
expected = {
    "schema": "genewhip-battery-save-evidence-v1",
    "fixture_id": "genewhip-battery-save-v1",
    "rights": "pass: original authored source, repository MIT, no assets",
    "source_sha256": digest(source),
    "build_script_sha256": digest(build),
    "notice_sha256": digest(notices),
    "toolchain_lock_sha256": digest(lock),
    "assembler_sha256": digest(assembler),
    "rom_sha256": digest(rom),
    "rom_bytes": rom.stat().st_size,
    "extra_memory_header_hex": "5241e0200020000000201fff",
    "clean_builds": "pass: two clean builds are byte-identical",
    "disposition": "admitted",
}
committed = json.loads(evidence.read_text())
drift = sorted(key for key in expected if committed.get(key) != expected[key])
if drift:
    raise SystemExit("BLOCKED: committed evidence drifted from a clean build: " + ", ".join(drift))
print("PASS: committed save.bin and evidence match two clean builds")
PY
else
  cp "$TMP/one/save.bin" "$OUTPUT"
  [ "$(shasum -a 256 "$OUTPUT" | awk '{print $1}')" = "$(shasum -a 256 "$TMP/one/save.bin" | awk '{print $1}')" ] \
    || blocked 'canonical ROM changed during write'

  mkdir -p "$(dirname "$EVIDENCE")"
  python3 -I - "$SOURCE" "$FIXTURE/build.sh" "$NOTICES" "$LOCK" "$AS" "$OUTPUT" "$EVIDENCE" <<'PY'
import hashlib, json, pathlib, sys

source, build, notices, lock, assembler, rom, evidence = map(pathlib.Path, sys.argv[1:])
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
record = {
    "schema": "genewhip-battery-save-evidence-v1",
    "fixture_id": "genewhip-battery-save-v1",
    "rights": "pass: original authored source, repository MIT, no assets",
    "source_sha256": digest(source),
    "build_script_sha256": digest(build),
    "notice_sha256": digest(notices),
    "toolchain_lock_sha256": digest(lock),
    "assembler_sha256": digest(assembler),
    "rom_sha256": digest(rom),
    "rom_bytes": rom.stat().st_size,
    "extra_memory_header_hex": "5241e0200020000000201fff",
    "clean_builds": "pass: two clean builds are byte-identical",
    "disposition": "admitted",
}
evidence.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
PY
fi
