#!/bin/bash
# SPDX-License-Identifier: MIT
# Build the authored Sega mapper fixture through the pinned m68k assembler.
# `--verify-reproducible` performs two clean assemblies, checks every header,
# vector, page-marker, oracle and scenario field, compares the two builds
# byte-for-byte, and only then writes the committed mapper.bin and evidence
# record. `--check` performs the same clean builds and validation in a temporary
# directory but never writes: it fails if the committed mapper.bin or evidence
# record has drifted from the clean build.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
FIXTURE="$ROOT/fixtures/sega-mapper-v1"
LOCK="$FIXTURE/toolchain.lock"
PINNED_LOCK="$ROOT/fixtures/independent-game-v2/toolchain.lock"
SOURCE="$FIXTURE/src/mapper.s"
NOTICES="$FIXTURE/NOTICES.md"
ORACLE="$FIXTURE/oracle.json"
SCENARIO="$FIXTURE/scenario.json"
OUTPUT="$FIXTURE/mapper.bin"
EVIDENCE="$ROOT/evidence/sega-mapper-v1.json"
EXTRACTOR="$ROOT/scripts/fixtures/original_rom.py"

blocked() { printf 'BLOCKED: %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
  --verify-reproducible) MODE=update ;;
  --check) MODE=check ;;
  *) printf 'BLOCKED: usage: %s --verify-reproducible|--check\n' "$0" >&2; exit 2 ;;
esac

[ -f "$SOURCE" ] || blocked 'authored mapper source is missing'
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
  || blocked 'sega-mapper assembler identity differs from the pinned successor lock'
[ "$(shasum -a 256 "$AS" | awk '{print $1}')" = "$EXPECTED" ] \
  || blocked 'assembler identity differs from the sega-mapper toolchain lock'

TMP=$(mktemp -d "${TMPDIR:-/tmp}/genewhip-sega-mapper-v1.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

# Two clean assemblies in separate directories. original_rom.py rejects a
# non-ELF32 big-endian m68k object, more than one .text section, unresolved text
# relocations and a .text image larger than the requested size.
for n in one two; do
  mkdir "$TMP/$n"
  (cd "$TMP/$n" && "$AS" -o mapper.o "$SOURCE")
  python3 -I "$EXTRACTOR" extract "$TMP/$n/mapper.o" "$TMP/$n/mapper.bin" 0x100000
done

python3 -I - "$TMP/one/mapper.bin" "$TMP/two/mapper.bin" "$ORACLE" "$SCENARIO" <<'PY'
import hashlib, json, pathlib, struct, sys

one_path, two_path, oracle_path, scenario_path = map(pathlib.Path, sys.argv[1:])
one, two = (path.read_bytes() for path in (one_path, two_path))
if hashlib.sha256(one).digest() != hashlib.sha256(two).digest():
    raise SystemExit("BLOCKED: clean ROM builds differ")
if len(one) != 0x100000:
    raise SystemExit(f"BLOCKED: fixture ROM is not exactly 1 MiB ({len(one)} bytes)")

sp, pc = struct.unpack_from(">II", one)
if not 0x00ff0000 <= sp <= 0x01000000:
    raise SystemExit("BLOCKED: initial stack is outside work RAM")
if pc < 0x200 or pc >= len(one) or pc & 1:
    raise SystemExit("BLOCKED: reset vector is invalid")
if one[0x100:0x108] != b"SEGA SSF":
    raise SystemExit("BLOCKED: SEGA SSF mapper marker missing at 0x100")
if struct.unpack_from(">I", one, 0x1a0)[0] != 0 or struct.unpack_from(">I", one, 0x1a4)[0] != 0x003fffff:
    raise SystemExit("BLOCKED: ROM header bounds mismatch")
if struct.unpack_from(">I", one, 0x1a8)[0] != 0x00ff0000 or struct.unpack_from(">I", one, 0x1ac)[0] != 0x00ffffff:
    raise SystemExit("BLOCKED: work RAM header fields mismatch")
if one[0x1b0:0x1bc] != b" " * 12:
    raise SystemExit("BLOCKED: extra-memory header is not twelve spaces")
if one[0x1f0:0x1f3] != b"JUE":
    raise SystemExit("BLOCKED: expected JUE region declaration missing")

if struct.unpack_from(">H", one, 0x000400)[0] != 0x06ec:
    raise SystemExit("BLOCKED: page-0 marker at 0x000400 is wrong")
if struct.unpack_from(">H", one, 0x080400)[0] != 0x0224:
    raise SystemExit("BLOCKED: page-1 marker at 0x080400 is wrong")

expected_pages = {
    "0": {"marker_word": "0x06ec", "cram_entry0": "0x06ec", "ram_marker": 0},
    "1": {"marker_word": "0x0224", "cram_entry0": "0x0224", "ram_marker": 1},
}
oracle = json.loads(oracle_path.read_text())
if oracle.get("schema") != "genewhip-sega-mapper-oracle-v1" or oracle.get("oracle_id") != "authored-mapper-page-table-v1":
    raise SystemExit("BLOCKED: oracle is not the authored mapper page table")
if oracle.get("pages") != expected_pages:
    raise SystemExit("BLOCKED: oracle page table differs from the authored markers")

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
if scenario.get("scenario_id") != "sega-mapper-page-alternation-v1":
    raise SystemExit("BLOCKED: scenario id is not the authored mapper scenario")
if scenario.get("fixture_id") != "genewhip-sega-mapper-v1" or scenario.get("mapper_profile") != "sega-512k-8bank":
    raise SystemExit("BLOCKED: scenario fixture or mapper profile is wrong")
runs = scenario.get("runs")
if not isinstance(runs, list) or [run.get("id") for run in runs] != ["page-0", "page-1"]:
    raise SystemExit("BLOCKED: scenario must record the page-0 and page-1 runs")
if [run.get("field") for run in runs] != [3, 11]:
    raise SystemExit("BLOCKED: scenario field observations are not 3 and 11")
if [run.get("expect_cram_entry0") for run in runs] != ["0x06ec", "0x0224"]:
    raise SystemExit("BLOCKED: scenario CRAM colors do not match the authored markers")
if [run.get("expect_ram_marker") for run in runs] != [0, 1]:
    raise SystemExit("BLOCKED: scenario RAM markers are not 0 and 1")
controls = scenario.get("controls")
if not isinstance(controls, list) or {control.get("id") for control in controls} != {
        "wrong-bank", "no-bank-write", "mapper-off", "page-out-of-range"}:
    raise SystemExit("BLOCKED: scenario must record the four negative controls")
for control in controls:
    if not isinstance(control.get("expect_failure"), str) or not control["expect_failure"]:
        raise SystemExit("BLOCKED: every control needs an explicit expected failure direction")
print("PASS: two clean builds match; 1 MiB structure, vectors, header, page markers, oracle and scenario valid")
PY

if [ "$MODE" = check ]; then
  # Hermetic admission check: compare the clean build against the committed
  # artifacts without replacing them. Drift is a failure, never a silent repair.
  [ -f "$OUTPUT" ] || blocked 'committed mapper.bin is missing; run build.sh --verify-reproducible manually'
  [ -f "$EVIDENCE" ] || blocked 'committed evidence record is missing; run build.sh --verify-reproducible manually'
  cmp -s "$TMP/one/mapper.bin" "$OUTPUT" \
    || blocked 'committed mapper.bin differs from a clean build; run build.sh --verify-reproducible manually'
  python3 -I - "$SOURCE" "$FIXTURE/build.sh" "$NOTICES" "$LOCK" "$AS" "$TMP/one/mapper.bin" "$EVIDENCE" <<'PY'
import hashlib, json, pathlib, sys

source, build, notices, lock, assembler, rom, evidence = map(pathlib.Path, sys.argv[1:])
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
expected = {
    "schema": "genewhip-sega-mapper-evidence-v1",
    "fixture_id": "genewhip-sega-mapper-v1",
    "rights": "pass: original authored source, repository MIT, no assets",
    "source_sha256": digest(source),
    "build_script_sha256": digest(build),
    "notice_sha256": digest(notices),
    "toolchain_lock_sha256": digest(lock),
    "assembler_sha256": digest(assembler),
    "rom_sha256": digest(rom),
    "rom_bytes": rom.stat().st_size,
    "clean_builds": "pass: two independent clean assemblies are byte-identical",
    "disposition": "admitted",
}
committed = json.loads(evidence.read_text())
drift = sorted(key for key in expected if committed.get(key) != expected[key])
if drift:
    raise SystemExit("BLOCKED: committed evidence drifted from a clean build: " + ", ".join(drift))
print("PASS: committed mapper.bin and evidence match two clean builds")
PY
else
  cp "$TMP/one/mapper.bin" "$OUTPUT"
  [ "$(shasum -a 256 "$OUTPUT" | awk '{print $1}')" = "$(shasum -a 256 "$TMP/one/mapper.bin" | awk '{print $1}')" ] \
    || blocked 'canonical ROM changed during write'

  mkdir -p "$(dirname "$EVIDENCE")"
  python3 -I - "$SOURCE" "$FIXTURE/build.sh" "$NOTICES" "$LOCK" "$AS" "$OUTPUT" "$EVIDENCE" <<'PY'
import hashlib, json, pathlib, sys

source, build, notices, lock, assembler, rom, evidence = map(pathlib.Path, sys.argv[1:])
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
record = {
    "schema": "genewhip-sega-mapper-evidence-v1",
    "fixture_id": "genewhip-sega-mapper-v1",
    "rights": "pass: original authored source, repository MIT, no assets",
    "source_sha256": digest(source),
    "build_script_sha256": digest(build),
    "notice_sha256": digest(notices),
    "toolchain_lock_sha256": digest(lock),
    "assembler_sha256": digest(assembler),
    "rom_sha256": digest(rom),
    "rom_bytes": rom.stat().st_size,
    "clean_builds": "pass: two independent clean assemblies are byte-identical",
    "disposition": "admitted",
}
evidence.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
PY
fi
