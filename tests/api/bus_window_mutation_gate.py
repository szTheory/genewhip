#!/usr/bin/env python3
"""Prove eight Phase 41 bus-window decisions with a temp-tree mutation gate.

Copies the build-relevant tracked and untracked files into
build/phase41-mutation/tree, configures once, and requires the pristine
bus_window_contract to pass. It then applies exactly one textual mutation to the
copy's source at a time, requires the mutated tree to still build, and requires
bus_window_contract to fail with a named first assertion:

  M1 serial-decode-removed: the byte serial read dispatch is deleted, so the
     serial read falls to the fail-closed access path and the io_window fixture
     stops before its first assertion.
  M2 txdata-read-value: the TxDATA reset value becomes 0x00, so the TxDATA read
     assertion fails.
  M3 z80-size-rejection: the Z80 RAM gate accepts size 1 only again, so the
     z80_ram_word fixture stops before its first assertion.
  M4 word-write-lsb: the Z80 word write stores the LSB, so the MSB-only
     assertion fails.
  M5 word-read-zero-extended: the Z80 word read zero-extends, so the duplicated
     byte assertion fails.
  M6 serial-write-latch: the serial write early return is deleted, so the write
     reaches the port-1 control latch and the untouched-latch assertion fails.
  M7 serial-range-broadened: the serial window's last address moves from
     0xA1001F to 0xA10021, so an odd address above the block stops failing
     closed and the out-of-window assertion fails.
  M8 z80-mask-truncated: the Z80 RAM address mask shrinks from 0x1FFF to
     0x0FFF, so 0xA03000 aliases 0xA00000 and the distinctness assertion fails.

Every mutation must match exactly once; a silent miss is a named failure. The
mutated build always starts clean so a same-timestamp incremental rebuild cannot
keep the unmutated object. Nothing under the repository's src/ is touched; only
the copied tree's source is written and the pristine copy is restored after each
mutation.
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
DEST = REPO / "build" / "phase41-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
TARGET = "bus_window_contract"
SUCCESS = "bus_window_mutation_gate: PASS (eight bus-window mutations proven)"

MUTATIONS = (
    ("M1 serial-decode-removed", pathlib.Path("src") / "bus.c",
     "    if (size == 1 && gw_io_serial_decodes(address)) return io_access(m, address, 0, value);",
     "",
     "io window reaches target"),
    ("M2 txdata-read-value", pathlib.Path("src") / "io.c",
     "#define IO_SERIAL_TXDATA_VALUE UINT32_C(0xff)",
     "#define IO_SERIAL_TXDATA_VALUE UINT32_C(0x00)",
     "TxDATA read value"),
    ("M3 z80-size-rejection", pathlib.Path("src") / "z80_bus.c",
     "    if ((size != 1 && size != 2) || (size == 2 && (address & 1u)) || address > UINT32_C(0x00a03fff)) goto unsupported;",
     "    if (size != 1 || address > UINT32_C(0x00a03fff)) goto unsupported;",
     "z80 ram reaches target"),
    ("M4 word-write-lsb", pathlib.Path("src") / "z80_bus.c",
     "z->ram[at] = (uint8_t)(*value >> 8);",
     "z->ram[at] = (uint8_t)*value;",
     "word write stores the MSB only"),
    ("M5 word-read-zero-extended", pathlib.Path("src") / "z80_bus.c",
     "*value = (uint32_t)byte | ((uint32_t)byte << 8);",
     "*value = (uint32_t)byte;",
     "word read duplicates the byte"),
    ("M6 serial-write-latch", pathlib.Path("src") / "io.c",
     "    if (gw_io_serial_decodes(address)) return;",
     "",
     "serial write does not touch the port control"),
    ("M7 serial-range-broadened", pathlib.Path("src") / "io.c",
     "#define IO_SERIAL_LAST UINT32_C(0xa1001f)",
     "#define IO_SERIAL_LAST UINT32_C(0xa10021)",
     "serial above window stays fail-closed"),
    ("M8 z80-mask-truncated", pathlib.Path("src") / "z80_bus.c",
     "uint16_t at=(uint16_t)(address & UINT32_C(0x1fff));",
     "uint16_t at=(uint16_t)(address & UINT32_C(0x0fff));",
     "upper RAM is distinct under the 8 KiB mask"),
)


class GateError(RuntimeError):
    pass


def run(command, cwd, timeout=900):
    return subprocess.run(command, cwd=str(cwd), capture_output=True, text=True,
                          timeout=timeout)


def require(condition, message):
    if not condition:
        raise GateError(message)


def copied_paths():
    result = run(["git", "-C", str(REPO), "ls-files", "--cached", "--others",
                  "--exclude-standard", "-z"], REPO)
    require(result.returncode == 0, "git ls-files failed: " + result.stderr)
    for name in result.stdout.split("\0"):
        if not name:
            continue
        if name.startswith(EXCLUDED_PREFIXES):
            continue
        source = REPO / name
        if source.is_file():
            yield name


def copy_tree():
    if DEST.exists():
        shutil.rmtree(DEST)
    TREE.mkdir(parents=True)
    count = 0
    for name in copied_paths():
        target = TREE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, target)
        count += 1
    require(count > 0, "copied no files into the temp tree")


def configure():
    result = run([shutil.which("cmake") or "cmake", "-S", str(TREE), "-B", str(BUILD),
                  "-G", "Unix Makefiles", "-DCMAKE_BUILD_TYPE=Release",
                  "-DGENEWHIP_TEST_HOOKS=ON", "-DBUILD_TESTING=ON",
                  "-DGENEWHIP_BUILD_TOOLS=OFF"], TREE)
    require(result.returncode == 0,
            "temp configure failed: " + result.stdout + result.stderr)


def build(clean_first):
    command = [shutil.which("cmake") or "cmake", "--build", str(BUILD),
               "--target", TARGET, "--parallel", "2"]
    if clean_first:
        command.append("--clean-first")
    result = run(command, TREE)
    require(result.returncode == 0,
            "temp build failed: " + result.stdout + result.stderr)


def contract_exit():
    return run([shutil.which("ctest") or "ctest", "--test-dir", str(BUILD),
                "-R", "^" + TARGET + "$", "--output-on-failure",
                "--no-tests=error"], TREE)


def mutate(pristine_by_source, label, source_path, old, new, expectation):
    source = TREE / source_path
    pristine = pristine_by_source[source_path]
    source.write_text(pristine)
    count = pristine.count(old)
    require(count == 1,
            "%s: mutation signature occurs %d times, not once" % (label, count))
    mutated = pristine.replace(old, new)
    require(mutated != pristine, label + ": mutation produced no change")
    source.write_text(mutated)
    build(clean_first=True)  # must compile: the contract must be what fails
    result = contract_exit()
    combined = result.stdout + result.stderr
    require(result.returncode != 0,
            "%s: mutated tree passed %s; the control proves nothing\n%s"
            % (label, TARGET, combined))
    require(expectation in combined,
            "%s: mutated failure did not name %r: %s"
            % (label, expectation, combined))
    source.write_text(pristine)


def main():
    copy_tree()
    configure()
    build(clean_first=False)
    baseline = contract_exit()
    require(baseline.returncode == 0,
            "pristine temp tree failed %s: " % TARGET
            + baseline.stdout + baseline.stderr)
    require("1/1 Test #" in baseline.stdout and "Passed" in baseline.stdout,
            "pristine temp tree did not run exactly one passing %s test: " % TARGET
            + baseline.stdout + baseline.stderr)

    pristine_by_source = {}
    for _, source_path, _, _, _ in MUTATIONS:
        if source_path not in pristine_by_source:
            pristine_by_source[source_path] = (TREE / source_path).read_text()
    for label, source_path, old, new, expectation in MUTATIONS:
        mutate(pristine_by_source, label, source_path, old, new, expectation)
    print(SUCCESS)
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except (OSError, ValueError, GateError, subprocess.SubprocessError) as error:
        print("bus_window_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
