#!/usr/bin/env python3
"""Prove each Phase 25 memory/RMW intercept with a temp-tree mutation gate.

Copies the build-relevant tracked and untracked files into
build/phase25-mutation/tree, configures once with GENEWHIP_TEST_HOOKS=ON and
BUILD_TESTING=ON, and requires the pristine cpu_memory_rmw_contract to pass.
It then applies exactly one textual mutation at a time to the copy's
src/cpu68000.c, requires the mutated tree to still build, and requires the
contract to fail naming that mutation's family:

  M1 Scc memory dispatch     (op & 0xf0c0u) == 0x50c0u      -> a never-true mask
  M2 TAS dispatch            (op & 0xffc0u) == 0x4ac0u      -> a never-true mask
  M3 ADDX memory dispatch    (op & 0xf130u) == 0xd100u      -> a never-true mask
  M4 SUBX memory dispatch    (op & 0xf130u) == 0x9100u      -> a never-true mask
  M5 CMPM dispatch           (op & 0xf138u) == 0xb108u      -> a never-true mask
  M6 MOVEP dispatch          the combined word/long pair    -> a never-true mask
  M7 ABCD memory dispatch    (op & 0xf1f8u) == 0xc108u      -> a never-true mask
  M8 SBCD memory dispatch    (op & 0xf1f8u) == 0x8108u      -> a never-true mask
  M9 Scc write-only order    insert a write before ea_rmw
  M10 LINK/UNLK A7 rejection restore `if (reg == 7u)` in execute_frame

Every mutation must match exactly once; a silent miss is a named failure. The
mutated build always starts clean (--clean-first) so a same-timestamp
incremental rebuild cannot keep the unmutated object (the hazard fixed in
baseline_mutation_contract.py). Nothing under the repository's src/ is touched:
the temp tree is copied, mutated and removed on exit even on failure.
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
DEST = REPO / "build" / "phase25-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
TARGET = "cpu_memory_rmw_contract"
SUCCESS = "cpu_memory_rmw_mutation_gate: PASS (10 intercept mutations proven)"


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
                "-R", "^" + TARGET + "$", "--output-on-failure"], TREE)


def replace_once(pristine, needle, replacement, label):
    count = pristine.count(needle)
    require(count == 1, "%s: mutation target occurs %d times, not once: %r"
            % (label, count, needle))
    mutated = pristine.replace(needle, replacement)
    require(mutated != pristine, label + ": mutation produced no change")
    return mutated


def mutate(pristine, label, mutate_text, expectation):
    source = TREE / "src" / "cpu68000.c"
    source.write_text(pristine)
    mutated = mutate_text(pristine)
    source.write_text(mutated)
    build(clean_first=True)  # must compile: the contract must be what fails
    result = contract_exit()
    output = result.stdout + result.stderr
    require(result.returncode != 0,
            "%s: mutated tree passed %s; the control proves nothing\n%s"
            % (label, TARGET, output))
    require(expectation in output,
            "%s: mutated failure did not name %r: %s"
            % (label, expectation, output))
    source.write_text(pristine)


def m1_scc_mem(pristine):
    return replace_once(pristine, "(op & 0xf0c0u) == 0x50c0u",
                        "(op & 0xf0c0u) == 0xffffu", "M1 Scc.mem")


def m2_tas(pristine):
    return replace_once(pristine, "(op & 0xffc0u) == 0x4ac0u",
                        "(op & 0xffc0u) == 0xffffu", "M2 TAS")


def m3_addx_mem(pristine):
    return replace_once(pristine, "(op & 0xf130u) == 0xd100u",
                        "(op & 0xf130u) == 0xffffu", "M3 ADDX.mem")


def m4_subx_mem(pristine):
    return replace_once(pristine, "(op & 0xf130u) == 0x9100u",
                        "(op & 0xf130u) == 0xffffu", "M4 SUBX.mem")


def m5_cmpm(pristine):
    return replace_once(pristine, "(op & 0xf138u) == 0xb108u",
                        "(op & 0xf138u) == 0xffffu", "M5 CMPM")


def m6_movep(pristine):
    return replace_once(
        pristine,
        "(op & 0xf178u) == 0x0108u || (op & 0xf178u) == 0x0148u",
        "(op & 0xf178u) == 0xffffu", "M6 MOVEP")


def m7_abcd_mem(pristine):
    return replace_once(pristine, "(op & 0xf1f8u) == 0xc108u",
                        "(op & 0xf1f8u) == 0xffffu", "M7 ABCD.mem")


def m8_sbcd_mem(pristine):
    return replace_once(pristine, "(op & 0xf1f8u) == 0x8108u",
                        "(op & 0xf1f8u) == 0xffffu", "M8 SBCD.mem")


def m9_scc_write(pristine):
    return replace_once(
        pristine,
        "if (!ea_rmw(m, &ea, 1, scc_compute, &ctx)) return 0;",
        "if (!ea_write(m, &ea, 1, 0u)) return 0;\n"
        "    if (!ea_rmw(m, &ea, 1, scc_compute, &ctx)) return 0;",
        "M9 Scc write-only")


def m10_link_a7_rejection(pristine):
    return replace_once(
        pristine,
        "unsigned reg = op & 7u;\n    uint32_t value, saved;",
        "unsigned reg = op & 7u;\n    uint32_t value, saved;\n"
        "    if (reg == 7u) return unsupported_instruction(m);",
        "M10 LINK/UNLK A7 rejection restored")


MUTATIONS = (
    ("M1 Scc.mem dispatch removed", m1_scc_mem, "Scc"),
    ("M2 TAS dispatch removed", m2_tas, "TAS"),
    ("M3 ADDX.mem dispatch removed", m3_addx_mem, "ADDX"),
    ("M4 SUBX.mem dispatch removed", m4_subx_mem, "SUBX"),
    ("M5 CMPM dispatch removed", m5_cmpm, "CMPM"),
    ("M6 MOVEP dispatch removed", m6_movep, "MOVEP"),
    ("M7 ABCD.mem dispatch removed", m7_abcd_mem, "ABCD"),
    ("M8 SBCD.mem dispatch removed", m8_sbcd_mem, "SBCD"),
    ("M9 Scc write-only order", m9_scc_write, "Scc"),
    ("M10 LINK/UNLK A7 rejection restored", m10_link_a7_rejection, "LINK A7"),
)


def main():
    repo_source = (REPO / "src" / "cpu68000.c").read_bytes()
    copy_tree()
    configure()
    build(clean_first=False)
    baseline = contract_exit()
    require(baseline.returncode == 0,
            "pristine temp tree failed %s: %s%s"
            % (TARGET, baseline.stdout, baseline.stderr))

    pristine = (TREE / "src" / "cpu68000.c").read_text()
    for label, mutator, expectation in MUTATIONS:
        mutate(pristine, label, mutator, expectation)

    require((REPO / "src" / "cpu68000.c").read_bytes() == repo_source,
            "the repository's src/cpu68000.c changed; the gate must only touch the copy")
    print(SUCCESS)
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except (OSError, ValueError, GateError, subprocess.SubprocessError) as error:
        print("cpu_memory_rmw_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
