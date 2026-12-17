#!/usr/bin/env python3
"""Prove each Phase 23 dispatch intercept with a temp-tree mutation gate.

Copies the build-relevant tracked and untracked files into
build/phase23-mutation/tree, configures once with GENEWHIP_TEST_HOOKS=ON and
BUILD_TESTING=ON, and requires the pristine cpu_register_families_contract to
pass. It then applies exactly one textual mutation at a time to the copy's
src/cpu68000.c, requires the mutated tree to still build, and requires the
contract to fail naming that mutation's family:

  M1 NEGX dispatch     (op & 0xff00u) == 0x4000u  -> a never-true mask
  M2 NBCD dispatch     (op & 0xffc0u) == 0x4800u  -> a never-true mask
  M3 ABCD.reg dispatch (op & 0xf1f8u) == 0xc100u  -> a never-true mask
  M4 SBCD.reg dispatch (op & 0xf1f8u) == 0x8100u  -> a never-true mask
  M5 EXG dispatch      the three-mask expression   -> a never-true mask
  M6 DIVS dispatch     (op & 0xf1c0u) == 0x81c0u  -> a never-true mask
  M7 ROX register      insert `if (type == 2) return unsupported_instruction(m);`
  M8 ROX memory        reject type==2 in the memory shift guard
  M9 RTR dispatch      op == 0x4e77u             -> op == 0x4e78u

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
DEST = REPO / "build" / "phase23-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
SUCCESS = "cpu_family_mutation_gate: PASS (9 intercept mutations proven)"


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
               "--target", "cpu_register_families_contract", "--parallel", "2"]
    if clean_first:
        command.append("--clean-first")
    result = run(command, TREE)
    require(result.returncode == 0,
            "temp build failed: " + result.stdout + result.stderr)


def contract_exit():
    return run([shutil.which("ctest") or "ctest", "--test-dir", str(BUILD),
                "-R", "^cpu_register_families_contract$", "--output-on-failure"],
               TREE)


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
            "%s: mutated tree passed cpu_register_families_contract; the control "
            "proves nothing\n%s" % (label, output))
    require(expectation in output,
            "%s: mutated failure did not name %r: %s"
            % (label, expectation, output))
    source.write_text(pristine)


def m1_negx(pristine):
    return replace_once(pristine, "(op & 0xff00u) == 0x4000u",
                        "(op & 0xff00u) == 0xffffu", "M1 NEGX")


def m2_nbcd(pristine):
    return replace_once(pristine, "(op & 0xffc0u) == 0x4800u",
                        "(op & 0xffc0u) == 0xffffu", "M2 NBCD")


def m3_abcd(pristine):
    return replace_once(pristine, "(op & 0xf1f8u) == 0xc100u",
                        "(op & 0xf1f8u) == 0xffffu", "M3 ABCD")


def m4_sbcd(pristine):
    return replace_once(pristine, "(op & 0xf1f8u) == 0x8100u",
                        "(op & 0xf1f8u) == 0xffffu", "M4 SBCD")


EXG_EXPRESSION = ("(op & 0xf1f8u) == 0xc140u || (op & 0xf1f8u) == 0xc148u ||\n"
                  "               (op & 0xf1f8u) == 0xc188u")


def m5_exg(pristine):
    return replace_once(pristine, EXG_EXPRESSION,
                        "(op & 0xf1f8u) == 0xffffu", "M5 EXG")


def m6_divs(pristine):
    return replace_once(pristine, "(op & 0xf1c0u) == 0x81c0u",
                        "(op & 0xf1c0u) == 0xffffu", "M6 DIVS")


def m7_rox_register(pristine):
    return replace_once(pristine, "type = (op >> 3) & 3u;",
                        "type = (op >> 3) & 3u;\n"
                        "        if (type == 2) return unsupported_instruction(m);",
                        "M7 ROX register")


def m8_rox_memory(pristine):
    return replace_once(
        pristine,
        "if ((op & 0x0800u) || !ea_legal(mode, reg, EA_MEM_ALT))",
        "if ((op & 0x0800u) || ((op >> 9) & 3u) == 2u || "
        "!ea_legal(mode, reg, EA_MEM_ALT))",
        "M8 ROX memory")


def m9_rtr(pristine):
    return replace_once(pristine, "op == 0x4e77u", "op == 0x4e78u", "M9 RTR")


MUTATIONS = (
    ("M1 NEGX dispatch removed", m1_negx, "NEGX"),
    ("M2 NBCD dispatch removed", m2_nbcd, "NBCD"),
    ("M3 ABCD.reg dispatch removed", m3_abcd, "ABCD"),
    ("M4 SBCD.reg dispatch removed", m4_sbcd, "SBCD"),
    ("M5 EXG dispatch removed", m5_exg, "EXG"),
    ("M6 DIVS dispatch removed", m6_divs, "DIVS"),
    ("M7 ROX register rejected", m7_rox_register, "ROX"),
    ("M8 ROX memory rejected", m8_rox_memory, "ROX"),
    ("M9 RTR dispatch removed", m9_rtr, "RTR"),
)


def main():
    repo_source = (REPO / "src" / "cpu68000.c").read_bytes()
    copy_tree()
    configure()
    build(clean_first=False)
    baseline = contract_exit()
    require(baseline.returncode == 0,
            "pristine temp tree failed cpu_register_families_contract: "
            + baseline.stdout + baseline.stderr)

    pristine = (TREE / "src" / "cpu68000.c").read_text()
    for label, mutator, expectation in MUTATIONS:
        mutate(pristine, label, mutator, expectation)

    require((REPO / "src" / "cpu68000.c").read_bytes() == repo_source,
            "the repository's src/cpu68000.c changed; the gate must only touch the copy")
    print(SUCCESS)
    print("cpu_family_mutation_gate: %d mutations proven" % len(MUTATIONS))
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except (OSError, ValueError, GateError, subprocess.SubprocessError) as error:
        print("cpu_family_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
