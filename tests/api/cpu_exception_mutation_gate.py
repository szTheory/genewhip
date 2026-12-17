#!/usr/bin/env python3
"""Prove each Phase 24 exception intercept with a temp-tree mutation gate.

Copies the build-relevant tracked and untracked files into
build/phase24-mutation/tree, configures once with GENEWHIP_TEST_HOOKS=ON and
BUILD_TESTING=ON, and requires the pristine cpu_exception_path_contract to
pass. It then applies exactly one textual mutation at a time to the copy's
src/cpu68000.c, requires the mutated tree to still build, and requires the
contract to fail naming that mutation's family:

  M1 CHK dispatch   (op & 0xf1c0u) == 0x4180u  -> a never-true mask
  M2 TRAPV dispatch op == 0x4e76u              -> op == 0x4e78u
  M3 RTE odd-PC guard `if (pc & 1u) {`         -> `if (0 && (pc & 1u)) {`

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
DEST = REPO / "build" / "phase24-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
TARGET = "cpu_exception_path_contract"
SUCCESS = "cpu_exception_mutation_gate: PASS (3 intercept mutations proven)"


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


def m1_chk(pristine):
    return replace_once(pristine, "(op & 0xf1c0u) == 0x4180u",
                        "(op & 0xf1c0u) == 0xffffu", "M1 CHK")


def m2_trapv(pristine):
    return replace_once(pristine, "op == 0x4e76u",
                        "op == 0x4e78u", "M2 TRAPV")


def m3_rte(pristine):
    return replace_once(pristine, "if (pc & 1u) {",
                        "if (0 && (pc & 1u)) {", "M3 RTE")


MUTATIONS = (
    ("M1 CHK dispatch removed", m1_chk, "CHK"),
    ("M2 TRAPV dispatch removed", m2_trapv, "TRAPV"),
    ("M3 RTE odd-PC guard removed", m3_rte, "RTE"),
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
        print("cpu_exception_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
