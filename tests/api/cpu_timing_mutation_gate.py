#!/usr/bin/env python3
"""Prove the independent exact-total contract is falsifiable with a temp-tree gate.

Copies the build-relevant tracked and untracked files into
build/phase27-mutation/tree, configures once with GENEWHIP_TEST_HOOKS=ON and
BUILD_TESTING=ON, and requires the pristine cpu_timing_contract to pass. It then
applies exactly one textual mutation at a time to the copy's
tests/api/cpu_timing_contract.c, requires the mutated tree to still build, and
requires the contract to fail naming the mutated row:

  M1 removed row        delete the first single-line table row
  M2 wrong total        add two clocks to that same row's literal

Both targets are parsed from the contract's first single-line row at run time,
so a later downgrade that removes any particular form cannot leave a control
aimed at an absent row. A mutation whose needle does not occur exactly once, or
whose trailing literal is not a plain integer, is a named gate error, never a
silent skip. Nothing under the repository's tests/ is touched: the temp tree is
copied, mutated and removed on exit even on failure.
"""
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
DEST = REPO / "build" / "phase27-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
CONTRACT = pathlib.Path("tests") / "api" / "cpu_timing_contract.c"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
TARGET = "cpu_timing_contract"
SUCCESS = "cpu_timing_mutation_gate: PASS (2 controls proven)"

# A row is one single-line table entry: name, family, shape, opcode, clocks.
ROW = re.compile(r'^\s*\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,[^,]+,\s*0x[0-9A-Fa-f]+u\s*,\s*(\d+)\s*\},?\s*$',
                 re.MULTILINE)
TRAILING_LITERAL = re.compile(r'(\d+)(\s*\},?\s*)$')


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
    source = TREE / CONTRACT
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


def first_row(source):
    match = ROW.search(source)
    require(match is not None,
            "no single-line exact row found in %s; the gate has no target" % CONTRACT)
    name = match.group(1)
    clocks = int(match.group(3))
    return name, clocks, match.group(0)


def m1_removed_row(name, line):
    def apply(pristine):
        return replace_once(pristine, line, "", "M1 removed row %s" % name)
    return apply


def m2_wrong_total(name, clocks, line):
    def apply(pristine):
        literal = TRAILING_LITERAL.search(line)
        require(literal is not None and int(literal.group(1)) == clocks,
                "M2 wrong total %s: trailing literal is not a plain integer: %r"
                % (name, line))
        mutated_line = line[:literal.start()] + str(clocks + 2) + literal.group(2)
        return replace_once(pristine, line, mutated_line,
                            "M2 wrong total %s" % name)
    return apply


def main():
    repo_source = (REPO / CONTRACT).read_bytes()
    contract_source = (REPO / CONTRACT).read_text()
    name, clocks, line = first_row(contract_source)

    copy_tree()
    configure()
    build(clean_first=False)
    baseline = contract_exit()
    require(baseline.returncode == 0,
            "pristine temp tree failed %s: %s%s"
            % (TARGET, baseline.stdout, baseline.stderr))

    pristine = (TREE / CONTRACT).read_text()
    mutate(pristine, "M1 removed row %s" % name, m1_removed_row(name, line), name)
    mutate(pristine, "M2 wrong total %s" % name,
           m2_wrong_total(name, clocks, line), name)

    require((REPO / CONTRACT).read_bytes() == repo_source,
            "the repository's %s changed; the gate must only touch the copy" % CONTRACT)
    print(SUCCESS)
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except (OSError, ValueError, GateError, subprocess.SubprocessError) as error:
        print("cpu_timing_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
