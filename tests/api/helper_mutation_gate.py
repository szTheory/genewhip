#!/usr/bin/env python3
"""Prove two helper wirings with a temp-tree mutation gate.

Copies the build-relevant tracked and untracked files into
build/phase22-mutation/tree (so the not-yet-committed cpu_helpers.h and this
contract are included), configures once, and requires the pristine
cpu_helpers_contract to pass. It then applies exactly one textual mutation to
the copy's src/cpu68000.c at a time, requires the mutated tree to still build,
and requires cpu_helpers_contract to fail:

  M1 exception_unavailable-no-stop: the helper body becomes `return 0;`, so the
     DIVU-by-zero stop assertion fails.
  M2 ea_rmw-skip-write: `return ea_write(m, ea, size, result);` becomes
     `return 1;`, so the NEG.B (A0)+ memory assertion fails.

Every mutation must match exactly once; a silent miss is a named failure. The
mutated build always starts clean so a same-timestamp incremental rebuild
cannot keep the unmutated object (the hazard fixed in
baseline_mutation_contract.py). Nothing under the repository's src/ is touched.
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
DEST = REPO / "build" / "phase22-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
SIGNATURE = "static int exception_unavailable(gw_machine *m)"
SKIP_WRITE = "return ea_write(m, ea, size, result);"
SUCCESS = "helper_mutation_gate: PASS (exception_unavailable, ea_rmw wirings proven)"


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
               "--target", "cpu_helpers_contract", "--parallel", "2"]
    if clean_first:
        command.append("--clean-first")
    result = run(command, TREE)
    require(result.returncode == 0,
            "temp build failed: " + result.stdout + result.stderr)


def contract_exit():
    result = run([shutil.which("ctest") or "ctest", "--test-dir", str(BUILD),
                  "-R", "^cpu_helpers_contract$", "--output-on-failure"], TREE)
    return result


def body_span(text, signature):
    start = text.find(signature)
    require(start >= 0, "mutation signature missing: " + signature)
    require(text.count(signature) == 1, "mutation signature occurs more than once")
    open_brace = text.find("{", start)
    require(open_brace >= 0, "no opening brace after signature")
    depth = 0
    for index in range(open_brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return open_brace, index
    raise GateError("unbalanced braces for " + signature)


def mutate(pristine, label, apply_mutation, expectation):
    source = TREE / "src" / "cpu68000.c"
    source.write_text(pristine)
    mutated = apply_mutation(pristine)
    require(mutated != pristine, label + ": mutation produced no change")
    source.write_text(mutated)
    build(clean_first=True)  # must compile: the contract must be what fails
    result = contract_exit()
    require(result.returncode != 0,
            "%s: mutated tree passed cpu_helpers_contract; the control proves nothing\n%s"
            % (label, result.stdout + result.stderr))
    require(expectation in (result.stdout + result.stderr),
            "%s: mutated failure did not name %r: %s"
            % (label, expectation, result.stdout + result.stderr))
    source.write_text(pristine)


def m1_no_stop(pristine):
    open_brace, close_brace = body_span(pristine, SIGNATURE)
    return pristine[:open_brace + 1] + "\n    return 0;\n" + pristine[close_brace:]


def m2_skip_write(pristine):
    require(pristine.count(SKIP_WRITE) == 1,
            "ea_rmw write line occurs %d times, not once" % pristine.count(SKIP_WRITE))
    return pristine.replace(SKIP_WRITE, "return 1;")


def main():
    copy_tree()
    configure()
    build(clean_first=False)
    baseline = contract_exit()
    require(baseline.returncode == 0,
            "pristine temp tree failed cpu_helpers_contract: "
            + baseline.stdout + baseline.stderr)

    pristine = (TREE / "src" / "cpu68000.c").read_text()
    mutate(pristine, "M1 exception_unavailable-no-stop", m1_no_stop,
           "DIVU by zero stops")
    mutate(pristine, "M2 ea_rmw-skip-write", m2_skip_write,
           "NEG.B did not write the negated byte")
    print(SUCCESS)
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except (OSError, ValueError, GateError, subprocess.SubprocessError) as error:
        print("helper_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
