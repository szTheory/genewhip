#!/usr/bin/env python3
"""Prove five image-classifier decisions with a temp-tree mutation gate.

Copies the build-relevant tracked and untracked files into
build/phase37-mutation/tree, configures once, and requires the pristine
image_contract to pass. It then applies exactly one textual mutation to the
copy's src/image.c at a time, requires the mutated tree to still build, and
requires image_contract to fail with a named assertion:

  M1 signature weakened: 0xAA becomes 0xAB, so a valid SMD is classified RAW
     and the SMD decoded-size assertion fails.
  M2 ambiguity guessed: the two-or-more-evidence branch is removed, so the
     ambiguous fixture is classified SMD and the ambiguity assertion fails.
  M3 size heuristic: the 512 + n*16384 shape is treated as SMD evidence, so
     the raw-with-SMD-shape fixture is classified SMD and the RAW assertion
     fails.
  M4 MDX offset: the marker read moves from 0x104 to 0x100, so the MDX fixture
     is not detected and the MDX assertion fails.
  M5 decoded size: the SMD decoded size is reported as size instead of
     size - 512, so the decoded-size assertion fails.

Every mutation must match exactly once; a silent miss is a named failure. The
mutated build always starts clean so a same-timestamp incremental rebuild
cannot keep the unmutated object. Nothing under the repository's src/ is
touched; only TREE/src/image.c is written and the pristine copy is restored
after each mutation.
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
DEST = REPO / "build" / "phase37-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
SOURCE = pathlib.Path("src") / "image.c"
SUCCESS = "image_mutation_gate: PASS (five classifier mutations proven)"

MUTATIONS = (
    ("M1 signature-weakened",
     "input[0x08] == 0xaau",
     "input[0x08] == 0xabu",
     "SMD"),
    ("M2 ambiguity-guessed",
     "    if (evidence_count >= 2)\n        return ambiguous(out);\n",
     "    (void)evidence_count;\n",
     "ambiguous"),
    ("M3 size-heuristic",
     "    set_outcome(out, GW_IMAGE_FORMAT_RAW, GW_IMAGE_CLASS_RAW, size);\n"
     "    return GW_OK;\n",
     "    if (size >= (size_t)512 && (size - (size_t)512) % (size_t)16384 == 0) {\n"
     "        set_outcome(out, GW_IMAGE_FORMAT_SMD, GW_IMAGE_CLASS_SMD, size - (size_t)512);\n"
     "        return GW_OK;\n"
     "    }\n"
     "    set_outcome(out, GW_IMAGE_FORMAT_RAW, GW_IMAGE_CLASS_RAW, size);\n"
     "    return GW_OK;\n",
     "raw-with-SMD-shape"),
    ("M4 mdx-offset",
     "memcmp(input + 0x104, mdx_marker, sizeof(mdx_marker))",
     "memcmp(input + 0x100, mdx_marker, sizeof(mdx_marker))",
     "MDX"),
    ("M5 decoded-size",
     "        set_outcome(out, GW_IMAGE_FORMAT_SMD, GW_IMAGE_CLASS_SMD, body);",
     "        set_outcome(out, GW_IMAGE_FORMAT_SMD, GW_IMAGE_CLASS_SMD, size);",
     "decoded size"),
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
               "--target", "image_contract", "--parallel", "2"]
    if clean_first:
        command.append("--clean-first")
    result = run(command, TREE)
    require(result.returncode == 0,
            "temp build failed: " + result.stdout + result.stderr)


def contract_exit():
    return run([shutil.which("ctest") or "ctest", "--test-dir", str(BUILD),
                "-R", "^image_contract$", "--output-on-failure",
                "--no-tests=error"], TREE)


def mutate(pristine, label, old, new, expectation):
    source = TREE / SOURCE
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
            "%s: mutated tree passed image_contract; the control proves nothing\n%s"
            % (label, combined))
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
            "pristine temp tree failed image_contract: "
            + baseline.stdout + baseline.stderr)
    require("1/1 Test #" in baseline.stdout and "Passed" in baseline.stdout,
            "pristine temp tree did not run exactly one passing image_contract test: "
            + baseline.stdout + baseline.stderr)

    pristine = (TREE / SOURCE).read_text()
    for label, old, new, expectation in MUTATIONS:
        mutate(pristine, label, old, new, expectation)
    print(SUCCESS)
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except (OSError, ValueError, GateError, subprocess.SubprocessError) as error:
        print("image_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
