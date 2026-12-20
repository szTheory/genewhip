#!/usr/bin/env python3
"""Prove five SMD decoder mappings with a temp-tree mutation gate.

Copies the build-relevant tracked and untracked files into
build/phase38-mutation/tree, configures once, and requires the pristine
image_smd_contract to pass. It then applies exactly one textual mutation to the
copy's src/image.c at a time, requires the mutated tree to still build, and
requires image_smd_contract to fail with a named first assertion:

  M1 halves-swapped: the two source halves trade places, so block 0's decoded
     reset vectors are corrupt and the load rejects.
  M2 second-half-base: the second-half base moves from 8192 to 4096, so block
     0's even decoded bytes and reset vectors are corrupt and the load rejects.
  M3 block-1-skipped: block 1 is decoded from block 0's source, so block 0 and
     its vectors stay valid and the block-1 marker assertion fails.
  M4 final-block-duplicated: block 2 is decoded from block 1's source, so blocks
     0 and 1 stay valid and the block-2 marker assertion fails.
  M5 no-op-decode: the de-interleave becomes a straight copy, so block 0's
     decoded vectors are corrupt and the load rejects.

Every mutation targets gw_image_smd_source_offset, the single mapping shared by
the accessors and the materialize loop, so one mutation moves the gates, the
digest and the materialized bytes together. Every mutation must match exactly
once; a silent miss is a named failure. The mutated build always starts clean so
a same-timestamp incremental rebuild cannot keep the unmutated object. Nothing
under the repository's src/ is touched; only TREE/src/image.c is written and the
pristine copy is restored after each mutation.
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
DEST = REPO / "build" / "phase38-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
SOURCE = pathlib.Path("src") / "image.c"
SUCCESS = "smd_decode_mutation_gate: PASS (five decoder mutations proven)"

ORIGINAL = (
    "    return (size_t)512 + block * (size_t)16384 +\n"
    "        ((within & 1u) ? within / 2u : (size_t)8192 + within / 2u);\n"
)

MUTATIONS = (
    ("M1 halves-swapped",
     ORIGINAL,
     "    return (size_t)512 + block * (size_t)16384 +\n"
     "        ((within & 1u) ? (size_t)8192 + within / 2u : within / 2u);\n",
     "three-block SMD load succeeds"),
    ("M2 second-half-base",
     ORIGINAL,
     "    return (size_t)512 + block * (size_t)16384 +\n"
     "        ((within & 1u) ? within / 2u : (size_t)4096 + within / 2u);\n",
     "three-block SMD load succeeds"),
    ("M3 block-1-skipped",
     ORIGINAL,
     "    return (size_t)512 + (block == (size_t)1 ? (size_t)0 : block) * (size_t)16384 +\n"
     "        ((within & 1u) ? within / 2u : (size_t)8192 + within / 2u);\n",
     "block 1 marker"),
    ("M4 final-block-duplicated",
     ORIGINAL,
     "    return (size_t)512 + (block == (size_t)2 ? (size_t)1 : block) * (size_t)16384 +\n"
     "        ((within & 1u) ? within / 2u : (size_t)8192 + within / 2u);\n",
     "block 2 marker"),
    ("M5 no-op-decode",
     ORIGINAL,
     "    return (size_t)512 + block * (size_t)16384 + within;\n",
     "three-block SMD load succeeds"),
)


class GateError(RuntimeError):
    pass


def run(command, cwd, timeout=1200):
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
               "--target", "image_smd_contract", "--parallel", "2"]
    if clean_first:
        command.append("--clean-first")
    result = run(command, TREE)
    require(result.returncode == 0,
            "temp build failed: " + result.stdout + result.stderr)


def contract_exit():
    return run([shutil.which("ctest") or "ctest", "--test-dir", str(BUILD),
                "-R", "^image_smd_contract$", "--output-on-failure",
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
            "%s: mutated tree passed image_smd_contract; the control proves nothing\n%s"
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
            "pristine temp tree failed image_smd_contract: "
            + baseline.stdout + baseline.stderr)
    require("1/1 Test #" in baseline.stdout and "Passed" in baseline.stdout,
            "pristine temp tree did not run exactly one passing image_smd_contract test: "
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
        print("smd_decode_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
