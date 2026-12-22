#!/usr/bin/env python3
"""Prove six MDX decoder and double-normalization guards with a copied-tree gate.

Copies the build-relevant tracked and untracked files into
build/phase39-mutation/tree, configures once, and requires the pristine
image_mdx_contract to pass. It then applies exactly one textual mutation to the
copy's src/image.c at a time, requires the mutated tree to still build, and
requires image_mdx_contract to fail with a named first assertion:

  M1 prefix-skipped: GW_IMAGE_MDX_PREFIX becomes 0, so the opaque four-byte
     prefix is decoded as image bytes and fixture A's vectors are corrupt.
  M2 wrong-xor: GW_IMAGE_MDX_XOR becomes 0x00, so the decoded bytes are the
     raw container body and fixture A's vectors are corrupt.
  M3 odd-byte-kept: the even-length mask is dropped, so fixture B decodes one
     padding byte too many and reports an odd length.
  M4 size-minus-five: the decoded size becomes container_size - 5 (the Genesis
     Plus GX recipe), so fixture A drops a real byte and reports a short length.
  M5 no-op-materialize: the materialize loop copies the container body without
     the XOR, so the materialized bytes disagree with the gates and the twin.
  M6 guard-removed: the !smd_marker term leaves the SMD hint check, so an
     already-decoded image passed with an SMD hint loads as RAW instead of
     being refused as ambiguous.

Every mutation must match exactly once; a silent miss is a named failure. The
mutated build always starts clean so a same-timestamp incremental rebuild cannot
keep the unmutated object. Nothing under the repository's src/ is touched; only
TREE/src/image.c is written and the pristine copy is restored after each
mutation.
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
DEST = REPO / "build" / "phase39-mutation"
TREE = DEST / "tree"
BUILD = DEST / "build"
EXCLUDED_PREFIXES = (".planning/", "fixtures/", "local-fixtures/", "evidence/",
                     "artifacts/", "build/", ".git/")
SOURCE = pathlib.Path("src") / "image.c"
SUCCESS = "mdx_decode_mutation_gate: PASS (six decoder mutations proven)"

PREFIX = "#define GW_IMAGE_MDX_PREFIX ((size_t)4)"
XOR = "#define GW_IMAGE_MDX_XOR UINT8_C(0x40)"
DECODED_SIZE = (
    "    return (container_size - GW_IMAGE_MDX_PREFIX) & ~(size_t)1;\n"
)
MATERIALIZE = "        out[i] = gw_image_mdx_byte(input, i);\n"
SMD_GUARD = "        (!smd_marker || mdx_signature || raw_marker))\n"

MUTATIONS = (
    ("M1 prefix-skipped",
     PREFIX,
     "#define GW_IMAGE_MDX_PREFIX ((size_t)0)",
     "marker-less MDX hint decodes fixture A"),
    ("M2 wrong-xor",
     XOR,
     "#define GW_IMAGE_MDX_XOR UINT8_C(0x00)",
     "marker-less MDX hint decodes fixture A"),
    ("M3 odd-byte-kept",
     DECODED_SIZE,
     "    return (container_size - GW_IMAGE_MDX_PREFIX);\n",
     "fixture B decoded size is the raw twin length"),
    ("M4 size-minus-five",
     DECODED_SIZE,
     "    return container_size - (size_t)5;\n",
     "fixture A decoded size is the raw twin length"),
    ("M5 no-op-materialize",
     MATERIALIZE,
     "        out[i] = input[GW_IMAGE_MDX_PREFIX + i];\n",
     "fixture A decoded bytes match the raw twin"),
    ("M6 guard-removed",
     SMD_GUARD,
     "        (mdx_signature || raw_marker))\n",
     "already-decoded image with an SMD hint is ambiguous"),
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
               "--target", "image_mdx_contract", "--parallel", "2"]
    if clean_first:
        command.append("--clean-first")
    result = run(command, TREE)
    require(result.returncode == 0,
            "temp build failed: " + result.stdout + result.stderr)


def contract_exit():
    return run([shutil.which("ctest") or "ctest", "--test-dir", str(BUILD),
                "-R", "^image_mdx_contract$", "--output-on-failure",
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
            "%s: mutated tree passed image_mdx_contract; the control proves nothing\n%s"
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
            "pristine temp tree failed image_mdx_contract: "
            + baseline.stdout + baseline.stderr)
    require("1/1 Test #" in baseline.stdout and "Passed" in baseline.stdout,
            "pristine temp tree did not run exactly one passing image_mdx_contract test: "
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
        print("mdx_decode_mutation_gate: %s" % error, file=sys.stderr)
        status = 2
    finally:
        if DEST.exists():
            shutil.rmtree(DEST, ignore_errors=True)
    sys.exit(status)
