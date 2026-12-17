#!/usr/bin/env python3
"""Prove the baseline catches a removed dispatch branch.

Copies the build inputs into a temporary tree, builds `cpu_vector_runner` there,
and requires the unmutated copy to pass the selected baseline check. It then
disables exactly one implemented dispatch branch - the ADDX register branch in
`src/cpu68000.c` - rebuilds, and requires exit 2 with `baseline changed` and
`ADDX.reg` in the diagnostic. The patch asserts exactly one occurrence before
and after, so source drift is a named failure rather than a silent miss.

Nothing under the repository's `src/` is ever modified: the patch is applied to
the temporary copy only. This is a test, never a build flag.
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
COPIED = ("src", "include", "tests", "tools", "cmake")
NEEDLE = "(op & 0xf138u) == 0xd100u"
MUTATED = "(op & 0xf138u) == 0xffffu"
SUCCESS = "baseline_mutation: PASS (removed ADDX register branch detected and named)"


def run(command, cwd, timeout=600):
    result = subprocess.run(command, cwd=str(cwd), capture_output=True, text=True,
                            timeout=timeout)
    return result


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def configure_and_build(copied, clean_first=False):
    configuration = run([shutil.which("cmake") or "cmake", "-S", str(copied), "-B",
                         str(copied / "build"), "-G", "Unix Makefiles",
                         "-DCMAKE_BUILD_TYPE=Release", "-DGENEWHIP_TEST_HOOKS=ON",
                         "-DBUILD_TESTING=ON", "-DGENEWHIP_BUILD_TOOLS=OFF"], copied)
    require(configuration.returncode == 0,
            "temp configure failed: " + configuration.stdout + configuration.stderr)
    command = [shutil.which("cmake") or "cmake", "--build", str(copied / "build"),
               "--target", "cpu_vector_runner", "--parallel", "2"]
    # The patched source and the previous build can land in the same filesystem
    # timestamp tick, so an incremental rebuild may decide cpu68000.c is already
    # current and silently keep the unmutated object. That turns the control into
    # a flaky no-op, so the mutated build always starts clean.
    if clean_first:
        command.append("--clean-first")
    build = run(command, copied)
    require(build.returncode == 0, "temp build failed: " + build.stdout + build.stderr)
    runner = copied / "build" / "tests" / "vectors" / "cpu_vector_runner"
    require(runner.is_file(), "temp build produced no cpu_vector_runner")
    return runner


def check_baseline(copied, runner):
    return run([sys.executable, str(ROOT / "baseline_contract.py"), "--lane", "selected",
                "--runner", str(runner),
                "--baseline", str(copied / "tests" / "vectors" / "vector_pass_baseline.json")],
               copied)


def main():
    with tempfile.TemporaryDirectory(prefix="gw-mutation-") as temporary:
        copied = pathlib.Path(temporary) / "gw"
        copied.mkdir()
        for name in COPIED:
            shutil.copytree(REPO / name, copied / name,
                            ignore=shutil.ignore_patterns("__pycache__", "build"))
        shutil.copy2(REPO / "CMakeLists.txt", copied / "CMakeLists.txt")

        runner = configure_and_build(copied)
        clean = check_baseline(copied, runner)
        require(clean.returncode == 0,
                "unmutated temp tree failed the baseline check: "
                + clean.stdout + clean.stderr)

        source = copied / "src" / "cpu68000.c"
        text = source.read_text()
        require(text.count(NEEDLE) == 1,
                "mutation target %r occurs %d times, not once" % (NEEDLE, text.count(NEEDLE)))
        text = text.replace(NEEDLE, MUTATED)
        require(text.count(MUTATED) == 1,
                "mutation did not apply exactly once: %d" % text.count(MUTATED))
        source.write_text(text)

        runner = configure_and_build(copied, clean_first=True)
        mutated = check_baseline(copied, runner)
        require(mutated.returncode == 2,
                "mutated temp tree exit %d, expected 2: %s"
                % (mutated.returncode, mutated.stdout + mutated.stderr))
        require("baseline changed" in mutated.stderr,
                "mutated diagnostic does not say 'baseline changed': " + mutated.stderr)
        require("ADDX.reg" in mutated.stderr,
                "removed ADDX register branch was not named: " + mutated.stderr)
    print(SUCCESS)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("baseline_mutation_contract: %s" % error, file=sys.stderr)
        sys.exit(2)
