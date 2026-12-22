#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run a unittest module and emit a fixed marker for every in-process skip.

`unittest.skipTest` exits 0, so CTest records a skip as a pass. This wrapper
patches `unittest.TestResult.addSkip` before executing the target module and
prints exactly `GENEWHIP_TEST_RESULT:<Class.method>:skip`. The marker never
carries the skip reason or a private path; the sanitizer and the direct-log
`skip-scan` subcommand own the allowlist and fail closed on anything else.

Usage: python3 -I scripts/ci/run_test_module.py <script> [args...]
"""
import os
import re
import runpy
import sys
import tempfile
import unittest

MARKER_PREFIX = "GENEWHIP_TEST_RESULT:"
RESULT_FILE_ENV = "GENEWHIP_TEST_RESULT_FILE"
_SELF_TEST_MARKER = "GENEWHIP_TEST_RESULT:SyntheticSkip.test_skips:skip"
_SELF_TEST_REASON = "synthetic-reason-must-not-be-copied"


def marker_name(test):
    """Return the last two dotted components of the test id, without parameters."""
    subtest = getattr(unittest.case, "_SubTest", ())
    case = test.test_case if isinstance(test, subtest) else test
    try:
        raw = case.id()
    except Exception:
        raw = getattr(case, "_testMethodName", "")
    raw = re.sub(r"\s*\([^()]*\)\s*$", "", raw)
    raw = re.sub(r"\s*\[[^\]]*\]\s*$", "", raw)
    parts = [part for part in raw.split(".") if part]
    return ".".join(parts[-2:]) if len(parts) >= 2 else raw


def emit_marker(test):
    marker = MARKER_PREFIX + marker_name(test) + ":skip"
    print(marker, flush=True)
    path = os.environ.get(RESULT_FILE_ENV)
    if path:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "a", encoding="utf-8") as stream:
            stream.write(marker + "\n")


def install_marker():
    original = unittest.TestResult.addSkip

    def add_skip(result, test, reason):
        original(result, test, reason)
        emit_marker(test)

    unittest.TestResult.addSkip = add_skip


def run_script(script, arguments):
    sys.argv = [script] + list(arguments)
    sys.path.insert(0, os.path.dirname(os.path.abspath(script)))
    try:
        runpy.run_path(script, run_name="__main__")
    except SystemExit as exc:
        code = exc.code
        raise SystemExit(0 if code is None else code)


def _run_self_test_script(source, name):
    with tempfile.TemporaryDirectory(prefix="gw-run-test-module-") as directory:
        script = os.path.join(directory, name)
        with open(script, "w", encoding="utf-8") as stream:
            stream.write(source)
        environment = dict(os.environ)
        environment.pop(RESULT_FILE_ENV, None)
        completed = __import__("subprocess").run(
            [sys.executable, "-I", os.path.abspath(__file__), script],
            capture_output=True, text=True, env=environment, check=False)
        return completed


def self_test():
    skip_source = (
        "import unittest\n"
        "class SyntheticSkip(unittest.TestCase):\n"
        "    def test_skips(self):\n"
        "        self.skipTest(%r)\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n" % _SELF_TEST_REASON)
    exit_source = "import sys\nsys.exit(3)\n"
    skipped = _run_self_test_script(skip_source, "synthetic_skip.py")
    if skipped.returncode != 0:
        print("run_test_module self-test: FAIL skip-exit-code", file=sys.stderr)
        return 1
    if _SELF_TEST_MARKER not in skipped.stdout.splitlines():
        print("run_test_module self-test: FAIL skip-marker-missing", file=sys.stderr)
        return 1
    if _SELF_TEST_REASON in skipped.stdout:
        print("run_test_module self-test: FAIL skip-reason-leaked", file=sys.stderr)
        return 1
    exited = _run_self_test_script(exit_source, "synthetic_exit.py")
    if exited.returncode != 3:
        print("run_test_module self-test: FAIL exit-code-not-propagated", file=sys.stderr)
        return 1
    print("run_test_module self-test: PASS")
    return 0


def main(argv):
    if len(argv) == 2 and argv[1] == "--self-test":
        return self_test()
    if len(argv) < 2:
        print("usage: run_test_module.py <script> [args...] | --self-test", file=sys.stderr)
        return 2
    install_marker()
    run_script(argv[1], argv[2:])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
