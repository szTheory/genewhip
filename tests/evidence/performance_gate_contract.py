#!/usr/bin/env python3
"""Contract tests for the Phase 12 fail-closed performance gate.

The synthetic cases cover missing/stale baseline, malformed baseline, floor and
relative-drop regressions, missing and unmeasured rows, host mismatch, valid and
expired allowances, review expiry, privacy rejection and a missing benchmark
binary. No real measurement is launched: the measurement check fails closed on
an empty build directory before it could start a child.

``--self-test --baseline PATH --report PATH`` also validates the committed
baseline and report so the contract cannot pass while the published pair is
broken.

The freshness split is exercised through real subprocess runs: a stale but
well-formed measurement identity must be a zero-exit named finding under
``--validate-only`` and ``--check-report``, a non-zero failure under
``--check-freshness``, and a malformed identity or a structural mutation must
still fail closed in the relaxed mode.

The ``--refresh`` split is exercised the same way: a stale synthetic baseline
must emit the named finding before any measurement, and in-process controls
prove the refresh path still refuses a dirty measured-input tree, a non-Release
build and a host outside the named class, and still returns
``SKIP_RETURN_CODE`` (never 0) on a busy host.
"""
import argparse
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "tools/evidence/performance_gate.py"
DEFAULT_BASELINE = ROOT / "evidence" / "phase27-rtf-baseline.json"
DEFAULT_REPORT = ROOT / "evidence" / "phase27-rtf-report.json"
STALE_FINDING = "FINDING: baseline-stale"


def load_gate():
    spec = importlib.util.spec_from_file_location(
        "gw_performance_gate_contract", ROOT / "tools/evidence/performance_gate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_gate(*arguments):
    return subprocess.run(
        [sys.executable, "-I", str(GATE), *arguments],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def stale_digest(recorded):
    """A well-formed 64-hex digest that always differs from ``recorded``."""
    replacement = "0" if recorded[0] != "0" else "1"
    return replacement + recorded[1:]


def write_document(directory, name, document):
    path = Path(directory) / name
    path.write_text(json.dumps(document))
    return path


def check_freshness_split(baseline_path):
    baseline = json.loads(Path(baseline_path).read_text())
    digest = stale_digest(baseline["measurement_identity_sha256"])
    stale_baseline = dict(baseline, measurement_identity_sha256=digest)
    report = json.loads(DEFAULT_REPORT.read_text())
    for row in report.get("rows", []):
        row["measurement_identity_sha256"] = digest

    with tempfile.TemporaryDirectory(prefix="gw-gate-stale-") as temporary:
        baseline_file = write_document(temporary, "baseline.json", stale_baseline)
        report_file = write_document(temporary, "report.json", report)

        relaxed = run_gate("--validate-only", "--baseline", str(baseline_file))
        assert relaxed.returncode == 0, relaxed.stdout + relaxed.stderr
        assert STALE_FINDING in relaxed.stdout, relaxed.stdout + relaxed.stderr

        strict = run_gate("--check-freshness", "--baseline", str(baseline_file))
        assert strict.returncode != 0, strict.stdout + strict.stderr
        assert "stale" in strict.stderr, strict.stdout + strict.stderr

        stale_report = run_gate("--check-report", "--report", str(report_file),
                                "--baseline", str(baseline_file))
        assert stale_report.returncode == 0, stale_report.stdout + stale_report.stderr
        assert STALE_FINDING in stale_report.stdout, \
            stale_report.stdout + stale_report.stderr

        malformed = run_gate("--validate-only", "--baseline", str(write_document(
            temporary, "malformed.json",
            dict(stale_baseline, measurement_identity_sha256="deadbeef"))))
        assert malformed.returncode != 0, malformed.stdout + malformed.stderr

        wrong_drop = run_gate("--validate-only", "--baseline", str(write_document(
            temporary, "wrong-drop.json",
            dict(stale_baseline, max_relative_drop=0.5))))
        assert wrong_drop.returncode != 0, wrong_drop.stdout + wrong_drop.stderr

        wrong_host = run_gate("--validate-only", "--baseline", str(write_document(
            temporary, "wrong-host.json",
            dict(stale_baseline,
                 host_identity={"system": "Linux", "release": "6",
                                "machine": "x86_64"}))))
        assert wrong_host.returncode != 0, wrong_host.stdout + wrong_host.stderr

    print("performance-gate-contract: freshness split: PASS")
    return 0


def check_refresh_split(baseline_path):
    """--refresh emits the stale finding before any measurement attempt."""
    baseline = json.loads(Path(baseline_path).read_text())
    digest = stale_digest(baseline["measurement_identity_sha256"])
    stale_baseline = dict(baseline, measurement_identity_sha256=digest)
    with tempfile.TemporaryDirectory(prefix="gw-gate-refresh-") as temporary:
        stale_file = write_document(temporary, "baseline.json", stale_baseline)
        empty_build = Path(temporary) / "build"
        empty_build.mkdir()
        result = run_gate("--refresh", "--baseline", str(stale_file),
                          "--build", str(empty_build),
                          "--out", str(Path(temporary) / "report.json"))
        assert result.returncode != 0, result.stdout + result.stderr
        assert STALE_FINDING in result.stdout, result.stdout + result.stderr
        # The finding is emitted before the benchmark check, so a missing
        # benchmark is the only thing that fails.
        assert "gw_core_benchmark is absent" in result.stderr, \
            result.stdout + result.stderr
    print("performance-gate-contract: refresh finding: PASS")
    return 0


def check_refresh_guards(gate, baseline_path):
    """The refresh path keeps every guard except the two identity checks."""
    identity = gate.corpus_rtf().measurement_identity_sha256()
    source_identity = gate.corpus_rtf().source_identity_sha256()
    _, report = gate._synthetic(identity)
    for row in report["rows"]:
        row["source_identity_sha256"] = source_identity

    def expect(label, token, function):
        try:
            function()
        except gate.GateError as error:
            assert token in str(error), "%s: %r lacks %r" % (label, str(error), token)
            print("performance-gate-contract: %s: PASS" % label)
        else:
            raise AssertionError("%s was accepted" % label)

    with tempfile.TemporaryDirectory(prefix="gw-gate-guards-") as temporary:
        report_file = Path(temporary) / "report.json"
        baseline_file = Path(temporary) / "baseline.json"

        def write_report(document):
            report_file.write_text(json.dumps(document))

        def debug_build():
            candidate = json.loads(json.dumps(report))
            for row in candidate["rows"]:
                row["build_identity"]["cmake"]["CMAKE_BUILD_TYPE"] = "Debug"
            write_report(candidate)
            gate.publish_baseline(report_file, baseline_file)

        expect("refresh-non-release-refused", "not Release", debug_build)

        def dirty_tree():
            write_report(json.loads(json.dumps(report)))
            original = gate.measured_dirty_paths
            gate.measured_dirty_paths = lambda: [" M src/core/machine.c"]
            try:
                gate.publish_baseline(report_file, baseline_file)
            finally:
                gate.measured_dirty_paths = original

        expect("refresh-dirty-tree-refused", "dirty measured-input", dirty_tree)

        def wrong_host():
            original = gate.host_identity
            gate.host_identity = lambda: {"system": "Linux", "release": "6",
                                          "machine": "x86_64"}
            try:
                gate.refresh(Path(temporary) / "build", baseline_path,
                             Path(temporary) / "out.json")
            finally:
                gate.host_identity = original

        expect("refresh-wrong-host-refused", "outside the named", wrong_host)

        # The report-context relaxation is scoped to the refresh path: the
        # default comparison still rejects a different build configuration.
        def report_context_is_scoped():
            _, candidate = gate._synthetic(identity)
            strict_baseline, _ = gate._synthetic(identity)
            for document in (candidate, strict_baseline):
                document["source_identity_sha256"] = source_identity
                document["measured_source_identity_sha256"] = source_identity
                for row in document["rows"]:
                    row["source_identity_sha256"] = source_identity
            for row in candidate["rows"]:
                row["build_identity"]["build_configuration_sha256"] = "0" * 64
            try:
                gate.check_report(candidate, strict_baseline)
            except gate.GateError as error:
                assert "build configuration" in str(error), str(error)
            else:
                raise AssertionError("strict report context accepted a different build")
            gate.check_report(candidate, strict_baseline,
                              require_fresh_identity=False,
                              require_report_context=False)
            print("performance-gate-contract: refresh-report-context-scoped: PASS")

        report_context_is_scoped()

        def busy_host():
            build = Path(temporary) / "busy-build"
            build.mkdir()
            benchmark = build / "gw_core_benchmark"
            benchmark.write_text("#!/bin/sh\n")
            benchmark.chmod(0o755)
            original = gate.os.getloadavg
            gate.os.getloadavg = lambda: (10_000.0, 10_000.0, 10_000.0)
            try:
                code = gate.refresh(build, baseline_path,
                                    Path(temporary) / "out.json")
            finally:
                gate.os.getloadavg = original
            assert code == gate.SKIP_RETURN_CODE, \
                "busy host returned %r, not %r" % (code, gate.SKIP_RETURN_CODE)
            print("performance-gate-contract: refresh-host-busy-skip: PASS")

        busy_host()
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true",
                        help="run the contract (the only action; accepted for compatibility)")
    parser.add_argument("--baseline", type=Path,
                        default=ROOT / "evidence/phase27-rtf-baseline.json")
    parser.add_argument("--report", type=Path,
                        default=ROOT / "evidence/phase27-rtf-report.json")
    args = parser.parse_args()
    gate = load_gate()
    try:
        result = gate.run_self_test(args.baseline, args.report)
        check_freshness_split(args.baseline)
        check_refresh_split(args.baseline)
        check_refresh_guards(gate, args.baseline)
        return result
    except gate.GateError as error:
        print(f"performance-gate-contract: FAIL: {error}", file=sys.stderr)
        return 1
    except AssertionError as error:
        print(f"performance-gate-contract: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
