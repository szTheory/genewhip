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
"""
import argparse
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load_gate():
    spec = importlib.util.spec_from_file_location(
        "gw_performance_gate_contract", ROOT / "tools/evidence/performance_gate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", required=True)
    parser.add_argument("--baseline", type=Path,
                        default=ROOT / "evidence/phase27-rtf-baseline.json")
    parser.add_argument("--report", type=Path,
                        default=ROOT / "evidence/phase27-rtf-report.json")
    args = parser.parse_args()
    gate = load_gate()
    try:
        return gate.run_self_test(args.baseline, args.report)
    except gate.GateError as error:
        print(f"performance-gate-contract: FAIL: {error}", file=sys.stderr)
        return 1
    except AssertionError as error:
        print(f"performance-gate-contract: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
