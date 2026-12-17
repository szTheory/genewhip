#!/usr/bin/env python3
"""Prove a clock perturbation changes only the timing object, never semantics.

The runner can lower one compared record's observation by one clock
(`--timing-probe`). This contract runs the selected lane twice - normal and
probed - and requires every semantic outcome row, count and exclusion class to
be identical while the timing object differs. A future edit that folds timing
into status makes the semantic subsets diverge and exits 2; a probe that never
compared anything is also a failure, not a vacuous pass.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
OUTCOME_KEYS = ("source", "index", "status", "observation", "class", "reason")


class ContractError(Exception):
    pass


def outcome_rows(report):
    return [tuple(row.get(key) for key in OUTCOME_KEYS) for row in report["outcomes"]]


def run_lane(runner, probe):
    with tempfile.TemporaryDirectory() as directory:
        target = pathlib.Path(directory) / "vector-probe.json"
        command = [sys.executable, str(ROOT / "run_vectors.py"),
                   "--runner", runner, "--report", str(target)]
        if probe:
            command.append("--timing-probe")
        process = subprocess.run(command, capture_output=True, text=True, timeout=300)
        if process.returncode not in (0, 1):
            raise ContractError("selected lane infrastructure failure: exit %d: %s"
                                % (process.returncode, process.stderr.strip()))
        if not target.is_file():
            raise ContractError("selected lane wrote no report")
        return json.loads(target.read_text())


def compared(cell):
    return cell["exact"] + cell["short"] + cell["long"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", required=True)
    arguments = parser.parse_args()
    try:
        normal = run_lane(arguments.runner, False)
        probed = run_lane(arguments.runner, True)
        rows = outcome_rows(normal)
        probed_rows = outcome_rows(probed)
        if rows != probed_rows:
            raise ContractError("semantic rows changed under --timing-probe")
        if normal["counts"] != probed["counts"]:
            raise ContractError("counts changed under --timing-probe")
        if normal["by_class"] != probed["by_class"]:
            raise ContractError("by_class changed under --timing-probe")
        if normal["timing"] == probed["timing"]:
            raise ContractError("timing object did not change under --timing-probe")
        differing = []
        for source, forms in normal["timing"].items():
            for form, cell in forms.items():
                if cell != probed["timing"][source][form]:
                    differing.append((source, form))
        if len(differing) != 1:
            raise ContractError("probe changed %d timing cells, expected exactly one"
                                % len(differing))
        source, form = differing[0]
        before = normal["timing"][source][form]
        after = probed["timing"][source][form]
        if before["class"] != "exact" or compared(before) == 0:
            raise ContractError("probed cell was not a compared exact cell")
        if before["short"] != 0 or before["long"] != 0 or before["min_delta"] != 0:
            raise ContractError("normal probed cell was not exact with min_delta 0")
        if after["short"] != 1 or after["exact"] != before["exact"] - 1:
            raise ContractError("probed cell did not flip one comparison to short")
        if after["min_delta"] != -1:
            raise ContractError("probed cell min_delta %r, expected -1" % after["min_delta"])
        if not any(compared(cell) for forms in normal["timing"].values()
                   for cell in forms.values()):
            raise ContractError("normal run compared no record; the probe is vacuous")
        print("vector_timing_probe: PASS (%d rows identical; %d timing cells differ)"
              % (len(rows), len(differing)))
        return 0
    except (ContractError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("vector_timing_probe: FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
