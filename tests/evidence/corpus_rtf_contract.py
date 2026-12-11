#!/usr/bin/env python3
"""Synthetic contract checks for the Phase 12 RTF measurement module.

No real child process is launched here. The checks exercise the formula, the
five-sample floor, identity binding, the aggregate roster rules and the privacy
rejection using synthetic records only.
"""
import argparse
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "tools/evidence/corpus_rtf.py"


def load_module():
    spec = importlib.util.spec_from_file_location("gw_corpus_rtf_contract", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def expect_raises(function, *args, **kwargs):
    try:
        function(*args, **kwargs)
    except (ValueError, SystemExit):
        return
    raise AssertionError(f"{function.__name__} did not reject its input")


def synthetic_row(module, fixture_id, role="playable"):
    return {
        "schema": module.ROW_SCHEMA,
        "fixture_id": fixture_id,
        "title": fixture_id,
        "role": role,
        "excluded_from_playable_denominator": role == "supplementary",
        "method": "control",
        "measured_fields": 600,
        "sample_count": 5,
        "status": "measured",
        "source_revision": "0" * 40,
        "source_state": "clean",
        "source_identity_sha256": "a" * 64,
        "measurement_identity_sha256": "b" * 64,
        "build_identity": {"cmake": {}},
        "host_identity": {"system": "Darwin", "release": "x", "machine": "arm64"},
        "input_identity": {"kind": "control-window"},
        "settings_identity": {"method": "control"},
        "median_rtf": 1.0, "min_rtf": 0.9, "max_rtf": 1.1, "spread_rtf": 0.2,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    module = load_module()

    # The measured-input set binds the compiled benchmark inputs but excludes
    # the separate libretro adapter target, so a frontend-only edit such as the
    # library_version string cannot stale the RTF baseline.
    measured = module.measured_input_files()
    assert "src/core.c" in measured, "compiled core source is missing"
    assert "include/genewhip/genewhip.h" in measured, "public core header is missing"
    assert "tools/evidence/core_benchmark.c" in measured, "benchmark source is missing"
    assert not any(path.startswith("src/libretro/") for path in measured), \
        "non-benchmark libretro sources must not bind the measured identity"

    # Formula: 600 fields at 10.0 wall seconds is ~1.001x real time.
    value = module.rtf_value(600, int(10.0 * 1e9))
    assert abs(value - 1.001001001) < 1e-6, value
    assert module.identity_agrees({"a": 1}, [{"a": 1}, {"a": 1}])
    assert not module.identity_agrees({"a": 1}, [{"a": 1}, {"a": 2}])

    # Five-sample floor: four is unmeasured, five is measured.
    assert module.summarize_samples(600, [1e9] * 4)["status"] == "unmeasured"
    measured = module.summarize_samples(600, [1e9] * 5)
    assert measured["status"] == "measured"
    assert measured["min_rtf"] <= measured["median_rtf"] <= measured["max_rtf"]

    # Wrong field count and non-finite / zero elapsed values are rejected.
    expect_raises(module.rtf_value, 0, 1e9)
    expect_raises(module.rtf_value, 600, 0)
    expect_raises(module.rtf_value, 600, float("inf"))
    assert module.summarize_samples(600, [0] * 5)["status"] == "unmeasured"
    expect_raises(module.final_observation,
                  json.dumps({"fields": 599, "unsupported": 0, "stop_reason": 0}))

    # Missing identity groups and privacy leakage are rejected.
    row = synthetic_row(module, "genewhip-independent-game-v2")
    module.validate_row(row)
    broken = dict(row)
    del broken["measurement_identity_sha256"]
    expect_raises(module.validate_row, broken)
    expect_raises(module.assert_public, {"path": "/" + "Users" + "/somebody/fixture.bin"})
    expect_raises(module.assert_public, {"contact": "a@example.com"})

    # Aggregate roster handling: duplicate and missing rows are refused.
    registry = module.load_registry(ROOT / "evidence" / "phase12-corpus.json")
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        first = directory / "first.json"
        first.write_text(json.dumps(synthetic_row(module, "genewhip-phase5-a")))
        duplicate = directory / "duplicate.json"
        duplicate.write_text(json.dumps(synthetic_row(module, "genewhip-phase5-a")))
        expect_raises(module.aggregate, [first, duplicate],
                      directory / "out.json", registry)
        expect_raises(module.aggregate, [first], directory / "out.json", registry)

    # CLI roster arguments are enforced before any measurement launch.
    inputs_only = subprocess.run(
        [sys.executable, "-I", str(MODULE_PATH), "--inputs", "x.json"],
        capture_output=True, text=True)
    assert inputs_only.returncode != 0, "inputs without aggregate was accepted"
    aggregate_only = subprocess.run(
        [sys.executable, "-I", str(MODULE_PATH), "--aggregate"],
        capture_output=True, text=True)
    assert aggregate_only.returncode != 0, "aggregate without inputs was accepted"

    print("corpus_rtf_contract: pass")


if __name__ == "__main__":
    main()
