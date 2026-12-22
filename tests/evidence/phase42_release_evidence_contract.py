#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Validate the v0.8.0 milestone-exit regression evidence record.

``--check-regression`` validates ``evidence/phase42-regression.json`` against
the measured evidence: the schema, the required-gate lanes/outcome/process
context, the host class, the privacy scan, the 40-hex source revision, the four
supplementary fixture results, the exact 127-file / 317,500-record vector
denominator, the full-lane baseline block and the 256 MiB / 120 s bounds. When
``build/phase42/vector-full.json`` is present it also reconciles every recorded
count and bound against that measured report, so a hand-edited number cannot
pass on a machine that ran the lane.

Standard library only. Run isolated with ``-I``. Every check refuses on a
private home, temp or email-like token so the record cannot leak one.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE = ROOT / "evidence/phase42-regression.json"
VECTOR_REPORT = ROOT / "build/phase42/vector-full.json"
RELEASE_RECORD = ROOT / "evidence/phase42-release.json"
SCHEMA = "genewhip-v08-regression-evidence-v1"
HEX40 = re.compile(r"[0-9a-f]{40}")
OUTCOME_KEYS = ("pass", "fail", "unsupported", "excluded")
GATE_LANES = ("native", "sanitizer", "production")
SUPPLEMENTARY_TESTS = ("battery_save_admission", "mapper_fixture_admission",
                       "mapper_scenario_contract", "save_fresh_process_contract")
EXPECTED_DENOMINATOR = {
    "upstream_files": 127,
    "records": 317500,
    "pass": 60530,
    "fail": 0,
    "unsupported": 16916,
    "excluded": 240054,
}
MAX_RSS_MIB = 256
MAX_SECONDS = 120
BOUND_KEYS = ("peak_rss_mib", "wall_seconds", "max_rss_mib", "max_seconds")
FORBIDDEN = ("/Users/", "/home/", "/private/", "/tmp/", "@")


class ContractError(AssertionError):
    """A named refusal: the record cannot back the regression claim."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def git(root, *arguments):
    return subprocess.run(["git", "-C", str(root), *arguments],
                          capture_output=True, text=True, timeout=120)


def git_value(root, *arguments):
    result = git(root, *arguments)
    check(result.returncode == 0,
          "git %s failed: %s" % (" ".join(arguments), result.stderr.strip()))
    return result.stdout.strip()


def privacy_scan(document):
    """Refuse to accept any private path or email-like token."""
    text = json.dumps(document, sort_keys=True)
    for needle in FORBIDDEN:
        if needle in text:
            raise ContractError("record carries forbidden token %r" % needle)


def check_source_revision(revision, root=ROOT):
    """Require a resolvable 40-hex commit, tree-bound once a release exists."""
    check(isinstance(revision, str) and HEX40.fullmatch(revision),
          "regression source_revision is not a 40-hex SHA: %r" % (revision,))
    check(git(root, "rev-parse", "--verify", "--quiet",
              revision + "^{commit}").returncode == 0,
          "regression source_revision %r does not resolve to a commit"
          % (revision,))
    release = pathlib.Path(root) / "evidence/phase42-release.json"
    if release.is_file():
        source_sha = read_json(release).get("source_sha")
        if HEX40.fullmatch(source_sha or ""):
            expected = git_value(root, "rev-parse", source_sha + "^{tree}")
            actual = git_value(root, "rev-parse", revision + "^{tree}")
            check(actual == expected,
                  "regression source_revision %r has tree %s, not the release "
                  "source tree %s" % (revision, actual, expected))
            return
    # Pre-publication: the record must describe a commit in this history. HEAD
    # advances past the record's own commit, so an ancestor check is stable.
    check(git(root, "merge-base", "--is-ancestor", revision, "HEAD").returncode == 0,
          "regression source_revision %r is not an ancestor of HEAD" % (revision,))


def _check_bounds(bounds):
    wall = bounds.get("wall_seconds")
    rss = bounds.get("peak_rss_mib")
    check(isinstance(wall, (int, float)) and not isinstance(wall, bool)
          and 0 < wall <= MAX_SECONDS,
          "regression vector wall_seconds %r is outside (0, %d]"
          % (wall, MAX_SECONDS))
    check(isinstance(rss, (int, float)) and not isinstance(rss, bool)
          and 0 < rss <= MAX_RSS_MIB,
          "regression vector peak_rss_mib %r is outside (0, %d]"
          % (rss, MAX_RSS_MIB))
    check(bounds.get("max_rss_mib") == MAX_RSS_MIB
          and bounds.get("max_seconds") == MAX_SECONDS,
          "regression vector maxima are %r / %r, not %d / %d"
          % (bounds.get("max_rss_mib"), bounds.get("max_seconds"),
             MAX_RSS_MIB, MAX_SECONDS))


def reconcile_vector(record, report_path):
    """Recompute every recorded count and bound from the measured report."""
    report = read_json(report_path)
    measured = report.get("denominator") or {}
    recorded = record["vector"]["denominator"]
    for key in ("upstream_files", "records") + OUTCOME_KEYS:
        check(int(recorded.get(key)) == int(measured.get(key)),
              "regression vector %s is %r, measured report says %r"
              % (key, recorded.get(key), measured.get(key)))
    bounds = report.get("bounds") or {}
    check(bounds.get("passed") is True,
          "the measured full-lane report did not record passing bounds")
    for key in BOUND_KEYS:
        recorded_value = float(record["vector"]["bounds"][key])
        measured_value = float(bounds.get(key))
        check(abs(recorded_value - measured_value) <= 0.01,
              "regression vector bound %s is %r, measured report says %r"
              % (key, recorded_value, measured_value))


def check_regression(record, root=ROOT):
    """Validate the milestone-exit regression record against measured evidence."""
    check(record.get("schema") == SCHEMA,
          "regression record schema is %r, not %r"
          % (record.get("schema"), SCHEMA))
    check_source_revision(record.get("source_revision"), root)
    check(isinstance(record.get("host"), str) and record["host"],
          "regression record has no host class")

    gate = record.get("gate") or {}
    check(gate.get("outcome") == "pass",
          "regression gate outcome is %r, not 'pass'" % (gate.get("outcome"),))
    check(gate.get("process_context") == "host-cleanup-v1",
          "regression gate process_context is %r, not 'host-cleanup-v1'"
          % (gate.get("process_context"),))
    check(gate.get("lanes") == list(GATE_LANES),
          "regression gate lanes are %r, not %r"
          % (gate.get("lanes"), list(GATE_LANES)))

    supplementary = record.get("supplementary") or {}
    check(supplementary.get("outcome") == "pass",
          "supplementary outcome is %r, not 'pass'"
          % (supplementary.get("outcome"),))
    tests = supplementary.get("tests") or {}
    for name in SUPPLEMENTARY_TESTS:
        check(tests.get(name) == "pass",
              "supplementary fixture %s is %r, not 'pass'"
              % (name, tests.get(name)))

    vector = record.get("vector") or {}
    check(vector.get("lane") == "full",
          "regression vector lane is %r, not 'full'" % (vector.get("lane"),))
    denominator = vector.get("denominator") or {}
    check(denominator.get("fail") == 0,
          "regression vector records %r failures, not 0"
          % (denominator.get("fail"),))
    for key, expected in EXPECTED_DENOMINATOR.items():
        check(int(denominator.get(key) if denominator.get(key) is not None else -1)
              == expected,
              "regression vector %s is %r, not %d"
              % (key, denominator.get(key), expected))
    total = sum(int(denominator.get(key) or 0) for key in OUTCOME_KEYS)
    check(total == 317500,
          "regression vector counts sum to %d, not 317500" % total)

    baseline = vector.get("baseline") or {}
    check(baseline.get("lane") == "full",
          "regression baseline lane is %r, not 'full'" % (baseline.get("lane"),))
    check(baseline.get("outcome") == "pass",
          "regression baseline outcome is %r, not 'pass'"
          % (baseline.get("outcome"),))
    check(int(baseline.get("cells") or 0) == 180,
          "regression baseline cells is %r, not 180" % (baseline.get("cells"),))
    check(vector.get("denominator_contract") == "pass",
          "regression denominator_contract is %r, not 'pass'"
          % (vector.get("denominator_contract"),))

    _check_bounds(vector.get("bounds") or {})

    privacy = record.get("privacy") or {}
    check(privacy.get("scan") == "pass",
          "regression privacy scan is %r, not 'pass'" % (privacy.get("scan"),))
    privacy_scan(record)

    report = pathlib.Path(root) / "build/phase42/vector-full.json"
    if report.is_file():
        reconcile_vector(record, report)


def _control_regression_record(record):
    candidate = json.loads(json.dumps(record))
    candidate["vector"]["denominator"]["fail"] = 1
    try:
        check_regression(candidate)
    except ContractError as error:
        check("failures" in str(error) or "regression vector" in str(error),
              "regression control raised the wrong reason: %s" % error)
    else:
        raise ContractError("a regression record with a failure was accepted")
    print("control ok: regression-failure-refused")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-regression", action="store_true")
    parser.add_argument("--evidence", type=pathlib.Path)
    args = parser.parse_args(argv)
    try:
        if args.check_regression:
            record = read_json(args.evidence or DEFAULT_EVIDENCE)
            check_regression(record)
            _control_regression_record(record)
            print("PASS: phase42_release_evidence_contract "
                  "(check-regression, 127 files / 317500 records / 0 fail)")
            return 0
    except ContractError as error:
        print("FAIL: phase42_release_evidence_contract: %s" % error,
              file=sys.stderr)
        return 1
    parser.error("a mode is required")
    return 2


if __name__ == "__main__":
    sys.exit(main())
