#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Bind the Phase 27 calibration record to its manifest revision and denominators.

The committed ``tests/vectors/timing_calibration.json`` is evidence only if its
``corpus_revision`` is exactly the manifest's ``revision`` and its denominator
is exactly the committed vector baseline's totals. The manifest revision is the
upstream corpus SHA and is *absent from this object store*, so it is bound by
data equality only and is never handed to git. ``--check`` runs the binding and
then proves each invariant falsifiable by mutating the record in memory and
requiring the named refusal.

Standard library only. Run isolated with ``-I``.
"""
import argparse
import copy
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
CALIBRATION_PATH = ROOT / "tests/vectors/timing_calibration.json"
MANIFEST_PATH = ROOT / "tests/vectors/manifest.json"
BASELINE_PATH = ROOT / "tests/vectors/vector_pass_baseline.json"
SCHEMA_VERSION = 1
HEX40 = re.compile(r"[0-9a-f]{40}")
IDENTITY_DENOMINATOR = {"upstream_files": 127, "records": 317500, "fail": 0}
BASELINE_KEYS = ("pass", "unsupported", "excluded")


class ContractError(AssertionError):
    """A named refusal: the record cannot back the provenance claim."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def check_calibration(calibration, manifest, baseline):
    """Bind corpus_revision to the manifest by data equality, denominators to the baseline."""
    check(calibration.get("schema_version") == SCHEMA_VERSION,
          "calibration schema_version is not %d" % SCHEMA_VERSION)
    corpus = calibration.get("corpus_revision")
    check(isinstance(corpus, str) and HEX40.fullmatch(corpus) is not None,
          "corpus-revision-malformed: %r is not 40 lowercase hex" % (corpus,))
    # Data equality only: the manifest revision is an upstream corpus SHA that
    # is absent from this object store, so it is never resolved with git.
    check(corpus == manifest.get("revision"),
          "corpus-revision-mismatch: %s != %s" % (corpus, manifest.get("revision")))
    denominator = calibration.get("denominator") or {}
    for key, expected in IDENTITY_DENOMINATOR.items():
        check(denominator.get(key) == expected,
              "denominator-identity: %s %r != %d" % (key, denominator.get(key), expected))
    totals = baseline.get("totals") or {}
    for key in BASELINE_KEYS:
        recorded = denominator.get(key)
        expected = int(totals[key])
        check(isinstance(recorded, int) and not isinstance(recorded, bool)
              and recorded == expected,
              "denominator-drift: %s %r != %d" % (key, recorded, expected))


def calibrations(record):
    """Each case changes exactly one invariant the checker must catch."""
    substitute = "0" * 40
    return [
        ("corpus revision substitution",
         lambda document: document.__setitem__("corpus_revision", substitute)),
        ("records drift",
         lambda document: document["denominator"].__setitem__("records", 317499)),
        ("pass-count drift",
         lambda document: document["denominator"].__setitem__("pass", 60531)),
        ("fail-count drift",
         lambda document: document["denominator"].__setitem__("fail", 1)),
    ]


def check_target():
    calibration = read_json(CALIBRATION_PATH)
    manifest = read_json(MANIFEST_PATH)
    baseline = read_json(BASELINE_PATH)
    check_calibration(calibration, manifest, baseline)
    for name, mutate in calibrations(calibration):
        candidate = copy.deepcopy(calibration)
        mutate(candidate)
        try:
            check_calibration(candidate, manifest, baseline)
        except ContractError as error:
            print("control ok: %s (%s)" % (name, error))
        else:
            raise ContractError("corrupt calibration accepted: " + name)
    print("PASS: phase27_provenance (calibration bound)")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed records (the only action)")
    parser.parse_args(argv)
    try:
        return check_target()
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
