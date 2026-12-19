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
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
CALIBRATION_PATH = ROOT / "tests/vectors/timing_calibration.json"
MANIFEST_PATH = ROOT / "tests/vectors/manifest.json"
BASELINE_PATH = ROOT / "tests/vectors/vector_pass_baseline.json"
CORPUS_CHECK_PATH = ROOT / "evidence/phase27-corpus-check.json"
RTF_REBASELINE_PATH = ROOT / "evidence/phase27-rtf-rebaseline.json"
# The Phase 27 rebaseline record keeps its historical binding to the pre-refresh
# baseline. Plan 35-05 refreshes the live baseline in place, so the record points
# at this frozen byte-for-byte copy rather than the live file.
FROZEN_BASELINE_PATH = ROOT / "evidence/phase27-rtf-baseline-v1.json"
SCHEMA_VERSION = 1
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
CORPUS_BINDINGS = (("checkpoint_record", "checkpoint_record_sha256"),
                   ("corpus_registry", "corpus_registry_sha256"),
                   ("supplementary_record", "supplementary_record_sha256"))
IDENTITY_DENOMINATOR = {"upstream_files": 127, "records": 317500, "fail": 0}
BASELINE_KEYS = ("pass", "unsupported", "excluded")
ALL_ZERO = "0" * 40
# The reachability set for source_revision is exactly the published refs, per
# the Phase 27 provenance decision in 29-CONTEXT.md. The local, never-pushed
# archive/phase-28-history branch deliberately does not count: a required gate
# whose result depends on which local branches a developer keeps is not
# deterministic, so absence is recorded, never passed, and a plain main clone
# stays green.
PUBLISHED_REF_GLOBS = ("refs/heads/main", "refs/remotes/origin/*")


class ContractError(AssertionError):
    """A named refusal: the record cannot back the provenance claim."""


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


def published_tips(root):
    """Every commit a published ref names, from PUBLISHED_REF_GLOBS only."""
    refs = []
    for glob in PUBLISHED_REF_GLOBS:
        result = git(root, "for-each-ref", "--format=%(refname)", glob)
        if result.returncode != 0:
            continue
        refs.extend(line for line in result.stdout.splitlines() if line)
    tips = set()
    for ref in dict.fromkeys(refs):
        result = git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}")
        if result.returncode == 0:
            tips.add(result.stdout.strip())
    return tips


def resolve_source_revision(sha, root):
    """Resolve a recorded revision to exactly one named outcome.

    ``verified`` when reachable from a published ref and an ancestor of HEAD;
    ``not-an-ancestor`` (a named failure) when reachable but outside HEAD's
    history; ``unavailable`` when absent or not reachable from a published ref.
    """
    if not isinstance(sha, str) or HEX40.fullmatch(sha) is None:
        raise ContractError("source-revision-malformed: %r is not 40 lowercase hex"
                            % (sha,))
    if git(root, "cat-file", "-e", sha + "^{commit}").returncode != 0:
        return "unavailable", "source_revision %s is not in the local object store" % sha
    reachable = any(
        git(root, "merge-base", "--is-ancestor", sha, tip).returncode == 0
        for tip in sorted(published_tips(root)))
    if not reachable:
        return ("unavailable",
                "source_revision %s is not reachable from a published ref" % sha)
    if git(root, "merge-base", "--is-ancestor", sha, "HEAD").returncode == 0:
        return "verified", "source_revision %s is an ancestor of HEAD" % sha
    raise ContractError("not-an-ancestor: source_revision %s is reachable from a "
                        "published ref but is not an ancestor of HEAD" % sha)


def check_resolution_controls():
    """Prove each resolver branch in a throwaway repository."""
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        git_value(root, "init", "-b", "main")

        def commit(message):
            git_value(root, "-c", "user.name=control",
                      "-c", "user.email=control.invalid",
                      "commit", "--allow-empty", "-m", message)
            return git_value(root, "rev-parse", "HEAD")

        base = commit("base")
        parent = commit("parent")
        head = commit("head")
        # A side commit off the base is published only as origin/side, so it is
        # reachable from a published ref but outside HEAD's history.
        git_value(root, "checkout", "--quiet", "-b", "side", base)
        outside = commit("side")
        git_value(root, "update-ref", "refs/remotes/origin/side", outside)
        git_value(root, "checkout", "--quiet", "main")
        check(git_value(root, "rev-parse", "HEAD") == head,
              "control repository HEAD drifted from main")
        for name, sha in (("HEAD", head), ("parent commit", parent),
                          ("merge base", base)):
            outcome, detail = resolve_source_revision(sha, root)
            check(outcome == "verified",
                  "control %s resolved %r, not 'verified'" % (name, outcome))
            print("control ok: %s verified (%s)" % (name, detail))
        try:
            resolve_source_revision(outside, root)
        except ContractError as error:
            check("not-an-ancestor" in str(error),
                  "published non-ancestor raised the wrong token: %s" % error)
            print("control ok: published non-ancestor (%s)" % error)
        else:
            raise ContractError("control accepted a published non-ancestor")
        outcome, detail = resolve_source_revision(ALL_ZERO, root)
        check(outcome == "unavailable",
              "all-zero control resolved %r, not 'unavailable'" % outcome)
        print("control ok: absent revision unavailable (%s)" % detail)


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


def sha256_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def check_corpus_check(record, root):
    """Bind each corpus-check record path to its recorded SHA-256."""
    for path_key, digest_key in CORPUS_BINDINGS:
        relative = record.get(path_key)
        recorded = record.get(digest_key)
        check(isinstance(relative, str) and isinstance(recorded, str)
              and HEX64.fullmatch(recorded) is not None,
              "orphan-digest-mismatch: %s is not a full 64-hex digest" % digest_key)
        path = pathlib.Path(root) / relative
        check(path.is_file(),
              "orphan-digest-mismatch: %s is absent (%s)" % (digest_key, relative))
        check(sha256_file(path) == recorded,
              "orphan-digest-mismatch: %s %s" % (digest_key, relative))
    check(record.get("playable_denominator") == 3,
          "orphan-denominator-mismatch: playable_denominator %r != 3"
          % (record.get("playable_denominator"),))
    check(len(record.get("playable") or []) == 3,
          "orphan-denominator-mismatch: playable rows are not 3")
    check(len(record.get("supplementary") or []) == 2,
          "orphan-denominator-mismatch: supplementary rows are not 2")


def rows_by_fixture(baseline):
    return {row["fixture_id"]: row for row in baseline.get("rows") or []}


def check_rtf_rebaseline(record, old_baseline, new_baseline):
    """Bind the rebaseline identities, fixture set and medians to the two baselines."""
    check(record.get("old_measurement_identity_sha256")
          == old_baseline.get("measurement_identity_sha256"),
          "orphan-identity-mismatch: old baseline identity differs")
    check(record.get("new_measurement_identity_sha256")
          == new_baseline.get("measurement_identity_sha256"),
          "orphan-identity-mismatch: new baseline identity differs")
    check(record.get("playable_denominator") == 3,
          "orphan-denominator-mismatch: playable_denominator is not 3")
    check(record.get("floor_rtf") == 1.0,
          "orphan-denominator-mismatch: floor_rtf %r is not 1.0"
          % (record.get("floor_rtf"),))
    check(record.get("max_relative_drop") == 0.1,
          "orphan-denominator-mismatch: max_relative_drop %r is not 0.1"
          % (record.get("max_relative_drop"),))
    old_rows = rows_by_fixture(old_baseline)
    new_rows = rows_by_fixture(new_baseline)
    rebaseline = record.get("rows") or {}
    check(set(rebaseline) == set(old_rows) == set(new_rows),
          "orphan-fixture-set-mismatch: %r != %r"
          % (sorted(rebaseline), sorted(set(old_rows) | set(new_rows))))
    for fixture in sorted(rebaseline):
        row = rebaseline[fixture]
        check(row.get("old_median_rtf") == old_rows[fixture]["median_rtf"],
              "orphan-median-mismatch: %s old_median_rtf" % fixture)
        check(row.get("new_median_rtf") == new_rows[fixture]["median_rtf"],
              "orphan-median-mismatch: %s new_median_rtf" % fixture)
        check(row.get("sample_count") == new_rows[fixture]["sample_count"],
              "orphan-median-mismatch: %s sample_count" % fixture)


def corpus_check_controls(record):
    return [("mutated checkpoint digest",
             lambda document: document.__setitem__(
                 "checkpoint_record_sha256", "0" * 64))]


def rebaseline_controls(record):
    first = sorted(record["rows"])[0]
    return [
        ("mutated median",
         lambda document: document["rows"][first].__setitem__(
             "new_median_rtf", 0.0)),
        ("dropped fixture",
         lambda document: document["rows"].pop(first)),
    ]


def reject_controls(name, apply, *arguments):
    try:
        apply(*arguments)
    except ContractError as error:
        print("control ok: %s (%s)" % (name, error))
    else:
        raise ContractError("corrupt orphan record accepted: " + name)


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

    corpus_check = read_json(CORPUS_CHECK_PATH)
    rebaseline = read_json(RTF_REBASELINE_PATH)
    old_baseline = read_json(pathlib.Path(ROOT) / rebaseline["old_baseline"])
    check(rebaseline.get("new_baseline") == "evidence/phase27-rtf-baseline-v1.json",
          "orphan-baseline-path-mismatch: new_baseline is not the frozen copy")
    new_baseline = read_json(FROZEN_BASELINE_PATH)
    check_corpus_check(corpus_check, ROOT)
    check_rtf_rebaseline(rebaseline, old_baseline, new_baseline)
    for name, mutate in corpus_check_controls(corpus_check):
        candidate = copy.deepcopy(corpus_check)
        mutate(candidate)
        reject_controls(name, check_corpus_check, candidate, ROOT)
    for name, mutate in rebaseline_controls(rebaseline):
        candidate = copy.deepcopy(rebaseline)
        mutate(candidate)
        reject_controls(name, check_rtf_rebaseline,
                        candidate, old_baseline, new_baseline)

    outcome, detail = resolve_source_revision(calibration.get("source_revision"), ROOT)
    print("source_revision outcome: %s (%s)" % (outcome, detail))
    check_resolution_controls()
    summary = ("calibration bound, source_revision %s, orphan records consumed: "
               "phase27-corpus-check, phase27-rtf-rebaseline" % outcome)
    if outcome == "verified":
        print("PASS: phase27_provenance (%s)" % summary)
    else:
        # Absence is recorded, never passed: the contract stays green by exit
        # code, and no PASS token appears anywhere in this run.
        print("RECORDED: phase27_provenance (%s)" % summary)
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
