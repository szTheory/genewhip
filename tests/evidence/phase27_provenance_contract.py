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
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
CALIBRATION_PATH = ROOT / "tests/vectors/timing_calibration.json"
MANIFEST_PATH = ROOT / "tests/vectors/manifest.json"
BASELINE_PATH = ROOT / "tests/vectors/vector_pass_baseline.json"
SCHEMA_VERSION = 1
HEX40 = re.compile(r"[0-9a-f]{40}")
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
    outcome, detail = resolve_source_revision(calibration.get("source_revision"), ROOT)
    print("source_revision outcome: %s (%s)" % (outcome, detail))
    check_resolution_controls()
    summary = "calibration bound, source_revision %s" % outcome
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
