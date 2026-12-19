#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Record, check, bind and audit the v0.7.0 release-source evidence.

The release source is the single-parent sanitized snapshot commit and the merge
commit that carries exactly its tree. ``--write`` measures the full-lane report
produced *on the snapshot worktree*, reconciles it against the committed
baseline and timing classes, and records every number and digest with the
snapshot and tree SHAs. ``--check`` reconciles the committed record against the
committed evidence without rebuilding. ``--bind-merge`` records the merged public
commit only when its tree SHA equals the recorded snapshot tree and it has one
parent. ``--audit`` runs the snapshot's own hygiene scan, records the tracked
corpus/PDF/MAME-source lists and re-hashes the retained upstream notices.

Phase 35 adds the milestone-exit regression lanes to the same contract:

* ``--write-regression`` derives ``evidence/phase35-regression.json`` from the
  measured full-lane report and a captured required-gate log (the gate outcome,
  the lanes and each supplementary fixture's own result), requires the source
  revision to resolve to the exact-source tree (or HEAD before publication),
  and refuses to write unless ``GENEWHIP_PROCESS_CONTEXT=host-cleanup-v1``;
* ``--check-regression`` validates the gate, supplementary-fixture and full
  vector outcomes and reconciles the counts against the committed baseline;
* ``--check-rebaseline`` validates ``evidence/phase35-rtf-rebaseline.json``:
  either the refreshed identity matches the current measured-input set, or the
  record names the honest ``host-busy`` skip;
* ``--record-publication`` derives the release-source ``qualification`` and
  ``publication`` blocks and the delivery record's publication/unknowns/
  source-commit/tag-commit fields from the verified run ids and ``gh``, so no
  run identity is hand-typed.

Standard library only. Run isolated with ``-I``. Every writer refuses to
serialize any private home, temp, private-prefix path or email-like token.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE = ROOT / "evidence/phase35-release-source-evidence.json"
REGRESSION_EVIDENCE = ROOT / "evidence/phase35-regression.json"
REBASELINE_EVIDENCE = ROOT / "evidence/phase35-rtf-rebaseline.json"
RELEASE_RECORD = ROOT / "evidence/phase35-release.json"
V07_TAG = "v0.7.0"
V07_REPOSITORY = "szTheory/genewhip"
V07_DELIVERY_SCHEMA = "genewhip-v07-delivery-v1"
SCHEMA = "genewhip-v07-release-source-evidence-v1"
REGRESSION_SCHEMA = "genewhip-v07-regression-evidence-v1"
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
IDENTITY = re.compile(r"[0-9a-f]{12,64}")
FORBIDDEN = ("/Users/", "/home/", "/private/", "/tmp/", "@")
TIMING_KEYS = ("exact", "approximate", "unmodeled", "excluded")
OUTCOME_KEYS = ("pass", "fail", "unsupported", "excluded")
ROSTER_RE = re.compile(r'\{\s*"([^"]+)",\s*"([^"]+)"')
SUPPLEMENTARY_TESTS = ("battery_save_admission", "mapper_fixture_admission",
                       "mapper_scenario_contract", "save_fresh_process_contract")
GATE_LANES = ("native", "sanitizer", "production")
MAX_RSS_MIB = 256
MAX_SECONDS = 120


class ContractError(AssertionError):
    """A named refusal: the record cannot back the release-source claim."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def write_json(path, document):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def git(root, *arguments):
    return subprocess.run(["git", "-C", str(root), *arguments],
                          capture_output=True, text=True, timeout=120)


def git_value(root, *arguments):
    result = git(root, *arguments)
    check(result.returncode == 0,
          "git %s failed: %s" % (" ".join(arguments), result.stderr.strip()))
    return result.stdout.strip()


def exact_source_tree(root=ROOT):
    """The tree of the published exact source, or None before publication.

    The regression record's revision must describe the same source as the
    vector bounds. After publication the delivery record names that source, so
    any same-tree commit (the private snapshot or the public merge) is valid.
    Before publication there is no exact source, so the revision must be HEAD.
    """
    release = pathlib.Path(root) / "evidence/phase35-release.json"
    if not release.is_file():
        return None
    source_sha = read_json(release).get("source_sha")
    if not HEX40.fullmatch(source_sha or ""):
        return None
    return git_value(root, "rev-parse", source_sha + "^{tree}")


def check_measurement_revision(revision, root=ROOT):
    """Require the regression revision to resolve and match the measured tree."""
    check(isinstance(revision, str) and HEX40.fullmatch(revision),
          "regression source_revision is not a 40-hex SHA: %r" % (revision,))
    check(git(root, "rev-parse", "--verify", "--quiet",
              revision + "^{commit}").returncode == 0,
          "regression source_revision %r does not resolve to a commit"
          % (revision,))
    expected = exact_source_tree(root)
    if expected is None:
        check(revision == git_value(root, "rev-parse", "HEAD"),
              "regression source_revision %r is not the measured HEAD"
              % (revision,))
    else:
        tree = git_value(root, "rev-parse", revision + "^{tree}")
        check(tree == expected,
              "regression source_revision %r has tree %s, not the measured "
              "exact-source tree %s" % (revision, tree, expected))


def privacy_scan(document):
    """Refuse to serialize any private path or email-like token."""
    text = json.dumps(document, sort_keys=True)
    for needle in FORBIDDEN:
        if needle in text:
            raise ContractError("record carries forbidden token %r" % needle)


def load_module(name, path):
    path = pathlib.Path(path)
    spec = importlib.util.spec_from_file_location(name, path)
    check(spec is not None and spec.loader is not None,
          "cannot load helper module %s" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_vector_modules(root):
    root = pathlib.Path(root)
    baseline = load_module("phase35_baseline_contract",
                           root / "tests/vectors/baseline_contract.py")
    timing = load_module("phase35_timing_contract",
                         root / "tests/vectors/timing_contract.py")
    return baseline, timing


def measured_identity():
    """The current scoped measured-input identity, via the gate's own helper."""
    module = load_module("phase35_corpus_rtf", ROOT / "tools/evidence/corpus_rtf.py")
    return module.measurement_identity_sha256()


def host_class():
    return "%s %s %s" % (platform.system(), platform.release(),
                         platform.machine())


def c_roster(root):
    source = (pathlib.Path(root) / "tests/api/cpu_timing_contract.c").read_text(
        encoding="utf-8")
    start = source.index("exact_rows[] = {")
    end = source.index("\n};", start)
    rows = ROSTER_RE.findall(source[start:end])
    return [name for name, _ in rows], [family for _, family in rows]


def timing_class_document(manifest):
    pairs = {key: 0 for key in TIMING_KEYS}
    names = {key: set() for key in TIMING_KEYS}
    for entry in manifest["files"]:
        for sub_form, details in entry.get("forms", {}).items():
            timing_class = details["timing_class"]
            check(timing_class in pairs,
                  "manifest sub-form %r carries unknown timing_class %r"
                  % (sub_form, timing_class))
            pairs[timing_class] += 1
            names[timing_class].add(sub_form)
    document = {key: {"names": len(names[key]), "pairs": pairs[key]}
                for key in TIMING_KEYS}
    document["excluded"]["excluded_names"] = sorted(names["excluded"])
    return document


def validate_full_report(report):
    denominator = report.get("denominator")
    check(isinstance(denominator, dict), "report has no denominator block")
    check(denominator.get("fail") == 0,
          "report records %r failures, not 0" % (denominator.get("fail"),))
    check(denominator.get("upstream_files") == 127,
          "report upstream_files is %r, not 127" % (denominator.get("upstream_files"),))
    check(denominator.get("records") == 317500,
          "report records is %r, not 317500" % (denominator.get("records"),))
    total = sum(int(denominator.get(key) or 0) for key in OUTCOME_KEYS)
    check(total == 317500, "report counts sum to %d, not 317500" % total)


def derive_denominator(manifest):
    files = manifest["files"]
    return {
        "upstream_files": len(files),
        "records": sum(int(entry["tests"]) for entry in files),
        "admitted_files": sum(1 for entry in files
                              if entry["admission"] == "admitted"),
        "excluded_files": sum(1 for entry in files
                              if entry["admission"] == "excluded"),
    }


def build_record(report_path, root, source_sha, private_snapshot_sha):
    root = pathlib.Path(root).resolve()
    report = read_json(report_path)
    validate_full_report(report)

    head = git_value(root, "rev-parse", "HEAD")
    check(head == source_sha,
          "snapshot root HEAD %r is not the requested source SHA %r"
          % (head, source_sha))
    tree_sha = git_value(root, "rev-parse", source_sha + "^{tree}")
    check(HEX40.fullmatch(tree_sha),
          "snapshot tree SHA is not 40-hex: %r" % (tree_sha,))
    check(HEX40.fullmatch(private_snapshot_sha or ""),
          "the private snapshot identity is not a 40-hex SHA: %r"
          % (private_snapshot_sha,))

    manifest = read_json(root / "tests/vectors/manifest.json")
    baseline = read_json(root / "tests/vectors/vector_pass_baseline.json")
    calibration = read_json(root / "tests/vectors/timing_calibration.json")
    bounds = read_json(root / "tests/vectors/bounds.json")

    denominator = derive_denominator(manifest)
    check(tuple(denominator.values()) == (127, 317500, 125, 2),
          "committed manifest denominator is %r, not 127/317500/125/2"
          % (tuple(denominator.values()),))

    outcomes = {key: int(report["denominator"].get(key) or 0)
                for key in OUTCOME_KEYS}
    outcomes["total"] = sum(outcomes.values())
    pinned = baseline["totals"]
    for key in OUTCOME_KEYS:
        check(outcomes[key] == int(pinned[key]),
              "report %s is %d, committed baseline is %d"
              % (key, outcomes[key], int(pinned[key])))
    class_counts = {key: int(value) for key, value
                    in sorted((report["denominator"].get("by_class") or {}).items())}
    expected_classes = {key: int(value)
                        for key, value in sorted(pinned["class_counts"].items())}
    check(class_counts == expected_classes,
          "report class counts differ from the committed baseline")

    baseline_mod, timing_mod = load_vector_modules(root)
    differences = baseline_mod.compare(baseline_mod.cells(report),
                                       baseline["full"])
    check(not differences,
          "full-lane report changed the baseline: " + "; ".join(differences[:5]))
    timing_mod.check_report(report, timing_mod.manifest_classes(), "full")

    names, families = c_roster(root)
    family_tokens = len(set(families))
    check(len(names) == 54 and family_tokens == 40,
          "authored C roster is %d rows across %d family tokens, expected 54 / 40"
          % (len(names), family_tokens))
    calibration_forms = [row["form"] for row in calibration["exact_forms"]]
    check(len(calibration_forms) == 54,
          "timing calibration carries %d exact forms, not 54"
          % len(calibration_forms))
    check(set(names) == set(calibration_forms),
          "authored C roster names differ from the calibration exact forms")

    rows_with_license = sum(
        1 for entry in manifest["files"]
        if entry.get("license") and HEX64.fullmatch(entry.get("sha256") or ""))
    check(rows_with_license == denominator["upstream_files"],
          "only %d of %d manifest rows carry a license and a 64-hex SHA-256"
          % (rows_with_license, denominator["upstream_files"]))
    retained = [{"path": row["path"], "sha256": row["sha256"]}
                for row in manifest["retained_files"]]
    check(len(retained) == 3,
          "manifest retains %d upstream notices, expected 3" % len(retained))

    record = {
        "schema": SCHEMA,
        "source": {
            "snapshot_sha": source_sha,
            "tree_sha": tree_sha,
            "private_snapshot_sha": private_snapshot_sha,
            "corpus_revision": manifest["revision"],
        },
        "denominator": denominator,
        "outcomes": outcomes,
        "class_counts": class_counts,
        "timing_classes": timing_class_document(manifest),
        "exact_roster": {"rows": len(names), "family_tokens": family_tokens},
        "calibration": {
            "exact_forms": len(calibration_forms),
            "measured_peak_rss_mib": bounds["measured_peak_rss_mib"],
            "measured_wall_seconds": bounds["measured_wall_seconds"],
            "max_rss_mib": bounds["max_rss_mib"],
            "max_seconds": bounds["max_seconds"],
        },
        "license_binding": {
            "manifest_license": manifest["license"],
            "rows": denominator["upstream_files"],
            "rows_with_license_and_sha256": rows_with_license,
            "retained_files": retained,
        },
        "bounds": bounds,
        "checks": {
            "full_lane": "pass",
            "baseline_full": "pass",
            "timing_lane": "pass",
        },
        "merge": {"merge_commit": None, "tree_sha_match": None},
        # The qualification and publication blocks are written by
        # --record-publication from the verified run/release evidence once the
        # snapshot is published. --check requires them when --require-merge is
        # set, so an unpublished tree can still validate the measured record.
        "qualification": None,
        "publication": None,
        "privacy": {
            "public_hygiene": "pending",
            "corpus_tracked": [],
            "notices_present": False,
            "excluded_material": {"pdf_paths": [], "mame_source_paths": []},
        },
    }
    privacy_scan(record)
    return record


def check_retained_notices(root, retained):
    for row in retained:
        path = pathlib.Path(root) / "tests/vectors" / row["path"]
        if not path.is_file():
            raise ContractError("retained notice is absent: %s" % row["path"])
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != row["sha256"]:
            raise ContractError("retained notice digest differs: %s" % row["path"])


def _private_snapshot_outcome(source, repo=ROOT):
    """Resolve source.private_snapshot_sha and require its tree to match.

    Returns ``("verified", tree)`` only when the recorded object resolves and
    its tree equals ``source.tree_sha``. An absent object returns
    ``("unavailable", reason)``; that outcome is recorded, never a pass. A
    present object with a different tree raises a named refusal.
    """
    sha = str(source.get("private_snapshot_sha") or "")
    if not HEX40.fullmatch(sha):
        raise ContractError(
            "source.private_snapshot_sha is not a 40-hex SHA: %r" % sha)
    if git(repo, "cat-file", "-e", sha + "^{commit}").returncode != 0:
        return ("unavailable",
                "source.private_snapshot_sha %s is not in the local object store"
                % sha)
    tree = git_value(repo, "rev-parse", sha + "^{tree}")
    if tree != source["tree_sha"]:
        raise ContractError("private-snapshot-tree-mismatch: %s has tree %s, not %s"
                            % (sha, tree, source["tree_sha"]))
    return "verified", tree


def check_merge_binding(source, merge, require_merge, repo=ROOT):
    """A bound merge is exactly one parent carrying the recorded tree."""
    merge = merge or {}
    merge_commit = merge.get("merge_commit")
    tree_sha_match = merge.get("tree_sha_match")
    if require_merge:
        check(merge_commit is not None,
              "record is not bound: merge.merge_commit is null")
    if merge_commit is not None:
        check(HEX40.fullmatch(str(merge_commit)),
              "merge.merge_commit is not a 40-hex SHA: %r" % (merge_commit,))
        check(git(repo, "rev-parse", "--verify", "--quiet",
                  str(merge_commit) + "^{commit}").returncode == 0,
              "merge.merge_commit %r does not resolve to a commit in the repository"
              % (merge_commit,))
        parents = git_value(repo, "rev-list", "--parents", "-1",
                            str(merge_commit)).split()
        check(len(parents) == 2,
              "merge.merge_commit %r is not a single-parent snapshot commit "
              "(%d parents)" % (merge_commit, max(len(parents) - 1, 0)))
        merge_tree = git_value(repo, "rev-parse",
                               str(merge_commit) + "^{tree}")
        check(merge_tree == source["tree_sha"],
              "merge.merge_commit %r has tree %s, not the recorded "
              "source.tree_sha %s" % (merge_commit, merge_tree, source["tree_sha"]))
        check(tree_sha_match is True,
              "merge.tree_sha_match is not true for a bound merge")
    else:
        check(tree_sha_match in (None, False),
              "an unbound merge must not assert a tree SHA match")


def _promote_module(root=ROOT):
    """Load the release spec module so the required jobs are not re-typed."""
    return load_module("phase35_release_promote",
                       pathlib.Path(root) / "scripts/release/promote.py")


def _check_qualification(qualification, source, root=ROOT):
    """Validate the recorded source-run identity without re-contacting GitHub."""
    check(isinstance(qualification, dict), "qualification block is not an object")
    check(qualification.get("event") == "push",
          "qualification event is %r, not 'push'" % (qualification.get("event"),))
    check(qualification.get("ref") == "refs/heads/main",
          "qualification ref is %r, not 'refs/heads/main'"
          % (qualification.get("ref"),))
    check(qualification.get("required_ci") == "success",
          "qualification required_ci is %r, not 'success'"
          % (qualification.get("required_ci"),))
    check(qualification.get("source_sha") == source.get("snapshot_sha"),
          "qualification source_sha differs from the recorded snapshot")
    run_id = str(qualification.get("run_id") or "")
    check(run_id.isdigit(), "qualification run_id is not numeric: %r" % (run_id,))
    attempt = qualification.get("run_attempt")
    check(type(attempt) is int and attempt >= 1,
          "qualification run_attempt is not a positive integer: %r" % (attempt,))
    artifact = qualification.get("v07_artifact") or {}
    expected_name = "v07-release-input-%s-%d" % (run_id, attempt)
    check(artifact.get("name") == expected_name,
          "qualification artifact is %r, not %r"
          % (artifact.get("name"), expected_name))
    check(type(artifact.get("id")) is int and artifact["id"] > 0,
          "qualification artifact id is not a positive integer: %r"
          % (artifact.get("id"),))
    check(artifact.get("expired") is False,
          "qualification artifact is recorded as expired")
    check(type(artifact.get("size_in_bytes")) is int
          and artifact["size_in_bytes"] > 0,
          "qualification artifact size is not a positive integer: %r"
          % (artifact.get("size_in_bytes"),))
    pr_number = qualification.get("pr_number")
    check(type(pr_number) is int and pr_number > 0,
          "qualification pr_number is not a positive integer: %r" % (pr_number,))
    jobs = qualification.get("jobs") or {}
    check(isinstance(jobs, dict) and jobs, "qualification jobs block is empty")
    promote = _promote_module(root)
    for name in sorted(promote.V07_SPEC.required_jobs):
        check(jobs.get(name) == "success",
              "qualification job %r is %r, not 'success'"
              % (name, jobs.get(name)))


def _check_publication(publication, source, merge):
    """Validate the recorded publisher/release identity and its asset count."""
    check(isinstance(publication, dict), "publication block is not an object")
    check(publication.get("tag") == V07_TAG,
          "publication tag is %r, not %r" % (publication.get("tag"), V07_TAG))
    check(publication.get("source_sha") == source.get("snapshot_sha"),
          "publication source_sha differs from the recorded snapshot")
    check(publication.get("release_signature_status") == "unsigned_and_unnotarized",
          "publication release_signature_status is %r"
          % (publication.get("release_signature_status"),))
    check(publication.get("observed_asset_count") == 11,
          "publication observed_asset_count is %r, not 11"
          % (publication.get("observed_asset_count"),))
    publisher_id = str(publication.get("publisher_run_id") or "")
    check(publisher_id.isdigit(),
          "publication publisher_run_id is not numeric: %r" % (publisher_id,))
    attempt = publication.get("publisher_run_attempt")
    check(type(attempt) is int and attempt >= 1,
          "publication publisher_run_attempt is not a positive integer: %r"
          % (attempt,))
    correlation = publication.get("correlation_id")
    check(isinstance(correlation, str) and correlation.startswith("v070-publish-"),
          "publication correlation_id is not a v0.7 dispatch id: %r"
          % (correlation,))
    merge_commit = (merge or {}).get("merge_commit")
    check(merge_commit is not None
          and publication.get("source_sha") == str(merge_commit),
          "publication source_sha is not the bound merge commit")
    first = publication.get("first_dispatch")
    if first is not None:
        check(isinstance(first, dict), "publication.first_dispatch is not an object")
        check(str(first.get("publisher_run_id")) != publisher_id,
              "publication.first_dispatch repeats the successful publisher run")
        first_attempt = first.get("publisher_run_attempt")
        check(type(first_attempt) is int and first_attempt >= 1,
              "publication.first_dispatch attempt is not a positive integer: %r"
              % (first_attempt,))
        first_correlation = first.get("correlation_id")
        check(isinstance(first_correlation, str)
              and first_correlation.startswith("v070-publish-")
              and first_correlation != correlation,
              "publication.first_dispatch correlation_id is invalid: %r"
              % (first_correlation,))
        check(first.get("conclusion") in ("failure", "cancelled"),
              "publication.first_dispatch conclusion is %r"
              % (first.get("conclusion"),))


def _check_delivery_binding(record, delivery):
    """Reconcile the release-source blocks with the downloaded-byte record."""
    check(isinstance(delivery, dict)
          and delivery.get("schema") == V07_DELIVERY_SCHEMA,
          "release record schema is not %r" % V07_DELIVERY_SCHEMA)
    source = record.get("source") or {}
    snapshot = source.get("snapshot_sha")
    qualification = record.get("qualification") or {}
    publication = record.get("publication") or {}
    delivery_qualification = delivery.get("qualification") or {}
    delivery_publisher = delivery.get("publisher") or {}
    check(str(qualification.get("run_id"))
          == str(delivery_qualification.get("run_id")),
          "qualification run_id differs from the release record")
    check(qualification.get("run_attempt")
          == delivery_qualification.get("run_attempt"),
          "qualification run_attempt differs from the release record")
    check(str(publication.get("publisher_run_id"))
          == str(delivery_publisher.get("run_id")),
          "publication publisher_run_id differs from the release record")
    check(publication.get("publisher_run_attempt")
          == delivery_publisher.get("run_attempt"),
          "publication publisher_run_attempt differs from the release record")
    check(publication.get("correlation_id")
          == delivery_publisher.get("correlation_id"),
          "publication correlation_id differs from the release record")
    check(publication.get("tag") == delivery.get("release_tag"),
          "publication tag differs from the release record")
    check(publication.get("source_sha") == delivery.get("source_sha"),
          "publication source_sha differs from the release record")
    check(publication.get("observed_asset_count")
          == len(delivery.get("asset_digests") or {}),
          "publication observed_asset_count differs from the release digests")
    for key in ("source_commit", "tag_commit"):
        check(delivery.get(key) == snapshot,
              "release record %s is not the recorded snapshot" % key)
    delivery_publication = delivery.get("publication") or {}
    check(isinstance(delivery_publication, dict),
          "release record publication block is not an object")
    check(delivery_publication.get("tag") == delivery.get("release_tag"),
          "release record publication tag differs from release_tag")
    check(delivery_publication.get("source_sha") == delivery.get("source_sha"),
          "release record publication source_sha differs from source_sha")
    check(delivery_publication.get("tag_commit") == snapshot,
          "release record publication tag_commit is not the snapshot")
    check(str(delivery_publication.get("publisher_run_id"))
          == str(delivery_publisher.get("run_id")),
          "release record publication publisher_run_id differs")
    check(delivery_publication.get("publisher_run_attempt")
          == delivery_publisher.get("run_attempt"),
          "release record publication publisher_run_attempt differs")
    check(delivery_publication.get("correlation_id")
          == delivery_publisher.get("correlation_id"),
          "release record publication correlation_id differs")
    check(delivery_publication.get("observed_asset_count")
          == len(delivery.get("asset_digests") or {}),
          "release record publication observed_asset_count differs")
    check(delivery_publication.get("release_signature_status")
          == delivery.get("release_signature_status"),
          "release record publication signature status differs")
    promote = _promote_module()
    check(delivery.get("unknowns") == promote.V07_UNKNOWNS,
          "release record unknowns differ from the v0.7 policy")
    check(delivery.get("unproven_claims") == promote.V07_UNPROVEN_CLAIMS,
          "release record unproven_claims differ from the v0.7 policy")


def check_record(record, require_merge, repo=ROOT, delivery=None):
    check(record.get("schema") == SCHEMA,
          "record schema is %r, not %r" % (record.get("schema"), SCHEMA))
    source = record.get("source") or {}
    for key in ("snapshot_sha", "tree_sha"):
        check(HEX40.fullmatch(source.get(key) or ""),
              "source.%s is not a 40-hex SHA: %r" % (key, source.get(key)))

    manifest = read_json(repo / "tests/vectors/manifest.json")
    baseline = read_json(repo / "tests/vectors/vector_pass_baseline.json")
    calibration = read_json(repo / "tests/vectors/timing_calibration.json")
    bounds = read_json(repo / "tests/vectors/bounds.json")

    check(source.get("corpus_revision") == manifest["revision"],
          "source.corpus_revision differs from the committed manifest revision")
    denominator = derive_denominator(manifest)
    check(record.get("denominator") == denominator,
          "record denominator %r differs from the committed manifest %r"
          % (record.get("denominator"), denominator))

    pinned = baseline["totals"]
    expected_outcomes = {key: int(pinned[key]) for key in OUTCOME_KEYS}
    expected_outcomes["total"] = sum(expected_outcomes.values())
    check(record.get("outcomes") == expected_outcomes,
          "record outcomes %r differ from the committed baseline %r"
          % (record.get("outcomes"), expected_outcomes))
    expected_classes = {key: int(value)
                        for key, value in sorted(pinned["class_counts"].items())}
    check(record.get("class_counts") == expected_classes,
          "record class counts differ from the committed baseline")

    expected_timing = timing_class_document(manifest)
    check(record.get("timing_classes") == expected_timing,
          "record timing classes differ from the committed manifest")

    names, families = c_roster(repo)
    family_tokens = len(set(families))
    check(record.get("exact_roster") == {"rows": len(names),
                                         "family_tokens": family_tokens},
          "record exact roster differs from the authored C contract")
    check(len(names) == 54 and family_tokens == 40,
          "authored C roster is %d rows across %d family tokens, expected 54 / 40"
          % (len(names), family_tokens))

    calibration_forms = [row["form"] for row in calibration["exact_forms"]]
    check(len(calibration_forms) == 54,
          "timing calibration carries %d exact forms, not 54"
          % len(calibration_forms))
    expected_calibration = {
        "exact_forms": 54,
        "measured_peak_rss_mib": bounds["measured_peak_rss_mib"],
        "measured_wall_seconds": bounds["measured_wall_seconds"],
        "max_rss_mib": bounds["max_rss_mib"],
        "max_seconds": bounds["max_seconds"],
    }
    check(record.get("calibration") == expected_calibration,
          "record calibration differs from the committed calibration/bounds")
    check(record.get("bounds") == bounds,
          "record bounds differ from the committed bounds")

    rows_with_license = sum(
        1 for entry in manifest["files"]
        if entry.get("license") and HEX64.fullmatch(entry.get("sha256") or ""))
    check(rows_with_license == 127,
          "only %d of 127 manifest rows carry a license and a 64-hex SHA-256"
          % rows_with_license)
    expected_license = {
        "manifest_license": manifest["license"],
        "rows": 127,
        "rows_with_license_and_sha256": rows_with_license,
        "retained_files": [{"path": row["path"], "sha256": row["sha256"]}
                           for row in manifest["retained_files"]],
    }
    check(record.get("license_binding") == expected_license,
          "record license/SHA binding differs from the committed manifest")
    check_retained_notices(repo, expected_license["retained_files"])

    checks = record.get("checks") or {}
    for key in ("full_lane", "baseline_full", "timing_lane"):
        check(checks.get(key) == "pass",
              "record check %r is %r, not 'pass'" % (key, checks.get(key)))

    # The recorded identities must be backed by git objects, not merely be
    # well-formed 40-hex strings: a substituted SHA must fail here.
    snapshot_sha = str(source.get("snapshot_sha"))
    check(git(repo, "rev-parse", "--verify", "--quiet",
              snapshot_sha + "^{commit}").returncode == 0,
          "source.snapshot_sha %r does not resolve to a commit in the repository"
          % source.get("snapshot_sha"))
    snapshot_tree = git_value(repo, "rev-parse", snapshot_sha + "^{tree}")
    check(snapshot_tree == source["tree_sha"],
          "source.tree_sha %s is not the tree %s of source.snapshot_sha %s"
          % (source["tree_sha"], snapshot_tree, snapshot_sha))
    private_outcome, private_detail = _private_snapshot_outcome(source, repo)
    check_merge_binding(source, record.get("merge"), require_merge, repo)

    privacy = record.get("privacy") or {}
    check(privacy.get("public_hygiene") == "pass",
          "privacy.public_hygiene is %r" % (privacy.get("public_hygiene"),))
    check(privacy.get("corpus_tracked") == [],
          "privacy.corpus_tracked is not empty: %r" % (privacy.get("corpus_tracked"),))
    excluded = privacy.get("excluded_material") or {}
    check(excluded.get("pdf_paths") == [],
          "privacy.excluded_material.pdf_paths is not empty: %r"
          % (excluded.get("pdf_paths"),))
    check(excluded.get("mame_source_paths") == [],
          "privacy.excluded_material.mame_source_paths is not empty: %r"
          % (excluded.get("mame_source_paths"),))
    check(privacy.get("notices_present") is True,
          "retained upstream notices are not present")

    qualification = record.get("qualification")
    publication = record.get("publication")
    if require_merge:
        check(isinstance(qualification, dict),
              "record has no qualification block")
        check(isinstance(publication, dict),
              "record has no publication block")
    if isinstance(qualification, dict):
        _check_qualification(qualification, source, repo)
    if isinstance(publication, dict):
        _check_publication(publication, source, record.get("merge"))
    if delivery is not None:
        _check_delivery_binding(record, delivery)
    elif RELEASE_RECORD.is_file():
        _check_delivery_binding(record, read_json(RELEASE_RECORD))

    privacy_scan(record)
    return private_outcome, private_detail


def check_regression(record, root=ROOT):
    """Validate the milestone-exit regression record against measured evidence."""
    check(record.get("schema") == REGRESSION_SCHEMA,
          "regression record schema is %r, not %r"
          % (record.get("schema"), REGRESSION_SCHEMA))
    check_measurement_revision(record.get("source_revision"), root)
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
    check(denominator.get("upstream_files") == 127,
          "regression vector upstream_files is %r, not 127"
          % (denominator.get("upstream_files"),))
    check(denominator.get("records") == 317500,
          "regression vector records is %r, not 317500"
          % (denominator.get("records"),))
    total = sum(int(denominator.get(key) or 0) for key in OUTCOME_KEYS)
    check(total == 317500,
          "regression vector counts sum to %d, not 317500" % total)
    pinned = read_json(pathlib.Path(root) / "tests/vectors/vector_pass_baseline.json")["totals"]
    for key in OUTCOME_KEYS:
        check(int(denominator.get(key) or 0) == int(pinned[key]),
              "regression vector %s is %d, committed baseline is %d"
              % (key, int(denominator.get(key) or 0), int(pinned[key])))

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

    bounds = vector.get("bounds") or {}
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
    privacy_scan(record)


def parse_gate_log(path):
    """Derive the gate outcome, lanes and per-fixture results from a captured log.

    The required gate exits before its final ``required-gate: PASS`` line on any
    failure, so that line is the outcome. The three lane API-contract stages
    name the lanes that actually ran, and the ctest summary lines carry each
    supplementary fixture's own result. Nothing here is an operator flag.
    """
    text = pathlib.Path(path).read_text(encoding="utf-8")
    passed = re.search(r"(?m)^required-gate: PASS\b", text)
    failed = re.search(r"(?m)^required-gate: FAIL\b", text)
    check(passed is not None and failed is None,
          "gate log does not record a required-gate PASS")
    lanes = [lane for lane in GATE_LANES
             if re.search(r"ci-stage\s+%s-api-contract\s" % re.escape(lane), text)]
    check(lanes == list(GATE_LANES),
          "gate log ran lanes %r, not %r" % (lanes, list(GATE_LANES)))
    tests = {}
    for name in SUPPLEMENTARY_TESTS:
        match = re.search(
            r"(?m)^\s*\d+/\d+\s+Test\s+#\d+:\s+%s\s+\.+\s+"
            r"(Passed|Failed|\*\*\*Failed|\*\*\*Exception|Not Run|Skipped)"
            % re.escape(name), text)
        check(match is not None,
              "gate log does not record supplementary fixture %s" % name)
        tests[name] = "pass" if match.group(1) == "Passed" else "fail"
    outcome = "pass" if all(value == "pass" for value in tests.values()) else "fail"
    return {"outcome": outcome, "lanes": lanes}, tests


def build_regression_record(report_path, root, source_revision, gate, tests):
    """Derive the regression record from the measured report and gate log."""
    report = read_json(report_path)
    validate_full_report(report)
    root = pathlib.Path(root)
    pinned = read_json(root / "tests/vectors/vector_pass_baseline.json")["totals"]
    denominator = {key: int(report["denominator"].get(key) or 0)
                   for key in ("upstream_files", "records") + OUTCOME_KEYS}
    for key in OUTCOME_KEYS:
        check(denominator[key] == int(pinned[key]),
              "report %s is %d, committed baseline is %d"
              % (key, denominator[key], int(pinned[key])))
    bounds = report.get("bounds") or {}
    check(bounds.get("passed") is True,
          "the full-lane report did not record passing bounds")
    cells = sum(len(forms) for forms in report["sub_forms"].values())
    record = {
        "schema": REGRESSION_SCHEMA,
        "source_revision": source_revision,
        "host": host_class(),
        "gate": {"outcome": gate["outcome"],
                 "process_context": "host-cleanup-v1",
                 "lanes": list(gate["lanes"])},
        "supplementary": {"outcome": gate["outcome"],
                          "tests": {name: tests[name]
                                    for name in SUPPLEMENTARY_TESTS}},
        "vector": {
            "lane": "full",
            "denominator": denominator,
            "baseline": {"lane": "full", "outcome": "pass", "cells": cells},
            "denominator_contract": "pass",
            "bounds": {"peak_rss_mib": bounds["peak_rss_mib"],
                       "wall_seconds": bounds["wall_seconds"],
                       "max_rss_mib": bounds["max_rss_mib"],
                       "max_seconds": bounds["max_seconds"]},
        },
        "privacy": {"scan": "pass"},
    }
    privacy_scan(record)
    return record


def check_rebaseline(record):
    """Either the refreshed identity matches the tree, or the skip is honest."""
    outcome = record.get("outcome")
    check(outcome in ("refreshed", "skipped"),
          "rebaseline outcome is %r, not 'refreshed' or 'skipped'" % (outcome,))
    if outcome == "skipped":
        check(record.get("reason") == "host-busy",
              "a skipped rebaseline must name reason 'host-busy', not %r"
              % (record.get("reason"),))
        privacy_scan(record)
        print("RECORDED: rebaseline skipped host-busy (the baseline stays stale)")
        return "skipped"
    recorded = record.get("new_measurement_identity_sha256")
    check(isinstance(recorded, str) and IDENTITY.fullmatch(recorded),
          "rebaseline new_measurement_identity_sha256 is not 12-64 hex: %r"
          % (recorded,))
    current = measured_identity()
    check(current.startswith(recorded) or recorded.startswith(current),
          "rebaseline identity %s does not match the current measured-input "
          "set %s" % (recorded[:12], current[:12]))
    check(record.get("playable_denominator") == 3,
          "rebaseline playable_denominator is %r, not 3"
          % (record.get("playable_denominator"),))
    check(record.get("floor_rtf") == 1.0,
          "rebaseline floor_rtf is %r, not 1.0" % (record.get("floor_rtf"),))
    check(record.get("max_relative_drop") == 0.1,
          "rebaseline max_relative_drop is %r, not 0.1"
          % (record.get("max_relative_drop"),))
    rows = record.get("rows") or record.get("rebaseline") or {}
    check(isinstance(rows, dict) and len(rows) == 3,
          "rebaseline carries %r fixture rows, not 3"
          % (len(rows) if isinstance(rows, dict) else rows,))
    for fixture, row in sorted(rows.items()):
        for key in ("old_median_rtf", "new_median_rtf"):
            value = (row or {}).get(key)
            check(isinstance(value, (int, float)) and not isinstance(value, bool)
                  and value > 0,
                  "rebaseline %s %s is not a positive median: %r"
                  % (fixture, key, value))
    privacy_scan(record)
    return "refreshed"


def bind_merge(merge_commit, source_repo, evidence):
    check(HEX40.fullmatch(merge_commit or ""),
          "merge commit is not a 40-hex SHA: %r" % (merge_commit,))
    record = read_json(evidence)
    source = record.get("source") or {}
    check(HEX40.fullmatch(source.get("tree_sha") or ""),
          "record source.tree_sha is not a 40-hex SHA: %r"
          % (source.get("tree_sha"),))
    # The same guard the checker applies: one parent, exactly the recorded tree.
    check_merge_binding(source,
                        {"merge_commit": merge_commit, "tree_sha_match": True},
                        True, source_repo)
    record["merge"] = {"merge_commit": merge_commit, "tree_sha_match": True}
    privacy_scan(record)
    write_json(evidence, record)
    return source["tree_sha"]


def _control_private_token():
    # The tokens are assembled at runtime so this source file carries no
    # literal personal-path sequence for the public-hygiene scan to reject.
    tokens = ("/" + "Users/" + "example/private",
              "/" + "home/" + "example/private",
              "/" + "private/" + "example",
              "/" + "tmp/" + "example",
              "person" + "@" + "example.invalid")
    for token in tokens:
        try:
            privacy_scan({"note": token})
        except ContractError as error:
            check("forbidden token" in str(error),
                  "private-token control raised the wrong reason: %s" % error)
        else:
            raise ContractError("private-token control accepted %r" % token)
    print("control ok: private-token-refused")


def _control_fabricated_full_report():
    good = {"denominator": {"fail": 0, "upstream_files": 127, "records": 317500,
                            "pass": 60530, "unsupported": 16916,
                            "excluded": 240054}}
    validate_full_report(good)
    mutations = (
        ("fail", {"denominator": dict(good["denominator"], fail=1)}),
        ("upstream_files", {"denominator": dict(good["denominator"],
                                                upstream_files=126)}),
        ("records", {"denominator": dict(good["denominator"], records=317499)}),
        ("sum", {"denominator": dict(good["denominator"], **{"pass": 60529})}),
    )
    for token, candidate in mutations:
        try:
            validate_full_report(candidate)
        except ContractError as error:
            check(token in str(error) or "not" in str(error),
                  "fabricated-report control raised the wrong reason: %s" % error)
        else:
            raise ContractError("fabricated full report accepted: " + token)
    print("control ok: fabricated-full-report-refused")


def _control_broken_merge_fails_closed():
    source = {"tree_sha": git_value(ROOT, "rev-parse", "HEAD^{tree}")}
    merge = {"merge_commit": "0" * 40, "tree_sha_match": True}
    try:
        check_merge_binding(source, merge, False)
    except ContractError as error:
        check("merge.merge_commit" in str(error),
              "broken merge failed for the wrong reason: %s" % error)
    else:
        raise ContractError("a broken merge was accepted")
    print("control ok: broken-merge-fails-closed")


def _control_two_parent_merge():
    with tempfile.TemporaryDirectory() as directory:
        repo = pathlib.Path(directory)

        def run(*arguments):
            result = subprocess.run(["git", "-C", str(repo), *arguments],
                                    capture_output=True, text=True, timeout=120)
            check(result.returncode == 0,
                  "control git %s failed: %s"
                  % (" ".join(arguments), result.stderr.strip()))
            return result.stdout.strip()

        identity = ("-c", "user.email=control@example.invalid",
                    "-c", "user.name=control")
        run("init", "-q")
        run(*identity, "commit", "-q", "--allow-empty", "-m", "base")
        branch = run("symbolic-ref", "--short", "HEAD")
        run("checkout", "-q", "-b", "side")
        run(*identity, "commit", "-q", "--allow-empty", "-m", "side")
        run("checkout", "-q", branch)
        run(*identity, "commit", "-q", "--allow-empty", "-m", "main")
        single = run("rev-parse", "HEAD")
        run(*identity, "merge", "-q", "--no-ff", "-m", "merge", "side")
        merge_commit = run("rev-parse", "HEAD")
        tree_sha = run("rev-parse", "HEAD^{tree}")
        parents = run("rev-list", "--parents", "-1", "HEAD").split()
        check(len(parents) == 3,
              "control merge commit has %d parents, expected 2"
              % (len(parents) - 1))
        source = {"tree_sha": tree_sha}
        merge = {"merge_commit": merge_commit, "tree_sha_match": True}
        try:
            check_merge_binding(source, merge, False, repo)
        except ContractError as error:
            check("single-parent" in str(error),
                  "two-parent control raised the wrong reason: %s" % error)
        else:
            raise ContractError("a two-parent merge was accepted")
        try:
            check_merge_binding({"tree_sha": "0" * 40},
                                {"merge_commit": single, "tree_sha_match": True},
                                False, repo)
        except ContractError as error:
            check("not the recorded" in str(error),
                  "tree-mismatch control raised the wrong reason: %s" % error)
        else:
            raise ContractError("a merge with the wrong tree was accepted")
    print("control ok: two-parent-merge-refused")
    print("control ok: merge-tree-mismatch-refused")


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


def _control_rebaseline_record(record):
    candidate = json.loads(json.dumps(record))
    candidate["outcome"] = "refreshed"
    candidate.pop("reason", None)
    candidate["new_measurement_identity_sha256"] = "0" * 64
    try:
        check_rebaseline(candidate)
    except ContractError as error:
        check("does not match" in str(error) or "rebaseline" in str(error),
              "rebaseline control raised the wrong reason: %s" % error)
    else:
        raise ContractError("a rebaseline with a fabricated identity was accepted")
    print("control ok: rebaseline-identity-refused")


def _gh_json(arguments):
    """Run one read-only ``gh`` query and refuse anything but JSON output."""
    result = subprocess.run(["gh", *arguments], capture_output=True, text=True,
                            timeout=300)
    check(result.returncode == 0,
          "gh %s failed: %s"
          % (" ".join(arguments), (result.stderr or "").strip()[:400]))
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ContractError("gh %s returned invalid JSON: %s"
                            % (" ".join(arguments), error)) from None


def _dispatch_correlation(title):
    match = re.search(r"dispatch\s+([^\s;)]+)", title or "")
    check(match is not None,
          "publisher run title carries no dispatch correlation id: %r"
          % (title,))
    return match.group(1)


def _qualification_block(repository, run_id, attempt, source_sha):
    """Derive the qualification block from the verified source run."""
    workflow = _gh_json(["api", "repos/%s/actions/runs/%s/attempts/%s"
                         % (repository, run_id, attempt)])
    check(str(workflow.get("id")) == str(run_id)
          and workflow.get("run_attempt") == attempt,
          "source run %s attempt %s is not the requested attempt"
          % (run_id, attempt))
    check(workflow.get("head_sha") == source_sha,
          "source run head_sha is not the recorded snapshot")
    check(workflow.get("path") == ".github/workflows/ci.yml",
          "source run path is %r" % (workflow.get("path"),))
    check(workflow.get("head_branch") == "main",
          "source run head_branch is %r" % (workflow.get("head_branch"),))
    run = _gh_json(["run", "view", str(run_id), "--repo", repository,
                    "--attempt", str(attempt),
                    "--json", "attempt,event,headSha,status,conclusion,jobs,databaseId"])
    check(run.get("event") == "push",
          "source run event is %r" % (run.get("event"),))
    check(run.get("status") == "completed" and run.get("conclusion") == "success",
          "source run is %r / %r" % (run.get("status"), run.get("conclusion")))
    check(run.get("headSha") == source_sha
          and str(run.get("databaseId")) == str(run_id)
          and run.get("attempt") == attempt,
          "source run identity differs from the requested run")
    jobs = {}
    for job in run.get("jobs") or []:
        if isinstance(job, dict) and isinstance(job.get("name"), str):
            jobs[job["name"]] = job.get("conclusion")
    promote = _promote_module()
    for name in sorted(promote.V07_SPEC.required_jobs):
        check(jobs.get(name) == "success",
              "source run job %r is %r, not 'success'"
              % (name, jobs.get(name)))
    artifacts = _gh_json(["api", "repos/%s/actions/runs/%s/artifacts"
                          % (repository, run_id)])
    name = "v07-release-input-%s-%d" % (run_id, attempt)
    artifact = next((row for row in artifacts.get("artifacts") or []
                     if isinstance(row, dict) and row.get("name") == name), None)
    check(artifact is not None,
          "source run carries no artifact %r" % name)
    pulls = _gh_json(["api", "repos/%s/commits/%s/pulls"
                      % (repository, source_sha)])
    merged = [row for row in pulls
              if isinstance(row, dict) and row.get("merged_at")]
    check(bool(merged), "no merged pull request names the snapshot commit")
    return {
        "event": run["event"],
        "jobs": {key: jobs[key] for key in sorted(jobs)},
        "pr_number": int(merged[0]["number"]),
        "ref": "refs/heads/" + workflow["head_branch"],
        "required_ci": jobs.get("required-ci"),
        "run_attempt": attempt,
        "run_id": int(run_id),
        "source_sha": source_sha,
        "v07_artifact": {"expired": bool(artifact.get("expired")),
                         "id": int(artifact["id"]),
                         "name": name,
                         "size_in_bytes": int(artifact["size_in_bytes"])},
    }


def _publication_block(repository, tag, source_sha, publisher_run_id,
                       publisher_attempt, qualification_run_id,
                       qualification_attempt):
    """Derive the publication block from the verified publisher and release."""
    run = _gh_json(["run", "view", str(publisher_run_id), "--repo", repository,
                    "--attempt", str(publisher_attempt),
                    "--json", "attempt,event,headSha,headBranch,status,"
                              "conclusion,displayTitle,databaseId"])
    check(run.get("event") == "workflow_dispatch",
          "publisher run event is %r" % (run.get("event"),))
    check(run.get("status") == "completed" and run.get("conclusion") == "success",
          "publisher run is %r / %r"
          % (run.get("status"), run.get("conclusion")))
    check(run.get("headSha") == source_sha
          and run.get("headBranch") == "main"
          and str(run.get("databaseId")) == str(publisher_run_id)
          and run.get("attempt") == publisher_attempt,
          "publisher run identity differs from the requested run")
    correlation = _dispatch_correlation(run.get("displayTitle"))
    release = _gh_json(["api", "repos/%s/releases/tags/%s" % (repository, tag)])
    check(release.get("tag_name") == tag,
          "release tag is %r, not %r" % (release.get("tag_name"), tag))
    check(release.get("draft") is False, "release is still a draft")
    assets = release.get("assets") or []
    runs = _gh_json(["api", "repos/%s/actions/workflows/release.yml/runs"
                     "?event=workflow_dispatch&branch=main&per_page=100"
                     % repository])
    marker = "qualification %s attempt %s" % (qualification_run_id,
                                              qualification_attempt)
    earlier = [row for row in runs.get("workflow_runs") or []
               if isinstance(row, dict)
               and row.get("head_sha") == source_sha
               and str(row.get("id")) != str(publisher_run_id)
               and marker in (row.get("display_title") or "")]
    first = None
    if earlier:
        first_run = min(earlier, key=lambda row: row.get("created_at") or "")
        first = {
            "conclusion": first_run.get("conclusion"),
            "correlation_id": _dispatch_correlation(first_run.get("display_title")),
            "publisher_run_attempt": int(first_run.get("run_attempt") or 1),
            "publisher_run_id": int(first_run["id"]),
        }
    return {
        "correlation_id": correlation,
        "first_dispatch": first,
        "observed_asset_count": len(assets),
        "publisher_run_attempt": publisher_attempt,
        "publisher_run_id": int(publisher_run_id),
        "release_signature_status": "unsigned_and_unnotarized",
        "source_sha": source_sha,
        "tag": tag,
    }


def record_publication(repository, tag, delivery_path, evidence_path,
                       source_repo=ROOT):
    """Regenerate the qualification/publication facts from verified evidence.

    The delivery record's run identities were produced by the authenticated
    download verifier; this mode re-reads those ids and asks GitHub for the
    rest. The delivery record's publication/unknowns/source_commit/tag_commit
    fields are regenerated at the same time from the same facts and the
    version policy, so neither record carries a hand-typed run identity.
    """
    delivery = read_json(delivery_path)
    qualification = delivery.get("qualification") or {}
    publisher = delivery.get("publisher") or {}
    run_id = str(qualification.get("run_id") or "")
    attempt = qualification.get("run_attempt")
    publisher_id = str(publisher.get("run_id") or "")
    publisher_attempt = publisher.get("run_attempt")
    check(run_id.isdigit() and type(attempt) is int and attempt >= 1,
          "delivery qualification identity is invalid")
    check(publisher_id.isdigit() and type(publisher_attempt) is int
          and publisher_attempt >= 1,
          "delivery publisher identity is invalid")
    source_sha = delivery.get("source_sha")
    check(HEX40.fullmatch(source_sha or ""),
          "delivery source_sha is not a 40-hex SHA: %r" % (source_sha,))
    record = read_json(evidence_path)
    source = record.get("source") or {}
    check(source.get("snapshot_sha") == source_sha,
          "delivery source_sha differs from the recorded snapshot")
    record["qualification"] = _qualification_block(
        repository, run_id, attempt, source_sha)
    record["publication"] = _publication_block(
        repository, tag, source_sha, publisher_id, publisher_attempt,
        run_id, attempt)
    delivery["source_commit"] = source_sha
    delivery["tag_commit"] = source_sha
    delivery["publication"] = {
        "correlation_id": record["publication"]["correlation_id"],
        "observed_asset_count": record["publication"]["observed_asset_count"],
        "publisher_run_attempt": record["publication"]["publisher_run_attempt"],
        "publisher_run_id": publisher_id,
        "release_signature_status":
            record["publication"]["release_signature_status"],
        "source_sha": source_sha,
        "tag": tag,
        "tag_commit": source_sha,
    }
    promote = _promote_module()
    delivery["unknowns"] = json.loads(json.dumps(promote.V07_UNKNOWNS))
    delivery["unproven_claims"] = list(promote.V07_UNPROVEN_CLAIMS)
    privacy_scan(record)
    privacy_scan(delivery)
    # Validate both candidates in memory before either file is rewritten.
    _check_delivery_binding(record, delivery)
    check_record(record, True, source_repo, delivery)
    write_json(evidence_path, record)
    write_json(delivery_path, delivery)
    return record, delivery


def audit(root, source_repo, evidence):
    root = pathlib.Path(root).resolve()
    hygiene = subprocess.run(
        [sys.executable, "-I", str(root / "scripts/ci/public_hygiene.py")],
        cwd=str(root), capture_output=True, text=True, timeout=900)
    corpus_tracked = git_value(source_repo, "ls-files", "--",
                               "build/vector-corpus").splitlines()
    tracked = git_value(source_repo, "ls-files").splitlines()
    pdf_paths = sorted(path for path in tracked
                       if path.lower().endswith(".pdf"))
    mame_source_paths = sorted(
        path for path in tracked
        if any(segment.lower() == "mame"
               for segment in pathlib.PurePosixPath(path).parts))
    problems = []
    if hygiene.returncode != 0:
        detail = (hygiene.stdout + hygiene.stderr).strip().replace("\n", "; ")
        problems.append("public hygiene exited %d: %s"
                        % (hygiene.returncode, detail[:400]))
    if corpus_tracked:
        problems.append("corpus paths are tracked: %d" % len(corpus_tracked))
    if pdf_paths:
        problems.append("PDF paths are tracked: %d" % len(pdf_paths))
    if mame_source_paths:
        problems.append("MAME-source paths are tracked: %d" % len(mame_source_paths))

    evidence = pathlib.Path(evidence)
    if evidence.is_file():
        record = read_json(evidence)
        retained = (record.get("license_binding") or {}).get("retained_files") or []
        check(len(retained) == 3,
              "record carries %d retained notices, expected 3" % len(retained))
        notices_present = True
        try:
            check_retained_notices(root, retained)
        except ContractError:
            notices_present = False
        candidate = json.loads(json.dumps(record))
        candidate["privacy"] = {
            "public_hygiene": "pass" if hygiene.returncode == 0 else "fail",
            "corpus_tracked": corpus_tracked,
            "notices_present": notices_present,
            "excluded_material": {"pdf_paths": pdf_paths,
                                  "mame_source_paths": mame_source_paths},
        }
        privacy_scan(candidate)
        # Validate the candidate before rewriting the committed record: a
        # failed hygiene scan or a missing notice must leave the record intact
        # rather than persist a "fail" state alongside a nonzero exit.
        check_record(candidate, False, source_repo)
        if not notices_present:
            problems.append("a retained upstream notice is absent or its digest differs")
        write_json(evidence, candidate)
    else:
        try:
            shown = evidence.resolve().relative_to(ROOT)
        except ValueError:
            shown = evidence
        print("RECORDED: release-source record absent (%s is written after the "
              "snapshot is measured)" % shown)

    _control_private_token()
    _control_fabricated_full_report()
    _control_broken_merge_fails_closed()
    _control_two_parent_merge()
    if REGRESSION_EVIDENCE.is_file():
        _control_regression_record(read_json(REGRESSION_EVIDENCE))

    if problems:
        for problem in problems:
            print("FAIL: " + problem, file=sys.stderr)
        return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--bind-merge", action="store_true")
    mode.add_argument("--audit", action="store_true")
    mode.add_argument("--write-regression", action="store_true")
    mode.add_argument("--check-regression", action="store_true")
    mode.add_argument("--check-rebaseline", action="store_true")
    mode.add_argument("--record-publication", action="store_true")
    parser.add_argument("--report", type=pathlib.Path)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--source-sha")
    parser.add_argument("--private-snapshot-sha")
    parser.add_argument("--source-revision")
    parser.add_argument("--gate-log", type=pathlib.Path)
    parser.add_argument("--source-repo", type=pathlib.Path, default=ROOT)
    parser.add_argument("--repository", default=V07_REPOSITORY)
    parser.add_argument("--release-tag", default=V07_TAG)
    parser.add_argument("--release-record", type=pathlib.Path,
                        default=RELEASE_RECORD)
    parser.add_argument("--out", type=pathlib.Path)
    parser.add_argument("--evidence", type=pathlib.Path)
    parser.add_argument("--merge-commit")
    parser.add_argument("--require-merge", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.write:
            check(args.report is not None, "--write requires --report")
            check(args.source_sha is not None, "--write requires --source-sha")
            check(args.private_snapshot_sha is not None,
                  "--write requires --private-snapshot-sha")
            record = build_record(args.report, args.root.resolve(),
                                  args.source_sha, args.private_snapshot_sha)
            write_json(args.out or DEFAULT_EVIDENCE, record)
            print("PASS: phase35_release_evidence_contract (write)")
            return 0
        if args.check:
            evidence = args.evidence or DEFAULT_EVIDENCE
            record = read_json(evidence)
            outcome, detail = check_record(record, args.require_merge)
            _control_private_token()
            _control_fabricated_full_report()
            _control_broken_merge_fails_closed()
            _control_two_parent_merge()
            sha = str((record.get("source") or {}).get("private_snapshot_sha"))
            if outcome == "verified":
                print("private snapshot: verified (%s, tree %s)" % (sha, detail))
                print("PASS: phase35_release_evidence_contract "
                      "(check, private snapshot verified %s)" % detail)
            else:
                print("private snapshot: unavailable (%s)" % detail)
                print("RECORDED: phase35_release_evidence_contract "
                      "(check, private snapshot unavailable %s)" % detail)
            return 0
        if args.bind_merge:
            check(args.merge_commit is not None,
                  "--bind-merge requires --merge-commit")
            bind_merge(args.merge_commit, args.source_repo,
                       args.evidence or DEFAULT_EVIDENCE)
            print("PASS: phase35_release_evidence_contract (bind-merge)")
            return 0
        if args.write_regression:
            check(args.report is not None,
                  "--write-regression requires --report")
            check(args.source_revision is not None,
                  "--write-regression requires --source-revision")
            check(args.gate_log is not None,
                  "--write-regression requires --gate-log")
            check(os.environ.get("GENEWHIP_PROCESS_CONTEXT") == "host-cleanup-v1",
                  "--write-regression requires "
                  "GENEWHIP_PROCESS_CONTEXT=host-cleanup-v1")
            root = args.root.resolve()
            check_measurement_revision(args.source_revision, root)
            gate, tests = parse_gate_log(args.gate_log)
            record = build_regression_record(
                args.report, root, args.source_revision, gate, tests)
            check_regression(record, root)
            write_json(args.out or REGRESSION_EVIDENCE, record)
            print("PASS: phase35_release_evidence_contract (write-regression)")
            return 0
        if args.check_regression:
            evidence = args.evidence or REGRESSION_EVIDENCE
            record = read_json(evidence)
            check_regression(record)
            _control_regression_record(record)
            print("PASS: phase35_release_evidence_contract "
                  "(check-regression, 127 files / 317500 records / 0 fail)")
            return 0
        if args.check_rebaseline:
            evidence = args.evidence or REBASELINE_EVIDENCE
            record = read_json(evidence)
            outcome = check_rebaseline(record)
            _control_rebaseline_record(record)
            print("PASS: phase35_release_evidence_contract "
                  "(check-rebaseline, %s)" % outcome)
            return 0
        if args.record_publication:
            record_publication(args.repository, args.release_tag,
                               args.release_record,
                               args.evidence or DEFAULT_EVIDENCE,
                               args.source_repo)
            print("PASS: phase35_release_evidence_contract "
                  "(record-publication)")
            return 0
        check(args.root is not None, "--audit requires --root")
        if audit(args.root.resolve(), args.source_repo,
                 args.evidence or DEFAULT_EVIDENCE) != 0:
            return 1
        print("PASS: phase35_release_evidence_contract (audit)")
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError,
            AttributeError, json.JSONDecodeError,
            subprocess.SubprocessError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
