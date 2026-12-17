#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Record, check, bind and audit the v0.6.0 release-source evidence.

The release source is the single-parent sanitized snapshot commit and the merge
commit that carries exactly its tree. ``--write`` measures the full-lane report
produced *on the snapshot worktree*, reconciles it against the committed
baseline and timing classes, and records every number and digest with the
snapshot and tree SHAs. ``--check`` reconciles the committed record against the
committed evidence without rebuilding. ``--bind-merge`` records the merged public
commit only when its tree SHA equals the recorded snapshot tree and it has one
parent. ``--audit`` runs the snapshot's own hygiene scan, records the tracked
corpus/PDF/MAME-source lists and re-hashes the retained upstream notices.

Standard library only. Run isolated with ``-I``. The record writer refuses to
serialize any private home, temp, private-prefix path or email-like token.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE = ROOT / "evidence/phase28-release-source-evidence.json"
SCHEMA = "genewhip-v06-release-source-evidence-v1"
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
FORBIDDEN = ("/Users/", "/home/", "/private/", "/tmp/", "@")
TIMING_KEYS = ("exact", "approximate", "unmodeled", "excluded")
OUTCOME_KEYS = ("pass", "fail", "unsupported", "excluded")
ROSTER_RE = re.compile(r'\{\s*"([^"]+)",\s*"([^"]+)"')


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
    baseline = load_module("phase28_baseline_contract",
                           root / "tests/vectors/baseline_contract.py")
    timing = load_module("phase28_timing_contract",
                         root / "tests/vectors/timing_contract.py")
    return baseline, timing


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


def build_record(report_path, root, source_sha):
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
            "cpu_timing_contract": "pass",
        },
        "merge": {"merge_commit": None, "tree_sha_match": None},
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


def _private_snapshot_outcome(source):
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
    if git(ROOT, "cat-file", "-e", sha + "^{commit}").returncode != 0:
        return ("unavailable",
                "source.private_snapshot_sha %s is not in the local object store"
                % sha)
    tree = git_value(ROOT, "rev-parse", sha + "^{tree}")
    if tree != source["tree_sha"]:
        raise ContractError("private-snapshot-tree-mismatch: %s has tree %s, not %s"
                            % (sha, tree, source["tree_sha"]))
    return "verified", tree


def check_record(record, require_merge):
    check(record.get("schema") == SCHEMA,
          "record schema is %r, not %r" % (record.get("schema"), SCHEMA))
    source = record.get("source") or {}
    for key in ("snapshot_sha", "tree_sha"):
        check(HEX40.fullmatch(source.get(key) or ""),
              "source.%s is not a 40-hex SHA: %r" % (key, source.get(key)))

    manifest = read_json(ROOT / "tests/vectors/manifest.json")
    baseline = read_json(ROOT / "tests/vectors/vector_pass_baseline.json")
    calibration = read_json(ROOT / "tests/vectors/timing_calibration.json")
    bounds = read_json(ROOT / "tests/vectors/bounds.json")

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

    names, families = c_roster(ROOT)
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
    check_retained_notices(ROOT, expected_license["retained_files"])

    checks = record.get("checks") or {}
    for key in ("full_lane", "baseline_full", "timing_lane", "cpu_timing_contract"):
        check(checks.get(key) == "pass",
              "record check %r is %r, not 'pass'" % (key, checks.get(key)))

    merge = record.get("merge") or {}
    merge_commit = merge.get("merge_commit")
    tree_sha_match = merge.get("tree_sha_match")
    # The recorded identities must be backed by git objects, not merely be
    # well-formed 40-hex strings: a substituted SHA must fail here.
    snapshot_sha = str(source.get("snapshot_sha"))
    check(git(ROOT, "rev-parse", "--verify", "--quiet",
              snapshot_sha + "^{commit}").returncode == 0,
          "source.snapshot_sha %r does not resolve to a commit in the repository"
          % source.get("snapshot_sha"))
    snapshot_tree = git_value(ROOT, "rev-parse", snapshot_sha + "^{tree}")
    check(snapshot_tree == source["tree_sha"],
          "source.tree_sha %s is not the tree %s of source.snapshot_sha %s"
          % (source["tree_sha"], snapshot_tree, snapshot_sha))
    private_outcome, private_detail = _private_snapshot_outcome(source)
    if require_merge:
        check(merge_commit is not None,
              "record is not bound: merge.merge_commit is null")
    if merge_commit is not None:
        check(HEX40.fullmatch(str(merge_commit)),
              "merge.merge_commit is not a 40-hex SHA: %r" % (merge_commit,))
        check(git(ROOT, "rev-parse", "--verify", "--quiet",
                  str(merge_commit) + "^{commit}").returncode == 0,
              "merge.merge_commit %r does not resolve to a commit in the repository"
              % (merge_commit,))
        parents = git_value(ROOT, "rev-list", "--parents", "-1",
                            str(merge_commit)).split()
        check(len(parents) == 2,
              "merge.merge_commit %r is not a single-parent snapshot commit "
              "(%d parents)" % (merge_commit, max(len(parents) - 1, 0)))
        merge_tree = git_value(ROOT, "rev-parse",
                               str(merge_commit) + "^{tree}")
        check(merge_tree == source["tree_sha"],
              "merge.merge_commit %r has tree %s, not the recorded "
              "source.tree_sha %s" % (merge_commit, merge_tree, source["tree_sha"]))
        check(tree_sha_match is True,
              "merge.tree_sha_match is not true for a bound merge")
    else:
        check(tree_sha_match in (None, False),
              "an unbound merge must not assert a tree SHA match")

    privacy = record.get("privacy") or {}
    check(privacy.get("public_hygiene") in ("pending", "pass"),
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
    check(isinstance(privacy.get("notices_present"), bool),
          "privacy.notices_present is not a boolean")
    privacy_scan(record)
    return private_outcome, private_detail


def _control_broken_merge_fails_closed(record, require_merge=True):
    """A broken merge must fail closed even when the snapshot is verified."""
    candidate = json.loads(json.dumps(record))
    candidate["source"]["private_snapshot_sha"] = candidate["source"]["snapshot_sha"]
    candidate.setdefault("merge", {})["merge_commit"] = "0" * 40
    candidate["merge"]["tree_sha_match"] = True
    outcome, _ = _private_snapshot_outcome(candidate["source"])
    check(outcome == "verified",
          "broken-merge control's synthetic snapshot is %r, not verified"
          % (outcome,))
    try:
        check_record(candidate, require_merge)
    except ContractError as error:
        check("merge.merge_commit" in str(error),
              "broken merge failed for the wrong reason: %s" % error)
    else:
        raise ContractError(
            "a broken merge was accepted while the snapshot was verified")
    print("control ok: broken-merge-fails-closed")


def _control_private_snapshot(record):
    """Prove the verified, tree-mismatch and unavailable branches in process."""
    source = record["source"]

    mismatch = json.loads(json.dumps(source))
    mismatch["private_snapshot_sha"] = git_value(ROOT, "rev-parse", "HEAD")
    mismatch["tree_sha"] = "0" * 40
    try:
        _private_snapshot_outcome(mismatch)
    except ContractError as error:
        check("private-snapshot-tree-mismatch" in str(error),
              "tree-mismatch control raised the wrong reason: %s" % error)
    else:
        raise ContractError(
            "tree-mismatch control did not raise private-snapshot-tree-mismatch")
    print("control ok: private-snapshot-tree-mismatch")

    absent = json.loads(json.dumps(source))
    absent["private_snapshot_sha"] = "0" * 40
    outcome, detail = _private_snapshot_outcome(absent)
    check(outcome == "unavailable",
          "all-zero-SHA control returned %r, not unavailable" % (outcome,))
    check(bool(detail), "all-zero-SHA control returned an empty detail")
    check("PASS" not in (outcome + detail),
          "the unavailable control text contains PASS")
    print("control ok: private-snapshot-unavailable")

    outcome, detail = _private_snapshot_outcome(source)
    check(outcome in ("verified", "unavailable"),
          "committed private snapshot outcome is %r" % (outcome,))
    if outcome == "unavailable":
        check(bool(detail), "the committed unavailable outcome has an empty detail")
    print("control ok: private-snapshot-committed")


def bind_merge(merge_commit, source_repo, evidence):
    check(HEX40.fullmatch(merge_commit or ""),
          "merge commit is not a 40-hex SHA: %r" % (merge_commit,))
    record = read_json(evidence)
    recorded_tree = (record.get("source") or {}).get("tree_sha") or ""
    tree_sha = git_value(source_repo, "rev-parse", merge_commit + "^{tree}")
    check(tree_sha == recorded_tree,
          "merge tree %s differs from the recorded snapshot tree %s"
          % (tree_sha, recorded_tree))
    parents = git_value(source_repo, "rev-list", "--parents", "-1",
                        merge_commit).split()
    check(len(parents) == 2,
          "merge commit has %d parents, expected exactly 1"
          % max(len(parents) - 1, 0))
    record["merge"] = {"merge_commit": merge_commit, "tree_sha_match": True}
    privacy_scan(record)
    write_json(evidence, record)
    return tree_sha


def audit(root, source_repo, evidence):
    root = pathlib.Path(root).resolve()
    record = read_json(evidence)
    retained = (record.get("license_binding") or {}).get("retained_files") or []
    check(len(retained) == 3,
          "record carries %d retained notices, expected 3" % len(retained))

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
    notices_present = True
    try:
        check_retained_notices(root, retained)
    except ContractError:
        notices_present = False

    record["privacy"] = {
        "public_hygiene": "pass" if hygiene.returncode == 0 else "fail",
        "corpus_tracked": corpus_tracked,
        "notices_present": notices_present,
        "excluded_material": {"pdf_paths": pdf_paths,
                              "mame_source_paths": mame_source_paths},
    }
    privacy_scan(record)
    write_json(evidence, record)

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
    if not notices_present:
        problems.append("a retained upstream notice is absent or its digest differs")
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
    parser.add_argument("--report", type=pathlib.Path)
    parser.add_argument("--root", type=pathlib.Path)
    parser.add_argument("--source-sha")
    parser.add_argument("--source-repo", type=pathlib.Path, default=ROOT)
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--evidence", type=pathlib.Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--merge-commit")
    parser.add_argument("--require-merge", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.write:
            check(args.report is not None, "--write requires --report")
            check(args.root is not None, "--write requires --root")
            check(args.source_sha is not None, "--write requires --source-sha")
            record = build_record(args.report, args.root, args.source_sha)
            write_json(args.out, record)
            print("PASS: phase28_release_evidence_contract (write)")
            return 0
        if args.check:
            check(args.evidence is not None, "--check requires --evidence")
            record = read_json(args.evidence)
            outcome, detail = check_record(record, args.require_merge)
            _control_broken_merge_fails_closed(record, args.require_merge)
            _control_private_snapshot(record)
            sha = str((record.get("source") or {}).get("private_snapshot_sha"))
            if outcome == "verified":
                print("private snapshot: verified (%s, tree %s)" % (sha, detail))
                print("PASS: phase28_release_evidence_contract "
                      "(check, private snapshot verified %s)" % detail)
            else:
                print("private snapshot: unavailable (%s)" % detail)
                print("RECORDED: phase28_release_evidence_contract "
                      "(check, private snapshot unavailable %s)" % detail)
            return 0
        if args.bind_merge:
            check(args.merge_commit is not None,
                  "--bind-merge requires --merge-commit")
            bind_merge(args.merge_commit, args.source_repo, args.evidence)
            print("PASS: phase28_release_evidence_contract (bind-merge)")
            return 0
        check(args.root is not None, "--audit requires --root")
        if audit(args.root, args.source_repo, args.evidence) != 0:
            return 1
        print("PASS: phase28_release_evidence_contract (audit)")
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError,
            json.JSONDecodeError, subprocess.SubprocessError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
