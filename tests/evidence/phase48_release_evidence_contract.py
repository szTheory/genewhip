#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Validate the v0.9.0 milestone-exit regression evidence record.

``--check-regression`` validates ``evidence/phase48-regression.json`` against
the measured evidence: the schema, the required-gate lanes/outcome/process
context, the host class, the privacy scan, the 40-hex source revision, the four
supplementary fixture results, the exact 127-file / 317,500-record vector
denominator, the full-lane baseline block and the 256 MiB / 120 s bounds. When
``build/phase48/vector-full.json`` is present it also reconciles every recorded
count and bound against that measured report, so a hand-edited number cannot
pass on a machine that ran the lane.

Standard library only. Run isolated with ``-I``. Every check refuses on a
private home, temp or email-like token so the record cannot leak one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE = ROOT / "evidence/phase48-regression.json"
VECTOR_REPORT = ROOT / "build/phase48/vector-full.json"
RELEASE_RECORD = ROOT / "evidence/phase48-release.json"
SCHEMA = "genewhip-v09-regression-evidence-v1"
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

# The v0.9.0 release record is the downloaded-bytes delivery record extended
# with the publication/source/twin fields; ``validate_v09_delivery_record(
# require_publication=True)`` is the authoritative validator, so the record
# keeps the v09 delivery schema (the v0.8 ``-release-v1`` schema is historical).
RELEASE_SCHEMA = "genewhip-v09-delivery-v1"
SOURCE_SCHEMA = "genewhip-v09-release-source-v1"
ADOPTION_SCHEMA = "genewhip-v09-adoption-v1"
DELIVERY_SCHEMA = "genewhip-v09-delivery-v1"
RELEASE_VERSION = "0.9.0"
RELEASE_TAG = "v0.9.0"
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
HEX64 = re.compile(r"[0-9a-f]{64}")
TWIN_ARCHIVE = "genewhip-0.9.0-playable-preview-macos-arm64.tar.gz"
TWIN_PREFIX = "genewhip-0.9.0-playable-preview-macos-arm64"
TWIN_MEMBERS = {
    "smd": "share/genewhip/fixtures/battery-save-v1/save.smd",
    "mdx": "share/genewhip/fixtures/battery-save-v1/save.mdx",
}
MANIFEST = ROOT / "fixtures/manifest.json"
LANE_OUTCOMES = ("pass", "fail", "failed", "unknown")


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
    release = pathlib.Path(root) / "evidence/phase48-release.json"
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

    report = pathlib.Path(root) / "build/phase48/vector-full.json"
    if report.is_file():
        reconcile_vector(record, report)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def expected_assets(version=RELEASE_VERSION):
    archives = (
        "genewhip-%s-linux-x86_64-libretro.tar.gz" % version,
        "genewhip-%s-playable-preview-macos-arm64.tar.gz" % version,
        "genewhip-%s-sdk-diagnostic-darwin-arm64.tar.gz" % version,
    )
    names = set()
    for archive in archives:
        names.update((archive, archive + ".sha256", archive + ".qualification.json"))
    names.update(("inventory.json", "SHA256SUMS"))
    return names


def _spec_declarations():
    sys.path.insert(0, str(ROOT))
    from scripts.release import spec

    return spec.V09_UNKNOWNS, spec.V09_UNPROVEN_CLAIMS


def _safe_extract(archive, destination):
    sys.path.insert(0, str(ROOT))
    from scripts.release.adopt_common import safe_extract

    return safe_extract(archive, destination)


def _run_identities(record, prefix):
    block = record.get(prefix) or {}
    check(isinstance(block, dict), "%s block is not an object" % prefix)
    check(re.fullmatch(r"[1-9][0-9]*", str(block.get("run_id", ""))),
          "%s run_id is not a positive integer string" % prefix)
    check(type(block.get("run_attempt")) is int and block["run_attempt"] >= 1,
          "%s run_attempt is not a positive integer" % prefix)
    return block


def check_release(record, download_dir=None):
    """Validate the release record shape and, when given, the downloaded bytes."""
    check(record.get("schema") == RELEASE_SCHEMA,
          "release record schema is %r, not %r"
          % (record.get("schema"), RELEASE_SCHEMA))
    check(record.get("outcome") == "qualified",
          "release record outcome is %r, not 'qualified'" % (record.get("outcome"),))
    check(record.get("version") == RELEASE_VERSION
          and record.get("release_tag") == RELEASE_TAG,
          "release record version/tag is %r/%r, not %r/%r"
          % (record.get("version"), record.get("release_tag"),
             RELEASE_VERSION, RELEASE_TAG))
    check(isinstance(record.get("repository"), str)
          and REPOSITORY_RE.fullmatch(record["repository"]),
          "release record repository is not owner/name")
    source_sha = record.get("source_sha")
    check(isinstance(source_sha, str) and HEX40.fullmatch(source_sha),
          "release record source_sha is not a 40-hex SHA")
    check(record.get("source_commit") == source_sha
          and record.get("tag_commit") == source_sha,
          "release source_commit/tag_commit do not equal source_sha")
    check(isinstance(record.get("tree_sha"), str)
          and HEX40.fullmatch(record["tree_sha"]),
          "release record tree_sha is not a 40-hex SHA")
    qualification = _run_identities(record, "qualification")
    publisher = _run_identities(record, "publisher")
    check(qualification.get("workflow") == ".github/workflows/ci.yml",
          "release qualification workflow is not ci.yml")
    check(publisher.get("workflow") == ".github/workflows/release.yml",
          "release publisher workflow is not release.yml")
    check(re.fullmatch(r"[A-Za-z0-9._-]{8,128}",
                       str(publisher.get("correlation_id", ""))),
          "release publisher correlation_id is invalid")

    digests = record.get("asset_digests")
    expected = expected_assets()
    check(isinstance(digests, dict) and set(digests) == expected,
          "release asset roster is %r, not the eleven assets"
          % (sorted(digests) if isinstance(digests, dict) else digests,))
    check(all(isinstance(value, str) and HEX64.fullmatch(value)
              for value in digests.values()),
          "a release asset digest is not 64 lowercase hex")

    release = record.get("release") or {}
    check(release.get("tag") == RELEASE_TAG
          and release.get("version") == RELEASE_VERSION,
          "release block tag/version is invalid")
    check(release.get("source_sha") == source_sha,
          "release block source_sha differs from the record")
    expected_url = "https://github.com/%s/releases/tag/%s" % (
        record["repository"], RELEASE_TAG)
    check(release.get("release_url") == expected_url,
          "release block URL is %r, not %r"
          % (release.get("release_url"), expected_url))
    rows = [{"name": name, "sha256": digests[name],
             "url": "https://github.com/%s/releases/download/%s/%s"
                    % (record["repository"], RELEASE_TAG, name)}
            for name in sorted(digests)]
    check(release.get("assets") == rows,
          "release asset rows do not match the recorded digests")

    check(record.get("downloaded_bytes") == "verified",
          "release record downloaded_bytes is not 'verified'")
    check(record.get("release_signature_status") == "unsigned_and_unnotarized",
          "release record signature status is not unsigned_and_unnotarized")
    unknowns, unproven = _spec_declarations()
    check(record.get("unknowns") == unknowns,
          "release record unknowns do not equal spec.V09_UNKNOWNS")
    check(record.get("unproven_claims") == unproven,
          "release record unproven_claims do not equal spec.V09_UNPROVEN_CLAIMS")
    twins = record.get("twin_container_digests")
    check(isinstance(twins, dict) and set(twins) == set(TWIN_MEMBERS),
          "release record twin_container_digests is not {smd, mdx}")
    privacy_scan(record)

    if download_dir is not None:
        check_downloaded(record, download_dir)
        check_archive_twins(record, download_dir)


def check_downloaded(record, download_dir):
    """Recompute every digest from the downloaded bytes and the downloaded record."""
    directory = pathlib.Path(download_dir)
    check(directory.is_dir() and not directory.is_symlink(),
          "download directory is missing")
    expected = expected_assets()
    entries = {path.name for path in directory.iterdir()}
    check(entries == expected,
          "download directory roster is %r, not the eleven assets" % (sorted(entries),))
    for name in sorted(expected):
        path = directory / name
        check(path.is_file() and not path.is_symlink(),
              "downloaded asset %s is not a regular file" % name)
        check(sha256_file(path) == record["asset_digests"][name],
              "downloaded asset %s digest differs from the release record" % name)
    evidence = directory.parent / "downloaded-release-evidence.json"
    if evidence.is_file():
        downloaded = read_json(evidence)
        check(downloaded.get("schema") == DELIVERY_SCHEMA,
              "downloaded record schema is not %r" % DELIVERY_SCHEMA)
        check(downloaded.get("outcome") == "qualified",
              "downloaded record outcome is not 'qualified'")
        check(downloaded.get("downloaded_bytes") == "verified",
              "downloaded record downloaded_bytes is not 'verified'")
        check(downloaded.get("asset_digests") == record["asset_digests"],
              "downloaded record digests differ from the release record")


def check_archive_twins(record, download_dir):
    """Prove the shipped save.smd/save.mdx carry the manifest container digests."""
    archive = pathlib.Path(download_dir) / TWIN_ARCHIVE
    check(archive.is_file() and not archive.is_symlink(),
          "downloaded Desktop archive is missing")
    check(sha256_file(archive) == record["asset_digests"][TWIN_ARCHIVE],
          "downloaded Desktop archive digest differs from the release record")
    scratch_root = ROOT / "build" / "phase48"
    scratch_root.mkdir(parents=True, exist_ok=True)
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="phase48-twins-", dir=scratch_root))
    try:
        written = set(_safe_extract(archive, scratch))
        observed = {}
        for container, member in sorted(TWIN_MEMBERS.items()):
            full = "%s/%s" % (TWIN_PREFIX, member)
            check(full in written, "downloaded archive lacks %s" % full)
            path = scratch / full
            check(path.is_file() and not path.is_symlink(),
                  "extracted twin %s is not a regular file" % full)
            observed[container] = sha256_file(path)
        check(observed == record["twin_container_digests"],
              "shipped twin digests differ from the release record")
        manifest = read_json(MANIFEST)
        container_twins = {}
        for fixture in manifest.get("fixtures", []):
            for row in fixture.get("container_twins", []):
                container_twins[row["container"]] = row["sha256"]
        check(container_twins.get("smd") == observed["smd"],
              "shipped save.smd differs from the manifest container digest")
        check(container_twins.get("mdx") == observed["mdx"],
              "shipped save.mdx differs from the manifest container digest")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def require_merge_parents(parent_count):
    check(type(parent_count) is int and parent_count >= 2,
          "source commit has %r parents; the v0.8 source must be a two-parent merge"
          % (parent_count,))


def check_merge(release, source, root=ROOT):
    """Bind tag v0.9.0 to the two-parent released commit and its tree."""
    check(release.get("schema") == RELEASE_SCHEMA,
          "release record schema is not %r" % RELEASE_SCHEMA)
    check(source.get("schema") == SOURCE_SCHEMA,
          "source record schema is not %r" % SOURCE_SCHEMA)
    source_sha = release.get("source_sha")
    check(isinstance(source_sha, str) and HEX40.fullmatch(source_sha),
          "release source_sha is not a 40-hex SHA")
    check(source.get("source_sha") == source_sha,
          "source record does not bind the release source_sha")
    check(source.get("tag_sha") == source_sha,
          "tag_sha %r does not resolve to the released source"
          % (source.get("tag_sha"),))
    check(release.get("source_commit") == source_sha
          and release.get("tag_commit") == source_sha,
          "release source_commit/tag_commit do not equal source_sha")
    check(source.get("tree_sha") == release.get("tree_sha"),
          "source and release tree_sha differ")
    tree = git_value(root, "rev-parse", source_sha + "^{tree}")
    check(tree == source.get("tree_sha"),
          "recorded tree_sha %s is not the tag tree %s"
          % (source.get("tree_sha"), tree))
    line = git_value(root, "rev-list", "--parents", "-n", "1", source_sha).split()
    check(line and line[0] == source_sha,
          "git did not resolve the released source commit")
    parent_count = len(line) - 1
    check(parent_count >= 2,
          "source commit has %d parents; the v0.8 source must be a merge"
          % parent_count)
    require_merge_parents(parent_count)
    check(source.get("parent_count") == parent_count,
          "source record parent_count is %r, git reports %d"
          % (source.get("parent_count"), parent_count))

    qualification = release.get("qualification") or {}
    publisher = release.get("publisher") or {}
    check(qualification.get("run_id") == source.get("qualification_run_id")
          and qualification.get("run_attempt") == source.get("qualification_run_attempt")
          and qualification.get("workflow") == source.get("qualification_workflow"),
          "qualification run identities differ between the records")
    check(publisher.get("run_id") == source.get("publisher_run_id")
          and publisher.get("run_attempt") == source.get("publisher_run_attempt")
          and publisher.get("workflow") == source.get("publisher_workflow"),
          "publisher run identities differ between the records")
    privacy_scan(release)
    privacy_scan(source)


def check_adoption(record):
    """Validate the combined record, lane separation and the no-promotion rule."""
    check(record.get("schema") == ADOPTION_SCHEMA,
          "adoption record schema is %r, not %r"
          % (record.get("schema"), ADOPTION_SCHEMA))
    check(record.get("release_tag") == RELEASE_TAG,
          "adoption record release_tag is not %r" % RELEASE_TAG)
    check(isinstance(record.get("source_sha"), str)
          and HEX40.fullmatch(record["source_sha"]),
          "adoption record source_sha is not a 40-hex SHA")
    digests = record.get("asset_digests")
    check(isinstance(digests, dict) and set(digests) == expected_assets(),
          "adoption record asset roster is not the eleven assets")
    lanes = record.get("lanes")
    check(isinstance(lanes, dict) and set(lanes) == {"macos", "linux"},
          "adoption record lanes are not exactly {macos, linux}")
    for name in ("macos", "linux"):
        lane = lanes[name]
        check(isinstance(lane, dict) and lane.get("outcome") in LANE_OUTCOMES,
              "adoption lane %s outcome is not an explicit pass/fail/unknown" % name)
        state = lane.get("state")
        check(isinstance(state, dict),
              "adoption lane %s has no adapter state block" % name)
        if name == "macos":
            check(state.get("outcome") == "unknown",
                  "macOS adoption lane state must be recorded unknown")
            check("libretro_host" in str(state.get("reason", "")),
                  "macOS adoption lane state reason must name the missing "
                  "libretro_host lane")
        else:
            check(state.get("save_load") in LANE_OUTCOMES,
                  "Linux adoption lane state save_load is not an explicit "
                  "pass/fail/unknown")
    outcomes = [lanes["macos"]["outcome"], lanes["linux"]["outcome"]]
    if all(outcome == "pass" for outcome in outcomes):
        expected = "pass"
    elif any(outcome == "pass" for outcome in outcomes):
        expected = "partial"
    else:
        expected = "unknown"
    check(record.get("adoption_outcome") == expected,
          "combined adoption_outcome %r promotes a non-pass lane; lanes are %r"
          % (record.get("adoption_outcome"), outcomes))
    check("never promoted" in str(record.get("rule", "")),
          "combined record does not state the no-promotion rule")
    privacy_scan(record)


def _control_release_digest(record, download_dir):
    candidate = json.loads(json.dumps(record))
    name = sorted(candidate["asset_digests"])[0]
    candidate["asset_digests"][name] = "0" * 64
    try:
        check_release(candidate, download_dir)
    except ContractError as error:
        check("digest" in str(error),
              "release digest control raised the wrong reason: %s" % error)
    else:
        raise ContractError("a release record with a changed digest was accepted")
    print("control ok: release-digest-refused")


def _control_merge_single_parent(source):
    try:
        require_merge_parents(1)
    except ContractError as error:
        check("parents" in str(error),
              "one-parent control raised the wrong reason: %s" % error)
    else:
        raise ContractError("a single-parent source was accepted")
    print("control ok: one-parent-source-refused")


def _control_adoption_promotion(record):
    candidate = json.loads(json.dumps(record))
    candidate["lanes"]["linux"]["outcome"] = "fail"
    candidate["adoption_outcome"] = "pass"
    try:
        check_adoption(candidate)
    except ContractError as error:
        check("promotes" in str(error),
              "adoption promotion control raised the wrong reason: %s" % error)
    else:
        raise ContractError("a combined record that promoted a failed lane was accepted")
    print("control ok: lane-promotion-refused")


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
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--require-merge", action="store_true")
    parser.add_argument("--check-adoption", action="store_true")
    parser.add_argument("--evidence", type=pathlib.Path)
    parser.add_argument("--source-evidence", type=pathlib.Path)
    parser.add_argument("--download-dir", type=pathlib.Path)
    args = parser.parse_args(argv)
    try:
        if args.check:
            if args.evidence is None or args.download_dir is None:
                parser.error("--check requires --evidence and --download-dir")
            record = read_json(args.evidence)
            check_release(record, args.download_dir)
            _control_release_digest(record, args.download_dir)
            print("PASS: phase48_release_evidence_contract "
                  "(check, 11 digests + archive twins)")
            return 0
        if args.require_merge:
            if args.evidence is None or args.source_evidence is None:
                parser.error("--require-merge requires --evidence and --source-evidence")
            release = read_json(args.evidence)
            source = read_json(args.source_evidence)
            check_merge(release, source)
            _control_merge_single_parent(source)
            print("PASS: phase48_release_evidence_contract "
                  "(require-merge, two-parent source)")
            return 0
        if args.check_adoption:
            if args.evidence is None:
                parser.error("--check-adoption requires --evidence")
            record = read_json(args.evidence)
            check_adoption(record)
            _control_adoption_promotion(record)
            print("PASS: phase48_release_evidence_contract "
                  "(check-adoption, lanes separate)")
            return 0
        if args.check_regression:
            record = read_json(args.evidence or DEFAULT_EVIDENCE)
            check_regression(record)
            _control_regression_record(record)
            print("PASS: phase48_release_evidence_contract "
                  "(check-regression, 127 files / 317500 records / 0 fail)")
            return 0
    except ContractError as error:
        print("FAIL: phase48_release_evidence_contract: %s" % error,
              file=sys.stderr)
        return 1
    parser.error("a mode is required")
    return 2


if __name__ == "__main__":
    sys.exit(main())
