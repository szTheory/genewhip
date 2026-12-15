#!/usr/bin/env python3
"""Executable invalidation matrix for the genewhip-bootcheck-v1 record contract.

``docs/policy/invalidation-matrix.md`` fixes six change classes, IM-1 through
IM-6. This contract demonstrates each class with a real record mutation that
flips the outcome, so the matrix is executable rather than prose:

- IM-1..IM-4 are demonstrated by a real staleness comparator that compares the
  record's bound identity against a supplied current identity. ``bootcheck.py``
  validates shape only and has no staleness concept, so this contract owns the
  comparator.
- IM-5 is demonstrated by the committed ``bootcheck.validate`` rejecting a
  mutated schema version (quarantine).
- IM-6 is demonstrated by copying the policy tree, mutating one cited clause
  ID, and running ``policy_docs_contract.py`` against the copy; the unmutated
  copy must pass first so a blanket rejection cannot fake the demonstration.

A valid control record is accepted by both the schema validator and the
comparator before and after every mutation. ``--require-record`` additionally
checks ``evidence/phase20-invalidation-matrix.json`` has exactly one row per IM
class and fails closed when a class has no demonstrating test.

Runs isolated with ``-I``. The Python standard library only.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import pathlib
import platform
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
BOOTCHECK = ROOT / "scripts" / "evidence" / "bootcheck.py"
POLICY_CONTRACT = ROOT / "tests" / "evidence" / "policy_docs_contract.py"
RECORD_RELATIVE = "evidence/phase20-invalidation-matrix.json"

RECORD_SCHEMA = "genewhip-v05-invalidation-matrix-v1"
CONTRACT_RELATIVE = "tests/evidence/invalidation_contract.py"

STALENESS_TOKENS = (
    "source-revision-changed",
    "source-identity-changed",
    "fixture-digest-changed",
    "build-identity-changed",
    "host-identity-changed",
    "profile-changed",
    "input-digest-changed",
)

# IM class -> the callable in this module that demonstrates it.
MUTATIONS = {
    "IM-1": "im1_core_api_change",
    "IM-2": "im2_fixture_digest_change",
    "IM-3": "im3_profile_input_host_change",
    "IM-4": "im4_build_revision_change",
    "IM-5": "im5_schema_version_change",
    "IM-6": "im6_policy_clause_change",
}

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
EXTERNAL_RE = re.compile(r"^(?:https?:|mailto:)", re.I)
CLAUSE_HEAD_RE = re.compile(r"^### IM-3\b", re.M)


class ContractError(AssertionError):
    """A violation of the invalidation-matrix contract."""


def check(condition, name):
    if not condition:
        raise ContractError(name)


def digest_file(path):
    hasher = hashlib.sha256()
    hasher.update(path.read_bytes())
    return hasher.hexdigest()


def source_revision(root, override):
    if override:
        return override
    result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(root),
                            text=True, capture_output=True, timeout=30)
    check(result.returncode == 0, "git-rev-parse-failed")
    return result.stdout.strip()


def current_identity(root, revision=None):
    """Return the current bound identity for a boot-check record.

    ``source_sha256`` is the API-version-bearing public header; ``fixture`` and
    ``input`` are tracked authored fixtures; ``build_identity`` covers the build
    recipe; ``host_identity`` is the deterministic host descriptor. The control
    record is built from these exact values, so an unchanged tree compares clean.
    """
    root = root.resolve()
    return {
        "source_revision": source_revision(root, revision),
        "source_sha256": digest_file(root / "include" / "genewhip" / "genewhip.h"),
        "fixture_sha256": digest_file(root / "fixtures" / "triage-controls" / "control.bin"),
        "build_identity": digest_file(root / "CMakeLists.txt"),
        "host_identity": hashlib.sha256(
            "{}-{}".format(sys.platform, platform.machine()).encode("utf-8")).hexdigest(),
        "profile": "va3-ntsc-u-v1",
        "input_sha256": digest_file(root / "tests" / "libretro" / "input-probe.gwprobe"),
    }


def staleness_reasons(record, current):
    """Return the sorted stable tokens wherever the record's binding differs.

    The record is bound to the exact identities that produced it; a changed
    identity makes the stored verdict stale rather than reusable.
    """
    reasons = set()
    if record["source"]["revision"] != current["source_revision"]:
        reasons.add("source-revision-changed")
    if record["identities"]["source_sha256"] != current["source_sha256"]:
        reasons.add("source-identity-changed")
    if record["fixture"]["sha256"] != current["fixture_sha256"]:
        reasons.add("fixture-digest-changed")
    if record["build"]["identity"] != current["build_identity"]:
        reasons.add("build-identity-changed")
    if record["host"]["identity"] != current["host_identity"]:
        reasons.add("host-identity-changed")
    if record["profile"] != current["profile"]:
        reasons.add("profile-changed")
    if record["input"]["sha256"] != current["input_sha256"]:
        reasons.add("input-digest-changed")
    return sorted(reasons)


def base_record(current):
    return {
        "schema": "genewhip-bootcheck-v1",
        "visibility": "public",
        "outcome": "pass",
        "reason": "pipeline-integration",
        "reached_stage": "boot",
        "fixture": {"id": "genewhip-triage-seam-ports-v1",
                    "sha256": current["fixture_sha256"]},
        "source": {"revision": current["source_revision"], "state": "clean"},
        "build": {"identity": current["build_identity"]},
        "profile": current["profile"],
        "input": {"program": "input-probe", "sha256": current["input_sha256"]},
        "settings": {
            "diagnostics": False,
            "audio_rate_hz": 0,
            "save_profile": "none",
            "mapper_profile": "none",
            "reset_policy": "deterministic-zero",
        },
        "host": {"identity": current["host_identity"]},
        "identities": {
            "source_sha256": current["source_sha256"],
            "candidate_sha256": "0" * 64,
        },
    }


def changed(base, path, value):
    record = copy.deepcopy(base)
    target = record
    parts = path.split(".")
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = value
    return record


def write_record(directory, name, record):
    path = pathlib.Path(directory) / "{}.json".format(name)
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def load_bootcheck():
    spec = importlib.util.spec_from_file_location("genewhip_bootcheck", str(BOOTCHECK))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def expect_reasons(name, record, current, expected):
    reasons = staleness_reasons(record, current)
    check(reasons == sorted(expected),
          "{}: expected {}, got {} (the mutation did not flip the binding)".format(
              name, sorted(expected), reasons))


def control_accepted(base, current, directory):
    check(staleness_reasons(base, current) == [],
          "control: a pristine record must not be stale")
    path = write_record(directory, "control", base)
    result = subprocess.run(
        [sys.executable, "-I", str(BOOTCHECK), "--validate", str(path)],
        cwd=str(ROOT), text=True, capture_output=True, timeout=30)
    check(result.returncode == 0,
          "control: bootcheck rejected the valid record: {}".format(result.stderr))


def im1_core_api_change(base, current, directory):
    control_accepted(base, current, directory)
    mutant = changed(base, "source.revision", "1" * 40)
    mutant = changed(mutant, "identities.source_sha256", "2" * 64)
    expect_reasons("IM-1", mutant, current,
                   ("source-identity-changed", "source-revision-changed"))


def im2_fixture_digest_change(base, current, directory):
    control_accepted(base, current, directory)
    mutant = changed(base, "fixture.sha256", "3" * 64)
    expect_reasons("IM-2", mutant, current, ("fixture-digest-changed",))


def im3_profile_input_host_change(base, current, directory):
    control_accepted(base, current, directory)
    mutant = changed(base, "profile", "va3-pal-v1")
    mutant = changed(mutant, "input.sha256", "4" * 64)
    mutant = changed(mutant, "host.identity", "5" * 64)
    expect_reasons("IM-3", mutant, current,
                   ("host-identity-changed", "input-digest-changed", "profile-changed"))


def im4_build_revision_change(base, current, directory):
    control_accepted(base, current, directory)
    mutant = changed(base, "build.identity", "6" * 64)
    mutant = changed(mutant, "source.revision", "7" * 40)
    expect_reasons("IM-4", mutant, current,
                   ("build-identity-changed", "source-revision-changed"))


def im5_schema_version_change(base, current, directory):
    control_accepted(base, current, directory)
    mutant = changed(base, "schema", "genewhip-bootcheck-v2")
    bootcheck = load_bootcheck()
    try:
        bootcheck.validate(mutant)
    except bootcheck.Invalid as error:
        check(str(error) == "invalid-schema",
              "IM-5: rejected for the wrong reason: {}".format(error))
    else:
        raise ContractError("IM-5: the validator accepted a changed schema version")


def mirror_policy(root, destination):
    """Copy docs/policy and every in-repo link target it names, preserving paths.

    The unmutated mirror must satisfy the real policy contract, so a missing
    link cannot masquerade as the IM-6 clause failure.
    """
    root = root.resolve()
    policy_dir = root / "docs" / "policy"
    check(policy_dir.is_dir(), "IM-6: docs/policy is missing")
    for source in sorted(policy_dir.glob("*.md")):
        text = source.read_text(encoding="utf-8")
        target = destination / "docs" / "policy" / source.name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        for link in LINK_RE.findall(text):
            clean = link.split("#", 1)[0].split("?", 1)[0].strip()
            if not clean or EXTERNAL_RE.match(clean):
                continue
            resolved = (source.parent / clean).resolve()
            if not resolved.is_file():
                continue
            try:
                relative = resolved.relative_to(root)
            except ValueError:
                continue
            out = destination / relative
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(resolved.read_bytes())


def run_policy_contract(mirror):
    return subprocess.run(
        [sys.executable, "-I", str(POLICY_CONTRACT), "--root", str(mirror)],
        cwd=str(ROOT), text=True, capture_output=True, timeout=60)


def im6_policy_clause_change(base, current, directory):
    control_accepted(base, current, directory)
    mirror = pathlib.Path(directory) / "policy-mirror"
    mirror.mkdir()
    mirror_policy(ROOT, mirror)

    pristine = run_policy_contract(mirror)
    check(pristine.returncode == 0,
          "IM-6: the unmutated policy mirror does not pass: {}".format(pristine.stderr))

    matrix = mirror / "docs" / "policy" / "invalidation-matrix.md"
    text = matrix.read_text(encoding="utf-8")
    mutated, replaced = CLAUSE_HEAD_RE.subn("### IM-2", text, count=1)
    check(replaced == 1, "IM-6: could not locate the IM-3 clause heading")
    matrix.write_text(mutated, encoding="utf-8")

    result = run_policy_contract(mirror)
    check(result.returncode != 0, "IM-6: the mutated clause ID was accepted")
    named = "IM-2" in result.stderr or "duplicate clause" in result.stderr
    check(named,
          "IM-6: rejected for the wrong reason, not the mutated clause: {}".format(
              result.stderr))


def demonstrate(root, revision=None):
    current = current_identity(root, revision)
    base = base_record(current)
    bootcheck = load_bootcheck()
    bootcheck.validate(base)
    with tempfile.TemporaryDirectory(prefix="gw-invalidation-contract-") as directory:
        control_accepted(base, current, directory)
        for im, name in MUTATIONS.items():
            demo = globals().get(name)
            check(callable(demo), "{}: demonstrating test {} is missing".format(im, name))
            demo(base, current, directory)
    return current, base


def require_record(root):
    path = root / RECORD_RELATIVE
    check(path.is_file(), "{} is missing".format(RECORD_RELATIVE))
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ContractError("{} is not JSON: {}".format(RECORD_RELATIVE, error)) from error

    check(record.get("schema") == RECORD_SCHEMA,
          "record schema is not {}".format(RECORD_SCHEMA))
    classes = record.get("classes")
    check(isinstance(classes, list), "record classes is not a list")
    check(len(classes) == len(MUTATIONS),
          "record has {} rows, expected {}".format(len(classes), len(MUTATIONS)))

    seen = {}
    for row in classes:
        check(isinstance(row, dict), "a record row is not an object")
        im = row.get("im")
        check(im in MUTATIONS, "record names an unknown IM class {!r}".format(im))
        check(im not in seen, "record has a duplicate IM class {}".format(im))
        seen[im] = row
        capability = row.get("capability")
        check(isinstance(capability, str) and capability.strip(),
              "{} has an empty capability".format(im))
        demonstrating = row.get("demonstrating_test")
        check(isinstance(demonstrating, str) and demonstrating.strip(),
              "{} has no demonstrating test".format(im))
        check(demonstrating == MUTATIONS[im],
              "{} names {!r}, expected {!r}".format(im, demonstrating, MUTATIONS[im]))
        check(callable(globals().get(demonstrating)),
              "{}: demonstrating test {!r} is not a callable in this contract".format(
                  im, demonstrating))
        check(row.get("evidence_ref") == CONTRACT_RELATIVE,
              "{} evidence_ref is not {}".format(im, CONTRACT_RELATIVE))

    missing = sorted(set(MUTATIONS) - set(seen))
    check(not missing, "record has no demonstrating test for {}".format(", ".join(missing)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=ROOT,
                        help="repository root (defaults to the script's repository)")
    parser.add_argument("--source-revision", default=None,
                        help="current source revision (defaults to git rev-parse HEAD)")
    parser.add_argument("--require-record", action="store_true",
                        help="require evidence/phase20-invalidation-matrix.json "
                             "to demonstrate one callable test per IM class")
    arguments = parser.parse_args(argv)
    root = arguments.root.resolve()
    try:
        demonstrate(root, arguments.source_revision)
        if arguments.require_record:
            require_record(root)
    except (AssertionError, ContractError, OSError, ValueError, KeyError,
            TypeError) as error:
        print("FAIL: {}".format(error), file=sys.stderr)
        return 1
    print("invalidation_contract: PASS (IM-1..IM-6 demonstrated, control accepted)")
    if arguments.require_record:
        print("invalidation_contract: PASS (record: {} classes demonstrated)".format(
            len(MUTATIONS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
