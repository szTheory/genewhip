#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run the full regression matrix from a sanitized release-source tree.

The public snapshot that becomes the release source excludes ``.planning/``,
``build/``, ``artifacts/`` and the private ``evidence/phase5-*`` history, but it
must still preserve the Git object database the evidence contracts read
(``git rev-parse``, ``git log --follow``, ``git show <revision>:<source>``).
This tool therefore builds a detached ``git worktree`` at HEAD, overlays the
working-tree ``CMakeLists.txt`` (the caller commits that gate edit before the
matrix runs), projects the two Phase 5 public admissions, trims every tracked
path outside the publication roster, and then configures, builds and runs the
``triage-contract`` lane plus ``fixture_manifest``.

It fails when any test fails, is missing or is skipped, and it records the
visible ``SKIP:`` lines the release-source contracts print when ``.planning/``
is absent. A skipped check is never counted as a pass.

Run isolated with ``-I``. Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROJECTION_PATH = "evidence/phase5-public-admissions.json"
PROJECTION_SCHEMA = "genewhip-phase5-public-admission-set-v1"
SCHEMA = "genewhip-phase20-matrix-run-v1"
HOST_CONTEXT = {"GENEWHIP_PROCESS_CONTEXT": "host-cleanup-v1"}
CONTRACTS = (
    ("rebaseline_contract.py",
     ["--bootcheck", "scripts/evidence/bootcheck.py"], True),
    ("rejection_taxonomy_contract.py", [], True),
    ("policy_docs_contract.py", [], False),
    ("release_source_contract.py",
     ["--bootcheck", "scripts/evidence/bootcheck.py",
      "--policy", "scripts/evidence/boot_policy.py"], False),
)


class MatrixError(AssertionError):
    """A violation of the release-source matrix contract."""


def check(condition, detail):
    if not condition:
        raise MatrixError(detail)


def run(args, cwd, *, timeout=1800, capture=True):
    return subprocess.run(args, cwd=str(cwd), check=False, capture_output=capture,
                          text=True, timeout=timeout)


def git(*args, cwd, timeout=120):
    result = run(["git", *args], cwd, timeout=timeout)
    if result.returncode:
        raise MatrixError(f"git {' '.join(args)} failed: {result.stderr.strip()[:300]}")
    return result.stdout


def _load_module(name, path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise MatrixError(f"module unavailable: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def phase5_projection(root):
    """Recompute the two public Phase 5 admissions from the private chain."""
    import importlib.util  # noqa: F401 (kept for parity with the release script)

    validator = _load_module(
        "gw_matrix_fixture_manifest", root / "tools/evidence/fixture_manifest.py")
    provenance = _load_module(
        "gw_matrix_source_provenance", root / "scripts/fixtures/source_provenance.py")
    public_admission = _load_module(
        "gw_matrix_public_admission", root / "scripts/fixtures/public_admission.py")
    manifest = json.loads((root / "fixtures/manifest.json").read_text(encoding="utf-8"))
    rows = [row for row in manifest["fixtures"]
            if row.get("kind") == "phase5-independent-game-v1"]
    admissions = []
    for row in rows:
        private_record = provenance._phase5_candidate_record(validator, row, root)
        projection_record = public_admission.project_private_record(private_record)
        if public_admission.validate_projection(
                projection_record, root, row["id"]) != "ok":
            raise MatrixError("phase5-public-admission-projection-invalid")
        admissions.append(projection_record)
    check({item["fixture_id"] for item in admissions}
          == {"genewhip-phase5-a", "genewhip-phase5-b"},
          "phase5 public admission roster is incomplete")
    document = {"schema": PROJECTION_SCHEMA, "admissions": admissions}
    return document, rows


def trim_to_roster(root, tree, projection_bytes):
    """Write the projection, rebind the manifest, and drop every non-roster path."""
    destination = tree / PROJECTION_PATH
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(projection_bytes)
    digest = _sha256_bytes(projection_bytes)

    manifest_path = tree / "fixtures/manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for row in manifest["fixtures"]:
        if row.get("kind") == "phase5-independent-game-v1":
            row["admission"] = {"path": PROJECTION_PATH, "sha256": digest}
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    v02 = _load_module(
        "gw_matrix_v02_qualification", ROOT / "scripts/release/v02_qualification.py")
    names = [item for item in git("ls-files", "-z", cwd=tree).split("\0") if item]
    roster = v02._publication_paths_from_names(tree, names)
    roster = sorted(set(roster) | {PROJECTION_PATH})
    roster_set = set(roster)

    for name in names:
        if name not in roster_set:
            (tree / name).unlink()
    # Prune the directories that trimming left empty (notably .planning).
    for directory in sorted(
            (path for path in tree.rglob("*") if path.is_dir()),
            key=lambda path: len(path.parts), reverse=True):
        if directory == tree / ".git":
            continue
        try:
            directory.rmdir()
        except OSError:
            pass
    check(not (tree / ".planning").exists(),
          "the sanitized matrix tree still contains .planning")
    check(destination.is_file(), "the public admission projection is missing")
    return roster, digest


def parse_junit(path):
    tree = ET.parse(str(path))
    cases = list(tree.getroot().iter("testcase"))
    failed = [case.get("name") for case in cases
              if case.find("failure") is not None or case.find("error") is not None]
    skipped = [case.get("name") for case in cases if case.find("skipped") is not None]
    return {
        "total": len(cases),
        "passed": len(cases) - len(failed) - len(skipped),
        "failed": failed,
        "skipped": skipped,
        "tests": [case.get("name") for case in cases],
    }


def run_lane(build, flag, value, junit, label):
    args = ["ctest", "--test-dir", str(build), flag, value,
            "--output-on-failure", "--no-tests=error",
            "--output-junit", str(junit)]
    result = run(args, ROOT, timeout=1200)
    if not junit.is_file():
        raise MatrixError(f"{label}: ctest produced no JUnit report")
    summary = parse_junit(junit)
    check(summary["total"] > 0, f"{label}: no tests were selected")
    check(not summary["failed"],
          f"{label}: failed tests: {', '.join(summary['failed'])}")
    check(not summary["skipped"],
          f"{label}: skipped tests are not a pass: {', '.join(summary['skipped'])}")
    check(result.returncode == 0,
          f"{label}: ctest exited {result.returncode}")
    return summary


def find_headless(build):
    for path in sorted(build.rglob("gw_headless")):
        if path.is_file():
            return path
    raise MatrixError("built gw_headless binary is missing")


def capture_skips(tree, headless):
    skips = []
    results = []
    for script, extra, must_skip in CONTRACTS:
        args = [sys.executable, "-I", str(tree / "tests/evidence" / script),
                "--root", str(tree)]
        if script != "policy_docs_contract.py":
            args += ["--headless", str(headless)]
        for index in range(0, len(extra), 2):
            args += [extra[index], str(tree / extra[index + 1])]
        result = run(args, tree, timeout=400)
        check(result.returncode != 77,
              f"{script}: returned CTest skip code 77")
        check(result.returncode == 0,
              f"{script}: exited {result.returncode}: {result.stderr.strip()[:400]}")
        contract_skips = [line for line in result.stderr.splitlines()
                          if line.startswith("SKIP:")]
        if must_skip:
            check(bool(contract_skips),
                  f"{script}: emitted no visible SKIP line without .planning")
        skips.extend(contract_skips)
        results.append({"contract": script, "returncode": result.returncode,
                        "skips": contract_skips})
    check(bool(skips), "no visible SKIP lines were captured")
    return skips, results


def matrix(root, keep_tmp=False):
    root = pathlib.Path(root).resolve()
    source_revision = git("rev-parse", "HEAD", cwd=root).strip()
    check(re.fullmatch(r"[0-9a-f]{40}", source_revision or ""),
          "the source revision is not a 40-hex commit")

    projection, _rows = phase5_projection(root)
    projection_bytes = (json.dumps(projection, sort_keys=True, indent=2) + "\n").encode()

    temporary = pathlib.Path(tempfile.mkdtemp(prefix="gw-release-matrix-"))
    tree = temporary / "tree"
    build = temporary / "build"
    try:
        git("worktree", "add", "--detach", str(tree), source_revision, cwd=root)
        # The gated CMakeLists edit is not part of HEAD until the caller commits it.
        shutil.copy2(root / "CMakeLists.txt", tree / "CMakeLists.txt")
        roster, projection_digest = trim_to_roster(root, tree, projection_bytes)

        check(git("cat-file", "-t", "HEAD", cwd=tree).strip() == "commit",
              "the matrix tree lost the Git object database")
        check(git("log", "-1", "--format=%H", cwd=tree).strip() == source_revision,
              "the matrix tree HEAD does not match the source revision")
        check(bool(git("show", "HEAD:fixtures/manifest.json", cwd=tree)),
              "git show cannot read committed fixtures from the matrix tree")

        config_args = ["-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                       "-DGENEWHIP_TEST_HOOKS=ON", "-DGENEWHIP_BUILD_TOOLS=ON",
                       "-DGENEWHIP_BUILD_DESKTOP=OFF", "-DGENEWHIP_BUILD_LIBRETRO=OFF"]
        configure = run(["cmake", "-S", str(tree), "-B", str(build), *config_args],
                        ROOT, timeout=600)
        check(configure.returncode == 0,
              "configure failed: " + configure.stderr.strip()[:500])
        build_result = run(["cmake", "--build", str(build), "--parallel"],
                           ROOT, timeout=1800)
        check(build_result.returncode == 0,
              "build failed: " + build_result.stderr.strip()[:500])
        headless = find_headless(build)

        triage = run_lane(build, "-L", "triage-contract",
                          temporary / "triage.xml", "triage-contract")
        fixture = run_lane(build, "-R", "^fixture_manifest$",
                           temporary / "fixture.xml", "fixture_manifest")
        skips, contract_results = capture_skips(tree, headless)

        return {
            "schema": SCHEMA,
            "outcome": "green",
            "source_revision": source_revision,
            "working_tree_overlays": ["CMakeLists.txt"],
            "sanitized_tree": {
                "planning_absent": True,
                "git_object_database_retained": True,
                "tracked_paths": len(roster),
            },
            "publication": {
                "roster_count": len(roster),
                "roster_sha256": _sha256_bytes(("\n".join(roster) + "\n").encode()),
                "projection_path": PROJECTION_PATH,
                "projection_sha256": projection_digest,
            },
            "configuration": {"generator": "Ninja", "args": config_args},
            "process_context_marker": HOST_CONTEXT["GENEWHIP_PROCESS_CONTEXT"],
            "commands": {
                "configure": ["cmake", "-S", "<tree>", "-B", "<build>", *config_args],
                "build": ["cmake", "--build", "<build>", "--parallel"],
                "triage_contract": ["ctest", "--test-dir", "<build>", "-L",
                                    "triage-contract", "--output-on-failure",
                                    "--no-tests=error"],
                "fixture_manifest": ["ctest", "--test-dir", "<build>", "-R",
                                     "^fixture_manifest$", "--output-on-failure",
                                     "--no-tests=error"],
            },
            "lanes": {"triage-contract": triage, "fixture_manifest": fixture},
            "skips": skips,
            "skip_sources": contract_results,
            "assertions": {
                "no_failed_tests": True,
                "no_missing_tests": True,
                "no_skipped_tests": True,
                "skipped_private_checks_visible": True,
                "skipped_checks_promoted_to_pass": False,
            },
        }
    finally:
        if keep_tmp:
            print(f"kept: {temporary}", file=sys.stderr)
        else:
            run(["git", "worktree", "remove", "--force", str(tree)], root,
                timeout=120)
            run(["git", "worktree", "prune"], root, timeout=60)
            shutil.rmtree(temporary, ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=ROOT)
    parser.add_argument("--out", type=pathlib.Path,
                        default=ROOT / "evidence/phase20-matrix-run.json")
    parser.add_argument("--keep-tmp", action="store_true")
    args = parser.parse_args(argv)
    try:
        # CI exports this marker for the whole required-gate run; mirror it so the
        # process-boundary contracts admit their tooling children locally too.
        os.environ.setdefault("GENEWHIP_PROCESS_CONTEXT",
                              HOST_CONTEXT["GENEWHIP_PROCESS_CONTEXT"])
        record = matrix(args.root, keep_tmp=args.keep_tmp)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")
    except (MatrixError, OSError, ValueError, KeyError, TypeError,
            json.JSONDecodeError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    total = sum(lane["total"] for lane in record["lanes"].values())
    print(f"release_source_matrix_run: PASS ({total} tests green, "
          f"{len(record['skips'])} visible SKIP lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
