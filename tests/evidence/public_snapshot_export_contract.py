#!/usr/bin/env python3
"""Offline contract for the sanitized public snapshot exporter."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import types

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.release import export_public_snapshot as exp  # noqa: E402
from scripts.release.v02_qualification import (  # noqa: E402
    _projection_crosswalk,
    _publication_paths,
)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def main() -> int:
    included = _publication_paths(ROOT)
    check(bool(included), "publication filter returned no files")
    private_prefixes = (".planning/", "build/", "artifacts/", "__pycache__/")
    check(not any(path.startswith(private_prefixes) for path in included),
          "publication filter retained a private/build path")
    check(not any(pathlib.PurePosixPath(path).name.startswith(".env") for path in included),
          "publication filter retained an environment file")
    crosswalk = _projection_crosswalk(ROOT, included)
    text = json.dumps(crosswalk, sort_keys=True)
    check("/" + "Users" + "/" not in text and "@" not in text,
          "projection crosswalk leaked a home path or email-like value")

    for bad in ({"path": "/" + "Users" + "/example/file"},
                {"contact": "person@example.test"}):
        try:
            exp._privacy_scan(bad)
        except ValueError:
            pass
        else:
            raise SystemExit("FAIL: privacy scan accepted a private value")

    with tempfile.TemporaryDirectory(prefix="genewhip-snapshot-contract-") as temp:
        repo = pathlib.Path(temp)
        exp._git("init", "-q", cwd=repo)
        exp._git("config", "user.email", "contract@example.test", cwd=repo)
        exp._git("config", "user.name", "contract", cwd=repo)
        (repo / "a").write_text("a", encoding="utf-8")
        exp._git("add", "a", cwd=repo)
        exp._git("commit", "-qm", "base", cwd=repo)
        base = exp._git("rev-parse", "HEAD", cwd=repo).stdout.strip()
        exp._git("checkout", "-qb", "side", cwd=repo)
        (repo / "b").write_text("b", encoding="utf-8")
        exp._git("add", "b", cwd=repo)
        exp._git("commit", "-qm", "side", cwd=repo)
        exp._git("checkout", "-q", base, cwd=repo)
        (repo / "c").write_text("c", encoding="utf-8")
        exp._git("add", "c", cwd=repo)
        exp._git("commit", "-qm", "main", cwd=repo)
        main_tip = exp._git("rev-parse", "HEAD", cwd=repo).stdout.strip()
        exp._git("merge", "--no-ff", "side", "-m", "merge", cwd=repo)
        try:
            exp._assert_single_parent(repo, main_tip)
        except ValueError as error:
            check("parent" in str(error), f"unexpected merge-parent error: {error}")
        else:
            raise SystemExit("FAIL: a two-parent commit was accepted")
        exp._git("checkout", "-q", main_tip, cwd=repo)
        check(exp._assert_single_parent(repo, base) == [base],
              "a clean single-parent commit was rejected")

    original_gh = exp._gh
    try:
        exp._gh = lambda *args, **kwargs: types.SimpleNamespace(
            stdout=json.dumps({"number": 1, "headRefOid": "a" * 40,
                               "baseRefOid": "b" * 40, "statusCheckRollup": []}))
        try:
            exp.verify_hosted(1, "a" * 40, "c" * 40)
        except ValueError as error:
            check("head-base" in str(error), f"unexpected head/base error: {error}")
        else:
            raise SystemExit("FAIL: a mismatched PR head/base was accepted")

        exp._gh = lambda *args, **kwargs: types.SimpleNamespace(
            stdout=json.dumps({"number": 1, "headRefOid": "a" * 40,
                               "baseRefOid": "b" * 40,
                               "statusCheckRollup": [{"name": "required-ci",
                                                      "conclusion": "FAILURE"}]}))
        try:
            exp.verify_hosted(1, "a" * 40, "b" * 40)
        except ValueError as error:
            check("timeout" in str(error), f"unexpected non-success error: {error}")
        else:
            raise SystemExit("FAIL: a failed required check was accepted")

        def gh_success(*args, **kwargs):
            if args[:2] == ("pr", "view"):
                return types.SimpleNamespace(stdout=json.dumps({
                    "number": 1, "headRefOid": "a" * 40, "baseRefOid": "b" * 40,
                    "statusCheckRollup": [{"name": "required-ci", "conclusion": "SUCCESS"}]}))
            if args[:2] == ("run", "list"):
                return types.SimpleNamespace(stdout=json.dumps([{
                    "databaseId": 9, "attempt": 1, "conclusion": "success",
                    "event": "pull_request", "headBranch": "branch", "headSha": "a" * 40}]))
            raise AssertionError(args)

        exp._gh = gh_success
        hosted = exp.verify_hosted(1, "a" * 40, "b" * 40)
        check(hosted["run_id"] == 9 and hosted["required_ci"] == "success",
              "successful hosted verification returned the wrong identity")

        def run_payload(attempt, jobs):
            def handler(*args, **kwargs):
                if args[:1] == ("api",):
                    return types.SimpleNamespace(stdout=json.dumps({"artifacts": [{
                        "id": 77, "name": "v06-release-input-9-1",
                        "size_in_bytes": 1024, "expired": False}]}))
                return types.SimpleNamespace(stdout=json.dumps({
                    "databaseId": 9, "attempt": attempt, "conclusion": "success",
                    "event": "push", "headBranch": "main", "headSha": "m" * 40,
                    "jobs": [{"name": name, "conclusion": conclusion}
                             for name, conclusion in jobs]}))
            return handler

        good_jobs = [(name, "success") for name in
                     ("required-ci", "release-source", "v06-package", "libretro", "attestation")]
        exp._gh = run_payload(1, good_jobs)
        merged = exp.verify_merged(1, "m" * 40, "9", "1")
        check(merged["merge_commit"] == "m" * 40, "merged verification identity mismatch")
        exp._gh = run_payload(2, good_jobs)
        try:
            exp.verify_merged(1, "m" * 40, "9", "1")
        except ValueError as error:
            check("not-successful" in str(error), f"unexpected attempt error: {error}")
        else:
            raise SystemExit("FAIL: a wrong run attempt was accepted")
        exp._gh = run_payload(1, [("required-ci", "success"), ("release-source", "success"),
                                  ("v06-package", "failure"),
                                  ("libretro", "success"), ("attestation", "success")])
        try:
            exp.verify_merged(1, "m" * 40, "9", "1")
        except ValueError as error:
            check("job-not-successful" in str(error), f"unexpected job error: {error}")
        else:
            raise SystemExit("FAIL: a failed required job was accepted")
    finally:
        exp._gh = original_gh

    print("PASS: public_snapshot_export_contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
