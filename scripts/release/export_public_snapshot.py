#!/usr/bin/env python3
"""Export a sanitized single-parent public snapshot and observe hosted checks.

The local product tree and the public repository intentionally have unrelated
roots. This tool overlays only the established publication-filtered product
files onto the fetched public main, commits once, and asserts the snapshot's
only parent is that public base. It never pushes local history and never
publishes a release.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.release.v02_qualification import (  # noqa: E402
    _projection_crosswalk,
    _publication_paths,
)

REPO = "szTheory/genewhip"
SNAPSHOT_MESSAGE = "chore(v0.4): sanitized public source snapshot"
SCHEMA = "genewhip-phase13-snapshot-manifest-v1"
TRACER_SCHEMA = "genewhip-phase13-snapshot-tracer-v1"
DEFAULT_MANIFEST = ROOT / "build/phase13/snapshot.json"


def _run(args, cwd=ROOT, check=True):
    return subprocess.run(args, cwd=cwd, check=check, capture_output=True, text=True)


def _git(*args, cwd=ROOT, check=True):
    return _run(["git", *args], cwd=cwd, check=check)


def _gh(*args, check=True):
    return _run(["gh", *args], check=check)


def _sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _privacy_scan(value) -> None:
    text = json.dumps(value, sort_keys=True)
    for needle in ("/Users/", "/home/", "\\Users\\"):
        if needle in text:
            raise ValueError("snapshot-manifest-private-path")
    if "@" in text:
        raise ValueError("snapshot-manifest-email-like")


def _assert_single_parent(cwd: pathlib.Path, base: str) -> list[str]:
    parents = _git("rev-list", "--parents", "-1", "HEAD", cwd=cwd).stdout.split()[1:]
    if parents != [base]:
        raise ValueError("snapshot-parent-mismatch")
    return parents


def prepare(root: pathlib.Path = ROOT, out_dir: pathlib.Path | None = None,
            manifest_path: pathlib.Path | None = None) -> dict:
    root = pathlib.Path(root).resolve()
    out_dir = pathlib.Path(out_dir or (root / "build/phase13/publication")).resolve()
    manifest_path = pathlib.Path(manifest_path or DEFAULT_MANIFEST)
    _git("fetch", "--quiet", "origin", "main", cwd=root)
    base = _git("rev-parse", "origin/main", cwd=root).stdout.strip()
    if not base:
        raise ValueError("snapshot-public-base-missing")
    included = _publication_paths(root)
    if any(path.startswith((".planning/", "build/", "artifacts/")) for path in included):
        raise ValueError("snapshot-roster-private-path")
    diff = _git("diff", "--quiet", "HEAD", "--", *included, cwd=root, check=False)
    if diff.returncode != 0:
        raise ValueError("snapshot-filtered-worktree-dirty")
    status = _git("status", "--porcelain", "--untracked-files=all", "--", *included,
                  cwd=root).stdout.strip()
    if status:
        raise ValueError("snapshot-filtered-worktree-dirty")
    crosswalk = _projection_crosswalk(root, included)

    out_dir.mkdir(parents=True, exist_ok=True)
    worktree = out_dir / "worktree"
    if worktree.exists():
        _git("worktree", "remove", "--force", str(worktree), cwd=root, check=False)
        shutil.rmtree(worktree, ignore_errors=True)
    _git("worktree", "add", "--detach", str(worktree), base, cwd=root)
    try:
        for name in included:
            destination = worktree / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / name, destination)
        _git("add", "-A", cwd=worktree)
        staged = _git("diff", "--cached", "--quiet", cwd=worktree, check=False)
        if staged.returncode == 0:
            raise ValueError("snapshot-no-product-changes")
        _git("-c", "user.name=Genewhip Contributors",
             "-c", "user.email=genewhip-contributors@users.noreply.github.com",
             "commit", "-m", SNAPSHOT_MESSAGE, cwd=worktree)
        snapshot = _git("rev-parse", "HEAD", cwd=worktree).stdout.strip()
        parents = _assert_single_parent(worktree, base)
        rows = []
        for name in included:
            path = worktree / name
            rows.append({"path": name, "size": path.stat().st_size, "sha256": _sha256(path)})
    finally:
        _git("worktree", "remove", "--force", str(worktree), cwd=root, check=False)
        shutil.rmtree(worktree, ignore_errors=True)

    manifest = {
        "schema": SCHEMA,
        "repository": REPO,
        "base": base,
        "snapshot_sha": snapshot,
        "parent_count": len(parents),
        "parents": parents,
        "message": SNAPSHOT_MESSAGE,
        "roster": included,
        "roster_rows": rows,
        "crosswalk": crosswalk,
    }
    _privacy_scan(manifest)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def _pr_number(branch: str) -> int:
    listing = _gh("pr", "list", "--repo", REPO, "--head", branch, "--state", "open",
                  "--json", "number", check=True).stdout
    rows = json.loads(listing or "[]")
    if rows:
        return int(rows[0]["number"])
    created = _gh("pr", "create", "--repo", REPO, "--base", "main", "--head", branch,
                  "--title", "v0.4 sanitized source snapshot",
                  "--body", "Sanitized product-source snapshot for the v0.4 prerelease. "
                            "No local history, planning, generated output or private evidence.").stdout
    return int(created.strip().rstrip("/").split("/")[-1])


def _required_check(number: int, head: str, base: str, timeout: int = 3600) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        view = json.loads(_gh("pr", "view", str(number), "--repo", REPO,
                              "--json", "number,headRefOid,baseRefOid,statusCheckRollup").stdout)
        if view.get("headRefOid") != head or view.get("baseRefOid") != base:
            raise ValueError("snapshot-pr-head-base-mismatch")
        rollup = view.get("statusCheckRollup") or []
        required = [row for row in rollup if row.get("name") == "required-ci"]
        if required and required[0].get("conclusion") == "SUCCESS":
            runs = json.loads(_gh("run", "list", "--repo", REPO, "--workflow", "ci.yml",
                                  "--commit", head, "--json",
                                  "databaseId,attempt,conclusion,event,headBranch,headSha").stdout)
            run = next((row for row in runs
                        if row.get("event") == "pull_request" and row.get("headSha") == head
                        and row.get("conclusion") == "success"), None)
            if run is None:
                raise ValueError("snapshot-required-run-not-found")
            return {"run_id": run["databaseId"], "run_attempt": run["attempt"],
                    "head": head, "base": base, "required_ci": "success"}
        if time.monotonic() >= deadline:
            raise ValueError("snapshot-required-check-timeout")
        time.sleep(30)


def push_open_verify(branch: str, manifest_path: pathlib.Path, tracer_path: pathlib.Path,
                     timeout: int = 3600) -> dict:
    manifest = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))
    snapshot, base = manifest["snapshot_sha"], manifest["base"]
    _git("push", "--force-with-lease", "origin", f"{snapshot}:refs/heads/{branch}")
    number = _pr_number(branch)
    checks = _required_check(number, snapshot, base, timeout=timeout)
    tracer = {"schema": TRACER_SCHEMA, "repository": REPO,
              "snapshot": {"base": base, "snapshot_sha": snapshot,
                           "parent_count": manifest["parent_count"],
                           "parents": manifest["parents"]},
              "pr": {"number": number, "head": snapshot, "base": base},
              "checks": checks}
    _privacy_scan(tracer)
    tracer_path.parent.mkdir(parents=True, exist_ok=True)
    tracer_path.write_text(json.dumps(tracer, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return tracer


def verify_hosted(number: int, head: str, base: str) -> dict:
    return _required_check(number, head, base, timeout=0)


def verify_merged(number: int, merge_commit: str, run_id: str, run_attempt: str,
                  tracer_path: pathlib.Path | None = None) -> dict:
    run = json.loads(_gh("run", "view", run_id, "--repo", REPO, "--json",
                         "databaseId,attempt,conclusion,event,headBranch,headSha,jobs").stdout)
    if run.get("event") != "push" or run.get("headBranch") != "main" or run.get("headSha") != merge_commit:
        raise ValueError("snapshot-merged-run-identity-mismatch")
    if str(run.get("attempt")) != str(run_attempt) or run.get("conclusion") != "success":
        raise ValueError("snapshot-merged-run-not-successful")
    required = {"required-ci", "v04-package", "libretro", "attestation"}
    jobs = {job.get("name"): job.get("conclusion") for job in run.get("jobs") or []}
    missing = sorted(name for name in required if jobs.get(name) != "success")
    if missing:
        raise ValueError("snapshot-merged-job-not-successful:" + ",".join(missing))
    artifact_name = f"v04-release-input-{run_id}-{run_attempt}"
    artifact_listing = json.loads(_gh("api", f"repos/{REPO}/actions/runs/{run_id}/artifacts").stdout)
    artifact = next((row for row in artifact_listing.get("artifacts") or []
                     if row.get("name") == artifact_name), None)
    if artifact is None:
        raise ValueError("snapshot-merged-v04-artifact-missing")
    qualification = {"run_id": run["databaseId"], "run_attempt": run["attempt"],
                     "source_sha": merge_commit, "event": run["event"],
                     "ref": "refs/heads/main", "required_ci": jobs["required-ci"],
                     "jobs": jobs,
                     "v04_artifact": {"name": artifact.get("name"),
                                      "id": artifact.get("id"),
                                      "size_in_bytes": artifact.get("size_in_bytes"),
                                      "expired": artifact.get("expired")}}
    result = {"run_id": run["databaseId"], "run_attempt": run["attempt"],
              "merge_commit": merge_commit, "jobs": jobs,
              "v04_artifact": qualification["v04_artifact"]}
    if tracer_path is not None:
        tracer_path = pathlib.Path(tracer_path)
        tracer = json.loads(tracer_path.read_text(encoding="utf-8"))
        if tracer.get("schema") != TRACER_SCHEMA:
            raise ValueError("snapshot-tracer-schema-invalid")
        if tracer.get("pr", {}).get("number") != number:
            raise ValueError("snapshot-tracer-pr-mismatch")
        tracer["merge"] = {"pr_number": number, "merge_commit": merge_commit,
                           "base": tracer.get("pr", {}).get("base"),
                           "snapshot_sha": tracer.get("snapshot", {}).get("snapshot_sha")}
        tracer["qualification"] = qualification
        _privacy_scan(tracer)
        tracer_path.write_text(json.dumps(tracer, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare-only", action="store_true")
    mode.add_argument("--push-open-verify", action="store_true")
    mode.add_argument("--verify-hosted", action="store_true")
    mode.add_argument("--verify-merged", action="store_true")
    parser.add_argument("--out", type=pathlib.Path, default=ROOT / "build/phase13/publication")
    parser.add_argument("--json", type=pathlib.Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--manifest", type=pathlib.Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--branch")
    parser.add_argument("--pr-number", type=int)
    parser.add_argument("--head")
    parser.add_argument("--base")
    parser.add_argument("--merge-commit")
    parser.add_argument("--qualification-run")
    parser.add_argument("--qualification-attempt")
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args(argv)
    try:
        if args.prepare_only:
            result = prepare(ROOT, args.out, args.json)
            print(json.dumps({"snapshot_sha": result["snapshot_sha"], "base": result["base"],
                              "files": len(result["roster"])}, sort_keys=True))
        elif args.push_open_verify:
            if not args.branch:
                parser.error("--push-open-verify requires --branch")
            result = push_open_verify(args.branch, args.manifest, args.json, timeout=args.timeout)
            print(json.dumps(result, sort_keys=True))
        elif args.verify_hosted:
            result = verify_hosted(args.pr_number, args.head, args.base)
            print(json.dumps(result, sort_keys=True))
        else:
            result = verify_merged(args.pr_number, args.merge_commit,
                                   args.qualification_run, args.qualification_attempt,
                                   tracer_path=args.json)
            print(json.dumps(result, sort_keys=True))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
