#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prove the .planning-dependent triage contracts run on the release source.

The sanitized public snapshot excludes ``.planning/``. This contract copies the
repository into a temporary tree with the same top-level exclusions, asserts the
copy has no ``.planning`` directory, and then runs ``rebaseline_contract``,
``rejection_taxonomy_contract`` and ``policy_docs_contract`` against that copy.
Each must exit 0, each contract that retains a private dependency must print a
visible ``SKIP:`` line to stderr, and none may return CTest skip code 77.

A fabricated-disposition control keeps the skip honest. In a fresh sanitized
copy the contract synthesizes the excluded private re-baseline index from the
public summary's case ids with one case marked ``reproduced``; that fabricated
index must make ``rebaseline_contract`` fail, so the release-source mode is not
a blanket pass.

Run isolated with ``-I``. Prints one pass line on success; returns 1 with a
clear message on the first failure. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
# Mirror the public snapshot's top-level exclusions. ``local-fixtures`` is a
# gitignored private fixture store that a release source never contains; copying
# it would only inflate the temporary tree.
IGNORE = shutil.ignore_patterns(
    ".git", ".planning", "build", "artifacts", "node_modules", "local-fixtures")
INDEX_RELATIVE = pathlib.PurePosixPath(
    ".planning", "playtest", "2026-12-10-rebaseline-index.json")
PUBLIC_SUMMARY_RELATIVE = pathlib.PurePosixPath(
    "evidence", "phase15-rebaseline-summary.json")
CONTRACTS = ("rebaseline_contract.py", "rejection_taxonomy_contract.py",
             "policy_docs_contract.py")


class ContractError(AssertionError):
    """A violation of the release-source contract."""


def check(condition, detail):
    if not condition:
        raise ContractError(detail)


def run(script, *arguments, cwd):
    return subprocess.run(
        [sys.executable, "-I", str(script), *map(str, arguments)],
        cwd=cwd, text=True, capture_output=True, timeout=180)


def sanitized_copy(source, destination):
    shutil.copytree(source, destination, ignore=IGNORE)
    check(not (destination / ".planning").exists(),
          "the copied tree still contains .planning")
    for contract in CONTRACTS:
        check((destination / "tests" / "evidence" / contract).is_file(),
              f"the sanitized copy is missing tests/evidence/{contract}")
    return destination


def invoke(contract, tree, flags):
    result = run(tree / "tests" / "evidence" / contract, *flags,
                 "--root", tree, cwd=tree)
    check(result.returncode != 77,
          f"{contract} returned CTest skip code 77")
    check(result.returncode == 0,
          f"{contract} exited {result.returncode} in the sanitized tree: "
          f"{result.stderr.strip()[:400]}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=ROOT,
                        help="repository root (defaults to this script's repository)")
    parser.add_argument("--headless", type=pathlib.Path, default=None,
                        help="built gw_headless binary")
    parser.add_argument("--bootcheck", type=pathlib.Path, default=None,
                        help="bootcheck validator used by the re-baseline harness")
    parser.add_argument("--policy", type=pathlib.Path, default=None,
                        help="boot policy module (accepted for lane parity)")
    args = parser.parse_args()

    root = args.root.resolve()
    try:
        check((root / "tests" / "evidence" / "rebaseline_contract.py").is_file(),
              f"repository root has no tests/evidence: {root}")
        check(args.headless is not None,
              "--headless built gw_headless binary is required")
        headless = args.headless.resolve()
        check(headless.is_file(), f"headless binary is missing: {headless}")
        if args.bootcheck is not None:
            check(args.bootcheck.is_file(),
                  f"bootcheck script is missing: {args.bootcheck}")
        if args.policy is not None:
            check(args.policy.is_file(),
                  f"boot policy script is missing: {args.policy}")

        with tempfile.TemporaryDirectory(prefix="gw-release-source-") as temporary:
            tree = sanitized_copy(root, pathlib.Path(temporary) / "tree")
            bootcheck_flags = (["--bootcheck", args.bootcheck.resolve()]
                               if args.bootcheck is not None else [])

            rebaseline = invoke("rebaseline_contract.py", tree,
                                ["--headless", headless, *bootcheck_flags])
            check("SKIP:" in rebaseline.stderr,
                  "rebaseline_contract emitted no visible SKIP line without .planning")

            rejection = invoke("rejection_taxonomy_contract.py", tree,
                               ["--headless", headless])
            check("SKIP:" in rejection.stderr,
                  "rejection_taxonomy_contract emitted no visible SKIP line "
                  "without .planning")

            # policy_docs_contract retains no .planning target after the public
            # policy index dropped its private cross-links, so it need not skip.
            invoke("policy_docs_contract.py", tree, [])

        with tempfile.TemporaryDirectory(
                prefix="gw-release-source-control-") as temporary:
            control = sanitized_copy(root, pathlib.Path(temporary) / "tree")
            summary = json.loads((control / PUBLIC_SUMMARY_RELATIVE).read_text())
            cases = []
            for position, case in enumerate(summary["sanitized_cases"]):
                cases.append({
                    "case_id": case["case_id"],
                    "prior_observation": "working-control",
                    "rom_filename": f"{case['case_id']}.bin",
                    "disposition": "reproduced" if position == 0 else "unknown",
                })
            index = control / INDEX_RELATIVE
            index.parent.mkdir(parents=True)
            index.write_text(json.dumps({
                "schema": "genewhip-phase15-rebaseline-index-v1",
                "source_note": "synthetic-release-source-control",
                "cases": cases,
            }))
            check(index.is_file(), "the control index was not synthesized")
            fabricated = run(control / "tests" / "evidence" / "rebaseline_contract.py",
                             "--root", control, cwd=control)
            check(fabricated.returncode != 77,
                  "the fabricated-disposition control returned CTest skip code 77")
            check(fabricated.returncode != 0,
                  "the fabricated-disposition control was accepted")
            check("REJECT:" in fabricated.stderr,
                  "the control failed without the fabricated-disposition rejection")
    except (ContractError, OSError, ValueError, KeyError, TypeError,
            json.JSONDecodeError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1

    print("release_source_contract: PASS (3 contracts green with .planning "
          "absent; fabricated-disposition control rejected)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
