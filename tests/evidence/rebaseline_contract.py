#!/usr/bin/env python3
"""Contract test for the bounded re-baseline harness (plan GW-15-01).

Asserts the private index enumerates exactly 43 named cases with unique
sanitized IDs and valid prior-observation classes; that with no ROM directory
every record is honestly ``unknown`` / ``private-rom-not-available`` with null
fixture and input digests and no fabricated disposition; that two dry runs are
byte-identical; that zero-case, incomplete, duplicated and fabricated indexes
are rejected; and that the public aggregate carries only aggregate counts and
sanitized case IDs.

Only repository-relative paths and sanitized case IDs are printed; commercial
titles, digests and private paths never reach stdout.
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
REBASELINE = ROOT / "scripts" / "evidence" / "rebaseline.py"
BOOTCHECK = ROOT / "scripts" / "evidence" / "bootcheck.py"
INDEX = ROOT / ".planning" / "playtest" / "2026-12-10-rebaseline-index.json"
RECORD_DIR = ROOT / ".planning" / "playtest" / "2026-12-10-rebaseline"
PUBLIC_SUMMARY = ROOT / "evidence" / "phase15-rebaseline-summary.json"

EXPECTED_CASES = 43
PRIOR_OBSERVATIONS = {
    "working-control", "core-black-frames", "black-on-launch",
    "content-load-rejection", "partial-render", "progression-stall",
    "region-warning",
}
DISPOSITIONS = {"reproduced", "resolved", "changed-cause", "not-reproduced", "unknown"}
SANITIZED_KEYS = {"case_id", "disposition"}
HEX64 = re.compile(r"[0-9a-f]{64}")

FAILURES = []


def fail(name, detail):
    FAILURES.append(f"{name}: {detail}")


def check(name, condition, detail=""):
    if not condition:
        fail(name, detail)
        raise AssertionError(f"{name}: {detail}")


def python(*arguments):
    return [sys.executable, "-I", *map(str, arguments)]


def harness(args, index, *extra):
    command = python(REBASELINE, "--index", index, "--bootcheck", args.bootcheck,
                     "--dry-run", *extra)
    if args.headless:
        command += ["--headless", str(args.headless)]
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=120)


def records_of(stdout):
    return [json.loads(line) for line in stdout.splitlines() if line.startswith("{")]


def validate(records, bootcheck):
    with tempfile.TemporaryDirectory(prefix="gw-rebaseline-validate-") as directory:
        paths = []
        for record in records:
            path = pathlib.Path(directory) / f"{record['fixture']['id']}.json"
            path.write_text(json.dumps(record))
            paths.append(str(path))
        result = subprocess.run(
            python(bootcheck, "--validate", *paths),
            cwd=ROOT, text=True, capture_output=True, timeout=60)
        check("validator-accepts-record", result.returncode == 0, result.stderr)


def check_record(name, record):
    check(f"{name}-schema", record.get("schema") == "genewhip-bootcheck-v1")
    check(f"{name}-visibility", record.get("visibility") == "private")
    check(f"{name}-outcome", record.get("outcome") == "unknown", record.get("outcome"))
    check(f"{name}-reason", record.get("reason") == "private-rom-not-available",
          record.get("reason"))
    check(f"{name}-stage", record.get("reached_stage") == "load", record.get("reached_stage"))
    check(f"{name}-fixture-null", record["fixture"]["sha256"] is None,
          record["fixture"]["sha256"])
    check(f"{name}-input-null", record["input"]["sha256"] is None, record["input"]["sha256"])
    check(f"{name}-disposition", record["rebaseline"]["disposition"] == "unknown",
          record["rebaseline"]["disposition"])
    check(f"{name}-prior", record["rebaseline"]["prior_observation"] in PRIOR_OBSERVATIONS,
          record["rebaseline"]["prior_observation"])


def index_contract(index_path):
    index = json.loads(pathlib.Path(index_path).read_text())
    check("index-schema", index.get("schema") == "genewhip-phase15-rebaseline-index-v1")
    check("index-source-note", isinstance(index.get("source_note"), str)
          and not index["source_note"].startswith("/")
          and ".." not in pathlib.PurePosixPath(index["source_note"]).parts)
    cases = index.get("cases")
    check("index-count", isinstance(cases, list) and len(cases) == EXPECTED_CASES,
          f"got {len(cases) if isinstance(cases, list) else cases}")
    ids = [case.get("case_id") for case in cases]
    check("index-unique-ids", len(set(ids)) == len(ids), "duplicate sanitized case id")
    for case in cases:
        check("index-case-id", re.fullmatch(r"case-[0-9]{3}", str(case.get("case_id"))),
              case.get("case_id"))
        check("index-prior-observation", case.get("prior_observation") in PRIOR_OBSERVATIONS,
              case.get("prior_observation"))
        check("index-disposition", case.get("disposition") in DISPOSITIONS,
              case.get("disposition"))
        check("index-rom-filename", isinstance(case.get("rom_filename"), str)
              and not case["rom_filename"].startswith("/")
              and ".." not in pathlib.PurePosixPath(case["rom_filename"]).parts,
              case.get("rom_filename"))
    return index


def public_contract(summary_path, index):
    raw = pathlib.Path(summary_path).read_text()
    summary = json.loads(raw)
    check("public-keys", set(summary) == {"schema", "denominator", "counts",
                                          "sanitized_cases"}, sorted(summary))
    check("public-cases", summary["denominator"]["named_cases"] == EXPECTED_CASES,
          summary["denominator"]["named_cases"])
    check("public-unknown-count", summary["counts"]["unknown"] == EXPECTED_CASES,
          summary["counts"])
    check("public-other-counts",
          all(summary["counts"][name] == 0 for name in DISPOSITIONS - {"unknown"}),
          summary["counts"])
    cases = summary["sanitized_cases"]
    check("public-sanitized-count", len(cases) == EXPECTED_CASES, len(cases))
    for case in cases:
        check("public-sanitized-keys", set(case) == SANITIZED_KEYS, sorted(case))
        check("public-sanitized-id", re.fullmatch(r"case-[0-9]{3}", case["case_id"]),
              case["case_id"])
        check("public-sanitized-disposition", case["disposition"] in DISPOSITIONS,
              case["disposition"])
    expected_ids = [case.get("case_id") for case in index.get("cases", [])] if index else None
    actual_ids = [case["case_id"] for case in cases]
    check("public-sanitized-unique", len(set(actual_ids)) == len(actual_ids),
          "duplicate sanitized case id in the public summary")
    if expected_ids is None:
        print("SKIP: private index is absent; exact-id cross-check skipped",
              file=sys.stderr)
    else:
        check("public-sanitized-ids", actual_ids == expected_ids,
              "sanitized case ids do not match the index's exact case ids")
    check("public-no-hex-digest", not HEX64.search(raw), "64-hex literal in public summary")
    check("public-no-planning-path", ".planning" not in raw, "planning path in public summary")
    check("public-no-absolute-path", '"/' not in raw, "absolute path in public summary")
    check("public-no-title", "private_title" not in raw, "private title key leaked")
    return summary


def committed_records(bootcheck):
    paths = sorted(RECORD_DIR.glob("case-*.json"))
    check("committed-record-count", len(paths) == EXPECTED_CASES, len(paths))
    expected = {f"case-{number:03d}.json" for number in range(1, EXPECTED_CASES + 1)}
    check("committed-record-names", {path.name for path in paths} == expected,
          "record filenames do not match the index")
    records = []
    for path in paths:
        record = json.loads(path.read_text())
        check_record(path.name, record)
        records.append(record)
    validate(records, bootcheck)
    dispositions = {record["rebaseline"]["disposition"] for record in records}
    check("no-fabricated-disposition", dispositions == {"unknown"}, dispositions)
    return records


def expect_rejected(name, args, index_path, *extra):
    result = harness(args, index_path, *extra)
    check(f"{name}-rejected", result.returncode == 1, f"exit {result.returncode}")
    check(f"{name}-reject-line", "REJECT:" in result.stderr, result.stderr)


def relative_label(path):
    """Render a path repository-relative for a SKIP line without leaking an abs path."""
    try:
        return str(pathlib.Path(path).resolve().relative_to(ROOT))
    except ValueError:
        return pathlib.Path(path).name


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--headless", type=pathlib.Path, default=None)
    parser.add_argument("--root", type=pathlib.Path, default=ROOT)
    parser.add_argument("--bootcheck", type=pathlib.Path, default=BOOTCHECK)
    parser.add_argument("--index", type=pathlib.Path, default=INDEX)
    parser.add_argument("--records", type=pathlib.Path, default=RECORD_DIR)
    parser.add_argument("--public-summary", type=pathlib.Path, default=PUBLIC_SUMMARY)
    args = parser.parse_args()

    try:
        # Release-source mode: the sanitized public tree omits .planning, so the
        # private index, committed records, dry-run harness and git-dependent
        # self-test cannot run. Record the skip visibly and still run the public
        # aggregate contract over evidence/phase15-rebaseline-summary.json.
        if not args.index.is_file():
            print(f"SKIP: {relative_label(args.index)} is absent; "
                  "private index and committed-record checks skipped",
                  file=sys.stderr)
            public_contract(args.public_summary, None)
            print("rebaseline_contract: pass (release-source mode)")
            return 0

        index = index_contract(args.index)

        first = harness(args, args.index, "--expect-count", str(EXPECTED_CASES))
        check("dry-run-exit", first.returncode == 0, first.stderr)
        records = records_of(first.stdout)
        check("dry-run-count", len(records) == EXPECTED_CASES, len(records))
        for record in records:
            check_record(record["fixture"]["id"], record)
        validate(records, args.bootcheck)

        second = harness(args, args.index, "--expect-count", str(EXPECTED_CASES))
        check("deterministic-exit", second.returncode == 0, second.stderr)
        check("deterministic-bytes", first.stdout == second.stdout,
              "two dry runs differ")

        committed_records(args.bootcheck)
        public_contract(args.public_summary, index)

        with tempfile.TemporaryDirectory(prefix="gw-rebaseline-index-") as directory:
            directory = pathlib.Path(directory)

            def variant(name, mutate):
                data = copy.deepcopy(index)
                mutate(data)
                path = directory / f"{name}.json"
                path.write_text(json.dumps(data))
                return path

            empty = variant("empty", lambda data: data.__setitem__("cases", []))
            expect_rejected("zero-case", args, empty, "--expect-count",
                            str(EXPECTED_CASES))
            one = variant("one", lambda data: data.__setitem__(
                "cases", data["cases"][:1]))
            expect_rejected("one-case", args, one, "--expect-count",
                            str(EXPECTED_CASES))
            duplicate = variant("duplicate", lambda data: data["cases"].__setitem__(
                1, copy.deepcopy(data["cases"][0])))
            expect_rejected("duplicate-id", args, duplicate, "--expect-count",
                            str(EXPECTED_CASES))

            fabricated = variant("fabricated", lambda data: data["cases"][0].__setitem__(
                "disposition", "reproduced"))
            expect_rejected("fabricated-disposition", args, fabricated, "--expect-count",
                            str(EXPECTED_CASES))

        with tempfile.TemporaryDirectory(prefix="gw-rebaseline-public-") as directory:
            summary = pathlib.Path(directory) / "summary.json"
            result = harness(args, args.index, "--expect-count", str(EXPECTED_CASES),
                             "--public-summary", summary)
            check("public-projection-exit", result.returncode == 0, result.stderr)
            public_contract(summary, index)

        # The ROM-present path is proved on the lawful authored control. The
        # self-test must not modify the tracked private ledger.
        manifest = json.loads((ROOT / "fixtures" / "manifest.json").read_text())
        control_row = next(entry for entry in manifest["fixtures"]
                           if entry.get("id") == "genewhip-triage-control-v1")
        control_digest = control_row["sha256"]
        ledger_before = {path.name: path.read_bytes()
                         for path in RECORD_DIR.glob("case-*.json")}
        self_test = subprocess.run(
            python(REBASELINE, "--self-test", "--bootcheck", args.bootcheck,
                   *(["--headless", str(args.headless)] if args.headless else [])),
            cwd=ROOT, text=True, capture_output=True, timeout=180)
        check("self-test-exit", self_test.returncode == 0, self_test.stderr)
        ledger_after = {path.name: path.read_bytes()
                        for path in RECORD_DIR.glob("case-*.json")}
        check("self-test-ledger-unchanged", ledger_before == ledger_after,
              "self-test modified the tracked ledger")

        with tempfile.TemporaryDirectory(prefix="gw-rebaseline-control-index-") as directory:
            directory = pathlib.Path(directory)
            control_index = directory / "index.json"
            control_index.write_text(json.dumps({
                "schema": "genewhip-phase15-rebaseline-index-v1",
                "source_note": ".planning/playtest/2026-12-10-steam-deck-smoke.md",
                "cases": [{
                    "case_id": "case-001",
                    "private_title": "authored-control",
                    "prior_observation": "working-control",
                    "rom_filename": "control.bin",
                    "disposition": "unknown",
                }],
            }))
            rom_dir = ROOT / "fixtures" / "triage-controls"
            first = harness(args, control_index, "--rom-dir", rom_dir)
            check("rom-present-exit", first.returncode == 0, first.stderr)
            rom_records = records_of(first.stdout)
            check("rom-present-count", len(rom_records) == 1, len(rom_records))
            rom_record = rom_records[0]
            check("rom-present-digest", rom_record["fixture"]["sha256"] == control_digest,
                  rom_record["fixture"]["sha256"])
            check("rom-present-outcome", rom_record["outcome"] == "unknown",
                  rom_record["outcome"])
            check("rom-present-stage", rom_record["reached_stage"] == "load",
                  rom_record["reached_stage"])
            check("rom-present-reason", rom_record["reason"] == "none",
                  rom_record["reason"])
            check("rom-present-observation", "observation" in rom_record,
                  "typed load object not bound")
            validate(rom_records, args.bootcheck)

            second = harness(args, control_index, "--rom-dir", rom_dir)
            check("rom-present-deterministic", first.stdout == second.stdout,
                  "two ROM-present runs differ")

            with tempfile.TemporaryDirectory(prefix="gw-rebaseline-absent-") as absent:
                absent = pathlib.Path(absent)
                (absent / "control.bin").mkdir()  # non-regular file
                fallback = harness(args, control_index, "--rom-dir", absent)
                check("rom-absent-exit", fallback.returncode == 0, fallback.stderr)
                fallback_records = records_of(fallback.stdout)
                check("rom-absent-count", len(fallback_records) == 1,
                      len(fallback_records))
                fallback_record = fallback_records[0]
                check_record("rom-absent", fallback_record)
    except AssertionError:
        pass
    except Exception as error:  # noqa: BLE001 - report and fail the contract
        fail("unexpected", f"{type(error).__name__}: {error}")

    if FAILURES:
        print("FAIL: rebaseline contract")
        for failure in FAILURES:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("rebaseline_contract: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
