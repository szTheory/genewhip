#!/usr/bin/env python3
"""Closed-schema contract for the v0.5 disposition matrix.

The matrix accounts for every named v0.5 row with exactly one disposition from
a closed four-token vocabulary. This contract is the only authority on the
matrix shape and it fails closed. Before printing PASS it exercises its own
rejection rules with in-memory mutants, so the pure ``--root`` lane proves the
checks reject as well as accept.

The public-text privacy scanner is reused from
``tests/evidence/rejection_taxonomy_contract.py`` rather than duplicated.
"""

import argparse
import copy
import importlib.util
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True

MATRIX_RELATIVE = "evidence/phase20-disposition-matrix.json"
SUMMARY_RELATIVE = "evidence/phase20-disposition-summary.json"
REBASELINE_RELATIVE = "evidence/phase15-rebaseline-summary.json"
MANIFEST_RELATIVE = "fixtures/manifest.json"
SCANNER_RELATIVE = "tests/evidence/rejection_taxonomy_contract.py"

MATRIX_SCHEMA = "genewhip-v05-disposition-matrix-v1"
SUMMARY_SCHEMA = "genewhip-v05-disposition-summary-v1"

DISPOSITIONS = ["fixed", "recorded-root-cause", "typed-unsupported", "out-of-scope"]
ROW_CLASSES = ["named-case", "authored-control"]
SCOPES = [
    "defect-fix",
    "regression-control",
    "typed-rejection",
    "recorded-observation",
    "non-admitted",
]
DENOMINATORS = {"named_cases": 43, "authored_fixture_rows": 42, "total": 85}

PRIVATE_REASON = "private-rom-not-available"
UNSUPPORTED_IDS = {
    "genewhip-triage-unsupported-mode-v1",
    "genewhip-triage-region-pal-v1",
    "genewhip-triage-region-secam-v1",
}
OUT_OF_SCOPE_IDS = {
    "free-retro-games-pong",
    "kleleatoms-md-alternative",
}


class ContractError(AssertionError):
    """A violation of the disposition-matrix contract."""


def check(condition, name):
    if not condition:
        raise ContractError(name)


def load_json(root, relative):
    path = root / relative
    check(path.is_file(), "{} is missing".format(relative))
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ContractError("{} is not JSON: {}".format(relative, error)) from error


def validate_matrix(matrix):
    """Validate the matrix shape only; no filesystem access, so mutants are pure."""
    check(matrix.get("schema") == MATRIX_SCHEMA,
          "matrix schema is not {}".format(MATRIX_SCHEMA))
    check(list(matrix.get("disposition_vocabulary", [])) == DISPOSITIONS,
          "disposition_vocabulary is not exactly the four declared tokens in order")
    check(list(matrix.get("row_class_vocabulary", [])) == ROW_CLASSES,
          "row_class_vocabulary is not exactly the two declared values in order")
    check(list(matrix.get("scope_vocabulary", [])) == SCOPES,
          "scope_vocabulary is not exactly the five declared values in order")
    check(matrix.get("denominators") == DENOMINATORS,
          "denominators are not {}".format(DENOMINATORS))

    rows = matrix.get("rows")
    check(isinstance(rows, list) and rows, "matrix has no rows")
    seen = set()
    for index, row in enumerate(rows):
        check(isinstance(row, dict), "row {} is not an object".format(index))
        row_id = row.get("id")
        check(isinstance(row_id, str) and row_id, "row {} has no id".format(index))
        check(row_id not in seen, "duplicate id {}".format(row_id))
        seen.add(row_id)
        check(row.get("row_class") in ROW_CLASSES,
              "{}: row_class is outside the closed set".format(row_id))
        check(row.get("scope") in SCOPES,
              "{}: scope is outside the closed set".format(row_id))
        check(row.get("disposition") in DISPOSITIONS,
              "{}: disposition is outside the closed four-token vocabulary".format(row_id))
        evidence = row.get("evidence")
        check(isinstance(evidence, list) and evidence,
              "{}: has an empty evidence list".format(row_id))
        check(all(isinstance(item, str) and item for item in evidence),
              "{}: evidence contains a non-string or empty reference".format(row_id))


def mutation_self_check(matrix):
    """Prove the validator rejects the four documented mutants."""
    mutants = []

    fifth = copy.deepcopy(matrix)
    fifth["rows"][0]["disposition"] = "unknown"
    mutants.append(("fifth disposition token", fifth))

    duplicate = copy.deepcopy(matrix)
    duplicate["rows"].append(copy.deepcopy(duplicate["rows"][0]))
    mutants.append(("duplicate id", duplicate))

    empty = copy.deepcopy(matrix)
    empty["rows"][0]["evidence"] = []
    mutants.append(("empty evidence list", empty))

    reordered = copy.deepcopy(matrix)
    reordered["disposition_vocabulary"] = list(
        reversed(reordered["disposition_vocabulary"]))
    mutants.append(("reordered declared vocabulary", reordered))

    for name, mutant in mutants:
        try:
            validate_matrix(mutant)
        except ContractError:
            continue
        raise ContractError(
            "the mutation self-check accepted a {}".format(name))


def load_public_text_checker(root):
    path = root / SCANNER_RELATIVE
    check(path.is_file(), "{} is missing".format(SCANNER_RELATIVE))
    spec = importlib.util.spec_from_file_location(
        "genewhip_rejection_taxonomy_scanner", str(path))
    check(spec is not None and spec.loader is not None,
          "could not load the public-text scanner")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    check(hasattr(module, "check_public_text"),
          "the public-text scanner does not expose check_public_text")
    return module.check_public_text


def expected_named_ids(root):
    rebaseline = load_json(root, REBASELINE_RELATIVE)
    manifest = load_json(root, MANIFEST_RELATIVE)
    case_ids = [case.get("case_id") for case in rebaseline.get("sanitized_cases", [])]
    fixture_ids = [row.get("id") for row in manifest.get("fixtures", [])]
    check(len(case_ids) == 43, "phase15 summary does not list 43 sanitized cases")
    check(len(fixture_ids) == 42, "fixtures/manifest.json does not list 42 rows")
    return set(case_ids), set(fixture_ids)


def require_named_set(matrix, root):
    """Check the matrix accounts for every named row with the locked counts."""
    case_ids, fixture_ids = expected_named_ids(root)
    expected = case_ids | fixture_ids
    rows = matrix["rows"]
    ids = [row["id"] for row in rows]
    check(len(ids) == len(set(ids)), "matrix repeats an id")
    matrix_ids = set(ids)
    missing = sorted(expected - matrix_ids)
    extra = sorted(matrix_ids - expected)
    check(not missing, "matrix is missing named ids: {}".format(missing))
    check(not extra, "matrix has ids outside the named set: {}".format(extra))
    check(len(rows) == DENOMINATORS["total"],
          "matrix has {} rows, expected {}".format(
              len(rows), DENOMINATORS["total"]))

    by_class = {}
    by_disposition = {}
    for row in rows:
        by_class[row["row_class"]] = by_class.get(row["row_class"], 0) + 1
        by_disposition[row["disposition"]] = (
            by_disposition.get(row["disposition"], 0) + 1)
    check(by_class.get("named-case") == 43,
          "named-case rows are {}, expected 43".format(by_class.get("named-case")))
    check(by_class.get("authored-control") == 42,
          "authored-control rows are {}, expected 42".format(
              by_class.get("authored-control")))
    expected_dispositions = {
        "recorded-root-cause": 43,
        "fixed": 37,
        "typed-unsupported": 3,
        "out-of-scope": 2,
    }
    for token, count in expected_dispositions.items():
        actual = by_disposition.get(token, 0)
        check(actual == count,
              "{} rows are {}, expected {}".format(token, actual, count))
    check(set(by_disposition) == set(expected_dispositions),
          "matrix carries a disposition count outside the four-token set")

    unsupported = {row["id"] for row in rows
                   if row["disposition"] == "typed-unsupported"}
    check(unsupported == UNSUPPORTED_IDS,
          "typed-unsupported ids {} differ from {}".format(
              sorted(unsupported), sorted(UNSUPPORTED_IDS)))
    out_of_scope = {row["id"] for row in rows
                    if row["disposition"] == "out-of-scope"}
    check(out_of_scope == OUT_OF_SCOPE_IDS,
          "out-of-scope ids {} differ from {}".format(
              sorted(out_of_scope), sorted(OUT_OF_SCOPE_IDS)))

    for row in rows:
        if row["row_class"] != "named-case":
            continue
        check(row["disposition"] != "fixed",
              "{} is a named case marked fixed".format(row["id"]))
        check(row["disposition"] == "recorded-root-cause"
              and row["reason"] == PRIVATE_REASON,
              "{} is not recorded-root-cause/{}".format(row["id"], PRIVATE_REASON))


def require_public_summary(matrix, root):
    """Check the public aggregate matches the matrix and names no private row detail."""
    summary = load_json(root, SUMMARY_RELATIVE)
    check(summary.get("schema") == SUMMARY_SCHEMA,
          "summary schema is not {}".format(SUMMARY_SCHEMA))

    denominators = summary.get("denominators")
    check(isinstance(denominators, dict), "summary has no denominators object")
    for key in ("named_cases", "authored_fixture_rows", "total"):
        check(key in denominators,
              "summary denominators omit the {} sub-denominator".format(key))
    check(denominators.get("named_cases") == 43,
          "summary named_cases denominator is not 43")
    check(denominators.get("authored_fixture_rows") == 42,
          "summary authored_fixture_rows denominator is not 42")
    check(denominators.get("total") == 85,
          "summary total denominator is not 85")
    check(denominators == DENOMINATORS,
          "summary denominators are not {}".format(DENOMINATORS))

    matrix_counts = {}
    matrix_class_counts = {}
    matrix_scope_counts = {}
    for row in matrix["rows"]:
        matrix_counts[row["disposition"]] = matrix_counts.get(row["disposition"], 0) + 1
        matrix_class_counts[row["row_class"]] = (
            matrix_class_counts.get(row["row_class"], 0) + 1)
        matrix_scope_counts[row["scope"]] = matrix_scope_counts.get(row["scope"], 0) + 1
    matrix_counts = {token: matrix_counts.get(token, 0) for token in DISPOSITIONS}
    matrix_class_counts = {
        token: matrix_class_counts.get(token, 0) for token in ROW_CLASSES}
    matrix_scope_counts = {
        token: matrix_scope_counts.get(token, 0) for token in SCOPES}

    check(summary.get("counts") == matrix_counts,
          "summary counts differ from the matrix: {} != {}".format(
              summary.get("counts"), matrix_counts))
    check(matrix_counts == {
        "recorded-root-cause": 43, "fixed": 37,
        "typed-unsupported": 3, "out-of-scope": 2,
    }, "matrix counts are not 43/37/3/2")
    check(summary.get("counts_by_row_class") == matrix_class_counts,
          "summary counts_by_row_class differ from the matrix")
    check(summary.get("counts_by_scope") == matrix_scope_counts,
          "summary counts_by_scope differ from the matrix")

    private_unknown = summary.get("private_unknown")
    check(isinstance(private_unknown, dict), "summary has no private_unknown object")
    check(private_unknown.get("count") == 43,
          "private_unknown count is not 43")
    check(private_unknown.get("reason") == PRIVATE_REASON,
          "private_unknown reason is not {}".format(PRIVATE_REASON))
    check(private_unknown.get("stage") == "load",
          "private_unknown stage is not load")

    rebaseline = load_json(root, REBASELINE_RELATIVE)
    expected_cases = sorted(case.get("case_id")
                            for case in rebaseline.get("sanitized_cases", []))
    cases = summary.get("sanitized_cases")
    check(isinstance(cases, list) and len(cases) == 43,
          "summary does not list 43 sanitized cases")
    case_ids = [case.get("case_id") for case in cases]
    check(len(set(case_ids)) == 43, "summary repeats a sanitized case id")
    check(sorted(case_ids) == expected_cases,
          "summary sanitized case ids differ from the re-baseline summary")
    for case in cases:
        case_id = case.get("case_id")
        check(isinstance(case_id, str)
              and re.fullmatch(r"case-\d{3}", case_id) is not None,
              "summary case id {!r} is not a well-formed case-NNN".format(case_id))
        check(set(case) == {"case_id", "rebaseline_disposition"},
              "{} does not carry exactly {{case_id, rebaseline_disposition}}".format(
                  case_id))
        token = case.get("rebaseline_disposition")
        check(token is not None, "{} has no rebaseline_disposition".format(case_id))
        check(token not in DISPOSITIONS,
              "{}: rebaseline_disposition reuses the matrix token {}".format(
                  case_id, token))

    check_public_text = load_public_text_checker(root)
    check_public_text(SUMMARY_RELATIVE, json.dumps(summary))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=pathlib.Path,
                        help="repository root")
    parser.add_argument("--require-named-set", action="store_true",
                        help="require the full 85-row named set and locked counts")
    parser.add_argument("--require-public-summary", action="store_true",
                        help="require the matching public aggregate summary")
    arguments = parser.parse_args(argv)
    root = arguments.root.resolve()
    try:
        matrix = load_json(root, MATRIX_RELATIVE)
        load_public_text_checker(root)
        validate_matrix(matrix)
        mutation_self_check(matrix)
        if arguments.require_named_set:
            require_named_set(matrix, root)
        if arguments.require_public_summary:
            require_public_summary(matrix, root)
    except (AssertionError, ContractError, OSError, ValueError, KeyError,
            TypeError) as error:
        print("FAIL: {}".format(error), file=sys.stderr)
        return 1
    print("disposition_matrix_contract: PASS ({} rows, {} dispositions)".format(
        len(matrix["rows"]), len(DISPOSITIONS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
