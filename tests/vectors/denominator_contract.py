#!/usr/bin/env python3
"""Derive the 127-file denominator from the committed manifest and reject gaps.

`admitted + excluded = 127` is computed from files[], never hand-maintained; a
missing, duplicated or extra entry is an infrastructure error, never a vacuous
pass. `--report` reconciles a full-lane report against the same denominator, and
`--self-test-report` proves each synthetic corruption is rejected.
"""
import argparse
import copy
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(root))
from exclusions import RECORD_CLASSES  # noqa: E402


def derive(document):
    files = document["files"]
    return (len(files),
            sum(entry["tests"] for entry in files),
            sum(1 for entry in files if entry["admission"] == "admitted"),
            sum(1 for entry in files if entry["admission"] == "excluded"))


def validate_report(report):
    """Fail closed unless the full-lane report reconciles to the manifest."""
    denominator = report.get("denominator")
    if not isinstance(denominator, dict):
        raise RuntimeError("report has no denominator block")
    if denominator.get("upstream_files") != 127:
        raise RuntimeError("report upstream_files is not 127: %r"
                           % (denominator.get("upstream_files"),))
    if denominator.get("records") != 317500:
        raise RuntimeError("report records is not 317500: %r"
                           % (denominator.get("records"),))
    total = sum(int(denominator.get(name) or 0)
                for name in ("pass", "fail", "unsupported", "excluded"))
    if total != 317500:
        raise RuntimeError("report counts do not reconcile to 317500: %d" % total)
    classes = denominator.get("by_class")
    if not isinstance(classes, dict):
        raise RuntimeError("report has no by_class block")
    unknown = sorted(set(classes) - set(RECORD_CLASSES))
    if unknown:
        raise RuntimeError("unknown by_class key(s): " + ", ".join(unknown))
    if sum(classes.values()) != denominator["unsupported"] + denominator["excluded"]:
        raise RuntimeError("by_class does not sum to unsupported + excluded")
    sub_forms = report.get("sub_forms")
    if not isinstance(sub_forms, dict):
        raise RuntimeError("report has no sub_forms block")
    expected = {entry["path"]: entry["tests"] for entry in manifest["files"]}
    if len(sub_forms) != 127:
        raise RuntimeError("sub_forms names %d sources, not 127" % len(sub_forms))
    unexpected = sorted(set(sub_forms) - set(expected))
    if unexpected:
        raise RuntimeError("sub_forms source(s) absent from manifest: "
                           + ", ".join(unexpected))
    missing = sorted(set(expected) - set(sub_forms))
    if missing:
        raise RuntimeError("sub_forms is missing manifest source(s): " + ", ".join(missing))
    for source, names in sub_forms.items():
        actual = sum(int(cell["total"]) for cell in names.values())
        if actual != expected[source]:
            raise RuntimeError("source total mismatch: %s %d != %d"
                               % (source, actual, expected[source]))


def corruptions(report):
    """Each case changes exactly one invariant the validator must catch."""
    first_source = sorted(report["sub_forms"])[0]
    first_form = sorted(report["sub_forms"][first_source])[0]
    return [
        ("records", lambda document: document["denominator"].__setitem__("records", 317499)),
        ("reconciliation", lambda document: document["denominator"].__setitem__(
            "pass", document["denominator"]["pass"] - 1)),
        ("by_class", lambda document: document["denominator"]["by_class"].__setitem__("mystery", 1)),
        ("missing source", lambda document: document["sub_forms"].pop(first_source)),
        ("source total", lambda document: document["sub_forms"][first_source][first_form].__setitem__(
            "total", 2498)),
    ]


manifest = json.loads((root / "manifest.json").read_text())
upstream_files, records, admitted_files, excluded_files = derive(manifest)
if (upstream_files, records, admitted_files, excluded_files) != (127, 317500, 125, 2):
    raise RuntimeError("denominator derivation mismatch: %r"
                       % ((upstream_files, records, admitted_files, excluded_files),))
expected_denominator = {"upstream_files": upstream_files, "records": records,
                        "admitted_files": admitted_files, "excluded_files": excluded_files}
if manifest["denominator"] != expected_denominator:
    raise RuntimeError("denominator block disagrees with the derivation")
if admitted_files + excluded_files != 127:
    raise RuntimeError("admitted_files + excluded_files must equal 127")

parser = argparse.ArgumentParser()
parser.add_argument("runner", nargs="?", help="cpu_vector_runner for the manifest contract")
parser.add_argument("--report", type=pathlib.Path, help="reconcile a full-lane report")
parser.add_argument("--self-test-report", type=pathlib.Path,
                    help="reject synthetic corruptions of a real report")
arguments = parser.parse_args()

if arguments.report or arguments.self_test_report:
    try:
        target = arguments.self_test_report or arguments.report
        report = json.loads(target.read_text())
        validate_report(report)
        if arguments.self_test_report:
            for name, mutate in corruptions(report):
                candidate = copy.deepcopy(report)
                mutate(candidate)
                try:
                    validate_report(candidate)
                except (RuntimeError, ValueError, KeyError, TypeError) as error:
                    print("corrupt report rejected: %s (%s)" % (name, error))
                else:
                    raise RuntimeError("corrupt report accepted: %s" % name)
        else:
            print("vector_denominator_report: PASS (127 files, 317500 records, "
                  "class counts reconcile)")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        print(json.dumps({"status": "infrastructure_error", "reason": str(error)}),
              file=sys.stderr)
        sys.exit(2)
    sys.exit(0)

if not arguments.runner:
    parser.error("a runner is required unless --report or --self-test-report is used")

with tempfile.TemporaryDirectory() as temporary:
    copied = pathlib.Path(temporary) / "vectors"
    shutil.copytree(root, copied)
    manifest_path = copied / "manifest.json"

    def rejected(reason):
        result = subprocess.run([sys.executable, str(copied / "run_vectors.py"),
                                 "--runner", arguments.runner], capture_output=True,
                                text=True, timeout=60)
        if result.returncode != 2 or reason not in result.stderr:
            raise RuntimeError("wrong rejection for %r: %s%s"
                               % (reason, result.stdout, result.stderr))

    def mutated(change):
        document = json.loads((root / "manifest.json").read_text())
        change(document)
        manifest_path.write_text(json.dumps(document))

    mutated(lambda document: document.__setitem__("files", []))
    rejected("127")
    mutated(lambda document: document["files"].pop())
    rejected("127")
    mutated(lambda document: document["files"].append(
        dict(document["files"][0], path="v1/DUPLICATE_ENTRY.json.bin")))
    rejected("127")

print("vector_denominator: PASS (127 files = 125 admitted + 2 excluded, 317500 records)")
