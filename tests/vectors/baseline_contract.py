#!/usr/bin/env python3
"""Compare either vector lane against the one committed pass baseline, exactly.

The baseline records every source/sub-form cell's pass, fail, unsupported,
excluded and total counts plus each exclusion class count. A difference in any
direction - an increase or a decrease - is an infrastructure failure that names
the source, sub-form, key and both values. Generation is separate from
verification and refuses to run on a dirty tree, so the committed bytes always
name a full source revision.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
DEFAULT_BASELINE = ROOT / "vector_pass_baseline.json"
STATUS_KEYS = ("pass", "fail", "unsupported", "excluded", "total")
CLASS_KEY = "classes"


def git(*arguments):
    return subprocess.run(["git", "-C", str(REPO)] + list(arguments),
                          capture_output=True, text=True, timeout=60)


def cells(report):
    """The comparable per-source/per-sub-form cells of one lane report."""
    cells_out = {}
    for source, forms in sorted(report["sub_forms"].items()):
        cells_out[source] = {}
        for form, cell in sorted(forms.items()):
            cells_out[source][form] = {
                "pass": int(cell.get("pass", 0)),
                "fail": int(cell.get("fail", 0)),
                "unsupported": int(cell.get("unsupported", 0)),
                "excluded": int(cell.get("excluded", 0)),
                "total": int(cell.get("total", 0)),
                CLASS_KEY: {name: int(value) for name, value
                            in sorted((cell.get(CLASS_KEY) or {}).items())}}
    return cells_out


def compare(actual, expected):
    """Every difference, oldest first; an absent cell compares as zeros."""
    differences = []
    for source in sorted(set(actual) | set(expected)):
        forms = set(actual.get(source, {})) | set(expected.get(source, {}))
        for form in sorted(forms):
            found = actual.get(source, {}).get(form, {})
            pinned = expected.get(source, {}).get(form, {})
            for key in STATUS_KEYS:
                if int(found.get(key, 0)) != int(pinned.get(key, 0)):
                    differences.append("baseline changed: %s %s %s %d -> %d"
                                       % (source, form, key,
                                          int(pinned.get(key, 0)), int(found.get(key, 0))))
            classes = set(found.get(CLASS_KEY, {})) | set(pinned.get(CLASS_KEY, {}))
            for name in sorted(classes):
                old = int(pinned.get(CLASS_KEY, {}).get(name, 0))
                new = int(found.get(CLASS_KEY, {}).get(name, 0))
                if old != new:
                    differences.append("baseline changed: %s %s classes.%s %d -> %d"
                                       % (source, form, name, old, new))
    return differences


def read_report(path):
    try:
        return json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError) as error:
        raise RuntimeError("unreadable lane report %s: %s" % (path, error)) from None


def run_selected_lane(runner):
    """Run the bounded lane once; exit 1 after a written report is not an error."""
    with tempfile.TemporaryDirectory() as directory:
        target = pathlib.Path(directory) / "vector-selected.json"
        process = subprocess.run([sys.executable, str(ROOT / "run_vectors.py"),
                                  "--runner", runner, "--report", str(target)],
                                 capture_output=True, text=True, timeout=300)
        if process.returncode not in (0, 1):
            raise RuntimeError("selected lane infrastructure failure: exit %d: %s"
                               % (process.returncode, process.stderr.strip()))
        if not target.is_file():
            raise RuntimeError("selected lane wrote no report")
        return read_report(target)


def write_baseline(arguments, manifest):
    if not arguments.full_report or not arguments.selected_report:
        raise ValueError("--write-baseline requires --full-report and --selected-report")
    source_revision = arguments.source_revision
    if not source_revision:
        revision = git("rev-parse", "HEAD")
        if revision.returncode != 0:
            raise ValueError("baseline regeneration requires a clean tree")
        source_revision = revision.stdout.strip()
    if len(source_revision) != 40 or any(character not in "0123456789abcdef"
                                         for character in source_revision):
        raise ValueError("source_revision must be a full 40-character git SHA")
    state = git("status", "--porcelain")
    if state.returncode != 0 or state.stdout.strip():
        raise ValueError("baseline regeneration requires a clean tree")
    full = read_report(arguments.full_report)
    selected = read_report(arguments.selected_report)
    denominator = full["denominator"]
    document = {
        "schema_version": 1,
        "corpus_revision": manifest["revision"],
        "generated_from": {
            "command": arguments.source_command or " ".join(sys.argv),
            "source_revision": source_revision,
            "source_state": "clean"},
        "selected_sha256": manifest["selected"]["sha256"],
        "full": cells(full),
        "selected": cells(selected),
        "totals": {"pass": int(denominator["pass"]),
                   "fail": int(denominator["fail"]),
                   "unsupported": int(denominator["unsupported"]),
                   "excluded": int(denominator["excluded"]),
                   "class_counts": {name: int(value) for name, value
                                    in sorted(denominator["by_class"].items())}},
    }
    target = pathlib.Path(arguments.baseline)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print("baseline written: %s (%d full cells, %d selected cells)"
          % (target, sum(len(forms) for forms in document["full"].values()),
             sum(len(forms) for forms in document["selected"].values())))
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", choices=("selected", "full"))
    parser.add_argument("--runner", help="cpu_vector_runner for a live selected lane")
    parser.add_argument("--report", type=pathlib.Path)
    parser.add_argument("--baseline", type=pathlib.Path, default=DEFAULT_BASELINE)
    parser.add_argument("--check-baseline", action="store_true")
    parser.add_argument("--write-baseline", action="store_true")
    parser.add_argument("--full-report", type=pathlib.Path)
    parser.add_argument("--selected-report", type=pathlib.Path)
    parser.add_argument("--source-revision", help="provenance override for regeneration")
    parser.add_argument("--source-command", help="provenance override for regeneration")
    arguments = parser.parse_args()
    if arguments.check_baseline and arguments.write_baseline:
        raise ValueError("--check-baseline and --write-baseline are mutually exclusive")
    manifest = json.loads((ROOT / "manifest.json").read_text())

    if arguments.write_baseline:
        return write_baseline(arguments, manifest)

    # Checking is the default action; --check-baseline only says so explicitly
    # and is mutually exclusive with writing.
    if arguments.lane not in ("selected", "full"):
        raise ValueError("--lane is required")
    baseline = json.loads(pathlib.Path(arguments.baseline).read_text())
    if arguments.lane == "full":
        if not arguments.report:
            raise ValueError("the full lane needs --report")
        actual = cells(read_report(arguments.report))
    elif arguments.report:
        actual = cells(read_report(arguments.report))
    else:
        if not arguments.runner:
            raise ValueError("the selected lane needs --report or --runner")
        actual = cells(run_selected_lane(arguments.runner))
    differences = compare(actual, baseline[arguments.lane])
    if differences:
        print("\n".join(differences), file=sys.stderr)
        return 2
    print("baseline check: PASS (%s lane, %d cells)"
          % (arguments.lane, sum(len(forms) for forms in actual.values())))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        print("baseline_contract: %s" % error, file=sys.stderr)
        sys.exit(2)
