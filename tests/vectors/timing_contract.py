#!/usr/bin/env python3
"""Assert the lane timing object reconciles with semantics and the manifest.

The timing object is a report-only comparison of observed clocks against the
oracle's test length, computed after each record's semantic status is final. It
must never change a status, count or class, so this contract reconciles every
cell's four counts with the lane's own sub-form totals and matches each cell's
class to the manifest. A dropped cell, an inflated count, a compared non-exact
class, a `prefetch_clocks` constant or a failed full-lane bound exits 2 with a
named reason. The selected lane is the default; `--lane full` streams all 127
files with the committed bounds enforced.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
FORBIDDEN_KEY = "prefetch_clocks"


class ContractError(Exception):
    pass


def manifest_classes():
    manifest = json.loads((ROOT / "manifest.json").read_text())
    return {(entry["path"], form): details["timing_class"]
            for entry in manifest["files"] for form, details in entry["forms"].items()}


def find_forbidden_key(value, path="$"):
    """The first dotted path to the forbidden key, or None."""
    if isinstance(value, dict):
        for key, child in value.items():
            if key == FORBIDDEN_KEY:
                return path + "." + key
            found = find_forbidden_key(child, path + "." + key)
            if found:
                return found
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found = find_forbidden_key(child, "%s[%d]" % (path, index))
            if found:
                return found
    return None


def run_lane(arguments):
    with tempfile.TemporaryDirectory() as directory:
        target = pathlib.Path(directory) / "vector-timing.json"
        command = [sys.executable, str(ROOT / "run_vectors.py"),
                   "--runner", arguments.runner, "--report", str(target)]
        if arguments.lane == "full":
            bounds = json.loads((ROOT / "bounds.json").read_text())
            corpus_dir = arguments.corpus_dir or (REPO / "build/vector-corpus")
            command += ["--full", "--stream", "--corpus-dir", str(corpus_dir), "--fetch",
                        "--max-rss-mib", str(bounds["max_rss_mib"]),
                        "--max-seconds", str(bounds["max_seconds"])]
        process = subprocess.run(command, capture_output=True, text=True, timeout=600)
        if process.returncode != 0:
            raise ContractError("%s lane failed: exit %d: %s"
                                % (arguments.lane, process.returncode,
                                   process.stderr.strip() or process.stdout.strip()))
        if not target.is_file():
            raise ContractError("%s lane wrote no report" % arguments.lane)
        return json.loads(target.read_text())


def check_cell(source, form, cell, total, expected_class, lane):
    counts = ("exact", "short", "long", "not_compared")
    for key in counts:
        if not isinstance(cell.get(key), int):
            raise ContractError("timing: %s %s %s is not an integer" % (source, form, key))
    if sum(cell[key] for key in counts) != total:
        raise ContractError("timing: %s %s counts sum %d, sub-form total %d"
                            % (source, form, sum(cell[key] for key in counts), total))
    if cell.get("class") != expected_class:
        raise ContractError("timing: %s %s class %r, manifest %r"
                            % (source, form, cell.get("class"), expected_class))
    compared = cell["exact"] + cell["short"] + cell["long"]
    if cell["class"] != "exact":
        if compared != 0:
            raise ContractError("timing: %s %s non-exact class compared %d records"
                                % (source, form, compared))
        if cell["not_compared"] != total:
            raise ContractError("timing: %s %s non-exact cell not_compared %d, total %d"
                                % (source, form, cell["not_compared"], total))
        if not cell.get("reason"):
            raise ContractError("timing: %s %s non-exact cell has no reason"
                                % (source, form))
        if cell.get("min_delta") is not None or cell.get("max_delta") is not None:
            raise ContractError("timing: %s %s non-exact cell carries a delta"
                                % (source, form))
        return compared
    if cell["short"] or cell["long"]:
        raise ContractError("timing: %s %s exact class has short %d / long %d"
                            % (source, form, cell["short"], cell["long"]))
    if cell["exact"] != compared or compared != total - cell["not_compared"]:
        raise ContractError("timing: %s %s exact %d does not equal compared %d"
                            % (source, form, cell["exact"], compared))
    if compared:
        if not isinstance(cell.get("min_delta"), int) or not isinstance(cell.get("max_delta"), int):
            raise ContractError("timing: %s %s compared cell lacks integer deltas"
                                % (source, form))
    else:
        if cell["not_compared"] != total:
            raise ContractError("timing: %s %s empty exact cell not_compared %d, total %d"
                                % (source, form, cell["not_compared"], total))
        if cell.get("min_delta") is not None or cell.get("max_delta") is not None:
            raise ContractError("timing: %s %s empty exact cell carries a delta"
                                % (source, form))
        if not cell.get("reason"):
            raise ContractError("timing: %s %s empty exact cell has no reason"
                                % (source, form))
    return compared


def check_report(report, classes, lane):
    if "timing" not in report:
        raise ContractError("timing: report has no timing object")
    timing = report["timing"]
    sub_forms = report["sub_forms"]
    if set(timing) != set(sub_forms):
        raise ContractError("timing: sources differ from sub_forms")
    forbidden = find_forbidden_key(report)
    if forbidden:
        raise ContractError("timing: report carries %s at %s" % (FORBIDDEN_KEY, forbidden))
    compared_cells = 0
    not_compared_cells = 0
    for source, forms in sub_forms.items():
        if set(timing[source]) != set(forms):
            raise ContractError("timing: cells differ from sub_forms for %s" % source)
        for form, status_cell in forms.items():
            cell = timing[source][form]
            expected_class = classes.get((source, form))
            if expected_class is None:
                raise ContractError("timing: manifest has no class for %s %s"
                                    % (source, form))
            compared = check_cell(source, form, cell, int(status_cell["total"]),
                                  expected_class, lane)
            if int(status_cell.get("fail", 0)) > 0 and \
                    "semantic failure" not in (cell.get("reason") or ""):
                raise ContractError("timing: %s %s has a semantic fail but no "
                                    "'semantic failure' reason" % (source, form))
            if lane == "full":
                passes = int(status_cell.get("pass", 0))
                if cell["class"] == "exact":
                    if compared != passes:
                        raise ContractError(
                            "timing: %s %s compared %d, pass count %d"
                            % (source, form, compared, passes))
                elif compared != 0 or cell["not_compared"] != int(status_cell["total"]):
                    raise ContractError("timing: %s %s non-exact full cell not reconciled"
                                        % (source, form))
            if compared:
                compared_cells += 1
            else:
                not_compared_cells += 1
    return compared_cells, not_compared_cells


def check_named_cells(timing):
    """The spec'd witnesses: NOP compared exact, a locked family not_compared."""
    nop = [cell for forms in timing.values() for form, cell in forms.items()
           if form == "NOP" and cell["class"] == "exact"
           and cell["exact"] + cell["short"] + cell["long"] > 0]
    if not nop:
        raise ContractError("timing: no NOP cell is exact with a compared record")
    clr = [cell for forms in timing.values() for form, cell in forms.items()
           if form == "CLR"]
    if not clr or not all(cell["class"] == "approximate" and cell.get("reason")
                          and cell["exact"] == cell["short"] == cell["long"] == 0
                          for cell in clr):
        raise ContractError("timing: CLR is not approximate and not_compared with a reason")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", required=True)
    parser.add_argument("--lane", choices=("selected", "full"), default="selected")
    parser.add_argument("--corpus-dir", type=pathlib.Path)
    arguments = parser.parse_args()
    try:
        classes = manifest_classes()
        report = run_lane(arguments)
        compared_cells, not_compared_cells = check_report(report, classes, arguments.lane)
        if arguments.lane == "selected":
            check_named_cells(report["timing"])
        print("vector_timing: PASS (%s: %d compared cells; %d not_compared cells)"
              % (arguments.lane, compared_cells, not_compared_cells))
        return 0
    except (ContractError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("vector_timing: FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
