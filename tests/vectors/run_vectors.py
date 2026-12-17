#!/usr/bin/env python3
"""Pinned semantic vectors; standard library only, never invoked by the core."""
import argparse
import collections
import copy
import hashlib
import importlib.util
import json
import math
import pathlib
import resource
import runpy
import struct
import subprocess
import sys
import time
import urllib.request

import inventory
import defined_ccr
from exclusions import RECORD_CLASSES, applicable, exclusion_class
from forms import sub_form

ROOT = pathlib.Path(__file__).resolve().parent

# The authoring module is `selection.py`: a local file named `select.py` would
# shadow the builtin stdlib `select` module for every script in this directory.
_spec = importlib.util.spec_from_file_location("vector_selection", ROOT / "selection.py")
select = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(select)
REGS = ["d" + str(i) for i in range(8)] + ["a" + str(i) for i in range(7)] + ["usp", "ssp", "sr"]
PROTOCOL_BANNER = "v4"
ALLOWED_TRANSACTIONS = {"r", "w", "n", "re", "we"}


def validate_transactions(test, source, index):
    """Fail closed on any transaction kind the runner cannot model.

    Every kind the pinned decoder can emit is either handled (r/w/n/re/we) or an
    explicit infrastructure error. A silently ignored transaction would make an
    unobserved bus access look like agreement, so it is never skipped.
    """
    for row in test["transactions"]:
        if row[0] not in ALLOWED_TRANSACTIONS:
            raise ValueError("unhandled transaction '%s': %s[%d]" % (row[0], source, index))


def checked(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("SHA256 mismatch: " + path.name)
    return data


def prepare_output(path):
    """Create a report target's parent so a caller never has to mkdir first."""
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def classify(test, sub, outcome, dispatched, source, index):
    """One class from the closed set, None for a semantic pass/fail, or raise."""
    value = exclusion_class(test, sub, outcome, dispatched, source, index)
    if value is not None and value not in RECORD_CLASSES:
        raise ValueError("unknown exclusion class %r: %s[%d]" % (value, source, index))
    return value


def timing_result(timing_class, timing_reason, expected, observed):
    """Return (kind, delta) for one compared record; never a semantic status.

    Only `exact` classes are compared. The adapter's observed clocks already
    include the opcode fetch, so the comparison is a direct delta against the
    oracle's length; no prefetch constant is added or subtracted. Non-exact
    classes carry their manifest reason and are never compared.
    """
    if timing_class != "exact":
        return "not_compared", None
    delta = observed - int(expected)
    if delta == 0:
        return "exact", 0
    return ("short" if delta < 0 else "long"), delta


def timing_class_map(manifest):
    """(source path, sub-form) -> (timing_class, timing_reason) from the manifest."""
    return {(entry["path"], form): (details["timing_class"], details["timing_reason"])
            for entry in manifest["files"] for form, details in entry["forms"].items()}


def mask_policy_map(manifest):
    """(source path, sub-form) -> the manifest defined-CCR mask."""
    return {(entry["path"], form): int(details["defined_ccr"])
            for entry in manifest["files"] for form, details in entry["forms"].items()}


def new_undefined_cell(mask):
    """One source/form divergence cell: records compared under the mask, and how
    many differed only in its undefined bits. Never a classification counter.

    `mask` is not the family mask. It is the union of the per-record effective
    masks actually passed to the adapter, so a form whose boundary varies by
    record (DIVS success compares 0xFFFF, overflow 0xFFF3) reports every bit that
    was compared at least once instead of the narrower family mask."""
    return {"compared": 0, "diverged": 0, "mask": "0x%04X" % mask}


def fold_undefined(cells, form, mask, diverged):
    """Accumulate one masked comparison under the record's effective mask."""
    cell = cells.setdefault(form, new_undefined_cell(mask))
    cell["mask"] = "0x%04X" % (int(cell["mask"], 16) | mask)
    cell["compared"] += 1
    if diverged:
        cell["diverged"] += 1


def undefined_ccr_report(cells):
    """Pure {source: {form: {compared, diverged, mask}}} convergence of cells.

    The object is built fresh from the cells, so it can never alias a status,
    by_class or timing structure.
    """
    return {source: {form: {"compared": int(cell["compared"]),
                            "diverged": int(cell["diverged"]),
                            "mask": cell["mask"]}
                     for form, cell in sorted(forms.items())}
            for source, forms in sorted(cells.items())}


def timing_lookup(timing_policy, source, form):
    """The manifest timing class/reason, or a named infrastructure error."""
    try:
        return timing_policy[(source, form)]
    except KeyError:
        raise ValueError("timing_class missing: %s %s" % (source, form)) from None


def new_timing_cell(timing_class):
    return {"class": timing_class, "exact": 0, "short": 0, "long": 0,
            "not_compared": 0, "min_delta": None, "max_delta": None, "reasons": []}


def fold_timing(cell, kind, delta=None, reason=None):
    """Accumulate one record into a timing cell; touches no semantic counter."""
    cell[kind] += 1
    if delta is not None:
        cell["min_delta"] = delta if cell["min_delta"] is None else min(cell["min_delta"], delta)
        cell["max_delta"] = delta if cell["max_delta"] is None else max(cell["max_delta"], delta)
    if reason is not None and reason not in cell["reasons"]:
        cell["reasons"].append(reason)


def timing_cell_report(cell):
    """The report shape of one cell; `reason` is present when required."""
    out = {key: cell[key] for key in
           ("class", "exact", "short", "long", "not_compared", "min_delta", "max_delta")}
    if cell["not_compared"] or cell["class"] != "exact":
        out["reason"] = "; ".join(cell["reasons"])
    return out


def final_ram(test):
    """Expected final bytes: every initial byte plus every byte actually written.

    The upstream state lists whole words, so a byte write also lists its untouched
    partner byte as zero; the partner is excluded unless it was initially listed."""
    initial = {address for address, _ in test["initial"]["ram"]}
    written = set()
    for row in test["transactions"]:
        if row[0] == "w":
            address, upper, lower = row[3], row[6], row[7]
            if upper:
                written.add(address & ~1)
            if lower:
                written.add(address | 1)
    return [pair for pair in test["final"]["ram"] if pair[0] in initial or pair[0] in written]


def ram_text(pairs):
    return [str(len(pairs))] + [str(v) for pair in pairs for v in pair]


def load_source(source, corpus_dir, fetch, raw_base):
    """Bytes for one source, fetched only when --fetch permits it and absent."""
    path = corpus_dir / pathlib.PurePosixPath(source["path"]).name
    if fetch and not path.exists():
        url = raw_base + source["path"]
        with urllib.request.urlopen(url, timeout=30) as response:
            data = response.read(source["bytes"] + 1)
        if len(data) != source["bytes"] or hashlib.sha256(data).hexdigest() != source["sha256"]:
            raise ValueError("download identity mismatch: " + source["path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return checked(path, source["sha256"])


def measure_bounds(start):
    """Peak RSS MiB across the parent and its children, plus wall seconds."""
    wall_seconds = time.monotonic() - start
    self_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    child_rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
    return max(self_rss, child_rss) / divisor, wall_seconds


def write_bounds(path, peak_rss_mib, wall_seconds, revision):
    """Committed bounds: every declared maximum is at least twice its measurement."""
    document = {"measured_peak_rss_mib": round(peak_rss_mib, 2),
                "measured_wall_seconds": round(wall_seconds, 2),
                "max_rss_mib": max(256, math.ceil(2 * peak_rss_mib)),
                "max_seconds": max(120, math.ceil(2 * wall_seconds)),
                "corpus_revision": revision}
    prepare_output(path).write_text(json.dumps(document, indent=2) + "\n")


def stream_source(source, decoder, corpus_dir, fetch, raw_base, selected_map, policy,
                  families, runner, outcomes_file, timing_authoring=False,
                  mask_policy=None, timing_policy=None):
    """Decode, execute and fold exactly one source; nothing here outlives the call.

    The record list and input lines are per-source, so memory is bounded by one
    file's 2,500 records instead of the 127-file corpus.

    In timing-authoring mode only, a passing record also folds its observed
    clocks against the oracle's `length`. The fold happens after the semantic
    status is final and never writes it. In every lane the same fold feeds the
    report's timing object.
    """
    data = load_source(source, corpus_dir, fetch, raw_base)
    magic, count = struct.unpack_from("<II", data)
    if magic != 0x1A3F5D71 or count != source["tests"]:
        raise ValueError("binary denominator/header mismatch")
    source_name = source["path"]
    forms = {}
    classes = {}
    status_counts = collections.Counter()
    by_class = collections.Counter()
    decoded_forms = collections.Counter()
    matched = 0
    timing_stats = {}
    timing_cells = {}
    undefined_cells = {}

    def timing_cell(form):
        timing_class, timing_reason = timing_lookup(timing_policy, source_name, form)
        return (timing_cells.setdefault(form, new_timing_cell(timing_class)),
                timing_reason)

    def fold(form, status, value=None):
        status_counts[status] += 1
        cell = forms.setdefault(form, collections.Counter())
        cell[status] += 1
        cell["total"] += 1
        if value is not None:
            by_class[value] += 1
            classes.setdefault(form, collections.Counter())[value] += 1

    def fold_timing_authoring(form, expected, observed):
        """Fold one passing record's clock delta into the authoring stats."""
        delta = observed - int(expected)
        cell = timing_stats.setdefault(
            form, {"compared": 0, "exact": 0, "short": 0, "long": 0,
                   "min_delta": None, "max_delta": None})
        cell["compared"] += 1
        if delta == 0:
            cell["exact"] += 1
        elif delta < 0:
            cell["short"] += 1
        else:
            cell["long"] += 1
        cell["min_delta"] = delta if cell["min_delta"] is None else min(cell["min_delta"], delta)
        cell["max_delta"] = delta if cell["max_delta"] is None else max(cell["max_delta"], delta)

    def emit(row):
        if outcomes_file is not None:
            outcomes_file.write(json.dumps(row, sort_keys=True) + "\n")

    records, lines = [], []
    offset = 8
    for index in range(count):
        offset, test = decoder["decode_test"](data, offset)
        validate_transactions(test, source_name, index)
        form = sub_form(test["initial"]["prefetch"][0])
        decoded_forms[form] += 1
        if form not in families[source_name]:
            raise ValueError("unexpected opcode family")
        if (source_name, index) in selected_map:
            if test != selected_map[(source_name, index)]:
                raise ValueError("selected record differs: %s[%d]" % (source_name, index))
            matched += 1
        row = {"source": source_name, "index": index, "name": test["name"], "sub_form": form}
        if not applicable(test):
            row["class"] = classify(test, form, None, False, source_name, index)
            row.update(status="excluded", reason=row["class"])
            fold(form, "excluded", row["class"])
            cell, timing_reason = timing_cell(form)
            fold_timing(cell, "not_compared", reason=timing_reason)
            emit(row)
        elif not policy[(source_name, form)]:
            row["class"] = classify(test, form, None, False, source_name, index)
            row.update(status="excluded", reason=row["class"])
            fold(form, "excluded", row["class"])
            cell, timing_reason = timing_cell(form)
            fold_timing(cell, "not_compared", reason=timing_reason)
            emit(row)
        else:
            row.update(status="unknown")
            before, after = test["initial"], test["final"]
            effective = defined_ccr.effective_mask(
                form, after["sr"], mask_policy[(source_name, form)])
            records.append((row, test, effective))
            lines.append(" ".join(map(str, [before["prefetch"][0]]
                                     + [before[r] for r in REGS]
                                     + [after[r] for r in REGS]
                                     + [before["pc"], after["pc"], effective]
                                     + ram_text(before["ram"]) + ram_text(final_ram(test)))))
    if offset != len(data):
        raise ValueError("unconsumed binary bytes")
    if dict(decoded_forms) != source["sub_forms"]:
        raise ValueError("sub-form denominator mismatch: " + source_name)
    if lines:
        process = subprocess.run([runner], input="\n".join(lines) + "\n",
                                 text=True, capture_output=True, timeout=300)
        if process.returncode:
            raise ValueError("runner infrastructure failure: " + process.stderr.strip())
        output = process.stdout.splitlines()
        if not output:
            raise ValueError("runner dropped outcomes")
        if output[0] != PROTOCOL_BANNER:
            raise ValueError("adapter protocol mismatch: missing v4 banner")
        output = output[1:]
        if len(output) != len(records):
            raise ValueError("runner dropped outcomes")
        for index, ((row, test, effective), line) in enumerate(zip(records, output)):
            try:
                number, clocks, result = line.split(" ", 2)
            except ValueError:
                raise ValueError("adapter clocks: malformed result line: " + line) from None
            if number != str(index):
                raise ValueError("runner ordering mismatch")
            try:
                observed = int(clocks)
            except ValueError:
                raise ValueError("adapter clocks: " + clocks) from None
            if observed < 0:
                raise ValueError("adapter clocks: " + clocks)
            if result in ("PASS", "PASS undefined-bit", "STOPPED"):
                if not policy[(source_name, row["sub_form"])]:
                    raise ValueError("unimplemented sub-form produced a pass: %s[%d]"
                                     % (source_name, row["index"]))
                row.update(status="pass", observation=result)
                fold(row["sub_form"], "pass")
                fold_undefined(undefined_cells, row["sub_form"],
                               effective,
                               result == "PASS undefined-bit")
                if timing_authoring:
                    fold_timing_authoring(row["sub_form"], test["length"], observed)
                cell, timing_reason = timing_cell(row["sub_form"])
                kind, delta = timing_result(cell["class"], timing_reason,
                                            test["length"], observed)
                fold_timing(cell, kind, delta,
                            timing_reason if kind == "not_compared" else None)
            elif result in ("UNSUPPORTED address", "UNSUPPORTED instruction", "UNSUPPORTED state"):
                row.update(status="unsupported", observation=result)
                row["class"] = classify(test, row["sub_form"], result, True,
                                        source_name, row["index"])
                row["reason"] = row["class"]
                fold(row["sub_form"], "unsupported", row["class"])
                cell, timing_reason = timing_cell(row["sub_form"])
                fold_timing(cell, "not_compared", reason=timing_reason)
            else:
                row.update(status="fail", observation=result)
                fold(row["sub_form"], "fail")
                cell, timing_reason = timing_cell(row["sub_form"])
                fold_timing(cell, "not_compared", reason="semantic failure")
            emit(row)
    return {"source": source_name, "decoded": count, "matched": matched, "forms": forms,
            "classes": classes, "status_counts": status_counts, "by_class": by_class,
            "timing_stats": timing_stats, "undefined_ccr": {source_name: undefined_cells},
            "timing": {form: timing_cell_report(cell)
                       for form, cell in sorted(timing_cells.items())}}


def run_full_stream(args, manifest, selected):
    """Stream the complete 127-source denominator one file at a time."""
    start = time.monotonic()
    decoder = runpy.run_path(str(ROOT / "upstream/decode.py"))
    families = {source["path"]: set(source["sub_forms"]) for source in manifest["files"]}
    policy = {(entry["path"], form): bool(details["implemented"])
              for entry in manifest["files"] for form, details in entry["forms"].items()}
    timing_policy = timing_class_map(manifest)
    mask_policy = mask_policy_map(manifest)
    selected_map = {(entry["source"], entry["index"]): entry["test"] for entry in selected}
    forms, classes = {}, {}
    timing = {}
    timing_stats = {}
    undefined_cells = {}
    status_counts, by_class = collections.Counter(), collections.Counter()
    decoded_total, matched = 0, 0
    outcomes_file = None
    try:
        if args.outcomes:
            outcomes_file = prepare_output(args.outcomes).open("w", encoding="utf-8")
        for source in manifest["files"]:
            result = stream_source(source, decoder, args.corpus_dir, args.fetch,
                                   manifest["raw_base"], selected_map, policy, families,
                                   args.runner, outcomes_file, args.timing_authoring,
                                   mask_policy, timing_policy)
            decoded_total += result["decoded"]
            matched += result["matched"]
            status_counts.update(result["status_counts"])
            by_class.update(result["by_class"])
            undefined_cells.update(result["undefined_ccr"])
            if result["timing_stats"]:
                timing_stats[source["path"]] = result["timing_stats"]
            if result["timing"]:
                timing[source["path"]] = result["timing"]
            for form, cell in result["forms"].items():
                forms.setdefault(source["path"], {})[form] = cell
            for form, cell in result["classes"].items():
                classes.setdefault(source["path"], {})[form] = cell
    finally:
        if outcomes_file is not None:
            outcomes_file.close()
    # Every selected record must be reproducible from the pinned originals.
    if matched != len(selected):
        raise ValueError("selected records differ from pinned source")
    if decoded_total != manifest["denominator"]["records"]:
        raise ValueError("denominator mismatch: %d records" % decoded_total)
    if len(manifest["files"]) != manifest["denominator"]["upstream_files"]:
        raise ValueError("denominator mismatch: %d upstream files" % len(manifest["files"]))
    forms = {source: {name: dict(cell) for name, cell in sorted(names.items())}
             for source, names in sorted(forms.items())}
    for source, names in forms.items():
        for name, cell in names.items():
            cell["classes"] = dict(classes.get(source, {}).get(name, {}))
    peak_rss_mib, wall_seconds = measure_bounds(start)
    if args.write_bounds:
        write_bounds(args.write_bounds, peak_rss_mib, wall_seconds, manifest["revision"])
    bounds = {"peak_rss_mib": round(peak_rss_mib, 2), "wall_seconds": round(wall_seconds, 2),
              "max_rss_mib": args.max_rss_mib, "max_seconds": args.max_seconds, "passed": True}
    exceeded = ((args.max_rss_mib is not None and peak_rss_mib > args.max_rss_mib)
                or (args.max_seconds is not None and wall_seconds > args.max_seconds))
    if exceeded:
        raise ValueError("bounds exceeded: rss %.2f/%s MiB wall %.2f/%s s"
                         % (peak_rss_mib, args.max_rss_mib, wall_seconds, args.max_seconds))
    report = {"schema_version": 2, "evidence_class": "MAME-derived CPU semantic agreement",
              "revision": manifest["revision"],
              "denominator": {"upstream_files": len(manifest["files"]),
                              "records": manifest["denominator"]["records"],
                              "pass": status_counts.get("pass", 0),
                              "fail": status_counts.get("fail", 0),
                              "unsupported": status_counts.get("unsupported", 0),
                              "excluded": status_counts.get("excluded", 0),
                              "by_class": dict(by_class)},
              "sub_forms": forms, "timing": {source: timing[source]
                                             for source in sorted(timing)},
              "undefined_ccr": undefined_ccr_report(undefined_cells),
              "bounds": bounds, "unchecked": manifest["unchecked"]}
    if args.timing_authoring:
        report["timing_stats"] = {source: timing_stats[source]
                                  for source in sorted(timing_stats)}
    if args.report:
        prepare_output(args.report).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 1 if status_counts.get("fail", 0) else 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", help="cpu_vector_runner; required to run a lane")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--stream", action="store_true", help="stream the full lane one source at a time")
    parser.add_argument("--corpus-dir", type=pathlib.Path)
    parser.add_argument("--fetch", action="store_true", help="explicitly fetch pinned data only for --full")
    parser.add_argument("--write-selected", action="store_true",
                        help="authoring mode: regenerate selected.json and its manifest pin")
    parser.add_argument("--negative-control", action="store_true")
    parser.add_argument("--timing-authoring", action="store_true",
                        help="authoring mode: fold observed clocks against test length in the full lane")
    parser.add_argument("--timing-probe", action="store_true",
                        help="selected lane only: perturb one compared record's clocks by -1")
    parser.add_argument("--report", type=pathlib.Path)
    parser.add_argument("--outcomes", type=pathlib.Path, help="write full-lane per-record rows as NDJSON")
    parser.add_argument("--max-rss-mib", type=float, help="declared full-lane peak-RSS bound")
    parser.add_argument("--max-seconds", type=float, help="declared full-lane wall-time bound")
    parser.add_argument("--write-bounds", type=pathlib.Path, help="write measured bounds and 2x maxima")
    args = parser.parse_args()
    manifest = json.loads((ROOT / "manifest.json").read_text())
    inventory.validate_manifest(manifest)
    if not args.timing_authoring:
        inventory.validate_timing(manifest)
    for item in manifest["retained_files"]:
        checked(ROOT / item["path"], item["sha256"])
    if args.write_selected:
        if not args.corpus_dir:
            raise ValueError("--write-selected requires --corpus-dir")
        regenerated = select.select_all(manifest, args.corpus_dir, args.fetch)
        block = select.write_selected(regenerated, ROOT / "manifest.json", ROOT / "selected.json")
        print(json.dumps(dict(block, status="selected.json written"), sort_keys=True))
        return 0
    selected = json.loads(checked(ROOT / "selected.json", manifest["selected"]["sha256"]))
    for source in manifest["files"]:
        if sum(source["sub_forms"].values()) != source["tests"]:
            raise ValueError("sub-form denominator mismatch: " + source["path"])
    entries = selected
    if args.fetch and not args.full:
        raise ValueError("--fetch requires --full")
    if args.stream and not args.full:
        raise ValueError("--stream requires --full")
    if args.timing_authoring and not args.full:
        raise ValueError("timing authoring requires --full")
    if args.timing_probe and (args.full or args.timing_authoring):
        raise ValueError("--timing-probe is only valid on the selected lane")
    if not args.runner:
        raise ValueError("--runner is required to run a lane")
    if args.full:
        if not args.corpus_dir:
            raise ValueError("--full requires --corpus-dir")
        return run_full_stream(args, manifest, selected)
    if args.outcomes or args.write_bounds or args.max_rss_mib is not None or args.max_seconds is not None:
        raise ValueError("--outcomes, --write-bounds and bounds require --full")
    expected_denominator = manifest["selected"]["denominator"]
    if len(entries) != expected_denominator:
        raise ValueError("denominator mismatch")
    families = {source["path"]: set(source["sub_forms"]) for source in manifest["files"]}
    policy = {(entry["path"], form): bool(details["implemented"])
              for entry in manifest["files"] for form, details in entry["forms"].items()}
    timing_policy = timing_class_map(manifest)
    mask_policy = mask_policy_map(manifest)
    timing_cells = {}
    undefined_cells = {}

    def selected_timing_cell(source, form):
        timing_class, timing_reason = timing_lookup(timing_policy, source, form)
        cell = timing_cells.setdefault(source, {}).setdefault(
            form, new_timing_cell(timing_class))
        return cell, timing_reason

    probe_budget = 1 if args.timing_probe else 0
    outcomes, inputs, active, vectors, effective_masks = [], [], [], [], []
    dispatched = 0
    for entry in entries:
        test = entry["test"]
        validate_transactions(test, entry["source"], entry["index"])
        row = {"source": entry["source"], "index": entry["index"], "name": test["name"]}
        before, after = test["initial"], test["final"]
        form = sub_form(before["prefetch"][0])
        row["sub_form"] = form
        if form not in families[entry["source"]]:
            raise ValueError("unexpected opcode family")
        if not applicable(test):
            row["class"] = classify(test, form, None, False, entry["source"], entry["index"])
            row.update(status="excluded", reason=row["class"])
            cell, timing_reason = selected_timing_cell(entry["source"], form)
            fold_timing(cell, "not_compared", reason=timing_reason)
        elif not policy[(entry["source"], form)]:
            row["class"] = classify(test, form, None, False, entry["source"], entry["index"])
            row.update(status="excluded", reason=row["class"])
            cell, timing_reason = selected_timing_cell(entry["source"], form)
            fold_timing(cell, "not_compared", reason=timing_reason)
        else:
            row.update(status="unknown")
            dispatched += 1
            active.append(row)
            vectors.append(test)
            effective = defined_ccr.effective_mask(
                form, after["sr"], mask_policy[(entry["source"], form)])
            effective_masks.append(effective)
            inputs.append([before["prefetch"][0]] + [before[r] for r in REGS] + [after[r] for r in REGS]
                          + [before["pc"], after["pc"], effective])
        outcomes.append(row)
    if not active:
        raise ValueError("applicable denominator mismatch")
    applicable_count = sum(1 for entry in entries if applicable(entry["test"]))
    if not args.full and applicable_count != len(entries):
        raise ValueError("applicable denominator mismatch")
    if len(active) != dispatched:
        raise ValueError("dispatched denominator mismatch")
    if args.negative_control:
        inputs = copy.deepcopy(inputs)
        inputs[0][1 + len(REGS)] ^= 1  # independent expected D0, never input state
    lines_in = []
    for fields, test in zip(inputs, vectors):
        lines_in.append(" ".join(map(str, fields + ram_text(test["initial"]["ram"])
                                     + ram_text(final_ram(test)))))
    process = subprocess.run([args.runner], input="\n".join(lines_in) + "\n",
                             text=True, capture_output=True, timeout=300)
    if process.returncode:
        raise ValueError("runner infrastructure failure: " + process.stderr.strip())
    lines = process.stdout.splitlines()
    if not lines:
        raise ValueError("runner dropped outcomes")
    if lines[0] != PROTOCOL_BANNER:
        raise ValueError("adapter protocol mismatch: missing v4 banner")
    lines = lines[1:]
    if len(lines) != len(active):
        raise ValueError("runner dropped outcomes")
    for index, (row, test, effective, line) in enumerate(
            zip(active, vectors, effective_masks, lines)):
        try:
            number, clocks, result = line.split(" ", 2)
        except ValueError:
            raise ValueError("adapter clocks: malformed result line: " + line) from None
        if number != str(index):
            raise ValueError("runner ordering mismatch")
        try:
            observed = int(clocks)
        except ValueError:
            raise ValueError("adapter clocks: " + clocks) from None
        if observed < 0:
            raise ValueError("adapter clocks: " + clocks)
        if result in ("PASS", "PASS undefined-bit", "STOPPED"):
            if not policy[(row["source"], row["sub_form"])]:
                raise ValueError("unimplemented sub-form produced a pass: %s[%d]"
                                 % (row["source"], row["index"]))
            row.update(status="pass", observation=result)
            fold_undefined(undefined_cells.setdefault(row["source"], {}),
                           row["sub_form"], effective,
                           result == "PASS undefined-bit")
            cell, timing_reason = selected_timing_cell(row["source"], row["sub_form"])
            timed_observed = observed
            if probe_budget and cell["class"] == "exact":
                timed_observed = observed - 1
                probe_budget -= 1
            kind, delta = timing_result(cell["class"], timing_reason,
                                        test["length"], timed_observed)
            fold_timing(cell, kind, delta,
                        timing_reason if kind == "not_compared" else None)
        elif result in ("UNSUPPORTED address", "UNSUPPORTED instruction", "UNSUPPORTED state"):
            row.update(status="unsupported", observation=result)
            row["class"] = classify(test, row["sub_form"], result, True, row["source"], row["index"])
            row["reason"] = row["class"]
            cell, timing_reason = selected_timing_cell(row["source"], row["sub_form"])
            fold_timing(cell, "not_compared", reason=timing_reason)
        else:
            row.update(status="fail", observation=result)
            cell, timing_reason = selected_timing_cell(row["source"], row["sub_form"])
            fold_timing(cell, "not_compared", reason="semantic failure")
    forms = {}
    classes = {}
    for row in outcomes:
        cell = forms.setdefault(row["source"], {}).setdefault(row["sub_form"], collections.Counter())
        cell[row["status"]] += 1
        cell["total"] += 1
        if row.get("class"):
            classes.setdefault(row["source"], {}).setdefault(
                row["sub_form"], collections.Counter())[row["class"]] += 1
    forms = {source: {name: dict(cell) for name, cell in sorted(names.items())}
             for source, names in sorted(forms.items())}
    for source, names in forms.items():
        for name, cell in names.items():
            cell["classes"] = dict(classes.get(source, {}).get(name, {}))
    counts = dict(collections.Counter(row["status"] for row in outcomes))
    by_class = dict(collections.Counter(row["class"] for row in outcomes if row.get("class")))
    timing = {source: {form: timing_cell_report(cell) for form, cell in sorted(names.items())}
              for source, names in sorted(timing_cells.items())}
    report = {"schema_version": 1, "evidence_class": "MAME-derived CPU semantic agreement",
              "revision": manifest["revision"], "denominator": len(entries), "counts": counts,
              "by_class": by_class, "applicable": applicable_count, "dispatched": dispatched,
              "unselected_source_records": 0 if args.full else sum(x["tests"] for x in manifest["files"]) - len(entries),
              "sub_forms": forms, "timing": timing,
              "undefined_ccr": undefined_ccr_report(undefined_cells),
              "unchecked": manifest["unchecked"], "outcomes": outcomes}
    if args.report:
        prepare_output(args.report).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key != "outcomes"}, sort_keys=True))
    failures = [row for row in outcomes if row["status"] == "fail"]
    if args.negative_control:
        if len(failures) != 1 or failures[0] is not active[0] or failures[0]["observation"] != "register mismatch":
            raise ValueError("negative control did not detect intended D0 mismatch")
        print("negative control: detected expected register mismatch")
        return 0
    for failure in failures:
        print(json.dumps(failure))
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, struct.error, AssertionError) as error:
        print(json.dumps({"status": "infrastructure_error", "reason": str(error)}), file=sys.stderr)
        sys.exit(2)
