#!/usr/bin/env python3
"""Prove the closed taxonomy: single class, precedence, dispatch, caveats.

Unit-tests exclusions.py directly (loaded with importlib so the module is tested
as a unit), then asserts the invariants on a real selected-lane report, then
corrupts the committed manifest to prove unknown and multi-class values fail
closed with a named reason.
"""
import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
RUNNER = sys.argv[1]
sys.path.insert(0, str(ROOT))
import inventory  # noqa: E402


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def load_exclusions():
    spec = importlib.util.spec_from_file_location("exclusions", ROOT / "exclusions.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record(sr=0x2700, prefetch=(0x4E71, 0), transactions=(), registers=None):
    """A synthetic vector carrying only the keys the classifier reads."""
    initial = {"sr": sr, "prefetch": list(prefetch), "ram": [], "usp": 0, "ssp": 0}
    for index in range(8):
        initial["d%d" % index] = 0
    for index in range(7):
        initial["a%d" % index] = 0
    initial.update(registers or {})
    return {"initial": initial, "final": {"sr": sr, "ram": []},
            "transactions": [list(row) for row in transactions], "length": 4}


def expect(module, test, sub, outcome, dispatched, expected):
    actual = module.exclusion_class(test, sub, outcome, dispatched, "v1/SYNTHETIC.json.bin", 0)
    require(actual == expected, "%s/%r expected %r, got %r" % (sub, outcome, expected, actual))
    require(actual is None or actual in module.RECORD_CLASSES,
            "%s/%r returned a class outside the closed set: %r" % (sub, outcome, actual))


def unit_cases(module):
    # Precedence 1: the pre-dispatch applicability filter is the only producer.
    expect(module, record(sr=0x0000, prefetch=(0xA000, 0)), "LINEA", None, False, "state-user-trace")
    expect(module, record(sr=0x0000, prefetch=(0xF000, 0)), "LINEF", None, False, "state-user-trace")

    # Precedence 2: UNSUPPORTED state from SR writes and exception returns.
    expect(module, record(prefetch=(0x46C0, 0)), "MOVEtoSR", "UNSUPPORTED state", False,
           "state-supervisor-write")
    expect(module, record(prefetch=(0x4E73, 0)), "RTE", "UNSUPPORTED state", True,
           "state-supervisor-write")
    expect(module, record(prefetch=(0x4E72, 0)), "STOP", "UNSUPPORTED state", True,
           "state-supervisor-write")

    # DIVU/DIVS divide-by-zero is an exception frame at the classifier level; the
    # real lane never dispatches either form (both are declared unimplemented).
    expect(module, record(prefetch=(0x80C0, 0)), "DIVU", "UNSUPPORTED state", True,
           "exception-frame")
    expect(module, record(prefetch=(0x81C0, 0)), "DIVS", "UNSUPPORTED state", True,
           "exception-frame")

    # Precedence 3: an address stop must coincide with the upstream re/we
    # transaction; a spurious core stop is infrastructure, never an exclusion.
    expect(module, record(transactions=[["re", 0x1000]]), "MOVE", "UNSUPPORTED address", True,
           "address-error-frame")
    try:
        module.exclusion_class(record(), "MOVE", "UNSUPPORTED address", True,
                               "v1/SYNTHETIC.json.bin", 0)
    except ValueError as error:
        require("address stop without upstream address-error vector" in str(error),
                "wrong address-error coincidence error: " + str(error))
    else:
        raise RuntimeError("an address stop without an upstream address-error vector must raise")

    # Precedence 4: trap paths are exception-frame, never pass.
    expect(module, record(prefetch=(0x4180, 0x0005), registers={"d0": 0xFFFF}), "CHK", None, False,
           "exception-frame")
    expect(module, record(prefetch=(0x4180, 0x0005), registers={"d0": 0x0003}), "CHK", None, False,
           "instruction-form")

    # CHK operand resolution: prefetch[1] is the bound only for the immediate
    # form. A register source reads D[reg]; using prefetch[1] here would trap.
    expect(module, record(prefetch=(0x4180, 0x0001), registers={"d0": 0x0010}), "CHK", None, False,
           "instruction-form")
    # Register source: D0 is the bound (4), D1 the compared destination (0xFFFF).
    expect(module, record(prefetch=(0x4380, 0), registers={"d0": 0x0004, "d1": 0xFFFF}), "CHK",
           None, False, "exception-frame")
    # Memory source: a program-space read (function code 6) is a decoy; the
    # first data-space word read is the bound.
    decoy = [["r", 4, 6, 0x2000, ".w", 0xFFFF, 1, 1],
             ["r", 4, 5, 0x1000, ".w", 0x0010, 1, 1]]
    expect(module, record(prefetch=(0x4390, 0), transactions=decoy, registers={"d1": 0x0010}),
           "CHK", None, False, "instruction-form")
    trap = [["r", 4, 6, 0x2000, ".w", 0xFFFF, 1, 1],
            ["r", 4, 5, 0x1000, ".w", 0x0004, 1, 1]]
    expect(module, record(prefetch=(0x4390, 0), transactions=trap, registers={"d1": 0x0010}),
           "CHK", None, False, "exception-frame")
    # Exact bound is in range; one above traps; a negative destination traps.
    expect(module, record(prefetch=(0x4380, 0), registers={"d0": 0x0005, "d1": 0x0005}), "CHK",
           None, False, "instruction-form")
    expect(module, record(prefetch=(0x4380, 0), registers={"d0": 0x0005, "d1": 0x0006}), "CHK",
           None, False, "exception-frame")
    expect(module, record(prefetch=(0x4380, 0), registers={"d0": 0x0004, "d1": 0xFFFF}), "CHK",
           None, False, "exception-frame")
    # A memory record with no data-space word read fails closed, never guessing.
    try:
        module.exclusion_class(record(prefetch=(0x4390, 0),
                                      transactions=[["r", 4, 6, 0x2000, ".w", 0xFFFF, 1, 1]]),
                               "CHK", None, False, "v1/SYNTHETIC.json.bin", 0)
    except ValueError as error:
        require("CHK operand word unavailable" in str(error),
                "wrong CHK operand error: " + str(error))
    else:
        raise RuntimeError("a CHK memory record without a data-space read must raise")

    # An applicable CHK record that stops UNSUPPORTED instruction (an illegal EA
    # mode) must classify instruction-form and never raise while trying to
    # resolve an operand that was never read. The unsupported-instruction
    # short-circuit precedes the trap-path predicate for exactly this reason.
    expect(module, record(prefetch=(0x4390, 0),
                          transactions=[["r", 4, 6, 0x2000, ".w", 0xFFFF, 1, 1]]),
           "CHK", "UNSUPPORTED instruction", True, "instruction-form")

    expect(module, record(prefetch=(0x4E76, 0), sr=0x2702), "TRAPV", None, False,
           "exception-frame")
    expect(module, record(prefetch=(0x4E76, 0), sr=0x2700), "TRAPV", None, False,
           "instruction-form")
    expect(module, record(prefetch=(0xA000, 0)), "LINEA", None, False, "exception-frame")
    expect(module, record(prefetch=(0xF000, 0)), "LINEF", None, False, "exception-frame")

    # Precedence 5: unimplemented, not-dispatched and unsupported instructions.
    expect(module, record(prefetch=(0x41C0, 0)), "CMPM", "UNSUPPORTED instruction", True,
           "instruction-form")
    expect(module, record(prefetch=(0x4AC0, 0)), "TAS", None, False, "instruction-form")
    expect(module, record(prefetch=(0x80C0, 0)), "DIVU", None, False, "instruction-form")
    expect(module, record(prefetch=(0x4E73, 0)), "RTE", None, False, "instruction-form")

    # A semantic completion carries no class.
    expect(module, record(), "MOVE", "PASS", True, None)
    expect(module, record(), "MOVE", "register mismatch", True, None)

    # An undetermined state stop is infrastructure, never a guess.
    try:
        module.exclusion_class(record(prefetch=(0x4E71, 0)), "MOVE", "UNSUPPORTED state", True,
                               "v1/SYNTHETIC.json.bin", 7)
    except ValueError as error:
        require("undetermined unsupported-state class" in str(error),
                "wrong unsupported-state error: " + str(error))
    else:
        raise RuntimeError("an undetermined UNSUPPORTED state must raise ValueError")


def lane_report(module, directory):
    report = pathlib.Path(directory) / "selected.json"
    result = subprocess.run([sys.executable, str(ROOT / "run_vectors.py"),
                             "--runner", RUNNER, "--report", str(report)],
                            capture_output=True, text=True, timeout=120)
    require(result.returncode == 0, "selected lane failed: " + result.stdout + result.stderr)
    return json.loads(report.read_text())


def report_cases(module, directory):
    report = lane_report(module, directory)
    outcomes = report["outcomes"]
    for row in outcomes:
        if row["status"] in ("pass", "fail"):
            require("class" not in row, "pass/fail carries a class: %r" % (row,))
        else:
            require(row.get("class") in module.RECORD_CLASSES,
                    "excluded/unsupported record without a closed class: %r" % (row,))
    selected = json.loads((ROOT / "selected.json").read_text())
    expected_trace = sum(1 for entry in selected if not module.applicable(entry["test"]))
    trace = [row for row in outcomes if row.get("class") == "state-user-trace"]
    require(len(trace) == expected_trace,
            "state-user-trace %d != non-applicable %d" % (len(trace), expected_trace))
    require(report["by_class"].get("state-user-trace", 0) == expected_trace,
            "by_class disagrees with the non-applicable count")
    non_applicable = {(entry["source"], entry["index"]) for entry in selected
                      if not module.applicable(entry["test"])}
    for row in trace:
        require(row["status"] == "excluded", "state-user-trace record was not excluded: %r" % (row,))
        require((row["source"], row["index"]) in non_applicable,
                "state-user-trace record was dispatched: %r" % (row,))
    require(set(report["by_class"]) <= set(module.RECORD_CLASSES),
            "report emitted a class outside the closed set")
    require(sum(report["by_class"].values()) + report["counts"].get("pass", 0)
            + report["counts"].get("fail", 0) == report["denominator"],
            "pass/fail/classified records do not reconcile with the denominator")

    # The selection is applicable-only, so the selected lane above cannot prove
    # the class on non-applicable records. Assert it against the committed full
    # baseline, which contains 237,898 state-user-trace records.
    baseline = json.loads((ROOT / "vector_pass_baseline.json").read_text())
    totals = baseline["totals"]
    expected_full_trace = 237898
    require(totals["class_counts"].get("state-user-trace") == expected_full_trace,
            "full baseline state-user-trace %r != %d"
            % (totals["class_counts"].get("state-user-trace"), expected_full_trace))
    cell_trace = 0
    for source, names in baseline["full"].items():
        for form, cell in names.items():
            count = int(cell.get("classes", {}).get("state-user-trace", 0))
            require(count <= int(cell.get("excluded", 0)),
                    "state-user-trace exceeds excluded: %s/%s" % (source, form))
            cell_trace += count
    require(cell_trace == expected_full_trace,
            "full cells state-user-trace sum %d != %d" % (cell_trace, expected_full_trace))


def caveat_cases(module):
    manifest = json.loads((ROOT / "manifest.json").read_text())
    files = {entry["path"]: entry for entry in manifest["files"]}
    # TAS keeps its upstream caveat visible while being implemented: the Genesis
    # read-modify-write write completion question remains unclaimed, so every TAS
    # form policy is implemented and carries the approximate timing class.
    tas = files["v1/TAS.json.bin"]
    require(str(tas.get("upstream_caveat") or "").strip(), "TAS lost its upstream caveat")
    require(all(policy["implemented"] for policy in tas["forms"].values()),
            "TAS forms must be implemented")
    require(all(policy["timing_class"] == "approximate" for policy in tas["forms"].values()),
            "TAS forms must stay approximate")
    # TRAPV keeps its upstream caveat visible while being implemented: the file
    # is admitted for the denominator and never forced to pass.
    trapv = files["v1/TRAPV.json.bin"]
    require(str(trapv.get("upstream_caveat") or "").strip(), "TRAPV lost its upstream caveat")
    require(any(policy["implemented"] for policy in trapv["forms"].values()),
            "TRAPV must be implemented in at least one form policy")
    expect(module, record(prefetch=(0x4AC0, 0)), "TAS", None, False, "instruction-form")


def rejection_cases(directory):
    with tempfile.TemporaryDirectory() as temporary:
        copied = pathlib.Path(temporary) / "vectors"
        shutil.copytree(ROOT, copied)
        manifest_path = copied / "manifest.json"
        original = json.loads((ROOT / "manifest.json").read_text())
        index = next(i for i, entry in enumerate(original["files"])
                     if entry["admission"] == "excluded")

        def rejected():
            result = subprocess.run([sys.executable, str(copied / "run_vectors.py"),
                                     "--runner", RUNNER], capture_output=True, text=True,
                                    timeout=120)
            if result.returncode != 2 or "exclusion_class" not in result.stderr:
                raise RuntimeError("wrong rejection: " + result.stdout + result.stderr)

        for value in ("mystery", ["exception-frame", "instruction-form"],
                      "upstream-caveat"):
            document = json.loads(json.dumps(original))
            document["files"][index]["exclusion_class"] = value
            manifest_path.write_text(json.dumps(document))
            rejected()


def main():
    module = load_exclusions()
    # The file-level exclusion set is exactly the record-level closed set: a sixth
    # class (or a missing one) is not a taxonomy, it is a leak.
    require(inventory.EXCLUSION_CLASSES == module.RECORD_CLASSES,
            "file-level exclusion classes differ from the record classes")
    unit_cases(module)
    with tempfile.TemporaryDirectory(prefix="gw-taxonomy-") as temporary:
        report_cases(module, temporary)
        rejection_cases(temporary)
    caveat_cases(module)
    print("vector_taxonomy: PASS (single class per excluded record, precedence, "
          "dispatch gate, exception-frame paths and caveat visibility)")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, RuntimeError) as error:
        print("vector_taxonomy: FAIL: %s" % (error,), file=sys.stderr)
        sys.exit(1)
