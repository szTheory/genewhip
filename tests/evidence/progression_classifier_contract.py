#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the ordered progression classifier (plan GW-18-01).

Runs the admitted triage control through the real headless binary, pipes the
stdout/stderr JSONL streams to the classifier, and proves the ordered
stop-at-first-failure contract on hand-authored JSONL mutants. It also proves
the zero-record input rule, the load-rejected and machine-NULL guards, the
stop_reason=4 fault-bit split, the below-bound guard, the render-failure
deferral, the static/striped/CPU detectors and the input-program identity. The
verdict object is closed: it carries no top-level ``load`` or ``outcome`` key.

Usage: progression_classifier_contract.py --classifier FILE --headless FILE
       --root DIR
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

SCHEMA = "genewhip-progression-verdict-v1"
STAGES = {
    "load-rejected",
    "unsupported-execution",
    "unsupported-vdp-mode",
    "no-field-delivered",
    "insufficient-observation",
    "display-disabled",
    "render-failure-suspected",
    "cpu-stopped",
    "static-frame",
    "striped-frame",
    "input-not-consumed",
    "no-stall-observed",
}
# The progression hypotheses. The insufficient-observation guard must precede
# every one of them in the declared stage list, mirroring classify().
PROGRESSION_STAGES = (
    "display-disabled",
    "render-failure-suspected",
    "cpu-stopped",
    "static-frame",
    "striped-frame",
    "input-not-consumed",
    "no-stall-observed",
)
BOUND = 300
STATIC_RUN = 120
STRIPE_SET_MAX = 4
INPUT_RESPONSE_FIELDS = 60
GW_FIELD_TICKS = 896040
EVIDENCE_LIMITS = (
    "frame-change-is-not-progress", "stall-unobservable",
    "input-consumption-unobservable", "port-config-unobservable",
    "static-shape-not-cause", "trailing-window-only",
)
DETECTOR = {
    "static_run": 120, "stripe_window": 60, "stripe_set_max": 4,
    "stripe_min_changes": 8, "input_response_fields": 60,
    "field_ticks": 896040,
}
ALLOWED_IMPORTS = {
    "__future__", "argparse", "hashlib", "json", "os", "pathlib", "re", "stat", "sys",
}
FORBIDDEN_IDENTIFIERS = {"rom", "title", "header", "serial", "mapper"}
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211

CONTROL = "genewhip-triage-control-v1"

# The four authored progression fixtures. Each is asserted end-to-end through the
# real headless binary: the static frame and the CPU-stopped run share pixels but
# separate on the stop reason; the advancing run is the shape residual and the
# striped run is the closed-set case.
PROGRESSION_STATIC = "genewhip-triage-progression-static-frame-v1"
PROGRESSION_ADVANCE = "genewhip-triage-progression-advance-v1"
PROGRESSION_STRIPED = "genewhip-triage-progression-striped-v1"
PROGRESSION_CPU_STOPPED = "genewhip-triage-progression-cpu-stopped-v1"
EXPECTED_STAGE = {
    PROGRESSION_STATIC: "static-frame",
    PROGRESSION_ADVANCE: "no-stall-observed",
    PROGRESSION_STRIPED: "striped-frame",
    PROGRESSION_CPU_STOPPED: "cpu-stopped",
}
# The advancing fixture is the residual: it must report a short trailing run, a
# window distinct set above the stripe ceiling and no input program, so it is a
# shape residual and never a progress claim.
PROGRESSION_RESIDUAL = PROGRESSION_ADVANCE
# Each positive fixture differs from its control in exactly the predicate under
# test, so the pair must classify to different stages.
PROGRESSION_PREDICATE_PAIRS = (
    (PROGRESSION_STATIC, PROGRESSION_ADVANCE),
    (PROGRESSION_STRIPED, PROGRESSION_ADVANCE),
    (PROGRESSION_CPU_STOPPED, PROGRESSION_STATIC),
)

# The human-facing progression checklist. The PG-2 clause enumerates the closed
# vocabulary as backticked tokens; the three-way pin below requires it to equal
# the classifier STAGES tuple exactly in order, so a one-sided edit of the
# classifier tuple, the protocol stage array or the PG-2 token list fails.
CHECKLIST = "docs/policy/progression-checklist.md"
PG2_RE = re.compile(r"### PG-2\b(.*?)(?:\n### |\Z)", re.S)
TOKEN_RE = re.compile(r"`([a-z0-9-]+)`")


class ContractError(AssertionError):
    """A violation of the classifier contract."""


def check(condition, name):
    if not condition:
        raise ContractError(name)


def fnv1a64_zeros(length):
    value = FNV_OFFSET
    for _ in range(length):
        value = (value * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return value


BLACK_HASH = f"{fnv1a64_zeros(320 * 224 * 4):016x}"
NONBLACK_HASH = "ffffffffffffffff"


def field(sequence, hash_value=None):
    return {
        "sequence": sequence,
        "width": 320,
        "height": 224,
        "pitch_bytes": 1280,
        "end_tick": (sequence + 1) * 1273,
        "fnv1a64": BLACK_HASH if hash_value is None else hash_value,
    }


def counters(**overrides):
    values = {
        "plane_a_pixels": 0,
        "plane_b_pixels": 0,
        "sprite_pixels": 0,
        "display_enabled_lines": 224,
        "display_disabled_lines": 0,
        "sprite_overflow_lines": 0,
    }
    values.update(overrides)
    return values


def default_bases():
    return {"plane_a": 0x30, "plane_b": 0, "window": 0, "sat": 0x1000}


def populated_cram():
    cram = [0] * 64
    cram[1] = 0x0E
    return cram


def observation(has_field=1, field_sequence=0, counter_values=None, drop_vdp=False,
                load_status=0, load_reason="none", cram=None, bases=None):
    record = {
        "schema": "genewhip-observation-v1",
        "tick": 1234,
        "fields": field_sequence + 1,
        "load": {
            "status": load_status,
            "stage": "cartridge",
            "reason": load_reason,
            "observed_size": 1024,
            "observed_stack_vector": 0x00FFFF00,
            "observed_reset_vector": 512,
        },
    }
    if not drop_vdp:
        record["vdp"] = {
            "has_field": has_field,
            "display_enabled": 1,
            "mode": "h40",
            "field_sequence": field_sequence,
            "bases": bases if bases is not None else default_bases(),
            "status": {
                "flags": 0,
                "sprite_overflow": False,
                "sprite_collision": False,
                "vint_pending": False,
                "hint_pending": False,
                "pal": False,
            },
            "counters": counter_values if counter_values is not None else counters(),
            "registers": [0] * 24,
            "cram": cram if cram is not None else populated_cram(),
            "cram_fnv1a64": "0" * 16,
            "vsram": [0] * 40,
            "vsram_fnv1a64": "0" * 16,
        }
    return record


def final(stop_reason=0, fault_address=0, fields=BOUND, peek=True):
    record = {"fields": fields, "ram_fnv1a64": "0" * 16}
    if peek:
        record.update({
            "peek": "00ff",
            "unsupported": 1 if stop_reason else 0,
            "stop_reason": stop_reason,
            "instruction_address": 512,
            "opcode": 0,
            "fault_address": fault_address,
        })
    return record


def write_jsonl(path, records):
    path.write_text("".join(json.dumps(record) + "\n" for record in records))


def run_classifier(classifier, run, reject=None, bound=BOUND, input_log=None,
                   program=None):
    command = [sys.executable, "-I", str(classifier), "--run", str(run),
               "--bound", str(bound)]
    if reject is not None:
        command += ["--reject", str(reject)]
    if input_log is not None:
        command += ["--input-log", str(input_log)]
    if program is not None:
        command += ["--input-program", program]
    return subprocess.run(command, capture_output=True, text=True, timeout=60)


def classify_files(classifier, run, reject=None, bound=BOUND, input_log=None,
                   program=None):
    proc = run_classifier(classifier, run, reject, bound, input_log, program)
    check(proc.returncode == 0,
          f"{run.name}: classifier exit {proc.returncode}: {proc.stderr.strip()[:160]}")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    check(len(lines) == 1, f"{run.name}: expected one JSON verdict line")
    try:
        return json.loads(lines[0])
    except json.JSONDecodeError as error:
        raise ContractError(f"{run.name}: verdict is not JSON: {error}") from error


def check_shape(output, name):
    check(output.get("schema") == SCHEMA, f"{name}: schema {output.get('schema')!r}")
    check(output.get("advisory") is True, f"{name}: advisory is not true")
    check("load" not in output, f"{name}: verdict asserts a top-level load key")
    check("outcome" not in output, f"{name}: verdict asserts a top-level outcome key")
    stage = output.get("stage")
    check(stage in STAGES, f"{name}: unclosed stage {stage!r}")
    check(output.get("reason") == stage, f"{name}: reason and stage disagree")
    check(isinstance(output.get("evidence"), dict), f"{name}: evidence is not an object")
    check(output.get("bound") == BOUND, f"{name}: bound mismatch")


def run_headless(headless, rom):
    return subprocess.run(
        [str(headless), str(rom), "--fields", str(BOUND), "--peek", "0", "2"],
        capture_output=True, text=True, check=False)


def classify_headless(classifier, headless, rom, workspace, name):
    proc = run_headless(headless, rom)
    run = workspace / f"{name}.stdout.jsonl"
    reject = workspace / f"{name}.stderr.jsonl"
    run.write_text(proc.stdout)
    reject.write_text(proc.stderr)
    return classify_files(classifier, run, reject)


def classify_headless_with_log(classifier, headless, rom, workspace, name,
                               log_text, program):
    """Run the real headless binary, then classify with an input-log side input.

    Returns the verdict, the classifier stdout text and the workspace log path so
    the caller can prove the log path never reaches stdout.
    """
    run_proc = run_headless(headless, rom)
    run = workspace / f"{name}.stdout.jsonl"
    reject = workspace / f"{name}.stderr.jsonl"
    run.write_text(run_proc.stdout)
    reject.write_text(run_proc.stderr)
    log_path = workspace / f"{name}.input.log"
    log_path.write_text(log_text)
    proc = run_classifier(classifier, run, reject, input_log=log_path,
                          program=program)
    check(proc.returncode == 0,
          f"{name}: classifier exit {proc.returncode}: {proc.stderr.strip()[:160]}")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    check(len(lines) == 1, f"{name}: expected one JSON verdict line")
    return json.loads(lines[0]), proc.stdout, log_path


def classify_case(classifier, workspace, name, records):
    path = workspace / f"{name}.jsonl"
    write_jsonl(path, records)
    return classify_files(classifier, path)


def case(classifier, workspace, name, records, *, input_log=None, program=None):
    path = workspace / f"{name}.jsonl"
    write_jsonl(path, records)
    if input_log is not None:
        log_path = workspace / f"{name}.input.log"
        log_path.write_text(input_log)
        output = classify_files(classifier, path, input_log=log_path,
                                program=program)
    else:
        output = classify_files(classifier, path)
    check_shape(output, name)
    return output


def classify_reject_path(classifier, run, token, reject=None):
    """A path that read_raw must reject with the named bounded-read token."""
    proc = run_classifier(classifier, run, reject)
    check(proc.returncode == 1,
          f"{run}: expected exit 1, got {proc.returncode}")
    check(f"REJECT: {token}" in proc.stderr,
          f"{run}: missing 'REJECT: {token}' in {proc.stderr.strip()[:160]!r}")
    return proc


def classifier_constants(classifier):
    """Extract the module-level literal constants from the classifier source."""
    tree = ast.parse(pathlib.Path(classifier).read_text())
    constants = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            try:
                constants[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, SyntaxError):
                continue
    return constants


def make_mutant(directory, source_text, old, new, name):
    check(old in source_text, f"mutant anchor missing: {name}")
    path = directory / f"{name}.py"
    path.write_text(source_text.replace(old, new, 1))
    return path


def static_checks(classifier, root):
    path = pathlib.Path(classifier).resolve()
    # Inspect the path relative to the repository root: an absolute path may
    # legitimately contain a `src/` component in the checkout layout.
    relative = path.relative_to(pathlib.Path(root).resolve())
    check("src" not in relative.parts, "classifier lives under src/")
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                check(alias.name.split(".")[0] in ALLOWED_IMPORTS,
                      f"classifier imports non-stdlib module {alias.name!r}")
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").split(".")[0]
            check(module in ALLOWED_IMPORTS,
                  f"classifier imports from non-stdlib module {module!r}")
        elif isinstance(node, ast.Name):
            check(not node.id.startswith("gw_"),
                  f"classifier references core name {node.id!r}")
            check(node.id not in FORBIDDEN_IDENTIFIERS,
                  f"classifier branches on identifier {node.id!r}")
        elif isinstance(node, ast.Mod):
            raise ContractError("classifier performs a size/oddness modulo check")
        elif isinstance(node, ast.Constant):
            check(node.value not in (514, 4194304),
                  "classifier compares against a ROM size bound")
    # The tick-to-field mapping must be integer floor division, never a modulo.
    check("tick // GW_FIELD_TICKS" in path.read_text(),
          "classifier does not floor-divide the tick by the field period")


def protocol_checks(root, classifier):
    """The committed protocol and the classifier agree exactly."""
    protocol = json.loads((root / "evidence/progression-protocol.json").read_text())
    schema = json.loads((root / "evidence/genewhip-bootcheck-v1.schema.json").read_text())
    constants = classifier_constants(classifier)
    stages = tuple(constants["STAGES"])

    check(protocol.get("schema") == "genewhip-progression-protocol-v1",
          f"protocol schema {protocol.get('schema')!r}")
    check(protocol.get("source") == "scripts/evidence/progression_classify.py",
          "protocol source does not name the classifier")
    check(protocol.get("bound") == BOUND, "protocol bound differs from the declared bound")
    check(tuple(protocol.get("stages", [])) == stages,
          "protocol stage order differs from the classifier STAGES tuple")
    check("insufficient-observation" in stages,
          "classifier stages omit the insufficient-observation guard")
    guard = stages.index("insufficient-observation")
    first_progression = min(stages.index(stage) for stage in PROGRESSION_STAGES)
    check(guard < first_progression,
          "insufficient-observation must precede every progression hypothesis")

    # The render-failure guard must precede every shape-based progression stage
    # and the cpu/static/striped stage order must hold, or a stopped CPU or a
    # black field would be misreported as a later stage.
    render = stages.index("render-failure-suspected")
    for later in ("cpu-stopped", "static-frame", "striped-frame",
                  "input-not-consumed"):
        check(render < stages.index(later),
              f"render-failure-suspected must precede {later}")
    check(stages.index("cpu-stopped") < stages.index("static-frame"),
          "cpu-stopped must precede static-frame")
    check(stages.index("static-frame") < stages.index("striped-frame"),
          "static-frame must precede striped-frame")

    # Three-way pin: the classifier tuple, the protocol stage array and the
    # human-facing PG-2 backticked token list must be the same ordered tuple. A
    # one-sided edit of any copy fails here.
    checklist_text = (root / CHECKLIST).read_text(encoding="utf-8")
    match = PG2_RE.search(checklist_text)
    check(match is not None, "checklist PG-2 clause is missing")
    pg2_body = match.group(1).split("No unlisted string", 1)[0]
    pg2_tokens = tuple(TOKEN_RE.findall(pg2_body))
    check(pg2_tokens == stages,
          "PG-2 vocabulary differs from the classifier STAGES tuple: "
          f"{pg2_tokens!r}")

    reasons = protocol.get("reasons", {})
    check(set(reasons) == set(stages),
          "protocol reasons are not keyed by the closed stages")
    for stage, description in reasons.items():
        check(isinstance(description, str) and description,
              f"protocol reason {stage!r} has no predicate description")

    outcomes = set(schema["properties"]["outcome"]["enum"])
    reached = set(schema["properties"]["reached_stage"]["enum"])
    outcome_map = protocol.get("outcome_map", {})
    check(set(outcome_map) == set(stages), "outcome_map does not cover the closed stages")
    for stage, mapping in outcome_map.items():
        check(mapping.get("outcome") in outcomes,
              f"outcome_map {stage!r} uses an unknown outcome {mapping.get('outcome')!r}")
        check(mapping.get("reached_stage") in reached,
              f"outcome_map {stage!r} uses an unknown reached stage")
        check(mapping.get("outcome") != "pass",
              f"outcome_map maps {stage!r} to pass")

    check(protocol.get("detector") == DETECTOR,
          f"protocol detector {protocol.get('detector')!r} differs from the declared constants")
    check(protocol["detector"]["static_run"] == constants["STATIC_RUN"],
          "protocol static_run differs from the classifier STATIC_RUN")
    check(protocol["detector"]["stripe_window"] == constants["STRIPE_WINDOW"],
          "protocol stripe_window differs from the classifier STRIPE_WINDOW")
    check(protocol["detector"]["stripe_set_max"] == constants["STRIPE_SET_MAX"],
          "protocol stripe_set_max differs from the classifier STRIPE_SET_MAX")
    check(protocol["detector"]["stripe_min_changes"] == constants["STRIPE_MIN_CHANGES"],
          "protocol stripe_min_changes differs from the classifier STRIPE_MIN_CHANGES")
    check(protocol["detector"]["input_response_fields"]
          == constants["INPUT_RESPONSE_FIELDS"],
          "protocol input_response_fields differs from the classifier constant")
    check(protocol["detector"]["field_ticks"] == constants["GW_FIELD_TICKS"],
          "protocol field_ticks differs from the classifier GW_FIELD_TICKS")

    limits = protocol.get("evidence_limits", {})
    check(set(limits) == set(EVIDENCE_LIMITS),
          f"evidence_limits key set {sorted(limits)!r} differs from the closed set")
    check(isinstance(protocol.get("disposition"), str) and protocol["disposition"],
          "protocol disposition is missing")
    check(protocol.get("manifest_reason_map") == {},
          "protocol manifest_reason_map is not empty")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--classifier", required=True, type=pathlib.Path)
    parser.add_argument("--headless", required=True, type=pathlib.Path)
    parser.add_argument("--root", required=True, type=pathlib.Path)
    args = parser.parse_args()
    root = args.root.resolve()
    classifier = args.classifier.resolve()

    try:
        manifest = json.loads((root / "fixtures/manifest.json").read_text())
        rows = {row.get("id"): row for row in manifest.get("fixtures", [])}

        with tempfile.TemporaryDirectory(prefix="gw-progression-") as directory:
            workspace = pathlib.Path(directory)

            # The admitted control ends with a long identical-hash run over a
            # populated plane A row, so it classifies static-frame end-to-end
            # through the real headless binary.
            rom = root / rows[CONTROL]["rom"]
            output = classify_headless(classifier, args.headless, rom,
                                       workspace, CONTROL)
            check_shape(output, CONTROL)
            check(output["stage"] == "static-frame",
                  f"{CONTROL}: classified {output['stage']!r} != 'static-frame'")
            check(output["evidence"].get("plane_a_pixels", 0) > 0,
                  f"{CONTROL}: static-frame evidence has no plane A pixels")

            # Every admitted progression fixture classifies end-to-end through
            # the real headless binary and the classifier to its declared stage.
            stages = {}
            for fixture_id, expected in EXPECTED_STAGE.items():
                rom = root / rows[fixture_id]["rom"]
                output = classify_headless(classifier, args.headless, rom,
                                           workspace, fixture_id)
                check_shape(output, fixture_id)
                check(output["stage"] == expected,
                      f"{fixture_id}: classified {output['stage']!r} != {expected!r}")
                stages[fixture_id] = output["stage"]

            # The advancing residual reports a short trailing run, an over-four
            # window distinct set and the none input program: a shape residual,
            # never a progress claim.
            advance = classify_headless(
                classifier, args.headless,
                root / rows[PROGRESSION_RESIDUAL]["rom"], workspace,
                f"{PROGRESSION_RESIDUAL}-evidence")
            check_shape(advance, PROGRESSION_RESIDUAL)
            check("load" not in advance and "outcome" not in advance,
                  f"{PROGRESSION_RESIDUAL}: residual asserts a load/outcome key")
            evidence = advance["evidence"]
            check(evidence.get("trailing_run", STATIC_RUN) < STATIC_RUN,
                  f"{PROGRESSION_RESIDUAL}: trailing_run "
                  f"{evidence.get('trailing_run')!r} is not below {STATIC_RUN}")
            check(evidence.get("trailing_window_distinct", 0) > STRIPE_SET_MAX,
                  f"{PROGRESSION_RESIDUAL}: trailing_window_distinct "
                  f"{evidence.get('trailing_window_distinct')!r} is not above "
                  f"{STRIPE_SET_MAX}")
            residual_input = evidence.get("input", {})
            check(residual_input.get("program") == "none",
                  f"{PROGRESSION_RESIDUAL}: input program "
                  f"{residual_input.get('program')!r} is not none")

            # A positive fixture and its control must not collapse to the same
            # stage: that would mean the predicate under test did not separate.
            for positive, control in PROGRESSION_PREDICATE_PAIRS:
                check(stages[positive] != stages[control],
                      f"{positive} and {control} classified to the same stage "
                      f"{stages[positive]!r}")

            # The input program is recorded end-to-end: a two-entry log supplied
            # with --input-log and a sanitized --input-program label appears in
            # evidence.input as program, sha256, entries and tick range. The log
            # path never reaches stdout. Because the advancing frame changes
            # after the first in-window entry, the stage stays no-stall-observed.
            log_text = ("genewhip-input-log 1\n0 pad 0 ff\n"
                        f"{GW_FIELD_TICKS} pad 1 0\n")
            identity, classifier_stdout, log_path = classify_headless_with_log(
                classifier, args.headless,
                root / rows[PROGRESSION_ADVANCE]["rom"], workspace,
                "input-identity", log_text, "progression-check")
            check_shape(identity, "input-identity")
            check(identity["stage"] == "no-stall-observed",
                  f"input-identity: classified {identity['stage']!r}")
            recorded = identity["evidence"].get("input", {})
            check(recorded.get("program") == "progression-check",
                  f"input-identity: program {recorded.get('program')!r}")
            check(recorded.get("sha256")
                  == hashlib.sha256(log_text.encode("utf-8")).hexdigest(),
                  "input-identity: sha256 does not match the exact log bytes")
            check(recorded.get("entries") == 2,
                  f"input-identity: entries {recorded.get('entries')!r}")
            check(recorded.get("first_tick") == 0
                  and recorded.get("last_tick") == GW_FIELD_TICKS,
                  "input-identity: tick range is wrong")
            check(recorded.get("in_window_entries") == 2,
                  f"input-identity: in_window_entries "
                  f"{recorded.get('in_window_entries')!r}")
            check(str(log_path) not in classifier_stdout,
                  "input-identity: input-log path leaked into stdout")

            # A log whose only entries land outside the observed window records
            # zero in-window entries and never reaches input-not-consumed.
            outside_tick = BOUND * GW_FIELD_TICKS
            outside_log = (f"genewhip-input-log 1\n{outside_tick} pad 0 0c\n"
                           f"{outside_tick + GW_FIELD_TICKS} pad 0 0c\n")
            outside, outside_stdout, outside_path = classify_headless_with_log(
                classifier, args.headless,
                root / rows[PROGRESSION_ADVANCE]["rom"], workspace,
                "input-outside", outside_log, "progression-check")
            check_shape(outside, "input-outside")
            outside_evidence = outside["evidence"].get("input", {})
            check(outside_evidence.get("in_window_entries") == 0,
                  f"input-outside: in_window_entries "
                  f"{outside_evidence.get('in_window_entries')!r}")
            check(outside["stage"] != "input-not-consumed",
                  "input-outside: reached input-not-consumed with no in-window entry")
            check(str(outside_path) not in outside_stdout,
                  "input-outside: input-log path leaked into stdout")

            # A newest field with zero layer pixels is a render failure, deferred
            # before the static-frame detector.
            zero_layer = [field(sequence, NONBLACK_HASH) for sequence in range(BOUND)]
            zero_layer += [observation(has_field=1, field_sequence=BOUND - 1,
                                       counter_values=counters()),
                           final(fields=BOUND)]
            output = case(classifier, workspace, "zero-layer", zero_layer)
            check(output["stage"] == "render-failure-suspected",
                  f"zero-layer run classified {output['stage']!r}")

            # A load-rejected machine-NULL run: zero-byte stdout and a
            # REJECT-prefixed load-only stderr record.
            rejected_observation = observation(drop_vdp=True, load_status=4,
                                               load_reason="invalid-reset-vector")
            empty_run = workspace / "load-rejected.stdout.jsonl"
            empty_run.write_bytes(b"")
            reject_stream = workspace / "load-rejected.stderr.jsonl"
            reject_stream.write_text("REJECT: " + json.dumps(rejected_observation) + "\n")
            output = classify_files(classifier, empty_run, reject_stream)
            check(output["stage"] == "load-rejected",
                  f"load-rejected input classified {output['stage']!r}")
            check(output["evidence"].get("typed_reason") == "invalid-reset-vector",
                  "load-rejected verdict lost the typed reason")

            # stop_reason=4 with fault bit 31 set is unsupported-vdp-mode.
            output = case(classifier, workspace, "unsupported-vdp",
                          [observation(has_field=0, field_sequence=0),
                           final(stop_reason=4, fault_address=0x80000C02, fields=1)])
            check(output["stage"] == "unsupported-vdp-mode",
                  f"VDP fault classified {output['stage']!r}")
            check(output["evidence"].get("fault_address") == 0x80000C02,
                  "unsupported-vdp-mode verdict lost fault_address")

            # stop_reason=4 with fault bit 31 clear is unsupported-execution.
            output = case(classifier, workspace, "unsupported-cpu",
                          [observation(has_field=0, field_sequence=0),
                           final(stop_reason=4, fault_address=0, fields=1)])
            check(output["stage"] == "unsupported-execution",
                  f"CPU fault classified {output['stage']!r}")

            # No observation line at all is insufficient-observation.
            output = case(classifier, workspace, "no-observation",
                          [field(sequence, NONBLACK_HASH) for sequence in range(BOUND)]
                          + [final(fields=BOUND)])
            check(output["stage"] == "insufficient-observation",
                  f"no-observation run classified {output['stage']!r}")

            # A truncated run carries fewer than the bound field records.
            output = case(classifier, workspace, "below-bound",
                          [field(sequence, NONBLACK_HASH) for sequence in range(10)]
                          + [observation(has_field=1, field_sequence=9),
                             final(fields=10)])
            check(output["stage"] == "insufficient-observation",
                  f"below-bound run classified {output['stage']!r} "
                  "(never a progression stage)")

            # A zero-byte stream is zero records: insufficient-observation, exit 0.
            zero_run = workspace / "zero.stdout.jsonl"
            zero_run.write_bytes(b"")
            output = classify_files(classifier, zero_run)
            check(output["stage"] == "insufficient-observation",
                  f"zero-record run classified {output['stage']!r}")

            # The shared builders always produce a shaped observation.
            check(set(counters()) >= {
                "plane_a_pixels", "plane_b_pixels", "sprite_pixels",
                "display_enabled_lines", "display_disabled_lines",
                "sprite_overflow_lines"}, "counters builder lost a required key")

            populated = counters(plane_a_pixels=2560)

            def records_with(hashes, counter_values=populated, stop_reason=0):
                built = [field(sequence, hashes[sequence])
                         for sequence in range(len(hashes))]
                built.append(observation(has_field=1, field_sequence=len(hashes) - 1,
                                         counter_values=counter_values))
                built.append(final(fields=len(hashes), stop_reason=stop_reason))
                return built

            def distinct_hashes(count):
                return [f"{index + 1:016x}" for index in range(count)]

            static_hashes = [NONBLACK_HASH] * BOUND
            changing_hashes = distinct_hashes(BOUND)

            # Display disabled is decided from the latched line counters.
            output = case(classifier, workspace, "mutant-display-disabled",
                          records_with(static_hashes,
                                       counters(display_enabled_lines=0,
                                                display_disabled_lines=224)))
            check(output["stage"] == "display-disabled",
                  f"display-disabled mutant classified {output['stage']!r}")

            # A stopped CPU with a long identical trailing run is cpu-stopped,
            # never static-frame.
            output = case(classifier, workspace, "mutant-cpu-stopped",
                          records_with(static_hashes, stop_reason=1))
            check(output["stage"] == "cpu-stopped",
                  f"cpu-stopped mutant classified {output['stage']!r}")

            # The same identical trailing run with stop_reason 0 is static-frame.
            output = case(classifier, workspace, "mutant-static-frame",
                          records_with(static_hashes))
            check(output["stage"] == "static-frame",
                  f"static-frame mutant classified {output['stage']!r}")

            # WR-01: an unshaped final record must never select a stage. A
            # string stop_reason is not an int, so it is insufficient-observation
            # even with a full static run.
            unshaped_final = records_with(static_hashes)
            unshaped_final[-1]["stop_reason"] = "1"
            output = case(classifier, workspace, "mutant-stop-reason-string",
                          unshaped_final)
            check(output["stage"] == "insufficient-observation",
                  f"string stop_reason classified {output['stage']!r}")

            # A final record with no stop_reason at all is unshaped, whether it
            # is rejected as a missing final record or caught by the type guard.
            missing_stop = records_with(static_hashes)
            del missing_stop[-1]["stop_reason"]
            output = case(classifier, workspace, "mutant-stop-reason-missing",
                          missing_stop)
            check(output["stage"] == "insufficient-observation",
                  f"missing stop_reason classified {output['stage']!r}")

            # A field record that carries no fnv1a64 hash is unshaped, never a
            # confident static-frame claim from records with no hash at all.
            unhashed = records_with(static_hashes)
            for record in unhashed:
                if "sequence" in record:
                    del record["fnv1a64"]
            output = case(classifier, workspace, "mutant-fnv1a64-missing",
                          unhashed)
            check(output["stage"] == "insufficient-observation",
                  f"missing fnv1a64 classified {output['stage']!r}")

            # A trailing two-value alternating window is striped-frame.
            two_tone = distinct_hashes(240) + [
                NONBLACK_HASH if index % 2 else "eeeeeeeeeeeeeeee"
                for index in range(60)]
            output = case(classifier, workspace, "mutant-striped-frame",
                          records_with(two_tone))
            check(output["stage"] == "striped-frame",
                  f"striped-frame mutant classified {output['stage']!r}")

            # A five-value trailing window exceeds STRIPE_SET_MAX and is the
            # residual, proving the boundary.
            five_tone = distinct_hashes(240) + [
                f"{0x5000 + (index % 5):016x}" for index in range(60)]
            output = case(classifier, workspace, "mutant-five-tone",
                          records_with(five_tone))
            check(output["stage"] == "no-stall-observed",
                  f"five-tone window classified {output['stage']!r} "
                  "(STRIPE_SET_MAX is a boundary)")

            # A black newest field with a populated plane is a render failure
            # that precedes the CPU-stopped predicate (double-true).
            black_hashes = [BLACK_HASH] * BOUND
            output = case(classifier, workspace, "mutant-render-before-cpu",
                          records_with(black_hashes, stop_reason=1))
            check(output["stage"] == "render-failure-suspected",
                  f"render-before-cpu mutant classified {output['stage']!r}")

            # An in-window input entry followed by 60 unchanged fields is
            # input-not-consumed and records the path-free program identity.
            constant_tail = distinct_hashes(240) + [NONBLACK_HASH] * 60
            entry_tick = 240 * GW_FIELD_TICKS
            log_text = f"genewhip-input-log 1\n{entry_tick} pad 0 0c\n"
            output = case(classifier, workspace, "mutant-input-not-consumed",
                          records_with(constant_tail), input_log=log_text,
                          program="session-a")
            check(output["stage"] == "input-not-consumed",
                  f"input-not-consumed mutant classified {output['stage']!r}")
            input_evidence = output["evidence"].get("input", {})
            check(input_evidence.get("program") == "session-a",
                  f"input verdict program {input_evidence.get('program')!r}")
            check(input_evidence.get("sha256")
                  == hashlib.sha256(log_text.encode()).hexdigest(),
                  "input verdict sha256 does not match the exact log bytes")
            check(input_evidence.get("entries") == 1,
                  f"input verdict entries {input_evidence.get('entries')!r}")
            check(input_evidence.get("first_tick") == entry_tick
                  and input_evidence.get("last_tick") == entry_tick,
                  "input verdict tick range is wrong")

            # The same run without an input log never reports input-not-consumed.
            output = case(classifier, workspace, "mutant-no-input",
                          records_with(constant_tail))
            check(output["stage"] == "no-stall-observed",
                  f"no-input run classified {output['stage']!r}")

            # A log entry outside the observed window never reaches
            # input-not-consumed.
            outside_tick = BOUND * GW_FIELD_TICKS * 2
            output = case(classifier, workspace, "mutant-input-outside",
                          records_with(constant_tail),
                          input_log=f"genewhip-input-log 1\n{outside_tick} pad 0 0c\n")
            check(output["stage"] == "no-stall-observed",
                  f"outside-window entry classified {output['stage']!r}")

            # An in-window entry with fewer than INPUT_RESPONSE_FIELDS fields
            # remaining cannot prove non-consumption.
            late_tick = 280 * GW_FIELD_TICKS
            output = case(classifier, workspace, "mutant-input-truncated",
                          records_with(constant_tail),
                          input_log=f"genewhip-input-log 1\n{late_tick} pad 0 0c\n")
            check(output["stage"] == "no-stall-observed",
                  f"truncated post-entry window classified {output['stage']!r} "
                  "(never input-not-consumed)")

            # A malformed input log exits 1 with a REJECT token.
            malformed_logs = {
                "missing-header": f"{entry_tick} pad 0 0c\n",
                "decreasing-tick": "genewhip-input-log 1\n"
                                   f"{entry_tick} pad 0 0c\n100 pad 0 0c\n",
                "port-two": "genewhip-input-log 1\n"
                            f"{entry_tick} pad 2 0c\n",
                "mask-wide": "genewhip-input-log 1\n"
                             f"{entry_tick} pad 0 100\n",
            }
            for label, text in malformed_logs.items():
                log_path = workspace / f"malformed-{label}.input.log"
                log_path.write_text(text)
                proc = run_classifier(classifier, zero_run, input_log=log_path)
                check(proc.returncode == 1,
                      f"malformed log {label}: expected exit 1, got {proc.returncode}")
                check("REJECT:" in proc.stderr,
                      f"malformed log {label}: no REJECT line")

            # A fully changing hash stream with no input log is the residual, and
            # neither its stage nor its reason asserts progress or health.
            output = case(classifier, workspace, "mutant-changing-no-input",
                          records_with(changing_hashes))
            check(output["stage"] == "no-stall-observed",
                  f"changing-hash run classified {output['stage']!r}")
            check("progress" not in output["stage"]
                  and "healthy" not in output["stage"].lower(),
                  f"residual stage makes a progress claim: {output['stage']!r}")
            check("progress" not in output["reason"]
                  and "healthy" not in output["reason"].lower(),
                  f"residual reason makes a progress claim: {output['reason']!r}")

            # Input-program privacy: the workspace log path must never appear in
            # stdout or the verdict object.
            privacy_log = workspace / "privacy-probe.input.log"
            privacy_log.write_text(log_text)
            privacy_run = workspace / "privacy-probe.jsonl"
            write_jsonl(privacy_run, records_with(constant_tail))
            proc = run_classifier(classifier, privacy_run, input_log=privacy_log,
                                  program="session-a")
            check(proc.returncode == 0,
                  f"privacy probe: classifier exit {proc.returncode}")
            check(str(privacy_log) not in proc.stdout,
                  "input-log path leaked into stdout")
            privacy_verdict = json.loads(proc.stdout.strip().splitlines()[-1])
            check("privacy-probe.input.log" not in json.dumps(privacy_verdict),
                  "input-log path leaked into the verdict")

            # The three bounded-read rejections are exercised explicitly.
            classify_reject_path(classifier, workspace / "no-such-run.jsonl",
                                 "file-unreadable")
            a_directory = workspace / "a-directory"
            a_directory.mkdir()
            classify_reject_path(classifier, a_directory, "file-not-regular")
            oversized = workspace / "oversized.jsonl"
            oversized.write_bytes(b"x" * (1024 * 1024 + 1))
            classify_reject_path(classifier, oversized, "file-too-large")

            # --bound is validated: zero, negative and above the fixed bound are
            # usage errors (argparse exit 2), never a way to bypass the guard.
            for bad_bound in (0, -1, BOUND + 1):
                proc = run_classifier(classifier, zero_run, bound=bad_bound)
                check(proc.returncode == 2,
                      f"--bound {bad_bound}: expected argparse exit 2, "
                      f"got {proc.returncode}")

            # Reordered-mutant negative control: moving static-frame before
            # cpu-stopped must change the double-true verdict to the injected
            # earlier stage, proving the ordering rule can fail.
            source_text = classifier.read_text()
            reordered = make_mutant(
                workspace, source_text,
                "    if stop_reason == STOP_CPU_STOPPED and trailing_run >= STATIC_RUN:\n"
                "        return verdict(\"cpu-stopped\", evidence, bound)\n"
                "    if trailing_run >= STATIC_RUN:\n"
                "        return verdict(\"static-frame\", evidence, bound)\n",
                "    if trailing_run >= STATIC_RUN:\n"
                "        return verdict(\"static-frame\", evidence, bound)\n"
                "    if stop_reason == STOP_CPU_STOPPED and trailing_run >= STATIC_RUN:\n"
                "        return verdict(\"cpu-stopped\", evidence, bound)\n",
                "mutant-static-before-cpu")
            mutant_output = case(reordered, workspace,
                                 "mutant-static-before-cpu-input",
                                 records_with(static_hashes, stop_reason=1))
            check(mutant_output["stage"] == "static-frame",
                  "reordered mutant did not move static-frame first: "
                  f"{mutant_output['stage']!r}")

            static_checks(classifier, root)
            protocol_checks(root, classifier)
    except (ContractError, OSError, KeyError, TypeError, ValueError,
            json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("progression_classifier_contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
