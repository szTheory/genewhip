#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the ordered black-frame classifier (plan GW-16-01).

Runs the four admitted triage controls through the real headless binary, pipes
the stdout/stderr JSONL streams to the classifier, and proves the ordered
stop-at-first-failure contract on hand-authored JSONL mutants. It also proves
the zero-record input rule, the machine-NULL/truncated insufficient-observation
guards, the stop_reason=4 fault-bit split, the evidence-only gating of the later
stages and the static rule that the classifier cannot guess or leak a later
cause. The verdict object is closed: it carries no top-level ``load`` or
``outcome`` key.

Usage: black_frame_classifier_contract.py --classifier FILE --headless FILE
       --root DIR
"""
from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import subprocess
import sys
import tempfile

SCHEMA = "genewhip-black-frame-verdict-v1"
STAGES = {
    "load-rejected",
    "unsupported-execution",
    "unsupported-vdp-mode",
    "no-field-delivered",
    "display-disabled",
    "cram-black",
    "uniform-backdrop",
    "planes-unconfigured",
    "sprites-absent",
    "dma-fifo-active",
    "interrupt-state-observed",
    "no-black-frame-hypothesis",
    "insufficient-observation",
}
# The render hypotheses. The insufficient-observation guard must precede every
# one of them in the declared stage list, mirroring BF-4 and classify().
RENDER_STAGES = (
    "display-disabled",
    "cram-black",
    "uniform-backdrop",
    "planes-unconfigured",
    "sprites-absent",
    "dma-fifo-active",
    "interrupt-state-observed",
    "no-black-frame-hypothesis",
)
# The pre-change REQUIRED_* key sets, pinned so the optional API 8 reads can
# never become required and break frozen Phase 14 JSONL replay.
REQUIRED_COUNTER_KEYS = (
    "plane_a_pixels", "plane_b_pixels", "sprite_pixels",
    "display_enabled_lines", "display_disabled_lines",
    "sprite_visited", "sprite_drawn", "fifo_count", "dma_mode",
)
REQUIRED_BASE_KEYS = ("plane_a", "plane_b")
REQUIRED_STATUS_KEYS = ("vint_pending", "hint_pending")
OPTIONAL_V8_KEYS = ("field_parity", "display_height", "hv_h", "hv_v")
# The committed checklist is the human-facing form of the closed vocabulary.
CHECKLIST = "docs/policy/black-frame-checklist.md"
BF2_RE = re.compile(r"### BF-2\b(.*?)(?:\n### |\Z)", re.S)
TOKEN_RE = re.compile(r"`([a-z0-9-]+)`")
# The admitted unsupported-mode manifest reason maps explicitly to the
# classifier vocabulary so the two names cannot drift.
MANIFEST_REASON_MAP = {"vdp-mode-unsupported": "unsupported-vdp-mode"}
BOUND = 300
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211

CONTROL = "genewhip-triage-control-v1"
DISPLAY_DISABLED = "genewhip-triage-display-disabled-v1"
CRAM_BLACK = "genewhip-triage-cram-black-v1"
UNSUPPORTED = "genewhip-triage-unsupported-mode-v1"
DISPLAY_ENABLE = "genewhip-triage-display-enable-before-vblank-v1"
DISPLAY_ENABLE_MISSING = "genewhip-triage-display-enable-before-vblank-missing-v1"
EXPECTED_STAGE = {
    CONTROL: "no-black-frame-hypothesis",
    DISPLAY_DISABLED: "display-disabled",
    CRAM_BLACK: "cram-black",
    UNSUPPORTED: "unsupported-vdp-mode",
    DISPLAY_ENABLE: "no-black-frame-hypothesis",
    DISPLAY_ENABLE_MISSING: "display-disabled",
}
ALLOWED_IMPORTS = {"__future__", "argparse", "json", "os", "pathlib", "re", "stat", "sys"}
FORBIDDEN_IDENTIFIERS = {"rom", "title", "header"}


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


def field(sequence, black=True):
    return {
        "sequence": sequence,
        "width": 320,
        "height": 224,
        "pitch_bytes": 1280,
        "end_tick": (sequence + 1) * 1273,
        "fnv1a64": BLACK_HASH if black else NONBLACK_HASH,
    }


def counters(**overrides):
    values = {
        "sprite_visited": 0,
        "sprite_drawn": 0,
        "sprite_clipped": 0,
        "sprite_overflow_lines": 0,
        "sprite_collision_pixels": 0,
        "plane_a_pixels": 0,
        "plane_b_pixels": 0,
        "sprite_pixels": 0,
        "display_enabled_lines": 224,
        "display_disabled_lines": 0,
        "fifo_count": 0,
        "dma_mode": 0,
    }
    values.update(overrides)
    return values


def default_bases():
    return {"plane_a": 0x30, "plane_b": 0, "window": 0, "sat": 0, "hscroll": 0}


def observation(has_field=1, field_sequence=0, counter_values=None, drop_vdp=False,
                load_status=0, load_reason="none", cram=None, bases=None, v8=None):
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
        vdp = {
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
            "cram": cram if cram is not None else [0] * 64,
            "cram_fnv1a64": "0" * 16,
            "vsram": [0] * 40,
            "vsram_fnv1a64": "0" * 16,
        }
        if v8:
            vdp.update(v8)
        record["vdp"] = vdp
    return record


def populated_cram():
    cram = [0] * 64
    cram[1] = 0x0E
    return cram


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


def run_classifier(classifier, run, reject=None, bound=BOUND):
    command = [sys.executable, "-I", str(classifier), "--run", str(run),
               "--bound", str(bound)]
    if reject is not None:
        command += ["--reject", str(reject)]
    return subprocess.run(command, capture_output=True, text=True, timeout=60)


def classify_files(classifier, run, reject=None, bound=BOUND):
    proc = run_classifier(classifier, run, reject, bound)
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


def classify_case(classifier, workspace, name, records):
    path = workspace / f"{name}.jsonl"
    write_jsonl(path, records)
    return classify_files(classifier, path)


def classify_reject(classifier, workspace, name, records, token):
    """A crafted stream must be rejected cleanly and never hang."""
    path = workspace / f"{name}.jsonl"
    write_jsonl(path, records)
    proc = run_classifier(classifier, path)
    check(proc.returncode == 1,
          f"{name}: expected exit 1, got {proc.returncode}")
    check(f"REJECT: {token}" in proc.stderr,
          f"{name}: missing 'REJECT: {token}' in {proc.stderr.strip()[:160]!r}")
    return proc


def classify_reject_path(classifier, run, token, reject=None):
    """A path that read_stream must reject with the named bounded-read token."""
    proc = run_classifier(classifier, run, reject)
    check(proc.returncode == 1,
          f"{run}: expected exit 1, got {proc.returncode}")
    check(f"REJECT: {token}" in proc.stderr,
          f"{run}: missing 'REJECT: {token}' in {proc.stderr.strip()[:160]!r}")
    return proc


def static_checks(classifier, root):
    path = pathlib.Path(classifier).resolve()
    # Inspect the path relative to the repository root: an absolute path may
    # legitimately contain a `src/` component in the checkout layout (for
    # example a CI workspace such as /build/src/genewhip).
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
            check(not node.id.startswith("gw_"), f"classifier references core name {node.id!r}")
            check(node.id not in FORBIDDEN_IDENTIFIERS,
                  f"classifier branches on identifier {node.id!r}")
            check("sha256" not in node.id and "digest" not in node.id,
                  f"classifier references a digest identifier {node.id!r}")
        elif isinstance(node, ast.Attribute):
            check(node.attr not in FORBIDDEN_IDENTIFIERS,
                  f"classifier branches on attribute {node.attr!r}")
            check(node.attr != "adapter", "classifier references the adapter")
        elif isinstance(node, ast.Mod):
            raise ContractError("classifier performs a size/oddness modulo check")
        elif isinstance(node, ast.Constant):
            check(node.value not in (514, 4194304),
                  "classifier compares against a ROM size bound")


def make_mutant(directory, source_text, old, new, name):
    check(old in source_text, f"mutant anchor missing: {name}")
    path = directory / f"{name}.py"
    path.write_text(source_text.replace(old, new, 1))
    return path


def classifier_stages(classifier):
    """Extract the ordered STAGES tuple from the classifier source."""
    tree = ast.parse(pathlib.Path(classifier).read_text())
    for node in tree.body:
        if (isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == "STAGES"
                        for target in node.targets)):
            return tuple(ast.literal_eval(node.value))
    raise ContractError("classifier STAGES tuple missing")


def classifier_tuple(classifier, name):
    """Extract one module-level tuple assignment from the classifier source."""
    tree = ast.parse(pathlib.Path(classifier).read_text())
    for node in tree.body:
        if (isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == name
                        for target in node.targets)):
            return tuple(ast.literal_eval(node.value))
    raise ContractError(f"classifier {name} tuple missing")


def protocol_checks(root, classifier):
    """The committed protocol and the classifier agree exactly."""
    protocol = json.loads((root / "evidence/black-frame-protocol.json").read_text())
    schema = json.loads((root / "evidence/genewhip-bootcheck-v1.schema.json").read_text())
    stages = classifier_stages(classifier)

    check(protocol.get("schema") == "genewhip-black-frame-protocol-v1",
          f"protocol schema {protocol.get('schema')!r}")
    check(protocol.get("source") == "scripts/evidence/black_frame_classify.py",
          "protocol source does not name the classifier")
    check(protocol.get("bound") == BOUND, "protocol bound differs from the declared bound")
    check(tuple(protocol.get("stages", [])) == stages,
          "protocol stage order differs from the classifier STAGES tuple")
    check("insufficient-observation" in stages,
          "classifier stages omit the insufficient-observation guard")
    guard = stages.index("insufficient-observation")
    first_render = min(stages.index(stage) for stage in RENDER_STAGES)
    check(guard < first_render,
          "insufficient-observation must precede every render hypothesis")
    checklist_text = (root / CHECKLIST).read_text()
    bf2_match = BF2_RE.search(checklist_text)
    check(bf2_match is not None, "checklist has no BF-2 clause")
    # Only the enumerated vocabulary sentence, not the prose after it.
    bf2_text = bf2_match.group(1).split("No unlisted string", 1)[0]
    bf2_stages = tuple(TOKEN_RE.findall(bf2_text))
    check(bf2_stages == stages,
          f"BF-2 verdict list {bf2_stages!r} differs from the closed vocabulary")
    check(isinstance(protocol.get("disposition"), str) and protocol["disposition"],
          "protocol disposition is missing")

    reasons = protocol.get("reasons", {})
    check(set(reasons) == set(stages), "protocol reasons are not keyed by the closed stages")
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

    reason_map = protocol.get("manifest_reason_map", {})
    check(reason_map.get("vdp-mode-unsupported") == "unsupported-vdp-mode",
          "protocol does not declare the manifest reason mapping")
    check(reason_map["vdp-mode-unsupported"] in stages,
          "mapped manifest reason target is not a closed stage")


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

        with tempfile.TemporaryDirectory(prefix="gw-black-frame-") as directory:
            workspace = pathlib.Path(directory)

            # The four admitted controls classify end-to-end through the real
            # headless binary and the classifier.
            for fixture_id, expected in EXPECTED_STAGE.items():
                rom = root / rows[fixture_id]["rom"]
                output = classify_headless(classifier, args.headless, rom,
                                           workspace, fixture_id)
                check_shape(output, fixture_id)
                check(output["stage"] == expected,
                      f"{fixture_id}: classified {output['stage']!r} != {expected!r}")

            unsupported = classify_headless(classifier, args.headless,
                                            root / rows[UNSUPPORTED]["rom"],
                                            workspace, "unsupported-repeat")
            check(unsupported["evidence"].get("fault_address") == 0x80000C02,
                  "unsupported control lost fault_address 0x80000C02")
            mapped = MANIFEST_REASON_MAP[rows[UNSUPPORTED]["expect"]["reason"]]
            check(unsupported["stage"] == mapped,
                  "unsupported control does not equal the declared reason map")

            # A double-true mutant: an unsupported CPU stop and a black,
            # zero-CRAM field are both true; the earlier stage must win.
            cpu_stop = [field(sequence) for sequence in range(BOUND)] + [
                observation(has_field=1, field_sequence=BOUND - 1,
                            counter_values=counters()),
                final(stop_reason=4, fault_address=0, fields=BOUND),
            ]
            output = classify_case(classifier, workspace, "double-true-cpu", cpu_stop)
            check(output["stage"] == "unsupported-execution",
                  f"double-true CPU stop classified {output['stage']!r}")

            vdp_stop = [field(sequence) for sequence in range(BOUND)] + [
                observation(has_field=1, field_sequence=BOUND - 1),
                final(stop_reason=4, fault_address=0x80000C02, fields=BOUND),
            ]
            output = classify_case(classifier, workspace, "double-true-vdp", vdp_stop)
            check(output["stage"] == "unsupported-vdp-mode",
                  f"double-true VDP stop classified {output['stage']!r}")

            # A load-rejected machine-NULL run: the stdout stream is zero bytes
            # and the stderr stream carries a REJECT-prefixed load-only record.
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

            # WR-01 residual: an empty, partial or wrong-typed load sub-object
            # is unshaped. The classifier must not read the absent-key defaults
            # (status 0, reason None) and report a confident load-rejected from
            # data the record does not carry.
            unshaped_loads = {
                "empty": {},
                "missing-reason": {"status": 0},
                "string-status": {"status": "0", "reason": "none"},
            }
            for label, load_value in unshaped_loads.items():
                record = observation(has_field=1, field_sequence=BOUND - 1)
                record["load"] = load_value
                output = classify_case(
                    classifier, workspace, f"unshaped-load-{label}",
                    [field(sequence) for sequence in range(BOUND)]
                    + [record, final(fields=BOUND)])
                check(output["stage"] == "insufficient-observation",
                      f"unshaped load {label} classified {output['stage']!r}")

            # Both streams zero bytes: zero records, insufficient-observation.
            zero_run = workspace / "zero.stdout.jsonl"
            zero_run.write_bytes(b"")
            output = classify_files(classifier, zero_run)
            check(output["stage"] == "insufficient-observation",
                  f"zero-record run classified {output['stage']!r}")

            # --bound is validated: zero, negative and above the fixed bound are
            # usage errors (argparse exit 2), never a way to bypass the guard.
            for bad_bound in (0, -1, BOUND + 1):
                proc = run_classifier(classifier, zero_run, bound=bad_bound)
                check(proc.returncode == 2,
                      f"--bound {bad_bound}: expected argparse exit 2, "
                      f"got {proc.returncode}")

            # An unwritable --out path returns the clean REJECT contract rather
            # than an uncaught traceback.
            bad_out = workspace / "missing-subdir" / "verdict.json"
            proc = subprocess.run(
                [sys.executable, "-I", str(classifier), "--run", str(zero_run),
                 "--out", str(bad_out)],
                capture_output=True, text=True, timeout=60)
            check(proc.returncode == 1,
                  f"unwritable --out: expected exit 1, got {proc.returncode}")
            check("REJECT:" in proc.stderr,
                  f"unwritable --out: no REJECT line: {proc.stderr.strip()[:160]!r}")

            # The three bounded-read rejections are exercised explicitly: a
            # missing path (file-unreadable), a directory (file-not-regular) and
            # a stream above the 1 MiB cap (file-too-large).
            classify_reject_path(classifier, workspace / "no-such-run.jsonl",
                                 "file-unreadable")
            directory = workspace / "a-directory"
            directory.mkdir()
            classify_reject_path(classifier, directory, "file-not-regular")
            oversized_bytes = workspace / "oversized.jsonl"
            oversized_bytes.write_bytes(b"x" * (1024 * 1024 + 1))
            classify_reject_path(classifier, oversized_bytes, "file-too-large")

            # A truncated run carries fewer than the bound field records.
            output = classify_case(classifier, workspace, "truncated",
                                   [field(sequence) for sequence in range(10)]
                                   + [observation(has_field=1, field_sequence=9),
                                      final(fields=10)])
            check(output["stage"] == "insufficient-observation",
                  f"truncated run classified {output['stage']!r} (never a render stage)")

            # Oversized field dimensions are rejected before the zero-hash loop,
            # so a crafted record cannot drive unbounded work. The bounded 1 MiB
            # byte cap alone does not bound this arithmetic.
            oversized = [
                dict(field(sequence), width=100000000, height=100000000)
                for sequence in range(BOUND)
            ] + [observation(has_field=1, field_sequence=BOUND - 1),
                 final(fields=BOUND)]
            classify_reject(classifier, workspace, "oversized-dimensions",
                            oversized, "field-dimensions")

            # No observation line at all.
            output = classify_case(classifier, workspace, "no-observation",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [final(fields=BOUND)])
            check(output["stage"] == "insufficient-observation",
                  f"no-observation run classified {output['stage']!r}")

            # A run without the final --peek record is insufficient.
            output = classify_case(classifier, workspace, "no-final",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1),
                                      final(fields=BOUND, peek=False)])
            check(output["stage"] == "insufficient-observation",
                  f"missing-final run classified {output['stage']!r}")

            # A successful-load observation with no vdp object is machine-NULL,
            # never no-field-delivered.
            output = classify_case(classifier, workspace, "machine-null",
                                   [observation(drop_vdp=True), final(fields=0)])
            check(output["stage"] == "insufficient-observation",
                  f"machine-NULL run classified {output['stage']!r}")

            # A partial vdp object is unshaped: missing has_field, counters or
            # cram must be insufficient-observation, never a definite render
            # stage selected by an absent-key default.
            for missing in ("has_field", "counters", "cram"):
                partial = observation(has_field=1, field_sequence=BOUND - 1)
                del partial["vdp"][missing]
                output = classify_case(
                    classifier, workspace, f"partial-vdp-{missing}",
                    [field(sequence) for sequence in range(BOUND)]
                    + [partial, final(fields=BOUND)])
                check(output["stage"] == "insufficient-observation",
                      f"partial vdp missing {missing} classified {output['stage']!r}")

            # WR-01: an empty or partial counters/bases sub-object is unshaped.
            # The classifier must not let an absent-key default select a
            # confident render stage (counters={} or no display_enabled_lines
            # used to yield display-disabled; no plane_a_pixels used to yield
            # cram-black; absent bases used to yield cram-black).
            partial_counters = {
                "empty": {},
                "no-display-enabled": {
                    key: value for key, value in counters().items()
                    if key != "display_enabled_lines"},
                "no-plane-a": {
                    key: value for key, value in counters().items()
                    if key != "plane_a_pixels"},
            }
            for label, values in partial_counters.items():
                output = classify_case(
                    classifier, workspace, f"partial-counters-{label}",
                    [field(sequence) for sequence in range(BOUND)]
                    + [observation(has_field=1, field_sequence=BOUND - 1,
                                   counter_values=values),
                       final(fields=BOUND)])
                check(output["stage"] == "insufficient-observation",
                      f"partial counters {label} classified {output['stage']!r}")

            no_bases = observation(has_field=1, field_sequence=BOUND - 1)
            del no_bases["vdp"]["bases"]
            output = classify_case(
                classifier, workspace, "missing-bases",
                [field(sequence) for sequence in range(BOUND)]
                + [no_bases, final(fields=BOUND)])
            check(output["stage"] == "insufficient-observation",
                  f"missing bases classified {output['stage']!r}")

            # WR-02: a wrong-typed but present sub-object is unshaped, never an
            # uncaught AttributeError/TypeError traceback. Each of these used to
            # raise before the guard: bases/status use .get, registers uses
            # len(), and counters values are int()-converted.
            wrong_bases = observation(has_field=1, field_sequence=BOUND - 1,
                                      counter_values=counters(plane_a_pixels=2560))
            wrong_bases["vdp"]["bases"] = []
            wrong_status = observation(has_field=1, field_sequence=BOUND - 1,
                                       counter_values=counters(plane_a_pixels=2560,
                                                               sprite_visited=1,
                                                               sprite_drawn=1))
            wrong_status["vdp"]["status"] = []
            wrong_registers = observation(has_field=1, field_sequence=BOUND - 1,
                                          counter_values=counters(plane_a_pixels=2560,
                                                                  sprite_visited=1,
                                                                  sprite_drawn=1))
            wrong_registers["vdp"]["registers"] = 5
            wrong_counter_value = observation(
                has_field=1, field_sequence=BOUND - 1,
                counter_values=counters(plane_a_pixels=[]))
            for label, record in (
                    ("bases-list", wrong_bases),
                    ("status-list", wrong_status),
                    ("registers-int", wrong_registers),
                    ("counter-value-list", wrong_counter_value)):
                output = classify_case(
                    classifier, workspace, f"wrong-typed-{label}",
                    [field(sequence) for sequence in range(BOUND)]
                    + [record, final(fields=BOUND)])
                check(output["stage"] == "insufficient-observation",
                      f"wrong-typed {label} classified {output['stage']!r}")

            # stop_reason=4 with fault bit 31 set is unsupported-vdp-mode.
            output = classify_case(classifier, workspace, "unsupported-vdp",
                                   [observation(has_field=0, field_sequence=0),
                                    final(stop_reason=4, fault_address=0x80000C02,
                                          fields=1)])
            check(output["stage"] == "unsupported-vdp-mode",
                  f"VDP fault classified {output['stage']!r}")
            check(output["evidence"].get("fault_address") == 0x80000C02,
                  "unsupported-vdp-mode verdict lost fault_address")

            # stop_reason=4 with fault bit 31 clear is unsupported-execution.
            output = classify_case(classifier, workspace, "unsupported-cpu",
                                   [observation(has_field=0, field_sequence=0),
                                    final(stop_reason=4, fault_address=0, fields=1)])
            check(output["stage"] == "unsupported-execution",
                  f"CPU fault classified {output['stage']!r}")

            # A has_field-0 observation with the bound of fields is
            # no-field-delivered, not insufficient-observation.
            output = classify_case(classifier, workspace, "no-field",
                                   [field(sequence, black=False) for sequence in range(BOUND)]
                                   + [observation(has_field=0, field_sequence=BOUND - 1),
                                      final(fields=BOUND)])
            check(output["stage"] == "no-field-delivered",
                  f"has_field-0 run classified {output['stage']!r}")

            # The newest completed field, not the live register bit, drives
            # display-disabled: display_enabled is 1 but 224 disabled lines.
            output = classify_case(classifier, workspace, "counter-disabled",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  counter_values=counters(
                                                      display_enabled_lines=0,
                                                      display_disabled_lines=224)),
                                      final(fields=BOUND)])
            check(output["stage"] == "display-disabled",
                  f"counter-disabled run classified {output['stage']!r}")

            # Cram-black: black fields, zero layer pixels and all-zero CRAM.
            output = classify_case(classifier, workspace, "cram-black",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  cram=[0] * 64),
                                      final(fields=BOUND)])
            check(output["stage"] == "cram-black",
                  f"cram-black run classified {output['stage']!r}")

            # Uniform backdrop: zero layer pixels with a non-black uniform hash.
            output = classify_case(classifier, workspace, "uniform",
                                   [field(sequence, black=False) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  cram=populated_cram()),
                                      final(fields=BOUND)])
            check(output["stage"] == "uniform-backdrop",
                  f"uniform run classified {output['stage']!r}")

            # Planes unconfigured: black field, populated CRAM, zero plane bases.
            output = classify_case(classifier, workspace, "planes-unconfigured",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  cram=populated_cram(),
                                                  bases={"plane_a": 0, "plane_b": 0,
                                                         "window": 0, "sat": 0,
                                                         "hscroll": 0}),
                                      final(fields=BOUND)])
            check(output["stage"] == "planes-unconfigured",
                  f"planes-unconfigured run classified {output['stage']!r}")

            # A non-black visible field with zero sprite counters and a static
            # field is never sprites-absent, dma-fifo-active or
            # interrupt-state-observed.
            output = classify_case(classifier, workspace, "visible-no-sprites",
                                   [field(sequence, black=False) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  counter_values=counters(
                                                      plane_a_pixels=2560,
                                                      fifo_count=4, dma_mode=2)),
                                      final(fields=BOUND)])
            check(output["stage"] == "no-black-frame-hypothesis",
                  f"visible field classified {output['stage']!r}")

            # Evidence-only stages on a black newest field. sprites-absent:
            # plane pixels are drawn, no sprite was visited or drawn and no
            # FIFO/DMA is active.
            output = classify_case(classifier, workspace, "sprites-absent",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  counter_values=counters(
                                                      plane_a_pixels=2560)),
                                      final(fields=BOUND)])
            check(output["stage"] == "sprites-absent",
                  f"sprites-absent run classified {output['stage']!r}")

            # Ordering: sprites-absent is evaluated before dma-fifo-active, so a
            # run where both predicates hold reports sprites-absent.
            output = classify_case(classifier, workspace, "sprites-before-dma",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  counter_values=counters(
                                                      plane_a_pixels=2560,
                                                      fifo_count=1)),
                                      final(fields=BOUND)])
            check(output["stage"] == "sprites-absent",
                  f"both-true run classified {output['stage']!r} (sprites before DMA)")

            # dma-fifo-active: sprites are drawn (so sprites-absent is skipped)
            # but the FIFO is non-empty at the sample.
            output = classify_case(classifier, workspace, "dma-fifo-active",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  counter_values=counters(
                                                      plane_a_pixels=2560,
                                                      sprite_visited=1,
                                                      sprite_drawn=1,
                                                      fifo_count=1)),
                                      final(fields=BOUND)])
            check(output["stage"] == "dma-fifo-active",
                  f"dma-fifo-active run classified {output['stage']!r}")

            # interrupt-state-observed: display, CRAM and planes are populated,
            # sprites are drawn and no FIFO/DMA is active, yet the newest field
            # is still black.
            output = classify_case(classifier, workspace, "interrupt-state",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  counter_values=counters(
                                                      plane_a_pixels=2560,
                                                      sprite_visited=1,
                                                      sprite_drawn=1)),
                                      final(fields=BOUND)])
            check(output["stage"] == "interrupt-state-observed",
                  f"interrupt-state run classified {output['stage']!r}")

            # A missing --reject is accepted and classifies normally.
            output = classify_case(classifier, workspace, "no-reject",
                                   [field(sequence, black=False) for sequence in range(BOUND)]
                                   + [observation(has_field=1, field_sequence=BOUND - 1,
                                                  counter_values=counters(
                                                      plane_a_pixels=2560)),
                                      final(fields=BOUND)])
            check(output["stage"] == "no-black-frame-hypothesis",
                  f"positive run classified {output['stage']!r}")

            # A reordered mutant that evaluates cram-black before the
            # unsupported-vdp-mode split must fail the same ordering rule the
            # real classifier passes.
            source_text = classifier.read_text()
            reordered = make_mutant(
                workspace, source_text,
                "    final = finals[-1]\n",
                "    final = finals[-1]\n"
                "    if any(is_black(item) for item in fields):\n"
                "        return verdict(\"cram-black\", {}, bound)\n",
                "mutant-cram-first")
            mutant_output = classify_case(reordered, workspace, "mutant-input",
                                          [field(sequence) for sequence in range(BOUND)]
                                          + [observation(has_field=1,
                                                         field_sequence=BOUND - 1),
                                             final(stop_reason=4,
                                                   fault_address=0x80000C02,
                                                   fields=BOUND)])
            check(mutant_output["stage"] == "cram-black",
                  f"reordered mutant did not move cram-black first: {mutant_output['stage']!r}")

            # The API 8 reads are optional: the REQUIRED_* key sets are
            # byte-identical to their pre-change values, and the classifier
            # declares exactly the four optional reads.
            check(classifier_tuple(classifier, "REQUIRED_COUNTER_KEYS")
                  == REQUIRED_COUNTER_KEYS,
                  "REQUIRED_COUNTER_KEYS changed; a v8 key must stay optional")
            check(classifier_tuple(classifier, "REQUIRED_BASE_KEYS")
                  == REQUIRED_BASE_KEYS, "REQUIRED_BASE_KEYS changed")
            check(classifier_tuple(classifier, "REQUIRED_STATUS_KEYS")
                  == REQUIRED_STATUS_KEYS, "REQUIRED_STATUS_KEYS changed")
            check(classifier_tuple(classifier, "OPTIONAL_V8_KEYS")
                  == OPTIONAL_V8_KEYS,
                  "classifier OPTIONAL_V8_KEYS does not declare the v8 reads")
            for key in OPTIONAL_V8_KEYS:
                check(key not in REQUIRED_COUNTER_KEYS
                      and key not in REQUIRED_BASE_KEYS
                      and key not in REQUIRED_STATUS_KEYS,
                      f"the v8 key {key} became a required key")

            # A record carrying the optional v8 keys uses them as evidence
            # without changing the stage; a control record without them
            # classifies exactly as it did before this change.
            v8_values = {"field_parity": 1, "display_height": 224,
                         "hv_h": 0x12, "hv_v": 0x34}
            interrupt_counters = counters(plane_a_pixels=2560,
                                          sprite_visited=1, sprite_drawn=1)
            v8_records = [field(sequence) for sequence in range(BOUND)] + [
                observation(has_field=1, field_sequence=BOUND - 1,
                            counter_values=interrupt_counters, v8=v8_values),
                final(fields=BOUND)]
            output_v8 = classify_case(classifier, workspace, "v8-interrupt",
                                      v8_records)
            check_shape(output_v8, "v8-interrupt")
            check(output_v8["stage"] == "interrupt-state-observed",
                  f"v8 record classified {output_v8['stage']!r}")
            for key, value in v8_values.items():
                check(output_v8["evidence"].get(key) == value,
                      f"classifier did not use the optional v8 key {key}")

            control_records = [field(sequence) for sequence in range(BOUND)] + [
                observation(has_field=1, field_sequence=BOUND - 1,
                            counter_values=interrupt_counters),
                final(fields=BOUND)]
            output_control = classify_case(classifier, workspace, "v8-control",
                                           control_records)
            check_shape(output_control, "v8-control")
            check(output_control["stage"] == "interrupt-state-observed",
                  f"missing-key control classified {output_control['stage']!r}")
            for key in OPTIONAL_V8_KEYS:
                check(key not in output_control["evidence"],
                      f"control evidence carries an absent v8 key {key}")
            check({key: value for key, value in output_v8["evidence"].items()
                   if key not in OPTIONAL_V8_KEYS} == output_control["evidence"],
                  "the v8 keys changed the rest of the evidence")
            print("control ok: missing-key record classified as before "
                  f"({output_control['stage']})")

            # A mistyped optional key is ignored exactly like an absent one.
            mistyped_records = [field(sequence) for sequence in range(BOUND)] + [
                observation(has_field=1, field_sequence=BOUND - 1,
                            counter_values=interrupt_counters,
                            v8={"field_parity": "1", "display_height": "224",
                                "hv_h": "18", "hv_v": "52"}),
                final(fields=BOUND)]
            output_mistyped = classify_case(classifier, workspace, "v8-mistyped",
                                            mistyped_records)
            check(output_mistyped["stage"] == output_control["stage"],
                  f"mistyped v8 keys changed the stage to "
                  f"{output_mistyped['stage']!r}")
            check(output_mistyped["evidence"] == output_control["evidence"],
                  "mistyped v8 keys changed the evidence")

            static_checks(classifier, root)
            protocol_checks(root, classifier)
    except (ContractError, OSError, KeyError, TypeError, ValueError,
            json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("black_frame_classifier_contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
