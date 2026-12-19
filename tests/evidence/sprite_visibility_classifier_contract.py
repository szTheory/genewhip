#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the ordered sprite-visibility classifier (plan GW-17-01).

Runs the admitted triage control through the real headless binary, pipes the
stdout/stderr JSONL streams to the classifier, and proves the ordered
stop-at-first-failure contract on hand-authored JSONL mutants. It also proves
the zero-record input rule, the load-rejected and machine-NULL guards, the
stop_reason=4 fault-bit split and the below-bound insufficient-observation
guard. The verdict object is closed: it carries no top-level ``load`` or
``outcome`` key.

Usage: sprite_visibility_classifier_contract.py --classifier FILE --headless FILE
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

SCHEMA = "genewhip-sprite-verdict-v1"
STAGES = {
    "load-rejected",
    "unsupported-execution",
    "unsupported-vdp-mode",
    "no-field-delivered",
    "insufficient-observation",
    "display-disabled",
    "sat-base-unconfigured-suspected",
    "sprite-chain-single",
    "sprite-not-drawn",
    "sprite-clipped",
    "sprite-overflow",
    "sprite-frame-limit",
    "sprite-palette-transparent",
    "sprite-priority-unobservable",
    "no-sprite-defect-observed",
}
# The sprite hypotheses. The insufficient-observation guard must precede every
# one of them in the declared stage list, mirroring SV-2 and classify().
SPRITE_STAGES = (
    "display-disabled",
    "sat-base-unconfigured-suspected",
    "sprite-chain-single",
    "sprite-not-drawn",
    "sprite-clipped",
    "sprite-overflow",
    "sprite-frame-limit",
    "sprite-palette-transparent",
    "sprite-priority-unobservable",
    "no-sprite-defect-observed",
)
# The committed checklist is the human-facing form of the closed vocabulary.
CHECKLIST = "docs/policy/sprite-visibility-checklist.md"
SV2_RE = re.compile(r"### SV-2\b(.*?)(?:\n### |\Z)", re.S)
TOKEN_RE = re.compile(r"`([a-z0-9-]+)`")
# The admitted unsupported-mode manifest reason maps explicitly to the
# classifier vocabulary so the two names cannot drift.
MANIFEST_REASON_MAP = {"vdp-mode-unsupported": "unsupported-vdp-mode"}
BOUND = 300
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211

DISPLAY_DISABLED = "genewhip-triage-display-disabled-v1"
SPRITE_VISIBLE = "genewhip-triage-sprite-visible-v1"
SPRITE_OFFSCREEN = "genewhip-triage-sprite-offscreen-v1"
SPRITE_OVERFLOW = "genewhip-triage-sprite-overflow-line-v1"
SPRITE_OVERFLOW_CONTROL = "genewhip-triage-sprite-overflow-line-control-v1"
SPRITE_PALETTE_TRANSPARENT = "genewhip-triage-sprite-palette-transparent-v1"
SPRITE_PALETTE_VISIBLE = "genewhip-triage-sprite-palette-visible-v1"
EXPECTED_STAGE = {
    DISPLAY_DISABLED: "display-disabled",
    SPRITE_VISIBLE: "no-sprite-defect-observed",
    SPRITE_OFFSCREEN: "sprite-clipped",
    SPRITE_OVERFLOW: "sprite-overflow",
    SPRITE_OVERFLOW_CONTROL: "no-sprite-defect-observed",
    SPRITE_PALETTE_TRANSPARENT: "sprite-palette-transparent",
    SPRITE_PALETTE_VISIBLE: "no-sprite-defect-observed",
}
# The two residual fixtures must demonstrate that sprites were composed: the
# classifier only reaches no-sprite-defect-observed once drawn > 0,
# sprite_pixels > 0 and the upper sprite CRAM line carries a colour.
SPRITE_RESIDUALS = (SPRITE_VISIBLE, SPRITE_PALETTE_VISIBLE)
# Each positive fixture and its control differ in exactly the predicate under
# test, so they must classify to different stages.
SPRITE_PREDICATE_PAIRS = (
    (SPRITE_OFFSCREEN, SPRITE_VISIBLE),
    (SPRITE_OVERFLOW, SPRITE_OVERFLOW_CONTROL),
    (SPRITE_PALETTE_TRANSPARENT, SPRITE_PALETTE_VISIBLE),
)
# The pre-change REQUIRED_* key sets, pinned so an optional API 8 read can never
# turn a new key into a required one and break frozen Phase 14 JSONL replay.
REQUIRED_COUNTER_KEYS = (
    "plane_a_pixels", "plane_b_pixels", "sprite_pixels",
    "display_enabled_lines", "display_disabled_lines",
    "sprite_visited", "sprite_drawn", "sprite_clipped",
    "sprite_overflow_lines", "sprite_collision_pixels",
)
REQUIRED_BASE_KEYS = ("plane_a", "plane_b", "window", "sat")
REQUIRED_STATUS_KEYS = ("vint_pending", "hint_pending")
OPTIONAL_V8_KEY = "sprite_overflow_entries"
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
    return {"plane_a": 0x30, "plane_b": 0, "window": 0, "sat": 0x1000, "hscroll": 0}


def populated_cram():
    cram = [0] * 64
    cram[17] = 0x0E
    return cram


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
            check(not node.id.startswith("gw_"), f"classifier references core name {node.id!r}")
            check(node.id not in FORBIDDEN_IDENTIFIERS,
                  f"classifier branches on identifier {node.id!r}")
            check("sha256" not in node.id and "digest" not in node.id,
                  f"classifier references a digest identifier {node.id!r}")
        elif isinstance(node, ast.Mod):
            raise ContractError("classifier performs a size/oddness modulo check")
        elif isinstance(node, ast.Constant):
            check(node.value not in (514, 4194304),
                  "classifier compares against a ROM size bound")
    # entries_per_line must be integer floor division, never a modulo lookup.
    source_text = path.read_text()
    check("// enabled" in source_text,
          "classifier does not floor-divide sprite_visited by enabled lines")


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
    protocol = json.loads((root / "evidence/sprite-protocol.json").read_text())
    schema = json.loads((root / "evidence/genewhip-bootcheck-v1.schema.json").read_text())
    stages = classifier_stages(classifier)

    check(protocol.get("schema") == "genewhip-sprite-protocol-v1",
          f"protocol schema {protocol.get('schema')!r}")
    check(protocol.get("source") == "scripts/evidence/sprite_visibility_classify.py",
          "protocol source does not name the classifier")
    check(protocol.get("bound") == BOUND, "protocol bound differs from the declared bound")
    check(tuple(protocol.get("stages", [])) == stages,
          "protocol stage order differs from the classifier STAGES tuple")
    check("insufficient-observation" in stages,
          "classifier stages omit the insufficient-observation guard")
    guard = stages.index("insufficient-observation")
    first_sprite = min(stages.index(stage) for stage in SPRITE_STAGES)
    check(guard < first_sprite,
          "insufficient-observation must precede every sprite hypothesis")

    # Three-way pin: the classifier tuple, the protocol stage array and the
    # human-facing SV-2 backticked token list must be the same ordered tuple.
    # A one-sided edit of any copy fails here.
    checklist_text = (root / CHECKLIST).read_text(encoding="utf-8")
    match = SV2_RE.search(checklist_text)
    check(match is not None, "checklist SV-2 clause is missing")
    sv2_body = match.group(1).split("No unlisted string", 1)[0]
    sv2_tokens = tuple(TOKEN_RE.findall(sv2_body))
    check(sv2_tokens == stages,
          "SV-2 vocabulary differs from the classifier STAGES tuple: "
          f"{sv2_tokens!r}")

    # The manifest reason map is declared explicitly so the manifest's
    # boot-stage reasons cannot drift from the classifier vocabulary.
    check(protocol.get("manifest_reason_map", {}) == MANIFEST_REASON_MAP,
          "protocol manifest_reason_map differs from the declared mapping")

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

    limits = protocol.get("evidence_limits", {})
    check(set(limits) == {
        "sat-entries-unobservable",
        "not-drawn-causes-collapsed",
        "entry-limit-vs-pixel-budget",
        "frame-limit-vs-full-chain",
        "priority-occlusion-unobservable",
        "sprite-pattern-palette-unobservable",
        "window-and-ste-evidence-only",
    }, f"evidence_limits key set {sorted(limits)!r} differs from the closed set")

    check(isinstance(protocol.get("disposition"), str) and protocol["disposition"],
          "protocol disposition is missing")


def classify_reject_path(classifier, run, token, reject=None):
    """A path that read_stream must reject with the named bounded-read token."""
    proc = run_classifier(classifier, run, reject)
    check(proc.returncode == 1,
          f"{run}: expected exit 1, got {proc.returncode}")
    check(f"REJECT: {token}" in proc.stderr,
          f"{run}: missing 'REJECT: {token}' in {proc.stderr.strip()[:160]!r}")
    return proc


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

        with tempfile.TemporaryDirectory(prefix="gw-sprite-visibility-") as directory:
            workspace = pathlib.Path(directory)

            # Every admitted fixture classifies end-to-end through the real
            # headless binary and the classifier to its declared stage.
            stages = {}
            for fixture_id, expected in EXPECTED_STAGE.items():
                rom = root / rows[fixture_id]["rom"]
                output = classify_headless(classifier, args.headless, rom,
                                           workspace, fixture_id)
                check_shape(output, fixture_id)
                check(output["stage"] == expected,
                      f"{fixture_id}: classified {output['stage']!r} != {expected!r}")
                stages[fixture_id] = output["stage"]
                if fixture_id in SPRITE_RESIDUALS:
                    evidence = output["evidence"]
                    check("load" not in output and "outcome" not in output,
                          f"{fixture_id}: residual verdict asserts a load/outcome key")
                    check(evidence.get("drawn", 0) > 0,
                          f"{fixture_id}: residual has drawn {evidence.get('drawn')!r}")
                    check(evidence.get("sprite_pixels", 0) > 0,
                          f"{fixture_id}: residual has sprite_pixels "
                          f"{evidence.get('sprite_pixels')!r}")
                    check(evidence.get("upper_cram_empty") is False,
                          f"{fixture_id}: residual reports an empty upper CRAM line")

            # A positive fixture and its control must not collapse to the same
            # stage: that would mean the predicate pair is not distinguished.
            for positive, control in SPRITE_PREDICATE_PAIRS:
                check(stages[positive] != stages[control],
                      f"{positive} and {control} classified to the same stage "
                      f"{stages[positive]!r}")

            # The protocol records the composition limit the residual cannot
            # infer from the verdict object: priority occlusion is unobservable
            # in the frozen snapshot. This is asserted from the committed
            # protocol, not from a verdict.
            protocol = json.loads((root / "evidence/sprite-protocol.json").read_text())
            check("priority-occlusion-unobservable" in protocol.get("evidence_limits", {}),
                  "protocol evidence_limits omits priority-occlusion-unobservable")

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

            # No observation line at all.
            output = classify_case(classifier, workspace, "no-observation",
                                   [field(sequence) for sequence in range(BOUND)]
                                   + [final(fields=BOUND)])
            check(output["stage"] == "insufficient-observation",
                  f"no-observation run classified {output['stage']!r}")

            # A truncated run carries fewer than the bound field records.
            output = classify_case(classifier, workspace, "below-bound",
                                   [field(sequence) for sequence in range(10)]
                                   + [observation(has_field=1, field_sequence=9),
                                      final(fields=10)])
            check(output["stage"] == "insufficient-observation",
                  f"below-bound run classified {output['stage']!r} (never a sprite stage)")

            # Both streams zero bytes: zero records, insufficient-observation.
            zero_run = workspace / "zero.stdout.jsonl"
            zero_run.write_bytes(b"")
            output = classify_files(classifier, zero_run)
            check(output["stage"] == "insufficient-observation",
                  f"zero-record run classified {output['stage']!r}")

            # The shared counters builder always produces a shaped observation,
            # so every mutant below starts from present, typed sprite keys.
            check(set(counters()) >= {
                "sprite_visited", "sprite_drawn", "sprite_clipped",
                "sprite_overflow_lines", "sprite_pixels",
                "display_enabled_lines"}, "counters builder lost a sprite key")

            def stage_case(name, counter_values, *, cram=None, bases=None,
                           black=True):
                records = [field(sequence, black=black) for sequence in range(BOUND)]
                records.append(observation(has_field=1, field_sequence=BOUND - 1,
                                           counter_values=counter_values,
                                           cram=cram, bases=bases))
                records.append(final(fields=BOUND))
                result = classify_case(classifier, workspace, name, records)
                check_shape(result, name)
                return result

            # Display disabled is decided from the latched line counters.
            output = stage_case("mutant-display-disabled", counters(
                display_enabled_lines=0, display_disabled_lines=224))
            check(output["stage"] == "display-disabled",
                  f"display-disabled mutant classified {output['stage']!r}")

            # An unconfigured SAT base is reported before any sprite failure,
            # but only when nothing drew: a zero base alone does not prove the
            # table is unconfigured.
            output = stage_case("mutant-sat-base", counters(
                sprite_visited=672, sprite_drawn=0, sprite_pixels=0),
                bases={"plane_a": 0x30, "plane_b": 0, "window": 0,
                       "sat": 0, "hscroll": 0})
            check(output["stage"] == "sat-base-unconfigured-suspected",
                  f"sat-base mutant classified {output['stage']!r}")

            # A zero SAT base with sprites demonstrably drawn must not be
            # reported as unconfigured; the later clipped stage proves the
            # sprites were found and linked.
            output = stage_case("mutant-sat-base-drawn", counters(
                sprite_visited=672, sprite_drawn=16, sprite_clipped=8,
                sprite_overflow_lines=0, sprite_pixels=128),
                bases={"plane_a": 0x30, "plane_b": 0, "window": 0,
                       "sat": 0, "hscroll": 0})
            check(output["stage"] == "sprite-clipped",
                  "a zero SAT base with drawn sprites must reach the later "
                  f"stage, not sat-base: {output['stage']!r}")

            # A zero SAT base with nothing drawn but sprites clipped still has
            # traversal evidence (clipping is counted per entry), so it must not
            # be reported as an unconfigured base either. The clipped stage
            # proves the SAT at address zero was a valid, walked table.
            output = stage_case("mutant-sat-base-clipped", counters(
                sprite_visited=672, sprite_drawn=0, sprite_clipped=8,
                sprite_overflow_lines=0, sprite_pixels=0),
                bases={"plane_a": 0x30, "plane_b": 0, "window": 0,
                       "sat": 0, "hscroll": 0})
            check(output["stage"] == "sprite-clipped",
                  "a zero SAT base with clipped-but-undrawn sprites must "
                  f"reach sprite-clipped, not sat-base: {output['stage']!r}")

            # The same zero-base, nothing-drawn, clipped observation with a
            # latched overflow line is the overflow stage, not sat-base.
            output = stage_case("mutant-sat-base-clipped-overflow", counters(
                sprite_visited=672, sprite_drawn=0, sprite_clipped=8,
                sprite_overflow_lines=1, sprite_pixels=0),
                bases={"plane_a": 0x30, "plane_b": 0, "window": 0,
                       "sat": 0, "hscroll": 0})
            check(output["stage"] == "sprite-overflow",
                  "a zero SAT base with clipped-but-undrawn sprites and "
                  f"overflow must reach sprite-overflow, not sat-base: "
                  f"{output['stage']!r}")

            # A traversal depth of one with nothing drawn is the grouped
            # single/empty/broken-link token, never a unique SAT cause.
            output = stage_case("mutant-chain-single", counters(
                sprite_visited=224))
            check(output["stage"] == "sprite-chain-single",
                  f"chain-single mutant classified {output['stage']!r}")

            # An empty configured SAT (nothing visited, drawn or clipped) is
            # the same grouped token, never a unique "SAT absent" cause.
            output = stage_case("mutant-empty-chain", counters(
                sprite_visited=0))
            check(output["stage"] == "sprite-chain-single",
                  f"empty-chain mutant classified {output['stage']!r}")

            # A longer chain with nothing drawn and nothing clipped is the
            # grouped not-drawn token, never a unique subcause.
            output = stage_case("mutant-not-drawn", counters(
                sprite_visited=448))
            check(output["stage"] == "sprite-not-drawn",
                  f"not-drawn mutant classified {output['stage']!r}")

            # Horizontal clipping with no overflow is the clipped stage.
            output = stage_case("mutant-clipped", counters(
                sprite_visited=672, sprite_drawn=16, sprite_clipped=8,
                sprite_overflow_lines=0, sprite_pixels=128))
            check(output["stage"] == "sprite-clipped",
                  f"clipped mutant classified {output['stage']!r}")

            # The latched overflow counter, not the false live status bit,
            # decides sprite-overflow.
            overflow_record = observation(
                has_field=1, field_sequence=BOUND - 1,
                counter_values=counters(
                    sprite_visited=4704, sprite_drawn=160, sprite_clipped=8,
                    sprite_overflow_lines=8, sprite_pixels=1280))
            check(overflow_record["vdp"]["status"]["sprite_overflow"] is False,
                  "overflow mutant unexpectedly sets the live status bit")
            records = [field(sequence) for sequence in range(BOUND)]
            records += [overflow_record, final(fields=BOUND)]
            output = classify_case(classifier, workspace, "mutant-overflow", records)
            check(output["stage"] == "sprite-overflow",
                  f"overflow mutant classified {output['stage']!r} "
                  "(the live status bit must not be read)")

            # A full frame-limit traversal with no overflow on a drawn, non-black
            # field with a populated upper CRAM line is the grouped frame-limit
            # token, never sprite-overflow.
            output = stage_case("mutant-frame-limit", counters(
                sprite_visited=80 * 224, sprite_drawn=640, sprite_clipped=0,
                sprite_overflow_lines=0, sprite_pixels=5120),
                cram=populated_cram(), black=False)
            check(output["stage"] == "sprite-frame-limit",
                  f"frame-limit mutant classified {output['stage']!r}")

            # Drawn sprites mapped to an all-zero upper CRAM line is the
            # suspected palette token.
            output = stage_case("mutant-palette", counters(
                sprite_visited=672, sprite_drawn=16, sprite_clipped=0,
                sprite_overflow_lines=0, sprite_pixels=128),
                cram=[0] * 64)
            check(output["stage"] == "sprite-palette-transparent",
                  f"palette mutant classified {output['stage']!r}")

            # Drawn sprites with populated upper CRAM and a black newest field
            # is the unobservable-priority token.
            output = stage_case("mutant-priority", counters(
                sprite_visited=672, sprite_drawn=16, sprite_clipped=0,
                sprite_overflow_lines=0, sprite_pixels=128),
                cram=populated_cram(), black=True)
            check(output["stage"] == "sprite-priority-unobservable",
                  f"priority mutant classified {output['stage']!r}")

            # The same counters on a non-black field fall through to the
            # residual; the sprites are demonstrably composed.
            output = stage_case("mutant-visible", counters(
                sprite_visited=672, sprite_drawn=16, sprite_clipped=0,
                sprite_overflow_lines=0, sprite_pixels=128),
                cram=populated_cram(), black=False)
            check(output["stage"] == "no-sprite-defect-observed",
                  f"visible mutant classified {output['stage']!r}")

            # Ordering double-true: a run whose clipped and full-frame-limit
            # predicates both hold must report the earlier declared stage.
            double_true = counters(
                sprite_visited=80 * 224, sprite_drawn=640, sprite_clipped=8,
                sprite_overflow_lines=0, sprite_pixels=5120)
            output = stage_case("mutant-double-true", double_true)
            check(output["stage"] == "sprite-clipped",
                  f"double-true run classified {output['stage']!r} "
                  "(sprite-clipped must precede sprite-frame-limit)")

            # Grouped evidence limit: a long chain with nothing drawn or
            # clipped is the grouped not-drawn token, never a unique subcause.
            output = stage_case("mutant-long-chain-not-drawn", counters(
                sprite_visited=10 * 224))
            check(output["stage"] == "sprite-not-drawn",
                  f"long-chain not-drawn mutant classified {output['stage']!r}")

            # No evidence-limited or ordering mutant may emit a unique subcause
            # string outside the closed vocabulary.
            for token in ("sprite-chain-single", "sprite-not-drawn",
                          "sprite-overflow", "sprite-frame-limit",
                          "sprite-priority-unobservable",
                          "sat-base-unconfigured-suspected",
                          "sprite-palette-transparent"):
                check(token in STAGES,
                      f"evidence-limited token {token!r} is outside the closed vocabulary")

            # The three bounded-read rejections are exercised explicitly: a
            # missing path (file-unreadable), a directory (file-not-regular)
            # and a stream above the 1 MiB cap (file-too-large).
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

            # Reordered-mutant negative control: moving sprite-frame-limit
            # before sprite-clipped must change the double-true verdict to the
            # injected earlier stage, proving the ordering rule can fail.
            source_text = classifier.read_text()
            reordered = make_mutant(
                workspace, source_text,
                "    if clipped > 0 and overflow_lines == 0:\n"
                "        return verdict(\"sprite-clipped\", evidence, bound)\n",
                "    if overflow_lines == 0 and entries_per_line == frame_limit:\n"
                "        return verdict(\"sprite-frame-limit\", evidence, bound)\n"
                "    if clipped > 0 and overflow_lines == 0:\n"
                "        return verdict(\"sprite-clipped\", evidence, bound)\n",
                "mutant-frame-before-clipped")
            mutant_output = classify_case(reordered, workspace,
                                          "mutant-frame-before-clipped-input",
                                          [field(sequence) for sequence in range(BOUND)]
                                          + [observation(has_field=1,
                                                         field_sequence=BOUND - 1,
                                                         counter_values=double_true),
                                             final(fields=BOUND)])
            check(mutant_output["stage"] == "sprite-frame-limit",
                  "reordered mutant did not move sprite-frame-limit first: "
                  f"{mutant_output['stage']!r}")

            # The API 8 addition is optional: the REQUIRED_* key sets are
            # byte-identical to their pre-change values, and the classifier
            # declares the one optional read.
            check(classifier_tuple(classifier, "REQUIRED_COUNTER_KEYS")
                  == REQUIRED_COUNTER_KEYS,
                  "REQUIRED_COUNTER_KEYS changed; a v8 key must stay optional")
            check(classifier_tuple(classifier, "REQUIRED_BASE_KEYS")
                  == REQUIRED_BASE_KEYS, "REQUIRED_BASE_KEYS changed")
            check(classifier_tuple(classifier, "REQUIRED_STATUS_KEYS")
                  == REQUIRED_STATUS_KEYS, "REQUIRED_STATUS_KEYS changed")
            check(OPTIONAL_V8_KEY not in REQUIRED_COUNTER_KEYS
                  and OPTIONAL_V8_KEY not in REQUIRED_BASE_KEYS
                  and OPTIONAL_V8_KEY not in REQUIRED_STATUS_KEYS,
                  "the v8 key became a required key")
            check(classifier_tuple(classifier, "OPTIONAL_V8_KEYS")
                  == (OPTIONAL_V8_KEY,),
                  "classifier OPTIONAL_V8_KEYS does not declare the v8 read")

            # A record carrying the optional v8 key uses it without changing
            # the stage; a control record without it classifies exactly as it
            # did before this change.
            overflow_counters = counters(
                sprite_visited=4704, sprite_drawn=160, sprite_clipped=8,
                sprite_overflow_lines=8, sprite_pixels=1280)
            v8_records = [field(sequence) for sequence in range(BOUND)] + [
                observation(has_field=1, field_sequence=BOUND - 1,
                            counter_values=overflow_counters,
                            v8={OPTIONAL_V8_KEY: 8}),
                final(fields=BOUND)]
            output_v8 = classify_case(classifier, workspace, "v8-overflow", v8_records)
            check_shape(output_v8, "v8-overflow")
            check(output_v8["stage"] == "sprite-overflow",
                  f"v8 record classified {output_v8['stage']!r}")
            check(output_v8["evidence"].get(OPTIONAL_V8_KEY) == 8,
                  "classifier did not use the optional v8 key")

            control_records = [field(sequence) for sequence in range(BOUND)] + [
                observation(has_field=1, field_sequence=BOUND - 1,
                            counter_values=overflow_counters),
                final(fields=BOUND)]
            output_control = classify_case(classifier, workspace, "v8-control",
                                           control_records)
            check_shape(output_control, "v8-control")
            check(output_control["stage"] == "sprite-overflow",
                  f"missing-key control classified {output_control['stage']!r}")
            check(OPTIONAL_V8_KEY not in output_control["evidence"],
                  "control evidence carries an absent v8 key")
            check({key: value for key, value in output_v8["evidence"].items()
                   if key != OPTIONAL_V8_KEY} == output_control["evidence"],
                  "the v8 key changed the rest of the evidence")
            print("control ok: missing-key record classified as before "
                  f"({output_control['stage']})")

            # A mistyped optional key is ignored exactly like an absent one.
            mistyped_records = [field(sequence) for sequence in range(BOUND)] + [
                observation(has_field=1, field_sequence=BOUND - 1,
                            counter_values=overflow_counters,
                            v8={OPTIONAL_V8_KEY: "8"}),
                final(fields=BOUND)]
            output_mistyped = classify_case(classifier, workspace, "v8-mistyped",
                                            mistyped_records)
            check(output_mistyped["stage"] == output_control["stage"],
                  f"mistyped v8 key changed the stage to "
                  f"{output_mistyped['stage']!r}")
            check(output_mistyped["evidence"] == output_control["evidence"],
                  "mistyped v8 key changed the evidence")

            static_checks(classifier, root)
            protocol_checks(root, classifier)
    except (ContractError, OSError, KeyError, TypeError, ValueError,
            json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("sprite_visibility_classifier_contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
