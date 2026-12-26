#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Agreement contract for the rejection taxonomy (plan GW-15-05).

The taxonomy in evidence/rejection-taxonomy.json is a static map from every
typed ``GW_LOAD_REASON_*`` value to exactly one class and one stage, with a
recorded disposition for every non-``none`` reason. This contract proves the
closed shape and the policy-document agreement, then (in later tasks) the
agreement with the core enum, both host presentations, the advisory classifier,
the C API coverage and the authored negatives.

Run isolated with ``-I``. Prints one pass line on success; returns 1 with a
clear message on the first failure. The standard library only.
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

sys.dont_write_bytecode = True

REASONS = (
    "none",
    "input-too-small",
    "input-too-large",
    "odd-size",
    "invalid-reset-vector",
    "invalid-stack-vector",
    "mapper-size-unsupported",
    "mapper-policy-unsupported",
    "region-profile-unsupported",
    "reset-policy-unsupported",
    "memory",
    "image-truncated",
    "image-ambiguous",
    "image-encoding-unsupported",
    "image-decoded-size-unsupported",
    "image-split-unsupported",
    "image-save-ram-unsupported",
    "image-type-unsupported",
    "image-header-inconsistent",
)
CLASSES = ("size", "header", "region", "mapper", "config", "infrastructure")
REQUIRED_CLASSES = ("size", "header", "region", "mapper")
STAGES = ("none", "config", "cartridge", "image")
# The image-stage evaluation order recorded in the taxonomy. The C controls in
# tests/api/image_contract.c prove the classifier and header matrix evaluate the
# same order; this tuple keeps the machine-readable table and RT-9 from drifting
# from it.
IMAGE_PRECEDENCE = (
    "image-ambiguous",
    "image-split-unsupported",
    "image-truncated",
    "image-save-ram-unsupported",
    "image-type-unsupported",
    "image-header-inconsistent",
    "image-encoding-unsupported",
    "image-decoded-size-unsupported",
)
EXPECTED = {
    "none": (None, "none"),
    "input-too-small": ("size", "cartridge"),
    "input-too-large": ("size", "cartridge"),
    "odd-size": ("size", "cartridge"),
    "invalid-reset-vector": ("header", "cartridge"),
    "invalid-stack-vector": ("header", "cartridge"),
    "mapper-size-unsupported": ("mapper", "cartridge"),
    "mapper-policy-unsupported": ("mapper", "config"),
    "region-profile-unsupported": ("region", "config", ("cartridge",)),
    "reset-policy-unsupported": ("config", "config"),
    "memory": ("infrastructure", "cartridge"),
    "image-truncated": ("header", "image"),
    "image-ambiguous": ("header", "image"),
    "image-encoding-unsupported": ("header", "image"),
    "image-decoded-size-unsupported": ("size", "image"),
    "image-split-unsupported": ("header", "image"),
    "image-save-ram-unsupported": ("header", "image"),
    "image-type-unsupported": ("header", "image"),
    "image-header-inconsistent": ("header", "image"),
}
DISPOSITION = "typed-rejection-recorded-no-shared-defect-demonstrated"
DISPOSITION_MAX = 64
RT_CLAUSES = tuple(f"RT-{number}" for number in range(1, 11))
NP_CLAUSES = ("NP-1", "NP-2", "NP-3", "NP-4")
# Clause IDs are permanent and superseded, never edited. The new NP-5 and RT-7
# carry the pinned supersession terms inside their bodies, so a heading with no
# body -- or a body that drops a term -- fails rather than passing on the heading
# alone. A whole-file substring check is explicitly insufficient here.
SUPERSESSION_TERMS = {
    "RT-7": ("region-profile-unsupported", "cartridge", "0x1f0", "supersede"),
    "NP-5": ("0x1f0", "reject-only", "NP-3", "supersede"),
    "RT-9": ("image-split-unsupported", "0x02", "0x07", "odd-first"),
    "RT-10": ("MDX", "0x104", "0x40", "even", "supersede"),
}
# RT-9 carries the image evaluation-order list; RT-8 keeps its Phase 37 history.
IMAGE_ORDER_CLAUSE = "RT-9"
ADAPTER_VISIBLE = (
    "input-too-small",
    "input-too-large",
    "odd-size",
    "invalid-stack-vector",
    "invalid-reset-vector",
    "mapper-size-unsupported",
    "region-profile-unsupported",
)
# Host-only presentation outcomes the adapter may emit outside the core
# taxonomy. Every literal pair in adapter.c must be one of these, and each must
# be documented in docs/libretro.md.
HOST_ONLY_PAIRS = frozenset({
    ("none", "no-content"),
    ("host", "init-failed"),
    ("host", "save-identity-unavailable"),
    ("host", "create-failed"),
    ("host", "state-size-unavailable"),
    ("host", "timing-unavailable"),
})
HEADLESS_FIELDS = 1

HEADER_ENUM_RE = re.compile(r"(GW_LOAD_REASON_[A-Z_]+)\s*=\s*(\d+)")
CASE_RETURN_RE = re.compile(
    r'case\s+(GW_LOAD_REASON_[A-Z_]+)\s*:\s*return\s+"([a-z0-9-]+)"\s*;')
CASE_STAGE_RETURN_RE = re.compile(
    r'case\s+(GW_LOAD_STAGE_[A-Z_]+)\s*:\s*return\s+"([a-z0-9-]+)"\s*;')
STAGE_MAPPING = {
    "GW_LOAD_STAGE_NONE": "none",
    "GW_LOAD_STAGE_CONFIG": "config",
    "GW_LOAD_STAGE_CARTRIDGE": "cartridge",
    "GW_LOAD_STAGE_IMAGE": "image",
}
ADAPTER_LITERAL_RE = re.compile(
    r'log_load_rejection\(\s*"([a-z-]+)"\s*,\s*"([a-z-]+)"')
# The adapter's save-state refusal form. A literal first argument is a host-only
# or core state reason; the dynamic state_reason_name() call does not match.
STATE_REJECTION_LITERAL_RE = re.compile(
    r'log_state_rejection\(\s*"([a-z0-9-]+)"')
# state_reason_name() may be written as explicit switch arms or, once driven by
# one roster, as (enum, "name") entries. Accept either form so the contract is
# independent of that implementation detail.
STATE_CASE_RETURN_RE = re.compile(
    r'case\s+(GW_STATE_REASON_[A-Z_]+)\s*:\s*return\s+"([a-z0-9-]+)"\s*;')
STATE_ROSTER_RE = re.compile(
    r'X\(\s*(GW_STATE_REASON_[A-Z_]+)\s*,\s*"([a-z0-9-]+)"\s*\)')
STATE_ENUM_RE = re.compile(r"(GW_STATE_REASON_[A-Z_]+)\s*=\s*\d+")
# Host-only state-refusal literals outside the core GW_STATE_REASON_* taxonomy.
# Every literal emitted by log_state_rejection() must be a core state reason or
# one of these, and each must be documented in docs/libretro.md.
STATE_HOST_ONLY = frozenset({"no-content", "save-mirror-unavailable"})

UNSAFE_PATTERNS = (
    (re.compile(r"(?:^|[\s(])(?:/(?:Users|home|root|var|tmp|etc|opt|usr))/"),
     "absolute or home path"),
    (re.compile(r"~[\\/]"), "home path"),
    (re.compile(r"\b[A-Za-z]:[\\/]"), "Windows drive path"),
    (re.compile(r"\\"), "backslash"),
)
DIGEST_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
IMAGE_RE = re.compile(r"\.(?:png|jpe?g)\b", re.I)
SECRET_RE = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16}"
    r"|-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"
    r"|(?i:api[_-]?key|password|secret|token)\s*[=:]\s*[\"'][A-Za-z0-9/+_=.-]{16,}[\"']"
)
CONDITIONAL_RE = re.compile(
    r"(?i)\b(?:if|when|unless)\b[^\n]{0,80}?"
    r"\b(?:digest|title|sha-?256|serial|rom hash|rom identity|header-derived identity)\b")
FENCE_RE = re.compile(r"```.*?```", re.S)


class ContractError(AssertionError):
    """A violation of the rejection-taxonomy contract."""


def check(condition, name):
    if not condition:
        raise ContractError(name)


def reason_key(macro):
    prefix = "GW_LOAD_REASON_"
    return macro[len(prefix):].lower().replace("_", "-")


def read_header_enum(root):
    text = (root / "include/genewhip/genewhip.h").read_text(encoding="utf-8")
    pairs = HEADER_ENUM_RE.findall(text)
    check(len(pairs) == len(REASONS),
          f"header enum has {len(pairs)} reasons, expected {len(REASONS)}")
    check(sorted(int(value) for _, value in pairs) == list(range(len(REASONS))),
          "header enum values are not the contiguous range 0..18")
    return {reason_key(name): int(value) for name, value in pairs}


def parse_switch(root, relative, label):
    text = (root / relative).read_text(encoding="utf-8")
    pairs = CASE_RETURN_RE.findall(text)
    check(len(pairs) == len(REASONS),
          f"{label}: {len(pairs)} explicit case arms, expected {len(REASONS)}")
    mapping = {}
    for macro, returned in pairs:
        check(macro not in mapping, f"{label}: duplicate case arm {macro}")
        mapping[macro] = returned
    check("unknown" not in mapping.values(),
          f"{label}: the default fallback was compared as a typed arm")
    return mapping


def parse_stage_switch(root, relative, label):
    text = (root / relative).read_text(encoding="utf-8")
    pairs = CASE_STAGE_RETURN_RE.findall(text)
    check(len(pairs) == len(STAGE_MAPPING),
          f"{label}: {len(pairs)} explicit stage case arms, expected "
          f"{len(STAGE_MAPPING)}")
    mapping = {}
    for macro, returned in pairs:
        check(macro not in mapping, f"{label}: duplicate stage case arm {macro}")
        mapping[macro] = returned
    check(mapping == STAGE_MAPPING,
          f"{label}: stage mapping {mapping!r} != {STAGE_MAPPING!r}")
    return mapping


def parse_classifier(root):
    path = root / "scripts/evidence/header_classify.py"
    check(path.is_file(), "scripts/evidence/header_classify.py is missing")
    tree = ast.parse(path.read_text(encoding="utf-8"))
    constants = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if isinstance(target, ast.Name) and target.id in ("ADVISORY_CLASS_MAP", "LABELS"):
            constants[target.id] = ast.literal_eval(node.value)
    check("ADVISORY_CLASS_MAP" in constants, "classifier has no ADVISORY_CLASS_MAP")
    check("LABELS" in constants, "classifier has no LABELS vocabulary")
    return constants["ADVISORY_CLASS_MAP"], tuple(constants["LABELS"])


def load_result_source(root):
    path = root / "tests/api/load_result_contract.c"
    check(path.is_file(), "tests/api/load_result_contract.c is missing")
    return path.read_text(encoding="utf-8")


def adapter_matrix_source(root):
    text = (root / "tests/libretro/host.c").read_text(encoding="utf-8")
    start = text.find("static void run_log_rejection")
    end = text.find("static void run_input_probe")
    check(start != -1 and end > start, "the adapter log-rejection matrix was not found")
    return text[start:end]


def read_manifest(root):
    manifest = json.loads((root / "fixtures/manifest.json").read_text(encoding="utf-8"))
    return {row.get("id"): row for row in manifest.get("fixtures", [])}


def check_authored_controls(rows):
    unsupported = rows.get("genewhip-triage-unsupported-mode-v1", {}).get("expect")
    check(unsupported == {"outcome": "unsupported", "reason": "vdp-mode-unsupported",
                          "stage": "boot"},
          f"unsupported-mode expect is {unsupported!r}")
    for fixture_id, reason in (
            ("genewhip-triage-display-disabled-v1", "display-disabled"),
            ("genewhip-triage-cram-black-v1", "cram-black")):
        expect = rows.get(fixture_id, {}).get("expect")
        check(expect == {"outcome": "fail", "reason": reason, "stage": "boot"},
              f"{fixture_id} expect is {expect!r}")
    control = rows.get("genewhip-triage-control-v1", {}).get("expect")
    check(control == {"outcome": "pass", "reason": "visible-progression", "stage": "boot"},
          f"triage-control expect is {control!r}")


def reject_load(headless, image):
    proc = subprocess.run(
        [str(headless), str(image), "--fields", str(HEADLESS_FIELDS)],
        capture_output=True, text=True, timeout=60, check=False)
    check(proc.returncode == 1,
          f"{image.name}: headless exit {proc.returncode}, expected 1: "
          f"{proc.stderr.strip()[:120]}")
    reject = next((line for line in proc.stderr.splitlines()
                   if line.startswith("REJECT: ")), None)
    check(reject is not None, f"{image.name}: no REJECT line on stderr")
    try:
        record = json.loads(reject[len("REJECT: "):])
    except json.JSONDecodeError as error:
        raise ContractError(f"{image.name}: REJECT payload is not JSON: {error}") from error
    load = record.get("load")
    check(isinstance(load, dict), f"{image.name}: rejection has no load object")
    return load


def check_authored_negatives(headless):
    with tempfile.TemporaryDirectory(prefix="gw-rejection-taxonomy-") as temporary:
        base = pathlib.Path(temporary)
        tiny = base / "tiny.bin"
        tiny.write_bytes(b"\x00\x00\x00\x00")
        load = reject_load(headless, tiny)
        check(load.get("stage") == "cartridge" and load.get("reason") == "input-too-small"
              and load.get("observed_size") == 4,
              f"tiny input produced {load!r}, expected cartridge/input-too-small/4")

        zero_vector = base / "zero-vector.bin"
        zero_vector.write_bytes(bytes(1024))
        load = reject_load(headless, zero_vector)
        check(load.get("stage") == "cartridge"
              and load.get("reason") == "invalid-stack-vector"
              and load.get("observed_size") == 1024,
              f"zero-vector input produced {load!r}, "
              "expected cartridge/invalid-stack-vector/1024")


def check_no_private_titles(root, texts):
    index_path = root / ".planning/playtest/2026-12-10-rebaseline-index.json"
    if not index_path.is_file():
        print("SKIP: .planning/playtest/2026-12-10-rebaseline-index.json is "
              "absent; private-title checks skipped", file=sys.stderr)
        return
    index = json.loads(index_path.read_text(encoding="utf-8"))
    for case in index.get("cases", []):
        title = case.get("private_title", "")
        stem = title.split(" (", 1)[0].strip()
        for candidate in (title, stem, case.get("rom_filename", "")):
            if not candidate:
                continue
            lowered = candidate.lower()
            for name, text in texts.items():
                check(lowered not in text.lower(),
                      f"{name}: contains a private commercial title or filename")


def check_sprite_ledger(name, text):
    """The private sprite ledger records case-035 honestly and states non-claims.

    One line must carry the case id, the unknown outcome and the
    private-rom-not-available reason together; the explicit non-claim text keeps
    the record from passing on the unsafe-literal scan alone.
    """
    row = next((line for line in text.splitlines()
                if "case-035" in line and "unknown" in line
                and "private-rom-not-available" in line), None)
    check(row is not None,
          f"{name}: no single line records case-035 with unknown and "
          "private-rom-not-available")
    for phrase in ("does not fix", "does not classify", "does not change"):
        check(phrase in text, f"{name}: omits the non-claim text {phrase!r}")



def check_progression_ledger(name, text):
    """The private progression ledger records case-036 and case-038 honestly.

    One line per case must carry the case id, the unknown outcome and the
    private-rom-not-available reason together; the explicit non-claim text keeps
    the record from passing on the unsafe-literal scan alone.
    """
    for case_id in ("case-036", "case-038"):
        row = next((line for line in text.splitlines()
                    if case_id in line and "unknown" in line
                    and "private-rom-not-available" in line), None)
        check(row is not None,
              f"{name}: no single line records {case_id} with unknown and "
              "private-rom-not-available")
    for phrase in ("does not fix", "does not classify", "does not change"):
        check(phrase in text, f"{name}: omits the non-claim text {phrase!r}")


def check_region_ledger(name, text):
    """The private region ledger records case-037 honestly and states non-claims.

    One line must carry the case id, the unknown outcome and the
    private-rom-not-available reason together; the explicit non-claim text keeps
    the record from passing on the unsafe-literal scan alone.
    """
    row = next((line for line in text.splitlines()
                if "case-037" in line and "unknown" in line
                and "private-rom-not-available" in line), None)
    check(row is not None,
          f"{name}: no single line records case-037 with unknown and "
          "private-rom-not-available")
    for phrase in ("does not fix", "does not classify", "does not change"):
        check(phrase in text, f"{name}: omits the non-claim text {phrase!r}")


def check_cmake_registration(root):
    text = (root / "CMakeLists.txt").read_text(encoding="utf-8")
    start = text.find("add_test(NAME rejection_taxonomy_contract")
    check(start != -1, "rejection_taxonomy_contract is not registered")
    block = text[start:start + 500]
    check("--headless $<TARGET_FILE:gw_headless>" in block,
          "rejection_taxonomy_contract does not receive the built headless path")
    check("--root ${CMAKE_CURRENT_SOURCE_DIR}" in block,
          "rejection_taxonomy_contract does not receive the repository root")
    label_start = text.find("set_tests_properties(rejection_taxonomy_contract")
    check(label_start != -1, "rejection_taxonomy_contract has no test properties")
    label_block = text[label_start:label_start + 300]
    check("LABELS triage-contract" in label_block,
          "rejection_taxonomy_contract is not labelled triage-contract")


def check_base03_record(root):
    path = (root / ".planning/phases/GW-15-re-baseline-boot-policy-and-content-load-triage"
            / "15-BASE-03-INTERPRETATION.md")
    if not path.is_file():
        print("SKIP: .planning/phases/GW-15-re-baseline-boot-policy-and-content-load-triage/"
              "15-BASE-03-INTERPRETATION.md is absent; BASE-03 record checks skipped",
              file=sys.stderr)
        return
    text = path.read_text(encoding="utf-8")
    for token in ("BASE-03", "private-rom-not-available", "gw_classify_config",
                  "gw_create", "adapter", "headless", "unknown", "not load outcomes"):
        check(token in text, f"BASE-03 record is missing {token!r}")
    check(not DIGEST_RE.search(text), "BASE-03 record contains a digest literal")
    for fabricated in ("reproduced", "resolved", "changed-cause", "not-reproduced"):
        check(fabricated not in text,
              f"BASE-03 record claims a fabricated disposition {fabricated!r}")


def check_public_text(name, text, fenced_continuations=False):
    for pattern, label in UNSAFE_PATTERNS:
        if label == "backslash" and fenced_continuations:
            # The compatibility note's existing shell examples use a trailing
            # backslash as a line continuation; prose outside a fence is still
            # scanned. This narrows one pre-existing shell convention only.
            check(not pattern.search(FENCE_RE.sub("", text)),
                  f"{name}: contains a {label} outside a code fence")
        else:
            check(not pattern.search(text), f"{name}: contains a {label}")
    check(not DIGEST_RE.search(text), f"{name}: contains a digest literal")
    check(not IMAGE_RE.search(text), f"{name}: contains an image reference")
    check(not SECRET_RE.search(text), f"{name}: contains an obvious secret pattern")
    check(not CONDITIONAL_RE.search(text),
          f"{name}: contains a title-conditional or digest-conditional phrase")


def load_taxonomy(root):
    path = root / "evidence/rejection-taxonomy.json"
    check(path.is_file(), "evidence/rejection-taxonomy.json is missing")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ContractError(f"taxonomy is not JSON: {error}") from error


def check_taxonomy(data, header_keys):
    check(data.get("schema") == "genewhip-rejection-taxonomy-v1",
          "taxonomy schema is not genewhip-rejection-taxonomy-v1")
    reasons = data.get("reasons")
    check(isinstance(reasons, dict), "taxonomy has no reasons object")
    check(set(reasons) == set(REASONS),
          f"taxonomy reasons {sorted(set(reasons) ^ set(REASONS))} differ from the expected set")
    check(set(reasons) == set(header_keys),
          "taxonomy key set differs from the core header enum")
    check("no-content" not in reasons,
          "the host-only no-content literal is in the taxonomy")
    check(tuple(data.get("classes", ())) == CLASSES,
          "taxonomy classes are not the six-class tuple")
    check(set(REQUIRED_CLASSES) <= set(data.get("classes", ())),
          "a required class is missing from the taxonomy")
    check(set(data.get("stages", ())) == set(STAGES),
          "taxonomy stages are not none/config/cartridge/image")
    image_precedence = data.get("image_precedence")
    check(isinstance(image_precedence, list),
          "taxonomy has no image_precedence list")
    check(tuple(image_precedence) == IMAGE_PRECEDENCE,
          f"image precedence {image_precedence!r} != {list(IMAGE_PRECEDENCE)!r}")
    for reason in REASONS:
        entry = reasons[reason]
        expected = EXPECTED[reason]
        expected_class, expected_stage = expected[0], expected[1]
        extra = expected[2:]
        stages = (entry.get("stage"), *(entry.get("additional_stages") or ()))
        check(entry.get("class") == expected_class,
              f"{reason}: class {entry.get('class')!r} != {expected_class!r}")
        check(entry.get("stage") == expected_stage,
              f"{reason}: stage {entry.get('stage')!r} != {expected_stage!r}")
        check(all(stage in STAGES for stage in stages),
              f"{reason}: stage outside the three-stage set")
        if expected_class is not None:
            check(expected_class in CLASSES, f"{reason}: class is outside the six-class set")
        if extra:
            check(entry.get("additional_stages") == list(extra[0]),
                  f"{reason}: additional_stages {entry.get('additional_stages')!r} "
                  f"!= {list(extra[0])!r}")
        else:
            check("additional_stages" not in entry,
                  f"{reason}: carries additional_stages without an expected one")

    dispositions = data.get("dispositions")
    check(isinstance(dispositions, dict), "taxonomy has no dispositions object")
    check(set(dispositions) == set(REASONS) - {"none"},
          "dispositions do not cover exactly the non-none reasons")
    for reason in REASONS[1:]:
        disposition = dispositions.get(reason)
        check(isinstance(disposition, str) and disposition,
              f"{reason}: missing disposition")
        check(len(disposition) <= DISPOSITION_MAX,
              f"{reason}: disposition exceeds the bounded length")
        check(re.fullmatch(r"[a-z0-9-]+", disposition) is not None,
              f"{reason}: disposition is not a bounded slug")
        check(disposition == DISPOSITION,
              f"{reason}: disposition {disposition!r} is not the recorded outcome")
    check("shared-fix" not in json.dumps(data),
          "the taxonomy claims a shared fix without a demonstrated defect")

    classifier = data.get("agreement", {}).get("classifier")
    check(classifier == "scripts/evidence/header_classify.py",
          "taxonomy agreement does not cite the classifier")
    check(data.get("agreement", {}).get("cited_table_required") is True,
          "taxonomy does not require a cited table for classifier rejection labels")


def check_adapter_pairs(root, data):
    text = (root / "src/libretro/adapter.c").read_text(encoding="utf-8")
    emitted = set(ADAPTER_LITERAL_RE.findall(text))
    core_pairs = {(stage, reason)
                  for reason, entry in data["reasons"].items()
                  for stage in (entry["stage"],
                                *(entry.get("additional_stages") or ()))}
    for pair in emitted:
        check(pair in core_pairs or pair in HOST_ONLY_PAIRS,
              f"adapter emits undocumented stage/reason pair {pair}")
    check(emitted == HOST_ONLY_PAIRS,
          f"adapter literal stage/reason pairs {sorted(emitted)} differ from "
          "the documented host-only pairs")

    libretro = (root / "docs/libretro.md").read_text(encoding="utf-8")
    for stage, reason in sorted(HOST_ONLY_PAIRS):
        check(f"stage={stage} reason={reason}" in libretro,
              f"docs/libretro.md does not document stage={stage} reason={reason}")
    check("host-only" in libretro,
          "docs/libretro.md does not label the host-only stage/reason literals")


def check_state_rejection_reasons(root):
    """Cover the save-state refusal form the same way the load form is covered.

    Every state_reason_name arm must mirror the core GW_STATE_REASON_* enum, and
    every literal passed to log_state_rejection() must be a core state reason or
    an explicitly documented host-only literal. This closes the gap that let the
    state-refusal literals escape the "every literal pair" check.
    """
    adapter = (root / "src/libretro/adapter.c").read_text(encoding="utf-8")
    header = (root / "include/genewhip/genewhip.h").read_text(encoding="utf-8")
    enum_names = STATE_ENUM_RE.findall(header)
    check(len(enum_names) == len(set(enum_names)),
          "duplicate GW_STATE_REASON_* enum value")
    expected = {name: name[len("GW_STATE_REASON_"):].lower().replace("_", "-")
                for name in enum_names}
    mapping = {}
    for macro, returned in STATE_ROSTER_RE.findall(adapter) + \
            STATE_CASE_RETURN_RE.findall(adapter):
        check(macro not in mapping, f"duplicate state reason arm {macro}")
        mapping[macro] = returned
    check(mapping == expected,
          f"adapter state reason mapping {mapping!r} differs from the core enum "
          f"{expected!r}")
    core_names = set(expected.values())
    literals = set(STATE_REJECTION_LITERAL_RE.findall(adapter))
    for literal in sorted(literals):
        check(literal in core_names or literal in STATE_HOST_ONLY,
              f"adapter emits undocumented state reason {literal!r}")
    host_literals = literals - core_names
    check(host_literals == STATE_HOST_ONLY,
          f"adapter host-only state reasons {sorted(host_literals)} differ from "
          f"the documented set {sorted(STATE_HOST_ONLY)}")
    libretro = (root / "docs/libretro.md").read_text(encoding="utf-8")
    for reason in sorted(STATE_HOST_ONLY):
        check(f"reason={reason}" in libretro,
              f"docs/libretro.md does not document state reason={reason}")
    check("host-only" in libretro,
          "docs/libretro.md does not label the host-only state reasons")


def check_python38_compatibility(root):
    # CMakeLists.txt declares Python 3.8, so this contract must not call str
    # methods added in 3.9. Build the probe strings dynamically so this guard
    # does not match itself.
    text = (root / "tests/evidence/rejection_taxonomy_contract.py").read_text(
        encoding="utf-8")
    for method in ("removeprefix", "removesuffix"):
        check(f".{method}(" not in text,
              f"rejection_taxonomy_contract uses Python 3.9+ str.{method}")


def clause_body(text, clause):
    """Return the body of a ``### {clause}`` section, or None when absent.

    The captured span runs from the heading to the next level-three heading (or
    end of document), so a pinned term must appear inside this clause rather than
    anywhere in the file.
    """
    match = re.search(
        rf"^### {re.escape(clause)}\b(.*?)(?=^### |\Z)", text, re.M | re.S)
    return match.group(1) if match else None


def check_policy_document(root, data):
    path = root / "docs/policy/rejection-taxonomy.md"
    check(path.is_file(), "docs/policy/rejection-taxonomy.md is missing")
    text = path.read_text(encoding="utf-8")
    for clause in RT_CLAUSES:
        check(re.search(rf"^### {re.escape(clause)}\b", text, re.M) is not None,
              f"policy document is missing clause {clause}")
    for clause in NP_CLAUSES:
        check(clause in text, f"policy document does not cite {clause}")
    rt7 = clause_body(text, "RT-7")
    check(rt7 is not None, "policy document is missing clause RT-7")
    for term in SUPERSESSION_TERMS["RT-7"]:
        check(term in rt7,
              f"policy document: RT-7 body omits the supersession term {term!r}")
    np_path = root / "docs/policy/no-title-patch.md"
    check(np_path.is_file(), "docs/policy/no-title-patch.md is missing")
    np_text = np_path.read_text(encoding="utf-8")
    np5 = clause_body(np_text, "NP-5")
    check(np5 is not None, "no-title-patch document is missing clause NP-5")
    for term in SUPERSESSION_TERMS["NP-5"]:
        check(term in np5,
              f"no-title-patch document: NP-5 body omits the supersession "
              f"term {term!r}")
    for reason in REASONS:
        check(f"`{reason}`" in text, f"policy document does not name reason `{reason}`")
    for cls in CLASSES:
        check(f"`{cls}`" in text, f"policy document does not name class `{cls}`")
    check("private-rom-not-available" in text,
          "policy document omits the private-rom-not-available reason")
    check("gw_classify_config" in text and "gw_create" in text,
          "policy document omits the config-stage interpretation")

    rt9 = clause_body(text, IMAGE_ORDER_CLAUSE)
    check(rt9 is not None, f"policy document is missing clause {IMAGE_ORDER_CLAUSE}")
    for term in SUPERSESSION_TERMS["RT-9"]:
        check(term in rt9,
              f"policy document: RT-9 body omits the supersession term {term!r}")
    order_marker = rt9.find("evaluation order")
    check(order_marker != -1, "RT-9 does not state the image evaluation order")
    order_tail = rt9[order_marker:]
    positions = [order_tail.find(f"`{reason}`") for reason in IMAGE_PRECEDENCE]
    check(all(position != -1 for position in positions),
          "RT-9 does not name every image reason in its evaluation order")
    check(positions == sorted(positions),
          "RT-9 names the image reasons out of the recorded precedence order")

    rt10 = clause_body(text, "RT-10")
    check(rt10 is not None, "policy document is missing clause RT-10")
    for term in SUPERSESSION_TERMS["RT-10"]:
        check(term in rt10,
              f"policy document: RT-10 body omits the supersession term {term!r}")

    json_text = json.dumps(data)
    for reason in REASONS:
        check(f'"{reason}"' in json_text, f"taxonomy JSON does not name `{reason}`")
    return text


def run_checks(root, headless):
    header_keys = read_header_enum(root)
    check(set(header_keys) == set(REASONS),
          "the header enum names do not lower to the expected reason keys")

    data = load_taxonomy(root)
    check_taxonomy(data, header_keys)
    check_adapter_pairs(root, data)
    check_state_rejection_reasons(root)
    check_python38_compatibility(root)

    expected_mapping = {
        "GW_LOAD_REASON_" + reason.upper().replace("-", "_"): reason
        for reason in REASONS
    }
    session = parse_switch(root, "tools/session/session.c", "session reason switch")
    adapter = parse_switch(root, "src/libretro/adapter.c", "adapter reason switch")
    check(session == expected_mapping,
          "session switch macro->name mapping differs from the taxonomy")
    check(adapter == expected_mapping,
          "adapter switch macro->name mapping differs from the taxonomy")
    parse_stage_switch(root, "tools/session/session.c", "session stage switch")
    parse_stage_switch(root, "src/libretro/adapter.c", "adapter stage switch")

    class_map, labels = parse_classifier(root)
    check(set(class_map) <= set(REASONS),
          "classifier class map keys are not a subset of the taxonomy reasons")
    for reason, cls in class_map.items():
        check(cls == EXPECTED[reason][0],
              f"classifier disagrees with the taxonomy for {reason}: {cls!r}")
    check(set(labels).isdisjoint(set(REASONS)),
          "the classifier emits a label that is also a core rejection reason")

    source = load_result_source(root)
    for reason in REASONS[1:]:
        macro = "GW_LOAD_REASON_" + reason.upper().replace("-", "_")
        check(macro in source, f"load_result_contract does not reference {macro}")

    matrix = adapter_matrix_source(root)
    for reason in ADAPTER_VISIBLE:
        check(f'"{reason}"' in matrix,
              f"adapter log-rejection matrix does not exercise {reason}")
    check('"SEGA SSF"' in matrix and '"mapper-size-unsupported"' in matrix,
          "adapter matrix lacks the SEGA SSF mapper-size case")
    check('"no-content"' in matrix,
          "adapter matrix lacks the host-only no-content branch")
    check("no-content" not in data["reasons"],
          "the host-only no-content literal entered the taxonomy")

    check_authored_controls(read_manifest(root))
    check_authored_negatives(headless)
    for boot_reason in ("vdp-mode-unsupported", "display-disabled", "cram-black"):
        check(boot_reason not in data["reasons"],
              f"boot-stage outcome {boot_reason} is misclassified as a load reason")

    document = check_policy_document(root, data)
    compatibility = (root / "docs/compatibility.md").read_text(encoding="utf-8")
    for token in ("header classifier", "advisory", "one-directional",
                  "documented header spans", "rejection taxonomy", "aggregate"):
        check(token in compatibility.lower(),
              f"docs/compatibility.md lacks the preserved token {token!r}")
    # MDX has no independent non-emulator specification, so no public file may
    # claim it is documented or specified. This makes the no-overclaim decision
    # contract-enforced rather than grep-only.
    no_overclaim = {
        "docs/compatibility.md": compatibility,
        "docs/core.md": (root / "docs/core.md").read_text(encoding="utf-8"),
        "include/genewhip/genewhip.h": (root / "include/genewhip/genewhip.h").read_text(
            encoding="utf-8"),
    }
    for name, public_text in no_overclaim.items():
        folded = public_text.casefold()
        for phrase in ("mdx is documented", "mdx is specified"):
            check(phrase not in folded, f"{name} overclaims MDX as {phrase!r}")

    evidence_text = (root / "evidence/rejection-taxonomy.json").read_text(encoding="utf-8")
    checklist_text = (root / "docs/policy/black-frame-checklist.md").read_text(encoding="utf-8")
    protocol_text = (root / "evidence/black-frame-protocol.json").read_text(encoding="utf-8")
    sprite_checklist_text = (root / "docs/policy/sprite-visibility-checklist.md").read_text(encoding="utf-8")
    sprite_protocol_text = (root / "evidence/sprite-protocol.json").read_text(encoding="utf-8")
    progression_checklist_text = (root / "docs/policy/progression-checklist.md").read_text(encoding="utf-8")
    progression_protocol_text = (root / "evidence/progression-protocol.json").read_text(encoding="utf-8")
    # The sprite-visibility ledger is private planning evidence, not a public
    # contract dependency. A checkout without the private planning tree (a
    # public mirror, or the planned .planning private-submodule migration) must
    # still pass this lane; record the skip visibly rather than failing.
    ledger_path = root / ".planning/playtest/2026-12-12-sprite-visibility.md"
    sprite_ledger_text = None
    if ledger_path.is_file():
        sprite_ledger_text = ledger_path.read_text(encoding="utf-8")
    check_public_text("docs/policy/rejection-taxonomy.md", document)
    check_public_text("evidence/rejection-taxonomy.json", evidence_text)
    check_public_text("docs/compatibility.md", compatibility, fenced_continuations=True)
    check_public_text("docs/policy/black-frame-checklist.md", checklist_text)
    check_public_text("evidence/black-frame-protocol.json", protocol_text)
    check_public_text("docs/policy/sprite-visibility-checklist.md", sprite_checklist_text)
    check_public_text("evidence/sprite-protocol.json", sprite_protocol_text)
    check_public_text("docs/policy/progression-checklist.md", progression_checklist_text)
    check_public_text("evidence/progression-protocol.json", progression_protocol_text)
    public_documents = {
        "docs/policy/rejection-taxonomy.md": document,
        "evidence/rejection-taxonomy.json": evidence_text,
        "docs/compatibility.md": compatibility,
        "docs/policy/black-frame-checklist.md": checklist_text,
        "evidence/black-frame-protocol.json": protocol_text,
        "docs/policy/sprite-visibility-checklist.md": sprite_checklist_text,
        "evidence/sprite-protocol.json": sprite_protocol_text,
        "docs/policy/progression-checklist.md": progression_checklist_text,
        "evidence/progression-protocol.json": progression_protocol_text,
    }
    if sprite_ledger_text is None:
        print("SKIP: .planning/playtest/2026-12-12-sprite-visibility.md is absent; "
              "private sprite-ledger checks skipped", file=sys.stderr)
    else:
        check_public_text(".planning/playtest/2026-12-12-sprite-visibility.md",
                          sprite_ledger_text, fenced_continuations=True)
        check_sprite_ledger(".planning/playtest/2026-12-12-sprite-visibility.md",
                            sprite_ledger_text)
        public_documents[".planning/playtest/2026-12-12-sprite-visibility.md"] = (
            sprite_ledger_text)
    # The progression ledger follows the same conditional private-tree rule: a
    # checkout without the private planning tree records the skip visibly and
    # still passes, rather than failing on absent private evidence.
    progression_ledger_path = (
        root / ".planning/playtest/2026-12-12-progression-stall.md")
    progression_ledger_text = None
    if progression_ledger_path.is_file():
        progression_ledger_text = progression_ledger_path.read_text(
            encoding="utf-8")
    if progression_ledger_text is None:
        print("SKIP: .planning/playtest/2026-12-12-progression-stall.md is "
              "absent; private progression-ledger checks skipped", file=sys.stderr)
    else:
        check_public_text(".planning/playtest/2026-12-12-progression-stall.md",
                          progression_ledger_text, fenced_continuations=True)
        check_progression_ledger(
            ".planning/playtest/2026-12-12-progression-stall.md",
            progression_ledger_text)
        public_documents[".planning/playtest/2026-12-12-progression-stall.md"] = (
            progression_ledger_text)
    # The region ledger follows the same conditional private-tree rule: a
    # checkout without the private planning tree records the skip visibly and
    # still passes, rather than failing on absent private evidence.
    region_ledger_path = root / ".planning/playtest/2026-12-14-region-timing.md"
    region_ledger_text = None
    if region_ledger_path.is_file():
        region_ledger_text = region_ledger_path.read_text(encoding="utf-8")
    if region_ledger_text is None:
        print("SKIP: .planning/playtest/2026-12-14-region-timing.md is absent; "
              "private region-ledger checks skipped", file=sys.stderr)
    else:
        check_public_text(".planning/playtest/2026-12-14-region-timing.md",
                          region_ledger_text, fenced_continuations=True)
        check_region_ledger(".planning/playtest/2026-12-14-region-timing.md",
                            region_ledger_text)
        public_documents[".planning/playtest/2026-12-14-region-timing.md"] = (
            region_ledger_text)
    check_no_private_titles(root, public_documents)

    check_cmake_registration(root)
    check_base03_record(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=pathlib.Path,
                        help="repository root")
    parser.add_argument("--headless", required=True, type=pathlib.Path,
                        help="built gw_headless binary")
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    headless = arguments.headless.resolve()
    try:
        check(headless.is_file(), f"headless binary is missing: {headless}")
        run_checks(root, headless)
    except (ContractError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"rejection_taxonomy_contract: PASS ({len(REASONS)} reasons, "
          f"{len(CLASSES)} classes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
