#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Agreement contract for the advisory header classifier (plan GW-15-04).

The classifier in scripts/evidence/header_classify.py adds advisory header
labels; the core's typed load reason stays authoritative. This contract proves
the one-directional rule on every authored triage control and on synthetic
header shapes, then proves that deliberate mutant classifiers fail. It also
performs a static check that the real classifier imports only the standard
library and never re-checks size, oddness or reset/stack vectors.

Usage: header_classifier_contract.py --classifier FILE --headless FILE
       --root DIR
"""
from __future__ import annotations

import argparse
import ast
import json
import pathlib
import subprocess
import sys
import tempfile

SCHEMA = "genewhip-header-labels-v1"
LABELS = {
    "header-missing",
    "mapper-declared-sega-ssf",
    "region-japan-ntsc",
    "region-americas-ntsc",
    "region-europe-ambiguous",
    "region-advisory-unknown",
}
# Names that claim a core load rejection. An accepted core load may not carry
# any of them, and a rejected load may only carry one of the same class.
REJECTION_LABELS = {
    "input-too-small": "size",
    "input-too-large": "size",
    "odd-size": "size",
    "invalid-reset-vector": "header",
    "invalid-stack-vector": "header",
    "mapper-size-unsupported": "mapper",
    "mapper-policy-unsupported": "mapper",
    "region-profile-unsupported": "region",
    "region-not-supported": "region",
    "reset-policy-unsupported": "config",
    "memory": "infrastructure",
}
CLASS_OF_REASON = {
    "input-too-small": "size",
    "input-too-large": "size",
    "odd-size": "size",
    "invalid-reset-vector": "header",
    "invalid-stack-vector": "header",
    "mapper-size-unsupported": "mapper",
    "mapper-policy-unsupported": "mapper",
    "region-profile-unsupported": "region",
    "reset-policy-unsupported": "config",
    "memory": "infrastructure",
    "none": None,
}
ALLOWED_IMPORTS = {"__future__", "argparse", "json", "os", "pathlib", "stat", "sys"}
FORBIDDEN_TEXT = (
    "import genewhip", "from genewhip", "import src", "from src",
    "import adapter", "from adapter", "gw_load",
)
AUTHORED_CONTROLS = (
    "genewhip-triage-control-v1",
    "genewhip-triage-display-disabled-v1",
    "genewhip-triage-cram-black-v1",
    "genewhip-triage-unsupported-mode-v1",
)
HEADLESS_FIELDS = 1


class ContractError(AssertionError):
    """A violation of the advisory agreement contract."""


def check(condition, name):
    if not condition:
        raise ContractError(name)


def run_classifier(classifier, image):
    return subprocess.run(
        [sys.executable, "-I", str(classifier), "--input", str(image)],
        capture_output=True, text=True, timeout=30)


def classify(classifier, image):
    proc = run_classifier(classifier, image)
    check(proc.returncode == 0,
          f"{image.name}: classifier exit {proc.returncode}: {proc.stderr.strip()[:120]}")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    check(len(lines) == 1, f"{image.name}: expected one JSON line")
    try:
        return json.loads(lines[0])
    except json.JSONDecodeError as error:
        raise ContractError(f"{image.name}: classifier output is not JSON: {error}") from error


def core_load(headless, image):
    """Return the core's authoritative load object for one image."""
    proc = subprocess.run(
        [str(headless), str(image), "--fields", str(HEADLESS_FIELDS)],
        capture_output=True, text=True, timeout=120, check=False)
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("schema") == "genewhip-observation-v1" and isinstance(record.get("load"), dict):
            return record["load"]
    for line in proc.stderr.splitlines():
        if line.startswith("REJECT: "):
            try:
                record = json.loads(line[len("REJECT: "):])
            except json.JSONDecodeError as error:
                raise ContractError(f"{image.name}: REJECT payload is not JSON: {error}") from error
            if isinstance(record.get("load"), dict):
                return record["load"]
    raise ContractError(f"{image.name}: no typed load object from gw_headless")


def check_shape(output, name):
    check(output.get("schema") == SCHEMA, f"{name}: schema {output.get('schema')!r}")
    check(output.get("advisory") is True, f"{name}: advisory is not true")
    check("load" not in output, f"{name}: classifier asserts a load outcome")
    check("outcome" not in output, f"{name}: classifier asserts an outcome")
    labels = output.get("labels")
    check(isinstance(labels, list), f"{name}: labels is not a list")
    check(len(labels) == len(set(labels)), f"{name}: duplicate label")
    for label in labels:
        check(label in LABELS, f"{name}: unclosed label {label!r}")
    primary = output.get("primary")
    check(primary is None or primary in LABELS, f"{name}: unclosed primary {primary!r}")


def assert_agreement(core, output, name):
    """One-directional rule: the core reason is authoritative."""
    check_shape(output, name)
    check(isinstance(core.get("status"), int), f"{name}: core status missing")
    check(isinstance(core.get("reason"), str), f"{name}: core reason missing")
    rejected = core["status"] != 0
    primary = output.get("primary")
    if not rejected:
        presented = [label for label in output["labels"] if label in REJECTION_LABELS]
        if presented:
            raise ContractError(f"{name}: accepted core load carries rejection label {presented[0]!r}")
        check(primary not in REJECTION_LABELS, f"{name}: accepted core load primary is {primary!r}")
        return
    core_reason = core["reason"]
    check(core_reason in CLASS_OF_REASON, f"{name}: unknown core reason {core_reason!r}")
    expected = CLASS_OF_REASON[core_reason]
    for label in output["labels"]:
        if label in REJECTION_LABELS:
            check(REJECTION_LABELS[label] == expected,
                  f"{name}: label {label!r} contradicts core reason {core_reason!r}")
    if primary in REJECTION_LABELS:
        check(REJECTION_LABELS[primary] == expected,
              f"{name}: primary {primary!r} contradicts core reason {core_reason!r}")


def sega_image(region=b"J", ssf=False, vectors=True, header=True):
    image = bytearray(1024)
    if vectors:
        image[0:4] = (0x00FFFF00).to_bytes(4, "big")
        image[4:8] = (0x00000200).to_bytes(4, "big")
    if header:
        system_name = b"SEGA SSF        " if ssf else b"SEGA MEGA DRIVE "
        image[0x100:0x110] = system_name
    if region is not None:
        image[0x1F0:0x1F0 + len(region)] = region
    return bytes(image)


def make_mutant(directory, source_text, old, new, name):
    check(old in source_text, f"mutant anchor missing: {name}")
    path = directory / f"{name}.py"
    path.write_text(source_text.replace(old, new, 1))
    return path


def static_checks(classifier):
    path = pathlib.Path(classifier).resolve()
    check("src" not in path.parts, "classifier lives under src/")
    text = path.read_text()
    for token in FORBIDDEN_TEXT:
        check(token not in text, f"classifier contains forbidden token {token!r}")
    tree = ast.parse(text)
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
        elif isinstance(node, ast.Attribute):
            check(node.attr != "adapter", "classifier references the adapter")
        elif isinstance(node, ast.Mod):
            raise ContractError("classifier performs a size/oddness modulo check")
        elif isinstance(node, ast.Constant):
            check(node.value not in (514, 4194304),
                  "classifier compares against a ROM size bound")
        elif isinstance(node, ast.Subscript):
            index = node.slice
            # Python 3.8 wraps a simple subscript index in ast.Index; unwrap it
            # so the guard also works on the declared minimum Python version.
            legacy_index = getattr(ast, "Index", None)
            if legacy_index is not None and isinstance(index, legacy_index):
                index = index.value
            if isinstance(index, ast.Constant) and isinstance(index.value, int):
                check(not 0 <= index.value < 0x100,
                      "classifier reads a reset/stack vector byte below 0x100")

    # The class map Plan 15-05 parses must be a static dict of reason-name to
    # six-class taxonomy value, never a load verdict.
    found_map = False
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == "ADVISORY_CLASS_MAP"
                        for target in node.targets)):
            check(isinstance(node.value, ast.Dict), "ADVISORY_CLASS_MAP is not a dict")
            keys, classes = set(), set()
            for key, value in zip(node.value.keys, node.value.values):
                check(isinstance(key, ast.Constant) and isinstance(key.value, str),
                      "ADVISORY_CLASS_MAP key is not a string")
                check(isinstance(value, ast.Constant) and isinstance(value.value, str),
                      "ADVISORY_CLASS_MAP value is not a string")
                keys.add(key.value)
                classes.add(value.value)
            check(classes <= {"size", "header", "region", "mapper", "config", "infrastructure"},
                  "ADVISORY_CLASS_MAP leaves the six-class taxonomy")
            check({"invalid-reset-vector", "invalid-stack-vector",
                   "mapper-size-unsupported", "mapper-policy-unsupported",
                   "region-profile-unsupported"} <= keys,
                  "ADVISORY_CLASS_MAP is missing a core reason name")
            found_map = True
    check(found_map, "ADVISORY_CLASS_MAP missing")


def docs_checks(root, classifier):
    text = (root / "docs/compatibility.md").read_text()
    lowered = text.lower()
    for phrase in ("header classifier", "advisory", "one-directional", "documented header spans"):
        check(phrase in lowered, f"docs/compatibility.md lacks {phrase!r}")
    for forbidden in ("/Users/", "/home/", "file://", ".png", ".jpg"):
        check(forbidden not in text, f"docs/compatibility.md contains {forbidden!r}")

    # Bind the documented classifier read bound to the constant the classifier
    # actually uses, so the prose cannot drift from the implementation.
    header_bytes = None
    for node in ast.walk(ast.parse(classifier.read_text())):
        if (isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == "HEADER_BYTES"
                        for target in node.targets)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, int)):
            header_bytes = node.value.value
    check(header_bytes is not None, "classifier HEADER_BYTES constant missing")
    check(f"first {header_bytes}" in lowered,
          "docs/compatibility.md does not state the classifier read bound "
          f"'first {header_bytes}'")
    check(f"0x{header_bytes:x}" in lowered,
          f"docs/compatibility.md does not state the classifier read bound 0x{header_bytes:x}")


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

        # Authored controls: the core accepts every one; no rejection label may
        # appear, and the authored JUE first region byte is region-japan-ntsc.
        for fixture_id in AUTHORED_CONTROLS:
            row = rows.get(fixture_id)
            check(isinstance(row, dict), f"{fixture_id}: manifest row missing")
            rom = root / row["rom"]
            output = classify(classifier, rom)
            core = core_load(args.headless, rom)
            assert_agreement(core, output, fixture_id)
            check("region-japan-ntsc" in output["labels"],
                  f"{fixture_id}: missing region-japan-ntsc for authored JUE header")
            check(not (set(output["labels"]) & set(REJECTION_LABELS)),
                  f"{fixture_id}: rejection-phrased label on accepted content")

        with tempfile.TemporaryDirectory(prefix="gw-header-classifier-") as directory:
            workspace = pathlib.Path(directory)
            cases = {
                "headerless.bin": sega_image(region=None, header=False),
                "sega-ssf.bin": sega_image(ssf=True),
                "region-j.bin": sega_image(region=b"J"),
                "region-u.bin": sega_image(region=b"U"),
                "region-e.bin": sega_image(region=b"E"),
                "region-e-rejected.bin": sega_image(region=b"E  "),
                "region-blank.bin": sega_image(region=None),
                "region-unknown.bin": sega_image(region=b"\xff"),
            }
            images = {}
            for filename, data in cases.items():
                path = workspace / filename
                path.write_bytes(data)
                images[filename] = path

            for filename, path in images.items():
                output = classify(classifier, path)
                core = core_load(args.headless, path)
                assert_agreement(core, output, filename)

            check("header-missing" in classify(classifier, images["headerless.bin"])["labels"],
                  "headerless image did not yield header-missing")
            ssf_labels = classify(classifier, images["sega-ssf.bin"])["labels"]
            check("mapper-declared-sega-ssf" in ssf_labels,
                  "SEGA SSF image did not yield mapper-declared-sega-ssf")
            check("mapper-policy-unsupported" not in ssf_labels,
                  "SEGA SSF image invented a mapper rejection label")
            check(classify(classifier, images["region-j.bin"])["labels"] == ["region-japan-ntsc"],
                  "J region byte did not resolve to region-japan-ntsc")
            check(classify(classifier, images["region-u.bin"])["labels"] == ["region-americas-ntsc"],
                  "U region byte did not resolve to region-americas-ntsc")
            check(classify(classifier, images["region-e.bin"])["labels"] == ["region-europe-ambiguous"],
                  "E region byte was not recorded as ambiguous")
            check(classify(classifier, images["region-unknown.bin"])["labels"]
                  == ["region-advisory-unknown"],
                  "unknown region byte did not yield region-advisory-unknown")

            # The classifier stays advisory on the admitted Europe load: the
            # core admits the Europe declaration with a typed PAL-timing notice
            # (not visible in this headless load object), while the classifier
            # emits only its ambiguous region label and never a rejection label.
            e_image = images["region-e-rejected.bin"]
            e_core = core_load(args.headless, e_image)
            check(e_core.get("status") == 0,
                  "E region image: core status is not an admission")
            check(e_core.get("stage") == "cartridge",
                  "E region image: core stage is not cartridge")
            check(e_core.get("reason") == "none",
                  "E region image: core reason is not none")
            e_labels = classify(classifier, e_image)["labels"]
            check(e_labels == ["region-europe-ambiguous"],
                  "E region image did not resolve only to region-europe-ambiguous")
            check(not (set(e_labels) & set(REJECTION_LABELS)),
                  "E region image inventoried a rejection label")

            # A header-present image with a blank region field is accepted by the
            # core and carries no rejection label.
            blank_image = images["region-blank.bin"]
            blank_core = core_load(args.headless, blank_image)
            check(blank_core.get("status") == 0,
                  "blank region image: core did not accept the load")
            blank_labels = classify(classifier, blank_image)["labels"]
            check(not (set(blank_labels) & set(REJECTION_LABELS)),
                  "blank region image inventoried a rejection label")

            empty = workspace / "empty.bin"
            empty.write_bytes(b"")
            for bad in (workspace, empty, workspace / "does-not-exist.bin"):
                proc = run_classifier(classifier, bad)
                check(proc.returncode == 1, f"{bad.name}: expected exit 1, got {proc.returncode}")
                check(proc.stderr.startswith("REJECT: "),
                      f"{bad.name}: missing REJECT line on stderr")

            # Deliberate mutants must fail the same agreement rule the real
            # classifier passes. Both are injected into a copy in the temp dir.
            control_rom = root / rows["genewhip-triage-control-v1"]["rom"]
            accepted_core = core_load(args.headless, control_rom)
            check(accepted_core["status"] == 0, "control did not load in the core")
            source_text = classifier.read_text()
            mutants = {
                "mutant-region-rejection": make_mutant(
                    workspace, source_text,
                    '"labels": labels,',
                    '"labels": labels + ["region-not-supported"],',
                    "mutant-region-rejection"),
                "mutant-vector-check": make_mutant(
                    workspace, source_text,
                    '    labels.append(_region_label(data))\n    return _result(labels)',
                    '    labels.append(_region_label(data))\n'
                    '    if len(data) >= 8 and int.from_bytes(data[4:8], "big"):\n'
                    '        labels.append("invalid-reset-vector")\n'
                    '    return _result(labels)',
                    "mutant-vector-check"),
            }
            for name, mutant in mutants.items():
                output = classify(mutant, control_rom)
                try:
                    assert_agreement(accepted_core, output, name)
                except ContractError:
                    continue
                raise ContractError(f"{name}: mutant was accepted by the agreement rule")

        static_checks(classifier)
        docs_checks(root, classifier)
    except (ContractError, OSError, KeyError, TypeError, ValueError,
            json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("header_classifier_contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
