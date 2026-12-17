#!/usr/bin/env python3
"""Ensure the schema-v2 manifest accepts its committed shape and rejects each
malformed shape for its intended reason."""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(root))
import inventory  # noqa: E402

committed = json.loads((root / "manifest.json").read_text())
inventory.validate_manifest(committed)

# The committed labels are accurate, not merely present: MOVEC, MOVES and RTD are
# MC68010 instructions and the other ten forms keep their 68020+ wording.
extensions = {row["form"]: row["reason"] for row in committed["unsupported_extensions"]}
for form in ("MOVEC", "MOVES", "RTD"):
    assert "MC68010" in extensions[form], form + " is not labelled MC68010"
for form in ("CHK.L", "DIVS.L", "MULS.L", "LINK.L", "EXTB.L", "TRAPcc",
             "PACK/UNPK", "bit-field", "CMP2/CHK2", "CAS/CAS2"):
    assert "68020+" in extensions[form], form + " lost its 68020+ label"


def excluded_entry(document):
    return next(entry for entry in document["files"] if entry["admission"] == "excluded")


def form_policy(document, form):
    for entry in document["files"]:
        if form in entry["forms"]:
            return entry["forms"][form]
    raise AssertionError("form not found in manifest: " + form)


with tempfile.TemporaryDirectory() as temporary:
    copied = pathlib.Path(temporary) / "vectors"
    shutil.copytree(root, copied)
    manifest_path = copied / "manifest.json"

    def rejected(reason):
        result = subprocess.run([sys.executable, str(copied / "run_vectors.py"),
                                 "--runner", sys.argv[1]], capture_output=True, text=True, timeout=60)
        if result.returncode != 2 or reason not in result.stderr:
            raise RuntimeError("wrong rejection for %r: %s%s"
                               % (reason, result.stdout, result.stderr))

    def mutated(change):
        document = json.loads((root / "manifest.json").read_text())
        change(document)
        manifest_path.write_text(json.dumps(document))

    mutated(lambda document: document["files"].pop())
    rejected("127")
    mutated(lambda document: document["files"].__setitem__(1, dict(document["files"][0])))
    rejected("duplicate")
    mutated(lambda document: document["files"][0].__setitem__("tests", 2499))
    rejected("2500")
    mutated(lambda document: document["files"][0].__setitem__("exclusion_class", "mystery"))
    rejected("exclusion_class")
    mutated(lambda document: excluded_entry(document).__setitem__(
        "exclusion_class", ["exception-frame", "instruction-form"]))
    rejected("exclusion_class")
    mutated(lambda document: excluded_entry(document).pop("reason"))
    rejected("reason")
    mutated(lambda document: document.__setitem__("schema_version", 3))
    rejected("schema_version")
    mutated(lambda document: document["unsupported_extensions"][0].pop("reason"))
    rejected("reason")
    # The MC68010 labels are enforced, not decorative: restoring the 68020+
    # wording on MOVEC cannot reach the lane.
    mutated(lambda document: next(row for row in document["unsupported_extensions"]
                                  if row["form"] == "MOVEC").__setitem__(
                                      "reason", "68020+ form; absent from the pinned MC68000 v1 corpus"))
    rejected("MC68010")
    # With both MOVEC and MOVES wrong, the rejection names MOVEC — the first wrong
    # row in committed document order (MOVEC index 6, MOVES index 7).
    def break_mc68010_labels(document):
        for row in document["unsupported_extensions"]:
            if row["form"] in ("MOVEC", "MOVES"):
                row["reason"] = "68020+ form; absent from the pinned MC68000 v1 corpus"

    mutated(break_mc68010_labels)
    rejected("MC68010 label missing for MOVEC")
    # A missing mask must be an infrastructure error, never a silent full compare.
    mutated(lambda document: form_policy(document, "ABCD.reg").pop("defined_ccr"))
    rejected("defined_ccr")
    # A widened BCD mask or a DIVS mask that hides N/Z cannot reach the lane.
    mutated(lambda document: form_policy(document, "ABCD.reg").__setitem__("defined_ccr", 0xFFFF))
    rejected("defined_ccr")
    mutated(lambda document: form_policy(document, "DIVS").__setitem__("defined_ccr", 0xFFFF))
    rejected("defined_ccr")
    # CHK and DIVU carry the same exact-mask rule: widening either cannot reach the lane.
    mutated(lambda document: form_policy(document, "CHK").__setitem__("defined_ccr", 0xFFFF))
    rejected("defined_ccr")
    mutated(lambda document: form_policy(document, "DIVU").__setitem__("defined_ccr", 0xFFFF))
    rejected("defined_ccr")
    # Clearing the upper SR bits is rejected even if the low mask happens to match.
    mutated(lambda document: form_policy(document, "ABCD.reg").__setitem__("defined_ccr", 0x0015))
    rejected("defined_ccr")

print("vector_manifest: PASS (schema v2 shape, 127 identity, dispatch policy and "
      "CPU-16 exclusions accepted)")
