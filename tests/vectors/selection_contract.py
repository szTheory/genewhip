#!/usr/bin/env python3
"""Prove the committed selection is stratified, applicable-only and re-pinned.

Reads only the committed `selected.json` and `manifest.json`; the corpus is not
needed. Every declared sub-form must be exercised, no record may repeat, no
non-applicable record may be selected, no (source, sub-form) cell may exceed the
16-record sample, and the manifest's pinned SHA-256 and counts must agree with
the bytes. Each corruption case is rejected with a named reason.
"""
import argparse
import copy
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from exclusions import applicable  # noqa: E402
from forms import sub_form  # noqa: E402

SAMPLE = 16


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def derive(entries, manifest):
    """Per-pair counts and the manifest ``selected`` block derived from bytes."""
    policy = {(entry["path"], form): bool(details["implemented"])
              for entry in manifest["files"] for form, details in entry["forms"].items()}
    declared = {(entry["path"], form) for entry in manifest["files"]
                for form in entry["sub_forms"]}
    counts = {}
    unsupported = 0
    for entry in entries:
        form = sub_form(entry["test"]["initial"]["prefetch"][0])
        counts[(entry["source"], form)] = counts.get((entry["source"], form), 0) + 1
        if not policy[(entry["source"], form)]:
            unsupported += 1
    return counts, declared, unsupported


def validate(root):
    manifest = json.loads((root / "manifest.json").read_text())
    data = (root / "selected.json").read_bytes()
    pinned = manifest["selected"]
    require(hashlib.sha256(data).hexdigest() == pinned.get("sha256"),
            "selected SHA256 mismatch")
    entries = json.loads(data)

    order = [(entry["source"], entry["index"]) for entry in entries]
    require(order == sorted(order), "selected.json is not ordered by (source, index)")
    seen = set()
    for pair in order:
        require(pair not in seen, "duplicate selection: %s[%d]" % pair)
        seen.add(pair)

    forms_by_source = {entry["path"]: set(entry["forms"]) for entry in manifest["files"]}
    for entry in entries:
        label = "%s[%d]" % (entry["source"], entry["index"])
        require(entry["source"] in forms_by_source, "selected source is not declared: " + label)
        form = sub_form(entry["test"]["initial"]["prefetch"][0])
        require(form in forms_by_source[entry["source"]],
                "selected sub-form is not declared by its source: %s %s" % (label, form))
        require(applicable(entry["test"]), "selected record is not applicable: " + label)

    counts, declared, unsupported = derive(entries, manifest)
    for pair, count in sorted(counts.items()):
        require(1 <= count <= SAMPLE,
                "sub-form sample out of range: %s %s %d" % (pair[0], pair[1], count))
    for source, form in sorted(declared):
        require(counts.get((source, form), 0) >= 1,
                "sub-form missing from selected.json: %s %s" % (source, form))

    expected = {"path": "selected.json",
                "denominator": len(entries),
                "applicable": len(entries),
                "unsupported": unsupported,
                "dispatched": len(entries) - unsupported}
    for key, value in expected.items():
        require(pinned.get(key) == value,
                "manifest selected %s disagrees: %r != %r" % (key, pinned.get(key), value))
    require("SHA-256" in str(pinned.get("selection")),
            "manifest selection string does not name its stable hash")


def write_case(directory, manifest, entries, repin=True):
    """Write a mutated pair whose manifest agrees except for the seeded defect."""
    document = json.dumps(entries, indent=2) + "\n"
    (directory / "selected.json").write_text(document, encoding="utf-8")
    mutated = copy.deepcopy(manifest)
    if repin:
        counts, _, unsupported = derive(entries, manifest)
        mutated["selected"] = {
            "path": "selected.json",
            "selection": manifest["selected"]["selection"],
            "denominator": len(entries),
            "applicable": len(entries),
            "unsupported": unsupported,
            "dispatched": len(entries) - unsupported,
            "sha256": hashlib.sha256((directory / "selected.json").read_bytes()).hexdigest()}
    (directory / "manifest.json").write_text(json.dumps(mutated, indent=2) + "\n",
                                             encoding="utf-8")


def rejected(manifest, entries, reason, repin=True):
    with tempfile.TemporaryDirectory() as temporary:
        directory = pathlib.Path(temporary)
        write_case(directory, manifest, entries, repin=repin)
        result = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve()),
                                 "--root", str(directory), "--no-self-test"],
                                capture_output=True, text=True, timeout=60)
        if result.returncode == 0 or reason not in result.stderr:
            raise RuntimeError("wrong rejection for %r: %s%s"
                               % (reason, result.stdout, result.stderr))
        print("corrupt selection rejected: %s" % reason)


def corruptions(manifest, entries):
    """Each case changes exactly one invariant the validator must catch."""
    # 1. Dropping every record of one sub-form must not silently shrink coverage.
    source, form = next((entry["source"], sub_form(entry["test"]["initial"]["prefetch"][0]))
                        for entry in entries)
    dropped = [entry for entry in entries
               if (entry["source"], sub_form(entry["test"]["initial"]["prefetch"][0]))
               != (source, form)]
    # 2. A duplicated (source, index) is not a larger sample.
    duplicated = sorted(entries + [copy.deepcopy(entries[0])],
                        key=lambda entry: (entry["source"], entry["index"]))
    # 3. A non-applicable record must never enter the sample.
    synthetic = copy.deepcopy(entries[0])
    synthetic["index"] = max(entry["index"] for entry in entries
                             if entry["source"] == synthetic["source"]) + 1
    synthetic["test"]["initial"]["sr"] = 0x0000
    synthetic["test"]["name"] = "000 synthetic non-applicable"
    non_applicable = sorted(entries + [synthetic],
                            key=lambda entry: (entry["source"], entry["index"]))
    return [("sub-form missing from selected.json", dropped),
            ("duplicate selection:", duplicated),
            ("selected record is not applicable", non_applicable)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, default=ROOT,
                        help="directory holding manifest.json and selected.json")
    parser.add_argument("--no-self-test", action="store_true",
                        help="validate only; used by the corruption subprocesses")
    arguments = parser.parse_args()
    root = arguments.root
    manifest = json.loads((root / "manifest.json").read_text())
    entries = json.loads((root / "selected.json").read_text())
    validate(root)
    if not arguments.no_self_test:
        for reason, mutated in corruptions(manifest, entries):
            rejected(manifest, mutated, reason)
        # 4. A changed record with a stale pin is a SHA-256 mismatch.
        stale = copy.deepcopy(entries)
        stale[0]["test"]["name"] = "000 changed without a new pin"
        rejected(manifest, stale, "selected SHA256 mismatch", repin=False)
    print("vector_selection: PASS (every sub-form exercised, stable-hash order, "
          "applicable only, SHA pinned)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(2)
