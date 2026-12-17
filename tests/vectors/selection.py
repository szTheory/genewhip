#!/usr/bin/env python3
"""Deterministic stratified selection for the bounded vector lane.

The sample is chosen from the manifest and the pinned corpus alone: a sub-form's
records are ranked by ``SHA-256("<source>:<index>")`` and the lowest ``N``
*applicable* records are kept. The only record state read is the applicability
predicate; an observed pass, fail or unsupported outcome is never an input.

Every sub-form declared by a source is exercised at least once, and a declared
sub-form with no applicable record is an infrastructure error rather than a
silent omission.
"""
import hashlib
import json
import pathlib
import runpy
import struct
import sys
import urllib.request

import inventory
from exclusions import applicable
from forms import sub_form

ROOT = pathlib.Path(__file__).resolve().parent
DEFAULT_N = 16
SELECTION = ("deterministic stratified sample: up to 16 applicable records per "
             "sub-form ordered by SHA-256 of '<source>:<index>'")


def rank(source, index):
    """Stable hash rank: independent of source order, corpus bytes and outcomes."""
    digest = hashlib.sha256(("%s:%s" % (source, index)).encode()).digest()
    return int.from_bytes(digest[:8], "big")


def select_for_sub_form(source, pairs, n=DEFAULT_N, name=None):
    """The lowest-ranked ``n`` applicable (index, test) pairs for one sub-form.

    ``pairs`` may contain non-applicable records; they are never candidates. An
    empty candidate list means the declared sub-form has nothing this core can
    execute, which is named and raised rather than dropped.
    """
    pairs = list(pairs)
    label = name
    if label is None and pairs:
        label = sub_form(pairs[0][1]["initial"]["prefetch"][0])
    candidates = [(index, test) for index, test in pairs if applicable(test)]
    if not candidates:
        raise ValueError("sub-form has no applicable records: %s %s" % (source, label))
    candidates.sort(key=lambda pair: rank(source, pair[0]))
    return candidates[:n]


def load_bytes(source, corpus_dir, fetch, raw_base):
    """Pinned bytes for one source, fetched only when explicitly permitted."""
    path = pathlib.Path(corpus_dir) / pathlib.PurePosixPath(source["path"]).name
    if fetch and not path.exists():
        url = raw_base + source["path"]
        with urllib.request.urlopen(url, timeout=30) as response:
            data = response.read(source["bytes"] + 1)
        if len(data) != source["bytes"] or hashlib.sha256(data).hexdigest() != source["sha256"]:
            raise ValueError("download identity mismatch: " + source["path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    if not path.exists():
        raise ValueError("cached corpus file missing; rerun --fetch: " + source["path"])
    data = path.read_bytes()
    inventory.verify_identity(data, source)
    return data


def select_all(manifest, corpus_dir, fetch):
    """One deterministic per-sub-form sample across all 127 manifest files."""
    decoder = runpy.run_path(str(ROOT / "upstream/decode.py"))
    entries = []
    for source in manifest["files"]:
        name = source["path"]
        data = load_bytes(source, corpus_dir, fetch, manifest["raw_base"])
        magic, count = struct.unpack_from("<II", data)
        if magic != 0x1A3F5D71 or count != source["tests"]:
            raise ValueError("binary denominator/header mismatch: " + name)
        groups = {}
        offset = 8
        for index in range(count):
            offset, test = decoder["decode_test"](data, offset)
            form = sub_form(test["initial"]["prefetch"][0])
            groups.setdefault(form, []).append((index, test))
        if offset != len(data):
            raise ValueError("unconsumed binary bytes")
        if sorted(groups) != sorted(source["sub_forms"]):
            raise ValueError("sub-form denominator mismatch: " + name)
        for form, pairs in sorted(groups.items()):
            for index, test in select_for_sub_form(name, pairs, DEFAULT_N, form):
                entries.append({"source": name, "index": index, "test": test})
    entries.sort(key=lambda entry: (entry["source"], entry["index"]))
    return entries


def derive_selected(entries, manifest):
    """The manifest ``selected`` block derived from the written entries."""
    policy = {(entry["path"], form): bool(details["implemented"])
              for entry in manifest["files"] for form, details in entry["forms"].items()}
    unsupported = 0
    for entry in entries:
        form = sub_form(entry["test"]["initial"]["prefetch"][0])
        if not policy[(entry["source"], form)]:
            unsupported += 1
    return {"path": "selected.json",
            "selection": SELECTION,
            "denominator": len(entries),
            "applicable": len(entries),
            "unsupported": unsupported,
            "dispatched": len(entries) - unsupported}


def write_selected(entries, manifest_path, selected_path):
    """Write selected.json, then re-pin its SHA-256 and counts in the manifest."""
    entries = sorted(entries, key=lambda entry: (entry["source"], entry["index"]))
    document = json.dumps(entries, indent=2) + "\n"
    selected_path = pathlib.Path(selected_path)
    selected_path.write_text(document, encoding="utf-8")
    manifest = json.loads(pathlib.Path(manifest_path).read_text())
    block = derive_selected(entries, manifest)
    block["sha256"] = hashlib.sha256(selected_path.read_bytes()).hexdigest()
    manifest["selected"] = block
    pathlib.Path(manifest_path).write_text(json.dumps(manifest, indent=2) + "\n",
                                           encoding="utf-8")
    return block


if __name__ == "__main__":
    print(json.dumps({"status": "authoring module; use run_vectors.py --write-selected"}),
          file=sys.stderr)
    sys.exit(2)
