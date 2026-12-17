#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Freeze the protected VDP bytes and the editable vector-manifest projection.

Phase 29 is a pure evidence-machinery phase: if any protected source byte or
committed expectation moves, the "zero VDP behaviour change" claim is false.
``--write`` records the full SHA-256 of every protected path and a canonical
projection of ``tests/vectors/manifest.json``. ``--check`` re-hashes the tree
and refuses with a named token on a missing file, a changed digest or a drifted
projection.

The vector manifest cannot be byte-frozen because HARDEN-03 edits three
``unsupported_extensions`` reason strings, so the projection deliberately reads
only ``denominator``, ``files[].tests``, ``files[].sub_forms`` and
``selected.sha256``.

Standard library only. Run isolated with ``-I``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
DIGEST_MANIFEST_REL = "tests/evidence/vdp_free_a_manifest.json"
VECTOR_MANIFEST_REL = "tests/vectors/manifest.json"
SCHEMA = "genewhip-vdp-free-a-digest-manifest-v1"
HEX64 = re.compile(r"[0-9a-f]{64}")

# The closed, explicit zero-behaviour protected list. Every path is
# repository-relative and re-hashed at check time.
PROTECTED = (
    "src/vdp.c",
    "src/vdp.h",
    "src/render.c",
    "src/state_digest.c",
    "src/state_digest.h",
    "src/internal.h",
    "include/genewhip/genewhip.h",
    "tests/vectors/vector_pass_baseline.json",
    "tests/devices/video_contract.c",
    "tests/devices/vdp_modes_contract.c",
    "tests/devices/cram_expansion.c",
    "tests/devices/backdrop_field.c",
    "tests/devices/vdp_timing_contract.c",
    "tests/api/observation_contract.c",
)


class ContractError(AssertionError):
    """A named refusal: the tree no longer matches the recorded zero-behaviour bytes."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def write_json(path, document):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def sha256_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def projection(root):
    """The stable, HARDEN-03-safe view of the editable vector manifest.

    ``unsupported_extensions`` (and every other block HARDEN-03 edits) is
    excluded on purpose: Plan 04 changes three reason strings there and this
    guard must neither observe nor depend on them.
    """
    manifest = read_json(pathlib.Path(root) / VECTOR_MANIFEST_REL)
    return {
        "denominator": manifest["denominator"],
        "tests": {entry["path"]: entry["tests"] for entry in manifest["files"]},
        "sub_forms": {entry["path"]: entry["sub_forms"]
                      for entry in manifest["files"]},
        "selected_sha256": manifest["selected"]["sha256"],
    }


def snapshot(root):
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                          capture_output=True, text=True, timeout=120)
    check(head.returncode == 0,
          "cannot resolve HEAD: %s" % head.stderr.strip())
    return {
        "schema": SCHEMA,
        "recorded_from_commit": head.stdout.strip(),
        "protected": {path: sha256_file(pathlib.Path(root) / path)
                      for path in PROTECTED},
        "manifest_projection": projection(root),
    }


def check_tree(root):
    root = pathlib.Path(root)
    recorded = read_json(root / DIGEST_MANIFEST_REL)
    check(recorded.get("schema") == SCHEMA,
          "recorded-manifest-schema-invalid: %r" % recorded.get("schema"))
    protected = recorded.get("protected")
    check(isinstance(protected, dict), "recorded-manifest-protected-invalid")
    check(set(protected) == set(PROTECTED),
          "recorded-manifest-protected-set-differs")
    for path in PROTECTED:
        expected = str(protected[path])
        check(bool(HEX64.fullmatch(expected)),
              "recorded-digest-malformed: %s" % path)
        target = root / path
        if not target.is_file():
            raise ContractError("protected-source-missing: %s" % path)
        if sha256_file(target) != expected:
            raise ContractError("protected-source-changed: %s" % path)

    recorded_projection = recorded.get("manifest_projection")
    check(isinstance(recorded_projection, dict),
          "recorded-manifest-projection-invalid")
    actual = projection(root)

    if actual["denominator"] != recorded_projection.get("denominator"):
        raise ContractError("manifest-denominator-changed")

    recorded_tests = recorded_projection.get("tests")
    check(isinstance(recorded_tests, dict),
          "recorded-manifest-tests-invalid")
    for path in sorted(set(actual["tests"]) | set(recorded_tests)):
        if actual["tests"].get(path) != recorded_tests.get(path):
            raise ContractError("manifest-tests-changed: %s" % path)

    recorded_sub_forms = recorded_projection.get("sub_forms")
    check(isinstance(recorded_sub_forms, dict),
          "recorded-manifest-sub-forms-invalid")
    for path in sorted(set(actual["sub_forms"]) | set(recorded_sub_forms)):
        if actual["sub_forms"].get(path) != recorded_sub_forms.get(path):
            raise ContractError("manifest-sub-forms-changed: %s" % path)

    if actual["selected_sha256"] != recorded_projection.get("selected_sha256"):
        raise ContractError("manifest-selected-changed")


def _stage(root):
    """Copy the guard's whole input set into a temporary tree, same relative layout."""
    for rel in PROTECTED + (VECTOR_MANIFEST_REL, DIGEST_MANIFEST_REL):
        target = pathlib.Path(root) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / rel).read_bytes())


def _require_rejection(root, token):
    try:
        check_tree(root)
    except ContractError as error:
        check(token in str(error),
              "control %s was rejected for the wrong reason: %s" % (token, error))
    else:
        raise ContractError("control %s was not rejected" % token)


def run_controls():
    """Prove the guard fails on a flipped byte, a missing file and a drifted projection."""
    with tempfile.TemporaryDirectory(prefix="vdp-free-a-") as directory:
        root = pathlib.Path(directory)

        _stage(root)
        target = root / "src/vdp.c"
        raw = bytearray(target.read_bytes())
        raw[0] ^= 0x01
        target.write_bytes(bytes(raw))
        _require_rejection(root, "protected-source-changed: src/vdp.c")
        print("control ok: protected-source-changed: src/vdp.c")

        _stage(root)
        (root / "src/state_digest.c").unlink()
        _require_rejection(root, "protected-source-missing: src/state_digest.c")
        print("control ok: protected-source-missing: src/state_digest.c")

        _stage(root)
        vector_manifest = root / VECTOR_MANIFEST_REL
        manifest = read_json(vector_manifest)
        manifest["denominator"]["records"] = 317501
        write_json(vector_manifest, manifest)
        _require_rejection(root, "manifest-denominator-changed")
        print("control ok: manifest-denominator-changed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true",
                      help="record the current tree's digests and projection")
    mode.add_argument("--check", action="store_true",
                      help="re-hash the tree and compare with the record (default)")
    args = parser.parse_args(argv)
    try:
        if args.write:
            write_json(ROOT / DIGEST_MANIFEST_REL, snapshot(ROOT))
            print("vdp_free_a_contract: WROTE %s" % DIGEST_MANIFEST_REL)
            return 0
        check_tree(ROOT)
        run_controls()
        print("vdp_free_a_contract: PASS (%d protected files, manifest projection frozen)"
              % len(PROTECTED))
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError,
            json.JSONDecodeError, subprocess.SubprocessError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
