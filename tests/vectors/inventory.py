#!/usr/bin/env python3
"""Fetch, verify, decode and generate the schema-v2 vector manifest.

Standard library only. The 127 pinned `v1/*.json.bin` files are the denominator;
each entry's bytes, SHA-256 and sub-form partition are measured from the fetched
bytes and the pinned decoder, never hand-written. The corpus is never committed.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import re
import runpy
import struct
import sys
import urllib.request

from forms import sub_form
import defined_ccr
import timing

ROOT = pathlib.Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "manifest.json"
REVISION = "64b253116a3de04aaac4346c43680960dc9b67e5"
RAW_BASE = "https://raw.githubusercontent.com/SingleStepTests/m68000/" + REVISION + "/"
MAGIC = 0x1A3F5D71
RECORDS = 2500
MAX_FILE_BYTES = 16 * 1024 * 1024
PATH_PATTERN = re.compile(r"^v1/[A-Za-z0-9_.]+\.json\.bin$")
SHA_PATTERN = re.compile(r"^[0-9a-f]{64}$")

EXCLUSION_CLASSES = ("state-user-trace", "state-supervisor-write", "address-error-frame",
                     "exception-frame", "instruction-form")

# The 43 files the v1 manifest did not name. Their identity is measured by fetch
# and decode; only the names come from the phase context.
PREVIOUSLY_UNADMITTED = (
    "ABCD.json.bin", "ADDX.b.json.bin", "ADDX.l.json.bin", "ADDX.w.json.bin", "CHK.json.bin",
    "DIVS.json.bin", "DIVU.json.bin", "EXG.json.bin", "ILLEGAL_LINEA.json.bin",
    "ILLEGAL_LINEF.json.bin", "LINK.json.bin", "MOVEM.l.json.bin", "MOVEM.w.json.bin",
    "MOVEP.l.json.bin", "MOVEP.w.json.bin", "MOVEfromUSP.json.bin", "MOVEtoUSP.json.bin",
    "MULS.json.bin", "MULU.json.bin", "NBCD.json.bin", "NEGX.b.json.bin", "NEGX.l.json.bin",
    "NEGX.w.json.bin", "PEA.json.bin", "RESET.json.bin", "ROXL.b.json.bin", "ROXL.l.json.bin",
    "ROXL.w.json.bin", "ROXR.b.json.bin", "ROXR.l.json.bin", "ROXR.w.json.bin", "RTE.json.bin",
    "RTR.json.bin", "SBCD.json.bin", "STOP.json.bin", "SUBX.b.json.bin", "SUBX.l.json.bin",
    "SUBX.w.json.bin", "Scc.json.bin", "TAS.json.bin", "TRAP.json.bin", "TRAPV.json.bin",
    "UNLINK.json.bin",
)

EXCLUDED_FILES = {
    "v1/ILLEGAL_LINEA.json.bin": "Line A (1010) exception frame is outside v0.6; records remain in the denominator",
    "v1/ILLEGAL_LINEF.json.bin": "Line F (1111) exception frame is outside v0.6; records remain in the denominator",
}

UPSTREAM_CAVEATS = {
    "v1/TAS.json.bin": "upstream TAS five-cycle read-modify-write timing caveat; semantics and timing remain unclaimed",
    "v1/TRAPV.json.bin": "upstream TRAPV S-bit triggering caveat; trap path remains unclaimed",
}

UNIMPLEMENTED_FORMS = {
    "SUBX.reg": "SUBX not implemented",
    "LINEA": "line A/F exception frame not modeled",
    "LINEF": "line A/F exception frame not modeled",
}

# Implemented forms whose manifest `reason` must carry more than the default
# "dispatch implemented". TAS is the one family whose timing class is fixed by an
# unresolved hardware question, so the Genesis read-modify-write write-completion
# UNKNOWN is published in the free-text fields rather than implied away.
FORM_REASONS = {
    "TAS": "dispatched; Genesis read-modify-write write completion UNKNOWN",
}

UNSUPPORTED_EXTENSIONS = [
    {"form": "CHK.L", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "DIVS.L", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "MULS.L", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "LINK.L", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "EXTB.L", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "TRAPcc", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "MOVEC", "reason": "MC68010 instruction; absent from the pinned MC68000 v1 corpus"},
    {"form": "MOVES", "reason": "MC68010 instruction; absent from the pinned MC68000 v1 corpus"},
    {"form": "RTD", "reason": "MC68010 instruction; absent from the pinned MC68000 v1 corpus"},
    {"form": "PACK/UNPK", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "bit-field", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "CMP2/CHK2", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
    {"form": "CAS/CAS2", "reason": "68020+ form; absent from the pinned MC68000 v1 corpus"},
]

# The label families `validate_manifest` enforces. MOVEC, MOVES and RTD are
# MC68010 instructions; the rest are 68020+ forms. Neither family is a 68000 form.
MC68010_FORMS = frozenset(("MOVEC", "MOVES", "RTD"))
MC68020_FORMS = frozenset(("CHK.L", "DIVS.L", "MULS.L", "LINK.L", "EXTB.L", "TRAPcc",
                           "PACK/UNPK", "bit-field", "CMP2/CHK2", "CAS/CAS2"))

ADMISSION_POLICY = (
    "Admitted files contribute executed and classified records to the denominator. "
    "The 41 previously unadmitted non-line files are admitted because their register or "
    "implemented records already pass; their unimplemented sub-forms are classified, not "
    "dispatched. v1/ILLEGAL_LINEA.json.bin and v1/ILLEGAL_LINEF.json.bin are excluded "
    "because the line 1010/1111 exception frame is outside v0.6."
)

METADATA_KEYS = ("repository", "revision", "raw_base", "license", "license_review", "oracle")


def fetch(path, expected=None):
    """Download one pinned corpus file, bounded to its expected size plus one byte."""
    limit = expected["bytes"] + 1 if expected is not None else MAX_FILE_BYTES + 1
    with urllib.request.urlopen(RAW_BASE + path, timeout=30) as response:
        data = response.read(limit)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("refusing oversized corpus file: " + path)
    return data


def verify_identity(data, expected=None):
    """Require exact byte length, SHA-256, header magic and record count."""
    if expected is not None:
        if len(data) != expected["bytes"]:
            raise ValueError("identity mismatch: byte length for " + expected["path"])
        if hashlib.sha256(data).hexdigest() != expected["sha256"]:
            raise ValueError("identity mismatch: sha256 for " + expected["path"])
    magic, count = struct.unpack_from("<II", data)
    if magic != MAGIC:
        raise ValueError("identity mismatch: header magic for " + (expected or {}).get("path", "source"))
    if count != RECORDS:
        raise ValueError("identity mismatch: header count for " + (expected or {}).get("path", "source"))
    return len(data), hashlib.sha256(data).hexdigest()


def decode_source(data, expected=None):
    """Decode every record with the pinned decoder and count its sub-forms."""
    decoder = runpy.run_path(str(ROOT / "upstream/decode.py"))
    magic, count = struct.unpack_from("<II", data)
    if magic != MAGIC:
        raise ValueError("identity mismatch: header magic")
    offset = 8
    decoded = collections.Counter()
    for index in range(count):
        offset, test = decoder["decode_test"](data, offset)
        opcode = test["initial"]["prefetch"][0]
        form = sub_form(opcode)
        if form == "other":
            name = expected["path"] if expected else "source"
            raise ValueError("unclassified opcode %#06x in %s[%d]" % (opcode, name, index))
        decoded[form] += 1
    if offset != len(data):
        raise ValueError("unconsumed binary bytes")
    if expected is not None and "sub_forms" in expected:
        if dict(decoded) != expected["sub_forms"]:
            raise ValueError("sub-form denominator mismatch: " + expected["path"])
    return dict(decoded)


def build_entry(path, data, sub_forms, timing_map):
    """Build one schema-v2 files entry from the measured bytes and partition.

    The timing class and reason are generated from the authoring report for the
    sub-form name, so every file that declares a name carries the same pair.
    """
    family = path[len("v1/"):-len(".json.bin")]
    forms = {}
    for name in sorted(sub_forms):
        implemented = name not in UNIMPLEMENTED_FORMS
        timing_class, timing_reason = timing_map[name]
        forms[name] = {"implemented": implemented,
                       "defined_ccr": defined_ccr.mask_for(name),
                       "reason": UNIMPLEMENTED_FORMS.get(
                           name, FORM_REASONS.get(name, "dispatch implemented")),
                       "timing_class": timing_class,
                       "timing_reason": timing_reason}
    entry = {
        "path": path,
        "family": family,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "tests": sum(sub_forms.values()),
        "license": "MIT",
        "sub_forms": dict(sorted(sub_forms.items())),
        "forms": forms,
        "admission": "excluded" if path in EXCLUDED_FILES else "admitted",
    }
    if path in EXCLUDED_FILES:
        entry["exclusion_class"] = "exception-frame"
        entry["reason"] = EXCLUDED_FILES[path]
    if path in UPSTREAM_CAVEATS:
        entry["upstream_caveat"] = UPSTREAM_CAVEATS[path]
    return entry


def build_manifest(entries):
    """Assemble the complete schema-v2 manifest, preserving v1 metadata exactly."""
    previous = json.loads(MANIFEST_PATH.read_text())
    entries = sorted(entries, key=lambda entry: entry["path"])
    admitted = sum(1 for entry in entries if entry["admission"] == "admitted")
    excluded = sum(1 for entry in entries if entry["admission"] == "excluded")
    manifest = {}
    manifest["schema_version"] = 2
    for key in METADATA_KEYS:
        manifest[key] = previous[key]
    manifest["admission_policy"] = ADMISSION_POLICY
    manifest["files"] = entries
    manifest["denominator"] = {
        "upstream_files": len(entries),
        "records": sum(entry["tests"] for entry in entries),
        "admitted_files": admitted,
        "excluded_files": excluded,
    }
    manifest["unsupported_extensions"] = UNSUPPORTED_EXTENSIONS
    manifest["retained_files"] = previous["retained_files"]
    manifest["selected"] = previous["selected"]
    manifest["unchecked"] = previous["unchecked"]
    return manifest


def validate_manifest(manifest):
    """Reject every malformed shape with a named reason; a skip is never a pass."""
    if manifest.get("schema_version") != 2:
        raise ValueError("schema_version must be 2")
    files = manifest.get("files")
    if not isinstance(files, list) or len(files) != 127:
        raise ValueError("files must contain exactly 127 entries")
    seen = set()
    total = admitted = excluded = 0
    mask_seen = {}
    for entry in files:
        path = entry.get("path")
        if not isinstance(path, str) or not PATH_PATTERN.match(path):
            raise ValueError("path is not a v1/*.json.bin path: %r" % (path,))
        if path in seen:
            raise ValueError("duplicate path: " + path)
        seen.add(path)
        if not isinstance(entry.get("bytes"), int) or entry["bytes"] <= 0:
            raise ValueError("bytes must be a positive integer for " + path)
        if entry["bytes"] > MAX_FILE_BYTES:
            raise ValueError("bytes exceeds the %d-byte limit for %s"
                             % (MAX_FILE_BYTES, path))
        if not isinstance(entry.get("sha256"), str) or not SHA_PATTERN.match(entry["sha256"]):
            raise ValueError("sha256 must be 64 lowercase hex for " + path)
        if entry.get("tests") != RECORDS:
            raise ValueError("tests must be 2500 for " + path)
        if entry.get("license") != "MIT":
            raise ValueError("license must be MIT for " + path)
        if not isinstance(entry.get("family"), str) or not entry["family"].strip():
            raise ValueError("family must be non-empty for " + path)
        sub_forms = entry.get("sub_forms")
        if not isinstance(sub_forms, dict) or not sub_forms:
            raise ValueError("sub_forms must be a non-empty object for " + path)
        if any(not isinstance(value, int) or value <= 0 for value in sub_forms.values()):
            raise ValueError("sub_forms counts must be positive integers for " + path)
        if sum(sub_forms.values()) != entry["tests"]:
            raise ValueError("sub-form denominator mismatch: sub_forms must sum to tests for " + path)
        forms = entry.get("forms")
        if not isinstance(forms, dict) or set(forms) != set(sub_forms):
            raise ValueError("forms keys must equal sub_forms keys for " + path)
        for name, policy in forms.items():
            if not isinstance(policy, dict):
                raise ValueError("forms entry must be an object for %s:%s" % (path, name))
            if not isinstance(policy.get("implemented"), bool):
                raise ValueError("implemented must be a boolean for %s:%s" % (path, name))
            if "defined_ccr" not in policy:
                raise ValueError("defined_ccr missing for %s:%s" % (path, name))
            mask = defined_ccr.validate_mask(name, policy["defined_ccr"])
            previous_mask = mask_seen.get(name)
            if previous_mask is not None and previous_mask != mask:
                raise ValueError("defined_ccr inconsistent for %s" % name)
            mask_seen[name] = mask
            if not policy["implemented"] and not str(policy.get("reason") or "").strip():
                raise ValueError("unimplemented form needs a reason for %s:%s" % (path, name))
        admission = entry.get("admission")
        if admission not in ("admitted", "excluded"):
            raise ValueError("admission must be admitted or excluded for " + path)
        if admission == "excluded":
            excluded += 1
            classes = entry.get("exclusion_class")
            if isinstance(classes, list) or classes not in EXCLUSION_CLASSES:
                raise ValueError("exclusion_class must be exactly one of the closed set for " + path)
            if not str(entry.get("reason") or "").strip():
                raise ValueError("excluded file needs a reason: " + path)
        else:
            admitted += 1
            if "exclusion_class" in entry:
                raise ValueError("admitted file must not carry exclusion_class for " + path)
        total += entry["tests"]
    if total != 317500:
        raise ValueError("sum of tests must be 317500, got %d" % total)
    expected_denominator = {"upstream_files": len(files), "records": total,
                            "admitted_files": admitted, "excluded_files": excluded}
    if manifest.get("denominator") != expected_denominator:
        raise ValueError("denominator block disagrees with the derived counts")
    if admitted + excluded != 127:
        raise ValueError("admitted_files + excluded_files must equal 127")
    extensions = manifest.get("unsupported_extensions")
    if not isinstance(extensions, list) or len(extensions) != 13:
        raise ValueError("unsupported_extensions must list 13 entries")
    for item in extensions:
        if not isinstance(item, dict) or not str(item.get("reason") or "").strip():
            raise ValueError("unsupported_extensions entry needs a reason")
    # Walk the document in its own order so the reported error is the first wrong
    # row, matching the manifest contract's first-failure convention. Validate the
    # types before classification: a missing or non-string form/reason must be a
    # named ValueError (the infrastructure-error path), never a KeyError/TypeError.
    for item in extensions:
        form = item.get("form")
        reason = item.get("reason")
        if not isinstance(form, str) or not form.strip():
            raise ValueError("unsupported_extensions entry needs a form")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("unsupported_extensions entry needs a reason")
        if form in MC68010_FORMS:
            if "MC68010" not in reason:
                raise ValueError("MC68010 label missing for " + form)
        elif form in MC68020_FORMS:
            if "68020+" not in reason:
                raise ValueError("68020+ label missing for " + form)
        else:
            raise ValueError("unsupported_extensions form is not classified: " + str(form))
    for key in ("retained_files", "selected", "unchecked"):
        if key not in manifest:
            raise ValueError("manifest must keep the %s key" % key)
    return manifest


FORBIDDEN_TIMING_KEYS = ("prefetch_clocks",)


def _forbidden_key(node):
    """The first forbidden timing key found anywhere in a document, or None."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in FORBIDDEN_TIMING_KEYS:
                return key
            found = _forbidden_key(value)
            if found is not None:
                return found
    elif isinstance(node, list):
        for value in node:
            found = _forbidden_key(value)
            if found is not None:
                return found
    return None


def validate_timing(manifest):
    """Reject every malformed timing shape with a named reason.

    This is the timing schema, separate from the base manifest schema in
    `validate_manifest`: a normal lane runs both, while the explicit timing
    authoring pass is the only path that may read a manifest before the fields
    exist. A missing class is an infrastructure error, never a default.
    """
    files = manifest.get("files")
    if not isinstance(files, list):
        raise ValueError("timing_class: files")
    seen = {}
    implemented_forms = set()
    for entry in files:
        path = entry.get("path", "?")
        if _forbidden_key(entry) is not None:
            raise ValueError("prefetch constant: " + path)
        forms = entry.get("forms")
        if not isinstance(forms, dict):
            raise ValueError("timing_class: %s:forms" % path)
        for name, policy in forms.items():
            timing_class = policy.get("timing_class")
            if timing_class not in timing.TIMING_CLASSES:
                raise ValueError("timing_class: %s:%s" % (path, name))
            reason = policy.get("timing_reason")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError("timing_reason: %s:%s" % (path, name))
            pair = (timing_class, reason)
            previous = seen.get(name)
            if previous is not None and previous != pair:
                raise ValueError("timing_class inconsistent: " + name)
            seen[name] = pair
            if name in timing.NON_EXACT and timing_class == "exact":
                raise ValueError("exact-timing set: " + name)
            if (timing_class == "exact" and "MC68000UM Table 8-" not in reason
                    and "model claim" not in reason):
                raise ValueError("timing_reference: %s:%s" % (path, name))
            if policy.get("implemented") is True:
                implemented_forms.add(name)
    expected = implemented_forms - set(timing.NON_EXACT)
    actual = set(timing.MANUAL_TOTAL)
    missing = expected - actual
    extra = actual - expected
    if missing or extra:
        raise ValueError("timing_reference coverage: missing=%s extra=%s"
                         % (sorted(missing), sorted(extra)))
    return manifest


def pinned_paths():
    """The 127 pinned paths: the previously named files plus the 43 newly enumerated."""
    previous = json.loads(MANIFEST_PATH.read_text())
    existing = previous.get("files", previous.get("sources", []))
    paths = {entry["path"] for entry in existing}
    paths.update("v1/" + name for name in PREVIOUSLY_UNADMITTED)
    return sorted(paths)


def known_identity():
    previous = json.loads(MANIFEST_PATH.read_text())
    entries = previous.get("files", previous.get("sources", []))
    return {entry["path"]: entry for entry in entries}


def load_corpus(args, path, expected):
    local = args.corpus_dir / pathlib.PurePosixPath(path).name
    if not local.exists():
        if not args.fetch:
            raise ValueError("cached corpus file missing; rerun --fetch: " + path)
        args.corpus_dir.mkdir(parents=True, exist_ok=True)
        local.write_bytes(fetch(path, expected))
    data = local.read_bytes()
    verify_identity(data, expected)
    return data


def run(args):
    paths = pinned_paths()
    if len(paths) != 127:
        raise ValueError("expected 127 pinned files, found %d" % len(paths))
    identity = known_identity()
    if args.source:
        if args.source not in paths:
            raise ValueError("source is not a pinned file: " + args.source)
        data = load_corpus(args, args.source, identity.get(args.source))
        sub_forms = decode_source(data, identity.get(args.source))
        print(json.dumps({"path": args.source, "sub_forms": sub_forms}, sort_keys=True))
        return 0
    if not args.timing_report:
        if args.write:
            raise ValueError("timing report required for --write")
        raise ValueError("timing report required")
    report = json.loads(args.timing_report.read_text())
    stats = timing.aggregate_stats(report)
    timing_map = {}
    entries = []
    for path in paths:
        data = load_corpus(args, path, identity.get(path))
        sub_forms = decode_source(data, identity.get(path))
        for name in sub_forms:
            if name not in timing_map:
                implemented = name not in UNIMPLEMENTED_FORMS
                timing_map[name] = timing.classify(name, implemented, stats.get(name))
        entries.append(build_entry(path, data, sub_forms, timing_map))
    manifest = build_manifest(entries)
    validate_manifest(manifest)
    validate_timing(manifest)
    if args.write:
        MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"files": len(manifest["files"]),
                      "records": manifest["denominator"]["records"],
                      "admitted": manifest["denominator"]["admitted_files"],
                      "excluded": manifest["denominator"]["excluded_files"]}, sort_keys=True))
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir", type=pathlib.Path, default=pathlib.Path("build/vector-corpus"))
    parser.add_argument("--fetch", action="store_true", help="explicitly download pinned bytes")
    parser.add_argument("--write", action="store_true", help="write the schema-v2 manifest")
    parser.add_argument("--source", help="one pinned path for a single-file check")
    parser.add_argument("--timing-report", type=pathlib.Path,
                        help="full-lane authoring report carrying timing_stats")
    return run(parser.parse_args())


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, struct.error, AssertionError) as error:
        print(json.dumps({"status": "infrastructure_error", "reason": str(error)}), file=sys.stderr)
        sys.exit(2)
