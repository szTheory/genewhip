#!/usr/bin/env python3
"""Prove the schema-v2 manifest's timing classification and reject each malformed
timing shape for its intended reason.

The contract needs no corpus and no runner: it reads only the committed
manifest, the committed selection pin and the classification rule.
"""
import copy
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import inventory  # noqa: E402
import timing  # noqa: E402

LOCKED_NON_EXACT = ("CLR", "MOVEfromSR", "TAS", "DIVS", "DIVU")
EXPECTED_DENOMINATOR = {"upstream_files": 127, "records": 317500,
                        "admitted_files": 125, "excluded_files": 2}
FORBIDDEN_KEY = "prefetch_clocks"


def fail(message):
    print(json.dumps({"status": "infrastructure_error", "reason": message}),
          file=sys.stderr)
    sys.exit(2)


def contains_forbidden_key(node):
    if isinstance(node, dict):
        return any(key == FORBIDDEN_KEY or contains_forbidden_key(value)
                   for key, value in node.items())
    if isinstance(node, list):
        return any(contains_forbidden_key(value) for value in node)
    return False


def rejected(document, token):
    """Require validate_timing to reject one mutation with the named token."""
    try:
        inventory.validate_timing(document)
    except ValueError as error:
        if token not in str(error):
            fail("wrong timing rejection: wanted %r, got %s" % (token, error))
        return
    fail("accepted: " + token)


def entry_for(document, form):
    return next(entry for entry in document["files"] if form in entry["forms"])


def main():
    manifest = json.loads((ROOT / "manifest.json").read_text())
    selected = json.loads((ROOT / "selected.json").read_text())
    inventory.validate_manifest(manifest)
    inventory.validate_timing(manifest)

    files = manifest["files"]
    if len(files) != 127:
        fail("expected 127 files, found %d" % len(files))

    classes = {}
    reasons = {}
    declared = {}
    for entry in files:
        for name, policy in entry["forms"].items():
            if policy.get("timing_class") not in timing.TIMING_CLASSES:
                fail("timing_class: %s:%s" % (entry["path"], name))
            reason = policy.get("timing_reason")
            if not isinstance(reason, str) or not reason.strip():
                fail("timing_reason: %s:%s" % (entry["path"], name))
            declared.setdefault(name, []).append((policy["timing_class"], reason))
            classes.setdefault(name, set()).add(policy["timing_class"])
            reasons.setdefault(name, set()).add(reason)
    if len(declared) != 111:
        fail("expected 111 distinct sub-forms, found %d" % len(declared))
    if any(len(values) != 1 for values in classes.values()) or \
            any(len(values) != 1 for values in reasons.values()):
        drifted = sorted(name for name in declared
                         if len(classes[name]) != 1 or len(reasons[name]) != 1)
        fail("timing drift across files: " + ", ".join(drifted))

    for name in LOCKED_NON_EXACT:
        if classes.get(name) != {"approximate"}:
            fail("exact-timing set: " + name)

    exact = {name for name, values in classes.items() if values == {"exact"}}
    unmodeled = {name for name, values in classes.items() if values == {"unmodeled"}}
    if unmodeled:
        fail("unmodeled must be empty this phase: " + ", ".join(sorted(unmodeled)))
    for name in exact:
        reason = next(iter(reasons[name]))
        if timing.MANUAL_TOTAL.get(name) is None:
            fail("timing_reference: exact form has no manual citation: " + name)
        if timing.MANUAL_TOTAL[name] not in reason or "model claim" not in reason:
            fail("timing_reference: %s reason lacks its citation or model claim" % name)

    implemented = {name for entry in files for name, policy in entry["forms"].items()
                   if policy.get("implemented") is True}
    expected_citations = implemented - set(LOCKED_NON_EXACT)
    if set(timing.MANUAL_TOTAL) != expected_citations:
        missing = sorted(expected_citations - set(timing.MANUAL_TOTAL))
        extra = sorted(set(timing.MANUAL_TOTAL) - expected_citations)
        fail("timing_reference coverage: missing=%s extra=%s" % (missing, extra))

    if contains_forbidden_key(manifest):
        fail("prefetch constant: manifest")

    pinned = manifest["selected"]["sha256"]
    actual = hashlib.sha256((ROOT / "selected.json").read_bytes()).hexdigest()
    if pinned != actual:
        fail("selected.sha256 mismatch")
    if manifest.get("denominator") != EXPECTED_DENOMINATOR:
        fail("denominator block changed: %r" % (manifest.get("denominator"),))

    # Mutation controls: each malformed timing shape must fail by name.
    def mutated(change):
        document = copy.deepcopy(manifest)
        change(document)
        return document

    def set_form(name, **values):
        def change(document):
            entry_for(document, name)["forms"][name].update(values)
        return change

    rejected(mutated(lambda d: entry_for(d, "NOP")["forms"]["NOP"].pop("timing_class")),
             "timing_class")
    rejected(mutated(set_form("NOP", timing_class="mystery")), "timing_class")
    rejected(mutated(set_form("NOP", timing_reason="   ")), "timing_reason")
    rejected(mutated(set_form("CLR", timing_class="exact",
                              timing_reason="MC68000UM Table 8-6; model claim")),
             "exact-timing set")
    rejected(mutated(set_form("MOVE", timing_class="excluded")),
             "timing_class inconsistent")
    rejected(mutated(set_form("NOP", timing_reason="measured zero deviations")),
             "timing_reference")
    rejected(mutated(lambda d: entry_for(d, "NOP")["forms"]["NOP"].__setitem__(
        FORBIDDEN_KEY, 4)), "prefetch constant")

    distribution = ("exact=%d approximate=%d excluded=%d unmodeled=%d"
                    % (len(exact),
                       sum(1 for values in classes.values() if values == {"approximate"}),
                       sum(1 for values in classes.values() if values == {"excluded"}),
                       len(unmodeled)))
    print("vector_timing_manifest: PASS (%s; five locked exclusions; no prefetch constant)"
          % distribution)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, AssertionError) as error:
        print(json.dumps({"status": "infrastructure_error", "reason": str(error)}),
              file=sys.stderr)
        sys.exit(2)
