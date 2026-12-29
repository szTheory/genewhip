#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fail-closed validation for the single required preview CI status."""
import json
import os
import re
import sys

# The legacy v0.2 preview roster. Kept verbatim as a compatibility alias for
# the historical phase7 continuation contract; the live per-event rosters are
# the named sets below.
REQUIRED_LANES = ("safety", "gameplay", "desktop", "package", "performance",
                  "product-smoke", "phase7-fast")
COMMON_LANES = ("safety", "performance", "product-smoke")
LEGACY_LANES = ("gameplay", "desktop", "package", "phase7-fast")
FULL_V02_LANE = "v02-release-qualification"
LIBRETRO_LANE = "libretro"
V09_PACKAGE_LANE = "v09-package"
RELEASE_SOURCE_LANE = "release-source"
SAFETY_LINUX_LANE = "safety-linux"
CHANGES_LANE = "changes"
BASE_JUDGE_LANE = "base-judge"
MACOS_PR_LANE = "macos-pr"
# Pull-request and merge-queue CI runs the Linux required lanes and the
# path-selected macOS lane. The macOS release lanes still run only on trusted
# main pushes (the release gate), on schedule, and on dispatch. A main push also
# runs the full Linux gate, so the commit that landed is the one proven.
PULL_REQUEST_LANES = (SAFETY_LINUX_LANE, LIBRETRO_LANE, CHANGES_LANE, BASE_JUDGE_LANE)
# Selected by the `changes` job output rather than by the event: required when
# the source path group matches, skipped when it does not.
CONDITIONAL_PR_LANES = (MACOS_PR_LANE,)
PUSH_MAIN_LANES = COMMON_LANES + ("v09-package", RELEASE_SOURCE_LANE, LIBRETRO_LANE,
                                  SAFETY_LINUX_LANE)
NORMAL_LANES = PULL_REQUEST_LANES
DISPATCH_LANES = COMMON_LANES + LEGACY_LANES + (FULL_V02_LANE,)
RUN_BOUND_LANES = ("product-smoke", "phase7-fast", FULL_V02_LANE, LIBRETRO_LANE,
                   "v09-package", RELEASE_SOURCE_LANE, SAFETY_LINUX_LANE,
                   CHANGES_LANE, BASE_JUDGE_LANE, MACOS_PR_LANE)
SUPPORTED_EVENTS = ("pull_request", "merge_group", "push", "workflow_dispatch")
SHA = re.compile(r"^[0-9a-f]{40}$")


def _is_normal_source_check(event_name, event_ref=None):
    return event_name in {"pull_request", "merge_group"} or \
        event_name == "push" and event_ref == "refs/heads/main"


def required_lanes_for(event_name, event_ref=None):
    """Return the explicit per-event required roster."""
    if event_name in {"pull_request", "merge_group"}:
        return PULL_REQUEST_LANES
    if event_name == "push" and event_ref == "refs/heads/main":
        return PUSH_MAIN_LANES
    if event_name == "workflow_dispatch":
        return DISPATCH_LANES
    return COMMON_LANES


def validate_lanes(needs, event_name, source_sha, head_sha, base_sha, event_ref=None,
                   expected_run_id=None, expected_run_attempt=None, changes_macos=None):
    """Return stable rejection codes for incomplete or stale required CI evidence."""
    problems = []
    if event_name not in SUPPORTED_EVENTS:
        return ["unsupported-event"]
    for name, value in (("source", source_sha), ("head", head_sha), ("base", base_sha)):
        if not isinstance(value, str) or not SHA.fullmatch(value):
            return [f"expected-{name}-sha-invalid"]
    if not isinstance(needs, dict):
        return ["needs-not-object"]

    required_lanes = required_lanes_for(event_name, event_ref)
    expected = set(required_lanes)
    conditional = set(CONDITIONAL_PR_LANES)
    actual = set(needs) - {"attestation"}
    expected_identity = {"source_sha": source_sha, "head_sha": head_sha, "base_sha": base_sha}
    # Every lane that is not required for this event must be skipped, never
    # successful: a Linux-only PR pass must not count as macOS evidence, and a
    # dispatch qualification must not count as release evidence. Conditional
    # lanes are handled by the dedicated rule below.
    skip_labels = {
        FULL_V02_LANE: "full-v02-lane-must-skip-unselected-event",
        LIBRETRO_LANE: "libretro-lane-must-skip-unselected-event",
        V09_PACKAGE_LANE: "v09-lane-must-skip-unselected-event",
        RELEASE_SOURCE_LANE: "release-source-lane-must-skip-unselected-event",
    }
    unselected = actual - expected - conditional
    for lane in sorted(unselected):
        record = needs.get(lane)
        if lane in LEGACY_LANES:
            label = f"legacy-lane-must-skip-unselected-event:{lane}"
        elif lane in skip_labels:
            label = skip_labels[lane]
        else:
            label = f"lane-must-skip-unselected-event:{lane}"
        if not isinstance(record, dict) or record.get("result") != "skipped":
            problems.append(label)
    for lane in required_lanes:
        if lane not in actual:
            problems.append(f"required-lane-missing:{lane}")

    for lane in required_lanes:
        if lane not in needs:
            continue
        record = needs[lane]
        if not isinstance(record, dict):
            problems.append(f"required-lane-invalid:{lane}")
            continue
        result = record.get("result")
        if result != "success":
            label = result if isinstance(result, str) and result else "missing"
            problems.append(f"required-lane-{label}:{lane}")
        outputs = record.get("outputs")
        if not isinstance(outputs, dict):
            problems.append(f"lane-identity-missing:{lane}")
            continue
        for field, expected_value in expected_identity.items():
            value = outputs.get(field)
            reason = {"source_sha": "stale-source", "head_sha": "stale-head",
                      "base_sha": "stale-base"}[field]
            if value != expected_value:
                problems.append(f"{reason}:{lane}")
        if lane in RUN_BOUND_LANES and expected_run_id is not None:
            for field, expected_value in (("run_id", str(expected_run_id)),
                                          ("run_attempt", str(expected_run_attempt)),
                                          ("event_name", event_name)):
                if outputs.get(field) != expected_value:
                    problems.append(f"lane-event-identity-mismatch:{lane}:{field}")

    # A conditional lane is required only when the `changes` job selected it.
    # An invalid or missing output fails closed rather than accepting a skip.
    for lane in CONDITIONAL_PR_LANES:
        record = needs.get(lane)
        result = record.get("result") if isinstance(record, dict) else None
        if event_name not in {"pull_request", "merge_group"}:
            if result != "skipped":
                problems.append(f"conditional-lane-{result or 'missing'}:{lane}")
            continue
        if changes_macos not in {"true", "false"}:
            problems.append("changes-output-invalid")
            continue
        if changes_macos == "true":
            if result != "success":
                problems.append(f"conditional-lane-{result or 'missing'}:{lane}")
                continue
            outputs = record.get("outputs")
            if not isinstance(outputs, dict):
                problems.append(f"lane-identity-missing:{lane}")
                continue
            for field, expected_value in expected_identity.items():
                reason = {"source_sha": "stale-source", "head_sha": "stale-head",
                          "base_sha": "stale-base"}[field]
                if outputs.get(field) != expected_value:
                    problems.append(f"{reason}:{lane}")
            if expected_run_id is not None:
                for field, expected_value in (("run_id", str(expected_run_id)),
                                              ("run_attempt", str(expected_run_attempt)),
                                              ("event_name", event_name)):
                    if outputs.get(field) != expected_value:
                        problems.append(f"lane-event-identity-mismatch:{lane}:{field}")
        elif result != "skipped":
            problems.append(f"conditional-lane-ran-unnecessarily:{lane}")

    attestation = needs.get("attestation")
    if not isinstance(attestation, dict):
        problems.append("attestation-job-missing")
    elif (event_name in {"push", "workflow_dispatch"} and event_ref == "refs/heads/main"):
        if attestation.get("result") != "success":
            problems.append(f"attestation-job-{attestation.get('result') or 'missing'}:trusted-main-push")
        outputs = attestation.get("outputs")
        if not isinstance(outputs, dict):
            problems.append("attestation-identity-missing")
        else:
            for field, value in expected_identity.items():
                if outputs.get(field) != value:
                    problems.append(f"attestation-stale-{field.removesuffix('_sha')}")
    elif attestation.get("result") != "skipped":
        problems.append(f"attestation-job-must-skip-untrusted:{attestation.get('result') or 'missing'}")
    return problems


def main():
    try:
        needs = json.loads(os.environ["NEEDS_JSON"])
        event_name = os.environ["EVENT_NAME"]
        source_sha = os.environ["EXPECTED_SOURCE_SHA"]
        head_sha = os.environ["EXPECTED_HEAD_SHA"]
        base_sha = os.environ["EXPECTED_BASE_SHA"]
        event_ref = os.environ["EVENT_REF"]
        run_id = os.environ.get("EXPECTED_RUN_ID")
        run_attempt = os.environ.get("EXPECTED_RUN_ATTEMPT")
        changes_macos = os.environ.get("CHANGES_MACOS")
    except (KeyError, json.JSONDecodeError) as exc:
        print(f"REJECT: aggregate-input-invalid:{type(exc).__name__}", file=sys.stderr)
        return 2
    problems = validate_lanes(needs, event_name, source_sha, head_sha, base_sha, event_ref,
                              run_id, run_attempt, changes_macos)
    if problems:
        for problem in problems:
            print("REJECT: " + problem, file=sys.stderr)
        return 1
    required_lanes = required_lanes_for(event_name, event_ref)
    print(f"required-aggregate: PASS ({len(required_lanes)}/{len(required_lanes)} current, successful lanes; " + event_name + ")")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
