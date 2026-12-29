#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Required CI aggregate contract with named state and identity controls."""
import importlib.util
import hashlib
import json
import os
import re
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
AGGREGATE = ROOT / "scripts/ci/aggregate.py"
ATTESTATION_INPUTS = ROOT / "scripts/ci/verify_attestation_inputs.py"
PULL_REQUEST_LANES = ("safety-linux", "libretro", "changes", "base-judge")
MACOS_LANES = ("safety", "performance", "product-smoke", "v09-package",
               "release-source")
PUSH_MAIN_LANES = MACOS_LANES + ("libretro", "safety-linux")
LEGACY_LANES = ("gameplay", "desktop", "package", "phase7-fast")
LANES = PULL_REQUEST_LANES + MACOS_LANES + LEGACY_LANES
LIBRETRO_LANE = "libretro"
SAFETY_LINUX_LANE = "safety-linux"
CHANGES_LANE = "changes"
BASE_JUDGE_LANE = "base-judge"
MACOS_PR_LANE = "macos-pr"
MACOS_PR_TESTS = (
    "benchmark_contract",
    "corpus_rtf_contract",
    "performance_gate",
    "performance_gate_contract",
    "corpus_checkpoint_record",
)
V09_LANE = "v09-package"
RELEASE_SOURCE_LANE = "release-source"
V02_LANE = "v02-release-qualification"
SOURCE_SHA = "1" * 40
HEAD_SHA = "2" * 40
BASE_SHA = "3" * 40


def load_aggregate(test):
    if not AGGREGATE.is_file():
        test.fail("aggregate-validator-missing")
    spec = importlib.util.spec_from_file_location("gw_ci_aggregate", AGGREGATE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def lane(name, result="success", event="pull_request", head=HEAD_SHA):
    return {"result": result, "outputs": {
        "source_sha": SOURCE_SHA, "head_sha": head, "base_sha": BASE_SHA,
        "run_id": "123", "run_attempt": "2", "event_name": event}}


def passing_needs(attestation_result="skipped", changes_macos="true"):
    """A pull-request event: the Linux and path-selected lanes pass."""
    needs = {name: lane(name) for name in PULL_REQUEST_LANES}
    for name in MACOS_LANES + LEGACY_LANES + (V02_LANE,):
        needs[name] = {"result": "skipped", "outputs": {}}
    needs[MACOS_PR_LANE] = (lane(MACOS_PR_LANE) if changes_macos == "true"
                            else {"result": "skipped", "outputs": {}})
    needs["attestation"] = {"result": attestation_result, "outputs": {
        "source_sha": SOURCE_SHA, "head_sha": SOURCE_SHA, "base_sha": BASE_SHA}}
    return needs


def push_main_needs(attestation_result="success"):
    """A trusted main push: the release gate runs the macOS and Linux lanes."""
    needs = {name: lane(name, event="push", head=SOURCE_SHA)
             for name in PUSH_MAIN_LANES}
    for name in LEGACY_LANES + (V02_LANE, CHANGES_LANE, BASE_JUDGE_LANE, MACOS_PR_LANE):
        needs[name] = {"result": "skipped", "outputs": {}}
    needs["attestation"] = {"result": attestation_result, "outputs": {
        "source_sha": SOURCE_SHA, "head_sha": SOURCE_SHA, "base_sha": BASE_SHA}}
    return needs


def dispatch_needs(attestation_result="success"):
    """A workflow_dispatch qualification: the legacy roster passes, other lanes skip."""
    needs = {name: lane(name, event="workflow_dispatch", head=SOURCE_SHA)
             for name in MACOS_LANES + LEGACY_LANES}
    needs[SAFETY_LINUX_LANE] = {"result": "skipped", "outputs": {}}
    needs[LIBRETRO_LANE] = {"result": "skipped", "outputs": {}}
    needs[V09_LANE] = {"result": "skipped", "outputs": {}}
    needs[RELEASE_SOURCE_LANE] = {"result": "skipped", "outputs": {}}
    for name in (CHANGES_LANE, BASE_JUDGE_LANE, MACOS_PR_LANE):
        needs[name] = {"result": "skipped", "outputs": {}}
    needs[V02_LANE] = lane(V02_LANE, event="workflow_dispatch", head=SOURCE_SHA)
    needs["attestation"] = {"result": attestation_result, "outputs": {
        "source_sha": SOURCE_SHA, "head_sha": SOURCE_SHA, "base_sha": BASE_SHA}}
    return needs


class AggregateContract(unittest.TestCase):
    def test_required_roster_rejects_missing_failed_cancelled_and_skipped_jobs(self):
        module = load_aggregate(self)
        self.assertEqual(set(module.REQUIRED_LANES),
                         {"safety", "gameplay", "desktop", "package", "performance",
                          "product-smoke", "phase7-fast"},
                         "legacy-required-roster-changed")
        self.assertEqual(module.required_lanes_for("pull_request", "refs/pull/7/merge"),
                         PULL_REQUEST_LANES)
        self.assertEqual(module.required_lanes_for("push", "refs/heads/main"),
                         PUSH_MAIN_LANES)
        needs = passing_needs()
        self.assertEqual(module.validate_lanes(needs, "pull_request", SOURCE_SHA, HEAD_SHA,
                                               BASE_SHA, changes_macos="true"), [])

        for target, result in ((SAFETY_LINUX_LANE, "missing"), (LIBRETRO_LANE, "failure"),
                               (SAFETY_LINUX_LANE, "cancelled"), (LIBRETRO_LANE, "skipped"),
                               (SAFETY_LINUX_LANE, "neutral")):
            with self.subTest(lane=target, result=result):
                mutated = {key: dict(value) for key, value in needs.items()}
                if result == "missing":
                    del mutated[target]
                else:
                    mutated[target]["result"] = result
                reasons = module.validate_lanes(mutated, "pull_request", SOURCE_SHA, HEAD_SHA,
                                                BASE_SHA, changes_macos="true")
                self.assertIn(f"required-lane-{result}:{target}", reasons)

        legacy = {key: dict(value) for key, value in needs.items()}
        legacy["desktop"]["result"] = "success"
        self.assertIn("legacy-lane-must-skip-unselected-event:desktop",
                      module.validate_lanes(legacy, "pull_request", SOURCE_SHA, HEAD_SHA,
                                            BASE_SHA, changes_macos="true"))

        self.assertIn("lane-must-skip-unselected-event:optional-looking-pass",
                      module.validate_lanes({**needs, "optional-looking-pass": needs[LIBRETRO_LANE]},
                                            "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
                                            changes_macos="true"))
        self.assertIn("unsupported-event", module.validate_lanes(
            needs, "pull_request_target", SOURCE_SHA, HEAD_SHA, BASE_SHA))
        self.assertIn("expected-source-sha-invalid", module.validate_lanes(
            needs, "pull_request", "integration-123", HEAD_SHA, BASE_SHA))

    def test_attestation_is_typed_skip_for_pr_and_fresh_success_for_trusted_main_push(self):
        module = load_aggregate(self)
        needs = passing_needs()
        self.assertEqual(module.validate_lanes(needs, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
                                               "refs/pull/7/merge", changes_macos="true"), [])
        needs["attestation"]["result"] = "success"
        self.assertIn("attestation-job-must-skip-untrusted:success",
                      module.validate_lanes(needs, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
                                            "refs/pull/7/merge", changes_macos="true"))
        trusted = push_main_needs("success")
        self.assertEqual(module.validate_lanes(trusted, "push", SOURCE_SHA, SOURCE_SHA, BASE_SHA,
                                               "refs/heads/main"), [])
        for changed in ("failure", "skipped"):
            bad = dict(trusted)
            bad["attestation"] = {**trusted["attestation"], "result": changed}
            self.assertIn(f"attestation-job-{changed}:trusted-main-push",
                          module.validate_lanes(bad, "push", SOURCE_SHA, SOURCE_SHA, BASE_SHA,
                                                "refs/heads/main"))
        stale = dict(trusted)
        stale["attestation"] = {"result": "success", "outputs": {
            "source_sha": "f" * 40, "head_sha": SOURCE_SHA, "base_sha": BASE_SHA}}
        self.assertIn("attestation-stale-source", module.validate_lanes(
            stale, "push", SOURCE_SHA, SOURCE_SHA, BASE_SHA, "refs/heads/main"))
        skipped_package = dict(trusted)
        skipped_package["product-smoke"] = {**trusted["product-smoke"], "result": "skipped"}
        self.assertIn("required-lane-skipped:product-smoke", module.validate_lanes(
            skipped_package, "push", SOURCE_SHA, SOURCE_SHA, BASE_SHA, "refs/heads/main"))

        dispatched = dispatch_needs("success")
        self.assertEqual(module.validate_lanes(dispatched, "workflow_dispatch", SOURCE_SHA,
            SOURCE_SHA, BASE_SHA, "refs/heads/main", "123", "2"), [])

    def test_aggregate_cli_requires_attestation_only_for_trusted_main_push(self):
        module = load_aggregate(self)
        values = {"NEEDS_JSON": json.dumps(passing_needs()), "EVENT_NAME": "pull_request",
                  "EVENT_REF": "refs/pull/7/merge", "EXPECTED_SOURCE_SHA": SOURCE_SHA,
                  "EXPECTED_HEAD_SHA": HEAD_SHA, "EXPECTED_BASE_SHA": BASE_SHA,
                  "CHANGES_MACOS": "true"}
        with mock.patch.dict(os.environ, values):
            self.assertEqual(module.main(), 0)
        trusted = push_main_needs("success")
        values.update(NEEDS_JSON=json.dumps(trusted), EVENT_NAME="push", EVENT_REF="refs/heads/main",
                      EXPECTED_HEAD_SHA=SOURCE_SHA)
        with mock.patch.dict(os.environ, values):
            self.assertEqual(module.main(), 0)
        trusted["attestation"]["result"] = "skipped"
        values["NEEDS_JSON"] = json.dumps(trusted)
        with mock.patch.dict(os.environ, values):
            self.assertEqual(module.main(), 1)

    def test_required_lanes_reject_stale_source_head_and_base_identity(self):
        module = load_aggregate(self)
        for field, expected, reason in (("source_sha", "4" * 40, "stale-source"),
                                        ("head_sha", "5" * 40, "stale-head"),
                                        ("base_sha", "6" * 40, "stale-base")):
            with self.subTest(field=field):
                needs = passing_needs()
                needs[SAFETY_LINUX_LANE]["outputs"][field] = expected
                reasons = module.validate_lanes(needs, "pull_request", SOURCE_SHA, HEAD_SHA,
                                                BASE_SHA, changes_macos="true")
                self.assertIn(f"{reason}:{SAFETY_LINUX_LANE}", reasons)

    def test_new_required_lanes_reject_wrong_event_run_and_attempt(self):
        module = load_aggregate(self)
        needs = passing_needs()
        self.assertEqual(module.validate_lanes(needs, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
                                               "refs/pull/7/merge", "123", "2", "true"), [])
        for field, value in (("run_id", "124"), ("run_attempt", "1"), ("event_name", "push")):
            changed = json.loads(json.dumps(needs))
            changed[SAFETY_LINUX_LANE]["outputs"][field] = value
            self.assertIn(f"lane-event-identity-mismatch:{SAFETY_LINUX_LANE}:{field}", module.validate_lanes(
                changed, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
                "refs/pull/7/merge", "123", "2", "true"))

    def test_libretro_is_required_on_normal_events_and_binds_all_identities(self):
        module = load_aggregate(self)
        needs = passing_needs()
        self.assertEqual(module.validate_lanes(needs, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
                                               "refs/pull/7/merge", "123", "2", "true"), [])
        merge_group = json.loads(json.dumps(needs))
        for name in PULL_REQUEST_LANES + (MACOS_PR_LANE,):
            merge_group[name]["outputs"]["event_name"] = "merge_group"
        self.assertEqual(module.validate_lanes(merge_group, "merge_group", SOURCE_SHA, HEAD_SHA,
                                               BASE_SHA, "refs/heads/main", "123", "2", "true"), [])
        main_push = push_main_needs("success")
        self.assertEqual(module.validate_lanes(main_push, "push", SOURCE_SHA, SOURCE_SHA,
                                               BASE_SHA, "refs/heads/main", "123", "2"), [])
        for result in ("failure", "cancelled", "skipped"):
            mutated = json.loads(json.dumps(needs))
            mutated[LIBRETRO_LANE]["result"] = result
            self.assertIn(f"required-lane-{result}:libretro", module.validate_lanes(
                mutated, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
                "refs/pull/7/merge", "123", "2", "true"))
        missing = json.loads(json.dumps(needs))
        del missing[LIBRETRO_LANE]
        self.assertIn("required-lane-missing:libretro", module.validate_lanes(
            missing, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
            "refs/pull/7/merge", "123", "2", "true"))
        for field, value in (("source_sha", "4" * 40), ("head_sha", "5" * 40),
                             ("base_sha", "6" * 40), ("run_id", "124"),
                             ("run_attempt", "1"), ("event_name", "push")):
            mutated = json.loads(json.dumps(needs))
            mutated[LIBRETRO_LANE]["outputs"][field] = value
            reasons = module.validate_lanes(mutated, "pull_request", SOURCE_SHA, HEAD_SHA,
                                            BASE_SHA, "refs/pull/7/merge", "123", "2", "true")
            if field in ("source_sha", "head_sha", "base_sha"):
                reason = {"source_sha": "stale-source", "head_sha": "stale-head",
                          "base_sha": "stale-base"}[field]
                self.assertIn(f"{reason}:libretro", reasons)
            else:
                self.assertIn(f"lane-event-identity-mismatch:libretro:{field}", reasons)

    def test_push_to_main_requires_the_linux_release_gate_lane(self):
        # The release commit is proven on main itself, not by tree equality
        # with the pull request that produced it.
        module = load_aggregate(self)
        pushed = push_main_needs("success")
        for result in ("skipped", "failure", "cancelled", "missing"):
            with self.subTest(result=result):
                mutated = json.loads(json.dumps(pushed))
                if result == "missing":
                    del mutated[SAFETY_LINUX_LANE]
                else:
                    mutated[SAFETY_LINUX_LANE]["result"] = result
                self.assertIn(f"required-lane-{result}:{SAFETY_LINUX_LANE}", module.validate_lanes(
                    mutated, "push", SOURCE_SHA, SOURCE_SHA, BASE_SHA,
                    "refs/heads/main", "123", "2"))
        self.assertEqual(module.validate_lanes(pushed, "push", SOURCE_SHA, SOURCE_SHA, BASE_SHA,
                                               "refs/heads/main", "123", "2"), [])

    def test_conditional_macos_lane_is_required_only_when_changes_selects_it(self):
        module = load_aggregate(self)
        required = passing_needs(changes_macos="true")
        self.assertEqual(module.validate_lanes(required, "pull_request", SOURCE_SHA, HEAD_SHA,
                                               BASE_SHA, "refs/pull/7/merge", "123", "2", "true"), [])
        doc_only = passing_needs(changes_macos="false")
        self.assertEqual(module.validate_lanes(doc_only, "pull_request", SOURCE_SHA, HEAD_SHA,
                                               BASE_SHA, "refs/pull/7/merge", "123", "2", "false"), [])
        self.assertIn("conditional-lane-skipped:macos-pr", module.validate_lanes(
            doc_only, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
            "refs/pull/7/merge", "123", "2", "true"))
        self.assertIn("conditional-lane-ran-unnecessarily:macos-pr", module.validate_lanes(
            required, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
            "refs/pull/7/merge", "123", "2", "false"))
        self.assertIn("changes-output-invalid", module.validate_lanes(
            required, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
            "refs/pull/7/merge", "123", "2", "maybe"))
        missing = json.loads(json.dumps(required))
        del missing[MACOS_PR_LANE]
        self.assertIn("conditional-lane-missing:macos-pr", module.validate_lanes(
            missing, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
            "refs/pull/7/merge", "123", "2", "true"))
        stale = json.loads(json.dumps(required))
        stale[MACOS_PR_LANE]["outputs"]["source_sha"] = "4" * 40
        self.assertIn("stale-source:macos-pr", module.validate_lanes(
            stale, "pull_request", SOURCE_SHA, HEAD_SHA, BASE_SHA,
            "refs/pull/7/merge", "123", "2", "true"))
        pushed = push_main_needs("success")
        self.assertEqual(module.validate_lanes(pushed, "push", SOURCE_SHA, SOURCE_SHA, BASE_SHA,
                                               "refs/heads/main", "123", "2"), [])
        ran_on_push = json.loads(json.dumps(pushed))
        ran_on_push[MACOS_PR_LANE] = lane(MACOS_PR_LANE, event="push", head=SOURCE_SHA)
        self.assertIn("conditional-lane-success:macos-pr", module.validate_lanes(
            ran_on_push, "push", SOURCE_SHA, SOURCE_SHA, BASE_SHA,
            "refs/heads/main", "123", "2"))

    def test_manual_qualification_keeps_libretro_skipped_and_schedule_policy_unchanged(self):
        module = load_aggregate(self)
        dispatched = dispatch_needs("success")
        self.assertEqual(module.validate_lanes(dispatched, "workflow_dispatch", SOURCE_SHA,
            SOURCE_SHA, BASE_SHA, "refs/heads/main", "123", "2"), [])
        active_v09 = json.loads(json.dumps(dispatched))
        active_v09[V09_LANE]["result"] = "success"
        self.assertIn("v09-lane-must-skip-unselected-event", module.validate_lanes(
            active_v09, "workflow_dispatch", SOURCE_SHA, SOURCE_SHA, BASE_SHA,
            "refs/heads/main", "123", "2"))
        active_release_source = json.loads(json.dumps(dispatched))
        active_release_source[RELEASE_SOURCE_LANE]["result"] = "success"
        self.assertIn("release-source-lane-must-skip-unselected-event", module.validate_lanes(
            active_release_source, "workflow_dispatch", SOURCE_SHA, SOURCE_SHA, BASE_SHA,
            "refs/heads/main", "123", "2"))
        active_safety_linux = json.loads(json.dumps(dispatched))
        active_safety_linux[SAFETY_LINUX_LANE]["result"] = "success"
        self.assertIn(f"lane-must-skip-unselected-event:{SAFETY_LINUX_LANE}",
                      module.validate_lanes(active_safety_linux, "workflow_dispatch",
                                            SOURCE_SHA, SOURCE_SHA, BASE_SHA,
                                            "refs/heads/main", "123", "2"))
        self.assertIn("unsupported-event", module.validate_lanes(
            dispatched, "schedule", SOURCE_SHA, SOURCE_SHA, BASE_SHA))

    def test_workflow_runs_all_required_lanes_and_always_aggregates_the_current_event(self):
        text = WORKFLOW.read_text()
        for lane in LANES:
            self.assertRegex(text, rf"(?m)^  {lane}:\s*$", f"required-lane-job-missing:{lane}")
        self.assertRegex(text, r"(?m)^  v09-package:\s*$", "v09-package-job-missing")
        self.assertRegex(text, r"(?m)^  release-source:\s*$", "release-source-job-missing")
        self.assertIn("python3 -I tests/evidence/v09_package_contract.py", text,
                      "package-contract-not-run")
        self.assertIn("python3 -I tests/evidence/v07_inventory_contract.py", text,
                      "inventory-contract-not-run")
        self.assertRegex(text, r"(?ms)^  required-aggregate:\n(?:(?!^  [a-z0-9_-]+:\n).)*?if: always\(\)",
                         "aggregate-must-run-after-failures")
        self.assertIn("needs: [safety, safety-linux, gameplay, desktop, package, performance, product-smoke, phase7-fast, v02-release-qualification, v09-package, release-source, attestation, libretro, changes, macos-pr, base-judge]", text,
                      "aggregate-required-roster-mismatch")
        macos_pr = re.search(r"(?ms)^  macos-pr:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        self.assertIsNotNone(macos_pr, "macos-pr-job-missing")
        self.assertIn("needs.changes.outputs.macos == 'true'", macos_pr["body"],
                      "macos-pr-not-selected-by-changes-output")
        self.assertIn("CHANGES_MACOS", text, "aggregate-changes-output-missing")
        self.assertRegex(text, r"(?m)^  safety-linux:\n    if: github\.event_name == 'pull_request' \|\| github\.event_name == 'merge_group' \|\| \(github\.event_name == 'push' && github\.ref == 'refs/heads/main'\)$",
                         "safety-linux-event-policy-mismatch")
        for lane in MACOS_LANES:
            body = re.search(rf"(?ms)^  {lane}:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
            self.assertIsNotNone(body, f"macos-lane-missing:{lane}")
            first = body["body"].strip().splitlines()[0]
            if lane in (V09_LANE, RELEASE_SOURCE_LANE):
                self.assertIn("github.event_name == 'push' && "
                              "github.ref == 'refs/heads/main'", first,
                              f"macos-lane-not-push-main-only:{lane}")
            else:
                self.assertIn("github.event_name != 'pull_request'", first,
                              f"macos-lane-not-pr-excluded:{lane}")
                self.assertIn("github.event_name != 'merge_group'", first,
                              f"macos-lane-not-merge-excluded:{lane}")
        self.assertRegex(text, r"(?ms)^  libretro:\n(?:(?!^  [a-z0-9_-]+:\n).)*?if: \$\{\{ !cancelled\(\) && \(github\.event_name == 'pull_request' \|\| github\.event_name == 'merge_group' \|\| \(github\.event_name == 'push' && github\.ref == 'refs/heads/main'\)\) \}\}",
                         "libretro-normal-event-only-policy-mismatch")
        libretro = re.search(r"(?ms)^  libretro:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        self.assertIsNotNone(libretro, "libretro-job-missing")
        self.assertIn("needs: changes", libretro["body"],
                      "libretro-changes-dependency-missing")
        self.assertNotIn("github.event_name == 'schedule'", libretro["body"],
                         "libretro-scheduled-qualification-enabled")
        for identity in ("source_sha", "head_sha", "base_sha"):
            self.assertGreaterEqual(text.count(identity), len(LANES),
                                    f"per-lane-{identity}-binding-missing")
        self.assertIn("EXPECTED_SOURCE_SHA", text, "aggregate-source-identity-missing")
        self.assertIn("EXPECTED_HEAD_SHA", text, "aggregate-head-identity-missing")
        self.assertIn("EXPECTED_BASE_SHA", text, "aggregate-base-identity-missing")
        self.assertGreaterEqual(text.count('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"'),
                                len(LANES) + 1, "event-integration-source-checkout-missing")
        self.assertIn("run_id: ${{ github.run_id }}", text, "libretro-run-id-output-missing")
        self.assertIn("run_attempt: ${{ github.run_attempt }}", text,
                      "libretro-run-attempt-output-missing")
        self.assertIn("event_name: ${{ github.event_name }}", text,
                      "libretro-event-output-missing")
        self.assertRegex(text, r"(?m)^  merge_group:\s*$", "merge-group-trigger-missing")
        self.assertRegex(text, r"(?m)^  pull_request:\s*$", "pull-request-trigger-missing")

    def test_linux_delivery_contracts_remain_in_required_lane_and_read_only_adoption_is_pinned(self):
        text = WORKFLOW.read_text()
        libretro = re.search(r"(?ms)^  libretro:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        self.assertIsNotNone(libretro)
        self.assertIn("python3 -I tests/evidence/delivery_contract.py", libretro["body"])
        self.assertIn("python3 -I tests/evidence/libretro_delivery_contract.py", libretro["body"])
        self.assertIn("python3 -I tests/evidence/promotion_contract.py", libretro["body"])
        adoption_path = ROOT / ".github/workflows/libretro-adoption.yml"
        self.assertTrue(adoption_path.is_file(), "downloaded-linux-adoption-workflow-missing")
        adoption = adoption_path.read_text()
        self.assertIn("workflow_dispatch:", adoption)
        self.assertRegex(adoption, r"(?m)^permissions:\n  contents: read\n  actions: read\n  attestations: read\s*$")
        self.assertRegex(adoption, r"(?ms)^jobs:\n  adopt:\n    if: github\.ref == 'refs/heads/main'.*?timeout-minutes: 10")
        self.assertIn("persist-credentials: false", adoption)
        self.assertIn("--adopt-verified", adoption)
        self.assertIn("--download-only", adoption)
        self.assertIn("--source-tree build/phase9/source", adoption)
        self.assertIn("--evidence build/phase9/downloaded-release-evidence.json", adoption)
        self.assertNotRegex(adoption, r"(?m)^\s+(?:contents|actions|attestations): write\s*$")
        for action in re.findall(r"uses:\s*([^\s]+)", adoption):
            self.assertRegex(action, r"@[0-9a-f]{40}(?:\s|$)", f"adoption-action-not-pinned:{action}")

    def test_untrusted_workflow_has_read_only_token_and_pinned_actions(self):
        text = WORKFLOW.read_text()
        self.assertNotIn("pull_request_target", text, "privileged-fork-event-present")
        self.assertNotRegex(text, r"secrets\.[A-Za-z_]+", "fork-visible-secret-reference")
        self.assertIn("persist-credentials: false", text, "checkout-credentials-persist")
        for action in re.findall(r"uses:\s*([^\s]+)", text):
            if action.startswith("./"):
                self.assertTrue((ROOT / action[2:] / "action.yml").is_file(), f"local-action-missing:{action}")
                continue
            owner, separator, revision = action.partition("@")
            self.assertTrue(separator and re.fullmatch(r"[0-9a-f]{40}", revision),
                            f"action-not-immutable:{action}")
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n  actions: read\s*$",
                         "workflow-token-not-minimal")
        self.assertIn("macos-26", text, "locked-arm64-macos-runner-not-selected")

    def test_changes_job_selects_the_image_path_group(self):
        text = WORKFLOW.read_text()
        changes = re.search(r"(?ms)^  changes:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        self.assertIsNotNone(changes, "changes-job-missing")
        body = changes["body"]
        self.assertIn("image: ${{ steps.filter.outputs.image }}", body,
                      "changes-image-output-missing")
        for token in (r"docs/image\.md", "docs/policy/", "fixtures/",
                      r"evidence/rejection-taxonomy\.json",
                      r"include/genewhip/genewhip\.h"):
            self.assertIn(token, body, f"changes-image-token-missing:{token}")
        self.assertIn(r"docs/(image\.md|core\.md|desktop\.md|libretro\.md|compatibility\.md",
                      body, "changes-macos-doc-token-missing")
        self.assertIn("policy/", body, "changes-macos-policy-token-missing")
        self.assertIn('echo \'image=false\' >> "$GITHUB_OUTPUT"', body,
                      "changes-image-default-not-false")

    def test_macos_pr_lane_path_group_and_roster_are_pinned(self):
        text = WORKFLOW.read_text()
        changes = re.search(r"(?ms)^  changes:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        macos_pr = re.search(r"(?ms)^  macos-pr:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        self.assertIsNotNone(changes, "changes-job-missing")
        self.assertIsNotNone(macos_pr, "macos-pr-job-missing")
        changes_body, macos_body = changes["body"], macos_pr["body"]
        # The macOS path alternation is the entire pre-merge macOS trigger.
        for token in ("src/", "include/", "tools/", "tests/", "fixtures/",
                      "evidence/", "scripts/", "cmake/", r"CMakeLists\.txt$",
                      r"\.github/", r"docs/(image\.md"):
            self.assertIn(token, changes_body, f"macos-path-token-missing:{token}")
        self.assertIn("echo 'macos=false' >> \"$GITHUB_OUTPUT\"", changes_body,
                      "macos-default-not-false")
        # The -R roster is the entire pre-merge macOS test set.
        roster = re.search(r"-R '(\^\([^']*\)\$)'", macos_body)
        self.assertIsNotNone(roster, "macos-roster-missing")
        names = tuple(roster.group(1).strip("^$()").split("|"))
        self.assertEqual(sorted(names), sorted(MACOS_PR_TESTS),
                         f"macos-roster-changed:{names}")
        self.assertIn("check_ctest_skips.py", macos_body,
                      "macos-skip-policy-missing")

    def test_attestation_permissions_are_isolated_to_trusted_main_job(self):
        text = WORKFLOW.read_text()
        package = re.search(r"(?ms)^  package:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        attest = re.search(r"(?ms)^  attestation:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        aggregate = re.search(r"(?ms)^  required-aggregate:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text)
        self.assertIsNotNone(package, "package-job-missing")
        self.assertIsNotNone(attest, "attestation-job-missing")
        self.assertIsNotNone(aggregate, "required-aggregate-missing")
        package_body, attest_body, aggregate_body = package["body"], attest["body"], aggregate["body"]
        self.assertRegex(package_body, r"(?ms)^    permissions:\n      contents: read\n")
        for permission in ("attestations: write", "artifact-metadata: write", "id-token: write"):
            self.assertNotIn(permission, package_body, f"package-job-retains-{permission}")
        self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main'", attest_body,
                      "attestation-not-main-push-bound")
        self.assertIn("github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'", attest_body,
                      "attestation-not-main-dispatch-bound")
        self.assertIn("needs: [package, v09-package, v02-package, v02-release-qualification, libretro]", attest_body,
                      "attestation-does-not-depend-on-qualified-package-producers")
        self.assertIn("actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093", attest_body,
                      "attestation-does-not-download-producer-artifact")
        self.assertIn("verify_attestation_inputs.py verify", attest_body,
                      "attestation-input-identity-not-verified")
        self.assertIn("actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6", attest_body,
                      "attestation-action-missing-from-trusted-job")
        self.assertIn("needs: [safety, safety-linux, gameplay, desktop, package, performance, product-smoke, phase7-fast, v02-release-qualification, v09-package, release-source, attestation, libretro, changes, macos-pr, base-judge]", aggregate_body,
                      "required-aggregate-does-not-wait-for-attestation")
        self.assertIn("libretro", aggregate_body,
                      "required-aggregate-does-not-wait-for-libretro")
        self.assertIn("github.event_name != 'schedule'", aggregate_body,
                      "scheduled-aggregate-policy-changed")
        self.assertIn("EVENT_REF", aggregate_body, "aggregate-does-not-type-attestation-policy-by-ref")

    def test_dispatch_jobs_share_validated_journal_clock_and_exact_nonce(self):
        text = WORKFLOW.read_text()
        self.assertIn("qualification_started_at:", text)
        self.assertIn("qualification_base_sha:", text)
        self.assertIn("qualification_nonce:", text)
        self.assertIn("Plan10 qualification {0}", text)
        self.assertGreaterEqual(text.count("uses: ./.github/actions/qualification-clock"), 15)
        self.assertIn('GENEWHIP_QUALIFICATION_STARTED_AT: ${{ inputs.qualification_started_at }}', text)
        self.assertIn('GENEWHIP_QUALIFICATION_NONCE: ${{ inputs.qualification_nonce }}', text)
        self.assertIn("if: github.event_name == 'workflow_dispatch'", text)
        self.assertIn("if: github.event_name == 'schedule'", text)

    def test_attestation_input_cli_accepts_exact_data_and_rejects_stale_run_or_bytes(self):
        spec = importlib.util.spec_from_file_location("attestation_inputs", ATTESTATION_INPUTS)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SOURCE_SHA
        expected = module.identity("example/genewhip", source, "12345", "2", "push",
                                   "refs/heads/main", "Required preview checks")
        environment = {"GITHUB_REPOSITORY": expected["repository"], "GITHUB_SHA": source,
                       "GITHUB_RUN_ID": "12345", "GITHUB_RUN_ATTEMPT": "2",
                       "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main",
                       "GITHUB_WORKFLOW": "Required preview checks"}
        with tempfile.TemporaryDirectory() as temporary, mock.patch.dict(os.environ, environment):
            directory = Path(temporary)
            identity_directory = directory / "identity"
            assets = {}
            suffix = "-" + source[:12] + ".tar.gz"
            for target in module.PACKAGE_TARGETS:
                name = f"genewhip-0.1.0-{target}{suffix}"
                data = ("already-built:" + target).encode()
                (directory / name).write_bytes(data)
                digest = hashlib.sha256(data).hexdigest()
                (directory / (name + ".sha256")).write_text(f"{digest}  {name}\n")
                (directory / (name + ".qualification.json")).write_text(json.dumps({
                    "schema": "genewhip-local-package-qualification", "outcome": "pass",
                    "source_revision": source, "archive": name, "archive_sha256": digest}))
                for ending in ("", ".sha256", ".qualification.json"):
                    filename = name + ending
                    content = (directory / filename).read_bytes()
                    assets[filename] = {"size": len(content),
                                        "sha256": hashlib.sha256(content).hexdigest()}
            (directory / "inventory.json").write_text(json.dumps({
                "schema": "genewhip.release-inventory.v1", "version": "0.1.0",
                "source_revision": source, "assets": assets}))
            self.assertEqual(module.main(["write-identity", "--directory", str(identity_directory)]), 0)
            verify_args = ["verify", "--directory", str(directory), "--identity-directory",
                           str(identity_directory)]
            self.assertEqual(module.main(verify_args), 0)
            dispatch_expected = module.identity("example/genewhip", source, "12345", "2",
                "workflow_dispatch", "refs/heads/main", "Required preview checks",
                qualification_started_at="2026-10-29T00:00:00Z",
                qualification_nonce="a" * 32, base_sha=BASE_SHA)
            identity_path = identity_directory / "_ci-identity.json"
            identity_path.write_text(json.dumps(dispatch_expected))
            self.assertEqual(module.validate_inputs(directory, dispatch_expected, identity_directory), [])
            with self.assertRaisesRegex(ValueError, "qualification-identity-invalid"):
                module.identity("example/genewhip", source, "12345", "2", "workflow_dispatch",
                    "refs/heads/main", "Required preview checks", qualification_nonce="a" * 32,
                    base_sha=BASE_SHA)
            os.environ["GITHUB_EVENT_NAME"] = "pull_request"
            self.assertEqual(module.main(["write-identity", "--directory", str(identity_directory)]), 0)
            self.assertEqual(module.main(verify_args), 1)
            os.environ["GITHUB_EVENT_NAME"] = "push"
            self.assertEqual(module.main(["write-identity", "--directory", str(identity_directory)]), 0)
            identity_path = identity_directory / "_ci-identity.json"
            identity_value = json.loads(identity_path.read_text())
            identity_value["run_attempt"] = "1"
            identity_path.write_text(json.dumps(identity_value))
            self.assertEqual(module.main(verify_args), 1)
            identity_path.write_text(json.dumps(expected))
            archive = directory / next(iter(assets))
            archive.write_bytes(b"tampered")
            self.assertEqual(module.main(verify_args), 1)

    def test_package_clean_source_gate_still_rejects_public_changes(self):
        package = (ROOT / "scripts/package_desktop.py").read_text()
        self.assertIn('raise ValueError("source-dirty: commit public inputs before packaging")', package,
                      "package-source-dirty-check-removed")
        self.assertIn('not p[3:].startswith(".planning/")', package,
                      "package-source-dirty-check-no-longer-excludes-only-planning-notes")


    def test_workflow_does_not_filter_the_required_run_at_the_trigger(self):
        # A trigger-level `paths:` filter leaves the required aggregate
        # unreported on a filtered-out PR, so lane selection stays inside the
        # always-triggered `changes` job.
        text = WORKFLOW.read_text()
        match = re.search(r"(?ms)^on:\n(?P<body>.*?)(?=^[A-Za-z])", text)
        self.assertIsNotNone(match, "workflow-trigger-block-missing")
        body = match.group("body")
        self.assertNotRegex(body, r"(?m)^\s+paths(-ignore)?:",
                            "trigger-level-paths-filter-present")
        self.assertRegex(body, r"(?m)^  pull_request:\s*$",
                         "pull-request-trigger-missing")
        self.assertRegex(body, r"(?m)^  merge_group:\s*$",
                         "merge-group-trigger-missing")


if __name__ == "__main__":
    unittest.main(verbosity=2)
