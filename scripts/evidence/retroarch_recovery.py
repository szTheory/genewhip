#!/usr/bin/env python3
"""D-21 successor recovery authority and offline source-bound readiness.

The default commands are offline. Native work is a separate, explicit entrypoint;
synthetic contracts can never produce runtime acceptance.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as _datetime
import hashlib
import json
import os
import re
import resource
import stat
import subprocess
import shutil
import sys
import tempfile
import time
import importlib.util
import uuid
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery"
AUTHORITY = PHASE / "09-22-AUTHORITY.json"
READINESS = PHASE / "09-22-READINESS.json"
REVIEW = PHASE / "09-22-REVIEW.md"
BATCH_LEDGER = PHASE / "09-22-BATCH-LEDGER.json"
PRIVATE_AUTHORITY = PHASE / "09-25-AUTHORITY.json"
PRIVATE_READINESS = PHASE / "09-26-READINESS.json"
PRIVATE_REVIEW = PHASE / "09-26-SOURCE-REVIEW.md"
PRIVATE_SUCCESSOR_READINESS = PHASE / "09-30-READINESS.json"
PRIVATE_SUCCESSOR_REVIEW = PHASE / "09-30-REVIEW.md"
PRIVATE_DISPATCH_CLEARANCE = PHASE / "09-30-CLEARANCE.json"
PRIVATE_09_48_CLEARANCE = PHASE / "09-48-CLEARANCE.json"
PRIVATE_09_48_READINESS = PHASE / "09-48-READINESS.json"
PRIVATE_09_48_REVIEW = PHASE / "09-48-REVIEW.md"
PRIVATE_09_48_REPAIR = PHASE / "09-48-REPAIR.json"
PRIVATE_09_48_RESULT_REVIEWS = {
    "outcome": ROOT / "build/phase9-private-09-48/reviews/outcome-review.md",
    "security": ROOT / "build/phase9-private-09-48/reviews/security-review.md",
    "coverage": ROOT / "build/phase9-private-09-48/reviews/coverage-review.md",
    "privacy": ROOT / "build/phase9-private-09-48/reviews/privacy-review.md",
}
PRIVATE_09_47_SUPPLEMENT = PHASE / "09-47-RESULT.json"
PRIVATE_PREDISPATCH_BATCH_ID = "3645c6271143435497bf70f647be0ba0"
PRIVATE_PREDISPATCH_RESULT = PHASE / "09-31-RESULT.json"
PRIVATE_PREDISPATCH_BATCHES = PHASE / "09-31-BATCHES.json"
PRIVATE_PREDISPATCH_RESULT_SHA256 = "b42a266d1d01c348ee5618e868a98aff11797a78fbc61ecc4486d4692d8722e8"
PRIVATE_PREDISPATCH_BATCHES_SHA256 = "168eef0d69be764b3a097fff9555fc28d14e61bf06af9655517101c63f5cd4d1"
PRIVATE_PREDISPATCH_RECONCILIATION = PHASE / "09-33-RECONCILIATION.json"
PRIVATE_CONSUMER_CHAIN_PREDECESSOR_BATCH_ID = "e4eaa12bc24141f19eec5d96c76324ed"
PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID = "238cbb7650404ffa973651c7745ab033"
PRIVATE_CONSUMER_PREDISPATCH_RESULT = PHASE / "09-34-RESULT.json"
PRIVATE_CONSUMER_PREDISPATCH_BATCHES = PHASE / "09-34-BATCHES.json"
PRIVATE_CONSUMER_PREDISPATCH_RESULT_SHA256 = "53e0e7fb20c02a94c7fdc71f1a6c2e032715e8ab8ad84e0d40eac06a51a10bb3"
PRIVATE_CONSUMER_PREDISPATCH_BATCHES_SHA256 = "52ba5021abbf12d8bee80d6b3230f104adda5e7b2458402dfef00a241ced275d"
PRIVATE_CONSUMER_PREDISPATCH_TRACE = ROOT / "build/phase9-private-route-09-34-preflight-20261112T2120Z/05-execute-request.txt"
PRIVATE_CONSUMER_PREDISPATCH_TRACE_SHA256 = "0d2f754786f9e505c5f93aa04b2f89d9dfe3308cf19a02432750569578252e5a"
PRIVATE_CONSUMER_SOURCE_ARCHIVE_ROOT = ROOT
PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION = PHASE / "09-37-RECONCILIATION.json"
PRIVATE_DISPATCH_HOLD_BATCH_ID = "9d331c39e1f1447980a3c48d869a456f"
PRIVATE_DISPATCH_HOLD_RESULT = PHASE / "09-38-RESULT.json"
PRIVATE_DISPATCH_HOLD_BATCHES = PHASE / "09-38-BATCHES.json"
PRIVATE_DISPATCH_HOLD_RESULT_SHA256 = "ccfa0983420d86a2064440f98c92b3dae95a5648ea0d9fa8b3770195c94c811d"
PRIVATE_DISPATCH_HOLD_BATCHES_SHA256 = "4abc158487b450f4594704ea7814ae4e9597c122493442d1808d6c0c8c291ce0"
PRIVATE_DISPATCH_HOLD_REQUEST_SHA256 = "3ca45a9b89ae5401723f1a05720089b5516aa5603f9f48547a646d458c8dd0ce"
PRIVATE_DISPATCH_HOLD_RECEIPT_SHA256 = "4d0022b110526cd1fe1695d7f4d415e5edb378711543d7707f1ca09af70e2325"
PRIVATE_DISPATCH_HOLD_PROCESS_SHA256 = "84def7a2bbdf6fd48be618606945aeffe980a5478266e454873cc863db8cf70f"
PRIVATE_DISPATCH_HOLD_TRANSCRIPT_SHA256 = "ed2f2d4f9565fca596350d7662098ef91b7497a2914e5e6643aeee3a1a381ead"
PRIVATE_DISPATCH_HOLD_RECONCILIATION = PHASE / "09-39-RECONCILIATION.json"
PRIVATE_REBOOT_BATCH_ID = "cae98d57c3a64526918b9d9ab94b82c4"
PRIVATE_REBOOT_RESULT = PHASE / "09-44-RESULT.json"
PRIVATE_REBOOT_BATCHES = PHASE / "09-44-BATCHES.json"
PRIVATE_REBOOT_DISPOSITION = PHASE / "09-45-DISPOSITION.json"
PRIVATE_REBOOT_RESULT_SHA256 = "ec8f1e7e05d171de589dfdf77be7633efa74323ed0fa0f8e3a433452c47d83a9"
PRIVATE_REBOOT_BATCHES_SHA256 = "e413263627dd97363999aaceff7fbb328c078a4b53d12056e2ef7bda6ccff062"
PRIVATE_REBOOT_DISPOSITION_SHA256 = "32d6c726942776227b74f8b73a611d18d1d3cb418f78153f0422085cb869d87f"
PRIVATE_REBOOT_REQUEST_SHA256 = "3aaf2298be6ff5da12d2d845f1b8f248389cbfd55fc225af67793afe3cc16979"
PRIVATE_REBOOT_LEASE_SHA256 = "20138ece92305742522ed451204ebee5fcbddc647ebe5a68d1b21233f8956f41"
PRIVATE_REBOOT_CONTROLLER_SHA256 = "bf2962b5929a09db811fc333d32e238bb41780ffbff395e65b65ae6418bdc55e"
PRIVATE_REBOOT_PROCESS_SHA256 = "c7fbd8feb1b5d55b9d934178097ea359456072483ece903c36eef43f13b01f9b"
PRIVATE_REBOOT_RECONCILIATION = PHASE / "09-46-RECONCILIATION.json"
PRIVATE_PLAN49_BATCH_ID = "9c8da2997f894f0ea2f2f6fe9e356095"
PRIVATE_PLAN49_RESULT = PHASE / "09-48-RESULT.json"
PRIVATE_PLAN49_BATCHES = PHASE / "09-48-BATCHES.json"
PRIVATE_PLAN49_CLEARANCE = PHASE / "09-48-CLEARANCE.json"
PRIVATE_PLAN49_READINESS = PHASE / "09-48-READINESS.json"
PRIVATE_PLAN49_SOURCE_REVIEW = PHASE / "09-48-REVIEW.md"
PRIVATE_PLAN49_REPAIR = PHASE / "09-48-REPAIR.json"
PRIVATE_PLAN49_RESULT_SHA256 = "b1b9451f2e58845fc6a87dd4e7c787aec525949f62e13a2b78ac2906c0183cc3"
PRIVATE_PLAN49_BATCHES_SHA256 = "50043a0d6b1cf0d0e2f7be801bcf86bf0fa331d1ede422fc7080cdb2ae82189d"
PRIVATE_PLAN49_CLEARANCE_SHA256 = "8c7359386e05b31b870cb3fca8ba49b13cfb930355063dccb85ae7f5a36304b4"
PRIVATE_PLAN49_READINESS_SHA256 = "b518cfca0728b6b680a84c07ca8eb79fef41ca827e20ea6bcbdcf3c34d0878d8"
PRIVATE_PLAN49_SOURCE_REVIEW_SHA256 = "3dfa2bf834b3f80effed18b41e2392d8c53a92b134d5609c4e2d684c89dbde8a"
PRIVATE_PLAN49_REPAIR_SHA256 = "b5e8856a8c89113b3314f34d0801be6c396034b0bcb0e070c09de4d908698958"
PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256 = "a7701a0215c0ea910883756d220af44437a94eb0c256a710895542ed8aa1b189"
PRIVATE_PLAN49_REQUEST_SHA256 = "5cadd87aa9d4d606a9b7de71db836e589be49daf260f7b78a0f5cfdc4c9da1dd"
PRIVATE_PLAN49_LEASE_SHA256 = "ee07144be2980501531deb485013b827f2dde2ea2e9bfb22b16de9e35afeb1fc"
PRIVATE_PLAN49_CLAIM_SHA256 = "629e88c1b420ba1813c2919f364b7956d48173980cec22832aa0ed44c300e6fc"
PRIVATE_PLAN49_LEDGER_SHA256 = "168b74273b43cd7382a81cf2064d458507fcd03111250f46e820a1c2abf1b2e7"
PRIVATE_PLAN49_RECONCILIATION = PHASE / "09-49-RECONCILIATION.json"
PRIVATE_PLAN49_RECONCILIATION_REVIEW = PHASE / "09-49-REVIEW.md"
PRIVATE_PLAN49_BOOT_EVIDENCE = ROOT / "build/phase9-private-09-49/boot-evidence.json"
PRIVATE_PLAN49_FAILURE_RECEIPT = ROOT / "build/phase9-private-09-49/failure-receipt.json"
PRIVATE_PLAN49_REVIEW_ATTEMPT = ROOT / "build/phase9-private-09-49/reviews/review-attempt.json"
PRIVATE_PLAN49_REVIEW_REPORTS = {
    "code": ROOT / "build/phase9-private-09-49/reviews/code-review.md",
    "security": ROOT / "build/phase9-private-09-49/reviews/security-review.md",
    "coverage": ROOT / "build/phase9-private-09-49/reviews/coverage-review.md",
}
PRIVATE_PLAN49_CONTRACT_ROSTER = (
    "test_successor_reboot_reconciliation_contract_selector_is_advertised",
    "test_plan49_historical_anchors_are_exact_and_read_only",
    "test_plan49_reconciliation_review_selector_rejects_historical_review_path",
    "test_plan49_cli_release_and_saved_verifier_preserve_hold_and_unknowns",
    "test_plan49_boot_proof_is_corroborated_and_strictly_after_execution",
    "test_plan49_review_envelope_binds_archive_tests_and_independent_roles",
    "test_plan49_absent_boot_has_replayable_held_only_disposition",
    "test_plan49_boot_capture_uses_only_three_bounded_allowlisted_commands",
    "test_plan49_review_blocked_fallback_keeps_lease_and_forbids_boot_capture",
    "test_plan49_join_blockers_are_finite_and_unknown_failures_do_not_publish",
    "test_plan49_wrong_batch_root_is_held_and_replayed_without_opening_candidate",
    "test_plan49_changed_ledger_prefix_stops_without_verified_held_record",
    "test_plan49_execution_timestamp_parse_errors_remain_blocking",
    "test_09_48_timeout_partial_malformed_shapes_and_times_reject_finitely",
    "test_09_48_timeout_partial_evidence_requires_child_identity_but_not_reap",
)
PRIVATE_PLAN49_BLOCKERS = {
    "boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early",
    "join-path", "join-digest", "join-owner", "join-token", "join-request", "join-claim",
    "join-child", "join-window", "join-ledger", "join-time", "review-blocked",
}
# Plan 09-50 is a separate reconciliation profile.  These paths intentionally
# do not alias the immutable 09-49 record or its one-shot boot capture.
PRIVATE_PLAN50_RECONCILIATION_REVIEW = PHASE / "09-50-REVIEW.md"
PRIVATE_PLAN50_RECONCILIATION_READINESS = PHASE / "09-50-READINESS.json"
PRIVATE_PLAN50_RECONCILIATION = PHASE / "09-50-RECONCILIATION.json"
PRIVATE_PLAN50_BOOT_EVIDENCE = ROOT / "build/phase9-private-09-50/boot-evidence.json"
PRIVATE_PLAN50_FAILURE_RECEIPT = ROOT / "build/phase9-private-09-50/failure-receipt.json"
PRIVATE_PLAN50_REVIEW_DIR = ROOT / "build/phase9-private-09-50/reviews"
PRIVATE_PLAN50_REVIEW_ATTEMPT = PRIVATE_PLAN50_REVIEW_DIR / "review-attempt.json"
PRIVATE_PLAN50_REVIEW_REPORTS = {
    "code": PRIVATE_PLAN50_REVIEW_DIR / "code-review.md",
    "security": PRIVATE_PLAN50_REVIEW_DIR / "security-review.md",
    "coverage": PRIVATE_PLAN50_REVIEW_DIR / "coverage-review.md",
}
PRIVATE_PLAN50_BATCH_ID = PRIVATE_PLAN49_BATCH_ID
PRIVATE_PLAN50_PROFILE = "09-50"
PRIVATE_PLAN50_BLOCKERS = {
    "boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early",
    "join-path", "join-digest", "join-owner", "join-token", "join-request", "join-claim",
    "join-child", "join-window", "join-ledger", "join-time", "review-blocked",
}
PRIVATE_PLAN50_CONTRACT_ROSTER = (
    "test_plan50_reconciliation_contract_selector_is_advertised",
    "test_plan50_eligibility_is_file_only_and_preserves_exact_held_route",
    "test_plan50_capture_gate_stops_before_native_command_without_review",
    "test_plan50_capture_consumes_one_reviewed_claim_and_only_three_commands",
    "test_plan50_failed_capture_keeps_error_out_of_canonical_held_receipt",
    "test_plan50_capture_rejects_symlinked_build_parent_before_claim_or_command",
    "test_plan50_aggregate_capture_deadline_stops_before_retry",
    "test_plan50_readiness_is_written_from_review_and_bound_to_unused_capture",
    "test_plan50_boot_proof_is_corroborated_and_strictly_after_execution",
    "test_plan50_review_envelope_binds_archive_tests_and_independent_roles",
    "test_plan50_cli_release_and_saved_verifier_preserve_hold_and_unknowns",
    "test_plan49_historical_anchors_are_exact_and_read_only",
    "test_plan49_reconciliation_review_selector_rejects_historical_review_path",
    "test_plan49_boot_proof_is_corroborated_and_strictly_after_execution",
    "test_plan49_absent_boot_has_replayable_held_only_disposition",
    "test_plan49_boot_capture_uses_only_three_bounded_allowlisted_commands",
    "test_plan49_wrong_batch_root_is_held_and_replayed_without_opening_candidate",
    "test_plan49_changed_ledger_prefix_stops_without_verified_held_record",
    "test_plan49_execution_timestamp_parse_errors_remain_blocking",
)


@dataclass(frozen=True)
class ReconciliationProfile:
    """Immutable per-plan file and schema bindings for reboot reconciliation."""
    profile: str
    review: Path
    readiness: Path
    reconciliation: Path
    boot_evidence: Path
    failure_receipt: Path
    review_dir: Path
    batch_id: str
    blocker: frozenset[str]
    contract_roster: tuple[str, ...]
    schema_prefix: str
    route: PrivateRouteContext | None = None


PLAN50_RECONCILIATION_PROFILE = ReconciliationProfile(
    profile="09-50", review=PRIVATE_PLAN50_RECONCILIATION_REVIEW,
    readiness=PRIVATE_PLAN50_RECONCILIATION_READINESS, reconciliation=PRIVATE_PLAN50_RECONCILIATION,
    boot_evidence=PRIVATE_PLAN50_BOOT_EVIDENCE, failure_receipt=PRIVATE_PLAN50_FAILURE_RECEIPT,
    review_dir=PRIVATE_PLAN50_REVIEW_DIR, batch_id=PRIVATE_PLAN50_BATCH_ID,
    blocker=frozenset(PRIVATE_PLAN50_BLOCKERS), contract_roster=PRIVATE_PLAN50_CONTRACT_ROSTER,
    schema_prefix="genewhip-phase9-plan50")
PLAN52_RECONCILIATION_PROFILE = ReconciliationProfile(
    profile="09-52", review=PHASE / "09-52-REVIEW.md", readiness=PHASE / "09-52-READINESS.json",
    reconciliation=PHASE / "09-52-RECONCILIATION.json",
    boot_evidence=ROOT / "build/phase9-private-09-52/boot-evidence.json",
    failure_receipt=ROOT / "build/phase9-private-09-52/failure-receipt.json",
    review_dir=ROOT / "build/phase9-private-09-52/reviews", batch_id=PRIVATE_PLAN49_BATCH_ID,
    blocker=frozenset(PRIVATE_PLAN50_BLOCKERS), contract_roster=(
        "test_plan52_reconciliation_contract_selector_is_advertised",
        "test_plan52_eligibility_is_file_only_and_preserves_exact_held_route",
        "test_plan52_review_and_readiness_are_profile_isolated",
        "test_plan52_capture_gate_fails_before_any_boot_command",
        "test_plan52_boot_command_ignores_hostile_path_and_uses_controlled_environment",
        "test_plan52_unexpected_cli_exception_is_typed_and_has_no_traceback",
        "test_plan52_eligibility_authenticates_copied_held_route",
        "test_plan52_cli_lifecycle_and_fail_closed_synthetic_boundaries",
        "test_plan52_chronology_requires_strictly_later_boot",
        "test_plan52_cli_release_and_saved_verifier_preserve_hold_and_unknowns",
        "test_plan50_reconciliation_contract_selector_is_advertised",
        "test_plan50_boot_proof_is_corroborated_and_strictly_after_execution",
        "test_plan49_boot_proof_is_corroborated_and_strictly_after_execution",
        "test_plan49_execution_timestamp_parse_errors_remain_blocking"),
    schema_prefix="genewhip-phase9-plan52")
PLAN55_RECONCILIATION_PROFILE = ReconciliationProfile(
    profile="09-55", review=PHASE / "09-55-REVIEW.md", readiness=PHASE / "09-55-READINESS.json",
    reconciliation=PHASE / "09-55-RECONCILIATION.json",
    boot_evidence=ROOT / "build/phase9-private-09-55/boot-evidence.json",
    failure_receipt=ROOT / "build/phase9-private-09-55/failure-receipt.json",
    review_dir=ROOT / "build/phase9-private-09-55/reviews", batch_id=PRIVATE_PLAN49_BATCH_ID,
    blocker=frozenset(PRIVATE_PLAN50_BLOCKERS), contract_roster=(
        "test_plan55_cleanup_cli_is_advertised_and_profile_is_explicit",
        "test_plan52_reconciliation_contract_selector_is_advertised",
        "test_plan52_eligibility_is_file_only_and_preserves_exact_held_route",
        "test_plan52_review_and_readiness_are_profile_isolated",
        "test_plan52_capture_gate_fails_before_any_boot_command",
        "test_plan52_boot_command_ignores_hostile_path_and_uses_controlled_environment",
        "test_plan52_unexpected_cli_exception_is_typed_and_has_no_traceback",
        "test_plan55_unexpected_cli_exception_is_typed_and_has_no_traceback",
        "test_plan55_cli_lifecycle_uses_spent_52_predecessor_and_saves_exact_release",
        "test_plan52_eligibility_authenticates_copied_held_route",
        "test_plan52_cli_lifecycle_and_fail_closed_synthetic_boundaries",
        "test_plan52_chronology_requires_strictly_later_boot",
        "test_plan52_cli_release_and_saved_verifier_preserve_hold_and_unknowns",
        "test_plan50_review_envelope_binds_archive_tests_and_independent_roles",
        "test_plan49_historical_anchors_are_exact_and_read_only"),
    schema_prefix="genewhip-phase9-plan55")


def _current_plan50_reconciliation_profile() -> ReconciliationProfile:
    """Resolve legacy Plan50 paths at call time so test fixtures remain isolated."""
    return ReconciliationProfile(profile=PRIVATE_PLAN50_PROFILE,
        review=PRIVATE_PLAN50_RECONCILIATION_REVIEW, readiness=PRIVATE_PLAN50_RECONCILIATION_READINESS,
        reconciliation=PRIVATE_PLAN50_RECONCILIATION, boot_evidence=PRIVATE_PLAN50_BOOT_EVIDENCE,
        failure_receipt=PRIVATE_PLAN50_FAILURE_RECEIPT, review_dir=PRIVATE_PLAN50_REVIEW_DIR,
        batch_id=PRIVATE_PLAN50_BATCH_ID, blocker=frozenset(PRIVATE_PLAN50_BLOCKERS),
        contract_roster=PRIVATE_PLAN50_CONTRACT_ROSTER, schema_prefix="genewhip-phase9-plan50")
PRIVATE_09_46_RESULT = PHASE / "09-46-RESULT.json"
PRIVATE_09_46_RESULT_SHA256 = "8be3d625ca3f4ff3177951ba486c6cf13f5266f7b3c31c44f766878632910987"
PRIVATE_09_46_RECONCILIATION_SHA256 = "e6d946afdd58ff952440efaac3d12dc2f440b2d147b18abefb103d0a30181bcb"
PRIVATE_09_46_FAILURE_RECEIPT_SHA256 = "a2436b785106d498a7abcd47cc09b48745cf87ff3be985f750faaf2a9edee216"
PRIVATE_PLAN47_RESULT = PHASE / "09-47-RESULT.json"
PRIVATE_09_39_CLEARANCE = PHASE / "09-39-CLEARANCE.json"
PRIVATE_09_39_CLEARANCE_SHA256 = "ec00b939c95ecc44937fd5be95a269d7bdc026f2518caaccc92fdeed8898342e"
PRIVATE_09_39_READINESS = PHASE / "09-39-READINESS.json"
PRIVATE_09_39_READINESS_SHA256 = "8652aa4eb76d9c703bb59d2d83edcff479e64ce4f30afcb0eed4a9e3cfad1fd7"
PRIVATE_09_39_REVIEW = PHASE / "09-39-REVIEW.md"
PRIVATE_09_39_REVIEW_SHA256 = "2c63d73013e99da887a9d8ec7dd653922f3d73348789a41bb1a8b4b512c7fcd0"
PRIVATE_09_39_REPAIR = PHASE / "09-39-REPAIR.json"
PRIVATE_09_39_REPAIR_SHA256 = "2cea1b57f6129d6789b73942f700128543b060b9d007d687d13c613f0c87df02"
PRIVATE_09_40_PREPARATION_ABORT_EVIDENCE = ROOT / "build/phase9-preflight/09-40-20261113T0504Z"
PRIVATE_09_40_PREPARATION_ABORT_RESULT = PHASE / "09-40-RESULT.json"
PRIVATE_09_41_ABORT_CLEARANCE_SHA256 = "334df2444a7cc375228df79da882d63339a53c78333dd0890f9ac46ee91003f2"
PRIVATE_09_41_ABORT_READINESS_SHA256 = "da7dbac9cae19cff731918f77668370e18a8e8e9458e8a91afe3fba0ab26939d"
PRIVATE_09_41_ABORT_REVIEW_SHA256 = "dfd12ba181b0881e71e7f52924bad11e55502f37af8955d50d1cdac7255d4d37"
PRIVATE_09_40_FAILED_SOURCE_COMMIT = "af196bac1abbf222faafe8db0cd58256d090d465"
PRIVATE_09_40_FAILED_RECOVERY_SHA256 = "bd1a78ecff6bda1fed4808cdc37c554db464fe08165bf56ad1d5872954150442"
PRIVATE_09_40_PREPARATION_ABORT_EVIDENCE_SHA256 = {
    "readiness.json": "17eae272db8bc346f30e53f66b967707cf76de84c4aef7198d8bc0f77a62f2d5",
    "readiness.stdout": "54bc9eb0b9a39c5c8d54d577963e4b9c6f8aaf0518ff5eb4be79a06bb5977dff",
    "readiness.stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "repair.json": "9da84786ea0c46e311a78707db1112c18e8d0913a585643b8db76a94357de1b1",
    "repair.stdout": "1cf65f6bc5ead22ae57abaa22d5a43a475980eb8af29bbda2544ba13c174cf6a",
    "repair.stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "reconciliation.json": "f27188aed013ae9e9b918e86032633256183388d60afca4e13d13e70bbbd244d",
    "reconciliation.stdout": "c9ca08b6b121ecae2a95e36cde5512752cf6e66ac8ccacb7b5961e4165b3b5e8",
    "reconciliation.stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "controller-admission.json": "2923271cd78c332e2ee000381f440474f6a21461586224b3c6af740453d94941",
    "controller-admission.stdout": "034cfc5196320081d6286290c9ad82e96c1595431f5bcb4a03d68d6b33d4bc54",
    "controller-admission.stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "capability-preflight.json": "fafff8b9367882d69d32023b7a7742f5c2d091839b620c199e4dd8fe032e6553",
    "capability-preflight.stdout": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "capability-preflight.stderr": "cc9e05561bb40b88bdbafd6c3b9b387f577b78be7e15972f752a031b78f347d0",
    "capability-preflight-corrected.json": "7fbfa2f7ed7f0bd822849c550d63dc3bc464055c309feb4c37afe77255683e39",
    "capability-preflight-corrected.stdout": "668024a816c53480b7ae4936e2868e77a5829ffb68b97a80c0c058c1ce935d73",
    "capability-preflight-corrected.stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "prepare-batch.json": "bb777f9960e4aab0605a757ee7278ca3dc32ce5cb125177c2411f50410bf9c71",
    "prepare-batch.stdout": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "prepare-batch.stderr": "d0521da4960f8e4a6b9dc50374d8eafa7a7cfba553e862455af61627d7fdf13d",
    "partial-prepare-hash-audit.json": "b9728bf88a60564f5613a00c8be220a9c00e907838b7225819ed414eaeb8f4ad",
}
PRIVATE_BATCH_LEDGER = PHASE / "09-26-BATCH-LEDGER.json"
PRIVATE_INSTALL_ROOT = ROOT / "build/phase9-private-retroarch"
PRIVATE_CONTROLLER_PARENT = ROOT / "build/phase9-private-controller"
PRIVATE_ROUTE_POLICY = {
    "schema": "genewhip-phase9-private-route-authority.v1", "decision": "D-22",
    "admission": "direct-owned-child", "installation": "complete-unchanged-private-copy",
    "portable_marker": "outside-app-bundle", "route_reservation": "atomic-exclusive-owner-token",
    "max_sessions_per_batch": 2, "session_deadline_ms_inclusive": 120000,
    "max_key_hold_ms": 1000, "permission_changes_allowed": False,
    "new_control_channel_allowed": False, "unowned_termination_allowed": False,
    "force_kill_allowed": False, "global_process_enumeration": False,
    "same_pid_window_required": True, "focus": "unknown",
    "synthetic_acceptance_eligible": False,
    "historical_09_19": {"outcome": "no-go", "claim": "spent",
        "launch_terminal_cleanup": "unknown", "external_claim_bytes": "unverified_and_unaccessed",
        "absence_proves_historical_cleanup": False},
    "settings_effective": "unknown", "proof_strategy": "controlled-config-observed-behavior",
}
HARNESS = ROOT / "tests/macos/retroarch_child_harness.swift"
CONTRACT = ROOT / "tests/evidence/retroarch_recovery_contract.py"
PRIVATE_SOURCE_FILES = (HARNESS, ROOT / "scripts/evidence/retroarch_child_result.py",
                        ROOT / "scripts/evidence/retroarch_recovery.py", ROOT / "scripts/evidence/libretro_route.py",
                        ROOT / "tests/fixtures/libretro_admission.py", CONTRACT)
SOURCES = (HARNESS, ROOT / "scripts/evidence/retroarch_child_result.py",
           ROOT / "scripts/evidence/retroarch_recovery.py", CONTRACT,
           ROOT / "scripts/evidence/libretro_route.py",
           ROOT / "tests/fixtures/libretro_admission.py",
           ROOT / "scripts/evidence/phase5_process.py",
           ROOT / "scripts/evidence/retroarch_desktop.py",
           ROOT / "tests/evidence/retroarch_child_contract.py",
           ROOT / "tests/evidence/retroarch_desktop_contract.py")
CAPTURE_REMEDY_PUBLIC_PATHS = (
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-27-DIAGNOSIS.md",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-27-SUMMARY.md",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-27-COUNTERFACTUAL.json",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-27-RED-EVIDENCE.json",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-27-TASK2-RED.json",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-28-CODE-REVIEW.md",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-28-SECURITY-REVIEW.md",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-28-VALIDATION-AUDIT.md",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-28-CONTINUE.md",
    ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-28-SUMMARY.md",
)
SCHEMA = "genewhip-retroarch-recovery-readiness.v1"
POLICY = {
    "schema": "genewhip-phase9-standing-recovery-authority.v1", "decision": "D-21",
    "max_sessions_per_batch": 2, "session_deadline_ms_inclusive": 120000,
    "max_key_hold_ms": 1000, "second_session_requires": ["all_first_session_checkpoints",
        "normal_exit_status_zero", "confirmed_direct_child_and_controller_reap", "fresh_absent_current_admission"],
    "later_batch_requires": ["classified_failure", "evidence_supported_offline_correction",
        "relevant_passing_tests", "independent_final_source_review", "fresh_source_bound_readiness",
        "positive_current_admission", "confirmed_owned_cleanup"],
    "cumulative_batch_limit": None, "identity": "successor_batch_source_review_readiness",
    "permission_changes_allowed": False, "new_control_channel_allowed": False,
    "unowned_termination_allowed": False, "force_kill_allowed": False,
    "historical_09_19": {"outcome": "no-go", "claim": "spent", "launch_terminal_cleanup": "unknown",
                          "external_claim_bytes": "unverified_and_unaccessed",
                          "absence_proves_historical_cleanup": False},
    "proof_strategy": "controlled-config-observed-behavior",
    "settings_effective": "unknown", "focus": "unknown"
}


class RecoveryError(ValueError):
    pass


def _is_plan52_private_fixture_path(path: Path) -> bool:
    try:
        relative = path.resolve(strict=False).relative_to((ROOT / "build").resolve(strict=False))
    except ValueError:
        return False
    return len(relative.parts) >= 2 and relative.parts[0].startswith((
        "phase9-private-09-52-fixture-", "phase9-private-09-55-fixture-"))


@dataclass(frozen=True)
class PrivateRouteContext:
    """Explicit file/native boundaries for the D-22 production batch flow."""
    install_root: Path = PRIVATE_INSTALL_ROOT
    authority_path: Path = PRIVATE_AUTHORITY
    readiness_path: Path = PRIVATE_SUCCESSOR_READINESS
    review_path: Path = PRIVATE_SUCCESSOR_REVIEW
    clearance_path: Path = PRIVATE_DISPATCH_CLEARANCE
    ledger_path: Path = PRIVATE_BATCH_LEDGER
    synthetic: bool = False
    controller_runner: object = None
    controller_binary: Path | None = None
    # Test-only split between the active synthetic install and an immutable
    # historical install fixture. Logical paths in the copied proof still
    # name the original install; descriptors and lease mutations stay in the
    # temp copy.
    historical_install_root: Path | None = None
    historical_install_identity: Path | None = None

    def validate(self) -> None:
        if self.synthetic:
            temp_root = Path(tempfile.gettempdir()).resolve()
            fixture_route = _is_plan52_private_fixture_path(self.install_root)
            if not (self.install_root.resolve(strict=False).is_relative_to(temp_root) or fixture_route) or \
               not callable(self.controller_runner):
                raise RecoveryError("synthetic-private-route-context-invalid")
            if self.historical_install_root is not None or self.historical_install_identity is not None:
                if self.historical_install_root is None or self.historical_install_identity != PRIVATE_INSTALL_ROOT or \
                   not (self.historical_install_root.resolve(strict=False).is_relative_to(temp_root) or
                       _is_plan52_private_fixture_path(self.historical_install_root)):
                    raise RecoveryError("synthetic-private-route-history-root-invalid")
            if self.controller_binary is not None:
                binary = self.controller_binary.resolve(strict=False)
                if not binary.is_relative_to(temp_root):
                    # The only persistent binary admitted is the exact currently
                    # verified source-bound artifact; arbitrary project paths remain rejected.
                    artifact = resolve_private_controller_binary()
                    if binary != artifact["path"].resolve(strict=True):
                        raise RecoveryError("synthetic-private-route-binary-invalid")
        elif self.controller_runner is not None or self.controller_binary is not None or \
             self.historical_install_root is not None or self.historical_install_identity is not None or \
             self.install_root != PRIVATE_INSTALL_ROOT:
            raise RecoveryError("private-route-context-override-not-approved")


def private_route_historical_root(route: PrivateRouteContext) -> Path:
    return route.historical_install_root or route.install_root


def private_route_historical_identity(route: PrivateRouteContext) -> Path:
    return route.historical_install_identity or route.install_root


def private_route_historical_batch_root(route: PrivateRouteContext, batch_id: str) -> Path:
    return private_route_historical_root(route) / "batches" / batch_id


def private_route_context(value: PrivateRouteContext | None = None) -> PrivateRouteContext:
    context = value if value is not None else PrivateRouteContext(
        install_root=PRIVATE_INSTALL_ROOT, authority_path=PRIVATE_AUTHORITY,
        readiness_path=PRIVATE_SUCCESSOR_READINESS, review_path=PRIVATE_SUCCESSOR_REVIEW,
        clearance_path=PRIVATE_DISPATCH_CLEARANCE, ledger_path=PRIVATE_BATCH_LEDGER)
    context.validate()
    if value is not None and not context.synthetic and \
       (context.readiness_path == PRIVATE_SUCCESSOR_READINESS or
        context.clearance_path != PRIVATE_DISPATCH_CLEARANCE):
        private_route_paths(clearance_path=context.clearance_path,
                            readiness_path=context.readiness_path,
                            review_path=context.review_path)
    return context


def is_successor_private_route(route: PrivateRouteContext) -> bool:
    return route.readiness_path == PRIVATE_SUCCESSOR_READINESS or \
        route.clearance_path != PRIVATE_DISPATCH_CLEARANCE


def private_route_uses_09_41_abort_binding(route: PrivateRouteContext) -> bool:
    """Classify exact current routes; unknown non-synthetic tuples fail closed."""
    paths = (route.clearance_path, route.readiness_path, route.review_path)
    abort_bound = (
        (PHASE / "09-41-CLEARANCE.json", PHASE / "09-41-READINESS.json", PHASE / "09-41-REVIEW.md"),
        (PHASE / "09-43-CLEARANCE.json", PHASE / "09-43-READINESS.json", PHASE / "09-43-REVIEW.md"),
        (PHASE / "09-46-CLEARANCE.json", PHASE / "09-46-READINESS.json", PHASE / "09-46-REVIEW.md"),
        (PRIVATE_09_48_CLEARANCE, PRIVATE_09_48_READINESS, PRIVATE_09_48_REVIEW),
    )
    if paths in abort_bound:
        return True
    if route.synthetic:
        return False
    legacy_09_39 = (PRIVATE_09_39_CLEARANCE, PRIVATE_09_39_READINESS, PRIVATE_09_39_REVIEW)
    if paths == legacy_09_39:
        deadline = time.monotonic() + 60
        try:
            verify_historical_private_dispatch_clearance(PRIVATE_09_39_CLEARANCE,
                PRIVATE_09_39_CLEARANCE_SHA256, deadline=deadline)
            for artifact, expected in (
                    (PRIVATE_09_39_READINESS, PRIVATE_09_39_READINESS_SHA256),
                    (PRIVATE_09_39_REVIEW, PRIVATE_09_39_REVIEW_SHA256),
                    (PRIVATE_09_39_REPAIR, PRIVATE_09_39_REPAIR_SHA256)):
                raw = _read_rooted_source(ROOT, private_route_relative_path(artifact),
                    limit=256 * 1024, deadline=deadline)
                if digest(raw) != expected:
                    raise RecoveryError("private-route-legacy-09-39-artifact-drift")
        except Exception as exc:
            raise RecoveryError("private-route-legacy-v4-authentication-failed") from exc
        return False
    raise RecoveryError("private-route-repair-route-unrecognized")


def _route_artifact_path(value: Path | str | None, default: Path) -> Path:
    path = default if value is None else Path(value)
    path = path if path.is_absolute() else ROOT / path
    try:
        relative = path.relative_to(PHASE)
    except ValueError as exc:
        raise RecoveryError("private-route-path-outside-phase") from exc
    if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        raise RecoveryError("private-route-path-invalid")
    current = PHASE
    for part in relative.parts:
        current = current / part
        if os.path.lexists(current) and current.is_symlink():
            raise RecoveryError("private-route-path-symlink")
    return path


def _reconciliation_profile_artifact_path(value: Path | str | None, default: Path,
        profile: ReconciliationProfile) -> Path:
    path = default if value is None else Path(value)
    path = path if path.is_absolute() else ROOT / path
    if profile.profile == "09-52" and path == default and _is_plan52_private_fixture_path(path):
        return path
    return _route_artifact_path(path, default)


def private_route_paths(*, clearance_path: Path | str | None = None,
                         readiness_path: Path | str | None = None,
                         review_path: Path | str | None = None) -> tuple[Path, Path, Path]:
    clearance = _route_artifact_path(clearance_path, PRIVATE_DISPATCH_CLEARANCE)
    readiness = _route_artifact_path(readiness_path, PRIVATE_SUCCESSOR_READINESS)
    review = _route_artifact_path(review_path, PRIVATE_SUCCESSOR_REVIEW)
    if len({clearance, readiness, review}) != 3:
        raise RecoveryError("private-route-paths-not-distinct")
    return clearance, readiness, review


def private_route_relative_path(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _private_manifest(root: Path, *, max_entries: int = 100_000,
                      max_bytes: int = 8 * 1024 * 1024 * 1024,
                      deadline: float | None = None) -> dict:
    """Hash a bounded app tree including links, mode, xattrs, and every file byte."""
    def check_deadline() -> None:
        if deadline is not None and time.monotonic() >= deadline:
            raise RecoveryError("private-install-deadline")

    check_deadline()
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    list_xattr = libc.listxattr
    list_xattr.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    list_xattr.restype = ctypes.c_ssize_t
    get_xattr = libc.getxattr
    get_xattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
                          ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
    get_xattr.restype = ctypes.c_ssize_t

    def xattrs(path: Path) -> list[list[str]]:
        check_deadline()
        encoded = os.fsencode(path)
        length = list_xattr(encoded, None, 0, 1)
        if length < 0:
            raise OSError(ctypes.get_errno(), "listxattr failed", str(path))
        names_buffer = ctypes.create_string_buffer(length)
        actual = list_xattr(encoded, names_buffer, length, 1)
        if actual != length:
            raise RecoveryError("private-install-xattr-drift")
        names = names_buffer.raw[:actual].rstrip(b"\0").split(b"\0") if actual else []
        result = []
        for raw_name in names:
            check_deadline()
            name = os.fsdecode(raw_name)
            size = get_xattr(encoded, raw_name, None, 0, 0, 1)
            if size < 0 or size > 16 * 1024 * 1024:
                raise OSError(ctypes.get_errno(), "getxattr size failed", str(path))
            value = ctypes.create_string_buffer(size)
            read = get_xattr(encoded, raw_name, value, size, 0, 1)
            if read != size:
                raise RecoveryError("private-install-xattr-drift")
            result.append([name, hashlib.sha256(value.raw[:read]).hexdigest()])
        return result

    root_info = root.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or root.is_symlink():
        raise RecoveryError("private-install-root-invalid")
    entries: list[dict] = [{"path": ".", "mode": stat.S_IMODE(root_info.st_mode),
        "flags": int(getattr(root_info, "st_flags", 0)), "kind": "directory", "xattrs": xattrs(root)}]
    total = 0
    for base, dirs, files in os.walk(root, topdown=True, followlinks=False):
        check_deadline()
        dirs.sort(); files.sort()
        parent = Path(base)
        for name in [*dirs, *files]:
            check_deadline()
            path = parent / name
            rel = path.relative_to(root).as_posix()
            info = path.lstat()
            if len(entries) >= max_entries:
                raise RecoveryError("private-install-entry-cap")
            row = {"path": rel, "mode": stat.S_IMODE(info.st_mode), "flags": int(getattr(info, "st_flags", 0)),
                   "kind": "directory" if stat.S_ISDIR(info.st_mode) else
                   "symlink" if stat.S_ISLNK(info.st_mode) else "file"}
            try:
                row["xattrs"] = xattrs(path)
            except (OSError, AttributeError) as exc:
                raise RecoveryError("private-install-xattr-unavailable") from exc
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(path)
                resolved = (path.parent / target).resolve(strict=False)
                if os.path.isabs(target) or not resolved.is_relative_to(root.resolve()):
                    raise RecoveryError("private-install-link-escape")
                row["target"] = target
            elif stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1:
                    raise RecoveryError("private-install-hardlink")
                total += info.st_size
                if total > max_bytes:
                    raise RecoveryError("private-install-byte-cap")
                row["size"] = info.st_size
                row["sha256"] = digest(read_source(path, limit=max_bytes, deadline=deadline))
            elif not stat.S_ISDIR(info.st_mode):
                raise RecoveryError("private-install-special-file")
            entries.append(row)
    return {"schema": "genewhip-retroarch-private-install-manifest.v1",
            "entries": entries, "entry_count": len(entries), "total_bytes": total,
            "tree_sha256": digest(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode())}


def _validate_owned_root(root: Path, *, create: bool = False) -> None:
    if create:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(root, 0o700)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or \
       stat.S_IMODE(info.st_mode) != 0o700 or root.is_symlink():
        raise RecoveryError("private-route-root-permissions")


def prepare_private_install(source_app: Path, install_root: Path = PRIVATE_INSTALL_ROOT,
                            *, copier=None, synthetic: bool = False,
                            manifest_limits: tuple[int, int] = (100_000, 8 * 1024 * 1024 * 1024),
                            timeout_seconds: int = 60) -> dict:
    """Prepare a source-preserving synthetic/private copy; caller owns source selection."""
    if not synthetic:
        try:
            verify_dispatch_clearance(PRIVATE_DISPATCH_CLEARANCE)
        except (OSError, RecoveryError):
            require_private_capture_dispatch_clearance()
    if not 1 <= timeout_seconds <= 60:
        raise RecoveryError("offline-timeout-range")
    deadline = time.monotonic() + timeout_seconds
    def check_deadline() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RecoveryError("private-install-deadline")
        return remaining

    check_deadline()
    source_app = Path(source_app)
    if source_app.name != "RetroArch.app" or source_app.is_symlink() or not source_app.is_dir():
        raise RecoveryError("private-install-source-invalid")
    if install_root != PRIVATE_INSTALL_ROOT and not (synthetic and
            install_root.resolve(strict=False).is_relative_to(Path(tempfile.gettempdir()).resolve())):
        raise RecoveryError("private-install-destination-not-approved")
    if not synthetic and (install_root.parent != ROOT / "build" or install_root.parent.is_symlink() or \
       not install_root.parent.is_dir() or install_root.parent.resolve() != install_root.parent):
        raise RecoveryError("private-install-parent-invalid")
    check_deadline()
    try:
        install_root.mkdir(mode=0o700, exist_ok=False)
    except FileExistsError as exc:
        raise RecoveryError("private-install-destination-exists") from exc
    check_deadline()
    os.chmod(install_root, 0o700)
    app_dest = install_root / "install/RetroArch.app"
    check_deadline()
    app_dest.parent.mkdir(mode=0o700)
    source_manifest = _private_manifest(source_app, max_entries=manifest_limits[0], max_bytes=manifest_limits[1],
                                        deadline=deadline)
    try:
        remaining = check_deadline()
        if copier:
            copier(source_app, app_dest)
        elif sys.platform == "darwin":
            subprocess.run(["/usr/bin/ditto", "--rsrc", "--extattr", "--acl", str(source_app), str(app_dest)],
                           check=True, timeout=min(45, remaining), capture_output=True)
        else:
            import shutil
            shutil.copytree(source_app, app_dest, symlinks=True, copy_function=shutil.copy2)
        check_deadline()
        copied = _private_manifest(app_dest, max_entries=manifest_limits[0], max_bytes=manifest_limits[1],
                                   deadline=deadline)
        if copied != source_manifest:
            raise RecoveryError("private-install-manifest-mismatch")
        if not synthetic:
            check_deadline()
            consumer = child_consumer()
            source_executable = source_app / "Contents/MacOS/RetroArch"
            copied_executable = app_dest / "Contents/MacOS/RetroArch"
            if source_executable.is_symlink() or digest(read_source(source_executable, limit=2 * 1024 * 1024 * 1024,
                    deadline=deadline)) != consumer.PINNED_APP or \
               digest(read_source(copied_executable, limit=2 * 1024 * 1024 * 1024, deadline=deadline)) != consumer.PINNED_APP:
                raise RecoveryError("private-install-executable-pin")
            import plistlib
            info_plist = plistlib.loads(read_source(app_dest / "Contents/Info.plist", limit=2 * 1024 * 1024,
                                                   deadline=deadline))
            version = str(info_plist.get("CFBundleShortVersionString", ""))
            if version != "1.22.2":
                raise RecoveryError("private-install-version")
        check_deadline()
        manifest_path = install_root / "install-manifest.json"
        write_exclusive(manifest_path, source_manifest)
        check_deadline()
        marker = install_root / "install/portable.txt"
        write_bytes_exclusive(marker, b"\n")
        check_deadline()
        (install_root / "logs").mkdir(mode=0o700)
        check_deadline()
        manifest_file_sha256 = digest(read_source(manifest_path, limit=16 * 1024 * 1024, deadline=deadline))
        check_deadline()
        return {"schema": "genewhip-retroarch-private-install.v1", "status": "prepared",
            "native_activity": "none", "acceptance_eligible": False, "synthetic": synthetic,
            "source_manifest_sha256": source_manifest["tree_sha256"],
            "manifest_path": str(manifest_path),
            "manifest_file_sha256": manifest_file_sha256,
            "copied_manifest_sha256": copied["tree_sha256"],
            "app_executable": str(app_dest / "Contents/MacOS/RetroArch"),
            "portable_marker": str(marker), "portable_marker_sha256": digest(b"\n"),
            "manifest": source_manifest}
    except (OSError, subprocess.SubprocessError, RecoveryError):
        # Preserve incomplete copy for diagnosis; never launch or silently repair it.
        raise


@contextlib.contextmanager
def route_reservation_mutation_lock(root: Path):
    """Serialize lease creation/removal; a stale lock fails closed and is never stolen."""
    _validate_owned_root(root)
    lock = root / "route-reservation.lock"
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    identity = os.fstat(fd)
    try:
        os.write(fd, b"locked\n")
        os.fsync(fd)
        yield
    finally:
        os.close(fd)
        try:
            current = lock.lstat()
            if current.st_dev == identity.st_dev and current.st_ino == identity.st_ino:
                lock.unlink()
        except FileNotFoundError:
            pass


@contextlib.contextmanager
def acquire_route_reservation(root: Path, owner: str):
    """Exclusive, non-expiring route lease. Existing leases are preserved and refused."""
    if not re.fullmatch(r"[a-f0-9]{32}", owner):
        raise RecoveryError("private-route-owner-invalid")
    _validate_owned_root(root)
    lease = root / "route-reservation.json"
    token = uuid.uuid4().hex
    with route_reservation_mutation_lock(root):
        fd = os.open(lease, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        identity = os.fstat(fd)
        try:
            raw = (json.dumps({"schema": "genewhip-private-route-reservation.v1", "owner": owner,
                               "token": token, "state": "held"}, sort_keys=True) + "\n").encode()
            offset = 0
            while offset < len(raw):
                written = os.write(fd, raw[offset:])
                if written <= 0:
                    raise RecoveryError("private-route-reservation-short-write")
                offset += written
            os.fsync(fd)
            dirfd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        except BaseException:
            os.close(fd)
            try:
                current = lease.lstat()
                if current.st_dev == identity.st_dev and current.st_ino == identity.st_ino:
                    lease.unlink()
            except FileNotFoundError:
                pass
            raise
        os.close(fd)
    # Do not unlink a lease after uncertain route outcome; release is explicit.
    yield token


def _unlink_route_reservation_locked(root: Path, owner: str, token: str) -> None:
    lease_name = "route-reservation.json"
    fd = os.open(root / lease_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_NONBLOCK", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or \
           stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096:
            raise RecoveryError("private-route-reservation-unsafe")
        raw = os.read(fd, 4097)
        value = json.loads(raw, object_pairs_hook=_unique)
        if value != {"schema": "genewhip-private-route-reservation.v1", "owner": owner,
                     "token": token, "state": "held"}:
            raise RecoveryError("private-route-reservation-owner-mismatch")
        directory = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                            getattr(os, "O_NOFOLLOW", 0))
        try:
            current = os.stat(lease_name, dir_fd=directory, follow_symlinks=False)
            if current.st_dev != info.st_dev or current.st_ino != info.st_ino:
                raise RecoveryError("private-route-reservation-replaced-during-release")
            os.unlink(lease_name, dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.close(fd)


def _release_route_reservation(root: Path, owner: str, token: str) -> None:
    with route_reservation_mutation_lock(root):
        _unlink_route_reservation_locked(root, owner, token)


@contextlib.contextmanager
def _route_reservation_mutation_lock_fd(root_fd: int):
    """Serialize reservation mutation relative to an already pinned install root."""
    name = "route-reservation.lock"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                 0o600, dir_fd=root_fd)
    identity = os.fstat(fd)
    try:
        os.write(fd, b"locked\n")
        os.fsync(fd)
        yield
    finally:
        os.close(fd)
        try:
            current = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                os.unlink(name, dir_fd=root_fd)
                os.fsync(root_fd)
        except FileNotFoundError:
            pass


def _release_route_reservation_fd(root_fd: int, owner: str, token: str, *, mutation_lock_held: bool = False,
                                 pre_unlink_check=None) -> None:
    """Remove only the exact owner/token lease relative to its pinned directory."""
    name = "route-reservation.json"
    lock = contextlib.nullcontext() if mutation_lock_held else _route_reservation_mutation_lock_fd(root_fd)
    with lock:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_NONBLOCK", 0), dir_fd=root_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or \
               stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096:
                raise RecoveryError("private-route-reservation-unsafe")
            raw = os.read(fd, 4097)
            value = json.loads(raw, object_pairs_hook=_unique)
            if value != {"schema": "genewhip-private-route-reservation.v1", "owner": owner,
                         "token": token, "state": "held"}:
                raise RecoveryError("private-route-reservation-owner-mismatch")
            current = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise RecoveryError("private-route-reservation-replaced-during-release")
            if pre_unlink_check is not None:
                pre_unlink_check()
                latest = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
                if (latest.st_dev, latest.st_ino) != (info.st_dev, info.st_ino):
                    raise RecoveryError("private-route-reservation-replaced-during-release")
            os.unlink(name, dir_fd=root_fd)
            os.fsync(root_fd)
        finally:
            os.close(fd)


def release_unlaunched_route_reservation(root: Path, owner: str, token: str,
                                         batch_root: Path) -> None:
    if os.path.lexists(batch_root):
        raise RecoveryError("private-route-unlaunched-batch-already-created")
    _release_route_reservation(root, owner, token)


def validate_route_reservation(root: Path, owner: str, token: str) -> str:
    value = checked_json(root / "route-reservation.json")
    if value != {"schema": "genewhip-private-route-reservation.v1", "owner": owner,
                 "token": token, "state": "held"}:
        raise RecoveryError("private-route-reservation-identity")
    return digest((json.dumps(value, sort_keys=True) + "\n").encode())


def _validate_route_reservation_fd(root_fd: int, owner: str, token: str) -> str:
    """Validate one exact active lease relative to an already pinned install root."""
    if not re.fullmatch(r"[a-f0-9]{32}", owner or "") or \
       not re.fullmatch(r"[a-f0-9]{32}", token or ""):
        raise RecoveryError("private-route-reservation-identity")
    name = "route-reservation.json"
    fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_NONBLOCK", 0), dir_fd=root_fd)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != os.getuid() or \
           stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > 4096:
            raise RecoveryError("private-route-reservation-unsafe")
        raw = os.read(fd, 4097)
        after = os.fstat(fd)
        named = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        if len(raw) > 4096 or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != \
           (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or \
           (after.st_dev, after.st_ino) != (named.st_dev, named.st_ino):
            raise RecoveryError("private-route-reservation-replaced-during-validation")
        value = json.loads(raw, object_pairs_hook=_unique)
        if value != {"schema": "genewhip-private-route-reservation.v1", "owner": owner,
                     "token": token, "state": "held"}:
            raise RecoveryError("private-route-reservation-identity")
        return digest((json.dumps(value, sort_keys=True) + "\n").encode())
    finally:
        os.close(fd)


def validate_private_install(record: dict, *, root: Path = PRIVATE_INSTALL_ROOT,
                             allow_synthetic: bool = False, deadline: float | None = None) -> dict:
    if deadline is not None and time.monotonic() >= deadline:
        raise RecoveryError("private-install-deadline")
    if not isinstance(record, dict) or record.get("schema") != "genewhip-retroarch-private-install.v1" or \
       record.get("acceptance_eligible") is not False or record.get("native_activity") != "none" or \
       record.get("synthetic") is not allow_synthetic:
        raise RecoveryError("private-install-record-invalid")
    _validate_owned_root(root)
    _validate_owned_root(root / "install")
    _validate_owned_root(root / "logs")
    marker = root / "install/portable.txt"
    marker_info = marker.lstat()
    marker_bytes = read_source(marker, limit=16, deadline=deadline)
    if not stat.S_ISREG(marker_info.st_mode) or marker_info.st_uid != os.getuid() or \
       stat.S_IMODE(marker_info.st_mode) != 0o600 or marker_info.st_nlink != 1 or \
       marker_bytes != b"\n" or digest(marker_bytes) != record.get("portable_marker_sha256"):
        raise RecoveryError("private-install-marker-drift")
    manifest = _private_manifest(root / "install/RetroArch.app", deadline=deadline)
    manifest_sha = manifest["tree_sha256"]
    if manifest_sha != record.get("source_manifest_sha256") or \
       record.get("copied_manifest_sha256") != manifest_sha or \
       record.get("app_executable") != str(root / "install/RetroArch.app/Contents/MacOS/RetroArch") or \
       record.get("portable_marker") != str(root / "install/portable.txt"):
        raise RecoveryError("private-install-drift")
    return {"status": "valid", "manifest_sha256": manifest_sha,
            "app_executable": record["app_executable"], "acceptance_eligible": False,
            "synthetic": allow_synthetic}


def release_route_reservation(root: Path, owner: str, token: str, *,
                              owned_terminal: bool, controller_reaped: bool) -> None:
    """Remove only this route's lease after positively joined child/controller cleanup."""
    if not owned_terminal or not controller_reaped:
        raise RecoveryError("private-route-reservation-cleanup-unconfirmed")
    _release_route_reservation(root, owner, token)


def release_route_reservation_after_current_absence(root: Path, owner: str, token: str,
                                                     reconciliation: dict) -> None:
    digest_value = digest(json.dumps(reconciliation, sort_keys=True, separators=(",", ":")).encode())
    if not validate_private_timeout_reconciliation_record(reconciliation, batch_id=owner,
                                                           expected_sha=digest_value):
        raise RecoveryError("private-route-current-absence-proof-invalid")
    _release_route_reservation(root, owner, token)


def verify_private_disposition(record: dict) -> dict:
    if not isinstance(record, dict) or record.get("synthetic") is not False or \
       record.get("acceptance_eligible") is not False or record.get("native_activity") == "unknown":
        raise RecoveryError("private-disposition-invalid")
    if record.get("outcome") not in {"no-go", "session-pass", "pass"}:
        raise RecoveryError("private-disposition-outcome")
    return {"status": "interpreted", "outcome": record["outcome"], "acceptance_eligible": False}


def exact_integer(value: object, *, minimum: int = 0, maximum: int | None = None) -> bool:
    return type(value) is int and value >= minimum and (maximum is None or value <= maximum)


def ledger_events() -> list[dict]:
    if not os.path.lexists(BATCH_LEDGER):
        return []
    ledger = checked_json(BATCH_LEDGER)
    if set(ledger) != {"schema", "events"} or ledger.get("schema") != "phase9-recovery-batch-ledger.v1" or \
       not isinstance(ledger.get("events"), list):
        raise RecoveryError("batch-ledger-schema")
    return ledger["events"]


def validate_repair_gate(events: list[dict], repair: dict | None, current_source_sha: str,
                         readiness: dict, review_sha: str | None = None,
                         readiness_sha: str | None = None) -> None:
    if not events:
        if repair is not None:
            raise RecoveryError("unexpected-first-batch-repair-record")
        return
    previous = events[-1]
    offline_prelaunch = previous.get("event") == "offline-prelaunch-classification"
    if previous.get("status") != "no-go" or \
       (offline_prelaunch and (previous.get("failure_class") != "source-bound-controller-binary-mismatch" or
                               previous.get("evidence_kind") != "offline-source-and-wrapper-error-analysis")) or \
       (not offline_prelaunch and (previous.get("event") != "audit" or
                                   not isinstance(previous.get("failure_class"), str) or
                                   previous.get("failure_class") == "unclassified")):
        raise RecoveryError("predecessor-not-classified-failure")
    cleanup_resolution = previous.get("cleanup_resolution")
    if cleanup_resolution not in {"confirmed", "not_needed"} or \
       previous.get("cleanup_evidence_sha256") != previous.get("result_sha256") or \
       (cleanup_resolution == "not_needed" and previous.get("launch_state") != "not_invoked"):
        raise RecoveryError("predecessor-owned-cleanup-unconfirmed")
    required = {"schema", "predecessor_batch_id", "predecessor_result_sha256", "predecessor_cleanup_sha256",
                "predecessor_cleanup_resolution", "failure_class",
                "source_before_sha256", "source_after_sha256", "correction_summary", "review_sha256",
                "readiness_sha256", "contract_sha256"}
    if not isinstance(repair, dict) or set(repair) != required or \
       repair.get("schema") != "phase9-recovery-repair.v1" or \
       repair.get("predecessor_batch_id") != previous.get("batch_id") or \
       repair.get("predecessor_result_sha256") != previous.get("result_sha256") or \
       repair.get("predecessor_cleanup_sha256") != previous.get("cleanup_evidence_sha256") or \
       repair.get("predecessor_cleanup_resolution") != cleanup_resolution or \
       repair.get("failure_class") != previous.get("failure_class") or \
       repair.get("source_before_sha256") != previous.get("source_sha256") or \
       repair.get("source_after_sha256") != current_source_sha or current_source_sha == previous.get("source_sha256") or \
       not isinstance(repair.get("correction_summary"), str) or not repair["correction_summary"].strip() or \
       repair.get("review_sha256") != (review_sha or digest(REVIEW.read_bytes())) or \
       repair.get("readiness_sha256") != (readiness_sha or digest(READINESS.read_bytes())) or \
       repair.get("contract_sha256") != readiness.get("contract_sha256") or readiness.get("contract_result") != "pass":
        raise RecoveryError("predecessor-repair-review-readiness-gates")


def validate_prelaunch_batch_identity(root: Path, batch_id: str, request: dict,
                                      readiness: dict, readiness_sha256: str) -> None:
    """Validate the complete no-controller batch inventory and original request joins."""
    allowed_root_entries = {"claims", "execute-wrapper.log", "prelaunch-classification.json",
        "prelaunch-readiness.json", "prelaunch-review.md", "request-1.json", "retroarch.cfg"}
    entries = list(root.iterdir())
    if {entry.name for entry in entries} != allowed_root_entries:
        raise RecoveryError("prelaunch-native-artifact-inventory")
    for entry in entries:
        info = entry.lstat()
        if entry.name == "claims":
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700 or entry.is_symlink():
                raise RecoveryError("prelaunch-claims-directory-invalid")
        elif not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
             stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or entry.is_symlink():
            raise RecoveryError("prelaunch-private-file-invalid")
    claim_names = {entry.name for entry in (root / "claims").iterdir()}
    if claim_names != {"claim-1.json"}:
        raise RecoveryError("prelaunch-claim-inventory-invalid")
    consumer = child_consumer()
    config_raw = read_source(root / "retroarch.cfg", limit=16 * 1024)
    expected = {"app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
        "fixture_sha256": consumer.PINNED_ROM, "config_sha256": digest(config_raw),
        "source_sha256": consumer.source_digest(), "review_sha256": readiness.get("review_sha256")}
    required = {"schema", "batch_id", "sequence", "first_audit_sha256", "private_root", "config", "app",
        "module", "fixture", "claim_root", "decision", "expected", "decision_sha256", "source_sha256",
        "review_sha256", "readiness_sha256"}
    claim = checked_json(root / "claims" / "claim-1.json")
    expected_claim = {"schema": "recovery-claim.v1", "batch_id": batch_id,
        "sequence": 1, "state": "available", "synthetic": False}
    if not isinstance(request, dict) or set(request) != required or \
       request.get("schema") != "child-recovery-request.v1" or request.get("batch_id") != batch_id or \
       type(request.get("sequence")) is not int or request["sequence"] != 1 or \
       request.get("first_audit_sha256") is not None or request.get("private_root") != str(root) or \
       request.get("config") != str(root / "retroarch.cfg") or request.get("claim_root") != str(root / "claims") or \
       request.get("app") != consumer.APP.as_posix() or \
       request.get("module") != (ROOT / consumer.MODULE_PATH).as_posix() or \
       request.get("fixture") != (ROOT / "fixtures/independent-game-v2/game.bin").as_posix() or \
       request.get("expected") != expected or request.get("decision") != (POLICY | expected) or \
       request.get("source_sha256") != expected["source_sha256"] or \
       request.get("review_sha256") != readiness.get("review_sha256") or \
       request.get("readiness_sha256") != readiness_sha256 or \
       request.get("decision_sha256") != digest(AUTHORITY.read_bytes()) or \
       claim != expected_claim:
        raise RecoveryError("prelaunch-request-or-claim-identity")


def classify_prelaunch_failure(root: Path) -> dict:
    """Record the narrow, positively source-bound compiler-before-controller failure."""
    info = root.lstat()
    if root.parent.resolve() != Path(tempfile.gettempdir()).resolve() or not stat.S_ISDIR(info.st_mode) or \
       info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700 or root.is_symlink():
        raise RecoveryError("unsafe-batch-root")
    batch_id = root.name.removeprefix("genewhip-phase9-recovery-")
    if not re.fullmatch(r"[a-f0-9]{32}", batch_id):
        raise RecoveryError("successor-batch-identity")
    request = checked_json(root / "request-1.json")
    classification = checked_json(root / "prelaunch-classification.json")
    readiness_raw = read_source(root / "prelaunch-readiness.json", limit=256 * 1024)
    review_raw = read_source(root / "prelaunch-review.md", limit=256 * 1024)
    readiness = json.loads(readiness_raw, object_pairs_hook=_unique)
    review_text = review_raw.decode("utf-8")
    validate_prelaunch_batch_identity(root, batch_id, request, readiness, digest(readiness_raw))
    source_manifest = readiness.get("source_sha256")
    if not isinstance(source_manifest, dict) or set(source_manifest) != {
        path.relative_to(ROOT).as_posix() for path in SOURCES
    }:
        raise RecoveryError("prelaunch-source-manifest-invalid")
    events = ledger_events()
    prepared = next((item for item in events if item.get("event") == "prepared" and item.get("batch_id") == batch_id), None)
    prior_audit = next((item for item in reversed(events) if item.get("event") == "audit" and item.get("batch_id") == batch_id), None)
    log = read_source(root / "execute-wrapper.log", limit=4096)
    claim = checked_json(root / "claims" / "claim-1.json")
    expected_fields = {"schema", "batch_id", "classification", "classification_kind", "source_sha256",
        "request_source_sha256", "review_sha256", "readiness_sha256", "authority_sha256", "wrapper_log_sha256",
        "wrapper_error", "compiled_harness_expected_sha256", "exact_command_reproduction_sha256",
        "expected_output_basename", "execution_output_basename", "prepared_claim_state", "controller_invocation",
        "native_application_or_input_activity", "cleanup_resolution", "synthetic", "source_commit",
        "historical_readiness_sha256", "historical_review_sha256"}
    source_commit = classification.get("source_commit")
    if not isinstance(source_commit, str) or not re.fullmatch(r"[0-9a-f]{40,64}", source_commit):
        raise RecoveryError("prelaunch-source-commit-invalid")
    for rel, expected_sha in source_manifest.items():
        result = subprocess.run(["git", "show", f"{source_commit}:{rel}"], cwd=ROOT,
                                capture_output=True, timeout=10, check=False)
        if result.returncode or digest(result.stdout) != expected_sha:
            raise RecoveryError("prelaunch-historical-source-binding-invalid")
    if set(classification) != expected_fields or classification.get("schema") != "phase9-recovery-prelaunch-classification.v1" or \
       classification.get("batch_id") != batch_id or classification.get("classification") != "source-bound-controller-binary-mismatch" or \
       classification.get("classification_kind") != "offline-source-and-wrapper-error-analysis" or \
       classification.get("source_sha256") != readiness.get("source_sha256") or \
       classification.get("request_source_sha256") != request.get("source_sha256") or \
       classification.get("review_sha256") != request.get("review_sha256") or \
       classification.get("readiness_sha256") != request.get("readiness_sha256") or \
       classification.get("authority_sha256") != request.get("decision_sha256") or \
       classification.get("wrapper_log_sha256") != digest(log) or \
       log.decode("utf-8", errors="replace") != "recovery: RecoveryError: source-bound-controller-binary-mismatch\n" or \
       classification.get("wrapper_error") != "source-bound-controller-binary-mismatch" or \
       classification.get("compiled_harness_expected_sha256") != readiness.get("compiled_harness_sha256") or \
       not re.fullmatch(r"[0-9a-f]{64}", str(classification.get("exact_command_reproduction_sha256"))) or \
       classification.get("expected_output_basename") != "child-harness" or classification.get("execution_output_basename") != "controller" or \
       classification.get("prepared_claim_state") != "available" or claim.get("state") != "available" or \
       classification.get("controller_invocation") != "not-reached-by-source-order-before-raise" or \
       classification.get("native_application_or_input_activity") != "none-established-by-failure-boundary" or \
       classification.get("cleanup_resolution") != "not_needed_for_unstarted-native-child" or classification.get("synthetic") is not False or \
       classification.get("historical_readiness_sha256") != digest(readiness_raw) or \
       classification.get("historical_review_sha256") != digest(review_raw) or \
       readiness.get("status") != "conditional-current-admission-only" or \
       readiness.get("acceptance_eligible") is not False or readiness.get("native_activity") != "none" or \
       readiness.get("source_sha256") != classification.get("source_sha256") or \
       readiness.get("review_sha256") != request.get("review_sha256") or \
       authoritative_review_verdict(review_text) != "PASS" or \
       review_source_digests(review_text) != readiness.get("source_sha256") or \
       request.get("readiness_sha256") != digest(readiness_raw) or request.get("review_sha256") != digest(review_raw) or \
       request.get("decision_sha256") != digest(AUTHORITY.read_bytes()) or \
       not isinstance(prepared, dict) or prepared.get("source_sha256") != digest(json.dumps(readiness["source_sha256"], sort_keys=True).encode()) or \
       prepared.get("readiness_sha256") != request.get("readiness_sha256") or \
       not isinstance(prior_audit, dict) or prior_audit.get("status") != "blocked" or \
       prior_audit.get("failure_class") != "unclassified" or \
       any((root / name).exists() for name in ("controller-receipt-1.json", "controller-owner-1.json", "controller-process-1.json")):
        raise RecoveryError("prelaunch-classification-evidence-invalid")
    if digest(read_source(HARNESS)) != source_manifest[HARNESS.relative_to(ROOT).as_posix()]:
        raise RecoveryError("prelaunch-harness-source-changed")
    for basename in ("child-harness", "controller"):
        with tempfile.TemporaryDirectory(prefix="gw09-prelaunch-reproduction-") as temp:
            os.chmod(temp, 0o700)
            build_root = Path(temp)
            command, canonical_binary = controller_compile_command(build_root)
            binary = build_root / basename
            if canonical_binary.name != "child-harness" or command[3] != str(build_root / "module-cache"):
                raise RecoveryError("prelaunch-canonical-compiler-command-invalid")
            command[-1] = str(binary)
            result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=45, check=False)
            if result.returncode:
                raise RecoveryError("prelaunch-offline-reproduction-compile-failed")
            expected_sha = readiness["compiled_harness_sha256"] if basename == "child-harness" else \
                classification["exact_command_reproduction_sha256"]
            if digest(binary.read_bytes()) != expected_sha:
                raise RecoveryError("prelaunch-offline-reproduction-mismatch")
    evidence_sha = digest(read_source(root / "prelaunch-classification.json", limit=64 * 1024))
    event = {"event": "offline-prelaunch-classification", "batch_id": batch_id, "status": "no-go",
        "failure_class": "source-bound-controller-binary-mismatch", "evidence_kind": "offline-source-and-wrapper-error-analysis",
        "source_sha256": prepared["source_sha256"], "result_sha256": evidence_sha,
        "cleanup_resolution": "not_needed", "cleanup_evidence_sha256": evidence_sha,
        "launch_state": "not_invoked"}
    existing = next((item for item in events if item.get("event") == event["event"] and
                     item.get("batch_id") == batch_id), None)
    if existing is not None:
        if existing != event:
            raise RecoveryError("prelaunch-classification-replay-mismatch")
    else:
        append_ledger_event(event)
    return {"status": "no-go", "batch_id": batch_id, "classification": event["failure_class"],
            "cleanup_resolution": event["cleanup_resolution"], "launch_state": event["launch_state"],
            "evidence_sha256": evidence_sha}


def append_ledger_event(event: dict, before_append=None) -> None:
    lock_path = BATCH_LEDGER.with_suffix(".lock")
    try:
        fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError as exc:
        raise RecoveryError("batch-ledger-busy-or-stale-lock") from exc
    try:
        os.write(fd, b"locked\n")
        os.fsync(fd)
        events = ledger_events()
        if before_append is not None:
            before_append(events)
        events.append(event)
        write_replace(BATCH_LEDGER, {"schema": "phase9-recovery-batch-ledger.v1", "events": events})
    finally:
        os.close(fd)
        with contextlib.suppress(FileNotFoundError):
            lock_path.unlink()


def validate_session_request_join(root: Path, receipt: dict, batch_id: str, sequence: int, consumer) -> dict:
    request = checked_json(root / f"request-{sequence}.json")
    required = {"schema", "batch_id", "sequence", "first_audit_sha256", "private_root", "config", "app",
                "module", "fixture", "claim_root", "decision", "expected", "decision_sha256",
                "source_sha256", "review_sha256", "readiness_sha256"}
    expected = receipt.get("expected")
    if not isinstance(request, dict) or set(request) != required or \
       request.get("schema") != "child-recovery-request.v1" or request.get("batch_id") != batch_id or \
       not exact_integer(request.get("sequence"), minimum=1, maximum=2) or request["sequence"] != sequence or \
       request.get("expected") != expected or not isinstance(expected, dict) or \
       request.get("decision_sha256") != receipt.get("decision_sha256") or \
       request.get("source_sha256") != receipt.get("source_sha256") or \
       request.get("review_sha256") != receipt.get("review_sha256") or \
       request.get("readiness_sha256") != receipt.get("readiness_sha256") or \
       receipt.get("decision_sha256") != digest(AUTHORITY.read_bytes()) or \
       receipt.get("source_sha256") != consumer.source_digest() or \
       receipt.get("review_sha256") != digest(REVIEW.read_bytes()) or \
       receipt.get("readiness_sha256") != digest(READINESS.read_bytes()) or \
       expected.get("source_sha256") != receipt.get("source_sha256") or \
       expected.get("review_sha256") != receipt.get("review_sha256"):
        raise RecoveryError("batch-source-authority-or-readiness-stale")
    claim = checked_json(root / "claims" / f"claim-{sequence}.json")
    if not isinstance(claim, dict) or type(claim.get("sequence")) is not int or \
       claim != {"schema": "recovery-claim.v1", "batch_id": batch_id,
                 "sequence": sequence, "state": "consumed", "synthetic": False}:
        raise RecoveryError("successor-claim-not-consumed")
    if sequence == 1:
        if request.get("first_audit_sha256") is not None:
            raise RecoveryError("unexpected-first-session-audit-binding")
    else:
        prior_path = root / "session-1-audit.json"
        prior = checked_json(prior_path)
        prior_required = {"schema", "batch_id", "sequence", "outcome", "synthetic", "acceptance_eligible",
                          "audit_sha256", "controller_receipt_sha256", "source_sha256", "review_sha256",
                          "readiness_sha256"}
        if request.get("first_audit_sha256") != digest(read_source(prior_path)) or \
           not isinstance(prior, dict) or set(prior) != prior_required or \
           prior.get("schema") != "recovery-session-audit.v1" or prior.get("batch_id") != batch_id or \
           not exact_integer(prior.get("sequence"), minimum=1, maximum=2) or prior["sequence"] != 1 or \
           prior.get("outcome") != "pass" or prior.get("synthetic") is not False or \
           prior.get("acceptance_eligible") is not False or \
           not isinstance(prior.get("audit_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", prior["audit_sha256"]) or \
           not isinstance(prior.get("controller_receipt_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", prior["controller_receipt_sha256"]) or \
           prior.get("source_sha256") != receipt.get("source_sha256") or \
           prior.get("review_sha256") != receipt.get("review_sha256") or \
           prior.get("readiness_sha256") != receipt.get("readiness_sha256") or \
           prior.get("controller_receipt_sha256") != digest(read_source(root / "controller-receipt-1.json")):
            raise RecoveryError("prior-session-audit-binding-stale")
    return request


def record_batch_audit(root: Path, result: dict, sequence: int = 1) -> None:
    batch_id = root.name.removeprefix("genewhip-phase9-recovery-")
    events = ledger_events()
    prepared = next((item for item in reversed(events)
                     if item.get("event") == "prepared" and item.get("batch_id") == batch_id), None)
    if prepared is None:
        return
    receipt_path = root / f"controller-receipt-{sequence}.json"
    receipt_sha = digest(read_source(receipt_path)) if receipt_path.exists() else None
    try:
        receipt = checked_json(receipt_path) if receipt_path.exists() else {}
    except (OSError, RecoveryError, json.JSONDecodeError):
        receipt = {}
    stage = receipt.get("stage_failure") if isinstance(receipt.get("stage_failure"), dict) else {}
    failure_class = stage.get("failed_stage") or (receipt.get("blocker") if isinstance(receipt.get("blocker"), str) else "unclassified")
    launch_state = stage.get("launch_state")
    receipt_valid = False
    if receipt:
        try:
            validate_recovery_receipt_shape(receipt, batch_id, sequence)
            consumer = child_consumer()
            validate_session_request_join(root, receipt, batch_id, sequence, consumer)
            embedded_stage = receipt["stage_failure"]
            if embedded_stage is not None:
                if not isinstance(embedded_stage, dict):
                    raise RecoveryError("stage-failure-shape")
                durable_stage = consumer.audit_stage_failure(
                    root, sequence, f"session-{sequence}-stage-failure.json")
                canonical = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
                if canonical(embedded_stage) != canonical(durable_stage):
                    raise RecoveryError("stage-failure-receipt-mismatch")
                activity = receipt["native_activity"]
                counters = (activity["launches"], activity["key_events"], activity["captures"])
                known = all(exact_integer(value) for value in counters)
                if (durable_stage["launch_state"] == "not_invoked" and
                        known and any(value != 0 for value in counters)) or \
                        (known and activity["launches"] == 0 and
                         (activity["key_events"] != 0 or activity["captures"] != 0)) or \
                        (known and durable_stage["launch_state"] == "started" and activity["launches"] != 1):
                    raise RecoveryError("stage-failure-activity-mismatch")
            receipt_valid = True
        except (RecoveryError, ValueError, OSError, json.JSONDecodeError):
            receipt = {}
            receipt_sha = None
            stage = {}
            launch_state = None
    if launch_state is None:
        activity = receipt.get("native_activity") if isinstance(receipt.get("native_activity"), dict) else {}
        counters = (activity.get("launches"), activity.get("key_events"), activity.get("captures"))
        activity_not_invoked = receipt_valid and all(exact_integer(value) and value == 0 for value in counters)
        launch_state = "not_invoked" if activity_not_invoked else "unknown"
    else:
        activity = receipt.get("native_activity") if isinstance(receipt.get("native_activity"), dict) else {}
        counters = (activity.get("launches"), activity.get("key_events"), activity.get("captures"))
        activity_not_invoked = receipt_valid and all(exact_integer(value) and value == 0 for value in counters)
        activity_unknown = receipt_valid and all(value is None for value in counters)
        if launch_state == "not_invoked" and not activity_not_invoked:
            if not activity_unknown:
                launch_state = "unknown"
    private_sessions = receipt.get("private_sessions") if isinstance(receipt.get("private_sessions"), list) else []
    public_sessions = receipt.get("sessions") if isinstance(receipt.get("sessions"), list) else []
    private_cleanup_valid = receipt_valid and len(private_sessions) == len(public_sessions) and \
        all(not child_consumer().audit_private_session_cleanup(public, private, root, sequence)
            for public, private in zip(public_sessions, private_sessions))
    activity_known = receipt_valid and all(exact_integer(value) for value in counters)
    if activity_known:
        expected_launches = len(private_sessions) + (1 if stage.get("launch_state") == "started" and not private_sessions else 0)
        expected_key_events = sum(len(item.get("events", [])) for item in private_sessions if isinstance(item, dict))
        expected_captures = sum(len(item.get("capture_sha256", [])) for item in private_sessions if isinstance(item, dict))
        mismatch = counters[0] != expected_launches
        if private_sessions:
            mismatch = mismatch or counters[1:] != (expected_key_events, expected_captures)
        elif stage.get("launch_state") in {"not_invoked", "invoked"}:
            mismatch = mismatch or counters[1:] != (0, 0)
        elif not stage:
            mismatch = mismatch or counters[1:] != (expected_key_events, expected_captures)
        if mismatch:
            receipt_valid = False
            private_cleanup_valid = False
    if stage:
        stage_confirmed = stage.get("cleanup_state") == "confirmed" and \
            stage.get("terminal_state") == "terminated" and stage.get("ownership_state") == "confirmed" and \
            stage.get("launch_state") == "started"
        stage_not_needed = stage.get("cleanup_state") == "not_needed" and \
            stage.get("terminal_state") == "unknown" and stage.get("ownership_state") == "unknown" and \
            stage.get("launch_state") == "not_invoked" and \
            (activity_not_invoked or all(value is None for value in counters))
        if private_sessions and private_cleanup_valid and stage_confirmed:
            cleanup_resolution = "confirmed"
        elif private_cleanup_valid and stage_not_needed:
            cleanup_resolution = "not_needed"
        else:
            cleanup_resolution = "unknown"
    elif private_sessions and private_cleanup_valid:
        cleanup_resolution = "confirmed"
    else:
        # Zero activity alone does not establish the typed no-child exception.
        cleanup_resolution = "unknown"
    status = result.get("status")
    if status == "pass":
        ledger_status = "pass"
    elif status == "session-pass":
        ledger_status = "active"
    elif status == "no-go" and receipt.get("outcome") == "no-go" and failure_class != "unclassified":
        ledger_status = "no-go"
    else:
        ledger_status = "blocked"
    event = {"event": "audit", "batch_id": batch_id, "status": ledger_status,
        "source_sha256": prepared.get("source_sha256"), "failure_class": failure_class,
        "result_sha256": receipt_sha or digest(json.dumps(result, sort_keys=True).encode()),
        "cleanup_resolution": cleanup_resolution, "cleanup_evidence_sha256": receipt_sha if cleanup_resolution != "unknown" else None,
        "launch_state": launch_state}
    if events and events[-1] == event:
        return
    append_ledger_event(event)


def prepare_private_batch(parent: Path, repair_record: Path | None = None) -> Path:
    """Prepare a fresh offline successor request and its first one-use claim."""
    readiness = verify_readiness()
    source_sha = digest(json.dumps(source_digests(), sort_keys=True).encode())
    repair = checked_json(repair_record) if repair_record else None
    info = parent.lstat()
    if parent.resolve() != Path(tempfile.gettempdir()).resolve() or not stat.S_ISDIR(info.st_mode) or \
       info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) not in (0o700, 0o1777):
        raise RecoveryError("unsafe-temp-parent")
    batch_id = uuid.uuid4().hex
    root = parent / f"genewhip-phase9-recovery-{batch_id}"
    append_ledger_event({"event": "prepared", "batch_id": batch_id,
        "source_sha256": source_sha, "review_sha256": readiness["review_sha256"],
        "readiness_sha256": digest(READINESS.read_bytes())},
        before_append=lambda events: validate_repair_gate(events, repair, source_sha, readiness))
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.chmod(root, 0o700)
    claims = root / "claims"
    claims.mkdir(mode=0o700)
    write_exclusive(claims / "claim-1.json", {"schema": "recovery-claim.v1", "batch_id": batch_id,
                   "sequence": 1, "state": "available", "synthetic": False})
    consumer = child_consumer()
    config_raw = consumer.config_bytes()
    write_bytes_exclusive(root / "retroarch.cfg", config_raw)
    expected = {"app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
                "fixture_sha256": consumer.PINNED_ROM, "config_sha256": digest(config_raw),
                "source_sha256": consumer.source_digest(), "review_sha256": readiness["review_sha256"]}
    request = {"schema": "child-recovery-request.v1", "batch_id": batch_id, "sequence": 1,
        "first_audit_sha256": None, "private_root": str(root), "config": str(root / "retroarch.cfg"),
        "app": consumer.APP.as_posix(), "module": (ROOT / consumer.MODULE_PATH).as_posix(),
        "fixture": (ROOT / "fixtures/independent-game-v2/game.bin").as_posix(), "claim_root": str(claims),
        "decision": POLICY | expected, "expected": expected, "decision_sha256": digest(AUTHORITY.read_bytes()),
        "source_sha256": expected["source_sha256"], "review_sha256": expected["review_sha256"],
        "readiness_sha256": digest(READINESS.read_bytes())}
    write_exclusive(root / "request-1.json", request)
    return root


def child_consumer():
    spec = importlib.util.spec_from_file_location("recovery_child_consumer", ROOT / "scripts/evidence/retroarch_child_result.py")
    if spec is None or spec.loader is None:
        raise RecoveryError("strict-child-auditor-unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def audit_session_evidence(receipt: dict, root: Path, sequence: int) -> dict:
    """Audit one session's structure and bytes; this alone never grants acceptance."""
    if not isinstance(receipt, dict) or type(receipt.get("sequence")) is not int or receipt["sequence"] != sequence:
        raise RecoveryError("misbound-session")
    public, private = receipt.get("sessions"), receipt.get("private_sessions")
    if not isinstance(public, list) or len(public) != 1 or not isinstance(private, list) or len(private) != 1:
        raise RecoveryError("successor-session-shape")
    return child_consumer().audit_private_session(public[0], private[0], root, sequence)


def validate_recovery_receipt_shape(receipt: dict, batch_id: str, sequence: int) -> None:
    expected = {"schema", "outcome", "blocker", "sessions", "private_sessions", "acceptance_eligible",
                "synthetic", "native_activity", "stage_failure", "batch_id", "sequence", "decision_sha256",
                "source_sha256", "review_sha256", "readiness_sha256", "expected"}
    if not isinstance(receipt, dict) or set(receipt) != expected or \
       receipt.get("schema") != "recovery-native-session.v1" or receipt.get("synthetic") is not False or \
       receipt.get("batch_id") != batch_id or not exact_integer(receipt.get("sequence"), minimum=1, maximum=2) or receipt["sequence"] != sequence:
        raise RecoveryError("native-session-schema-or-provenance")
    activity = receipt.get("native_activity")
    if not isinstance(activity, dict) or set(activity) != {"launches", "key_events", "captures"}:
        raise RecoveryError("native-session-activity-schema")
    if receipt.get("stage_failure") is not None and not isinstance(receipt.get("stage_failure"), dict):
        raise RecoveryError("native-session-stage-failure-schema")
    limits = {"launches": 1, "key_events": 4, "captures": 4}
    counters = tuple(activity[key] for key in limits)
    if not all(exact_integer(activity[key], maximum=limit) for key, limit in limits.items()) and not all(value is None for value in counters):
        raise RecoveryError("native-session-activity-schema")


def audit_batch_root(root: Path) -> dict:
    root_info = root.lstat()
    if root.parent.resolve() != Path(tempfile.gettempdir()).resolve() or not stat.S_ISDIR(root_info.st_mode) or \
       root_info.st_uid != os.getuid() or stat.S_IMODE(root_info.st_mode) != 0o700 or root.is_symlink():
        raise RecoveryError("unsafe-batch-root")
    consumer = child_consumer()
    batch_id = root.name.removeprefix("genewhip-phase9-recovery-")
    if not re.fullmatch(r"[a-f0-9]{32}", batch_id):
        raise RecoveryError("successor-batch-identity")
    reports, sessions = [], []
    for sequence in (1, 2):
        receipt_path = root / f"controller-receipt-{sequence}.json"
        if not receipt_path.exists():
            break
        receipt = checked_json(receipt_path)
        validate_recovery_receipt_shape(receipt, batch_id, sequence)
        if consumer.audit_controller_process(root, suffix=f"-{sequence}"):
            raise RecoveryError("controller-ownership-or-cleanup-unconfirmed")
        request = checked_json(root / f"request-{sequence}.json")
        expected = receipt.get("expected")
        if receipt.get("decision_sha256") != digest(AUTHORITY.read_bytes()) or \
           receipt.get("source_sha256") != consumer.source_digest() or \
           receipt.get("review_sha256") != digest(REVIEW.read_bytes()) or \
           receipt.get("readiness_sha256") != digest(READINESS.read_bytes()) or \
           not isinstance(expected, dict) or expected.get("source_sha256") != receipt.get("source_sha256") or \
           expected.get("review_sha256") != receipt.get("review_sha256") or request.get("batch_id") != batch_id or \
           type(request.get("sequence")) is not int or request["sequence"] != sequence or request.get("expected") != expected:
            raise RecoveryError("batch-source-authority-or-readiness-stale")
        public, private = receipt.get("sessions"), receipt.get("private_sessions")
        if receipt.get("outcome") != "session-pass" or receipt.get("acceptance_eligible") is not False or \
           not isinstance(public, list) or len(public) != 1 or not isinstance(private, list) or len(private) != 1:
            result = {"status": "no-go", "acceptance_eligible": False, "session_count": sequence - 1}
            record_batch_audit(root, result, sequence)
            return result
        claim = checked_json(root / "claims" / f"claim-{sequence}.json")
        if not isinstance(claim, dict) or type(claim.get("sequence")) is not int or claim.get("sequence") != sequence or \
           claim != {"schema": "recovery-claim.v1", "batch_id": batch_id,
                     "sequence": sequence, "state": "consumed", "synthetic": False}:
            raise RecoveryError("successor-claim-not-consumed")
        report = audit_session_evidence(receipt, root, sequence)
        if report.get("status") != "PASS" or report.get("errors"):
            raise RecoveryError("strict-session-audit-failed:" + ",".join(report.get("errors", [])))
        sessions.extend(public)
        audit_value = {"schema": "recovery-session-audit.v1", "batch_id": batch_id, "sequence": sequence,
                       "outcome": "pass", "synthetic": False, "acceptance_eligible": False,
                       "audit_sha256": digest(json.dumps(report, sort_keys=True).encode()),
                       "controller_receipt_sha256": digest(receipt_path.read_bytes()),
                       "source_sha256": receipt["source_sha256"], "review_sha256": receipt["review_sha256"],
                       "readiness_sha256": receipt["readiness_sha256"]}
        if sequence == 1:
            audit_path = root / "session-1-audit.json"
            if audit_path.exists():
                if checked_json(audit_path) != audit_value:
                    raise RecoveryError("first-session-audit-replay-mismatch")
            else:
                write_exclusive(audit_path, audit_value)
        reports.append(report)
    audit_sha = digest(json.dumps(reports, sort_keys=True).encode())
    if len(reports) != 2:
        result = {"status": "session-pass" if reports else "no-go", "acceptance_eligible": False,
                  "audit_sha256": audit_sha, "session_count": len(reports), "sessions": sessions}
        record_batch_audit(root, result, max(1, len(reports)))
        return result
    result = {"status": "pass", "acceptance_eligible": True, "audit_sha256": audit_sha,
              "session_count": 2, "sessions": sessions}
    record_batch_audit(root, result, sequence)
    return result


def execute_batch(request_path: Path, controller_timeout: int) -> dict:
    if not 1 <= controller_timeout <= 300:
        raise RecoveryError("controller-timeout-range")
    if request_path.name != "request-1.json":
        raise RecoveryError("successor-request-path")
    root_info = request_path.parent.lstat()
    if request_path.parent.parent.resolve() != Path(tempfile.gettempdir()).resolve() or \
       not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.getuid() or \
       stat.S_IMODE(root_info.st_mode) != 0o700 or request_path.parent.is_symlink():
        raise RecoveryError("unsafe-successor-root")
    readiness = verify_readiness()
    request = checked_json(request_path)
    required = {"schema", "batch_id", "sequence", "first_audit_sha256", "private_root", "config", "app", "module", "fixture", "claim_root",
                "decision", "expected", "decision_sha256", "source_sha256", "review_sha256", "readiness_sha256"}
    if set(request) != required or request.get("schema") != "child-recovery-request.v1" or type(request.get("sequence")) is not int or request["sequence"] != 1 or \
       request.get("first_audit_sha256") is not None or not isinstance(request.get("expected"), dict) or \
       request.get("source_sha256") != request["expected"].get("source_sha256") or \
       request.get("source_sha256") != child_consumer().source_digest() or \
       request.get("review_sha256") != readiness.get("review_sha256") or \
       request["expected"].get("review_sha256") != request.get("review_sha256") or \
       request.get("decision_sha256") != digest(AUTHORITY.read_bytes()) or \
       request.get("readiness_sha256") != digest(READINESS.read_bytes()) or request.get("decision") != (POLICY | request["expected"]):
        raise RecoveryError("successor-request-stale-or-malformed")
    root = Path(request["private_root"])
    if root != Path(tempfile.gettempdir()) / f"genewhip-phase9-recovery-{request['batch_id']}" or \
       request_path.resolve() != (root / "request-1.json").resolve() or \
       Path(request["claim_root"]) != root / "claims" or Path(request["config"]) != root / "retroarch.cfg":
        raise RecoveryError("successor-root-binding")
    consumer = child_consumer()
    if consumer.read_private_child(root, "retroarch.cfg", 16 * 1024) is None:
        raise RecoveryError("controlled-config-unavailable")
    config_raw = consumer.read_private_child(root, "retroarch.cfg", 16 * 1024)
    if digest(config_raw) != request["expected"].get("config_sha256") or \
       request["expected"].get("app_sha256") != consumer.PINNED_APP or \
       request["expected"].get("module_sha256") != consumer.PINNED_MODULE or \
       request["expected"].get("fixture_sha256") != consumer.PINNED_ROM:
        raise RecoveryError("successor-artifact-identity")
    if checked_json(root / "claims" / "claim-1.json") != {"schema": "recovery-claim.v1", "batch_id": request["batch_id"],
            "sequence": 1, "state": "available", "synthetic": False} or (root / "claims" / "claim-2.json").exists():
        raise RecoveryError("successor-claim-state")
    if os.environ.get("GENEWHIP_PROCESS_CONTEXT") != "host-cleanup-v1":
        raise RecoveryError("host-process-context-required")
    process_module = importlib.util.spec_from_file_location("recovery_process_capture", ROOT / "scripts/evidence/phase5_process.py")
    if process_module is None or process_module.loader is None:
        raise RecoveryError("host-process-recorder-unavailable")
    helper = importlib.util.module_from_spec(process_module)
    process_module.loader.exec_module(helper)
    helper.process_boundary().require_host_process_context()
    deadline = time.monotonic() + controller_timeout
    with tempfile.TemporaryDirectory(prefix="gw09-recovery-controller-") as temp:
        os.chmod(temp, 0o700)
        command, binary = controller_compile_command(Path(temp))
        compile_result = subprocess.run(command, cwd=ROOT,
                                        capture_output=True, timeout=45, check=False)
        if compile_result.returncode or digest(binary.read_bytes()) != readiness["compiled_harness_sha256"]:
            raise RecoveryError("source-bound-controller-binary-mismatch")
        def invoke(sequence: int, call_request: Path) -> None:
            suffix = f"-{sequence}"
            def record_owner(receipt: dict) -> None:
                write_exclusive(root / f"controller-owner{suffix}.json", receipt)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RecoveryError("controller-deadline")
            with helper.receipt_file(root, Path(f"controller-process{suffix}.json")) as stream:
                helper.run([str(binary), "--native-recovery-session", "--request", str(call_request),
                            "--receipt", str(root / f"controller-receipt{suffix}.json")], cwd=ROOT,
                           timeout=remaining, cap=64 * 1024, runs=[], text=False,
                           process_receipt_stream=stream, ownership_callback=record_owner)
        invoke(1, request_path)
        first_audit = audit_batch_root(root)
        if first_audit.get("status") != "session-pass" or first_audit.get("session_count") != 1:
            return first_audit
        write_exclusive(root / "claims" / "claim-2.json", {"schema": "recovery-claim.v1", "batch_id": request["batch_id"],
                       "sequence": 2, "state": "available", "synthetic": False})
        request2 = dict(request)
        request2["sequence"] = 2
        request2["first_audit_sha256"] = digest((root / "session-1-audit.json").read_bytes())
        request2_path = root / "request-2.json"
        write_exclusive(request2_path, request2)
        invoke(2, request2_path)
    return audit_batch_root(root)


def prepare_admission_query(parent: Path) -> dict:
    """Prepare a distinct owner-only, no-launch exact executable status query."""
    readiness = verify_readiness()
    info = parent.lstat()
    if parent.resolve() != Path(tempfile.gettempdir()).resolve() or not stat.S_ISDIR(info.st_mode) or \
       info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) not in (0o700, 0o1777):
        raise RecoveryError("unsafe-temp-parent")
    consumer = child_consumer()
    query_id = uuid.uuid4().hex
    root = parent / f"genewhip-phase9-admission-{query_id}"
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.chmod(root, 0o700)
    request = {"schema": "phase9-admission-query-request.v1", "query_id": query_id,
        "private_root": str(root), "app": consumer.APP.as_posix(), "app_sha256": consumer.PINNED_APP,
        "source_sha256": consumer.source_digest(), "review_sha256": readiness["review_sha256"],
        "readiness_sha256": digest(READINESS.read_bytes()), "authority_sha256": digest(AUTHORITY.read_bytes())}
    write_exclusive(root / "request.json", request)
    return {"status": "prepared", "request": str(root / "request.json"),
            "query_request_sha256": digest((root / "request.json").read_bytes()),
            "acceptance_eligible": False}


def execute_admission_query(request_path: Path) -> dict:
    """Run one strict host process-status query; this path has no app-launch capability."""
    if request_path.name != "request.json":
        raise RecoveryError("admission-query-request-path")
    root = request_path.parent
    root_info = root.lstat()
    if root.parent.resolve() != Path(tempfile.gettempdir()).resolve() or not stat.S_ISDIR(root_info.st_mode) or \
       root_info.st_uid != os.getuid() or stat.S_IMODE(root_info.st_mode) != 0o700 or root.is_symlink():
        raise RecoveryError("unsafe-admission-query-root")
    readiness = verify_readiness()
    request = checked_json(request_path)
    consumer = child_consumer()
    query_id = request.get("query_id")
    required = {"schema", "query_id", "private_root", "app", "app_sha256", "source_sha256",
        "review_sha256", "readiness_sha256", "authority_sha256"}
    if set(request) != required or request.get("schema") != "phase9-admission-query-request.v1" or \
       not isinstance(query_id, str) or not re.fullmatch(r"[a-f0-9]{32}", query_id) or \
       root != Path(tempfile.gettempdir()) / f"genewhip-phase9-admission-{query_id}" or \
       request.get("private_root") != str(root) or request_path.resolve() != (root / "request.json").resolve() or \
       request.get("app") != consumer.APP.as_posix() or request.get("app_sha256") != consumer.PINNED_APP or \
       request.get("source_sha256") != consumer.source_digest() or \
       request.get("review_sha256") != readiness.get("review_sha256") or \
       request.get("readiness_sha256") != digest(READINESS.read_bytes()) or \
       request.get("authority_sha256") != digest(AUTHORITY.read_bytes()) or \
       {entry.name for entry in root.iterdir()} != {"request.json"}:
        raise RecoveryError("admission-query-request-stale-or-malformed")
    if os.environ.get("GENEWHIP_PROCESS_CONTEXT") != "host-cleanup-v1":
        raise RecoveryError("host-process-context-required")
    process_module = importlib.util.spec_from_file_location("admission_query_process_capture", ROOT / "scripts/evidence/phase5_process.py")
    if process_module is None or process_module.loader is None:
        raise RecoveryError("host-process-recorder-unavailable")
    helper = importlib.util.module_from_spec(process_module)
    process_module.loader.exec_module(helper)
    helper.process_boundary().require_host_process_context()
    with tempfile.TemporaryDirectory(prefix="gw09-admission-controller-") as temp:
        os.chmod(temp, 0o700)
        command, binary = controller_compile_command(Path(temp))
        compile_result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=45, check=False)
        if compile_result.returncode or digest(binary.read_bytes()) != readiness["compiled_harness_sha256"]:
            raise RecoveryError("source-bound-controller-binary-mismatch")
        def record_owner(receipt: dict) -> None:
            write_exclusive(root / "controller-owner-query.json", receipt)
        with helper.receipt_file(root, Path("controller-process-query.json")) as stream:
            helper.run([str(binary), "--admission-only", "--request", str(request_path),
                        "--receipt", str(root / "admission-result.json")], cwd=ROOT,
                       timeout=20, cap=64 * 1024, runs=[], text=False,
                       process_receipt_stream=stream, ownership_callback=record_owner)
    result = checked_json(root / "admission-result.json")
    if {entry.name for entry in root.iterdir()} != {
        "request.json", "admission-result.json", "controller-owner-query.json", "controller-process-query.json"
    }:
        raise RecoveryError("admission-query-output-inventory")
    expected_fields = {"schema", "query_id", "app_sha256", "source_sha256", "review_sha256",
        "readiness_sha256", "authority_sha256", "status", "reason", "failure_stage", "native_activity", "synthetic"}
    statuses = {"absent", "present", "ambiguous", "incomplete"}
    reasons = {"complete-stable-empty-snapshot", "exact-executable-visible", "multiple-exact-executables-visible",
        "process-list-unavailable", "process-list-cap-exceeded", "process-list-invalid-length",
        "process-list-truncated-or-grown", "process-metadata-unavailable", "process-identity-drift",
        "process-identity-info-not-found", "process-identity-info-denied", "process-identity-info-other", "process-identity-info-unexpected-size",
        "process-uid-info-not-found", "process-uid-info-denied", "process-uid-info-other", "process-uid-info-unexpected-size",
        "process-start-info-not-found", "process-start-info-denied", "process-start-info-other", "process-start-info-unexpected-size",
        "process-path-not-found", "process-path-denied", "process-path-other", "process-path-unexpected-size",
        "process-state-unknown", "zombie-identity-unconfirmed",
        "deadline-expired", "snapshot-drift", "snapshot-incomplete"}
    expected_stage = "none" if result.get("status") == "absent" else "current-app-admission"
    activity = {"process_status_queries": 1, "permission_queries": 0, "launches": 0,
        "key_events": 0, "captures": 0, "termination_attempts": 0}
    if set(result) != expected_fields or result.get("schema") != "genewhip-phase9-admission-query.v1" or \
       result.get("query_id") != query_id or result.get("app_sha256") != consumer.PINNED_APP or \
       result.get("source_sha256") != request.get("source_sha256") or \
       result.get("review_sha256") != request.get("review_sha256") or \
       result.get("readiness_sha256") != request.get("readiness_sha256") or \
       result.get("authority_sha256") != request.get("authority_sha256") or \
       result.get("status") not in statuses or result.get("reason") not in reasons or \
       result.get("failure_stage") != expected_stage or result.get("native_activity") != activity or \
       result.get("synthetic") is not False:
        raise RecoveryError("admission-query-result-invalid")
    process_errors = consumer.audit_controller_process(root, suffix="-query")
    if process_errors:
        raise RecoveryError("admission-query-controller-cleanup-unconfirmed")
    return {"status": result["status"], "reason": result["reason"],
        "failure_stage": result["failure_stage"], "controller_cleanup": "confirmed",
        "native_activity": activity, "receipt_sha256": digest(read_source(root / "admission-result.json")),
        "controller_process_sha256": digest(read_source(root / "controller-process-query.json")),
        "acceptance_eligible": False}


def integrate_desktop(root: Path) -> dict:
    audit = audit_batch_root(root)
    if audit.get("status") != "pass" or audit.get("acceptance_eligible") is not True:
        raise RecoveryError("desktop-integration-requires-audited-successor-batch")
    desktop = child_consumer()
    original = json.loads((ROOT / "evidence/phase9-retroarch-desktop.json").read_bytes())
    receipt = checked_json(root / "controller-receipt-2.json")
    sessions = []
    for item in audit["sessions"]:
        sessions.append({key: item[key] for key in ("sequence", "provenance", "app_sha256", "module_sha256", "config_sha256",
            "fixture_sha256", "duration_ms", "title_removed", "marker_start", "marker_end", "event_edges", "released",
            "capture_sha256", "normal_exit_reason", "normal_exit_status", "wait_reaped", "same_window_owner", "same_window_identity")} |
            {"audit_sha256": audit["audit_sha256"]})
    companion_sha = original["private_proofs"]["companion_report_sha256"]
    original["status"] = "pass"
    original["route_status"] = "pass"
    original["acceptance_route"] = "child-trial"
    original["child_trial"] = {"schema": "genewhip-retroarch-child-trial.v1", "status": "pass",
        "acceptance_eligible": True, "blocker": None, "provenance": "audited-native", "focus": "unknown",
        "source_sha256": receipt["source_sha256"], "review_sha256": receipt["review_sha256"],
        "audit_sha256": audit["audit_sha256"], "companion_sha256": companion_sha, "sessions": sessions}
    errors = desktop.validate_record(original) + desktop.require_pass(original)
    if errors:
        raise RecoveryError("desktop-strict-consumer-rejected")
    output = ROOT / "evidence/phase9-retroarch-recovery.json"
    write_exclusive(output, original)
    return {"path": output.relative_to(ROOT).as_posix(), "status": "pass", "acceptance_eligible": True}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def controller_compile_command(build_root: Path) -> tuple[list[str], Path]:
    """Return the canonical reviewed controller build command and output path."""
    binary = build_root / "child-harness"
    command = ["swiftc", "-Onone", "-module-cache-path", str(build_root / "module-cache"),
               str(HARNESS), "-o", str(binary)]
    return command, binary


def read_source(path: Path, limit: int = 8 * 1024 * 1024, *, deadline: float | None = None) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise RecoveryError("unsafe-source-file")
        output = bytearray()
        while len(output) <= limit:
            if deadline is not None and time.monotonic() >= deadline:
                raise RecoveryError("private-install-deadline")
            chunk = os.read(fd, min(65536, limit + 1 - len(output)))
            if not chunk:
                break
            output.extend(chunk)
        if len(output) > limit:
            raise RecoveryError("source-file-too-large")
        return bytes(output)
    finally:
        os.close(fd)


def write_bytes_exclusive(path: Path, raw: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        offset = 0
        while offset < len(raw):
            try:
                count = os.write(fd, raw[offset:])
            except InterruptedError:
                continue
            if count <= 0:
                raise RecoveryError("receipt-short-write")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def source_digests(*, deadline: float | None = None) -> dict[str, str]:
    values = {}
    for path in SOURCES:
        if deadline is not None and time.monotonic() >= deadline:
            raise RecoveryError("source-digest-deadline")
        values[path.relative_to(ROOT).as_posix()] = digest(read_source(path, deadline=deadline))
    return values


def _source_deadline_check(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RecoveryError("source-archive-deadline")
    return remaining


def _read_rooted_source(root: Path, relative: str, *, limit: int, deadline: float,
                        with_stat: bool = False) -> bytes | tuple[bytes, os.stat_result]:
    parts = Path(relative).parts
    if not parts or relative.startswith("/") or "\\" in relative or any(p in {"", ".", ".."} for p in parts):
        raise RecoveryError("source-path-invalid")
    directory_fd = _open_dir_chain(root)
    try:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        for part in parts[:-1]:
            child_fd = os.open(part, flags, dir_fd=directory_fd)
            child_info = os.fstat(child_fd)
            named = os.stat(part, dir_fd=directory_fd, follow_symlinks=False)
            if not stat.S_ISDIR(child_info.st_mode) or \
               (child_info.st_dev, child_info.st_ino) != (named.st_dev, named.st_ino):
                os.close(child_fd)
                raise RecoveryError("source-directory-replaced")
            os.close(directory_fd)
            directory_fd = child_fd
        fd = os.open(parts[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_NONBLOCK", 0), dir_fd=directory_fd)
        try:
            before = os.fstat(fd)
            named = os.stat(parts[-1], dir_fd=directory_fd, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit or \
               (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino):
                raise RecoveryError("unsafe-source-file")
            content = bytearray()
            while len(content) <= limit:
                _source_deadline_check(deadline)
                chunk = os.read(fd, min(65536, limit + 1 - len(content)))
                if not chunk:
                    break
                content.extend(chunk)
            after = os.fstat(fd)
            named_after = os.stat(parts[-1], dir_fd=directory_fd, follow_symlinks=False)
            if len(content) > limit:
                raise RecoveryError("source-file-too-large")
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != \
               (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or \
               (after.st_dev, after.st_ino) != (named_after.st_dev, named_after.st_ino):
                raise RecoveryError("source-file-replaced")
            return (bytes(content), after) if with_stat else bytes(content)
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)


def _source_commit(root: Path, commit: str | None = None, *, deadline: float) -> str:
    selected = commit or subprocess.run(["git", "rev-parse", "HEAD"], cwd=root,
        capture_output=True, timeout=min(10, _source_deadline_check(deadline)), check=True, text=True).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", selected):
        raise RecoveryError("source-commit-invalid")
    return selected


def _committed_source_bytes(root: Path, commit: str, relative: str, current: bytes, *, deadline: float) -> bytes:
    if not relative or relative.startswith("/") or ".." in Path(relative).parts or "\\" in relative:
        raise RecoveryError("source-path-invalid")
    result = subprocess.run(["git", "show", f"{commit}:{relative}"], cwd=root,
        capture_output=True, timeout=min(10, _source_deadline_check(deadline)), check=False)
    if result.returncode != 0 or result.stdout != current:
        raise RecoveryError("source-commit-bytes-mismatch:" + relative)
    return result.stdout


def _source_inventory(root: Path, files: tuple[Path, ...], commit: str, *,
                      deadline: float) -> tuple[list[dict], dict[str, bytes]]:
    if not files or len(files) > 256:
        raise RecoveryError("source-inventory-size")
    inventory: list[dict] = []
    contents: dict[str, bytes] = {}
    total = 0
    for path in files:
        _source_deadline_check(deadline)
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError as exc:
            raise RecoveryError("source-path-escapes-root") from exc
        raw = _read_rooted_source(root, relative, limit=16 * 1024 * 1024, deadline=deadline)
        _committed_source_bytes(root, commit, relative, raw, deadline=deadline)
        total += len(raw)
        if total > 256 * 1024 * 1024:
            raise RecoveryError("source-inventory-byte-cap")
        if relative in contents:
            raise RecoveryError("source-inventory-duplicate")
        contents[relative] = raw
        inventory.append({"path": relative, "sha256": digest(raw), "byte_count": len(raw)})
    inventory.sort(key=lambda item: item["path"])
    return inventory, contents


def _source_set_sha256(inventory: list[dict]) -> str:
    return digest(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode())


def _open_dir_chain(path: Path, *, create: bool = False, mode: int = 0o700,
                    private: bool = False) -> int:
    """Open a directory path component-by-component without following links."""
    if ".." in Path(path).parts:
        raise RecoveryError("source-archive-path-invalid")
    absolute = Path(os.path.abspath(path))
    # macOS exposes these two standard temporary roots as system symlink aliases.
    # Canonicalize only those fixed OS aliases; caller-controlled ancestors remain
    # walked with O_NOFOLLOW and inode checks below.
    try:
        var_alias = os.readlink("/var") if absolute.parts[:2] == ("/", "var") else None
    except OSError:
        var_alias = None
    try:
        tmp_alias = os.readlink("/tmp") if absolute.parts[:2] == ("/", "tmp") else None
    except OSError:
        tmp_alias = None
    if var_alias == "private/var":
        absolute = Path("/private/var", *absolute.parts[2:])
    elif tmp_alias == "private/tmp":
        absolute = Path("/private/tmp", *absolute.parts[2:])
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open("/", flags)
    try:
        for part in absolute.parts[1:]:
            if part in {"", ".", ".."}:
                raise RecoveryError("source-archive-path-invalid")
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, mode, dir_fd=fd)
                # Make each newly-created directory entry durable before any
                # descendant claim or capture artifact can rely on it.
                os.fsync(fd)
                child = os.open(part, flags, dir_fd=fd)
            info = os.fstat(child)
            named = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino):
                os.close(child)
                raise RecoveryError("source-archive-directory-replaced")
            if private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode):
                os.close(child)
                raise RecoveryError("source-archive-directory-unsafe")
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_archive_child_dir(parent_fd: int, name: str, *, create: bool = False) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        child = os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        child = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        raise RecoveryError("source-archive-directory-unsafe") from exc
    info = os.fstat(child)
    named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or \
       stat.S_IMODE(info.st_mode) != 0o700 or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino):
        os.close(child)
        raise RecoveryError("source-archive-directory-unsafe")
    return child


def _archive_file_read(parent_fd: int, name: str, *, limit: int, deadline: float) -> bytes:
    fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_NONBLOCK", 0), dir_fd=parent_fd)
    try:
        before = os.fstat(fd)
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or \
           stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or \
           (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino) or before.st_size > limit:
            raise RecoveryError("source-archive-file-unsafe")
        data = bytearray()
        while len(data) <= limit:
            _source_deadline_check(deadline)
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        named_after = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if len(data) > limit:
            raise RecoveryError("source-archive-file-too-large")
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != \
           (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or \
           (after.st_dev, after.st_ino) != (named_after.st_dev, named_after.st_ino):
            raise RecoveryError("source-archive-file-replaced")
        return bytes(data)
    finally:
        os.close(fd)


def _archive_file_write(parent_fd: int, name: str, raw: bytes, *, deadline: float) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or \
           (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino):
            raise RecoveryError("source-archive-file-unsafe")
        offset = 0
        while offset < len(raw):
            _source_deadline_check(deadline)
            count = os.write(fd, raw[offset:offset + 65536])
            if count <= 0:
                raise RecoveryError("source-archive-short-write")
            offset += count
        os.fsync(fd)
        after = os.fstat(fd)
        named_after = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if after.st_nlink != 1 or stat.S_IMODE(after.st_mode) != 0o600 or \
           (after.st_dev, after.st_ino) != (named_after.st_dev, named_after.st_ino):
            raise RecoveryError("source-archive-file-replaced")
    finally:
        os.close(fd)


def _write_plan50_capture_file(path: Path, raw: bytes, *, deadline: float | None = None,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> None:
    """Write one reviewed-profile artifact below a no-follow, owner-only directory chain."""
    build_root = ROOT / "build"
    try:
        relative = path.relative_to(build_root)
    except ValueError as exc:
        raise RecoveryError("plan50-capture-path-invalid") from exc
    parts = relative.parts
    expected_parent = profile.review_dir.relative_to(build_root).parts[0]
    if len(parts) < 2 or parts[0] != expected_parent or any(part in {"", ".", ".."} for part in parts):
        raise RecoveryError("reconciliation-capture-path-invalid")
    deadline = deadline if deadline is not None else time.monotonic() + 10
    _source_deadline_check(deadline)
    parent_fd = _open_dir_chain(build_root, create=True)
    current_fd = parent_fd
    owned_child = False
    try:
        for part in parts[:-1]:
            child_fd = _open_archive_child_dir(current_fd, part, create=True)
            try:
                os.fsync(current_fd)
            except BaseException:
                os.close(child_fd)
                raise
            if owned_child:
                os.close(current_fd)
            current_fd = child_fd
            owned_child = True
        _archive_file_write(current_fd, parts[-1], raw, deadline=deadline)
        os.fsync(current_fd)
    finally:
        if owned_child:
            os.close(current_fd)
        os.close(parent_fd)


def _plan50_boot_argv_by_name(profile: ReconciliationProfile | None = None) -> dict[str, list[str]]:
    if profile is not None and profile.profile in {"09-52", "09-55"}:
        return {"who": ["/usr/bin/who", "-b"], "last_reboot": ["/usr/bin/last", "reboot"],
            "date": ["/bin/date", "+%Y-%m-%dT%H:%M:%S%z"]}
    return {"who": ["who", "-b"], "last_reboot": ["last", "reboot"],
        "date": ["date", "+%Y-%m-%dT%H:%M:%S%z"]}


def _run_plan50_boot_command(argv: list[str], timeout: float, *,
        profile: ReconciliationProfile | None = None) -> tuple[bytes, bytes, int]:
    """Run one allowlisted boot command with bounded disk-backed output."""
    env = None
    if profile is not None and profile.profile in {"09-52", "09-55"}:
        if argv not in _plan50_boot_argv_by_name(profile).values():
            raise RecoveryError("plan52-boot-command-not-allowlisted")
        # Absolute command paths plus a minimal environment prevent PATH or
        # inherited locale variables from changing the reviewed observation.
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    cap = 64 * 1024
    with tempfile.TemporaryFile(mode="w+b") as stdout_file, tempfile.TemporaryFile(mode="w+b") as stderr_file:
        def set_output_limit() -> None:
            resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))

        try:
            completed = subprocess.run(argv, cwd=ROOT, stdout=stdout_file, stderr=stderr_file,
                timeout=timeout, check=False, preexec_fn=set_output_limit, **({"env": env} if env is not None else {}))
            returncode = completed.returncode
        except subprocess.TimeoutExpired:
            returncode = 124
        stdout_file.seek(0)
        stderr_file.seek(0)
        return stdout_file.read(cap), stderr_file.read(cap), returncode


def preserve_private_source_archive(archive_root: Path | None = None, *,
                                    source_root: Path = ROOT,
                                    sources: tuple[Path, ...] = SOURCES,
                                    source_commit: str | None = None,
                                    timeout_seconds: int = 60) -> dict:
    """Preserve exact, currently committed source bytes in a private content-keyed archive."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("source-archive-timeout-range")
    deadline = time.monotonic() + timeout_seconds
    root = source_root.resolve(strict=True)
    commit = _source_commit(root, source_commit, deadline=deadline)
    before, contents = _source_inventory(root, sources, commit, deadline=deadline)
    key = _source_set_sha256(before)
    parent = archive_root or ROOT / "build/phase9-source-archive"
    parent_fd = _open_dir_chain(parent, create=True)
    parent_info = os.fstat(parent_fd)
    if parent_info.st_uid != os.getuid():
        os.close(parent_fd)
        raise RecoveryError("source-archive-root-unsafe")
    os.fchmod(parent_fd, 0o700)
    destination = parent / key
    try:
        os.mkdir(key, 0o700, dir_fd=parent_fd)
        destination_fd = _open_archive_child_dir(parent_fd, key)
    except FileExistsError as exc:
        os.close(parent_fd)
        raise RecoveryError("source-archive-collision") from exc
    try:
        for relative, raw in contents.items():
            parts = Path(relative).parts
            if not parts or any(part in {"", ".", ".."} for part in parts):
                raise RecoveryError("source-path-invalid")
            current_fd = os.dup(destination_fd)
            try:
                for part in parts[:-1]:
                    next_fd = _open_archive_child_dir(current_fd, part, create=True)
                    os.close(current_fd)
                    current_fd = next_fd
                _archive_file_write(current_fd, parts[-1], raw, deadline=deadline)
            finally:
                os.close(current_fd)
        after, current_after = _source_inventory(root, sources, commit, deadline=deadline)
        if after != before or any(current_after[path] != contents[path] for path in contents):
            raise RecoveryError("source-mutated-during-archive")
        manifest = {"schema": "private-source-preservation.v1", "source_commit": commit,
            "source_set_sha256": key, "files": before, "manifest_complete": True}
        manifest_raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
        _archive_file_write(destination_fd, "manifest.json", manifest_raw, deadline=deadline)
        verified = verify_private_source_archive(destination / "manifest.json",
            source_root=root, sources=sources, deadline=deadline)
        if verified != manifest:
            raise RecoveryError("source-archive-verification-drift")
        return {**manifest, "manifest_path": destination / "manifest.json"}
    except BaseException:
        # Keep partial candidates as private forensic artifacts; never replace them.
        raise
    finally:
        os.close(destination_fd)
        os.close(parent_fd)


def verify_private_source_archive(manifest_path: Path, *, source_root: Path = ROOT,
                                  sources: tuple[Path, ...] = SOURCES,
                                  deadline: float | None = None) -> dict:
    """Re-read the complete archive, current files, and source commit before accepting it."""
    deadline = deadline if deadline is not None else time.monotonic() + 60
    parent_fd = _open_dir_chain(manifest_path.parent)
    archive_fd = None
    try:
        archive_info = os.fstat(parent_fd)
        if archive_info.st_uid != os.getuid() or stat.S_IMODE(archive_info.st_mode) != 0o700:
            raise RecoveryError("source-archive-directory-unsafe")
        manifest_raw = _archive_file_read(parent_fd, manifest_path.name, limit=256 * 1024, deadline=deadline)
        manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
    except BaseException:
        os.close(parent_fd)
        raise
    expected_keys = {"schema", "source_commit", "source_set_sha256", "files", "manifest_complete"}
    if set(manifest) != expected_keys or manifest.get("schema") != "private-source-preservation.v1" or \
       manifest.get("manifest_complete") is not True or type(manifest.get("source_commit")) is not str or \
       not re.fullmatch(r"[0-9a-f]{40,64}", manifest["source_commit"]):
        raise RecoveryError("source-archive-manifest-invalid")
    root = source_root.resolve(strict=True)
    inventory, current = _source_inventory(root, sources, manifest["source_commit"], deadline=deadline)
    if manifest.get("files") != inventory or manifest.get("source_set_sha256") != _source_set_sha256(inventory):
        raise RecoveryError("source-archive-source-map-mismatch")
    try:
        actual_files: set[str] = set()
        def walk(directory_fd: int, prefix: str = "") -> None:
            _source_deadline_check(deadline)
            names = os.listdir(directory_fd)
            if len(actual_files) + len(names) > 1024:
                raise RecoveryError("source-archive-entry-cap")
            for name in names:
                _source_deadline_check(deadline)
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                relative = f"{prefix}/{name}" if prefix else name
                if stat.S_ISDIR(info.st_mode):
                    child_fd = _open_archive_child_dir(directory_fd, name)
                    try:
                        walk(child_fd, relative)
                    finally:
                        os.close(child_fd)
                elif stat.S_ISREG(info.st_mode):
                    actual_files.add(relative)
                else:
                    raise RecoveryError("source-archive-special-file")
        walk(parent_fd)
        expected_files = {item["path"] for item in inventory} | {"manifest.json"}
        if actual_files != expected_files:
            raise RecoveryError("source-archive-file-set-mismatch")
        for item in inventory:
            _source_deadline_check(deadline)
            parts = Path(item["path"]).parts
            current_fd = os.dup(parent_fd)
            try:
                for part in parts[:-1]:
                    next_fd = _open_archive_child_dir(current_fd, part)
                    os.close(current_fd)
                    current_fd = next_fd
                raw = _archive_file_read(current_fd, parts[-1], limit=16 * 1024 * 1024, deadline=deadline)
            finally:
                os.close(current_fd)
            if len(raw) != item["byte_count"] or digest(raw) != item["sha256"] or raw != current[item["path"]]:
                raise RecoveryError("source-archive-byte-mismatch:" + item["path"])
        return manifest
    finally:
        os.close(parent_fd)


def _plan49_review_json(raw: bytes) -> dict:
    text = raw.decode("utf-8")
    begin, end = "<!-- PLAN49_REVIEW_JSON_BEGIN -->", "<!-- PLAN49_REVIEW_JSON_END -->"
    if text.count(begin) != 1 or text.count(end) != 1 or text.index(begin) >= text.index(end):
        raise RecoveryError("plan49-review-envelope-markers")
    try:
        value = json.loads(text.split(begin, 1)[1].split(end, 1)[0].strip(), object_pairs_hook=_unique)
    except (ValueError, json.JSONDecodeError) as exc:
        raise RecoveryError("plan49-review-envelope-malformed") from exc
    if not isinstance(value, dict):
        raise RecoveryError("plan49-review-envelope-schema")
    return value


def _plan49_review_role_fields(report: str) -> dict[str, str]:
    if not report.startswith("---\n"):
        raise RecoveryError("plan49-review-role-frontmatter")
    end = report.find("\n---\n", 4)
    if end < 0:
        raise RecoveryError("plan49-review-role-frontmatter")
    frontmatter = report[4:end]
    keys = ("review_role", "review_scope", "source_commit", "source_map_sha256",
            "verdict", "high", "critical", "native_activity")
    fields = {}
    for key in keys:
        rows = re.findall(rf"(?m)^{key}: ([^\n]+)$", frontmatter)
        if len(rows) != 1:
            raise RecoveryError("plan49-review-role-field-invalid")
        fields[key] = rows[0]
    return fields


def _plan49_unique_frontmatter_value(report: str, key: str) -> str:
    if not report.startswith("---\n"):
        raise RecoveryError("plan49-review-role-frontmatter")
    end = report.find("\n---\n", 4)
    if end < 0:
        raise RecoveryError("plan49-review-role-frontmatter")
    frontmatter = report[4:end]
    rows = re.findall(rf"(?m)^{re.escape(key)}: ([^\n]+)$", frontmatter)
    if len(rows) != 1:
        raise RecoveryError("plan49-review-role-field-invalid")
    return rows[0]


def _plan49_verify_test_transcript(transcript_text: str) -> None:
    expected = list(PRIVATE_PLAN49_CONTRACT_ROSTER)
    results: list[tuple[str, str]] = []
    prefix = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?: \([^)]+\))?(?: \.\.\. (.*))?$")
    pending: str | None = None
    for line in transcript_text.splitlines():
        if line.startswith("test_"):
            if pending is not None:
                raise RecoveryError("plan49-review-test-transcript-outcome-missing")
            match = prefix.fullmatch(line)
            if match is None:
                raise RecoveryError("plan49-review-test-transcript-outcome-invalid")
            name, tail = match.groups()
            if len(results) >= len(expected) or name != expected[len(results)]:
                raise RecoveryError("plan49-review-test-transcript-roster-invalid")
            if tail in {"ok", "FAIL", "ERROR"} or (isinstance(tail, str) and tail.startswith("skipped")):
                results.append((name, tail))
            else:
                pending = name
        elif pending is not None:
            result_match = re.fullmatch(r".* \.\.\. (ok|FAIL|ERROR|skipped(?: .*)?)", line.strip())
            status = line.strip() if line.strip() in {"ok", "FAIL", "ERROR"} else \
                (line.strip() if line.strip().startswith("skipped") else
                 (result_match.group(1) if result_match else None))
            if status is not None:
                results.append((pending, status))
                pending = None
            elif line.startswith("Ran ") or line.startswith("FAILED") or line.startswith("ERROR"):
                raise RecoveryError("plan49-review-test-transcript-outcome-missing")
    if pending is not None or [name for name, _ in results] != expected or \
       any(status != "ok" for _, status in results) or \
       not re.search(rf"(?m)^Ran {len(expected)} tests? in [0-9.]+s$", transcript_text) or \
       not transcript_text.rstrip().endswith("OK") or \
       re.search(r"(?m)^(FAILED|ERROR|skipped)\b", transcript_text):
        raise RecoveryError("plan49-review-test-transcript-not-passing")


def _verify_contract_roster(transcript_text: str, expected: tuple[str, ...]) -> None:
    results: list[tuple[str, str]] = []
    prefix = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?: \([^)]+\))?(?: \.\.\. (.*))?$")
    pending: str | None = None
    for line in transcript_text.splitlines():
        if line.startswith("test_"):
            if pending is not None:
                raise RecoveryError("plan50-test-outcome-missing")
            match = prefix.fullmatch(line)
            if match is None:
                raise RecoveryError("plan50-test-outcome-invalid")
            name, tail = match.groups()
            if len(results) >= len(expected) or name != expected[len(results)]:
                raise RecoveryError("plan50-test-roster-invalid")
            if tail in {"ok", "FAIL", "ERROR"} or isinstance(tail, str) and tail.startswith("skipped"):
                results.append((name, tail))
            else:
                pending = name
        elif pending is not None:
            match = re.fullmatch(r".* \.\.\. (ok|FAIL|ERROR|skipped(?: .*)?)", line.strip())
            status = line.strip() if line.strip() in {"ok", "FAIL", "ERROR"} else \
                (line.strip() if line.strip().startswith("skipped") else match.group(1) if match else None)
            if status is not None:
                results.append((pending, status))
                pending = None
            elif line.startswith(("Ran ", "FAILED", "ERROR")):
                raise RecoveryError("plan50-test-outcome-missing")
    if pending is not None or [name for name, _ in results] != list(expected) or \
       any(status != "ok" for _, status in results) or \
       not re.search(rf"(?m)^Ran {len(expected)} tests? in [0-9.]+s$", transcript_text) or \
       not transcript_text.rstrip().endswith("OK") or re.search(r"(?m)^(FAILED|ERROR|skipped)\b", transcript_text):
        raise RecoveryError("plan50-test-transcript-not-passing")


def verify_plan49_reconciliation_review(review_path: Path, *, timeout_seconds: int = 60) -> dict:
    """Authenticate the exact offline-only final review against committed source and reports."""
    expected = PRIVATE_PLAN49_RECONCILIATION_REVIEW
    if _route_artifact_path(review_path, expected) != expected:
        raise RecoveryError("plan49-review-path-invalid")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("plan49-review-timeout-range")
    deadline = time.monotonic() + timeout_seconds
    try:
        raw = _read_rooted_source(ROOT, expected.relative_to(ROOT).as_posix(), limit=256 * 1024,
            deadline=deadline)
    except FileNotFoundError as exc:
        raise RecoveryError("plan49-review-missing") from exc
    except (OSError, ValueError) as exc:
        raise RecoveryError("plan49-review-read-failed") from exc
    envelope = _plan49_review_json(raw)
    required = {"schema", "scope", "status", "source_commit", "source_map", "source_map_sha256",
        "source_archive", "tests", "roles", "native_activity", "acceptance_eligible", "native_hold"}
    if set(envelope) != required or envelope.get("schema") != "genewhip-phase9-plan49-offline-review.v1" or \
       envelope.get("scope") != "offline-reconciliation-only" or envelope.get("status") != "PASS" or \
       envelope.get("native_activity") != "none" or envelope.get("acceptance_eligible") is not False or \
       envelope.get("native_hold") != "preserved":
        raise RecoveryError("plan49-review-envelope-schema")
    source_map = source_digests(deadline=deadline)
    source_rows = [{"path": path, "sha256": sha} for path, sha in sorted(source_map.items())]
    source_sha = digest(json.dumps(source_rows, sort_keys=True, separators=(",", ":")).encode())
    commit = _source_commit(ROOT, deadline=deadline)
    if envelope.get("source_commit") != commit or envelope.get("source_map") != source_rows or \
       envelope.get("source_map_sha256") != source_sha:
        raise RecoveryError("plan49-review-source-binding")
    archive = envelope.get("source_archive")
    archive_path = archive.get("path") if isinstance(archive, dict) else None
    if not isinstance(archive, dict) or set(archive) != {"path", "sha256"} or \
       not isinstance(archive_path, str) or not re.fullmatch(
           r"build/phase9-source-archive/[a-f0-9]{64}/manifest\.json", archive_path) or \
       not re.fullmatch(r"[a-f0-9]{64}", str(archive.get("sha256"))):
        raise RecoveryError("plan49-review-archive-binding")
    if digest(_read_rooted_source(ROOT, archive_path, limit=256 * 1024, deadline=deadline)) != archive["sha256"]:
        raise RecoveryError("plan49-review-archive-digest")
    manifest = verify_private_source_archive(ROOT / archive_path, deadline=deadline)
    if manifest.get("source_commit") != commit or \
       [{"path": item["path"], "sha256": item["sha256"]} for item in manifest["files"]] != source_rows:
        raise RecoveryError("plan49-review-archive-source-binding")
    tests = envelope.get("tests")
    if not isinstance(tests, dict) or set(tests) != {"selector", "status", "roster", "transcript_path",
            "transcript_sha256", "skips", "native_calls"} or \
       tests.get("selector") != "successor-reboot-reconciliation-contract" or tests.get("status") != "PASS" or \
       tests.get("skips") != 0 or tests.get("native_calls") != 0 or \
       tests.get("transcript_path") != "build/phase9-private-09-49/reviews/contract-transcript.txt" or \
       tests.get("roster") != list(PRIVATE_PLAN49_CONTRACT_ROSTER) or \
       not re.fullmatch(r"[a-f0-9]{64}", str(tests.get("transcript_sha256"))):
        raise RecoveryError("plan49-review-test-binding")
    try:
        transcript, transcript_info = _read_rooted_source(ROOT, tests["transcript_path"], limit=512 * 1024,
            deadline=deadline, with_stat=True)
    except FileNotFoundError as exc:
        raise RecoveryError("plan49-review-test-transcript-missing") from exc
    except (OSError, ValueError) as exc:
        raise RecoveryError("plan49-review-test-transcript-unreadable") from exc
    if not stat.S_ISREG(transcript_info.st_mode) or transcript_info.st_uid != os.getuid() or \
       stat.S_IMODE(transcript_info.st_mode) != 0o600 or transcript_info.st_nlink != 1 or \
       digest(transcript) != tests["transcript_sha256"]:
        raise RecoveryError("plan49-review-test-transcript-invalid")
    transcript_text = transcript.decode("utf-8", errors="strict")
    _plan49_verify_test_transcript(transcript_text)
    roles = envelope.get("roles")
    verdicts = {"code": "PASS", "security": "SECURED", "coverage": "PASS"}
    if not isinstance(roles, dict) or set(roles) != set(verdicts):
        raise RecoveryError("plan49-review-roles")
    report_digests = {}
    for role, verdict in verdicts.items():
        item = roles[role]
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "verdict"} or \
           item.get("path") != PRIVATE_PLAN49_REVIEW_REPORTS[role].relative_to(ROOT).as_posix() or \
           item.get("verdict") != verdict or not re.fullmatch(r"[a-f0-9]{64}", str(item.get("sha256"))):
            raise RecoveryError("plan49-review-role-binding")
        try:
            report_raw, info = _read_rooted_source(ROOT, item["path"], limit=256 * 1024,
                deadline=deadline, with_stat=True)
        except FileNotFoundError as exc:
            raise RecoveryError("plan49-review-role-report-missing") from exc
        except (OSError, ValueError) as exc:
            raise RecoveryError("plan49-review-role-report-unreadable") from exc
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
           stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or digest(report_raw) != item["sha256"]:
            raise RecoveryError("plan49-review-role-report-invalid")
        try:
            report_text = report_raw.decode("utf-8")
            actual_verdict = authoritative_review_verdict(report_text)
        except (UnicodeError, RecoveryError) as exc:
            raise RecoveryError("plan49-review-role-report-verdict") from exc
        role_fields = _plan49_review_role_fields(report_text)
        expected_scope = {"code": "plan49-offline-reconciliation-code",
            "security": "plan49-offline-reconciliation-asvs-l1",
            "coverage": "plan49-offline-reconciliation-coverage"}[role]
        body = report_text.split("\n---\n", 1)[1]
        if role_fields.get("review_role") != role or role_fields.get("review_scope") != expected_scope or \
           role_fields.get("source_commit") != commit or role_fields.get("source_map_sha256") != source_sha or \
           role_fields.get("high") != "0" or role_fields.get("critical") != "0" or \
           role_fields.get("native_activity") != "none" or \
           len(body) < 700 or not all(section in body for section in
                ("## Findings", "## Evidence", "## Review boundaries")) or \
           not all(term in body.lower() for term in ("boot", "ledger", "release", "hold", "receipt")):
            raise RecoveryError("plan49-review-role-report-insubstantial")
        if role == "security":
            if actual_verdict != "PASS" or role_fields.get("verdict") != "PASS" or \
               _plan49_unique_frontmatter_value(report_text, "security_verdict") != "SECURED" or \
               _plan49_unique_frontmatter_value(report_text, "asvs_level") != "L1":
                raise RecoveryError("plan49-review-security-report-verdict")
        elif actual_verdict != verdict or role_fields.get("verdict") != verdict:
            raise RecoveryError("plan49-review-role-report-verdict")
        if role == "coverage" and any(name not in body for name in PRIVATE_PLAN49_CONTRACT_ROSTER):
            raise RecoveryError("plan49-review-coverage-roster-incomplete")
        report_digests[role] = item["sha256"]
    return {"status": "verified", "scope": "offline-reconciliation-only", "source_commit": commit,
        "source_map_sha256": source_sha, "archive_sha256": archive["sha256"],
        "test_transcript_sha256": tests["transcript_sha256"], "role_report_sha256": report_digests,
        "review_sha256": digest(raw), "acceptance_eligible": False, "native_hold": "preserved"}


def verify_plan50_reconciliation_review(review_path: Path, *, timeout_seconds: int = 60,
        allow_captured: bool = False, verify_saved_stage: bool = True,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE,
        deadline: float | None = None) -> dict:
    """Verify independent final-source reviews for the capture-only 09-50 profile."""
    if _reconciliation_profile_artifact_path(review_path, profile.review, profile) != profile.review:
        raise RecoveryError("reconciliation-review-path-invalid")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("plan50-review-timeout-range")
    local_deadline = time.monotonic() + timeout_seconds
    deadline = min(local_deadline, deadline) if deadline is not None else local_deadline
    try:
        raw, info = _read_rooted_source(ROOT, profile.review.relative_to(ROOT).as_posix(),
            limit=256 * 1024, deadline=deadline, with_stat=True)
    except (OSError, ValueError) as exc:
        raise RecoveryError("reconciliation-review-missing-or-unreadable") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise RecoveryError("reconciliation-review-file-unsafe")
    text = raw.decode("utf-8", errors="strict")
    marker = profile.profile[3:]
    begin, end = f"<!-- PLAN{marker}_REVIEW_JSON_BEGIN -->", f"<!-- PLAN{marker}_REVIEW_JSON_END -->"
    if text.count(begin) != 1 or text.count(end) != 1 or text.index(begin) >= text.index(end):
        raise RecoveryError("reconciliation-review-envelope-markers")
    try:
        envelope = json.loads(text.split(begin, 1)[1].split(end, 1)[0].strip(), object_pairs_hook=_unique)
    except (ValueError, json.JSONDecodeError) as exc:
        raise RecoveryError("reconciliation-review-envelope-malformed") from exc
    fields = {"schema", "profile", "scope", "status", "source_commit", "source_map",
        "source_map_sha256", "source_archive", "tests", "roles", "eligibility_sha256",
        "native_activity", "acceptance_eligible", "native_hold"}
    if not isinstance(envelope, dict) or set(envelope) != fields or \
       envelope.get("schema") != f"{profile.schema_prefix}-offline-review.v1" or \
       envelope.get("profile") != profile.profile or envelope.get("scope") != "capture-and-reconciliation-only" or \
       envelope.get("status") != "PASS" or envelope.get("native_activity") != "none" or \
       envelope.get("acceptance_eligible") is not False or envelope.get("native_hold") != "preserved" or \
       not re.fullmatch(r"[a-f0-9]{64}", str(envelope.get("eligibility_sha256"))):
        raise RecoveryError("reconciliation-review-envelope-schema")
    allowed = [profile.review, profile.readiness, profile.review_dir]
    if allow_captured:
        allowed.extend((profile.boot_evidence, profile.review_dir / "capture-claim.json",
            profile.review_dir / "capture-error.json", profile.reconciliation, profile.failure_receipt))
    eligibility = verify_plan52_reconciliation_eligibility(stage="readiness",
        allow_outputs=tuple(allowed), profile=profile, route=profile.route,
        deadline=deadline) if profile.profile in {"09-52", "09-55"} else \
        verify_plan50_reconciliation_eligibility(allow_outputs=tuple(allowed))
    if verify_saved_stage and profile.profile in {"09-52", "09-55"} and allow_captured and os.path.lexists(profile.reconciliation):
        verify_plan52_reconciliation_eligibility(stage="saved", allow_outputs=tuple(allowed),
            profile=profile, route=profile.route, deadline=deadline)
    if eligibility["eligibility_sha256"] != envelope["eligibility_sha256"]:
        raise RecoveryError("reconciliation-review-eligibility-binding")
    source_map = source_digests(deadline=deadline)
    source_rows = [{"path": path, "sha256": sha} for path, sha in sorted(source_map.items())]
    source_sha = digest(json.dumps(source_rows, sort_keys=True, separators=(",", ":")).encode())
    commit = _source_commit(ROOT, deadline=deadline)
    if envelope.get("source_commit") != commit or envelope.get("source_map") != source_rows or \
       envelope.get("source_map_sha256") != source_sha:
        raise RecoveryError("reconciliation-review-source-binding")
    for row in source_rows:
        current = _read_rooted_source(ROOT, row["path"], limit=16 * 1024 * 1024, deadline=deadline)
        if _committed_source_bytes(ROOT, commit, row["path"], current, deadline=deadline) != current:
            raise RecoveryError("reconciliation-review-source-not-committed")
    archive = envelope.get("source_archive")
    archive_path = archive.get("path") if isinstance(archive, dict) else None
    if not isinstance(archive, dict) or set(archive) != {"path", "sha256"} or \
       not isinstance(archive_path, str) or not re.fullmatch(
           r"build/phase9-source-archive/[a-f0-9]{64}/manifest\.json", archive_path) or \
       not re.fullmatch(r"[a-f0-9]{64}", str(archive.get("sha256"))):
        raise RecoveryError("reconciliation-review-archive-binding")
    archive_raw = _read_rooted_source(ROOT, archive_path, limit=256 * 1024, deadline=deadline)
    if digest(archive_raw) != archive["sha256"]:
        raise RecoveryError("reconciliation-review-archive-digest")
    manifest = verify_private_source_archive(ROOT / archive_path, deadline=deadline)
    if manifest.get("source_commit") != commit or [
            {"path": row["path"], "sha256": row["sha256"]} for row in manifest["files"]] != source_rows:
        raise RecoveryError("reconciliation-review-archive-source-binding")
    tests = envelope.get("tests")
    expected_transcript = profile.review_dir.relative_to(ROOT).as_posix() + "/contract-transcript.txt"
    if not isinstance(tests, dict) or set(tests) != {"selector", "status", "roster", "transcript_path",
            "transcript_sha256", "skips", "native_calls"} or \
       tests.get("selector") != ("post-restart-reconciliation-contract" if profile.profile == "09-52" else \
            "fresh-reboot-cleanup-contract" if profile.profile == "09-55" else \
            "fresh-reboot-reconciliation-contract") or tests.get("status") != "PASS" or \
       tests.get("roster") != list(profile.contract_roster) or tests.get("transcript_path") != expected_transcript or \
       tests.get("skips") != 0 or tests.get("native_calls") != 0 or \
       not re.fullmatch(r"[a-f0-9]{64}", str(tests.get("transcript_sha256"))):
        raise RecoveryError("reconciliation-review-test-binding")
    transcript, transcript_info = _read_rooted_source(ROOT, expected_transcript, limit=512 * 1024,
        deadline=deadline, with_stat=True)
    if not stat.S_ISREG(transcript_info.st_mode) or transcript_info.st_uid != os.getuid() or \
       stat.S_IMODE(transcript_info.st_mode) != 0o600 or transcript_info.st_nlink != 1 or \
       digest(transcript) != tests["transcript_sha256"]:
        raise RecoveryError("reconciliation-review-test-transcript-invalid")
    transcript_text = transcript.decode("utf-8", errors="strict")
    _verify_contract_roster(transcript_text, profile.contract_roster)
    roles = envelope.get("roles")
    verdicts = {"code": "PASS", "security": "SECURED", "coverage": "PASS"}
    if not isinstance(roles, dict) or set(roles) != set(verdicts):
        raise RecoveryError("reconciliation-review-roles-invalid")
    role_digests = {}
    for role, verdict in verdicts.items():
        item = roles[role]
        report_path = f"{profile.review_dir.relative_to(ROOT).as_posix()}/{role}-review.md"
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "verdict"} or \
           item.get("path") != report_path or item.get("verdict") != verdict or \
           not re.fullmatch(r"[a-f0-9]{64}", str(item.get("sha256"))):
            raise RecoveryError("reconciliation-review-role-binding")
        report, report_info = _read_rooted_source(ROOT, report_path, limit=256 * 1024,
            deadline=deadline, with_stat=True)
        if not stat.S_ISREG(report_info.st_mode) or report_info.st_uid != os.getuid() or \
           stat.S_IMODE(report_info.st_mode) != 0o600 or report_info.st_nlink != 1 or digest(report) != item["sha256"]:
            raise RecoveryError("reconciliation-review-role-file-invalid")
        report_text = report.decode("utf-8", errors="strict")
        role_fields = _plan49_review_role_fields(report_text)
        actual = authoritative_review_verdict(report_text)
        scope = {"code": f"plan{profile.profile[3:]}-offline-reconciliation-code",
            "security": f"plan{profile.profile[3:]}-offline-reconciliation-asvs-l1",
            "coverage": f"plan{profile.profile[3:]}-offline-reconciliation-coverage"}[role]
        body = report_text.split("\n---\n", 1)[1]
        if role_fields.get("review_role") != role or role_fields.get("review_scope") != scope or \
           role_fields.get("source_commit") != commit or role_fields.get("source_map_sha256") != source_sha or \
           role_fields.get("native_activity") != "none" or role_fields.get("high") != "0" or \
           role_fields.get("critical") != "0" or actual != ("PASS" if role == "security" else verdict):
            raise RecoveryError("reconciliation-review-role-verdict")
        if role == "security" and (_plan49_unique_frontmatter_value(report_text, "security_verdict") != "SECURED" or \
                _plan49_unique_frontmatter_value(report_text, "asvs_level") != "L1"):
            raise RecoveryError("reconciliation-review-security-level")
        if role == "coverage" and any(name not in body for name in profile.contract_roster):
            raise RecoveryError("reconciliation-review-coverage-roster")
        role_digests[role] = item["sha256"]
    return {"status": "verified", "profile": profile.profile, "scope": "capture-and-reconciliation-only",
        "source_commit": commit, "source_map_sha256": source_sha, "archive_sha256": archive["sha256"],
        "test_transcript_sha256": tests["transcript_sha256"], "role_report_sha256": role_digests,
        "eligibility_sha256": eligibility["eligibility_sha256"], "review_sha256": digest(raw),
        "acceptance_eligible": False, "native_hold": "preserved"}


def verify_plan52_reconciliation_review(review_path: Path, *, timeout_seconds: int = 60,
        allow_captured: bool = False, verify_saved_stage: bool = True,
        profile: ReconciliationProfile | None = None, deadline: float | None = None) -> dict:
    profile = profile or PLAN52_RECONCILIATION_PROFILE
    return verify_plan50_reconciliation_review(review_path, timeout_seconds=timeout_seconds,
        allow_captured=allow_captured, verify_saved_stage=verify_saved_stage, profile=profile,
        deadline=deadline)


def verify_plan50_reconciliation_readiness(readiness_path: Path, *, timeout_seconds: int = 60,
        allow_captured: bool = False, verify_saved_stage: bool = True,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE,
        deadline: float | None = None) -> dict:
    if _reconciliation_profile_artifact_path(readiness_path, profile.readiness, profile) != profile.readiness:
        raise RecoveryError("reconciliation-readiness-path-invalid")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("plan50-readiness-timeout-range")
    local_deadline = time.monotonic() + timeout_seconds
    deadline = min(local_deadline, deadline) if deadline is not None else local_deadline
    review = verify_plan50_reconciliation_review(profile.review,
        timeout_seconds=timeout_seconds, allow_captured=allow_captured,
        verify_saved_stage=verify_saved_stage, profile=profile, deadline=deadline)
    raw, info = _read_rooted_source(ROOT, profile.readiness.relative_to(ROOT).as_posix(),
        limit=128 * 1024, deadline=deadline, with_stat=True)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
       stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
        raise RecoveryError("reconciliation-readiness-file-unsafe")
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
    except (ValueError, json.JSONDecodeError) as exc:
        raise RecoveryError("reconciliation-readiness-malformed") from exc
    required = {"schema", "profile", "status", "scope", "review_sha256", "eligibility_sha256",
        "source_commit", "source_map_sha256", "capture_claim_path", "capture_output_path",
        "unused_capture_claim", "unused_capture_output", "native_activity", "acceptance_eligible", "native_hold"}
    if not isinstance(value, dict) or set(value) != required or \
       value.get("schema") != f"{profile.schema_prefix}-capture-readiness.v1" or \
       value.get("profile") != profile.profile or value.get("status") != "ready" or \
       value.get("scope") != "one-boot-observation-and-conditional-file-reconciliation" or \
       value.get("review_sha256") != review["review_sha256"] or \
       value.get("eligibility_sha256") != review["eligibility_sha256"] or \
       value.get("source_commit") != review["source_commit"] or \
       value.get("source_map_sha256") != review["source_map_sha256"] or \
       value.get("capture_claim_path") != (profile.review_dir / "capture-claim.json").relative_to(ROOT).as_posix() or \
       value.get("capture_output_path") != profile.boot_evidence.relative_to(ROOT).as_posix() or \
       value.get("unused_capture_claim") is not True or value.get("unused_capture_output") is not True or \
       value.get("native_activity") != "none" or value.get("acceptance_eligible") is not False or \
       value.get("native_hold") != "preserved":
        raise RecoveryError("reconciliation-readiness-binding-invalid")
    claim = ROOT / value["capture_claim_path"]
    claim_exists, output_exists = os.path.lexists(claim), os.path.lexists(profile.boot_evidence)
    if not allow_captured and (claim_exists or output_exists):
        raise RecoveryError("reconciliation-capture-already-consumed")
    if allow_captured:
        if not claim_exists:
            raise RecoveryError("reconciliation-capture-proof-missing")
        claim_eligibility = review["eligibility_sha256"]
        if profile.profile in {"09-52", "09-55"}:
            claim_eligibility = verify_plan52_reconciliation_eligibility(stage="capture", allow_outputs=(
                profile.review, profile.readiness, profile.review_dir, profile.boot_evidence, claim,
                profile.reconciliation, profile.failure_receipt, profile.review_dir / "capture-error.json",
                profile.review_dir / "contract-transcript.txt", profile.review_dir / "code-review.md",
                profile.review_dir / "security-review.md", profile.review_dir / "coverage-review.md"),
                profile=profile, route=profile.route,
                claimed_capture=profile.profile == "09-55", deadline=deadline)["eligibility_sha256"]
        claim_value = json.loads(_read_rooted_source(ROOT, value["capture_claim_path"], limit=32 * 1024,
            deadline=deadline), object_pairs_hook=_unique)
        if not isinstance(claim_value, dict) or claim_value.get("schema") != \
                f"{profile.schema_prefix}-capture-claim.v1" or claim_value.get("profile") != profile.profile or \
                claim_value.get("readiness_sha256") != digest(raw) or claim_value.get("review_sha256") != review["review_sha256"] or \
                claim_value.get("eligibility_sha256") != claim_eligibility or \
                claim_value.get("state") != "consumed-before-first-command" or \
                claim_value.get("output_path") != profile.boot_evidence.relative_to(ROOT).as_posix():
            raise RecoveryError("reconciliation-capture-claim-invalid")
        if output_exists:
            _read_rooted_source(ROOT, profile.boot_evidence.relative_to(ROOT).as_posix(),
                limit=256 * 1024, deadline=deadline)
    return {"status": "verified", "profile": profile.profile, "scope": value["scope"],
        "review_sha256": review["review_sha256"], "eligibility_sha256": review["eligibility_sha256"],
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "readiness_sha256": digest(raw),
        "capture_claim_consumed": claim_exists, "capture_output_present": output_exists,
        "acceptance_eligible": False, "native_hold": "preserved"}


def write_plan50_reconciliation_readiness(readiness_path: Path,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    if _reconciliation_profile_artifact_path(readiness_path, profile.readiness, profile) != profile.readiness or \
       os.path.lexists(profile.readiness):
        raise RecoveryError("reconciliation-readiness-output-invalid-or-exists")
    review = verify_plan50_reconciliation_review(profile.review, profile=profile)
    eligibility = verify_plan52_reconciliation_eligibility(stage="readiness", allow_outputs=(profile.review,
        profile.review_dir, profile.review_dir / "contract-transcript.txt", profile.readiness), profile=profile,
        route=profile.route) if profile.profile in {"09-52", "09-55"} else \
        verify_plan50_reconciliation_eligibility(allow_outputs=(profile.review, profile.review_dir))
    if review["eligibility_sha256"] != eligibility["eligibility_sha256"]:
        raise RecoveryError("reconciliation-readiness-eligibility-drift")
    value = {"schema": f"{profile.schema_prefix}-capture-readiness.v1", "profile": profile.profile,
        "status": "ready", "scope": "one-boot-observation-and-conditional-file-reconciliation",
        "review_sha256": review["review_sha256"], "eligibility_sha256": eligibility["eligibility_sha256"],
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "capture_claim_path": (profile.review_dir / "capture-claim.json").relative_to(ROOT).as_posix(),
        "capture_output_path": profile.boot_evidence.relative_to(ROOT).as_posix(),
        "unused_capture_claim": True, "unused_capture_output": True, "native_activity": "none",
        "acceptance_eligible": False, "native_hold": "preserved"}
    write_bytes_exclusive(profile.readiness,
        json.dumps(value, sort_keys=True, indent=2).encode() + b"\n")
    return verify_plan50_reconciliation_readiness(profile.readiness, profile=profile)


def verify_plan52_reconciliation_readiness(readiness_path: Path, *, timeout_seconds: int = 60,
        allow_captured: bool = False, verify_saved_stage: bool = True,
        profile: ReconciliationProfile | None = None, deadline: float | None = None) -> dict:
    profile = profile or PLAN52_RECONCILIATION_PROFILE
    return verify_plan50_reconciliation_readiness(readiness_path, timeout_seconds=timeout_seconds,
        allow_captured=allow_captured, verify_saved_stage=verify_saved_stage, profile=profile,
        deadline=deadline)


def write_plan52_reconciliation_readiness(readiness_path: Path) -> dict:
    return write_plan50_reconciliation_readiness(readiness_path, profile=PLAN52_RECONCILIATION_PROFILE)


def require_private_capture_dispatch_clearance(remedy_path: Path | None = None) -> None:
    """Fail closed for this plan: an offline remedy can never authorize native dispatch."""
    path = remedy_path or PHASE / "09-28-REMEDY.json"
    try:
        record = json.loads(read_source(path, limit=256 * 1024), object_pairs_hook=_unique)
    except (OSError, ValueError, RecoveryError, json.JSONDecodeError) as exc:
        raise RecoveryError("capture-dispatch-held:remedy-missing-or-invalid") from exc
    if record.get("schema") != "phase9-capture-remedy.v1" or \
       record.get("native_dispatch") != "hold" or record.get("acceptance_eligible") is not False or \
       record.get("status") not in {"offline-remedy-blocked", "offline-remedy-reviewed"}:
        raise RecoveryError("capture-dispatch-held:offline-remedy-cannot-authorize-native-work")
    raise RecoveryError("capture-dispatch-held:offline-remedy-cannot-authorize-native-work")


def verify_dispatch_clearance(path: Path, timeout_seconds: int = 60) -> dict:
    """File-only validation of separately reviewed conditional successor evidence."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("dispatch-clearance-timeout-range")
    deadline = time.monotonic() + timeout_seconds
    rooted = Path(path) if Path(path).is_absolute() else ROOT / Path(path)
    try:
        relative = rooted.relative_to(ROOT).as_posix()
    except ValueError as exc:
        raise RecoveryError("dispatch-clearance-path-outside-project") from exc
    raw = _read_rooted_source(ROOT, relative, limit=256 * 1024, deadline=deadline)
    record = json.loads(raw, object_pairs_hook=_unique)
    keys = {"schema", "source_map", "source_commit", "source_archive", "controller", "build_manifest",
            "transcript", "code_review", "security_review", "coverage_review", "d21_policy", "d22_authority",
            "config_policy", "status", "acceptance_eligible", "runtime"}
    if not isinstance(record, dict) or set(record) != keys or \
       record.get("schema") != "phase9-private-dispatch-clearance.v1" or \
       record.get("status") != "conditional-launch-only" or record.get("acceptance_eligible") is not False:
        raise RecoveryError("dispatch-clearance-schema-or-status")
    if not isinstance(record.get("source_commit"), str) or \
       not re.fullmatch(r"[0-9a-f]{40,64}", record["source_commit"]):
        raise RecoveryError("dispatch-clearance-source-commit")
    if record.get("runtime") != {"permission": "not-observed", "child": "not-observed",
            "window": "not-observed", "session": "not-observed", "native_activity": "not-observed"}:
        raise RecoveryError("dispatch-clearance-runtime-must-be-unobserved")
    evidence_fields = {"source_archive", "controller", "build_manifest", "transcript", "code_review",
                       "security_review", "coverage_review", "d21_policy", "d22_authority", "config_policy"}
    evidence_bytes = {}
    for field in evidence_fields:
        value = record.get(field)
        if not isinstance(value, dict) or set(value) != {"path", "sha256"} or \
           not isinstance(value["path"], str) or not re.fullmatch(r"[0-9a-f]{64}", str(value["sha256"])):
            raise RecoveryError("dispatch-clearance-evidence-binding:" + field)
        evidence_path = Path(value["path"])
        if evidence_path.is_absolute() or ".." in evidence_path.parts:
            raise RecoveryError("dispatch-clearance-evidence-path:" + field)
        evidence_raw = _read_rooted_source(ROOT, evidence_path.as_posix(), limit=32 * 1024 * 1024,
                                           deadline=deadline)
        if digest(evidence_raw) != value["sha256"]:
            raise RecoveryError("dispatch-clearance-evidence-drift:" + field)
        evidence_bytes[field] = evidence_raw
    source_map = record.get("source_map")
    if not isinstance(source_map, list) or not source_map or len(source_map) > 64:
        raise RecoveryError("dispatch-clearance-source-map-shape")
    seen_paths = set()
    for entry in source_map:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256"} or \
           not isinstance(entry["path"], str) or entry["path"] in seen_paths or \
           not re.fullmatch(r"[0-9a-f]{64}", str(entry["sha256"])):
            raise RecoveryError("dispatch-clearance-source-map-entry")
        source_path = Path(entry["path"])
        if source_path.is_absolute() or ".." in source_path.parts:
            raise RecoveryError("dispatch-clearance-source-map-path")
        seen_paths.add(entry["path"])
        source_raw = _read_rooted_source(ROOT, source_path.as_posix(), limit=16 * 1024 * 1024,
                                         deadline=deadline)
        if digest(source_raw) != entry["sha256"]:
            raise RecoveryError("dispatch-clearance-source-map-drift")
    archive_record = verify_private_source_archive(ROOT / record["source_archive"]["path"],
        source_root=ROOT, sources=SOURCES, deadline=deadline)
    archive_map = [{"path": item["path"], "sha256": item["sha256"]} for item in archive_record["files"]]
    if archive_record["source_commit"] != record["source_commit"] or archive_map != source_map:
        raise RecoveryError("dispatch-clearance-source-archive-join")
    build_manifest = json.loads(evidence_bytes["build_manifest"], object_pairs_hook=_unique)
    source_map_dict = {item["path"]: item["sha256"] for item in source_map}
    if not isinstance(build_manifest, dict) or build_manifest.get("source_before_sha256") != source_map_dict or \
       build_manifest.get("source_after_sha256") != source_map_dict or \
       build_manifest.get("binary_sha256") != record["controller"]["sha256"]:
        raise RecoveryError("dispatch-clearance-build-source-or-binary-join")
    transcript = evidence_bytes["transcript"]
    if b"Ran " not in transcript or b"OK" not in transcript or b"FAILED" in transcript or b"ERROR" in transcript:
        raise RecoveryError("dispatch-clearance-transcript-not-passing")
    archive_manifest_sha = record["source_archive"]["sha256"]
    source_set_id = archive_record["source_set_sha256"]
    review_identity = {
        "source_commit": record["source_commit"],
        "source_set_id": source_set_id,
        "archive_manifest_sha256": archive_manifest_sha,
        "controller_sha256": record["controller"]["sha256"],
        "controller_build_manifest_sha256": record["build_manifest"]["sha256"],
        "contract_transcript_sha256": record["transcript"]["sha256"],
    }
    for field in ("code_review", "security_review", "coverage_review"):
        review = evidence_bytes[field].decode("utf-8")
        if authoritative_review_verdict(review) != "PASS":
            raise RecoveryError("dispatch-clearance-review-not-passing:" + field)
        try:
            if review_source_digests(review) != source_map_dict or any(
                    _frontmatter_value(review, key) != value for key, value in review_identity.items()):
                raise RecoveryError("dispatch-clearance-review-binding:" + field)
        except RecoveryError as exc:
            if str(exc).startswith("dispatch-clearance-review-binding:"):
                raise
            raise RecoveryError("dispatch-clearance-review-binding:" + field) from exc
    for field, expected in (("d21_policy", POLICY), ("d22_authority", PRIVATE_ROUTE_POLICY)):
        actual = json.loads(_read_rooted_source(ROOT, record[field]["path"], limit=256 * 1024,
                                               deadline=deadline), object_pairs_hook=_unique)
        if actual != expected:
            raise RecoveryError("dispatch-clearance-policy-join:" + field)
    expected_config = child_consumer().private_config_bytes(PRIVATE_INSTALL_ROOT / "batch-config-policy")
    if evidence_bytes["config_policy"] != expected_config:
        raise RecoveryError("dispatch-clearance-config-policy-content")
    if time.monotonic() >= deadline:
        raise RecoveryError("dispatch-clearance-deadline")
    return {"schema": record["schema"], "status": record["status"],
            "acceptance_eligible": False, "source_commit": record["source_commit"],
            "source_map": record["source_map"]}


def prepare_successor_readiness(timeout_seconds: int = 60,
                               route: PrivateRouteContext | None = None) -> dict:
    """Prepare only source-conditional successor readiness; never query runtime state."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("successor-readiness-timeout-range")
    route = private_route_context(route)
    deadline = time.monotonic() + timeout_seconds
    clearance = verify_dispatch_clearance(route.clearance_path, timeout_seconds)
    clearance_raw = _read_rooted_source(ROOT,
        route.clearance_path.relative_to(ROOT).as_posix(), limit=256 * 1024,
        deadline=deadline)
    source = source_digests()
    value = _successor_readiness_value(clearance_raw, clearance, source)
    _deadline_write(route.readiness_path, value, deadline, "successor-readiness-deadline", replace=True)
    return value


def _successor_readiness_value(clearance_raw: bytes, clearance: dict, source: dict) -> dict:
    record = json.loads(clearance_raw, object_pairs_hook=_unique)
    return {"schema": "phase9-private-dispatch-readiness.v1",
        "status": "conditional-launch-only", "source_commit": clearance["source_commit"],
        "clearance_sha256": digest(clearance_raw), "source_sha256": source,
        "source_map_sha256": digest(json.dumps(source, sort_keys=True, separators=(",", ":")).encode()),
        "controller_sha256": record["controller"]["sha256"],
        "build_manifest_sha256": record["build_manifest"]["sha256"],
        "transcript_sha256": record["transcript"]["sha256"],
        "code_review_sha256": record["code_review"]["sha256"],
        "security_review_sha256": record["security_review"]["sha256"],
        "coverage_review_sha256": record["coverage_review"]["sha256"],
        "d21_policy_sha256": record["d21_policy"]["sha256"],
        "d22_authority_sha256": record["d22_authority"]["sha256"],
        "config_policy_sha256": record["config_policy"]["sha256"],
        "acceptance_eligible": False, "native_activity": "none", "permissions": "not-queried",
        "owned_child": "not-launched", "window": "not-observed", "focus": "unknown",
        "runtime": {"dispatch": "not-observed", "child": "not-observed", "window": "not-observed"}}


def verify_successor_readiness(path: Path | None = None,
                               clearance_path: Path | None = None) -> dict:
    """Recompute successor clearance and source joins without native observations."""
    path = Path(path) if path is not None else PRIVATE_SUCCESSOR_READINESS
    clearance_path = Path(clearance_path) if clearance_path is not None else PRIVATE_DISPATCH_CLEARANCE
    record = checked_json(path)
    clearance = verify_dispatch_clearance(clearance_path)
    clearance_raw = read_source(clearance_path, limit=256 * 1024)
    expected = _successor_readiness_value(clearance_raw, clearance, source_digests())
    if record != expected:
        raise RecoveryError("successor-readiness-stale-or-overclaimed")
    return record


def private_controller_admission_request(route: PrivateRouteContext, deadline: float) -> tuple[dict, dict, bytes, bytes]:
    source = source_digests()
    clearance_raw = _read_rooted_source(ROOT, private_route_relative_path(route.clearance_path),
        limit=256 * 1024, deadline=deadline)
    readiness_raw = _read_rooted_source(ROOT, private_route_relative_path(route.readiness_path),
        limit=256 * 1024, deadline=deadline)
    install_record = checked_json(route.install_root / "install-record.json")
    install = validate_private_install(install_record, root=route.install_root,
                                       allow_synthetic=route.synthetic)
    config_raw = child_consumer().private_config_bytes(route.install_root / "batch-config-policy")
    project_root = route.install_root.parents[1]
    module_path = project_root / "build/phase9-regression/genewhip_libretro.dylib"
    fixture_path = project_root / "fixtures/independent-game-v2/game.bin"
    batch_id = uuid.uuid4().hex
    batch_root = ROOT / "build/phase9-private-controller-admission" / batch_id
    request = private_route_request_from_values(route, batch_id=batch_id,
        batch_root=batch_root, reservation_token=uuid.uuid4().hex,
        reservation_sha=digest(b"non-reserving-controller-admission"), config_raw=config_raw,
        install=install, install_record=install_record,
        app_sha=digest(read_source(Path(install["app_executable"]), limit=2 * 1024 * 1024 * 1024,
                                  deadline=deadline)),
        module_sha=digest(read_source(module_path, limit=2 * 1024 * 1024 * 1024, deadline=deadline)),
        fixture_sha=digest(read_source(fixture_path, limit=2 * 1024 * 1024 * 1024, deadline=deadline)),
        source=source)
    return request, source, clearance_raw, readiness_raw


def verify_private_controller_admission(timeout_seconds: int = 60,
        route: PrivateRouteContext | None = None) -> dict:
    """Run the exact source-bound compiled file-only parser on a private temporary request."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("controller-admission-timeout-range")
    route = private_route_context(route)
    deadline = time.monotonic() + timeout_seconds
    readiness = verify_private_route_readiness(route)
    controller_sha, manifest_sha = private_route_controller_identity(readiness)
    artifact = resolve_private_controller_binary(controller_sha, manifest_sha)
    request, source_before, clearance_raw, readiness_raw = private_controller_admission_request(route, deadline)
    build_root = ROOT / "build"
    build_info = build_root.lstat()
    if not stat.S_ISDIR(build_info.st_mode) or build_info.st_uid != os.getuid():
        raise RecoveryError("controller-admission-build-root-unsafe")
    if os.environ.get("GENEWHIP_PROCESS_CONTEXT") != "host-cleanup-v1":
        raise RecoveryError("host-process-context-required")
    recorder = _private_controller_process_modules()
    recorder.process_boundary().require_host_process_context()
    receipt_root = ROOT / "build/phase9-private-route-process-receipts"
    if not receipt_root.exists():
        receipt_root.mkdir(mode=0o700)
    receipt_info = receipt_root.lstat()
    if not stat.S_ISDIR(receipt_info.st_mode) or receipt_info.st_uid != os.getuid() or \
       stat.S_IMODE(receipt_info.st_mode) != 0o700:
        raise RecoveryError("controller-admission-recorder-root-unsafe")
    with tempfile.TemporaryDirectory(prefix="gw09-controller-admission-", dir=build_root) as temp:
        temp_root = Path(temp)
        os.chmod(temp_root, 0o700)
        request_path = temp_root / "request.json"
        request_raw = (json.dumps(request, sort_keys=True, separators=(",", ":")) + "\n").encode()
        write_bytes_exclusive(request_path, request_raw)
        request_info = request_path.lstat()
        if not stat.S_ISREG(request_info.st_mode) or request_info.st_uid != os.getuid() or \
           stat.S_IMODE(request_info.st_mode) != 0o600 or request_info.st_nlink != 1 or \
           request_info.st_mode & 0o111:
            raise RecoveryError("controller-admission-request-permissions")
        if time.monotonic() >= deadline:
            raise RecoveryError("controller-admission-deadline")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RecoveryError("controller-admission-deadline")
        receipt_name = f"controller-admission-{uuid.uuid4().hex}.json"
        def owner_callback(value: dict) -> None:
            write_exclusive(receipt_root / receipt_name.replace(".json", "-owner.json"), value)
        with recorder.receipt_file(receipt_root, Path(receipt_name)) as stream:
            result = recorder.run([str(artifact["path"]), "--controller-admission-contract",
                "--request", str(request_path)], cwd=ROOT,
                timeout=min(15, remaining), cap=64 * 1024, text=False,
                process_receipt_stream=stream, ownership_callback=owner_callback)
        if result.returncode != 0:
            raise RecoveryError("controller-admission-parser-rejected")
        try:
            proof = json.loads(result.stdout, object_pairs_hook=_unique)
        except (ValueError, json.JSONDecodeError) as exc:
            raise RecoveryError("controller-admission-proof-invalid") from exc
        required = {"schema", "request_sha256", "dispatch_clearance_sha256", "controller_sha256",
            "native_calls", "acceptance_eligible"}
        if not isinstance(proof, dict) or set(proof) != required or \
           proof.get("schema") != "phase9-private-controller-admission.v1" or \
           proof.get("request_sha256") != digest(request_raw) or \
           proof.get("dispatch_clearance_sha256") != digest(clearance_raw) or \
           proof.get("controller_sha256") != controller_sha or \
           proof.get("native_calls") != 0 or proof.get("acceptance_eligible") is not False or \
           source_digests() != source_before or \
           _read_rooted_source(ROOT, private_route_relative_path(route.clearance_path),
               limit=256 * 1024, deadline=deadline) != clearance_raw or \
           _read_rooted_source(ROOT, private_route_relative_path(route.readiness_path),
               limit=256 * 1024, deadline=deadline) != readiness_raw or \
           time.monotonic() >= deadline:
            raise RecoveryError("controller-admission-proof-stale-or-overclaimed")
    return {"schema": "phase9-private-controller-admission.v1", "status": "admitted",
        "acceptance_eligible": False, "native_calls": 0,
        "request_sha256": digest(request_raw), "dispatch_clearance_sha256": digest(clearance_raw),
        "controller_sha256": controller_sha}


def preflight_private_successor_capability(timeout_seconds: int = 60,
        route: PrivateRouteContext | None = None) -> dict:
    """Explicit nonprompting permission preflight; caller must establish readiness first."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("successor-capability-timeout-range")
    route = private_route_context(route)
    if route.synthetic:
        raise RecoveryError("successor-capability-preflight-requires-production-route")
    deadline = time.monotonic() + timeout_seconds
    readiness = verify_private_route_readiness(route)
    controller_sha, manifest_sha = private_route_controller_identity(readiness)
    artifact = resolve_private_controller_binary(controller_sha, manifest_sha)
    request, source_before, clearance_raw, readiness_raw = private_controller_admission_request(route, deadline)
    if os.environ.get("GENEWHIP_PROCESS_CONTEXT") != "host-cleanup-v1":
        raise RecoveryError("host-process-context-required")
    recorder = _private_controller_process_modules()
    recorder.process_boundary().require_host_process_context()
    receipt_root = ROOT / "build/phase9-private-route-process-receipts"
    if not receipt_root.exists():
        receipt_root.mkdir(mode=0o700)
    info = receipt_root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise RecoveryError("successor-capability-recorder-root-unsafe")
    build_root = ROOT / "build"
    with tempfile.TemporaryDirectory(prefix="gw09-capability-preflight-", dir=build_root) as temp:
        temp_root = Path(temp); os.chmod(temp_root, 0o700)
        request_path = temp_root / "request.json"
        request_raw = (json.dumps(request, sort_keys=True, separators=(",", ":")) + "\n").encode()
        write_bytes_exclusive(request_path, request_raw)
        request_info = request_path.lstat()
        if not stat.S_ISREG(request_info.st_mode) or request_info.st_uid != os.getuid() or \
           stat.S_IMODE(request_info.st_mode) != 0o600 or request_info.st_nlink != 1 or \
           request_info.st_mode & 0o111:
            raise RecoveryError("successor-capability-request-permissions")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RecoveryError("successor-capability-deadline")
        name = f"capability-preflight-{uuid.uuid4().hex}.json"
        def owner_callback(value: dict) -> None:
            write_exclusive(receipt_root / name.replace(".json", "-owner.json"), value)
        with recorder.receipt_file(receipt_root, Path(name)) as stream:
            result = recorder.run([str(artifact["path"]), "--successor-capability-preflight",
                "--request", str(request_path)], cwd=ROOT, timeout=min(15, remaining), cap=64 * 1024,
                text=False, process_receipt_stream=stream, ownership_callback=owner_callback)
        if result.returncode != 0:
            raise RecoveryError("successor-capability-controller-rejected")
        try:
            proof = json.loads(result.stdout, object_pairs_hook=_unique)
        except (ValueError, json.JSONDecodeError) as exc:
            raise RecoveryError("successor-capability-proof-invalid") from exc
        owner_raw = read_source(receipt_root / name.replace(".json", "-owner.json"), limit=16 * 1024)
        process_raw = read_source(receipt_root / name, limit=64 * 1024)
        owner = json.loads(owner_raw, object_pairs_hook=_unique)
        process_value = json.loads(process_raw, object_pairs_hook=_unique)
        processes = process_value.get("processes") if isinstance(process_value, dict) else None
        if not isinstance(owner, dict) or set(owner) != {"pid", "pgid", "status", "process_group_cleanup"} or \
           not exact_integer(owner.get("pid"), minimum=1) or owner.get("pgid") != owner.get("pid") or \
           owner.get("status") != "started" or owner.get("process_group_cleanup") != "pending" or \
           not isinstance(processes, list) or len(processes) != 1 or \
           not isinstance(processes[0], dict) or processes[0].get("pid") != owner.get("pid") or \
           processes[0].get("pgid") != owner.get("pid") or processes[0].get("status") != "completed" or \
           not exact_integer(processes[0].get("returncode"), minimum=0, maximum=0) or \
           processes[0].get("process_group_cleanup") != "confirmed":
            raise RecoveryError("successor-capability-controller-cleanup-unconfirmed")
        if isinstance(proof, dict) and proof.get("schema") == "private-native-dispatch-hold.v2":
            audited = child_consumer().audit_private_dispatch_hold_v2(result.stdout,
                request_raw=request_raw, controller_owner_raw=owner_raw, controller_process_raw=process_raw,
                expected_controller_sha256=controller_sha, expected_synthetic=False)
            status = "no-go"
            blocker = proof.get("blocker")
        else:
            required = {"schema", "batch_id", "sequence", "request_sha256", "dispatch_clearance_sha256",
                "controller_pid", "controller_sha256", "permission_queries", "native_calls",
                "native_call_spy_delta", "post_events", "screen_capture", "outcome",
                "acceptance_eligible", "synthetic"}
            if not isinstance(proof, dict) or set(proof) != required or \
               proof.get("schema") != "phase9-private-successor-capability.v1" or \
               proof.get("batch_id") != request.get("batch_id") or proof.get("sequence") != 1 or \
               proof.get("request_sha256") != digest(request_raw) or \
               proof.get("dispatch_clearance_sha256") != digest(clearance_raw) or \
               proof.get("controller_pid") != owner.get("pid") or proof.get("controller_sha256") != controller_sha or \
               proof.get("permission_queries") != 1 or proof.get("native_calls") != 0 or \
               proof.get("native_call_spy_delta") != 1 or proof.get("outcome") != "capability-available" or \
               proof.get("post_events") is not True or proof.get("screen_capture") is not True or \
               proof.get("acceptance_eligible") is not False or proof.get("synthetic") is not False:
                raise RecoveryError("successor-capability-proof-stale-or-overclaimed")
            audited = {"controller_reaped": True, "native_activity": "permission-preflight-only"}
            status, blocker = "capability-available", None
        if source_digests() != source_before or \
           _read_rooted_source(ROOT, private_route_relative_path(route.clearance_path),
               limit=256 * 1024, deadline=deadline) != clearance_raw or \
           _read_rooted_source(ROOT, private_route_relative_path(route.readiness_path),
               limit=256 * 1024, deadline=deadline) != readiness_raw or time.monotonic() >= deadline:
            raise RecoveryError("successor-capability-evidence-changed")
    return {"schema": "phase9-private-successor-capability-preflight.v1", "status": status,
        "blocker": blocker, "acceptance_eligible": False, "native_calls": 0,
        "native_activity": audited["native_activity"], "controller_reaped": audited["controller_reaped"],
        "request_sha256": digest(request_raw), "dispatch_clearance_sha256": digest(clearance_raw),
        "controller_sha256": controller_sha}


def verify_capture_remedy(path: Path, timeout_seconds: int = 60) -> dict:
    """Validate an offline HOLD record and its exact source, archive, test, and review bytes."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("capture-remedy-timeout-range")
    deadline = time.monotonic() + timeout_seconds
    def check_deadline() -> None:
        if time.monotonic() >= deadline:
            raise RecoveryError("capture-remedy-deadline")
    try:
        rooted_path = path if path.is_absolute() else ROOT / path
        remedy_relative = rooted_path.relative_to(ROOT).as_posix()
        record_raw = _read_rooted_source(ROOT, remedy_relative, limit=256 * 1024, deadline=deadline)
    except ValueError as exc:
        raise RecoveryError("capture-remedy-path-escape") from exc
    record = json.loads(record_raw, object_pairs_hook=_unique)
    fields = {"schema", "status", "native_dispatch", "acceptance_eligible", "source_commit",
        "source_set_sha256", "source_archive_manifest_sha256", "source_archive_complete",
        "source_files", "contract_transcript_sha256", "reviews", "runtime_blockers",
        "historical_preservation", "preserved_requirements", "new_public_roster"}
    if not isinstance(record, dict) or set(record) != fields or \
       record.get("schema") != "phase9-capture-remedy.v1" or \
       record.get("status") not in {"offline-remedy-blocked", "offline-remedy-reviewed"} or \
       record.get("native_dispatch") != "hold" or record.get("acceptance_eligible") is not False:
        raise RecoveryError("capture-remedy-schema-or-hold-invalid")
    if type(record.get("source_commit")) is not str or not re.fullmatch(r"[0-9a-f]{40,64}", record["source_commit"]):
        raise RecoveryError("capture-remedy-source-commit-invalid")
    commit = record["source_commit"]
    inventory, _ = _source_inventory(ROOT, SOURCES, commit, deadline=deadline)
    if record.get("source_files") != {item["path"]: item["sha256"] for item in inventory} or \
       record.get("source_set_sha256") != _source_set_sha256(inventory):
        raise RecoveryError("capture-remedy-source-map-stale")
    if record.get("source_archive_complete") is not True:
        raise RecoveryError("capture-remedy-source-archive-incomplete")
    manifest_path = ROOT / "build/phase9-source-archive" / record["source_set_sha256"] / "manifest.json"
    manifest_fd = _open_dir_chain(manifest_path.parent)
    try:
        manifest_raw = _archive_file_read(manifest_fd, "manifest.json", limit=256 * 1024, deadline=deadline)
    finally:
        os.close(manifest_fd)
    if not isinstance(record.get("source_archive_manifest_sha256"), str) or \
       not re.fullmatch(r"[0-9a-f]{64}", record["source_archive_manifest_sha256"]) or \
       digest(manifest_raw) != record["source_archive_manifest_sha256"]:
        raise RecoveryError("capture-remedy-archive-manifest-digest")
    manifest = verify_private_source_archive(manifest_path, source_root=ROOT,
        sources=SOURCES, deadline=deadline)
    if manifest["source_commit"] != commit or manifest["source_set_sha256"] != record["source_set_sha256"]:
        raise RecoveryError("capture-remedy-archive-identity")
    transcript_path = ROOT / "build/phase9-private-capture-remedy/09-28-CONTRACT-TRANSCRIPT.json"
    transcript_parent = _open_dir_chain(transcript_path.parent)
    try:
        parent_info = os.fstat(transcript_parent)
        if parent_info.st_uid != os.getuid() or stat.S_IMODE(parent_info.st_mode) != 0o700:
            raise RecoveryError("capture-remedy-transcript-permissions")
        transcript_raw = _archive_file_read(transcript_parent, transcript_path.name,
            limit=4 * 1024 * 1024, deadline=deadline)
    finally:
        os.close(transcript_parent)
    if digest(transcript_raw) != record.get("contract_transcript_sha256"):
        raise RecoveryError("capture-remedy-transcript-digest")
    transcript = json.loads(transcript_raw, object_pairs_hook=_unique)
    transcript_fields = {"schema", "source_commit", "source_files", "command", "returncode",
        "test_count", "output", "output_sha256", "native_activity"}
    output = transcript.get("output") if isinstance(transcript, dict) else None
    output_bytes = output.encode("utf-8") if isinstance(output, str) else b""
    expected_command = ["python3", "-I", "tests/evidence/retroarch_recovery_contract.py",
        "--private-route", "--offline-contract", "--timeout-seconds", "60"]
    match = re.search(r"Ran ([1-9][0-9]*) tests? in [0-9]+(?:\.[0-9]+)?s", output or "")
    ran_count = int(match.group(1)) if match else 0
    transcript_passed = isinstance(transcript, dict) and set(transcript) == transcript_fields and \
        transcript.get("schema") == "phase9-offline-contract.v1" and \
        transcript.get("source_commit") == commit and transcript.get("source_files") == record["source_files"] and \
        transcript.get("command") == expected_command and type(transcript.get("returncode")) is int and \
        type(transcript.get("test_count")) is int and transcript["test_count"] > 0 and \
        transcript["test_count"] == ran_count and transcript.get("output_sha256") == digest(output_bytes) and \
        transcript.get("native_activity") == "none" and b"OK" in output_bytes and \
        not re.search(rb"\b(?:FAILED|ERROR):|^FAIL:|^ERROR:", output_bytes, re.MULTILINE) and \
        transcript["returncode"] == 0
    if not isinstance(transcript, dict) or set(transcript) != transcript_fields or \
       transcript.get("schema") != "phase9-offline-contract.v1" or \
       transcript.get("source_commit") != commit or transcript.get("source_files") != record["source_files"] or \
       transcript.get("command") != expected_command or type(transcript.get("returncode")) is not int or \
       type(transcript.get("test_count")) is not int or transcript.get("test_count") < 0 or \
       transcript.get("output_sha256") != digest(output_bytes) or transcript.get("native_activity") != "none":
        raise RecoveryError("capture-remedy-transcript-schema-or-binding")
    if record["status"] == "offline-remedy-reviewed" and not transcript_passed:
        raise RecoveryError("capture-remedy-reviewed-with-failed-contract")
    review_files = {
        "code": PHASE / "09-28-CODE-REVIEW.md",
        "security": PHASE / "09-28-SECURITY-REVIEW.md",
        "validation": PHASE / "09-28-VALIDATION-AUDIT.md",
    }
    reviews = record.get("reviews")
    if not isinstance(reviews, dict) or set(reviews) != set(review_files):
        raise RecoveryError("capture-remedy-reviews-invalid")
    pending = False
    expected_map = {item["path"]: item["sha256"] for item in inventory}
    for name, review_path in review_files.items():
        item = reviews[name]
        if not isinstance(item, dict) or set(item) != {"sha256", "verdict"}:
            raise RecoveryError("capture-remedy-review-entry-invalid:" + name)
        review_sha = item["sha256"]
        if review_sha is None and item["verdict"] == "pending":
            pending = True
            continue
        if not isinstance(review_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", review_sha):
            raise RecoveryError("capture-remedy-review-digest:" + name)
        review_raw = _read_rooted_source(ROOT, review_path.relative_to(ROOT).as_posix(),
            limit=256 * 1024, deadline=deadline)
        if digest(review_raw) != review_sha:
            raise RecoveryError("capture-remedy-review-verdict:" + name)
        try:
            review_text = review_raw.decode("utf-8")
            frontmatter = review_text[4:review_text.find("\n---\n", 4)] if review_text.startswith("---\n") else ""
            def unique_scalar(key: str) -> str:
                matches = re.findall(rf"^[ \t]*{re.escape(key)}[ \t]*:[ \t]*(.*?)[ \t]*$", frontmatter, re.M)
                if len(matches) != 1:
                    raise RecoveryError("capture-remedy-review-field:" + name + ":" + key)
                return matches[0]
            review_verdict = unique_scalar("verdict")
            review_commit = unique_scalar("source_commit")
            high_raw = unique_scalar("high")
            critical_raw = unique_scalar("critical")
            if not re.fullmatch(r"(?:0|[1-9][0-9]*)", high_raw) or \
               not re.fullmatch(r"(?:0|[1-9][0-9]*)", critical_raw):
                raise RecoveryError("capture-remedy-review-count:" + name)
            high = int(high_raw); critical = int(critical_raw)
            review_map = review_source_digests(review_text)
        except (UnicodeDecodeError, ValueError) as exc:
            raise RecoveryError("capture-remedy-review-structure:" + name) from exc
        if review_verdict not in {"PASS", "BLOCKED"} or review_commit != commit or \
           high < 0 or critical < 0 or review_map != expected_map or \
           item["verdict"] != review_verdict.lower():
            raise RecoveryError("capture-remedy-review-source-or-verdict:" + name)
        if review_verdict == "BLOCKED" or high or critical:
            pending = True
    if record["status"] == "offline-remedy-reviewed" and pending:
        raise RecoveryError("capture-remedy-reviewed-with-open-review")
    blockers = record.get("runtime_blockers")
    if not isinstance(blockers, list) or not blockers or any(not isinstance(value, str) or not value for value in blockers):
        raise RecoveryError("capture-remedy-runtime-blockers-missing")
    preservation = record.get("historical_preservation")
    preservation_fields = {"consumed_claims_preserved", "missing_source_history_preserved",
        "original_terminal_unknown_preserved", "native_hold_preserved",
        "private_history_hygiene_failure_preserved"}
    if not isinstance(preservation, dict) or set(preservation) != preservation_fields or \
       preservation.get("consumed_claims_preserved") is not True or \
       preservation.get("missing_source_history_preserved") is not True or \
       preservation.get("original_terminal_unknown_preserved") is not True or \
       preservation.get("native_hold_preserved") is not True or \
       preservation.get("private_history_hygiene_failure_preserved") is not True:
        raise RecoveryError("capture-remedy-historical-preservation-invalid")
    if record.get("preserved_requirements") != ["RETRO-01", "PRIV-01", "ADOPT-01", "REL-05", "CI-02"]:
        raise RecoveryError("capture-remedy-requirement-scope-invalid")
    roster = record.get("new_public_roster")
    if not isinstance(roster, list) or len(roster) != len(CAPTURE_REMEDY_PUBLIC_PATHS) or \
       [entry.get("path") if isinstance(entry, dict) else None for entry in roster] != list(CAPTURE_REMEDY_PUBLIC_PATHS):
        raise RecoveryError("capture-remedy-public-roster-invalid")
    seen = set()
    for entry in roster:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256"} or \
           not isinstance(entry["path"], str) or entry["path"].startswith("/") or \
           ".." in Path(entry["path"]).parts or "\\" in entry["path"] or entry["path"] in seen or \
           not re.fullmatch(r"[0-9a-f]{64}", str(entry["sha256"])):
            raise RecoveryError("capture-remedy-public-roster-entry-invalid")
        seen.add(entry["path"])
        public_path = ROOT / entry["path"]
        public_raw = _read_rooted_source(ROOT, entry["path"], limit=256 * 1024, deadline=deadline)
        if digest(public_raw) != entry["sha256"]:
            raise RecoveryError("capture-remedy-public-roster-digest")
        try:
            process_spec = importlib.util.spec_from_file_location("capture_remedy_process_privacy",
                ROOT / "scripts/evidence/phase5_process.py")
            process_module = importlib.util.module_from_spec(process_spec)
            process_spec.loader.exec_module(process_module)
            process_module.public(public_raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, AttributeError) as exc:
            raise RecoveryError("capture-remedy-public-roster-privacy") from exc
    try:
        process_spec = importlib.util.spec_from_file_location("capture_remedy_process_privacy",
            ROOT / "scripts/evidence/phase5_process.py")
        process_module = importlib.util.module_from_spec(process_spec)
        process_spec.loader.exec_module(process_module)
        process_module.public(record_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, AttributeError) as exc:
        raise RecoveryError("capture-remedy-self-privacy") from exc
    check_deadline()
    return {"status": record["status"], "native_dispatch": "hold", "acceptance_eligible": False,
            "source_archive_complete": True, "reviews_pending": pending}


def review_source_digests(review: str, *, expected_paths: set[str] | None = None) -> dict[str, str]:
    if not review.startswith("---\n") or "\n---\n" not in review[4:]:
        raise RecoveryError("review-frontmatter-invalid")
    frontmatter = review[4:review.find("\n---\n", 4)]
    lines = frontmatter.splitlines()
    positions = [index for index, line in enumerate(lines)
                 if re.match(r"^[ \t]*reviewed_source_sha256[ \t]*:", line)]
    if len(positions) != 1:
        raise RecoveryError("review-source-manifest-not-unique")
    position = positions[0]
    if lines[position] != "reviewed_source_sha256:":
        raise RecoveryError("review-source-manifest-missing")
    entries = []
    for line in lines[position + 1:]:
        if not line.startswith((" ", "\t")):
            break
        entries.append(line)
    if not entries:
        raise RecoveryError("review-source-manifest-empty")
    found = {}
    for line in entries:
        item = re.fullmatch(r"  ([A-Za-z0-9_./-]+): ([0-9a-f]{64})", line)
        if not item or item.group(1) in found:
            raise RecoveryError("review-source-manifest-invalid")
        found[item.group(1)] = item.group(2)
    expected = expected_paths if expected_paths is not None else {
        path.relative_to(ROOT).as_posix() for path in SOURCES}
    if set(found) != expected:
        raise RecoveryError("review-source-manifest-path-set")
    return found


def authoritative_review_verdict(review: str) -> str:
    """Read one canonical verdict and zero high/critical counts; prose has no authority."""
    if not review.startswith("---\n"):
        raise RecoveryError("review-frontmatter-missing")
    end = review.find("\n---\n", 4)
    if end < 0:
        raise RecoveryError("review-frontmatter-invalid")
    frontmatter = review[4:end]
    keys = ("verdict", "high", "critical", "native_activity")
    fields = {}
    for key in keys:
        occurrences = re.findall(rf"^[ \t]*{key}[ \t]*:", frontmatter, re.MULTILINE)
        if len(occurrences) != 1:
            raise RecoveryError("review-normative-field-not-unique:" + key)
        line = re.search(rf"^[ \t]*{key}[ \t]*:[^\n]*$", frontmatter, re.MULTILINE)
        fields[key] = line.group(0) if line else ""
    if not re.fullmatch(r"verdict: (PASS|BLOCKED)", fields["verdict"]) or \
            fields["high"] != "high: 0" or fields["critical"] != "critical: 0" or \
            fields["native_activity"] != "native_activity: none":
        raise RecoveryError("review-normative-field-invalid")
    return fields["verdict"].split(": ", 1)[1]


def write_exclusive(path: Path, value: dict) -> None:
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    write_bytes_exclusive(path, raw)


def _write_private_exclusive(path: Path, value: dict) -> None:
    """Create a mode-600 record beneath a pinned owner-only directory."""
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    parent_fd = _open_dir_chain(path.parent)
    try:
        parent = os.fstat(parent_fd)
        if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            raise RecoveryError("private-record-directory-unsafe")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path.name, flags, 0o600, dir_fd=parent_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
               stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
                raise RecoveryError("private-record-file-unsafe")
            offset = 0
            while offset < len(raw):
                try:
                    count = os.write(fd, raw[offset:])
                except InterruptedError:
                    continue
                if count <= 0:
                    raise RecoveryError("private-record-short-write")
                offset += count
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def write_replace(path: Path, value: dict) -> None:
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise RecoveryError("unsafe-existing-record")
    temp = path.with_name(f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
    try:
        write_exclusive(temp, value)
        os.replace(temp, path)
        dfd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temp.unlink()


def checked_json(path: Path, *, deadline: float | None = None) -> dict:
    if deadline is not None and time.monotonic() >= deadline:
        raise RecoveryError("record-read-deadline")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 (getattr(os, "O_NONBLOCK", 0) if deadline is not None else 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 256 * 1024:
            raise RecoveryError("unsafe-record")
        raw = os.read(fd, st.st_size + 1)
    finally:
        os.close(fd)
    value = json.loads(raw, object_pairs_hook=_unique)
    if deadline is not None and time.monotonic() >= deadline:
        raise RecoveryError("record-read-deadline")
    if not isinstance(value, dict):
        raise RecoveryError("record-shape")
    return value


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise RecoveryError("duplicate-json-key")
        out[key] = value
    return out


def audit_synthetic(record: dict) -> None:
    """Reject test-only values at the runtime acceptance boundary."""
    if not isinstance(record, dict) or record.get("synthetic") is True or record.get("acceptance_eligible") is not False:
        raise RecoveryError("synthetic-or-untrusted-batch")
    raise RecoveryError("native-batch-audit-requires-production-receipts")


def prepare_readiness(timeout_seconds: int = 60) -> dict:
    if not 1 <= timeout_seconds <= 60:
        raise RecoveryError("offline-timeout-range")
    deadline = time.monotonic() + timeout_seconds
    authority = checked_json(AUTHORITY)
    if authority != POLICY:
        raise RecoveryError("authority-policy-mismatch")
    review_raw = REVIEW.read_bytes()
    review = review_raw.decode("utf-8")
    if authoritative_review_verdict(review) != "PASS":
        raise RecoveryError("independent-review-required")
    source = source_digests()
    if review_source_digests(review) != source:
        raise RecoveryError("review-source-stale")
    consumer = child_consumer()
    config_sha = digest(consumer.config_bytes())
    artifact_identities = {"app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
        "fixture_sha256": consumer.PINNED_ROM, "scenario_sha256": consumer.PINNED_SCENARIO,
        "fixture_source_sha256": consumer.PINNED_FIXTURE_SOURCE, "companion_sha256": consumer.PINNED_COMPANION,
        "production_evidence_sha256": consumer.PINNED_PRODUCTION_EVIDENCE, "config_sha256": config_sha}
    with tempfile.TemporaryDirectory(prefix="gw09-recovery-", dir="/private/tmp") as temp:
        os.chmod(temp, 0o700)
        command, binary = controller_compile_command(Path(temp))
        run = subprocess.run(command, cwd=ROOT,
                             capture_output=True, timeout=min(45, max(0.1, deadline - time.monotonic())), check=False)
        if run.returncode:
            raise RecoveryError("offline-compiler-failed")
        binary_sha = digest(binary.read_bytes())
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RecoveryError("readiness-deadline")
        contract = subprocess.run([sys.executable, "-I", str(CONTRACT), "--offline-contract", "--timeout-seconds", str(max(1, min(60, int(remaining))))],
                                  cwd=ROOT, capture_output=True, timeout=remaining, check=False)
        if contract.returncode:
            raise RecoveryError("offline-contract-failed")
        value = {"schema": SCHEMA, "status": "conditional-current-admission-only", "native_activity": "none",
                 "acceptance_eligible": False, "actual_admission": "not-queried", "permissions": "not-queried",
                 "cleanup": "not-queried", "authority_sha256": digest(AUTHORITY.read_bytes()),
                 "review_sha256": digest(review_raw), "source_sha256": source, "compiled_harness_sha256": binary_sha,
                 "contract_sha256": digest(CONTRACT.read_bytes()), "contract_result": "pass",
                 "reviewed_source_set_sha256": digest(json.dumps(source, sort_keys=True).encode()),
                 "artifact_identities": artifact_identities,
                 "historical_external_claim_bytes": "unverified_and_unaccessed",
                 "historical_cleanup": "unknown", "commands": ["swiftc -Onone <offline harness>",
                 "python3 -I tests/evidence/retroarch_recovery_contract.py --offline-contract --timeout-seconds 60"]}
    write_replace(READINESS, value)
    return value


def verify_readiness() -> dict:
    record = checked_json(READINESS)
    consumer = child_consumer()
    review = REVIEW.read_text()
    required = {"schema", "status", "native_activity", "acceptance_eligible", "actual_admission", "permissions",
        "cleanup", "authority_sha256", "review_sha256", "source_sha256", "compiled_harness_sha256",
        "contract_sha256", "contract_result", "reviewed_source_set_sha256", "artifact_identities",
        "historical_external_claim_bytes", "historical_cleanup", "commands"}
    expected_commands = ["swiftc -Onone <offline harness>",
        "python3 -I tests/evidence/retroarch_recovery_contract.py --offline-contract --timeout-seconds 60"]
    expected_artifacts = {"app_sha256": consumer.PINNED_APP, "module_sha256": consumer.PINNED_MODULE,
        "fixture_sha256": consumer.PINNED_ROM, "scenario_sha256": consumer.PINNED_SCENARIO,
        "fixture_source_sha256": consumer.PINNED_FIXTURE_SOURCE, "companion_sha256": consumer.PINNED_COMPANION,
        "production_evidence_sha256": consumer.PINNED_PRODUCTION_EVIDENCE,
        "config_sha256": digest(consumer.config_bytes())}
    if set(record) != required or json.loads(AUTHORITY.read_text(), object_pairs_hook=_unique) != POLICY or \
       authoritative_review_verdict(review) != "PASS" or \
       record.get("schema") != SCHEMA or record.get("source_sha256") != source_digests() or \
       record.get("reviewed_source_set_sha256") != digest(json.dumps(record.get("source_sha256"), sort_keys=True).encode()) or \
       record.get("artifact_identities") != expected_artifacts or \
       record.get("authority_sha256") != digest(AUTHORITY.read_bytes()) or \
       record.get("review_sha256") != digest(REVIEW.read_bytes()) or \
       review_source_digests(review) != record.get("source_sha256") or \
       record.get("contract_sha256") != digest(CONTRACT.read_bytes()) or \
       not isinstance(record.get("compiled_harness_sha256"), str) or \
       not re.fullmatch(r"[0-9a-f]{64}", record["compiled_harness_sha256"]) or \
       record.get("contract_result") != "pass" or record.get("commands") != expected_commands or \
       record.get("status") != "conditional-current-admission-only" or record.get("native_activity") != "none" or \
       record.get("actual_admission") != "not-queried" or record.get("permissions") != "not-queried" or \
       record.get("cleanup") != "not-queried" or record.get("historical_external_claim_bytes") != "unverified_and_unaccessed" or \
       record.get("historical_cleanup") != "unknown" or record.get("acceptance_eligible") is not False:
        raise RecoveryError("readiness-stale-or-overclaimed")
    return record


def _frontmatter_value(text: str, key: str) -> str:
    if not text.startswith("---\n"):
        raise RecoveryError("private-review-frontmatter")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise RecoveryError("private-review-frontmatter")
    matches = re.findall(rf"^{re.escape(key)}: ([^\n]+)$", text[4:end], re.MULTILINE)
    if len(matches) != 1:
        raise RecoveryError("private-review-field:" + key)
    return matches[0]


def _private_compile_command_sha() -> str:
    return digest(json.dumps({"helper": "controller_compile_command", "output_basename": "child-harness",
        "argv_shape": ["swiftc", "-Onone", "-module-cache-path", "<build-root>/module-cache",
                       "tests/macos/retroarch_child_harness.swift", "-o", "<build-root>/child-harness"]},
        sort_keys=True, separators=(",", ":")).encode())


def _private_controller_root(source: dict[str, str] | None = None) -> Path:
    source = source or source_digests()
    identity = digest(json.dumps(source, sort_keys=True, separators=(",", ":")).encode())
    return PRIVATE_CONTROLLER_PARENT / identity


def _private_controller_process_modules():
    spec = importlib.util.spec_from_file_location("phase9_private_controller_process", ROOT / "scripts/evidence/phase5_process.py")
    if spec is None or spec.loader is None:
        raise RecoveryError("private-controller-recorder-unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _private_deadline_check(deadline: float, code: str, *, clock=None) -> None:
    now = clock if clock is not None else time.monotonic
    if now() >= deadline:
        raise RecoveryError(code)


def _invalidate_timed_out_record(path: Path, code: str) -> None:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise RecoveryError(code + "-invalidation-unsafe")
        path.unlink()
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except FileNotFoundError:
        return
    except OSError as error:
        raise RecoveryError(code + "-invalidation-failed") from error


def _deadline_write(path: Path, value: dict, deadline: float, code: str, *, clock=None,
                    replace: bool = False) -> None:
    _private_deadline_check(deadline, code, clock=clock)
    try:
        (write_replace if replace else write_exclusive)(path, value)
        _private_deadline_check(deadline, code, clock=clock)
    except RecoveryError:
        _invalidate_timed_out_record(path, code)
        raise
    except BaseException:
        if not replace:
            _invalidate_timed_out_record(path, code)
        raise


def _deadline_write_bytes(path: Path, raw: bytes, deadline: float, code: str, *, clock=None) -> None:
    _private_deadline_check(deadline, code, clock=clock)
    try:
        write_bytes_exclusive(path, raw)
        _private_deadline_check(deadline, code, clock=clock)
    except RecoveryError:
        _invalidate_timed_out_record(path, code)
        raise
    except BaseException:
        _invalidate_timed_out_record(path, code)
        raise


def private_controller_compile_timeout(timeout_seconds: int, remaining_seconds: float) -> float:
    """Cap the recorded compiler run by both the requested public bound and remaining deadline."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60 or \
       type(remaining_seconds) not in {int, float} or remaining_seconds <= 0:
        raise RecoveryError("private-controller-build-timeout-range")
    return min(timeout_seconds, remaining_seconds)


def prepare_private_controller_build(timeout_seconds: int = 60, *, _clock=None) -> dict:
    """Compile one immutable, source-bound controller artifact with durable process records."""
    if not 1 <= timeout_seconds <= 60:
        raise RecoveryError("offline-timeout-range")
    now = _clock if _clock is not None else time.monotonic
    deadline = now() + timeout_seconds
    def check() -> None:
        _private_deadline_check(deadline, "private-controller-build-deadline", clock=now)
    source = source_digests()
    check()
    root = _private_controller_root(source)
    build_base = ROOT / "build"
    build_base_info = build_base.lstat()
    check()
    if not stat.S_ISDIR(build_base_info.st_mode) or build_base_info.st_uid != os.getuid():
        raise RecoveryError("private-controller-build-root-unsafe")
    PRIVATE_CONTROLLER_PARENT.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent_info = PRIVATE_CONTROLLER_PARENT.lstat()
    check()
    if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.getuid() or \
       stat.S_IMODE(parent_info.st_mode) != 0o700:
        raise RecoveryError("private-controller-parent-unsafe")
    if root.exists() or root.is_symlink():
        result = resolve_private_controller_binary()
        check()
        return result
    root.mkdir(mode=0o700)
    root_info = root.lstat()
    check()
    if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.getuid() or \
       stat.S_IMODE(root_info.st_mode) != 0o700:
        raise RecoveryError("private-controller-root-unsafe")
    recorder = _private_controller_process_modules()
    command_root = root / "compile-work"
    command_root.mkdir(mode=0o700)
    command, built_binary = controller_compile_command(command_root)
    try:
        remaining = deadline - now()
        if remaining <= 0:
            raise RecoveryError("private-controller-build-deadline")
        with recorder.receipt_file(root, Path("controller-process.json")) as stream:
            build = recorder.run(command, cwd=ROOT,
                                 timeout=private_controller_compile_timeout(timeout_seconds, remaining), cap=1024 * 1024,
                                 text=False, process_receipt_stream=stream,
                                 ownership_callback=lambda value: write_exclusive(root / "controller-owner.json", value))
        check()
        if build.returncode != 0:
            raise RecoveryError("private-controller-compile-failed")
        binary_bytes = read_source(built_binary, limit=128 * 1024 * 1024)
        check()
        binary_path = root / "child-harness"
        _deadline_write_bytes(binary_path, binary_bytes, deadline, "private-controller-build-deadline", clock=now)
        os.chmod(binary_path, 0o700)
        check()
        if (command_root / "module-cache").exists():
            shutil.rmtree(command_root / "module-cache")
        check()
        built_binary.unlink()
        command_root.rmdir()
        check()
        source_after = source_digests()
        check()
        if source_after != source:
            raise RecoveryError("private-controller-source-changed-during-build")
        check()
        process_raw = read_source(root / "controller-process.json", limit=256 * 1024)
        check()
        owner_raw = read_source(root / "controller-owner.json", limit=256 * 1024)
        check()
        source_after = source_digests()
        check()
        if source_after != source:
            raise RecoveryError("private-controller-source-changed-during-build")
        manifest = {"schema": "genewhip-phase9-private-controller-build.v1",
            "source_before_sha256": source, "source_after_sha256": source_after,
            "source_set_sha256": digest(json.dumps(source, sort_keys=True, separators=(",", ":")).encode()),
            "harness_source_sha256": source[HARNESS.relative_to(ROOT).as_posix()],
            "compile_command_sha256": _private_compile_command_sha(), "compile_argv": command,
            "output_basename": "child-harness",
            "binary_sha256": digest(binary_bytes), "process_receipt_sha256": digest(process_raw),
            "owner_receipt_sha256": digest(owner_raw), "native_activity": "none"}
        check()
        manifest_path = root / "controller-build.json"
        _deadline_write(manifest_path, manifest, deadline, "private-controller-build-deadline", clock=now)
        check()
        result = resolve_private_controller_binary()
        check()
        return result
    except RecoveryError as error:
        if error.args and error.args[0] == "private-controller-build-deadline":
            _invalidate_timed_out_record(root / "controller-build.json", "private-controller-build-deadline")
            _invalidate_timed_out_record(root / "child-harness", "private-controller-build-deadline")
        raise
    except (OSError, subprocess.SubprocessError):
        raise RecoveryError("private-controller-build-incomplete") from None


def resolve_private_controller_binary(expected_sha256: str | None = None,
                                      expected_manifest_sha256: str | None = None) -> dict:
    source = source_digests()
    root = _private_controller_root(source)
    build_base = ROOT / "build"
    build_base_info = build_base.lstat()
    parent = PRIVATE_CONTROLLER_PARENT.lstat()
    info = root.lstat()
    if not stat.S_ISDIR(build_base_info.st_mode) or build_base_info.st_uid != os.getuid() or \
       not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700 or \
       not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700 or \
       root.is_symlink():
        raise RecoveryError("private-controller-artifact-root-unsafe")
    expected_entries = {"controller-build.json", "controller-process.json", "controller-owner.json", "child-harness"}
    if {p.name for p in root.iterdir()} != expected_entries:
        raise RecoveryError("private-controller-artifact-inventory")
    manifest_path = root / "controller-build.json"
    manifest = checked_json(manifest_path)
    process_path, owner_path, binary_path = (root / "controller-process.json", root / "controller-owner.json", root / "child-harness")
    process = checked_json(process_path); owner = checked_json(owner_path)
    binary_info = binary_path.lstat()
    command, _ = controller_compile_command(root / "compile-work")
    if set(manifest) != {"schema", "source_before_sha256", "source_after_sha256", "source_set_sha256", "harness_source_sha256", "compile_command_sha256", "compile_argv",
        "output_basename", "binary_sha256", "process_receipt_sha256", "owner_receipt_sha256", "native_activity"} or \
       manifest.get("schema") != "genewhip-phase9-private-controller-build.v1" or \
       manifest.get("source_before_sha256") != source or manifest.get("source_after_sha256") != source or \
       manifest.get("source_set_sha256") != digest(json.dumps(source, sort_keys=True, separators=(",", ":")).encode()) or \
       manifest.get("harness_source_sha256") != source[HARNESS.relative_to(ROOT).as_posix()] or \
       manifest.get("compile_command_sha256") != _private_compile_command_sha() or manifest.get("compile_argv") != command or manifest.get("output_basename") != "child-harness" or \
       manifest.get("process_receipt_sha256") != digest(read_source(process_path)) or manifest.get("owner_receipt_sha256") != digest(read_source(owner_path)) or \
       manifest.get("native_activity") != "none" or not stat.S_ISREG(binary_info.st_mode) or binary_info.st_uid != os.getuid() or \
       binary_info.st_nlink != 1 or stat.S_IMODE(binary_info.st_mode) != 0o700:
        raise RecoveryError("private-controller-artifact-manifest-invalid")
    processes = process.get("processes")
    if not isinstance(processes, list) or len(processes) != 1:
        raise RecoveryError("private-controller-process-proof-invalid")
    child = processes[0]
    if child.get("status") != "completed" or child.get("returncode") != 0 or child.get("process_group_cleanup") != "confirmed" or \
       type(child.get("pid")) is not int or child.get("pid") <= 0 or child.get("pgid") != child.get("pid") or \
       owner.get("pid") != child.get("pid") or owner.get("pgid") != child.get("pgid") or owner.get("status") != "started":
        raise RecoveryError("private-controller-process-proof-invalid")
    binary_sha = digest(read_source(binary_path, limit=128 * 1024 * 1024))
    manifest_sha = digest(read_source(manifest_path))
    if binary_sha != manifest.get("binary_sha256") or (expected_sha256 and binary_sha != expected_sha256) or \
       (expected_manifest_sha256 and manifest_sha != expected_manifest_sha256):
        raise RecoveryError("private-controller-artifact-hash-mismatch")
    return {"path": binary_path, "manifest": manifest, "manifest_sha256": manifest_sha, "binary_sha256": binary_sha}


def prepare_private_readiness(timeout_seconds: int = 60, *, _clock=None) -> dict:
    require_private_capture_dispatch_clearance()
    if not 1 <= timeout_seconds <= 60:
        raise RecoveryError("offline-timeout-range")
    now = _clock if _clock is not None else time.monotonic
    deadline = now() + timeout_seconds
    def check() -> None:
        _private_deadline_check(deadline, "private-readiness-deadline", clock=now)
    authority = checked_json(PRIVATE_AUTHORITY)
    check()
    if authority != PRIVATE_ROUTE_POLICY:
        raise RecoveryError("private-route-authority-policy-mismatch")
    review_raw = read_source(PRIVATE_REVIEW, limit=256 * 1024)
    check()
    review_text = review_raw.decode("utf-8")
    if authoritative_review_verdict(review_text) != "PASS":
        raise RecoveryError("private-route-independent-review-required")
    source = source_digests()
    check()
    if review_source_digests(review_text) != source:
        raise RecoveryError("private-route-review-source-stale")
    authority_sha = digest(read_source(PRIVATE_AUTHORITY))
    check()
    policy_sha = digest(json.dumps(PRIVATE_ROUTE_POLICY, sort_keys=True, separators=(",", ":")).encode())
    check()
    artifact = resolve_private_controller_binary()
    check()
    if _frontmatter_value(review_text, "private_policy_sha256") != policy_sha or \
       _frontmatter_value(review_text, "private_authority_sha256") != authority_sha or \
       _frontmatter_value(review_text, "controller_compile_command_sha256") != _private_compile_command_sha() or \
       _frontmatter_value(review_text, "controller_build_manifest_sha256") != artifact["manifest_sha256"]:
        raise RecoveryError("private-route-review-binding-stale")
    binary_sha = artifact["binary_sha256"]
    if _frontmatter_value(review_text, "compiled_harness_sha256") != binary_sha:
        raise RecoveryError("private-route-reviewed-binary-stale")
    remaining = deadline - now()
    if remaining <= 0:
        raise RecoveryError("private-readiness-deadline")
    transcript = subprocess.run([sys.executable, "-I", str(CONTRACT), "--private-route",
        "--controller-artifact", str(artifact["path"]), "--offline-contract", "--timeout-seconds",
        str(max(1, min(60, int(remaining))))], cwd=ROOT, capture_output=True, timeout=remaining, check=False)
    check()
    transcript_bytes = private_contract_transcript_bytes(transcript)
    check()
    if not private_contract_transcript_passed(transcript):
        raise RecoveryError("private-route-contract-failed")
    if _frontmatter_value(review_text, "private_contract_transcript_sha256") != digest(transcript_bytes):
        raise RecoveryError("private-route-reviewed-contract-stale")
    source_after = source_digests()
    check()
    if source_after != source:
        raise RecoveryError("private-route-source-changed-during-readiness")
    consumer = child_consumer()
    check()
    config_policy = consumer.private_config_bytes(PRIVATE_INSTALL_ROOT / "batch-config-policy")
    check()
    contract_sha = digest(read_source(CONTRACT))
    check()
    value = {"schema": "genewhip-retroarch-private-readiness.v1",
            "status": "conditional-private-route-only", "native_activity": "none",
            "acceptance_eligible": False, "private_install": "not-prepared",
            "permissions": "not-queried", "owned_child": "not-launched", "window": "not-observed",
            "focus": "unknown", "authority_sha256": authority_sha, "policy_sha256": policy_sha,
            "review_sha256": digest(review_raw), "source_sha256": source,
            "compiled_harness_sha256": binary_sha,
            "controller_compile_command_sha256": _private_compile_command_sha(),
            "controller_build_manifest_sha256": artifact["manifest_sha256"],
            "controller_process_receipt_sha256": artifact["manifest"]["process_receipt_sha256"],
            "contract_sha256": contract_sha,
            "contract_transcript_sha256": digest(transcript_bytes),
            "contract_result": "pass", "config_policy_sha256": digest(config_policy),
            "historical_09_19": PRIVATE_ROUTE_POLICY["historical_09_19"],
            "limits": {"max_sessions_per_batch": 2, "session_deadline_ms_inclusive": 120000,
                       "max_key_hold_ms": 1000, "permission_changes_allowed": False,
                       "unowned_termination_allowed": False, "global_process_enumeration": False}}
    check()
    _deadline_write(PRIVATE_READINESS, value, deadline, "private-readiness-deadline", clock=now, replace=True)
    try:
        check()
    except RecoveryError:
        _invalidate_timed_out_record(PRIVATE_READINESS, "private-readiness-deadline")
        raise
    return value


def private_contract_transcript_passed(result) -> bool:
    combined = private_contract_transcript_bytes(result)
    return result.returncode == 0 and b"Ran " in combined and b"OK" in combined


def private_contract_transcript_bytes(result) -> bytes:
    combined = result.stdout + b"\0STDERR\0" + result.stderr
    return re.sub(rb"(Ran [0-9]+ tests? in )[0-9]+(?:\.[0-9]+)?s", rb"\1<elapsed>s", combined)


def verify_private_readiness(route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    if not route.synthetic:
        require_private_capture_dispatch_clearance()
    record = checked_json(route.readiness_path)
    review_raw = read_source(route.review_path, limit=256 * 1024)
    review_text = review_raw.decode("utf-8")
    source = source_digests()
    policy_sha = digest(json.dumps(PRIVATE_ROUTE_POLICY, sort_keys=True, separators=(",", ":")).encode())
    expected_keys = {"schema", "status", "native_activity", "acceptance_eligible", "private_install",
        "permissions", "owned_child", "window", "focus", "authority_sha256", "policy_sha256",
        "review_sha256", "source_sha256", "compiled_harness_sha256", "controller_compile_command_sha256",
        "controller_build_manifest_sha256", "controller_process_receipt_sha256",
        "contract_sha256", "contract_transcript_sha256", "contract_result", "config_policy_sha256",
        "historical_09_19", "limits"}
    artifact = resolve_private_controller_binary(record.get("compiled_harness_sha256"),
                                                 record.get("controller_build_manifest_sha256"))
    if set(record) != expected_keys or checked_json(route.authority_path) != PRIVATE_ROUTE_POLICY or \
       record.get("schema") != "genewhip-retroarch-private-readiness.v1" or \
       record.get("status") != "conditional-private-route-only" or record.get("native_activity") != "none" or \
       record.get("acceptance_eligible") is not False or record.get("private_install") != "not-prepared" or \
       record.get("permissions") != "not-queried" or record.get("owned_child") != "not-launched" or \
       record.get("window") != "not-observed" or record.get("focus") != "unknown" or \
       record.get("authority_sha256") != digest(read_source(route.authority_path)) or \
       record.get("policy_sha256") != policy_sha or record.get("review_sha256") != digest(review_raw) or \
       record.get("source_sha256") != source or review_source_digests(review_text) != source or \
       authoritative_review_verdict(review_text) != "PASS" or \
       _frontmatter_value(review_text, "private_policy_sha256") != policy_sha or \
       _frontmatter_value(review_text, "private_authority_sha256") != record.get("authority_sha256") or \
       _frontmatter_value(review_text, "controller_compile_command_sha256") != _private_compile_command_sha() or \
       _frontmatter_value(review_text, "controller_build_manifest_sha256") != artifact["manifest_sha256"] or \
       _frontmatter_value(review_text, "compiled_harness_sha256") != record.get("compiled_harness_sha256") or \
       _frontmatter_value(review_text, "private_contract_transcript_sha256") != record.get("contract_transcript_sha256") or \
       record.get("controller_compile_command_sha256") != _private_compile_command_sha() or \
       record.get("controller_build_manifest_sha256") != artifact["manifest_sha256"] or \
       record.get("controller_process_receipt_sha256") != artifact["manifest"]["process_receipt_sha256"] or \
       record.get("contract_sha256") != digest(read_source(CONTRACT)) or record.get("contract_result") != "pass" or \
       record.get("historical_09_19") != PRIVATE_ROUTE_POLICY["historical_09_19"] or \
       record.get("limits") != {"max_sessions_per_batch": 2, "session_deadline_ms_inclusive": 120000,
          "max_key_hold_ms": 1000, "permission_changes_allowed": False,
          "unowned_termination_allowed": False, "global_process_enumeration": False}:
        raise RecoveryError("private-readiness-stale-or-overclaimed")
    config_policy = child_consumer().private_config_bytes(route.install_root / "batch-config-policy")
    if record.get("config_policy_sha256") != digest(config_policy):
        raise RecoveryError("private-readiness-config-policy-stale")
    return record


def verify_private_route_readiness(route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    if route.readiness_path == PRIVATE_SUCCESSOR_READINESS:
        return verify_successor_readiness(route.readiness_path, route.clearance_path)
    if is_successor_private_route(route):
        return verify_successor_readiness(route.readiness_path, route.clearance_path)
    return verify_private_readiness(route)


def private_route_controller_identity(readiness: dict) -> tuple[str, str]:
    """Return the source-bound controller and build manifest for a known readiness schema."""
    if not isinstance(readiness, dict):
        raise RecoveryError("private-route-readiness-schema")
    schema = readiness.get("schema")
    if schema == "phase9-private-dispatch-readiness.v1":
        if "compiled_harness_sha256" in readiness or "controller_build_manifest_sha256" in readiness:
            raise RecoveryError("private-route-readiness-controller-identity-conflict")
        controller_sha, manifest_sha = readiness.get("controller_sha256"), readiness.get("build_manifest_sha256")
    elif schema == "genewhip-retroarch-private-readiness.v1":
        controller_sha, manifest_sha = readiness.get("compiled_harness_sha256"), \
            readiness.get("controller_build_manifest_sha256")
    else:
        raise RecoveryError("private-route-readiness-schema")
    if not isinstance(controller_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", controller_sha) or \
       not isinstance(manifest_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest_sha):
        raise RecoveryError("private-route-readiness-controller-identity")
    return controller_sha, manifest_sha


def private_route_request_discriminator_valid(request: dict, *, root: Path | None = None,
        authenticate_clearance: bool = True) -> bool:
    base = {"schema", "policy", "batch_id", "sequence", "first_audit_sha256", "private_root", "config",
        "app", "module", "fixture", "claim_root", "reservation_root", "reservation_owner",
        "reservation_token", "authority", "decision", "expected"}
    schema = request.get("schema") if isinstance(request, dict) else None
    if schema == "genewhip-private-route-request.v1":
        return set(request) == base
    if schema != "genewhip-private-route-request.v2" or \
       set(request) != base | {"dispatch_clearance_path", "dispatch_clearance_sha256", "runtime_dispatch"} or \
       request.get("runtime_dispatch") != ["prelaunch", "runtime", "action-refresh"]:
        return False
    path = request.get("dispatch_clearance_path")
    checksum = request.get("dispatch_clearance_sha256")
    expected = request.get("expected")
    route_paths = (path, expected.get("readiness_path") if isinstance(expected, dict) else None,
                   expected.get("review_path") if isinstance(expected, dict) else None)
    if not isinstance(path, str) or Path(path).is_absolute() or ".." in Path(path).parts or \
       not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
        return False
    if not authenticate_clearance:
        return all(isinstance(item, str) and not Path(item).is_absolute() and ".." not in Path(item).parts
                   for item in route_paths)
    try:
        clearance_path = ROOT / path
        if any(not isinstance(item, str) for item in route_paths):
            return False
        bound = private_route_paths(clearance_path=clearance_path,
                                    readiness_path=ROOT / route_paths[1],
                                    review_path=ROOT / route_paths[2])
        if tuple(private_route_relative_path(item) for item in bound) != route_paths:
            return False
        clearance_raw = read_source(clearance_path, limit=256 * 1024)
        return digest(clearance_raw) == checksum and \
            verify_dispatch_clearance(clearance_path)["status"] == "conditional-launch-only"
    except (OSError, RecoveryError, ValueError, json.JSONDecodeError):
        return False


def private_route_request_paths_match(request: dict, route: PrivateRouteContext) -> bool:
    if request.get("schema") == "genewhip-private-route-request.v1":
        return True
    expected = request.get("expected")
    return isinstance(expected, dict) and \
        request.get("dispatch_clearance_path") == private_route_relative_path(route.clearance_path) and \
        expected.get("readiness_path") == private_route_relative_path(route.readiness_path) and \
        expected.get("review_path") == private_route_relative_path(route.review_path)


def private_successor_dispatch_fields(route: PrivateRouteContext) -> dict:
    """Produce the exact dispatch binding consumed by Swift and its file-only admission mode."""
    clearance_raw = read_source(route.clearance_path, limit=256 * 1024)
    return {"dispatch_clearance_path": private_route_relative_path(route.clearance_path),
        "dispatch_clearance_sha256": digest(clearance_raw),
        "runtime_dispatch": ["prelaunch", "runtime", "action-refresh"]}


def private_route_request_from_values(route: PrivateRouteContext, *, batch_id: str, batch_root: Path,
        reservation_token: str, reservation_sha: str, config_raw: bytes, install: dict,
        install_record: dict, app_sha: str, module_sha: str, fixture_sha: str,
        source: dict[str, str]) -> dict:
    """Shared producer for a prepared route and a temporary admission request."""
    project_root = route.install_root.parents[1]
    module = project_root / "build/phase9-regression/genewhip_libretro.dylib"
    fixture = project_root / "fixtures/independent-game-v2/game.bin"
    expected = {"app_sha256": app_sha, "module_sha256": module_sha,
        "fixture_sha256": fixture_sha, "config_sha256": digest(config_raw),
        "install_manifest_sha256": install["manifest_sha256"],
        "install_manifest_file_sha256": install_record["manifest_file_sha256"],
        "reservation_sha256": reservation_sha,
        "authority_sha256": digest(read_source(route.authority_path)),
        "review_sha256": digest(read_source(route.review_path)),
        "readiness_sha256": digest(read_source(route.readiness_path)),
        "portable_marker_sha256": install_record["portable_marker_sha256"],
        "source_sha256": digest(json.dumps(source, sort_keys=True).encode())}
    request = {"schema": "genewhip-private-route-request.v2" if is_successor_private_route(route) else
               "genewhip-private-route-request.v1", "policy": "D-22",
        "batch_id": batch_id, "sequence": 1, "first_audit_sha256": None,
        "private_root": str(batch_root), "config": str(batch_root / "retroarch.cfg"),
        "app": install["app_executable"], "module": module.as_posix(), "fixture": fixture.as_posix(),
        "claim_root": str(batch_root / "claims"), "reservation_root": str(route.install_root),
        "reservation_owner": batch_id, "reservation_token": reservation_token,
        "authority": PRIVATE_ROUTE_POLICY, "decision": PRIVATE_ROUTE_POLICY | expected,
        "expected": expected}
    if is_successor_private_route(route):
        request.update(private_successor_dispatch_fields(route))
        expected.update({"readiness_path": private_route_relative_path(route.readiness_path),
                         "review_path": private_route_relative_path(route.review_path)})
        request["decision"] = PRIVATE_ROUTE_POLICY | expected
    return request


def prepare_private_route_batch(repair_path: Path | None = None,
                                route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    readiness = verify_private_route_readiness(route)
    private_route_controller_identity(readiness)
    install_record = checked_json(route.install_root / "install-record.json")
    install = validate_private_install(install_record, root=route.install_root,
                                       allow_synthetic=route.synthetic)
    batch_id = uuid.uuid4().hex
    batch_root = route.install_root / "batches" / batch_id
    batches = batch_root.parent
    if not batches.exists():
        batches.mkdir(mode=0o700)
    _validate_owned_root(batches)
    def check_repair_gate(new_reservation: tuple[str, str] | None = None) -> list[dict]:
        events = private_batch_ledger_events(route.ledger_path)
        repair = checked_json(repair_path) if repair_path else None
        source_now = digest(json.dumps(source_digests(), sort_keys=True).encode())
        review_now = digest(read_source(route.review_path))
        readiness_now = digest(read_source(route.readiness_path))
        validate_private_route_batch_repair_record(events, repair, route, readiness,
            current_source=source_now, review_sha=review_now, readiness_sha=readiness_now,
            new_reservation=new_reservation)
        return events
    check_repair_gate()
    with acquire_route_reservation(route.install_root, batch_id) as token:
        try:
            # Serialize the post-acquisition proof against supported lease and
            # ledger mutation until both historical-root and active-owner
            # checks have completed.
            with route_reservation_mutation_lock(route.install_root):
                with private_batch_ledger_mutation_lock(route.ledger_path):
                    ledger_events_now = check_repair_gate((batch_id, token))
        except Exception:
            release_unlaunched_route_reservation(route.install_root, batch_id, token, batch_root)
            raise
        batch_root.mkdir(mode=0o700)
        try:
            for name in ("claims", "config", "home", "overrides", "remaps", "autoconfig", "savefiles", "states", "system",
                         "screenshots", "cache", "playlists", "recordings", "cheats", "history",
                         "core-options", "logs"):
                (batch_root / name).mkdir(mode=0o700)
            consumer = child_consumer()
            config = consumer.private_config_bytes(batch_root)
            write_bytes_exclusive(batch_root / "retroarch.cfg", config)
            source = source_digests()
            reservation_sha = validate_route_reservation(route.install_root, batch_id, token)
            project_root = route.install_root.parents[1]
            module = project_root / "build/phase9-regression/genewhip_libretro.dylib"
            fixture = project_root / "fixtures/independent-game-v2/game.bin"
            app_sha = digest(read_source(Path(install["app_executable"]), limit=2 * 1024 * 1024 * 1024)) \
                if route.synthetic else consumer.PINNED_APP
            module_sha = digest(read_source(module, limit=2 * 1024 * 1024 * 1024)) \
                if route.synthetic else consumer.PINNED_MODULE
            fixture_sha = digest(read_source(fixture, limit=2 * 1024 * 1024 * 1024)) \
                if route.synthetic else consumer.PINNED_ROM
            request = private_route_request_from_values(route, batch_id=batch_id, batch_root=batch_root,
                reservation_token=token, reservation_sha=reservation_sha, config_raw=config,
                install=install, install_record=install_record, app_sha=app_sha, module_sha=module_sha,
                fixture_sha=fixture_sha, source=source)
            with route_reservation_mutation_lock(route.install_root):
                write_exclusive(batch_root / "request-1.json", request)
                write_exclusive(batch_root / "claims/claim-1.json", {"schema": "private-route-claim.v1",
                    "batch_id": batch_id, "sequence": 1, "state": "available", "synthetic": route.synthetic})
                # Recheck the exact lease after durable request/claim writes, while the
                # mutation lock excludes supported concurrent release/replacement.
                validate_route_reservation(route.install_root, batch_id, token)
                append_private_batch_event({"event": "prepared", "batch_id": batch_id,
                    "status": "pending", "source_sha256": request["expected"]["source_sha256"],
                    "result_sha256": digest(read_source(batch_root / "request-1.json")),
                    "launch_state": "not_invoked"}, route.ledger_path)
            return {"status": "prepared", "batch_id": batch_id,
                "request": str(batch_root / "request-1.json"), "acceptance_eligible": False,
                "native_activity": "none", "synthetic": route.synthetic}
        except Exception:
            # Keep failed preparation and its reservation for attribution; no auto-repair.
            raise


def private_batch_ledger_events(ledger_path: Path | None = None, *, deadline: float | None = None) -> list[dict]:
    ledger_path = ledger_path if ledger_path is not None else PRIVATE_BATCH_LEDGER
    if not os.path.lexists(ledger_path):
        return []
    value = checked_json(ledger_path, deadline=deadline)
    if set(value) != {"schema", "events"} or value.get("schema") != "phase9-private-route-batch-ledger.v1" or \
       not isinstance(value.get("events"), list):
        raise RecoveryError("private-batch-ledger-schema")
    return value["events"]


def append_private_batch_event_preserving_history(event: dict, ledger_path: Path) -> None:
    """Append one event while retaining every byte of the existing event prefix."""
    info = ledger_path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
       stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
        raise RecoveryError("private-batch-ledger-file-unsafe")
    original = read_source(ledger_path, limit=4 * 1024 * 1024)
    value = json.loads(original, object_pairs_hook=_unique)
    if set(value) != {"schema", "events"} or \
       value.get("schema") != "phase9-private-route-batch-ledger.v1" or \
       not isinstance(value.get("events"), list):
        raise RecoveryError("private-batch-ledger-schema")
    if any(item.get("batch_id") == event.get("batch_id") and item.get("event") == event.get("event")
           for item in value["events"]):
        raise RecoveryError("private-batch-ledger-replay")
    close = original.rfind(b"]")
    if close < 0:
        raise RecoveryError("private-batch-ledger-json-invalid")
    encoded = json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")
    insertion = (b"," if value["events"] else b"") + encoded
    updated = original[:close] + insertion + original[close:]
    if json.loads(updated, object_pairs_hook=_unique)["events"] != value["events"] + [event]:
        raise RecoveryError("private-batch-ledger-append-invalid")
    current = ledger_path.lstat()
    if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != \
       (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
        raise RecoveryError("private-batch-ledger-changed-before-append")
    temp = ledger_path.with_name(f".{ledger_path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
    try:
        write_bytes_exclusive(temp, updated)
        os.replace(temp, ledger_path)
        dfd = os.open(ledger_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temp.unlink()


@contextlib.contextmanager
def private_batch_ledger_mutation_lock(ledger_path: Path):
    lock = ledger_path.with_suffix(".lock")
    fd = None
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError as exc:
        raise RecoveryError("private-batch-ledger-busy-or-stale-lock") from exc
    identity = os.fstat(fd)
    try:
        os.write(fd, b"locked\n")
        os.fsync(fd)
        yield
    finally:
        if fd is not None:
            os.close(fd)
        with contextlib.suppress(FileNotFoundError):
            current = lock.lstat()
            if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                lock.unlink()


def append_private_batch_event(event: dict, ledger_path: Path | None = None) -> None:
    ledger_path = ledger_path if ledger_path is not None else PRIVATE_BATCH_LEDGER
    with private_batch_ledger_mutation_lock(ledger_path):
        events = private_batch_ledger_events(ledger_path)
        if any(item.get("batch_id") == event.get("batch_id") and item.get("event") == event.get("event")
               for item in events):
            raise RecoveryError("private-batch-ledger-replay")
        events.append(event)
        write_replace(ledger_path, {"schema": "phase9-private-route-batch-ledger.v1", "events": events})


def finalize_private_batch_event(batch_id: str, outcome: str, failure_class: str | None,
                                 source_sha256: str, result_sha256: str,
                                 cleanup_resolution: str, launch_state: str,
                                 ledger_path: Path | None = None,
                                 cleanup_evidence_sha256: str | None = None) -> None:
    ledger_path = ledger_path if ledger_path is not None else PRIVATE_BATCH_LEDGER
    lock = ledger_path.with_suffix(".lock")
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError as exc:
        raise RecoveryError("private-batch-ledger-busy-or-stale-lock") from exc
    try:
        os.write(fd, b"locked\n"); os.fsync(fd)
        events = private_batch_ledger_events(ledger_path)
        terminal = {"event": "audit", "batch_id": batch_id,
            "status": "pass" if outcome == "pass" else "no-go", "outcome": outcome,
            "failure_class": failure_class or "unclassified", "source_sha256": source_sha256,
            "result_sha256": result_sha256, "cleanup_resolution": cleanup_resolution,
            "cleanup_evidence_sha256": cleanup_evidence_sha256 if cleanup_evidence_sha256 is not None else
                (result_sha256 if cleanup_resolution in {"confirmed", "not_needed"} else None),
            "launch_state": launch_state}
        if cleanup_resolution == "current_absence_observed":
            terminal["current_absence_reconciliation_sha256"] = cleanup_evidence_sha256
        prior = next((i for i, item in enumerate(events)
                      if item.get("event") == "audit" and item.get("batch_id") == batch_id), None)
        if prior is not None:
            if events[prior] != terminal:
                raise RecoveryError("private-batch-ledger-terminal-replay")
            return
        match = next((i for i, item in enumerate(events)
                      if item.get("event") == "prepared" and item.get("batch_id") == batch_id), None)
        if match is None or events[match].get("status") != "pending":
            raise RecoveryError("private-batch-ledger-terminal-replay")
        events[match] = terminal
        write_replace(ledger_path, {"schema": "phase9-private-route-batch-ledger.v1", "events": events})
    finally:
        os.close(fd)
        with contextlib.suppress(FileNotFoundError):
            lock.unlink()


def validate_private_batch_repair_gate(events: list[dict], repair: dict | None, current_source: str,
                                       readiness: dict, review_sha: str, readiness_sha: str,
                                       reconciliation: dict | None = None,
                                       reconciled_tail: dict | None = None) -> bool:
    if not events:
        return repair is None
    previous = reconciled_tail.get("predecessor") if reconciled_tail is not None else events[-1]
    if not isinstance(previous, dict):
        return False
    if previous.get("event") != "audit" or previous.get("status") != "no-go" or \
       not isinstance(previous.get("failure_class"), str) or previous["failure_class"] in {"", "unclassified"}:
        return False
    cleanup = previous.get("cleanup_resolution")
    if cleanup not in {"confirmed", "not_needed", "current_absence_observed"} or \
       previous.get("cleanup_evidence_sha256") != previous.get("result_sha256") or \
       (cleanup == "not_needed" and previous.get("launch_state") != "not_invoked"):
        return False
    if previous.get("failure_class") == "session_timeout" and previous.get("launch_state") == "started" and \
       cleanup != "current_absence_observed":
        return False
    if cleanup == "current_absence_observed":
        if previous.get("outcome") != "no-go" or previous.get("failure_class") != "session_timeout" or \
           previous.get("launch_state") != "started" or not validate_private_timeout_reconciliation_record(
                reconciliation, batch_id=previous.get("batch_id"), expected_sha=previous.get("result_sha256")) or \
           reconciliation.get("source_sha256") != previous.get("source_sha256") or \
           previous.get("current_absence_reconciliation_sha256") != previous.get("result_sha256"):
            return False
    contract_sha256 = private_batch_repair_contract_digest(readiness)
    required = {"schema", "predecessor_batch_id", "predecessor_result_sha256", "predecessor_cleanup_sha256",
        "predecessor_cleanup_resolution", "failure_class", "source_before_sha256", "source_after_sha256",
        "correction_summary", "review_sha256", "readiness_sha256", "contract_sha256"}
    if reconciled_tail is not None:
        if reconciled_tail.get("kind") != "reboot-reconciliation-chain":
            required |= {"predispatch_batch_id", "predispatch_prepared_event_sha256",
                "predispatch_reconciliation_event_sha256", "predispatch_reconciliation_path",
                "predispatch_reconciliation_sha256"}
        if reconciled_tail.get("kind") == "consumer-chain":
            required |= {"consumer_predispatch_batch_id", "consumer_predispatch_prepared_event_sha256",
                "consumer_predispatch_reconciliation_event_sha256", "consumer_predispatch_reconciliation_path",
                "consumer_predispatch_reconciliation_sha256", "consumer_predispatch_source_archive_sha256",
                "consumer_predispatch_source_commit", "consumer_predispatch_source_set_id"}
        if reconciled_tail.get("kind") in {"dispatch-hold-chain", "dispatch-hold-abort-chain"}:
            required |= {"consumer_predispatch_batch_id", "consumer_predispatch_prepared_event_sha256",
                "consumer_predispatch_reconciliation_event_sha256", "consumer_predispatch_reconciliation_path",
                "consumer_predispatch_reconciliation_sha256", "consumer_predispatch_source_archive_sha256",
                "consumer_predispatch_source_commit", "consumer_predispatch_source_set_id",
                "dispatch_hold_batch_id", "dispatch_hold_prepared_event_sha256",
                "dispatch_hold_reconciliation_event_sha256", "dispatch_hold_reconciliation_path",
                "dispatch_hold_reconciliation_sha256", "dispatch_hold_source_archive_sha256",
                "dispatch_hold_source_commit", "dispatch_hold_source_set_id"}
        if reconciled_tail.get("kind") == "reboot-reconciliation-chain":
            required |= {"reboot_reconciliation_path", "reboot_reconciliation_sha256",
                "reboot_reconciliation_event_sha256", "reboot_ledger_prefix_sha256",
                "reboot_ledger_prefix_event_count"}
        if reconciled_tail.get("kind") == "dispatch-hold-abort-chain":
            required |= {"preparation_abort_path", "preparation_abort_sha256"}
    expected_schema = ("phase9-private-route-repair.v3" if reconciled_tail is not None and
        reconciled_tail.get("kind") == "consumer-chain" else
        "phase9-private-route-repair.v5" if reconciled_tail is not None and
        reconciled_tail.get("kind") == "dispatch-hold-abort-chain" else
        "phase9-private-route-repair.v6" if reconciled_tail is not None and
        reconciled_tail.get("kind") == "reboot-reconciliation-chain" else
        "phase9-private-route-repair.v4" if reconciled_tail is not None and
        reconciled_tail.get("kind") == "dispatch-hold-chain" else
        "phase9-private-route-repair.v2" if reconciled_tail is not None else
        "phase9-private-route-repair.v1")
    return isinstance(repair, dict) and set(repair) == required and \
        repair.get("schema") == expected_schema and \
        repair.get("predecessor_batch_id") == previous.get("batch_id") and \
        repair.get("predecessor_result_sha256") == previous.get("result_sha256") and \
        repair.get("predecessor_cleanup_sha256") == previous.get("cleanup_evidence_sha256") and \
        repair.get("predecessor_cleanup_resolution") == cleanup and \
        repair.get("failure_class") == previous.get("failure_class") and \
        repair.get("source_before_sha256") == previous.get("source_sha256") and \
        repair.get("source_after_sha256") == current_source and current_source != previous.get("source_sha256") and \
        isinstance(repair.get("correction_summary"), str) and bool(repair["correction_summary"].strip()) and \
        repair.get("review_sha256") == review_sha and repair.get("readiness_sha256") == readiness_sha and \
        contract_sha256 is not None and repair.get("contract_sha256") == contract_sha256 and \
        (reconciled_tail is None or all(repair.get(key) == value for key, value in
            reconciled_tail.get("repair_fields", {}).items()))


def private_audited_predecessor_cleanup(previous: dict, route: PrivateRouteContext) -> dict | None:
    """Recompute original cleanup evidence for the selected audited predecessor."""
    cleanup = previous.get("cleanup_resolution")
    if cleanup != "current_absence_observed":
        return None
    batch_id = previous.get("batch_id")
    if not isinstance(batch_id, str) or batch_id not in _PRIVATE_TIMEOUT_RECONCILIATIONS:
        raise RecoveryError("private-route-current-absence-reconciliation-unreviewed")
    # The e4 proof is deliberately anchored to its original retained route.
    # Other predispatch/dispatch proof batches may be read from an isolated
    # copied fixture during synthetic full-chain contracts.
    predecessor_root = (PRIVATE_INSTALL_ROOT if batch_id in _PRIVATE_TIMEOUT_RECONCILIATIONS else
                        private_route_historical_root(route)) / "batches" / batch_id
    stored = checked_json(predecessor_root / "current-cleanup-reconciliation.json")
    actual, request = _private_timeout_reconciliation_artifacts(ROOT, predecessor_root)
    actual_sha = digest(json.dumps(actual, sort_keys=True, separators=(",", ":")).encode())
    if stored != actual or actual_sha != previous.get("current_absence_reconciliation_sha256") or \
       actual_sha != previous.get("cleanup_evidence_sha256") or actual_sha != previous.get("result_sha256") or \
       request.get("batch_id") != batch_id or request.get("expected", {}).get("source_sha256") != \
           previous.get("source_sha256") or not validate_private_timeout_reconciliation_record(
               stored, batch_id=batch_id, expected_sha=actual_sha):
        raise RecoveryError("private-route-current-absence-reconciliation-stale")
    return stored


def private_reboot_predecessor_cleanup(previous: dict, route: PrivateRouteContext) -> dict | None:
    """Retain the authenticated historical cleanup for reboot repair chains."""
    return private_audited_predecessor_cleanup(previous, route) \
        if previous.get("cleanup_resolution") == "current_absence_observed" else None


def validate_private_route_batch_repair_record(events: list[dict], repair: dict | None,
                                               route: PrivateRouteContext, readiness: dict, *,
                                               current_source: str, review_sha: str,
                                               readiness_sha: str,
                                               new_reservation: tuple[str, str] | None = None) -> None:
    """Validate the exact ledger tail, historical cleanup and conditional repair joins."""
    current_abort_binding = private_route_uses_09_41_abort_binding(route)
    lease_path = route.install_root / "route-reservation.json"
    if new_reservation is None:
        if os.path.lexists(lease_path):
            raise RecoveryError("private-route-repair-reservation-held")
    else:
        owner, token = new_reservation
        validate_route_reservation(route.install_root, owner, token)
        owner, token = new_reservation
        validate_route_reservation(route.install_root, owner, token)

    if not events:
        if not validate_private_batch_repair_gate(events, repair, current_source, readiness,
                                                  review_sha, readiness_sha):
            raise RecoveryError("private-route-batch-repair-gate")
        return

    reconciled_tail = None
    reconciliation = None
    if events[-1].get("event") == "audit":
        previous = events[-1]
        if previous.get("cleanup_resolution") == "current_absence_observed":
            reconciliation = private_audited_predecessor_cleanup(previous, route)
    else:
        if events[-1].get("event") == "dispatch-hold-reboot-reconciled":
            if not current_abort_binding or len(events) != 13:
                raise RecoveryError("private-route-reboot-repair-chain-invalid")
            reboot_event, prepared = events[-1], events[-2]
            if prepared.get("event") != "prepared" or prepared.get("batch_id") != PRIVATE_REBOOT_BATCH_ID or \
               prepared.get("result_sha256") != PRIVATE_REBOOT_REQUEST_SHA256 or \
               reboot_event.get("batch_id") != PRIVATE_REBOOT_BATCH_ID or \
               reboot_event.get("outcome") != "no-go" or reboot_event.get("acceptance_eligible") is not False or \
               reboot_event.get("terminal_resolution") != "terminated-by-host-reboot" or \
               any(reboot_event.get(key) != "unknown" for key in
                   ("app_child_identity", "app_child_activity", "normal_exit", "original_reap")):
                raise RecoveryError("private-route-reboot-repair-event-invalid")
            reconciliation_path = PRIVATE_REBOOT_RECONCILIATION.relative_to(ROOT).as_posix()
            reconciliation_raw = read_source(PRIVATE_REBOOT_RECONCILIATION, limit=256 * 1024)
            reconciliation_record = checked_json(PRIVATE_REBOOT_RECONCILIATION)
            if reconciliation_record.get("status") != "reconciled-released" or \
               reconciliation_record.get("reservation") != "released-exact-owned-lease" or \
               reconciliation_record.get("reconciliation_event_sha256") != digest(json.dumps(
                   reboot_event, sort_keys=True, separators=(",", ":")).encode()) or \
               reconciliation_record.get("evidence", {}).get("ledger_prefix_event_count") != 11 or \
               digest(json.dumps(events[:11], sort_keys=True, separators=(",", ":")).encode()) != \
                   reconciliation_record.get("evidence", {}).get("ledger_prefix_sha256"):
                raise RecoveryError("private-route-reboot-reconciliation-chain-invalid")
            old_predecessor = events[4]
            if old_predecessor.get("event") != "audit":
                raise RecoveryError("private-route-reboot-predecessor-invalid")
            reconciled_tail = {"kind": "reboot-reconciliation-chain", "predecessor": old_predecessor,
                "repair_fields": {"reboot_reconciliation_path": reconciliation_path,
                    "reboot_reconciliation_sha256": digest(reconciliation_raw),
                    "reboot_reconciliation_event_sha256": digest(json.dumps(reboot_event, sort_keys=True,
                        separators=(",", ":")).encode()),
                    "reboot_ledger_prefix_sha256": reconciliation_record["evidence"]["ledger_prefix_sha256"],
                    "reboot_ledger_prefix_event_count": 11}}
            reconciliation = private_reboot_predecessor_cleanup(old_predecessor, route)
        elif events[-1].get("event") == "dispatch-hold-reconciled":
            if len(events) < 7:
                raise RecoveryError("private-route-batch-repair-dispatch-chain-short")
            predecessor, prepared31, reconciled31, prepared34, reconciled34, prepared38, reconciled38 = events[-7:]
            if predecessor.get("event") != "audit" or prepared31.get("event") != "prepared" or \
               reconciled31.get("event") != "predispatch-reconciled" or prepared34.get("event") != "prepared" or \
               reconciled34.get("event") != "predispatch-reconciled" or prepared38.get("event") != "prepared" or \
               reconciled38.get("event") != "dispatch-hold-reconciled" or \
               prepared31.get("batch_id") != PRIVATE_PREDISPATCH_BATCH_ID or \
               reconciled31.get("batch_id") != PRIVATE_PREDISPATCH_BATCH_ID or \
               prepared34.get("batch_id") != PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID or \
               reconciled34.get("batch_id") != PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID or \
               prepared38.get("batch_id") != PRIVATE_DISPATCH_HOLD_BATCH_ID or \
               reconciled38.get("batch_id") != PRIVATE_DISPATCH_HOLD_BATCH_ID:
                raise RecoveryError("private-route-batch-repair-dispatch-chain-order")
            if len([event for event in events if event.get("batch_id") == PRIVATE_PREDISPATCH_BATCH_ID]) != 2 or \
               len([event for event in events if event.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID]) != 2 or \
               len([event for event in events if event.get("batch_id") == PRIVATE_DISPATCH_HOLD_BATCH_ID]) != 2 or \
               len([event for event in events if event.get("event") == "audit" and
                    event.get("batch_id") == predecessor.get("batch_id")]) != 1:
                raise RecoveryError("private-route-batch-repair-dispatch-chain-duplicate-or-extra")
            path31 = PRIVATE_PREDISPATCH_RECONCILIATION.relative_to(ROOT).as_posix()
            path34 = PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION.relative_to(ROOT).as_posix()
            path38 = PRIVATE_DISPATCH_HOLD_RECONCILIATION.relative_to(ROOT).as_posix()
            raw31 = read_source(ROOT / path31, limit=256 * 1024)
            raw34 = read_source(ROOT / path34, limit=256 * 1024)
            raw38 = read_source(ROOT / path38, limit=256 * 1024)
            sha31, sha34, sha38 = digest(raw31), digest(raw34), digest(raw38)
            expected_repair_schema = "phase9-private-route-repair.v5" if current_abort_binding else \
                "phase9-private-route-repair.v4"
            if not isinstance(repair, dict) or repair.get("schema") != expected_repair_schema or \
               repair.get("predispatch_reconciliation_path") != path31 or \
               repair.get("consumer_predispatch_reconciliation_path") != path34 or \
               repair.get("dispatch_hold_reconciliation_path") != path38 or \
               repair.get("predispatch_reconciliation_sha256") != sha31 or \
               repair.get("consumer_predispatch_reconciliation_sha256") != sha34 or \
               repair.get("dispatch_hold_reconciliation_sha256") != sha38:
                raise RecoveryError("private-route-batch-repair-dispatch-record-binding")
            verify_private_predispatch_reconciliation_facts(ROOT / path31, route,
                check_reservation_absent=new_reservation is None)
            verify_private_consumer_predispatch_reconciliation(ROOT / path34, route,
                new_reservation=new_reservation)
            if route.synthetic:
                verify_private_dispatch_hold_reconciliation(ROOT / path38, route,
                    new_reservation=new_reservation)
            else:
                # The current route readiness was verified by the caller. The
                # old 09-38 reconciliation is bound to its 09-39 archive and
                # must not be recomputed from today's source or review paths.
                verify_private_dispatch_hold_historical_facts(ROOT / path38, route,
                    new_reservation=new_reservation)
            reconciliation = private_audited_predecessor_cleanup(predecessor, route) \
                if predecessor.get("cleanup_resolution") == "current_absence_observed" else None
            facts34, facts38 = checked_json(ROOT / path34), checked_json(ROOT / path38)
            repair_fields = {
                "predispatch_batch_id": PRIVATE_PREDISPATCH_BATCH_ID,
                "predispatch_prepared_event_sha256": digest(json.dumps(prepared31, sort_keys=True,
                    separators=(",", ":")).encode()),
                "predispatch_reconciliation_event_sha256": digest(json.dumps(reconciled31, sort_keys=True,
                    separators=(",", ":")).encode()),
                "predispatch_reconciliation_path": path31, "predispatch_reconciliation_sha256": sha31,
                "consumer_predispatch_batch_id": PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
                "consumer_predispatch_prepared_event_sha256": digest(json.dumps(prepared34, sort_keys=True,
                    separators=(",", ":")).encode()),
                "consumer_predispatch_reconciliation_event_sha256": digest(json.dumps(reconciled34,
                    sort_keys=True, separators=(",", ":")).encode()),
                "consumer_predispatch_reconciliation_path": path34,
                "consumer_predispatch_reconciliation_sha256": sha34,
                "consumer_predispatch_source_archive_sha256": facts34["source_archive_sha256"],
                "consumer_predispatch_source_commit": facts34["source_commit"],
                "consumer_predispatch_source_set_id": facts34["source_set_id"],
                "dispatch_hold_batch_id": PRIVATE_DISPATCH_HOLD_BATCH_ID,
                "dispatch_hold_prepared_event_sha256": digest(json.dumps(prepared38, sort_keys=True,
                    separators=(",", ":")).encode()),
                "dispatch_hold_reconciliation_event_sha256": digest(json.dumps(reconciled38,
                    sort_keys=True, separators=(",", ":")).encode()),
                "dispatch_hold_reconciliation_path": path38,
                "dispatch_hold_reconciliation_sha256": sha38,
                "dispatch_hold_source_archive_sha256": facts38["source_archive_sha256"],
                "dispatch_hold_source_commit": facts38["source_commit"],
                "dispatch_hold_source_set_id": facts38["source_set_id"]}
            repair_kind = "dispatch-hold-chain"
            if current_abort_binding:
                # The old ledger and 09-38 reconciliation remain immutable.
                # Bind the newly authenticated unbatched abort independently
                # in the current repair record; never append it as a batch.
                verify_private_preparation_abort_record(PRIVATE_09_40_PREPARATION_ABORT_RESULT, route)
                abort_path = PRIVATE_09_40_PREPARATION_ABORT_RESULT.relative_to(ROOT).as_posix()
                abort_raw = read_source(ROOT / abort_path, limit=256 * 1024)
                repair_fields.update({"preparation_abort_path": abort_path,
                    "preparation_abort_sha256": digest(abort_raw)})
                repair_kind = "dispatch-hold-abort-chain"
            reconciled_tail = {"kind": repair_kind, "predecessor": predecessor,
                "repair_fields": repair_fields}
        elif events[-1].get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID:
            if len(events) < 5:
                raise RecoveryError("private-route-batch-repair-chain-short")
            predecessor, prepared31, reconciled31, prepared34, reconciled34 = events[-5:]
            if predecessor.get("event") != "audit" or prepared31.get("event") != "prepared" or \
               reconciled31.get("event") != "predispatch-reconciled" or prepared34.get("event") != "prepared" or \
               reconciled34.get("event") != "predispatch-reconciled" or \
               prepared31.get("batch_id") != PRIVATE_PREDISPATCH_BATCH_ID or \
               reconciled31.get("batch_id") != PRIVATE_PREDISPATCH_BATCH_ID or \
               prepared34.get("batch_id") != PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID or \
               reconciled34.get("batch_id") != PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID:
                raise RecoveryError("private-route-batch-repair-chain-order")
            if len([event for event in events if event.get("batch_id") == PRIVATE_PREDISPATCH_BATCH_ID]) != 2 or \
               len([event for event in events if event.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID]) != 2 or \
               len([event for event in events if event.get("event") == "audit" and
                    event.get("batch_id") == predecessor.get("batch_id")]) != 1:
                raise RecoveryError("private-route-batch-repair-chain-duplicate-or-extra")
            path31 = PRIVATE_PREDISPATCH_RECONCILIATION.relative_to(ROOT).as_posix()
            path34 = PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION.relative_to(ROOT).as_posix()
            raw31 = read_source(ROOT / path31, limit=256 * 1024)
            raw34 = read_source(ROOT / path34, limit=256 * 1024)
            sha31, sha34 = digest(raw31), digest(raw34)
            if not isinstance(repair, dict) or repair.get("schema") != "phase9-private-route-repair.v3" or \
               repair.get("predispatch_reconciliation_path") != path31 or \
               repair.get("consumer_predispatch_reconciliation_path") != path34 or \
               repair.get("predispatch_reconciliation_sha256") != sha31 or \
               repair.get("consumer_predispatch_reconciliation_sha256") != sha34:
                raise RecoveryError("private-route-batch-repair-chain-record-binding")
            verify_private_predispatch_reconciliation_facts(ROOT / path31, route,
                check_reservation_absent=new_reservation is None)
            verify_private_consumer_predispatch_reconciliation(ROOT / path34, route,
                new_reservation=new_reservation)
            reconciliation = private_audited_predecessor_cleanup(predecessor, route) \
                if predecessor.get("cleanup_resolution") == "current_absence_observed" else None
            facts34 = checked_json(ROOT / path34)
            reconciled_tail = {"kind": "consumer-chain", "predecessor": predecessor, "repair_fields": {
                "predispatch_batch_id": PRIVATE_PREDISPATCH_BATCH_ID,
                "predispatch_prepared_event_sha256": digest(json.dumps(prepared31, sort_keys=True,
                    separators=(",", ":")).encode()),
                "predispatch_reconciliation_event_sha256": digest(json.dumps(reconciled31, sort_keys=True,
                    separators=(",", ":")).encode()),
                "predispatch_reconciliation_path": path31, "predispatch_reconciliation_sha256": sha31,
                "consumer_predispatch_batch_id": PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
                "consumer_predispatch_prepared_event_sha256": digest(json.dumps(prepared34, sort_keys=True,
                    separators=(",", ":")).encode()),
                "consumer_predispatch_reconciliation_event_sha256": digest(json.dumps(reconciled34, sort_keys=True,
                    separators=(",", ":")).encode()),
                "consumer_predispatch_reconciliation_path": path34,
                "consumer_predispatch_reconciliation_sha256": sha34,
                "consumer_predispatch_source_archive_sha256": facts34["source_archive_sha256"],
                "consumer_predispatch_source_commit": facts34["source_commit"],
                "consumer_predispatch_source_set_id": facts34["source_set_id"]}}
        else:
            if len(events) < 3:
                raise RecoveryError("private-route-batch-repair-tail-invalid")
            prepared_event, reconciliation_event = events[-2], events[-1]
            previous = events[-3]
            batch_id = PRIVATE_PREDISPATCH_BATCH_ID
            if previous.get("event") != "audit" or prepared_event.get("event") != "prepared" or \
               reconciliation_event.get("event") != "predispatch-reconciled" or \
               prepared_event.get("batch_id") != batch_id or reconciliation_event.get("batch_id") != batch_id:
                raise RecoveryError("private-route-batch-repair-tail-invalid")
            all_for_suffix = [event for event in events if event.get("batch_id") == batch_id]
            if all_for_suffix != [prepared_event, reconciliation_event] or \
               len([event for event in events if event.get("event") == "audit" and
                    event.get("batch_id") == previous.get("batch_id")]) != 1:
                raise RecoveryError("private-route-batch-repair-tail-duplicate-or-reordered")
            expected_path = PRIVATE_PREDISPATCH_RECONCILIATION.relative_to(ROOT).as_posix()
            if not isinstance(repair, dict) or repair.get("schema") != "phase9-private-route-repair.v2" or \
               repair.get("predispatch_reconciliation_path") != expected_path:
                raise RecoveryError("private-route-batch-repair-reconciliation-path")
            reconciliation_path = ROOT / expected_path
            raw_reconciliation = read_source(reconciliation_path, limit=256 * 1024)
            reconciliation_sha = digest(raw_reconciliation)
            if repair.get("predispatch_reconciliation_sha256") != reconciliation_sha:
                raise RecoveryError("private-route-batch-repair-reconciliation-stale")
            verify_private_predispatch_reconciliation_facts(reconciliation_path, route,
                check_reservation_absent=new_reservation is None)
            reconciliation = private_audited_predecessor_cleanup(previous, route) \
                if previous.get("cleanup_resolution") == "current_absence_observed" else None
            reconciled_tail = {"predecessor": previous, "repair_fields": {
                "predispatch_batch_id": batch_id,
                "predispatch_prepared_event_sha256": digest(json.dumps(prepared_event, sort_keys=True,
                    separators=(",", ":")).encode()),
                "predispatch_reconciliation_event_sha256": digest(json.dumps(reconciliation_event, sort_keys=True,
                    separators=(",", ":")).encode()),
                "predispatch_reconciliation_path": expected_path,
                "predispatch_reconciliation_sha256": reconciliation_sha}}

    if not validate_private_batch_repair_gate(events, repair, current_source, readiness,
            review_sha, readiness_sha, reconciliation, reconciled_tail):
        raise RecoveryError("private-route-batch-repair-gate")


def verify_private_batch_repair_record(record_path: Path,
                                       route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    readiness = verify_private_route_readiness(route)
    path = Path(record_path)
    if not path.is_absolute():
        path = ROOT / path
    path = _route_artifact_path(path, PHASE / "09-35-REPAIR.json")
    repair = checked_json(path)
    events = private_batch_ledger_events(route.ledger_path)
    current_source = digest(json.dumps(source_digests(), sort_keys=True).encode())
    review_sha, readiness_sha = digest(read_source(route.review_path)), digest(read_source(route.readiness_path))
    install_record = checked_json(route.install_root / "install-record.json")
    validate_private_install(install_record, root=route.install_root, allow_synthetic=route.synthetic)
    validate_private_route_batch_repair_record(events, repair, route, readiness,
        current_source=current_source, review_sha=review_sha, readiness_sha=readiness_sha)
    return {"status": "repair-record-verified", "acceptance_eligible": False,
        "native_activity": "none", "reservation": "absent", "native_hold": "preserved"}


def private_batch_repair_contract_digest(readiness: dict) -> str | None:
    """Return the passing contract digest bound by a verified readiness record."""
    if not isinstance(readiness, dict):
        return None
    if readiness.get("schema") == "phase9-private-dispatch-readiness.v1":
        if readiness.get("status") != "conditional-launch-only" or \
           readiness.get("acceptance_eligible") is not False or readiness.get("native_activity") != "none" or \
           readiness.get("permissions") != "not-queried" or readiness.get("owned_child") != "not-launched" or \
           readiness.get("window") != "not-observed" or readiness.get("focus") != "unknown" or \
           readiness.get("runtime") != {"dispatch": "not-observed", "child": "not-observed",
                                         "window": "not-observed"}:
            return None
        contract_sha256 = readiness.get("transcript_sha256")
    elif readiness.get("status") == "conditional-private-route-only" and \
         readiness.get("contract_result") == "pass":
        contract_sha256 = readiness.get("contract_sha256")
    else:
        return None
    return contract_sha256 if isinstance(contract_sha256, str) and \
        re.fullmatch(r"[a-f0-9]{64}", contract_sha256) else None


def validate_private_timeout_reconciliation_record(record: dict | None, *, batch_id: str,
                                                   expected_sha: str) -> bool:
    """Accept current owned-PID absence for lease repair without inventing historical wait/reap."""
    if not isinstance(record, dict) or set(record) != {
        "schema", "batch_id", "source_sha256", "request_sha256", "claim_sha256", "owned_child_sha256",
        "controller_process_sha256", "controller_owner_sha256", "controller_wrapper_sha256",
        "close_admission_sha256", "close_result_sha256", "close_receipt_sha256", "close_owner_sha256",
        "close_source_sha256", "close_binary_sha256", "close_review_sha256", "target_pid",
        "current_state", "normal_quit_returned", "controller_group_cleanup", "historical_terminal",
        "historical_reap", "claim_state", "acceptance_eligible", "cleanup_resolution"
    }:
        return False
    return record.get("schema") == "genewhip-private-timeout-cleanup.v1" and \
        record.get("batch_id") == batch_id and re.fullmatch(r"[a-f0-9]{64}", expected_sha or "") is not None and \
        digest(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()) == expected_sha and \
        all(isinstance(record.get(key), str) and re.fullmatch(r"[a-f0-9]{64}", record[key]) for key in (
            "source_sha256", "request_sha256", "claim_sha256", "owned_child_sha256", "controller_process_sha256",
            "controller_owner_sha256", "controller_wrapper_sha256", "close_admission_sha256", "close_result_sha256",
            "close_receipt_sha256", "close_owner_sha256", "close_source_sha256", "close_binary_sha256",
            "close_review_sha256")) and type(record.get("target_pid")) is int and record["target_pid"] > 0 and \
        record.get("current_state") == "absent" and record.get("normal_quit_returned") is True and \
        record.get("controller_group_cleanup") == "confirmed" and record.get("historical_terminal") == "unknown" and \
        record.get("historical_reap") == "unknown" and record.get("claim_state") == "consumed" and \
        record.get("acceptance_eligible") is False and record.get("cleanup_resolution") == "current_absence_observed"


# Only independently reviewed, retained failed batches are eligible for current-absence reconciliation.
# These hashes contain no host process identities or private locators; the actual bytes stay ignored.
_PRIVATE_TIMEOUT_RECONCILIATIONS = {
    "8c4340dbe1ee47ddab1fe9252c5179d4": {
        "close_prefix": "plan26-owned-normal-close",
        "pins": {
            "build/phase9-private-retroarch/batches/8c4340dbe1ee47ddab1fe9252c5179d4/request-1.json": "c55c6734dfc113e897670010df943b8cb8975ea61e15d0fb095fcd600dda95c5",
            "build/phase9-private-retroarch/batches/8c4340dbe1ee47ddab1fe9252c5179d4/claims/claim-1.json": "b4e6019daaf78e73d4b862615f25490352df3012d348ad0e8fb19f8572ff176d",
            "build/phase9-private-retroarch/batches/8c4340dbe1ee47ddab1fe9252c5179d4/session-1-owned-process.json": "53c904b6dd864c714798e14b5ac74ad215e6e37e1bd27a0b559b84567892f515",
            "build/phase9-private-retroarch/batches/8c4340dbe1ee47ddab1fe9252c5179d4/controller-process-1.json": "ca20ae06cc5732474e314db99e0fe7392a21d33ecbc78dfc2a8c66f6de4c4a77",
            "build/phase9-private-retroarch/batches/8c4340dbe1ee47ddab1fe9252c5179d4/controller-owner-1.json": "5dd3dd6cccc465cd0fd73704a308a0aece8b20e637c360176de0e546edc30024",
            "build/phase9-execution-regressions/plan26-controller-batch-8c4340dbe1ee47ddab1fe9252c5179d4.receipt.json": "6292d6aaeb2cb058ec6c2bf5baa90d3d29c208f63ca6446af9df2bdda9b6473b",
            "build/phase9-execution-regressions/plan26-controller-batch-8c4340dbe1ee47ddab1fe9252c5179d4.ownership.json": "b06256fe67e562ea6536230e62a24eed12756373339ada5ce5b06cb249460911",
            "build/phase9-execution-regressions/plan26-owned-normal-close-admission.json": "072a9542700f94061f351dab571c9dc2a45d9a47baade093ecdc42dc828c737e",
            "build/phase9-execution-regressions/plan26-owned-normal-close.json": "0a8eae0dcd89731b91cbc758e4009c5febba4f8181e8df3bd7cfa91712f592fb",
            "build/phase9-execution-regressions/plan26-owned-normal-close.receipt.json": "600765815f712e1131d6b2818c04efd073c930c0d6f047ce731ad0586e8a1aaf",
            "build/phase9-execution-regressions/plan26-owned-normal-close.ownership.json": "931faa6358fc2529fb3658f4773539c4f4869ca82a37388565b15fa3ef9beda4",
            "build/phase9-execution-regressions/plan26-owned-normal-close-result.json": "3dd939315482309d6952a36e6e99a2a896b6fd37616afaa1a810ebf645e0d2f4",
            "build/phase9-execution-regressions/plan26-owned-normal-close.swift": "f556be3e6bb4e94bb531bb399652c4acd117f37a2dbcee507e6f581bbe12dcbe",
            "build/phase9-execution-regressions/plan26-owned-normal-close-binary": "009dacf083d6b1b61b3e57253997310f544a87b02fe0b04356ecca5d2d4ef993",
            "build/phase9-execution-regressions/plan26-owned-normal-close-review.txt": "8df18836dab4bb2bb2e4543b6baa9d3bc0a743f3743672c08f05a3cbb2c0a31f",
            "build/phase9-execution-regressions/plan26-owned-normal-close-compile.receipt.json": "441bcacbcbea91f9e59bb8590dfe7f5451cb6ae80bad1d2964740cd8290348f1",
            "build/phase9-execution-regressions/plan26-owned-normal-close-compile-result.json": "7916460cfadd7069955c1b462ceda2d46781ce38e6e366bde4cd3043b7ec5536"
        }
    },
    "f1554adf2a7c400dbf77e1a8735b6206": {
        "close_prefix": "plan26-owned-normal-close-f155",
        "pins": {
            "build/phase9-private-retroarch/batches/f1554adf2a7c400dbf77e1a8735b6206/request-1.json": "f4eed5886322128e0f7a989f14af30406c92b5da859e7c25cfea82cebb3389bc",
            "build/phase9-private-retroarch/batches/f1554adf2a7c400dbf77e1a8735b6206/claims/claim-1.json": "0d5caeb9a0fd504ed9885c888dc5af2a1637567b005fc5cfae60bdcfcea71a83",
            "build/phase9-private-retroarch/batches/f1554adf2a7c400dbf77e1a8735b6206/session-1-owned-process.json": "69c84b75a3a7218547ab5df877e90ec5851eabf306979eda45ab6edc593c6a1a",
            "build/phase9-private-retroarch/batches/f1554adf2a7c400dbf77e1a8735b6206/controller-process-1.json": "7dd58c746aa9133784ea4836c4e5a6107c8a8406bf4769f9b1de86194d341867",
            "build/phase9-private-retroarch/batches/f1554adf2a7c400dbf77e1a8735b6206/controller-owner-1.json": "07fcfd0d1d9443ab0b3073a84755bc77109767c7d746e87871b3c55c355d7029",
            "build/phase9-execution-regressions/plan26-controller-batch-f1554adf2a7c400dbf77e1a8735b6206.receipt.json": "dc97091ccda95c998d8fcae06e167533d97b6fb48354e02a11ed4118db40b67d",
            "build/phase9-execution-regressions/plan26-controller-batch-f1554adf2a7c400dbf77e1a8735b6206.ownership.json": "c8b522175bbeb9d9c8a7ec30213cb498b1cbe3b75744fd57b503e3a399c3cf23",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155-admission.json": "b704ab91035702ca9db6689354775ae2c5b99babaa2359b23b3206695b75002e",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155.json": "eb682637077e50fd8434b1bf12e1d6de90f3cea93361390ea42bdd2d7117798d",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155.receipt.json": "abb573b7e3b1d2e72df086f74645e417232a65083d9e9e207645300f74a323eb",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155.ownership.json": "1da2523ac7005e1161265f690bbe40f5b43d68e1e497d46da5bd235ddafc0f3e",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155-result.json": "d6bc70932ea9fccf476b8c08382f254f09a7d7075bff751eb15b024a7364d75d",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155.swift": "2be4a64af61ebf8793f121218671da6fc987446282fa1765bf4d9be8e9096c2c",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155-binary": "7c244114436527c70af80a61137e9c61b4915850fbbd2e2b125064f9cf24ec41",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155-review.txt": "2f1ecb71442eb6cce84188cd1ec82f3a9b9b4ac6ed5248b1ecbcd6120581db36",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155-compile.receipt.json": "8a088157d68c9710a1cc320a96c49dfb6c5bc98f2e82635dd44e3c68324829b6",
            "build/phase9-execution-regressions/plan26-owned-normal-close-f155-compile-result.json": "24d1b49e66bba9936125e18c141a4d321641e749c8c90046ee6a405a97e75942"
        }
    },
    "5e85309d6b7b480dbe5d5fe09dc12645": {
        "close_prefix": "plan26-owned-normal-close-5e",
        "pins": {
            "build/phase9-private-retroarch/batches/5e85309d6b7b480dbe5d5fe09dc12645/request-1.json": "ddad9f0104c54f35b67e56aa538f116c5773b6aba9c7034b3db435ec1006ddab",
            "build/phase9-private-retroarch/batches/5e85309d6b7b480dbe5d5fe09dc12645/claims/claim-1.json": "1a48b08370ae7a24a035cea831fedf896a1e4c29db2836b3b655a8b00dcd3075",
            "build/phase9-private-retroarch/batches/5e85309d6b7b480dbe5d5fe09dc12645/session-1-owned-process.json": "9a063304d666b2d37f7bb206df6bce896555d54b46db7377cca4e758c9e7509c",
            "build/phase9-private-retroarch/batches/5e85309d6b7b480dbe5d5fe09dc12645/controller-process-1.json": "b6d266b43442572eab618c6f73544c5749688db1253b3b7ae2df8f74e2225ffc",
            "build/phase9-private-retroarch/batches/5e85309d6b7b480dbe5d5fe09dc12645/controller-owner-1.json": "af07b9440de978f948ae352fffb4eaa9611968f8d93ba21c1369a17197ec2f72",
            "build/phase9-execution-regressions/plan26-controller-batch-5e85309d6b7b480dbe5d5fe09dc12645.receipt.json": "be55365161fa55caa1b12896a95da8cce7630e025b47f166c3002affbf21cfa8",
            "build/phase9-execution-regressions/plan26-controller-batch-5e85309d6b7b480dbe5d5fe09dc12645.ownership.json": "cc95804a61efa081165d94733296d6ba09d76dd73086f322bbe8a2fa5ee8a727",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e-admission.json": "29a875b527194d22d400bcbc6334a6665cef00192b29cc14baaa44e201de8a91",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e.json": "9b0e12943c9f3cd3790080e6364d3d77c3529867c1205e974b65ccf066511f51",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e.receipt.json": "384332d517543d2afea5ee70c42bfa50958d0094c6231fe8f252b29c74b08752",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e.ownership.json": "337647e5beb8fd2341f58561418f95523271dfdcfe98d0b15a05a4d72aacfefe",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e-result.json": "982945543a2d3180e5a09292462caa1c79476178d992189a18f748347ee4e58f",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e.swift": "e879bc063f7e9168a7d5c58b5ae4dcf17df84995d91dc207a4f26a6502c37d44",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e-binary": "bcd66a84df408623db3a051ad0a0c883632460a787380897912dda1efbab7af6",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e-review.txt": "1cb8f7923db7676db7cc7dff5edd8e5d38b3e89b93d42871d5df62c9712244c1",
            "build/phase9-execution-regressions/plan26-owned-normal-close-5e-compile.receipt.json": "6f8df7533daaec21a8e4bf4bd2f1f3cf2268a6074f93e23ae7fcf278deea6671"
        }
    },
    "e4eaa12bc24141f19eec5d96c76324ed": {
        "close_prefix": "plan26-owned-normal-close-e4",
        "pins": {
            "build/phase9-private-retroarch/batches/e4eaa12bc24141f19eec5d96c76324ed/request-1.json": "2c973fb23769b0288b63d5933877bc4bbd3f01712f1cd78643630740da744e92",
            "build/phase9-private-retroarch/batches/e4eaa12bc24141f19eec5d96c76324ed/claims/claim-1.json": "296654cfb2b2cda78faa5e2ee1ae44bdf4863a7315d1f5cbb3af17ff553b1459",
            "build/phase9-private-retroarch/batches/e4eaa12bc24141f19eec5d96c76324ed/session-1-owned-process.json": "d7c15d78d9dc8d65119584b748f0fffaa805287a3b8e0ad266ba160f82315b04",
            "build/phase9-private-retroarch/batches/e4eaa12bc24141f19eec5d96c76324ed/controller-process-1.json": "be3b418d0c5ef2cb38b51ecd6191408abf8527e463aac16f5478ba7bfd1835e4",
            "build/phase9-private-retroarch/batches/e4eaa12bc24141f19eec5d96c76324ed/controller-owner-1.json": "961edf7f31eb7fbb68803cf24d171789de04e3c6cf6de782d9e69a22dc857a0f",
            "build/phase9-execution-regressions/plan26-controller-batch-e4eaa12bc24141f19eec5d96c76324ed.receipt.json": "dedad707a106c62be55022cb39f15659e6ada27d0593ee4c67d3df923c2d04cd",
            "build/phase9-execution-regressions/plan26-controller-batch-e4eaa12bc24141f19eec5d96c76324ed.ownership.json": "ec28ae371366a0f40c498bd6c7d87e9fb21b4472f795d0403fc9f094011179b7",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4-admission.json": "9d9bad21802d190df462496156132f4d9e139092522b17554e84b03dfaee6473",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4.json": "9c7d65b983d6aa7dee2ef9b014a303dc916c80f71cd0f0efa6c1253026d5a8e8",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4.receipt.json": "9f848f187c96c9c4c5f8b7cc27e5be6e907c8d21644d7cbb1a860acd70a16800",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4.ownership.json": "c2362f2c646f4b24ee210562d74e5423df2238b3826310573b1898729116506d",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4-result.json": "0ba73b70c70987ddff48a485114de9138b21cd6e9168bc5b03cb126d8168b787",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4.swift": "9e18ca45c06f342dad193f55cafc94f578413f8eb4338a93bd0e52aae493135a",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4-binary": "d9234ab1560de066bfe0b78c6b21ab54ebb9c616b2efbeb5749d9379daf9ca8d",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4-review.txt": "26b8042da3e81f467034e186e2e557acc73e37c8531367059b301dd8cee7bcc3",
            "build/phase9-execution-regressions/plan26-owned-normal-close-e4-compile.receipt.json": "d0e2a0c054b8d58a375ed657a475327a2df56742f9af3f69c8a508aef666722c"
        }
    }
}


def _private_timeout_reconciliation_artifacts(project_root: Path, batch_root: Path) -> tuple[dict, dict]:
    """Read and cross-bind the specific retained Plan26 controller and normal-close receipts."""
    regression = project_root / "build/phase9-execution-regressions"
    retained = _PRIVATE_TIMEOUT_RECONCILIATIONS.get(batch_root.name)
    if retained is None or batch_root != project_root / "build/phase9-private-retroarch/batches" / batch_root.name or \
       batch_root.is_symlink():
        raise RecoveryError("private-timeout-reconciliation-unreviewed-batch")
    pinned = retained["pins"]
    close_prefix = retained["close_prefix"]
    wrapper_prefix = f"plan26-controller-batch-{batch_root.name}"
    wrapper_path = regression / (wrapper_prefix + ".receipt.json")
    wrapper_owner_path = regression / (wrapper_prefix + ".ownership.json")
    if not private_timeout_artifact_pins_match(project_root, pinned):
        raise RecoveryError("private-timeout-reconciliation-pinned-evidence-drift")
    process = checked_json(batch_root / "controller-process-1.json")
    owner = checked_json(batch_root / "controller-owner-1.json")
    wrapper = checked_json(wrapper_path)
    wrapper_owner = checked_json(wrapper_owner_path)
    admission = checked_json(regression / (close_prefix + "-admission.json"))
    close = checked_json(regression / (close_prefix + ".json"))
    close_wrapper = checked_json(regression / (close_prefix + ".receipt.json"))
    close_owner = checked_json(regression / (close_prefix + ".ownership.json"))
    close_run_raw = read_source(regression / (close_prefix + "-result.json"), limit=64 * 1024)
    close_run = json.loads(close_run_raw, object_pairs_hook=_unique)
    close_source = regression / (close_prefix + ".swift")
    close_binary = regression / (close_prefix + "-binary")
    close_review = regression / (close_prefix + "-review.txt")
    child = checked_json(batch_root / "session-1-owned-process.json")
    claim_path = batch_root / "claims/claim-1.json"
    claim = checked_json(claim_path)
    request_path = batch_root / "request-1.json"
    request = checked_json(request_path)
    if not private_timeout_request_child_join(request, claim, child, close, batch_root, project_root):
        raise RecoveryError("private-timeout-reconciliation-child-claim")
    source_sha = digest(read_source(close_source))
    binary_sha = digest(read_source(close_binary, limit=64 * 1024 * 1024))
    review_text = read_source(close_review, limit=64 * 1024).decode("utf-8")
    close_run_receipt = close_run[0].get("receipt") if isinstance(close_run, list) and len(close_run) == 1 else None
    source_text = read_source(close_source, limit=64 * 1024).decode("utf-8")
    close_record_list = close_wrapper.get("processes") if isinstance(close_wrapper, dict) else None
    close_run_receipt = close_run[0].get("receipt") if isinstance(close_run, list) and len(close_run) == 1 else None
    if not private_timeout_cleanup_receipts_join(process, owner, wrapper, wrapper_owner,
            close_run_receipt, close_wrapper, close_owner):
        raise RecoveryError("private-timeout-reconciliation-controller-cleanup")
    close_record = close_record_list[0]
    pinned_source_identity = [f"let expectedProofSHA = \"{digest(read_source(batch_root / 'session-1-owned-process.json'))}\"",
        f"let targetPID: Int32 = {child['pid']}", f"let targetStart: UInt64 = {child['start_token']}",
        f"let targetUID: uid_t = {child['uid']}", f"let targetPath = root + \"{child['executable'].removeprefix(str(project_root))}\""]
    if admission.get("source_sha256") != source_sha or admission.get("binary_sha256") != binary_sha or \
       admission.get("independent_review") != "PASS" or admission.get("historical_exit_reap") != "unknown" or \
       admission.get("lease_claim_changes") is not False or source_sha not in review_text or \
       any(item not in source_text for item in pinned_source_identity) or \
       close.get("schema") != "genewhip-owned-normal-close-reconciliation.v1" or \
       close.get("ownership_proof_sha256") != digest(read_source(batch_root / "session-1-owned-process.json")) or \
       close.get("current_state") != "absent" or close.get("pre_request_state") != "same-owned-identity" or \
       close.get("normal_quit_attempted") is not True or close.get("normal_quit_returned") is not True or \
       close.get("force_termination_requests") != 0 or close.get("global_process_queries") != 0 or \
       close.get("keys") != 0 or close.get("captures") != 0 or close.get("launches") != 0 or \
       close.get("historical_terminal_status") != "unknown" or close.get("historical_reap") != "unknown" or \
       not isinstance(close_run_receipt, dict) or close_run_receipt.get("returncode") != 0 or \
       close_run_receipt.get("process_group_cleanup") != "confirmed" or \
       close_run_receipt != close_record or close_record.get("returncode") != 0 or \
       close_record.get("process_group_cleanup") != "confirmed" or \
       close_owner.get("status") != "started" or close_owner.get("process_group_cleanup") != "pending" or \
       close_owner.get("pid") != close_record.get("pid") or close_owner.get("pgid") != close_record.get("pgid"):
        raise RecoveryError("private-timeout-reconciliation-close-proof")
    record = {"schema": "genewhip-private-timeout-cleanup.v1", "batch_id": batch_root.name,
        "source_sha256": request.get("expected", {}).get("source_sha256"),
        "request_sha256": digest(read_source(request_path)), "claim_sha256": digest(read_source(claim_path)),
        "owned_child_sha256": digest(read_source(batch_root / "session-1-owned-process.json")),
        "controller_process_sha256": digest(read_source(batch_root / "controller-process-1.json")),
        "controller_owner_sha256": digest(read_source(batch_root / "controller-owner-1.json")),
        "controller_wrapper_sha256": digest(read_source(wrapper_path)),
        "close_admission_sha256": digest(read_source(regression / (close_prefix + "-admission.json"))),
        "close_result_sha256": digest(read_source(regression / (close_prefix + ".json"))),
        "close_receipt_sha256": digest(read_source(regression / (close_prefix + ".receipt.json"))),
        "close_owner_sha256": digest(read_source(regression / (close_prefix + ".ownership.json"))),
        "close_source_sha256": source_sha, "close_binary_sha256": binary_sha,
        "close_review_sha256": digest(read_source(close_review)), "target_pid": child["pid"],
        "current_state": "absent", "normal_quit_returned": True, "controller_group_cleanup": "confirmed",
        "historical_terminal": "unknown", "historical_reap": "unknown", "claim_state": "consumed",
        "acceptance_eligible": False, "cleanup_resolution": "current_absence_observed"}
    return record, request


def private_timeout_artifact_pins_match(root: Path, pinned: dict[str, str]) -> bool:
    if not isinstance(pinned, dict) or not pinned or any(not isinstance(path, str) or Path(path).is_absolute() or
       ".." in Path(path).parts or
       not isinstance(expected, str) or re.fullmatch(r"[a-f0-9]{64}", expected) is None
       for path, expected in pinned.items()):
        return False
    try:
        return all(digest(read_source(root / path, limit=64 * 1024 * 1024)) == expected
                   for path, expected in pinned.items())
    except (OSError, RecoveryError):
        return False


def private_timeout_request_child_join(request: dict, claim: dict, child: dict, close: dict,
                                      batch_root: Path, project_root: Path) -> bool:
    expected = request.get("expected") if isinstance(request.get("expected"), dict) else {}
    bindings = {"source_sha256": child.get("source_sha256"), "review_sha256": child.get("review_sha256"),
        "readiness_sha256": child.get("readiness_sha256"), "config_sha256": child.get("config_sha256"),
        "install_manifest_sha256": child.get("install_manifest_sha256"),
        "install_manifest_file_sha256": child.get("install_manifest_file_sha256"),
        "app_sha256": child.get("app_sha256"), "module_sha256": child.get("module_sha256"),
        "fixture_sha256": child.get("fixture_sha256"), "authority_sha256": child.get("authority_sha256"),
        "reservation_sha256": child.get("reservation_sha256"), "portable_marker_sha256": child.get("portable_marker_sha256")}
    return request.get("schema") in {"genewhip-private-route-request.v1", "genewhip-private-route-request.v2"} and \
        (request.get("schema") == "genewhip-private-route-request.v1" or
         private_route_request_discriminator_valid(request, root=batch_root)) and request.get("policy") == "D-22" and \
        request.get("batch_id") == batch_root.name and request.get("sequence") == 1 and \
        child.get("schema") == "private-route-owned-process.v1" and child.get("sequence") == 1 and \
        all(expected.get(key) == value for key, value in bindings.items()) and \
        request.get("private_root") == str(batch_root) and request.get("claim_root") == str(batch_root / "claims") and \
        request.get("reservation_root") == str(project_root / "build/phase9-private-retroarch") and \
        request.get("reservation_owner") == batch_root.name and \
        request.get("module") == str(project_root / "build/phase9-regression/genewhip_libretro.dylib") and \
        request.get("fixture") == str(project_root / "fixtures/independent-game-v2/game.bin") and \
        child.get("arguments") == ["--config", request.get("config"), "--libretro", request.get("module"), request.get("fixture")] and \
        child.get("executable") == request.get("app") and child.get("pid") == close.get("target_pid") and \
        type(child.get("pid")) is int and type(child.get("start_token")) is int and type(child.get("uid")) is int and \
        type(child.get("launched_at_ns")) is int and type(child.get("deadline_ns")) is int and \
        child.get("deadline_ns") == child.get("launched_at_ns") + 120_000_000_000 and \
        claim == {"schema": "private-route-claim.v1", "batch_id": batch_root.name,
                  "sequence": 1, "state": "consumed", "synthetic": False}


def private_timeout_cleanup_receipts_join(process: dict, owner: dict, wrapper: dict,
                                          wrapper_owner: dict, close_run_receipt: dict | None,
                                          close_wrapper: dict, close_owner: dict) -> bool:
    process_list = process.get("processes") if isinstance(process, dict) else None
    wrapper_list = wrapper.get("processes") if isinstance(wrapper, dict) else None
    close_list = close_wrapper.get("processes") if isinstance(close_wrapper, dict) else None
    if not isinstance(process_list, list) or len(process_list) != 1 or \
       not isinstance(wrapper_list, list) or len(wrapper_list) != 1 or \
       not isinstance(close_list, list) or len(close_list) != 1:
        return False
    controller, timed_out, close = process_list[0], wrapper_list[0], close_list[0]
    return isinstance(controller, dict) and isinstance(timed_out, dict) and isinstance(close, dict) and \
        controller == {"failure_type": "KeyboardInterrupt", "pgid": controller.get("pgid"),
            "pid": controller.get("pid"), "process_group_cleanup": "confirmed", "status": "failed",
            "wall_seconds": controller.get("wall_seconds")} and \
        exact_integer(controller.get("pid"), minimum=1) and exact_integer(controller.get("pgid"), minimum=1) and \
        type(controller.get("wall_seconds")) is float and 299.0 <= controller["wall_seconds"] < 300.0 and \
        owner.get("status") == "started" and owner.get("process_group_cleanup") == "pending" and \
        owner.get("pid") == controller.get("pid") and owner.get("pgid") == controller.get("pgid") and \
        timed_out == {"failure_type": "ValueError", "pgid": timed_out.get("pgid"),
            "pid": timed_out.get("pid"), "process_group_cleanup": "confirmed", "status": "failed",
            "wall_seconds": timed_out.get("wall_seconds")} and \
        exact_integer(timed_out.get("pid"), minimum=1) and exact_integer(timed_out.get("pgid"), minimum=1) and \
        type(timed_out.get("wall_seconds")) is float and 300.0 <= timed_out["wall_seconds"] <= 301.0 and \
        wrapper_owner.get("status") == "started" and wrapper_owner.get("process_group_cleanup") == "pending" and \
        wrapper_owner.get("pid") == timed_out.get("pid") and wrapper_owner.get("pgid") == timed_out.get("pgid") and \
        isinstance(close_run_receipt, dict) and close_run_receipt == close and close.get("returncode") == 0 and \
        close.get("process_group_cleanup") == "confirmed" and exact_integer(close.get("pid"), minimum=1) and \
        exact_integer(close.get("pgid"), minimum=1) and close_owner.get("status") == "started" and \
        close_owner.get("process_group_cleanup") == "pending" and close_owner.get("pid") == close.get("pid") and \
        close_owner.get("pgid") == close.get("pgid")


def reconcile_private_timeout_cleanup(batch_root: Path,
                                     ledger_path: Path | None = None) -> dict:
    require_private_capture_dispatch_clearance()
    route = private_route_context()
    ledger_path = ledger_path if ledger_path is not None else PRIVATE_BATCH_LEDGER
    if batch_root.parent != route.install_root / "batches" or batch_root.is_symlink() or \
       batch_root.name not in _PRIVATE_TIMEOUT_RECONCILIATIONS:
        raise RecoveryError("private-timeout-reconciliation-root")
    events = private_batch_ledger_events(ledger_path)
    prepared = next((event for event in events if event.get("event") == "prepared" and
                     event.get("batch_id") == batch_root.name), None)
    terminal = next((event for event in events if event.get("event") == "audit" and
                     event.get("batch_id") == batch_root.name), None)
    record, request = _private_timeout_reconciliation_artifacts(ROOT, batch_root)
    return apply_private_timeout_reconciliation(batch_root, route.install_root, request, record, ledger_path)


def apply_private_timeout_reconciliation(batch_root: Path, install_root: Path, request: dict,
                                         record: dict, ledger_path: Path) -> dict:
    """Append the truthful no-go first, then release only its exact reconciled lease."""
    batch_id = batch_root.name
    result_sha = digest(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
    request_path = batch_root / "request-1.json"
    claim_path = batch_root / "claims/claim-1.json"
    if not validate_private_timeout_reconciliation_record(record, batch_id=batch_id, expected_sha=result_sha) or \
       checked_json(request_path) != request or \
       checked_json(claim_path) != {"schema": "private-route-claim.v1", "batch_id": batch_id,
           "sequence": 1, "state": "consumed", "synthetic": False} or \
       record.get("request_sha256") != digest(read_source(request_path)) or \
       record.get("claim_sha256") != digest(read_source(claim_path)) or \
       request.get("batch_id") != batch_id or request.get("reservation_owner") != batch_id or \
       request.get("reservation_root") != str(install_root) or \
       request.get("expected", {}).get("source_sha256") != record.get("source_sha256"):
        raise RecoveryError("private-timeout-reconciliation-input-join")
    record_path = batch_root / "current-cleanup-reconciliation.json"
    if record_path.exists():
        if checked_json(record_path) != record:
            raise RecoveryError("private-timeout-reconciliation-replay-drift")
    else:
        write_exclusive(record_path, record)
    events = private_batch_ledger_events(ledger_path)
    terminal = next((event for event in events if event.get("event") == "audit" and
                     event.get("batch_id") == batch_id), None)
    if terminal is None:
        prepared = next((event for event in events if event.get("event") == "prepared" and
                         event.get("batch_id") == batch_id), None)
        if not isinstance(prepared, dict) or prepared.get("status") != "pending" or \
           prepared.get("result_sha256") != digest(read_source(batch_root / "request-1.json")) or \
           prepared.get("source_sha256") != record.get("source_sha256"):
            raise RecoveryError("private-timeout-reconciliation-ledger-join")
        lease_sha = validate_route_reservation(install_root, batch_id, request.get("reservation_token", ""))
        if lease_sha != request.get("expected", {}).get("reservation_sha256"):
            raise RecoveryError("private-timeout-reconciliation-lease-join")
        finalize_private_batch_event(batch_id, "no-go", "session_timeout", record["source_sha256"],
            result_sha, "current_absence_observed", "started", ledger_path,
            cleanup_evidence_sha256=result_sha)
        events = private_batch_ledger_events(ledger_path)
        terminal = next((event for event in events if event.get("event") == "audit" and
                         event.get("batch_id") == batch_id), None)
    if not isinstance(terminal, dict) or terminal.get("status") != "no-go" or \
       terminal.get("outcome") != "no-go" or terminal.get("failure_class") != "session_timeout" or \
       terminal.get("cleanup_resolution") != "current_absence_observed" or \
       terminal.get("result_sha256") != result_sha or \
       terminal.get("current_absence_reconciliation_sha256") != result_sha:
        raise RecoveryError("private-timeout-reconciliation-terminal-drift")
    if os.path.lexists(install_root / "route-reservation.json"):
        release_route_reservation_after_current_absence(install_root, batch_id,
            request["reservation_token"], record)
    return {"schema": "genewhip-private-timeout-disposition.v1", "status": "no-go",
        "outcome": "no-go", "acceptance_eligible": False, "cleanup_resolution": "current_absence_observed",
        "historical_terminal": "unknown", "historical_reap": "unknown", "claim_state": "consumed",
        "reconciliation_sha256": result_sha, "reservation": "released-after-current-absence-proof"}


def verify_private_timeout_disposition(record_path: Path,
                                       ledger_path: Path | None = None) -> dict:
    route = private_route_context()
    ledger_path = ledger_path if ledger_path is not None else PRIVATE_BATCH_LEDGER
    batch_root = record_path.parent
    if record_path.name != "current-cleanup-reconciliation.json" or \
       batch_root.parent != route.install_root / "batches" or batch_root.is_symlink():
        raise RecoveryError("private-timeout-disposition-path")
    record = checked_json(record_path)
    expected, request = _private_timeout_reconciliation_artifacts(ROOT, batch_root)
    record_sha = digest(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
    if record != expected or not validate_private_timeout_reconciliation_record(record,
            batch_id=batch_root.name, expected_sha=record_sha):
        raise RecoveryError("private-timeout-disposition-proof-mismatch")
    terminal = next((event for event in private_batch_ledger_events(ledger_path)
                     if event.get("event") == "audit" and event.get("batch_id") == batch_root.name), None)
    if not isinstance(terminal, dict) or terminal.get("status") != "no-go" or \
       terminal.get("outcome") != "no-go" or terminal.get("failure_class") != "session_timeout" or \
       terminal.get("source_sha256") != record.get("source_sha256") or \
       terminal.get("result_sha256") != record_sha or \
       terminal.get("cleanup_resolution") != "current_absence_observed" or \
       terminal.get("cleanup_evidence_sha256") != record_sha or \
       terminal.get("current_absence_reconciliation_sha256") != record_sha or \
       os.path.lexists(route.install_root / "route-reservation.json") or \
       not validate_route_reservation_absence_is_bound_to_same_batch(request, batch_root):
        raise RecoveryError("private-timeout-disposition-ledger-or-lease")
    return {"status": "no-go", "outcome": "no-go", "acceptance_eligible": False,
        "synthetic": False, "cleanup_resolution": "current_absence_observed",
        "historical_terminal": "unknown", "historical_reap": "unknown", "claim_state": "consumed"}


@contextlib.contextmanager
def private_predispatch_directory_fds(batch_root: Path, route: PrivateRouteContext):
    batch_id = PRIVATE_PREDISPATCH_BATCH_ID
    proof_root = private_route_historical_root(route)
    batches_root = proof_root / "batches"
    if batch_root != batches_root / batch_id:
        raise RecoveryError("predispatch-batch-identity")
    # Keep both descriptors open while consumers read the batch and its lease.
    try:
        install_fd = _open_dir_chain(proof_root)
    except (OSError, RecoveryError) as exc:
        raise RecoveryError("predispatch-batch-path-unsafe") from exc
    try:
        install_info = os.fstat(install_fd)
        if install_info.st_uid != os.getuid() or stat.S_IMODE(install_info.st_mode) != 0o700:
            raise RecoveryError("predispatch-batch-path-unsafe")
        batches_fd = _open_archive_child_dir(install_fd, "batches")
        try:
            batch_fd = _open_archive_child_dir(batches_fd, batch_id)
        finally:
            os.close(batches_fd)
        try:
            yield install_fd, batch_fd
        finally:
            os.close(batch_fd)
    finally:
        os.close(install_fd)


def _private_predispatch_inputs_from_fds(batch_root: Path, route: PrivateRouteContext,
                                         install_fd: int, batch_fd: int, *,
                                         require_lease: bool = True,
                                         allow_reconciled: bool = False,
                                         check_reservation_absent: bool = True) -> dict:
    batch_id = PRIVATE_PREDISPATCH_BATCH_ID
    if batch_root != private_route_historical_batch_root(route, batch_id):
        raise RecoveryError("predispatch-batch-identity")
    result_raw = read_source(PRIVATE_PREDISPATCH_RESULT, limit=256 * 1024)
    batches_raw = read_source(PRIVATE_PREDISPATCH_BATCHES, limit=512 * 1024)
    if digest(result_raw) != PRIVATE_PREDISPATCH_RESULT_SHA256 or \
       digest(batches_raw) != PRIVATE_PREDISPATCH_BATCHES_SHA256:
        raise RecoveryError("predispatch-immutable-record-drift")
    result = json.loads(result_raw, object_pairs_hook=_unique)
    batches = json.loads(batches_raw, object_pairs_hook=_unique)
    if not isinstance(result, dict) or result.get("schema") != "genewhip-phase9-plan31-result.v1" or \
       result.get("batch_id") != batch_id or result.get("status") != "no-go-before-controller-dispatch" or \
       result.get("acceptance_eligible") is not False or result.get("runtime", {}).get("claim_state") != "available" or \
       result.get("runtime", {}).get("reservation_state") != "held-unresolved" or \
       result.get("runtime", {}).get("controller_receipt") != "absent" or \
       result.get("historical_terminal_and_reap") != "unknown":
        raise RecoveryError("predispatch-result-no-go-join")
    attempts = result.get("attempts")
    if not isinstance(attempts, list) or len(attempts) != 2 or \
       attempts[0] != {"path_form": "relative", "outcome": "rejected-before-request-read",
            "error": "private-route-request-root", "permission_query": False,
            "controller_invoked": False, "claim_consumed": False, "app_launched": False, "input_sent": False} or \
       attempts[1] != {"path_form": "absolute", "outcome": "rejected-before-controller",
            "error": "private-route-request-stale-or-malformed", "preflight": "fresh-readiness-check-passed",
            "permission_query": False, "controller_invoked": False, "claim_consumed": False,
            "app_launched": False, "input_sent": False}:
        raise RecoveryError("predispatch-result-attempt-join")
    entries = batches.get("batches") if isinstance(batches, dict) else None
    matching = [item for item in entries if isinstance(item, dict) and item.get("batch_id") == batch_id] \
        if isinstance(entries, list) else []
    if batches.get("schema") != "genewhip-phase9-plan31-batches.v1" or \
       batches.get("native_hold") != "preserved-until-complete-accepted-conjunction" or len(matching) != 1:
        raise RecoveryError("predispatch-batches-no-go-join")
    batch = matching[0]
    deadline = time.monotonic() + 60
    request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
    claims_fd = _open_archive_child_dir(batch_fd, "claims")
    try:
        claim_raw = _archive_file_read(claims_fd, "claim-1.json", limit=16 * 1024, deadline=deadline)
    finally:
        os.close(claims_fd)
    request = json.loads(request_raw, object_pairs_hook=_unique)
    claim = json.loads(claim_raw, object_pairs_hook=_unique)
    request_sha = digest(request_raw)
    if request_sha != result.get("batch_request_sha256") or request_sha != batch.get("request_sha256") or \
       request.get("batch_id") != batch_id or request.get("reservation_owner") != batch_id or \
       request.get("reservation_root") != str(private_route_historical_identity(route)) or \
       not isinstance(request.get("reservation_token"), str) or \
       claim != {"schema": "private-route-claim.v1", "batch_id": batch_id,
                 "sequence": 1, "state": "available", "synthetic": False} or \
       batch.get("status") != "no-go-before-controller-dispatch" or batch.get("claim_state") != "available" or \
       batch.get("controller_dispatch") != "not-reached" or batch.get("native_activity") != "none" or \
       batch.get("reservation_state") != "held":
        raise RecoveryError("predispatch-request-claim-join")
    expected = request.get("expected")
    if not isinstance(expected, dict) or expected.get("reservation_sha256") != batch.get("reservation_sha256") or \
       expected.get("source_sha256") != result.get("source", {}).get("source_sha256"):
        raise RecoveryError("predispatch-request-result-binding")
    if require_lease:
        lease_raw = _archive_file_read(install_fd, "route-reservation.json", limit=4096, deadline=deadline)
        lease_value = json.loads(lease_raw, object_pairs_hook=_unique)
        if lease_value != {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                           "token": request["reservation_token"], "state": "held"}:
            raise RecoveryError("private-route-reservation-identity")
        lease_sha = digest((json.dumps(lease_value, sort_keys=True) + "\n").encode())
        if lease_sha != batch.get("reservation_sha256"):
            raise RecoveryError("predispatch-reservation-join")
    elif check_reservation_absent:
        try:
            os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise RecoveryError("predispatch-reservation-still-held")
        lease_sha = expected["reservation_sha256"]
    else:
        # The old 09-31 lease was separately proven released. During a later
        # preparation this install root may hold only the exact new lease being
        # acquired by this invocation; that lease is checked by the caller.
        lease_sha = expected["reservation_sha256"]
    events = private_batch_ledger_events(route.ledger_path)
    matching_events = [event for event in events if event.get("batch_id") == batch_id]
    prepared_events = [event for event in matching_events if event.get("event") == "prepared"]
    reconciliation_events = [event for event in matching_events if event.get("event") == "predispatch-reconciled"]
    if len(prepared_events) != 1 or prepared_events[0] != {
        "event": "prepared", "batch_id": batch_id, "status": "pending",
        "source_sha256": expected["source_sha256"], "result_sha256": request_sha,
        "launch_state": "not_invoked"} or \
       (allow_reconciled and len(reconciliation_events) != 1) or \
       (not allow_reconciled and reconciliation_events):
        raise RecoveryError("predispatch-ledger-join")
    expected_names = {"claims", "config", "home", "overrides", "remaps", "autoconfig", "savefiles",
        "states", "system", "screenshots", "cache", "playlists", "recordings", "cheats", "history",
        "core-options", "logs", "retroarch.cfg", "request-1.json"}
    names = os.listdir(batch_fd)
    expected_directories = expected_names - {"retroarch.cfg", "request-1.json"}
    if set(names) != expected_names:
        raise RecoveryError("predispatch-artifact-inventory")
    for name in names:
        info = os.stat(name, dir_fd=batch_fd, follow_symlinks=False)
        if name in expected_directories:
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or \
               stat.S_IMODE(info.st_mode) != 0o700:
                raise RecoveryError("predispatch-artifact-inventory")
            child_fd = _open_archive_child_dir(batch_fd, name)
            try:
                if name != "claims" and os.listdir(child_fd):
                    raise RecoveryError("predispatch-artifact-inventory")
            finally:
                os.close(child_fd)
        elif not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
             stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
            raise RecoveryError("predispatch-artifact-inventory")
    claims_fd = _open_archive_child_dir(batch_fd, "claims")
    try:
        claim_names = os.listdir(claims_fd)
        if claim_names != ["claim-1.json"]:
            raise RecoveryError("predispatch-artifact-inventory")
        current_request = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
        current_claim = _archive_file_read(claims_fd, "claim-1.json", limit=16 * 1024, deadline=deadline)
    finally:
        os.close(claims_fd)
    if current_request != request_raw or current_claim != claim_raw:
        raise RecoveryError("predispatch-artifact-inventory")
    return {"result_sha256": digest(result_raw), "batches_sha256": digest(batches_raw),
        "request_sha256": request_sha, "claim_sha256": digest(claim_raw),
        "ledger_event_sha256": digest(json.dumps(prepared_events[0], sort_keys=True,
            separators=(",", ":")).encode()), "reservation_sha256": lease_sha,
        "reservation_token_sha256": digest(request["reservation_token"].encode()),
        "source_sha256": expected["source_sha256"]}


def private_predispatch_inputs(batch_root: Path, route: PrivateRouteContext, *,
                               require_lease: bool = True, allow_reconciled: bool = False,
                               check_reservation_absent: bool = True) -> dict:
    with private_predispatch_directory_fds(batch_root, route) as (install_fd, batch_fd):
        return _private_predispatch_inputs_from_fds(batch_root, route, install_fd, batch_fd,
            require_lease=require_lease, allow_reconciled=allow_reconciled,
            check_reservation_absent=check_reservation_absent)


def reconcile_private_predispatch_reservation(batch_root: Path,
                                              route: PrivateRouteContext | None = None,
                                              output_path: Path | None = None) -> dict:
    route = private_route_context(route)
    output = output_path if output_path is not None else PRIVATE_PREDISPATCH_RECONCILIATION
    if os.path.lexists(output):
        raise RecoveryError("predispatch-reconciliation-output-exists")
    descriptors = None
    try:
        verify_private_route_readiness(route)
        descriptors = private_predispatch_directory_fds(batch_root, route)
        install_fd, batch_fd = descriptors.__enter__()
    except (OSError, ValueError, RecoveryError, json.JSONDecodeError) as exc:
        record = {"schema": "phase9-private-predispatch-reconciliation.v1",
            "batch_id": PRIVATE_PREDISPATCH_BATCH_ID, "status": "held-unresolved", "outcome": "no-go",
            "acceptance_eligible": False, "native_hold": "preserved", "controller_dispatch": "unknown",
            "historical_terminal": "unknown", "historical_reap": "unknown",
            "blocker": str(exc).split(":", 1)[0] or "predispatch-evidence-unavailable"}
        if not os.path.lexists(output):
            write_exclusive(output, record)
        return record
    try:
        facts = _private_predispatch_inputs_from_fds(batch_root, route, install_fd, batch_fd)
        request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024,
                                         deadline=time.monotonic() + 60)
        request = json.loads(request_raw, object_pairs_hook=_unique)
        if not isinstance(request, dict) or request.get("schema") != "genewhip-private-route-request.v2":
            raise RecoveryError("predispatch-reread-request-invalid")
        reservation_token = request.get("reservation_token")
        if not isinstance(reservation_token, str) or \
           re.fullmatch(r"[a-f0-9]{32}", reservation_token) is None:
            raise RecoveryError("predispatch-reread-reservation-token-invalid")
        existing = private_batch_ledger_events(route.ledger_path)
        event = {"event": "predispatch-reconciled", "batch_id": PRIVATE_PREDISPATCH_BATCH_ID,
            "status": "no-go", "outcome": "no-go", "launch_state": "not_invoked",
            "controller_dispatch": "not-reached", "acceptance_eligible": False,
            "evidence_sha256": digest(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode())}
        if not any(item == event for item in existing):
            append_private_batch_event(event, route.ledger_path)
        # Recheck using the same pinned batch and install-root descriptors immediately before unlink.
        current = _private_predispatch_inputs_from_fds(batch_root, route, install_fd, batch_fd,
            allow_reconciled=True)
        if current != facts:
            raise RecoveryError("predispatch-inputs-changed-before-release")
        current_event = next((item for item in private_batch_ledger_events(route.ledger_path)
            if item.get("event") == "predispatch-reconciled" and
            item.get("batch_id") == PRIVATE_PREDISPATCH_BATCH_ID), None)
        if not isinstance(current_event, dict) or current_event.get("evidence_sha256") != event["evidence_sha256"]:
            raise RecoveryError("predispatch-ledger-reconciliation-drift")
        _release_route_reservation_fd(install_fd, PRIVATE_PREDISPATCH_BATCH_ID, reservation_token)
        record = {"schema": "phase9-private-predispatch-reconciliation.v1",
            "batch_id": PRIVATE_PREDISPATCH_BATCH_ID, "status": "reconciled-released", "outcome": "no-go",
            "acceptance_eligible": False, "native_hold": "preserved", "controller_dispatch": "not-reached",
            "historical_terminal": "unknown", "historical_reap": "unknown", "claim_state": "available",
            "reservation": "released-exact-owned-lease", **facts}
        write_exclusive(output, record)
        return record
    except (OSError, ValueError, RecoveryError, json.JSONDecodeError) as exc:
        record = {"schema": "phase9-private-predispatch-reconciliation.v1",
            "batch_id": PRIVATE_PREDISPATCH_BATCH_ID, "status": "held-unresolved", "outcome": "no-go",
            "acceptance_eligible": False, "native_hold": "preserved", "controller_dispatch": "unknown",
            "historical_terminal": "unknown", "historical_reap": "unknown",
            "blocker": str(exc).split(":", 1)[0] or "predispatch-evidence-unavailable"}
        if not os.path.lexists(output):
            write_exclusive(output, record)
        return record
    finally:
        if descriptors is not None:
            descriptors.__exit__(None, None, None)


def private_predispatch_reconciliation_chain_tail_valid(events: list[dict], prepared: dict,
        expected_event: dict) -> bool:
    """Accept the 09-31 pair alone or at its one exact place in e4→09-31→09-34."""
    if events and events[-1].get("event") == "dispatch-hold-reconciled":
        if len(events) < 2 or not private_dispatch_hold_reconciliation_chain_tail_valid(
                events, events[-2], events[-1]):
            return False
        events = events[:-2]
    prepared31 = [event for event in events if event.get("event") == "prepared" and
                  event.get("batch_id") == PRIVATE_PREDISPATCH_BATCH_ID]
    reconciled31 = [event for event in events if event.get("event") == "predispatch-reconciled" and
                    event.get("batch_id") == PRIVATE_PREDISPATCH_BATCH_ID]
    consumer_events = [event for event in events if event.get("batch_id") ==
                       PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID]
    if prepared31 != [prepared] or reconciled31 != [expected_event]:
        return False
    if len(events) >= 2 and events[-2:] == [prepared, expected_event] and not consumer_events:
        return True
    if len(events) < 5 or len(consumer_events) != 2:
        return False
    predecessor, prepared_event, reconciled_event, consumer_prepared, consumer_reconciled = events[-5:]
    return predecessor.get("event") == "audit" and \
        predecessor.get("batch_id") == PRIVATE_CONSUMER_CHAIN_PREDECESSOR_BATCH_ID and \
        predecessor.get("status") == "no-go" and predecessor.get("outcome") == "no-go" and \
        predecessor.get("failure_class") == "session_timeout" and \
        predecessor.get("cleanup_resolution") == "current_absence_observed" and \
        prepared_event == prepared and reconciled_event == expected_event and \
        consumer_prepared.get("event") == "prepared" and \
        consumer_prepared.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID and \
        consumer_prepared.get("status") == "pending" and \
        consumer_prepared.get("launch_state") == "not_invoked" and \
        consumer_reconciled.get("event") == "predispatch-reconciled" and \
        consumer_reconciled.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID and \
        consumer_reconciled.get("status") == "no-go" and \
        consumer_reconciled.get("outcome") == "no-go" and \
        consumer_reconciled.get("launch_state") == "not_invoked" and \
        consumer_reconciled.get("controller_dispatch") == "not-reached" and \
        consumer_reconciled.get("acceptance_eligible") is False


def private_dispatch_hold_reconciliation_chain_tail_valid(events: list[dict], prepared: dict,
        expected_event: dict) -> bool:
    """Accept only the exact 09-38 prepared/disposition pair after the 09-34 no-go."""
    batch_id = PRIVATE_DISPATCH_HOLD_BATCH_ID
    prepared_events = [event for event in events if event.get("event") == "prepared" and
                       event.get("batch_id") == batch_id]
    disposition_events = [event for event in events if event.get("event") == "dispatch-hold-reconciled" and
                          event.get("batch_id") == batch_id]
    if prepared_events != [prepared] or disposition_events != [expected_event] or len(events) < 3 or \
       events[-2:] != [prepared, expected_event]:
        return False
    predecessor = events[-3]
    return predecessor.get("event") == "predispatch-reconciled" and \
        predecessor.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID and \
        predecessor.get("status") == "no-go" and predecessor.get("outcome") == "no-go" and \
        predecessor.get("launch_state") == "not_invoked" and \
        predecessor.get("controller_dispatch") == "not-reached" and \
        predecessor.get("acceptance_eligible") is False


def verify_private_predispatch_reconciliation_facts(record_path: Path,
                                                     route: PrivateRouteContext,
                                                     *, check_reservation_absent: bool = True) -> dict:
    """Recompute the immutable no-dispatch join without refreshing old readiness."""
    record = checked_json(record_path)
    required = {"schema", "batch_id", "status", "outcome", "acceptance_eligible", "native_hold",
        "controller_dispatch", "historical_terminal", "historical_reap", "claim_state", "reservation",
        "result_sha256", "batches_sha256", "request_sha256", "claim_sha256", "ledger_event_sha256",
        "reservation_sha256", "reservation_token_sha256", "source_sha256"}
    if set(record) != required or record.get("schema") != "phase9-private-predispatch-reconciliation.v1" or \
       record.get("batch_id") != PRIVATE_PREDISPATCH_BATCH_ID or record.get("outcome") != "no-go" or \
       record.get("acceptance_eligible") is not False or record.get("native_hold") != "preserved" or \
       record.get("controller_dispatch") != "not-reached" or record.get("historical_terminal") != "unknown" or \
       record.get("historical_reap") != "unknown" or record.get("claim_state") != "available" or \
       record.get("status") != "reconciled-released" or \
       record.get("reservation") != "released-exact-owned-lease" or \
       (check_reservation_absent and os.path.lexists(private_route_historical_root(route) / "route-reservation.json")):
        raise RecoveryError("predispatch-reconciliation-invalid-or-held")
    batch_root = private_route_historical_batch_root(route, PRIVATE_PREDISPATCH_BATCH_ID)
    facts = private_predispatch_inputs(batch_root, route, require_lease=False, allow_reconciled=True,
        check_reservation_absent=check_reservation_absent)
    for key, value in facts.items():
        if record.get(key) != value:
            raise RecoveryError("predispatch-reconciliation-stale")
    events = private_batch_ledger_events(route.ledger_path)
    prepared = [event for event in events if event.get("event") == "prepared" and
                event.get("batch_id") == PRIVATE_PREDISPATCH_BATCH_ID]
    reconciled = [event for event in events if event.get("event") == "predispatch-reconciled" and
                  event.get("batch_id") == PRIVATE_PREDISPATCH_BATCH_ID]
    expected_event = {"event": "predispatch-reconciled", "batch_id": PRIVATE_PREDISPATCH_BATCH_ID,
        "status": "no-go", "outcome": "no-go", "launch_state": "not_invoked",
        "controller_dispatch": "not-reached", "acceptance_eligible": False,
        "evidence_sha256": digest(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode())}
    if len(prepared) != 1 or len(reconciled) != 1 or not \
       private_predispatch_reconciliation_chain_tail_valid(events, prepared[0], expected_event):
        raise RecoveryError("predispatch-reconciliation-ledger-missing")
    return {"status": record["status"], "outcome": "no-go", "acceptance_eligible": False,
        "reservation": "released-exact-owned-lease", "native_hold": "preserved"}


def verify_private_predispatch_reconciliation(record_path: Path,
                                               route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    verify_private_route_readiness(route)
    return verify_private_predispatch_reconciliation_facts(record_path, route)


@contextlib.contextmanager
def private_consumer_predispatch_directory_fds(batch_root: Path, route: PrivateRouteContext):
    batch_id = PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID
    proof_root = private_route_historical_root(route)
    if batch_root != proof_root / "batches" / batch_id:
        raise RecoveryError("consumer-predispatch-batch-identity")
    install_fd = _open_dir_chain(proof_root)
    try:
        info = os.fstat(install_fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("consumer-predispatch-install-unsafe")
        batches_fd = _open_archive_child_dir(install_fd, "batches")
        try:
            batch_fd = _open_archive_child_dir(batches_fd, batch_id)
        finally:
            os.close(batches_fd)
        try:
            yield install_fd, batch_fd
        finally:
            os.close(batch_fd)
    finally:
        os.close(install_fd)


def verify_private_consumer_original_source_proof(result: dict, batch: dict, trace_raw: bytes) -> dict:
    """Authenticate the source-era artifact set and exact pre-controller traceback."""
    source = result.get("source")
    execution = result.get("execution")
    attempt = batch.get("execute_attempt")
    if not isinstance(source, dict) or not isinstance(execution, dict) or not isinstance(attempt, dict):
        raise RecoveryError("consumer-predispatch-source-proof-missing")
    trace_sha = digest(trace_raw)
    if trace_sha != PRIVATE_CONSUMER_PREDISPATCH_TRACE_SHA256 or \
       execution.get("transcript_sha256") != trace_sha or attempt.get("transcript_sha256") != trace_sha or \
       attempt.get("error") != "KeyError:compiled_harness_sha256" or \
       attempt.get("source_order") != "raised while reading verified readiness result, before controller binary resolution and process runner entry":
        raise RecoveryError("consumer-predispatch-trace-join")
    if b"KeyError: 'compiled_harness_sha256'" not in trace_raw:
        raise RecoveryError("consumer-predispatch-trace-content")
    clearance_path = PHASE / "09-35-CLEARANCE.json"
    clearance_raw = read_source(clearance_path, limit=256 * 1024)
    if digest(clearance_raw) != source.get("clearance_sha256"):
        raise RecoveryError("consumer-predispatch-clearance-drift")
    clearance = json.loads(clearance_raw, object_pairs_hook=_unique)
    archive_ref = clearance.get("source_archive") if isinstance(clearance, dict) else None
    source_map = clearance.get("source_map") if isinstance(clearance, dict) else None
    source_map_dict = {item.get("path"): item.get("sha256") for item in source_map
        if isinstance(item, dict)} if isinstance(source_map, list) else {}
    source_map_sha = digest(json.dumps(source_map_dict, sort_keys=True).encode())
    if not isinstance(archive_ref, dict) or source.get("commit") != clearance.get("source_commit") or \
       source.get("source_set_id") not in str(archive_ref.get("path", "")) or \
       source.get("source_sha256") != source_map_sha:
        raise RecoveryError("consumer-predispatch-clearance-source-join")
    relative = archive_ref.get("path")
    if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise RecoveryError("consumer-predispatch-archive-path")
    manifest_path = PRIVATE_CONSUMER_SOURCE_ARCHIVE_ROOT / relative
    archive_fd = _open_dir_chain(manifest_path.parent)
    try:
        manifest_raw = _archive_file_read(archive_fd, manifest_path.name, limit=256 * 1024,
                                          deadline=time.monotonic() + 60)
        if digest(manifest_raw) != archive_ref.get("sha256"):
            raise RecoveryError("consumer-predispatch-archive-manifest-drift")
        manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
        expected_fields = {"schema", "source_commit", "source_set_sha256", "files", "manifest_complete"}
        if not isinstance(manifest, dict) or set(manifest) != expected_fields or \
           manifest.get("schema") != "private-source-preservation.v1" or \
           manifest.get("manifest_complete") is not True or manifest.get("source_commit") != source.get("commit") or \
           manifest.get("source_set_sha256") != source.get("source_set_id") or \
           not isinstance(manifest.get("files"), list) or not 1 <= len(manifest["files"]) <= 256:
            raise RecoveryError("consumer-predispatch-archive-manifest-invalid")
        files = manifest["files"]
        paths = [row.get("path") for row in files if isinstance(row, dict)]
        if len(paths) != len(files) or len(set(paths)) != len(paths):
            raise RecoveryError("consumer-predispatch-archive-inventory-invalid")
        total = 0
        failed_source = None
        deadline = time.monotonic() + 60
        for row in files:
            path_text = row.get("path")
            relpath = Path(path_text) if isinstance(path_text, str) else Path(".")
            if relpath.is_absolute() or not relpath.parts or any(part in {"", ".", ".."} for part in relpath.parts) or \
               type(row.get("byte_count")) is not int or row["byte_count"] < 0 or \
               not isinstance(row.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
                raise RecoveryError("consumer-predispatch-archive-entry-invalid")
            current_fd = os.dup(archive_fd)
            try:
                for part in relpath.parts[:-1]:
                    next_fd = _open_archive_child_dir(current_fd, part)
                    os.close(current_fd)
                    current_fd = next_fd
                raw = _archive_file_read(current_fd, relpath.parts[-1], limit=16 * 1024 * 1024,
                                         deadline=deadline)
            finally:
                os.close(current_fd)
            total += len(raw)
            if total > 256 * 1024 * 1024 or len(raw) != row["byte_count"] or digest(raw) != row["sha256"]:
                raise RecoveryError("consumer-predispatch-archive-byte-drift")
            if path_text == "scripts/evidence/retroarch_recovery.py":
                failed_source = raw
        if failed_source is None:
            raise RecoveryError("consumer-predispatch-failed-source-absent")
        source_text = failed_source.decode("utf-8")
        resolve_index = source_text.find("artifact = resolve_private_controller_binary(readiness[")
        key_index = source_text.find('readiness["compiled_harness_sha256"]', resolve_index)
        run_index = source_text.find("helper.run(", key_index)
        if resolve_index < 0 or key_index <= resolve_index or run_index <= key_index or \
           'readiness["controller_build_manifest_sha256"]' not in source_text[key_index:run_index]:
            raise RecoveryError("consumer-predispatch-failed-source-order")
        return {"source_commit": source["commit"], "source_set_id": source["source_set_id"],
            "source_archive_sha256": digest(manifest_raw), "trace_sha256": trace_sha}
    finally:
        os.close(archive_fd)


def _private_consumer_predispatch_inputs_from_fds(batch_root: Path, route: PrivateRouteContext,
        install_fd: int, batch_fd: int, *, require_lease: bool = True,
        allow_reconciled: bool = False, new_reservation: tuple[str, str] | None = None) -> dict:
    batch_id = PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID
    # A copied historical install is accessed through a synthetic test route,
    # but its authenticated lease/claim/install bytes remain production facts.
    # Ordinary synthetic route fixtures still require synthetic=True throughout.
    historical_copy = route.historical_install_root is not None
    expected_synthetic = route.synthetic and not historical_copy
    if batch_root != private_route_historical_batch_root(route, batch_id):
        raise RecoveryError("consumer-predispatch-batch-identity")
    result_raw = read_source(PRIVATE_CONSUMER_PREDISPATCH_RESULT, limit=256 * 1024)
    batches_raw = read_source(PRIVATE_CONSUMER_PREDISPATCH_BATCHES, limit=512 * 1024)
    trace_raw = read_source(PRIVATE_CONSUMER_PREDISPATCH_TRACE, limit=256 * 1024)
    if digest(result_raw) != PRIVATE_CONSUMER_PREDISPATCH_RESULT_SHA256 or \
       digest(batches_raw) != PRIVATE_CONSUMER_PREDISPATCH_BATCHES_SHA256 or \
       digest(trace_raw) != PRIVATE_CONSUMER_PREDISPATCH_TRACE_SHA256:
        raise RecoveryError("consumer-predispatch-immutable-evidence-drift")
    result = json.loads(result_raw, object_pairs_hook=_unique)
    batches = json.loads(batches_raw, object_pairs_hook=_unique)
    if result.get("schema") != "genewhip-phase9-plan34-result.v1" or \
       result.get("status") != "no-go-before-controller-dispatch" or \
       result.get("preparation", {}).get("batch_id") != batch_id or result.get("acceptance_eligible") is not False or \
       result.get("execution", {}).get("error") != "KeyError:compiled_harness_sha256" or \
       result.get("execution", {}).get("controller_dispatch") != "not-reached" or \
       result.get("execution", {}).get("permission_gate") != "not-reached" or \
       result.get("execution", {}).get("process_status_query") != "not-performed" or \
       result.get("reservation", {}).get("state") != "held-unresolved" or \
       result.get("claim_state") != "available":
        raise RecoveryError("consumer-predispatch-result-no-go-join")
    entries = batches.get("batches") if isinstance(batches, dict) else None
    matches = [item for item in entries if isinstance(item, dict) and item.get("batch_id") == batch_id] \
        if isinstance(entries, list) else []
    if batches.get("schema") != "genewhip-phase9-plan34-batches.v1" or \
       batches.get("native_hold") != "preserved-until-complete-accepted-conjunction" or len(matches) != 1:
        raise RecoveryError("consumer-predispatch-batches-join")
    batch = matches[0]
    source_proof = verify_private_consumer_original_source_proof(result, batch, trace_raw)
    deadline = time.monotonic() + 60
    request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
    claims_fd = _open_archive_child_dir(batch_fd, "claims")
    try:
        claim_raw = _archive_file_read(claims_fd, "claim-1.json", limit=16 * 1024, deadline=deadline)
        if os.listdir(claims_fd) != ["claim-1.json"]:
            raise RecoveryError("consumer-predispatch-claim-inventory")
    finally:
        os.close(claims_fd)
    request = json.loads(request_raw, object_pairs_hook=_unique)
    active_lease_identity = None
    claim = json.loads(claim_raw, object_pairs_hook=_unique)
    request_sha = digest(request_raw)
    if request_sha != batch.get("request_sha256") or request_sha != result.get("preparation", {}).get("request_sha256") or \
       request.get("schema") != "genewhip-private-route-request.v2" or request.get("batch_id") != batch_id or \
       request.get("reservation_owner") != batch_id or request.get("reservation_root") != \
       str(private_route_historical_identity(route)) or \
       not isinstance(request.get("reservation_token"), str) or \
       not re.fullmatch(r"[a-f0-9]{32}", request["reservation_token"]) or \
       claim != {"schema": "private-route-claim.v1", "batch_id": batch_id, "sequence": 1,
                 "state": "available", "synthetic": expected_synthetic} or \
       batch.get("controller_dispatch") != "not-reached" or batch.get("cleanup", {}).get("status") != "unresolved":
        raise RecoveryError("consumer-predispatch-request-claim-join")
    expected = request.get("expected")
    reservation = batch.get("reservation")
    if not isinstance(expected, dict) or not isinstance(reservation, dict) or \
       reservation.get("owner_matches_batch") is not True or reservation.get("state") != "held-unresolved" or \
       expected.get("reservation_sha256") != reservation.get("sha256"):
        raise RecoveryError("consumer-predispatch-reservation-binding")
    expected_names = {"app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
        "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256", "authority_sha256",
        "review_sha256", "readiness_sha256", "portable_marker_sha256", "source_sha256",
        "readiness_path", "review_path"}
    request_names = {"schema", "policy", "batch_id", "sequence", "first_audit_sha256", "private_root",
        "config", "app", "module", "fixture", "claim_root", "reservation_root", "reservation_owner",
        "reservation_token", "authority", "decision", "expected", "dispatch_clearance_path",
        "dispatch_clearance_sha256", "runtime_dispatch"}
    proof_identity = private_route_historical_identity(route)
    project_root = proof_identity.parents[1]
    install_record = checked_json(proof_identity / "install-record.json")
    install = validate_private_install(install_record, root=proof_identity, allow_synthetic=expected_synthetic)
    module_path = project_root / "build/phase9-regression/genewhip_libretro.dylib"
    fixture_path = project_root / "fixtures/independent-game-v2/game.bin"
    # The prepared request is historical 09-35 evidence. Authenticate the
    # exact paths and bytes it recorded; current 09-37 authorization is bound
    # independently by the supplied route and its fresh readiness gate.
    historical_clearance = PHASE / "09-35-CLEARANCE.json"
    historical_readiness = PHASE / "09-35-READINESS.json"
    historical_review = PHASE / "09-35-REVIEW.md"
    clearance_raw = read_source(historical_clearance, limit=256 * 1024)
    historical_readiness_raw = read_source(historical_readiness, limit=256 * 1024)
    historical_review_raw = read_source(historical_review, limit=256 * 1024)
    request_checks = (
        ("schema", set(request) == request_names and set(expected) == expected_names),
        ("policy", request.get("policy") == "D-22" and request.get("authority") == PRIVATE_ROUTE_POLICY),
        ("sequence", request.get("sequence") == 1 and request.get("first_audit_sha256") is None),
        ("root", request.get("private_root") == str(proof_identity / "batches" / batch_id) and
            request.get("config") == str(proof_identity / "batches" / batch_id / "retroarch.cfg") and
            request.get("claim_root") == str(proof_identity / "batches" / batch_id / "claims")),
        ("artifact-paths", request.get("app") == install["app_executable"] and
            request.get("module") == module_path.as_posix() and request.get("fixture") == fixture_path.as_posix()),
        ("decision", request.get("decision") == (PRIVATE_ROUTE_POLICY | expected)),
        ("bound-paths", request.get("dispatch_clearance_path") ==
            private_route_relative_path(historical_clearance) and
            expected.get("readiness_path") == private_route_relative_path(historical_readiness) and
            expected.get("review_path") == private_route_relative_path(historical_review) and
            private_route_request_discriminator_valid(request, root=batch_root, authenticate_clearance=False)),
        ("dispatch", request.get("dispatch_clearance_sha256") == digest(clearance_raw) and
            request.get("runtime_dispatch") == ["prelaunch", "runtime", "action-refresh"]),
        ("historical-readiness", expected.get("readiness_sha256") == digest(historical_readiness_raw)),
        ("historical-review", expected.get("review_sha256") == digest(historical_review_raw)),
        ("source", expected.get("source_sha256") == result.get("source", {}).get("source_sha256")),
        ("authority", expected.get("authority_sha256") == digest(read_source(route.authority_path))),
        ("review", expected.get("review_sha256") == digest(historical_review_raw)),
        ("readiness", expected.get("readiness_sha256") == digest(historical_readiness_raw)),
        ("install-manifest", expected.get("install_manifest_sha256") == install.get("manifest_sha256") and
            expected.get("install_manifest_file_sha256") == install_record.get("manifest_file_sha256") and
            expected.get("portable_marker_sha256") == install_record.get("portable_marker_sha256")),
        ("app", expected.get("app_sha256") == digest(read_source(Path(install["app_executable"]),
            limit=2 * 1024 * 1024 * 1024))),
        ("module", expected.get("module_sha256") == digest(read_source(module_path, limit=2 * 1024 * 1024 * 1024))),
        ("fixture", expected.get("fixture_sha256") == digest(read_source(fixture_path, limit=2 * 1024 * 1024 * 1024))))
    failed_request_check = next((name for name, passed in request_checks if not passed), None)
    if failed_request_check is not None:
        raise RecoveryError("consumer-predispatch-request-install-source-join:" + failed_request_check)
    batch_pins = batch.get("pinned_artifacts")
    if not isinstance(batch_pins, dict) or any(batch_pins.get(key) != expected.get(source_key) for key, source_key in (
        ("app_sha256", "app_sha256"), ("module_sha256", "module_sha256"),
        ("fixture_sha256", "fixture_sha256"), ("config_sha256", "config_sha256"),
        ("install_manifest_sha256", "install_manifest_sha256"),
        ("install_manifest_file_sha256", "install_manifest_file_sha256"))):
        raise RecoveryError("consumer-predispatch-pinned-artifact-join")
    if batch.get("claim", {}).get("sequence") != 1 or batch.get("claim", {}).get("state") != "available" or \
       batch.get("claim", {}).get("sha256") != digest(claim_raw):
        raise RecoveryError("consumer-predispatch-claim-digest")
    config_raw = _archive_file_read(batch_fd, "retroarch.cfg", limit=16 * 1024, deadline=deadline)
    if digest(config_raw) != expected.get("config_sha256") or \
       config_raw != child_consumer().private_config_bytes(proof_identity / "batches" / batch_id):
        raise RecoveryError("consumer-predispatch-config-drift")
    if require_lease:
        lease_raw = _archive_file_read(install_fd, "route-reservation.json", limit=4096, deadline=deadline)
        lease = json.loads(lease_raw, object_pairs_hook=_unique)
        if lease != {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                     "token": request["reservation_token"], "state": "held"}:
            raise RecoveryError("consumer-predispatch-lease-identity")
        lease_sha = digest((json.dumps(lease, sort_keys=True) + "\n").encode())
        if lease_sha != reservation.get("sha256") or digest(request["reservation_token"].encode()) != \
           reservation.get("token_sha256"):
            raise RecoveryError("consumer-predispatch-lease-binding")
    elif new_reservation is not None:
        active_fd = _open_dir_chain(route.install_root)
        try:
            historical_info = os.fstat(install_fd)
            active_info = os.fstat(active_fd)
            if not stat.S_ISDIR(historical_info.st_mode) or not stat.S_ISDIR(active_info.st_mode) or \
               active_info.st_uid != os.getuid() or stat.S_IMODE(active_info.st_mode) != 0o700:
                raise RecoveryError("consumer-predispatch-install-unsafe")
            same_install = (historical_info.st_dev, historical_info.st_ino) == \
                           (active_info.st_dev, active_info.st_ino)
            active_lease_sha = _validate_route_reservation_fd(active_fd, *new_reservation)
            if same_install:
                # The historical descriptor intentionally sees the exact new
                # lease when both roles point at one opened directory. The
                # request's old owner/token digest above remains historical.
                historical_lease_sha = _validate_route_reservation_fd(install_fd, *new_reservation)
                if historical_lease_sha != active_lease_sha:
                    raise RecoveryError("consumer-predispatch-active-lease-drift")
            else:
                try:
                    os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise RecoveryError("consumer-predispatch-old-lease-still-held")
            active_lease_identity = ((active_info.st_dev, active_info.st_ino), same_install, active_lease_sha)
        finally:
            os.close(active_fd)
        lease_sha = reservation.get("sha256")
    else:
        try:
            os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise RecoveryError("consumer-predispatch-lease-still-held")
        lease_sha = reservation.get("sha256")
    events = private_batch_ledger_events(route.ledger_path)
    matching = [event for event in events if event.get("batch_id") == batch_id]
    prepared = [event for event in matching if event.get("event") == "prepared"]
    reconciled = [event for event in matching if event.get("event") == "predispatch-reconciled"]
    if len(prepared) != 1 or (allow_reconciled and len(reconciled) != 1) or \
       (not allow_reconciled and reconciled) or prepared[0].get("status") != "pending" or \
       prepared[0].get("launch_state") != "not_invoked" or prepared[0].get("result_sha256") != request_sha:
        raise RecoveryError("consumer-predispatch-ledger-join")
    inventory_names = {"claims", "config", "home", "overrides", "remaps", "autoconfig", "savefiles", "states",
        "system", "screenshots", "cache", "playlists", "recordings", "cheats", "history", "core-options",
        "logs", "retroarch.cfg", "request-1.json"}
    names = os.listdir(batch_fd)
    if set(names) != inventory_names:
        raise RecoveryError("consumer-predispatch-inventory")
    directories = inventory_names - {"retroarch.cfg", "request-1.json"}
    for name in names:
        info = os.stat(name, dir_fd=batch_fd, follow_symlinks=False)
        if name in directories:
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise RecoveryError("consumer-predispatch-inventory")
            child_fd = _open_archive_child_dir(batch_fd, name)
            try:
                if (name == "claims" and os.listdir(child_fd) != ["claim-1.json"]) or \
                   (name != "claims" and os.listdir(child_fd)):
                    raise RecoveryError("consumer-predispatch-inventory")
            finally:
                os.close(child_fd)
        elif not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
             stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
            raise RecoveryError("consumer-predispatch-inventory")
    if _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline) != request_raw:
        raise RecoveryError("consumer-predispatch-request-race")
    if new_reservation is not None:
        if active_lease_identity is None:
            raise RecoveryError("consumer-predispatch-active-lease-unverified")
        root_identity, same_install, expected_active_lease_sha = active_lease_identity
        final_active_fd = _open_dir_chain(route.install_root)
        try:
            final_active_info = os.fstat(final_active_fd)
            final_historical_info = os.fstat(install_fd)
            if (final_active_info.st_dev, final_active_info.st_ino) != root_identity or \
               same_install != ((final_historical_info.st_dev, final_historical_info.st_ino) == root_identity):
                raise RecoveryError("consumer-predispatch-active-root-replaced")
            final_lease_sha = _validate_route_reservation_fd(final_active_fd, *new_reservation)
            if final_lease_sha != expected_active_lease_sha:
                raise RecoveryError("consumer-predispatch-active-lease-replaced")
            if same_install:
                historical_lease_sha = _validate_route_reservation_fd(install_fd, *new_reservation)
                if historical_lease_sha != final_lease_sha:
                    raise RecoveryError("consumer-predispatch-active-lease-drift")
            else:
                try:
                    os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise RecoveryError("consumer-predispatch-old-lease-still-held")
        finally:
            os.close(final_active_fd)
    return {"result_sha256": digest(result_raw), "batches_sha256": digest(batches_raw),
        "trace_sha256": digest(trace_raw), "request_sha256": request_sha, "claim_sha256": digest(claim_raw),
        "ledger_event_sha256": digest(json.dumps(prepared[0], sort_keys=True, separators=(",", ":")).encode()),
        "reservation_sha256": lease_sha, "reservation_token_sha256": digest(request["reservation_token"].encode()),
        "source_sha256": expected.get("source_sha256"), **source_proof}


def verify_private_consumer_predispatch_inputs(batch_root: Path,
        route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    with private_consumer_predispatch_directory_fds(batch_root, route) as (install_fd, batch_fd):
        facts = _private_consumer_predispatch_inputs_from_fds(batch_root, route, install_fd, batch_fd)
    return {"status": "reconciliable-no-dispatch", "acceptance_eligible": False, **facts}


def reconcile_private_consumer_predispatch_reservation(batch_root: Path,
        route: PrivateRouteContext | None = None, output_path: Path | None = None) -> dict:
    route = private_route_context(route)
    output = output_path if output_path is not None else PRIVATE_CONSUMER_PREDISPATCH_RECONCILIATION
    resume_record = None
    if os.path.lexists(output):
        try:
            candidate = checked_json(output)
        except (OSError, ValueError, RecoveryError, json.JSONDecodeError):
            raise RecoveryError("consumer-predispatch-reconciliation-output-exists") from None
        if candidate.get("schema") != "phase9-private-consumer-predispatch-reconciliation.v1" or \
           candidate.get("batch_id") != PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID or \
           candidate.get("status") not in {"release-pending", "held-unresolved"} or \
           candidate.get("acceptance_eligible") is not False:
            raise RecoveryError("consumer-predispatch-reconciliation-output-exists")
        resume_record = candidate
    descriptors = None
    try:
        verify_private_route_readiness(route)
        descriptors = private_consumer_predispatch_directory_fds(batch_root, route)
        install_fd, batch_fd = descriptors.__enter__()
        resume_has_event = resume_record is not None and any(
            item.get("event") == "predispatch-reconciled" and
            item.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID
            for item in private_batch_ledger_events(route.ledger_path))
        facts = _private_consumer_predispatch_inputs_from_fds(batch_root, route, install_fd, batch_fd,
            allow_reconciled=resume_has_event)
        request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024,
                                         deadline=time.monotonic() + 60)
        request = json.loads(request_raw, object_pairs_hook=_unique)
        token = request.get("reservation_token")
        if not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{32}", token):
            raise RecoveryError("consumer-predispatch-token-invalid")
        event = {"event": "predispatch-reconciled", "batch_id": PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
            "status": "no-go", "outcome": "no-go", "launch_state": "not_invoked",
            "controller_dispatch": "not-reached", "acceptance_eligible": False,
            "evidence_sha256": digest(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode())}
        with route_reservation_mutation_lock(route.install_root):
            existing = private_batch_ledger_events(route.ledger_path)
            prior_reconciliation = [item for item in existing if item.get("event") == "predispatch-reconciled" and
                item.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID]
            if prior_reconciliation:
                if resume_record is None or len(prior_reconciliation) != 1 or prior_reconciliation[0] != event:
                    raise RecoveryError("consumer-predispatch-ledger-already-reconciled")
            else:
                append_private_batch_event(event, route.ledger_path)
            # Keep supported ledger writers out from the last exact evidence check
            # through lease unlink; a per-append lock leaves a replacement window.
            with private_batch_ledger_mutation_lock(route.ledger_path):
                current = _private_consumer_predispatch_inputs_from_fds(batch_root, route,
                    install_fd, batch_fd, allow_reconciled=True)
                if current != facts:
                    raise RecoveryError("consumer-predispatch-evidence-drift-before-release")
                current_events = private_batch_ledger_events(route.ledger_path)
                if len(current_events) < 2 or current_events[-1] != event:
                    raise RecoveryError("consumer-predispatch-ledger-drift-before-release")
                # Persist a retryable intent before unlink, then promote only
                # after exact release succeeds. A pending record is not success.
                pending = {"schema": "phase9-private-consumer-predispatch-reconciliation.v1",
                    "batch_id": PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID, "status": "release-pending",
                    "outcome": "no-go", "acceptance_eligible": False, "native_hold": "preserved",
                    "controller_dispatch": "not-reached", "historical_terminal": "unknown",
                    "historical_reap": "unknown", "claim_state": "available",
                    "reservation": "exact-owned-lease-release-pending", **facts}
                if resume_record is None:
                    write_exclusive(output, pending)
                else:
                    if resume_record.get("status") == "release-pending" and any(
                            resume_record.get(key) != value for key, value in facts.items()):
                        raise RecoveryError("consumer-predispatch-pending-record-stale")
                    write_replace(output, pending)
                _release_route_reservation_fd(install_fd, PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID, token,
                                              mutation_lock_held=True)
                record = {**pending, "status": "reconciled-released",
                    "reservation": "released-exact-owned-lease"}
                write_replace(output, record)
        return record
    except (OSError, ValueError, RecoveryError, json.JSONDecodeError) as exc:
        blocker = str(exc).split(":", 1)[0] or "consumer-predispatch-evidence-unavailable"
        if isinstance(exc, OSError) and exc.filename:
            blocker += ":" + Path(exc.filename).name
        record = {"schema": "phase9-private-consumer-predispatch-reconciliation.v1",
            "batch_id": PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID, "status": "held-unresolved",
            "outcome": "no-go", "acceptance_eligible": False, "native_hold": "preserved",
            "controller_dispatch": "unknown", "historical_terminal": "unknown",
            "historical_reap": "unknown", "blocker": blocker}
        if not os.path.lexists(output):
            write_exclusive(output, record)
        return record
    finally:
        if descriptors is not None:
            descriptors.__exit__(None, None, None)


def verify_private_consumer_predispatch_reconciliation(record_path: Path,
        route: PrivateRouteContext | None = None, *,
        new_reservation: tuple[str, str] | None = None) -> dict:
    route = private_route_context(route)
    record = checked_json(record_path)
    required = {"schema", "batch_id", "status", "outcome", "acceptance_eligible", "native_hold",
        "controller_dispatch", "historical_terminal", "historical_reap", "claim_state", "reservation",
        "result_sha256", "batches_sha256", "trace_sha256", "request_sha256", "claim_sha256",
        "ledger_event_sha256", "reservation_sha256", "reservation_token_sha256", "source_sha256",
        "source_commit", "source_set_id", "source_archive_sha256"}
    completed = record.get("status") == "reconciled-released" and \
        record.get("reservation") == "released-exact-owned-lease"
    released_but_unpromoted = record.get("status") == "release-pending" and \
        record.get("reservation") == "exact-owned-lease-release-pending"
    if set(record) != required or record.get("schema") != "phase9-private-consumer-predispatch-reconciliation.v1" or \
       record.get("batch_id") != PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID or \
       not (completed or released_but_unpromoted) or record.get("outcome") != "no-go" or \
       record.get("acceptance_eligible") is not False or record.get("native_hold") != "preserved" or \
       record.get("controller_dispatch") != "not-reached" or record.get("historical_terminal") != "unknown" or \
       record.get("historical_reap") != "unknown" or record.get("claim_state") != "available" or \
       (new_reservation is None and os.path.lexists(route.install_root / "route-reservation.json")):
        raise RecoveryError("consumer-predispatch-reconciliation-invalid-or-held")
    batch_root = private_route_historical_batch_root(route, PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID)
    facts = None
    with private_consumer_predispatch_directory_fds(batch_root, route) as (install_fd, batch_fd):
        facts = _private_consumer_predispatch_inputs_from_fds(batch_root, route, install_fd, batch_fd,
            require_lease=False, allow_reconciled=True, new_reservation=new_reservation)
    if any(record.get(key) != value for key, value in facts.items()):
        raise RecoveryError("consumer-predispatch-reconciliation-stale")
    events = private_batch_ledger_events(route.ledger_path)
    prepared = [event for event in events if event.get("event") == "prepared" and
                event.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID]
    reconciled = [event for event in events if event.get("event") == "predispatch-reconciled" and
                  event.get("batch_id") == PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID]
    expected_event = {"event": "predispatch-reconciled", "batch_id": PRIVATE_CONSUMER_PREDISPATCH_BATCH_ID,
        "status": "no-go", "outcome": "no-go", "launch_state": "not_invoked",
        "controller_dispatch": "not-reached", "acceptance_eligible": False,
        "evidence_sha256": digest(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode())}
    chain_events = events
    if events and events[-1].get("event") == "dispatch-hold-reconciled":
        if len(events) < 2 or not private_dispatch_hold_reconciliation_chain_tail_valid(
                events, events[-2], events[-1]):
            raise RecoveryError("consumer-predispatch-reconciliation-dispatch-tail-invalid")
        chain_events = events[:-2]
    if len(prepared) != 1 or len(reconciled) != 1 or len(chain_events) < 2 or \
       chain_events[-2] != prepared[0] or chain_events[-1] != expected_event:
        raise RecoveryError("consumer-predispatch-reconciliation-ledger-missing")
    return {"status": "reconciled-released", "outcome": "no-go", "acceptance_eligible": False,
        "native_hold": "preserved", "reservation": "released-exact-owned-lease"}


@contextlib.contextmanager
def private_dispatch_hold_directory_fds(batch_root: Path, route: PrivateRouteContext):
    proof_root = private_route_historical_root(route)
    if batch_root != proof_root / "batches" / PRIVATE_DISPATCH_HOLD_BATCH_ID:
        raise RecoveryError("dispatch-hold-batch-identity")
    install_fd = _open_dir_chain(proof_root)
    try:
        info = os.fstat(install_fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("dispatch-hold-install-root-unsafe")
        batches_fd = _open_archive_child_dir(install_fd, "batches")
        try:
            batch_fd = _open_archive_child_dir(batches_fd, PRIVATE_DISPATCH_HOLD_BATCH_ID)
        finally:
            os.close(batches_fd)
        try:
            yield install_fd, batch_fd
        finally:
            os.close(batch_fd)
    finally:
        os.close(install_fd)


@contextlib.contextmanager
def private_exact_batch_directory_fds(batch_root: Path, route: PrivateRouteContext, batch_id: str):
    """Pin the selected existing batch and install directories without path re-resolution."""
    proof_root = private_route_historical_root(route)
    if batch_root != proof_root / "batches" / batch_id or not re.fullmatch(r"[a-f0-9]{32}", batch_id):
        raise RecoveryError("private-exact-batch-root-invalid")
    install_fd = _open_dir_chain(proof_root)
    try:
        info = os.fstat(install_fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("private-exact-batch-install-unsafe")
        batches_fd = _open_archive_child_dir(install_fd, "batches")
        try:
            batch_fd = _open_archive_child_dir(batches_fd, batch_id)
        finally:
            os.close(batches_fd)
        try:
            yield install_fd, batch_fd
        finally:
            os.close(batch_fd)
    finally:
        os.close(install_fd)


def verify_historical_private_source_archive(manifest_path: Path, expected_sha256: str,
        expected_source_map: list[dict], *, deadline: float) -> dict:
    """Authenticate retained 09-37 archive bytes without comparing them to newer source."""
    if manifest_path.is_absolute() is False:
        manifest_path = ROOT / manifest_path
    try:
        relative = manifest_path.relative_to(ROOT).as_posix()
    except ValueError as exc:
        raise RecoveryError("dispatch-hold-historical-archive-path") from exc
    if ".." in Path(relative).parts:
        raise RecoveryError("dispatch-hold-historical-archive-path")
    parent_fd = _open_dir_chain(manifest_path.parent)
    try:
        info = os.fstat(parent_fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("dispatch-hold-historical-archive-directory")
        raw = _archive_file_read(parent_fd, manifest_path.name, limit=256 * 1024, deadline=deadline)
        if digest(raw) != expected_sha256:
            raise RecoveryError("dispatch-hold-historical-archive-digest")
        manifest = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(manifest, dict) or set(manifest) != {
                "schema", "source_commit", "source_set_sha256", "files", "manifest_complete"} or \
           manifest.get("schema") != "private-source-preservation.v1" or \
           manifest.get("manifest_complete") is not True or \
           not isinstance(manifest.get("files"), list) or not 1 <= len(manifest["files"]) <= 256:
            raise RecoveryError("dispatch-hold-historical-archive-schema")
        files = manifest["files"]
        source_map = [{"path": item.get("path"), "sha256": item.get("sha256")} for item in files
                      if isinstance(item, dict)]
        if len(source_map) != len(files) or source_map != expected_source_map or \
           manifest.get("source_set_sha256") != _source_set_sha256(files) or \
           manifest_path.parent.name != manifest.get("source_set_sha256"):
            raise RecoveryError("dispatch-hold-historical-archive-map")
        names, directories = set(), set()
        def walk(directory_fd: int, prefix: str = "") -> None:
            entries = os.listdir(directory_fd)
            if len(names) + len(directories) + len(entries) > 1024:
                raise RecoveryError("dispatch-hold-historical-archive-entry-cap")
            for name in entries:
                _source_deadline_check(deadline)
                child_path = f"{prefix}/{name}" if prefix else name
                child_info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                if stat.S_ISDIR(child_info.st_mode):
                    directories.add(child_path)
                    child_fd = _open_archive_child_dir(directory_fd, name)
                    try:
                        walk(child_fd, child_path)
                    finally:
                        os.close(child_fd)
                elif stat.S_ISREG(child_info.st_mode):
                    names.add(child_path)
                else:
                    raise RecoveryError("dispatch-hold-historical-archive-special-file")
        walk(parent_fd)
        expected_names = {item["path"] for item in files} | {manifest_path.name}
        expected_directories = {parent.as_posix() for item in files
            for parent in Path(item["path"]).parents if parent.as_posix() != "."}
        if names != expected_names or directories != expected_directories:
            raise RecoveryError("dispatch-hold-historical-archive-inventory")
        for item in files:
            path = Path(item.get("path", ""))
            if path.is_absolute() or not path.parts or ".." in path.parts or \
               type(item.get("byte_count")) is not int or not 0 <= item["byte_count"] <= 16 * 1024 * 1024 or \
               not re.fullmatch(r"[0-9a-f]{64}", str(item.get("sha256", ""))):
                raise RecoveryError("dispatch-hold-historical-archive-entry")
            current_fd = os.dup(parent_fd)
            try:
                for part in path.parts[:-1]:
                    next_fd = _open_archive_child_dir(current_fd, part)
                    os.close(current_fd)
                    current_fd = next_fd
                content = _archive_file_read(current_fd, path.parts[-1], limit=16 * 1024 * 1024,
                                             deadline=deadline)
            finally:
                os.close(current_fd)
            if len(content) != item["byte_count"] or digest(content) != item["sha256"]:
                raise RecoveryError("dispatch-hold-historical-archive-byte-drift")
        return manifest
    finally:
        os.close(parent_fd)


def verify_historical_private_dispatch_clearance(clearance_path: Path,
        expected_clearance_sha256: str, *, deadline: float) -> dict:
    relative = clearance_path.relative_to(ROOT).as_posix()
    clearance_raw = _read_rooted_source(ROOT, relative, limit=256 * 1024, deadline=deadline)
    if digest(clearance_raw) != expected_clearance_sha256:
        raise RecoveryError("dispatch-hold-historical-clearance-drift")
    record = json.loads(clearance_raw, object_pairs_hook=_unique)
    required = {"schema", "source_map", "source_commit", "source_archive", "controller",
        "build_manifest", "transcript", "code_review", "security_review", "coverage_review",
        "d21_policy", "d22_authority", "config_policy", "status", "acceptance_eligible", "runtime"}
    if not isinstance(record, dict) or set(record) != required or \
       record.get("schema") != "phase9-private-dispatch-clearance.v1" or \
       record.get("status") != "conditional-launch-only" or record.get("acceptance_eligible") is not False or \
       record.get("runtime") != {"permission": "not-observed", "child": "not-observed",
          "window": "not-observed", "session": "not-observed", "native_activity": "not-observed"}:
        raise RecoveryError("dispatch-hold-historical-clearance-schema")
    source_map = record.get("source_map")
    if not isinstance(source_map, list) or not source_map:
        raise RecoveryError("dispatch-hold-historical-source-map")
    source_dict = {}
    for row in source_map:
        if not isinstance(row, dict) or set(row) != {"path", "sha256"} or \
           not isinstance(row.get("path"), str) or Path(row["path"]).is_absolute() or \
           ".." in Path(row["path"]).parts or row["path"] in source_dict or \
           not isinstance(row.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
            raise RecoveryError("dispatch-hold-historical-source-map-entry")
        source_dict[row["path"]] = row["sha256"]
    source_map = [{"path": path, "sha256": sha} for path, sha in sorted(source_dict.items())]
    evidence = {}
    for field in ("source_archive", "controller", "build_manifest", "transcript", "code_review",
                  "security_review", "coverage_review", "d21_policy", "d22_authority", "config_policy"):
        item = record.get(field)
        if not isinstance(item, dict) or set(item) != {"path", "sha256"} or \
           not isinstance(item.get("path"), str) or Path(item["path"]).is_absolute() or \
           ".." in Path(item["path"]).parts or not re.fullmatch(r"[0-9a-f]{64}", str(item.get("sha256"))):
            raise RecoveryError("dispatch-hold-historical-evidence-binding:" + field)
        raw = _read_rooted_source(ROOT, item["path"], limit=32 * 1024 * 1024, deadline=deadline)
        if digest(raw) != item["sha256"]:
            raise RecoveryError("dispatch-hold-historical-evidence-drift:" + field)
        evidence[field] = raw
    archive_ref = record["source_archive"]
    archive_path = ROOT / archive_ref["path"]
    manifest = verify_historical_private_source_archive(archive_path, archive_ref["sha256"], source_map,
                                                        deadline=deadline)
    if manifest.get("source_commit") != record.get("source_commit"):
        raise RecoveryError("dispatch-hold-historical-source-commit")
    source_set_id = manifest["source_set_sha256"]
    source_root = Path(archive_ref["path"]).parent
    if source_root != Path("build/phase9-source-archive") / source_set_id:
        raise RecoveryError("dispatch-hold-historical-source-set-path")
    build_manifest = json.loads(evidence["build_manifest"], object_pairs_hook=_unique)
    if not isinstance(build_manifest, dict) or build_manifest.get("source_before_sha256") != source_dict or \
       build_manifest.get("source_after_sha256") != source_dict or \
       build_manifest.get("binary_sha256") != record["controller"]["sha256"]:
        raise RecoveryError("dispatch-hold-historical-build-join")
    controller_raw = _read_rooted_source(ROOT, record["controller"]["path"], limit=128 * 1024 * 1024,
                                         deadline=deadline)
    if digest(controller_raw) != record["controller"]["sha256"]:
        raise RecoveryError("dispatch-hold-historical-controller-drift")
    transcript = evidence["transcript"]
    if b"Ran " not in transcript or b"OK" not in transcript or b"FAILED" in transcript or b"ERROR" in transcript:
        raise RecoveryError("dispatch-hold-historical-source-transcript")
    review_identity = {"source_commit": record["source_commit"], "source_set_id": source_set_id,
        "archive_manifest_sha256": archive_ref["sha256"], "controller_sha256": record["controller"]["sha256"],
        "controller_build_manifest_sha256": record["build_manifest"]["sha256"],
        "contract_transcript_sha256": record["transcript"]["sha256"]}
    for field in ("code_review", "security_review", "coverage_review"):
        review = evidence[field].decode("utf-8")
        if authoritative_review_verdict(review) != "PASS" or \
           review_source_digests(review, expected_paths=set(source_dict)) != source_dict or \
           any(_frontmatter_value(review, key) != value for key, value in review_identity.items()):
            raise RecoveryError("dispatch-hold-historical-review-join:" + field)
    if json.loads(evidence["d21_policy"], object_pairs_hook=_unique) != POLICY or \
       json.loads(evidence["d22_authority"], object_pairs_hook=_unique) != PRIVATE_ROUTE_POLICY or \
       evidence["config_policy"] != child_consumer().private_config_bytes(
           PRIVATE_INSTALL_ROOT / "batch-config-policy"):
        raise RecoveryError("dispatch-hold-historical-policy-or-config")
    return {"clearance_sha256": digest(clearance_raw), "source_commit": record["source_commit"],
        "source_set_id": source_set_id, "source_map_sha256": digest(json.dumps(source_dict,
            sort_keys=True).encode()), "source_archive_sha256": archive_ref["sha256"],
        "controller_sha256": record["controller"]["sha256"],
        "build_manifest_sha256": record["build_manifest"]["sha256"],
        "source_transcript_sha256": record["transcript"]["sha256"]}


def _private_09_40_preparation_abort_argv() -> dict[str, list[str]]:
    base = ["python3", "-I", "scripts/evidence/retroarch_recovery.py", "--private-route"]
    common = ["--clearance-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-CLEARANCE.json",
        "--readiness-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-READINESS.json",
        "--review-path", ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-REVIEW.md",
        "--timeout-seconds", "60"]
    return {
        "readiness": [*base, "--verify-readiness", *common],
        "repair": [*base, "--verify-repair-record",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-REPAIR.json", *common],
        "reconciliation": [*base, "--verify-dispatch-hold-reconciliation",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-RECONCILIATION.json", *common],
        "controller-admission": [*base, "--verify-controller-admission", *common],
        "capability-preflight": [*base, "--preflight-capabilities", *common],
        "capability-preflight-corrected": [*base, "--preflight-successor-capability", *common],
        "prepare-batch": [*base, "--prepare-batch", "--repair-record",
            ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-39-REPAIR.json", *common],
    }


def _private_09_40_abort_read_evidence(root: Path | None = None) -> tuple[dict[str, bytes], dict[str, dict]]:
    root = root or PRIVATE_09_40_PREPARATION_ABORT_EVIDENCE
    root_fd = _open_dir_chain(root)
    try:
        info = os.fstat(root_fd)
        expected_names = set(PRIVATE_09_40_PREPARATION_ABORT_EVIDENCE_SHA256)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700 or \
           set(os.listdir(root_fd)) != expected_names:
            raise RecoveryError("preparation-abort-evidence-root-or-inventory")
        raw: dict[str, bytes] = {}
        for name, expected_sha in PRIVATE_09_40_PREPARATION_ABORT_EVIDENCE_SHA256.items():
            value = _archive_file_read(root_fd, name, limit=1024 * 1024, deadline=time.monotonic() + 60)
            if digest(value) != expected_sha:
                raise RecoveryError("preparation-abort-original-evidence-drift:" + name)
            raw[name] = value
    finally:
        os.close(root_fd)
    parsed = {name: json.loads(value, object_pairs_hook=_unique)
              for name, value in raw.items() if name.endswith(".json")}
    return raw, parsed


def _private_09_40_abort_command_facts(raw: dict[str, bytes], parsed: dict[str, dict]) -> dict:
    expected_argv = _private_09_40_preparation_abort_argv()
    specs = [
        ("readiness", 0, "returncode", True),
        ("repair", 0, "returncode", True),
        ("reconciliation", 0, "returncode", True),
        ("controller-admission", 0, "returncode", True),
        ("capability-preflight", 2, "returncode", True),
        ("capability-preflight-corrected", 0, "exit_code", False),
        ("prepare-batch", 2, "exit_code", False),
    ]
    result = {}
    for name, exit_code, exit_key, has_name in specs:
        record = parsed.get(name + ".json")
        if not isinstance(record, dict) or record.get("argv") != expected_argv[name] or \
           record.get(exit_key) != exit_code or record.get("stdout_sha256") != digest(raw[name + ".stdout"]) or \
           record.get("stderr_sha256") != digest(raw[name + ".stderr"]):
            raise RecoveryError("preparation-abort-command-receipt-join:" + name)
        if has_name:
            if record.get("name") != name or record.get("command") != " ".join(expected_argv[name]) or \
               not isinstance(record.get("duration_ms"), (int, float)) or not 0 <= record["duration_ms"] <= 60_000 or \
               type(record.get("started_monotonic_ns")) is not int or \
               type(record.get("finished_monotonic_ns")) is not int or \
               record["finished_monotonic_ns"] < record["started_monotonic_ns"]:
                raise RecoveryError("preparation-abort-command-timing-or-name:" + name)
            if name in {"controller-admission", "capability-preflight"} and \
               record.get("context") != "host-cleanup-v1":
                raise RecoveryError("preparation-abort-command-context:" + name)
        else:
            if type(record.get("duration_ns")) is not int or not 0 <= record["duration_ns"] <= 60_000_000_000 or \
               type(record.get("monotonic_start_ns")) is not int or \
               type(record.get("monotonic_end_ns")) is not int or \
               record["monotonic_end_ns"] < record["monotonic_start_ns"] or \
               record.get("process_context") != ("host-cleanup-v1" if name == "capability-preflight-corrected" else None):
                raise RecoveryError("preparation-abort-command-timing-or-context:" + name)
        result[name] = {"record_path": "build/phase9-preflight/09-40-20261113T0504Z/" + name + ".json",
            "record_sha256": digest(raw[name + ".json"]), "argv_sha256": digest(
                json.dumps(expected_argv[name], separators=(",", ":")).encode()),
            "exit_code": exit_code, "stdout_sha256": digest(raw[name + ".stdout"]),
            "stderr_sha256": digest(raw[name + ".stderr"])}

    readiness = json.loads(raw["readiness.stdout"], object_pairs_hook=_unique)
    repair = json.loads(raw["repair.stdout"], object_pairs_hook=_unique)
    reconciliation = json.loads(raw["reconciliation.stdout"], object_pairs_hook=_unique)
    admission = json.loads(raw["controller-admission.stdout"], object_pairs_hook=_unique)
    capability = json.loads(raw["capability-preflight-corrected.stdout"], object_pairs_hook=_unique)
    if readiness.get("schema") != "phase9-private-dispatch-readiness.v1" or \
       readiness.get("source_commit") != PRIVATE_09_40_FAILED_SOURCE_COMMIT or \
       readiness.get("acceptance_eligible") is not False or readiness.get("permissions") != "not-queried" or \
       repair != {"acceptance_eligible": False, "native_activity": "none", "native_hold": "preserved",
                  "reservation": "absent", "status": "repair-record-verified"} or \
       reconciliation != {"acceptance_eligible": False, "native_hold": "preserved", "outcome": "no-go",
                  "reservation": "released-exact-owned-lease", "status": "reconciled-released"} or \
       admission.get("schema") != "phase9-private-controller-admission.v1" or \
       admission.get("status") != "admitted" or admission.get("acceptance_eligible") is not False or \
       admission.get("native_calls") != 0 or \
       admission.get("dispatch_clearance_sha256") != PRIVATE_09_39_CLEARANCE_SHA256 or \
       capability.get("schema") != "phase9-private-successor-capability-preflight.v1" or \
       capability.get("status") != "capability-available" or capability.get("acceptance_eligible") is not False or \
       capability.get("native_activity") != "permission-preflight-only" or capability.get("native_calls") != 0 or \
       capability.get("controller_reaped") is not True or \
       capability.get("dispatch_clearance_sha256") != PRIVATE_09_39_CLEARANCE_SHA256:
        raise RecoveryError("preparation-abort-preflight-results-invalid")
    if raw["capability-preflight.stdout"] or b"usage:" not in raw["capability-preflight.stderr"] or \
       b"one of the arguments" not in raw["capability-preflight.stderr"]:
        raise RecoveryError("preparation-abort-malformed-capability-attempt-invalid")
    attempt = parsed.get("prepare-batch.json")
    prepare_record = result["prepare-batch"]
    audit = parsed.get("partial-prepare-hash-audit.json")
    if not isinstance(attempt, dict) or prepare_record["argv_sha256"] != \
       "e6227a746487f27f680fb22eadbaaa175565de3c4d298ab7733d0a015f1b618a" or \
       prepare_record["record_sha256"] != "bb777f9960e4aab0605a757ee7278ca3dc32ce5cb125177c2411f50410bf9c71" or \
       prepare_record["stdout_sha256"] != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" or \
       prepare_record["stderr_sha256"] != "d0521da4960f8e4a6b9dc50374d8eafa7a7cfba553e862455af61627d7fdf13d" or \
       raw["prepare-batch.stderr"] != b"recovery: RecoveryError: consumer-predispatch-old-lease-still-held\n" or \
       not isinstance(audit, dict):
        raise RecoveryError("preparation-abort-failed-attempt-invalid")
    expected_audit = {
        "audit": "phase9-plan40-partial-prepare-read-only-hash-audit.v1",
        "attempt": {"argv_sha256": prepare_record["argv_sha256"], "duration_ns": attempt["duration_ns"],
            "exit_code": 2, "stderr_sha256": prepare_record["stderr_sha256"],
            "stdout_sha256": prepare_record["stdout_sha256"]},
        "acceptance_projection": {"exists": False},
        "batch_ledger": {"event_count": 11, "exists": True, "kind": "regular", "last_event": "dispatch-hold-reconciled",
            "last_event_batch_id_sha256": "104e53400890c31e426b0e67dbdcc788c4cf786c950f42b4d8fb7428f0a22bd1",
            "last_event_sha256": "7f67f2b96bdbf0b6fcbedc7e15432e2e0bb1ac79f170742bcb6909d897884cca",
            "mode": 384, "nlink": 1, "sha256": "54abd2ed0f936fea59682f4e931efb46cf6fbc6091b2cfb6bc83cd509e252fff",
            "size_bytes": 5473, "uid": os.getuid()},
        "native_activity": {"captures": 0, "key_events": 0, "launches": 0,
            "permission_changes": 0, "process_queries": 0},
        "private_batches_directory": {"entry_count": 8, "exists": True, "kind": "directory",
            "mode": 448, "names_sha256": "bf7f99f59446318a8e31f5652e00d0b08b7c02899f01072052c6e2b6f219ddfc",
            "nlink": 10, "uid": os.getuid()},
        "production_source": {"matches_09_39_clearance": True,
            "path": "scripts/evidence/retroarch_recovery.py",
            "sha256": PRIVATE_09_40_FAILED_RECOVERY_SHA256},
        "reservation": {"exists": False}, "reservation_lock": {"exists": False},
        "source_order": {"request_claim_and_prepared_ledger_event_not_reached": True,
            "second_repair_check_failed_before_batch_root_mkdir": True}}
    if audit != expected_audit:
        raise RecoveryError("preparation-abort-post-audit-invalid")
    result["post_audit_sha256"] = digest(raw["partial-prepare-hash-audit.json"])
    return result


def _private_09_40_abort_archived_source(clearance: dict, historical: dict, *, deadline: float) -> bytes:
    source_archive = clearance.get("source_archive")
    source_map = clearance.get("source_map")
    if not isinstance(source_archive, dict) or not isinstance(source_map, list):
        raise RecoveryError("preparation-abort-source-archive-missing")
    source_map_dict = {row.get("path"): row.get("sha256") for row in source_map if isinstance(row, dict)}
    if len(source_map_dict) != len(source_map) or \
       source_map_dict.get("scripts/evidence/retroarch_recovery.py") != PRIVATE_09_40_FAILED_RECOVERY_SHA256 or \
       historical.get("source_commit") != PRIVATE_09_40_FAILED_SOURCE_COMMIT or \
       historical.get("source_archive_sha256") != source_archive.get("sha256"):
        raise RecoveryError("preparation-abort-source-identity")
    manifest_path = ROOT / source_archive["path"]
    manifest = verify_historical_private_source_archive(manifest_path, source_archive["sha256"], source_map,
                                                        deadline=deadline)
    source_root = manifest_path.parent
    directory_fd = _open_dir_chain(source_root)
    try:
        for part in ("scripts", "evidence"):
            next_fd = _open_archive_child_dir(directory_fd, part)
            os.close(directory_fd)
            directory_fd = next_fd
        source_raw = _archive_file_read(directory_fd, "retroarch_recovery.py", limit=16 * 1024 * 1024,
                                        deadline=deadline)
    finally:
        os.close(directory_fd)
    if digest(source_raw) != PRIVATE_09_40_FAILED_RECOVERY_SHA256:
        raise RecoveryError("preparation-abort-archived-source-drift")
    return source_raw


def _private_09_40_abort_source_order(source_raw: bytes) -> dict:
    text = source_raw.decode("utf-8")
    prepare_start = text.find("def prepare_private_route_batch(")
    prepare_end = text.find("\ndef private_batch_ledger_events(", prepare_start)
    consumer_start = text.find("def _private_consumer_predispatch_inputs_from_fds(")
    consumer_end = text.find("\ndef verify_private_consumer_predispatch_inputs(", consumer_start)
    if min(prepare_start, prepare_end, consumer_start, consumer_end) < 0:
        raise RecoveryError("preparation-abort-source-functions-missing")
    prepare = text[prepare_start:prepare_end]
    consumer = text[consumer_start:consumer_end]
    order = [prepare.find("check_repair_gate()"), prepare.find("with acquire_route_reservation("),
        prepare.find("ledger_events_now = check_repair_gate((batch_id, token))"),
        prepare.find("release_unlaunched_route_reservation(route.install_root, batch_id, token, batch_root)"),
        prepare.find("batch_root.mkdir(mode=0o700)"),
        prepare.find('write_exclusive(batch_root / "request-1.json", request)'),
        prepare.find('write_exclusive(batch_root / "claims/claim-1.json"'),
        prepare.find('append_private_batch_event({"event": "prepared"')]
    lease_branch = consumer.find("elif new_reservation is not None:")
    if any(index < 0 for index in order) or not order == sorted(order) or lease_branch < 0 or \
       "consumer-predispatch-old-lease-still-held" not in consumer[lease_branch:] or \
       consumer.find("batch_root.mkdir", lease_branch) >= 0:
        raise RecoveryError("preparation-abort-source-order-unproved")
    return {"second_repair_check_before_batch_root_mkdir": True,
        "unlaunched_cleanup_invoked_before_batch_root_mkdir": True,
        "request_claim_prepared_event_not_reached": True,
        "active_vs_historical_lease_error": "consumer-predispatch-old-lease-still-held"}


def _private_09_40_abort_live_snapshot_matches(audit: dict) -> None:
    phase_fd = _open_dir_chain(PHASE)
    try:
        ledger_raw = _archive_file_read(phase_fd, PRIVATE_BATCH_LEDGER.name,
            limit=4 * 1024 * 1024, deadline=time.monotonic() + 60)
        ledger_info = os.stat(PRIVATE_BATCH_LEDGER.name, dir_fd=phase_fd, follow_symlinks=False)
    finally:
        os.close(phase_fd)
    ledger = json.loads(ledger_raw, object_pairs_hook=_unique)
    ledger_state = audit["batch_ledger"]
    events = ledger.get("events") if isinstance(ledger, dict) else None
    last = events[-1] if isinstance(events, list) and events else {}
    if digest(ledger_raw) != ledger_state["sha256"] or len(events) != ledger_state["event_count"] or \
       last.get("event") != ledger_state["last_event"] or \
       digest(last.get("batch_id", "").encode()) != ledger_state["last_event_batch_id_sha256"] or \
       digest(json.dumps(last, sort_keys=True, separators=(",", ":")).encode()) != ledger_state["last_event_sha256"] or \
       ledger_info.st_size != ledger_state["size_bytes"] or stat.S_IMODE(ledger_info.st_mode) != ledger_state["mode"] or \
       ledger_info.st_nlink != ledger_state["nlink"] or ledger_info.st_uid != ledger_state["uid"]:
        raise RecoveryError("preparation-abort-live-ledger-drift")

    install_fd = _open_dir_chain(PRIVATE_INSTALL_ROOT)
    try:
        install_info = os.fstat(install_fd)
        if not stat.S_ISDIR(install_info.st_mode) or install_info.st_uid != os.getuid() or \
           stat.S_IMODE(install_info.st_mode) != 0o700:
            raise RecoveryError("preparation-abort-live-install-unsafe")
        for name, expected in (("route-reservation.json", False), ("route-reservation.lock", False)):
            try:
                os.stat(name, dir_fd=install_fd, follow_symlinks=False)
            except FileNotFoundError:
                exists = False
            else:
                exists = True
            if exists != expected:
                raise RecoveryError("preparation-abort-live-lease-state-drift")
        batches_fd = _open_archive_child_dir(install_fd, "batches")
        try:
            batches_info = os.fstat(batches_fd)
            names = sorted(os.listdir(batches_fd))
        finally:
            os.close(batches_fd)
    finally:
        os.close(install_fd)
    batch_state = audit["private_batches_directory"]
    if len(names) != batch_state["entry_count"] or \
       digest("\n".join(names).encode()) != batch_state["names_sha256"] or \
       batches_info.st_uid != batch_state["uid"] or stat.S_IMODE(batches_info.st_mode) != batch_state["mode"] or \
       batches_info.st_nlink != batch_state["nlink"]:
        raise RecoveryError("preparation-abort-live-batches-drift")
    projection = ROOT / "evidence/phase9-retroarch-recovery.json"
    if os.path.lexists(projection) != audit["acceptance_projection"]["exists"]:
        raise RecoveryError("preparation-abort-live-projection-drift")


def _private_09_40_abort_current_binding(route: PrivateRouteContext, *, timeout_seconds: int = 60) -> dict:
    readiness = verify_private_route_readiness(route)
    clearance_raw = _read_rooted_source(ROOT, private_route_relative_path(route.clearance_path),
        limit=256 * 1024, deadline=time.monotonic() + timeout_seconds)
    readiness_raw = _read_rooted_source(ROOT, private_route_relative_path(route.readiness_path),
        limit=256 * 1024, deadline=time.monotonic() + timeout_seconds)
    review_raw = _read_rooted_source(ROOT, private_route_relative_path(route.review_path),
        limit=256 * 1024, deadline=time.monotonic() + timeout_seconds)
    clearance_record = json.loads(clearance_raw, object_pairs_hook=_unique)
    source_map = {row["path"]: row["sha256"] for row in clearance_record["source_map"]}
    if clearance_record.get("schema") != "phase9-private-dispatch-clearance.v1" or \
       clearance_record.get("status") != "conditional-launch-only" or \
       clearance_record.get("acceptance_eligible") is not False or \
       readiness.get("acceptance_eligible") is not False or \
       readiness.get("permissions") != "not-queried" or readiness.get("native_activity") != "none":
        raise RecoveryError("preparation-abort-current-authorization-invalid")
    return {"clearance_path": private_route_relative_path(route.clearance_path),
        "clearance_sha256": digest(clearance_raw),
        "readiness_path": private_route_relative_path(route.readiness_path),
        "readiness_sha256": digest(readiness_raw),
        "review_path": private_route_relative_path(route.review_path),
        "review_sha256": digest(review_raw),
        "source_commit": clearance_record["source_commit"],
        "source_map_sha256": digest(json.dumps(source_map, sort_keys=True).encode()),
        "source_archive_path": clearance_record["source_archive"]["path"],
        "source_archive_sha256": clearance_record["source_archive"]["sha256"],
        "controller_sha256": clearance_record["controller"]["sha256"],
        "build_manifest_sha256": clearance_record["build_manifest"]["sha256"],
        "contract_transcript_sha256": clearance_record["transcript"]["sha256"],
        "acceptance_eligible": False, "permissions": "not-queried",
        "runtime": {"dispatch": "not-observed", "child": "not-observed", "window": "not-observed"}}


def _private_09_40_abort_original_09_41_binding(*, timeout_seconds: int = 60) -> dict:
    """Rebuild the original verifier identity from pinned, immutable 09-41 evidence."""
    deadline = time.monotonic() + timeout_seconds
    clearance_path = PHASE / "09-41-CLEARANCE.json"
    readiness_path = PHASE / "09-41-READINESS.json"
    review_path = PHASE / "09-41-REVIEW.md"
    historical = verify_historical_private_dispatch_clearance(clearance_path,
        PRIVATE_09_41_ABORT_CLEARANCE_SHA256, deadline=deadline)
    clearance_raw = _read_rooted_source(ROOT, private_route_relative_path(clearance_path),
        limit=256 * 1024, deadline=deadline)
    readiness_raw = _read_rooted_source(ROOT, private_route_relative_path(readiness_path),
        limit=256 * 1024, deadline=deadline)
    review_raw = _read_rooted_source(ROOT, private_route_relative_path(review_path),
        limit=256 * 1024, deadline=deadline)
    if digest(readiness_raw) != PRIVATE_09_41_ABORT_READINESS_SHA256 or \
       digest(review_raw) != PRIVATE_09_41_ABORT_REVIEW_SHA256:
        raise RecoveryError("preparation-abort-original-09-41-evidence-drift")
    clearance = json.loads(clearance_raw, object_pairs_hook=_unique)
    readiness = json.loads(readiness_raw, object_pairs_hook=_unique)
    source_map = {row["path"]: row["sha256"] for row in clearance["source_map"]}
    expected_readiness = _successor_readiness_value(clearance_raw, clearance, source_map)
    if readiness != expected_readiness or authoritative_review_verdict(review_raw.decode("utf-8")) != "PASS":
        raise RecoveryError("preparation-abort-original-09-41-readiness-or-review")
    return {"clearance_path": private_route_relative_path(clearance_path),
        "clearance_sha256": historical["clearance_sha256"],
        "readiness_path": private_route_relative_path(readiness_path),
        "readiness_sha256": digest(readiness_raw),
        "review_path": private_route_relative_path(review_path),
        "review_sha256": digest(review_raw),
        "source_commit": historical["source_commit"],
        "source_map_sha256": historical["source_map_sha256"],
        "source_archive_path": clearance["source_archive"]["path"],
        "source_archive_sha256": historical["source_archive_sha256"],
        "controller_sha256": historical["controller_sha256"],
        "build_manifest_sha256": historical["build_manifest_sha256"],
        "contract_transcript_sha256": clearance["transcript"]["sha256"],
        "acceptance_eligible": False, "permissions": "not-queried",
        "runtime": {"dispatch": "not-observed", "child": "not-observed", "window": "not-observed"}}


def _private_09_40_abort_record_value(original: dict, source_order: dict, historical: dict,
        current: dict) -> dict:
    return {"schema": "phase9-preparation-aborted-before-request.v1", "plan": "09-40",
        "outcome": "no-go", "acceptance_eligible": False,
        "prepare_invocations": 1, "execute_invocations": 0, "prepare_returncode": 2,
        "request": "not-created", "batch": "not-created", "claim": "not-created",
        "prepared_event": "not-appended", "prior_capability_preflight": "observed-available-before-prepare",
        "native_activity_during_prepare": {"launches": 0, "key_events": 0, "captures": 0,
            "permission_changes": 0, "process_queries": 0, "window_queries": 0},
        "attempt": original["prepare-batch"],
        "preflight": {name: facts for name, facts in original.items() if name != "prepare-batch" and
                      name != "post_audit_sha256"},
        "post_audit_sha256": original["post_audit_sha256"],
        "recorded_transaction_state": {"ledger_sha256": "54abd2ed0f936fea59682f4e931efb46cf6fbc6091b2cfb6bc83cd509e252fff",
            "ledger_event_count": 11, "last_ledger_event": "dispatch-hold-reconciled",
            "reservation": "absent", "reservation_lock": "absent", "batches_entry_count": 8,
            "batches_names_sha256": "bf7f99f59446318a8e31f5652e00d0b08b7c02899f01072052c6e2b6f219ddfc",
            "acceptance_projection": "absent"},
        "failure_stage": "consumer-predispatch-old-lease-still-held",
        "source_order": source_order,
        "failed_source": {"commit": PRIVATE_09_40_FAILED_SOURCE_COMMIT,
            "recovery_sha256": PRIVATE_09_40_FAILED_RECOVERY_SHA256,
            "archive_manifest_sha256": historical["source_archive_sha256"],
            "source_set_id": historical["source_set_id"]},
        "current_reviewed_verifier": current}


def record_private_preparation_abort(output_path: Path,
        route: PrivateRouteContext | None = None, *, timeout_seconds: int = 60) -> dict:
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("preparation-abort-timeout-range")
    route = private_route_context(route)
    path = _route_artifact_path(output_path, PRIVATE_09_40_PREPARATION_ABORT_RESULT)
    if path.name != "09-40-RESULT.json" or os.path.lexists(path):
        raise RecoveryError("preparation-abort-output-exists-or-invalid")
    raw, parsed = _private_09_40_abort_read_evidence()
    original = _private_09_40_abort_command_facts(raw, parsed)
    audit = parsed["partial-prepare-hash-audit.json"]
    _private_09_40_abort_live_snapshot_matches(audit)
    clearance_path = PRIVATE_09_39_CLEARANCE
    historical = verify_historical_private_dispatch_clearance(clearance_path,
        PRIVATE_09_39_CLEARANCE_SHA256, deadline=time.monotonic() + timeout_seconds)
    if historical.get("source_commit") != PRIVATE_09_40_FAILED_SOURCE_COMMIT or \
       historical.get("source_archive_sha256") != \
          "b9b6252d46357d4c6f1ab9d1da6c7151410d01a391a047eccc7208214138cc6f":
        raise RecoveryError("preparation-abort-historical-source-clearance")
    clearance_raw = _read_rooted_source(ROOT, private_route_relative_path(clearance_path),
        limit=256 * 1024, deadline=time.monotonic() + timeout_seconds)
    clearance = json.loads(clearance_raw, object_pairs_hook=_unique)
    source_raw = _private_09_40_abort_archived_source(clearance, historical,
        deadline=time.monotonic() + timeout_seconds)
    source_order = _private_09_40_abort_source_order(source_raw)
    current = _private_09_40_abort_current_binding(route, timeout_seconds=timeout_seconds)
    first_snapshot = raw
    second_snapshot, _ = _private_09_40_abort_read_evidence()
    if first_snapshot != second_snapshot:
        raise RecoveryError("preparation-abort-original-evidence-changed-during-recording")
    _private_09_40_abort_live_snapshot_matches(audit)
    record = _private_09_40_abort_record_value(original, source_order, historical, current)
    write_exclusive(path, record)
    return {"schema": record["schema"], "status": "recorded-verified", "outcome": "no-go",
        "plan": "09-40", "acceptance_eligible": False,
        "path": private_route_relative_path(path), "record_sha256": digest(read_source(path, limit=256 * 1024))}


def verify_private_preparation_abort_record(record_path: Path,
        route: PrivateRouteContext | None = None, *, timeout_seconds: int = 60) -> dict:
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("preparation-abort-timeout-range")
    route = private_route_context(route)
    path = _route_artifact_path(record_path, PRIVATE_09_40_PREPARATION_ABORT_RESULT)
    if path.name != "09-40-RESULT.json":
        raise RecoveryError("preparation-abort-record-path-invalid")
    record = checked_json(path)
    raw, parsed = _private_09_40_abort_read_evidence()
    original = _private_09_40_abort_command_facts(raw, parsed)
    historical = verify_historical_private_dispatch_clearance(PRIVATE_09_39_CLEARANCE,
        PRIVATE_09_39_CLEARANCE_SHA256, deadline=time.monotonic() + timeout_seconds)
    clearance_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_09_39_CLEARANCE),
        limit=256 * 1024, deadline=time.monotonic() + timeout_seconds)
    clearance = json.loads(clearance_raw, object_pairs_hook=_unique)
    source_raw = _private_09_40_abort_archived_source(clearance, historical,
        deadline=time.monotonic() + timeout_seconds)
    source_order = _private_09_40_abort_source_order(source_raw)
    current = _private_09_40_abort_current_binding(route, timeout_seconds=timeout_seconds)
    original_binding = _private_09_40_abort_original_09_41_binding(timeout_seconds=timeout_seconds) \
        if path == PRIVATE_09_40_PREPARATION_ABORT_RESULT else current
    expected = _private_09_40_abort_record_value(original, source_order, historical, original_binding)
    if record != expected:
        raise RecoveryError("preparation-abort-record-stale-or-overclaimed")
    return {"schema": record["schema"], "status": "verified", "outcome": "no-go",
        "plan": "09-40", "acceptance_eligible": False,
        "prepare_invocations": 1, "execute_invocations": 0,
        "record_sha256": digest(read_source(path, limit=256 * 1024))}


def _dispatch_hold_ledger_event(facts: dict) -> dict:
    public = {key: value for key, value in facts.items() if key != "reservation_token"}
    evidence_sha = digest(json.dumps(public, sort_keys=True, separators=(",", ":")).encode())
    return {"event": "dispatch-hold-reconciled", "batch_id": PRIVATE_DISPATCH_HOLD_BATCH_ID,
        "status": "no-go", "outcome": "no-go", "launch_state": "not-invoked",
        "controller_dispatch": "returned-09-38-legacy-no-go", "acceptance_eligible": False,
        "native_activity": "none", "evidence_sha256": evidence_sha}


def _dispatch_hold_public_facts(facts: dict) -> dict:
    return {key: value for key, value in facts.items() if key != "reservation_token"}


def _private_dispatch_hold_inputs_from_fds(batch_root: Path, route: PrivateRouteContext,
        install_fd: int, batch_fd: int, *, require_lease: bool = True,
        check_reservation_absent: bool = False, allow_disposition: bool = False,
        new_reservation: tuple[str, str] | None = None,
        historical_current_binding: dict | None = None, deadline: float | None = None) -> dict:
    deadline = min(time.monotonic() + 60, deadline) if deadline is not None else time.monotonic() + 60
    if deadline <= time.monotonic():
        raise RecoveryError("dispatch-hold-input-deadline")
    batch_id = PRIVATE_DISPATCH_HOLD_BATCH_ID
    result_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_DISPATCH_HOLD_RESULT),
                                     limit=512 * 1024, deadline=deadline)
    batches_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_DISPATCH_HOLD_BATCHES),
                                      limit=512 * 1024, deadline=deadline)
    if digest(result_raw) != PRIVATE_DISPATCH_HOLD_RESULT_SHA256 or \
       digest(batches_raw) != PRIVATE_DISPATCH_HOLD_BATCHES_SHA256:
        raise RecoveryError("dispatch-hold-immutable-evidence-drift")
    result = json.loads(result_raw, object_pairs_hook=_unique)
    batches = json.loads(batches_raw, object_pairs_hook=_unique)
    if not isinstance(result, dict) or result.get("schema") != "genewhip-phase9-plan38-result.v1" or \
       result.get("status") != "no-go-dispatch-hold-audit-unreconciled" or \
       result.get("outcome") != "no-go" or result.get("acceptance_eligible") is not False or \
       result.get("native_activity") != "none" or result.get("synthetic") is not False or \
       result.get("native_hold") != "preserved" or result.get("claim_state") != "available" or \
       result.get("historical_terminal_and_reap") != "unknown" or \
       result.get("acceptance_projection") != "absent" or result.get("retry_performed") is not False:
        raise RecoveryError("dispatch-hold-result-no-go-join")
    execution = result.get("execution")
    if not isinstance(execution, dict) or execution.get("status") != "controller-returned-dispatch-hold" or \
       execution.get("controller_invocations") != 1 or execution.get("receipt_schema") != "private-native-dispatch-hold.v1" or \
       execution.get("blocker") != "capture-dispatch-held" or \
       execution.get("native_calls") != 0 or execution.get("native_call_spy_delta") != 0 or \
       execution.get("native_activity") != {"launches": 0, "key_events": 0, "captures": 0,
            "permission_queries": 0, "global_process_queries": 0} or \
       execution.get("retroarch_child") != "not-launched" or \
       execution.get("controller_terminal") != "completed-returncode-zero" or \
       execution.get("controller_reap") != "confirmed-by-production-process-recorder" or \
       execution.get("process_group_cleanup") != "confirmed" or \
       execution.get("permission_gate") != "not-reached" or execution.get("window") != "not-observed" or \
       execution.get("focus") != "unknown" or execution.get("settings_proof") != "not-observed" or \
       execution.get("input_events") != "none" or execution.get("captures") != "none":
        raise RecoveryError("dispatch-hold-execution-no-go-join")
    if not isinstance(batches, dict) or batches.get("schema") != "genewhip-phase9-plan38-batches.v1" or \
       batches.get("native_hold") != "preserved" or \
       batches.get("acceptance_projection") != "absent" or batches.get("source") != result.get("source"):
        raise RecoveryError("dispatch-hold-batches-no-go-join")
    batches_list = batches.get("batches")
    matching = [item for item in batches_list if isinstance(item, dict) and item.get("batch_id") == batch_id] \
        if isinstance(batches_list, list) else []
    if len(matching) != 1:
        raise RecoveryError("dispatch-hold-batch-roster")
    batch = matching[0]
    request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
    request = json.loads(request_raw, object_pairs_hook=_unique)
    if digest(request_raw) != PRIVATE_DISPATCH_HOLD_REQUEST_SHA256 or \
       batch.get("request_sha256") != PRIVATE_DISPATCH_HOLD_REQUEST_SHA256 or \
       batch.get("request_schema") != "genewhip-private-route-request.v2" or \
       batch.get("request_path") != (private_route_historical_identity(route) / "batches" /
           batch_id / "request-1.json").relative_to(ROOT).as_posix() or \
       batch.get("request_paths") != {"clearance": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-37-CLEARANCE.json",
           "readiness": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-37-READINESS.json",
           "repair": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-37-REPAIR.json",
           "review": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-37-REVIEW.md"} or \
       batch.get("controller_invocations") != 1 or batch.get("reservation") != "held-unresolved" or \
       batch.get("retry_performed") is not False or batch.get("session_1") != "not-started" or \
       batch.get("session_2") != "not-authorized" or \
       batch.get("settings_proof") != "not-observed; no keys sent" or \
       batch.get("claim_state") != "available" or batch.get("native_activity") != {
           "retroarch_launches": 0, "key_events": 0, "captures": 0,
           "permission_queries": 0, "global_process_queries": 0}:
        raise RecoveryError("dispatch-hold-batch-request-join")
    original_clearance = PHASE / "09-37-CLEARANCE.json"
    original_readiness = PHASE / "09-37-READINESS.json"
    original_review = PHASE / "09-37-REVIEW.md"
    if request.get("dispatch_clearance_path") != private_route_relative_path(original_clearance) or \
       request.get("dispatch_clearance_sha256") != "c5d30aae62a7d9c51547e7f497ccd1deb84a09a21ef1813856ceb3997035fb60" or \
       request.get("expected", {}).get("readiness_path") != private_route_relative_path(original_readiness) or \
       request.get("expected", {}).get("review_path") != private_route_relative_path(original_review):
        raise RecoveryError("dispatch-hold-original-path-binding")
    historical = verify_historical_private_dispatch_clearance(original_clearance,
        request["dispatch_clearance_sha256"], deadline=deadline)
    readiness_raw = _read_rooted_source(ROOT, private_route_relative_path(original_readiness),
                                         limit=256 * 1024, deadline=deadline)
    review_raw = _read_rooted_source(ROOT, private_route_relative_path(original_review),
                                      limit=256 * 1024, deadline=deadline)
    repair_raw = _read_rooted_source(ROOT, private_route_relative_path(PHASE / "09-37-REPAIR.json"),
                                     limit=256 * 1024, deadline=deadline)
    if digest(readiness_raw) != request.get("expected", {}).get("readiness_sha256") or \
       digest(review_raw) != request.get("expected", {}).get("review_sha256") or \
       digest(repair_raw) != result.get("source", {}).get("repair_sha256") or \
       digest(_read_rooted_source(ROOT, private_route_relative_path(PHASE / "09-37-RECONCILIATION.json"),
           limit=256 * 1024, deadline=deadline)) != result.get("source", {}).get("reconciliation_sha256") or \
       result.get("source", {}).get("clearance_sha256") != historical["clearance_sha256"] or \
       result.get("source", {}).get("readiness_sha256") != digest(readiness_raw) or \
       result.get("source", {}).get("review_sha256") != digest(review_raw) or \
       historical.get("source_commit") != result.get("source", {}).get("commit") or \
       result.get("preparation") != {"readiness": "conditional-launch-only", "repair_record": "repair-record-verified",
           "prior_reconciliation": "reconciled-released", "batch_id": batch_id,
           "request_sha256": PRIVATE_DISPATCH_HOLD_REQUEST_SHA256, "status": "prepared",
           "request_paths_match": True} or \
       result.get("reservation") != {"batch_id": batch_id, "state": "held-unresolved", "release": "not-attempted"} or \
       result.get("cleanup", {}).get("controller_process") != "reaped-and-cleaned" or \
       result.get("cleanup", {}).get("reservation") != "unresolved-held":
        raise RecoveryError("dispatch-hold-historical-request-source-join")
    expected = request.get("expected")
    expected_fields = {"app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
        "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
        "authority_sha256", "review_sha256", "readiness_sha256", "portable_marker_sha256",
        "source_sha256", "readiness_path", "review_path"}
    if not isinstance(expected, dict) or set(expected) != expected_fields or \
       expected.get("source_sha256") != historical["source_map_sha256"] or \
       expected.get("authority_sha256") != digest(read_source(route.authority_path, deadline=deadline)) or \
       request.get("policy") != "D-22" or request.get("authority") != PRIVATE_ROUTE_POLICY or \
       request.get("decision") != PRIVATE_ROUTE_POLICY | expected or \
       not private_route_request_discriminator_valid(request, root=batch_root, authenticate_clearance=False):
        raise RecoveryError("dispatch-hold-request-schema-or-source-join")
    logical_batch_root = private_route_historical_identity(route) / "batches" / batch_id
    if request.get("private_root") != str(logical_batch_root) or \
       request.get("config") != str(logical_batch_root / "retroarch.cfg") or \
       request.get("claim_root") != str(logical_batch_root / "claims") or \
       request.get("reservation_root") != str(private_route_historical_identity(route)) or \
       request.get("reservation_owner") != batch_id or request.get("sequence") != 1 or \
       request.get("first_audit_sha256") is not None:
        raise RecoveryError("dispatch-hold-request-route-binding")
    proof_identity = private_route_historical_identity(route)
    install_record = checked_json(proof_identity / "install-record.json", deadline=deadline)
    install = validate_private_install(install_record, root=proof_identity,
        allow_synthetic=False, deadline=deadline)
    config_raw = _archive_file_read(batch_fd, "retroarch.cfg", limit=64 * 1024, deadline=deadline)
    project_root = proof_identity.parents[1]
    module = project_root / "build/phase9-regression/genewhip_libretro.dylib"
    fixture = project_root / "fixtures/independent-game-v2/game.bin"
    bindings = {"app_sha256": digest(read_source(Path(install["app_executable"]),
            limit=2 * 1024 * 1024 * 1024, deadline=deadline)),
        "module_sha256": digest(read_source(module, limit=2 * 1024 * 1024 * 1024, deadline=deadline)),
        "fixture_sha256": digest(read_source(fixture, limit=2 * 1024 * 1024 * 1024, deadline=deadline)),
        "config_sha256": digest(config_raw), "install_manifest_sha256": install["manifest_sha256"],
        "install_manifest_file_sha256": install_record["manifest_file_sha256"],
        "portable_marker_sha256": install_record["portable_marker_sha256"]}
    if any(expected.get(key) != value for key, value in bindings.items()) or \
       request.get("app") != install["app_executable"] or request.get("module") != module.as_posix() or \
       request.get("fixture") != fixture.as_posix():
        raise RecoveryError("dispatch-hold-install-or-payload-join")
    claim_fd = _open_archive_child_dir(batch_fd, "claims")
    try:
        if os.listdir(claim_fd) != ["claim-1.json"]:
            raise RecoveryError("dispatch-hold-claim-inventory")
        claim_raw = _archive_file_read(claim_fd, "claim-1.json", limit=16 * 1024, deadline=deadline)
    finally:
        os.close(claim_fd)
    claim = json.loads(claim_raw, object_pairs_hook=_unique)
    if claim != {"schema": "private-route-claim.v1", "batch_id": batch_id,
                 "sequence": 1, "state": "available", "synthetic": False}:
        raise RecoveryError("dispatch-hold-claim-not-available")
    receipt_raw = _archive_file_read(batch_fd, "controller-receipt-1.json", limit=16 * 1024, deadline=deadline)
    owner_raw = _archive_file_read(batch_fd, "controller-owner-1.json", limit=16 * 1024, deadline=deadline)
    process_raw = _archive_file_read(batch_fd, "controller-process-1.json", limit=64 * 1024, deadline=deadline)
    if digest(receipt_raw) != PRIVATE_DISPATCH_HOLD_RECEIPT_SHA256 or \
       digest(process_raw) != PRIVATE_DISPATCH_HOLD_PROCESS_SHA256:
        raise RecoveryError("dispatch-hold-controller-receipt-drift")
    owner = json.loads(owner_raw, object_pairs_hook=_unique)
    process = json.loads(process_raw, object_pairs_hook=_unique)
    consumer = child_consumer()
    try:
        audited = consumer.audit_private_dispatch_hold_v1_09_38(receipt_raw,
            request_raw=request_raw, controller_owner_raw=owner_raw,
            controller_process_raw=process_raw)
    except consumer.CandidateError as exc:
        raise RecoveryError("dispatch-hold-legacy-receipt-invalid") from exc
    process_summary = batch.get("owned_controller_process")
    if not isinstance(owner, dict) or set(owner) != {"pid", "pgid", "status", "process_group_cleanup"} or \
       not exact_integer(owner.get("pid"), minimum=1) or owner.get("pgid") != owner.get("pid") or \
       owner.get("status") != "started" or owner.get("process_group_cleanup") != "pending" or \
       not isinstance(process, dict) or set(process) != {"processes"} or \
       not isinstance(process.get("processes"), list) or len(process["processes"]) != 1:
        raise RecoveryError("dispatch-hold-controller-owner-or-process")
    proc = process["processes"][0]
    if not isinstance(proc, dict) or proc.get("pid") != owner["pid"] or proc.get("pgid") != owner["pid"] or \
       proc.get("status") != "completed" or not exact_integer(proc.get("returncode"), minimum=0, maximum=0) or \
       proc.get("process_group_cleanup") != "confirmed" or \
       type(proc.get("wall_seconds")) not in (float, int) or not 0 <= proc["wall_seconds"] <= 60 or \
       process_summary != {"status": "completed", "returncode": 0, "process_group_cleanup": "confirmed",
                           "receipt_sha256": PRIVATE_DISPATCH_HOLD_PROCESS_SHA256} or \
       batch.get("controller_receipt") != {"schema": "private-native-dispatch-hold.v1",
           "blocker": "capture-dispatch-held", "outcome": "no-go", "native_calls": 0,
           "native_call_spy_delta": 0, "sha256": PRIVATE_DISPATCH_HOLD_RECEIPT_SHA256}:
        raise RecoveryError("dispatch-hold-controller-terminal-or-reap")
    if audited.get("controller_reaped") is not True or audited.get("synthetic") is not False:
        raise RecoveryError("dispatch-hold-historical-adapter-not-terminal")
    if batch.get("audit") != {"status": "rejected", "error": "private-route-receipt-schema-or-provenance",
            "execution_transcript_sha256": PRIVATE_DISPATCH_HOLD_TRANSCRIPT_SHA256} or \
       result.get("execution", {}).get("audit_status") != "failed-schema-or-provenance" or \
       result.get("execution", {}).get("audit_error") != "private-route-receipt-schema-or-provenance":
        raise RecoveryError("dispatch-hold-exact-invocation-transcript-join")
    expected_inventory = {"autoconfig", "cache", "cheats", "claims", "config", "controller-owner-1.json",
        "controller-process-1.json", "controller-receipt-1.json", "core-options", "history", "home", "logs",
        "overrides", "playlists", "recordings", "remaps", "request-1.json", "retroarch.cfg", "savefiles",
        "screenshots", "states", "system"}
    names = os.listdir(batch_fd)
    if set(names) != expected_inventory:
        raise RecoveryError("dispatch-hold-batch-inventory")
    directories = expected_inventory - {"controller-owner-1.json", "controller-process-1.json",
        "controller-receipt-1.json", "request-1.json", "retroarch.cfg"}
    for name in names:
        info = os.stat(name, dir_fd=batch_fd, follow_symlinks=False)
        if name in directories:
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise RecoveryError("dispatch-hold-batch-inventory")
            child_fd = _open_archive_child_dir(batch_fd, name)
            try:
                if name != "claims" and os.listdir(child_fd):
                    raise RecoveryError("dispatch-hold-batch-inventory")
            finally:
                os.close(child_fd)
        elif not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
             stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
            raise RecoveryError("dispatch-hold-batch-inventory")
    prepared = {"event": "prepared", "batch_id": batch_id, "status": "pending",
        "source_sha256": expected["source_sha256"], "result_sha256": PRIVATE_DISPATCH_HOLD_REQUEST_SHA256,
        "launch_state": "not_invoked"}
    events = private_batch_ledger_events(route.ledger_path, deadline=deadline)
    target = [item for item in events if item.get("batch_id") == batch_id]
    prepared_events = [item for item in target if item.get("event") == "prepared"]
    disposition_events = [item for item in target if item.get("event") == "dispatch-hold-reconciled"]
    if len(prepared_events) != 1 or prepared_events[0] != prepared or \
       (not allow_disposition and disposition_events) or len(disposition_events) > 1:
        raise RecoveryError("dispatch-hold-prepared-ledger-join")
    lease_raw = None
    token = request.get("reservation_token")
    if not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{32}", token):
        raise RecoveryError("dispatch-hold-reservation-token-invalid")
    if require_lease:
        lease_raw = _archive_file_read(install_fd, "route-reservation.json", limit=4096, deadline=deadline)
        lease = json.loads(lease_raw, object_pairs_hook=_unique)
        if lease != {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                     "token": token, "state": "held"}:
            raise RecoveryError("dispatch-hold-reservation-identity")
    elif check_reservation_absent:
        try:
            os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise RecoveryError("dispatch-hold-reservation-not-absent")
    elif lease_raw is None and new_reservation is not None:
        validate_route_reservation(route.install_root, *new_reservation)
    elif lease_raw is None:
        lease_raw = _archive_file_read(install_fd, "route-reservation.json", limit=4096, deadline=deadline)
        lease = json.loads(lease_raw, object_pairs_hook=_unique)
        if lease != {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
                     "token": token, "state": "held"}:
            raise RecoveryError("dispatch-hold-reservation-identity")
    if historical_current_binding is None:
        current_readiness = verify_private_route_readiness(route)
        current_clearance_raw = _read_rooted_source(ROOT, private_route_relative_path(route.clearance_path),
            limit=256 * 1024, deadline=deadline)
        current_readiness_raw = _read_rooted_source(ROOT, private_route_relative_path(route.readiness_path),
            limit=256 * 1024, deadline=deadline)
        current_review_raw = _read_rooted_source(ROOT, private_route_relative_path(route.review_path),
            limit=256 * 1024, deadline=deadline)
        source_now = digest(json.dumps(source_digests(), sort_keys=True).encode())
        current_controller_sha256 = private_route_controller_identity(current_readiness)[0]
    else:
        current_readiness = historical_current_binding["readiness"]
        current_clearance_raw = historical_current_binding["clearance_raw"]
        current_readiness_raw = historical_current_binding["readiness_raw"]
        current_review_raw = historical_current_binding["review_raw"]
        source_now = historical_current_binding["source_sha256"]
        current_controller_sha256 = historical_current_binding["controller_sha256"]
    lease_value = {"schema": "genewhip-private-route-reservation.v1", "owner": batch_id,
        "token": token, "state": "held"}
    facts = {"result_sha256": digest(result_raw), "batches_sha256": digest(batches_raw),
        "request_sha256": digest(request_raw), "claim_sha256": digest(claim_raw),
        "receipt_sha256": digest(receipt_raw), "owner_sha256": digest(owner_raw),
        "process_sha256": digest(process_raw), "transcript_sha256": PRIVATE_DISPATCH_HOLD_TRANSCRIPT_SHA256,
        "source_archive_sha256": historical["source_archive_sha256"],
        "source_commit": historical["source_commit"], "source_set_id": historical["source_set_id"],
        "controller_sha256": historical["controller_sha256"],
        "prepared_event_sha256": digest(json.dumps(prepared, sort_keys=True, separators=(",", ":")).encode()),
        "reservation_sha256": digest((json.dumps(lease_value, sort_keys=True) + "\n").encode()),
        "reservation_token_sha256": digest(token.encode()), "source_sha256": expected["source_sha256"],
        "current_source_sha256": source_now, "current_clearance_sha256": digest(current_clearance_raw),
        "current_readiness_sha256": digest(current_readiness_raw), "current_review_sha256": digest(current_review_raw),
        "current_controller_sha256": current_controller_sha256,
        "reservation_token": token}
    if disposition_events and (not allow_disposition or len(disposition_events) != 1 or
                               disposition_events[0] != _dispatch_hold_ledger_event(facts)):
        raise RecoveryError("dispatch-hold-ledger-reconciliation-drift")
    if (disposition_events and target != [prepared_events[0], disposition_events[0]]) or \
       (not disposition_events and target != [prepared_events[0]]):
        raise RecoveryError("dispatch-hold-ledger-sequence-drift")
    return facts


def verify_private_dispatch_hold_inputs(batch_root: Path,
        route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    verify_private_route_readiness(route)
    with private_dispatch_hold_directory_fds(batch_root, route) as (install_fd, batch_fd):
        facts = _private_dispatch_hold_inputs_from_fds(batch_root, route, install_fd, batch_fd)
    return {"status": "reconciliable-no-go", "acceptance_eligible": False,
        "controller_terminal": "confirmed", "controller_reap": "confirmed",
        "retroarch_terminal": "unknown", "retroarch_reap": "unknown",
        "native_hold": "preserved", **_dispatch_hold_public_facts(facts)}


def _plan49_historical_anchors(route: PrivateRouteContext, batch_root: Path, *, deadline: float,
        allow_released: bool = False, expected_evidence: dict | None = None,
        reconciliation_event_fn=None) -> dict:
    expected_route = (PRIVATE_PLAN49_CLEARANCE, PRIVATE_PLAN49_READINESS, PRIVATE_PLAN49_SOURCE_REVIEW)
    if (route.clearance_path, route.readiness_path, route.review_path) != expected_route:
        raise RecoveryError("plan49-reconciliation-profile-invalid")
    route.validate()
    if route.synthetic and route.historical_install_identity != PRIVATE_INSTALL_ROOT:
        raise RecoveryError("plan49-reconciliation-profile-invalid")
    exact_root = private_route_historical_batch_root(route, PRIVATE_PLAN49_BATCH_ID)
    if batch_root != exact_root:
        raise RecoveryError("plan49-exact-batch-root-required")
    def read(path: Path, expected: str, limit: int = 2 * 1024 * 1024) -> bytes:
        raw = _read_rooted_source(ROOT, path.relative_to(ROOT).as_posix(), limit=limit, deadline=deadline)
        if digest(raw) != expected:
            raise RecoveryError("plan49-anchor-digest-mismatch")
        return raw
    result_raw = read(PRIVATE_PLAN49_RESULT, PRIVATE_PLAN49_RESULT_SHA256)
    batches_raw = read(PRIVATE_PLAN49_BATCHES, PRIVATE_PLAN49_BATCHES_SHA256)
    clearance_raw = read(PRIVATE_PLAN49_CLEARANCE, PRIVATE_PLAN49_CLEARANCE_SHA256)
    readiness_raw = read(PRIVATE_PLAN49_READINESS, PRIVATE_PLAN49_READINESS_SHA256)
    source_review_raw = read(PRIVATE_PLAN49_SOURCE_REVIEW, PRIVATE_PLAN49_SOURCE_REVIEW_SHA256)
    repair_raw = read(PRIVATE_PLAN49_REPAIR, PRIVATE_PLAN49_REPAIR_SHA256)
    result, batches, clearance, readiness, repair = (
        json.loads(raw, object_pairs_hook=_unique) for raw in
        (result_raw, batches_raw, clearance_raw, readiness_raw, repair_raw))
    if result.get("schema") != "genewhip-phase9-plan48-result.v1" or result.get("outcome") != "halted-partial" or \
       result.get("blocker") != "bounded-process-timeout" or result.get("acceptance_eligible") is not False or \
       result.get("native_hold") != "preserved" or result.get("cleanup", {}).get("reservation") != "held" or \
       result.get("activity", {}).get("normal_exit") != "unknown" or \
       result.get("activity", {}).get("original_reap") != "unknown":
        raise RecoveryError("plan49-original-result-not-held")
    bindings = result.get("bindings")
    if not isinstance(bindings, dict) or any(bindings.get(field) != value for field, value in {
            "archive_sha256": PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256,
            "claim_sha256": PRIVATE_PLAN49_CLAIM_SHA256,
            "clearance_sha256": PRIVATE_PLAN49_CLEARANCE_SHA256,
            "readiness_sha256": PRIVATE_PLAN49_READINESS_SHA256,
            "repair_sha256": PRIVATE_PLAN49_REPAIR_SHA256,
            "request_sha256": PRIVATE_PLAN49_REQUEST_SHA256,
            "review_sha256": PRIVATE_PLAN49_SOURCE_REVIEW_SHA256}.items()):
        raise RecoveryError("plan49-original-result-bindings")
    if clearance.get("schema") != "phase9-private-dispatch-clearance.v1" or \
       readiness.get("clearance_sha256") != PRIVATE_PLAN49_CLEARANCE_SHA256 or \
       readiness.get("acceptance_eligible") is not False or \
       repair.get("schema") is None:
        raise RecoveryError("plan49-historical-readiness-join")
    source_map = clearance.get("source_map")
    archive_ref = clearance.get("source_archive")
    if not isinstance(source_map, list) or not isinstance(archive_ref, dict) or \
       archive_ref.get("path") != "build/phase9-source-archive/cf775302140f618b592b56bc64d306d5c8ed06ee7d721a345ac87deff84a9108/manifest.json" or \
       archive_ref.get("sha256") != PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256:
        raise RecoveryError("plan49-original-source-archive-binding")
    verify_historical_private_source_archive(ROOT / archive_ref["path"], archive_ref["sha256"], source_map,
        deadline=deadline)
    rows = batches.get("batches") if isinstance(batches, dict) else None
    if not isinstance(rows, list) or len(rows) != 1 or rows[0].get("batch_id") != PRIVATE_PLAN49_BATCH_ID or \
       rows[0].get("status") != "halted-partial" or \
       rows[0].get("request_sha256") != PRIVATE_PLAN49_REQUEST_SHA256 or \
       rows[0].get("reservation_sha256") != PRIVATE_PLAN49_LEASE_SHA256 or \
       rows[0].get("claim_sha256") != PRIVATE_PLAN49_CLAIM_SHA256 or \
       rows[0].get("ledger_sha256") != PRIVATE_PLAN49_LEDGER_SHA256 or \
       rows[0].get("timeout_evidence") is None:
        raise RecoveryError("plan49-batch-record-binding")
    with private_exact_batch_directory_fds(batch_root, route, PRIVATE_PLAN49_BATCH_ID) as (install_fd, batch_fd):
        request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
        claims_fd = _open_archive_child_dir(batch_fd, "claims")
        try:
            claim_raw = _archive_file_read(claims_fd, "claim-1.json", limit=4096, deadline=deadline)
        finally:
            os.close(claims_fd)
        lease_path = route.install_root / "route-reservation.json"
        lease_present = os.path.lexists(lease_path)
        if lease_present:
            lease_raw, lease_info = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(),
                limit=4096, deadline=deadline, with_stat=True)
            if not stat.S_ISREG(lease_info.st_mode) or lease_info.st_uid != os.getuid() or \
               stat.S_IMODE(lease_info.st_mode) != 0o600 or lease_info.st_nlink != 1:
                raise RecoveryError("join-owner")
        else:
            lease_raw = b""
        if digest(request_raw) != PRIVATE_PLAN49_REQUEST_SHA256 or digest(claim_raw) != PRIVATE_PLAN49_CLAIM_SHA256 or \
           (lease_present and digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256) or (not lease_present and not allow_released):
            raise RecoveryError("plan49-request-claim-lease-digest")
    request = json.loads(request_raw, object_pairs_hook=_unique)
    claim = json.loads(claim_raw, object_pairs_hook=_unique)
    lease = json.loads(lease_raw, object_pairs_hook=_unique) if lease_present else None
    if not isinstance(request, dict) or not isinstance(claim, dict) or (lease_present and not isinstance(lease, dict)) or \
       request.get("batch_id") != PRIVATE_PLAN49_BATCH_ID or request.get("sequence") != 1 or \
       request.get("policy") != "D-22" or request.get("reservation_owner") != PRIVATE_PLAN49_BATCH_ID or \
       request.get("reservation_root") != str(private_route_historical_identity(route)) or \
       request.get("expected", {}).get("reservation_sha256") != PRIVATE_PLAN49_LEASE_SHA256 or \
       claim != {"schema": "private-route-claim.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
           "sequence": 1, "state": "consumed", "synthetic": False} or \
       (lease_present and (request.get("reservation_token") != lease.get("token") or \
        lease.get("schema") != "genewhip-private-route-reservation.v1" or \
        lease.get("owner") != PRIVATE_PLAN49_BATCH_ID or lease.get("state") != "held")):
        raise RecoveryError("plan49-request-token-owner-claim-join")
    ledger_raw, ledger_info = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4 * 1024 * 1024, deadline=deadline, with_stat=True)
    if not stat.S_ISREG(ledger_info.st_mode) or ledger_info.st_uid != os.getuid() or \
       stat.S_IMODE(ledger_info.st_mode) != 0o600 or ledger_info.st_nlink != 1:
        raise RecoveryError("join-owner")
    ledger = json.loads(ledger_raw, object_pairs_hook=_unique)
    events = ledger.get("events") if isinstance(ledger, dict) else None
    expected_prepared = {"event": "prepared", "batch_id": PRIVATE_PLAN49_BATCH_ID, "status": "pending",
        "source_sha256": request.get("expected", {}).get("source_sha256"),
        "result_sha256": PRIVATE_PLAN49_REQUEST_SHA256, "launch_state": "not_invoked"}
    event_present = False
    if isinstance(events, list) and allow_released and events and expected_evidence is not None:
        event_builder = reconciliation_event_fn or _plan49_reconciliation_event
        final_event = event_builder(expected_evidence)
        if events[-1] == final_event:
            event_present = True
            close = ledger_raw.rfind(b"]")
            encoded = json.dumps(final_event, sort_keys=True, separators=(",", ":")).encode()
            insertion = b"," + encoded
            if close < len(insertion) or ledger_raw[close-len(insertion):close] != insertion:
                raise RecoveryError("plan49-ledger-appended-event-bytes-invalid")
            original_ledger_raw = ledger_raw[:close-len(insertion)] + ledger_raw[close:]
            if digest(original_ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256 or len(events) < 2 or \
               digest(json.dumps(events[:-2], sort_keys=True, separators=(",", ":")).encode()) != \
                   expected_evidence.get("ledger_prefix_sha256"):
                raise RecoveryError("plan49-ledger-original-prefix-changed")
            events = events[:-1]
    if not isinstance(events, list) or not events or events[-1] != expected_prepared:
        raise RecoveryError("plan49-ledger-prepared-event")
    if not event_present and digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256:
        raise RecoveryError("plan49-ledger-digest")
    ledger = dict(ledger)
    ledger["events"] = events
    controller_sha = bindings.get("controller_sha256")
    timeout = verify_successor_timeout_evidence_refs(rows[0], request_raw, request, claim, route,
        controller_sha, deadline=deadline)
    # Time evidence is wall-clock filesystem metadata. Never compare monotonic values across boots.
    timeout_refs = rows[0]["timeout_evidence"]
    execution_paths = {"request-1.json": PRIVATE_PLAN49_REQUEST_SHA256,
        "claims/claim-1.json": PRIVATE_PLAN49_CLAIM_SHA256,
        "controller-process-1.json": timeout_refs["controller_process"]["sha256"],
        "controller-owner-1.json": timeout_refs["controller_owner"]["sha256"],
        "session-1-launch-attempt.json": timeout_refs["launch_attempt"]["sha256"],
        "session-1-owned-process.json": timeout_refs["owned_process"]["sha256"]}
    execution_paths.update({(ROOT / item["path"]).relative_to(
        private_route_historical_identity(route) / "batches" / PRIVATE_PLAN49_BATCH_ID).as_posix(): item["sha256"]
        for item in timeout_refs["runtime_dispatches"]})
    transcripts = batches.get("transcripts")
    if not isinstance(transcripts, list) or len(transcripts) != 7:
        raise RecoveryError("join-time")
    expected_names = ("successor-route-inputs", "readiness", "repair", "controller-admission", "capability",
        "prepare", "execute")
    for expected_name, transcript in zip(expected_names, transcripts, strict=True):
        if not isinstance(transcript, dict) or transcript.get("name") != expected_name or \
           type(transcript.get("started_monotonic_ns")) is not int or \
           type(transcript.get("finished_monotonic_ns")) is not int or \
           transcript["finished_monotonic_ns"] < transcript["started_monotonic_ns"]:
            raise RecoveryError("join-time")
        for stream in ("stdout", "stderr"):
            path, sha = transcript.get(stream + "_path"), transcript.get(stream + "_sha256")
            if not isinstance(path, str) or not re.fullmatch(
                    r"build/phase9-private-09-48/task3-gate-[0-9]{2}-[a-z0-9-]+\.(stdout|stderr)", path) or \
               not re.fullmatch(r"[a-f0-9]{64}", str(sha)):
                raise RecoveryError("join-time")
            execution_paths[path] = sha
    execution_roster = []
    for relative, expected_sha in sorted(execution_paths.items()):
        absolute = batch_root / relative if not relative.startswith("build/") else ROOT / relative
        raw, info = _read_rooted_source(ROOT, absolute.relative_to(ROOT).as_posix(), limit=256 * 1024,
            deadline=deadline, with_stat=True)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise RecoveryError("join-time")
        if digest(raw) != expected_sha:
            raise RecoveryError("join-digest")
        if route.synthetic and not relative.startswith("build/"):
            # The fixture copy proves the exact held bytes while chronology
            # retains the authenticated source artifact's pre-copy timestamps.
            original = private_route_historical_identity(route) / "batches" / PRIVATE_PLAN49_BATCH_ID / relative
            original_raw, original_info = _read_rooted_source(ROOT,
                original.relative_to(ROOT).as_posix(), limit=256 * 1024, deadline=deadline, with_stat=True)
            if digest(original_raw) != expected_sha or not stat.S_ISREG(original_info.st_mode) or \
                    original_info.st_uid != os.getuid() or original_info.st_nlink != 1:
                raise RecoveryError("join-digest")
            info = original_info
        birth_ns = int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)
        execution_ns = _plan49_execution_finished_ns(raw)
        latest = max(info.st_mtime_ns, birth_ns, execution_ns)
        execution_roster.append({"path": absolute.relative_to(ROOT).as_posix(), "sha256": digest(raw),
            "mtime_ns": info.st_mtime_ns, "birthtime_ns": birth_ns,
            "execution_finished_ns": execution_ns, "latest_possible_ns": latest})
    return {"result": result, "batches": batches, "request": request, "request_raw": request_raw,
        "claim": claim, "lease": lease, "lease_raw": lease_raw, "ledger": ledger,
        "ledger_prefix_sha256": digest(json.dumps(events[:-1], sort_keys=True, separators=(",", ":")).encode()),
        "prepared_event": expected_prepared, "timeout": timeout, "execution_roster": execution_roster,
        "lease_present": lease_present, "reconciliation_event_present": event_present,
        "archive_sha256": PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256,
        "original_digests": {"result": PRIVATE_PLAN49_RESULT_SHA256, "batches": PRIVATE_PLAN49_BATCHES_SHA256,
            "clearance": PRIVATE_PLAN49_CLEARANCE_SHA256, "readiness": PRIVATE_PLAN49_READINESS_SHA256,
            "source_review": PRIVATE_PLAN49_SOURCE_REVIEW_SHA256, "repair": PRIVATE_PLAN49_REPAIR_SHA256,
            "request": PRIVATE_PLAN49_REQUEST_SHA256, "claim": PRIVATE_PLAN49_CLAIM_SHA256,
            "lease": PRIVATE_PLAN49_LEASE_SHA256, "ledger": PRIVATE_PLAN49_LEDGER_SHA256}}


def _plan49_execution_finished_ns(raw: bytes) -> int:
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
    except RecoveryError:
        raise
    except (UnicodeError, ValueError, TypeError, json.JSONDecodeError):
        return 0
    if not isinstance(value, dict) or "started_utc" not in value or "finished_utc" not in value:
        return 0
    try:
        start = _datetime.datetime.fromisoformat(value["started_utc"].replace("Z", "+00:00"))
        finish = _datetime.datetime.fromisoformat(value["finished_utc"].replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise RecoveryError("plan49-execution-time-invalid") from exc
    if start.tzinfo is None or finish.tzinfo is None or finish < start:
        raise RecoveryError("plan49-execution-time-invalid")
    return int(finish.timestamp() * 1_000_000_000)


def _plan50_validate_review_directory(allow_outputs: tuple[Path, ...]) -> None:
    directory = PRIVATE_PLAN50_REVIEW_DIR
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise RecoveryError("plan50-review-directory-unsafe")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(directory, flags)
    try:
        allowed = {"contract-transcript.txt", "code-review.md", "security-review.md", "coverage-review.md"}
        claim = PRIVATE_PLAN50_REVIEW_DIR / "capture-claim.json"
        capture_error = PRIVATE_PLAN50_REVIEW_DIR / "capture-error.json"
        if claim in allow_outputs:
            allowed.add("capture-claim.json")
        if claim in allow_outputs and capture_error.exists():
            allowed.add("capture-error.json")
        names = os.listdir(fd)
        if len(names) > 16 or any(name not in allowed for name in names):
            raise RecoveryError("plan50-review-directory-contents-invalid")
        for name in names:
            child = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(child.st_mode) or child.st_uid != os.getuid() or \
               stat.S_IMODE(child.st_mode) != 0o600 or child.st_nlink != 1:
                raise RecoveryError("plan50-review-directory-file-unsafe")
    finally:
        os.close(fd)


def _plan50_historical_route_context() -> PrivateRouteContext:
    """Select only the immutable 09-49 route that 09-50 is allowed to reconcile."""
    return private_route_context(PrivateRouteContext(clearance_path=PRIVATE_PLAN49_CLEARANCE,
        readiness_path=PRIVATE_PLAN49_READINESS, review_path=PRIVATE_PLAN49_SOURCE_REVIEW))


def verify_plan50_reconciliation_eligibility(route: PrivateRouteContext | None = None, *,
        allow_outputs: tuple[Path, ...] = ()) -> dict:
    """Cheap, read-only admission check for the distinct 09-50 boot profile."""
    started = time.monotonic()
    deadline = started + 5
    route = _plan50_historical_route_context() if route is None else private_route_context(route)
    if (route.clearance_path, route.readiness_path, route.review_path) != (
            PRIVATE_PLAN49_CLEARANCE, PRIVATE_PLAN49_READINESS, PRIVATE_PLAN49_SOURCE_REVIEW) or route.synthetic:
        raise RecoveryError("plan50-historical-route-invalid")
    # Reuse the exact historical reader, which authenticates the immutable
    # source archive, consumed claim, execution roster, request, ledger and lease.
    saved = None
    allow_released = False
    if os.path.lexists(PRIVATE_PLAN50_RECONCILIATION):
        try:
            saved = json.loads(_read_rooted_source(ROOT, PRIVATE_PLAN50_RECONCILIATION.relative_to(ROOT).as_posix(),
                limit=512 * 1024, deadline=deadline), object_pairs_hook=_unique)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise RecoveryError("plan50-saved-disposition-invalid") from exc
        if not isinstance(saved, dict) or saved.get("schema") != "genewhip-phase9-plan50-reconciliation.v1" or \
           saved.get("batch_id") != PRIVATE_PLAN50_BATCH_ID or saved.get("acceptance_eligible") is not False or \
           saved.get("native_hold") != "preserved" or not isinstance(saved.get("evidence"), dict):
            raise RecoveryError("plan50-saved-disposition-invalid")
        allow_released = saved.get("status") in {"release-pending", "reconciled-released"}
    anchors = _plan50_historical_anchors(route,
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID, deadline=deadline,
        allow_released=allow_released, expected_evidence=saved.get("evidence") if saved else None)
    if (not anchors.get("lease_present") and not allow_released) or anchors.get("original_digests", {}).get("lease") != \
            PRIVATE_PLAN49_LEASE_SHA256:
        raise RecoveryError("plan50-exact-lease-not-held")
    pins = (
        (PRIVATE_PLAN49_RECONCILIATION, "b46bcdf61dfba3a00b89e1f8095a82fe703bf34a9dcc583c121b1146e5118343"),
        (PRIVATE_PLAN49_BOOT_EVIDENCE, "600938a8a0c8914669301a2c377ac2de1dfa1b2a36058a7042c2ff360d9fa5d2"),
        (PRIVATE_PLAN49_FAILURE_RECEIPT, "29132e1c1dfa748aec1ed6e1787f31a7655b9f11881431141f32d5d390b3dc24"),
        (PRIVATE_PLAN49_RECONCILIATION_REVIEW, "6fea9a606ecebb4ceadead20424c4d30b0bfca3d6042c7fdac98c85671f9a036"),
        (PHASE / "09-49-SUMMARY.md", "47d8742bb0f90996136a363911ad0647bdc786618f3238557ef2633b9d799cab"),
    )
    old_inputs = []
    for path, expected in pins:
        raw, info = _read_rooted_source(ROOT, path.relative_to(ROOT).as_posix(), limit=2 * 1024 * 1024,
            deadline=deadline, with_stat=True)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or \
           digest(raw) != expected:
            raise RecoveryError("plan50-historical-anchor-drift")
        old_inputs.append({"path": path.relative_to(ROOT).as_posix(), "sha256": expected,
            "mtime_ns": info.st_mtime_ns, "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1e9)})
    held = json.loads(_read_rooted_source(ROOT, PRIVATE_PLAN49_RECONCILIATION.relative_to(ROOT).as_posix(),
        limit=256 * 1024, deadline=deadline), object_pairs_hook=_unique)
    if not isinstance(held, dict) or held.get("schema") != "genewhip-phase9-plan49-reconciliation.v1" or \
       held.get("status") != "held-unresolved" or held.get("blocker") != "boot-too-early" or \
       held.get("lease_disposition") != "held-exact-owned-lease" or held.get("acceptance_eligible") is not False or \
       held.get("native_hold") != "preserved":
        raise RecoveryError("plan50-historical-hold-not-authenticated")
    for path in (PRIVATE_PLAN50_RECONCILIATION_REVIEW, PRIVATE_PLAN50_RECONCILIATION_READINESS,
                 PRIVATE_PLAN50_RECONCILIATION, PRIVATE_PLAN50_BOOT_EVIDENCE, PRIVATE_PLAN50_FAILURE_RECEIPT):
        if os.path.lexists(path) and path not in allow_outputs:
            raise RecoveryError("plan50-output-preexisting")
    if os.path.lexists(PRIVATE_PLAN50_REVIEW_DIR) and PRIVATE_PLAN50_REVIEW_DIR not in allow_outputs:
        raise RecoveryError("plan50-output-preexisting")
    if os.path.lexists(PRIVATE_PLAN50_REVIEW_DIR):
        _plan50_validate_review_directory(allow_outputs)
    if time.monotonic() >= deadline:
        raise RecoveryError("plan50-eligibility-deadline")
    roster = anchors.get("execution_roster")
    if not isinstance(roster, list) or not roster:
        raise RecoveryError("plan50-execution-roster-missing")
    eligibility = {"profile": PRIVATE_PLAN50_PROFILE, "batch_id": PRIVATE_PLAN50_BATCH_ID,
        "original_digests": anchors["original_digests"], "execution_roster": roster,
        "old_profile_inputs": old_inputs, "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "prepared_event_sha256": digest(json.dumps(anchors["prepared_event"], sort_keys=True,
            separators=(",", ":")).encode()), "conditional": True,
        "current_boot_observed": False, "native_hold": "preserved", "acceptance_eligible": False}
    return {"status": "eligible-conditional", "profile": PRIVATE_PLAN50_PROFILE,
        "eligibility_sha256": digest(json.dumps(eligibility, sort_keys=True, separators=(",", ":")).encode()),
        "execution_artifact_count": len(roster), "old_boot_disposition": "boot-too-early",
        "lease": "exact-owned-lease-held", "current_boot_observed": False,
        "native_hold": "preserved", "acceptance_eligible": False,
        "elapsed_seconds": round(time.monotonic() - started, 3)}


def _plan52_authenticated_boot_observation(profile: ReconciliationProfile,
        route: PrivateRouteContext, anchors: dict, *, deadline: float, require_saved: bool,
        saved_disposition: dict | None = None) -> bool:
    if require_saved and not os.path.lexists(profile.reconciliation):
        return False
    claim_path = profile.review_dir / "capture-claim.json"
    if not all(os.path.lexists(path) for path in
            (profile.review, profile.readiness, claim_path, profile.boot_evidence)):
        return False
    try:
        readiness = verify_plan52_reconciliation_readiness(profile.readiness,
            timeout_seconds=5, allow_captured=True,
            verify_saved_stage=False, profile=profile, deadline=deadline)
        # The readiness verifier authenticates the one-shot claim against the capture-stage
        # eligibility fingerprint; the input parser then validates all three command outputs,
        # the strict chronology bound, and the exact source-bound review facts.
        if not readiness.get("capture_claim_consumed"):
            return False
        review_raw = _read_rooted_source(ROOT, profile.review.relative_to(ROOT).as_posix(),
            limit=256 * 1024, deadline=deadline)
        review_text = review_raw.decode("utf-8", errors="strict")
        marker = profile.profile[3:]
        begin, end = f"<!-- PLAN{marker}_REVIEW_JSON_BEGIN -->", f"<!-- PLAN{marker}_REVIEW_JSON_END -->"
        if review_text.count(begin) != 1 or review_text.count(end) != 1 or \
           review_text.index(begin) >= review_text.index(end):
            return False
        envelope = json.loads(review_text.split(begin, 1)[1].split(end, 1)[0].strip(), object_pairs_hook=_unique)
        archive = envelope.get("source_archive") if isinstance(envelope, dict) else None
        tests = envelope.get("tests") if isinstance(envelope, dict) else None
        roles = envelope.get("roles") if isinstance(envelope, dict) else None
        if not isinstance(archive, dict) or not isinstance(tests, dict) or not isinstance(roles, dict) or \
           readiness.get("review_sha256") != digest(review_raw):
            return False
        review_facts = {"review_sha256": digest(review_raw), "source_commit": envelope["source_commit"],
            "source_map_sha256": envelope["source_map_sha256"], "archive_sha256": archive["sha256"],
            "test_transcript_sha256": tests["transcript_sha256"],
            "role_report_sha256": {role: item["sha256"] for role, item in roles.items()}}
        boot = _plan50_boot_inputs(profile.boot_evidence, anchors, review_facts, deadline=deadline,
            profile=profile, saved_verification=require_saved)
        if require_saved and (not isinstance(saved_disposition, dict) or
                not isinstance(saved_disposition.get("evidence"), dict) or
                saved_disposition["evidence"].get("boot") != boot):
            return False
        return time.monotonic() < deadline
    except (RecoveryError, OSError, ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError):
        return False


def verify_plan52_reconciliation_eligibility(*, stage: str = "pristine",
        allow_outputs: tuple[Path, ...] = (),
        profile: ReconciliationProfile | None = None,
        route: PrivateRouteContext | None = None,
        claimed_capture: bool = False,
        deadline: float | None = None) -> dict:
    """Five-second file-only gate for the independent 09-52 profile."""
    started = time.monotonic()
    local_deadline = started + 5
    deadline = min(local_deadline, deadline) if deadline is not None else local_deadline
    profile = profile or PLAN52_RECONCILIATION_PROFILE
    allowed_stages = ({"pristine", "review", "readiness", "capture", "consumed", "pending", "saved"}
        if profile.profile == "09-55" else {"pristine", "review", "readiness", "capture", "disposition", "saved"})
    if stage not in allowed_stages:
        raise RecoveryError("plan52-stage-invalid")
    route = private_route_context(route or profile.route or _plan50_historical_route_context())
    if profile.profile == "09-55" and stage == "capture" and not claimed_capture and \
       os.path.lexists(profile.review_dir / "capture-claim.json"):
        raise RecoveryError("plan55-capture-already-consumed")
    saved_disposition = None
    expected_evidence = None
    allow_released = False
    if os.path.lexists(profile.reconciliation):
        saved_disposition = checked_json(profile.reconciliation, deadline=deadline)
        if not isinstance(saved_disposition, dict) or \
           saved_disposition.get("schema") != f"{profile.schema_prefix}-reconciliation.v1" or \
           saved_disposition.get("batch_id") != profile.batch_id or \
           saved_disposition.get("status") not in {"release-pending", "reconciled-released"} or \
           saved_disposition.get("native_hold") != "preserved" or \
           saved_disposition.get("acceptance_eligible") is not False or \
           not isinstance(saved_disposition.get("evidence"), dict) or \
           _plan50_reconciliation_value(saved_disposition["evidence"], saved_disposition["status"], profile) != saved_disposition:
            raise RecoveryError("plan52-saved-disposition-invalid")
        expected_evidence = saved_disposition["evidence"]
        allow_released = True
    anchors = _plan55_historical_anchors(route, profile, deadline=deadline,
        allow_released=allow_released, expected_evidence=expected_evidence) if profile.profile == "09-55" else _plan52_historical_anchors(route,
        private_route_historical_batch_root(route, profile.batch_id), deadline=deadline,
        allow_released=allow_released, expected_evidence=expected_evidence, profile=profile)
    lease_present = anchors.get("lease_present") is True
    event_present = anchors.get("reconciliation_event_present") is True
    lease_state = "exact-owned-lease-held" if lease_present else "exact-owned-lease-released"
    if anchors.get("original_digests", {}).get("lease") != PRIVATE_PLAN49_LEASE_SHA256 or \
       (saved_disposition is None and (not lease_present or event_present)) or \
       (saved_disposition is not None and saved_disposition.get("status") == "release-pending" and
           not lease_present and not event_present) or \
       (saved_disposition is not None and saved_disposition.get("status") == "reconciled-released" and
           (lease_present or not event_present)):
        raise RecoveryError("plan52-exact-lease-not-held")
    predecessor_inputs = anchors["plan52_predecessors"]
    allowed = set(allow_outputs)
    expected_by_stage = {
        "pristine": set(),
        "review": {profile.review_dir, profile.review_dir / "contract-transcript.txt",
            *(profile.review_dir / name for name in ("code-review.md", "security-review.md", "coverage-review.md"))},
        "readiness": {profile.review, profile.review_dir, profile.review_dir / "contract-transcript.txt",
            *(profile.review_dir / name for name in ("code-review.md", "security-review.md", "coverage-review.md"))},
        "capture": {profile.review, profile.readiness, profile.review_dir, profile.review_dir / "contract-transcript.txt",
            *(profile.review_dir / name for name in ("code-review.md", "security-review.md", "coverage-review.md"))},
        "disposition": {profile.review, profile.readiness, profile.review_dir, profile.boot_evidence,
            profile.review_dir / "capture-claim.json", profile.review_dir / "contract-transcript.txt",
            *(profile.review_dir / name for name in ("code-review.md", "security-review.md", "coverage-review.md"))},
        "saved": {profile.review, profile.readiness, profile.reconciliation, profile.failure_receipt,
            profile.review_dir, profile.boot_evidence, profile.review_dir / "capture-claim.json",
            profile.review_dir / "capture-error.json", profile.review_dir / "contract-transcript.txt",
            *(profile.review_dir / name for name in ("code-review.md", "security-review.md", "coverage-review.md"))},
    }
    if profile.profile == "09-55":
        review_files = {profile.review_dir / "contract-transcript.txt",
            *(profile.review_dir / name for name in ("code-review.md", "security-review.md", "coverage-review.md"))}
        expected_by_stage.update({
            "consumed": {profile.review, profile.readiness, profile.review_dir, profile.boot_evidence,
                profile.review_dir / "capture-claim.json", profile.review_dir / "capture-error.json", *review_files},
            "pending": {profile.review, profile.readiness, profile.reconciliation, profile.review_dir,
                profile.boot_evidence, profile.review_dir / "capture-claim.json", profile.review_dir / "capture-error.json", *review_files},
        })
        if claimed_capture:
            expected_by_stage["capture"].add(profile.review_dir / "capture-claim.json")
        expected_by_stage["saved"].add(profile.review_dir / "capture-error.json")
    permitted = expected_by_stage[stage] | allowed
    for path in (profile.review, profile.readiness, profile.reconciliation, profile.boot_evidence,
                 profile.failure_receipt):
        if os.path.lexists(path) and path not in permitted:
            raise RecoveryError("plan52-output-preexisting")
        if os.path.lexists(path):
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise RecoveryError("plan52-output-unsafe")
    if os.path.lexists(profile.review_dir):
        info = profile.review_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("plan52-review-directory-unsafe")
        names = os.listdir(profile.review_dir)
        allowed_names = {p.name for p in permitted if p.parent == profile.review_dir}
        if len(names) > 12 or any(name not in allowed_names for name in names):
            raise RecoveryError("plan52-review-directory-contents-invalid")
        for name in names:
            child = (profile.review_dir / name).lstat()
            if not stat.S_ISREG(child.st_mode) or child.st_uid != os.getuid() or \
                    stat.S_IMODE(child.st_mode) != 0o600 or child.st_nlink != 1:
                raise RecoveryError("plan52-review-file-unsafe")
    capture_claim = None
    if profile.profile == "09-55" and stage in {"capture", "consumed", "pending", "saved"}:
        capture_claim_path = profile.review_dir / "capture-claim.json"
        capture_claim_exists = os.path.lexists(capture_claim_path)
        if stage == "capture" and claimed_capture and not capture_claim_exists:
            raise RecoveryError("plan55-capture-claim-missing")
        reviewed = verify_plan52_reconciliation_review(profile.review,
            allow_captured=stage != "capture" or claimed_capture,
            verify_saved_stage=False, profile=profile,
            timeout_seconds=5, deadline=deadline)
        if stage == "capture" and not claimed_capture:
            verify_plan52_reconciliation_readiness(profile.readiness, allow_captured=False,
                verify_saved_stage=False, profile=profile,
                timeout_seconds=5, deadline=deadline)
        else:
            try:
                readiness = checked_json(profile.readiness, deadline=deadline)
            except (OSError, ValueError, RecoveryError) as exc:
                raise RecoveryError("plan55-readiness-binding-invalid") from exc
            if not isinstance(readiness, dict) or readiness.get("profile") != profile.profile or \
               readiness.get("schema") != f"{profile.schema_prefix}-capture-readiness.v1" or \
               readiness.get("status") != "ready" or readiness.get("review_sha256") != reviewed["review_sha256"] or \
               readiness.get("eligibility_sha256") != reviewed["eligibility_sha256"] or \
               readiness.get("source_commit") != reviewed["source_commit"] or \
               readiness.get("source_map_sha256") != reviewed["source_map_sha256"] or \
               readiness.get("capture_claim_path") != (profile.review_dir / "capture-claim.json").relative_to(ROOT).as_posix() or \
               readiness.get("capture_output_path") != profile.boot_evidence.relative_to(ROOT).as_posix() or \
               readiness.get("unused_capture_claim") is not True or readiness.get("unused_capture_output") is not True or \
               readiness.get("native_activity") != "none" or readiness.get("native_hold") != "preserved" or \
               readiness.get("acceptance_eligible") is not False:
                raise RecoveryError("plan55-readiness-binding-invalid")
            if stage == "capture":
                capture_claim = checked_json(capture_claim_path, deadline=deadline)
                if not isinstance(capture_claim, dict) or set(capture_claim) != {"schema", "profile", "readiness_sha256",
                        "review_sha256", "eligibility_sha256", "output_path", "state", "acceptance_eligible",
                        "native_hold"} or capture_claim.get("schema") != f"{profile.schema_prefix}-capture-claim.v1" or \
                   capture_claim.get("profile") != profile.profile or capture_claim.get("readiness_sha256") != digest(
                        _read_rooted_source(ROOT, profile.readiness.relative_to(ROOT).as_posix(),
                            limit=128 * 1024, deadline=deadline)) or \
                   capture_claim.get("review_sha256") != reviewed["review_sha256"] or \
                   capture_claim.get("output_path") != profile.boot_evidence.relative_to(ROOT).as_posix() or \
                   capture_claim.get("state") != "consumed-before-first-command" or \
                   capture_claim.get("acceptance_eligible") is not False or capture_claim.get("native_hold") != "preserved":
                    raise RecoveryError("plan55-capture-claim-invalid")
    if time.monotonic() >= deadline:
        raise RecoveryError("plan52-eligibility-deadline")
    current_boot_observed = stage in ({"consumed", "pending", "saved"} if profile.profile == "09-55" else {"disposition", "saved"}) and \
        _plan52_authenticated_boot_observation(profile, route, anchors, deadline=deadline,
            require_saved=stage in {"pending", "saved"} if profile.profile == "09-55" else stage == "saved",
            saved_disposition=saved_disposition)
    if profile.profile == "09-55" and stage in {"consumed", "pending", "saved"} and not current_boot_observed:
        raise RecoveryError("plan55-current-boot-observation-required")
    roster = anchors.get("execution_roster")
    if not isinstance(roster, list) or not roster:
        raise RecoveryError("plan52-execution-roster-missing")
    result = {"profile": profile.profile, "stage": stage, "batch_id": profile.batch_id,
        "original_digests": anchors["original_digests"], "execution_roster": roster,
        "latest_original_execution_ns": max(row["latest_possible_ns"] for row in roster),
        "predecessor_inputs": predecessor_inputs, "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "prepared_event_sha256": digest(json.dumps(anchors["prepared_event"], sort_keys=True,
            separators=(",", ":")).encode()), "current_boot_observed": current_boot_observed,
        "native_hold": "preserved", "acceptance_eligible": False}
    if stage == "saved":
        result["lease_state"] = lease_state
        result["saved_status"] = saved_disposition["status"] if saved_disposition is not None else None
    fingerprint_value = result
    if profile.profile == "09-55":
        fingerprint_value = {key: result[key] for key in ("profile", "batch_id", "original_digests",
            "execution_roster", "latest_original_execution_ns", "predecessor_inputs",
            "ledger_prefix_sha256", "prepared_event_sha256", "native_hold", "acceptance_eligible")}
        fingerprint_value["plan55_spent_predecessors"] = anchors["plan55_spent_predecessors"]
    fingerprint = digest(json.dumps(fingerprint_value, sort_keys=True, separators=(",", ":")).encode())
    if capture_claim is not None and capture_claim.get("eligibility_sha256") != fingerprint:
        raise RecoveryError("plan55-capture-claim-invalid")
    return {"status": "eligible-conditional", "profile": profile.profile, "stage": stage,
        "eligibility_sha256": fingerprint, "execution_artifact_count": len(roster),
        "latest_original_execution_ns": result["latest_original_execution_ns"],
        "lease": lease_state, "current_boot_observed": result["current_boot_observed"],
        "native_hold": "preserved", "acceptance_eligible": False,
        "elapsed_seconds": round(time.monotonic() - started, 3)}


def _plan55_historical_anchors(route: PrivateRouteContext, profile: ReconciliationProfile, *, deadline: float,
        allow_released: bool = False, expected_evidence: dict | None = None) -> dict:
    """Authenticate the spent 09-52 capture as immutable input to 09-55."""
    anchors = _plan52_historical_anchors(route, private_route_historical_batch_root(route, profile.batch_id),
        deadline=deadline, allow_released=allow_released, expected_evidence=expected_evidence,
        profile=profile)
    pins = (
        (PHASE / "09-52-REVIEW.md", "5720693363ff77bed34c6ef6660cafd7e4f73fcd32c3cc2fff43fbcf1877592e"),
        (PHASE / "09-52-READINESS.json", "b2c486d6b82dea0b3d273bf4e65ec78315b62e164998c41938328ab410aec955"),
        (PHASE / "09-52-SUMMARY.md", "576a975a0d7458ac4b7924c6d28319bd48aef1892e3c6b97a88b348ca907abfd"),
        (PHASE / "09-52-VERIFICATION-ADDENDUM.md", "7b637b001f87acce36ac38035448b676753b6b754db722e75d0aff583fa29add"),
        (ROOT / "build/phase9-private-09-52/boot-evidence.json", "3e9ee55ec83ae568f9651263f70bb476914596fd5037caee3d2efe95804c53f8"),
        (ROOT / "build/phase9-private-09-52/reviews/capture-claim.json", "521a4d2dff6aa90ce6ee829174586e9636c9ac98b324e3c0b39457559c083eaf"),
        (ROOT / "build/phase9-private-09-52/reviews/contract-transcript.txt", "b5000ed4fd4fe5eca093ebda363b6156048f786306ba805fa32faf1e22522ef7"),
        (ROOT / "build/phase9-private-09-52/reviews/code-review.md", "dfa39027ec447413e69bdb9d5a9a3da28ab53e42662a7e2d32cbc2e554cf6790"),
        (ROOT / "build/phase9-private-09-52/reviews/security-review.md", "b5fbc9a529ea8f01945ed6d0bdb3ef3b8b10be1af0887298d937f4ceb4a91724"),
        (ROOT / "build/phase9-private-09-52/reviews/coverage-review.md", "1b23b14822acb3f0db966159566ecdcdbb4392e7c2fca6475fc151683558e4b9"),
        (ROOT / "build/phase9-private-09-52/who.stdout", "38dec72623b86d796c6c14a78ac57e383db13d6b3b36776addb4d4b0b518a5d0"),
        (ROOT / "build/phase9-private-09-52/who.stderr", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (ROOT / "build/phase9-private-09-52/last_reboot.stdout", "ae705a1fcdaae6e99824d8dbac183c9891d9d51927ba4974e9d33022d9f90f63"),
        (ROOT / "build/phase9-private-09-52/last_reboot.stderr", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (ROOT / "build/phase9-private-09-52/date.stdout", "b480f2b4e97a1080f901e020b99eb4c303679b9cbf57320f6c5c1e1059987c14"),
        (ROOT / "build/phase9-private-09-52/date.stderr", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    )
    verified = []
    pinned_raw: dict[str, bytes] = {}
    for path, expected in pins:
        raw, info = _read_rooted_source(ROOT, path.relative_to(ROOT).as_posix(), limit=2 * 1024 * 1024,
            deadline=deadline, with_stat=True)
        expected_mode = 0o600 if path.relative_to(ROOT).as_posix().startswith("build/") or \
            path.name in {"09-52-REVIEW.md", "09-52-READINESS.json"} else 0o644
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or \
                stat.S_IMODE(info.st_mode) != expected_mode or digest(raw) != expected:
            raise RecoveryError("plan55-spent-predecessor-drift")
        pinned_raw[path.relative_to(ROOT).as_posix()] = raw
        # Bind content identity only. Device and inode numbers describe a filesystem
        # instance, not the evidence, and change across backup/restore or volume
        # migration; including them made an otherwise valid readiness fail after a
        # restart even though every hash, size, mode and owner still matched.
        verified.append({"path": path.relative_to(ROOT).as_posix(), "sha256": expected,
            "size": len(raw), "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid,
            "links": info.st_nlink})
    claim = json.loads(_read_rooted_source(ROOT,
        "build/phase9-private-09-52/reviews/capture-claim.json", limit=32 * 1024, deadline=deadline),
        object_pairs_hook=_unique)
    if claim.get("profile") != "09-52" or claim.get("state") != "consumed-before-first-command" or \
       claim.get("output_path") != "build/phase9-private-09-52/boot-evidence.json":
        raise RecoveryError("plan55-spent-claim-invalid")
    readiness = json.loads(pinned_raw[".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-READINESS.json"],
        object_pairs_hook=_unique)
    if readiness.get("schema") != "genewhip-phase9-plan52-capture-readiness.v1" or \
       readiness.get("profile") != "09-52" or readiness.get("status") != "ready" or \
       readiness.get("unused_capture_claim") is not True or readiness.get("unused_capture_output") is not True or \
       readiness.get("review_sha256") != digest(pinned_raw[".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-REVIEW.md"]):
        raise RecoveryError("plan55-spent-readiness-invalid")
    review_text = pinned_raw[".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-REVIEW.md"].decode("utf-8", "strict")
    begin, end = "<!-- PLAN52_REVIEW_JSON_BEGIN -->", "<!-- PLAN52_REVIEW_JSON_END -->"
    if review_text.count(begin) != 1 or review_text.count(end) != 1:
        raise RecoveryError("plan55-spent-review-invalid")
    envelope = json.loads(review_text.split(begin, 1)[1].split(end, 1)[0].strip(), object_pairs_hook=_unique)
    archive = envelope.get("source_archive") if isinstance(envelope, dict) else None
    source_rows = envelope.get("source_map") if isinstance(envelope, dict) else None
    if not isinstance(archive, dict) or set(archive) != {"path", "sha256"} or \
       not isinstance(source_rows, list) or envelope.get("source_commit") is None:
        raise RecoveryError("plan55-spent-review-invalid")
    archive_rel = archive.get("path")
    if not isinstance(archive_rel, str) or not re.fullmatch(
            r"build/phase9-source-archive/[a-f0-9]{64}/manifest\.json", archive_rel):
        raise RecoveryError("plan55-spent-archive-path-invalid")
    manifest_raw, manifest_info = _read_rooted_source(ROOT, archive_rel, limit=256 * 1024,
        deadline=deadline, with_stat=True)
    if not stat.S_ISREG(manifest_info.st_mode) or manifest_info.st_uid != os.getuid() or \
       stat.S_IMODE(manifest_info.st_mode) != 0o600 or manifest_info.st_nlink != 1 or \
       digest(manifest_raw) != archive.get("sha256"):
        raise RecoveryError("plan55-spent-archive-manifest-invalid")
    manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
    archive_dir = ROOT / archive_rel
    directory_info = archive_dir.parent.lstat()
    if not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != os.getuid() or \
       stat.S_IMODE(directory_info.st_mode) != 0o700:
        raise RecoveryError("plan55-spent-archive-directory-invalid")
    archived_rows = manifest.get("files") if isinstance(manifest, dict) else None
    archived_source_rows = ([{"path": row.get("path"), "sha256": row.get("sha256")} for row in archived_rows]
        if isinstance(archived_rows, list) else None)
    source_sha = digest(json.dumps(source_rows, sort_keys=True, separators=(",", ":")).encode())
    if manifest.get("schema") != "private-source-preservation.v1" or manifest.get("manifest_complete") is not True or \
       manifest.get("source_commit") != envelope["source_commit"] or archived_source_rows != source_rows or \
       manifest.get("source_set_sha256") != archive_rel.split("/")[2] or \
       source_sha != envelope.get("source_map_sha256") or len(archived_rows) > 32 or \
       sum(row.get("byte_count", 0) for row in archived_rows if isinstance(row, dict)) > 4 * 1024 * 1024:
        raise RecoveryError("plan55-spent-archive-binding-invalid")
    archive_root = archive_dir.parent
    for row in archived_rows:
        relative = row.get("path") if isinstance(row, dict) else None
        if not isinstance(relative, str) or relative.startswith("/") or ".." in Path(relative).parts:
            raise RecoveryError("plan55-spent-archive-member-invalid")
        member, member_info = _read_rooted_source(archive_root, relative, limit=4 * 1024 * 1024,
            deadline=deadline, with_stat=True)
        if not stat.S_ISREG(member_info.st_mode) or member_info.st_uid != os.getuid() or \
           stat.S_IMODE(member_info.st_mode) != 0o600 or member_info.st_nlink != 1 or \
           len(member) != row.get("byte_count") or digest(member) != row.get("sha256"):
            raise RecoveryError("plan55-spent-archive-member-invalid")
    summary = pinned_raw[".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-SUMMARY.md"].decode()
    addendum = pinned_raw[".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-52-VERIFICATION-ADDENDUM.md"].decode()
    if "boot-too-early" not in summary or "capture claim remains spent" not in summary.lower() or \
       "boot-too-early" not in addendum or "no reconciliation disposition" not in addendum.lower():
        raise RecoveryError("plan55-spent-outcome-invalid")
    absent = PHASE / "09-52-RECONCILIATION.json"
    if os.path.lexists(absent):
        raise RecoveryError("plan55-spent-reconciliation-unexpected")
    verified.append({"path": absent.relative_to(ROOT).as_posix(), "state": "expected-absent"})
    anchors["plan55_spent_predecessors"] = verified
    return anchors


def _plan52_historical_anchors(route: PrivateRouteContext, batch_root: Path, *, deadline: float,
        allow_released: bool = False, expected_evidence: dict | None = None,
        profile: ReconciliationProfile | None = None) -> dict:
    profile = profile or PLAN52_RECONCILIATION_PROFILE
    anchors = _plan50_historical_anchors(route, batch_root, deadline=deadline,
        allow_released=allow_released, expected_evidence=expected_evidence, profile=profile)
    extra = (
        (PHASE / "09-50-RECONCILIATION.json", "bc6cff1ec51cca955e6772acac0965eda9ec7476fa4d7b1de97b2b73b6bfdc21"),
        (ROOT / "build/phase9-private-09-50/boot-evidence.json", "55f327137272790cc0464318560f0589ea9138e107d48ceb0b2e78e6cd038ec9"),
        (ROOT / "build/phase9-private-09-50/reviews/capture-claim.json", "c3578a8ca160009cfc159f81f8c041e0458c22167fdd9e2dd1824da59a13c912"),
        (PHASE / "09-51-DISPOSITION.json", "6a20eca969d615cae65e82c5eb3a898b67fd8d7cdc7ced170cab5cd711cd0920"),
        (PHASE / "09-51-VERIFICATION-ADDENDUM.md", "2d654aa8a7ce6168000f88caf39dcc4ac051162e00218e5413a74c54b54c3cad"),
    )
    verified = []
    records = {}
    for path, expected in extra:
        raw, info = _read_rooted_source(ROOT, path.relative_to(ROOT).as_posix(), limit=1024 * 1024,
            deadline=deadline, with_stat=True)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or digest(raw) != expected:
            raise RecoveryError("plan52-predecessor-anchor-drift")
        verified.append({"path": path.relative_to(ROOT).as_posix(), "sha256": expected,
            "mtime_ns": info.st_mtime_ns, "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime)*1e9)})
        if path.suffix == ".json":
            records[path.name] = json.loads(raw, object_pairs_hook=_unique)
    held = records.get("09-50-RECONCILIATION.json", {})
    disposition = records.get("09-51-DISPOSITION.json", {})
    if held.get("schema") != "genewhip-phase9-plan50-reconciliation.v1" or \
       held.get("status") != "held-unresolved" or held.get("blocker") != "boot-too-early" or \
       held.get("lease_disposition") != "held-exact-owned-lease" or held.get("native_hold") != "preserved" or \
       disposition.get("schema") != "genewhip-phase9-plan51-file-only-disposition.v1" or \
       disposition.get("status") != "historical-bytes-verified-held-unsupported" or \
       disposition.get("native_hold") != "preserved" or disposition.get("acceptance_eligible") is not False:
        raise RecoveryError("plan52-predecessor-outcome-invalid")
    anchors["plan52_predecessors"] = verified
    anchors["latest_original_execution_ns"] = max(row["latest_possible_ns"] for row in anchors["execution_roster"])
    return anchors


def verify_private_reboot_reconciliation_inputs(batch_root: Path,
        route: PrivateRouteContext | None = None, *, boot_evidence_path: Path | None = None,
        allow_released: bool = False, allow_reconciled_event: bool = False) -> dict:
    """Authenticate the exact 09-44 held batch and conservative saved boot interval."""
    route = private_route_context(route)
    if (route.clearance_path, route.readiness_path, route.review_path) != (
            PHASE / "09-46-CLEARANCE.json", PHASE / "09-46-READINESS.json", PHASE / "09-46-REVIEW.md"):
        raise RecoveryError("reboot-current-route-not-09-46")
    if batch_root != PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_REBOOT_BATCH_ID:
        raise RecoveryError("reboot-exact-batch-root-required")
    if boot_evidence_path is None:
        raise RecoveryError("reboot-boot-evidence-required")
    deadline = time.monotonic() + 60
    verify_private_route_readiness(route)
    boot_path = private_route_cli_path(boot_evidence_path)
    try:
        boot_relative = boot_path.relative_to(ROOT).as_posix()
    except ValueError as exc:
        raise RecoveryError("reboot-evidence-outside-project") from exc
    boot_raw = _read_rooted_source(ROOT, boot_relative,
        limit=256 * 1024, deadline=deadline)
    boot = json.loads(boot_raw, object_pairs_hook=_unique)
    if not isinstance(boot, dict) or boot.get("schema") != "genewhip-phase9-boot-evidence.v1":
        raise RecoveryError("reboot-evidence-schema")
    try:
        capture = _datetime.datetime.fromisoformat(boot["capture_time"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RecoveryError("reboot-capture-time-invalid") from exc
    if capture.tzinfo is None or capture.utcoffset() is None:
        raise RecoveryError("reboot-capture-timezone-required")
    observed_now = _datetime.datetime.now().astimezone()
    capture_age = (observed_now - capture).total_seconds()
    if observed_now.utcoffset() != capture.utcoffset() or not -5 <= capture_age <= 600:
        raise RecoveryError("reboot-capture-not-fresh-or-host-clock-disagrees")
    commands = boot.get("commands")
    expected_argv = {"who": ["who", "-b"], "last_reboot": ["last", "reboot"],
                     "date": ["date", "+%Y-%m-%dT%H:%M:%S%z"]}
    if not isinstance(commands, dict) or set(commands) != set(expected_argv):
        raise RecoveryError("reboot-command-roster-invalid")
    streams = {}
    for name, argv in expected_argv.items():
        command = commands[name]
        if not isinstance(command, dict) or command.get("argv") != argv or command.get("returncode") != 0:
            raise RecoveryError("reboot-command-status-invalid")
        if command.get("capture_id") != boot.get("capture_id"):
            raise RecoveryError("reboot-command-capture-identity")
        try:
            started = _datetime.datetime.fromisoformat(command["started_at"])
            finished = _datetime.datetime.fromisoformat(command["finished_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RecoveryError("reboot-command-observation-time-invalid") from exc
        if started.tzinfo is None or finished.tzinfo is None or started.utcoffset() != capture.utcoffset() or \
           finished.utcoffset() != capture.utcoffset() or not 0 <= (finished - started).total_seconds() <= 10:
            raise RecoveryError("reboot-command-observation-window-invalid")
        for stream in ("stdout", "stderr"):
            rel, expected = command.get(f"{stream}_path"), command.get(f"{stream}_sha256")
            if not isinstance(rel, str) or not re.fullmatch(r"[a-f0-9]{64}", expected or ""):
                raise RecoveryError("reboot-transcript-reference-invalid")
            raw = _read_rooted_source(ROOT, rel, limit=64 * 1024, deadline=deadline)
            if digest(raw) != expected:
                raise RecoveryError("reboot-transcript-digest-mismatch")
            streams[(name, stream)] = raw
        if streams[(name, "stderr")]:
            raise RecoveryError("reboot-command-stderr-not-empty")
    if streams[("date", "stdout")].decode("ascii", errors="strict").strip() != \
       capture.strftime("%Y-%m-%dT%H:%M:%S%z"):
        raise RecoveryError("reboot-date-capture-disagreement")
    def parse_boot(raw: bytes) -> _datetime.datetime:
        return _parse_private_boot_minute(raw, capture)
    who_boot = parse_boot(streams[("who", "stdout")])
    last_raw = streams[("last_reboot", "stdout")]
    last_lines = last_raw.splitlines()
    if not last_lines or len(last_lines) != 1:
        raise RecoveryError("reboot-last-must-contain-first-record-only")
    last_boot = parse_boot(last_lines[0])
    if (who_boot.year, who_boot.month, who_boot.day, who_boot.hour, who_boot.minute, who_boot.utcoffset()) != \
       (last_boot.year, last_boot.month, last_boot.day, last_boot.hour, last_boot.minute, last_boot.utcoffset()):
        raise RecoveryError("reboot-host-observations-disagree")
    boot_earliest = int(who_boot.timestamp() * 1_000_000_000)
    boot_latest = boot_earliest + 60 * 1_000_000_000 - 1
    if int(capture.timestamp() * 1_000_000_000) < boot_latest:
        raise RecoveryError("reboot-capture-before-boot-interval")

    verify_private_route_readiness(route)
    with private_exact_batch_directory_fds(batch_root, route, PRIVATE_REBOOT_BATCH_ID) as (install_fd, batch_fd):
        result_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_REBOOT_RESULT),
            limit=512 * 1024, deadline=deadline)
        batches_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_REBOOT_BATCHES),
            limit=512 * 1024, deadline=deadline)
        disposition_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_REBOOT_DISPOSITION),
            limit=256 * 1024, deadline=deadline)
        if digest(result_raw) != PRIVATE_REBOOT_RESULT_SHA256 or digest(batches_raw) != PRIVATE_REBOOT_BATCHES_SHA256 or \
           digest(disposition_raw) != PRIVATE_REBOOT_DISPOSITION_SHA256:
            raise RecoveryError("reboot-historical-record-digest-mismatch")
        result = json.loads(result_raw, object_pairs_hook=_unique)
        batches = json.loads(batches_raw, object_pairs_hook=_unique)
        disposition = json.loads(disposition_raw, object_pairs_hook=_unique)
        if result.get("schema") != "genewhip-phase9-plan44-result.v1" or result.get("plan") != "09-44" or \
           result.get("outcome") != "halted-partial" or result.get("native_hold") != "preserved" or \
           result.get("acceptance_eligible") is not False or result.get("retry_invocations") != 0 or \
           disposition.get("schema") != "genewhip-phase9-held-batch-disposition.v1" or \
           disposition.get("reservation_state") != "held" or disposition.get("reservation_mutated") is not False or \
           disposition.get("historical_files_modified") is not False or disposition.get("native_hold") != "preserved" or \
           disposition.get("app_child_identity") != "unknown" or disposition.get("app_child_activity") != "unknown" or \
           disposition.get("app_child_cleanup") != "unknown":
            raise RecoveryError("reboot-historical-outcome-not-held-unknown")
        batch = result.get("batch")
        batch_rows = batches.get("batches") if isinstance(batches, dict) else None
        matching_batches = [row for row in batch_rows if isinstance(row, dict) and
                            row.get("batch_id") == PRIVATE_REBOOT_BATCH_ID] if isinstance(batch_rows, list) else []
        if batches.get("schema") != "genewhip-phase9-plan44-batches.v1" or len(matching_batches) != 1:
            raise RecoveryError("reboot-batches-roster-invalid")
        batch_row = matching_batches[0]
        if not isinstance(batch, dict) or batch.get("batch_id") != PRIVATE_REBOOT_BATCH_ID or \
           batch.get("request_sha256") != PRIVATE_REBOOT_REQUEST_SHA256 or \
           batch.get("reservation_sha256") != PRIVATE_REBOOT_LEASE_SHA256 or \
           batch.get("controller_receipt_sha256") != PRIVATE_REBOOT_CONTROLLER_SHA256 or \
           batch.get("controller_process_receipt_sha256") != PRIVATE_REBOOT_PROCESS_SHA256 or \
           batch.get("controller_receipt_batch_id") is not None or batch.get("controller_receipt_sequence") is not None or \
           batch.get("controller_receipt_blocker") != "invalid-or-incomplete-private-route-receipt" or \
           batch.get("app_child_cleanup") != "unknown" or batch.get("reservation_state") != "held" or \
           any(batch_row.get(key) != batch.get(key) for key in (
               "request_path", "request_sha256", "controller_receipt_path", "controller_receipt_sha256",
               "controller_process_receipt_path", "controller_process_receipt_sha256", "reservation_sha256")):
            raise RecoveryError("reboot-result-batch-identity")
        request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
        request = json.loads(request_raw, object_pairs_hook=_unique)
        token = request.get("reservation_token")
        if digest(request_raw) != PRIVATE_REBOOT_REQUEST_SHA256 or \
           request.get("batch_id") != PRIVATE_REBOOT_BATCH_ID or request.get("reservation_owner") != PRIVATE_REBOOT_BATCH_ID or \
           request.get("reservation_root") != str(PRIVATE_INSTALL_ROOT) or \
           not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{32}", token):
            raise RecoveryError("reboot-request-or-token-join")
        try:
            lease_raw = _archive_file_read(install_fd, "route-reservation.json", limit=4096, deadline=deadline)
            lease = json.loads(lease_raw, object_pairs_hook=_unique)
            lease_present = True
        except FileNotFoundError:
            lease_raw, lease, lease_present = None, None, False
        if lease_present:
            if digest(lease_raw) != PRIVATE_REBOOT_LEASE_SHA256 or lease != {
                    "schema": "genewhip-private-route-reservation.v1", "owner": PRIVATE_REBOOT_BATCH_ID,
                    "token": token, "state": "held"}:
                raise RecoveryError("reboot-exact-lease-join")
        elif not allow_released:
            raise RecoveryError("reboot-exact-lease-absent-before-release")
        if request.get("expected", {}).get("reservation_sha256") != PRIVATE_REBOOT_LEASE_SHA256:
            raise RecoveryError("reboot-request-lease-digest-join")
        ledger_events = private_batch_ledger_events(route.ledger_path)
        ledger_event = None
        if (allow_reconciled_event or allow_released) and len(ledger_events) == 13 and \
           ledger_events[-1].get("event") == "dispatch-hold-reboot-reconciled":
            ledger_event = ledger_events[-1] if allow_reconciled_event else None
            ledger_events = ledger_events[:-1]
        if len(ledger_events) != 12 or ledger_events[-1] != {
                "event": "prepared", "batch_id": PRIVATE_REBOOT_BATCH_ID, "status": "pending",
                "source_sha256": request.get("expected", {}).get("source_sha256"),
                "result_sha256": PRIVATE_REBOOT_REQUEST_SHA256, "launch_state": "not_invoked"}:
            raise RecoveryError("reboot-ledger-prepared-event-join")
        claims_fd = _open_archive_child_dir(batch_fd, "claims")
        try:
            claim_raw = _archive_file_read(claims_fd, "claim-1.json", limit=4096, deadline=deadline)
        finally:
            os.close(claims_fd)
        claim = json.loads(claim_raw, object_pairs_hook=_unique)
        if claim != {"schema": "private-route-claim.v1", "batch_id": PRIVATE_REBOOT_BATCH_ID,
                     "sequence": 1, "state": "available", "synthetic": False}:
            raise RecoveryError("reboot-claim-not-available")
        receipt_raw = _archive_file_read(batch_fd, "controller-receipt-1.json", limit=256 * 1024, deadline=deadline)
        process_raw = _archive_file_read(batch_fd, "controller-process-1.json", limit=64 * 1024, deadline=deadline)
        owner_raw = _archive_file_read(batch_fd, "controller-owner-1.json", limit=64 * 1024, deadline=deadline)
        owner = json.loads(owner_raw, object_pairs_hook=_unique)
        process_value = json.loads(process_raw, object_pairs_hook=_unique)
        process_rows = process_value.get("processes") if isinstance(process_value, dict) else None
        if digest(receipt_raw) != PRIVATE_REBOOT_CONTROLLER_SHA256 or digest(process_raw) != PRIVATE_REBOOT_PROCESS_SHA256 or \
           type(owner.get("pid")) is not int or type(owner.get("pgid")) is not int or \
           not isinstance(process_rows, list) or len(process_rows) != 1 or process_rows[0] != {
               "pid": owner["pid"], "pgid": owner["pgid"], "status": "completed", "returncode": 1,
               "process_group_cleanup": "confirmed", "wall_seconds": process_rows[0].get("wall_seconds")
               if isinstance(process_rows[0], dict) else None} or \
           process_rows[0].get("pid") != owner["pid"] or process_rows[0].get("pgid") != owner["pgid"] or \
           process_rows[0].get("status") != "completed" or process_rows[0].get("process_group_cleanup") != "confirmed":
            raise RecoveryError("reboot-controller-owner-receipt-join")
        references = {
            private_route_relative_path(PRIVATE_REBOOT_RESULT): PRIVATE_REBOOT_RESULT_SHA256,
            private_route_relative_path(PRIVATE_REBOOT_BATCHES): PRIVATE_REBOOT_BATCHES_SHA256,
            private_route_relative_path(PRIVATE_REBOOT_DISPOSITION): PRIVATE_REBOOT_DISPOSITION_SHA256,
            batch["request_path"]: PRIVATE_REBOOT_REQUEST_SHA256,
            batch["controller_receipt_path"]: PRIVATE_REBOOT_CONTROLLER_SHA256,
            batch["controller_process_receipt_path"]: PRIVATE_REBOOT_PROCESS_SHA256,
            f"build/phase9-private-retroarch/batches/{PRIVATE_REBOOT_BATCH_ID}/controller-owner-1.json": digest(owner_raw),
            f"build/phase9-private-retroarch/batches/{PRIVATE_REBOOT_BATCH_ID}/claims/claim-1.json": digest(claim_raw),
        }
        if lease_present:
            references["build/phase9-private-retroarch/route-reservation.json"] = PRIVATE_REBOOT_LEASE_SHA256
        if ledger_event is None:
            ledger_relative = route.ledger_path.relative_to(ROOT).as_posix()
            references[ledger_relative] = digest(read_source(route.ledger_path, limit=4 * 1024 * 1024))
        wrapper = result.get("wrapper_pre_popen_failure")
        if not isinstance(wrapper, dict):
            raise RecoveryError("reboot-wrapper-transcript-missing")
        references[wrapper["path"]] = wrapper["sha256"]
        for gate in result.get("pre_reservation_gates", []):
            for path_key, sha_key in (("metadata_path", "metadata_sha256"),
                                      ("stdout_path", "stdout_sha256"), ("stderr_path", "stderr_sha256")):
                references[gate[path_key]] = gate[sha_key]
        references[batch["execute_metadata_path"]] = batch["execute_metadata_sha256"]
        references[batch["execute_stderr_path"]] = batch["execute_stderr_sha256"]
        execution_metadata_raw = _read_rooted_source(ROOT, batch["execute_metadata_path"], limit=64 * 1024,
            deadline=deadline)
        execution_metadata = json.loads(execution_metadata_raw, object_pairs_hook=_unique)
        references[str(Path(batch["execute_metadata_path"]).with_suffix(".stdout"))] = \
            execution_metadata.get("stdout_sha256")
        roster = []
        for rel, expected in sorted(references.items()):
            if not isinstance(rel, str) or not re.fullmatch(r"[a-f0-9]{64}", expected or ""):
                raise RecoveryError("reboot-historical-artifact-roster-invalid")
            raw, info = _read_rooted_source(ROOT, rel, limit=4 * 1024 * 1024,
                deadline=deadline, with_stat=True)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise RecoveryError("reboot-artifact-not-owned-file")
            if digest(raw) != expected:
                raise RecoveryError("reboot-historical-artifact-digest-mismatch")
            birth_ns = int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)
            execution_ns = 0
            if rel.endswith(".json") and isinstance(raw, bytes) and b'"started_utc"' in raw:
                metadata = json.loads(raw, object_pairs_hook=_unique)
                try:
                    started = _datetime.datetime.fromisoformat(metadata["started_utc"].replace("Z", "+00:00"))
                    finished = _datetime.datetime.fromisoformat(metadata["finished_utc"].replace("Z", "+00:00"))
                except (KeyError, TypeError, ValueError) as exc:
                    raise RecoveryError("reboot-execution-time-metadata-invalid") from exc
                if started.tzinfo is None or finished.tzinfo is None or finished < started:
                    raise RecoveryError("reboot-execution-time-metadata-invalid")
                execution_ns = int(finished.timestamp() * 1_000_000_000)
                if info.st_mtime_ns < execution_ns:
                    raise RecoveryError("reboot-execution-time-after-artifact-mtime")
            roster.append({"path": rel, "sha256": expected, "mtime_ns": info.st_mtime_ns,
                "birthtime_ns": birth_ns, "execution_finished_ns": execution_ns,
                "latest_possible_ns": max(info.st_mtime_ns, birth_ns, execution_ns)})
    if any(item["latest_possible_ns"] >= boot_earliest for item in roster):
        raise RecoveryError("reboot-not-later-than-every-artifact")
    inputs = {"schema": "genewhip-phase9-reboot-reconciliation-inputs.v1", "status": "verified",
        "batch_id": PRIVATE_REBOOT_BATCH_ID, "boot_evidence_sha256": digest(boot_raw),
        "boot_earliest_ns": boot_earliest, "boot_latest_ns": boot_latest, "artifact_count": len(roster),
        "artifact_roster_sha256": digest(json.dumps(roster, sort_keys=True, separators=(",", ":")).encode()),
        "artifact_roster": roster,
        "ledger_prefix_event_count": len(ledger_events) - 1,
        "ledger_prefix_sha256": digest(json.dumps(ledger_events[:-1], sort_keys=True,
            separators=(",", ":")).encode()),
        "prepared_event_sha256": digest(json.dumps(ledger_events[-1], sort_keys=True,
            separators=(",", ":")).encode()),
        "terminal_resolution": "terminated-by-host-reboot", "app_child_identity": "unknown",
        "app_child_activity": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "lease_present": lease_present}
    if ledger_event is not None:
        pending_record = checked_json(PRIVATE_REBOOT_RECONCILIATION)
        pending_evidence = pending_record.get("evidence") if isinstance(pending_record, dict) else None
        if pending_record.get("schema") != "genewhip-phase9-reboot-reconciliation.v1" or \
           pending_record.get("batch_id") != PRIVATE_REBOOT_BATCH_ID or \
           pending_record.get("status") not in {"release-pending", "reconciled-released"} or \
           not isinstance(pending_evidence, dict) or \
           not _private_reboot_inputs_match_pending(inputs, pending_evidence) or \
           _private_reboot_reconciliation_event(pending_evidence) != ledger_event:
            raise RecoveryError("reboot-ledger-reconciliation-event-drift")
    return inputs


def capture_private_reboot_evidence(output_path: Path, *, capture_deadline: float | None = None,
        reconciliation_profile: ReconciliationProfile | None = None) -> dict:
    """Save only the permitted boot observations; discard all but last's first record."""
    output = private_route_cli_path(output_path)
    allowed_outputs = {ROOT / "build/phase9-private-09-46/boot-evidence.json",
        PRIVATE_PLAN49_BOOT_EVIDENCE, PRIVATE_PLAN50_BOOT_EVIDENCE, PLAN52_RECONCILIATION_PROFILE.boot_evidence}
    if reconciliation_profile is None and output == PRIVATE_PLAN50_BOOT_EVIDENCE:
        reconciliation_profile = PLAN50_RECONCILIATION_PROFILE
    if reconciliation_profile is not None and output != reconciliation_profile.boot_evidence:
        raise RecoveryError("reconciliation-capture-profile-path-mismatch")
    if reconciliation_profile is not None:
        allowed_outputs.add(reconciliation_profile.boot_evidence)
    if output not in allowed_outputs or os.path.lexists(output):
        raise RecoveryError("reboot-evidence-output-invalid-or-exists")
    if output == PRIVATE_PLAN49_BOOT_EVIDENCE:
        verify_plan49_reconciliation_review(PRIVATE_PLAN49_RECONCILIATION_REVIEW)
    if reconciliation_profile is not None:
        verify_plan50_reconciliation_readiness(reconciliation_profile.readiness, allow_captured=True,
            profile=reconciliation_profile)
        claim_path = reconciliation_profile.review_dir / "capture-claim.json"
        if not os.path.lexists(claim_path):
            raise RecoveryError("reconciliation-capture-claim-required")
        try:
            claim = json.loads(read_source(claim_path, limit=32 * 1024), object_pairs_hook=_unique)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise RecoveryError("reconciliation-capture-claim-invalid") from exc
        readiness = verify_plan50_reconciliation_readiness(reconciliation_profile.readiness,
            allow_captured=True, profile=reconciliation_profile)
        eligibility = verify_plan52_reconciliation_eligibility(stage="capture", allow_outputs=(
            reconciliation_profile.review, reconciliation_profile.readiness, reconciliation_profile.review_dir,
            reconciliation_profile.review_dir / "contract-transcript.txt",
            reconciliation_profile.review_dir / "code-review.md", reconciliation_profile.review_dir / "security-review.md",
            reconciliation_profile.review_dir / "coverage-review.md", reconciliation_profile.review_dir / "capture-error.json",
            claim_path), profile=reconciliation_profile,
                route=reconciliation_profile.route,
                claimed_capture=reconciliation_profile.profile == "09-55") if reconciliation_profile.profile in {"09-52", "09-55"} else \
            verify_plan50_reconciliation_eligibility(allow_outputs=(reconciliation_profile.review,
                reconciliation_profile.readiness, reconciliation_profile.review_dir, claim_path))
        if claim != {"schema": f"{reconciliation_profile.schema_prefix}-capture-claim.v1", "profile": reconciliation_profile.profile,
                "readiness_sha256": readiness["readiness_sha256"], "review_sha256": readiness["review_sha256"],
                "eligibility_sha256": eligibility["eligibility_sha256"],
                "output_path": output.relative_to(ROOT).as_posix(),
                "state": "consumed-before-first-command", "acceptance_eligible": False,
                "native_hold": "preserved"}:
            raise RecoveryError("reconciliation-capture-claim-invalid")
    directory = output.parent
    if reconciliation_profile is not None:
        # The claim gate already opened the directory chain; every subsequent
        # capture write reopens it without following any component.
        pass
    elif os.path.lexists(directory):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("reboot-evidence-directory-unsafe")
    else:
        directory.mkdir(mode=0o700, parents=True)
    capture_id = uuid.uuid4().hex
    commands = {}
    capture_deadline = (capture_deadline if capture_deadline is not None else time.monotonic() + 35) \
        if reconciliation_profile is not None else None
    definitions = _plan50_boot_argv_by_name(reconciliation_profile)
    for name, argv in definitions.items():
        started = _datetime.datetime.now().astimezone()
        if capture_deadline is not None:
            remaining = capture_deadline - time.monotonic()
            if remaining <= 0:
                raise RecoveryError("plan50-capture-deadline")
            stdout, stderr, returncode = _run_plan50_boot_command(argv, min(10.0, remaining),
                profile=reconciliation_profile)
        else:
            try:
                completed = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=10, check=False)
                stdout = completed.stdout
                stderr = completed.stderr
                returncode = completed.returncode
            except subprocess.TimeoutExpired as exc:
                stdout = exc.stdout if isinstance(exc.stdout, bytes) else b""
                stderr = exc.stderr if isinstance(exc.stderr, bytes) else b""
                returncode = 124
        finished = _datetime.datetime.now().astimezone()
        if name == "last_reboot":
            stdout = stdout.splitlines(keepends=True)[:1]
            stdout = stdout[0] if stdout else b""
        stdout_name, stderr_name = f"{name}.stdout", f"{name}.stderr"
        if reconciliation_profile is not None:
            _write_plan50_capture_file(directory / stdout_name, stdout, deadline=capture_deadline,
                profile=reconciliation_profile)
            _write_plan50_capture_file(directory / stderr_name, stderr, deadline=capture_deadline,
                profile=reconciliation_profile)
        else:
            write_bytes_exclusive(directory / stdout_name, stdout)
            write_bytes_exclusive(directory / stderr_name, stderr)
        commands[name] = {"argv": argv, "returncode": returncode, "capture_id": capture_id,
            "started_at": started.isoformat(timespec="seconds"), "finished_at": finished.isoformat(timespec="seconds"),
            "stdout_path": (directory / stdout_name).relative_to(ROOT).as_posix(),
            "stdout_sha256": digest(stdout), "stderr_path": (directory / stderr_name).relative_to(ROOT).as_posix(),
            "stderr_sha256": digest(stderr)}
    date_bytes = _read_rooted_source(ROOT, (directory / "date.stdout").relative_to(ROOT).as_posix(),
        limit=64 * 1024, deadline=capture_deadline) if reconciliation_profile is not None else \
        (directory / "date.stdout").read_bytes()
    try:
        capture_time = _datetime.datetime.strptime(date_bytes.decode("ascii").strip(), "%Y-%m-%dT%H:%M:%S%z")
    except (UnicodeError, ValueError) as exc:
        raise RecoveryError("reboot-date-output-unparseable") from exc
    schema = f"{reconciliation_profile.schema_prefix}-boot-evidence.v1" if reconciliation_profile is not None else \
        "genewhip-phase9-boot-evidence.v1"
    record = {"schema": schema, "capture_id": capture_id,
        "capture_time": capture_time.isoformat(timespec="seconds"), "commands": commands}
    record_raw = json.dumps(record, sort_keys=True, indent=2).encode() + b"\n"
    if reconciliation_profile is not None:
        if time.monotonic() >= capture_deadline:
            raise RecoveryError("plan50-capture-deadline")
        _write_plan50_capture_file(output, record_raw, deadline=capture_deadline,
            profile=reconciliation_profile)
    else:
        write_bytes_exclusive(output, record_raw)
    return {"schema": record["schema"], "status": "captured", "capture_id": capture_id,
        "path": output.relative_to(ROOT).as_posix(), "record_sha256": digest(read_source(output))}


def capture_plan50_reboot_evidence(output_path: Path,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    output = private_route_cli_path(output_path)
    if output != profile.boot_evidence:
        raise RecoveryError("reconciliation-capture-output-invalid")
    claim_path = profile.review_dir / "capture-claim.json"
    readiness = verify_plan50_reconciliation_readiness(profile.readiness,
        allow_captured=os.path.lexists(claim_path), profile=profile)
    eligibility = verify_plan52_reconciliation_eligibility(stage="capture", allow_outputs=(
        profile.review, profile.readiness, profile.review_dir, profile.review_dir / "contract-transcript.txt",
        profile.review_dir / "code-review.md", profile.review_dir / "security-review.md",
        profile.review_dir / "coverage-review.md", profile.review_dir / "capture-error.json"), profile=profile,
        route=profile.route) if profile.profile in {"09-52", "09-55"} else \
        verify_plan50_reconciliation_eligibility(allow_outputs=(profile.review, profile.readiness, profile.review_dir))
    if os.path.lexists(claim_path) or os.path.lexists(output):
        raise RecoveryError("plan50-capture-already-consumed")
    claim = {"schema": f"{profile.schema_prefix}-capture-claim.v1", "profile": profile.profile,
        "readiness_sha256": readiness["readiness_sha256"], "review_sha256": readiness["review_sha256"],
        "eligibility_sha256": eligibility["eligibility_sha256"], "output_path": output.relative_to(ROOT).as_posix(),
        "state": "consumed-before-first-command", "acceptance_eligible": False, "native_hold": "preserved"}
    capture_deadline = time.monotonic() + 35
    _write_plan50_capture_file(claim_path, json.dumps(claim, sort_keys=True, indent=2).encode() + b"\n",
        deadline=capture_deadline, profile=profile)
    try:
        result = capture_private_reboot_evidence(output, capture_deadline=capture_deadline,
            reconciliation_profile=profile)
    except Exception as exc:
        failure = {"schema": f"{profile.schema_prefix}-capture-failure.v1", "profile": profile.profile,
            "claim_sha256": digest(read_source(claim_path)), "error": str(exc)[:160],
            "acceptance_eligible": False, "native_hold": "preserved"}
        # Keep partial-capture diagnostics separate from the canonical
        # failure-observation receipt, which the chronology gate may still
        # need to create as an authenticated held disposition.
        try:
            _write_plan50_capture_file(profile.review_dir / "capture-error.json",
                json.dumps(failure, sort_keys=True, indent=2).encode() + b"\n", deadline=capture_deadline,
                profile=profile)
        except RecoveryError:
            # The one-shot claim and any earlier raw streams remain; do not
            # extend the capture budget merely to add a secondary diagnostic.
            pass
        raise
    return result


def _plan49_boot_inputs(boot_evidence_path: Path, anchors: dict, review: dict, *, deadline: float) -> dict:
    if private_route_cli_path(boot_evidence_path) != PRIVATE_PLAN49_BOOT_EVIDENCE:
        raise RecoveryError("join-path")
    relative = PRIVATE_PLAN49_BOOT_EVIDENCE.relative_to(ROOT).as_posix()
    try:
        boot_raw, boot_info = _read_rooted_source(ROOT, relative, limit=256 * 1024,
            deadline=deadline, with_stat=True)
    except FileNotFoundError as exc:
        raise RecoveryError("boot-absent") from exc
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise RecoveryError("boot-malformed") from exc
    if not stat.S_ISREG(boot_info.st_mode) or boot_info.st_uid != os.getuid() or \
       stat.S_IMODE(boot_info.st_mode) != 0o600 or boot_info.st_nlink != 1:
        raise RecoveryError("boot-malformed")
    try:
        boot = json.loads(boot_raw, object_pairs_hook=_unique)
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise RecoveryError("boot-malformed") from exc
    if not isinstance(boot, dict) or boot.get("schema") != "genewhip-phase9-boot-evidence.v1":
        raise RecoveryError("boot-malformed")
    try:
        capture = _datetime.datetime.fromisoformat(boot["capture_time"])
        if capture.tzinfo is None or capture.utcoffset() is None:
            raise ValueError("timezone")
        observed_now = _datetime.datetime.now().astimezone()
        if observed_now.utcoffset() != capture.utcoffset() or not -5 <= (observed_now-capture).total_seconds() <= 600:
            raise RecoveryError("boot-contradictory")
    except RecoveryError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise RecoveryError("boot-malformed") from exc
    commands = boot.get("commands")
    # Plan49 predates the explicit profile object; keep its recorded legacy
    # argv contract stable while Plan50/52 use their profile-aware reader.
    argv_by_name = {"who": ["who", "-b"], "last_reboot": ["last", "reboot"],
        "date": ["date", "+%Y-%m-%dT%H:%M:%S%z"]}
    if not isinstance(commands, dict) or set(commands) != set(argv_by_name):
        raise RecoveryError("boot-malformed")
    streams = {}
    command_roster = []
    for name, argv in argv_by_name.items():
        command = commands[name]
        if not isinstance(command, dict) or command.get("argv") != argv or \
           type(command.get("returncode")) is not int or command["returncode"] != 0 or \
           command.get("capture_id") != boot.get("capture_id"):
            raise RecoveryError("boot-malformed")
        try:
            started = _datetime.datetime.fromisoformat(command["started_at"])
            finished = _datetime.datetime.fromisoformat(command["finished_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RecoveryError("boot-malformed") from exc
        if started.tzinfo is None or finished.tzinfo is None or \
           started.utcoffset() != capture.utcoffset() or finished.utcoffset() != capture.utcoffset() or \
           not 0 <= (finished-started).total_seconds() <= 10:
            raise RecoveryError("boot-contradictory")
        row = {"name": name, "argv": argv, "returncode": command["returncode"],
            "started_at": command["started_at"], "finished_at": command["finished_at"]}
        for stream in ("stdout", "stderr"):
            path, expected = command.get(stream + "_path"), command.get(stream + "_sha256")
            expected_path = f"build/phase9-private-09-49/{name}.{stream}"
            if path != expected_path or not re.fullmatch(r"[a-f0-9]{64}", str(expected)):
                raise RecoveryError("boot-malformed")
            try:
                raw, info = _read_rooted_source(ROOT, path, limit=64 * 1024, deadline=deadline, with_stat=True)
            except (OSError, ValueError) as exc:
                raise RecoveryError("boot-malformed") from exc
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
               stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or digest(raw) != expected:
                raise RecoveryError("boot-malformed")
            streams[(name, stream)] = raw
            row[stream] = {"path": path, "sha256": expected, "mtime_ns": info.st_mtime_ns,
                "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)}
        if streams[(name, "stderr")]:
            raise RecoveryError("boot-malformed")
        command_roster.append(row)
    try:
        date_text = streams[("date", "stdout")].decode("ascii", errors="strict").strip()
    except UnicodeError as exc:
        raise RecoveryError("boot-malformed") from exc
    if date_text != capture.strftime("%Y-%m-%dT%H:%M:%S%z"):
        raise RecoveryError("boot-contradictory")
    try:
        who_boot = _parse_private_boot_minute(streams[("who", "stdout")], capture)
        last_lines = streams[("last_reboot", "stdout")].splitlines()
        if len(last_lines) != 1:
            raise RecoveryError("boot-malformed")
        last_boot = _parse_private_boot_minute(last_lines[0], capture)
    except RecoveryError as exc:
        reason = "boot-disagreeing" if "disagree" in str(exc) else "boot-malformed"
        raise RecoveryError(reason) from exc
    if (who_boot.year, who_boot.month, who_boot.day, who_boot.hour, who_boot.minute, who_boot.utcoffset()) != \
       (last_boot.year, last_boot.month, last_boot.day, last_boot.hour, last_boot.minute, last_boot.utcoffset()):
        raise RecoveryError("boot-disagreeing")
    boot_earliest = int(who_boot.timestamp() * 1_000_000_000)
    boot_latest = boot_earliest + 60 * 1_000_000_000 - 1
    if int(capture.timestamp() * 1_000_000_000) < boot_latest:
        raise RecoveryError("boot-contradictory")
    latest_original = max(item["latest_possible_ns"] for item in anchors["execution_roster"])
    if boot_earliest <= latest_original:
        raise RecoveryError("boot-too-early")
    evidence = {"boot_sha256": digest(boot_raw), "capture_id": boot["capture_id"],
        "capture_time": boot["capture_time"], "boot_earliest_ns": boot_earliest,
        "boot_latest_ns": boot_latest, "latest_original_execution_ns": latest_original,
        "boot_file": {"path": relative, "sha256": digest(boot_raw), "mtime_ns": boot_info.st_mtime_ns,
            "birthtime_ns": int(getattr(boot_info, "st_birthtime", boot_info.st_mtime) * 1_000_000_000)},
        "commands": command_roster, "review_sha256": review["review_sha256"],
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "source_archive_sha256": review["archive_sha256"], "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"],
        "execution_roster": anchors["execution_roster"], "immutable_original_digests": anchors["original_digests"],
        "ledger_prefix_sha256": anchors["ledger_prefix_sha256"], "ledger_prefix_event_count": len(anchors["ledger"]["events"])-1,
        "prepared_event_sha256": digest(json.dumps(anchors["prepared_event"], sort_keys=True,
            separators=(",", ":")).encode()), "lease_present": True,
        "terminal_resolution": "terminated-by-host-reboot", "original_normal_exit": "unknown",
        "original_reap": "unknown", "acceptance_eligible": False, "native_hold": "preserved"}
    return evidence


def verify_plan49_reconciliation_inputs(batch_root: Path, route: PrivateRouteContext, *,
        boot_evidence_path: Path, reconciliation_review_path: Path, allow_released: bool = False,
        expected_evidence: dict | None = None) -> dict:
    if private_route_cli_path(reconciliation_review_path) != PRIVATE_PLAN49_RECONCILIATION_REVIEW:
        raise RecoveryError("plan49-review-path-invalid")
    deadline = time.monotonic() + 60
    review = verify_plan49_reconciliation_review(reconciliation_review_path)
    try:
        anchors = _plan49_historical_anchors(route, batch_root, deadline=deadline,
            allow_released=allow_released, expected_evidence=expected_evidence)
    except FileNotFoundError as exc:
        raise RecoveryError("join-digest") from exc
    except PermissionError as exc:
        raise RecoveryError("join-owner") from exc
    except json.JSONDecodeError as exc:
        raise RecoveryError("join-digest") from exc
    boot = _plan49_boot_inputs(boot_evidence_path, anchors, review, deadline=deadline)
    return {"schema": "genewhip-phase9-plan49-reconciliation-inputs.v1", "status": "verified",
        "batch_id": PRIVATE_PLAN49_BATCH_ID, "outcome": "no-go", "lease_present": anchors["lease_present"],
        "reservation_sha256": PRIVATE_PLAN49_LEASE_SHA256,
        "request_sha256": PRIVATE_PLAN49_REQUEST_SHA256, "claim_sha256": PRIVATE_PLAN49_CLAIM_SHA256,
        "result_sha256": PRIVATE_PLAN49_RESULT_SHA256, "batches_sha256": PRIVATE_PLAN49_BATCHES_SHA256,
        "source_archive_sha256": boot["source_archive_sha256"], "review_sha256": boot["review_sha256"],
        "boot_sha256": boot["boot_sha256"], "source_commit": boot["source_commit"],
        "source_map_sha256": boot["source_map_sha256"], "test_transcript_sha256": boot["test_transcript_sha256"],
        "role_report_sha256": boot["role_report_sha256"], "boot": boot,
        "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "ledger_prefix_event_count": len(anchors["ledger"]["events"]) - 1,
        "prepared_event": anchors["prepared_event"],
        "execution_roster_sha256": digest(json.dumps(anchors["execution_roster"], sort_keys=True,
            separators=(",", ":")).encode()), "execution_roster": anchors["execution_roster"],
        "terminal_resolution": "terminated-by-host-reboot", "original_normal_exit": "unknown",
        "original_reap": "unknown", "original_app_child_identity": "unknown",
        "original_app_child_activity": "unknown", "acceptance_eligible": False, "native_hold": "preserved"}


def _plan49_reconciliation_event(evidence: dict) -> dict:
    return {"event": "plan49-reboot-reconciled", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "status": "completed", "result_sha256": PRIVATE_PLAN49_RESULT_SHA256,
        "source_sha256": evidence["source_map_sha256"], "review_sha256": evidence["review_sha256"],
        "boot_sha256": evidence["boot_sha256"], "ledger_prefix_sha256": evidence["ledger_prefix_sha256"],
        "terminal_resolution": "terminated-by-host-reboot", "acceptance_eligible": False}


def _plan49_reconciliation_value(evidence: dict, status: str) -> dict:
    event = _plan49_reconciliation_event(evidence)
    return {"schema": "genewhip-phase9-plan49-reconciliation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "status": status, "outcome": "no-go", "lease_disposition":
            "exact-owned-lease-release-pending" if status == "release-pending" else "verified-released",
        "terminal_resolution": "terminated-by-host-reboot", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence,
        "reconciliation_event_sha256": digest(json.dumps(event, sort_keys=True, separators=(",", ":")).encode())}


def _plan49_observed_boot_identity(deadline: float) -> dict:
    path = PRIVATE_PLAN49_BOOT_EVIDENCE
    relative = path.relative_to(ROOT).as_posix()
    if not os.path.lexists(path):
        return {"kind": "absent", "path": relative}
    try:
        raw, info = _read_rooted_source(ROOT, relative, limit=256 * 1024, deadline=deadline, with_stat=True)
        return {"kind": "file", "path": relative, "sha256": digest(raw), "size": len(raw),
            "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "nlink": info.st_nlink,
            "mtime_ns": info.st_mtime_ns,
            "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)}
    except (OSError, ValueError):
        info = path.lstat()
        return {"kind": "unreadable", "path": relative, "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "nlink": info.st_nlink, "mtime_ns": info.st_mtime_ns,
            "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)}


def _plan49_join_reason(error: RecoveryError) -> str | None:
    message = str(error)
    if any(item in message for item in ("path", "root", "outside-project", "batch-root")):
        return "join-path"
    if any(item in message for item in ("ledger", "prepared-event")):
        return "join-ledger"
    if any(item in message for item in ("digest", "drift", "historical-record", "source-archive")):
        return "join-digest"
    if any(item in message for item in ("owner", "unsafe", "not-owned-file", "permission")):
        return "join-owner"
    if "token" in message:
        return "join-token"
    if "request" in message:
        return "join-request"
    if "claim" in message:
        return "join-claim"
    if any(item in message for item in ("dispatch", "window", "capture-identity", "command-roster")):
        return "join-window"
    if any(item in message for item in ("time", "timestamp", "observation-time")):
        return "join-time"
    if any(item in message for item in ("timeout", "child", "terminal-artifact", "session", "controller")):
        return "join-child"
    return None


def _plan49_observed_path(path: Path, deadline: float) -> dict:
    relative = path.relative_to(ROOT).as_posix()
    if not os.path.lexists(path):
        return {"path": relative, "kind": "absent"}
    try:
        raw, info = _read_rooted_source(ROOT, relative, limit=4 * 1024 * 1024,
            deadline=deadline, with_stat=True)
    except (OSError, ValueError):
        info = path.lstat()
        return {"path": relative, "kind": "unreadable", "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "nlink": info.st_nlink, "mtime_ns": info.st_mtime_ns}
    return {"path": relative, "kind": "file", "sha256": digest(raw), "size": len(raw),
        "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "nlink": info.st_nlink,
        "mtime_ns": info.st_mtime_ns, "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime)*1e9)}


def _plan49_write_boot_held_unresolved(route: PrivateRouteContext, batch_root: Path,
        reconciliation_review_path: Path, reason: str, output_path: Path) -> dict:
    if reason not in {"boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early"}:
        raise RecoveryError("plan49-held-reason-not-supported")
    review = verify_plan49_reconciliation_review(reconciliation_review_path)
    deadline = time.monotonic() + 60
    anchors = _plan49_historical_anchors(route, batch_root, deadline=deadline)
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    lease_raw = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(), limit=4096, deadline=deadline)
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4 * 1024 * 1024, deadline=deadline)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256:
        raise RecoveryError("plan49-held-original-lease-or-ledger-not-authenticated")
    if os.path.lexists(PRIVATE_PLAN49_RECONCILIATION) or os.path.lexists(PRIVATE_PLAN49_FAILURE_RECEIPT):
        raise RecoveryError("plan49-held-output-already-exists")
    observed = _plan49_observed_boot_identity(deadline)
    receipt = {"schema": "genewhip-phase9-plan49-failure-observation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "profile": "exact-09-48-reboot-reconciliation", "reason": reason,
        "expected_boot_path": PRIVATE_PLAN49_BOOT_EVIDENCE.relative_to(ROOT).as_posix(),
        "observed_boot": observed, "original_digests": anchors["original_digests"],
        "original_digests_before": anchors["original_digests"],
        "original_digests_after": anchors["original_digests"],
        "lease_before_sha256": digest(lease_raw), "lease_after_sha256": digest(lease_raw),
        "ledger_before_sha256": digest(ledger_raw), "ledger_after_sha256": digest(ledger_raw),
        "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "ledger_prefix_event_count": len(anchors["ledger"]["events"])-1,
        "ledger_events_before_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "ledger_events_after_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "source_archive_sha256": review["archive_sha256"], "review_sha256": review["review_sha256"],
        "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"], "pending": False,
        "reconciliation_event_present": False}
    failure_path = PRIVATE_PLAN49_FAILURE_RECEIPT
    if failure_path.parent.exists():
        info = failure_path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("plan49-private-receipt-directory-unsafe")
    else:
        failure_path.parent.mkdir(parents=True, mode=0o700)
        failure_path.parent.chmod(0o700)
    _write_private_exclusive(failure_path, receipt)
    receipt_sha = digest(read_source(failure_path))
    evidence = {"schema": "genewhip-phase9-plan49-held-evidence.v1", "failure_receipt_sha256": receipt_sha,
        "reason": reason, "review_sha256": review["review_sha256"],
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "source_archive_sha256": review["archive_sha256"], "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"], "original_digests": anchors["original_digests"],
        "original_digests_before": anchors["original_digests"],
        "original_digests_after": anchors["original_digests"],
        "lease_sha256": digest(lease_raw), "ledger_sha256": digest(ledger_raw),
        "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "ledger_prefix_event_count": len(anchors["ledger"]["events"])-1,
        "ledger_events_before_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "ledger_events_after_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "observed_boot": observed, "lease_present": True, "acceptance_eligible": False,
        "native_hold": "preserved", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown"}
    record = {"schema": "genewhip-phase9-plan49-reconciliation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "status": "held-unresolved", "blocker": reason, "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    write_exclusive(output_path, record)
    return record


def _plan49_review_attempt_facts(review_failure: str, *, deadline: float) -> dict:
    if not review_failure.startswith("plan49-review-"):
        raise RecoveryError("plan49-review-failure-not-finite")
    commit = _source_commit(ROOT, deadline=deadline)
    inventory, _ = _source_inventory(ROOT, SOURCES, commit, deadline=deadline)
    source_rows = [{"path": row["path"], "sha256": row["sha256"]} for row in inventory]
    source_map_sha = digest(json.dumps(source_rows, sort_keys=True, separators=(",", ":")).encode())
    source_set = _source_set_sha256(inventory)
    archive_rel = f"build/phase9-source-archive/{source_set}/manifest.json"
    archive_raw, archive_info = _read_rooted_source(ROOT, archive_rel, limit=256 * 1024,
        deadline=deadline, with_stat=True)
    if not stat.S_ISREG(archive_info.st_mode) or archive_info.st_uid != os.getuid() or \
       stat.S_IMODE(archive_info.st_mode) != 0o600 or archive_info.st_nlink != 1:
        raise RecoveryError("plan49-review-attempt-archive-unsafe")
    archive = verify_private_source_archive(ROOT / archive_rel, deadline=deadline)
    if archive.get("source_commit") != commit or archive.get("files") != inventory:
        raise RecoveryError("plan49-review-attempt-archive-stale")
    def observation(path: Path, limit: int) -> dict:
        relative = path.relative_to(ROOT).as_posix()
        try:
            raw, info = _read_rooted_source(ROOT, relative, limit=limit, deadline=deadline, with_stat=True)
        except FileNotFoundError:
            return {"path": relative, "kind": "absent"}
        except (OSError, ValueError):
            return {"path": relative, "kind": "unreadable"}
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            return {"path": relative, "kind": "unsafe", "mode": stat.S_IMODE(info.st_mode),
                "uid": info.st_uid, "nlink": info.st_nlink}
        value = {"path": relative, "kind": "file", "sha256": digest(raw), "size": len(raw),
            "mode": stat.S_IMODE(info.st_mode), "mtime_ns": info.st_mtime_ns,
            "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)}
        return value
    expected_review = observation(PRIVATE_PLAN49_RECONCILIATION_REVIEW, 256 * 1024)
    test_path = ROOT / "build/phase9-private-09-49/reviews/contract-transcript.txt"
    test = observation(test_path, 512 * 1024)
    if test["kind"] == "file":
        test_raw = _read_rooted_source(ROOT, test["path"], limit=512 * 1024, deadline=deadline)
        text = test_raw.decode("utf-8", errors="replace")
        test["status"] = "PASS" if test.get("mode") == 0o600 and test.get("nlink") == 1 and \
            re.search(rf"Ran {len(PRIVATE_PLAN49_CONTRACT_ROSTER)} tests? in ", text) and \
            text.rstrip().endswith("OK") and "skipped" not in text.lower() and \
            all(name in text for name in PRIVATE_PLAN49_CONTRACT_ROSTER) else "FAIL"
    else:
        test["status"] = "MISSING" if test["kind"] == "absent" else "UNREADABLE"
    roles = {}
    for role, path in PRIVATE_PLAN49_REVIEW_REPORTS.items():
        item = observation(path, 256 * 1024)
        if item["kind"] == "file":
            raw = _read_rooted_source(ROOT, item["path"], limit=256 * 1024, deadline=deadline)
            try:
                if item.get("mode") != 0o600 or item.get("nlink") != 1:
                    raise RecoveryError("report-not-private")
                text = raw.decode("utf-8")
                verdict = authoritative_review_verdict(text)
                if role == "security":
                    verdict = "SECURED" if verdict == "PASS" and "ASVS L1" in text and \
                        re.search(r"(?m)^security_verdict: SECURED$", text) else "REJECTED"
            except (UnicodeError, RecoveryError):
                verdict = "REJECTED"
            item["verdict"] = verdict
        else:
            item["verdict"] = item["kind"].upper()
        roles[role] = item
    return {"schema": "genewhip-phase9-plan49-review-attempt.v1",
        "expected_review_path": PRIVATE_PLAN49_RECONCILIATION_REVIEW.relative_to(ROOT).as_posix(),
        "review_failure": review_failure, "observed_review": expected_review,
        "source_commit": commit, "source_map": source_rows, "source_map_sha256": source_map_sha,
        "source_archive": {"path": archive_rel, "sha256": digest(archive_raw)},
        "tests": test, "roles": roles}


def _plan49_write_review_blocked(route: PrivateRouteContext, batch_root: Path,
        reconciliation_review_path: Path, review_failure: str, output_path: Path) -> dict:
    if private_route_cli_path(reconciliation_review_path) != PRIVATE_PLAN49_RECONCILIATION_REVIEW:
        raise RecoveryError("join-path")
    deadline = time.monotonic() + 60
    anchors = _plan49_historical_anchors(route, batch_root, deadline=deadline)
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    lease_raw = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(), limit=4096, deadline=deadline)
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4 * 1024 * 1024, deadline=deadline)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256:
        raise RecoveryError("plan49-review-blocked-originals-not-authenticated")
    if os.path.lexists(PRIVATE_PLAN49_BOOT_EVIDENCE):
        raise RecoveryError("plan49-review-blocked-boot-capture-forbidden")
    attempt = _plan49_review_attempt_facts(review_failure, deadline=deadline)
    if os.path.lexists(PRIVATE_PLAN49_RECONCILIATION) or os.path.lexists(PRIVATE_PLAN49_REVIEW_ATTEMPT):
        raise RecoveryError("plan49-review-blocked-output-exists")
    path = PRIVATE_PLAN49_REVIEW_ATTEMPT
    if path.parent.exists():
        info = path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("plan49-private-receipt-directory-unsafe")
    else:
        path.parent.mkdir(parents=True, mode=0o700); path.parent.chmod(0o700)
    _write_private_exclusive(path, attempt)
    evidence = {"schema": "genewhip-phase9-plan49-held-evidence.v1", "reason": "review-blocked",
        "review_attempt_sha256": digest(read_source(path)), "review_sha256": None,
        "review_failure": review_failure, "source_commit": attempt["source_commit"],
        "source_map_sha256": attempt["source_map_sha256"],
        "source_archive_sha256": attempt["source_archive"]["sha256"],
        "test_transcript_sha256": attempt["tests"].get("sha256"),
        "role_report_sha256": {role: facts.get("sha256") for role, facts in attempt["roles"].items()},
        "original_digests": anchors["original_digests"],
        "original_digests_before": anchors["original_digests"],
        "original_digests_after": anchors["original_digests"], "lease_sha256": digest(lease_raw),
        "ledger_sha256": digest(ledger_raw), "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "ledger_prefix_event_count": len(anchors["ledger"]["events"])-1,
        "ledger_events_before_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "ledger_events_after_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "observed_review": attempt["observed_review"], "lease_present": True,
        "acceptance_eligible": False, "native_hold": "preserved", "normal_exit": "unknown",
        "original_reap": "unknown", "original_app_child_identity": "unknown",
        "original_app_child_activity": "unknown"}
    record = {"schema": "genewhip-phase9-plan49-reconciliation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "status": "held-unresolved", "blocker": "review-blocked", "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    write_exclusive(output_path, record)
    return record


def _plan49_write_join_held_unresolved(route: PrivateRouteContext, batch_root: Path,
        boot_evidence_path: Path, reconciliation_review_path: Path, reason: str, output_path: Path) -> dict:
    canonical_root = PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID
    if reason not in PRIVATE_PLAN49_BLOCKERS - {"boot-absent", "boot-malformed", "boot-disagreeing",
            "boot-contradictory", "boot-too-early", "review-blocked"} or \
       (batch_root != canonical_root and reason != "join-path"):
        raise RecoveryError("plan49-held-join-reason-not-supported")
    review = verify_plan49_reconciliation_review(reconciliation_review_path)
    deadline = time.monotonic()+60
    # Independently authenticate the historical source archive and exact held lease even if
    # another batch join failed. No release can be supported from a changed lease.
    clearance_raw = _read_rooted_source(ROOT, PRIVATE_PLAN49_CLEARANCE.relative_to(ROOT).as_posix(),
        limit=256*1024, deadline=deadline)
    if digest(clearance_raw) != PRIVATE_PLAN49_CLEARANCE_SHA256:
        raise RecoveryError("plan49-held-clearance-anchor-unavailable")
    clearance = json.loads(clearance_raw, object_pairs_hook=_unique)
    archive_ref = clearance.get("source_archive")
    if not isinstance(archive_ref, dict) or archive_ref.get("sha256") != PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256:
        raise RecoveryError("plan49-held-source-archive-anchor-unavailable")
    verify_historical_private_source_archive(ROOT / archive_ref["path"], archive_ref["sha256"],
        clearance.get("source_map"), deadline=deadline)
    pinned_anchors = ((PRIVATE_PLAN49_RESULT, PRIVATE_PLAN49_RESULT_SHA256),
        (PRIVATE_PLAN49_BATCHES, PRIVATE_PLAN49_BATCHES_SHA256),
        (PRIVATE_PLAN49_READINESS, PRIVATE_PLAN49_READINESS_SHA256),
        (PRIVATE_PLAN49_SOURCE_REVIEW, PRIVATE_PLAN49_SOURCE_REVIEW_SHA256),
        (PRIVATE_PLAN49_REPAIR, PRIVATE_PLAN49_REPAIR_SHA256))
    for anchor_path, anchor_sha in pinned_anchors:
        anchor_raw = _read_rooted_source(ROOT, anchor_path.relative_to(ROOT).as_posix(),
            limit=2*1024*1024, deadline=deadline)
        if digest(anchor_raw) != anchor_sha:
            raise RecoveryError("plan49-held-independent-anchor-unavailable")
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    lease_raw, lease_info = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(),
        limit=4096, deadline=deadline, with_stat=True)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or not stat.S_ISREG(lease_info.st_mode) or \
       lease_info.st_uid != os.getuid() or stat.S_IMODE(lease_info.st_mode) != 0o600 or lease_info.st_nlink != 1:
        raise RecoveryError("plan49-held-exact-lease-unavailable")
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4*1024*1024, deadline=deadline)
    if digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256:
        raise RecoveryError("plan49-ledger-prefix-unavailable")
    lease = json.loads(lease_raw, object_pairs_hook=_unique)
    if lease.get("schema") != "genewhip-private-route-reservation.v1" or \
       lease.get("owner") != PRIVATE_PLAN49_BATCH_ID or lease.get("state") != "held":
        raise RecoveryError("plan49-held-exact-lease-identity")
    if reason == "join-path":
        # The supplied candidate root is never opened. Authenticate only the pinned
        # canonical batch and record a finite allowlist classification for replay.
        _plan49_historical_anchors(route, canonical_root, deadline=deadline)
        try:
            supplied_root = private_route_cli_path(batch_root)
        except RecoveryError:
            supplied_root = None
        provided_batch_root = "expected-path" if supplied_root == canonical_root else "not-allowlisted"
    else:
        provided_batch_root = "expected-path"
    try:
        supplied_boot = private_route_cli_path(boot_evidence_path)
    except RecoveryError:
        supplied_boot = None
    provided_boot_path = "expected-path" if supplied_boot == PRIVATE_PLAN49_BOOT_EVIDENCE else "not-allowlisted"
    if reason == "join-path" and provided_batch_root != "not-allowlisted" and \
       provided_boot_path != "not-allowlisted":
        raise RecoveryError("plan49-held-path-failure-not-reproduced")
    paths = [PRIVATE_PLAN49_RESULT, PRIVATE_PLAN49_BATCHES, PRIVATE_PLAN49_CLEARANCE,
        PRIVATE_PLAN49_READINESS, PRIVATE_PLAN49_SOURCE_REVIEW, PRIVATE_PLAN49_REPAIR,
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID / "request-1.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID / "claims/claim-1.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID / "controller-process-1.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID / "controller-owner-1.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID / "session-1-launch-attempt.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID / "session-1-owned-process.json",
        lease_path, route.ledger_path]
    observed = [_plan49_observed_path(path, deadline) for path in paths]
    ledger_observation = observed[-1]
    if ledger_observation["kind"] == "file":
        ledger_raw = _read_rooted_source(ROOT, ledger_observation["path"], limit=4*1024*1024, deadline=deadline)
        try:
            ledger_value = json.loads(ledger_raw, object_pairs_hook=_unique)
        except (ValueError, json.JSONDecodeError):
            ledger_value = None
        events = ledger_value.get("events") if isinstance(ledger_value, dict) else None
        if isinstance(events, list) and any(row.get("batch_id") == PRIVATE_PLAN49_BATCH_ID and
                row.get("event") == "plan49-reboot-reconciled" for row in events if isinstance(row, dict)):
            raise RecoveryError("plan49-held-ledger-already-reconciled")
    if os.path.lexists(output_path) or os.path.lexists(PRIVATE_PLAN49_FAILURE_RECEIPT) or \
       os.path.lexists(PRIVATE_PLAN49_REVIEW_ATTEMPT):
        raise RecoveryError("plan49-held-output-already-exists")
    original = {"expected": {"result": PRIVATE_PLAN49_RESULT_SHA256, "batches": PRIVATE_PLAN49_BATCHES_SHA256,
        "clearance": PRIVATE_PLAN49_CLEARANCE_SHA256, "readiness": PRIVATE_PLAN49_READINESS_SHA256,
        "source_review": PRIVATE_PLAN49_SOURCE_REVIEW_SHA256, "repair": PRIVATE_PLAN49_REPAIR_SHA256,
        "request": PRIVATE_PLAN49_REQUEST_SHA256, "claim": PRIVATE_PLAN49_CLAIM_SHA256,
        "lease": PRIVATE_PLAN49_LEASE_SHA256, "ledger": PRIVATE_PLAN49_LEDGER_SHA256},
        "observed": observed}
    receipt = {"schema": "genewhip-phase9-plan49-failure-observation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "profile": "exact-09-48-reboot-reconciliation", "reason": reason, "original_evidence": original,
        "expected_boot_path": PRIVATE_PLAN49_BOOT_EVIDENCE.relative_to(ROOT).as_posix(),
        "provided_batch_root": provided_batch_root,
        "provided_boot_path": provided_boot_path,
        "original_evidence_before_sha256": digest(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()),
        "original_evidence_after_sha256": digest(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()),
        "lease_before_sha256": digest(lease_raw), "lease_after_sha256": digest(lease_raw),
        "ledger_before_sha256": ledger_observation.get("sha256"), "ledger_after_sha256": ledger_observation.get("sha256"),
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "source_archive_sha256": review["archive_sha256"], "review_sha256": review["review_sha256"],
        "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"], "pending": False,
        "reconciliation_event_present": False}
    receipt_path = PRIVATE_PLAN49_FAILURE_RECEIPT
    if not receipt_path.parent.exists():
        receipt_path.parent.mkdir(parents=True, mode=0o700); receipt_path.parent.chmod(0o700)
    _write_private_exclusive(receipt_path, receipt)
    evidence = {"schema": "genewhip-phase9-plan49-held-evidence.v1", "reason": reason,
        "failure_receipt_sha256": digest(read_source(receipt_path)), "original_evidence": original,
        "original_evidence_before_sha256": receipt["original_evidence_before_sha256"],
        "original_evidence_after_sha256": receipt["original_evidence_after_sha256"],
        "lease_sha256": digest(lease_raw), "ledger_sha256": ledger_observation.get("sha256"),
        "review_sha256": review["review_sha256"], "source_commit": review["source_commit"],
        "source_map_sha256": review["source_map_sha256"], "source_archive_sha256": review["archive_sha256"],
        "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"], "lease_present": True,
        "acceptance_eligible": False, "native_hold": "preserved", "normal_exit": "unknown",
        "original_reap": "unknown", "original_app_child_identity": "unknown",
        "original_app_child_activity": "unknown"}
    record = {"schema": "genewhip-phase9-plan49-reconciliation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "status": "held-unresolved", "blocker": reason, "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    write_exclusive(output_path, record)
    return record


def _plan49_verify_review_blocked(record: dict, reconciliation_review_path: Path,
        route: PrivateRouteContext) -> dict:
    evidence = record.get("evidence")
    if record.get("blocker") != "review-blocked" or record.get("lease_disposition") != "held-exact-owned-lease" or \
       record.get("terminal_resolution") != "unknown" or not isinstance(evidence, dict) or \
       evidence.get("reason") != "review-blocked" or evidence.get("lease_present") is not True:
        raise RecoveryError("plan49-review-blocked-record-invalid")
    try:
        verify_plan49_reconciliation_review(reconciliation_review_path)
    except RecoveryError as exc:
        review_failure = str(exc)
    else:
        raise RecoveryError("plan49-review-blocked-no-longer-valid")
    if review_failure != evidence.get("review_failure"):
        raise RecoveryError("plan49-review-blocked-reason-not-reproduced")
    receipt_raw, receipt_info = _read_rooted_source(ROOT,
        PRIVATE_PLAN49_REVIEW_ATTEMPT.relative_to(ROOT).as_posix(), limit=512 * 1024,
        deadline=time.monotonic()+30, with_stat=True)
    if not stat.S_ISREG(receipt_info.st_mode) or receipt_info.st_uid != os.getuid() or \
       stat.S_IMODE(receipt_info.st_mode) != 0o600 or receipt_info.st_nlink != 1 or \
       digest(receipt_raw) != evidence.get("review_attempt_sha256"):
        raise RecoveryError("plan49-review-attempt-receipt-invalid")
    receipt = json.loads(receipt_raw, object_pairs_hook=_unique)
    if receipt != _plan49_review_attempt_facts(review_failure, deadline=time.monotonic()+60):
        raise RecoveryError("plan49-review-attempt-bindings-changed")
    anchors = _plan49_historical_anchors(route, PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID,
        deadline=time.monotonic()+60)
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    lease_raw = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(), limit=4096,
        deadline=time.monotonic()+30)
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4*1024*1024, deadline=time.monotonic()+30)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256 or \
       os.path.lexists(PRIVATE_PLAN49_BOOT_EVIDENCE) or \
       evidence.get("original_digests") != anchors["original_digests"] or \
       evidence.get("original_digests_before") != anchors["original_digests"] or \
       evidence.get("original_digests_after") != anchors["original_digests"] or \
       evidence.get("lease_sha256") != digest(lease_raw) or evidence.get("ledger_sha256") != digest(ledger_raw) or \
       evidence.get("ledger_prefix_sha256") != anchors["ledger_prefix_sha256"] or \
       evidence.get("ledger_prefix_event_count") != len(anchors["ledger"]["events"])-1 or \
       evidence.get("ledger_events_before_sha256") != digest(json.dumps(anchors["ledger"]["events"],
            sort_keys=True, separators=(",", ":")).encode()) or \
       evidence.get("ledger_events_after_sha256") != digest(json.dumps(anchors["ledger"]["events"],
            sort_keys=True, separators=(",", ":")).encode()):
        raise RecoveryError("plan49-review-blocked-originals-changed")
    expected = {"schema": "genewhip-phase9-plan49-reconciliation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "status": "held-unresolved", "blocker": "review-blocked", "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    if record != expected:
        raise RecoveryError("plan49-review-blocked-record-stale")
    return {"status": "verified-held-unresolved", "blocker": "review-blocked",
        "reservation": "held-exact-owned-lease", "terminal_resolution": "unknown",
        "normal_exit": "unknown", "original_reap": "unknown", "acceptance_eligible": False,
        "native_hold": "preserved", "record_sha256": digest(read_source(PRIVATE_PLAN49_RECONCILIATION))}


def _plan49_verify_join_held(record: dict, boot_evidence_path: Path, reconciliation_review_path: Path,
        route: PrivateRouteContext) -> dict:
    reason = record.get("blocker")
    if reason == "join-ledger":
        raise RecoveryError("plan49-ledger-prefix-unavailable")
    join_reasons = PRIVATE_PLAN49_BLOCKERS - {"boot-absent", "boot-malformed", "boot-disagreeing",
        "boot-contradictory", "boot-too-early", "review-blocked"}
    evidence = record.get("evidence")
    if reason not in join_reasons or record.get("lease_disposition") != "held-exact-owned-lease" or \
       record.get("terminal_resolution") != "unknown" or not isinstance(evidence, dict):
        raise RecoveryError("plan49-held-join-record-invalid")
    review = verify_plan49_reconciliation_review(reconciliation_review_path)
    if reason == "join-path":
        _plan49_historical_anchors(route, PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID,
            deadline=time.monotonic()+60)
    else:
        try:
            verify_plan49_reconciliation_inputs(PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID,
                route, boot_evidence_path=boot_evidence_path,
                reconciliation_review_path=reconciliation_review_path)
        except RecoveryError as exc:
            if _plan49_join_reason(exc) != reason:
                raise RecoveryError("plan49-held-join-reason-not-reproduced") from exc
        else:
            raise RecoveryError("plan49-held-join-no-longer-valid")
    receipt_raw, receipt_info = _read_rooted_source(ROOT,
        PRIVATE_PLAN49_FAILURE_RECEIPT.relative_to(ROOT).as_posix(), limit=512*1024,
        deadline=time.monotonic()+30, with_stat=True)
    if not stat.S_ISREG(receipt_info.st_mode) or receipt_info.st_uid != os.getuid() or \
       stat.S_IMODE(receipt_info.st_mode) != 0o600 or receipt_info.st_nlink != 1 or \
       digest(receipt_raw) != evidence.get("failure_receipt_sha256"):
        raise RecoveryError("plan49-held-join-receipt-invalid")
    receipt = json.loads(receipt_raw, object_pairs_hook=_unique)
    expected_relatives = [PRIVATE_PLAN49_RESULT.relative_to(ROOT).as_posix(),
        PRIVATE_PLAN49_BATCHES.relative_to(ROOT).as_posix(), PRIVATE_PLAN49_CLEARANCE.relative_to(ROOT).as_posix(),
        PRIVATE_PLAN49_READINESS.relative_to(ROOT).as_posix(), PRIVATE_PLAN49_SOURCE_REVIEW.relative_to(ROOT).as_posix(),
        PRIVATE_PLAN49_REPAIR.relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN49_BATCH_ID/"request-1.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN49_BATCH_ID/"claims/claim-1.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN49_BATCH_ID/"controller-process-1.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN49_BATCH_ID/"controller-owner-1.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN49_BATCH_ID/"session-1-launch-attempt.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN49_BATCH_ID/"session-1-owned-process.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"route-reservation.json").relative_to(ROOT).as_posix(), route.ledger_path.relative_to(ROOT).as_posix()]
    expected_paths = [ROOT / relative for relative in expected_relatives]
    observed = [_plan49_observed_path(path, time.monotonic()+30) for path in expected_paths]
    lease_raw = _read_rooted_source(ROOT, expected_relatives[-2], limit=4096, deadline=time.monotonic()+30)
    clearance_raw = _read_rooted_source(ROOT, expected_relatives[2], limit=256*1024, deadline=time.monotonic()+30)
    clearance = json.loads(clearance_raw, object_pairs_hook=_unique)
    archive_ref = clearance.get("source_archive")
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or \
       receipt.get("schema") != "genewhip-phase9-plan49-failure-observation.v1" or \
       receipt.get("batch_id") != PRIVATE_PLAN49_BATCH_ID or receipt.get("reason") != reason or \
       receipt.get("original_evidence") != {"expected": {"result": PRIVATE_PLAN49_RESULT_SHA256,
            "batches": PRIVATE_PLAN49_BATCHES_SHA256, "clearance": PRIVATE_PLAN49_CLEARANCE_SHA256,
            "readiness": PRIVATE_PLAN49_READINESS_SHA256, "source_review": PRIVATE_PLAN49_SOURCE_REVIEW_SHA256,
            "repair": PRIVATE_PLAN49_REPAIR_SHA256, "request": PRIVATE_PLAN49_REQUEST_SHA256,
            "claim": PRIVATE_PLAN49_CLAIM_SHA256, "lease": PRIVATE_PLAN49_LEASE_SHA256,
            "ledger": PRIVATE_PLAN49_LEDGER_SHA256}, "observed": observed} or \
       receipt.get("expected_boot_path") != PRIVATE_PLAN49_BOOT_EVIDENCE.relative_to(ROOT).as_posix() or \
       receipt.get("provided_batch_root") not in ({"expected-path", "not-allowlisted"} if reason == "join-path"
            else {"expected-path"}) or \
       receipt.get("provided_boot_path") not in ({"expected-path", "not-allowlisted"} if reason == "join-path"
            else {"expected-path"}) or \
       (reason == "join-path" and receipt.get("provided_batch_root") != "not-allowlisted" and
            receipt.get("provided_boot_path") != "not-allowlisted") or \
       receipt.get("original_evidence_before_sha256") != digest(json.dumps(observed, sort_keys=True,
            separators=(",", ":")).encode()) or receipt.get("original_evidence_after_sha256") != \
            digest(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()) or \
       receipt.get("lease_before_sha256") != digest(lease_raw) or receipt.get("lease_after_sha256") != digest(lease_raw) or \
       receipt.get("source_commit") != review["source_commit"] or \
       receipt.get("source_map_sha256") != review["source_map_sha256"] or \
       receipt.get("source_archive_sha256") != review["archive_sha256"] or \
       receipt.get("review_sha256") != review["review_sha256"] or \
       receipt.get("test_transcript_sha256") != review["test_transcript_sha256"] or \
       receipt.get("role_report_sha256") != review["role_report_sha256"] or \
       receipt.get("pending") is not False or receipt.get("reconciliation_event_present") is not False:
        raise RecoveryError("plan49-held-join-evidence-drift")
    if not isinstance(archive_ref, dict) or archive_ref.get("sha256") != PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256:
        raise RecoveryError("plan49-held-source-archive-unavailable")
    verify_historical_private_source_archive(ROOT / archive_ref["path"], archive_ref["sha256"],
        clearance.get("source_map"), deadline=time.monotonic()+30)
    ledger_observation = observed[-1]
    if ledger_observation["kind"] == "file":
        ledger_raw = _read_rooted_source(ROOT, expected_relatives[-1], limit=4*1024*1024,
            deadline=time.monotonic()+30)
        try:
            parsed_ledger = json.loads(ledger_raw, object_pairs_hook=_unique)
        except (ValueError, json.JSONDecodeError):
            parsed_ledger = None
        rows = parsed_ledger.get("events") if isinstance(parsed_ledger, dict) else None
        if isinstance(rows, list) and any(isinstance(row, dict) and row.get("batch_id") == PRIVATE_PLAN49_BATCH_ID and
                row.get("event") == "plan49-reboot-reconciled" for row in rows):
            raise RecoveryError("plan49-held-join-ledger-mutated")
        ledger_digest = digest(ledger_raw)
    else:
        ledger_digest = None
    if receipt.get("ledger_before_sha256") != ledger_digest or receipt.get("ledger_after_sha256") != ledger_digest:
        raise RecoveryError("plan49-held-join-ledger-changed")
    expected = {"schema": "genewhip-phase9-plan49-reconciliation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "status": "held-unresolved", "blocker": reason, "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    if record != expected or os.path.lexists(PRIVATE_INSTALL_ROOT / "route-reservation.lock"):
        raise RecoveryError("plan49-held-join-record-stale")
    return {"status": "verified-held-unresolved", "blocker": reason,
        "reservation": "held-exact-owned-lease", "terminal_resolution": "unknown",
        "normal_exit": "unknown", "original_reap": "unknown", "acceptance_eligible": False,
        "native_hold": "preserved", "record_sha256": digest(read_source(PRIVATE_PLAN49_RECONCILIATION))}


def _plan49_inputs_match_pending(current: dict, recorded: dict) -> bool:
    if not isinstance(current, dict) or not isinstance(recorded, dict):
        return False
    ignored = {"lease_present", "ledger_prefix_event_count"}
    return all(current.get(key) == value for key, value in recorded.items() if key not in ignored) and \
       current.get("lease_present") in (True, False)


def reconcile_plan49_reboot_held_batch(batch_root: Path, route: PrivateRouteContext,
        boot_evidence_path: Path, output_path: Path, reconciliation_review_path: Path) -> dict:
    if _route_artifact_path(output_path, PRIVATE_PLAN49_RECONCILIATION) != PRIVATE_PLAN49_RECONCILIATION:
        raise RecoveryError("plan49-reconciliation-output-path-invalid")
    output = PRIVATE_PLAN49_RECONCILIATION
    resume = checked_json(output) if os.path.lexists(output) else None
    if resume is None:
        try:
            inputs = verify_plan49_reconciliation_inputs(batch_root, route,
                boot_evidence_path=boot_evidence_path, reconciliation_review_path=reconciliation_review_path)
        except RecoveryError as exc:
            reason = str(exc)
            if reason.startswith("plan49-review-"):
                return _plan49_write_review_blocked(route, batch_root, reconciliation_review_path,
                    reason, output)
            if reason in {"boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early"}:
                return _plan49_write_boot_held_unresolved(route, batch_root, reconciliation_review_path,
                    reason, output)
            join_reason = _plan49_join_reason(exc)
            if join_reason is None:
                raise
            if join_reason == "join-ledger":
                # The original 09-48 ledger bytes are not independently archived.
                # A changed ledger cannot prove its prior event prefix, so keep HOLD
                # and return a controlled unverified stop instead of attesting history.
                raise RecoveryError("plan49-ledger-prefix-unavailable") from exc
            return _plan49_write_join_held_unresolved(route, batch_root, boot_evidence_path,
                reconciliation_review_path, join_reason, output)
    else:
        if not isinstance(resume, dict) or resume.get("schema") != "genewhip-phase9-plan49-reconciliation.v1" or \
           resume.get("batch_id") != PRIVATE_PLAN49_BATCH_ID or resume.get("status") != "release-pending":
            raise RecoveryError("plan49-reconciliation-output-exists")
        inputs = resume.get("evidence")
        current = verify_plan49_reconciliation_inputs(batch_root, route, boot_evidence_path=boot_evidence_path,
            reconciliation_review_path=reconciliation_review_path, allow_released=True, expected_evidence=inputs)
        if not _plan49_inputs_match_pending(current, inputs) or _plan49_reconciliation_value(inputs,
                "release-pending") != resume:
            raise RecoveryError("plan49-pending-input-drift")
    deadline = time.monotonic() + 60
    with private_exact_batch_directory_fds(batch_root, route, PRIVATE_PLAN49_BATCH_ID) as (install_fd, batch_fd):
        request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
        request = json.loads(request_raw, object_pairs_hook=_unique)
        token = request["reservation_token"]
        with _route_reservation_mutation_lock_fd(install_fd):
            with private_batch_ledger_mutation_lock(route.ledger_path):
                live = verify_plan49_reconciliation_inputs(batch_root, route,
                    boot_evidence_path=boot_evidence_path, reconciliation_review_path=reconciliation_review_path,
                    allow_released=resume is not None, expected_evidence=inputs if resume is not None else None)
                if resume is None and live != inputs or resume is not None and not _plan49_inputs_match_pending(live, inputs):
                    raise RecoveryError("plan49-inputs-changed-under-lock")
                events = private_batch_ledger_events(route.ledger_path, deadline=deadline)
                event = _plan49_reconciliation_event(inputs)
                existing = [row for row in events if row.get("batch_id") == PRIVATE_PLAN49_BATCH_ID and
                    row.get("event") == "plan49-reboot-reconciled"]
                if existing and (len(existing) != 1 or existing[0] != event or events[-1] != event):
                    raise RecoveryError("plan49-ledger-event-drift")
                if not existing and (not events or events[-1] != inputs["prepared_event"]):
                    raise RecoveryError("plan49-ledger-tail-invalid")
                lease_path = route.install_root / "route-reservation.json"
                lease_exists = os.path.lexists(lease_path)
                if resume is not None and not lease_exists and not existing:
                    raise RecoveryError("plan49-pending-lease-absent-without-event")
                if lease_exists:
                    _validate_route_reservation_fd(install_fd, PRIVATE_PLAN49_BATCH_ID, token)
                elif resume is None:
                    raise RecoveryError("plan49-exact-lease-absent-before-release")
                ledger_info = route.ledger_path.lstat()
                if not stat.S_ISREG(ledger_info.st_mode) or ledger_info.st_uid != os.getuid() or \
                   ledger_info.st_nlink != 1 or stat.S_IMODE(ledger_info.st_mode) != 0o600:
                    raise RecoveryError("plan49-ledger-file-unsafe")
                ledger_identity = (ledger_info.st_dev, ledger_info.st_ino)
                if resume is None:
                    write_exclusive(output, _plan49_reconciliation_value(inputs, "release-pending"))
                if not existing:
                    append_private_batch_event_preserving_history(event, route.ledger_path)
                    ledger_info = route.ledger_path.lstat()
                    ledger_identity = (ledger_info.st_dev, ledger_info.st_ino)
                def before_unlink() -> None:
                    latest = verify_plan49_reconciliation_inputs(batch_root, route,
                        boot_evidence_path=boot_evidence_path, reconciliation_review_path=reconciliation_review_path,
                        allow_released=True, expected_evidence=inputs)
                    if not _plan49_inputs_match_pending(latest, inputs):
                        raise RecoveryError("plan49-inputs-changed-before-release")
                    ledger_now = route.ledger_path.lstat()
                    current_events = private_batch_ledger_events(route.ledger_path, deadline=deadline)
                    if (ledger_now.st_dev, ledger_now.st_ino) != ledger_identity or \
                       not current_events or current_events[-1] != event:
                        raise RecoveryError("plan49-ledger-changed-before-release")
                    lease_raw = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(),
                        limit=4096, deadline=deadline)
                    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256:
                        raise RecoveryError("plan49-exact-lease-changed-before-release")
                if os.path.lexists(lease_path):
                    _release_route_reservation_fd(install_fd, PRIVATE_PLAN49_BATCH_ID, token,
                        mutation_lock_held=True, pre_unlink_check=before_unlink)
                if os.path.lexists(lease_path):
                    raise RecoveryError("plan49-exact-lease-still-present")
                final = _plan49_reconciliation_value(inputs, "reconciled-released")
                write_replace(output, final)
                return final


def _plan49_verify_boot_held(record: dict, boot_evidence_path: Path,
        reconciliation_review_path: Path, route: PrivateRouteContext) -> dict:
    reason = record.get("blocker")
    if reason not in {"boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early"} or \
       record.get("lease_disposition") != "held-exact-owned-lease" or \
       record.get("terminal_resolution") != "unknown":
        raise RecoveryError("plan49-held-record-invalid")
    evidence = record.get("evidence")
    if not isinstance(evidence, dict) or evidence.get("reason") != reason or \
       evidence.get("lease_present") is not True or evidence.get("acceptance_eligible") is not False or \
       evidence.get("native_hold") != "preserved" or evidence.get("normal_exit") != "unknown" or \
       evidence.get("original_reap") != "unknown":
        raise RecoveryError("plan49-held-evidence-invalid")
    failure_raw = _read_rooted_source(ROOT, PRIVATE_PLAN49_FAILURE_RECEIPT.relative_to(ROOT).as_posix(),
        limit=256 * 1024, deadline=time.monotonic()+30)
    if digest(failure_raw) != evidence.get("failure_receipt_sha256"):
        raise RecoveryError("plan49-held-failure-receipt-digest")
    receipt = json.loads(failure_raw, object_pairs_hook=_unique)
    if not isinstance(receipt, dict) or receipt.get("schema") != "genewhip-phase9-plan49-failure-observation.v1" or \
       receipt.get("batch_id") != PRIVATE_PLAN49_BATCH_ID or receipt.get("profile") != "exact-09-48-reboot-reconciliation" or \
       receipt.get("reason") != reason or receipt.get("pending") is not False or \
       receipt.get("reconciliation_event_present") is not False:
        raise RecoveryError("plan49-held-failure-receipt-invalid")
    review = verify_plan49_reconciliation_review(reconciliation_review_path)
    anchors = _plan49_historical_anchors(route, PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID,
        deadline=time.monotonic()+60)
    lease_raw = _read_rooted_source(ROOT, (PRIVATE_INSTALL_ROOT / "route-reservation.json").relative_to(ROOT).as_posix(),
        limit=4096, deadline=time.monotonic()+30)
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4 * 1024 * 1024, deadline=time.monotonic()+30)
    observed = _plan49_observed_boot_identity(time.monotonic()+30)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256 or \
       observed != receipt.get("observed_boot") or receipt.get("lease_before_sha256") != digest(lease_raw) or \
       receipt.get("lease_after_sha256") != digest(lease_raw) or receipt.get("ledger_before_sha256") != digest(ledger_raw) or \
       receipt.get("ledger_after_sha256") != digest(ledger_raw) or \
       receipt.get("original_digests") != anchors["original_digests"] or \
       receipt.get("original_digests_before") != anchors["original_digests"] or \
       receipt.get("original_digests_after") != anchors["original_digests"] or \
       receipt.get("ledger_prefix_sha256") != anchors["ledger_prefix_sha256"] or \
       receipt.get("ledger_prefix_event_count") != len(anchors["ledger"]["events"])-1 or \
       receipt.get("ledger_events_before_sha256") != digest(json.dumps(anchors["ledger"]["events"],
            sort_keys=True, separators=(",", ":")).encode()) or \
       receipt.get("ledger_events_after_sha256") != digest(json.dumps(anchors["ledger"]["events"],
            sort_keys=True, separators=(",", ":")).encode()) or \
       receipt.get("source_commit") != review["source_commit"] or \
       receipt.get("source_map_sha256") != review["source_map_sha256"] or \
       receipt.get("source_archive_sha256") != review["archive_sha256"] or \
       receipt.get("review_sha256") != review["review_sha256"] or \
       receipt.get("test_transcript_sha256") != review["test_transcript_sha256"] or \
       receipt.get("role_report_sha256") != review["role_report_sha256"]:
        raise RecoveryError("plan49-held-originals-changed")
    try:
        _plan49_boot_inputs(boot_evidence_path, anchors, review, deadline=time.monotonic()+30)
    except RecoveryError as exc:
        if str(exc) != reason:
            raise RecoveryError("plan49-held-reason-not-reproduced") from exc
    else:
        raise RecoveryError("plan49-held-reason-no-longer-valid")
    expected = {"schema": "genewhip-phase9-plan49-reconciliation.v1", "batch_id": PRIVATE_PLAN49_BATCH_ID,
        "status": "held-unresolved", "blocker": reason, "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    if record != expected or os.path.lexists(PRIVATE_INSTALL_ROOT / "route-reservation.lock"):
        raise RecoveryError("plan49-held-record-stale")
    return {"status": "verified-held-unresolved", "blocker": reason,
        "reservation": "held-exact-owned-lease", "terminal_resolution": "unknown",
        "normal_exit": "unknown", "original_reap": "unknown", "acceptance_eligible": False,
        "native_hold": "preserved", "record_sha256": digest(read_source(PRIVATE_PLAN49_RECONCILIATION))}


def verify_plan49_reconciliation(record_path: Path, boot_evidence_path: Path,
        reconciliation_review_path: Path, route: PrivateRouteContext) -> dict:
    if _route_artifact_path(record_path, PRIVATE_PLAN49_RECONCILIATION) != PRIVATE_PLAN49_RECONCILIATION:
        raise RecoveryError("plan49-reconciliation-record-path-invalid")
    record = checked_json(PRIVATE_PLAN49_RECONCILIATION)
    if isinstance(record, dict) and record.get("status") == "held-unresolved":
        if record.get("blocker") == "review-blocked":
            return _plan49_verify_review_blocked(record, reconciliation_review_path, route)
        if str(record.get("blocker", "")).startswith("join-"):
            return _plan49_verify_join_held(record, boot_evidence_path, reconciliation_review_path, route)
        return _plan49_verify_boot_held(record, boot_evidence_path, reconciliation_review_path, route)
    if not isinstance(record, dict) or record.get("schema") != "genewhip-phase9-plan49-reconciliation.v1" or \
       record.get("batch_id") != PRIVATE_PLAN49_BATCH_ID or \
       record.get("status") not in {"release-pending", "reconciled-released"} or \
       record.get("acceptance_eligible") is not False or record.get("native_hold") != "preserved":
        raise RecoveryError("plan49-reconciliation-record-invalid")
    batch_root = PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN49_BATCH_ID
    current = verify_plan49_reconciliation_inputs(batch_root, route, boot_evidence_path=boot_evidence_path,
        reconciliation_review_path=reconciliation_review_path, allow_released=True, expected_evidence=record.get("evidence"))
    evidence = record.get("evidence")
    if not _plan49_inputs_match_pending(current, evidence):
        raise RecoveryError("plan49-reconciliation-evidence-drift")
    events = private_batch_ledger_events(route.ledger_path)
    event = _plan49_reconciliation_event(evidence)
    event_rows = [row for row in events if row.get("batch_id") == PRIVATE_PLAN49_BATCH_ID and
        row.get("event") == "plan49-reboot-reconciled"]
    lease_exists = os.path.lexists(PRIVATE_INSTALL_ROOT / "route-reservation.json")
    if record["status"] == "release-pending":
        if _plan49_reconciliation_value(evidence, "release-pending") != record or \
           (event_rows and (len(event_rows) != 1 or event_rows[0] != event or events[-1] != event)) or \
           (not lease_exists and not event_rows):
            raise RecoveryError("plan49-reconciliation-pending-invalid")
        return {"status": "verified-pending", "reservation": "exact-owned-lease-release-pending",
            "lease_present": lease_exists, "acceptance_eligible": False, "native_hold": "preserved",
            "record_sha256": digest(read_source(record_path))}
    if record.get("lease_disposition") != "verified-released" or lease_exists or \
       _plan49_reconciliation_value(evidence, "reconciled-released") != record or \
       not events or events[-1] != event or len(event_rows) != 1 or event_rows[0] != event:
        raise RecoveryError("plan49-reconciliation-ledger-event-invalid")
    return {"status": "verified-released", "reservation": "released-exact-owned-lease",
        "terminal_resolution": "terminated-by-host-reboot", "normal_exit": "unknown", "original_reap": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "record_sha256": digest(read_source(record_path))}


def _plan50_historical_anchors(route: PrivateRouteContext, batch_root: Path, *, deadline: float,
        allow_released: bool = False, expected_evidence: dict | None = None,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    return _plan49_historical_anchors(route, batch_root, deadline=deadline,
        allow_released=allow_released, expected_evidence=expected_evidence,
        reconciliation_event_fn=lambda evidence: _plan50_reconciliation_event(evidence, profile))


def _plan50_boot_inputs(boot_evidence_path: Path, anchors: dict, review: dict, *, deadline: float,
        profile: ReconciliationProfile | None = None, saved_verification: bool = False) -> dict:
    profile = profile or _current_plan50_reconciliation_profile()
    if private_route_cli_path(boot_evidence_path) != profile.boot_evidence:
        raise RecoveryError("join-path")
    relative = profile.boot_evidence.relative_to(ROOT).as_posix()
    try:
        boot_raw, boot_info = _read_rooted_source(ROOT, relative, limit=256 * 1024,
            deadline=deadline, with_stat=True)
    except FileNotFoundError as exc:
        raise RecoveryError("boot-absent") from exc
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise RecoveryError("boot-malformed") from exc
    if not stat.S_ISREG(boot_info.st_mode) or boot_info.st_uid != os.getuid() or \
       stat.S_IMODE(boot_info.st_mode) != 0o600 or boot_info.st_nlink != 1:
        raise RecoveryError("boot-malformed")
    try:
        boot = json.loads(boot_raw, object_pairs_hook=_unique)
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise RecoveryError("boot-malformed") from exc
    if not isinstance(boot, dict) or boot.get("schema") != f"{profile.schema_prefix}-boot-evidence.v1":
        raise RecoveryError("boot-malformed")
    try:
        capture = _datetime.datetime.fromisoformat(boot["capture_time"])
        if capture.tzinfo is None or capture.utcoffset() is None:
            raise ValueError("timezone")
        observed_now = _datetime.datetime.now().astimezone()
        age_is_valid = -5 <= (observed_now-capture).total_seconds() <= 600
        if observed_now.utcoffset() != capture.utcoffset() or not age_is_valid and not (
                saved_verification and profile.profile in {"09-52", "09-55"}):
            raise RecoveryError("boot-contradictory")
    except RecoveryError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise RecoveryError("boot-malformed") from exc
    commands = boot.get("commands")
    argv_by_name = _plan50_boot_argv_by_name(profile)
    if not isinstance(commands, dict) or set(commands) != set(argv_by_name):
        raise RecoveryError("boot-malformed")
    streams = {}
    command_roster = []
    for name, argv in argv_by_name.items():
        command = commands[name]
        if not isinstance(command, dict) or command.get("argv") != argv or \
           type(command.get("returncode")) is not int or command["returncode"] != 0 or \
           command.get("capture_id") != boot.get("capture_id"):
            raise RecoveryError("boot-malformed")
        try:
            started = _datetime.datetime.fromisoformat(command["started_at"])
            finished = _datetime.datetime.fromisoformat(command["finished_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RecoveryError("boot-malformed") from exc
        if started.tzinfo is None or finished.tzinfo is None or \
           started.utcoffset() != capture.utcoffset() or finished.utcoffset() != capture.utcoffset() or \
           not 0 <= (finished-started).total_seconds() <= 10:
            raise RecoveryError("boot-contradictory")
        row = {"name": name, "argv": argv, "returncode": command["returncode"],
            "started_at": command["started_at"], "finished_at": command["finished_at"]}
        for stream in ("stdout", "stderr"):
            path, expected = command.get(stream + "_path"), command.get(stream + "_sha256")
            expected_path = f"{profile.boot_evidence.parent.relative_to(ROOT).as_posix()}/{name}.{stream}"
            if path != expected_path or not re.fullmatch(r"[a-f0-9]{64}", str(expected)):
                raise RecoveryError("boot-malformed")
            try:
                raw, info = _read_rooted_source(ROOT, path, limit=64 * 1024, deadline=deadline, with_stat=True)
            except (OSError, ValueError) as exc:
                raise RecoveryError("boot-malformed") from exc
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
               stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or digest(raw) != expected:
                raise RecoveryError("boot-malformed")
            streams[(name, stream)] = raw
            row[stream] = {"path": path, "sha256": expected, "mtime_ns": info.st_mtime_ns,
                "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)}
        if streams[(name, "stderr")]:
            raise RecoveryError("boot-malformed")
        command_roster.append(row)
    try:
        date_text = streams[("date", "stdout")].decode("ascii", errors="strict").strip()
    except UnicodeError as exc:
        raise RecoveryError("boot-malformed") from exc
    if date_text != capture.strftime("%Y-%m-%dT%H:%M:%S%z"):
        raise RecoveryError("boot-contradictory")
    try:
        who_boot = _parse_private_boot_minute(streams[("who", "stdout")], capture)
        last_lines = streams[("last_reboot", "stdout")].splitlines()
        if len(last_lines) != 1:
            raise RecoveryError("boot-malformed")
        last_boot = _parse_private_boot_minute(last_lines[0], capture)
    except RecoveryError as exc:
        reason = "boot-disagreeing" if "disagree" in str(exc) else "boot-malformed"
        raise RecoveryError(reason) from exc
    if (who_boot.year, who_boot.month, who_boot.day, who_boot.hour, who_boot.minute, who_boot.utcoffset()) != \
       (last_boot.year, last_boot.month, last_boot.day, last_boot.hour, last_boot.minute, last_boot.utcoffset()):
        raise RecoveryError("boot-disagreeing")
    boot_earliest = int(who_boot.timestamp() * 1_000_000_000)
    boot_latest = boot_earliest + 60 * 1_000_000_000 - 1
    if int(capture.timestamp() * 1_000_000_000) < boot_latest:
        raise RecoveryError("boot-contradictory")
    latest_original = max(item["latest_possible_ns"] for item in anchors["execution_roster"])
    if boot_earliest <= latest_original:
        raise RecoveryError("boot-too-early")
    evidence = {"boot_sha256": digest(boot_raw), "capture_id": boot["capture_id"],
        "capture_time": boot["capture_time"], "boot_earliest_ns": boot_earliest,
        "boot_latest_ns": boot_latest, "latest_original_execution_ns": latest_original,
        "boot_file": {"path": relative, "sha256": digest(boot_raw), "mtime_ns": boot_info.st_mtime_ns,
            "birthtime_ns": int(getattr(boot_info, "st_birthtime", boot_info.st_mtime) * 1_000_000_000)},
        "commands": command_roster, "review_sha256": review["review_sha256"],
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "source_archive_sha256": review["archive_sha256"], "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"],
        "execution_roster": anchors["execution_roster"], "immutable_original_digests": anchors["original_digests"],
        "ledger_prefix_sha256": anchors["ledger_prefix_sha256"], "ledger_prefix_event_count": len(anchors["ledger"]["events"])-1,
        "prepared_event_sha256": digest(json.dumps(anchors["prepared_event"], sort_keys=True,
            separators=(",", ":")).encode()), "lease_present": True,
        "terminal_resolution": "terminated-by-host-reboot", "original_normal_exit": "unknown",
        "original_reap": "unknown", "acceptance_eligible": False, "native_hold": "preserved"}
    return evidence


def verify_plan50_reconciliation_inputs(batch_root: Path, route: PrivateRouteContext, *,
        boot_evidence_path: Path, reconciliation_review_path: Path, allow_released: bool = False,
        expected_evidence: dict | None = None,
        saved_verification: bool = False,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    if private_route_cli_path(reconciliation_review_path) != profile.review:
        raise RecoveryError("reconciliation-review-path-invalid")
    deadline = time.monotonic() + 60
    review = verify_plan50_reconciliation_review(reconciliation_review_path, allow_captured=True, profile=profile)
    verify_plan50_reconciliation_readiness(profile.readiness, allow_captured=True, profile=profile)
    try:
        anchors = (_plan55_historical_anchors(route, profile, deadline=deadline,
            allow_released=allow_released, expected_evidence=expected_evidence) if profile.profile == "09-55" else
            _plan52_historical_anchors(route, batch_root, deadline=deadline,
            allow_released=allow_released, expected_evidence=expected_evidence, profile=profile) if profile.profile == "09-52" else
            _plan50_historical_anchors(route, batch_root, deadline=deadline,
            allow_released=allow_released, expected_evidence=expected_evidence)
        )
    except FileNotFoundError as exc:
        raise RecoveryError("join-digest") from exc
    except PermissionError as exc:
        raise RecoveryError("join-owner") from exc
    except json.JSONDecodeError as exc:
        raise RecoveryError("join-digest") from exc
    boot = _plan50_boot_inputs(boot_evidence_path, anchors, review, deadline=deadline,
        profile=profile, saved_verification=saved_verification)
    return {"schema": f"{profile.schema_prefix}-reconciliation-inputs.v1", "status": "verified",
        "batch_id": profile.batch_id, "outcome": "no-go", "lease_present": anchors["lease_present"],
        "reservation_sha256": PRIVATE_PLAN49_LEASE_SHA256,
        "request_sha256": PRIVATE_PLAN49_REQUEST_SHA256, "claim_sha256": PRIVATE_PLAN49_CLAIM_SHA256,
        "result_sha256": PRIVATE_PLAN49_RESULT_SHA256, "batches_sha256": PRIVATE_PLAN49_BATCHES_SHA256,
        "source_archive_sha256": boot["source_archive_sha256"], "review_sha256": boot["review_sha256"],
        "boot_sha256": boot["boot_sha256"], "source_commit": boot["source_commit"],
        "source_map_sha256": boot["source_map_sha256"], "test_transcript_sha256": boot["test_transcript_sha256"],
        "role_report_sha256": boot["role_report_sha256"], "boot": boot,
        "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "ledger_prefix_event_count": len(anchors["ledger"]["events"]) - 1,
        "prepared_event": anchors["prepared_event"],
        "execution_roster_sha256": digest(json.dumps(anchors["execution_roster"], sort_keys=True,
            separators=(",", ":")).encode()), "execution_roster": anchors["execution_roster"],
        "terminal_resolution": "terminated-by-host-reboot", "original_normal_exit": "unknown",
        "original_reap": "unknown", "original_app_child_identity": "unknown",
        "original_app_child_activity": "unknown", "acceptance_eligible": False, "native_hold": "preserved"}


def verify_plan52_reconciliation_inputs(batch_root: Path, route: PrivateRouteContext, *,
        boot_evidence_path: Path, reconciliation_review_path: Path, allow_released: bool = False,
        expected_evidence: dict | None = None,
        saved_verification: bool = False,
        profile: ReconciliationProfile | None = None) -> dict:
    profile = profile or PLAN52_RECONCILIATION_PROFILE
    return verify_plan50_reconciliation_inputs(batch_root, route, boot_evidence_path=boot_evidence_path,
        reconciliation_review_path=reconciliation_review_path, allow_released=allow_released,
        expected_evidence=expected_evidence, saved_verification=saved_verification, profile=profile)


def verify_plan50_reboot_chronology(boot_evidence_path: Path,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    """Fast file-only chronology screen run immediately after the one-shot capture."""
    started = time.monotonic()
    deadline = started + 5
    route = private_route_context(profile.route or PrivateRouteContext(clearance_path=PRIVATE_PLAN49_CLEARANCE,
        readiness_path=PRIVATE_PLAN49_READINESS, review_path=PRIVATE_PLAN49_SOURCE_REVIEW))
    eligibility = verify_plan52_reconciliation_eligibility(stage="capture", allow_outputs=(profile.review,
        profile.readiness, profile.review_dir, profile.boot_evidence, profile.review_dir / "capture-claim.json",
        profile.review_dir / "contract-transcript.txt", profile.review_dir / "code-review.md",
        profile.review_dir / "security-review.md", profile.review_dir / "coverage-review.md"), profile=profile,
        route=route, claimed_capture=profile.profile == "09-55") if profile.profile in {"09-52", "09-55"} else \
        verify_plan50_reconciliation_eligibility(allow_outputs=(profile.review, profile.readiness,
            profile.review_dir, profile.boot_evidence, profile.review_dir / "capture-claim.json"))
    readiness_raw, readiness_info = _read_rooted_source(ROOT,
        profile.readiness.relative_to(ROOT).as_posix(), limit=128 * 1024,
        deadline=deadline, with_stat=True)
    claim_path = profile.review_dir / "capture-claim.json"
    claim_raw, claim_info = _read_rooted_source(ROOT, claim_path.relative_to(ROOT).as_posix(), limit=32 * 1024,
        deadline=deadline, with_stat=True)
    if not stat.S_ISREG(readiness_info.st_mode) or not stat.S_ISREG(claim_info.st_mode) or \
       readiness_info.st_uid != os.getuid() or claim_info.st_uid != os.getuid() or \
       stat.S_IMODE(claim_info.st_mode) != 0o600 or claim_info.st_nlink != 1:
        raise RecoveryError("plan50-capture-claim-invalid")
    readiness_value = json.loads(readiness_raw, object_pairs_hook=_unique)
    claim_value = json.loads(claim_raw, object_pairs_hook=_unique)
    expected_claim = {"schema": f"{profile.schema_prefix}-capture-claim.v1", "profile": profile.profile,
        "readiness_sha256": digest(readiness_raw), "review_sha256": readiness_value.get("review_sha256"),
        "eligibility_sha256": eligibility["eligibility_sha256"],
        "output_path": profile.boot_evidence.relative_to(ROOT).as_posix(),
        "state": "consumed-before-first-command", "acceptance_eligible": False, "native_hold": "preserved"}
    if claim_value != expected_claim:
        raise RecoveryError("plan50-capture-claim-invalid")
    anchors = (_plan52_historical_anchors(route, private_route_historical_batch_root(route, profile.batch_id),
        deadline=deadline, profile=profile) if profile.profile == "09-52" else _plan55_historical_anchors(route,
        profile, deadline=deadline) if profile.profile == "09-55" else _plan50_historical_anchors(route,
        private_route_historical_batch_root(route, profile.batch_id), deadline=deadline))
    review_facts = {"review_sha256": "0" * 64, "source_commit": "0" * 40,
        "source_map_sha256": "0" * 64, "archive_sha256": "0" * 64,
        "test_transcript_sha256": "0" * 64, "role_report_sha256": {}}
    try:
        evidence = _plan50_boot_inputs(boot_evidence_path, anchors, review_facts, deadline=deadline, profile=profile)
    except RecoveryError as exc:
        reason = str(exc)
        if reason in {"boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early"}:
            return {"status": "held-unresolved", "profile": profile.profile, "blocker": reason,
                "native_hold": "preserved", "acceptance_eligible": False,
                "elapsed_seconds": round(time.monotonic()-started, 3)}
        raise
    if time.monotonic() >= deadline:
        raise RecoveryError("plan50-chronology-deadline")
    return {"status": "chronology-later-than-original-execution", "profile": profile.profile,
        "boot_earliest_ns": evidence["boot_earliest_ns"],
        "latest_original_execution_ns": evidence["latest_original_execution_ns"],
        "eligibility_sha256": eligibility["eligibility_sha256"], "native_hold": "preserved",
        "acceptance_eligible": False, "elapsed_seconds": round(time.monotonic()-started, 3)}


def verify_plan52_reboot_chronology(boot_evidence_path: Path) -> dict:
    return verify_plan50_reboot_chronology(boot_evidence_path, profile=PLAN52_RECONCILIATION_PROFILE)


def _plan50_reconciliation_event(evidence: dict,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    return {"event": f"plan{profile.profile[3:]}-reboot-reconciled", "batch_id": profile.batch_id,
        "status": "completed", "result_sha256": PRIVATE_PLAN49_RESULT_SHA256,
        "source_sha256": evidence["source_map_sha256"], "review_sha256": evidence["review_sha256"],
        "boot_sha256": evidence["boot_sha256"], "ledger_prefix_sha256": evidence["ledger_prefix_sha256"],
        "terminal_resolution": "terminated-by-host-reboot", "acceptance_eligible": False}


def _plan50_reconciliation_value(evidence: dict, status: str,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    event = _plan50_reconciliation_event(evidence, profile)
    return {"schema": f"{profile.schema_prefix}-reconciliation.v1", "batch_id": profile.batch_id,
        "status": status, "outcome": "no-go", "lease_disposition":
            "exact-owned-lease-release-pending" if status == "release-pending" else "verified-released",
        "terminal_resolution": "terminated-by-host-reboot", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence,
        "reconciliation_event_sha256": digest(json.dumps(event, sort_keys=True, separators=(",", ":")).encode())}


def _plan50_observed_boot_identity(deadline: float,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    path = profile.boot_evidence
    relative = path.relative_to(ROOT).as_posix()
    if not os.path.lexists(path):
        return {"kind": "absent", "path": relative}
    try:
        raw, info = _read_rooted_source(ROOT, relative, limit=256 * 1024, deadline=deadline, with_stat=True)
        return {"kind": "file", "path": relative, "sha256": digest(raw), "size": len(raw),
            "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "nlink": info.st_nlink,
            "mtime_ns": info.st_mtime_ns,
            "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)}
    except (OSError, ValueError):
        info = path.lstat()
        return {"kind": "unreadable", "path": relative, "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "nlink": info.st_nlink, "mtime_ns": info.st_mtime_ns,
            "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)}


def _plan50_join_reason(error: RecoveryError) -> str | None:
    message = str(error)
    if any(item in message for item in ("path", "root", "outside-project", "batch-root")):
        return "join-path"
    if any(item in message for item in ("ledger", "prepared-event")):
        return "join-ledger"
    if any(item in message for item in ("digest", "drift", "historical-record", "source-archive")):
        return "join-digest"
    if any(item in message for item in ("owner", "unsafe", "not-owned-file", "permission")):
        return "join-owner"
    if "token" in message:
        return "join-token"
    if "request" in message:
        return "join-request"
    if "claim" in message:
        return "join-claim"
    if any(item in message for item in ("dispatch", "window", "capture-identity", "command-roster")):
        return "join-window"
    if any(item in message for item in ("time", "timestamp", "observation-time")):
        return "join-time"
    if any(item in message for item in ("timeout", "child", "terminal-artifact", "session", "controller")):
        return "join-child"
    return None


def _plan50_observed_path(path: Path, deadline: float) -> dict:
    relative = path.relative_to(ROOT).as_posix()
    if not os.path.lexists(path):
        return {"path": relative, "kind": "absent"}
    try:
        raw, info = _read_rooted_source(ROOT, relative, limit=4 * 1024 * 1024,
            deadline=deadline, with_stat=True)
    except (OSError, ValueError):
        info = path.lstat()
        return {"path": relative, "kind": "unreadable", "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "nlink": info.st_nlink, "mtime_ns": info.st_mtime_ns}
    return {"path": relative, "kind": "file", "sha256": digest(raw), "size": len(raw),
        "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "nlink": info.st_nlink,
        "mtime_ns": info.st_mtime_ns, "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime)*1e9)}


def _plan50_write_boot_held_unresolved(route: PrivateRouteContext, batch_root: Path,
        reconciliation_review_path: Path, reason: str, output_path: Path,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    if reason not in {"boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early"}:
        raise RecoveryError("plan50-held-reason-not-supported")
    review = verify_plan50_reconciliation_review(reconciliation_review_path, allow_captured=True, profile=profile)
    deadline = time.monotonic() + 60
    anchors = (_plan52_historical_anchors(route, batch_root, deadline=deadline, profile=profile) if profile.profile == "09-52" else
        _plan55_historical_anchors(route, profile, deadline=deadline) if profile.profile == "09-55" else
        _plan50_historical_anchors(route, batch_root, deadline=deadline))
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    lease_raw = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(), limit=4096, deadline=deadline)
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4 * 1024 * 1024, deadline=deadline)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256:
        raise RecoveryError("plan50-held-original-lease-or-ledger-not-authenticated")
    if os.path.lexists(profile.reconciliation) or os.path.lexists(profile.failure_receipt):
        raise RecoveryError("plan50-held-output-already-exists")
    observed = _plan50_observed_boot_identity(deadline, profile)
    receipt = {"schema": f"{profile.schema_prefix}-failure-observation.v1", "batch_id": profile.batch_id,
        "profile": f"exact-{profile.profile}-reboot-reconciliation", "reason": reason,
        "expected_boot_path": profile.boot_evidence.relative_to(ROOT).as_posix(),
        "observed_boot": observed, "original_digests": anchors["original_digests"],
        "original_digests_before": anchors["original_digests"],
        "original_digests_after": anchors["original_digests"],
        "lease_before_sha256": digest(lease_raw), "lease_after_sha256": digest(lease_raw),
        "ledger_before_sha256": digest(ledger_raw), "ledger_after_sha256": digest(ledger_raw),
        "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "ledger_prefix_event_count": len(anchors["ledger"]["events"])-1,
        "ledger_events_before_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "ledger_events_after_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "source_archive_sha256": review["archive_sha256"], "review_sha256": review["review_sha256"],
        "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"], "pending": False,
        "reconciliation_event_present": False}
    failure_path = profile.failure_receipt
    if failure_path.parent.exists():
        info = failure_path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("plan50-private-receipt-directory-unsafe")
    else:
        failure_path.parent.mkdir(parents=True, mode=0o700)
        failure_path.parent.chmod(0o700)
    _write_private_exclusive(failure_path, receipt)
    receipt_sha = digest(read_source(failure_path))
    evidence = {"schema": "genewhip-phase9-plan50-held-evidence.v1", "failure_receipt_sha256": receipt_sha,
        "reason": reason, "review_sha256": review["review_sha256"],
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "source_archive_sha256": review["archive_sha256"], "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"], "original_digests": anchors["original_digests"],
        "original_digests_before": anchors["original_digests"],
        "original_digests_after": anchors["original_digests"],
        "lease_sha256": digest(lease_raw), "ledger_sha256": digest(ledger_raw),
        "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "ledger_prefix_event_count": len(anchors["ledger"]["events"])-1,
        "ledger_events_before_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "ledger_events_after_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "observed_boot": observed, "lease_present": True, "acceptance_eligible": False,
        "native_hold": "preserved", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown"}
    record = {"schema": f"{profile.schema_prefix}-reconciliation.v1", "batch_id": profile.batch_id,
        "status": "held-unresolved", "blocker": reason, "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    write_exclusive(output_path, record)
    return record


def _plan50_review_attempt_facts(review_failure: str, *, deadline: float) -> dict:
    if not review_failure.startswith("plan50-review-"):
        raise RecoveryError("plan50-review-failure-not-finite")
    commit = _source_commit(ROOT, deadline=deadline)
    inventory, _ = _source_inventory(ROOT, SOURCES, commit, deadline=deadline)
    source_rows = [{"path": row["path"], "sha256": row["sha256"]} for row in inventory]
    source_map_sha = digest(json.dumps(source_rows, sort_keys=True, separators=(",", ":")).encode())
    source_set = _source_set_sha256(inventory)
    archive_rel = f"build/phase9-source-archive/{source_set}/manifest.json"
    archive_raw, archive_info = _read_rooted_source(ROOT, archive_rel, limit=256 * 1024,
        deadline=deadline, with_stat=True)
    if not stat.S_ISREG(archive_info.st_mode) or archive_info.st_uid != os.getuid() or \
       stat.S_IMODE(archive_info.st_mode) != 0o600 or archive_info.st_nlink != 1:
        raise RecoveryError("plan50-review-attempt-archive-unsafe")
    archive = verify_private_source_archive(ROOT / archive_rel, deadline=deadline)
    if archive.get("source_commit") != commit or archive.get("files") != inventory:
        raise RecoveryError("plan50-review-attempt-archive-stale")
    def observation(path: Path, limit: int) -> dict:
        relative = path.relative_to(ROOT).as_posix()
        try:
            raw, info = _read_rooted_source(ROOT, relative, limit=limit, deadline=deadline, with_stat=True)
        except FileNotFoundError:
            return {"path": relative, "kind": "absent"}
        except (OSError, ValueError):
            return {"path": relative, "kind": "unreadable"}
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            return {"path": relative, "kind": "unsafe", "mode": stat.S_IMODE(info.st_mode),
                "uid": info.st_uid, "nlink": info.st_nlink}
        value = {"path": relative, "kind": "file", "sha256": digest(raw), "size": len(raw),
            "mode": stat.S_IMODE(info.st_mode), "mtime_ns": info.st_mtime_ns,
            "birthtime_ns": int(getattr(info, "st_birthtime", info.st_mtime) * 1_000_000_000)}
        return value
    expected_review = observation(PRIVATE_PLAN50_RECONCILIATION_REVIEW, 256 * 1024)
    test_path = ROOT / "build/phase9-private-09-50/reviews/contract-transcript.txt"
    test = observation(test_path, 512 * 1024)
    if test["kind"] == "file":
        test_raw = _read_rooted_source(ROOT, test["path"], limit=512 * 1024, deadline=deadline)
        text = test_raw.decode("utf-8", errors="replace")
        test["status"] = "PASS" if test.get("mode") == 0o600 and test.get("nlink") == 1 and \
            re.search(rf"Ran {len(PRIVATE_PLAN50_CONTRACT_ROSTER)} tests? in ", text) and \
            text.rstrip().endswith("OK") and "skipped" not in text.lower() and \
            all(name in text for name in PRIVATE_PLAN50_CONTRACT_ROSTER) else "FAIL"
    else:
        test["status"] = "MISSING" if test["kind"] == "absent" else "UNREADABLE"
    roles = {}
    for role, path in PRIVATE_PLAN50_REVIEW_REPORTS.items():
        item = observation(path, 256 * 1024)
        if item["kind"] == "file":
            raw = _read_rooted_source(ROOT, item["path"], limit=256 * 1024, deadline=deadline)
            try:
                if item.get("mode") != 0o600 or item.get("nlink") != 1:
                    raise RecoveryError("report-not-private")
                text = raw.decode("utf-8")
                verdict = authoritative_review_verdict(text)
                if role == "security":
                    verdict = "SECURED" if verdict == "PASS" and "ASVS L1" in text and \
                        re.search(r"(?m)^security_verdict: SECURED$", text) else "REJECTED"
            except (UnicodeError, RecoveryError):
                verdict = "REJECTED"
            item["verdict"] = verdict
        else:
            item["verdict"] = item["kind"].upper()
        roles[role] = item
    return {"schema": "genewhip-phase9-plan50-review-attempt.v1",
        "expected_review_path": PRIVATE_PLAN50_RECONCILIATION_REVIEW.relative_to(ROOT).as_posix(),
        "review_failure": review_failure, "observed_review": expected_review,
        "source_commit": commit, "source_map": source_rows, "source_map_sha256": source_map_sha,
        "source_archive": {"path": archive_rel, "sha256": digest(archive_raw)},
        "tests": test, "roles": roles}


def _plan50_write_review_blocked(route: PrivateRouteContext, batch_root: Path,
        reconciliation_review_path: Path, review_failure: str, output_path: Path) -> dict:
    if private_route_cli_path(reconciliation_review_path) != PRIVATE_PLAN50_RECONCILIATION_REVIEW:
        raise RecoveryError("join-path")
    deadline = time.monotonic() + 60
    anchors = _plan50_historical_anchors(route, batch_root, deadline=deadline)
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    lease_raw = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(), limit=4096, deadline=deadline)
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4 * 1024 * 1024, deadline=deadline)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256:
        raise RecoveryError("plan50-review-blocked-originals-not-authenticated")
    if os.path.lexists(PRIVATE_PLAN50_BOOT_EVIDENCE):
        raise RecoveryError("plan50-review-blocked-boot-capture-forbidden")
    attempt = _plan50_review_attempt_facts(review_failure, deadline=deadline)
    if os.path.lexists(PRIVATE_PLAN50_RECONCILIATION) or os.path.lexists(PRIVATE_PLAN50_REVIEW_ATTEMPT):
        raise RecoveryError("plan50-review-blocked-output-exists")
    path = PRIVATE_PLAN50_REVIEW_ATTEMPT
    if path.parent.exists():
        info = path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryError("plan50-private-receipt-directory-unsafe")
    else:
        path.parent.mkdir(parents=True, mode=0o700); path.parent.chmod(0o700)
    _write_private_exclusive(path, attempt)
    evidence = {"schema": "genewhip-phase9-plan50-held-evidence.v1", "reason": "review-blocked",
        "review_attempt_sha256": digest(read_source(path)), "review_sha256": None,
        "review_failure": review_failure, "source_commit": attempt["source_commit"],
        "source_map_sha256": attempt["source_map_sha256"],
        "source_archive_sha256": attempt["source_archive"]["sha256"],
        "test_transcript_sha256": attempt["tests"].get("sha256"),
        "role_report_sha256": {role: facts.get("sha256") for role, facts in attempt["roles"].items()},
        "original_digests": anchors["original_digests"],
        "original_digests_before": anchors["original_digests"],
        "original_digests_after": anchors["original_digests"], "lease_sha256": digest(lease_raw),
        "ledger_sha256": digest(ledger_raw), "ledger_prefix_sha256": anchors["ledger_prefix_sha256"],
        "ledger_prefix_event_count": len(anchors["ledger"]["events"])-1,
        "ledger_events_before_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "ledger_events_after_sha256": digest(json.dumps(anchors["ledger"]["events"], sort_keys=True,
            separators=(",", ":")).encode()),
        "observed_review": attempt["observed_review"], "lease_present": True,
        "acceptance_eligible": False, "native_hold": "preserved", "normal_exit": "unknown",
        "original_reap": "unknown", "original_app_child_identity": "unknown",
        "original_app_child_activity": "unknown"}
    record = {"schema": "genewhip-phase9-plan50-reconciliation.v1", "batch_id": PRIVATE_PLAN50_BATCH_ID,
        "status": "held-unresolved", "blocker": "review-blocked", "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    write_exclusive(output_path, record)
    return record


def _plan50_write_join_held_unresolved(route: PrivateRouteContext, batch_root: Path,
        boot_evidence_path: Path, reconciliation_review_path: Path, reason: str, output_path: Path) -> dict:
    canonical_root = PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID
    if reason not in PRIVATE_PLAN50_BLOCKERS - {"boot-absent", "boot-malformed", "boot-disagreeing",
            "boot-contradictory", "boot-too-early", "review-blocked"} or \
       (batch_root != canonical_root and reason != "join-path"):
        raise RecoveryError("plan50-held-join-reason-not-supported")
    review = verify_plan50_reconciliation_review(reconciliation_review_path, allow_captured=True)
    deadline = time.monotonic()+60
    # Independently authenticate the historical source archive and exact held lease even if
    # another batch join failed. No release can be supported from a changed lease.
    clearance_raw = _read_rooted_source(ROOT, PRIVATE_PLAN49_CLEARANCE.relative_to(ROOT).as_posix(),
        limit=256*1024, deadline=deadline)
    if digest(clearance_raw) != PRIVATE_PLAN49_CLEARANCE_SHA256:
        raise RecoveryError("plan50-held-clearance-anchor-unavailable")
    clearance = json.loads(clearance_raw, object_pairs_hook=_unique)
    archive_ref = clearance.get("source_archive")
    if not isinstance(archive_ref, dict) or archive_ref.get("sha256") != PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256:
        raise RecoveryError("plan50-held-source-archive-anchor-unavailable")
    verify_historical_private_source_archive(ROOT / archive_ref["path"], archive_ref["sha256"],
        clearance.get("source_map"), deadline=deadline)
    pinned_anchors = ((PRIVATE_PLAN49_RESULT, PRIVATE_PLAN49_RESULT_SHA256),
        (PRIVATE_PLAN49_BATCHES, PRIVATE_PLAN49_BATCHES_SHA256),
        (PRIVATE_PLAN49_READINESS, PRIVATE_PLAN49_READINESS_SHA256),
        (PRIVATE_PLAN49_SOURCE_REVIEW, PRIVATE_PLAN49_SOURCE_REVIEW_SHA256),
        (PRIVATE_PLAN49_REPAIR, PRIVATE_PLAN49_REPAIR_SHA256))
    for anchor_path, anchor_sha in pinned_anchors:
        anchor_raw = _read_rooted_source(ROOT, anchor_path.relative_to(ROOT).as_posix(),
            limit=2*1024*1024, deadline=deadline)
        if digest(anchor_raw) != anchor_sha:
            raise RecoveryError("plan50-held-independent-anchor-unavailable")
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    lease_raw, lease_info = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(),
        limit=4096, deadline=deadline, with_stat=True)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or not stat.S_ISREG(lease_info.st_mode) or \
       lease_info.st_uid != os.getuid() or stat.S_IMODE(lease_info.st_mode) != 0o600 or lease_info.st_nlink != 1:
        raise RecoveryError("plan50-held-exact-lease-unavailable")
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4*1024*1024, deadline=deadline)
    if digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256:
        raise RecoveryError("plan50-ledger-prefix-unavailable")
    lease = json.loads(lease_raw, object_pairs_hook=_unique)
    if lease.get("schema") != "genewhip-private-route-reservation.v1" or \
       lease.get("owner") != PRIVATE_PLAN50_BATCH_ID or lease.get("state") != "held":
        raise RecoveryError("plan50-held-exact-lease-identity")
    if reason == "join-path":
        # The supplied candidate root is never opened. Authenticate only the pinned
        # canonical batch and record a finite allowlist classification for replay.
        _plan50_historical_anchors(route, canonical_root, deadline=deadline)
        try:
            supplied_root = private_route_cli_path(batch_root)
        except RecoveryError:
            supplied_root = None
        provided_batch_root = "expected-path" if supplied_root == canonical_root else "not-allowlisted"
    else:
        provided_batch_root = "expected-path"
    try:
        supplied_boot = private_route_cli_path(boot_evidence_path)
    except RecoveryError:
        supplied_boot = None
    provided_boot_path = "expected-path" if supplied_boot == PRIVATE_PLAN50_BOOT_EVIDENCE else "not-allowlisted"
    if reason == "join-path" and provided_batch_root != "not-allowlisted" and \
       provided_boot_path != "not-allowlisted":
        raise RecoveryError("plan50-held-path-failure-not-reproduced")
    paths = [PRIVATE_PLAN49_RESULT, PRIVATE_PLAN49_BATCHES, PRIVATE_PLAN49_CLEARANCE,
        PRIVATE_PLAN49_READINESS, PRIVATE_PLAN49_SOURCE_REVIEW, PRIVATE_PLAN49_REPAIR,
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID / "request-1.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID / "claims/claim-1.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID / "controller-process-1.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID / "controller-owner-1.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID / "session-1-launch-attempt.json",
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID / "session-1-owned-process.json",
        lease_path, route.ledger_path]
    observed = [_plan50_observed_path(path, deadline) for path in paths]
    ledger_observation = observed[-1]
    if ledger_observation["kind"] == "file":
        ledger_raw = _read_rooted_source(ROOT, ledger_observation["path"], limit=4*1024*1024, deadline=deadline)
        try:
            ledger_value = json.loads(ledger_raw, object_pairs_hook=_unique)
        except (ValueError, json.JSONDecodeError):
            ledger_value = None
        events = ledger_value.get("events") if isinstance(ledger_value, dict) else None
        if isinstance(events, list) and any(row.get("batch_id") == PRIVATE_PLAN50_BATCH_ID and
                row.get("event") == "plan50-reboot-reconciled" for row in events if isinstance(row, dict)):
            raise RecoveryError("plan50-held-ledger-already-reconciled")
    if os.path.lexists(output_path) or os.path.lexists(PRIVATE_PLAN50_FAILURE_RECEIPT) or \
       os.path.lexists(PRIVATE_PLAN50_REVIEW_ATTEMPT):
        raise RecoveryError("plan50-held-output-already-exists")
    original = {"expected": {"result": PRIVATE_PLAN49_RESULT_SHA256, "batches": PRIVATE_PLAN49_BATCHES_SHA256,
        "clearance": PRIVATE_PLAN49_CLEARANCE_SHA256, "readiness": PRIVATE_PLAN49_READINESS_SHA256,
        "source_review": PRIVATE_PLAN49_SOURCE_REVIEW_SHA256, "repair": PRIVATE_PLAN49_REPAIR_SHA256,
        "request": PRIVATE_PLAN49_REQUEST_SHA256, "claim": PRIVATE_PLAN49_CLAIM_SHA256,
        "lease": PRIVATE_PLAN49_LEASE_SHA256, "ledger": PRIVATE_PLAN49_LEDGER_SHA256},
        "observed": observed}
    receipt = {"schema": "genewhip-phase9-plan50-failure-observation.v1", "batch_id": PRIVATE_PLAN50_BATCH_ID,
        "profile": "exact-09-50-reboot-reconciliation", "reason": reason, "original_evidence": original,
        "expected_boot_path": PRIVATE_PLAN50_BOOT_EVIDENCE.relative_to(ROOT).as_posix(),
        "provided_batch_root": provided_batch_root,
        "provided_boot_path": provided_boot_path,
        "original_evidence_before_sha256": digest(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()),
        "original_evidence_after_sha256": digest(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()),
        "lease_before_sha256": digest(lease_raw), "lease_after_sha256": digest(lease_raw),
        "ledger_before_sha256": ledger_observation.get("sha256"), "ledger_after_sha256": ledger_observation.get("sha256"),
        "source_commit": review["source_commit"], "source_map_sha256": review["source_map_sha256"],
        "source_archive_sha256": review["archive_sha256"], "review_sha256": review["review_sha256"],
        "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"], "pending": False,
        "reconciliation_event_present": False}
    receipt_path = PRIVATE_PLAN50_FAILURE_RECEIPT
    if not receipt_path.parent.exists():
        receipt_path.parent.mkdir(parents=True, mode=0o700); receipt_path.parent.chmod(0o700)
    _write_private_exclusive(receipt_path, receipt)
    evidence = {"schema": "genewhip-phase9-plan50-held-evidence.v1", "reason": reason,
        "failure_receipt_sha256": digest(read_source(receipt_path)), "original_evidence": original,
        "original_evidence_before_sha256": receipt["original_evidence_before_sha256"],
        "original_evidence_after_sha256": receipt["original_evidence_after_sha256"],
        "lease_sha256": digest(lease_raw), "ledger_sha256": ledger_observation.get("sha256"),
        "review_sha256": review["review_sha256"], "source_commit": review["source_commit"],
        "source_map_sha256": review["source_map_sha256"], "source_archive_sha256": review["archive_sha256"],
        "test_transcript_sha256": review["test_transcript_sha256"],
        "role_report_sha256": review["role_report_sha256"], "lease_present": True,
        "acceptance_eligible": False, "native_hold": "preserved", "normal_exit": "unknown",
        "original_reap": "unknown", "original_app_child_identity": "unknown",
        "original_app_child_activity": "unknown"}
    record = {"schema": "genewhip-phase9-plan50-reconciliation.v1", "batch_id": PRIVATE_PLAN50_BATCH_ID,
        "status": "held-unresolved", "blocker": reason, "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    write_exclusive(output_path, record)
    return record


def _plan50_verify_review_blocked(record: dict, reconciliation_review_path: Path,
        route: PrivateRouteContext) -> dict:
    evidence = record.get("evidence")
    if record.get("blocker") != "review-blocked" or record.get("lease_disposition") != "held-exact-owned-lease" or \
       record.get("terminal_resolution") != "unknown" or not isinstance(evidence, dict) or \
       evidence.get("reason") != "review-blocked" or evidence.get("lease_present") is not True:
        raise RecoveryError("plan50-review-blocked-record-invalid")
    try:
        verify_plan50_reconciliation_review(reconciliation_review_path, allow_captured=True)
    except RecoveryError as exc:
        review_failure = str(exc)
    else:
        raise RecoveryError("plan50-review-blocked-no-longer-valid")
    if review_failure != evidence.get("review_failure"):
        raise RecoveryError("plan50-review-blocked-reason-not-reproduced")
    receipt_raw, receipt_info = _read_rooted_source(ROOT,
        PRIVATE_PLAN50_REVIEW_ATTEMPT.relative_to(ROOT).as_posix(), limit=512 * 1024,
        deadline=time.monotonic()+30, with_stat=True)
    if not stat.S_ISREG(receipt_info.st_mode) or receipt_info.st_uid != os.getuid() or \
       stat.S_IMODE(receipt_info.st_mode) != 0o600 or receipt_info.st_nlink != 1 or \
       digest(receipt_raw) != evidence.get("review_attempt_sha256"):
        raise RecoveryError("plan50-review-attempt-receipt-invalid")
    receipt = json.loads(receipt_raw, object_pairs_hook=_unique)
    if receipt != _plan50_review_attempt_facts(review_failure, deadline=time.monotonic()+60):
        raise RecoveryError("plan50-review-attempt-bindings-changed")
    anchors = _plan50_historical_anchors(route, PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID,
        deadline=time.monotonic()+60)
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    lease_raw = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(), limit=4096,
        deadline=time.monotonic()+30)
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4*1024*1024, deadline=time.monotonic()+30)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256 or \
       os.path.lexists(PRIVATE_PLAN50_BOOT_EVIDENCE) or \
       evidence.get("original_digests") != anchors["original_digests"] or \
       evidence.get("original_digests_before") != anchors["original_digests"] or \
       evidence.get("original_digests_after") != anchors["original_digests"] or \
       evidence.get("lease_sha256") != digest(lease_raw) or evidence.get("ledger_sha256") != digest(ledger_raw) or \
       evidence.get("ledger_prefix_sha256") != anchors["ledger_prefix_sha256"] or \
       evidence.get("ledger_prefix_event_count") != len(anchors["ledger"]["events"])-1 or \
       evidence.get("ledger_events_before_sha256") != digest(json.dumps(anchors["ledger"]["events"],
            sort_keys=True, separators=(",", ":")).encode()) or \
       evidence.get("ledger_events_after_sha256") != digest(json.dumps(anchors["ledger"]["events"],
            sort_keys=True, separators=(",", ":")).encode()):
        raise RecoveryError("plan50-review-blocked-originals-changed")
    expected = {"schema": "genewhip-phase9-plan50-reconciliation.v1", "batch_id": PRIVATE_PLAN50_BATCH_ID,
        "status": "held-unresolved", "blocker": "review-blocked", "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    if record != expected:
        raise RecoveryError("plan50-review-blocked-record-stale")
    return {"status": "verified-held-unresolved", "blocker": "review-blocked",
        "reservation": "held-exact-owned-lease", "terminal_resolution": "unknown",
        "normal_exit": "unknown", "original_reap": "unknown", "acceptance_eligible": False,
        "native_hold": "preserved", "record_sha256": digest(read_source(PRIVATE_PLAN50_RECONCILIATION))}


def _plan50_verify_join_held(record: dict, boot_evidence_path: Path, reconciliation_review_path: Path,
        route: PrivateRouteContext) -> dict:
    reason = record.get("blocker")
    if reason == "join-ledger":
        raise RecoveryError("plan50-ledger-prefix-unavailable")
    join_reasons = PRIVATE_PLAN50_BLOCKERS - {"boot-absent", "boot-malformed", "boot-disagreeing",
        "boot-contradictory", "boot-too-early", "review-blocked"}
    evidence = record.get("evidence")
    if reason not in join_reasons or record.get("lease_disposition") != "held-exact-owned-lease" or \
       record.get("terminal_resolution") != "unknown" or not isinstance(evidence, dict):
        raise RecoveryError("plan50-held-join-record-invalid")
    review = verify_plan50_reconciliation_review(reconciliation_review_path, allow_captured=True)
    if reason == "join-path":
        _plan50_historical_anchors(route, PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID,
            deadline=time.monotonic()+60)
    else:
        try:
            verify_plan50_reconciliation_inputs(PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID,
                route, boot_evidence_path=boot_evidence_path,
                reconciliation_review_path=reconciliation_review_path)
        except RecoveryError as exc:
            if _plan50_join_reason(exc) != reason:
                raise RecoveryError("plan50-held-join-reason-not-reproduced") from exc
        else:
            raise RecoveryError("plan50-held-join-no-longer-valid")
    receipt_raw, receipt_info = _read_rooted_source(ROOT,
        PRIVATE_PLAN50_FAILURE_RECEIPT.relative_to(ROOT).as_posix(), limit=512*1024,
        deadline=time.monotonic()+30, with_stat=True)
    if not stat.S_ISREG(receipt_info.st_mode) or receipt_info.st_uid != os.getuid() or \
       stat.S_IMODE(receipt_info.st_mode) != 0o600 or receipt_info.st_nlink != 1 or \
       digest(receipt_raw) != evidence.get("failure_receipt_sha256"):
        raise RecoveryError("plan50-held-join-receipt-invalid")
    receipt = json.loads(receipt_raw, object_pairs_hook=_unique)
    expected_relatives = [PRIVATE_PLAN49_RESULT.relative_to(ROOT).as_posix(),
        PRIVATE_PLAN49_BATCHES.relative_to(ROOT).as_posix(), PRIVATE_PLAN49_CLEARANCE.relative_to(ROOT).as_posix(),
        PRIVATE_PLAN49_READINESS.relative_to(ROOT).as_posix(), PRIVATE_PLAN49_SOURCE_REVIEW.relative_to(ROOT).as_posix(),
        PRIVATE_PLAN49_REPAIR.relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN50_BATCH_ID/"request-1.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN50_BATCH_ID/"claims/claim-1.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN50_BATCH_ID/"controller-process-1.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN50_BATCH_ID/"controller-owner-1.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN50_BATCH_ID/"session-1-launch-attempt.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"batches"/PRIVATE_PLAN50_BATCH_ID/"session-1-owned-process.json").relative_to(ROOT).as_posix(),
        (PRIVATE_INSTALL_ROOT/"route-reservation.json").relative_to(ROOT).as_posix(), route.ledger_path.relative_to(ROOT).as_posix()]
    expected_paths = [ROOT / relative for relative in expected_relatives]
    observed = [_plan50_observed_path(path, time.monotonic()+30) for path in expected_paths]
    lease_raw = _read_rooted_source(ROOT, expected_relatives[-2], limit=4096, deadline=time.monotonic()+30)
    clearance_raw = _read_rooted_source(ROOT, expected_relatives[2], limit=256*1024, deadline=time.monotonic()+30)
    clearance = json.loads(clearance_raw, object_pairs_hook=_unique)
    archive_ref = clearance.get("source_archive")
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or \
       receipt.get("schema") != "genewhip-phase9-plan50-failure-observation.v1" or \
       receipt.get("batch_id") != PRIVATE_PLAN50_BATCH_ID or receipt.get("reason") != reason or \
       receipt.get("original_evidence") != {"expected": {"result": PRIVATE_PLAN49_RESULT_SHA256,
            "batches": PRIVATE_PLAN49_BATCHES_SHA256, "clearance": PRIVATE_PLAN49_CLEARANCE_SHA256,
            "readiness": PRIVATE_PLAN49_READINESS_SHA256, "source_review": PRIVATE_PLAN49_SOURCE_REVIEW_SHA256,
            "repair": PRIVATE_PLAN49_REPAIR_SHA256, "request": PRIVATE_PLAN49_REQUEST_SHA256,
            "claim": PRIVATE_PLAN49_CLAIM_SHA256, "lease": PRIVATE_PLAN49_LEASE_SHA256,
            "ledger": PRIVATE_PLAN49_LEDGER_SHA256}, "observed": observed} or \
       receipt.get("expected_boot_path") != PRIVATE_PLAN50_BOOT_EVIDENCE.relative_to(ROOT).as_posix() or \
       receipt.get("provided_batch_root") not in ({"expected-path", "not-allowlisted"} if reason == "join-path"
            else {"expected-path"}) or \
       receipt.get("provided_boot_path") not in ({"expected-path", "not-allowlisted"} if reason == "join-path"
            else {"expected-path"}) or \
       (reason == "join-path" and receipt.get("provided_batch_root") != "not-allowlisted" and
            receipt.get("provided_boot_path") != "not-allowlisted") or \
       receipt.get("original_evidence_before_sha256") != digest(json.dumps(observed, sort_keys=True,
            separators=(",", ":")).encode()) or receipt.get("original_evidence_after_sha256") != \
            digest(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()) or \
       receipt.get("lease_before_sha256") != digest(lease_raw) or receipt.get("lease_after_sha256") != digest(lease_raw) or \
       receipt.get("source_commit") != review["source_commit"] or \
       receipt.get("source_map_sha256") != review["source_map_sha256"] or \
       receipt.get("source_archive_sha256") != review["archive_sha256"] or \
       receipt.get("review_sha256") != review["review_sha256"] or \
       receipt.get("test_transcript_sha256") != review["test_transcript_sha256"] or \
       receipt.get("role_report_sha256") != review["role_report_sha256"] or \
       receipt.get("pending") is not False or receipt.get("reconciliation_event_present") is not False:
        raise RecoveryError("plan50-held-join-evidence-drift")
    if not isinstance(archive_ref, dict) or archive_ref.get("sha256") != PRIVATE_PLAN49_SOURCE_ARCHIVE_SHA256:
        raise RecoveryError("plan50-held-source-archive-unavailable")
    verify_historical_private_source_archive(ROOT / archive_ref["path"], archive_ref["sha256"],
        clearance.get("source_map"), deadline=time.monotonic()+30)
    ledger_observation = observed[-1]
    if ledger_observation["kind"] == "file":
        ledger_raw = _read_rooted_source(ROOT, expected_relatives[-1], limit=4*1024*1024,
            deadline=time.monotonic()+30)
        try:
            parsed_ledger = json.loads(ledger_raw, object_pairs_hook=_unique)
        except (ValueError, json.JSONDecodeError):
            parsed_ledger = None
        rows = parsed_ledger.get("events") if isinstance(parsed_ledger, dict) else None
        if isinstance(rows, list) and any(isinstance(row, dict) and row.get("batch_id") == PRIVATE_PLAN50_BATCH_ID and
                row.get("event") == "plan50-reboot-reconciled" for row in rows):
            raise RecoveryError("plan50-held-join-ledger-mutated")
        ledger_digest = digest(ledger_raw)
    else:
        ledger_digest = None
    if receipt.get("ledger_before_sha256") != ledger_digest or receipt.get("ledger_after_sha256") != ledger_digest:
        raise RecoveryError("plan50-held-join-ledger-changed")
    expected = {"schema": "genewhip-phase9-plan50-reconciliation.v1", "batch_id": PRIVATE_PLAN50_BATCH_ID,
        "status": "held-unresolved", "blocker": reason, "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    if record != expected or os.path.lexists(PRIVATE_INSTALL_ROOT / "route-reservation.lock"):
        raise RecoveryError("plan50-held-join-record-stale")
    return {"status": "verified-held-unresolved", "blocker": reason,
        "reservation": "held-exact-owned-lease", "terminal_resolution": "unknown",
        "normal_exit": "unknown", "original_reap": "unknown", "acceptance_eligible": False,
        "native_hold": "preserved", "record_sha256": digest(read_source(PRIVATE_PLAN50_RECONCILIATION))}


def _plan50_inputs_match_pending(current: dict, recorded: dict) -> bool:
    if not isinstance(current, dict) or not isinstance(recorded, dict):
        return False
    ignored = {"lease_present", "ledger_prefix_event_count"}
    return all(current.get(key) == value for key, value in recorded.items() if key not in ignored) and \
       current.get("lease_present") in (True, False)


def _verify_reconciliation_inputs_for_profile(profile: ReconciliationProfile, batch_root: Path,
        route: PrivateRouteContext, boot_evidence_path: Path, review_path: Path, **kwargs) -> dict:
    if profile.profile in {"09-52", "09-55"}:
        return verify_plan52_reconciliation_inputs(batch_root, route, boot_evidence_path=boot_evidence_path,
            reconciliation_review_path=review_path, profile=profile, **kwargs)
    return verify_plan50_reconciliation_inputs(batch_root, route, boot_evidence_path=boot_evidence_path,
        reconciliation_review_path=review_path, **kwargs)


def reconcile_plan50_reboot_held_batch(batch_root: Path, route: PrivateRouteContext,
        boot_evidence_path: Path, output_path: Path, reconciliation_review_path: Path,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    if _reconciliation_profile_artifact_path(output_path, profile.reconciliation, profile) != profile.reconciliation:
        raise RecoveryError("reconciliation-output-path-invalid")
    output = profile.reconciliation
    resume = checked_json(output) if os.path.lexists(output) else None
    if resume is None:
        try:
            inputs = _verify_reconciliation_inputs_for_profile(profile, batch_root, route,
                boot_evidence_path, reconciliation_review_path)
        except RecoveryError as exc:
            if profile.profile in {"09-52", "09-55"}:
                # 09-52 only releases after the immediate chronology and all joins pass.
                # Unsupported/early/ambiguous input stops before writing any disposition.
                raise
            reason = str(exc)
            if reason.startswith("plan50-review-"):
                return _plan50_write_review_blocked(route, batch_root, reconciliation_review_path,
                    reason, output)
            if reason in {"boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early"}:
                return _plan50_write_boot_held_unresolved(route, batch_root, reconciliation_review_path,
                    reason, output)
            join_reason = _plan50_join_reason(exc)
            if join_reason is None:
                raise
            if join_reason == "join-ledger":
                # The original 09-48 ledger bytes are not independently archived.
                # A changed ledger cannot prove its prior event prefix, so keep HOLD
                # and return a controlled unverified stop instead of attesting history.
                raise RecoveryError("plan50-ledger-prefix-unavailable") from exc
            return _plan50_write_join_held_unresolved(route, batch_root, boot_evidence_path,
                reconciliation_review_path, join_reason, output)
    else:
        if not isinstance(resume, dict) or resume.get("schema") != f"{profile.schema_prefix}-reconciliation.v1" or \
           resume.get("batch_id") != profile.batch_id or resume.get("status") != "release-pending":
            raise RecoveryError("plan50-reconciliation-output-exists")
        inputs = resume.get("evidence")
        current = _verify_reconciliation_inputs_for_profile(profile, batch_root, route,
            boot_evidence_path, reconciliation_review_path, allow_released=True, expected_evidence=inputs)
        if not _plan50_inputs_match_pending(current, inputs) or _plan50_reconciliation_value(inputs,
                "release-pending", profile) != resume:
            raise RecoveryError("plan50-pending-input-drift")
    deadline = time.monotonic() + 60
    with private_exact_batch_directory_fds(batch_root, route, profile.batch_id) as (install_fd, batch_fd):
        request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
        request = json.loads(request_raw, object_pairs_hook=_unique)
        token = request["reservation_token"]
        with _route_reservation_mutation_lock_fd(install_fd):
            with private_batch_ledger_mutation_lock(route.ledger_path):
                live = _verify_reconciliation_inputs_for_profile(profile, batch_root, route,
                    boot_evidence_path, reconciliation_review_path, allow_released=resume is not None,
                    expected_evidence=inputs if resume is not None else None)
                if resume is None and live != inputs or resume is not None and not _plan50_inputs_match_pending(live, inputs):
                    raise RecoveryError("plan50-inputs-changed-under-lock")
                events = private_batch_ledger_events(route.ledger_path, deadline=deadline)
                event = _plan50_reconciliation_event(inputs, profile)
                event_name = f"plan{profile.profile[3:]}-reboot-reconciled"
                existing = [row for row in events if row.get("batch_id") == profile.batch_id and
                    row.get("event") == event_name]
                if existing and (len(existing) != 1 or existing[0] != event or events[-1] != event):
                    raise RecoveryError("plan50-ledger-event-drift")
                if not existing and (not events or events[-1] != inputs["prepared_event"]):
                    raise RecoveryError("plan50-ledger-tail-invalid")
                lease_path = route.install_root / "route-reservation.json"
                lease_exists = os.path.lexists(lease_path)
                if resume is not None and not lease_exists and not existing:
                    raise RecoveryError("plan50-pending-lease-absent-without-event")
                if lease_exists:
                    _validate_route_reservation_fd(install_fd, profile.batch_id, token)
                elif resume is None:
                    raise RecoveryError("plan50-exact-lease-absent-before-release")
                ledger_info = route.ledger_path.lstat()
                if not stat.S_ISREG(ledger_info.st_mode) or ledger_info.st_uid != os.getuid() or \
                   ledger_info.st_nlink != 1 or stat.S_IMODE(ledger_info.st_mode) != 0o600:
                    raise RecoveryError("plan50-ledger-file-unsafe")
                ledger_identity = (ledger_info.st_dev, ledger_info.st_ino)
                if resume is None:
                    write_exclusive(output, _plan50_reconciliation_value(inputs, "release-pending", profile))
                if not existing:
                    append_private_batch_event_preserving_history(event, route.ledger_path)
                    ledger_info = route.ledger_path.lstat()
                    ledger_identity = (ledger_info.st_dev, ledger_info.st_ino)
                def before_unlink() -> None:
                    latest = _verify_reconciliation_inputs_for_profile(profile, batch_root, route,
                        boot_evidence_path, reconciliation_review_path, allow_released=True, expected_evidence=inputs)
                    if not _plan50_inputs_match_pending(latest, inputs):
                        raise RecoveryError("plan50-inputs-changed-before-release")
                    ledger_now = route.ledger_path.lstat()
                    current_events = private_batch_ledger_events(route.ledger_path, deadline=deadline)
                    if (ledger_now.st_dev, ledger_now.st_ino) != ledger_identity or \
                       not current_events or current_events[-1] != event:
                        raise RecoveryError("plan50-ledger-changed-before-release")
                    lease_raw = _read_rooted_source(ROOT, lease_path.relative_to(ROOT).as_posix(),
                        limit=4096, deadline=deadline)
                    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256:
                        raise RecoveryError("plan50-exact-lease-changed-before-release")
                if os.path.lexists(lease_path):
                    _release_route_reservation_fd(install_fd, profile.batch_id, token,
                        mutation_lock_held=True, pre_unlink_check=before_unlink)
                if os.path.lexists(lease_path):
                    raise RecoveryError("plan50-exact-lease-still-present")
                final = _plan50_reconciliation_value(inputs, "reconciled-released", profile)
                write_replace(output, final)
                return final


def _plan50_verify_boot_held(record: dict, boot_evidence_path: Path,
        reconciliation_review_path: Path, route: PrivateRouteContext) -> dict:
    reason = record.get("blocker")
    if reason not in {"boot-absent", "boot-malformed", "boot-disagreeing", "boot-contradictory", "boot-too-early"} or \
       record.get("lease_disposition") != "held-exact-owned-lease" or \
       record.get("terminal_resolution") != "unknown":
        raise RecoveryError("plan50-held-record-invalid")
    evidence = record.get("evidence")
    if not isinstance(evidence, dict) or evidence.get("reason") != reason or \
       evidence.get("lease_present") is not True or evidence.get("acceptance_eligible") is not False or \
       evidence.get("native_hold") != "preserved" or evidence.get("normal_exit") != "unknown" or \
       evidence.get("original_reap") != "unknown":
        raise RecoveryError("plan50-held-evidence-invalid")
    failure_raw = _read_rooted_source(ROOT, PRIVATE_PLAN50_FAILURE_RECEIPT.relative_to(ROOT).as_posix(),
        limit=256 * 1024, deadline=time.monotonic()+30)
    if digest(failure_raw) != evidence.get("failure_receipt_sha256"):
        raise RecoveryError("plan50-held-failure-receipt-digest")
    receipt = json.loads(failure_raw, object_pairs_hook=_unique)
    if not isinstance(receipt, dict) or receipt.get("schema") != "genewhip-phase9-plan50-failure-observation.v1" or \
       receipt.get("batch_id") != PRIVATE_PLAN50_BATCH_ID or receipt.get("profile") != "exact-09-50-reboot-reconciliation" or \
       receipt.get("reason") != reason or receipt.get("pending") is not False or \
       receipt.get("reconciliation_event_present") is not False:
        raise RecoveryError("plan50-held-failure-receipt-invalid")
    review = verify_plan50_reconciliation_review(reconciliation_review_path, allow_captured=True)
    anchors = _plan50_historical_anchors(route, PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_PLAN50_BATCH_ID,
        deadline=time.monotonic()+60)
    lease_raw = _read_rooted_source(ROOT, (PRIVATE_INSTALL_ROOT / "route-reservation.json").relative_to(ROOT).as_posix(),
        limit=4096, deadline=time.monotonic()+30)
    ledger_raw = _read_rooted_source(ROOT, route.ledger_path.relative_to(ROOT).as_posix(),
        limit=4 * 1024 * 1024, deadline=time.monotonic()+30)
    observed = _plan50_observed_boot_identity(time.monotonic()+30)
    if digest(lease_raw) != PRIVATE_PLAN49_LEASE_SHA256 or digest(ledger_raw) != PRIVATE_PLAN49_LEDGER_SHA256 or \
       observed != receipt.get("observed_boot") or receipt.get("lease_before_sha256") != digest(lease_raw) or \
       receipt.get("lease_after_sha256") != digest(lease_raw) or receipt.get("ledger_before_sha256") != digest(ledger_raw) or \
       receipt.get("ledger_after_sha256") != digest(ledger_raw) or \
       receipt.get("original_digests") != anchors["original_digests"] or \
       receipt.get("original_digests_before") != anchors["original_digests"] or \
       receipt.get("original_digests_after") != anchors["original_digests"] or \
       receipt.get("ledger_prefix_sha256") != anchors["ledger_prefix_sha256"] or \
       receipt.get("ledger_prefix_event_count") != len(anchors["ledger"]["events"])-1 or \
       receipt.get("ledger_events_before_sha256") != digest(json.dumps(anchors["ledger"]["events"],
            sort_keys=True, separators=(",", ":")).encode()) or \
       receipt.get("ledger_events_after_sha256") != digest(json.dumps(anchors["ledger"]["events"],
            sort_keys=True, separators=(",", ":")).encode()) or \
       receipt.get("source_commit") != review["source_commit"] or \
       receipt.get("source_map_sha256") != review["source_map_sha256"] or \
       receipt.get("source_archive_sha256") != review["archive_sha256"] or \
       receipt.get("review_sha256") != review["review_sha256"] or \
       receipt.get("test_transcript_sha256") != review["test_transcript_sha256"] or \
       receipt.get("role_report_sha256") != review["role_report_sha256"]:
        raise RecoveryError("plan50-held-originals-changed")
    try:
        _plan50_boot_inputs(boot_evidence_path, anchors, review, deadline=time.monotonic()+30)
    except RecoveryError as exc:
        if str(exc) != reason:
            raise RecoveryError("plan50-held-reason-not-reproduced") from exc
    else:
        raise RecoveryError("plan50-held-reason-no-longer-valid")
    expected = {"schema": "genewhip-phase9-plan50-reconciliation.v1", "batch_id": PRIVATE_PLAN50_BATCH_ID,
        "status": "held-unresolved", "blocker": reason, "lease_disposition": "held-exact-owned-lease",
        "terminal_resolution": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "original_app_child_identity": "unknown", "original_app_child_activity": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "evidence": evidence}
    if record != expected or os.path.lexists(PRIVATE_INSTALL_ROOT / "route-reservation.lock"):
        raise RecoveryError("plan50-held-record-stale")
    return {"status": "verified-held-unresolved", "blocker": reason,
        "reservation": "held-exact-owned-lease", "terminal_resolution": "unknown",
        "normal_exit": "unknown", "original_reap": "unknown", "acceptance_eligible": False,
        "native_hold": "preserved", "record_sha256": digest(read_source(PRIVATE_PLAN50_RECONCILIATION))}


def verify_plan50_reconciliation(record_path: Path, boot_evidence_path: Path,
        reconciliation_review_path: Path, route: PrivateRouteContext,
        profile: ReconciliationProfile = PLAN50_RECONCILIATION_PROFILE) -> dict:
    if _reconciliation_profile_artifact_path(record_path, profile.reconciliation, profile) != profile.reconciliation:
        raise RecoveryError("reconciliation-record-path-invalid")
    record = checked_json(profile.reconciliation)
    if isinstance(record, dict) and record.get("status") == "held-unresolved":
        if profile.profile in {"09-52", "09-55"}:
            raise RecoveryError("plan52-held-disposition-not-written-by-unsupported-branch")
        if record.get("blocker") == "review-blocked":
            return _plan50_verify_review_blocked(record, reconciliation_review_path, route)
        if str(record.get("blocker", "")).startswith("join-"):
            return _plan50_verify_join_held(record, boot_evidence_path, reconciliation_review_path, route)
        return _plan50_verify_boot_held(record, boot_evidence_path, reconciliation_review_path, route)
    if not isinstance(record, dict) or record.get("schema") != f"{profile.schema_prefix}-reconciliation.v1" or \
       record.get("batch_id") != profile.batch_id or \
       record.get("status") not in {"release-pending", "reconciled-released"} or \
       record.get("acceptance_eligible") is not False or record.get("native_hold") != "preserved":
        raise RecoveryError("plan50-reconciliation-record-invalid")
    batch_root = private_route_historical_batch_root(route, profile.batch_id)
    current = _verify_reconciliation_inputs_for_profile(profile, batch_root, route,
        boot_evidence_path, reconciliation_review_path, allow_released=True,
        expected_evidence=record.get("evidence"), saved_verification=True)
    evidence = record.get("evidence")
    if not _plan50_inputs_match_pending(current, evidence):
        raise RecoveryError("plan50-reconciliation-evidence-drift")
    events = private_batch_ledger_events(route.ledger_path)
    event = _plan50_reconciliation_event(evidence, profile)
    event_rows = [row for row in events if row.get("batch_id") == profile.batch_id and
        row.get("event") == f"plan{profile.profile[3:]}-reboot-reconciled"]
    lease_exists = os.path.lexists(route.install_root / "route-reservation.json")
    if record["status"] == "release-pending":
        if _plan50_reconciliation_value(evidence, "release-pending", profile) != record or \
           (event_rows and (len(event_rows) != 1 or event_rows[0] != event or events[-1] != event)) or \
           (not lease_exists and not event_rows):
            raise RecoveryError("plan50-reconciliation-pending-invalid")
        return {"status": "verified-pending", "reservation": "exact-owned-lease-release-pending",
            "lease_present": lease_exists, "acceptance_eligible": False, "native_hold": "preserved",
            "record_sha256": digest(read_source(record_path))}
    if record.get("lease_disposition") != "verified-released" or lease_exists or \
       _plan50_reconciliation_value(evidence, "reconciled-released", profile) != record or \
       not events or events[-1] != event or len(event_rows) != 1 or event_rows[0] != event:
        raise RecoveryError("plan50-reconciliation-ledger-event-invalid")
    return {"status": "verified-released", "reservation": "released-exact-owned-lease",
        "terminal_resolution": "terminated-by-host-reboot", "normal_exit": "unknown", "original_reap": "unknown",
        "acceptance_eligible": False, "native_hold": "preserved", "record_sha256": digest(read_source(record_path))}


def verify_plan52_reconciliation(record_path: Path, boot_evidence_path: Path,
        reconciliation_review_path: Path, route: PrivateRouteContext) -> dict:
    return verify_plan50_reconciliation(record_path, boot_evidence_path, reconciliation_review_path,
        route, profile=PLAN52_RECONCILIATION_PROFILE)



def _private_reboot_reconciliation_event(inputs: dict) -> dict:
    facts = {key: value for key, value in inputs.items() if key not in {"reservation_token", "token"}}
    return {"event": "dispatch-hold-reboot-reconciled", "batch_id": PRIVATE_REBOOT_BATCH_ID,
        "outcome": "no-go", "status": "no-go", "acceptance_eligible": False,
        "terminal_resolution": "terminated-by-host-reboot", "app_child_identity": "unknown",
        "app_child_activity": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "evidence_sha256": digest(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode())}


def _private_reboot_reconciliation_value(inputs: dict, status: str) -> dict:
    event = _private_reboot_reconciliation_event(inputs)
    # Keep the complete source evidence nested. Flatten only non-envelope fields
    # so its schema/status cannot overwrite the transaction's own state.
    public = {key: value for key, value in inputs.items() if key not in {"reservation_token", "token"}}
    flat_public = {key: value for key, value in public.items() if key not in {"schema", "status"}}
    return {"schema": "genewhip-phase9-reboot-reconciliation.v1", "batch_id": PRIVATE_REBOOT_BATCH_ID,
        "status": status, "outcome": "no-go", "acceptance_eligible": False, "native_hold": "preserved",
        "terminal_resolution": "terminated-by-host-reboot", "app_child_identity": "unknown",
        "app_child_activity": "unknown", "normal_exit": "unknown", "original_reap": "unknown",
        "reservation": "release-pending" if status == "release-pending" else "released-exact-owned-lease",
        "reconciliation_event_sha256": digest(json.dumps(event, sort_keys=True,
            separators=(",", ":")).encode()), "evidence": public, **flat_public}


def _parse_private_boot_minute(raw: bytes, capture: _datetime.datetime) -> _datetime.datetime:
    match = re.search(rb"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2})(?:\s+(\d{4}))?\b", raw)
    if match is None:
        raise RecoveryError("reboot-time-transcript-unparseable")
    month = _datetime.datetime.strptime(match.group(1).decode(), "%b").month
    day, hour, minute = (int(match.group(index)) for index in (2, 3, 4))
    explicit_year = int(match.group(5)) if match.group(5) else None
    years = (explicit_year,) if explicit_year is not None else (capture.year, capture.year - 1)
    candidates = []
    for year in years:
        try:
            parsed = _datetime.datetime(year, month, day, hour, minute, tzinfo=capture.tzinfo)
        except ValueError:
            continue
        if 0 <= (capture - parsed).total_seconds() <= 180 * 86400:
            candidates.append(parsed)
    if len(candidates) != 1:
        raise RecoveryError("reboot-time-year-ambiguous")
    return candidates[0]


def _private_reboot_inputs_match_pending(current: dict, recorded: dict) -> bool:
    fixed_fields = set(recorded) - {"artifact_count", "artifact_roster_sha256", "artifact_roster", "lease_present"}
    if any(current.get(key) != recorded.get(key) for key in fixed_fields):
        return False
    old_roster = recorded.get("artifact_roster")
    new_roster = current.get("artifact_roster")
    if not isinstance(old_roster, list) or not isinstance(new_roster, list):
        return False
    volatile = {"build/phase9-private-retroarch/route-reservation.json",
        PRIVATE_BATCH_LEDGER.relative_to(ROOT).as_posix()}
    old_stable = [item for item in old_roster if item.get("path") not in volatile]
    new_stable = [item for item in new_roster if item.get("path") not in volatile]
    if old_stable != new_stable:
        return False
    old_lease = [item for item in old_roster if item.get("path") ==
        "build/phase9-private-retroarch/route-reservation.json"]
    return (current.get("lease_present") is True and len(old_lease) == 1) or \
        (current.get("lease_present") is False and len(old_lease) == 1)


def reconcile_private_reboot_held_batch(batch_root: Path, route: PrivateRouteContext,
        boot_evidence_path: Path, output_path: Path) -> dict:
    """Commit an exact, boot-bound release transaction; uncertainty leaves the lease held."""
    output = _route_artifact_path(output_path, PRIVATE_REBOOT_RECONCILIATION)
    if output != PRIVATE_REBOOT_RECONCILIATION:
        raise RecoveryError("reboot-reconciliation-output-path-invalid")
    resume = checked_json(output) if os.path.lexists(output) else None
    if resume is not None and (resume.get("schema") != "genewhip-phase9-reboot-reconciliation.v1" or
            resume.get("batch_id") != PRIVATE_REBOOT_BATCH_ID or resume.get("status") != "release-pending" or
            resume.get("acceptance_eligible") is not False):
        raise RecoveryError("reboot-reconciliation-output-exists")
    if resume is None:
        inputs = verify_private_reboot_reconciliation_inputs(batch_root, route,
            boot_evidence_path=boot_evidence_path)
    else:
        inputs = resume.get("evidence")
        if not isinstance(inputs, dict) or inputs.get("lease_present") is not True:
            raise RecoveryError("reboot-pending-evidence-invalid")
        latest = verify_private_reboot_reconciliation_inputs(batch_root, route,
            boot_evidence_path=boot_evidence_path, allow_released=True, allow_reconciled_event=True)
        if not _private_reboot_inputs_match_pending(latest, inputs):
            raise RecoveryError("reboot-pending-inputs-drift")
        if _private_reboot_reconciliation_value(inputs, "release-pending") != resume:
            raise RecoveryError("reboot-pending-record-drift")
    deadline = time.monotonic() + 60
    with private_exact_batch_directory_fds(batch_root, route, PRIVATE_REBOOT_BATCH_ID) as (install_fd, batch_fd):
        request_raw = _archive_file_read(batch_fd, "request-1.json", limit=256 * 1024, deadline=deadline)
        request = json.loads(request_raw, object_pairs_hook=_unique)
        token = request["reservation_token"]
        try:
            os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
            lease_present = True
        except FileNotFoundError:
            lease_present = False
        if lease_present:
            _validate_route_reservation_fd(install_fd, PRIVATE_REBOOT_BATCH_ID, token)
        elif resume is None:
            raise RecoveryError("reboot-exact-lease-absent-before-release")
        with _route_reservation_mutation_lock_fd(install_fd):
            with private_batch_ledger_mutation_lock(route.ledger_path):
                current = verify_private_reboot_reconciliation_inputs(batch_root, route,
                    boot_evidence_path=boot_evidence_path, allow_released=resume is not None,
                    allow_reconciled_event=resume is not None)
                if (not _private_reboot_inputs_match_pending(current, inputs) if resume is not None
                        else current != inputs):
                    raise RecoveryError("reboot-inputs-changed-under-lock")
                events = private_batch_ledger_events(route.ledger_path)
                event = _private_reboot_reconciliation_event(inputs)
                existing = [item for item in events if item.get("batch_id") == PRIVATE_REBOOT_BATCH_ID and
                    item.get("event") == "dispatch-hold-reboot-reconciled"]
                if existing:
                    if len(existing) != 1 or existing[0] != event or events[-1] != event:
                        raise RecoveryError("reboot-ledger-tail-invalid")
                elif not events or events[-1].get("event") != "prepared" or \
                     events[-1].get("batch_id") != PRIVATE_REBOOT_BATCH_ID or \
                     events[-1].get("result_sha256") != PRIVATE_REBOOT_REQUEST_SHA256:
                    raise RecoveryError("reboot-ledger-tail-invalid")
                ledger_info = route.ledger_path.lstat()
                if not stat.S_ISREG(ledger_info.st_mode) or ledger_info.st_uid != os.getuid() or \
                   stat.S_IMODE(ledger_info.st_mode) != 0o600 or ledger_info.st_nlink != 1:
                    raise RecoveryError("reboot-ledger-file-unsafe")
                ledger_identity = (ledger_info.st_dev, ledger_info.st_ino)
                pending = _private_reboot_reconciliation_value(inputs, "release-pending")
                if resume is None:
                    write_exclusive(output, pending)
                if not existing:
                    append_private_batch_event_preserving_history(event, route.ledger_path)
                    ledger_info = route.ledger_path.lstat()
                    ledger_identity = (ledger_info.st_dev, ledger_info.st_ino)
                def recheck_before_unlink() -> None:
                    latest = verify_private_reboot_reconciliation_inputs(batch_root, route,
                        boot_evidence_path=boot_evidence_path, allow_reconciled_event=True)
                    if not _private_reboot_inputs_match_pending(latest, inputs):
                        raise RecoveryError("reboot-inputs-changed-before-release")
                    now = route.ledger_path.lstat()
                    ledger_now = private_batch_ledger_events(route.ledger_path)
                    if (now.st_dev, now.st_ino) != ledger_identity or not ledger_now or ledger_now[-1] != event:
                        raise RecoveryError("reboot-ledger-changed-before-release")
                if os.path.lexists(PRIVATE_INSTALL_ROOT / "route-reservation.json"):
                    _release_route_reservation_fd(install_fd, PRIVATE_REBOOT_BATCH_ID, token,
                        mutation_lock_held=True, pre_unlink_check=recheck_before_unlink)
                try:
                    os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise RecoveryError("reboot-exact-lease-still-present")
                final = _private_reboot_reconciliation_value(inputs, "reconciled-released")
                write_replace(output, final)
                return final


def verify_private_reboot_reconciliation(record_path: Path, boot_evidence_path: Path,
        route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    path = _route_artifact_path(record_path, PRIVATE_REBOOT_RECONCILIATION)
    if path != PRIVATE_REBOOT_RECONCILIATION:
        raise RecoveryError("reboot-reconciliation-record-path-invalid")
    record = checked_json(path)
    evidence = record.get("evidence") if isinstance(record, dict) else None
    if not isinstance(evidence, dict) or evidence.get("lease_present") is not True:
        raise RecoveryError("reboot-reconciliation-evidence-missing")
    if record.get("status") == "release-pending":
        live_pending = verify_private_reboot_reconciliation_inputs(
            PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_REBOOT_BATCH_ID, route,
            boot_evidence_path=boot_evidence_path, allow_released=True, allow_reconciled_event=True)
        if os.path.lexists(PRIVATE_INSTALL_ROOT / "route-reservation.json") or \
           not _private_reboot_inputs_match_pending(live_pending, evidence):
            raise RecoveryError("reboot-pending-not-ready-to-settle")
        pending_value = _private_reboot_reconciliation_value(evidence, "release-pending")
        if record != pending_value:
            raise RecoveryError("reboot-pending-record-stale")
        # A pending record is promotable only after the exact ledger tail and
        # immutable prefix have been revalidated. Otherwise a missing or
        # replaced event could turn lease absence alone into false completion.
        pending_events = private_batch_ledger_events(route.ledger_path)
        pending_event = _private_reboot_reconciliation_event(evidence)
        pending_request = json.loads(read_source(PRIVATE_INSTALL_ROOT / "batches" /
            PRIVATE_REBOOT_BATCH_ID / "request-1.json"), object_pairs_hook=_unique)
        expected_prepared = {"event": "prepared", "batch_id": PRIVATE_REBOOT_BATCH_ID,
            "status": "pending", "source_sha256": pending_request.get("expected", {}).get("source_sha256"),
            "result_sha256": PRIVATE_REBOOT_REQUEST_SHA256, "launch_state": "not_invoked"}
        if len(pending_events) != 13 or pending_events[-1] != pending_event or \
           pending_events[-2] != expected_prepared or \
           digest(json.dumps(pending_events[:-2], sort_keys=True, separators=(",", ":")).encode()) != \
                evidence.get("ledger_prefix_sha256") or evidence.get("ledger_prefix_event_count") != 11:
            raise RecoveryError("reboot-reconciliation-ledger-chain-invalid")
        pending_roster = evidence.get("artifact_roster")
        live_roster = live_pending.get("artifact_roster")
        ledger_rel = route.ledger_path.relative_to(ROOT).as_posix()
        lease_rel = "build/phase9-private-retroarch/route-reservation.json"
        if not isinstance(pending_roster, list) or not isinstance(live_roster, list):
            raise RecoveryError("reboot-artifact-roster-missing")
        stable_pending = [item for item in pending_roster if item.get("path") not in {lease_rel, ledger_rel}]
        if len(stable_pending) != len(pending_roster) - 2 or stable_pending != live_roster:
            raise RecoveryError("reboot-artifact-roster-changed-after-release")
        write_replace(path, _private_reboot_reconciliation_value(evidence, "reconciled-released"))
        record = checked_json(path)
    live = verify_private_reboot_reconciliation_inputs(
        PRIVATE_INSTALL_ROOT / "batches" / PRIVATE_REBOOT_BATCH_ID, route,
        boot_evidence_path=boot_evidence_path, allow_released=True, allow_reconciled_event=True)
    lease_path = PRIVATE_INSTALL_ROOT / "route-reservation.json"
    if os.path.lexists(lease_path):
        raise RecoveryError("reboot-exact-lease-not-absent")
    old_roster = evidence.get("artifact_roster")
    current_roster = live.get("artifact_roster")
    lease_rel = "build/phase9-private-retroarch/route-reservation.json"
    if not isinstance(old_roster, list) or not isinstance(current_roster, list):
        raise RecoveryError("reboot-artifact-roster-missing")
    ledger_rel = route.ledger_path.relative_to(ROOT).as_posix()
    prior_without_lease = [item for item in old_roster if item.get("path") not in {lease_rel, ledger_rel}]
    if len(prior_without_lease) != len(old_roster) - 2 or prior_without_lease != current_roster:
        raise RecoveryError("reboot-artifact-roster-changed-after-release")
    expected = _private_reboot_reconciliation_value(evidence, "reconciled-released")
    if record != expected:
        raise RecoveryError("reboot-reconciliation-record-stale")
    events = private_batch_ledger_events(route.ledger_path)
    event = _private_reboot_reconciliation_event(evidence)
    if len(events) != 13 or events[-1] != event or \
       events[-2] != {"event": "prepared", "batch_id": PRIVATE_REBOOT_BATCH_ID, "status": "pending",
            "source_sha256": json.loads(read_source(PRIVATE_INSTALL_ROOT / "batches" /
                PRIVATE_REBOOT_BATCH_ID / "request-1.json")) .get("expected", {}).get("source_sha256"),
            "result_sha256": PRIVATE_REBOOT_REQUEST_SHA256, "launch_state": "not_invoked"}:
        raise RecoveryError("reboot-reconciliation-ledger-chain-invalid")
    if digest(json.dumps(events[:-2], sort_keys=True, separators=(",", ":")).encode()) != \
       evidence.get("ledger_prefix_sha256") or evidence.get("ledger_prefix_event_count") != 11:
        raise RecoveryError("reboot-reconciliation-original-chain-changed")
    return {"schema": record["schema"], "status": "reconciled-released", "outcome": "no-go",
        "acceptance_eligible": False, "native_hold": "preserved", "app_child_identity": "unknown",
        "app_child_activity": "unknown", "normal_exit": "unknown", "original_reap": "unknown"}


def _dispatch_hold_reconciliation_value(facts: dict, status: str) -> dict:
    event = _dispatch_hold_ledger_event(facts)
    public = _dispatch_hold_public_facts(facts)
    evidence_sha = digest(json.dumps(public, sort_keys=True, separators=(",", ":")).encode())
    return {"schema": "phase9-private-dispatch-hold-reconciliation.v1",
        "batch_id": PRIVATE_DISPATCH_HOLD_BATCH_ID, "status": status, "outcome": "no-go",
        "acceptance_eligible": False, "native_hold": "preserved",
        "historical_receipt_schema": "private-native-dispatch-hold.v1",
        "controller_dispatch": "returned-09-38-legacy-no-go", "controller_terminal": "confirmed",
        "controller_reap": "confirmed", "retroarch_terminal": "unknown", "retroarch_reap": "unknown",
        "permission_queries": "not-reached", "claim_state": "available",
        "reservation": "exact-owned-lease-release-pending" if status == "release-pending" else
            "released-exact-owned-lease", **public,
        "reconciliation_event_sha256": digest(json.dumps(event, sort_keys=True,
            separators=(",", ":")).encode()), "evidence_sha256": evidence_sha}


def reconcile_private_dispatch_hold_reservation(batch_root: Path,
        route: PrivateRouteContext | None = None, output_path: Path | None = None) -> dict:
    route = private_route_context(route)
    output = output_path if output_path is not None else PRIVATE_DISPATCH_HOLD_RECONCILIATION
    resume = None
    pending_active = False
    if os.path.lexists(output):
        resume = checked_json(output)
        if resume.get("schema") != "phase9-private-dispatch-hold-reconciliation.v1" or \
           resume.get("batch_id") != PRIVATE_DISPATCH_HOLD_BATCH_ID or \
           resume.get("status") not in {"release-pending", "held-unresolved"} or \
           resume.get("acceptance_eligible") is not False:
            raise RecoveryError("dispatch-hold-reconciliation-output-exists")
    descriptors = None
    try:
        verify_private_route_readiness(route)
        descriptors = private_dispatch_hold_directory_fds(batch_root, route)
        install_fd, batch_fd = descriptors.__enter__()
        pending_resume = resume is not None and resume.get("status") == "release-pending"
        try:
            os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
            lease_present = True
        except FileNotFoundError:
            lease_present = False
        if not pending_resume and not lease_present:
            raise RecoveryError("dispatch-hold-reservation-absent-before-pending")
        facts = _private_dispatch_hold_inputs_from_fds(batch_root, route, install_fd, batch_fd,
            require_lease=lease_present, check_reservation_absent=not lease_present,
            allow_disposition=True)
        pending = _dispatch_hold_reconciliation_value(facts, "release-pending")
        if pending_resume and any(resume.get(key) != value for key, value in pending.items()
                                  if key != "status" and key != "reservation"):
            raise RecoveryError("dispatch-hold-pending-record-stale")
        with _route_reservation_mutation_lock_fd(install_fd):
            with private_batch_ledger_mutation_lock(route.ledger_path):
                current = _private_dispatch_hold_inputs_from_fds(batch_root, route, install_fd, batch_fd,
                    require_lease=lease_present, check_reservation_absent=not lease_present,
                    allow_disposition=True)
                if _dispatch_hold_public_facts(current) != _dispatch_hold_public_facts(facts):
                    raise RecoveryError("dispatch-hold-inputs-changed-under-lock")
                events = private_batch_ledger_events(route.ledger_path)
                event = _dispatch_hold_ledger_event(current)
                old = [item for item in events if item.get("batch_id") == PRIVATE_DISPATCH_HOLD_BATCH_ID and
                       item.get("event") == event["event"]]
                if old and (len(old) != 1 or old[0] != event or events[-1] != event):
                    raise RecoveryError("dispatch-hold-ledger-reconciliation-drift")
                if not old:
                    if any(item.get("batch_id") == PRIVATE_DISPATCH_HOLD_BATCH_ID for item in events) and \
                       events[-1].get("batch_id") != PRIVATE_DISPATCH_HOLD_BATCH_ID:
                        raise RecoveryError("dispatch-hold-ledger-order-drift")
                    events.append(event)
                    write_replace(route.ledger_path, {"schema": "phase9-private-route-batch-ledger.v1",
                        "events": events})
                ledger_info = route.ledger_path.lstat()
                if not stat.S_ISREG(ledger_info.st_mode) or ledger_info.st_uid != os.getuid() or \
                   stat.S_IMODE(ledger_info.st_mode) != 0o600 or ledger_info.st_nlink != 1:
                    raise RecoveryError("dispatch-hold-ledger-file-unsafe")
                ledger_identity = (ledger_info.st_dev, ledger_info.st_ino)
                def assert_ledger_unchanged() -> None:
                    latest_events = private_batch_ledger_events(route.ledger_path)
                    latest = route.ledger_path.lstat()
                    matches = [item for item in latest_events if item.get("batch_id") ==
                        PRIVATE_DISPATCH_HOLD_BATCH_ID and item.get("event") == event["event"]]
                    if len(matches) != 1 or matches[0] != event or latest_events[-1] != event or \
                       not stat.S_ISREG(latest.st_mode) or latest.st_uid != os.getuid() or \
                       stat.S_IMODE(latest.st_mode) != 0o600 or latest.st_nlink != 1 or \
                       (latest.st_dev, latest.st_ino) != ledger_identity:
                        raise RecoveryError("dispatch-hold-ledger-replaced-before-release")
                current = _private_dispatch_hold_inputs_from_fds(batch_root, route, install_fd, batch_fd,
                    require_lease=lease_present, check_reservation_absent=not lease_present,
                    allow_disposition=True)
                pending = _dispatch_hold_reconciliation_value(current, "release-pending")
                write_replace(output, pending)
                pending_active = True
                if lease_present:
                    def recheck_before_unlink() -> None:
                        verify_private_route_readiness(route)
                        latest = _private_dispatch_hold_inputs_from_fds(batch_root, route, install_fd,
                            batch_fd, require_lease=True, allow_disposition=True)
                        if _dispatch_hold_public_facts(latest) != _dispatch_hold_public_facts(current):
                            raise RecoveryError("dispatch-hold-inputs-changed-before-release")
                        assert_ledger_unchanged()
                    _release_route_reservation_fd(install_fd, PRIVATE_DISPATCH_HOLD_BATCH_ID,
                        current["reservation_token"], mutation_lock_held=True,
                        pre_unlink_check=recheck_before_unlink)
                else:
                    try:
                        os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise RecoveryError("dispatch-hold-pending-lease-state-ambiguous")
                assert_ledger_unchanged()
                record = _dispatch_hold_reconciliation_value(current, "reconciled-released")
                write_replace(output, record)
        return record
    except (OSError, ValueError, RecoveryError, json.JSONDecodeError) as exc:
        blocker = str(exc).split(":", 1)[0] or "dispatch-hold-evidence-unavailable"
        if pending_active or (resume is not None and resume.get("status") == "release-pending"):
            # A pending transaction remains authoritative; never overwrite it with a weaker claim.
            with contextlib.suppress(OSError, ValueError, RecoveryError):
                return checked_json(output)
            return resume
        record = {"schema": "phase9-private-dispatch-hold-reconciliation.v1",
            "batch_id": PRIVATE_DISPATCH_HOLD_BATCH_ID, "status": "held-unresolved", "outcome": "no-go",
            "acceptance_eligible": False, "native_hold": "preserved",
            "historical_receipt_schema": "unknown", "controller_dispatch": "unknown",
            "controller_terminal": "unknown", "controller_reap": "unknown", "retroarch_terminal": "unknown",
            "retroarch_reap": "unknown", "permission_queries": "not-reached", "claim_state": "unknown",
            "reservation": "held-unresolved", "blocker": blocker}
        # This invocation's initial snapshot may predate another invocation's
        # release-pending or released publication. Exception handling never
        # replaces existing state; an absent record is published atomically.
        if not os.path.lexists(output):
            try:
                write_exclusive(output, record)
            except FileExistsError:
                pass
        with contextlib.suppress(OSError, ValueError, RecoveryError, json.JSONDecodeError):
            return checked_json(output)
        return record
    finally:
        if descriptors is not None:
            descriptors.__exit__(None, None, None)


def verify_private_dispatch_hold_reconciliation(record_path: Path,
        route: PrivateRouteContext | None = None, *,
        new_reservation: tuple[str, str] | None = None) -> dict:
    route = private_route_context(route)
    verify_private_route_readiness(route)
    record = checked_json(record_path)
    if record.get("schema") != "phase9-private-dispatch-hold-reconciliation.v1" or \
       record.get("batch_id") != PRIVATE_DISPATCH_HOLD_BATCH_ID or \
       record.get("status") != "reconciled-released" or record.get("outcome") != "no-go" or \
       record.get("acceptance_eligible") is not False or record.get("native_hold") != "preserved" or \
       record.get("historical_receipt_schema") != "private-native-dispatch-hold.v1" or \
       record.get("controller_dispatch") != "returned-09-38-legacy-no-go" or \
       record.get("controller_terminal") != "confirmed" or record.get("controller_reap") != "confirmed" or \
       record.get("retroarch_terminal") != "unknown" or record.get("retroarch_reap") != "unknown" or \
       record.get("permission_queries") != "not-reached" or record.get("claim_state") != "available" or \
       record.get("reservation") != "released-exact-owned-lease" or \
       (new_reservation is None and os.path.lexists(route.install_root / "route-reservation.json")):
        raise RecoveryError("dispatch-hold-reconciliation-invalid-or-held")
    if new_reservation is not None:
        validate_route_reservation(route.install_root, *new_reservation)
    batch_root = private_route_historical_batch_root(route, PRIVATE_DISPATCH_HOLD_BATCH_ID)
    with private_dispatch_hold_directory_fds(batch_root, route) as (install_fd, batch_fd):
        facts = _private_dispatch_hold_inputs_from_fds(batch_root, route, install_fd, batch_fd,
            require_lease=False, check_reservation_absent=new_reservation is None,
            allow_disposition=True, new_reservation=new_reservation)
    expected = _dispatch_hold_reconciliation_value(facts, "reconciled-released")
    if record != expected:
        raise RecoveryError("dispatch-hold-reconciliation-stale")
    events = private_batch_ledger_events(route.ledger_path)
    event = _dispatch_hold_ledger_event(facts)
    prepared = [item for item in events if item.get("batch_id") == PRIVATE_DISPATCH_HOLD_BATCH_ID and
                item.get("event") == "prepared"]
    reconciled = [item for item in events if item.get("batch_id") == PRIVATE_DISPATCH_HOLD_BATCH_ID and
                  item.get("event") == "dispatch-hold-reconciled"]
    next_prepared = None
    if new_reservation is not None:
        owner, token = new_reservation
        next_root = route.install_root / "batches" / owner
        if os.path.lexists(next_root):
            request_raw = read_source(next_root / "request-1.json", limit=256 * 1024)
            request = json.loads(request_raw, object_pairs_hook=_unique)
            if request.get("batch_id") != owner or request.get("reservation_owner") != owner or \
               request.get("reservation_root") != str(route.install_root) or \
               request.get("reservation_token") != token or \
               not private_route_request_paths_match(request, route) or \
               not private_route_request_discriminator_valid(request, root=next_root,
                    authenticate_clearance=False) or not isinstance(request.get("expected"), dict) or \
               not re.fullmatch(r"[0-9a-f]{64}", str(request["expected"].get("source_sha256", ""))):
                raise RecoveryError("dispatch-hold-successor-request-invalid")
            next_prepared = {"event": "prepared", "batch_id": owner, "status": "pending",
                "source_sha256": request["expected"]["source_sha256"],
                "result_sha256": digest(request_raw), "launch_state": "not_invoked"}
    expected_tail = [event] if next_prepared is None else [event, next_prepared]
    if len(prepared) != 1 or len(reconciled) != 1 or reconciled[0] != event or \
       events[-len(expected_tail):] != expected_tail or \
       (new_reservation is not None and [item for item in events if
        item.get("batch_id") == new_reservation[0]] != ([next_prepared] if next_prepared else [])):
        raise RecoveryError("dispatch-hold-reconciliation-ledger-missing")
    return {"status": "reconciled-released", "outcome": "no-go", "acceptance_eligible": False,
        "native_hold": "preserved", "reservation": "released-exact-owned-lease"}


def _private_09_39_dispatch_hold_binding(record: dict, *, deadline: float) -> tuple[dict, dict]:
    """Authenticate the 09-39-era current fields from its archived source, not today's source."""
    clearance_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_09_39_CLEARANCE),
        limit=256 * 1024, deadline=deadline)
    historical = verify_historical_private_dispatch_clearance(PRIVATE_09_39_CLEARANCE,
        PRIVATE_09_39_CLEARANCE_SHA256, deadline=deadline)
    readiness_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_09_39_READINESS),
        limit=256 * 1024, deadline=deadline)
    review_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_09_39_REVIEW),
        limit=256 * 1024, deadline=deadline)
    repair_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_09_39_REPAIR),
        limit=256 * 1024, deadline=deadline)
    reconciliation_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_DISPATCH_HOLD_RECONCILIATION),
        limit=512 * 1024, deadline=deadline)
    if digest(readiness_raw) != PRIVATE_09_39_READINESS_SHA256 or \
       digest(review_raw) != PRIVATE_09_39_REVIEW_SHA256 or \
       digest(repair_raw) != PRIVATE_09_39_REPAIR_SHA256:
        raise RecoveryError("dispatch-hold-historical-09-39-input-drift")
    repair = json.loads(repair_raw, object_pairs_hook=_unique)
    source_map = {item["path"]: item["sha256"] for item in json.loads(
        clearance_raw, object_pairs_hook=_unique)["source_map"]}
    readiness = json.loads(readiness_raw, object_pairs_hook=_unique)
    review = review_raw.decode("utf-8")
    source_hash = digest(json.dumps(source_map, sort_keys=True).encode())
    source_map_id = digest(json.dumps(source_map, sort_keys=True, separators=(",", ":")).encode())
    controller_sha256, manifest_sha256 = private_route_controller_identity(readiness)
    reconciliation_sha256 = digest(reconciliation_raw)
    if not isinstance(record, dict) or record.get("schema") != "phase9-private-dispatch-hold-reconciliation.v1" or \
       record.get("batch_id") != PRIVATE_DISPATCH_HOLD_BATCH_ID or \
       repair.get("schema") != "phase9-private-route-repair.v4" or \
       repair.get("dispatch_hold_reconciliation_path") != \
           PRIVATE_DISPATCH_HOLD_RECONCILIATION.relative_to(ROOT).as_posix() or \
       repair.get("dispatch_hold_reconciliation_sha256") != reconciliation_sha256 or \
       repair.get("dispatch_hold_reconciliation_event_sha256") != record.get("reconciliation_event_sha256") or \
       repair.get("dispatch_hold_prepared_event_sha256") != record.get("prepared_event_sha256") or \
       repair.get("dispatch_hold_source_archive_sha256") != record.get("source_archive_sha256") or \
       repair.get("dispatch_hold_source_commit") != record.get("source_commit") or \
       repair.get("dispatch_hold_source_set_id") != record.get("source_set_id") or \
       repair.get("readiness_sha256") != PRIVATE_09_39_READINESS_SHA256 or \
       repair.get("review_sha256") != PRIVATE_09_39_REVIEW_SHA256 or \
       record.get("current_clearance_sha256") != digest(clearance_raw) or \
       record.get("current_readiness_sha256") != PRIVATE_09_39_READINESS_SHA256 or \
       record.get("current_review_sha256") != PRIVATE_09_39_REVIEW_SHA256 or \
       record.get("current_source_sha256") != source_hash or \
       record.get("current_controller_sha256") != controller_sha256 or \
       readiness.get("source_commit") != historical.get("source_commit") or \
       readiness.get("source_sha256") != source_map or \
       readiness.get("source_map_sha256") != source_map_id or \
       readiness.get("clearance_sha256") != historical.get("clearance_sha256") or \
       readiness.get("controller_sha256") != controller_sha256 or \
       readiness.get("build_manifest_sha256") != manifest_sha256 or \
       readiness.get("acceptance_eligible") is not False or \
       review_source_digests(review, expected_paths=set(source_map)) != source_map or \
       authoritative_review_verdict(review) != "PASS":
        raise RecoveryError("dispatch-hold-historical-09-39-binding")
    return {"readiness": readiness, "clearance_raw": clearance_raw,
        "readiness_raw": readiness_raw, "review_raw": review_raw,
        "source_sha256": source_hash, "controller_sha256": controller_sha256}, repair


def verify_private_dispatch_hold_historical_facts(record_path: Path,
        route: PrivateRouteContext | None = None, *,
        new_reservation: tuple[str, str] | None = None, timeout_seconds: int = 60,
        deadline: float | None = None) -> dict:
    """Verify only the immutable 09-39/09-38 chain, with active lease checked separately."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("dispatch-hold-historical-timeout-range")
    route = private_route_context(route)
    path = Path(record_path)
    path = path if path.is_absolute() else ROOT / path
    if path != PRIVATE_DISPATCH_HOLD_RECONCILIATION:
        raise RecoveryError("dispatch-hold-historical-record-path")
    path = _route_artifact_path(path, PRIVATE_DISPATCH_HOLD_RECONCILIATION)
    deadline = min(time.monotonic() + timeout_seconds, deadline) if deadline is not None else \
        time.monotonic() + timeout_seconds
    if deadline <= time.monotonic():
        raise RecoveryError("dispatch-hold-historical-timeout-range")
    record_raw = _read_rooted_source(ROOT, private_route_relative_path(path),
        limit=512 * 1024, deadline=deadline)
    record = json.loads(record_raw, object_pairs_hook=_unique)
    binding, repair = _private_09_39_dispatch_hold_binding(record, deadline=deadline)
    batch_root = private_route_historical_batch_root(route, PRIVATE_DISPATCH_HOLD_BATCH_ID)
    with private_dispatch_hold_directory_fds(batch_root, route) as (install_fd, batch_fd):
        historical_info = os.fstat(install_fd)
        active_fd = _open_dir_chain(route.install_root)
        try:
            active_info = os.fstat(active_fd)
            if not stat.S_ISDIR(historical_info.st_mode) or historical_info.st_uid != os.getuid() or \
               stat.S_IMODE(historical_info.st_mode) != 0o700 or \
               not stat.S_ISDIR(active_info.st_mode) or active_info.st_uid != os.getuid() or \
               stat.S_IMODE(active_info.st_mode) != 0o700:
                raise RecoveryError("dispatch-hold-historical-install-unsafe")
            root_identity = (active_info.st_dev, active_info.st_ino)
            same_root = root_identity == (historical_info.st_dev, historical_info.st_ino)
            if new_reservation is None:
                for root_fd in ({active_fd, install_fd} if not same_root else {active_fd}):
                    try:
                        os.stat("route-reservation.json", dir_fd=root_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise RecoveryError("dispatch-hold-historical-reservation-held")
            else:
                active_lease_sha = _validate_route_reservation_fd(active_fd, *new_reservation)
                if same_root:
                    if _validate_route_reservation_fd(install_fd, *new_reservation) != active_lease_sha:
                        raise RecoveryError("dispatch-hold-historical-active-lease-drift")
                else:
                    try:
                        os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise RecoveryError("dispatch-hold-historical-old-lease-held")
            facts = _private_dispatch_hold_inputs_from_fds(batch_root, route, install_fd, batch_fd,
                require_lease=False, check_reservation_absent=(new_reservation is None or not same_root),
                allow_disposition=True, new_reservation=new_reservation,
                historical_current_binding=binding, deadline=deadline)
            expected = _dispatch_hold_reconciliation_value(facts, "reconciled-released")
            if record != expected:
                raise RecoveryError("dispatch-hold-historical-record-stale")
            final_active_fd = _open_dir_chain(route.install_root)
            try:
                final_active_info = os.fstat(final_active_fd)
                final_historical_info = os.fstat(install_fd)
                if (final_active_info.st_dev, final_active_info.st_ino) != root_identity or \
                   same_root != (root_identity == (final_historical_info.st_dev, final_historical_info.st_ino)):
                    raise RecoveryError("dispatch-hold-historical-root-replaced")
                if new_reservation is None:
                    for root_fd in ({final_active_fd, install_fd} if not same_root else {final_active_fd}):
                        try:
                            os.stat("route-reservation.json", dir_fd=root_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        else:
                            raise RecoveryError("dispatch-hold-historical-reservation-replaced")
                else:
                    final_lease_sha = _validate_route_reservation_fd(final_active_fd, *new_reservation)
                    if same_root:
                        if _validate_route_reservation_fd(install_fd, *new_reservation) != final_lease_sha:
                            raise RecoveryError("dispatch-hold-historical-active-lease-drift")
                    else:
                        try:
                            os.stat("route-reservation.json", dir_fd=install_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        else:
                            raise RecoveryError("dispatch-hold-historical-old-lease-replaced")
            finally:
                os.close(final_active_fd)
        finally:
            os.close(active_fd)
    events = private_batch_ledger_events(route.ledger_path, deadline=deadline)
    expected_event = _dispatch_hold_ledger_event(facts)
    prepared = [event for event in events if event.get("batch_id") == PRIVATE_DISPATCH_HOLD_BATCH_ID and
                event.get("event") == "prepared"]
    reconciled = [event for event in events if event.get("batch_id") == PRIVATE_DISPATCH_HOLD_BATCH_ID and
                  event.get("event") == "dispatch-hold-reconciled"]
    event_sha = digest(json.dumps(expected_event, sort_keys=True, separators=(",", ":")).encode())
    prepared_sha = digest(json.dumps(prepared[0], sort_keys=True, separators=(",", ":")).encode()) \
        if len(prepared) == 1 else None
    if len(prepared) != 1 or len(reconciled) != 1 or prepared[0].get("status") != "pending" or \
       prepared[0].get("launch_state") != "not_invoked" or reconciled[0] != expected_event or \
       events.index(prepared[0]) + 1 != events.index(reconciled[0]) or \
       prepared_sha != record.get("prepared_event_sha256") or \
       prepared_sha != repair.get("dispatch_hold_prepared_event_sha256") or \
       event_sha != record.get("reconciliation_event_sha256") or \
       event_sha != repair.get("dispatch_hold_reconciliation_event_sha256"):
        raise RecoveryError("dispatch-hold-historical-ledger-binding")
    prepared_index = events.index(prepared[0])
    reconciled_index = events.index(reconciled[0])
    return {"status": "reconciled-released", "outcome": "no-go",
        "acceptance_eligible": False, "native_hold": "preserved",
        "reservation": "released-exact-owned-lease",
        "prepared_event_index": prepared_index,
        "prepared_event_sha256": prepared_sha,
        "reconciliation_event_index": reconciled_index,
        "reconciliation_event_sha256": event_sha,
        "append_count": len(events) - reconciled_index - 1,
        "record_sha256": digest(record_raw), "source_commit": repair["dispatch_hold_source_commit"],
        "source_set_id": repair["dispatch_hold_source_set_id"],
        "source_archive_sha256": repair["dispatch_hold_source_archive_sha256"]}


def _private_historical_supplement_paths() -> tuple[Path, ...]:
    """Closed roster for the saved 09-39/09-46 offline assessment."""
    return (PRIVATE_09_39_CLEARANCE, PRIVATE_09_39_READINESS, PRIVATE_09_39_REVIEW,
        PRIVATE_09_39_REPAIR, PRIVATE_DISPATCH_HOLD_RECONCILIATION, PRIVATE_BATCH_LEDGER,
        PRIVATE_REBOOT_RECONCILIATION, PRIVATE_REBOOT_RESULT, PRIVATE_REBOOT_BATCHES,
        PRIVATE_REBOOT_DISPOSITION,
        PRIVATE_09_46_RESULT,
        ROOT / "build/phase9-private-09-46/historical-facts.json",
        ROOT / "build/phase9-source-archive/c448db2cab54ba9204d4f396eea011091aa3974e3ff6d306197eec548a170237/manifest.json")


def _private_historical_supplement_evidence(*, timeout_seconds: int = 60,
        deadline: float | None = None) -> dict:
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("historical-ledger-supplement-timeout-range")
    deadline = min(time.monotonic() + timeout_seconds, deadline) if deadline is not None else \
        time.monotonic() + timeout_seconds
    paths = _private_historical_supplement_paths()
    def manifest() -> list[dict]:
        roster = []
        for path in paths:
            if time.monotonic() >= deadline:
                raise RecoveryError("historical-ledger-supplement-deadline")
            raw = read_source(path, limit=4 * 1024 * 1024, deadline=deadline)
            roster.append({"path": path.relative_to(ROOT).as_posix(), "sha256": digest(raw)})
        return roster
    before = manifest()
    result_path = PRIVATE_09_46_RESULT
    original = json.loads(read_source(result_path, limit=512 * 1024, deadline=deadline), object_pairs_hook=_unique)
    original_result_sha256 = digest(read_source(result_path, limit=512 * 1024, deadline=deadline))
    failure_path = ROOT / "build/phase9-private-09-46/historical-facts.json"
    failure = json.loads(read_source(failure_path, limit=64 * 1024, deadline=deadline), object_pairs_hook=_unique)
    reconciliation_raw = read_source(PRIVATE_REBOOT_RECONCILIATION,
        limit=512 * 1024, deadline=deadline)
    reconciliation = json.loads(reconciliation_raw, object_pairs_hook=_unique)
    failure_ref = original.get("failure", {}).get("receipt", {})
    if original_result_sha256 != PRIVATE_09_46_RESULT_SHA256 or \
       digest(reconciliation_raw) != PRIVATE_09_46_RECONCILIATION_SHA256 or \
       digest(read_source(failure_path, limit=64 * 1024, deadline=deadline)) != PRIVATE_09_46_FAILURE_RECEIPT_SHA256 or \
       original.get("outcome") != "no-go" or original.get("acceptance_eligible") is not False or \
       original.get("failure", {}).get("stderr") != "dispatch-hold-historical-ledger-binding" or \
       failure_ref.get("path") != failure_path.relative_to(ROOT).as_posix() or \
       failure_ref.get("sha256") != PRIVATE_09_46_FAILURE_RECEIPT_SHA256 or \
       failure.get("gate") != "historical-leaf-facts" or \
       not isinstance(failure.get("stderr_sha256"), str) or \
       not re.fullmatch(r"[a-f0-9]{64}", failure.get("stderr_sha256", "")) or \
       original.get("failure", {}).get("returncode") != 2 or \
       not any(item.get("name") == "reconciliation" and item.get("status") == "pass" and
           item.get("receipt", {}).get("sha256") == digest(read_source(PRIVATE_REBOOT_RECONCILIATION,
               limit=512 * 1024, deadline=deadline)) for item in original.get("gate_prefix", [])) or \
       original.get("actual_activity", {}).get("terminal_resolution") != "terminated-by-host-reboot" or \
       original.get("actual_activity", {}).get("native_hold") != "preserved" or \
       original.get("actual_activity", {}).get("original_app_child_identity") != "unknown" or \
       original.get("actual_activity", {}).get("original_app_child_activity") != "unknown" or \
       original.get("actual_activity", {}).get("normal_exit") != "unknown" or \
       original.get("actual_activity", {}).get("original_reap") != "unknown" or \
       original.get("actual_activity", {}).get("new_batch_executed") is not False or \
       original.get("actual_activity", {}).get("new_batch_prepared") is not False or \
       original.get("actual_activity", {}).get("native_activity") != "none" or \
       reconciliation.get("status") != "reconciled-released" or \
       reconciliation.get("reservation") != "released-exact-owned-lease":
        raise RecoveryError("historical-ledger-supplement-original-no-go-binding")
    route = private_route_context()
    historical = verify_private_dispatch_hold_historical_facts(
        PRIVATE_DISPATCH_HOLD_RECONCILIATION, route, timeout_seconds=timeout_seconds, deadline=deadline)
    after = manifest()
    if before != after:
        raise RecoveryError("historical-ledger-supplement-input-drift")
    pair = {"prepared_index": historical["prepared_event_index"],
        "prepared_sha256": historical["prepared_event_sha256"],
        "reconciled_index": historical["reconciliation_event_index"],
        "reconciled_sha256": historical["reconciliation_event_sha256"],
        "append_count": historical["append_count"]}
    activity = original["actual_activity"]
    return {"schema": "genewhip-phase9-plan47-offline-ledger-result.v1",
        "outcome": "offline-pass", "reader_verdict": "authenticated-pair-with-append-only-tail",
        "blocker": None, "source_sha256": source_digests(deadline=deadline), "inputs": before,
        "input_digests_after": after,
        "original_09_46": {"result_sha256": original_result_sha256,
            "failure_receipt_sha256": digest(read_source(failure_path, limit=64 * 1024, deadline=deadline)),
            "reconciliation_sha256": digest(read_source(PRIVATE_REBOOT_RECONCILIATION,
                limit=512 * 1024, deadline=deadline)),
            "failure": "dispatch-hold-historical-ledger-binding", "terminal_gate": "no-go"},
        "original_09_39": {"source_commit": historical["source_commit"],
            "source_set_id": historical["source_set_id"],
            "source_archive_sha256": historical["source_archive_sha256"]},
        "historical_pair": pair, "immutable_history": True,
        "original_lease_release": "released-exact-owned-lease",
        "terminal_resolution": "terminated-by-host-reboot",
        "original_app_child_identity": activity.get("original_app_child_identity", "unknown"),
        "original_app_child_activity": activity.get("original_app_child_activity", "unknown"),
        "normal_exit": activity.get("normal_exit", "unknown"), "original_reap": activity.get("original_reap", "unknown"),
        "acceptance_eligible": False, "native_hold": "preserved",
        "invocations": {"admission": 0, "capability": 0, "prepare": 0, "execute": 0, "retry": 0}}


def record_private_historical_ledger_supplement(output_path: Path, *, timeout_seconds: int = 60) -> dict:
    expected = PRIVATE_PLAN47_RESULT
    if Path(output_path) != expected:
        raise RecoveryError("historical-ledger-supplement-output-path")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("historical-ledger-supplement-timeout-range")
    deadline = time.monotonic() + timeout_seconds
    try:
        value = _private_historical_supplement_evidence(
            timeout_seconds=timeout_seconds, deadline=deadline)
    except (OSError, RecoveryError, json.JSONDecodeError) as exc:
        source = {}
        try:
            source = source_digests(deadline=deadline)
        except (OSError, RecoveryError):
            pass
        value = {"schema": "genewhip-phase9-plan47-offline-ledger-result.v1",
            "outcome": "offline-no-go", "reader_verdict": "blocked",
            "blocker": ("historical-ledger-input-malformed" if isinstance(exc, json.JSONDecodeError) else
                "historical-ledger-input-unavailable" if isinstance(exc, OSError) else
                "historical-ledger-reader-rejected"),
            "source_sha256": source,
            "inputs": [], "input_digests_after": [],
            "immutable_history": True, "acceptance_eligible": False, "native_hold": "preserved",
            "invocations": {"admission": 0, "capability": 0, "prepare": 0, "execute": 0, "retry": 0}}
        write_exclusive(expected, value)
        raise RecoveryError("historical-ledger-supplement-no-go:" + value["blocker"]) from exc
    write_exclusive(expected, value)
    return value


def verify_private_historical_ledger_supplement(result_path: Path, *, timeout_seconds: int = 60) -> dict:
    expected = PRIVATE_PLAN47_RESULT
    if Path(result_path) != expected:
        raise RecoveryError("historical-ledger-supplement-result-path")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise RecoveryError("historical-ledger-supplement-timeout-range")
    deadline = time.monotonic() + timeout_seconds
    actual = json.loads(read_source(expected, limit=512 * 1024, deadline=deadline), object_pairs_hook=_unique)
    computed = _private_historical_supplement_evidence(timeout_seconds=timeout_seconds, deadline=deadline)
    if actual != computed or actual.get("immutable_history") is not True or \
       actual.get("acceptance_eligible") is not False or actual.get("native_hold") != "preserved":
        raise RecoveryError("historical-ledger-supplement-semantic-mismatch")
    return {"status": "verified", "reader_verdict": computed["reader_verdict"],
        "acceptance_eligible": False, "native_hold": "preserved"}


def verify_private_09_48_historical_supplement(*, timeout_seconds: int = 60) -> dict:
    """Revalidate the frozen 09-47 supplement without relabeling it as current source."""
    actual = json.loads(read_source(PRIVATE_09_47_SUPPLEMENT, limit=512 * 1024), object_pairs_hook=_unique)
    computed = _private_historical_supplement_evidence(timeout_seconds=timeout_seconds)
    historical_fields = ("schema", "outcome", "reader_verdict", "blocker", "inputs",
        "input_digests_after", "original_09_46", "original_09_39", "historical_pair",
        "immutable_history", "original_lease_release", "terminal_resolution",
        "original_app_child_identity", "original_app_child_activity", "normal_exit",
        "original_reap", "acceptance_eligible", "native_hold", "invocations")
    if any(actual.get(key) != computed.get(key) for key in historical_fields) or \
       actual.get("schema") != "genewhip-phase9-plan47-offline-ledger-result.v1" or \
       actual.get("outcome") != "offline-pass" or actual.get("immutable_history") is not True or \
       actual.get("acceptance_eligible") is not False or actual.get("native_hold") != "preserved" or \
       any(actual.get(key) != "unknown" for key in
           ("original_app_child_identity", "original_app_child_activity", "normal_exit", "original_reap")):
        raise RecoveryError("successor-historical-supplement-mismatch")
    return {"status": "verified", "historical_pair": actual["historical_pair"],
        "original_lease_release": actual["original_lease_release"], "acceptance_eligible": False,
        "native_hold": "preserved"}


def verify_private_successor_route_inputs(route: PrivateRouteContext, *, timeout_seconds: int = 60) -> dict:
    """File-only admission of the exact 09-48 route and frozen historical predecessor."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60 or route.synthetic or \
       (route.clearance_path, route.readiness_path, route.review_path) != (
           PRIVATE_09_48_CLEARANCE, PRIVATE_09_48_READINESS, PRIVATE_09_48_REVIEW):
        raise RecoveryError("successor-route-identity")
    historical = verify_private_09_48_historical_supplement(timeout_seconds=timeout_seconds)
    clearance = verify_dispatch_clearance(route.clearance_path, timeout_seconds=timeout_seconds)
    readiness = verify_successor_readiness(route.readiness_path, route.clearance_path)
    review_raw = read_source(route.review_path, limit=256 * 1024)
    review = review_raw.decode("utf-8")
    source = source_digests()
    if review_source_digests(review) != source or authoritative_review_verdict(review) != "PASS" or \
       readiness.get("status") != "conditional-launch-only" or \
       readiness.get("acceptance_eligible") is not False or readiness.get("native_activity") != "none":
        raise RecoveryError("successor-current-source-binding")
    repair = verify_private_batch_repair_record(PRIVATE_09_48_REPAIR, route)
    return {"status": "successor-route-inputs-verified", "historical": historical,
        "source_commit": clearance["source_commit"], "source_map": clearance["source_map"],
        "readiness_sha256": digest(read_source(route.readiness_path)),
        "review_sha256": digest(review_raw), "repair": repair,
        "acceptance_eligible": False, "native_hold": "preserved"}


def private_successor_gate_prefix_status(returncode: int, gate_result: dict) -> str:
    """A successful CLI process is not a passing gate when its structured result is no-go/partial."""
    if returncode != 0 or gate_result.get("status") in {"no-go", "halted-partial"}:
        return "fail"
    return "pass"


def require_successor_gate_prefix_stops(prefix: list[dict]) -> None:
    if any(gate.get("status") != "pass" for gate in prefix[:-1]):
        raise RecoveryError("successor-outcome-gate-prefix-after-stop")


def verify_successor_partial_artifact_digests(batch: dict, evidence: dict[str, bytes]) -> None:
    names = {"request_sha256": "request", "claim_sha256": "claim", "receipt_sha256": "receipt",
        "ledger_sha256": "ledger", "reservation_sha256": "reservation"}
    for digest_field, evidence_name in names.items():
        raw = evidence.get(evidence_name)
        if evidence_name == "receipt" and batch.get(digest_field) is None and raw is None:
            continue
        if not isinstance(raw, bytes) or batch.get(digest_field) != digest(raw):
            raise RecoveryError("successor-outcome-partial-evidence-drift:" + evidence_name)


def verify_successor_partial_claim_dispatch(claim_state: str, execute_invocations: int,
        receipt_sha256: str | None, native_activity: str, new_child: str, *,
        authenticated_preclaim_denial: bool = False,
        authenticated_timeout_partial: bool = False) -> None:
    if claim_state == "available":
        valid = (execute_invocations == 0 and receipt_sha256 is None and native_activity == "none" and
                 new_child == "not-launched") or (authenticated_preclaim_denial and
                 execute_invocations == 1 and receipt_sha256 is not None and
                 native_activity == "none" and new_child == "not-launched")
    elif claim_state == "consumed":
        valid = execute_invocations == 1 and (receipt_sha256 is not None or
            (authenticated_timeout_partial and native_activity == "occurred" and new_child == "unknown"))
    else:
        valid = False
    if not valid:
        raise RecoveryError("successor-outcome-partial-claim-dispatch-mismatch")


def verify_successor_timeout_partial_evidence(batch_id: str, request: dict, claim: dict,
        request_raw: bytes, controller_sha256: str, controller_process: dict, controller_owner: dict,
        launch_attempt: dict, owned_process: dict,
        dispatches: list[dict]) -> dict:
    """Authenticate a timed-out launched child without claiming that the child was reaped."""
    expected = request.get("expected") if isinstance(request, dict) else None
    processes = controller_process.get("processes") if isinstance(controller_process, dict) else None
    if not isinstance(expected, dict) or not isinstance(controller_owner, dict) or \
       not isinstance(launch_attempt, dict) or not isinstance(owned_process, dict) or \
       request.get("batch_id") != batch_id or \
       request.get("sequence") != 1 or request.get("policy") != "D-22" or \
       not isinstance(request_raw, bytes) or digest(request_raw) == "" or \
       claim != {"schema": "private-route-claim.v1", "batch_id": batch_id,
           "sequence": 1, "state": "consumed", "synthetic": False} or \
       not isinstance(processes, list) or len(processes) != 1 or \
       any(not isinstance(process, dict) for process in processes) or \
       processes[0].get("status") != "failed" or processes[0].get("failure_type") != "ValueError" or \
       processes[0].get("process_group_cleanup") != "confirmed" or \
       type(processes[0].get("wall_seconds")) not in (int, float) or \
       not 300 <= processes[0]["wall_seconds"] <= 301 or \
       type(processes[0].get("pid")) is not int or processes[0]["pid"] <= 0 or \
       type(processes[0].get("pgid")) is not int or processes[0]["pgid"] <= 0 or \
       controller_owner.get("status") != "started" or \
       controller_owner.get("process_group_cleanup") != "pending" or \
       controller_owner.get("pid") != processes[0].get("pid") or \
       controller_owner.get("pgid") != processes[0].get("pgid") or \
       launch_attempt.get("schema") != "private-route-launch-attempt.v1" or \
       owned_process.get("schema") != "private-route-owned-process.v1" or \
       not isinstance(dispatches, list) or len(dispatches) != 2:
        raise RecoveryError("successor-outcome-timeout-controller-evidence")
    identity_fields = ("policy", "sequence", "claim_number", "source_sha256", "readiness_sha256",
        "review_sha256", "app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
        "reservation_sha256")
    if any(launch_attempt.get(key) != (1 if key == "claim_number" else
            expected.get(key) if key.endswith("_sha256") else request.get(key)) for key in identity_fields) or \
       any(owned_process.get(key) != (launch_attempt.get(key) if key != "sequence" else 1)
            for key in identity_fields) or \
       launch_attempt.get("sequence") != 1 or owned_process.get("sequence") != 1 or \
       launch_attempt.get("claim_number") != 1 or owned_process.get("claim_number") != 1 or \
       type(owned_process.get("pid")) is not int or owned_process["pid"] <= 0 or \
       type(owned_process.get("start_token")) is not int or owned_process["start_token"] <= 0 or \
       type(owned_process.get("uid")) is not int or owned_process["uid"] < 0 or \
       type(launch_attempt.get("deadline_ns")) is not int or launch_attempt["deadline_ns"] <= 0 or \
       type(owned_process.get("deadline_ns")) is not int or owned_process["deadline_ns"] <= 0 or \
       type(owned_process.get("launched_at_ns")) is not int or owned_process["launched_at_ns"] <= 0 or \
       launch_attempt["deadline_ns"] != owned_process["deadline_ns"] or \
       launch_attempt.get("executable") != owned_process.get("executable") or \
       launch_attempt.get("arguments") != owned_process.get("arguments") or \
       owned_process["launched_at_ns"] >= owned_process["deadline_ns"]:
        raise RecoveryError("successor-outcome-timeout-child-identity")
    expected_dispatch = {"schema": "phase9-cleanup-dispatch-handshake.v1", "stage": "runtime",
        "status": "serviced", "child_identity_retained": True, "same_retained_window": True,
        "child_pid": owned_process["pid"], "child_start_token": owned_process["start_token"],
        "child_uid": owned_process["uid"], "source_sha256": expected.get("source_sha256"),
        "request_sha256": digest(request_raw),
        "acceptance_eligible": False}
    window_ids = []
    for dispatch in dispatches:
        if not isinstance(dispatch, dict):
            raise RecoveryError("successor-outcome-timeout-dispatch-evidence")
        if any(dispatch.get(key) != value for key, value in expected_dispatch.items()) or \
           dispatch.get("controller_sha256") != controller_sha256 or \
           dispatch.get("controller_pid") != processes[0].get("pid") or \
           dispatch.get("child_executable") != owned_process.get("executable") or \
           dispatch.get("window_owner_pid") != owned_process.get("pid") or \
           dispatch.get("window_on_screen") is not True or \
           type(dispatch.get("window_id")) is not int or dispatch["window_id"] <= 0 or \
           not isinstance(dispatch.get("nonce"), str) or \
           not re.fullmatch(r"[0-9a-f]{32}", dispatch["nonce"]):
            raise RecoveryError("successor-outcome-timeout-dispatch-evidence")
        window_ids.append(dispatch["window_id"])
    if dispatches[0]["nonce"] == dispatches[1]["nonce"]:
        raise RecoveryError("successor-outcome-timeout-dispatch-evidence")
    if len(set(window_ids)) != 1:
        raise RecoveryError("successor-outcome-timeout-dispatch-window-mismatch")
    return {"native_activity": "occurred", "new_child": "unknown",
        "claim_state": "consumed", "controller_cleanup": "confirmed"}


def verify_successor_timeout_session_absence(batch_root: Path) -> bool:
    """Reject all second-session evidence in the exact timed-out batch directory."""
    if batch_root.is_symlink() or not batch_root.is_dir():
        raise RecoveryError("successor-outcome-timeout-second-session")
    forbidden = ("request-2.json", "controller-owner-2.json", "controller-process-2.json",
        "controller-receipt-2.json", "claims/claim-2.json")
    if any(os.path.lexists(batch_root / name) for name in forbidden) or any(
            any(batch_root.glob(pattern)) for pattern in
            ("session-2-*", ".session-2-*", "session2-*", ".session2-*")):
        raise RecoveryError("successor-outcome-timeout-second-session")
    diagnostics = batch_root / "native-diagnostics"
    if os.path.lexists(diagnostics):
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            directory_fd = os.open(diagnostics, flags)
        except OSError as exc:
            raise RecoveryError("successor-outcome-timeout-second-session") from exc
        try:
            opened = os.fstat(directory_fd)
            named = os.stat(diagnostics, follow_symlinks=False)
            if not stat.S_ISDIR(opened.st_mode) or (opened.st_dev, opened.st_ino) != \
               (named.st_dev, named.st_ino):
                raise RecoveryError("successor-outcome-timeout-second-session")
            names = os.listdir(directory_fd)
            if len(names) > 256 or any(len(name) > 255 for name in names) or any(
                    name.startswith(("session-2-", ".session-2-", "session2-", ".session2-"))
                    for name in names):
                raise RecoveryError("successor-outcome-timeout-second-session")
        finally:
            os.close(directory_fd)
    return True


def verify_successor_timeout_evidence_refs(batch: dict, request_raw: bytes, request: dict,
        claim: dict, route: PrivateRouteContext, controller_sha256: str, *, deadline: float) -> dict:
    """Reopen the finite, exact timeout receipts for one launched 09-48 child."""
    fields = {"controller_process", "controller_owner", "launch_attempt", "owned_process",
        "runtime_dispatches"}
    refs = batch.get("timeout_evidence")
    if not isinstance(refs, dict) or set(refs) != fields or \
       not isinstance(refs.get("runtime_dispatches"), list) or len(refs["runtime_dispatches"]) != 2:
        raise RecoveryError("successor-outcome-timeout-evidence-roster")
    root = private_route_historical_identity(route) / "batches" / batch["batch_id"]
    verify_successor_timeout_session_absence(root)
    relative_root = private_route_relative_path(root)
    expected_names = {"controller_process": "controller-process-1.json",
        "controller_owner": "controller-owner-1.json",
        "launch_attempt": "session-1-launch-attempt.json",
        "owned_process": "session-1-owned-process.json"}
    raw_by_name = {}
    for key, name in expected_names.items():
        ref = refs[key]
        expected_path = f"{relative_root}/{name}"
        if not isinstance(ref, dict) or set(ref) != {"path", "sha256"} or \
           ref.get("path") != expected_path or not re.fullmatch(r"[0-9a-f]{64}", str(ref.get("sha256"))):
            raise RecoveryError("successor-outcome-timeout-evidence-reference")
        raw = _read_rooted_source(ROOT, expected_path, limit=256 * 1024, deadline=deadline)
        if digest(raw) != ref["sha256"]:
            raise RecoveryError("successor-outcome-timeout-evidence-drift:" + key)
        raw_by_name[key] = raw
    dispatches = []
    dispatch_paths = []
    for ref in refs["runtime_dispatches"]:
        if not isinstance(ref, dict) or set(ref) != {"path", "sha256"} or \
           not isinstance(ref.get("path"), str) or not re.fullmatch(r"[0-9a-f]{64}", str(ref.get("sha256"))):
            raise RecoveryError("successor-outcome-timeout-evidence-reference")
        path = Path(ref["path"])
        prefix = Path(relative_root) / "session-1-cleanup-dispatch-runtime-"
        if path.parent != prefix.parent or not re.fullmatch(
                re.escape(prefix.name) + r"[0-9a-f]{32}\.json", path.name):
            raise RecoveryError("successor-outcome-timeout-evidence-reference")
        raw = _read_rooted_source(ROOT, path.as_posix(), limit=64 * 1024, deadline=deadline)
        if digest(raw) != ref["sha256"]:
            raise RecoveryError("successor-outcome-timeout-evidence-drift:runtime-dispatch")
        dispatch_paths.append(path.as_posix())
        dispatches.append(json.loads(raw, object_pairs_hook=_unique))
    if dispatch_paths != sorted(dispatch_paths):
        raise RecoveryError("successor-outcome-timeout-evidence-order")
    recorded_dispatch_names = {Path(path).name for path in dispatch_paths}
    actual_dispatch_names = {path.name for path in root.glob("session-1-cleanup-dispatch-runtime-*.json")}
    if actual_dispatch_names != recorded_dispatch_names:
        raise RecoveryError("successor-outcome-timeout-evidence-roster")
    absent_after_timeout = ("controller-receipt-1.json", "session-1-audit.json", "request-2.json",
        "claims/claim-2.json", "controller-receipt-2.json", "session-2-audit.json")
    if any(os.path.lexists(root / name) for name in absent_after_timeout):
        raise RecoveryError("successor-outcome-timeout-terminal-artifact-unexpected")
    decoded = {key: json.loads(raw, object_pairs_hook=_unique) for key, raw in raw_by_name.items()}
    outcome = verify_successor_timeout_partial_evidence(batch["batch_id"], request, claim,
        request_raw, controller_sha256, decoded["controller_process"], decoded["controller_owner"],
        decoded["launch_attempt"], decoded["owned_process"], dispatches)
    expected = request.get("expected", {})
    if not private_route_request_discriminator_valid(request, root=root, authenticate_clearance=False) or \
       not private_route_request_paths_match(request, route) or \
       expected.get("readiness_path") != private_route_relative_path(route.readiness_path) or \
       expected.get("review_path") != private_route_relative_path(route.review_path) or \
       expected.get("source_sha256") != decoded["owned_process"].get("source_sha256") or \
       expected.get("readiness_sha256") != digest(read_source(route.readiness_path)) or \
       expected.get("review_sha256") != digest(read_source(route.review_path)):
        raise RecoveryError("successor-outcome-timeout-request-join")
    return outcome


def verify_successor_partial_activity_cleanup(activity: str, new_child: str,
        deadline_cleanup_confirmed: bool | None) -> None:
    if activity not in {"none", "unknown", "occurred"} or \
       (activity == "none" and new_child != "not-launched") or \
       (activity == "unknown" and new_child != "unknown") or \
       (activity == "occurred" and new_child not in {"confirmed", "unknown"}) or \
       (new_child == "confirmed" and deadline_cleanup_confirmed is not True) or \
       (new_child == "unknown" and deadline_cleanup_confirmed is True):
        raise RecoveryError("successor-outcome-partial-activity-cleanup-mismatch")


def private_successor_expected_gate_argv(name: str, route: PrivateRouteContext,
                                         native_batches: list[dict]) -> list[str]:
    selectors = {
        "successor-route-inputs": ["--verify-successor-route-inputs"],
        "readiness": ["--verify-readiness"],
        "repair": ["--verify-repair-record", str(PRIVATE_09_48_REPAIR)],
        "controller-admission": ["--verify-controller-admission"],
        "capability": ["--preflight-successor-capability"],
        "prepare": ["--prepare-batch", "--repair-record", str(PRIVATE_09_48_REPAIR)],
        "execute": ["--execute-batch"],
        "audit": ["--audit-batch"],
        "integrate": ["--integrate-desktop"],
        "acceptance": ["--verify-acceptance"],
    }
    if name not in selectors:
        raise RecoveryError("successor-outcome-transcript-command")
    command = ["python3", "-I", "scripts/evidence/retroarch_recovery.py", "--private-route",
        *selectors[name]]
    if name in {"execute", "audit", "integrate"}:
        if len(native_batches) != 1:
            raise RecoveryError("successor-outcome-transcript-batch-binding")
        batch_id = native_batches[0].get("batch_id")
        if not isinstance(batch_id, str) or not re.fullmatch(r"[a-f0-9]{32}", batch_id):
            raise RecoveryError("successor-outcome-transcript-batch-binding")
        batch_root = route.install_root / "batches" / batch_id
        operand = batch_root / "request-1.json" if name == "execute" else batch_root
        command.append(str(operand))
    command.extend(["--clearance-path", str(route.clearance_path), "--readiness-path",
        str(route.readiness_path), "--review-path", str(route.review_path), "--timeout-seconds", "60"])
    return command


def verify_successor_preclaim_no_go(batch: dict, route: PrivateRouteContext, *, deadline: float) -> None:
    """Reopen the exact authenticated preclaim denial and its released-lease audit join."""
    batch_root = route.install_root / "batches" / batch["batch_id"]
    rel = Path(private_route_relative_path(batch_root))
    paths = {"request": rel / "request-1.json", "claim": rel / "claims/claim-1.json",
        "receipt": rel / "controller-receipt-1.json"}
    try:
        raw = {name: _read_rooted_source(ROOT, path.as_posix(), limit=1024 * 1024, deadline=deadline)
            for name, path in paths.items()}
        ledger_path = private_route_relative_path(route.ledger_path)
        ledger_raw = _read_rooted_source(ROOT, ledger_path, limit=4 * 1024 * 1024, deadline=deadline)
    except OSError as exc:
        raise RecoveryError("successor-outcome-preclaim-artifact-unavailable") from exc
    if any(digest(raw[name]) != batch[f"{name}_sha256"] for name in raw) or \
       digest(ledger_raw) != batch["ledger_sha256"] or \
       any(batch[key] is not None for key in ("second_request_sha256", "second_claim_sha256",
           "second_receipt_sha256", "session1_audit_sha256", "session2_audit_sha256", "audit_sha256")):
        raise RecoveryError("successor-outcome-preclaim-artifact-drift")
    request, claim, receipt = (json.loads(raw[name], object_pairs_hook=_unique)
        for name in ("request", "claim", "receipt"))
    ledger = json.loads(ledger_raw, object_pairs_hook=_unique)
    if not all(isinstance(value, dict) for value in (request, claim, receipt, ledger)) or \
       request.get("batch_id") != batch["batch_id"] or request.get("sequence") != 1 or \
       request.get("private_root") != str(batch_root) or \
       not private_route_request_discriminator_valid(request, root=batch_root) or \
       not private_route_request_paths_match(request, route) or \
       claim != {"schema": "private-route-claim.v1", "batch_id": batch["batch_id"],
           "sequence": 1, "state": "available", "synthetic": False} or \
       receipt.get("schema") != "genewhip-retroarch-private-route-receipt.v2" or \
       receipt.get("request_sha256") != digest(raw["request"]) or \
       receipt.get("request_version") != request.get("schema") or \
       receipt.get("dispatch_clearance_sha256") != request.get("dispatch_clearance_sha256") or \
       receipt.get("expected") != request.get("expected") or \
       receipt.get("batch_id") != batch["batch_id"] or receipt.get("sequence") != 1 or \
       receipt.get("synthetic") is not False or receipt.get("outcome") != "no-go" or \
       receipt.get("acceptance_eligible") is not False or \
       receipt.get("blocker") != "diagnostic-authorization:authorization-denied" or \
       receipt.get("sessions") != [] or receipt.get("private_sessions") != []:
        raise RecoveryError("successor-outcome-preclaim-request-claim-receipt-join")
    stage = receipt.get("stage_failure")
    expected_counters = {"launches": 0, "key_events": 0, "captures": 0,
        "permission_queries": 0, "global_process_queries": 0}
    consumer = child_consumer()
    if not consumer.validate_private_route_diagnostic_failure(stage, 1, allow_synthetic=False) or \
       stage.get("stage") != "authorization" or stage.get("status") != "authorization-denied" or \
       stage.get("launch_state") != "not_invoked" or receipt.get("native_activity") != expected_counters or \
       consumer.audit_private_route_receipt(receipt, private_root=batch_root).get("outcome") != "no-go" or \
       consumer.audit_controller_process(batch_root, suffix="-1"):
        raise RecoveryError("successor-outcome-preclaim-denial-or-reap-unproven")
    token = request.get("reservation_token")
    lease_raw = (json.dumps({"schema": "genewhip-private-route-reservation.v1", "owner": batch["batch_id"],
        "token": token, "state": "held"}, sort_keys=True) + "\n").encode()
    lease_path = route.install_root / "route-reservation.json"
    if not isinstance(token, str) or re.fullmatch(r"[a-f0-9]{32}", token) is None or \
       request.get("expected", {}).get("reservation_sha256") != digest(lease_raw) or \
       batch.get("reservation_sha256") != digest(lease_raw) or \
       batch.get("reservation_token_sha256") != digest(token.encode()) or os.path.lexists(lease_path):
        raise RecoveryError("successor-outcome-preclaim-release-not-proven")
    events = ledger.get("events")
    terminal = {"event": "audit", "batch_id": batch["batch_id"], "status": "no-go", "outcome": "no-go",
        "failure_class": "diagnostic-authorization:authorization-denied",
        "source_sha256": request.get("expected", {}).get("source_sha256"),
        "result_sha256": digest(raw["receipt"]), "cleanup_resolution": "not_needed",
        "cleanup_evidence_sha256": digest(raw["receipt"]), "launch_state": "not_invoked"}
    if ledger.get("schema") != "phase9-private-route-batch-ledger.v1" or not isinstance(events, list) or \
       len([event for event in events if isinstance(event, dict) and event.get("batch_id") == batch["batch_id"]]) != 1 or \
       not any(event == terminal for event in events):
        raise RecoveryError("successor-outcome-preclaim-release-ledger-join")


def verify_private_successor_outcome(result_path: Path, route: PrivateRouteContext, *,
                                     timeout_seconds: int = 60) -> dict:
    """Verify bounded saved 09-48 transcripts and a truthful no-go/partial/pass result."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60 or route.synthetic or \
       (route.clearance_path, route.readiness_path, route.review_path) != (
           PRIVATE_09_48_CLEARANCE, PRIVATE_09_48_READINESS, PRIVATE_09_48_REVIEW) or \
       Path(result_path) != PHASE / "09-48-RESULT.json":
        raise RecoveryError("successor-outcome-identity")
    deadline = time.monotonic() + timeout_seconds
    result_raw = _read_rooted_source(ROOT, private_route_relative_path(Path(result_path)),
        limit=512 * 1024, deadline=deadline)
    result = json.loads(result_raw, object_pairs_hook=_unique)
    batches_path = PHASE / "09-48-BATCHES.json"
    batches_raw = _read_rooted_source(ROOT, private_route_relative_path(batches_path),
        limit=512 * 1024, deadline=deadline)
    batches = json.loads(batches_raw, object_pairs_hook=_unique)
    required_result = {"schema", "outcome", "acceptance_eligible", "native_hold", "blocker",
        "batches_path", "batches_sha256", "gate_prefix", "activity", "cleanup", "bindings",
        "public_roster", "public_roster_sha256", "reviews"}
    if not isinstance(result, dict) or set(result) != required_result or \
       result.get("schema") != "genewhip-phase9-plan48-result.v1" or \
       result.get("batches_path") != private_route_relative_path(batches_path) or \
       result.get("batches_sha256") != digest(batches_raw) or \
       not isinstance(batches, dict) or set(batches) != {"schema", "transcripts", "batches"} or \
       batches.get("schema") != "genewhip-phase9-plan48-batches.v1":
        raise RecoveryError("successor-outcome-schema-or-batch-binding")
    transcripts, native_batches = batches["transcripts"], batches["batches"]
    if not isinstance(transcripts, list) or len(transcripts) > 10 or not isinstance(native_batches, list) or \
       len(native_batches) > 1:
        raise RecoveryError("successor-outcome-roster-shape")
    if result.get("outcome") == "halted-partial" and len(native_batches) != 1:
        raise RecoveryError("successor-outcome-partial-evidence-required")
    timeout_partial = result.get("outcome") == "halted-partial" and len(native_batches) == 1 and \
        isinstance(native_batches[0], dict) and native_batches[0].get("receipt_sha256") is None and \
        native_batches[0].get("timeout_evidence") is not None
    canonical_gates = ("successor-route-inputs", "readiness", "repair", "controller-admission",
        "capability", "prepare", "execute", "audit", "integrate", "acceptance")
    gate_statuses = {
        "successor-route-inputs": {"successor-route-inputs-verified"},
        "readiness": {"conditional-launch-only"},
        "repair": {"repair-record-verified"},
        "controller-admission": {"admitted"},
        "capability": {"capability-available", "no-go"},
        "prepare": {"prepared"},
        "execute": {"session-pass", "pass", "no-go", "halted-partial"},
        "audit": {"pass", "session-pass", "no-go"},
        "integrate": {"pass"},
        "acceptance": {"pass"},
    }
    gate_results = []
    previous_end = 0
    names = []
    for item in transcripts:
        expected_keys = {"name", "argv", "returncode", "stdout_path", "stdout_sha256", "stderr_path",
                         "stderr_sha256", "started_monotonic_ns", "finished_monotonic_ns"}
        if not isinstance(item, dict) or set(item) != expected_keys or \
           not isinstance(item.get("name"), str) or not re.fullmatch(
               r"(successor-route-inputs|readiness|repair|controller-admission|capability|prepare|execute|audit|integrate|acceptance)",
               item["name"]) or not isinstance(item.get("argv"), list) or len(item["argv"]) > 64 or \
           any(not isinstance(arg, str) or len(arg) > 4096 for arg in item["argv"]) or \
           type(item.get("returncode")) is not int or type(item.get("started_monotonic_ns")) is not int or \
           type(item.get("finished_monotonic_ns")) is not int or \
           item["started_monotonic_ns"] < previous_end or \
           item["finished_monotonic_ns"] < item["started_monotonic_ns"] or \
           item["finished_monotonic_ns"] - item["started_monotonic_ns"] > (
               305_000_000_000 if item.get("name") == "execute" and item.get("returncode") == 1 else
               120_000_000_000) or \
           item["name"] != canonical_gates[len(names)]:
            raise RecoveryError("successor-outcome-transcript-order-or-shape")
        argv = item["argv"]
        try:
            expected_command = private_successor_expected_gate_argv(item["name"], route, native_batches)
        except RecoveryError:
            raise
        if argv != expected_command:
            raise RecoveryError("successor-outcome-transcript-command")
        transcript_bytes = {}
        for suffix in ("stdout", "stderr"):
            rel, expected_sha = item[f"{suffix}_path"], item[f"{suffix}_sha256"]
            path = Path(rel) if isinstance(rel, str) else Path("/")
            if path.is_absolute() or ".." in path.parts or not re.fullmatch(r"[0-9a-f]{64}", str(expected_sha)):
                raise RecoveryError("successor-outcome-transcript-path-or-digest")
            raw = _read_rooted_source(ROOT, path.as_posix(), limit=128 * 1024, deadline=deadline)
            if digest(raw) != expected_sha:
                raise RecoveryError("successor-outcome-transcript-drift")
            transcript_bytes[suffix] = raw
        if item["returncode"] == 0:
            try:
                gate_result = json.loads(transcript_bytes["stdout"], object_pairs_hook=_unique)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise RecoveryError("successor-outcome-transcript-result") from exc
            if not isinstance(gate_result, dict) or gate_result.get("status") not in gate_statuses[item["name"]] or \
               transcript_bytes["stderr"]:
                raise RecoveryError("successor-outcome-transcript-result")
            gate_results.append(gate_result)
            if gate_result["status"] == "no-go" and gate_result.get("blocker") != result.get("blocker"):
                raise RecoveryError("successor-outcome-transcript-blocker-mismatch")
        elif item["returncode"] == 1 and item["name"] == "execute" and \
             300_000_000_000 <= item["finished_monotonic_ns"] - item["started_monotonic_ns"] <= \
                 305_000_000_000 and not transcript_bytes["stdout"] and re.search(
                 rb"ProcessCaptureError: bounded process timeout\n?$", transcript_bytes["stderr"]):
            gate_results.append({"status": "halted-partial"})
        elif item["returncode"] == 2:
            if transcript_bytes["stdout"] or not re.fullmatch(
                    rb"recovery: RecoveryError: [a-z0-9:-]+(?:\n)?", transcript_bytes["stderr"]):
                raise RecoveryError("successor-outcome-transcript-failure-result")
            blocker = result.get("blocker")
            expected_error = f"recovery: RecoveryError: {blocker}\n".encode() if isinstance(blocker, str) else b""
            if transcript_bytes["stderr"] != expected_error:
                raise RecoveryError("successor-outcome-transcript-blocker-mismatch")
            gate_results.append({"status": "failed"})
        else:
            raise RecoveryError("successor-outcome-transcript-returncode")
        previous_end = item["finished_monotonic_ns"]
        names.append(item["name"])
    prefix = result.get("gate_prefix")
    if not isinstance(prefix, list) or len(prefix) != len(transcripts) or any(
       not isinstance(gate, dict) or set(gate) != {"name", "transcript_index", "status"} or
       gate.get("name") != name or gate.get("transcript_index") != index or
       gate.get("status") != private_successor_gate_prefix_status(
           transcripts[index]["returncode"], gate_results[index])
       for index, (gate, name) in enumerate(zip(prefix, names))):
        raise RecoveryError("successor-outcome-gate-prefix")
    require_successor_gate_prefix_stops(prefix)
    bindings = result.get("bindings")
    binding_keys = {"source_sha256", "archive_sha256", "clearance_sha256", "readiness_sha256", "review_sha256",
                    "repair_sha256", "controller_sha256", "request_sha256", "claim_sha256"}
    current_source_sha = digest(json.dumps(source_digests(), sort_keys=True).encode())
    if not isinstance(bindings, dict) or set(bindings) != binding_keys:
        raise RecoveryError("successor-outcome-current-source-binding")
    if bindings.get("source_sha256") != current_source_sha:
        if not timeout_partial:
            raise RecoveryError("successor-outcome-current-source-binding")
        archived = verify_historical_private_dispatch_clearance(route.clearance_path,
            bindings["clearance_sha256"], deadline=deadline)
        if archived.get("source_commit") != "cba09973ff60089ec8692c7a40594c991c8607f0" or \
           archived.get("source_map_sha256") != bindings.get("source_sha256") or \
           archived.get("source_archive_sha256") != bindings.get("archive_sha256") or \
           archived.get("controller_sha256") != bindings.get("controller_sha256"):
            raise RecoveryError("successor-outcome-archived-source-binding")
    for key in binding_keys - {"source_sha256"}:
        value = bindings.get(key)
        if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)):
            raise RecoveryError("successor-outcome-binding-digest")
    for batch in native_batches:
        if not isinstance(batch, dict) or set(batch) != {"batch_id", "status", "request_sha256", "claim_sha256",
                "second_request_sha256", "second_claim_sha256", "receipt_sha256",
                "second_receipt_sha256", "ledger_sha256", "reservation_sha256",
                "reservation_token_sha256", "session1_audit_sha256", "session2_audit_sha256",
                "audit_sha256", "timeout_evidence"} or \
           not isinstance(batch.get("batch_id"), str) or not re.fullmatch(r"[a-f0-9]{32}", batch["batch_id"]) or \
           batch.get("status") not in {"halted-partial", "pass", "no-go"} or any(
               batch.get(key) is not None and (not isinstance(batch.get(key), str) or not re.fullmatch(
                   r"[0-9a-f]{64}", batch[key])) for key in (
                       "request_sha256", "claim_sha256", "second_request_sha256", "second_claim_sha256",
                       "receipt_sha256", "second_receipt_sha256", "ledger_sha256", "reservation_sha256",
                       "reservation_token_sha256", "session1_audit_sha256", "session2_audit_sha256",
                       "audit_sha256")) or \
           (batch.get("timeout_evidence") is not None and
            (batch.get("status") != "halted-partial" or batch.get("receipt_sha256") is not None)):
            raise RecoveryError("successor-outcome-batch-entry")
    if native_batches and (bindings["request_sha256"] != native_batches[0]["request_sha256"] or
                           bindings["claim_sha256"] != native_batches[0]["claim_sha256"]):
        raise RecoveryError("successor-outcome-request-claim-binding")
    if any(bindings[key] is not None for key in binding_keys - {"source_sha256"}):
        clearance_raw = _read_rooted_source(ROOT, private_route_relative_path(route.clearance_path),
            limit=256 * 1024, deadline=deadline)
        readiness_raw = _read_rooted_source(ROOT, private_route_relative_path(route.readiness_path),
            limit=256 * 1024, deadline=deadline)
        review_raw = _read_rooted_source(ROOT, private_route_relative_path(route.review_path),
            limit=256 * 1024, deadline=deadline)
        repair_raw = _read_rooted_source(ROOT, private_route_relative_path(PRIVATE_09_48_REPAIR),
            limit=256 * 1024, deadline=deadline)
        clearance_value = json.loads(clearance_raw, object_pairs_hook=_unique)
        expected_controller = clearance_value.get("controller", {}).get("sha256")
        if bindings["clearance_sha256"] != digest(clearance_raw) or \
           bindings["archive_sha256"] != clearance_value.get("source_archive", {}).get("sha256") or \
           bindings["readiness_sha256"] != digest(readiness_raw) or \
           bindings["review_sha256"] != digest(review_raw) or \
           bindings["repair_sha256"] != digest(repair_raw) or \
           bindings["controller_sha256"] != expected_controller:
            raise RecoveryError("successor-outcome-reviewed-artifact-binding")
    roster = result.get("public_roster")
    if not isinstance(roster, list) or len(roster) > 128 or \
       digest(json.dumps(roster, sort_keys=True, separators=(",", ":")).encode()) != \
           result.get("public_roster_sha256"):
        raise RecoveryError("successor-outcome-public-roster")
    for item in roster:
        if not isinstance(item, dict) or set(item) != {"path", "sha256"} or \
           not isinstance(item.get("path"), str) or Path(item["path"]).is_absolute() or \
           ".." in Path(item["path"]).parts or not re.fullmatch(r"[0-9a-f]{64}", str(item.get("sha256"))):
            raise RecoveryError("successor-outcome-public-roster-entry")
        if item["path"] != "evidence/phase9-retroarch-recovery.json":
            raise RecoveryError("successor-outcome-public-roster-unapproved-path")
        public_raw = _read_rooted_source(ROOT, item["path"], limit=2 * 1024 * 1024, deadline=deadline)
        if digest(public_raw) != item["sha256"]:
            raise RecoveryError("successor-outcome-public-roster-drift")
    reviews = result.get("reviews")
    if not isinstance(reviews, dict) or set(reviews) != set(PRIVATE_09_48_RESULT_REVIEWS):
        raise RecoveryError("successor-outcome-review-roster")
    roster_hash = digest(json.dumps(roster, sort_keys=True, separators=(",", ":")).encode())
    outcome_projection = dict(result)
    outcome_projection.pop("reviews", None)
    outcome_identity = digest(json.dumps(outcome_projection, sort_keys=True,
        separators=(",", ":")).encode())
    batches_identity = digest(batches_raw)
    for review_name, review_path in PRIVATE_09_48_RESULT_REVIEWS.items():
        review_raw = _read_rooted_source(ROOT, private_route_relative_path(review_path),
            limit=256 * 1024, deadline=deadline)
        review_text = review_raw.decode("utf-8")
        if reviews[review_name] != digest(review_raw) or authoritative_review_verdict(review_text) != "PASS" or \
           review_source_digests(review_text) != source_digests() or \
           len(re.findall(r"^reviewed_outcome_sha256: " + re.escape(outcome_identity) + r"$",
                          review_text[:review_text.find("\n---\n", 4)], re.MULTILINE)) != 1 or \
           len(re.findall(r"^reviewed_batches_sha256: " + re.escape(batches_identity) + r"$",
                          review_text[:review_text.find("\n---\n", 4)], re.MULTILINE)) != 1:
            raise RecoveryError("successor-outcome-review-binding:" + review_name)
        if review_name == "privacy":
            frontmatter = review_text[:review_text.find("\n---\n", 4)]
            if len(re.findall(r"^reviewed_public_roster_sha256: " + re.escape(roster_hash) + r"$",
                              frontmatter, re.MULTILINE)) != 1:
                raise RecoveryError("successor-outcome-privacy-roster-binding")
    activity = result.get("activity")
    count_keys = {"admission", "capability", "prepare", "execute", "retry"}
    if not isinstance(activity, dict) or set(activity) != {"invocations", "native_activity",
            "original_app_child_identity", "original_app_child_activity", "normal_exit", "original_reap"} or \
       not isinstance(activity.get("invocations"), dict) or set(activity["invocations"]) != count_keys or \
       any(type(activity["invocations"].get(key)) is not int or activity["invocations"][key] < 0
           for key in count_keys) or any(activity.get(key) != "unknown" for key in
           ("original_app_child_identity", "original_app_child_activity", "normal_exit", "original_reap")):
        raise RecoveryError("successor-outcome-activity-shape")
    cleanup = result.get("cleanup")
    if not isinstance(cleanup, dict) or set(cleanup) != {
            "historical_child", "new_child", "reservation"} or \
       cleanup.get("historical_child") != "unknown" or \
       cleanup.get("new_child") not in {"not-launched", "confirmed", "unknown"} or \
       cleanup.get("reservation") not in {"absent", "held", "released-exact-owned-lease"}:
        raise RecoveryError("successor-outcome-cleanup-shape")
    expected_calls = {"admission": int("controller-admission" in names),
        "capability": int("capability" in names), "prepare": int("prepare" in names),
        "execute": int("execute" in names), "retry": 0}
    if activity["invocations"] != expected_calls:
        raise RecoveryError("successor-outcome-invocation-prefix")
    if result.get("native_hold") != "preserved":
        raise RecoveryError("successor-outcome-hold-or-acceptance")
    if result.get("outcome") == "no-go":
        if result.get("acceptance_eligible") is not False or \
           activity.get("native_activity") != "none" or not prefix or prefix[-1]["status"] == "pass":
            raise RecoveryError("successor-outcome-no-go-inconsistent")
        if native_batches:
            if len(native_batches) != 1 or native_batches[0].get("status") != "no-go" or \
               activity["invocations"] != {"admission": 1, "capability": 1, "prepare": 1,
                   "execute": 1, "retry": 0} or names != list(canonical_gates[:7]) or \
               prefix[-1]["status"] != "fail" or cleanup.get("new_child") != "not-launched" or \
               cleanup.get("reservation") != "released-exact-owned-lease" or \
               result.get("blocker") != "diagnostic-authorization:authorization-denied":
                raise RecoveryError("successor-outcome-preclaim-no-go-inconsistent")
            verify_successor_preclaim_no_go(native_batches[0], route, deadline=deadline)
        elif activity["invocations"]["prepare"] or activity["invocations"]["execute"] or \
             cleanup.get("new_child") != "not-launched" or cleanup.get("reservation") != "absent":
            raise RecoveryError("successor-outcome-no-go-inconsistent")
    elif result.get("outcome") == "halted-partial":
        if result.get("acceptance_eligible") is not False or len(native_batches) != 1 or \
           native_batches[0].get("status") != "halted-partial" or \
           activity.get("native_activity") not in {"none", "unknown", "occurred"} or \
           cleanup.get("reservation") != "held":
            raise RecoveryError("successor-outcome-partial-activity")
        batch = native_batches[0]
        timeout_evidence_present = batch.get("timeout_evidence") is not None
        batch_root = route.install_root / "batches" / batch["batch_id"]
        relative_root = private_route_relative_path(batch_root)
        request_path = Path(relative_root) / "request-1.json"
        claim_path = Path(relative_root) / "claims/claim-1.json"
        receipt_path = Path(relative_root) / "controller-receipt-1.json"
        request_raw = _read_rooted_source(ROOT, request_path.as_posix(), limit=256 * 1024, deadline=deadline)
        claim_raw = _read_rooted_source(ROOT, claim_path.as_posix(), limit=64 * 1024, deadline=deadline)
        receipt_raw = None
        if batch["receipt_sha256"] is not None:
            receipt_raw = _read_rooted_source(ROOT, receipt_path.as_posix(), limit=1024 * 1024, deadline=deadline)
        ledger_raw = _read_rooted_source(ROOT, private_route_relative_path(route.ledger_path),
            limit=4 * 1024 * 1024, deadline=deadline)
        lease_raw = _read_rooted_source(ROOT, private_route_relative_path(
            route.install_root / "route-reservation.json"), limit=4096, deadline=deadline)
        partial_evidence = {"request": request_raw, "claim": claim_raw, "ledger": ledger_raw,
            "reservation": lease_raw}
        if batch["receipt_sha256"] is not None:
            partial_evidence["receipt"] = receipt_raw
        verify_successor_partial_artifact_digests(batch, partial_evidence)
        request = json.loads(request_raw, object_pairs_hook=_unique)
        claim = json.loads(claim_raw, object_pairs_hook=_unique)
        receipt = json.loads(receipt_raw, object_pairs_hook=_unique) if receipt_raw is not None else {}
        ledger = json.loads(ledger_raw, object_pairs_hook=_unique)
        lease = json.loads(lease_raw, object_pairs_hook=_unique)
        if not isinstance(request, dict) or not isinstance(claim, dict) or not isinstance(ledger, dict) or \
           not isinstance(lease, dict) or not isinstance(receipt, dict) or \
           not private_route_request_discriminator_valid(request, root=batch_root,
               authenticate_clearance=not timeout_evidence_present) or \
           not private_route_request_paths_match(request, route) or \
           request.get("batch_id") != batch["batch_id"] or request.get("sequence") != 1 or \
           claim != {"schema": "private-route-claim.v1", "batch_id": batch["batch_id"],
               "sequence": 1, "state": claim.get("state"), "synthetic": False} or \
           claim.get("state") not in {"available", "consumed"} or \
           not isinstance(ledger, dict) or ledger.get("schema") != "phase9-private-route-batch-ledger.v1" or \
           not isinstance(ledger.get("events"), list) or \
           not any(isinstance(event, dict) and event.get("event") == "prepared" and
               event.get("batch_id") == batch["batch_id"] and
               event.get("result_sha256") == digest(request_raw) for event in ledger["events"]) or \
           lease != {"schema": "genewhip-private-route-reservation.v1", "owner": batch["batch_id"],
               "token": request.get("reservation_token"), "state": "held"} or \
           batch["reservation_token_sha256"] != digest(str(request.get("reservation_token", "")).encode()) or \
           (claim.get("state") not in {"available", "consumed"}) or \
           (activity["invocations"]["execute"] == 1 and batch["receipt_sha256"] is not None and
            (receipt.get("batch_id") != batch["batch_id"] or receipt.get("sequence") != 1 or
             receipt.get("request_sha256") != digest(request_raw))):
            raise RecoveryError("successor-outcome-partial-evidence-invalid")
        timeout_outcome = None
        if timeout_evidence_present:
            batch_events = [event for event in ledger["events"] if isinstance(event, dict) and
                event.get("batch_id") == batch["batch_id"]]
            if batch.get("receipt_sha256") is not None or names != list(canonical_gates[:7]) or \
               prefix[-1]["name"] != "execute" or prefix[-1]["status"] != "fail" or \
               result.get("blocker") != "bounded-process-timeout" or \
               activity.get("native_activity") != "occurred" or cleanup.get("new_child") != "unknown" or \
               cleanup.get("reservation") != "held" or \
               activity["invocations"] != {"admission": 1, "capability": 1, "prepare": 1,
                   "execute": 1, "retry": 0} or batch_events != [{"event": "prepared",
                   "batch_id": batch["batch_id"], "status": "pending", "launch_state": "not_invoked",
                   "source_sha256": request.get("expected", {}).get("source_sha256"),
                   "result_sha256": digest(request_raw)}]:
                raise RecoveryError("successor-outcome-timeout-partial-shape")
            timeout_outcome = verify_successor_timeout_evidence_refs(batch, request_raw, request, claim,
                route, bindings["controller_sha256"], deadline=deadline)
        verify_successor_partial_claim_dispatch(claim["state"], activity["invocations"]["execute"],
            batch["receipt_sha256"], activity.get("native_activity"), cleanup.get("new_child"),
            authenticated_timeout_partial=timeout_outcome is not None)
        if batch["receipt_sha256"] is not None:
            consumer = child_consumer()
            try:
                receipt_audit = consumer.audit_private_route_receipt(receipt, private_root=batch_root)
                process_errors = consumer.audit_controller_process(batch_root, suffix="-1")
            except (OSError, RecoveryError, ValueError, KeyError) as exc:
                raise RecoveryError("successor-outcome-partial-receipt-invalid") from exc
            if process_errors:
                raise RecoveryError("successor-outcome-partial-process-cleanup-unproven")
            counters = receipt.get("native_activity", {})
            measured = [counters.get(key) for key in ("launches", "key_events", "captures")]
            receipt_activity = "unknown" if any(value is None for value in measured) else \
                "occurred" if any(value != 0 for value in measured) else "none"
            if activity.get("native_activity") != receipt_activity:
                raise RecoveryError("successor-outcome-partial-activity-cleanup-mismatch")
            verify_successor_partial_activity_cleanup(receipt_activity, cleanup.get("new_child"),
                receipt_audit.get("deadline_cleanup_confirmed"))
        elif activity["invocations"]["execute"] != 0 and timeout_outcome is None:
            raise RecoveryError("successor-outcome-partial-receipt-required")
    elif result.get("outcome") == "accepted":
        if result.get("acceptance_eligible") is not True or len(native_batches) != 1 or \
           any(gate["status"] != "pass" for gate in prefix) or \
           activity.get("native_activity") != "occurred" or \
           activity["invocations"] != {"admission": 1, "capability": 1, "prepare": 1,
                                         "execute": 1, "retry": 0}:
            raise RecoveryError("successor-outcome-acceptance-evidence-incomplete")
        batch = native_batches[0]
        batch_root = route.install_root / "batches" / batch["batch_id"]
        relative_root = private_route_relative_path(batch_root)
        paths = {
            "request_sha256": Path(relative_root) / "request-1.json",
            "second_request_sha256": Path(relative_root) / "request-2.json",
            "claim_sha256": Path(relative_root) / "claims/claim-1.json",
            "second_claim_sha256": Path(relative_root) / "claims/claim-2.json",
            "receipt_sha256": Path(relative_root) / "controller-receipt-1.json",
            "second_receipt_sha256": Path(relative_root) / "controller-receipt-2.json",
        }
        artifact_raw = {key: _read_rooted_source(ROOT, path.as_posix(), limit=1024 * 1024,
            deadline=deadline) for key, path in paths.items()}
        session_audit_paths = {
            "session1_audit_sha256": Path(relative_root) / "session-1-audit.json",
            "session2_audit_sha256": Path(relative_root) / "session-2-audit.json",
        }
        artifact_raw.update({key: _read_rooted_source(ROOT, path.as_posix(), limit=64 * 1024,
            deadline=deadline) for key, path in session_audit_paths.items()})
        ledger_raw = _read_rooted_source(ROOT, private_route_relative_path(route.ledger_path),
            limit=4 * 1024 * 1024, deadline=deadline)
        if batch.get("status") != "pass" or any(digest(artifact_raw[key]) != batch[key]
                for key in paths | session_audit_paths) or \
           digest(ledger_raw) != batch["ledger_sha256"] or batch.get("reservation_sha256") is not None or \
           cleanup.get("new_child") != "confirmed" or cleanup.get("reservation") != "absent" or \
           os.path.lexists(route.install_root / "route-reservation.json"):
            raise RecoveryError("successor-outcome-acceptance-artifact-binding")
        request1, request2 = (json.loads(artifact_raw[key], object_pairs_hook=_unique)
            for key in ("request_sha256", "second_request_sha256"))
        claim1, claim2 = (json.loads(artifact_raw[key], object_pairs_hook=_unique)
            for key in ("claim_sha256", "second_claim_sha256"))
        receipt1, receipt2 = (json.loads(artifact_raw[key], object_pairs_hook=_unique)
            for key in ("receipt_sha256", "second_receipt_sha256"))
        session_audit1, session_audit2 = (json.loads(artifact_raw[key], object_pairs_hook=_unique)
            for key in ("session1_audit_sha256", "session2_audit_sha256"))
        ledger = json.loads(ledger_raw, object_pairs_hook=_unique)
        if not all(isinstance(value, dict) for value in
                   (request1, request2, claim1, claim2, receipt1, receipt2, session_audit1, session_audit2)) or \
           not isinstance(ledger, dict) or ledger.get("schema") != "phase9-private-route-batch-ledger.v1" or \
           not isinstance(ledger.get("events"), list):
            raise RecoveryError("successor-outcome-acceptance-artifact-parse")
        audits = [event for event in ledger.get("events", []) if isinstance(event, dict) and
            event.get("event") == "audit" and event.get("batch_id") == batch["batch_id"]]
        token = request1.get("reservation_token") if isinstance(request1, dict) else None
        if len(audits) != 1 or audits[0].get("status") != "pass" or \
           audits[0].get("outcome") != "pass" or audits[0].get("cleanup_resolution") != "confirmed" or \
           audits[0].get("result_sha256") != digest(artifact_raw["second_receipt_sha256"]) or \
           audits[0].get("cleanup_evidence_sha256") != digest(artifact_raw["second_receipt_sha256"]) or \
           request1.get("batch_id") != batch["batch_id"] or request1.get("sequence") != 1 or \
           request2.get("batch_id") != batch["batch_id"] or request2.get("sequence") != 2 or \
           not private_route_request_discriminator_valid(request1, root=batch_root) or \
           not private_route_request_discriminator_valid(request2, root=batch_root) or \
           not private_route_request_paths_match(request1, route) or \
           not private_route_request_paths_match(request2, route) or \
           request1.get("private_root") != str(batch_root) or request2.get("private_root") != str(batch_root) or \
           request2.get("first_audit_sha256") != digest(artifact_raw["session1_audit_sha256"]) or \
           request2.get("reservation_token") != token or \
           claim1.get("batch_id") != batch["batch_id"] or claim1.get("sequence") != 1 or \
           claim1.get("schema") != "private-route-claim.v1" or claim1.get("state") != "consumed" or \
           claim1.get("synthetic") is not False or claim2.get("batch_id") != batch["batch_id"] or \
           claim2.get("sequence") != 2 or claim2.get("schema") != "private-route-claim.v1" or \
           claim2.get("state") != "consumed" or claim2.get("synthetic") is not False or \
           receipt1.get("batch_id") != batch["batch_id"] or receipt1.get("sequence") != 1 or \
           receipt1.get("synthetic") is not False or \
           receipt1.get("request_sha256") != digest(artifact_raw["request_sha256"]) or \
           receipt2.get("batch_id") != batch["batch_id"] or receipt2.get("sequence") != 2 or \
           receipt2.get("synthetic") is not False or \
           receipt2.get("request_sha256") != digest(artifact_raw["second_request_sha256"]) or \
           not validate_private_first_session_gate(receipt1, session_audit1, artifact_raw["receipt_sha256"],
               [], allow_synthetic=False, request=request1,
               request_raw=artifact_raw["request_sha256"]) or \
           session_audit2 != {"schema": "private-route-session-audit.v1", "policy": "D-22",
               "batch_id": batch["batch_id"], "sequence": 2, "outcome": "session-pass",
               "synthetic": False, "acceptance_eligible": False,
               "controller_receipt_sha256": digest(artifact_raw["second_receipt_sha256"]),
               "source_sha256": receipt2.get("source_sha256"), "review_sha256": receipt2.get("review_sha256"),
               "readiness_sha256": receipt2.get("readiness_sha256")} or \
           batch.get("audit_sha256") != digest(json.dumps([digest(artifact_raw["session1_audit_sha256"]),
               digest(artifact_raw["session2_audit_sha256"])], separators=(",", ":")).encode()) or \
           batch.get("reservation_token_sha256") != digest(str(token or "").encode()):
            raise RecoveryError("successor-outcome-acceptance-artifact-join")
        passing = [event for event in ledger.get("events", []) if isinstance(event, dict) and
            event.get("event") == "audit" and event.get("status") == "pass" and
            event.get("outcome") == "pass" and event.get("cleanup_resolution") == "confirmed"]
        if not passing or passing[-1].get("batch_id") != batch["batch_id"] or \
           verify_private_route_acceptance(route=route).get("status") != "pass":
            raise RecoveryError("successor-outcome-acceptance-production-join")
    else:
        raise RecoveryError("successor-outcome-kind")
    return {"status": "verified", "outcome": result["outcome"],
        "acceptance_eligible": False, "native_hold": "preserved"}


def private_route_cli_path(value: str | Path) -> Path:
    """Normalize explicit CLI paths lexically, retaining symlinks for no-follow checks."""
    candidate = Path(value)
    joined = candidate if candidate.is_absolute() else ROOT / candidate
    normalized = Path(os.path.normpath(os.fspath(joined)))
    if not candidate.is_absolute():
        try:
            normalized.relative_to(ROOT)
        except ValueError as exc:
            raise RecoveryError("private-route-cli-path-outside-project") from exc
    return normalized




def validate_route_reservation_absence_is_bound_to_same_batch(request: dict, batch_root: Path) -> bool:
    return request.get("batch_id") == batch_root.name and request.get("reservation_owner") == batch_root.name and \
        request.get("reservation_root") == str(batch_root.parent.parent) and \
        isinstance(request.get("reservation_token"), str) and \
        re.fullmatch(r"[a-f0-9]{32}", request["reservation_token"]) is not None and \
        re.fullmatch(r"[a-f0-9]{64}", request.get("expected", {}).get("reservation_sha256", "")) is not None


def private_no_session_cleanup(stage: dict | None, activity: dict | None,
                               controller_errors: list[str], blocker: str | None = None,
                               synthetic: bool = False) -> str:
    """Only an audited no-launch fact plus controller reap permits no-session lease release."""
    if controller_errors:
        return "unknown"
    if isinstance(stage, dict):
        consumer = child_consumer()
        if stage.get("schema") == "private-route-diagnostic-failure.v1":
            if not consumer.validate_private_route_diagnostic_failure(stage, stage.get("sequence"),
                    allow_synthetic=synthetic):
                return "unknown"
            counters = activity if isinstance(activity, dict) else {}
            zero_activity = all(type(counters.get(key)) is int and counters.get(key) == 0
                for key in ("launches", "key_events", "captures", "permission_queries", "global_process_queries"))
            return "not_needed" if stage.get("stage") == "authorization" and \
                stage.get("status") == "authorization-denied" and \
                stage.get("launch_state") == "not_invoked" and zero_activity else "unknown"
        if not consumer.validate_private_stage_failure(stage, stage.get("sequence"),
                                                       allow_synthetic=synthetic):
            return "unknown"
        return "not_needed" if stage.get("launch_state") == "not_invoked" and \
            stage.get("cleanup_state") == "not_needed" else "unknown"
    # Empty counters plus a blocker do not prove launch was never attempted.
    # Only a validated durable stage record may establish prelaunch cleanup.
    return "unknown"


def audit_private_route_batch(root: Path, route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    if root.parent != route.install_root / "batches" or \
       not re.fullmatch(r"[a-f0-9]{32}", root.name) or root.is_symlink():
        raise RecoveryError("private-route-batch-root")
    request = checked_json(root / "request-1.json")
    if not private_route_request_paths_match(request, route):
        raise RecoveryError("private-route-request-paths-mismatch")
    expected_review = request.get("expected")
    if not isinstance(expected_review, dict) or \
       expected_review.get("review_sha256") != digest(read_source(route.review_path)):
        raise RecoveryError("private-route-review-digest-mismatch")
    sequence = 2 if (root / "controller-receipt-2.json").exists() else 1
    receipt = checked_json(root / f"controller-receipt-{sequence}.json")
    consumer = child_consumer()
    audited = consumer.audit_private_route_receipt(receipt, private_root=root)
    expected = request.get("expected")
    if not private_route_request_discriminator_valid(request, root=root) or request.get("policy") != "D-22" or \
       request.get("batch_id") != root.name or not isinstance(expected, dict) or \
       receipt.get("batch_id") != root.name or receipt.get("sequence") != sequence or \
       receipt.get("expected") != expected or \
       receipt.get("install_manifest_sha256") != expected.get("install_manifest_sha256") or \
       receipt.get("config_sha256") != expected.get("config_sha256") or \
       receipt.get("reservation_sha256") != expected.get("reservation_sha256") or \
       receipt.get("authority_sha256") != expected.get("authority_sha256") or \
       receipt.get("review_sha256") != expected.get("review_sha256") or \
       receipt.get("readiness_sha256") != expected.get("readiness_sha256") or \
       receipt.get("source_sha256") != expected.get("source_sha256"):
        raise RecoveryError("private-route-receipt-join")
    config = read_source(root / "retroarch.cfg", limit=16 * 1024)
    if digest(config) != expected.get("config_sha256") or config != consumer.private_config_bytes(root):
        raise RecoveryError("private-route-config-drift")
    install = checked_json(route.install_root / "install-record.json")
    validate_private_install(install, root=route.install_root, allow_synthetic=route.synthetic)
    reservation_path = route.install_root / "route-reservation.json"
    if os.path.lexists(reservation_path):
        reservation_sha = validate_route_reservation(route.install_root, root.name,
                                                     request.get("reservation_token", ""))
    else:
        prior = next((event for event in private_batch_ledger_events(route.ledger_path)
                      if event.get("event") == "audit" and event.get("batch_id") == root.name), None)
        receipt_sha = digest(read_source(root / f"controller-receipt-{sequence}.json"))
        if not isinstance(prior, dict) or prior.get("result_sha256") != receipt_sha or \
           prior.get("cleanup_resolution") not in {"confirmed", "not_needed"}:
            raise RecoveryError("private-route-reservation-missing-without-audit")
        reservation_sha = expected.get("reservation_sha256")
    if reservation_sha != expected.get("reservation_sha256"):
        raise RecoveryError("private-route-reservation-drift")
    no_session_cleanup = None
    if receipt.get("sessions"):
        process_errors = consumer.audit_controller_process(root, suffix=f"-{sequence}")
        if process_errors:
            raise RecoveryError("private-route-controller-reap-unconfirmed")
        session = receipt["sessions"][0]
        private_session = receipt["private_sessions"][0]
        audit_value = {"schema": "private-route-session-audit.v1", "policy": "D-22",
            "batch_id": root.name, "sequence": sequence, "outcome": audited["outcome"],
            "synthetic": receipt.get("synthetic") is True, "acceptance_eligible": False,
            "controller_receipt_sha256": digest(read_source(root / f"controller-receipt-{sequence}.json")),
            "source_sha256": expected["source_sha256"], "review_sha256": expected["review_sha256"],
            "readiness_sha256": expected["readiness_sha256"]}
        persist_private_session_audit(root, sequence, audit_value)
        session_cleanup_confirmed = session.get("wait_reaped") is True and \
            private_session.get("cleanup_confirmed") is True and session.get("normal_exit_reason") is not None and \
            audited.get("deadline_cleanup_confirmed") is not False
        if audited["outcome"] == "session-pass" and (not session_cleanup_confirmed or \
           session.get("normal_exit_reason") != "exit" or session.get("normal_exit_status") != 0):
            raise RecoveryError("private-route-clean-close-required")
        no_session_cleanup = "confirmed" if session_cleanup_confirmed else "unknown"
    else:
        process_errors = consumer.audit_controller_process(root, suffix=f"-{sequence}")
        stage = receipt.get("stage_failure")
        stage_valid = False
        if isinstance(stage, dict):
            if stage.get("schema") == "private-route-diagnostic-failure.v1":
                stage_valid = consumer.validate_private_route_diagnostic_failure(stage, sequence,
                    allow_synthetic=route.synthetic)
            else:
                stage_file = root / f"session-{sequence}-stage-failure.json"
                durable_stage = consumer.audit_stage_failure(root, sequence, stage_file.name)
                stage_valid = json.dumps(durable_stage, sort_keys=True, separators=(",", ":")) == \
                    json.dumps(stage, sort_keys=True, separators=(",", ":"))
        activity = receipt.get("native_activity")
        cleanup = private_no_session_cleanup(stage if stage_valid else ({} if stage is not None else None),
                                             activity, process_errors, receipt.get("blocker"),
                                             synthetic=route.synthetic)
        no_session_cleanup = cleanup
        receipt_sha = digest(read_source(root / f"controller-receipt-{sequence}.json"))
        if cleanup == "unknown":
            finalize_private_batch_event(root.name, "no-go",
                str((stage or {}).get("failed_stage") or receipt.get("blocker") or "unclassified"),
                expected["source_sha256"], receipt_sha, "unknown",
                str((stage or {}).get("launch_state") or "unknown"), route.ledger_path)
            return {"status": "no-go", "outcome": "no-go", "acceptance_eligible": False,
                    "synthetic": receipt.get("synthetic") is True, "cleanup_resolution": "unknown"}
        finalize_private_batch_event(root.name, "no-go",
            str((stage or {}).get("failed_stage") or receipt.get("blocker") or "session-incomplete"),
            expected["source_sha256"], receipt_sha, cleanup,
            str((stage or {}).get("launch_state") or "not_invoked"), route.ledger_path)
        if os.path.lexists(reservation_path):
            release_route_reservation(route.install_root, root.name, request.get("reservation_token", ""),
                                      owned_terminal=True, controller_reaped=True)
        return {"status": "no-go", "outcome": "no-go", "acceptance_eligible": False,
                "synthetic": receipt.get("synthetic") is True, "cleanup_resolution": cleanup}
    if sequence == 1:
        if audited["outcome"] != "session-pass":
            receipt_sha = digest(read_source(root / f"controller-receipt-{sequence}.json"))
            cleanup = no_session_cleanup or "unknown"
            stage = receipt.get("stage_failure") if isinstance(receipt.get("stage_failure"), dict) else {}
            finalize_private_batch_event(root.name, audited["outcome"],
                str(stage.get("failed_stage") or receipt.get("blocker") or "session-incomplete"),
                expected["source_sha256"], receipt_sha, cleanup,
                str(stage.get("launch_state") or ("started" if receipt.get("sessions") else "not_invoked")), route.ledger_path)
            if cleanup in {"confirmed", "not_needed"}:
                if os.path.lexists(route.install_root / "route-reservation.json"):
                    release_route_reservation(route.install_root, root.name, request.get("reservation_token", ""),
                        owned_terminal=True, controller_reaped=True)
        return {"status": audited["outcome"], "outcome": audited["outcome"],
                "acceptance_eligible": False, "synthetic": receipt.get("synthetic") is True,
                "cleanup_resolution": no_session_cleanup or "unknown"}
    first_receipt_path = root / "controller-receipt-1.json"
    first_receipt_raw = read_source(first_receipt_path, limit=256 * 1024)
    first_receipt = checked_json(first_receipt_path)
    first_audit = checked_json(root / "session-1-audit.json")
    first = consumer.audit_private_route_receipt(first_receipt, private_root=root)
    first_controller_errors = consumer.audit_controller_process(root, suffix="-1")
    first_request_raw = read_source(root / "request-1.json", limit=256 * 1024)
    first_request = json.loads(first_request_raw, object_pairs_hook=_unique)
    first_gate_passed = first.get("outcome") == "session-pass" and validate_private_first_session_gate(
        first_receipt, first_audit, first_receipt_raw, first_controller_errors,
        allow_synthetic=route.synthetic, request=first_request, request_raw=first_request_raw)
    if not first_gate_passed or audited["outcome"] != "session-pass":
        receipt_sha = digest(read_source(root / f"controller-receipt-{sequence}.json"))
        sessions_clean = all(isinstance(item, dict) and item.get("cleanup_confirmed") is True
                             for item in receipt.get("private_sessions", [])) and \
            audited.get("deadline_cleanup_confirmed") is not False
        cleanup = "confirmed" if not first_controller_errors and not process_errors and sessions_clean and \
            receipt.get("sessions") and receipt["sessions"][0].get("wait_reaped") is True else "unknown"
        finalize_private_batch_event(root.name, "no-go",
            str(receipt.get("blocker") or "session-incomplete"), expected["source_sha256"], receipt_sha,
            cleanup, "started", route.ledger_path)
        if cleanup == "confirmed":
            if os.path.lexists(route.install_root / "route-reservation.json"):
                release_route_reservation(route.install_root, root.name, request.get("reservation_token", ""),
                    owned_terminal=True, controller_reaped=True)
        return {"status": "no-go", "outcome": "no-go", "acceptance_eligible": False,
            "synthetic": receipt.get("synthetic") is True, "session_count": 2,
            "cleanup_resolution": cleanup, "reason": "private-route-two-session-control-failed"}
    receipt_sha = digest(read_source(root / f"controller-receipt-{sequence}.json"))
    if receipt.get("synthetic") is True:
        if not route.synthetic or first_receipt.get("synthetic") is not True:
            raise RecoveryError("synthetic-private-route-context-mismatch")
        finalize_private_batch_event(root.name, "no-go", "synthetic-proof-ineligible",
            expected["source_sha256"], receipt_sha, "confirmed", "started", route.ledger_path)
        if os.path.lexists(reservation_path):
            release_route_reservation(route.install_root, root.name, request.get("reservation_token", ""),
                owned_terminal=True, controller_reaped=True)
        return {"status": "no-go", "outcome": "no-go", "acceptance_eligible": False,
            "synthetic": True, "session_count": 2, "reason": "synthetic-controls-are-not-native-acceptance"}
    finalize_private_batch_event(root.name, "pass", None, expected["source_sha256"], receipt_sha,
                                 "confirmed", "started", route.ledger_path)
    if os.path.lexists(reservation_path):
        release_route_reservation(route.install_root, root.name, request.get("reservation_token", ""),
            owned_terminal=True, controller_reaped=True)
    return {"status": "pass", "outcome": "pass", "acceptance_eligible": True,
            "synthetic": False, "session_count": 2,
            "audit_sha256": digest(json.dumps([digest(read_source(root / "session-1-audit.json")),
                digest(read_source(root / "session-2-audit.json"))], separators=(",", ":")).encode())}


def validate_private_first_session_gate(receipt: dict, audit: dict, receipt_raw: bytes,
                                        controller_errors: list[str], *, allow_synthetic: bool = False,
                                        request: dict | None = None,
                                        request_raw: bytes | None = None) -> bool:
    """Require strict first-session result, exact receipt/audit join and controller reap."""
    public = receipt.get("sessions") if isinstance(receipt, dict) else None
    private = receipt.get("private_sessions") if isinstance(receipt, dict) else None
    if not isinstance(receipt, dict) or receipt.get("schema") not in {
           "genewhip-retroarch-private-route-receipt.v1", "genewhip-retroarch-private-route-receipt.v2"} or \
       receipt.get("policy") != "D-22" or receipt.get("sequence") != 1 or \
       receipt.get("outcome") != "session-pass" or receipt.get("blocker") is not None or \
       receipt.get("synthetic") is not allow_synthetic or receipt.get("acceptance_eligible") is not False or \
       receipt.get("stage_failure") is not None or not isinstance(public, list) or len(public) != 1 or \
       not isinstance(private, list) or len(private) != 1:
        return False
    if receipt["schema"] == "genewhip-retroarch-private-route-receipt.v2":
        expected_paths = {
            "readiness_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-READINESS.json",
            "review_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-REVIEW.md"}
        expected_hashes = {"app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
            "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
            "authority_sha256", "review_sha256", "readiness_sha256", "source_sha256",
            "portable_marker_sha256"}
        if not isinstance(request, dict) or not isinstance(request_raw, bytes) or \
           request.get("schema") != "genewhip-private-route-request.v2" or \
           not private_route_request_discriminator_valid(request) or \
           request.get("batch_id") != receipt.get("batch_id") or request.get("sequence") != 1 or \
           receipt.get("request_version") != request.get("schema") or \
           receipt.get("request_sha256") != digest(request_raw) or \
           receipt.get("dispatch_clearance_sha256") != request.get("dispatch_clearance_sha256") or \
           receipt.get("expected") != request.get("expected") or \
           not isinstance(request.get("expected"), dict) or \
           set(request["expected"]) != expected_hashes | set(expected_paths) or \
           any(request["expected"].get(key) != value for key, value in expected_paths.items()) or \
           any(not isinstance(request["expected"].get(key), str) or not re.fullmatch(
               r"[0-9a-f]{64}", request["expected"][key]) for key in expected_hashes):
            return False
    session, owned = public[0], private[0]
    expected_audit = {"schema": "private-route-session-audit.v1", "policy": "D-22",
        "batch_id": receipt.get("batch_id"), "sequence": 1, "outcome": "session-pass",
        "synthetic": allow_synthetic, "acceptance_eligible": False,
        "controller_receipt_sha256": digest(receipt_raw), "source_sha256": receipt.get("source_sha256"),
        "review_sha256": receipt.get("review_sha256"), "readiness_sha256": receipt.get("readiness_sha256")}
    return audit == expected_audit and controller_errors == [] and \
        session.get("normal_exit_reason") == "exit" and session.get("normal_exit_status") == 0 and \
        session.get("wait_reaped") is True and session.get("same_window_owner") is True and \
        session.get("same_window_identity") is True and owned.get("cleanup_confirmed") is True and \
        owned.get("termination_reason") == "exit" and owned.get("termination_status") == 0 and \
        owned.get("failure") is None


def verify_private_first_session(root: Path, request: dict, *, allow_synthetic: bool = False) -> dict:
    receipt_path = root / "controller-receipt-1.json"
    receipt_raw = read_source(receipt_path, limit=256 * 1024)
    receipt = checked_json(receipt_path)
    audit_path = root / "session-1-audit.json"
    audit_raw = read_source(audit_path, limit=64 * 1024)
    audit = checked_json(audit_path)
    consumer = child_consumer()
    interpreted = consumer.audit_private_route_receipt(receipt, private_root=root)
    controller_errors = consumer.audit_controller_process(root, suffix="-1")
    first_request_raw = read_source(root / "request-1.json", limit=256 * 1024)
    first_request = json.loads(first_request_raw, object_pairs_hook=_unique)
    if request.get("first_audit_sha256") != digest(audit_raw) or \
       not validate_private_first_session_gate(receipt, audit, receipt_raw, controller_errors,
           allow_synthetic=allow_synthetic, request=first_request, request_raw=first_request_raw) or \
       interpreted.get("outcome") != "session-pass":
        raise RecoveryError("private-route-second-session-first-audit")
    return audit


def persist_private_session_audit(root: Path, sequence: int, value: dict) -> bool:
    if type(sequence) is not int or sequence not in (1, 2):
        raise RecoveryError("private-session-audit-sequence")
    path = root / f"session-{sequence}-audit.json"
    if path.exists() or path.is_symlink():
        if checked_json(path) != value:
            raise RecoveryError("private-session-audit-drift")
        return True
    write_exclusive(path, value)
    return True


def private_diagnostics_directory_safe(path: Path) -> bool:
    """Diagnostics are private auxiliary data, never a discovered proof inventory."""
    try:
        info = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700


def execute_private_route_batch(request_path: Path, controller_timeout: int = 300,
                                route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    if not route.synthetic and (request_path.name not in {"request-1.json", "request-2.json"} or
                                not 1 <= controller_timeout <= 300):
        require_private_capture_dispatch_clearance()
    if not 1 <= controller_timeout <= 300 or request_path.name not in {"request-1.json", "request-2.json"}:
        raise RecoveryError("private-route-controller-timeout-or-request")
    readiness = verify_private_route_readiness(route)
    root = request_path.parent
    if root.parent != route.install_root / "batches" or root.is_symlink() or \
       root.name != re.sub(r"^genewhip-private-route-", "", root.name):
        raise RecoveryError("private-route-request-root")
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise RecoveryError("private-route-root-permissions")
    request = checked_json(request_path)
    if not private_route_request_paths_match(request, route):
        raise RecoveryError("private-route-request-paths-mismatch")
    expected_review = request.get("expected")
    if not isinstance(expected_review, dict) or \
       expected_review.get("review_sha256") != digest(read_source(route.review_path)):
        raise RecoveryError("private-route-review-digest-mismatch")
    if not route.synthetic and (request.get("schema") != "genewhip-private-route-request.v2" or
                                not private_route_request_discriminator_valid(request, root=root)):
        require_private_capture_dispatch_clearance()
    expected_names = {"claims", "config", "home", "overrides", "remaps", "autoconfig", "savefiles", "states", "system", "screenshots",
        "cache", "playlists", "recordings", "cheats", "history", "core-options", "logs",
        "retroarch.cfg", "request-1.json"}
    if request_path.name == "request-2.json":
        expected_names |= {"request-2.json", "controller-receipt-1.json", "controller-owner-1.json",
            "controller-process-1.json", "session-1-audit.json", "session-1-launch-attempt.json",
            "session-1-owned-process.json",
            "session-1-baseline.png", "session-1-after-start.png",
            "session-1-right-held.png", "session-1-after-release.png", "native-diagnostics"}
        if (root / "session-1-lifecycle-deadline.json").exists():
            expected_names.add("session-1-lifecycle-deadline.json")
        if not private_diagnostics_directory_safe(root / "native-diagnostics"):
            raise RecoveryError("private-route-diagnostics-directory-unsafe")
        prior_request_sha = digest(read_source(root / "request-1.json"))
        prior_source_sha = request.get("expected", {}).get("source_sha256")
        dispatch_names: set[str] = set()
        for entry in root.iterdir():
            match = re.fullmatch(r"session-1-cleanup-dispatch-([a-z-]+)-([0-9a-f]{32})\.json", entry.name)
            if not match:
                continue
            if len(dispatch_names) >= 64:
                raise RecoveryError("private-route-dispatch-receipt-cap")
            value = checked_json(entry)
            required_dispatch = {"schema", "nonce", "request_sha256", "source_sha256", "controller_pid",
                "controller_sha256", "enqueued_nanos", "started_nanos", "returned_nanos", "deadline_nanos",
                "executed_on_main_thread", "status", "acceptance_eligible", "stage", "child_pid",
                "child_start_token", "child_uid", "child_executable", "child_identity_retained", "window_id",
                "window_owner_pid", "window_on_screen", "same_retained_window"}
            timestamps = [value.get(name) for name in ("enqueued_nanos", "started_nanos", "returned_nanos", "deadline_nanos")]
            if set(value) != required_dispatch or value.get("schema") != "phase9-cleanup-dispatch-handshake.v1" or \
               value.get("nonce") != match.group(2) or value.get("stage") != match.group(1) or \
               value.get("request_sha256") != prior_request_sha or value.get("source_sha256") != prior_source_sha or \
               not exact_integer(value.get("controller_pid"), minimum=1) or \
               not re.fullmatch(r"[0-9a-f]{64}", value.get("controller_sha256", "")) or \
               any(not exact_integer(item, minimum=1) for item in timestamps) or \
               not timestamps[0] <= timestamps[1] <= timestamps[2] <= timestamps[3] or \
               timestamps[3] - timestamps[0] > 2_000_000_000 or \
               value.get("executed_on_main_thread") is not True or value.get("status") != "serviced" or \
               value.get("acceptance_eligible") is not False:
                raise RecoveryError("private-route-dispatch-receipt-invalid")
            if match.group(1) == "prelaunch":
                if any(value.get(field) is not None for field in
                       ("child_pid", "child_start_token", "child_uid", "child_executable", "window_id", "window_owner_pid")) or \
                   value.get("child_identity_retained") is not False or value.get("window_on_screen") is not False or \
                   value.get("same_retained_window") is not False:
                    raise RecoveryError("private-route-dispatch-prelaunch-identity-overclaim")
            else:
                if not exact_integer(value.get("child_pid"), minimum=1) or \
                   not exact_integer(value.get("child_start_token"), minimum=1) or \
                   not exact_integer(value.get("child_uid"), minimum=0) or \
                   not isinstance(value.get("child_executable"), str) or \
                   value.get("child_identity_retained") is not True:
                    raise RecoveryError("private-route-dispatch-child-identity-invalid")
                if match.group(1) in {"runtime", "key-start", "key-right", "key-start-execution", "key-right-execution"} and \
                   (value.get("window_id") is None or value.get("window_owner_pid") != value.get("child_pid") or \
                    value.get("window_on_screen") is not True or value.get("same_retained_window") is not True):
                    raise RecoveryError("private-route-dispatch-window-identity-invalid")
            dispatch_names.add(entry.name)
        if "session-1-cleanup-dispatch-prelaunch-" not in "\n".join(dispatch_names) or \
           "session-1-cleanup-dispatch-runtime-" not in "\n".join(dispatch_names):
            raise RecoveryError("private-route-dispatch-receipts-missing")
        expected_names |= dispatch_names
    if {entry.name for entry in root.iterdir()} != expected_names:
        raise RecoveryError("private-route-root-unexpected-entry")
    expected_claims = {"claim-1.json"} if request_path.name == "request-1.json" else {"claim-1.json", "claim-2.json"}
    if {entry.name for entry in (root / "claims").iterdir()} != expected_claims:
        raise RecoveryError("private-route-claim-inventory")
    install_record = checked_json(route.install_root / "install-record.json")
    install = validate_private_install(install_record, root=route.install_root,
                                       allow_synthetic=route.synthetic)
    if not route.synthetic and os.environ.get("GENEWHIP_PROCESS_CONTEXT") != "host-cleanup-v1":
        raise RecoveryError("host-process-context-required")
    helper = None
    if not route.synthetic:
        process_module = importlib.util.spec_from_file_location("private_route_process_capture",
            ROOT / "scripts/evidence/phase5_process.py")
        if process_module is None or process_module.loader is None:
            raise RecoveryError("host-process-recorder-unavailable")
        helper = importlib.util.module_from_spec(process_module)
        process_module.loader.exec_module(helper)
        helper.process_boundary().require_host_process_context()
    required = {"schema", "policy", "batch_id", "sequence", "first_audit_sha256", "private_root",
        "config", "app", "module", "fixture", "claim_root", "reservation_root", "reservation_owner",
        "reservation_token", "authority", "decision", "expected"}
    if request.get("schema") == "genewhip-private-route-request.v2":
        required |= {"dispatch_clearance_path", "dispatch_clearance_sha256", "runtime_dispatch"}
    source = source_digests()
    project_root = route.install_root.parents[1]
    expected = request.get("expected")
    if set(request) != required or not private_route_request_discriminator_valid(request, root=root) or \
       request.get("policy") != "D-22" or request.get("batch_id") != root.name or \
       request.get("private_root") != str(root) or request.get("claim_root") != str(root / "claims") or \
       request.get("config") != str(root / "retroarch.cfg") or \
       request.get("app") != install["app_executable"] or \
       request.get("module") != (project_root / "build/phase9-regression/genewhip_libretro.dylib").as_posix() or \
       request.get("fixture") != (project_root / "fixtures/independent-game-v2/game.bin").as_posix() or \
       not isinstance(expected, dict) or \
       expected.get("source_sha256") != digest(json.dumps(source, sort_keys=True).encode()) or \
       expected.get("authority_sha256") != digest(read_source(route.authority_path)) or \
       expected.get("review_sha256") != digest(read_source(route.review_path)) or \
       expected.get("readiness_sha256") != digest(read_source(route.readiness_path)) or \
       expected.get("install_manifest_sha256") != install["manifest_sha256"] or \
       expected.get("install_manifest_file_sha256") != install_record.get("manifest_file_sha256") or \
       request.get("decision") != (PRIVATE_ROUTE_POLICY | expected):
        raise RecoveryError("private-route-request-stale-or-malformed")
    if validate_route_reservation(route.install_root, root.name,
                                  request.get("reservation_token", "")) != expected.get("reservation_sha256"):
        raise RecoveryError("private-route-reservation-stale")
    consumer = child_consumer()
    config_raw = read_source(root / "retroarch.cfg", limit=16 * 1024)
    if digest(config_raw) != expected.get("config_sha256") or config_raw != consumer.private_config_bytes(root):
        raise RecoveryError("private-route-config-drift")
    sequence = request.get("sequence")
    if type(sequence) is not int or sequence not in (1, 2):
        raise RecoveryError("private-route-sequence")
    claim = checked_json(root / "claims" / f"claim-{sequence}.json")
    if claim != {"schema": "private-route-claim.v1", "batch_id": root.name,
                 "sequence": sequence, "state": "available", "synthetic": route.synthetic}:
        raise RecoveryError("private-route-claim-not-available")
    if sequence == 2:
        verify_private_first_session(root, request, allow_synthetic=route.synthetic)
    elif request.get("first_audit_sha256") is not None:
        raise RecoveryError("private-route-first-session-audit-unexpected")
    if private_route_uses_09_41_abort_binding(route) and route.readiness_path in (
            PHASE / "09-46-READINESS.json", PRIVATE_09_48_READINESS):
        # Actual request admission independently consumes the same exact repair
        # graph checked before and after reservation acquisition.
        repair_path = PRIVATE_09_48_REPAIR if route.readiness_path == PRIVATE_09_48_READINESS else \
            PHASE / "09-46-REPAIR.json"
        repair = checked_json(repair_path)
        events = private_batch_ledger_events(route.ledger_path)
        if events and events[-1].get("event") == "prepared" and events[-1].get("batch_id") == root.name:
            events = events[:-1]
        source_now = digest(json.dumps(source_digests(), sort_keys=True).encode())
        validate_private_route_batch_repair_record(events, repair, route, readiness,
            current_source=source_now, review_sha=digest(read_source(route.review_path)),
            readiness_sha=digest(read_source(route.readiness_path)),
            new_reservation=(root.name, request.get("reservation_token", "")))
    deadline = time.monotonic() + controller_timeout
    controller_sha, manifest_sha = private_route_controller_identity(readiness)
    if route.synthetic and route.controller_binary is not None:
        binary = route.controller_binary
        if binary.is_symlink() or digest(read_source(binary, limit=128 * 1024 * 1024)) != \
           controller_sha:
            raise RecoveryError("private-route-source-bound-controller-binary-mismatch")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RecoveryError("private-route-controller-deadline")
        route.controller_runner(binary, request_path, root / f"controller-receipt-{sequence}.json",
                                project_root, timeout=remaining)
    else:
        artifact = resolve_private_controller_binary(controller_sha, manifest_sha)
        binary = artifact["path"]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RecoveryError("private-route-controller-deadline")
        def owner_callback(receipt: dict) -> None:
            write_exclusive(root / f"controller-owner-{sequence}.json", receipt)
        with helper.receipt_file(root, Path(f"controller-process-{sequence}.json")) as stream:
            helper.run([str(binary), "--native-private-recovery-session", "--request", str(request_path),
                "--receipt", str(root / f"controller-receipt-{sequence}.json")], cwd=ROOT,
                timeout=remaining, cap=64 * 1024, runs=[], text=False,
                process_receipt_stream=stream, ownership_callback=owner_callback)
    controller_receipt = checked_json(root / f"controller-receipt-{sequence}.json")
    embedded_stage = controller_receipt.get("stage_failure")
    if embedded_stage is not None:
        if not consumer.validate_private_stage_failure(embedded_stage, sequence,
                                                       allow_synthetic=route.synthetic):
            raise RecoveryError("private-route-stage-failure-invalid")
        write_exclusive(root / f"session-{sequence}-stage-failure.json", embedded_stage)
    result = audit_private_route_batch(root, route)
    if sequence == 1 and result.get("status") == "session-pass":
        write_exclusive(root / "claims/claim-2.json", {"schema": "private-route-claim.v1",
            "batch_id": root.name, "sequence": 2, "state": "available", "synthetic": route.synthetic})
        request2 = dict(request)
        request2["sequence"] = 2
        request2["first_audit_sha256"] = digest(read_source(root / "session-1-audit.json"))
        write_exclusive(root / "request-2.json", request2)
        return execute_private_route_batch(root / "request-2.json", controller_timeout, route)
    return result


def integrate_private_route_desktop(root: Path, route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    audit = audit_private_route_batch(root, route)
    if route.synthetic:
        raise RecoveryError("private-route-synthetic-integration-rejected")
    if audit.get("status") != "pass" or audit.get("acceptance_eligible") is not True:
        raise RecoveryError("private-route-integration-requires-two-session-pass")
    verify_private_route_acceptance_bindings(root, route)
    receipt = checked_json(root / "controller-receipt-2.json")
    desktop = importlib.util.spec_from_file_location("private_route_desktop_consumer",
        ROOT / "scripts/evidence/retroarch_desktop.py")
    if desktop is None or desktop.loader is None:
        raise RecoveryError("private-route-desktop-consumer-unavailable")
    desktop_consumer = importlib.util.module_from_spec(desktop)
    desktop.loader.exec_module(desktop_consumer)
    original = private_route_expected_projection(root, audit, receipt)
    output = ROOT / "evidence/phase9-retroarch-recovery.json"
    write_exclusive(output, original)
    return {"path": output.relative_to(ROOT).as_posix(), "status": "pass", "acceptance_eligible": True}


def private_route_companion_report() -> tuple[dict, str]:
    report_path = ROOT / "build/phase9-regression/libretro-route.json"
    try:
        raw = read_source(report_path, limit=256 * 1024)
    except OSError as exc:
        raise RecoveryError("private-route-companion-report-unavailable") from exc
    try:
        report = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise RecoveryError("private-route-companion-report-invalid-json") from exc
    module_path = ROOT / "scripts/evidence/libretro_route.py"
    spec = importlib.util.spec_from_file_location("private_route_raw_companion", module_path)
    if spec is None or spec.loader is None:
        raise RecoveryError("private-route-companion-validator-unavailable")
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    consumer = child_consumer()
    error = validator.validate_report(report, root=ROOT,
        library_path=ROOT / "build/phase9-regression/genewhip_libretro.dylib")
    if error != "ok" or report.get("status") != "unknown" or report.get("route_status") != "pass" or \
       report.get("library_sha256") != consumer.PINNED_MODULE or \
       report.get("fixture_id") != validator.FIXTURE_ID or \
       report.get("rom_sha256") != validator.ROOT_SHA256["rom_sha256"] or \
       report.get("fixture_source_sha256") != validator.ROOT_SHA256["fixture_source_sha256"] or \
       report.get("scenario_sha256") != validator.ROOT_SHA256["scenario_sha256"] or \
       report.get("outcome_counts") != {"pass": 3, "fail": 0, "skipped": 0, "unknown": 0}:
        raise RecoveryError("private-route-companion-report-not-current-qualified-pass")
    callbacks = report.get("callback_counts")
    required = ("video", "input_poll", "input_state", "audio_batch")
    if not isinstance(callbacks, dict) or any(type(callbacks.get(key)) is not int or callbacks[key] <= 0
                                               for key in required) or \
       type(report.get("pcm_frames")) is not int or report["pcm_frames"] <= 0:
        raise RecoveryError("private-route-companion-callbacks-invalid")
    return report, digest(raw)


def private_route_expected_projection(root: Path, audit: dict, receipt: dict) -> dict:
    if audit.get("status") != "pass" or audit.get("acceptance_eligible") is not True or \
       audit.get("synthetic") is not False:
        raise RecoveryError("private-route-integration-requires-two-session-pass")
    report, companion_sha = private_route_companion_report()
    desktop = importlib.util.spec_from_file_location("private_route_desktop_consumer",
        ROOT / "scripts/evidence/retroarch_desktop.py")
    if desktop is None or desktop.loader is None:
        raise RecoveryError("private-route-desktop-consumer-unavailable")
    desktop_consumer = importlib.util.module_from_spec(desktop)
    desktop.loader.exec_module(desktop_consumer)
    original = json.loads(read_source(ROOT / "evidence/phase9-retroarch-desktop.json"))
    original["private_proofs"]["companion_report_sha256"] = companion_sha
    original["companion"].update({
        "route_status": "pass", "video_callbacks": report["callback_counts"]["video"],
        "input_poll_callbacks": report["callback_counts"]["input_poll"],
        "input_state_callbacks": report["callback_counts"]["input_state"],
        "audio_batch_callbacks": report["callback_counts"]["audio_batch"],
        "stereo_audio_frames": report["pcm_frames"],
        "module_sha256": report["library_sha256"]})
    public_sessions = []
    event_map = {"enter-down": "start-down", "enter-up": "start-up",
                 "d-down": "right-down", "d-up": "right-up"}
    for sequence in (1, 2):
        session_receipt = checked_json(root / f"controller-receipt-{sequence}.json")
        public = session_receipt["sessions"][0]
        item = {key: public[key] for key in ("sequence", "provenance", "app_sha256",
            "module_sha256", "config_sha256", "fixture_sha256", "duration_ms", "title_removed",
            "marker_start", "marker_end", "released", "capture_sha256", "normal_exit_reason",
            "normal_exit_status", "wait_reaped", "same_window_owner", "same_window_identity")}
        item["event_edges"] = [event_map.get(event, event) for event in public["event_edges"]]
        item["audit_sha256"] = audit["audit_sha256"]
        public_sessions.append(item)
    original["status"] = "pass"
    original["route_status"] = "pass"
    original["acceptance_route"] = "child-trial"
    original["child_trial"] = {"schema": "genewhip-retroarch-child-trial.v1", "status": "pass",
        "acceptance_eligible": True, "blocker": None, "provenance": "audited-native", "focus": "unknown",
        "source_sha256": receipt["source_sha256"], "review_sha256": receipt["review_sha256"],
        "audit_sha256": audit["audit_sha256"], "companion_sha256": companion_sha,
        "sessions": public_sessions}
    errors = desktop_consumer.validate_record(original) + desktop_consumer.require_pass(original)
    if errors:
        raise RecoveryError("private-route-desktop-strict-consumer-rejected")
    return original


def require_private_route_projection_bytes(actual: bytes, expected: bytes) -> None:
    if actual != expected:
        raise RecoveryError("private-route-acceptance-projection-mismatch")


def verify_private_route_acceptance_bindings(root: Path,
                                             route: PrivateRouteContext | None = None) -> None:
    route = private_route_context(route)
    readiness = verify_private_route_readiness(route)
    request = checked_json(root / "request-1.json")
    if not private_route_request_paths_match(request, route):
        raise RecoveryError("private-route-request-paths-mismatch")
    install_record = checked_json(route.install_root / "install-record.json")
    install = validate_private_install(install_record, root=route.install_root,
                                       allow_synthetic=route.synthetic)
    source = source_digests()
    expected = request.get("expected")
    if not isinstance(expected, dict):
        raise RecoveryError("private-route-acceptance-current-binding-mismatch")
    project_root = route.install_root.parents[1]
    module = project_root / "build/phase9-regression/genewhip_libretro.dylib"
    fixture = project_root / "fixtures/independent-game-v2/game.bin"
    bindings = {"source_sha256": digest(json.dumps(source, sort_keys=True).encode()),
        "review_sha256": digest(read_source(route.review_path)),
        "readiness_sha256": digest(read_source(route.readiness_path)),
        "authority_sha256": digest(read_source(route.authority_path)),
        "install_manifest_sha256": install["manifest_sha256"],
        "install_manifest_file_sha256": install_record["manifest_file_sha256"],
        "app_sha256": child_consumer().PINNED_APP,
        "module_sha256": child_consumer().PINNED_MODULE,
        "fixture_sha256": child_consumer().PINNED_ROM}
    if root.parent != route.install_root / "batches" or request.get("private_root") != str(root) or \
       request.get("module") != module.as_posix() or request.get("fixture") != fixture.as_posix() or \
       any(expected.get(key) != value for key, value in bindings.items()):
        raise RecoveryError("private-route-acceptance-current-binding-mismatch")


def verify_private_route_acceptance(*, output_path: Path | None = None,
                                    ledger_path: Path | None = None,
                                    install_root: Path | None = None,
                                    route: PrivateRouteContext | None = None) -> dict:
    route = private_route_context(route)
    output = output_path if output_path is not None else ROOT / "evidence/phase9-retroarch-recovery.json"
    ledger = ledger_path if ledger_path is not None else PRIVATE_BATCH_LEDGER
    if not output.exists():
        raise RecoveryError("private-route-acceptance-projection-missing")
    ledger_record = checked_json(ledger)
    events = ledger_record.get("events") if isinstance(ledger_record, dict) else None
    if not isinstance(events, list):
        raise RecoveryError("private-route-ledger-invalid")
    passing = [event for event in events if event.get("event") == "audit" and
               event.get("status") == "pass" and event.get("outcome") == "pass" and
               event.get("cleanup_resolution") == "confirmed" and
               event.get("cleanup_evidence_sha256") == event.get("result_sha256")]
    if not passing:
        raise RecoveryError("private-route-acceptance-has-no-native-passing-batch")
    event = passing[-1]
    root = (install_root if install_root is not None else PRIVATE_INSTALL_ROOT) / "batches" / event["batch_id"]
    audit = audit_private_route_batch(root, route)
    request = checked_json(root / "request-1.json")
    if audit.get("status") != "pass" or audit.get("acceptance_eligible") is not True or \
       audit.get("synthetic") is not False or request.get("sequence") != 1:
        raise RecoveryError("private-route-acceptance-batch-recomputation-failed")
    verify_private_route_acceptance_bindings(root, route)
    if digest(read_source(root / "controller-receipt-2.json")) != event.get("result_sha256"):
        raise RecoveryError("private-route-acceptance-ledger-receipt-mismatch")
    receipt = checked_json(root / "controller-receipt-2.json")
    expected = private_route_expected_projection(root, audit, receipt)
    expected_raw = json.dumps(expected, sort_keys=True, indent=2, ensure_ascii=True).encode() + b"\n"
    actual_raw = read_source(output, limit=256 * 1024)
    require_private_route_projection_bytes(actual_raw, expected_raw)
    return {"status": "pass", "acceptance_eligible": True}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--prepare-private-install", action="store_true")
    group.add_argument("--prepare-private-controller-build", action="store_true")
    group.add_argument("--prepare-readiness", action="store_true")
    group.add_argument("--verify-readiness", action="store_true")
    group.add_argument("--prepare-batch", action="store_true")
    group.add_argument("--prepare-admission-query", action="store_true")
    group.add_argument("--audit-batch", metavar="RECORD")
    group.add_argument("--classify-prelaunch-failure", metavar="BATCH_ROOT")
    group.add_argument("--integrate-desktop", metavar="BATCH_ROOT")
    group.add_argument("--verify-acceptance", action="store_true")
    group.add_argument("--execute-batch", metavar="REQUEST")
    group.add_argument("--execute-admission-query", metavar="REQUEST")
    group.add_argument("--verify-private-disposition", metavar="RECORD")
    group.add_argument("--verify-capture-remedy", metavar="RECORD")
    group.add_argument("--verify-dispatch-clearance", metavar="PATH")
    group.add_argument("--verify-controller-admission", action="store_true")
    group.add_argument("--preflight-successor-capability", action="store_true")
    group.add_argument("--reconcile-timeout-cleanup", metavar="BATCH_ROOT")
    group.add_argument("--reconcile-predispatch-reservation", metavar="BATCH_ROOT")
    group.add_argument("--verify-predispatch-reconciliation", metavar="RECORD")
    group.add_argument("--verify-consumer-predispatch-inputs", metavar="BATCH_ROOT")
    group.add_argument("--reconcile-consumer-predispatch-reservation", metavar="BATCH_ROOT")
    group.add_argument("--verify-consumer-predispatch-reconciliation", metavar="RECORD")
    group.add_argument("--verify-dispatch-hold-inputs", metavar="BATCH_ROOT")
    group.add_argument("--reconcile-dispatch-hold-batch", metavar="BATCH_ROOT")
    group.add_argument("--verify-dispatch-hold-reconciliation", metavar="RECORD")
    group.add_argument("--verify-dispatch-hold-historical-facts", metavar="RECORD")
    group.add_argument("--record-historical-ledger-supplement", metavar="PATH")
    group.add_argument("--verify-historical-ledger-supplement", metavar="PATH")
    group.add_argument("--verify-reboot-reconciliation-inputs", metavar="BATCH_ROOT")
    group.add_argument("--reconcile-reboot-held-batch", metavar="BATCH_ROOT")
    group.add_argument("--verify-reboot-reconciliation", metavar="RECORD")
    group.add_argument("--verify-reconciliation-review", metavar="RECORD")
    group.add_argument("--verify-reconciliation-readiness", metavar="RECORD")
    group.add_argument("--write-reconciliation-readiness", metavar="RECORD")
    group.add_argument("--verify-reboot-reconciliation-eligibility", action="store_true")
    group.add_argument("--cleanup-profile-consistency", action="store_true")
    group.add_argument("--verify-reboot-reconciliation-chronology", metavar="BOOT_EVIDENCE")
    group.add_argument("--capture-reboot-evidence", metavar="PATH")
    group.add_argument("--verify-repair-record", metavar="PATH")
    group.add_argument("--record-preparation-abort", metavar="PATH")
    group.add_argument("--verify-preparation-abort-record", metavar="RECORD")
    group.add_argument("--verify-successor-route-inputs", action="store_true")
    group.add_argument("--verify-successor-outcome", metavar="PATH")
    parser.add_argument("--private-route", action="store_true")
    parser.add_argument("--offline-contract", action="store_true")
    parser.add_argument("--repair-record", type=Path)
    parser.add_argument("--timeout-seconds", type=int, default=60)
    parser.add_argument("--controller-timeout-seconds", type=int, default=300)
    parser.add_argument("--clearance-path", type=Path)
    parser.add_argument("--readiness-path", type=Path)
    parser.add_argument("--review-path", type=Path)
    parser.add_argument("--boot-evidence", type=Path)
    parser.add_argument("--reconciliation-path", type=Path)
    parser.add_argument("--reconciliation-review-path", type=Path)
    parser.add_argument("--reconciliation-profile", choices=("09-49", "09-50", "09-52", "09-55"))
    parser.add_argument("--reconciliation-stage", choices=("pristine", "review", "readiness", "capture", "disposition", "saved"))
    parser.add_argument("--stage", choices=("pristine", "review", "readiness", "capture", "consumed", "pending", "saved"))
    args = parser.parse_args(argv)
    selected_profile = PLAN55_RECONCILIATION_PROFILE if args.reconciliation_profile == "09-55" else \
        PLAN52_RECONCILIATION_PROFILE if args.reconciliation_profile == "09-52" else \
        PLAN50_RECONCILIATION_PROFILE if args.reconciliation_profile == "09-50" else None
    if args.cleanup_profile_consistency and (not args.private_route or args.reconciliation_profile != "09-55" or
            args.stage is None or args.timeout_seconds != 5 or args.reconciliation_stage is not None):
        parser.error("cleanup-profile-consistency requires private profile 09-55, --stage, and a five-second timeout")
    if args.stage is not None and not args.cleanup_profile_consistency:
        parser.error("--stage is limited to cleanup-profile-consistency")
    successor_selectors = (args.verify_successor_route_inputs, args.verify_successor_outcome is not None)
    if any(successor_selectors) and not args.private_route:
        parser.error("successor route selectors require --private-route")
    if any(successor_selectors) and (args.boot_evidence is not None or args.reconciliation_path is not None or
            args.repair_record is not None):
        parser.error("successor route selectors reject unrelated evidence overrides")
    if (args.verify_dispatch_hold_historical_facts or args.record_historical_ledger_supplement or
            args.verify_historical_ledger_supplement) and not args.private_route:
        parser.error("--verify-dispatch-hold-historical-facts requires --private-route")
    if args.verify_dispatch_hold_historical_facts and any(
            item is not None for item in (args.clearance_path, args.readiness_path, args.review_path)):
        parser.error("historical-facts selector rejects current clearance/readiness/review paths")
    if (args.reconcile_reboot_held_batch or args.verify_reboot_reconciliation or
            args.verify_reboot_reconciliation_inputs) and args.boot_evidence is None:
        parser.error("reboot reconciliation selectors require --boot-evidence")
    if args.reconcile_reboot_held_batch and args.reconciliation_path is None:
        parser.error("--reconcile-reboot-held-batch requires --reconciliation-path")
    if args.verify_reconciliation_review and any(item is not None for item in
            (args.boot_evidence, args.reconciliation_path, args.reconciliation_review_path)):
        parser.error("--verify-reconciliation-review rejects unrelated reconciliation overrides")
    if args.verify_reconciliation_review and not args.private_route:
        parser.error("--verify-reconciliation-review requires --private-route")
    if args.verify_reconciliation_readiness and (not args.private_route or args.reconciliation_profile not in {"09-50", "09-52", "09-55"}):
        parser.error("--verify-reconciliation-readiness requires a reviewed private-route reconciliation profile")
    if args.write_reconciliation_readiness and (not args.private_route or args.reconciliation_profile not in {"09-50", "09-52", "09-55"}):
        parser.error("--write-reconciliation-readiness requires a reviewed private-route reconciliation profile")
    if args.verify_reboot_reconciliation_eligibility and (not args.private_route or
            args.reconciliation_profile not in {"09-50", "09-52", "09-55"}):
        parser.error("--verify-reboot-reconciliation-eligibility requires a private-route reconciliation profile")
    if args.verify_reboot_reconciliation_chronology is not None and (not args.private_route or
            args.reconciliation_profile not in {"09-50", "09-52", "09-55"}):
        parser.error("--verify-reboot-reconciliation-chronology requires a private-route reconciliation profile")
    if args.reconciliation_profile is not None and not (
            args.cleanup_profile_consistency or args.verify_reboot_reconciliation_eligibility or args.capture_reboot_evidence or
            args.verify_reboot_reconciliation_chronology is not None or
            args.verify_reconciliation_review or args.verify_reconciliation_readiness or args.write_reconciliation_readiness or args.verify_reboot_reconciliation_inputs or
            args.reconcile_reboot_held_batch or args.verify_reboot_reconciliation):
        parser.error("--reconciliation-profile is limited to reconciliation selectors")
    if args.reconciliation_stage is not None and (not args.verify_reboot_reconciliation_eligibility or
            args.reconciliation_profile != "09-52"):
        parser.error("--reconciliation-stage is limited to 09-52 eligibility")
    plan50_transaction_selectors = (args.verify_reboot_reconciliation_inputs,
        args.reconcile_reboot_held_batch, args.verify_reboot_reconciliation)
    if args.reconciliation_profile in {"09-50", "09-52", "09-55"} and any(plan50_transaction_selectors) and \
       args.reconciliation_review_path is None:
        parser.error("transaction selectors require --reconciliation-review-path")
    if args.reconciliation_review_path is not None and not (
            args.verify_reboot_reconciliation_inputs or args.reconcile_reboot_held_batch or
            args.verify_reboot_reconciliation):
        parser.error("--reconciliation-review-path is limited to reboot reconciliation selectors")
    if args.offline_contract and not 1 <= args.timeout_seconds <= 60:
        parser.error("offline timeout must be 1..60 seconds")
    if args.repair_record and not args.prepare_batch:
        parser.error("--repair-record requires --prepare-batch")
    try:
        if args.verify_dispatch_clearance:
            value = verify_dispatch_clearance(Path(args.verify_dispatch_clearance), args.timeout_seconds)
            print(json.dumps(value, sort_keys=True))
            return 0
        if args.verify_capture_remedy:
            value = verify_capture_remedy(Path(args.verify_capture_remedy), args.timeout_seconds)
            print(json.dumps(value, sort_keys=True))
            return 0
        elif args.private_route:
            if args.cleanup_profile_consistency:
                value = verify_plan52_reconciliation_eligibility(stage=args.stage, profile=selected_profile)
                print(json.dumps(value, sort_keys=True))
                return 0
            if args.verify_reboot_reconciliation_eligibility:
                if any(item is not None for item in (args.boot_evidence, args.reconciliation_path,
                        args.reconciliation_review_path, args.clearance_path, args.readiness_path, args.review_path)):
                    parser.error("reconciliation eligibility rejects evidence and route overrides")
                if args.reconciliation_profile in {"09-52", "09-55"}:
                    value = verify_plan52_reconciliation_eligibility(stage=args.reconciliation_stage or "pristine",
                        profile=selected_profile)
                    print(json.dumps(value, sort_keys=True))
                    return 0
                route = private_route_context(PrivateRouteContext(clearance_path=PRIVATE_PLAN49_CLEARANCE,
                    readiness_path=PRIVATE_PLAN49_READINESS, review_path=PRIVATE_PLAN49_SOURCE_REVIEW))
                profile = selected_profile or PLAN50_RECONCILIATION_PROFILE
                reviewed_paths = (profile.review, profile.readiness, profile.review_dir)
                reviewed_artifacts_exist = any(os.path.lexists(path) for path in reviewed_paths)
                value = verify_plan52_reconciliation_eligibility(stage=args.reconciliation_stage or "pristine",
                    allow_outputs=reviewed_paths if reviewed_artifacts_exist else ()) if profile.profile == "09-52" else \
                    verify_plan50_reconciliation_eligibility(route,
                        allow_outputs=reviewed_paths if reviewed_artifacts_exist else ())
                if reviewed_artifacts_exist:
                    verify_plan50_reconciliation_review(profile.review, profile=profile)
                    verify_plan50_reconciliation_readiness(profile.readiness, profile=profile)
                print(json.dumps(value, sort_keys=True))
                return 0
            if args.verify_reboot_reconciliation_chronology is not None:
                if any(item is not None for item in (args.boot_evidence, args.reconciliation_path,
                        args.reconciliation_review_path, args.clearance_path, args.readiness_path, args.review_path)):
                    parser.error("plan50 chronology rejects evidence and route overrides")
                value = verify_plan50_reboot_chronology(private_route_cli_path(
                    args.verify_reboot_reconciliation_chronology), profile=selected_profile or PLAN50_RECONCILIATION_PROFILE)
                print(json.dumps(value, sort_keys=True))
                return 0
            if args.write_reconciliation_readiness:
                if any(item is not None for item in (args.boot_evidence, args.reconciliation_path,
                        args.reconciliation_review_path, args.clearance_path, args.readiness_path, args.review_path)):
                    parser.error("plan50 readiness creation rejects authority and reconciliation overrides")
                value = write_plan50_reconciliation_readiness(private_route_cli_path(
                    args.write_reconciliation_readiness), profile=selected_profile or PLAN50_RECONCILIATION_PROFILE)
                print(json.dumps(value, sort_keys=True))
                return 0
            if args.verify_reconciliation_readiness:
                if any(item is not None for item in (args.boot_evidence, args.reconciliation_path,
                        args.reconciliation_review_path, args.clearance_path, args.readiness_path, args.review_path)):
                    parser.error("plan50 readiness rejects unrelated authority and reconciliation overrides")
                value = verify_plan50_reconciliation_readiness(private_route_cli_path(
                    args.verify_reconciliation_readiness), timeout_seconds=args.timeout_seconds,
                    profile=selected_profile or PLAN50_RECONCILIATION_PROFILE)
                print(json.dumps(value, sort_keys=True))
                return 0
            if args.verify_reconciliation_review:
                if args.reconciliation_profile in {"09-50", "09-52", "09-55"}:
                    profile = selected_profile
                    if private_route_cli_path(args.verify_reconciliation_review) != profile.review:
                        parser.error("reconciliation review path invalid")
                    value = verify_plan50_reconciliation_review(private_route_cli_path(
                        args.verify_reconciliation_review), timeout_seconds=args.timeout_seconds, profile=profile)
                else:
                    value = verify_plan49_reconciliation_review(private_route_cli_path(
                        args.verify_reconciliation_review), timeout_seconds=args.timeout_seconds)
                print(json.dumps(value, sort_keys=True))
                return 0
            if args.verify_dispatch_hold_historical_facts:
                route = private_route_context()
                historical_path = private_route_cli_path(args.verify_dispatch_hold_historical_facts)
                value = verify_private_dispatch_hold_historical_facts(historical_path, route,
                    timeout_seconds=args.timeout_seconds)
                print(json.dumps(value, sort_keys=True))
                return 0
            elif args.record_historical_ledger_supplement:
                if any(item is not None for item in (args.clearance_path, args.readiness_path,
                        args.review_path, args.repair_record, args.boot_evidence, args.reconciliation_path)):
                    parser.error("historical supplement rejects authority and reconciliation overrides")
                value = record_private_historical_ledger_supplement(
                    private_route_cli_path(args.record_historical_ledger_supplement),
                    timeout_seconds=args.timeout_seconds)
                print(json.dumps(value, sort_keys=True))
                return 0
            elif args.verify_historical_ledger_supplement:
                if any(item is not None for item in (args.clearance_path, args.readiness_path,
                        args.review_path, args.repair_record, args.boot_evidence, args.reconciliation_path)):
                    parser.error("historical supplement rejects authority and reconciliation overrides")
                value = verify_private_historical_ledger_supplement(
                    private_route_cli_path(args.verify_historical_ledger_supplement),
                    timeout_seconds=args.timeout_seconds)
                print(json.dumps(value, sort_keys=True))
                return 0
            else:
                if args.reconciliation_review_path is not None:
                    reconciliation_review = private_route_cli_path(args.reconciliation_review_path)
                    expected_review = selected_profile.review if selected_profile is not None else \
                        PRIVATE_PLAN49_RECONCILIATION_REVIEW
                    if reconciliation_review != expected_review:
                        parser.error("unknown reconciliation review profile")
                    if any(item is not None for item in (args.clearance_path, args.readiness_path, args.review_path)):
                        parser.error("plan49 reconciliation uses immutable 09-48 historical source paths")
                    clearance_path, readiness_path, review_path = (
                        PRIVATE_PLAN49_CLEARANCE, PRIVATE_PLAN49_READINESS, PRIVATE_PLAN49_SOURCE_REVIEW)
                else:
                    clearance_path, readiness_path, review_path = private_route_paths(
                        clearance_path=args.clearance_path, readiness_path=args.readiness_path,
                        review_path=args.review_path)
                route = private_route_context(selected_profile.route if selected_profile is not None and
                    selected_profile.route is not None else PrivateRouteContext(clearance_path=clearance_path,
                    readiness_path=readiness_path, review_path=review_path))
            if args.verify_successor_route_inputs:
                value = verify_private_successor_route_inputs(route, timeout_seconds=args.timeout_seconds)
            elif args.verify_successor_outcome is not None:
                value = verify_private_successor_outcome(private_route_cli_path(
                    args.verify_successor_outcome), route, timeout_seconds=args.timeout_seconds)
            elif args.verify_reboot_reconciliation_inputs:
                batch_root = private_route_cli_path(args.verify_reboot_reconciliation_inputs)
                if args.reconciliation_review_path is not None:
                    if args.reconciliation_profile in {"09-50", "09-52", "09-55"}:
                        value = verify_plan50_reconciliation_inputs(batch_root, route,
                            boot_evidence_path=args.boot_evidence,
                            reconciliation_review_path=args.reconciliation_review_path,
                            profile=selected_profile)
                    else:
                        value = verify_plan49_reconciliation_inputs(batch_root, route,
                            boot_evidence_path=args.boot_evidence,
                            reconciliation_review_path=args.reconciliation_review_path)
                else:
                    value = verify_private_reboot_reconciliation_inputs(batch_root, route,
                        boot_evidence_path=args.boot_evidence)
            elif args.reconcile_reboot_held_batch:
                batch_root = private_route_cli_path(args.reconcile_reboot_held_batch)
                if args.reconciliation_review_path is not None:
                    if args.reconciliation_profile in {"09-50", "09-52", "09-55"}:
                        value = reconcile_plan50_reboot_held_batch(batch_root, route, args.boot_evidence,
                            args.reconciliation_path, args.reconciliation_review_path, profile=selected_profile)
                    else:
                        value = reconcile_plan49_reboot_held_batch(batch_root, route, args.boot_evidence,
                            args.reconciliation_path, args.reconciliation_review_path)
                else:
                    value = reconcile_private_reboot_held_batch(batch_root, route,
                        args.boot_evidence, args.reconciliation_path)
            elif args.verify_reboot_reconciliation:
                record_path = private_route_cli_path(args.verify_reboot_reconciliation)
                if args.reconciliation_review_path is not None:
                    if args.reconciliation_profile in {"09-50", "09-52", "09-55"}:
                        value = verify_plan50_reconciliation(record_path, args.boot_evidence,
                            args.reconciliation_review_path, route, profile=selected_profile)
                    else:
                        value = verify_plan49_reconciliation(record_path, args.boot_evidence,
                            args.reconciliation_review_path, route)
                else:
                    value = verify_private_reboot_reconciliation(record_path, args.boot_evidence, route)
            elif args.capture_reboot_evidence:
                capture_path = private_route_cli_path(args.capture_reboot_evidence)
                if capture_path in {PRIVATE_PLAN50_BOOT_EVIDENCE, PLAN52_RECONCILIATION_PROFILE.boot_evidence,
                        PLAN55_RECONCILIATION_PROFILE.boot_evidence}:
                    if args.reconciliation_profile not in {"09-50", "09-52", "09-55"} or any(item is not None for item in
                            (args.clearance_path, args.readiness_path, args.review_path,
                             args.reconciliation_path, args.reconciliation_review_path)):
                        parser.error("capture requires explicit profile and rejects authority overrides")
                    if capture_path != selected_profile.boot_evidence:
                        parser.error("capture output does not match selected profile")
                    value = capture_plan50_reboot_evidence(capture_path, profile=selected_profile)
                else:
                    if args.reconciliation_profile is not None:
                        parser.error("reconciliation profile does not match capture output")
                    value = capture_private_reboot_evidence(capture_path)
            elif args.prepare_private_controller_build:
                value = prepare_private_controller_build(args.timeout_seconds)
                value = {key: (str(item) if key == "path" else item)
                         for key, item in value.items() if key != "manifest"}
            elif args.prepare_private_install:
                value = prepare_private_install(Path("/Applications/RetroArch.app"),
                                                timeout_seconds=args.timeout_seconds)
                write_exclusive(PRIVATE_INSTALL_ROOT / "install-record.json", value)
            elif args.prepare_readiness:
                value = prepare_successor_readiness(args.timeout_seconds, route)
            elif args.verify_readiness:
                value = verify_successor_readiness(route.readiness_path, route.clearance_path)
            elif args.verify_controller_admission:
                value = verify_private_controller_admission(args.timeout_seconds, route)
            elif args.preflight_successor_capability:
                value = preflight_private_successor_capability(args.timeout_seconds, route)
            elif args.prepare_batch:
                value = prepare_private_route_batch(args.repair_record, route)
            elif args.audit_batch:
                value = audit_private_route_batch(Path(args.audit_batch), route)
            elif args.execute_batch:
                value = execute_private_route_batch(Path(args.execute_batch), args.controller_timeout_seconds, route)
            elif args.integrate_desktop:
                audit = audit_private_route_batch(Path(args.integrate_desktop), route)
                if audit.get("status") != "pass" or audit.get("acceptance_eligible") is not True:
                    raise RecoveryError("private-route-integration-requires-acceptance-pass")
                value = integrate_private_route_desktop(Path(args.integrate_desktop), route)
            elif args.verify_acceptance:
                value = verify_private_route_acceptance(route=route)
            elif args.verify_private_disposition:
                disposition_path = Path(args.verify_private_disposition)
                disposition = verify_private_timeout_disposition(disposition_path) if disposition_path.is_file() \
                    else audit_private_route_batch(disposition_path)
                value = {key: disposition[key] for key in
                         ("status", "outcome", "acceptance_eligible", "synthetic", "cleanup_resolution",
                          "historical_terminal", "historical_reap", "claim_state") if key in disposition}
            elif args.reconcile_timeout_cleanup:
                value = reconcile_private_timeout_cleanup(Path(args.reconcile_timeout_cleanup))
            elif args.reconcile_predispatch_reservation:
                value = reconcile_private_predispatch_reservation(Path(args.reconcile_predispatch_reservation), route)
            elif args.verify_predispatch_reconciliation:
                value = verify_private_predispatch_reconciliation(Path(args.verify_predispatch_reconciliation), route)
            elif args.verify_consumer_predispatch_inputs:
                value = verify_private_consumer_predispatch_inputs(
                    private_route_cli_path(args.verify_consumer_predispatch_inputs), route)
            elif args.reconcile_consumer_predispatch_reservation:
                value = reconcile_private_consumer_predispatch_reservation(
                    private_route_cli_path(args.reconcile_consumer_predispatch_reservation), route)
            elif args.verify_consumer_predispatch_reconciliation:
                value = verify_private_consumer_predispatch_reconciliation(
                    private_route_cli_path(args.verify_consumer_predispatch_reconciliation), route)
            elif args.verify_dispatch_hold_inputs:
                value = verify_private_dispatch_hold_inputs(
                    private_route_cli_path(args.verify_dispatch_hold_inputs), route)
            elif args.reconcile_dispatch_hold_batch:
                value = reconcile_private_dispatch_hold_reservation(
                    private_route_cli_path(args.reconcile_dispatch_hold_batch), route)
            elif args.verify_dispatch_hold_reconciliation:
                value = verify_private_dispatch_hold_reconciliation(
                    private_route_cli_path(args.verify_dispatch_hold_reconciliation), route)
            elif args.verify_repair_record:
                value = verify_private_batch_repair_record(Path(args.verify_repair_record), route)
            elif args.record_preparation_abort:
                value = record_private_preparation_abort(Path(args.record_preparation_abort), route,
                    timeout_seconds=args.timeout_seconds)
            elif args.verify_preparation_abort_record:
                value = verify_private_preparation_abort_record(Path(args.verify_preparation_abort_record), route,
                    timeout_seconds=args.timeout_seconds)
            else:
                raise RecoveryError("private-route-selector-required")
            print(json.dumps(value, sort_keys=True))
            return 0
        if args.record_historical_ledger_supplement:
            if any(item is not None for item in (args.clearance_path, args.readiness_path, args.review_path,
                    args.repair_record, args.boot_evidence, args.reconciliation_path)):
                parser.error("historical supplement rejects authority and reconciliation overrides")
            value = record_private_historical_ledger_supplement(
                private_route_cli_path(args.record_historical_ledger_supplement), timeout_seconds=args.timeout_seconds)
            print(json.dumps(value, sort_keys=True))
            return 0
        if args.verify_historical_ledger_supplement:
            if any(item is not None for item in (args.clearance_path, args.readiness_path, args.review_path,
                    args.repair_record, args.boot_evidence, args.reconciliation_path)):
                parser.error("historical supplement rejects authority and reconciliation overrides")
            value = verify_private_historical_ledger_supplement(
                private_route_cli_path(args.verify_historical_ledger_supplement), timeout_seconds=args.timeout_seconds)
            print(json.dumps(value, sort_keys=True))
            return 0
        if args.prepare_readiness:
            value = prepare_readiness(args.timeout_seconds)
        elif args.verify_readiness:
            value = verify_readiness()
        elif args.prepare_batch:
            verify_readiness()
            value = {"status": "prepared", "batch_id": (root := prepare_private_batch(Path(tempfile.gettempdir()), args.repair_record)).name.removeprefix("genewhip-phase9-recovery-"),
                     "request": str(root / "request-1.json"), "acceptance_eligible": False}
        elif args.prepare_admission_query:
            value = prepare_admission_query(Path(tempfile.gettempdir()))
        elif args.audit_batch:
            value = audit_batch_root(Path(args.audit_batch))
        elif args.classify_prelaunch_failure:
            value = classify_prelaunch_failure(Path(args.classify_prelaunch_failure))
        elif args.execute_batch:
            value = execute_batch(Path(args.execute_batch), args.controller_timeout_seconds)
        elif args.execute_admission_query:
            value = execute_admission_query(Path(args.execute_admission_query))
        elif args.integrate_desktop:
            value = integrate_desktop(Path(args.integrate_desktop))
        elif args.verify_acceptance:
            evidence = json.loads((ROOT / "evidence/phase9-retroarch-recovery.json").read_bytes())
            strict = child_consumer()
            errors = strict.validate_record(evidence) + strict.require_pass(evidence)
            if errors:
                raise RecoveryError("strict-desktop-acceptance-rejected")
            value = {"status": "pass", "acceptance_eligible": True}
        else:
            raise RecoveryError("desktop-integration-requires-audited-native-batch")
        print(json.dumps(value, sort_keys=True))
        return 0
    except (OSError, RecoveryError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        if args.verify_successor_route_inputs:
            print("recovery: RecoveryError: successor-route-inputs-rejected", file=sys.stderr)
        elif args.verify_successor_outcome is not None:
            print("recovery: RecoveryError: successor-outcome-rejected", file=sys.stderr)
        elif args.reconciliation_profile in {"09-52", "09-55"}:
            reason = str(exc) if isinstance(exc, RecoveryError) and re.fullmatch(r"[a-z0-9:-]+", str(exc)) \
                else "plan52-reconciliation-input-invalid"
            print(f"recovery: RecoveryError: {reason}", file=sys.stderr)
        elif args.reconciliation_profile == "09-50" or args.reconciliation_review_path is not None or args.verify_reconciliation_review or \
             args.verify_reboot_reconciliation_inputs or args.reconcile_reboot_held_batch or \
             args.verify_reboot_reconciliation or args.capture_reboot_evidence == \
                "build/phase9-private-09-49/boot-evidence.json":
            plan50_reasons = {"plan50-review-path-invalid", "plan50-review-timeout-range", "plan50-review-envelope-markers",
                "plan50-review-envelope-malformed", "plan50-review-envelope-schema", "plan50-review-source-binding",
                "plan50-review-archive-binding", "plan50-review-archive-digest", "plan50-review-archive-source-binding",
                "plan50-review-test-binding", "plan50-review-test-transcript-invalid", "plan50-review-test-transcript-not-passing",
                "plan50-review-roles-invalid", "plan50-review-role-binding", "plan50-review-role-file-invalid",
                "plan50-review-role-verdict", "plan50-review-security-level", "plan50-review-coverage-roster",
                "plan50-readiness-path-invalid", "plan50-readiness-timeout-range", "plan50-readiness-malformed",
                "plan50-readiness-binding-invalid", "plan50-capture-already-consumed", "plan50-capture-claim-invalid",
                "plan50-capture-claim-required", "plan50-capture-output-invalid", "plan50-eligibility-deadline",
                "plan50-output-preexisting", "plan50-historical-anchor-drift", "plan50-exact-lease-not-held",
                "plan50-historical-hold-not-authenticated"}
            reason = str(exc) if isinstance(exc, RecoveryError) and (str(exc) in plan50_reasons or
                args.reconciliation_profile == "09-50" and re.fullmatch(r"[a-z0-9:-]+", str(exc))) else \
                ("plan50-reconciliation-input-invalid" if args.reconciliation_profile == "09-50" else
                str(exc) if isinstance(exc, RecoveryError) and str(exc) in PRIVATE_PLAN49_BLOCKERS | {
                "plan49-review-path-invalid", "plan49-review-timeout-range", "plan49-review-envelope-markers",
                "plan49-review-envelope-schema", "plan49-review-source-binding", "plan49-review-archive-binding",
                "plan49-review-archive-digest", "plan49-review-archive-source-binding", "plan49-review-test-binding",
                "plan49-review-test-transcript-invalid", "plan49-review-test-transcript-not-passing",
                "plan49-review-roles", "plan49-review-role-binding", "plan49-review-role-report-invalid",
                "plan49-review-role-report-verdict", "plan49-review-security-report-verdict",
                "plan49-review-test-binding"} else "plan49-reconciliation-input-invalid")
            print(f"recovery: RecoveryError: {reason}", file=sys.stderr)
        else:
            print(f"recovery: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    except Exception:
        if args.reconciliation_profile in {"09-50", "09-52", "09-55"} or args.reconciliation_review_path is not None or args.verify_reconciliation_review or \
           args.verify_reboot_reconciliation_inputs or args.reconcile_reboot_held_batch or \
           args.verify_reboot_reconciliation or args.capture_reboot_evidence == \
              "build/phase9-private-09-49/boot-evidence.json":
            reason = "plan55-internal-failure" if args.reconciliation_profile == "09-55" else \
                "plan52-internal-failure" if args.reconciliation_profile == "09-52" else \
                "plan49-internal-failure"
            print(f"recovery: RecoveryError: {reason}", file=sys.stderr)
            return 2
        raise


if __name__ == "__main__":
    raise SystemExit(main())
