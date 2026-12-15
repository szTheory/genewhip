#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end declared first-visible-gameplay checkpoint contract (plan GW-15-02).

Loads the admitted ``genewhip-triage-control-v1`` manifest row and the declared
``fixtures/triage-controls/checkpoint.json``, runs the authored control through
``gw_headless``, and asserts the named CRAM entry 1 transition (red to blue)
inside the declared field bound. It then assembles a fully valid
``genewhip-bootcheck-v1`` record at the declared interaction checkpoint,
validates it with ``bootcheck.py``, and asserts ``boot_policy.py`` accepts it
while rejecting passes that only cite boot, logo, title screen, 120 frames or
non-crash.

Only repository-relative paths, the manifest identifiers and generated binaries
are used; no commercial title, digest literal printed from prose or home path is
emitted.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile

CONTROL = "genewhip-triage-control-v1"
FIELDS = 64
FIELD_BOUND = 32
NON_PASS_CASES = ("boot", "logo", "title-screen", "120-frames", "non-crash")
CRAM_ENTRY_INDEX = 1
CRAM_ENTRY_FINAL = 0x0E00
DISPLAY_ENABLED_LINES = 224


class ContractError(AssertionError):
    pass


def check(condition, name):
    if not condition:
        raise ContractError(name)


def parse_stdout(text):
    fields, observations, finals = [], [], []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            raise ContractError(f"unexpected stdout line: {line[:80]!r}")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise ContractError(f"stdout line is not JSON: {error}") from error
        if "sequence" in record:
            fields.append(record)
        elif record.get("schema") == "genewhip-observation-v1":
            observations.append(record)
        elif "fields" in record:
            finals.append(record)
    return fields, observations, finals


def run_headless(headless, rom):
    proc = subprocess.run(
        [str(headless), str(rom), "--fields", str(FIELDS), "--peek", "0", "2"],
        capture_output=True, text=True, check=False)
    fields, observations, finals = parse_stdout(proc.stdout)
    return proc, fields, observations, finals


def check_manifest_row(rows):
    row = rows.get(CONTROL)
    check(isinstance(row, dict), f"{CONTROL}: manifest row missing")
    check(row.get("expect") == {"outcome": "pass", "reason": "visible-progression",
                                "stage": "boot"},
          f"{CONTROL}: manifest admission expect changed: {row.get('expect')!r}")
    check(row.get("license") == "MIT", f"{CONTROL}: license is not MIT")
    check(row.get("rightsholder") == "Genewhip Contributors",
          f"{CONTROL}: rightsholder is not Genewhip Contributors")
    return row


def check_checkpoint(checkpoint):
    check(checkpoint.get("schema") == "genewhip-triage-checkpoint-v1",
          "checkpoint: wrong schema")
    check(checkpoint.get("fixture_id") == CONTROL,
          f"checkpoint: fixture_id {checkpoint.get('fixture_id')!r} != {CONTROL!r}")
    check(checkpoint.get("input_program") == "none", "checkpoint: input program not none")
    check(checkpoint.get("field_bound") == FIELD_BOUND,
          f"checkpoint: field bound {checkpoint.get('field_bound')!r} != {FIELD_BOUND}")
    transition = checkpoint.get("named_visible_transition")
    check(transition == {"type": "cram-entry", "index": CRAM_ENTRY_INDEX,
                         "from": "0x000e", "to": "0x0e00"},
          f"checkpoint: named transition {transition!r} is not the CRAM entry 1 rewrite")
    check(set(checkpoint.get("required_signals", [])) == {
        "display-enabled-lines-224", "cram-entry-1-0x0e00",
        "field-hash-change-within-bound"}, "checkpoint: required signals changed")
    check(tuple(checkpoint.get("non_pass_cases", ())) == NON_PASS_CASES,
          f"checkpoint: non-pass cases {checkpoint.get('non_pass_cases')!r}")
    check(checkpoint.get("reset_policy") == "deterministic-zero",
          "checkpoint: reset policy not deterministic-zero")
    expected = checkpoint.get("checkpoint_expected", {})
    check(expected.get("outcome") == "pass" and expected.get("reason") == "visible-progression"
          and expected.get("reached_stage") == "interaction",
          f"checkpoint: checkpoint expectation {expected!r}")


def check_reconciliation(row, checkpoint):
    manifest_expect = checkpoint.get("manifest_expect")
    check(manifest_expect == row.get("expect"),
          "checkpoint: manifest_expect does not reproduce the manifest row")
    expected = checkpoint.get("checkpoint_expected", {})
    check(manifest_expect.get("outcome") == expected.get("outcome") == "pass",
          "checkpoint: admission and checkpoint outcomes differ")
    check(manifest_expect.get("reason") == expected.get("reason") == "visible-progression",
          "checkpoint: admission and checkpoint reasons differ")
    check(manifest_expect.get("stage") == "boot"
          and expected.get("reached_stage") == "interaction",
          "checkpoint: admission and checkpoint stages are not boot and interaction")
    check(isinstance(checkpoint.get("reconciliation"), str)
          and checkpoint["reconciliation"].strip(),
          "checkpoint: reconciliation note missing")


def load_policy_module(policy):
    spec = importlib.util.spec_from_file_location("boot_policy_under_test", policy)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_policy_vocabulary(policy, checkpoint):
    module = load_policy_module(policy)
    check(set(module.NON_PASS_REASONS) == set(checkpoint["non_pass_cases"]),
          "policy: non-pass reasons differ from the declared five")
    check(module.SCOPED_FIXTURE == CONTROL, "policy: scoped fixture id changed")
    check(module.SCOPED_PASS_REASON == checkpoint["checkpoint_expected"]["reason"],
          "policy: scoped pass reason differs from the checkpoint expectation")
    check(module.SCOPED_PASS_STAGE == checkpoint["checkpoint_expected"]["reached_stage"],
          "policy: scoped pass stage differs from the checkpoint expectation")


def check_observation(observations, fields):
    check(len(observations) == 1, "control: expected one observation line")
    observation = observations[0]
    check(isinstance(observation.get("load"), dict), "control: observation has no load object")
    check(observation["load"]["status"] == 0, "control: typed load did not succeed")
    vdp = observation.get("vdp")
    check(isinstance(vdp, dict), "control: observation has no vdp object")
    counters = vdp.get("counters", {})
    check(vdp.get("has_field") == 1, "control: no completed field")
    check(counters.get("display_enabled_lines") == DISPLAY_ENABLED_LINES,
          "control: expected 224 enabled lines")
    layers = (counters.get("plane_a_pixels", 0) + counters.get("plane_b_pixels", 0)
              + counters.get("sprite_pixels", 0))
    check(layers > 0, "control: no visible layer pixels")
    check(len(fields) == FIELDS, f"control: expected {FIELDS} field lines, got {len(fields)}")
    hashes = [field["fnv1a64"] for field in fields]
    check(len(set(hashes)) >= 2, "control: no field-hash transition")
    cram = vdp.get("cram")
    check(isinstance(cram, list) and len(cram) > CRAM_ENTRY_INDEX,
          "control: observation has no CRAM entries")
    check(cram[CRAM_ENTRY_INDEX] == CRAM_ENTRY_FINAL,
          f"control: final CRAM entry 1 is {cram[CRAM_ENTRY_INDEX]!r}, not 0x0e00")
    return fields


def first_transition(fields):
    previous = fields[0]["fnv1a64"]
    for field in fields[1:]:
        if field["fnv1a64"] != previous:
            return field["sequence"]
        previous = field["fnv1a64"]
    return None


def in_bound(transition_field, bound=FIELD_BOUND):
    return (isinstance(transition_field, int) and not isinstance(transition_field, bool)
            and 0 < transition_field <= bound)


def check_bound(fields):
    observed = first_transition(fields)
    check(in_bound(observed), f"control: transition {observed!r} is not in 1..{FIELD_BOUND}")
    check(not in_bound(FIELD_BOUND + 1), "control: out-of-bound transition claim accepted")
    check(not in_bound(0), "control: field-0 transition claim accepted")
    check(not in_bound(None), "control: absent transition accepted")
    check(not in_bound(True), "control: boolean transition claim accepted")


def build_record(row, checkpoint):
    return {
        "schema": "genewhip-bootcheck-v1",
        "visibility": "public",
        "outcome": checkpoint["checkpoint_expected"]["outcome"],
        "reason": checkpoint["checkpoint_expected"]["reason"],
        "reached_stage": checkpoint["checkpoint_expected"]["reached_stage"],
        "fixture": {"id": CONTROL, "sha256": row["sha256"]},
        "source": {
            "revision": hashlib.sha1(row["source"].encode("utf-8")).hexdigest(),
            "state": "clean",
        },
        "build": {"identity": hashlib.sha256(row["build"]["sha256"].encode("utf-8")).hexdigest()},
        "profile": row["profile"],
        "input": {"program": checkpoint["input_program"],
                  "sha256": hashlib.sha256(b"").hexdigest()},
        "settings": {
            "diagnostics": False,
            "audio_rate_hz": 0,
            "save_profile": "none",
            "mapper_profile": "none",
            "reset_policy": checkpoint["reset_policy"],
        },
        "host": {"identity": hashlib.sha256(b"triage-boot-checkpoint-contract-host").hexdigest()},
        "identities": {"source_sha256": row["source_sha256"],
                       "candidate_sha256": row["sha256"]},
    }


def write_record(directory, name, record):
    path = pathlib.Path(directory) / f"{name}.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def validate_bootcheck(bootcheck, path):
    proc = subprocess.run([sys.executable, "-I", str(bootcheck), "--validate", str(path)],
                          capture_output=True, text=True, check=False)
    check(proc.returncode == 0,
          f"bootcheck rejected the checkpoint record: {proc.stderr.strip()}")


def policy_check(policy, path, require_scope=False):
    command = [sys.executable, "-I", str(policy), "--check", str(path)]
    if require_scope:
        command.append("--require-scope")
    return subprocess.run(command, capture_output=True, text=True, check=False)


def expect_reject(policy, path, name):
    proc = policy_check(policy, path, require_scope=True)
    check(proc.returncode != 0, f"boot_policy accepted mutant: {name}")
    check("REJECT:" in proc.stderr, f"boot_policy mutant {name} had no REJECT line")


def expect_reject_default(policy, path, name):
    proc = policy_check(policy, path)
    check(proc.returncode != 0, f"boot_policy default mode accepted mutant: {name}")
    check("REJECT:" in proc.stderr,
          f"boot_policy default-mode mutant {name} had no REJECT line")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--headless", required=True, type=pathlib.Path)
    parser.add_argument("--root", required=True, type=pathlib.Path)
    parser.add_argument("--bootcheck", required=True, type=pathlib.Path)
    parser.add_argument("--policy", required=True, type=pathlib.Path)
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        manifest = json.loads((root / "fixtures/manifest.json").read_text())
        rows = {row.get("id"): row for row in manifest.get("fixtures", [])}
        row = check_manifest_row(rows)

        checkpoint = json.loads(
            (root / "fixtures/triage-controls/checkpoint.json").read_text())
        check_checkpoint(checkpoint)
        check_reconciliation(row, checkpoint)
        check_policy_vocabulary(args.policy, checkpoint)

        rom = root / row["rom"]
        proc, fields, observations, finals = run_headless(args.headless, rom)
        check(proc.returncode == 0, f"control: headless exit {proc.returncode}")
        check(bool(finals), "control: no final line")
        check_observation(observations, fields)
        check_bound(fields)

        record = build_record(row, checkpoint)
        with tempfile.TemporaryDirectory(prefix="gw-bootcheckpoint-") as directory:
            accepted = write_record(directory, "accepted", record)
            validate_bootcheck(args.bootcheck, accepted)
            proc = policy_check(args.policy, accepted, require_scope=True)
            check(proc.returncode == 0,
                  f"boot_policy rejected the declared checkpoint: {proc.stderr.strip()}")
            check("pass" in proc.stdout, "boot_policy printed no pass line")

            at_boot = copy.deepcopy(record)
            at_boot["reached_stage"] = "boot"
            expect_reject(args.policy, write_record(directory, "at-boot", at_boot),
                          "pass-at-boot")

            at_load = copy.deepcopy(record)
            at_load["reached_stage"] = "load"
            expect_reject(args.policy, write_record(directory, "at-load", at_load),
                          "pass-at-load")

            unknown_reason = copy.deepcopy(record)
            unknown_reason["reason"] = "unpublished-progression"
            expect_reject(args.policy, write_record(directory, "unknown-reason", unknown_reason),
                          "pass-unknown-reason")

            null_stage = copy.deepcopy(record)
            null_stage["reached_stage"] = None
            expect_reject(args.policy, write_record(directory, "null-stage", null_stage),
                          "pass-null-stage")

            for key in ("outcome", "reason", "reached_stage"):
                missing = copy.deepcopy(record)
                del missing[key]
                expect_reject(args.policy, write_record(directory, f"missing-{key}", missing),
                              f"unscoped-{key}")

            unscoped = copy.deepcopy(record)
            del unscoped["fixture"]
            expect_reject(args.policy, write_record(directory, "missing-fixture", unscoped),
                          "unscoped-fixture")
            # The same mutant must also fail in the tool's default mode, so a
            # pass cannot evade the scoped-control rule by omitting fixture.id.
            expect_reject_default(args.policy,
                                  write_record(directory, "missing-fixture-default", unscoped),
                                  "default-unscoped-fixture")

            # --require-scope still enforces fixture identity on non-pass
            # records; a scoped non-pass record without a fixture is rejected,
            # while default mode does not require one.
            non_pass_unscoped = {
                "outcome": "fail",
                "reason": "display-disabled",
                "reached_stage": "boot",
            }
            expect_reject(args.policy,
                          write_record(directory, "non-pass-missing-fixture",
                                       non_pass_unscoped),
                          "require-scope-non-pass-fixture")
            proc = policy_check(args.policy,
                                write_record(directory, "non-pass-missing-fixture-default",
                                             non_pass_unscoped))
            check(proc.returncode == 0,
                  "default mode rejected a non-pass record without a fixture: "
                  f"{proc.stderr.strip()}")

            for reason in NON_PASS_CASES:
                mutant = copy.deepcopy(record)
                mutant["reason"] = reason
                mutant["reached_stage"] = "interaction"
                expect_reject(args.policy, write_record(directory, f"reason-{reason}", mutant),
                              f"pass-reason-{reason}")
                unrelated = copy.deepcopy(mutant)
                unrelated["fixture"]["id"] = "genewhip-unrelated-fixture-v1"
                expect_reject(args.policy,
                              write_record(directory, f"unrelated-{reason}", unrelated),
                              f"unrelated-pass-reason-{reason}")
    except (ContractError, OSError, KeyError, TypeError, ValueError,
            json.JSONDecodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("triage_boot_checkpoint_contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
