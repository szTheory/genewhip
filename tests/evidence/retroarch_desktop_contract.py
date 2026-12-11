#!/usr/bin/env python3
"""Adversarial contracts for sanitized desktop RetroArch evidence."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/evidence/retroarch_desktop.py"
spec = importlib.util.spec_from_file_location("retroarch_desktop", SCRIPT)
assert spec is not None and spec.loader is not None
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)


def record():
    digest = "a" * 64
    launch = {"module_sha256": digest, "rom_sha256": digest, "config_sha256": digest,
              "load": "unknown", "visible_progress": "unknown", "close": "unknown",
              "relaunch": "unknown", "exit": "unknown", "reason": "app launch aborted"}
    gui_launch = {"module_sha256": digest, "rom_sha256": digest, "config_sha256": digest,
                  "config_selection": "unknown", "core_selection": "unknown", "content_selection": "unknown",
                  "load": "unknown", "visible_progress": "unknown", "checkpoint": "unknown",
                  "close": "unknown", "relaunch": "unknown", "exit": "unknown",
                  "reason": "GUI route not observed"}
    return {
        "schema": desktop.SCHEMA, "status": "unknown", "route_status": "unknown",
        "subject_source_sha": desktop.SOURCE, "evidence_writer_sha": "d" * 40,
        "release_source_sha": desktop.SOURCE,
        "release": {"tag": "v0.3.0", "source_sha": desktop.SOURCE,
                    "archive_sha256": "964382c780325d8d9fedcd1fd6bc29c2f2475aa3ec070bc5c1bc98e7874ffc1b",
                    "linux_module_sha256": "234027315e2bc32870b6ca9b336ffa4ec3f531e20d19b88bae6b2dd63d88e0c2"},
        "fixture_id": desktop.FIXTURE,
        "fixture": {"module_sha256": digest, "rom_sha256": digest,
                    "scenario_sha256": digest, "fixture_source_sha256": digest},
        "host": {"os": "macOS", "architecture": "arm64", "os_version": "26.6.2"},
        "app": {"name": "RetroArch", "version": "1.22.2", "executable_sha256": digest},
        "build": {"source_sha": desktop.SOURCE, "architecture": "arm64", "generator": "Unix Makefiles",
                  "compiler": "AppleClang", "compiler_version": "21.0.0.21000101", "configuration": "default"},
        "key_mapping": {"start": "enter", "right": "right", "b": "x"},
        "cli_attempts": {"first": launch.copy(), "second": launch.copy()},
        "acceptance_trial": "original",
        "gui_trials": {
            "original": {"launch_method": "menu-selection",
                         "key_mapping": {"start": "enter", "right": "right", "b": "x"},
                         "launches": {"first": gui_launch.copy(), "second": gui_launch.copy()},
                         "reason": "Original Right Arrow trial did not show the marker."},
            "remapped": None,
        },
        "frontend": {"input_observation": "unknown", "video_progress": "unknown",
                     "checkpoint": "unknown", "input_timing": "unknown", "reason": "direct launch aborted"},
        "companion": {"provenance": "companion-host-callbacks", "route_status": "pass",
                      "video_callbacks": 144, "input_poll_callbacks": 144,
                      "input_state_callbacks": 2304, "audio_batch_callbacks": 144,
                      "stereo_audio_frames": 154450, "module_sha256": digest},
        "frontend_recording": {"support": "unknown", "capture": "unknown", "audio_output": "unknown",
                               "reason": "feature query aborted"},
        "action_sound": {"status": "unknown", "reason": "frontend input route unavailable"},
        "physical_device": {"status": "unknown", "reason": "deferred beyond v0.3.0"},
        "private_proofs": {"first_launch_sha256": digest, "relaunch_sha256": "b" * 64,
                            "gui_original_first_sha256": "c" * 64,
                            "gui_original_relaunch_sha256": "e" * 64,
                            "gui_remapped_first_sha256": None, "gui_remapped_relaunch_sha256": None,
                            "companion_report_sha256": "d" * 64},
    }


class RetroArchDesktopContract(unittest.TestCase):
    def test_child_trial_is_additive_and_synthetic_candidate_never_accepts(self):
        item = record()
        trial = {
            "schema": "genewhip-retroarch-child-trial.v1", "status": "pass",
            "acceptance_eligible": True, "provenance": "offline-synthetic",
            "blocker": None, "focus": "unknown", "sessions": [{}, {}],
            "source_sha256": "1" * 64, "review_sha256": "2" * 64,
            "audit_sha256": "3" * 64, "companion_sha256": "4" * 64,
        }
        item["child_trial"] = trial
        self.assertIn("child-trial-synthetic-promotion", desktop.validate_record(item))
        trial["provenance"] = "audited-native"
        self.assertIn("child-session-keys", desktop.validate_record(item))
        self.assertIn("child_trial", desktop.ALLOWED)

    def test_complete_audited_child_pair_can_be_selected_without_rewriting_legacy_trials(self):
        item = record()
        item["status"] = item["route_status"] = "pass"
        digest = "1" * 64
        sessions = []
        for sequence in (1, 2):
            sessions.append({
                "sequence": sequence, "provenance": "audited-native",
                "app_sha256": item["app"]["executable_sha256"],
                "module_sha256": item["fixture"]["module_sha256"],
                "config_sha256": "2" * 64, "fixture_sha256": item["fixture"]["rom_sha256"],
                "duration_ms": 50000, "title_removed": True, "marker_start": 0,
                "marker_end": sequence, "event_edges": ["start-down", "start-up", "right-down", "right-up"],
                "released": True, "capture_sha256": "3" * 64, "normal_exit_reason": "exit",
                "normal_exit_status": 0, "wait_reaped": True, "same_window_owner": True,
                "same_window_identity": True, "audit_sha256": digest,
            })
        item["child_trial"] = {
            "schema": "genewhip-retroarch-child-trial.v1", "status": "pass",
            "acceptance_eligible": True, "blocker": None, "provenance": "audited-native",
            "focus": "unknown", "source_sha256": digest, "review_sha256": digest,
            "audit_sha256": digest, "companion_sha256": item["private_proofs"]["companion_report_sha256"],
            "sessions": sessions,
        }
        item["acceptance_route"] = "child-trial"
        legacy_before = json.dumps(item["gui_trials"], sort_keys=True)
        self.assertEqual(desktop.validate_record(item), [])
        self.assertEqual(desktop.require_pass(item), [])
        self.assertEqual(json.dumps(item["gui_trials"], sort_keys=True), legacy_before)
        item["child_trial"]["sessions"][1]["marker_end"] = 0
        self.assertIn("child-session-input-progress", desktop.validate_record(item))

    def test_pid_no_go_cannot_be_attached_to_an_otherwise_passing_legacy_record(self):
        item = record()
        item["status"] = item["route_status"] = "pass"
        item["frontend"].update(input_observation="pass", video_progress="pass", checkpoint="pass")
        for name, fields in (("first", {"config_selection": "pass", "core_selection": "pass",
                                         "content_selection": "pass", "load": "pass", "visible_progress": "pass",
                                         "checkpoint": "pass", "close": "pass", "exit": "pass"}),
                             ("second", {"config_selection": "pass", "core_selection": "pass",
                                          "content_selection": "pass", "load": "pass", "visible_progress": "pass",
                                          "checkpoint": "pass", "close": "pass", "exit": "pass", "relaunch": "pass"})):
            item["gui_trials"]["original"]["launches"][name].update(fields)
        item["pid_trial"] = {
            "schema": "genewhip-retroarch-pid-trial.v1", "status": "no-go",
            "acceptance_eligible": False, "blocker": "pinned-module-unavailable",
            "source_sha256": "1" * 64, "review_sha256": None,
            "private_proof_sha256": None, "focus": "unknown", "sessions": [],
        }
        self.assertEqual(desktop.require_pass(item), ["pid-trial-not-pass"])

    def test_pid_trial_unknown_blocker_is_rejected(self):
        item = record()
        item["pid_trial"] = {
            "schema": "genewhip-retroarch-pid-trial.v1", "status": "no-go",
            "acceptance_eligible": False, "blocker": "some-new-reason",
            "source_sha256": "1" * 64, "review_sha256": None,
            "private_proof_sha256": None, "focus": "unknown", "sessions": [],
        }
        self.assertIn("pid-trial-blocker", desktop.validate_record(item))

    def test_launch_method_distinguishes_menu_from_command_line_selection(self):
        item = record()
        item["gui_trials"]["original"]["launch_method"] = "menu-selection"
        remapped_launch = item["gui_trials"]["original"]["launches"]["first"].copy()
        remapped_launch["config_sha256"] = "1" * 64
        item["gui_trials"]["remapped"] = {
            "launch_method": "command-line",
            "key_mapping": {"start": "enter", "right": "d", "b": "x"},
            "launches": {"first": remapped_launch},
            "reason": "RetroArch received config, core, and content arguments at startup.",
        }
        item["private_proofs"]["gui_remapped_first_sha256"] = "f" * 64
        self.assertEqual(desktop.validate_record(item), [])
        item["gui_trials"]["remapped"]["launch_method"] = "menu-selection"
        self.assertIn("gui-remapped-launch-method", desktop.validate_record(item))
        item["gui_trials"]["original"]["launch_method"] = "command-line"
        self.assertIn("gui-original-launch-method", desktop.validate_record(item))

    def test_schema_accepts_separate_unknown_frontend_and_passing_companion(self):
        self.assertEqual(desktop.validate_record(record()), [])

    def test_require_pass_rejects_unknown_frontend_even_with_companion_audio(self):
        self.assertEqual(desktop.require_pass(record()), ["desktop-route-not-pass"])

    def test_require_pass_demands_both_frontend_lifecycles_and_visible_progress(self):
        item = record()
        item["status"] = item["route_status"] = "pass"
        item["frontend"]["input_observation"] = "pass"
        self.assertEqual(desktop.require_pass(item), ["frontend-progress-or-checkpoint-not-pass"])
        item["frontend"]["video_progress"] = item["frontend"]["checkpoint"] = "pass"
        item["frontend"]["input_observation"] = "pass"
        item["gui_trials"]["original"]["launches"]["first"].update(
            config_selection="pass", core_selection="pass", content_selection="pass",
            load="pass", visible_progress="pass", checkpoint="pass", close="pass", exit="pass")
        item["gui_trials"]["original"]["launches"]["second"].update(
            config_selection="pass", core_selection="pass", content_selection="pass",
            load="pass", visible_progress="pass", checkpoint="pass", close="pass", exit="pass", relaunch="pass")
        self.assertEqual(desktop.require_pass(item), [])

    def test_gui_pass_keeps_failed_cli_history_separate(self):
        item = record()
        item["status"] = item["route_status"] = "pass"
        item["frontend"].update(input_observation="pass", video_progress="pass", checkpoint="pass")
        item["gui_trials"]["original"]["launches"]["first"].update(
            config_selection="pass", core_selection="pass", content_selection="pass",
            load="pass", visible_progress="pass", checkpoint="pass", close="pass", exit="pass")
        item["gui_trials"]["original"]["launches"]["second"].update(
            config_selection="pass", core_selection="pass", content_selection="pass",
            load="pass", visible_progress="pass", checkpoint="pass", close="pass", exit="pass", relaunch="pass")
        item["cli_attempts"]["first"].update(load="fail", exit="fail")
        item["cli_attempts"]["second"]["reason"] = "Not attempted after the first direct launch aborted"
        self.assertEqual(desktop.require_pass(item), [])

    def test_selected_remap_pair_can_supersede_failed_original_pair_without_erasing_it(self):
        item = record()
        item["status"] = item["route_status"] = "pass"
        item["frontend"].update(input_observation="pass", video_progress="pass", checkpoint="pass")
        original = item["gui_trials"]["original"]["launches"]
        original["first"].update(checkpoint="fail", reason="Original Right Arrow trial missed the marker")
        original["second"].update(checkpoint="fail", reason="Original relaunch missed the marker")
        remapped_launches = {}
        for name, relaunch in (("first", "unknown"), ("second", "pass")):
            attempt = {
                "module_sha256": item["fixture"]["module_sha256"],
                "rom_sha256": item["fixture"]["rom_sha256"],
                "config_sha256": "f" * 64,
                "config_selection": "pass", "core_selection": "pass", "content_selection": "pass",
                "load": "pass", "visible_progress": "pass", "checkpoint": "pass",
                "close": "pass", "relaunch": relaunch, "exit": "pass", "reason": "D mapping showed the marker",
            }
            remapped_launches[name] = attempt
        item["gui_trials"]["remapped"] = {
            "launch_method": "command-line",
            "key_mapping": {"start": "enter", "right": "d", "b": "x"},
            "launches": remapped_launches,
            "reason": "The isolated alternate config binds P1 Right to D.",
        }
        item["acceptance_trial"] = "remapped"
        item["private_proofs"]["gui_remapped_first_sha256"] = "f" * 64
        item["private_proofs"]["gui_remapped_relaunch_sha256"] = "9" * 64
        self.assertEqual(desktop.validate_record(item), [])
        self.assertEqual(desktop.require_pass(item), [])
        self.assertEqual(item["gui_trials"]["original"]["launches"]["first"]["checkpoint"], "fail")

    def test_remapped_trial_is_bounded_to_two_sessions(self):
        item = record()
        item["gui_trials"]["remapped"] = {
            "launch_method": "command-line",
            "key_mapping": {"start": "enter", "right": "d", "b": "x"},
            "launches": {"first": record()["gui_trials"]["original"]["launches"]["first"],
                         "second": record()["gui_trials"]["original"]["launches"]["second"],
                         "third": record()["gui_trials"]["original"]["launches"]["first"]},
            "reason": "Bounded attempt-limit fixture.",
        }
        self.assertIn("gui-trial-attempt-limit", desktop.validate_record(item))

    def test_require_pass_requires_each_gui_checkpoint(self):
        item = record()
        item["status"] = item["route_status"] = "pass"
        item["frontend"].update(input_observation="pass", video_progress="pass", checkpoint="pass")
        item["gui_trials"]["original"]["launches"]["first"].update(
            config_selection="pass", core_selection="pass", content_selection="pass",
            load="pass", visible_progress="pass", checkpoint="fail", close="pass", exit="pass")
        item["gui_trials"]["original"]["launches"]["second"].update(
            config_selection="pass", core_selection="pass", content_selection="pass",
            load="pass", visible_progress="pass", checkpoint="pass", close="pass", exit="pass", relaunch="pass")
        self.assertEqual(desktop.require_pass(item), ["frontend-lifecycle-not-pass"])

    def test_require_pass_requires_observed_frontend_input(self):
        item = record()
        item["status"] = item["route_status"] = "pass"
        item["frontend"].update(video_progress="pass", checkpoint="pass")
        item["gui_trials"]["original"]["launches"]["first"].update(
            config_selection="pass", core_selection="pass", content_selection="pass",
            load="pass", visible_progress="pass", checkpoint="pass", close="pass", exit="pass")
        item["gui_trials"]["original"]["launches"]["second"].update(
            config_selection="pass", core_selection="pass", content_selection="pass",
            load="pass", visible_progress="pass", checkpoint="pass", close="pass", exit="pass", relaunch="pass")
        self.assertEqual(desktop.require_pass(item), ["frontend-input-not-pass"])
        item["frontend"]["input_observation"] = "pass"
        self.assertEqual(desktop.require_pass(item), [])

    def test_rejects_wrong_source_module_or_fixture_identity(self):
        for mutate, reason in (
            (lambda value: value.update(subject_source_sha="0" * 40), "source-identity"),
            (lambda value: value["fixture"].update(module_sha256="0" * 64), "cli-first-content-identity"),
            (lambda value: value.update(fixture_id="private-game"), "schema-or-fixture-identity"),
        ):
            item = record()
            mutate(item)
            self.assertIn(reason, desktop.validate_record(item))

    def test_rejects_unknown_nested_fields_and_nonfinite_counts(self):
        item = record()
        item["companion"]["retroarch_audio_frames"] = 1
        self.assertIn("companion-keys", desktop.validate_record(item))
        item = record()
        item["companion"]["video_callbacks"] = True
        self.assertIn("companion-video_callbacks", desktop.validate_record(item))

    def test_rejects_forged_frontend_callback_attribution(self):
        item = record()
        item["frontend"]["audio_callbacks"] = 144
        self.assertIn("frontend-keys", desktop.validate_record(item))

    def test_rejects_private_paths_and_arbitrary_public_fields(self):
        item = record()
        item["frontend"]["reason"] = "/" + "Users" + "/private/raw.log"
        self.assertIn("private-data-pattern", desktop.validate_record(item))
        raw = record() | {"raw_log": "must not be projected"}
        projected = desktop.public_projection(raw)
        self.assertNotIn("raw_log", projected)

    def test_projection_does_not_allow_invalid_private_identity(self):
        raw = record() | {"player_email": "person@example.org"}
        projected = desktop.public_projection(raw)
        self.assertNotIn("player_email", projected)

    def test_bounded_regular_file_reader_rejects_symlinks_and_oversize(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            source = directory / "record.json"
            source.write_text(json.dumps(record()), encoding="utf-8")
            self.assertEqual(desktop.validate_record(desktop._safe_json(source)), [])
            link = directory / "link.json"
            link.symlink_to(source)
            with self.assertRaises(OSError):
                desktop._safe_json(link)
            large = directory / "large.json"
            large.write_text(" " * (256 * 1024 + 1), encoding="utf-8")
            with self.assertRaises(desktop.EvidenceError):
                desktop._safe_json(large)

    def test_rejects_wrong_release_identity_and_companion_provenance(self):
        item = record()
        item["release_source_sha"] = "0" * 40
        self.assertIn("source-identity", desktop.validate_record(item))
        item = record()
        item["companion"]["provenance"] = "retroarch-frontend"
        self.assertIn("companion-provenance", desktop.validate_record(item))

    def test_rejects_unreasoned_unknown_and_reused_launch_identity(self):
        item = record()
        item["frontend"]["reason"] = ""
        self.assertIn("unknown-reason", desktop.validate_record(item))
        item = record()
        item["status"] = item["route_status"] = "pass"
        item["frontend"]["video_progress"] = item["frontend"]["checkpoint"] = "pass"
        item["gui_trials"]["original"]["launches"]["second"]["config_sha256"] = "0" * 64
        self.assertEqual(desktop.require_pass(item), ["gui-trial-identity-mismatch"])
        item = record()
        item["private_proofs"]["gui_original_relaunch_sha256"] = item["private_proofs"]["gui_original_first_sha256"]
        self.assertIn("private-proof-reused", desktop.validate_record(item))

    def test_schema_rejects_different_module_fixture_or_config_between_gui_launches(self):
        item = record()
        item["gui_trials"]["original"]["launches"]["second"]["config_sha256"] = "e" * 64
        self.assertIn("gui-trial-identity-mismatch", desktop.validate_record(item))


if __name__ == "__main__":
    unittest.main(verbosity=2)
