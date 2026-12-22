#!/usr/bin/env python3
"""Synthetic identity and inventory rejection controls for release promotion."""
import copy
import hashlib
import io
import json
import os
import pathlib
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from scripts.release import promote
from scripts.release.promote import validate_provenance, validate_live_repository_policy, verify_run_event


EXPECTED = {
    "repository": "example/genewhip",
    "workflow": ".github/workflows/ci.yml",
    "ref": "refs/heads/main",
    "sha": "a" * 40,
    "run_id": "12345",
    "run_attempt": 2,
    "event": "push",
    "conclusion": "success",
    "qualification": "success",
    "assets": {"sdk.tar.gz": "1" * 64, "desktop.tar.gz": "2" * 64,
               "inventory.json": "3" * 64},
}
AUTHORIZED_RECOVERY_RELEASE_ID = 420400458


def statement():
    return copy.deepcopy(EXPECTED)


class PromotionContract(unittest.TestCase):
    def test_explicit_main_dispatch_keeps_its_authenticated_event(self):
        repo = {"id": 1, "full_name": EXPECTED["repository"]}
        event = {"workflow_run": {"id": 12345, "run_attempt": 2,
            "name": "Plan10 qualification " + "a" * 32,
            "display_title": "Plan10 qualification " + "a" * 32,
            "event": "workflow_dispatch",
            "head_branch": "main", "head_sha": EXPECTED["sha"],
            "status": "completed", "conclusion": "success",
            "repository": repo, "head_repository": repo}}
        self.assertEqual(verify_run_event(event, EXPECTED["repository"], EXPECTED["sha"],
            "12345", 2)[1], ["provenance-event-mismatch"])
        self.assertEqual(verify_run_event(event, EXPECTED["repository"], EXPECTED["sha"],
            "12345", 2, expected_event="workflow_dispatch")[1], [])
        for field, value, reason in (("event", "pull_request", "provenance-event-mismatch"),
                ("head_branch", "topic", "provenance-ref-mismatch"),
                ("head_sha", "b" * 40, "provenance-sha-mismatch"),
                ("head_repository", {"id": 2}, "provenance-fork-source"),
                ("name", "Plan10 native prefix diagnostic " + "a" * 32,
                 "provenance-workflow-mismatch"),
                ("display_title", "different", "provenance-workflow-mismatch")):
            with self.subTest(field=field):
                changed = copy.deepcopy(event)
                changed["workflow_run"][field] = value
                self.assertEqual(verify_run_event(changed, EXPECTED["repository"],
                    EXPECTED["sha"], "12345", 2, expected_event="workflow_dispatch")[1], [reason])

    def test_attestation_event_label_is_bound_to_authenticated_source_context(self):
        invocation = "https://github.com/example/genewhip/actions/runs/12345/attempts/2"
        output = {"verificationResult": {"statement": {"predicate": {
            "runDetails": {"metadata": {"invocationId": invocation}}}}}}
        result = type("Verification", (), {"returncode": 0, "stdout": json.dumps(output)})()
        proof = promote.verify_attestation(pathlib.Path("fixture.tar.gz"),
            EXPECTED["repository"], EXPECTED["sha"], "12345", 2,
            runner=lambda argv: result, expected_event="workflow_dispatch")
        self.assertEqual(proof["event"], "workflow_dispatch")
        self.assertEqual(proof["run_id"], "12345")
        with self.assertRaises(promote.PromotionError):
            promote.verify_attestation(pathlib.Path("fixture.tar.gz"),
                EXPECTED["repository"], EXPECTED["sha"], "12345", 2,
                runner=lambda argv: result, expected_event="pull_request")

    def test_publication_and_adoption_share_fixed_window_cutoffs(self):
        env = {"GENEWHIP_PHASE7_WINDOW_ACTIVE": "1",
            "GENEWHIP_QUALIFICATION_SCOPE_SHA256": "6deaf18aab75f45ac412a141caf9e089158f5c39d3971d49cb9bb7bb1be58df4",
            "GENEWHIP_QUALIFICATION_SCOPE_PATH": "evidence/v02-phase7-full-execution-scope.json",
            "GENEWHIP_QUALIFICATION_STARTED_AT": "2026-11-02T16:56:30+00:00"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(promote.execution_window_timeout(60, phase="package",
                now="2026-11-02T20:41:20+00:00"), 10)
            self.assertEqual(promote.execution_window_timeout(900, phase="close",
                now="2026-11-02T20:56:20+00:00"), 10)
            with self.assertRaises(promote.PromotionError):
                promote.execution_window_timeout(60, phase="package",
                    now="2026-11-02T20:41:30+00:00")
            with mock.patch.dict(os.environ, {"GENEWHIP_QUALIFICATION_STARTED_AT":
                    "2026-11-02T17:56:30+00:00"}):
                with self.assertRaises(promote.PromotionError):
                    promote.execution_window_timeout(60, phase="package",
                        now="2026-11-02T18:00:00+00:00")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(promote.execution_window_timeout(60), 60)

    def test_expired_window_stops_api_request_before_network(self):
        api = promote.GitHub("fixture-token", "example/genewhip")
        with mock.patch.object(promote, "execution_window_timeout",
                side_effect=promote.PromotionError("phase7-publication-window-invalid-or-expired")) as budget, \
                mock.patch.object(promote.urllib.request, "urlopen") as transport:
            with self.assertRaises(promote.PromotionError):
                api.post("/repos/example/genewhip/releases", {"draft": True})
        budget.assert_called_once_with(30, phase="package")
        transport.assert_not_called()

    def test_release_inventory_includes_checksum_file_in_desired_assets(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            payload = b"known package bytes"
            (directory / "package.bin").write_bytes(payload)
            inventory = {"schema": "genewhip.release-inventory.v1", "version": "0.1.0",
                         "source_revision": EXPECTED["sha"], "assets": {
                             "package.bin": {"sha256": hashlib.sha256(payload).hexdigest(),
                                             "size": len(payload)}}}
            inventory_bytes = promote._json_bytes(inventory)
            (directory / "inventory.json").write_bytes(inventory_bytes)
            checksum_rows = {
                "package.bin": hashlib.sha256(payload).hexdigest(),
                "inventory.json": hashlib.sha256(inventory_bytes).hexdigest(),
            }
            sums_bytes = "".join(f"{digest}  {name}\n"
                                 for name, digest in sorted(checksum_rows.items())).encode()
            sums_path = directory / "SHA256SUMS"
            sums_path.write_bytes(sums_bytes)

            desired, blockers = promote.validate_release_inventory(directory, inventory)
            self.assertEqual(blockers, [])
            self.assertEqual(set(desired), {"package.bin", "inventory.json", "SHA256SUMS"})
            self.assertEqual(desired["SHA256SUMS"], hashlib.sha256(sums_bytes).hexdigest())
            resumed = promote.release_plan(
                release={"tag_sha": EXPECTED["sha"], "published": False, "assets": [
                    {"name": name, "sha256": digest}
                    for name, digest in desired.items() if name != "SHA256SUMS"]},
                tag_sha=EXPECTED["sha"], source_sha=EXPECTED["sha"], desired=desired)
            self.assertEqual(resumed["upload"], ["SHA256SUMS"])

            tampered_rows = dict(checksum_rows)
            tampered_rows["package.bin"] = "0" * 64
            sums_path.write_text("".join(f"{digest}  {name}\n"
                                         for name, digest in sorted(tampered_rows.items())))
            _, blockers = promote.validate_release_inventory(directory, inventory)
            self.assertEqual(blockers, ["checksum-inventory-mismatch"])
            sums_path.unlink()
            _, blockers = promote.validate_release_inventory(directory, inventory)
            self.assertEqual(blockers, ["inventory-incomplete"])

    def test_draft_release_lookup_falls_back_to_unique_tag_in_release_list(self):
        client = promote.GitHub.__new__(promote.GitHub)
        expected = {"id": 42, "tag_name": "v0.1.0", "draft": True, "assets": []}
        calls = []

        def get(path):
            calls.append(path)
            if path.endswith("/releases/tags/v0.1.0"):
                raise promote.PromotionError("not-found")
            if path.endswith("/releases?per_page=100&page=1"):
                return [{"id": 41, "tag_name": "v0.0.9", "draft": False}, expected]
            if path.endswith("/releases?per_page=100&page=2"):
                return []
            raise AssertionError("unexpected GitHub API request")

        client.repository = "example/genewhip"
        client.get = get
        self.assertEqual(client.release_by_tag("v0.1.0"), expected)
        self.assertEqual(calls, ["/repos/example/genewhip/releases/tags/v0.1.0",
                                 "/repos/example/genewhip/releases?per_page=100&page=1"])

    def test_draft_release_lookup_rejects_ambiguous_tag_matches(self):
        client = promote.GitHub.__new__(promote.GitHub)

        def get(path):
            if path.endswith("/releases/tags/v0.1.0"):
                raise promote.PromotionError("not-found")
            if path.endswith("/releases?per_page=100&page=1"):
                return [{"id": 42, "tag_name": "v0.1.0"}, {"id": 43, "tag_name": "v0.1.0"}]
            if path.endswith("/releases?per_page=100&page=2"):
                return []
            raise AssertionError("unexpected GitHub API request")

        client.repository = "example/genewhip"
        client.get = get
        with self.assertRaisesRegex(promote.PromotionError, "release-tag-lookup-ambiguous"):
            client.release_by_tag("v0.1.0")

    def test_draft_release_lookup_checks_later_pages_for_match_and_duplicate(self):
        client = promote.GitHub.__new__(promote.GitHub)
        expected = {"id": 42, "tag_name": "v0.1.0", "draft": True}
        client.repository = "example/genewhip"
        calls = []

        def get(path):
            calls.append(path)
            if path.endswith("/releases/tags/v0.1.0"):
                raise promote.PromotionError("not-found")
            if path.endswith("page=1"):
                return [{"id": index, "tag_name": f"v0.0.{index}"} for index in range(100)]
            if path.endswith("page=2"):
                return [expected] + [{"id": index + 100, "tag_name": f"v0.0.{index + 100}"}
                                      for index in range(99)]
            if path.endswith("page=3"):
                return []
            raise AssertionError("unexpected GitHub API request")

        client.get = get
        self.assertEqual(client.release_by_tag("v0.1.0"), expected)
        self.assertEqual(len(calls), 4)

        def duplicate_on_later_page(path):
            if path.endswith("/releases/tags/v0.1.0"):
                raise promote.PromotionError("not-found")
            if path.endswith("page=1"):
                return [{"id": index, "tag_name": f"v0.0.{index}"} for index in range(100)]
            if path.endswith("page=2"):
                return [expected] + [{"id": index + 100, "tag_name": f"v0.0.{index + 100}"}
                                      for index in range(99)]
            if path.endswith("page=3"):
                return [{"id": 43, "tag_name": "v0.1.0"}]
            raise AssertionError("unexpected GitHub API request")

        client.get = duplicate_on_later_page
        with self.assertRaisesRegex(promote.PromotionError, "release-tag-lookup-ambiguous"):
            client.release_by_tag("v0.1.0")

    def test_recovers_only_one_exact_source_bound_untagged_draft(self):
        client = promote.GitHub.__new__(promote.GitHub)
        source = "a" * 40
        client.tag_commit = lambda tag: source
        desired = {"package-a.tar.gz": "1" * 64, "package-b.tar.gz": "2" * 64,
                   "inventory.json": "3" * 64, "SHA256SUMS": "4" * 64}
        draft = {"id": 42, "tag_name": "untagged-abc123", "target_commitish": source,
                 "draft": True, "prerelease": True, "name": "0.1.0",
                 "body": "Qualified Genewhip preview artifacts; see the attached package inventory and checksums.",
                 "assets": [{"name": name, "state": "uploaded", "digest": "sha256:" + digest}
                            for name, digest in desired.items()]}
        client.repository = "example/genewhip"
        client.get = lambda path: [copy.deepcopy(draft)] if path.endswith("page=1") else []
        recovered = client.recover_untagged_draft("v0.1.0", source, "0.1.0", desired, 42)
        self.assertEqual(recovered, draft)
        with self.assertRaisesRegex(promote.PromotionError,
                                    "release-draft-recovery-id-mismatch"):
            client.recover_untagged_draft("v0.1.0", source, "0.1.0", desired, 99)

        for mutation, reason in (
            (lambda row: row.update(target_commitish="b" * 40), None),
            (lambda row: row["assets"].pop(), "release-draft-recovery-assets-mismatch"),
            (lambda row: row["assets"][0].update(digest="sha256:" + "0" * 64),
             "release-draft-recovery-assets-mismatch"),
            (lambda row: row.update(body="changed"), "release-draft-recovery-metadata-mismatch"),
            (lambda row: row.update(draft=False), None),
        ):
            changed = copy.deepcopy(draft); mutation(changed)
            client.get = lambda path, selected=changed: [selected] if path.endswith("page=1") else []
            if reason is None:
                self.assertIsNone(client.recover_untagged_draft("v0.1.0", source, "0.1.0", desired, 42))
            else:
                with self.assertRaisesRegex(promote.PromotionError, reason):
                    client.recover_untagged_draft("v0.1.0", source, "0.1.0", desired, 42)

        duplicate = copy.deepcopy(draft); duplicate["id"] = 43
        client.get = lambda path: [copy.deepcopy(draft), duplicate] if path.endswith("page=1") else []
        with self.assertRaisesRegex(promote.PromotionError, "release-draft-recovery-ambiguous"):
            client.recover_untagged_draft("v0.1.0", source, "0.1.0", desired, 42)

    def test_draft_write_probe_explicitly_binds_tag_and_target_without_visibility_change(self):
        client = promote.GitHub.__new__(promote.GitHub)
        source = "a" * 40
        desired = {"asset.bin": "1" * 64}
        release = {"id": 42, "tag_name": "untagged-abc123", "target_commitish": source,
                   "draft": True, "prerelease": True, "name": "0.1.0",
                   "body": promote.RELEASE_BODY,
                   "assets": [{"name": "asset.bin", "size": 1, "state": "uploaded",
                               "digest": "sha256:" + desired["asset.bin"]}]}
        client.repository = "example/genewhip"
        client.release_assets = lambda row: [{"name": item["name"], "sha256": item["digest"][7:]}
                                             for item in row["assets"]]
        client.tag_commit = lambda tag: source
        patches = []

        def patch(path, payload):
            patches.append(payload)
            release.update(payload)
            return copy.deepcopy(release)

        client.patch = patch
        client.release_by_id = lambda release_id: copy.deepcopy(release)
        client.release_by_tag = lambda tag: copy.deepcopy(release)
        client.verify_draft_write_access(release, "v0.1.0", source, desired)
        self.assertEqual(patches, [{"tag_name": "v0.1.0", "target_commitish": source,
                                    "name": "0.1.0", "body": promote.RELEASE_BODY}])
        self.assertTrue(release["draft"])

    def test_release_job_does_not_request_administration_or_an_extra_credential(self):
        workflow = (pathlib.Path(__file__).resolve().parents[2] /
                    ".github/workflows/release.yml").read_text()
        self.assertRegex(workflow, r"(?ms)^    permissions:\n      actions: read\n"
                         r"      attestations: read\n      contents: write\n")
        self.assertNotRegex(workflow, r"(?im)^\s+administration:\s*(?:read|write)\b")
        self.assertIn("GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}", workflow)
        self.assertIn("AUTHORIZED_RECOVERY_RELEASE_ID: ${{ inputs.release_version == '0.1.0' && '420400458' || '0' }}", workflow)
        self.assertIn('--authorized-recovery-release-id "$AUTHORIZED_RECOVERY_RELEASE_ID"', workflow)
        self.assertIn('--release-version "$RELEASE_VERSION"', workflow)
        self.assertNotRegex(workflow, r"(?i)(PERSONAL_ACCESS_TOKEN|APP_PRIVATE_KEY|APP_ID)")

    def test_workflow_permission_parser_is_scoped_to_promote_job(self):
        repository = EXPECTED["repository"]
        workflow_ref = f"{repository}/.github/workflows/release.yml@refs/heads/main"
        declares = "jobs:\n  promote:\n    permissions:\n      contents: write\n    steps:\n      - run: true\n"
        self.assertTrue(promote.workflow_declares_contents_write(
            declares, repository, workflow_ref, "refs/heads/main", "workflow_dispatch"))
        for changed_text, changed_ref, changed_git_ref, changed_event in (
            ("jobs:\n  promote:\n    permissions:\n      contents: read\n", workflow_ref,
             "refs/heads/main", "workflow_dispatch"),
            (declares, f"{repository}/.github/workflows/release.yml@refs/heads/feature", "refs/heads/feature",
             "workflow_dispatch"),
            (declares, workflow_ref, "refs/heads/main", "push"),
            ("jobs:\n  other:\n    permissions:\n      contents: write\n  promote:\n    steps:\n      - run: true\n",
             workflow_ref, "refs/heads/main", "workflow_dispatch"),
        ):
            self.assertFalse(promote.workflow_declares_contents_write(
                changed_text, repository, changed_ref, changed_git_ref, changed_event))

    def test_accepts_exact_trusted_run_and_complete_inventory(self):
        self.assertEqual(validate_provenance(statement(), EXPECTED), [])

    def test_rejects_wrong_repository_by_name(self):
        value = statement(); value["repository"] = "attacker/fork"
        self.assertEqual(validate_provenance(value, EXPECTED), ["provenance-repository-mismatch"])

    def test_rejects_wrong_workflow_by_name(self):
        value = statement(); value["workflow"] = ".github/workflows/fork.yml"
        self.assertEqual(validate_provenance(value, EXPECTED), ["provenance-workflow-mismatch"])

    def test_rejects_wrong_ref_by_name(self):
        value = statement(); value["ref"] = "refs/pull/8/merge"
        self.assertEqual(validate_provenance(value, EXPECTED), ["provenance-ref-mismatch"])

    def test_rejects_wrong_source_sha_by_name(self):
        value = statement(); value["sha"] = "b" * 40
        self.assertEqual(validate_provenance(value, EXPECTED), ["provenance-sha-mismatch"])

    def test_rejects_wrong_run_id_by_name(self):
        value = statement(); value["run_id"] = "12346"
        self.assertEqual(validate_provenance(value, EXPECTED), ["provenance-run-id-mismatch"])

    def test_rejects_wrong_attempt_by_name(self):
        value = statement(); value["run_attempt"] = 1
        self.assertEqual(validate_provenance(value, EXPECTED), ["provenance-run-attempt-mismatch"])

    def test_rejects_fork_event_by_name(self):
        value = statement(); value["event"] = "pull_request"
        self.assertEqual(validate_provenance(value, EXPECTED), ["provenance-event-mismatch"])

    def test_rejects_unsuccessful_qualification_by_name(self):
        value = statement(); value["qualification"] = "skipped"
        self.assertEqual(validate_provenance(value, EXPECTED), ["qualification-not-success"])

    def test_rejects_incomplete_inventory_by_name(self):
        value = statement(); del value["assets"]["desktop.tar.gz"]
        self.assertEqual(validate_provenance(value, EXPECTED), ["inventory-incomplete"])

    def test_rejects_changed_asset_digest_by_name(self):
        value = statement(); value["assets"]["sdk.tar.gz"] = "f" * 64
        self.assertEqual(validate_provenance(value, EXPECTED), ["inventory-digest-mismatch"])

    def test_rejects_failed_required_run_by_name(self):
        value = statement(); value["conclusion"] = "failure"
        self.assertEqual(validate_provenance(value, EXPECTED), ["provenance-run-not-success"])

    def test_rejects_fork_workflow_run_from_event_payload(self):
        repo = {"id": 1, "full_name": EXPECTED["repository"]}
        event = {"workflow_run": {"id": 12345, "run_attempt": 2, "name": "Required preview checks",
                                  "event": "push", "head_branch": "main", "head_sha": EXPECTED["sha"],
                                  "status": "completed", "conclusion": "success", "repository": repo,
                                  "head_repository": {"id": 2}}}
        run, blockers = verify_run_event(event, EXPECTED["repository"], EXPECTED["sha"], "12345", 2)
        self.assertIsNone(run)
        self.assertEqual(blockers, ["provenance-fork-source"])

    def test_rejects_wrong_run_attempt_in_event_payload(self):
        repo = {"id": 1, "full_name": EXPECTED["repository"]}
        event = {"workflow_run": {"id": 12345, "run_attempt": 1, "name": "Required preview checks",
                                  "event": "push", "head_branch": "main", "head_sha": EXPECTED["sha"],
                                  "status": "completed", "conclusion": "success", "repository": repo,
                                  "head_repository": repo}}
        run, blockers = verify_run_event(event, EXPECTED["repository"], EXPECTED["sha"], "12345", 2)
        self.assertIsNone(run)
        self.assertEqual(blockers, ["provenance-run-attempt-mismatch"])

    def test_live_policy_requires_current_destination_checks_reviews_and_write_access(self):
        repo = {"full_name": EXPECTED["repository"], "default_branch": "main",
                "permissions": {"push": True}}
        protection = {"required_status_checks": {"contexts": ["required-ci"]},
                      "required_pull_request_reviews": {"required_approving_review_count": 1}}
        self.assertEqual(validate_live_repository_policy(EXPECTED["repository"], repo, protection, []), [])
        self.assertEqual(validate_live_repository_policy(EXPECTED["repository"], repo, None, [
            {"type": "required_status_checks", "parameters": {"required_status_checks": [
                {"context": "required-ci"}]}},
            {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
        ]), [])
        for changed, wanted in (
            ({**repo, "full_name": "other/repo"}, "publication-destination-mismatch"),
            ({**repo, "default_branch": "trunk"}, "publication-default-branch-mismatch"),
            ({**repo, "permissions": {"push": False, "admin": False}},
             "publication-write-permission-unavailable"),
        ):
            self.assertEqual(validate_live_repository_policy(EXPECTED["repository"], changed,
                             protection, []), [wanted])
        self.assertIn("publication-protection-missing", validate_live_repository_policy(
            EXPECTED["repository"], repo, None, []))
        self.assertIn("publication-required-ci-policy-missing", validate_live_repository_policy(
            EXPECTED["repository"], repo, {"required_pull_request_reviews": {
                "required_approving_review_count": 1}}, []))
        self.assertIn("publication-required-pull-request-policy-missing", validate_live_repository_policy(
            EXPECTED["repository"], repo, {"required_status_checks": {"contexts": ["required-ci"]}}, []))

    def test_live_policy_allows_automation_first_pr_policy_without_forcing_approval(self):
        repo = {"full_name": EXPECTED["repository"], "default_branch": "main",
                "permissions": {"push": True}}
        rules = [
            {"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "required-ci"}]}},
            {"type": "pull_request", "parameters": {"required_approving_review_count": 0}},
        ]
        self.assertEqual(validate_live_repository_policy(EXPECTED["repository"], repo, None, rules), [])

    def test_live_policy_uses_explicit_workflow_contents_write_when_api_omits_user_permissions(self):
        repo = {"full_name": EXPECTED["repository"], "default_branch": "main"}
        rules = [
            {"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "required-ci"}]}},
            {"type": "pull_request", "parameters": {"required_approving_review_count": 0}},
        ]
        self.assertEqual(validate_live_repository_policy(
            EXPECTED["repository"], repo, None, rules),
            ["publication-write-permission-unavailable"])
        self.assertEqual(validate_live_repository_policy(
            EXPECTED["repository"], repo, None, rules, publisher_contents_write=True), [])
        explicit_denial = {**repo, "permissions": {"push": False, "admin": False}}
        self.assertEqual(validate_live_repository_policy(
            EXPECTED["repository"], explicit_denial, None, rules,
            publisher_contents_write=True), ["publication-write-permission-unavailable"])
        malformed = {**repo, "permissions": None}
        self.assertEqual(validate_live_repository_policy(
            EXPECTED["repository"], malformed, None, rules,
            publisher_contents_write=True), ["publication-write-permission-unavailable"])

    def test_publish_rechecks_real_service_path_before_visibility_transition(self):
        source_sha = EXPECTED["sha"]
        repository = EXPECTED["repository"]
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            assets = root / "assets"
            assets.mkdir()
            members = {
                "native macOS arm64 desktop archive": {"LICENSE", "SDL3-LICENSE.txt",
                    "THIRD-PARTY-ymfm.txt", "phase4-evidence.json", "phase4-gameplay.json", "manifest.json"},
                "SDL-free API 4 SDK archive": {"SingleStepTests-LICENSE", "THIRD-PARTY-ymfm.txt",
                    "diagnostic-evidence.json", "metadata.json"},
            }
            names = {}
            for kind, required in members.items():
                label = "playable-preview-macos-arm64" if "desktop" in kind else "sdk-diagnostic-darwin-arm64"
                name = f"genewhip-0.1.0-{label}-{source_sha[:12]}.tar.gz"
                names[kind] = name
                archive_buffer = io.BytesIO()
                with tarfile.open(fileobj=archive_buffer, mode="w:gz") as package:
                    for member_name in sorted(required):
                        info = tarfile.TarInfo(member_name)
                        info.size = 1
                        package.addfile(info, io.BytesIO(b"x"))
                data = archive_buffer.getvalue()
                (assets / name).write_bytes(data)
                digest = hashlib.sha256(data).hexdigest()
                (assets / (name + ".sha256")).write_text(f"{digest}  {name}\n")
                (assets / (name + ".qualification.json")).write_text(json.dumps({
                    "schema": "genewhip-local-package-qualification", "outcome": "pass",
                    "kind": kind, "source_revision": source_sha, "archive": name,
                    "archive_sha256": digest,
                }))
            rows = {}
            for path in assets.iterdir():
                data = path.read_bytes()
                rows[path.name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            inventory = {"schema": "genewhip.release-inventory.v1", "version": "0.1.0",
                         "source_revision": source_sha, "assets": dict(sorted(rows.items()))}
            inventory_data = promote._json_bytes(inventory)
            (assets / "inventory.json").write_bytes(inventory_data)
            checksums = {name: row["sha256"] for name, row in rows.items()}
            checksums["inventory.json"] = hashlib.sha256(inventory_data).hexdigest()
            (assets / "SHA256SUMS").write_text("".join(
                f"{digest}  {name}\n" for name, digest in sorted(checksums.items())))
            desired, blockers = promote.validate_release_inventory(assets, inventory)
            self.assertEqual(blockers, [])
            self.assertEqual(len(promote.expected_asset_names(inventory)), 8)
            self.assertEqual(set(desired), set(rows) | {"inventory.json", "SHA256SUMS"})
            self.assertEqual(set(desired), promote.expected_asset_names(inventory))
            existing_without_sums = [{"name": name, "sha256": digest}
                                     for name, digest in desired.items() if name != "SHA256SUMS"]
            resume = promote.release_plan(
                release={"tag_sha": source_sha, "assets": existing_without_sums, "published": False},
                tag_sha=source_sha, source_sha=source_sha, desired=desired)
            self.assertEqual(resume["upload"], ["SHA256SUMS"])
            event_path = root / "event.json"
            event_path.write_text(json.dumps({"repository": {"full_name": repository}, "inputs": {
                "source_sha": source_sha, "run_id": "12345", "run_attempt": "2"}}))

            class MockGitHub(promote.GitHub):
                def __init__(self, token, selected_repository):
                    super().__init__(token, selected_repository)
                    self.patches = []
                    self.uploads = []
                    self.asset_count_at_visibility = None
                    self.release = {"id": 9, "tag_name": "v0.1.0", "draft": True,
                        "name": "0.1.0", "body": promote.RELEASE_BODY, "prerelease": True,
                        "target_commitish": source_sha,
                        "assets": [{"name": name, "size": len(name), "state": "uploaded",
                                    "digest": "sha256:" + row["sha256"]}
                                   for name, row in rows.items()] + [{
                        "name": "inventory.json", "size": len(inventory_data), "state": "uploaded",
                            "digest": "sha256:" + checksums["inventory.json"]}],
                        "upload_url": "https://uploads.github.com/example"}

                def get(self, path):
                    if path.startswith("/repos/example/genewhip/actions/runs/12345/attempts/2/jobs"):
                        return {"jobs": [{"name": name, "status": "completed", "conclusion": "success"}
                                          for name in ("required-ci", "attestation")]}
                    if path == "/repos/example/genewhip/actions/runs/12345/attempts/2":
                        repo = {"id": 1, "full_name": repository}
                        return {"id": 12345, "run_attempt": 2, "name": "Required preview checks",
                            "event": "push", "head_branch": "main", "head_sha": source_sha,
                            "status": "completed", "conclusion": "success", "repository": repo,
                            "head_repository": repo, "workflow_id": 42}
                    if path == "/repos/example/genewhip/actions/workflows/42":
                        return {"path": promote.WORKFLOW_PATH}
                    if path == "/repos/example/genewhip":
                        return {"full_name": repository, "default_branch": "main",
                                "permissions": copy.deepcopy(self.repo_permissions),
                                "current_tip_for_test": "b" * 40}
                    if path == "/repos/example/genewhip/branches/main/protection":
                        if self.protection_access_denied:
                            raise promote.PromotionError("permission-denied")
                        if not self.policy_ok:
                            raise promote.PromotionError("not-found")
                        return {"required_status_checks": {"contexts": ["required-ci"]},
                                "required_pull_request_reviews": {"required_approving_review_count": 1}}
                    if path == "/repos/example/genewhip/rules/branches/main":
                        if self.rules_access_denied:
                            raise promote.PromotionError("permission-denied")
                        return copy.deepcopy(self.effective_rules)
                    raise AssertionError("unexpected GitHub API request: " + path)

                policy_ok = True
                protection_access_denied = False
                rules_access_denied = False
                effective_rules = []
                repo_permissions = {"push": True, "admin": False}
                write_probe_denied = False
                probe_response_override = None
                probe_readback_mutation = None
                move_tag_after_probe = False
                tag_moved = False

                def tag_commit(self, tag):
                    return "c" * 40 if self.tag_moved else source_sha

                def release_by_tag(self, tag):
                    return self.release if self.release.get("tag_name") == tag else None

                def release_by_id(self, release_id):
                    return self.release if release_id == self.release["id"] else None

                def recover_untagged_draft(self, tag, candidate_source, version, desired,
                                           authorized_release_id):
                    self.recovery_calls = getattr(self, "recovery_calls", 0) + 1
                    actual = {row["name"]: row["sha256"] for row in self.release_assets(self.release)}
                    if (tag == "v0.1.0" and candidate_source == source_sha and version == "0.1.0"
                            and authorized_release_id == AUTHORIZED_RECOVERY_RELEASE_ID
                            and self.release.get("id") == authorized_release_id
                            and self.release.get("tag_name", "").startswith("untagged-")
                            and self.release.get("target_commitish") == candidate_source
                            and actual == desired):
                        return self.release
                    return None

                def release_assets(self, release):
                    return [{"name": row["name"], "sha256": row["digest"][7:]}
                            for row in release["assets"]]

                def upload_asset(self, release, name, data):
                    self.uploads.append(name)
                    self.release["assets"].append({"name": name, "size": len(data),
                        "state": "uploaded", "digest": "sha256:" + hashlib.sha256(data).hexdigest()})

                def patch(self, path, value):
                    self.patches.append((path, value))
                    if "draft" not in value and self.write_probe_denied:
                        raise promote.PromotionError("permission-denied")
                    is_probe = "draft" not in value
                    if is_probe and self.move_tag_after_probe:
                        self.tag_moved = True
                    if "draft" in value:
                        self.release["draft"] = value["draft"]
                        self.asset_count_at_visibility = len(self.release["assets"])
                    self.release.update({key: value[key] for key in
                                         ("tag_name", "target_commitish", "name", "body") if key in value})
                    if is_probe and self.probe_readback_mutation:
                        self.probe_readback_mutation(self.release)
                    if is_probe and self.probe_response_override is not None:
                        return self.probe_response_override(copy.deepcopy(self.release))
                    return copy.deepcopy(self.release)

            statement = {"predicate": {"runDetails": {"metadata": {
                "invocationId": f"https://github.com/{repository}/actions/runs/12345/attempts/2"}}}}
            gh_output = json.dumps([{"verificationResult": {"statement": statement}}])
            instance = MockGitHub("token", repository)
            def publish_with_mock_attestation():
                with mock.patch.object(promote, "GitHub", return_value=instance), \
                        mock.patch.object(promote.subprocess, "run", return_value=promote.subprocess.CompletedProcess(
                            args=["gh"], returncode=0, stdout=gh_output, stderr="")):
                    return promote.publish(repository, source_sha, "12345", 2, event_path, assets,
                                           "token", AUTHORIZED_RECOVERY_RELEASE_ID)
            with mock.patch.object(promote, "GitHub", return_value=instance), \
                    mock.patch.object(promote.subprocess, "run", return_value=promote.subprocess.CompletedProcess(
                        args=["gh"], returncode=0, stdout=gh_output, stderr="")):
                with self.assertRaisesRegex(promote.PromotionError, "publication-protection-missing"):
                    instance.policy_ok = False
                    promote.publish(repository, source_sha, "12345", 2, event_path, assets,
                                    "token", AUTHORIZED_RECOVERY_RELEASE_ID)
                self.assertEqual(instance.patches, [], "policy rejection must happen before public PATCH")
                self.assertEqual(instance.uploads, ["SHA256SUMS"])
                self.assertEqual(len(instance.release["assets"]), 8)
                instance.policy_ok = True
                result = promote.publish(repository, source_sha, "12345", 2, event_path, assets,
                                         "token", AUTHORIZED_RECOVERY_RELEASE_ID)
            self.assertEqual(result, "published-complete-inventory")
            self.assertEqual(instance.asset_count_at_visibility, 8)
            self.assertEqual(len(instance.patches), 1)

            # When metadata denies push, bind the exact source tag on the private draft.
            instance.release["draft"] = True
            instance.patches.clear()
            instance.repo_permissions = {"push": False, "admin": False}
            result = publish_with_mock_attestation()
            self.assertEqual(result, "published-complete-inventory")
            self.assertEqual(len(instance.patches), 2)
            self.assertEqual(instance.patches[0][1], {
                "tag_name": "v0.1.0", "target_commitish": source_sha,
                "name": "0.1.0", "body": promote.RELEASE_BODY})
            self.assertNotIn("draft", instance.patches[0][1])
            self.assertEqual(instance.patches[1][1], {
                "tag_name": "v0.1.0", "target_commitish": source_sha, "draft": False})

            # Malformed asset identity, changed API response, and changed readback
            # state must all fail before a public visibility transition.
            instance.release["draft"] = True
            instance.patches.clear()
            instance.release["assets"][0]["name"] = None
            with self.assertRaisesRegex(promote.PromotionError, "release-assets-malformed"):
                instance.verify_draft_write_access(instance.release, "v0.1.0", source_sha, desired)
            instance.release["assets"][0]["name"] = next(iter(rows))

            instance.probe_response_override = lambda response: {**response, "name": "changed"}
            with self.assertRaisesRegex(promote.PromotionError,
                                        "publication-write-probe-result-invalid"):
                instance.verify_draft_write_access(instance.release, "v0.1.0", source_sha, desired)
            instance.probe_response_override = None

            def change_readback_asset(release):
                release["assets"][0]["digest"] = "sha256:" + ("0" * 64)
            instance.probe_readback_mutation = change_readback_asset
            with self.assertRaisesRegex(promote.PromotionError,
                                        "publication-write-probe-state-changed"):
                instance.verify_draft_write_access(instance.release, "v0.1.0", source_sha, desired)
            instance.probe_readback_mutation = None
            self.assertTrue(instance.release["draft"])
            self.assertTrue(all("draft" not in patch for _, patch in instance.patches))
            instance = MockGitHub("token", repository)
            instance.repo_permissions = {"push": False, "admin": False}

            # A denied metadata write must leave the draft private and stop before
            # the separate visibility transition.
            instance.release["draft"] = True
            instance.patches.clear()
            instance.write_probe_denied = True
            with self.assertRaisesRegex(promote.PromotionError,
                                        "publication-write-permission-unavailable"):
                publish_with_mock_attestation()
            self.assertTrue(instance.release["draft"])
            self.assertEqual(len(instance.patches), 1)
            self.assertNotIn("draft", instance.patches[0][1])
            instance.write_probe_denied = False
            instance.repo_permissions = {"push": True, "admin": False}

            # The immutable qualified source tag is rechecked after the network
            # probe, immediately before the public visibility transition.
            instance = MockGitHub("token", repository)
            instance.repo_permissions = {"push": False, "admin": False}
            instance.move_tag_after_probe = True
            with self.assertRaisesRegex(promote.PromotionError,
                                        "publication-write-probe-state-changed"):
                publish_with_mock_attestation()
            self.assertTrue(instance.release["draft"])
            self.assertEqual(len(instance.patches), 1)
            self.assertNotIn("draft", instance.patches[0][1])
            instance = MockGitHub("token", repository)

            # Resume only the identified untagged private draft after its complete
            # eight-asset inventory matches the qualified source byte-for-byte.
            instance.release["tag_name"] = "untagged-465cafee"
            instance.release["id"] = AUTHORIZED_RECOVERY_RELEASE_ID
            instance.release["assets"].append({"name": "SHA256SUMS", "size": 1,
                "state": "uploaded", "digest": "sha256:" +
                hashlib.sha256((assets / "SHA256SUMS").read_bytes()).hexdigest()})
            result = publish_with_mock_attestation()
            self.assertEqual(result, "published-complete-inventory")
            self.assertEqual(instance.recovery_calls, 1)
            self.assertEqual(instance.patches[0][1], {
                "tag_name": "v0.1.0", "target_commitish": source_sha,
                "name": "0.1.0", "body": promote.RELEASE_BODY})
            self.assertTrue(instance.patches[0][1].get("draft") is None)
            self.assertEqual(instance.patches[1][1], {
                "tag_name": "v0.1.0", "target_commitish": source_sha, "draft": False})

            instance = MockGitHub("token", repository)

            # The release workflow's standard token cannot read classic protection. An
            # effective ruleset read is sufficient only when it confirms both required
            # policy rules for the selected default branch.
            instance.release["draft"] = True
            instance.patches.clear()
            instance.policy_ok = False
            instance.protection_access_denied = True
            instance.effective_rules = [
                {"type": "required_status_checks", "parameters": {
                    "required_status_checks": [{"context": "required-ci"}]}},
                {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
            ]
            result = publish_with_mock_attestation()
            self.assertEqual(result, "published-complete-inventory")
            self.assertEqual(len(instance.patches), 1)

            def assert_policy_rejected(*, rules, expected_reason,
                                       access_denied=False, default_branch="main"):
                instance.release["draft"] = True
                instance.patches.clear()
                instance.effective_rules = copy.deepcopy(rules)
                instance.rules_access_denied = access_denied
                instance.release["assets"] = [{"name": name, "state": "uploaded",
                    "digest": "sha256:" + row["sha256"]} for name, row in rows.items()] + [{
                    "name": "inventory.json", "state": "uploaded",
                    "digest": "sha256:" + checksums["inventory.json"]}]
                original_get = instance.get

                def branch_override(path):
                    if path == "/repos/example/genewhip":
                        return {"full_name": repository, "default_branch": default_branch,
                                "permissions": {"push": True, "admin": False}}
                    if path == "/repos/example/genewhip/rules/branches/trunk":
                        return []
                    if path == "/repos/example/genewhip/branches/trunk/protection":
                        raise promote.PromotionError("not-found")
                    return original_get(path)

                with mock.patch.object(instance, "get", side_effect=branch_override):
                    with self.assertRaisesRegex(promote.PromotionError, expected_reason):
                        publish_with_mock_attestation()
                self.assertEqual(instance.patches, [], "policy rejection must happen before public PATCH")

            for omitted in ("missing", "disabled", "wrong-branch"):
                with self.subTest(effective_rule_set=omitted):
                    # The effective-rules endpoint returns [] for absent, disabled,
                    # evaluating, or nonmatching rulesets on the requested main branch.
                    assert_policy_rejected(rules=[],
                        expected_reason="publication-protection-missing")
            assert_policy_rejected(rules=[{"type": "pull_request", "parameters": {
                "required_approving_review_count": 1}}],
                expected_reason="publication-required-ci-policy-missing")
            assert_policy_rejected(rules=[], access_denied=True,
                expected_reason="publication-effective-rules-unavailable")
            assert_policy_rejected(rules=[], default_branch="trunk",
                expected_reason="publication-default-branch-mismatch")


class V04PromotionContract(unittest.TestCase):
    """v0.4.0 constants and fail-closed validation without altering legacy paths."""

    def test_v04_constants_and_rejection_of_legacy_inventory(self):
        self.assertEqual(promote.V04_RELEASE_VERSION, "0.4.0")
        self.assertEqual(promote.V04_INVENTORY_SCHEMA, "genewhip.release-inventory.v4")
        self.assertEqual(len(promote.V04_PACKAGE_KINDS), 3)
        with tempfile.TemporaryDirectory(prefix="gw-v04-promotion-") as temporary:
            directory = pathlib.Path(temporary)
            (directory / "inventory.json").write_text(json.dumps({
                "schema": "genewhip.release-inventory.v1", "version": "0.1.0",
                "source_revision": "a" * 40, "assets": {}}))
            blockers = promote.validate_v04_inventory(directory, {
                "schema": "genewhip.release-inventory.v1", "version": "0.1.0",
                "source_revision": "a" * 40, "assets": {}}, "a" * 40)
            self.assertEqual(blockers, ["inventory-version-invalid"])
        self.assertEqual(promote.validate_recovery_version("0.4.0", 1),
                         ["release-draft-recovery-version-forbidden"])
        self.assertEqual(promote.validate_recovery_version("0.4.0", 0), [])


class V05PromotionContract(unittest.TestCase):
    """v0.5.0 inventory, publisher-gate and workflow-routing controls."""

    def test_v05_constants_and_inventory_version_controls(self):
        self.assertEqual(promote.V05_RELEASE_VERSION, "0.5.0")
        self.assertEqual(promote.V05_INVENTORY_SCHEMA, "genewhip.release-inventory.v5")
        self.assertEqual(len(promote.V05_ARCHIVES), 3)
        self.assertTrue(all("0.5.0" in name for name in promote.V05_ARCHIVES.values()))
        payload = "a" * 40
        with tempfile.TemporaryDirectory(prefix="gw-v05-promotion-") as temporary:
            directory = pathlib.Path(temporary)
            v4_inventory = {"schema": "genewhip.release-inventory.v4", "version": "0.4.0",
                            "source_revision": payload, "assets": {}}
            self.assertEqual(promote.validate_v05_inventory(directory, v4_inventory, payload),
                             ["inventory-version-invalid"])
            wrong_version = {"schema": "genewhip.release-inventory.v5", "version": "0.4.0",
                             "source_revision": payload, "assets": {}}
            self.assertEqual(promote.validate_v05_inventory(directory, wrong_version, payload),
                             ["inventory-source-mismatch"])
        self.assertEqual(promote.validate_recovery_version("0.5.0", 0), [])
        self.assertEqual(promote.validate_recovery_version("0.5.0", 1),
                         ["release-draft-recovery-version-forbidden"])

    def test_v05_publisher_requires_v05_package_and_attestation(self):
        base = [{"name": name, "status": "completed", "conclusion": "success"}
                for name in ("required-ci", "v05-package", "libretro", "attestation")]

        class FakeGitHub:
            repository = "szTheory/genewhip"

            def __init__(self, jobs):
                self.jobs = jobs

            def get(self, path):
                return {"jobs": self.jobs}

        promote.GitHub.verify_required_check(FakeGitHub(base), "123", 2, "0.5.0")
        for missing in ("v05-package", "libretro", "attestation", "required-ci"):
            jobs = [row for row in base if row["name"] != missing]
            with self.subTest(missing=missing), self.assertRaises(promote.PromotionError):
                promote.GitHub.verify_required_check(FakeGitHub(jobs), "123", 2, "0.5.0")

class V06PromotionContract(unittest.TestCase):
    """v0.6.0 inventory, publisher-gate and workflow-routing controls."""

    def test_v06_constants_and_inventory_version_controls(self):
        self.assertEqual(promote.V06_RELEASE_VERSION, "0.6.0")
        self.assertEqual(promote.V06_INVENTORY_SCHEMA, "genewhip.release-inventory.v6")
        self.assertEqual(len(promote.V06_ARCHIVES), 3)
        self.assertTrue(all("0.6.0" in name for name in promote.V06_ARCHIVES.values()))
        payload = "a" * 40
        with tempfile.TemporaryDirectory(prefix="gw-v06-promotion-") as temporary:
            directory = pathlib.Path(temporary)
            v5_inventory = {"schema": "genewhip.release-inventory.v5", "version": "0.5.0",
                            "source_revision": payload, "assets": {}}
            self.assertEqual(promote.validate_v06_inventory(directory, v5_inventory, payload),
                             ["inventory-version-invalid"])
            wrong_version = {"schema": "genewhip.release-inventory.v6", "version": "0.5.0",
                             "source_revision": payload, "assets": {}}
            self.assertEqual(promote.validate_v06_inventory(directory, wrong_version, payload),
                             ["inventory-source-mismatch"])
        self.assertEqual(promote.validate_recovery_version("0.6.0", 0), [])
        self.assertEqual(promote.validate_recovery_version("0.6.0", 1),
                         ["release-draft-recovery-version-forbidden"])

    def test_v06_publisher_requires_package_release_source_and_attestation(self):
        base = [{"name": name, "status": "completed", "conclusion": "success"}
                for name in ("required-ci", "v06-package", "release-source", "libretro",
                             "attestation")]

        class FakeGitHub:
            repository = "szTheory/genewhip"

            def __init__(self, jobs):
                self.jobs = jobs

            def get(self, path):
                return {"jobs": self.jobs}

        promote.GitHub.verify_required_check(FakeGitHub(base), "123", 2, "0.6.0")
        for missing in ("v06-package", "release-source", "libretro", "attestation",
                        "required-ci"):
            jobs = [row for row in base if row["name"] != missing]
            with self.subTest(missing=missing), self.assertRaises(promote.PromotionError):
                promote.GitHub.verify_required_check(FakeGitHub(jobs), "123", 2, "0.6.0")

class V07PromotionContract(unittest.TestCase):
    """v0.7.0 inventory, publisher-gate and workflow-routing controls."""

    def test_v07_constants_and_inventory_version_controls(self):
        self.assertEqual(promote.V07_RELEASE_VERSION, "0.7.0")
        self.assertEqual(promote.V07_INVENTORY_SCHEMA, "genewhip.release-inventory.v7")
        self.assertEqual(len(promote.V07_ARCHIVES), 3)
        self.assertTrue(all("0.7.0" in name for name in promote.V07_ARCHIVES.values()))
        payload = "a" * 40
        with tempfile.TemporaryDirectory(prefix="gw-v07-promotion-") as temporary:
            directory = pathlib.Path(temporary)
            v6_inventory = {"schema": "genewhip.release-inventory.v6", "version": "0.6.0",
                            "source_revision": payload, "assets": {}}
            self.assertEqual(promote.validate_v07_inventory(directory, v6_inventory, payload),
                             ["inventory-version-invalid"])
            wrong_version = {"schema": "genewhip.release-inventory.v7", "version": "0.6.0",
                             "source_revision": payload, "assets": {}}
            self.assertEqual(promote.validate_v07_inventory(directory, wrong_version, payload),
                             ["inventory-source-mismatch"])
        self.assertEqual(promote.validate_recovery_version("0.7.0", 0), [])
        self.assertEqual(promote.validate_recovery_version("0.7.0", 1),
                         ["release-draft-recovery-version-forbidden"])

    def test_v07_publisher_requires_package_release_source_and_attestation(self):
        required = sorted(promote.V07_SPEC.required_jobs)
        base = [{"name": name, "status": "completed", "conclusion": "success"}
                for name in required]

        class FakeGitHub:
            repository = "szTheory/genewhip"

            def __init__(self, jobs):
                self.jobs = jobs

            def get(self, path):
                return {"jobs": self.jobs}

        promote.GitHub.verify_required_check(FakeGitHub(base), "123", 2, "0.7.0")
        for missing in required:
            jobs = [row for row in base if row["name"] != missing]
            with self.subTest(missing=missing), self.assertRaises(promote.PromotionError):
                promote.GitHub.verify_required_check(FakeGitHub(jobs), "123", 2, "0.7.0")

    def test_release_workflow_routes_only_v08(self):
        workflow = (pathlib.Path(__file__).resolve().parents[2] /
                    ".github/workflows/release.yml").read_text()
        self.assertIn("          - 0.8.0\n", workflow)
        self.assertNotIn("          - 0.7.0\n", workflow)
        self.assertNotIn("          - 0.6.0\n", workflow)
        self.assertNotIn("          - 0.5.0\n", workflow)
        self.assertNotIn("          - 0.4.0\n", workflow)
        self.assertIn("inputs.release_version != '0.4.0' && "
                      "inputs.release_version != '0.5.0' && "
                      "inputs.release_version != '0.6.0' && "
                      "inputs.release_version != '0.8.0'", workflow)
        self.assertIn("v08-release-input-${{ inputs.run_id }}-${{ inputs.run_attempt }}",
                      workflow)
        self.assertNotIn("v07-release-input-", workflow)
        self.assertNotIn("v06-release-input-", workflow)
        self.assertNotIn("v05-release-input-", workflow)
        self.assertNotIn("v04-release-input-", workflow)


class V08PromotionContract(unittest.TestCase):
    """v0.8.0 inventory, publisher-gate and workflow-routing controls."""

    def test_v08_constants_and_inventory_version_controls(self):
        self.assertEqual(promote.V08_RELEASE_VERSION, "0.8.0")
        self.assertEqual(promote.V08_INVENTORY_SCHEMA, "genewhip.release-inventory.v8")
        self.assertEqual(len(promote.V08_ARCHIVES), 3)
        self.assertTrue(all("0.8.0" in name for name in promote.V08_ARCHIVES.values()))
        payload = "a" * 40
        with tempfile.TemporaryDirectory(prefix="gw-v08-promotion-") as temporary:
            directory = pathlib.Path(temporary)
            v7_inventory = {"schema": "genewhip.release-inventory.v7", "version": "0.7.0",
                            "source_revision": payload, "assets": {}}
            self.assertEqual(promote.validate_v08_inventory(directory, v7_inventory, payload),
                             ["inventory-version-invalid"])
            wrong_version = {"schema": "genewhip.release-inventory.v8", "version": "0.7.0",
                             "source_revision": payload, "assets": {}}
            self.assertEqual(promote.validate_v08_inventory(directory, wrong_version, payload),
                             ["inventory-source-mismatch"])
        self.assertEqual(promote.validate_recovery_version("0.8.0", 0), [])
        self.assertEqual(promote.validate_recovery_version("0.8.0", 1),
                         ["release-draft-recovery-version-forbidden"])

    def test_v08_publisher_requires_package_release_source_and_attestation(self):
        base = [{"name": name, "status": "completed", "conclusion": "success"}
                for name in ("required-ci", "v08-package", "release-source", "libretro",
                             "attestation")]

        class FakeGitHub:
            repository = "szTheory/genewhip"

            def __init__(self, jobs):
                self.jobs = jobs

            def get(self, path):
                return {"jobs": self.jobs}

        promote.GitHub.verify_required_check(FakeGitHub(base), "123", 2, "0.8.0")
        for missing in ("v08-package", "release-source", "libretro", "attestation",
                        "required-ci"):
            jobs = [row for row in base if row["name"] != missing]
            with self.subTest(missing=missing), self.assertRaises(promote.PromotionError):
                promote.GitHub.verify_required_check(FakeGitHub(jobs), "123", 2, "0.8.0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
