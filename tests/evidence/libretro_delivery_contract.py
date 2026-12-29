#!/usr/bin/env python3
"""Contracts for exact-source downloaded Linux Libretro qualification."""
import contextlib
import importlib.util
import io
import json
import pathlib
import hashlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release import qualify_delivery

SOURCE = "a" * 40

V12_JOBS = ("required-ci", "v09-package", "release-source", "libretro", "attestation",
            "safety", "safety-linux")
V12_USAGE = "v0.12 --download-only requires repository, source SHA, run ID and attempt"
V12_IDENTITY = {"--repository": "example/genewhip", "--source-sha": SOURCE,
                "--run-id": "7", "--run-attempt": "2"}


def v12_download_argv(identity, download_dir, evidence_out):
    return ["qualify_delivery.py", "--verify", "--download-only", "--version", "0.12.0",
            *(part for pair in identity.items() for part in pair),
            "--download-dir", str(download_dir), "--evidence-out", str(evidence_out)]


def v12_source_run(job_names=V12_JOBS):
    return {"event": "push", "headSha": SOURCE, "status": "completed", "conclusion": "success",
            "databaseId": 7, "attempt": 2,
            "jobs": [{"name": name, "status": "completed", "conclusion": "success"}
                     for name in job_names]}


def v12_source_identity():
    return {"path": ".github/workflows/ci.yml", "head_sha": SOURCE, "event": "push",
            "status": "completed", "conclusion": "success", "head_branch": "main",
            "id": 7, "run_attempt": 2}


def publish_v12_assets(directory):
    """Build the eleven-file v0.12.0 set from the inventory contracts' fixtures."""
    path = ROOT / "tests/evidence/v06_inventory_contract.py"
    module_spec = importlib.util.spec_from_file_location("gw_delivery_fixtures", path)
    fixtures = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(fixtures)
    inputs, outputs = fixtures.fresh(directory)
    fixtures.populate(inputs, qualify_delivery.promote.V12_SPEC)
    qualify_delivery.promote.prepare_assets(inputs, outputs, fixtures.SOURCE, "0.12.0")
    return outputs


def fake_v12_github(published):
    """Answer the read-only calls of a download verification for one published set."""
    repository, tag = "example/genewhip", "v0.12.0"
    base = f"https://github.com/{repository}/releases"
    release = {"tag_name": tag, "draft": False, "prerelease": True,
               "html_url": f"{base}/tag/{tag}",
               "assets": [{"name": path.name, "state": "uploaded", "size": path.stat().st_size,
                           "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
                           "browser_download_url": f"{base}/download/{tag}/{path.name}"}
                          for path in sorted(published.iterdir())]}
    title = qualify_delivery.publisher_display_title(SOURCE, "7", 2, "corr-v12-0001")
    publisher = {"display_title": title, "status": "completed", "conclusion": "success",
                 "head_branch": "main", "path": ".github/workflows/release.yml", "id": 77,
                 "run_attempt": 1, "head_sha": SOURCE}

    def gh_json(args, timeout=60):
        if args[:3] == ["run", "view", "7"]:
            return v12_source_run()
        if args[:3] == ["run", "view", "77"]:
            return {"event": "workflow_dispatch", "headSha": SOURCE, "status": "completed",
                    "conclusion": "success", "databaseId": 77, "attempt": 1,
                    "displayTitle": title,
                    "jobs": [{"name": "promote", "conclusion": "success"}]}
        endpoint = args[1]
        if endpoint.endswith("/actions/runs/7/attempts/2"):
            return v12_source_identity()
        if endpoint.endswith("/actions/runs/77/attempts/1"):
            return {"path": ".github/workflows/release.yml", "head_sha": SOURCE,
                    "event": "workflow_dispatch", "status": "completed", "conclusion": "success",
                    "head_branch": "main", "id": 77, "run_attempt": 1}
        if endpoint.endswith("/releases/tags/" + tag):
            return release
        if "/actions/workflows/release.yml/runs" in endpoint:
            return {"workflow_runs": [publisher]}
        if endpoint.endswith("/git/ref/tags/" + tag):
            return {"object": {"type": "commit", "sha": SOURCE}}
        raise AssertionError("unexpected gh request: " + " ".join(args))

    def gh(args, timeout=60):
        destination = pathlib.Path(args[args.index("--dir") + 1])
        for path in published.iterdir():
            shutil.copy(path, destination / path.name)
        return ""

    return gh_json, gh


class V12DownloadContract(unittest.TestCase):
    """A v0.12.0 download validates under build/release-verify and nowhere new."""

    def scratch(self):
        """A temporary directory under the permanent root, leaving no empty root behind."""
        root = ROOT / "build" / "release-verify"
        created = not root.exists()
        root.mkdir(parents=True, exist_ok=True)
        if created:
            self.addCleanup(lambda: any(root.iterdir()) or root.rmdir())
        temporary = tempfile.TemporaryDirectory(prefix="gw-v12-delivery-", dir=root)
        self.addCleanup(temporary.cleanup)
        return pathlib.Path(temporary.name)

    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            try:
                code = qualify_delivery.main()
            except SystemExit as error:
                code = error.code
        return code, stderr.getvalue()

    def test_release_verify_scratch_root_is_allow_listed_and_siblings_are_not(self):
        for value in ("build/release-verify",
                      "build/release-verify/v0.12.0/downloaded-release"):
            with self.subTest(allowed=value):
                try:
                    allowed = qualify_delivery._safe_path(pathlib.Path(value))
                except qualify_delivery.DeliveryError as error:
                    self.fail(f"{value} was refused: {error}")
                self.assertEqual(allowed, (ROOT / value).resolve())
        for value in ("build/phase99/x", "build/release-verify-other/x",
                      "build/release-verify/../phase99/x", "build/x"):
            with self.subTest(refused=value):
                with self.assertRaisesRegex(qualify_delivery.DeliveryError,
                                            "^output-path-outside-build$"):
                    qualify_delivery._safe_path(pathlib.Path(value))

    def test_v12_download_only_requires_repository_source_run_and_attempt(self):
        root = self.scratch()
        for omitted in V12_IDENTITY:
            identity = {key: value for key, value in V12_IDENTITY.items() if key != omitted}
            with self.subTest(omitted=omitted), \
                    mock.patch.object(qualify_delivery, "_gh_json") as gh_json:
                code, stderr = self.run_cli(v12_download_argv(
                    identity, root / "download", root / "delivery.json"))
                self.assertEqual(code, 2, stderr)
                self.assertIn(V12_USAGE, stderr)
                gh_json.assert_not_called()

    def test_v12_download_context_requires_every_registry_job(self):
        resolve = getattr(qualify_delivery, "resolve_v12_download_context", None)
        self.assertIsNotNone(resolve, "the validator has no v0.12.0 download context")
        root = self.scratch()
        args = type("Args", (), {"version": "0.12.0", "release_tag": "v0.12.0",
                                 "repository": "example/genewhip", "source_sha": SOURCE,
                                 "run_id": "7", "run_attempt": 2,
                                 "evidence_out": root / "delivery.json",
                                 "download_dir": root / "download"})()
        with mock.patch.object(qualify_delivery, "_gh_json",
                               side_effect=[v12_source_run(), v12_source_identity()]):
            self.assertEqual(resolve(args)["run"], v12_source_run())
        for missing in V12_JOBS:
            remaining = [name for name in V12_JOBS if name != missing]
            with self.subTest(missing=missing), \
                    mock.patch.object(qualify_delivery, "_gh_json",
                                      return_value=v12_source_run(remaining)), \
                    self.assertRaisesRegex(qualify_delivery.DeliveryError,
                                           "^v12-source-required-job-invalid$"):
                resolve(args)

    def test_v12_delivery_under_release_verify_is_qualified(self):
        root = self.scratch()
        published = publish_v12_assets(root / "published")
        gh_json, gh = fake_v12_github(published)
        evidence_out = root / "delivery.json"
        with mock.patch.object(qualify_delivery, "_gh_json", side_effect=gh_json), \
                mock.patch.object(qualify_delivery, "_gh", side_effect=gh), \
                mock.patch.object(qualify_delivery.promote, "verify_attestation",
                                  return_value={}) as attest:
            code, stderr = self.run_cli(v12_download_argv(
                V12_IDENTITY, root / "download", evidence_out))
        self.assertEqual(code, 0, stderr)
        evidence = json.loads(evidence_out.read_text())
        self.assertEqual(
            (evidence["schema"], evidence["version"], evidence["outcome"],
             evidence["downloaded_bytes"]),
            ("genewhip-v12-delivery-v1", "0.12.0", "qualified", "verified"))
        self.assertEqual(len(evidence["asset_digests"]), 11)
        self.assertEqual(attest.call_count, 4)
        self.assertEqual(qualify_delivery.validate_delivery_record(
            evidence, qualify_delivery.promote.V12_SPEC), [])

    def test_v12_download_outside_the_scratch_roots_is_refused_and_recorded(self):
        root = self.scratch()
        outside = ROOT / "build" / "phase99" / "downloaded-release"
        evidence_out = root / "delivery.json"
        with mock.patch.object(qualify_delivery, "_gh_json",
                               side_effect=[v12_source_run(), v12_source_identity()]), \
                mock.patch.object(qualify_delivery, "_gh") as download:
            code, stderr = self.run_cli(v12_download_argv(V12_IDENTITY, outside, evidence_out))
        self.assertEqual(code, 1, stderr)
        self.assertIn("BLOCKED: output-path-outside-build", stderr)
        download.assert_not_called()
        self.assertFalse(outside.exists())
        self.assertTrue(evidence_out.exists(), "no failure record was written")
        record = json.loads(evidence_out.read_text())
        self.assertEqual((record["schema"], record["outcome"], record["blocker"]),
                         ("genewhip-v12-delivery-v1", "failed", "output-path-outside-build"))


def qualified_delivery_record():
    version = "0.3.0"
    tag = "v" + version
    repository = "szTheory/genewhip"
    archive = f"genewhip-{version}-linux-x86_64-libretro.tar.gz"
    names = {archive, archive + ".sha256", archive + ".qualification.json",
             "inventory.json", "SHA256SUMS"}
    hashes = {name: chr(ord("a") + index) * 64 for index, name in enumerate(sorted(names))}
    assets = [{"name": name, "sha256": hashes[name],
               "url": f"https://github.com/{repository}/releases/download/{tag}/{name}"}
              for name in sorted(names)]
    return {"schema": "genewhip-v03-libretro-delivery-v1", "outcome": "qualified",
            "repository": repository, "version": version, "release_tag": tag,
            "source_sha": SOURCE,
            "qualification": {"run_id": "12345", "run_attempt": 2,
                              "workflow": ".github/workflows/ci.yml"},
            "publisher": {"run_id": "77", "run_attempt": 1,
                          "workflow": ".github/workflows/release.yml",
                          "correlation_id": "corr-id-1234"},
            "asset_digests": hashes,
            "release": {"tag": tag, "version": version, "source_sha": SOURCE,
                        "release_url": f"https://github.com/{repository}/releases/tag/{tag}",
                        "assets": assets},
            "downloaded_bytes": "verified", "linux_adoption": "pass",
            "adoption": {"outcome": "pass", "host": "linux-x86_64-libretro_host",
                         "fixture": "generated-public-diagnostic", "source_sha": SOURCE,
                         "downloaded_archive_sha256": hashes[archive],
                         "downloaded_module_sha256": "f" * 64, "module_sha256": "f" * 64,
                         "adoption_workflow":
                             "szTheory/genewhip/.github/workflows/libretro-adoption.yml@refs/heads/main",
                         "adoption_run_id": "88", "adoption_run_attempt": "1",
                         "qualification_run_id": "12345", "qualification_run_attempt": 2}}


class LibretroDeliveryContract(unittest.TestCase):
    def test_v03_download_cli_accepts_exact_qualification_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            args = [
                "qualify_delivery.py", "--verify", "--download-only",
                "--version", "0.3.0", "--repository", "example/genewhip",
                "--release-tag", "v0.3.0", "--source-sha", SOURCE,
                "--run-id", "12345", "--run-attempt", "2",
                "--download-dir", str(root / "download"),
                "--evidence-out", str(root / "delivery.json"),
            ]
            with mock.patch.object(sys, "argv", args), \
                    mock.patch.object(qualify_delivery, "resolve_v03_download_context",
                                      create=True, return_value={}) as resolve, \
                    mock.patch.object(qualify_delivery, "resolve_v02_download_context",
                                      return_value={}), \
                    mock.patch.object(qualify_delivery, "verify_release",
                                      return_value={"outcome": "pass"}), \
                    mock.patch("builtins.print"):
                try:
                    result = qualify_delivery.main()
                except SystemExit as error:
                    result = error.code
            self.assertEqual(result, 0)
            resolve.assert_called_once()
            parsed = resolve.call_args.args[0]
            self.assertEqual(parsed.repository, "example/genewhip")
            self.assertEqual(parsed.source_sha, SOURCE)
            self.assertEqual(parsed.run_id, "12345")
            self.assertEqual(parsed.run_attempt, 2)

    def test_v03_source_run_requires_exact_push_source_and_single_successful_jobs(self):
        args = type("Args", (), {"version": "0.3.0", "release_tag": "v0.3.0",
                                  "repository": "example/genewhip", "source_sha": SOURCE,
                                  "run_id": "12345", "run_attempt": 2,
                                  "evidence_out": pathlib.Path("build/phase9/evidence.json"),
                                  "download_dir": pathlib.Path("build/phase9/download")})()
        good_run = {"event": "push", "headSha": SOURCE, "status": "completed",
                    "conclusion": "success", "databaseId": 12345, "attempt": 2,
                    "jobs": [{"name": name, "status": "completed", "conclusion": "success"}
                             for name in ("required-ci", "libretro", "attestation")]}
        good_identity = {"path": ".github/workflows/ci.yml", "head_sha": SOURCE, "event": "push",
                         "status": "completed", "conclusion": "success", "head_branch": "main",
                         "id": 12345, "run_attempt": 2}
        with mock.patch.object(qualify_delivery, "_gh_json", side_effect=[good_run, good_identity]):
            self.assertEqual(qualify_delivery.resolve_v03_download_context(args)["run"], good_run)
        bad = dict(good_run, event="pull_request")
        with mock.patch.object(qualify_delivery, "_gh_json", return_value=bad):
            with self.assertRaisesRegex(qualify_delivery.DeliveryError,
                                        "libretro-source-run-identity-invalid"):
                qualify_delivery.resolve_v03_download_context(args)

    def test_v03_download_selects_unique_success_after_failed_publisher_retry(self):
        def publisher(correlation, *, conclusion="success", status="completed", run_id=77):
            return {"display_title": qualify_delivery.publisher_display_title(
                        SOURCE, "12345", 2, correlation),
                    "status": status, "conclusion": conclusion, "id": run_id}

        failed = publisher("first-dispatch-123", conclusion="failure", run_id=76)
        successful = publisher("recovery-dispatch-456")
        selected, correlation = qualify_delivery.select_v03_publisher_run(
            {"workflow_runs": [failed, successful]}, SOURCE, "12345", 2)
        self.assertIs(selected, successful)
        self.assertEqual(correlation, "recovery-dispatch-456")

    def test_v03_download_rejects_active_or_ambiguous_publishers(self):
        def publisher(correlation, *, conclusion="success", status="completed", run_id=77):
            return {"display_title": qualify_delivery.publisher_display_title(
                        SOURCE, "12345", 2, correlation),
                    "status": status, "conclusion": conclusion, "id": run_id}

        with self.assertRaisesRegex(qualify_delivery.DeliveryError,
                                    "libretro-publisher-run-active"):
            qualify_delivery.select_v03_publisher_run(
                {"workflow_runs": [publisher("active-dispatch-123", status="in_progress")]},
                SOURCE, "12345", 2)
        with self.assertRaisesRegex(qualify_delivery.DeliveryError,
                                    "libretro-publisher-run-missing-or-ambiguous"):
            qualify_delivery.select_v03_publisher_run(
                {"workflow_runs": [publisher("success-one-123"), publisher("success-two-456", run_id=78)]},
                SOURCE, "12345", 2)
        with self.assertRaisesRegex(qualify_delivery.DeliveryError,
                                    "libretro-publisher-run-missing-or-ambiguous"):
            qualify_delivery.select_v03_publisher_run(
                {"workflow_runs": [publisher("failed-only-123", conclusion="failure")]},
                SOURCE, "12345", 2)

    def test_complete_v03_delivery_record_has_exact_release_and_workflow_identity(self):
        evidence = qualified_delivery_record()
        self.assertEqual(qualify_delivery.validate_v03_delivery_record(evidence), [])
        evidence["adoption"]["adoption_workflow"] = ".github/workflows/libretro-adoption.yml@refs/heads/main"
        self.assertEqual(qualify_delivery.validate_v03_delivery_record(evidence),
                         ["libretro-evidence-linux-adoption-invalid"])

    def test_v03_provenance_verifies_before_production_archive_parser(self):
        order = []
        pathlib.Path("build/phase9").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=pathlib.Path("build/phase9")) as temporary:
            root = pathlib.Path(temporary)
            source_dir, directory = root / "source", root / "download"
            source_dir.mkdir()
            directory.mkdir()
            archive = source_dir / "genewhip-0.3.0-linux-x86_64-libretro.tar.gz"
            archive.write_bytes(b"x")
            sidecar = source_dir / (archive.name + ".sha256")
            sidecar.write_bytes(b"x")
            receipt = source_dir / (archive.name + ".qualification.json")
            receipt.write_bytes(b"{}")
            (source_dir / "SHA256SUMS").write_bytes(b"x")
            inventory = {"version": "0.3.0", "run_id": "12345", "run_attempt": "2",
                         "assets": {p.name: {"size": p.stat().st_size,
                            "sha256": qualify_delivery.hashlib.sha256(p.read_bytes()).hexdigest()}
                            for p in (archive, sidecar, receipt)}}
            (source_dir / "inventory.json").write_text(qualify_delivery.json.dumps(inventory))
            def download(*_args):
                for path in source_dir.iterdir():
                    (directory / path.name).write_bytes(path.read_bytes())
            args = type("Args", (), {"v03_context": {}, "repository": "example/genewhip",
                "version": "0.3.0", "release_tag": "v0.3.0", "source_sha": SOURCE,
                "run_id": "12345", "run_attempt": 2, "download_dir": directory,
                "evidence_out": pathlib.Path("build/phase9/evidence.json"), "linux_adoption": False})()
            with mock.patch.object(qualify_delivery, "resolve_v03_download_context", return_value={}), \
                    mock.patch.object(qualify_delivery, "_safe_path", return_value=directory), \
                    mock.patch.object(qualify_delivery, "_gh_json", side_effect=[
                        {"tag_name": "v0.3.0", "draft": False, "prerelease": True,
                         "html_url": "https://github.com/example/genewhip/releases/tag/v0.3.0",
                         "assets": []},
                        {"workflow_runs": [{"display_title": f"Preview release for {SOURCE} (qualification 12345 attempt 2; dispatch corr-id-1234)",
                            "status": "completed", "conclusion": "success", "head_branch": "main",
                            "path": ".github/workflows/release.yml", "id": 77, "run_attempt": 1,
                            "head_sha": SOURCE}]},
                        {"path": ".github/workflows/release.yml", "head_sha": SOURCE,
                         "event": "workflow_dispatch", "status": "completed", "conclusion": "success",
                         "head_branch": "main", "id": 77, "run_attempt": 1},
                        {"event": "workflow_dispatch", "headSha": SOURCE, "status": "completed",
                         "conclusion": "success", "databaseId": 77, "attempt": 1,
                         "displayTitle": f"Preview release for {SOURCE} (qualification 12345 attempt 2; dispatch corr-id-1234)",
                         "jobs": [{"name": "promote", "conclusion": "success"}]},
                        {"object": {"sha": SOURCE}}]), \
                    mock.patch.object(qualify_delivery, "_gh", side_effect=download), \
                    mock.patch.object(qualify_delivery.promote, "verify_attestation",
                                      side_effect=lambda path, *a, **k: order.append(
                                          ("attestation", path.name)) or {}), \
                    mock.patch.object(qualify_delivery.promote, "validate_v03_libretro_inventory",
                                      side_effect=lambda *a: order.append("archive-parser") or []), \
                    mock.patch.object(qualify_delivery, "validate_release", return_value={"tag": "v0.3.0",
                        "version": "0.3.0", "source_sha": SOURCE, "release_url": "https://example.invalid",
                        "assets": []}), \
                    mock.patch.object(qualify_delivery, "_write_json"):
                qualify_delivery.verify_v03_download(args)
            self.assertEqual(order[-1], "archive-parser")
            self.assertEqual(order[:-1], [("attestation", archive.name),
                                          ("attestation", "inventory.json")])

    def test_evidence_cli_validates_consistency_without_reauthenticating_external_claims(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "evidence.json"
            path.write_text(qualify_delivery.json.dumps(qualified_delivery_record()))
            output = []
            with mock.patch.object(sys, "argv", ["qualify_delivery.py", "--validate-libretro-evidence", str(path)]), \
                    mock.patch("builtins.print", side_effect=lambda value: output.append(value)):
                self.assertEqual(qualify_delivery.main(), 0)
            result = qualify_delivery.json.loads(output[0])
            self.assertTrue(result["valid"])
            self.assertTrue(result["record_complete"])
            self.assertFalse(result["external_claims_reverified"])

    def test_evidence_cli_rejects_incomplete_success_claim(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "evidence.json"
            path.write_text('{"schema":"genewhip-v03-libretro-delivery-v1",'
                            '"outcome":"qualified","downloaded_bytes":"verified"}')
            with mock.patch.object(sys, "argv", ["qualify_delivery.py", "--validate-libretro-evidence", str(path)]), \
                    mock.patch("builtins.print"):
                self.assertEqual(qualify_delivery.main(), 1)

    def test_non_linux_host_cannot_receive_linux_adoption_credit(self):
        args = type("Args", (), {"source_sha": SOURCE})()
        with mock.patch.object(qualify_delivery.platform, "system", return_value="Darwin"), \
                mock.patch.object(qualify_delivery.subprocess, "run") as run:
            with self.assertRaisesRegex(qualify_delivery.DeliveryError,
                                        "linux-adoption-requires-linux-x86_64"):
                qualify_delivery.run_v03_linux_adoption(args, pathlib.Path("unused"), {})
            run.assert_not_called()

    def test_linux_adoption_records_full_repository_workflow_ref(self):
        import tarfile

        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            module_bytes = b"downloaded module fixture"
            archive_path = directory / "genewhip-0.3.0-linux-x86_64-libretro.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                member = tarfile.TarInfo("genewhip_libretro.so")
                member.size = len(module_bytes)
                import io
                archive.addfile(member, io.BytesIO(module_bytes))
            evidence = {"asset_digests": {
                archive_path.name: hashlib.sha256(archive_path.read_bytes()).hexdigest()}}
            args = type("Args", (), {"source_sha": SOURCE, "version": "0.3.0",
                                      "repository": "szTheory/genewhip", "run_id": "12345",
                                      "run_attempt": 2})()
            expected_ref = (
                "szTheory/genewhip/.github/workflows/libretro-adoption.yml@refs/heads/main")

            def process_run(command, **kwargs):
                if command[:3] == ["git", "rev-parse", "HEAD"]:
                    return qualify_delivery.subprocess.CompletedProcess(command, 0, stdout=SOURCE)
                return qualify_delivery.subprocess.CompletedProcess(command, 0, stdout="")

            with mock.patch.object(qualify_delivery.platform, "system", return_value="Linux"), \
                    mock.patch.object(qualify_delivery.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(qualify_delivery.subprocess, "run", side_effect=process_run), \
                    mock.patch.dict(qualify_delivery.os.environ, {
                        "GITHUB_RUN_ID": "88", "GITHUB_RUN_ATTEMPT": "1",
                        "GITHUB_WORKFLOW_REF": expected_ref,
                    }, clear=True):
                receipt = qualify_delivery.run_v03_linux_adoption(args, directory, evidence)
            self.assertEqual(receipt["adoption_workflow"], expected_ref)
            self.assertEqual(receipt["adoption_run_id"], "88")
            self.assertEqual(receipt["adoption_run_attempt"], "1")

    def test_phase48_scratch_root_is_allow_listed_and_siblings_are_not(self):
        allowed = qualify_delivery._safe_path(pathlib.Path("build/phase48/downloaded-release"))
        self.assertEqual(allowed, (ROOT / "build" / "phase48" / "downloaded-release").resolve())
        self.assertIn((ROOT / "build" / "phase48").resolve(), allowed.parents)
        with self.assertRaises(qualify_delivery.DeliveryError) as raised:
            qualify_delivery._safe_path(pathlib.Path("build/phase99/x"))
        self.assertEqual(str(raised.exception), "output-path-outside-build")


if __name__ == "__main__":
    unittest.main()
