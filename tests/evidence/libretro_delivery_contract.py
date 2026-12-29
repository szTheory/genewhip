#!/usr/bin/env python3
"""Contracts for exact-source downloaded Linux Libretro qualification."""
import contextlib
import dataclasses
import importlib.util
import io
import json
import pathlib
import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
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


ADOPTER = ROOT / "scripts" / "release" / "adopt.py"
REGION_FIXTURES = ("fixtures/triage-controls/region-pal.bin",
                   "tests/devices/roms/region-E.bin",
                   "tests/devices/roms/region-U.bin")


def load_module(name, path):
    module_spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return module


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tar_tree(archive, files, executable=()):
    """Write a gzip tar of ``{member name: bytes}``."""
    with tarfile.open(archive, "w:gz") as bundle:
        for name, data in sorted(files.items()):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o755 if name in executable else 0o644
            bundle.addfile(member, io.BytesIO(data))


def adoption_release(root, version, source_sha, runner, consumer_version=None):
    """A synthetic verified download: eleven digests, three archives, one record."""
    download = root / f"download-{version}"
    download.mkdir()
    desktop = f"genewhip-{version}-playable-preview-macos-arm64.tar.gz"
    linux = f"genewhip-{version}-linux-x86_64-libretro.tar.gz"
    sdk = f"genewhip-{version}-sdk-diagnostic-darwin-arm64.tar.gz"
    fixtures = "share/genewhip/fixtures/"
    files = {"bin/gw_headless": runner, "bin/genewhip-desktop": runner,
             fixtures + "battery-save-v1/save.bin": b"save-fixture",
             fixtures + "sega-mapper-v1/mapper.bin": b"mapper-fixture",
             fixtures + "state-stress/state-stress.bin": b"state-stress-fixture"}
    files["share/genewhip/manifest.json"] = json.dumps({"fixtures": [
        {"id": identity, "sha256": digest(files[fixtures + member])}
        for identity, member in (
            ("genewhip-battery-save-v1", "battery-save-v1/save.bin"),
            ("genewhip-sega-mapper-v1", "sega-mapper-v1/mapper.bin"),
            ("genewhip-state-stress-v1", "state-stress/state-stress.bin"))]}).encode()
    files["checksums.json"] = json.dumps(
        {name: digest(files[name]) for name in ("bin/gw_headless",
                                                "bin/genewhip-desktop")}).encode()
    prefix = desktop[:-len(".tar.gz")]
    tar_tree(download / desktop, {f"{prefix}/{name}": data for name, data in files.items()},
             executable={f"{prefix}/bin/gw_headless", f"{prefix}/bin/genewhip-desktop"})
    module = b"downloaded-module"
    tar_tree(download / linux, {"genewhip_libretro.so": module})
    consumer = (f"find_package(Genewhip {consumer_version or version} "
                "EXACT CONFIG REQUIRED)\n").encode()
    sdk_prefix = sdk[:-len(".tar.gz")]
    tar_tree(download / sdk, {
        f"{sdk_prefix}/share/genewhip/consumer/CMakeLists.txt": consumer,
        f"{sdk_prefix}/share/genewhip/diagnostic.bin": b"diagnostic"})
    qualification = linux + ".qualification.json"
    (download / qualification).write_text(json.dumps({
        "schema": "genewhip-libretro-qualification-v1", "outcome": "pass",
        "version": version, "source_revision": source_sha,
        "archive_sha256": digest((download / linux).read_bytes()),
        "members": [{"name": "genewhip_libretro.so", "sha256": digest(module)}]}))
    names = [desktop, linux, sdk]
    names += [name + suffix for name in (desktop, linux, sdk)
              for suffix in (".sha256", ".qualification.json")]
    names += ["inventory.json", "SHA256SUMS"]
    digests = {name: digest((download / name).read_bytes())
               if (download / name).is_file() else digest(name.encode()) for name in names}
    record = root / f"delivery-{version}.json"
    record.write_text(json.dumps({
        "schema": "genewhip-v12-delivery-v1" if version == "0.12.0" else
                  "genewhip-v09-delivery-v1",
        "outcome": "qualified", "downloaded_bytes": "verified", "version": version,
        "release_tag": "v" + version, "source_sha": source_sha,
        "repository": "szTheory/genewhip", "asset_digests": digests}))
    return record, download


def source_checkout(root, members):
    """A committed source tree holding authored fixture stand-ins."""
    tree = root / "source"
    tree.mkdir()
    for member in members:
        path = tree / member
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(member.encode())
    git = ["git", "-C", str(tree), "-c", "core.hooksPath=/dev/null",
           "-c", "commit.gpgsign=false", "-c", "user.name=contract",
           "-c", "user.email=contract@invalid"]
    for arguments in (["init", "-q"], ["add", "-A"],
                      ["commit", "-q", "--allow-empty", "-m", "fixtures"]):
        subprocess.run(git + arguments, check=True, capture_output=True, timeout=60)
    sha = subprocess.run(git + ["rev-parse", "HEAD"], check=True, capture_output=True,
                         text=True, timeout=60).stdout.strip()
    return tree, sha


def fake_libretro_host(root, failing=()):
    """A host that logs its arguments and passes every mode outside ``failing``."""
    log = root / "host-calls.jsonl"
    host = root / "libretro_host"
    host.write_text(
        "#!/usr/bin/env python3\n"
        "import json, pathlib, sys\n"
        f"with open({str(log)!r}, 'a') as handle:\n"
        "    handle.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "rom = pathlib.Path(sys.argv[3]).name\n"
        f"if (sys.argv[1], rom) in {set(failing)!r}:\n"
        "    print('FAIL: refused'); sys.exit(1)\n"
        "print('PASS: ' + sys.argv[1])\n")
    host.chmod(0o755)
    return host, log


class AdopterContract(unittest.TestCase):
    """One adopter serves 0.9.1 and 0.12.0 and fails closed elsewhere."""

    def adopter(self):
        self.assertTrue(ADOPTER.is_file(), "scripts/release/adopt.py does not exist")
        return importlib.import_module("scripts.release.adopt")

    def temporary(self):
        temporary = tempfile.TemporaryDirectory(prefix="gw-adopter-")
        self.addCleanup(temporary.cleanup)
        return pathlib.Path(temporary.name).resolve()

    def run_cli(self, adopt, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", ["adopt.py", *map(str, argv)]), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = adopt.main()
            except SystemExit as error:
                code = error.code
        return code, stdout.getvalue() + stderr.getvalue()

    def linux_lane(self, adopt, root, version, tree, sha, failing=()):
        record, download = adoption_release(root, version, sha, b"#!/bin/sh\nexit 0\n")
        host, log = fake_libretro_host(root, failing)
        out = root / f"linux-{version}.json"
        with mock.patch.object(adopt, "SCRATCH_PARENT", root / "scratch"), \
                mock.patch.object(adopt.platform, "system", return_value="Linux"), \
                mock.patch.object(adopt.platform, "machine", return_value="x86_64"), \
                mock.patch.object(adopt, "build_libretro_host", return_value=host) as build:
            code, text = self.run_cli(
                adopt, "--version", version, "--linux", "--release-evidence", record,
                "--download-dir", download, "--source-tree", tree, "--out", out)
        calls = [json.loads(line) for line in log.read_text().splitlines()] \
            if log.exists() else []
        written = json.loads(out.read_text()) if out.exists() else None
        return code, text, written, calls, build

    def macos_lane(self, adopt, root, sha, consumer_version=None):
        fixtures = load_module("gw_adopter_runner_fixtures",
                               ROOT / "tests/evidence/v09_adoption_contract.py")
        runner_path = root / "runner"
        fixtures.write_fake_runner(runner_path)
        record, download = adoption_release(root, "0.12.0", sha, runner_path.read_bytes(),
                                            consumer_version)
        out = root / "macos.json"
        real = adopt.run_command

        def run_command(command, env, timeout=180):
            if str(command[0]) in ("cmake", "ctest"):
                return subprocess.CompletedProcess(command, 0, b"", b"")
            return real(command, env, timeout)

        with mock.patch.object(adopt, "SCRATCH_PARENT", root / "scratch"), \
                mock.patch.object(adopt.platform, "system", return_value="Darwin"), \
                mock.patch.object(adopt.platform, "machine", return_value="arm64"), \
                mock.patch.object(adopt, "run_command", side_effect=run_command), \
                mock.patch.object(adopt, "expected_save_values",
                                  return_value=fixtures.expected_save_values()), \
                mock.patch.object(adopt, "expected_mapper_values",
                                  return_value=fixtures.expected_mapper_values()):
            code, text = self.run_cli(
                adopt, "--version", "0.12.0", "--macos", "--release-evidence", record,
                "--download-dir", download, "--out", out)
        return code, text, json.loads(out.read_text()) if out.exists() else None

    def test_adopter_resolves_the_frozen_v091_constants(self):
        adopt = self.adopter()
        frozen = dataclasses.asdict(importlib.import_module(
            "scripts.release.adopt_v091").V091_ADOPT)
        spec = adopt.adopt_spec("0.9.1")
        resolved = dataclasses.asdict(spec)
        self.assertEqual(resolved.pop("scratch_root"),
                         ROOT / "build" / "release-verify" / "v0.9.1")
        frozen.pop("scratch_root")
        self.assertEqual(resolved, frozen)
        self.assertEqual(adopt.default_download_dir(spec),
                         ROOT / "build" / "release-verify" / "v0.9.1" / "downloaded-release")

    def test_adopter_resolves_v12_archive_names_and_schemas(self):
        adopt = self.adopter()
        spec = adopt.adopt_spec("0.12.0")
        self.assertEqual(
            (spec.release_tag, spec.desktop_archive, spec.desktop_prefix, spec.linux_archive,
             spec.sdk_archive, spec.linux_qualification),
            ("v0.12.0", "genewhip-0.12.0-playable-preview-macos-arm64.tar.gz",
             "genewhip-0.12.0-playable-preview-macos-arm64",
             "genewhip-0.12.0-linux-x86_64-libretro.tar.gz",
             "genewhip-0.12.0-sdk-diagnostic-darwin-arm64.tar.gz",
             "genewhip-0.12.0-linux-x86_64-libretro.tar.gz.qualification.json"))
        self.assertEqual(
            (spec.delivery_schema, spec.macos_schema, spec.linux_schema, spec.combined_schema,
             spec.expected_asset_count, spec.require_state_lane),
            ("genewhip-v12-delivery-v1", "genewhip-v12-adoption-macos-v1",
             "genewhip-v12-adoption-linux-v1", "genewhip-v12-adoption-v1", 11, True))
        self.assertEqual(spec.scratch_root, ROOT / "build" / "release-verify" / "v0.12.0")

    def test_adopter_refuses_unsupported_versions(self):
        adopt = self.adopter()
        for version in ("0.8.0", "0.9.0", "9.9.9"):
            with self.subTest(version=version):
                with self.assertRaisesRegex(adopt.AdoptionError,
                                            "^release-version-not-supported"):
                    adopt.adopt_spec(version)
                code, text = self.run_cli(adopt, "--version", version, "--validate",
                                          "--evidence", "unused.json")
                self.assertEqual(code, 2, text)
        code, text = self.run_cli(adopt, "--validate", "--evidence", "unused.json")
        self.assertEqual(code, 2, text)
        self.assertIn("--version", text)

    def test_adopter_requires_a_release_record_from_the_caller(self):
        adopt = self.adopter()
        root = self.temporary()
        for mode in ("--macos", "--linux", "--linux-blocked"):
            with self.subTest(mode=mode):
                code, text = self.run_cli(adopt, "--version", "0.12.0", mode,
                                          "--out", root / "out.json")
                self.assertEqual(code, 2, text)
                self.assertIn("--release-evidence", text)
        self.assertFalse((root / "out.json").exists())

    def test_v12_linux_lane_runs_the_region_modes_on_committed_fixtures(self):
        adopt = self.adopter()
        root = self.temporary()
        tree, sha = source_checkout(root, REGION_FIXTURES)
        code, text, record, calls, build = self.linux_lane(adopt, root, "0.12.0", tree, sha)
        self.assertEqual(code, 0, text)
        self.assertEqual(build.call_args.args[0], tree)
        self.assertEqual([call[0] for call in calls],
                         ["smoke", "save-memory", "mapper", "state", "region-notice", "state"])
        self.assertEqual(len({call[1] for call in calls}), 1, "one downloaded module")
        self.assertEqual(calls[4][2:], [str(tree / member) for member in REGION_FIXTURES])
        self.assertEqual(calls[5][2:], [str(tree / REGION_FIXTURES[1])])
        self.assertEqual(record["outcome"], "pass")
        origins = {name: lane["fixture_origin"] for name, lane in record["lanes"].items()}
        downloaded = dict.fromkeys(("smoke", "save_memory", "mapper", "state"),
                                   "downloaded-desktop-archive")
        self.assertEqual(origins, {**downloaded, "region_notice": "committed-authored",
                                   "region_state": "committed-authored"})
        self.assertEqual(
            (record["region"]["fixture_origin"], record["region"]["notice"],
             record["region"]["restore"]), ("committed-authored", "pass", "pass"))
        self.assertEqual(record["region"]["fixtures"],
                         {member: digest(member.encode()) for member in REGION_FIXTURES})

    def test_v12_linux_region_failure_fails_the_record(self):
        adopt = self.adopter()
        for label, failing, key in (
                ("notice", ("region-notice", "region-pal.bin"), "notice"),
                ("restore", ("state", "region-E.bin"), "restore")):
            with self.subTest(lane=label):
                root = self.temporary()
                tree, sha = source_checkout(root, REGION_FIXTURES)
                code, text, record, _, _ = self.linux_lane(
                    adopt, root, "0.12.0", tree, sha, failing=(failing,))
                self.assertEqual(code, 1, text)
                self.assertEqual((record["outcome"], record["region"][key]), ("fail", "fail"))
                self.assertEqual(record["state"]["save_load"], "pass",
                                 "the downloaded state lane is reported on its own")

    def test_v12_linux_lane_blocks_a_source_tree_without_a_region_fixture(self):
        adopt = self.adopter()
        for member in REGION_FIXTURES:
            for change, blocker in (("remove", "source-tree-fixture-missing:"),
                                    ("edit", "source-tree-fixture-not-committed:")):
                with self.subTest(member=member, change=change):
                    root = self.temporary()
                    tree, sha = source_checkout(root, REGION_FIXTURES)
                    if change == "remove":
                        (tree / member).unlink()
                    else:
                        (tree / member).write_bytes(b"local edit")
                    code, text, record, calls, build = self.linux_lane(
                        adopt, root, "0.12.0", tree, sha)
                    self.assertEqual(code, 1, text)
                    self.assertIn("BLOCKED: " + blocker + member, text)
                    self.assertIsNone(record)
                    self.assertEqual(calls, [])
                    build.assert_not_called()

    def test_v091_linux_lane_keeps_the_four_downloaded_lanes(self):
        adopt = self.adopter()
        root = self.temporary()
        tree, sha = source_checkout(root, ())
        code, text, record, calls, _ = self.linux_lane(adopt, root, "0.9.1", tree, sha)
        self.assertEqual(code, 0, text)
        self.assertEqual([call[0] for call in calls],
                         ["smoke", "save-memory", "mapper", "state"])
        self.assertEqual(set(record["lanes"]), {"smoke", "save_memory", "mapper", "state"})
        self.assertNotIn("region", record)
        self.assertEqual(record["schema"], "genewhip-v091-adoption-linux-v1")

    def test_v12_combined_record_keeps_state_unknown_and_region_origin(self):
        adopt = self.adopter()
        root = self.temporary()
        tree, sha = source_checkout(root, REGION_FIXTURES)
        code, text, macos = self.macos_lane(adopt, root, sha)
        self.assertEqual(code, 0, text)
        self.assertEqual(macos["schema"], "genewhip-v12-adoption-macos-v1")
        self.assertEqual(macos["state"]["outcome"], "unknown")
        self.assertIn("libretro_host", macos["state"]["reason"])
        self.assertNotIn("region", macos)
        self.assertEqual(macos["sdk"]["consumer_request"],
                         "find_package(Genewhip 0.12.0 EXACT CONFIG REQUIRED)")
        linux_root = root / "linux"
        linux_root.mkdir()
        code, text, linux, _, _ = self.linux_lane(adopt, linux_root, "0.12.0", tree, sha)
        self.assertEqual(code, 0, text)
        # Both hosts adopt one asset set; the two synthetic sets differ only in bytes.
        linux["asset_digests"] = macos["asset_digests"]
        (root / "linux.json").write_text(json.dumps(linux))
        code, text = self.run_cli(
            adopt, "--version", "0.12.0", "--combine", "--macos-record", root / "macos.json",
            "--linux-record", root / "linux.json", "--out", root / "combined.json")
        self.assertEqual(code, 0, text)
        combined = json.loads((root / "combined.json").read_text())
        self.assertEqual(combined["lanes"]["linux"]["region"], linux["region"])
        self.assertNotIn("region", combined["lanes"]["macos"])
        self.assertEqual(combined["lanes"]["macos"]["state"]["outcome"], "unknown")
        code, text = self.run_cli(adopt, "--version", "0.12.0", "--validate",
                                  "--evidence", root / "combined.json")
        self.assertEqual(code, 0, text)
        for label, region in (("absent", None),
                              ("failed", dict(linux["region"], restore="fail")),
                              ("relabelled", dict(linux["region"],
                                                  fixture_origin="downloaded-desktop-archive"))):
            with self.subTest(region=label):
                broken = json.loads(json.dumps(combined))
                if region is None:
                    del broken["lanes"]["linux"]["region"]
                else:
                    broken["lanes"]["linux"]["region"] = region
                self.assertEqual(adopt.validate_combined(broken, adopt.adopt_spec("0.12.0")),
                                 ["combined-linux-region-not-passed"])

    def test_v12_macos_lane_refuses_a_consumer_for_another_version(self):
        adopt = self.adopter()
        root = self.temporary()
        code, text, record = self.macos_lane(adopt, root, "a" * 40, consumer_version="0.9.1")
        self.assertEqual(code, 1, text)
        self.assertIn("BLOCKED: downloaded SDK consumer does not request version 0.12.0", text)
        self.assertIsNone(record)

    def test_v12_linux_blocked_record_keeps_every_lane_unknown(self):
        adopt = self.adopter()
        root = self.temporary()
        record, download = adoption_release(root, "0.12.0", "a" * 40, b"#!/bin/sh\n")
        out = root / "blocked.json"
        code, text = self.run_cli(
            adopt, "--version", "0.12.0", "--linux-blocked", "--release-evidence", record,
            "--download-dir", download, "--blocker", "no hosted runner", "--out", out)
        self.assertEqual(code, 1, text)
        written = json.loads(out.read_text())
        self.assertEqual(set(written["lanes"]), {"smoke", "save_memory", "mapper", "state",
                                                 "region_notice", "region_state"})
        self.assertEqual({lane["outcome"] for lane in written["lanes"].values()}, {"unknown"})
        self.assertEqual((written["region"]["notice"], written["region"]["restore"]),
                         ("unknown", "unknown"))


class AdoptionWorkflowContract(unittest.TestCase):
    """The hosted lane adopts v0.12.0 with the new adopter and one scratch root."""

    def setUp(self):
        self.text = (ROOT / ".github/workflows/libretro-adoption.yml").read_text()
        steps = re.split(r"(?m)^      - ", self.text.split("\n    steps:\n", 1)[1])
        self.steps = [step for step in steps if "inputs.release_tag == 'v0.12.0'" in step]

    def test_v12_is_offered_and_its_steps_call_the_new_adopter(self):
        options = re.search(r"(?m)^        options: \[(.*)\]$", self.text)
        self.assertIn("v0.12.0", options.group(1).split(", "))
        self.assertEqual(len(self.steps), 7,
                         "verify, checkout, build, staging, adopt, image twins and receipt")
        joined = "".join(self.steps)
        for command in ("qualify_delivery.py --verify --download-only",
                        "scripts/release/adopt.py --version 0.12.0 --linux",
                        "tests/evidence/image_adoption.py --downloaded --release-tag v0.12.0",
                        "--target gw_headless libretro_host",
                        "ref: ${{ inputs.source_sha }}"):
            self.assertEqual(joined.count(command), 1, command)
        self.assertEqual(self.text.count("scripts/release/adopt.py "), 1)
        self.assertEqual(self.text.count("scripts/release/adopt_v091.py --linux"), 1)

    def test_v12_steps_keep_every_path_under_the_release_verify_root(self):
        paths = re.findall(r"(?<![\w./-])(?:build|evidence|fixtures)/[^\s'\"\\)]+",
                           "".join(self.steps))
        self.assertGreaterEqual(len(paths), 20)
        self.assertEqual(
            [path for path in paths if not path.startswith("build/release-verify/v0.12.0/")],
            [])

    def test_v12_dispatch_values_reach_scripts_only_through_env(self):
        for step in self.steps:
            run = step.split("run: |", 1)[1] if "run: |" in step else ""
            self.assertNotIn("${{", run)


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
