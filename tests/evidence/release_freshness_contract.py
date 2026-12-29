#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the data-only release-source freshness mode.

``performance_gate.py --check-release-source --source-tree DIR`` is what the
publish job runs on Linux while it holds a write token. It compares the source
tree's committed baseline identity and ``review_by`` with that tree's measured
bytes. The tree is data: nothing in it is imported or run, and no host fact is
read, so every case here runs on every platform.

Each case builds a temporary git repository with ``git init`` and ``git add``
only, and computes the expected identity here rather than with the code under
test. The last group reads release.yml as text: the check must run before
publication and run nothing from the source tree.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "tools/evidence/performance_gate.py"
WORKFLOW = ROOT / ".github/workflows/release.yml"
BASELINE = "evidence/phase27-rtf-baseline.json"
REVIEW_BY = "2027-06-30"
TODAY = "2027-01-01"

STALE = "release source measurement identity differs from the baseline"
EXPIRED = "baseline review date has passed without renewal"
EMPTY = "release source has no measured input"
NOT_REGULAR = "release source measured path is not a regular file"

MEASURED = {
    "include/genewhip/genewhip.h": b"int gw_version(void);\n",
    "scripts/evidence/phase6_routes.py": b"ROUTES = ()\n",
    "src/core.c": b"int core;\n",
}
# Tracked, under or beside a measured path, and excluded from the identity.
UNMEASURED = {
    "README.md": b"readme\n",
    "src/CMakeLists.txt": b"add_library(core core.c)\n",
    "src/libretro/adapter.c": b"int adapter;\n",
}


def clean_environment(ceiling):
    """No inherited repository, hook or user git configuration."""
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("GIT_")}
    environment["GIT_CONFIG_GLOBAL"] = os.devnull
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    environment["GIT_CEILING_DIRECTORIES"] = str(ceiling)
    return environment


def identity(files):
    digest = hashlib.sha256()
    for relative in sorted(files):
        digest.update(relative.encode() + b"\0" + files[relative])
    return digest.hexdigest()


class ReleaseSourceFreshness(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="gw-release-fresh-")
        self.addCleanup(temporary.cleanup)
        self.scratch = Path(temporary.name).resolve()
        self.environment = clean_environment(self.scratch)

    def write(self, tree, relative, content):
        path = tree / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def make_tree(self, files=None, baseline=None, name="source"):
        """A git tree whose committed baseline matches its measured files."""
        files = dict(MEASURED) if files is None else files
        tree = self.scratch / name
        tree.mkdir()
        for relative, content in {**files, **UNMEASURED}.items():
            self.write(tree, relative, content)
        document = {"measurement_identity_sha256": identity(files),
                    "review_by": REVIEW_BY}
        document.update(baseline or {})
        self.write(tree, BASELINE, json.dumps(document).encode())
        self.git(tree, "init", "--quiet")
        self.git(tree, "add", "--force", ".")
        return tree

    def git(self, tree, *arguments):
        subprocess.run(["git", *arguments], cwd=tree, env=self.environment,
                       check=True, capture_output=True, timeout=60)

    def run_gate(self, tree, *arguments, today=TODAY, cwd=ROOT):
        command = [sys.executable, "-I", str(GATE), "--check-release-source",
                   "--source-tree", str(tree), *arguments]
        if today is not None:
            command.extend(["--today", today])
        return subprocess.run(command, cwd=cwd, env=self.environment, text=True,
                              capture_output=True, timeout=60)

    def assert_fresh(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("release source fresh", result.stdout)

    def assert_refused(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr.strip(),
                         "performance-gate: FAIL: " + message)

    def test_fresh_source_passes(self):
        tree = self.make_tree()
        self.assert_fresh(self.run_gate(tree))
        # The review date itself has not passed.
        self.assert_fresh(self.run_gate(tree, today=REVIEW_BY))

    def test_changed_measured_byte_is_stale(self):
        tree = self.make_tree()
        self.write(tree, "src/core.c", b"int cork;\n")
        self.assert_refused(self.run_gate(tree), STALE)

    def test_unmeasured_change_keeps_the_baseline_fresh(self):
        tree = self.make_tree()
        for relative in UNMEASURED:
            self.write(tree, relative, b"changed\n")
        self.assert_fresh(self.run_gate(tree))

    def test_passed_review_date_is_expired(self):
        tree = self.make_tree()
        self.assert_refused(self.run_gate(tree, today="2027-07-01"), EXPIRED)

    def test_omitted_today_reads_the_clock(self):
        passed = self.make_tree(baseline={"review_by": "2000-01-01"}, name="old")
        self.assert_refused(self.run_gate(passed, today=None), EXPIRED)
        future = self.make_tree(baseline={"review_by": "9999-12-31"}, name="new")
        self.assert_fresh(self.run_gate(future, today=None))

    def test_tree_without_measured_input_is_refused(self):
        # The recorded digest matches the empty set, so only the refusal of an
        # empty set can fail this.
        tree = self.make_tree(files={})
        self.assert_refused(self.run_gate(tree), EMPTY)

    def test_symlinked_measured_file_is_refused(self):
        # The link target holds the recorded bytes, so following it would pass.
        outside = self.scratch / "outside.c"
        outside.write_bytes(MEASURED["src/core.c"])
        tree = self.make_tree()
        (tree / "src/core.c").unlink()
        (tree / "src/core.c").symlink_to(outside)
        self.git(tree, "add", "src/core.c")
        self.assert_refused(self.run_gate(tree), NOT_REGULAR)

    def test_missing_measured_file_is_refused(self):
        tree = self.make_tree()
        (tree / "src/core.c").unlink()
        self.assert_refused(self.run_gate(tree), NOT_REGULAR)

    def test_malformed_baseline_is_refused(self):
        digest = "release source baseline measurement identity is not a SHA-256 digest"
        date = "release source baseline review date is not an ISO date"
        unreadable = "release source baseline is unreadable"
        cases = (
            (b"{", unreadable),
            (b"[]", unreadable),
            (json.dumps({"review_by": REVIEW_BY}).encode(), digest),
            (json.dumps({"measurement_identity_sha256": "deadbeef",
                         "review_by": REVIEW_BY}).encode(), digest),
            (json.dumps({"measurement_identity_sha256": identity(MEASURED)}).encode(),
             date),
            (json.dumps({"measurement_identity_sha256": identity(MEASURED),
                         "review_by": "::notice::soon"}).encode(), date),
        )
        tree = self.make_tree()
        for content, message in cases:
            with self.subTest(content=content):
                self.write(tree, BASELINE, content)
                self.assert_refused(self.run_gate(tree), message)

    def test_absent_or_symlinked_baseline_is_refused(self):
        message = "release source baseline is not a regular file"
        tree = self.make_tree()
        outside = self.scratch / "baseline.json"
        outside.write_bytes((tree / BASELINE).read_bytes())
        (tree / BASELINE).unlink()
        self.assert_refused(self.run_gate(tree), message)
        (tree / BASELINE).symlink_to(outside)
        self.assert_refused(self.run_gate(tree), message)

    def test_tree_without_git_metadata_is_refused(self):
        tree = self.scratch / "plain"
        self.write(tree, BASELINE, json.dumps(
            {"measurement_identity_sha256": identity(MEASURED),
             "review_by": REVIEW_BY}).encode())
        self.assert_refused(self.run_gate(tree),
                            "release source is not a readable git tree")

    def test_source_tree_is_required(self):
        result = subprocess.run(
            [sys.executable, "-I", str(GATE), "--check-release-source"],
            cwd=ROOT, env=self.environment, text=True, capture_output=True,
            timeout=60)
        self.assert_refused(result,
                            "--check-release-source requires --source-tree")

    def test_source_tree_code_is_never_run(self):
        marker = self.scratch / "marker"
        planted = ("open(%r, 'a').write(__name__)\n" % str(marker)).encode()
        files = dict(MEASURED, **{"scripts/evidence/phase6_routes.py": planted})
        tree = self.make_tree(files=files)
        for relative in ("tools/evidence/corpus_rtf.py",
                         "tools/evidence/performance_gate.py",
                         "tools/evidence/json.py", "json.py", "hashlib.py",
                         "sitecustomize.py"):
            self.write(tree, relative, planted)
        self.git(tree, "add", "--force", ".")
        # Control: the planted code does write the marker when it runs.
        subprocess.run([sys.executable, "-I",
                        str(tree / "tools/evidence/corpus_rtf.py")],
                       env=self.environment, check=True, timeout=60)
        self.assertTrue(marker.exists())
        marker.unlink()
        # Run from inside the tree, the position that would favour its modules.
        self.assert_fresh(self.run_gate(tree, cwd=tree))
        self.assertFalse(marker.exists(), "source-tree code was executed")


class ReleaseWorkflowRoute(unittest.TestCase):
    """release.yml runs the check, as data only, before anything is published."""

    CHECK = "Reject a stale performance baseline for the release source"
    PUBLISH = "Verify provenance and stage the complete release"
    GENERIC = ("Download only the selected successful run attempt's immutable "
               "package artifact")

    def setUp(self):
        self.workflow = WORKFLOW.read_text(encoding="utf-8")
        _, marker, body = self.workflow.partition("\n    steps:\n")
        self.assertTrue(marker, "release.yml has no step list")
        blocks = ("\n" + body).split("\n      - name: ")[1:]
        self.names = [block.split("\n", 1)[0] for block in blocks]
        # A comment above the following step is not part of this one.
        self.steps = {
            name: "\n".join(line for line in block.split("\n")[1:]
                            if line.strip() and not line.lstrip().startswith("#"))
            for name, block in zip(self.names, blocks)}
        self.assertEqual(len(self.steps), len(self.names), "duplicate step name")

    def test_the_check_precedes_publication_and_always_runs(self):
        self.assertIn(self.CHECK, self.names)
        check = self.names.index(self.CHECK)
        publishers = [index for index, name in enumerate(self.names)
                      if "promote.py publish" in self.steps[name]]
        self.assertEqual(publishers, [self.names.index(self.PUBLISH)])
        self.assertLess(check, publishers[0])
        # No condition can skip the step and no failure in it is tolerated.
        for key in ("if:", "continue-on-error:", "working-directory:", "shell:"):
            self.assertNotRegex(self.steps[self.CHECK], r"(?m)^\s+" + key)

    def test_the_check_runs_nothing_from_the_source_tree(self):
        # The whole script is pinned: the source commit arrives only through
        # env, and the worktree is created and then named as data.
        self.assertEqual(
            [line.strip() for line in self.steps[self.CHECK].split("\n")],
            ["env:",
             "SOURCE_SHA: ${{ inputs.source_sha }}",
             "run: |",
             '[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]] || '
             "{ echo 'source_sha is not a full commit SHA' >&2; exit 1; }",
             'git merge-base --is-ancestor "$SOURCE_SHA" HEAD',
             'git worktree add --detach "$RUNNER_TEMP/release-source" "$SOURCE_SHA"',
             "python3 -I tools/evidence/performance_gate.py --check-release-source "
             '--source-tree "$RUNNER_TEMP/release-source"'])
        for name in self.names:
            if name != self.CHECK:
                self.assertNotIn("release-source", self.steps[name], name)

    def test_0_12_0_takes_the_combined_release_input(self):
        self.assertIn("\n          - 0.12.0\n", self.workflow)
        self.assertIn("inputs.release_version != '0.12.0'",
                      self.steps[self.GENERIC])
        step = self.steps["Download the exact v0.12.0 combined release input"]
        self.assertIn("if: inputs.release_version == '0.12.0'\n", step)
        self.assertIn(
            "name: v09-release-input-${{ inputs.run_id }}-${{ inputs.run_attempt }}\n",
            step)
        # Otherwise the same download as 0.9.1.
        self.assertEqual(
            step.replace("0.12.0", "0.9.1"),
            self.steps["Download the exact v0.9.1 combined release input"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
