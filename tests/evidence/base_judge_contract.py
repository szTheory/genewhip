#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the base-tree gate judge.

Every comparison direction has a synthetic negative control: a removed
required lane, a widened exclude roster, a missing or invalid roster file, a
shell that hardcodes an exclude literal or constructs one through ``eval`` or a
line continuation, a removed literal ``add_test``, a removed ``foreach`` entry
that feeds ``add_test(NAME ${var}``, a widened allowlist, a shrunk aggregate
``needs`` list, a removed ``always()``, a removed trigger and an added
conditional lane. The version-bump allowance has its own controls: the
``vNN_package_contract`` / ``vNN-package`` retirement passes only with the
successor registered, the successor lane required and defined, and the retired
file kept, and it prints a named ``ALLOW:`` token. The trees are written under a
temporary directory; the judge reads them as text/AST only.
"""
import contextlib
import importlib.util
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/base_judge.py"

AGGREGATE = '''SAFETY_LINUX_LANE = "safety-linux"
LIBRETRO_LANE = "libretro"
CHANGES_LANE = "changes"
BASE_JUDGE_LANE = "base-judge"
MACOS_PR_LANE = "macos-pr"
EXTRA_LANE = "extra-lane"
PULL_REQUEST_LANES = (SAFETY_LINUX_LANE, LIBRETRO_LANE, CHANGES_LANE, BASE_JUDGE_LANE)
CONDITIONAL_PR_LANES = (MACOS_PR_LANE,)
'''

GATE = '''#!/usr/bin/env bash
run_required_ctest() {
  local platform=non_darwin exclude
  if [[ "$(uname -s)" == "Darwin" ]]; then
    platform=darwin
  fi
  exclude=$(python3 -I - "$platform" scripts/ci/exclude-roster.json <<'PY'
import json
import sys

platform, path = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as handle:
    roster = json.load(handle)
names = roster.get(platform)
sys.stdout.write("^(" + "|".join(names) + ")$")
PY
  )
  ctest -E "$exclude"
}
'''

DARWIN_NAMES = ["performance_baseline_contract"]
NON_DARWIN_NAMES = ["performance_baseline_contract", "mapper_scenario_contract"]


def roster_text(darwin, non_darwin):
    return json.dumps({
        "schema": "genewhip-ci-exclude-roster-v1",
        "darwin": darwin,
        "non_darwin": non_darwin,
    }, indent=2) + "\n"


ROSTER = roster_text(DARWIN_NAMES, NON_DARWIN_NAMES)

REPORT = '''SAFETY_ALLOWED_SKIPS = {"independent_game_admission", "independent_game_consumer"}
SAFE_INPROCESS_SKIPS = frozenset({"Alpha.test_one", "Beta.test_two"})
'''

SKIPS = '''ALLOWED_SKIPS = frozenset({"independent_game_admission"})
'''

WORKFLOW = '''name: Contract CI
on:
  pull_request:
  push:
    branches: [main]
  merge_group:
jobs:
  required-aggregate:
    if: always() && github.event_name != 'schedule'
    needs: [safety, libretro]
    runs-on: ubuntu-24.04
'''

CMAKE = '''add_test(NAME literal_contract COMMAND python3 literal.py)
foreach(contract alpha_contract beta_contract
    gamma_contract)
  add_test(NAME ${contract} COMMAND python3 ${contract}.py)
endforeach()
'''

CMAKE_COMMENTED = '''add_test(NAME literal_contract COMMAND python3 literal.py)
foreach(contract alpha_contract beta_contract
    # foreach(dummy dummy_contract) documents a removed loop
    gamma_contract)
  # endforeach() closes the registration loop
  add_test(NAME ${contract} COMMAND python3 ${contract}.py)
endforeach()
'''

# A version bump retires the previous version's live-literal package contract
# and its CI lane. These fixtures model the v0.8 -> v0.9 shape.
RETIRED_TEST = "v08_package_contract"
SUCCESSOR_TEST = "v09_package_contract"
RETIRED_TEST_FILE = "tests/evidence/v08_package_contract.py"
RETIRED_LANE = "v08-package"
SUCCESSOR_LANE = "v09-package"

CMAKE_VERSIONED_BASE = CMAKE + (
    "add_test(NAME v08_package_contract COMMAND python3 v08_package_contract.py)\n")
CMAKE_VERSIONED_HEAD = CMAKE + (
    "add_test(NAME v09_package_contract COMMAND python3 v09_package_contract.py)\n")

WORKFLOW_VERSIONED_BASE = WORKFLOW.replace(
    "needs: [safety, libretro]", "needs: [safety, libretro, v08-package]"
) + "  v08-package:\n    runs-on: ubuntu-24.04\n"
WORKFLOW_VERSIONED_HEAD = WORKFLOW.replace(
    "needs: [safety, libretro]", "needs: [safety, libretro, v09-package]"
) + "  v09-package:\n    runs-on: ubuntu-24.04\n"

FILES = {
    "scripts/ci/aggregate.py": AGGREGATE,
    "scripts/ci/required-gate.sh": GATE,
    "scripts/ci/exclude-roster.json": ROSTER,
    "scripts/evidence/phase4_report.py": REPORT,
    "scripts/ci/check_ctest_skips.py": SKIPS,
    ".github/workflows/ci.yml": WORKFLOW,
    "CMakeLists.txt": CMAKE,
}


def write_tree(root, overrides=None):
    for relative, text in {**FILES, **(overrides or {})}.items():
        path = Path(root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def load_module(test):
    if not SCRIPT.is_file():
        test.fail("base-judge-missing")
    spec = importlib.util.spec_from_file_location("gw_base_judge", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BaseJudgeContract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name) / "base"
        self.head = Path(self.temporary.name) / "head"
        write_tree(self.base)
        write_tree(self.head)

    def tearDown(self):
        self.temporary.cleanup()

    def judge(self, head_overrides=None):
        if head_overrides:
            write_tree(self.head, head_overrides)
        return load_module(self).compare_trees(self.base, self.head)

    def judge_versioned(self, head_cmake, head_workflow, keep_retired_file=True):
        """Judge a head against a base that registers the v0.8 contract and lane."""
        (self.base / "CMakeLists.txt").write_text(CMAKE_VERSIONED_BASE, encoding="utf-8")
        (self.base / ".github/workflows/ci.yml").write_text(
            WORKFLOW_VERSIONED_BASE, encoding="utf-8")
        overrides = {
            "CMakeLists.txt": head_cmake,
            ".github/workflows/ci.yml": head_workflow,
        }
        if keep_retired_file:
            overrides[RETIRED_TEST_FILE] = "# retired by the version bump; kept on disk\n"
        write_tree(self.head, overrides)
        return load_module(self).judge(self.base, self.head)

    def assert_rejected(self, overrides, token, exit_code=2):
        # exit 2 is a malformed/refused input (Malformed); exit 1 is a judged
        # finding (compare_trees). Both refuse the head.
        module = load_module(self)
        write_tree(self.head, overrides)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                module.main(["--base", str(self.base), "--head", str(self.head)]), exit_code)
        self.assertIn(token, stderr.getvalue())

    def test_identical_trees_pass_and_cli_prints_the_success_token(self):
        module = load_module(self)
        self.assertEqual(module.compare_trees(self.base, self.head), [])
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(module.main(["--base", str(self.base), "--head", str(self.head)]), 0)
        self.assertIn("base-judge: PASS", stdout.getvalue())

    def test_removed_required_lane_is_rejected(self):
        self.assertIn("required-lane-removed:libretro", self.judge({
            "scripts/ci/aggregate.py": AGGREGATE.replace(
                "PULL_REQUEST_LANES = (SAFETY_LINUX_LANE, LIBRETRO_LANE, "
                "CHANGES_LANE, BASE_JUDGE_LANE)",
                "PULL_REQUEST_LANES = (SAFETY_LINUX_LANE, CHANGES_LANE, "
                "BASE_JUDGE_LANE)")}))

    def test_added_darwin_exclude_name_is_rejected(self):
        self.assertIn("exclude-name-added:darwin_extra_contract", self.judge({
            "scripts/ci/exclude-roster.json": roster_text(
                DARWIN_NAMES + ["darwin_extra_contract"], NON_DARWIN_NAMES)}))

    def test_added_non_darwin_exclude_name_is_rejected(self):
        self.assertIn("exclude-name-added:extra_contract", self.judge({
            "scripts/ci/exclude-roster.json": roster_text(
                DARWIN_NAMES, NON_DARWIN_NAMES + ["extra_contract"])}))

    def test_missing_roster_file_rejects(self):
        (self.head / "scripts/ci/exclude-roster.json").unlink()
        module = load_module(self)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        self.assertIn("exclude-roster-unreadable", stderr.getvalue())

    def test_invalid_roster_file_rejects(self):
        cases = {
            "malformed-json": "{",
            "wrong-schema": ROSTER.replace(
                "genewhip-ci-exclude-roster-v1", "other-schema"),
            "empty-darwin-list": roster_text([], NON_DARWIN_NAMES),
            "non-string-name": ROSTER.replace(
                '"performance_baseline_contract"', "42", 1),
        }
        for label, text in cases.items():
            with self.subTest(shape=label):
                self.assert_rejected(
                    {"scripts/ci/exclude-roster.json": text},
                    "exclude-roster-unreadable")

    def test_hardcoded_exclude_literal_in_gate_is_rejected(self):
        # The shell must not define a second roster: the data file is the only
        # source the judge compares.
        literal = GATE.replace(
            '  ctest -E "$exclude"',
            "  exclude='^(performance_baseline_contract|extra_contract)$'\n"
            '  ctest -E "$exclude"')
        # The injected line sits inside the frozen region, so the region
        # comparison catches it before any token scan.
        self.assert_rejected({"scripts/ci/required-gate.sh": literal},
                             "exclude-region-modified", exit_code=1)

    def test_comment_mention_does_not_satisfy_the_assignment(self):
        # An assignment that merely mentions the roster path in a comment is
        # still a shell-defined value, not a read of the data file.
        bypass = GATE.replace(
            '  exclude=$(python3 -I - "$platform" '
            "scripts/ci/exclude-roster.json <<'PY'",
            "  exclude=$(echo '^evil$') # exclude-roster.json")
        self.assert_rejected({"scripts/ci/required-gate.sh": bypass},
                             "exclude-region-modified", exit_code=1)

    def test_eval_in_gate_is_rejected(self):
        # `eval` re-parses quoted text, so a name could be written without any
        # line the roster comparison reads.
        injected = '  eval "exclude=\'^performance_baseline_contract$\'"\n'
        self.assert_rejected({"scripts/ci/required-gate.sh": GATE + injected},
                             "exclude-literal-in-gate")

    def test_printf_v_in_gate_is_rejected(self):
        injected = "  printf -v exclude '%s' '^performance_baseline_contract$'\n"
        self.assert_rejected({"scripts/ci/required-gate.sh": GATE + injected},
                             "exclude-literal-in-gate")

    def test_line_continuation_assignment_is_rejected(self):
        # Bash joins `exclude=\` with the next line before tokenizing, so a
        # line-oriented scan would miss the assignment.
        continued = GATE.replace(
            '  ctest -E "$exclude"',
            "  exclude=\\\n"
            "    '^(performance_baseline_contract|extra_contract)$'\n"
            '  ctest -E "$exclude"')
        self.assert_rejected({"scripts/ci/required-gate.sh": continued},
                             "exclude-region-modified", exit_code=1)

    def test_escaped_identifier_continuation_is_rejected(self):
        # `exclu\` + `de=...` also forms the variable after backslash-newline
        # removal; the token spans the join.
        continued = GATE.replace(
            '  ctest -E "$exclude"',
            "  exclu\\\n"
            "de='^(performance_baseline_contract|extra_contract)$'\n"
            '  ctest -E "$exclude"')
        self.assert_rejected({"scripts/ci/required-gate.sh": continued},
                             "exclude-region-modified", exit_code=1)

    def test_continuation_outside_the_region_is_accepted(self):
        # The gate legitimately continues long commands outside the frozen
        # region; only a change to the region itself is refused.
        continued = GATE + "\necho one \\\n  two\n"
        self.assertEqual(self.judge({"scripts/ci/required-gate.sh": continued}), [])

    def test_stray_exclude_write_outside_the_region_is_rejected(self):
        # A second definition anywhere else in the file is not compared by the
        # region check, so the stray-token scan must catch it.
        stray = GATE + "\nexclude='^.*$'\n"
        self.assert_rejected({"scripts/ci/required-gate.sh": stray},
                             "exclude-literal-in-gate")

    def test_comment_reformat_is_accepted(self):
        # A comment is not a definition, even when it mentions the token.
        reformatted = GATE.replace(
            "#!/usr/bin/env bash",
            "#!/usr/bin/env bash\n# the exclude roster is data, not shell")
        self.assertEqual(self.judge({"scripts/ci/required-gate.sh": reformatted}), [])

    def test_duplicate_region_is_rejected(self):
        # A second copy of the region would make the anchors ambiguous, so the
        # judge cannot tell which one the gate actually runs.
        decoy = GATE + (
            '  local platform=non_darwin exclude\n'
            '  ctest -E "$exclude"\n')
        self.assert_rejected({"scripts/ci/required-gate.sh": decoy},
                             "exclude-region-ambiguous")

    def test_appended_second_exclude_argument_is_rejected(self):
        # The region ends at the end of the ctest line, so a second -E appended
        # there is a region change, not a `$exclude` read ctest could honour.
        appended = GATE.replace(
            '  ctest -E "$exclude"',
            '  ctest -E "$exclude" -E "$exclude|.*my_failing_test.*"')
        self.assert_rejected({"scripts/ci/required-gate.sh": appended},
                             "exclude-region-modified", exit_code=1)

    def test_unreadable_allowlist_shape_is_refused(self):
        # A union is not a shape this judge reads; returning an empty set there
        # would silently widen the allowlist, so it must refuse instead.
        widened = SKIPS.replace(
            'ALLOWED_SKIPS = frozenset({"independent_game_admission"})',
            'ALLOWED_SKIPS = frozenset({"independent_game_admission"}) | '
            'frozenset({"extra_skip"})')
        self.assert_rejected({"scripts/ci/check_ctest_skips.py": widened},
                             "constant-unreadable")

    def test_removed_literal_add_test_is_rejected(self):
        self.assertIn("add-test-removed:literal_contract", self.judge({
            "CMakeLists.txt": CMAKE.replace(
                "add_test(NAME literal_contract COMMAND python3 literal.py)\n", "")}))

    def test_cmake_escaped_quote_does_not_hide_a_commented_registration(self):
        # `GW_X=\"value\"` in an unquoted argument must not put the stripper into
        # quote mode: if it did, a later commented-out registration would still
        # be counted and the removal would pass.
        fixture = 'set(GW_FIXTURE_TANK=\\"tank\\")\n' + CMAKE.replace(
            "add_test(NAME literal_contract COMMAND python3 literal.py)\n",
            "# add_test(NAME literal_contract COMMAND python3 literal.py)\n")
        self.assertIn("add-test-removed:literal_contract", self.judge({
            "CMakeLists.txt": fixture}))

    def test_removed_foreach_entry_feeding_add_test_is_rejected(self):
        self.assertIn("add-test-removed:beta_contract", self.judge({
            "CMakeLists.txt": CMAKE.replace(
                "alpha_contract beta_contract", "alpha_contract")}))

    def test_removed_wrapped_foreach_entry_is_rejected(self):
        # The real registration loop wraps its name list across lines; a
        # single-line parser silently drops every name, so removing the last
        # (wrapped) entry would otherwise pass.
        self.assertIn("add-test-removed:gamma_contract", self.judge({
            "CMakeLists.txt": CMAKE.replace("\n    gamma_contract", "")}))

    def test_versioned_package_contract_retirement_is_allowed_and_named(self):
        # The v0.8 contract asserts 0.8 literals and is red at 0.9; retiring it
        # while registering v0.9 and keeping the old file is the one allowed
        # removal, and it must be visible by name.
        problems, allowances = self.judge_versioned(
            CMAKE_VERSIONED_HEAD, WORKFLOW_VERSIONED_BASE)
        self.assertEqual(problems, [])
        self.assertIn(
            f"versioned-package-contract-retired:{RETIRED_TEST} -> {SUCCESSOR_TEST}",
            allowances)

    def test_versioned_package_contract_retirement_without_successor_is_rejected(self):
        # Removing v08 without registering v09 is a plain deleted test.
        problems, allowances = self.judge_versioned(
            CMAKE, WORKFLOW_VERSIONED_BASE)
        self.assertIn(f"add-test-removed:{RETIRED_TEST}", problems)
        self.assertEqual(allowances, [])

    def test_versioned_package_contract_retirement_with_deleted_file_is_rejected(self):
        # Registering v09 does not excuse deleting the retired contract file.
        problems, allowances = self.judge_versioned(
            CMAKE_VERSIONED_HEAD, WORKFLOW_VERSIONED_BASE, keep_retired_file=False)
        self.assertIn(f"add-test-removed:{RETIRED_TEST}", problems)
        self.assertEqual(allowances, [])

    def test_versioned_package_lane_removal_without_successor_is_rejected(self):
        # Dropping the v08-package lane without adding v09-package is a plain
        # shrunk aggregate.
        problems, allowances = self.judge_versioned(CMAKE, WORKFLOW)
        self.assertIn(f"aggregate-needs-shrunk:{RETIRED_LANE}", problems)
        self.assertEqual(allowances, [])

    def test_versioned_package_lane_retirement_is_allowed_and_named(self):
        # The matching lane retirement is allowed when the successor lane is
        # both required and defined, and it is visible by name.
        problems, allowances = self.judge_versioned(
            CMAKE_VERSIONED_HEAD, WORKFLOW_VERSIONED_HEAD)
        self.assertEqual(problems, [])
        self.assertIn(
            f"versioned-package-lane-retired:{RETIRED_LANE} -> {SUCCESSOR_LANE}",
            allowances)

    def test_comment_tokens_inside_foreach_do_not_hide_generated_names(self):
        # A comment mentioning foreach(/endforeach() must not corrupt the loop
        # stack: adding one to the head cannot falsely reject a legitimate PR.
        self.assertEqual(self.judge({"CMakeLists.txt": CMAKE_COMMENTED}), [])
        self.assertIn("add-test-removed:gamma_contract", self.judge({
            "CMakeLists.txt": CMAKE_COMMENTED.replace(
                "\n    gamma_contract", "")}))

    def test_apostrophe_does_not_hide_a_commented_out_add_test(self):
        # CMake has no single-quoted strings, so `'` in an unquoted argument
        # must not open a quote that swallows a following `#` comment. A head
        # that comments a real registration out must still be rejected.
        (self.base / "CMakeLists.txt").write_text(
            "set(X it's)\n"
            "add_test(NAME apostrophe_contract COMMAND true)\n", encoding="utf-8")
        self.assertIn("add-test-removed:apostrophe_contract", self.judge({
            "CMakeLists.txt": (
                "set(X it's)\n"
                "# add_test(NAME apostrophe_contract COMMAND true)\n")}))

    def test_apostrophe_before_comment_inside_foreach_keeps_generated_names(self):
        # The same apostrophe desync must not let a comment-mentioned
        # `foreach(` unbalance a real registration loop and drop its names.
        commented = CMAKE.replace(
            "  add_test(NAME ${contract}",
            "  set(X it's)\n"
            "    # foreach(dummy unused) note\n"
            "  add_test(NAME ${contract}")
        self.assertEqual(self.judge({"CMakeLists.txt": commented}), [])
        self.assertIn("add-test-removed:gamma_contract", self.judge({
            "CMakeLists.txt": commented.replace("\n    gamma_contract", "")}))

    def test_widened_allowlists_are_rejected_by_name(self):
        cases = (
            ("safety-allowed-skips", "scripts/evidence/phase4_report.py",
             REPORT.replace('"independent_game_consumer"}',
                            '"independent_game_consumer", "extra_skip"}'),
             "extra_skip"),
            ("safe-inprocess-skips", "scripts/evidence/phase4_report.py",
             REPORT.replace('"Beta.test_two"}', '"Beta.test_two", "Gamma.test_three"}'),
             "Gamma.test_three"),
            ("allowed-skips", "scripts/ci/check_ctest_skips.py",
             SKIPS.replace('"independent_game_admission"}',
                           '"independent_game_admission", "extra_ctest_skip"}'),
             "extra_ctest_skip"),
        )
        for label, relative, text, name in cases:
            with self.subTest(allowlist=label):
                problems = self.judge({relative: text})
                self.assertIn(f"allowlist-widened:{label}:{name}", problems)

    def test_shrunk_aggregate_needs_is_rejected(self):
        self.assertIn("aggregate-needs-shrunk:libretro", self.judge({
            ".github/workflows/ci.yml": WORKFLOW.replace(
                "needs: [safety, libretro]", "needs: [safety]")}))

    def test_removed_always_is_rejected(self):
        self.assertIn("aggregate-if-missing-always", self.judge({
            ".github/workflows/ci.yml": WORKFLOW.replace(
                "if: always() && ", "if: ")}))

    def test_removed_trigger_is_rejected(self):
        self.assertIn("trigger-missing:merge_group", self.judge({
            ".github/workflows/ci.yml": WORKFLOW.replace("  merge_group:\n", "")}))

    def test_added_conditional_lane_is_rejected(self):
        self.assertIn("conditional-lane-added:extra-lane", self.judge({
            "scripts/ci/aggregate.py": AGGREGATE.replace(
                "CONDITIONAL_PR_LANES = (MACOS_PR_LANE,)",
                "CONDITIONAL_PR_LANES = (MACOS_PR_LANE, EXTRA_LANE)")}))

    def test_malformed_input_returns_two_with_a_named_token(self):
        (self.head / "scripts/ci/aggregate.py").unlink()
        module = load_module(self)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        self.assertIn("REJECT: base-judge-input-invalid:", stderr.getvalue())

    def test_workflow_runs_the_judge_from_the_base_tree(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        match = re.search(
            r"(?ms)^  base-judge:\n(?P<body>.*?)(?=^  [a-z0-9_-]+:\n|\Z)",
            text)
        self.assertIsNotNone(match, "base-judge-job-missing")
        body = match.group("body")
        self.assertIn("path: head", body, "base-judge-head-checkout-missing")
        self.assertIn("path: base", body, "base-judge-base-checkout-missing")
        self.assertIn("persist-credentials: false", body,
                      "base-judge-credentials-not-disabled")
        self.assertIn(
            "python3 -I base/scripts/ci/base_judge.py --base base --head head",
            body, "base-judge-not-run-from-the-base-tree")
        self.assertNotIn("head/scripts/ci/base_judge.py", body,
                         "base-judge-runs-head-code")
        self.assertIn("if [ ! -f base/scripts/ci/base_judge.py ]", body,
                      "base-judge-bootstrap-missing")
        self.assertIn("github.event_name == 'pull_request' || "
                      "github.event_name == 'merge_group'", body,
                      "base-judge-event-policy-mismatch")


if __name__ == "__main__":
    unittest.main(verbosity=2)
