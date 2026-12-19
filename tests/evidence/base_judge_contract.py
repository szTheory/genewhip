#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract for the base-tree gate judge.

Every comparison direction has a synthetic negative control: a removed
required lane, a widened exclude set, a removed literal ``add_test``, a removed
``foreach`` entry that feeds ``add_test(NAME ${var}``, a widened allowlist, a
shrunk aggregate ``needs`` list, a removed ``always()``, a removed trigger and
an added conditional lane. The trees are written under a temporary directory;
the judge reads them as text/AST only.
"""
import contextlib
import importlib.util
import io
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
  local exclude='^performance_baseline_contract$'
  if [[ "$(uname -s)" != "Darwin" ]]; then
    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'
  fi
}
'''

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

FILES = {
    "scripts/ci/aggregate.py": AGGREGATE,
    "scripts/ci/required-gate.sh": GATE,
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

    def test_widened_exclude_set_is_rejected(self):
        self.assertIn("exclude-name-added:extra_contract", self.judge({
            "scripts/ci/required-gate.sh": GATE.replace(
                "|mapper_scenario_contract)", "|mapper_scenario_contract|extra_contract)")}))

    def test_double_quoted_exclude_is_still_parsed(self):
        doubled = GATE.replace(
            "exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            'exclude="^(performance_baseline_contract|mapper_scenario_contract'
            '|extra_contract)$"')
        self.assertIn("exclude-name-added:extra_contract", self.judge({
            "scripts/ci/required-gate.sh": doubled}))

    def test_unparseable_exclude_rejects_instead_of_passing(self):
        module = load_module(self)
        write_tree(self.head, {"scripts/ci/required-gate.sh": GATE.replace(
            "exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            "exclude=WIDENED_ELSEWHERE")})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        # An unquoted assignment is invisible to the literal parser, so it is
        # rejected as unreadable before region parsing can report a subtler
        # token. Either way the head is refused, never accepted.
        self.assertIn("exclude-unreadable-assignment", stderr.getvalue())

    def test_missing_darwin_marker_rejects(self):
        module = load_module(self)
        write_tree(self.head, {"scripts/ci/required-gate.sh": GATE.replace(
            '!= "Darwin"', '== "Darwin"')})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        self.assertIn("exclude-marker-missing", stderr.getvalue())

    def test_decoy_exclude_assignment_is_rejected_as_ambiguous(self):
        # The shell's effective value is the last assignment, so a narrow decoy
        # placed before the widened one must not be the one the judge reads.
        decoy = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            "    exclude='^(performance_baseline_contract)$'\n"
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract"
            "|extra_contract)$'")
        module = load_module(self)
        write_tree(self.head, {"scripts/ci/required-gate.sh": decoy})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        self.assertIn("exclude-ambiguous", stderr.getvalue())

    def test_commented_exclude_assignment_is_not_parsed(self):
        # A commented-out narrow literal must not shadow the real widened one.
        commented = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            "    # exclude='^performance_baseline_contract$'\n"
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract"
            "|extra_contract)$'")
        self.assertIn("exclude-name-added:extra_contract", self.judge({
            "scripts/ci/required-gate.sh": commented}))

    def test_widened_darwin_default_exclude_is_rejected(self):
        # The pre-marker assignment is the effective macOS exclude: the
        # `!= "Darwin"` branch does not run there. Widening only that default
        # must be rejected, not silently pass while the non-Darwin set matches.
        widened = GATE.replace(
            "local exclude='^performance_baseline_contract$'",
            "local exclude='^(performance_baseline_contract|darwin_extra_contract)$'")
        self.assertIn("exclude-name-added:darwin_extra_contract", self.judge({
            "scripts/ci/required-gate.sh": widened}))

    def test_exclude_flag_is_not_read_as_an_assignment(self):
        # `--exclude='^name$'` is a CTest CLI flag, not a shell assignment.
        # Reading it as a second literal would make the region ambiguous and
        # reject a legitimate PR, so the assignment anchor must exclude it.
        flagged = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'\n"
            "    ctest --exclude='^zzz_contract$'")
        self.assertEqual(self.judge({"scripts/ci/required-gate.sh": flagged}), [])

    def test_post_fi_exclude_assignment_is_rejected(self):
        # An assignment after the `fi` that closes the `!= "Darwin"` branch also
        # runs on macOS. Relocating the non-Darwin literal there widens the
        # effective macOS exclude while both region comparisons stay empty, so
        # the judge must reject it rather than pass.
        relocated = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'\n  fi",
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'\n  fi\n"
            "  exclude='^(performance_baseline_contract|mapper_scenario_contract)$'")
        module = load_module(self)
        write_tree(self.head, {"scripts/ci/required-gate.sh": relocated})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        self.assertIn("exclude-assignment-unexpected", stderr.getvalue())

    def test_repeated_literal_in_else_branch_is_rejected(self):
        # An `else` arm can carry an identical literal, so the region holds two
        # equal matches: ambiguity passes and both region diffs stay empty while
        # the effective macOS exclude widens. The parser cannot tell which arm
        # runs, so it must refuse the shape instead of guessing.
        repeated = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'\n  fi",
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'\n"
            "  else\n"
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'\n  fi")
        module = load_module(self)
        write_tree(self.head, {"scripts/ci/required-gate.sh": repeated})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        self.assertIn("exclude-branch-ambiguous", stderr.getvalue())

    def test_control_tokens_inside_diagnostic_strings_are_not_parsed(self):
        # `echo "note: if this fails, check the fixture"` must not unbalance the
        # if/fi scan: the words are message text, not shell control flow. A
        # legitimate head adding such a message must stay accepted.
        diagnostic = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            '    echo "note: if this fails, check the fixture"\n'
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'")
        self.assertEqual(self.judge({"scripts/ci/required-gate.sh": diagnostic}), [])

    def test_unquoted_exclude_assignment_is_rejected(self):
        # An unquoted assignment is invisible to the quoted-literal parser, so a
        # head could widen the effective exclude without the judge noticing.
        unquoted = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            "    exclude=^performance_baseline_contract$")
        module = load_module(self)
        write_tree(self.head, {"scripts/ci/required-gate.sh": unquoted})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        self.assertIn("exclude-unreadable-assignment", stderr.getvalue())

    def test_append_and_indirect_writes_are_rejected(self):
        # A count of `exclude=` occurrences misses every write that is not one:
        # append, `read`, and `printf -v` all change the variable without a plain
        # assignment, so the occurrence-wise check must refuse them.
        shapes = {
            "append": "  exclude+='|performance_gate$'\n",
            "read": "  read -r exclude <<< '^performance_baseline_contract$'\n",
            "printf-v": "  printf -v exclude '%s' '^performance_baseline_contract$'\n",
        }
        module = load_module(self)
        for label, injected in shapes.items():
            with self.subTest(shape=label):
                write_tree(self.head, {"scripts/ci/required-gate.sh": GATE + injected})
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    self.assertEqual(
                        module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
                self.assertIn("exclude-unreadable-assignment", stderr.getvalue())

    def test_quoted_decoy_literal_cannot_offset_an_unreadable_write(self):
        # A literal inside a diagnostic string must not be counted as an
        # assignment: pairing it with a real unreadable write would otherwise
        # keep a count-based check balanced while the exclude widens.
        decoy = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            "    echo \"repeat: exclude='^(performance_baseline_contract)$'\"\n"
            "    exclude=^performance.*$")
        module = load_module(self)
        write_tree(self.head, {"scripts/ci/required-gate.sh": decoy})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                module.main(["--base", str(self.base), "--head", str(self.head)]), 2)
        self.assertIn("exclude-unreadable-assignment", stderr.getvalue())

    def test_diagnostic_quoting_the_pattern_is_accepted(self):
        # A message that quotes the pattern is text, not a write. Rejecting it
        # would be a fail-closed false positive on a legitimate head.
        message = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            "    echo \"set exclude='^performance_baseline_contract$' to narrow\"\n"
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'")
        self.assertEqual(self.judge({"scripts/ci/required-gate.sh": message}), [])

    def test_escaped_quote_before_hash_is_not_a_comment(self):
        # `echo "a \" # b"` keeps the `#` inside the string; truncating there
        # would leave an unterminated quote and hide the real `fi`.
        escaped = GATE.replace(
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'",
            '    echo "a \\" # b"\n'
            "    exclude='^(performance_baseline_contract|mapper_scenario_contract)$'")
        self.assertEqual(self.judge({"scripts/ci/required-gate.sh": escaped}), [])

    def test_removed_literal_add_test_is_rejected(self):
        self.assertIn("add-test-removed:literal_contract", self.judge({
            "CMakeLists.txt": CMAKE.replace(
                "add_test(NAME literal_contract COMMAND python3 literal.py)\n", "")}))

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
