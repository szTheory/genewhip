#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The 26 audited CTest targets keep the properties that make `ctest -j` safe.

Each entry is the hazard recorded by the 2026-12-18 parallelism audit: the
mutation gates copy the tree and run clean builds, the assembler tests share a
cold `build/tool-cache`, the install-tree scans share `install_manifest.txt`,
the FM compare writes the tracked ledger its report contract reads, the corpus
checkpoint writes tracked evidence, the live measure is load-sensitive, and the
MAME routes share a fixture identity file. Losing one of these properties is a
silent parallel-safety regression, so this contract parses the configured
`ctest -N --show-only=json-v1` roster and fails by name.
"""
import argparse
import ast
import json
import pathlib
import platform
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_BUILD = "build/ci/native"

EXPECTED_PROPERTIES = {
    "cpu_family_mutation": {"RUN_SERIAL": True,
                            "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "cpu_exception_mutation": {"RUN_SERIAL": True,
                               "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "cpu_memory_rmw_mutation": {"RUN_SERIAL": True,
                                "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "cpu_timing_mutation": {"RUN_SERIAL": True,
                            "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "helper_mutation_gate": {"RUN_SERIAL": True,
                             "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "image_mutation_gate": {"RUN_SERIAL": True,
                            "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "smd_decode_mutation_gate": {"RUN_SERIAL": True,
                                 "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "mdx_decode_mutation_gate": {"RUN_SERIAL": True,
                                 "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "bus_window_mutation_gate": {"RUN_SERIAL": True,
                                 "RESOURCE_LOCK": "gw-mutation-build;gw-repo-untracked"},
    "vector_baseline_mutation": {"RUN_SERIAL": True,
                                 "RESOURCE_LOCK": "gw-mutation-build"},
    "z80_toolchain": {"RESOURCE_LOCK": "gw-binutils-cache"},
    "z80_toolchain_negative_control": {"RESOURCE_LOCK": "gw-binutils-cache"},
    "z80_original_rom_pipeline": {"RESOURCE_LOCK": "gw-binutils-cache"},
    "bus_window_reproduction": {"RESOURCE_LOCK": "gw-binutils-cache"},
    "mapper_scenario_contract": {"RESOURCE_LOCK": "gw-binutils-cache"},
    "battery_save_admission": {"RESOURCE_LOCK": "gw-binutils-cache"},
    "mapper_fixture_admission": {"RESOURCE_LOCK": "gw-binutils-cache"},
    "installed_consumer": {"RESOURCE_LOCK": "gw-install-tree"},
    "no_lgpl_in_install": {"RESOURCE_LOCK": "gw-install-tree"},
    "ym_nuked_compare": {"RESOURCE_LOCK": "gw-fm-ledger"},
    "phase3_report_contract": {"RESOURCE_LOCK": "gw-fm-ledger"},
    "corpus_checkpoint_record": {"RESOURCE_LOCK": "gw-tracked-evidence"},
    "performance_baseline_contract": {"RUN_SERIAL": True,
                                      "RESOURCE_LOCK": "gw-performance"},
    "benchmark_contract": {"RESOURCE_LOCK": "gw-performance"},
    "independent_game_admission": {"RESOURCE_LOCK": "gw-mame-route"},
    "independent_game_consumer": {"RESOURCE_LOCK": "gw-mame-route"},
}

# Registered only under `if(APPLE AND GENEWHIP_BUILD_TOOLS)`, so their absence
# on a non-APPLE build is expected rather than a lost registration.
APPLE_ONLY_TESTS = frozenset({
    "benchmark_contract",
    "performance_baseline_contract",
    "corpus_checkpoint_record",
})

# The audited property additions were additive: these TIMEOUT, LABELS and
# SKIP_RETURN_CODE values predate the parallel-safety block and must not be
# overwritten by a later `set_tests_properties` edit.
EXPECTED_BASELINE_PROPERTIES = {
    "cpu_family_mutation": {"TIMEOUT": 1200},
    "cpu_exception_mutation": {"TIMEOUT": 1200},
    "cpu_memory_rmw_mutation": {"TIMEOUT": 1800},
    "cpu_timing_mutation": {"TIMEOUT": 1200},
    "helper_mutation_gate": {"TIMEOUT": 1200,
                             "LABELS": ["hooks", "mutation"]},
    "image_mutation_gate": {"TIMEOUT": 1200,
                            "LABELS": ["hooks", "mutation"]},
    "smd_decode_mutation_gate": {"TIMEOUT": 1200,
                                 "LABELS": ["hooks", "mutation"]},
    "mdx_decode_mutation_gate": {"TIMEOUT": 1200,
                                 "LABELS": ["hooks", "mutation"]},
    "bus_window_mutation_gate": {"TIMEOUT": 1200,
                                 "LABELS": ["hooks", "mutation"]},
    "vector_baseline_mutation": {"TIMEOUT": 600},
    "z80_toolchain": {"TIMEOUT": 120, "SKIP_RETURN_CODE": 77},
    "z80_toolchain_negative_control": {"TIMEOUT": 120, "SKIP_RETURN_CODE": 77},
    "z80_original_rom_pipeline": {"TIMEOUT": 120, "SKIP_RETURN_CODE": 77},
    "mapper_scenario_contract": {"TIMEOUT": 120},
    "battery_save_admission": {"TIMEOUT": 120},
    "mapper_fixture_admission": {"TIMEOUT": 120},
    "installed_consumer": {"TIMEOUT": 120},
    "no_lgpl_in_install": {"TIMEOUT": 120},
    "ym_nuked_compare": {"TIMEOUT": 600, "LABELS": ["fm-compare"],
                         "SKIP_RETURN_CODE": 77},
    "phase3_report_contract": {"TIMEOUT": 600},
    "corpus_checkpoint_record": {"TIMEOUT": 60},
    "performance_baseline_contract": {
        "TIMEOUT": 900, "SKIP_RETURN_CODE": 77,
        "LABELS": ["performance", "performance-live"]},
    "benchmark_contract": {"TIMEOUT": 180},
    "independent_game_admission": {"TIMEOUT": 1800, "SKIP_RETURN_CODE": 77,
                                   "LABELS": ["mame"]},
    "independent_game_consumer": {"TIMEOUT": 1800, "SKIP_RETURN_CODE": 77,
                                  "LABELS": ["mame"]},
}

TRUTHY = frozenset({"1", "ON", "TRUE", "YES"})


def normalize_locks(value):
    """CTest emits RESOURCE_LOCK as a list; the CMake source spells it with `;`."""
    if value is None:
        return ()
    if isinstance(value, str):
        value = value.split(";")
    if not isinstance(value, (list, tuple)):
        return None
    return tuple(part for part in value if part)


def roster_from_json(payload):
    """Map test name to its property map from `ctest -N --show-only=json-v1`."""
    document = json.loads(payload)
    roster = {}
    for entry in document["tests"]:
        roster[entry["name"]] = {
            prop["name"]: prop.get("value") for prop in entry.get("properties", [])
        }
    return roster


def cache_value(build, key):
    cache = pathlib.Path(build) / "CMakeCache.txt"
    if not cache.is_file():
        return None
    for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
        name, separator, value = line.partition(":")
        if separator and name == key:
            return value.partition("=")[2]
    return None


def build_identity(build):
    """Return (is_apple, tools_enabled) for the configured build."""
    system = (cache_value(build, "CMAKE_SYSTEM_NAME")
              or cache_value(build, "CMAKE_HOST_SYSTEM_NAME"))
    if system:
        apple = system == "Darwin"
    else:
        host_apple = cache_value(build, "CMAKE_HOST_APPLE")
        if host_apple is not None:
            apple = host_apple.upper() in TRUTHY
        else:
            apple = platform.system() == "Darwin"
    tools = cache_value(build, "GENEWHIP_BUILD_TOOLS")
    tools_enabled = True if tools is None else tools.upper() in TRUTHY
    return apple, tools_enabled


def validate_roster(roster, *, apple, tools_enabled):
    """Return named problems for a parsed roster; an empty list means pass."""
    problems = []
    for name, expected in EXPECTED_PROPERTIES.items():
        properties = roster.get(name)
        if properties is None:
            if name in APPLE_ONLY_TESTS and not apple:
                continue
            if name in APPLE_ONLY_TESTS and not tools_enabled:
                continue
            problems.append(f"test-missing:{name}")
            continue
        for property_name, expected_value in expected.items():
            if property_name not in properties:
                problems.append(f"property-missing:{name}:{property_name}")
                continue
            actual = properties[property_name]
            if property_name == "RUN_SERIAL":
                if actual is not True and actual != "TRUE":
                    problems.append(f"property-wrong:{name}:RUN_SERIAL")
            elif property_name == "RESOURCE_LOCK":
                if normalize_locks(actual) != normalize_locks(expected_value):
                    problems.append(f"property-wrong:{name}:RESOURCE_LOCK")
            elif actual != expected_value:
                problems.append(f"property-wrong:{name}:{property_name}")
    for name, expected in EXPECTED_BASELINE_PROPERTIES.items():
        properties = roster.get(name)
        if properties is None:
            continue
        for property_name, expected_value in expected.items():
            if property_name not in properties:
                problems.append(
                    f"baseline-property-missing:{name}:{property_name}")
                continue
            actual = properties[property_name]
            if property_name == "TIMEOUT":
                try:
                    matched = float(actual) == float(expected_value)
                except (TypeError, ValueError):
                    matched = False
            elif property_name == "SKIP_RETURN_CODE":
                try:
                    matched = int(actual) == int(expected_value)
                except (TypeError, ValueError):
                    matched = False
            elif property_name == "LABELS":
                matched = ([str(label) for label in (actual or [])]
                           == [str(label) for label in expected_value])
            else:
                matched = actual == expected_value
            if not matched:
                problems.append(
                    f"baseline-property-wrong:{name}:{property_name}")
    return problems


def load_roster(build, ctest="ctest"):
    completed = subprocess.run(
        [ctest, "--test-dir", str(build), "-N", "--show-only=json-v1"],
        check=True, capture_output=True, text=True, timeout=120)
    return roster_from_json(completed.stdout)


def synthetic_roster():
    """A roster that satisfies EXPECTED_PROPERTIES, shaped like the ctest JSON."""
    roster = {}
    for name, expected in EXPECTED_PROPERTIES.items():
        properties = {}
        for property_name, value in expected.items():
            if property_name == "RESOURCE_LOCK":
                properties[property_name] = list(normalize_locks(value))
            else:
                properties[property_name] = value
        roster[name] = properties
    for name, expected in EXPECTED_BASELINE_PROPERTIES.items():
        properties = roster.setdefault(name, {})
        for property_name, value in expected.items():
            properties[property_name] = (
                list(value) if property_name == "LABELS" else value)
    return roster


def self_test():
    """Negative controls over synthetic rosters; prints one line per control."""
    baseline = synthetic_roster()
    checks = [
        ("complete roster passes",
         validate_roster(baseline, apple=True, tools_enabled=True) == []),
    ]

    string_serial = json.loads(json.dumps(baseline))
    string_serial["cpu_family_mutation"]["RUN_SERIAL"] = "TRUE"
    checks.append(("RUN_SERIAL string form accepted",
                   validate_roster(string_serial, apple=True, tools_enabled=True) == []))

    missing_property = json.loads(json.dumps(baseline))
    del missing_property["z80_toolchain"]["RESOURCE_LOCK"]
    checks.append(("missing RESOURCE_LOCK rejected",
                   "property-missing:z80_toolchain:RESOURCE_LOCK"
                   in validate_roster(missing_property, apple=True, tools_enabled=True)))

    missing_serial = json.loads(json.dumps(baseline))
    del missing_serial["performance_baseline_contract"]["RUN_SERIAL"]
    checks.append(("missing RUN_SERIAL rejected",
                   "property-missing:performance_baseline_contract:RUN_SERIAL"
                   in validate_roster(missing_serial, apple=True, tools_enabled=True)))

    wrong_lock = json.loads(json.dumps(baseline))
    wrong_lock["ym_nuked_compare"]["RESOURCE_LOCK"] = ["gw-performance"]
    checks.append(("wrong lock value rejected",
                   "property-wrong:ym_nuked_compare:RESOURCE_LOCK"
                   in validate_roster(wrong_lock, apple=True, tools_enabled=True)))

    missing_test = json.loads(json.dumps(baseline))
    del missing_test["installed_consumer"]
    checks.append(("missing test rejected",
                   "test-missing:installed_consumer"
                   in validate_roster(missing_test, apple=True, tools_enabled=True)))

    missing_timeout = json.loads(json.dumps(baseline))
    del missing_timeout["installed_consumer"]["TIMEOUT"]
    checks.append(("missing baseline TIMEOUT rejected",
                   "baseline-property-missing:installed_consumer:TIMEOUT"
                   in validate_roster(missing_timeout, apple=True, tools_enabled=True)))

    changed_timeout = json.loads(json.dumps(baseline))
    changed_timeout["performance_baseline_contract"]["TIMEOUT"] = 60
    checks.append(("changed baseline TIMEOUT rejected",
                   "baseline-property-wrong:performance_baseline_contract:TIMEOUT"
                   in validate_roster(changed_timeout, apple=True, tools_enabled=True)))

    non_apple = json.loads(json.dumps(baseline))
    for name in APPLE_ONLY_TESTS:
        del non_apple[name]
    checks.append(("APPLE-only absence accepted off APPLE",
                   validate_roster(non_apple, apple=False, tools_enabled=True) == []))
    checks.append(("APPLE-only absence rejected on APPLE",
                   "test-missing:benchmark_contract"
                   in validate_roster(non_apple, apple=True, tools_enabled=True)))
    checks.append(("APPLE-only absence accepted without tools",
                   validate_roster(non_apple, apple=True, tools_enabled=False) == []))

    failures = 0
    for label, passed in checks:
        if not passed:
            failures += 1
        print(f"self-test {'PASS' if passed else 'FAIL'}: {label}")
    return 1 if failures else 0


BUILD = None

TEMP_DIR_SOURCES = (
    ROOT / "tests/evidence/benchmark_contract.py",
    ROOT / "tests/evidence/independent_game_admission.py",
)


def temporary_directories(path):
    """Return ``(prefix, dir_expression)`` for every TemporaryDirectory call."""
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        name = (function.attr if isinstance(function, ast.Attribute)
                else getattr(function, "id", ""))
        if name != "TemporaryDirectory":
            continue
        prefix = None
        directory = None
        for keyword in node.keywords:
            if keyword.arg == "prefix" and isinstance(keyword.value, ast.Constant):
                prefix = keyword.value.value
            elif keyword.arg == "dir":
                directory = ast.get_source_segment(text, keyword.value)
        calls.append((prefix, directory))
    return calls


class CTestPropertiesContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.apple, cls.tools_enabled = build_identity(BUILD)

    def test_configured_roster_keeps_audited_properties(self):
        roster = load_roster(BUILD)
        problems = validate_roster(
            roster, apple=self.apple, tools_enabled=self.tools_enabled)
        self.assertEqual(problems, [], "ctest-properties: " + ", ".join(problems))

    def test_repository_root_temp_directories_are_not_reintroduced(self):
        # The mutation gates copy `git ls-files --others`, so a temporary
        # directory at the repository root can vanish mid-copy. Every explicit
        # `dir=` must resolve under the gitignored build tree instead.
        namespace = {"ROOT": ROOT, "root": ROOT, "adapter_root": ROOT / "build"}
        build_root = ROOT / "build"
        for path in TEMP_DIR_SOURCES:
            for prefix, expression in temporary_directories(path):
                if expression is None:
                    continue
                with self.subTest(path=path.name, prefix=prefix):
                    resolved = pathlib.Path(eval(
                        expression, {"__builtins__": {}}, dict(namespace)))
                    self.assertNotEqual(resolved, ROOT,
                                        f"repo-root-temp-dir:{prefix}")
                    self.assertTrue(
                        resolved == build_root or build_root in resolved.parents,
                        f"temp-dir-outside-build:{prefix}:{resolved}")
        benchmark = dict(temporary_directories(TEMP_DIR_SOURCES[0]))
        self.assertIn("gw-control-adapter-", benchmark,
                      "benchmark-adapter-temp-dir-missing")
        self.assertIsNotNone(benchmark["gw-control-adapter-"],
                             "benchmark-adapter-temp-dir-at-host-root")
        admission = dict(temporary_directories(TEMP_DIR_SOURCES[1]))
        self.assertIn(".gw-admission-", admission,
                      "admission-temp-dir-missing")
        self.assertIsNone(admission[".gw-admission-"],
                          "admission-temp-dir-unexpected-dir")
        self.assertIn(".gw-consumer-", admission,
                      "consumer-temp-dir-missing")
        self.assertIsNotNone(admission[".gw-consumer-"],
                             "consumer-temp-dir-not-under-build")

    def test_self_test_controls_reject_mutations(self):
        self.assertEqual(self_test(), 0)


def main(argv=None):
    global BUILD
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", default=DEFAULT_BUILD,
                        help="configured CTest build directory (default: %(default)s)")
    parser.add_argument("--self-test", action="store_true",
                        help="run the synthetic negative controls and exit")
    args, remaining = parser.parse_known_args(argv)
    if args.self_test:
        return self_test()
    build = pathlib.Path(args.build)
    if not build.is_absolute():
        build = ROOT / build
    if not (build / "CTestTestfile.cmake").is_file():
        print(f"ctest-properties: FAIL: no configured CTest build at {build}",
              file=sys.stderr)
        return 1
    BUILD = build
    program = unittest.main(argv=[sys.argv[0], *remaining], exit=False, verbosity=2)
    return 0 if program.result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
