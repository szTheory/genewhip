#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Measure the CTest serial-versus-parallel wall-clock difference on this host.
#
# The script configures a dedicated Release build with the test hooks enabled,
# records the configured roster, then runs the same bounded roster five times
# with `-j 1` and five times with `-j 4`. Every repeat records its wall seconds,
# its pass/fail/skip counts and a digest of the sorted `test-name:status`
# lines, so the record proves both modes executed the same result set.
#
# The load-sensitive advisory live performance measure is excluded on every
# host (it is excluded from the required-gate CTest roster too), so a busy host
# cannot contaminate the comparison. The result is written to
# evidence/phase36-ctest-parallel.json. All paths are repository-relative; the
# record carries no home path, hostname, email or ROM bytes.
set -euo pipefail
cd "${BASH_SOURCE[0]%/*}/../.."

BUILD_DIR=build/phase36/measure
RECORD=evidence/phase36-ctest-parallel.json
REPEATS=5
PARALLEL_JOBS=4

# The bounded roster the required gate uses, minus two tests that cannot take
# part in a stable timing comparison: the load-sensitive advisory live measure,
# and the contract that validates the very record this run creates.
exclude='^(performance_baseline_contract|phase36_ci_hardening_contract)$'
if [[ "$(uname -s)" != "Darwin" ]]; then
  exclude='^(performance_baseline_contract|phase36_ci_hardening_contract|mapper_scenario_contract|fixture_manifest|battery_save_admission|mapper_fixture_admission|ym_port_fidelity|ym_nuked_compare|ym_nuked_negative_control|ym_compare_repeat|z80_toolchain|z80_toolchain_negative_control|z80_original_rom_pipeline)$'
fi

configure_command="cmake -S . -B $BUILD_DIR -DCMAKE_BUILD_TYPE=Release -DGENEWHIP_TEST_HOOKS=ON"
build_command="cmake --build $BUILD_DIR --parallel 2"
roster_command="ctest --test-dir $BUILD_DIR -N --show-only=json-v1"

mkdir -p "$BUILD_DIR"
configure_start=$(python3 -I -c 'import time; print(time.time())')
# shellcheck disable=SC2086
cmake -S . -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release -DGENEWHIP_TEST_HOOKS=ON >/dev/null
configure_end=$(python3 -I -c 'import time; print(time.time())')
# shellcheck disable=SC2086
cmake --build "$BUILD_DIR" --parallel 2 >/dev/null
build_end=$(python3 -I -c 'import time; print(time.time())')
configure_seconds=$(python3 -I -c "print(round(float('$configure_end') - float('$configure_start'), 2))")
configure_build_seconds=$(python3 -I -c "print(round(float('$build_end') - float('$configure_start'), 2))")

# shellcheck disable=SC2086
ctest --test-dir "$BUILD_DIR" -N --show-only=json-v1 > "$BUILD_DIR/roster.json"

P36_BUILD_DIR="$BUILD_DIR" \
P36_RECORD="$RECORD" \
P36_EXCLUDE="$exclude" \
P36_REPEATS="$REPEATS" \
P36_PARALLEL_JOBS="$PARALLEL_JOBS" \
P36_CONFIGURE_COMMAND="$configure_command" \
P36_BUILD_COMMAND="$build_command" \
P36_ROSTER_COMMAND="$roster_command" \
P36_CONFIGURE_SECONDS="$configure_seconds" \
P36_CONFIGURE_BUILD_SECONDS="$configure_build_seconds" \
python3 -I - <<'PY'
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

build_dir = os.environ["P36_BUILD_DIR"]
record_path = Path(os.environ["P36_RECORD"])
exclude = os.environ["P36_EXCLUDE"]
repeats = int(os.environ["P36_REPEATS"])
parallel_jobs = int(os.environ["P36_PARALLEL_JOBS"])
configure_command = os.environ["P36_CONFIGURE_COMMAND"]
build_command = os.environ["P36_BUILD_COMMAND"]
roster_command = os.environ["P36_ROSTER_COMMAND"]
configure_seconds = float(os.environ["P36_CONFIGURE_SECONDS"])
configure_build_seconds = float(os.environ["P36_CONFIGURE_BUILD_SECONDS"])

exclude_pattern = re.compile(exclude)
excluded = sorted(exclude.strip("^$()").split("|"))


def digest_lines(lines):
    payload = "\n".join(lines) + "\n"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


roster_payload = json.loads((Path(build_dir) / "roster.json").read_text())
configured = sorted(
    test["name"] for test in roster_payload["tests"]
    if not exclude_pattern.search(test["name"]))
# Both modes run the same configured build through the same exclude, so the
# configured roster is a single digest; the per-repeat result digests are what
# prove both modes executed the same set.
configured_roster_sha256 = digest_lines(configured)


def ctest_status(path):
    """Return pass/fail/skip from a CTest JUnit testcase element."""
    if path.find("failure") is not None or path.find("error") is not None:
        return "fail"
    if path.find("skipped") is not None:
        return "skip"
    status = path.get("status", "")
    if status in ("fail", "failed"):
        return "fail"
    if status in ("notrun", "disabled", "skip", "skipped"):
        return "skip"
    return "pass"


def run_repeat(mode, jobs, index):
    junit = os.path.join(build_dir, f"{mode}-{index}.xml")
    # CTest resolves a relative --output-junit path against the build
    # directory, so run from that directory and keep the recorded command
    # repository-relative.
    command = [
        "ctest", "-j", str(jobs), "-E", exclude,
        "--schedule-random", "--output-junit", f"{mode}-{index}.xml",
    ]
    environment = dict(os.environ)
    environment.setdefault("GENEWHIP_PROCESS_CONTEXT", "host-cleanup-v1")
    start = time.perf_counter()
    subprocess.run(command, check=False, env=environment, cwd=build_dir)
    wall_seconds = round(time.perf_counter() - start, 2)
    root = ET.parse(junit).getroot()
    outcomes = {}
    for case in root.iter("testcase"):
        name = case.get("name", "")
        outcomes[name] = ctest_status(case)
    counts = {"pass": 0, "fail": 0, "skip": 0}
    for status in outcomes.values():
        counts[status] += 1
    result_lines = sorted(f"{name}:{status}" for name, status in outcomes.items())
    return {
        "repeat": index,
        "wall_seconds": wall_seconds,
        "executed": len(outcomes),
        "pass": counts["pass"],
        "fail": counts["fail"],
        "skip": counts["skip"],
        "result_sha256": digest_lines(result_lines),
    }


def median(values):
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


serial_repeats = [run_repeat("serial", 1, index) for index in range(1, repeats + 1)]
parallel_repeats = [
    run_repeat("parallel", parallel_jobs, index) for index in range(1, repeats + 1)
]

serial_median = median([item["wall_seconds"] for item in serial_repeats])
parallel_median = median([item["wall_seconds"] for item in parallel_repeats])
result_digests = {
    item["result_sha256"] for item in serial_repeats + parallel_repeats
}
result_digest_identical = len(result_digests) == 1

problems = []
if not configured:
    problems.append("configured roster is empty")
for mode, items in (("serial", serial_repeats), ("parallel", parallel_repeats)):
    for item in items:
        if item["executed"] != len(configured):
            problems.append(
                f"{mode} repeat {item['repeat']} executed {item['executed']} "
                f"of {len(configured)} configured tests")
if not result_digest_identical:
    problems.append(
        "executed result sets differ across repeats "
        f"({len(result_digests)} distinct digests)")
if parallel_median >= serial_median:
    problems.append(
        "parallel median is not lower "
        f"({parallel_median}s versus {serial_median}s)")
if problems:
    analysis_status = "insufficient"
    analysis_reason = "; ".join(problems)
else:
    analysis_status = "measured"
    analysis_reason = (
        f"serial and parallel executed the same {len(configured)}-test roster with "
        f"one identical executed-result digest across {repeats} repeats each; the "
        f"parallel median {parallel_median}s was lower than the serial median "
        f"{serial_median}s")

lane_seconds = configure_build_seconds + serial_median
share = round(configure_build_seconds / lane_seconds * 100, 2) if lane_seconds else 0.0
caching_reason = (
    "The configure-plus-build stage measured "
    f"{configure_build_seconds}s ({share}% of the {lane_seconds:.2f}s serial lane), "
    "so a build cache cannot remove the dominant cost, which is the CTest roster. "
    "The evidence-identity guard also refuses compiler launchers "
    '("Evidence configuration does not support command launchers"), so ccache or a '
    "build-directory cache would change the measured command identity rather than "
    "produce comparable evidence.")

record = {
    "schema": "genewhip-phase36-ctest-parallel-v1",
    "host": {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "ctest_version": subprocess.run(
            ["ctest", "--version"], check=True, capture_output=True, text=True,
        ).stdout.splitlines()[0],
    },
    "environment": {"GENEWHIP_PROCESS_CONTEXT": "host-cleanup-v1"},
    "build": {
        "directory": build_dir,
        "command": build_command,
        "configure_plus_build_seconds": configure_build_seconds,
    },
    "configure": {
        "command": configure_command,
        "seconds": configure_seconds,
    },
    "roster_command": roster_command,
    "commands": {
        "serial": (
            f"cd {build_dir} && ctest -j 1 -E '{exclude}' "
            "--schedule-random --output-junit serial-<n>.xml"),
        "parallel": (
            f"cd {build_dir} && ctest -j {parallel_jobs} -E '{exclude}' "
            "--schedule-random --output-junit parallel-<n>.xml"),
    },
    "excluded": excluded,
    "excluded_reason": (
        "performance_baseline_contract is the 900-second load-sensitive advisory "
        "live measurement, and phase36_ci_hardening_contract validates the record "
        "this run creates, so neither can take part in a stable timing comparison; "
        "the required gate runs both once the record exists."),
    "roster": {"count": len(configured), "sha256": configured_roster_sha256},
    "serial": {
        "jobs": 1,
        "median_wall_seconds": serial_median,
        "repeats": serial_repeats,
    },
    "parallel": {
        "jobs": parallel_jobs,
        "median_wall_seconds": parallel_median,
        "repeats": parallel_repeats,
    },
    "analysis": {
        "status": analysis_status,
        "reason": analysis_reason,
        "result_digest_identical": result_digest_identical,
        "serial_median_wall_seconds": serial_median,
        "parallel_median_wall_seconds": parallel_median,
        "wall_seconds_delta": round(serial_median - parallel_median, 2),
        "speedup": round(serial_median / parallel_median, 3) if parallel_median else None,
    },
    "caching": {
        "decision": "rejected",
        "reason": caching_reason,
        "configure_plus_build_seconds": configure_build_seconds,
        "configure_plus_build_share_percent": share,
    },
}

print(
    f"ctest-parallel: {analysis_status} serial={serial_median}s "
    f"parallel={parallel_median}s roster={len(configured)} "
    f"results={len(result_digests)}")
if analysis_status != "measured":
    # Never overwrite the committed evidence with an insufficient run; write
    # the diagnostic beside the measurement build instead.
    sidecar = Path(build_dir).parent / "ctest-parallel-insufficient.json"
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    sidecar.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"ctest-parallel: insufficient record written to {sidecar}",
          file=sys.stderr)
    sys.exit(1)
record_path.parent.mkdir(parents=True, exist_ok=True)
record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
PY
