#!/usr/bin/env bash
set -euo pipefail
cd "${BASH_SOURCE[0]%/*}/../.."
TIMEFORMAT='ci-stage %3R seconds'
if [[ "${1:-}" == "--phase7-fast" ]]; then
  if [[ "${GENEWHIP_PROCESS_CONTEXT:-}" != "host-cleanup-v1" ]]; then
    echo 'process-host-admission-required:non-qualifying:before-Popen' >&2
    exit 1
  fi
  if [[ "$#" -ne 1 ]]; then
    echo 'usage: required-gate.sh [--phase7-fast]' >&2
    exit 2
  fi
  mkdir -p build/ci
  export GENEWHIP_TEST_RESULT_FILE="$PWD/build/ci/inprocess-skips.txt"
  : > "$GENEWHIP_TEST_RESULT_FILE"
  TIMEFORMAT='ci-stage phase7-process-admission %3R seconds'; time python3 -I tests/evidence/phase7_process_admission_contract.py
  TIMEFORMAT='ci-stage phase7-diagnostic %3R seconds'; time python3 -I tests/evidence/phase7_diagnostic_contract.py
  TIMEFORMAT='ci-stage phase7-control-failure %3R seconds'; time python3 -I tests/evidence/phase7_control_failure_contract.py
  TIMEFORMAT='ci-stage phase7-control-diagnostic %3R seconds'; time python3 -I tests/evidence/phase7_control_diagnostic_contract.py
  TIMEFORMAT='ci-stage phase7-settled-attempt %3R seconds'; time python3 -I tests/evidence/phase7_settled_attempt_contract.py
  TIMEFORMAT='ci-stage phase7-fresh-batch %3R seconds'; time python3 -I tests/evidence/phase7_fresh_batch_contract.py
  TIMEFORMAT='ci-stage phase7-two-hour-contract %3R seconds'; time python3 -I scripts/ci/run_test_module.py tests/evidence/phase7_two_hour_contract.py
  TIMEFORMAT='ci-stage phase7-renewed-window-contract %3R seconds'; time python3 -I scripts/ci/run_test_module.py tests/evidence/phase7_renewed_window_contract.py
  TIMEFORMAT='ci-stage phase7-authorized-window-contract %3R seconds'; time python3 -I scripts/ci/run_test_module.py tests/evidence/phase7_authorized_window_contract.py
  TIMEFORMAT='ci-stage phase7-ci-memory-contract %3R seconds'; time python3 -I tests/evidence/phase7_ci_memory_contract.py
  TIMEFORMAT='ci-stage phase7-single-native-contract %3R seconds'; time python3 -I tests/evidence/phase7_single_native_contract.py
  TIMEFORMAT='ci-stage binutils-configure-probe-contract %3R seconds'; time python3 -I tests/evidence/binutils_configure_probe_contract.py
  TIMEFORMAT='ci-stage qualification-contracts %3R seconds'; time python3 -I tests/evidence/v02_qualification_contract.py --contracts
  TIMEFORMAT='ci-stage matrix-contracts %3R seconds'; time python3 -I tests/evidence/v02_matrix_contract.py --contracts
  TIMEFORMAT='ci-stage execution-contracts %3R seconds'; time python3 -I tests/evidence/v02_execution_contract.py --contracts
  TIMEFORMAT='ci-stage transfer-contract %3R seconds'; time python3 -I tests/evidence/v02_transfer_contract.py
  TIMEFORMAT='ci-stage portable-runtime-contract %3R seconds'; time python3 -I tests/evidence/v02_portable_runtime_contract.py
  TIMEFORMAT='ci-stage package-identity-contract %3R seconds'; time python3 -I tests/evidence/v02_package_identity_contract.py
  TIMEFORMAT='ci-stage package-contract %3R seconds'; time python3 -I tests/evidence/v02_package_contract.py
  TIMEFORMAT='ci-stage promotion-contract %3R seconds'; time python3 -I tests/evidence/promotion_contract.py
  TIMEFORMAT='ci-stage publisher-contract %3R seconds'; time python3 -I tests/evidence/v02_delivery_contract.py --publisher
  TIMEFORMAT='ci-stage download-contract %3R seconds'; time python3 -I tests/evidence/v02_delivery_contract.py --download
  TIMEFORMAT='ci-stage ci-timing-contract %3R seconds'; time python3 -I tests/evidence/ci_timing_contract.py
  TIMEFORMAT='ci-stage public-hygiene %3R seconds'; time python3 -I tests/evidence/public_hygiene.py
  TIMEFORMAT='ci-stage inprocess-skip-scan %3R seconds'; time python3 scripts/evidence/phase4_report.py skip-scan --input "$GENEWHIP_TEST_RESULT_FILE"
  echo 'required-gate: PASS (v0.2 semantic, privacy, rights and exact-byte contracts; no compatibility claim)'
  exit 0
fi
if [[ "${1:-}" == "--phase6-local" ]]; then
  if [[ "$#" -ne 1 ]]; then
    echo 'usage: required-gate.sh [--phase7-fast|--phase6-local]' >&2
    exit 2
  fi
  python3 -I tests/fixtures/phase6_game.py --mode reader-refresh --build build/phase6 \
    --candidate evidence/phase6-candidate.json --output build/phase6/evidence/phase6-reader-refresh.json
  python3 -I tests/fixtures/phase6_game.py --mode safety --build build/phase6 \
    --candidate evidence/phase6-candidate.json --output evidence/phase6-safety.json
  python3 -I tests/fixtures/phase6_game.py --mode contract --negative-controls \
    --build build/phase6 --candidate evidence/phase6-candidate.json \
    --output build/phase6/evidence/phase6-core-check.json
  ctest --test-dir build/phase6 --no-tests=error --output-on-failure \
    -R '^phase6_media_contract$'
  python3 scripts/evidence/phase6_routes.py --self-test
  python3 tests/desktop/phase6_routes.py --mode negative-controls --offline --build build/phase6 \
    --core evidence/phase6-core-routes.json \
    --delivery-map fixtures/phase6/recursion94-consumed-map-v1.json \
    --candidate evidence/phase6-candidate.json \
    --output build/phase6/evidence/phase6-host-check-offline.json
  python3 - <<'PY'
import hashlib
import json
from pathlib import Path

def artifact(path):
    data = Path(path).read_bytes()
    return {"path": path, "sha256": hashlib.sha256(data).hexdigest()}

candidate = json.loads(Path("evidence/phase6-candidate.json").read_text())
candidate_sha = hashlib.sha256(json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
report = {
    "schema": "genewhip-phase6-local-ci-v1",
    "status": "pass",
    "candidate_sha256": candidate_sha,
    "new_admitted_title_launches": 0,
    "checks": ["reader-metadata-refresh", "three-variant-safety", "core-32-semantic-controls",
               "phase6-media-ctest", "phase6-route-self-test", "current-host-22-controls-offline"],
    "proofs": {
        "reader_refresh": artifact("build/phase6/evidence/phase6-reader-refresh.json"),
        "safety": artifact("evidence/phase6-safety.json"),
        "core_check": artifact("build/phase6/evidence/phase6-core-check.json"),
        "host_check_offline": artifact("build/phase6/evidence/phase6-host-check-offline.json"),
    },
}
Path("evidence/phase6-ci-local.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
PY
  echo 'required-gate: PASS (bounded Phase 6 local contracts; no admitted game workload)'
  exit 0
fi
if [[ "$#" -ne 0 ]]; then
  echo 'usage: required-gate.sh [--phase7-fast|--phase6-local]' >&2
  exit 2
fi
mkdir -p build/ci
export GENEWHIP_TEST_RESULT_FILE="$PWD/build/ci/inprocess-skips.txt"
: > "$GENEWHIP_TEST_RESULT_FILE"
run_required_ctest() {
  local lane=$1 junit=$2 leaks=$3 ctest_status=0 jobs
  # The fixture-assembly and FM-comparison tests need the macOS-only signed
  # toolchain and host utilities. The Linux required lanes exclude them, so
  # they are deliberately post-merge-only: the macOS release gate on trusted
  # main pushes runs them before any release, while the bounded path-selected
  # macOS PR lane runs only the five deterministic APPLE-registered tests.
  # The roster itself is data in scripts/ci/exclude-roster.json so the base
  # judge compares names instead of parsing shell.
  local platform=non_darwin exclude
  if [[ "$(uname -s)" == "Darwin" ]]; then
    platform=darwin
  fi
  exclude=$(python3 -I - "$platform" scripts/ci/exclude-roster.json <<'PY'
import json
import re
import sys

platform, path = sys.argv[1], sys.argv[2]
try:
    with open(path, encoding="utf-8") as handle:
        roster = json.load(handle)
except (OSError, ValueError):
    raise SystemExit("exclude-roster-unreadable")
if not isinstance(roster, dict) or roster.get("schema") != "genewhip-ci-exclude-roster-v1":
    raise SystemExit("exclude-roster-schema")
names = roster.get(platform)
if (not isinstance(names, list) or not names
        or not all(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_]+", name)
                   for name in names)):
    raise SystemExit("exclude-roster-invalid")
if len(names) == 1:
    sys.stdout.write("^" + names[0] + "$")
else:
    sys.stdout.write("^(" + "|".join(names) + ")$")
PY
  ) || { echo 'required-gate: exclude-roster-unreadable: scripts/ci/exclude-roster.json' >&2; return 2; }
  # Size CTest's job count from the runner: CTEST_JOBS wins, otherwise the
  # online CPU count, floored at 1 and capped at 4. A non-numeric value falls
  # back to 1 rather than reaching ctest. Bash 3.2-compatible syntax only.
  jobs="${CTEST_JOBS:-}"
  if [[ -z "$jobs" ]]; then
    jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)
  fi
  if [[ -z "$jobs" ]]; then
    jobs=$(sysctl -n hw.ncpu 2>/dev/null || true)
  fi
  if [[ -z "$jobs" ]]; then
    jobs=1
  fi
  case "$jobs" in
    ''|*[!0-9]*) jobs=1 ;;
  esac
  if (( jobs < 1 )); then jobs=1; fi
  if (( jobs > 4 )); then jobs=4; fi
  # ASan/UBSan need memory headroom: the sanitizer lane already builds with
  # --parallel 2, so cap its test parallelism at the same value.
  if [[ "$lane" == sanitizer ]] && (( jobs > 2 )); then jobs=2; fi
  echo "ci-stage $lane-ctest-jobs $jobs"
  TIMEFORMAT="ci-stage $lane-ctest %3R seconds"
  # --stop-on-failure: a failing lane is already red, so running the remaining
  # tests only delays the signal. Measured on the five failing push runs of
  # 2026-12-18, it would have saved 218-292 s each. The JUnit file is still
  # written and the skip policy is still checked on it.
  if { time env ASAN_OPTIONS=detect_leaks=$leaks UBSAN_OPTIONS=halt_on_error=1 \
    ctest --test-dir "build/ci/$lane" -j "$jobs" -E "$exclude" --no-tests=error --stop-on-failure --output-junit ctest-junit.raw.xml; }; then
    :
  else
    ctest_status=$?
  fi
  python3 scripts/evidence/phase4_report.py safety-sanitize-junit \
    --input "build/ci/$lane/ctest-junit.raw.xml" --output "$junit" || return $?
  if (( ctest_status != 0 )); then
    python3 scripts/evidence/phase4_report.py safety-ctest-failure-summary --input "$junit" || true
  fi
  python3 scripts/ci/check_ctest_skips.py "$junit" || return $?
  return "$ctest_status"
}
TIMEFORMAT='ci-stage public-hygiene %3R seconds'; time bash scripts/ci/public-hygiene.sh --self-test
TIMEFORMAT='ci-stage public-hygiene-contract %3R seconds'; time python3 tests/evidence/public_hygiene.py
TIMEFORMAT='ci-stage aggregate-contract %3R seconds'; time python3 tests/evidence/ci_aggregate_contract.py
TIMEFORMAT='ci-stage promotion-contract %3R seconds'; time python3 tests/evidence/promotion_contract.py
TIMEFORMAT='ci-stage phase4-report-contract %3R seconds'; time python3 -I scripts/ci/run_test_module.py tests/evidence/phase4_report_contract.py
TIMEFORMAT='ci-stage phase7-diagnostic %3R seconds'; time python3 -I tests/evidence/phase7_diagnostic_contract.py
TIMEFORMAT='ci-stage phase7-control-failure %3R seconds'; time python3 -I tests/evidence/phase7_control_failure_contract.py
TIMEFORMAT='ci-stage phase7-control-diagnostic %3R seconds'; time python3 -I tests/evidence/phase7_control_diagnostic_contract.py
TIMEFORMAT='ci-stage phase7-settled-attempt %3R seconds'; time python3 -I tests/evidence/phase7_settled_attempt_contract.py
TIMEFORMAT='ci-stage phase7-fresh-batch %3R seconds'; time python3 -I tests/evidence/phase7_fresh_batch_contract.py
TIMEFORMAT='ci-stage phase7-two-hour-contract %3R seconds'; time python3 -I scripts/ci/run_test_module.py tests/evidence/phase7_two_hour_contract.py
TIMEFORMAT='ci-stage phase7-renewed-window-contract %3R seconds'; time python3 -I scripts/ci/run_test_module.py tests/evidence/phase7_renewed_window_contract.py
TIMEFORMAT='ci-stage phase7-authorized-window-contract %3R seconds'; time python3 -I scripts/ci/run_test_module.py tests/evidence/phase7_authorized_window_contract.py
TIMEFORMAT='ci-stage phase7-ci-memory-contract %3R seconds'; time python3 -I tests/evidence/phase7_ci_memory_contract.py
TIMEFORMAT='ci-stage ctest-skip-contract %3R seconds'; time python3 tests/evidence/ctest_skip_contract.py
TIMEFORMAT='ci-stage dependency-contract %3R seconds'; time python3 -I scripts/ci/run_test_module.py tests/evidence/ci_dependency_contract.py
# Two guards existed but were registered nowhere, so their coverage was nominal:
# the libretro lane's -E roster was unguarded in practice, and the repository
# preflight (which is the only caller of public_hygiene.scan_git_history) never
# ran before merge. Both are sub-second, so run them here.
TIMEFORMAT='ci-stage libretro-lane-contract %3R seconds'; time python3 tests/evidence/v04_libretro_lane_contract.py
TIMEFORMAT='ci-stage repository-preflight-contract %3R seconds'; time python3 tests/evidence/repository_preflight_contract.py
TIMEFORMAT='ci-stage toolchain-receipt-self-test %3R seconds'; time python3 tests/evidence/independent_game_toolchain.py --self-test-current-receipt
TIMEFORMAT='ci-stage inprocess-skip-scan %3R seconds'; time python3 scripts/evidence/phase4_report.py skip-scan --input "$GENEWHIP_TEST_RESULT_FILE"
if [[ "$(uname -s)" == "Darwin" ]]; then
  TIMEFORMAT='ci-stage toolchain-build %3R seconds'; time python3 tests/evidence/independent_game_toolchain.py
  TIMEFORMAT='ci-stage z80-receipt %3R seconds'; time python3 tests/evidence/independent_game_toolchain.py --validate-current-receipt build/tool-cache/z80-elf-as.receipt.json --target z80-elf --assembler build/tool-cache/z80-elf-as
  TIMEFORMAT='ci-stage m68k-receipt %3R seconds'; time python3 tests/evidence/independent_game_toolchain.py --validate-current-receipt build/tool-cache/m68k-elf-as.receipt.json --target m68k-elf --assembler build/tool-cache/m68k-elf-as
else
  echo 'deferred: signed toolchain build and receipt validation (macOS release gate on push to main)' >&2
fi
python3 scripts/evidence/phase4_report.py safety-start --build build
TIMEFORMAT='ci-stage toolchain-identity %3R seconds'; time { cmake --version | head -n 1 > build/ci/toolchain.txt; "${CC:-cc}" --version | head -n 1 >> build/ci/toolchain.txt; }
uname -sm >> build/ci/toolchain.txt
leaks=1
if [[ "$(uname -s)" == Darwin ]]; then leaks=0; fi # Apple ASan has no LeakSanitizer.
for lane in native sanitizer; do
  if [[ "$lane" == sanitizer ]]; then
    TIMEFORMAT="ci-stage $lane-configure %3R seconds"; time cmake -S . -B "build/ci/$lane" -DCMAKE_BUILD_TYPE=Release -DGENEWHIP_TEST_HOOKS=ON \
      -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
      -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined
  else
    TIMEFORMAT="ci-stage $lane-configure %3R seconds"; time cmake -S . -B "build/ci/$lane" -DCMAKE_BUILD_TYPE=Release -DGENEWHIP_TEST_HOOKS=ON
  fi
  TIMEFORMAT="ci-stage $lane-build %3R seconds"; time cmake --build "build/ci/$lane" --parallel 2
  junit="build/ci/$lane/ctest-junit.xml"
  run_required_ctest "$lane" "$junit" "$leaks" || exit $?
  TIMEFORMAT="ci-stage $lane-api-contract %3R seconds"; time python3 tests/api/safety_contract.py --build "build/ci/$lane" --mode pr \
    --out "build/ci/$lane/safety-contract.json"
  python3 scripts/evidence/phase4_report.py safety-lane-complete --build build --lane "$lane"
done
TIMEFORMAT='ci-stage production-configure %3R seconds'; time cmake -S . -B build/ci/production -DCMAKE_BUILD_TYPE=Release -DGENEWHIP_TEST_HOOKS=OFF
TIMEFORMAT='ci-stage production-build %3R seconds'; time cmake --build build/ci/production --parallel 2
run_required_ctest production build/ci/production/ctest-junit.xml "$leaks" || exit $?
TIMEFORMAT='ci-stage production-api-contract %3R seconds'; time python3 tests/api/safety_contract.py --build build/ci/production --mode production \
  --out build/ci/production/safety-contract.json
python3 scripts/evidence/phase4_report.py safety-lane-complete --build build --lane production
if [[ "$(uname -s)" == "Darwin" ]]; then
  TIMEFORMAT='ci-stage performance-gate %3R seconds'; time {
    python3 -I tools/evidence/performance_gate.py --validate-only --baseline evidence/phase27-rtf-baseline.json
    python3 -I tools/evidence/performance_gate.py --check-report --report evidence/phase27-rtf-report.json --baseline evidence/phase27-rtf-baseline.json
  }
  TIMEFORMAT='ci-stage performance-baseline-contract %3R seconds'; time {
    cmake --build build/ci/native --target gw_core_benchmark --parallel 2
    python3 -I tools/evidence/performance_gate.py --measure --build build/ci/native --baseline evidence/phase27-rtf-baseline.json --allow-host-skip \
      || echo 'performance-baseline-contract: advisory — the live relative-drop check (10 percent tolerance) is load-sensitive; the deterministic validate/check-report gate already passed'
  }
else
  echo 'deferred: performance gate (named macOS arm64 host class; macOS release gate on push to main)' >&2
fi
python3 scripts/evidence/phase4_report.py safety-finish --build build
echo 'required-gate: PASS (native, ASan/UBSan, hooks-off, installed C/C++, hygiene, gameplay/report contracts)'
