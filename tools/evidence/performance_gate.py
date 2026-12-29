#!/usr/bin/env python3
"""Fail-closed Phase 12 real-time factor (RTF) performance gate.

The gate binds a committed baseline to the scoped measured core/fixture
identity (``measurement_identity_sha256``) plus a host class, compares each
playable row against the 1.0 absolute floor and the 10 percent relative-drop
threshold, and refuses to pass on a missing, malformed, review-expired or
structurally invalid baseline. The deterministic modes (``--validate-only`` and
``--check-report``) treat a well-formed identity that merely predates the
current tree as a named ``performance-gate: FINDING: baseline-stale: ...``
line; ``--check-freshness`` fails closed on the same condition for release
qualification and human review. ``--check-release-source`` is the
host-independent half of that check for the publish job: it compares only the
committed baseline's measurement identity and ``review_by`` with the tree named
by ``--source-tree``, reads that tree as data (nothing in it is imported or run)
and takes its measured path list from the running checkout. An explicit, unexpired, reasoned allowance may
relax only the relative-drop check for its named row; it can never waive the
floor, a missing row, an unmeasured row, a host mismatch or a missing baseline.

``--publish-baseline`` records a baseline from a measured report without
re-measuring. ``--measure`` runs the focused playable measurement through
``corpus_rtf.py`` and then applies ``--check-report``; both stay strict on
freshness. ``--refresh`` is ``--measure`` with the stale measurement identity
tolerated as a named finding and ``--publish-baseline`` applied, so a stale
baseline can be replaced without relaxing the dirty-tree, host-class,
Release+hooks or host-busy guards.

The required gate is deterministic: ``--validate-only`` plus
``--check-report`` on the committed baseline/report pair. ``--measure`` is the
live advisory step, registered in CTest as ``performance_baseline_contract``:
it stays load-sensitive, reports a visible host-busy skip, and its
relative-drop result is advisory against the recorded 10 percent tolerance, so
it never blocks the required lane.

Records carry repository-relative paths and digests only: no ROM/save bytes,
absolute home paths, emails or personal names.
"""
import argparse
import importlib.util
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASELINE_SCHEMA = "genewhip-phase12-rtf-baseline-v1"
REPORT_SCHEMA = "genewhip-phase12-rtf-v1"
ROW_SCHEMA = "genewhip-phase12-rtf-row-v1"
FLOOR_RTF = 1.0
MAX_RELATIVE_DROP = 0.10
PLAYABLE_DENOMINATOR = 3
REVIEW_BY = "2027-06-30"
HOST_SYSTEM = "Darwin"
HOST_MACHINE = "arm64"
SKIP_RETURN_CODE = 77
# Above this 1-minute load average per core, unrelated host work moves the
# measured real-time factor by more than the gate's own relative-drop threshold,
# so the live lane reports a visible skip instead of a false regression.
HOST_LOAD_PER_CORE = 0.5
REQUIRED_SAMPLE_COUNT = 5
DEFAULT_BASELINE = ROOT / "evidence" / "phase27-rtf-baseline.json"
DEFAULT_REPORT = ROOT / "evidence" / "phase27-rtf-report.json"
PLAYABLE_FIXTURES = ("genewhip-phase5-a", "genewhip-phase5-b",
                     "genewhip-independent-game-v2")


class GateError(RuntimeError):
    """A fail-closed gate rejection."""


def _load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def corpus_rtf():
    if not hasattr(corpus_rtf, "_module"):
        corpus_rtf._module = _load_module("gw_corpus_rtf_gate",
                                          "tools/evidence/corpus_rtf.py")
    return corpus_rtf._module


def _git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def host_identity():
    return {"system": os.uname().sysname, "release": os.uname().release,
            "machine": os.uname().machine}


def in_host_class(identity):
    return identity.get("system") == HOST_SYSTEM \
        and identity.get("machine") == HOST_MACHINE


def measured_dirty_paths():
    """Modified tracked or untracked files inside the scoped measured set.

    Derive the scope from ``corpus_rtf`` so the publish dirty check and the
    identity hash cannot drift apart.
    """
    scope = corpus_rtf()
    paths = list(scope.MEASURED_PATHS)
    paths.extend(f":(exclude){prefix.rstrip('/')}"
                 for prefix in scope.MEASURED_EXCLUDED_PREFIXES)
    fields = _git("status", "--porcelain", "--", *paths)
    return [line for line in fields.splitlines() if line.strip()]


def parse_date(value, label):
    if not isinstance(value, str):
        raise GateError(f"{label} must be an ISO date string")
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError as error:
        raise GateError(f"{label} is not an ISO date: {error}")


def today_value(today):
    if today is None:
        return date.today()
    return parse_date(today, "--today")


def _finite_positive(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value) and value > 0


def audience_public(value, where):
    try:
        corpus_rtf().assert_public(value)
    except corpus_rtf().PrivacyError as error:
        raise GateError(f"{where} carries private content: {error}")


# ---------------------------------------------------------------------------
# Baseline publishing and validation
# ---------------------------------------------------------------------------
def load_report(path):
    try:
        report = json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise GateError(f"cannot read report {path}: {error}")
    if report.get("schema") != REPORT_SCHEMA:
        raise GateError(f"report schema is not {REPORT_SCHEMA}")
    return report


def load_baseline(path):
    try:
        baseline = json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise GateError(f"cannot read baseline {path}: {error}")
    return baseline


def baseline_row(row):
    if row.get("status") != "measured":
        raise GateError(f"{row.get('fixture_id')}: playable row is not measured")
    if row.get("sample_count") != REQUIRED_SAMPLE_COUNT:
        raise GateError(f"{row.get('fixture_id')}: expected {REQUIRED_SAMPLE_COUNT} "
                        f"samples, found {row.get('sample_count')}")
    samples = row.get("samples") or []
    if len(samples) != REQUIRED_SAMPLE_COUNT:
        raise GateError(f"{row.get('fixture_id')}: sample list is not "
                        f"{REQUIRED_SAMPLE_COUNT} long")
    for sample in samples:
        if not _finite_positive(sample.get("elapsed_ns")):
            raise GateError(f"{row.get('fixture_id')}: sample is not finite positive")
    if not _finite_positive(row.get("median_rtf")):
        raise GateError(f"{row.get('fixture_id')}: median RTF is not finite positive")
    for key in ("min_rtf", "max_rtf", "spread_rtf"):
        if not isinstance(row.get(key), (int, float)) or not math.isfinite(row[key]):
            raise GateError(f"{row.get('fixture_id')}: {key} is not finite")
    return {
        "fixture_id": row["fixture_id"],
        "role": row["role"],
        "method": row["method"],
        "measured_fields": row["measured_fields"],
        "sample_count": row["sample_count"],
        "median_rtf": row["median_rtf"],
        "min_rtf": row["min_rtf"],
        "max_rtf": row["max_rtf"],
        "spread_rtf": row["spread_rtf"],
    }


def publish_baseline(report_path, baseline_path, today=None):
    report = load_report(report_path)
    rows = {row["fixture_id"]: row for row in report.get("rows", [])}
    if report.get("playable_denominator") != PLAYABLE_DENOMINATOR:
        raise GateError("report playable denominator is not 3")
    missing = [fixture for fixture in PLAYABLE_FIXTURES if fixture not in rows]
    if missing:
        raise GateError("report is missing playable rows: " + ", ".join(missing))
    playable = [rows[fixture] for fixture in PLAYABLE_FIXTURES]
    for row in playable:
        if row.get("role") != "playable":
            raise GateError(f"{row['fixture_id']}: role is not playable")
        if row.get("excluded_from_playable_denominator"):
            raise GateError(f"{row['fixture_id']}: playable row is excluded")
        # The 1.0 floor is enforced against every later report, so a baseline that
        # already sits below it could never be satisfied. Refuse it at publish time.
        if not _finite_positive(row.get("median_rtf")) or row["median_rtf"] < FLOOR_RTF:
            raise GateError(f"{row['fixture_id']}: median RTF is below the {FLOOR_RTF} floor")
    if any(row.get("role") != "supplementary"
           for row in report["rows"] if row["fixture_id"] not in PLAYABLE_FIXTURES):
        raise GateError("a non-playable report row is not labelled supplementary")
    if any(row["fixture_id"] in PLAYABLE_FIXTURES
           for row in report["rows"] if row.get("role") == "supplementary"):
        raise GateError("a playable fixture is labelled supplementary")

    dirty = measured_dirty_paths()
    if dirty:
        raise GateError("refusing to publish from a dirty measured-input state: "
                        + "; ".join(dirty[:5]))
    current_host = host_identity()
    if not in_host_class(current_host):
        raise GateError("refusing to publish from a host outside the named "
                        f"{HOST_SYSTEM} {HOST_MACHINE} class")

    # Refuse to publish a baseline measured from a build the live --measure lane
    # does not produce. A non-Release or hooks-free build is slower, so recording
    # it would make the relative-drop check far too permissive.
    for row in playable:
        build_cmake = (row.get("build_identity") or {}).get("cmake") or {}
        if build_cmake.get("CMAKE_BUILD_TYPE") != "Release":
            raise GateError(f"{row['fixture_id']}: measured build type is not Release")
        if build_cmake.get("GENEWHIP_TEST_HOOKS") != "ON":
            raise GateError(f"{row['fixture_id']}: measured build does not enable "
                            "GENEWHIP_TEST_HOOKS")

    measurement_identity = corpus_rtf().measurement_identity_sha256()
    source_identity = corpus_rtf().source_identity_sha256()
    for row in playable:
        if row.get("measurement_identity_sha256") != measurement_identity:
            raise GateError(f"{row['fixture_id']}: measured identity does not match "
                            "the current measured-input set")
        if row.get("source_identity_sha256") != source_identity:
            raise GateError(f"{row['fixture_id']}: source identity does not match")
        if row.get("host_identity", {}).get("system") != current_host["system"] \
                or row.get("host_identity", {}).get("machine") != current_host["machine"]:
            raise GateError(f"{row['fixture_id']}: row host differs from this host")

    baseline = {
        "schema": BASELINE_SCHEMA,
        "playable_denominator": PLAYABLE_DENOMINATOR,
        "floor_rtf": FLOOR_RTF,
        "max_relative_drop": MAX_RELATIVE_DROP,
        "allowances": [],
        "source_revision": _git("rev-parse", "HEAD").strip(),
        "source_state": "clean",
        "source_identity_sha256": source_identity,
        "measured_source_identity_sha256": source_identity,
        "measurement_identity_sha256": measurement_identity,
        "measured_source_revisions": sorted({row["source_revision"] for row in playable}),
        "build_identity": playable[0]["build_identity"],
        "host_identity": current_host,
        "created": today_value(today).isoformat(),
        "review_by": REVIEW_BY,
        "rows": [baseline_row(row) for row in playable],
    }
    audience_public(baseline, "baseline")
    Path(baseline_path).parent.mkdir(parents=True, exist_ok=True)
    Path(baseline_path).write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n")
    print(f"published baseline: {_display(baseline_path)} "
          f"measurement={measurement_identity[:12]} rows={len(baseline['rows'])}")
    return baseline


def _display(path):
    path = Path(path)
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def validate_allowance(allowance, today):
    if not isinstance(allowance, dict):
        raise GateError("allowance entry is not an object")
    if not allowance.get("reason"):
        raise GateError("allowance has no reason")
    if allowance.get("waives", "relative_drop") != "relative_drop":
        raise GateError("an allowance may relax only the relative-drop check")
    for key in ("fixture_id", "id"):
        if not allowance.get(key):
            raise GateError(f"allowance is missing {key}")
    expires = parse_date(allowance.get("expires"), "allowance expires")
    if expires < today:
        raise GateError(f"allowance {allowance['id']} expired on {expires.isoformat()}")


def freshness_findings(baseline):
    """Name a stale measurement identity instead of failing closed on it.

    ``measurement_identity_sha256`` binds the baseline to the exact bytes under
    the measured scope, so an ordinary measured-source edit makes it stale even
    though no regression signal is involved. The deterministic required lane
    keeps that visible as a stable, greppable finding; ``--check-freshness`` is
    the mode that refuses it.
    """
    recorded = str(baseline.get("measurement_identity_sha256") or "")
    current = corpus_rtf().measurement_identity_sha256()
    if recorded == current:
        return []
    return [f"baseline-stale: measurement identity {recorded[:12]} does not "
            f"match the current measured-input set {current[:12]}; re-measure "
            "on a quiet macOS arm64 host or run --check-freshness to enforce"]


def emit_findings(findings):
    for finding in findings:
        print(f"performance-gate: FINDING: {finding}")


def validate_baseline(baseline, today=None, require_fresh_identity=True):
    if not isinstance(baseline, dict):
        raise GateError("baseline is not an object")
    if baseline.get("schema") != BASELINE_SCHEMA:
        raise GateError(f"baseline schema is not {BASELINE_SCHEMA}")
    for key in ("source_revision", "source_state", "source_identity_sha256",
                "measured_source_identity_sha256", "measurement_identity_sha256",
                "build_identity", "host_identity", "review_by", "created"):
        if not baseline.get(key):
            raise GateError(f"baseline is missing {key}")
    if baseline.get("playable_denominator") != PLAYABLE_DENOMINATOR:
        raise GateError("baseline playable denominator is not 3")
    if baseline.get("floor_rtf") != FLOOR_RTF:
        raise GateError("baseline floor is not 1.0")
    if baseline.get("max_relative_drop") != MAX_RELATIVE_DROP:
        raise GateError("baseline relative-drop threshold is not 0.10")
    if not isinstance(baseline.get("allowances"), list):
        raise GateError("baseline allowances is not a list")
    baseline_host = baseline.get("host_identity") or {}
    if not in_host_class(baseline_host):
        raise GateError("baseline host is outside the named macOS arm64 class")
    if not in_host_class(host_identity()):
        raise GateError("this host is outside the named macOS arm64 class")
    # The measured build must be the one the live --measure lane produces: CI
    # configures build/ci/native with CMAKE_BUILD_TYPE=Release and private hooks
    # enabled (scripts/ci/required-gate.sh). A baseline measured from an
    # unoptimized or hooks-free tree is not comparable to that lane, and because
    # it is slower it makes the relative-drop check far too permissive.
    # Mirrors core_benchmark.validate_protocol_build.
    build_cmake = (baseline.get("build_identity") or {}).get("cmake") or {}
    if build_cmake.get("CMAKE_BUILD_TYPE") != "Release":
        raise GateError("baseline build type is not Release: the measured build "
                        "is not comparable to the Release --measure lane")
    if build_cmake.get("GENEWHIP_TEST_HOOKS") != "ON":
        raise GateError("baseline build does not enable GENEWHIP_TEST_HOOKS: the "
                        "measured build is not the one the --measure lane builds")
    # A malformed digest is a structural defect and fails closed in every mode,
    # so the shape check precedes the freshness comparison.
    if len(str(baseline["measurement_identity_sha256"])) != 64:
        raise GateError("baseline measurement identity is not a SHA-256 digest")
    current_identity = corpus_rtf().measurement_identity_sha256()
    if baseline.get("measurement_identity_sha256") != current_identity \
            and require_fresh_identity:
        raise GateError("baseline measurement identity is stale: the scoped "
                        "measured-input set changed")
    rows = baseline.get("rows") or []
    if len(rows) != PLAYABLE_DENOMINATOR:
        raise GateError("baseline does not contain exactly three playable rows")
    ids = [row.get("fixture_id") for row in rows]
    if sorted(ids) != sorted(PLAYABLE_FIXTURES):
        raise GateError("baseline rows are not the three playable fixtures")
    if any(row.get("role") != "playable" for row in rows):
        raise GateError("baseline contains a non-playable row")
    for row in rows:
        if not _finite_positive(row.get("median_rtf")):
            raise GateError(f"{row.get('fixture_id')}: baseline median is not "
                            "finite positive")
    reference = today_value(today)
    if parse_date(baseline["review_by"], "review_by") < reference:
        raise GateError("baseline review date has passed without renewal")
    for allowance in baseline["allowances"]:
        validate_allowance(allowance, reference)
    audience_public(baseline, "baseline")
    return baseline


# ---------------------------------------------------------------------------
# Release source (data only, any host)
# ---------------------------------------------------------------------------
def _require_regular(path, message):
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        raise GateError(message)
    if not stat.S_ISREG(mode):
        raise GateError(message)


def check_release_source(source_tree, today=None):
    """Refuse a release source whose committed baseline is stale or expired.

    The publish job calls this on Linux while holding a write token, so
    ``source_tree`` is data: nothing in it is imported or run, and no host fact
    is read. The path list and hashing are the running checkout's. Messages are
    fixed because the tree's contents must not reach the job log.
    """
    tree = Path(source_tree)
    baseline_path = tree / DEFAULT_BASELINE.relative_to(ROOT)
    _require_regular(baseline_path,
                     "release source baseline is not a regular file")
    try:
        baseline = json.loads(baseline_path.read_text())
    except (OSError, ValueError):
        baseline = None
    if not isinstance(baseline, dict):
        raise GateError("release source baseline is unreadable")
    recorded = baseline.get("measurement_identity_sha256")
    if not isinstance(recorded, str) or not re.fullmatch("[0-9a-f]{64}", recorded):
        raise GateError("release source baseline measurement identity is not "
                        "a SHA-256 digest")
    try:
        review_by = parse_date(baseline.get("review_by"), "review_by")
    except GateError:
        raise GateError("release source baseline review date is not an ISO date")

    scope = corpus_rtf()
    try:
        measured = scope.measured_input_files(tree)
    except (OSError, ValueError, subprocess.CalledProcessError):
        raise GateError("release source is not a readable git tree")
    if not measured:
        raise GateError("release source has no measured input")
    for relative in measured:
        _require_regular(tree / relative,
                         "release source measured path is not a regular file")
    if scope.measurement_identity_sha256(tree) != recorded:
        raise GateError("release source measurement identity differs from the "
                        "baseline")
    if review_by < today_value(today):
        raise GateError("baseline review date has passed without renewal")
    return recorded


# ---------------------------------------------------------------------------
# Report comparison
# ---------------------------------------------------------------------------
def matching_allowance(baseline, fixture_id, today):
    for allowance in baseline.get("allowances") or []:
        if allowance.get("fixture_id") == fixture_id:
            validate_allowance(allowance, today)
            return allowance
    return None


def check_report(report, baseline, today=None, out=None,
                 require_fresh_identity=True, require_report_context=True):
    validate_baseline(baseline, today=today,
                      require_fresh_identity=require_fresh_identity)
    if not require_fresh_identity:
        emit_findings(freshness_findings(baseline))
    reference = today_value(today)
    if report.get("schema") != REPORT_SCHEMA:
        raise GateError(f"report schema is not {REPORT_SCHEMA}")
    if report.get("playable_denominator") != PLAYABLE_DENOMINATOR:
        raise GateError("report playable denominator is not 3")
    # Every playable row must describe the SAME measured set and build the baseline
    # does. Without this, a report measured from a different source, fixture set or
    # build configuration compares cleanly against the baseline and passes, because
    # only the medians are ever read. A refresh is the one caller that compares a
    # fresh report against the stale baseline it is replacing, so it relaxes this
    # report-context equality explicitly while every structural check keeps failing
    # closed. The build configuration hash covers the whole CMakeCache, including
    # the build-directory path, so it can never equal a previous tree's value; the
    # essential Release + GENEWHIP_TEST_HOOKS build refusal still lives in
    # publish_baseline.
    baseline_rows = {row["fixture_id"]: row for row in baseline["rows"]}
    for row in report.get("rows", []):
        if row.get("role") != "playable":
            continue
        fixture_id = row.get("fixture_id")
        baseline_row = baseline_rows.get(fixture_id)
        if baseline_row is None:
            raise GateError(f"{fixture_id}: report row is not a baseline fixture")
        if require_report_context:
            for key in ("measurement_identity_sha256", "source_identity_sha256"):
                if row.get(key) != baseline.get(key):
                    raise GateError(f"{fixture_id}: report {key} does not match the baseline")
            if (row.get("build_identity") or {}).get("build_configuration_sha256") \
                    != (baseline.get("build_identity") or {}).get("build_configuration_sha256"):
                raise GateError(f"{fixture_id}: report build configuration does not match "
                                "the baseline")
    for row in report.get("rows", []):
        if row.get("role") not in ("playable", "supplementary"):
            raise GateError(f"{row.get('fixture_id')}: report role is invalid")
        median, low, high = row.get("median_rtf"), row.get("min_rtf"), row.get("max_rtf")
        if median is not None:
            if not _finite_positive(median):
                raise GateError(f"{row.get('fixture_id')}: report median is not "
                                "finite positive")
            if not (_finite_positive(low) and _finite_positive(high)) \
                    or not low <= median <= high:
                raise GateError(f"{row.get('fixture_id')}: report median is outside "
                                "its observed range")
    host = report_host(report)
    baseline_host = baseline["host_identity"]
    if host.get("system") != baseline_host.get("system") \
            or host.get("machine") != baseline_host.get("machine"):
        raise GateError("report host differs from the baseline host")
    rows = {row.get("fixture_id"): row for row in report.get("rows", [])}
    results, applied = [], []
    for anchor in baseline["rows"]:
        fixture_id = anchor["fixture_id"]
        row = rows.get(fixture_id)
        if row is None:
            raise GateError(f"{fixture_id}: playable row is missing from the report")
        if row.get("status") != "measured":
            raise GateError(f"{fixture_id}: playable row is not measured "
                            f"({row.get('status')})")
        if row.get("role") != "playable":
            raise GateError(f"{fixture_id}: report role is not playable")
        if row.get("sample_count") != REQUIRED_SAMPLE_COUNT:
            raise GateError(f"{fixture_id}: report does not carry "
                            f"{REQUIRED_SAMPLE_COUNT} samples")
        samples = row.get("samples") or []
        if len(samples) != REQUIRED_SAMPLE_COUNT \
                or not all(_finite_positive(item.get("elapsed_ns")) for item in samples):
            raise GateError(f"{fixture_id}: report samples are not finite positive")
        median = row.get("median_rtf")
        if not _finite_positive(median):
            raise GateError(f"{fixture_id}: report median is not finite positive")
        if median < FLOOR_RTF:
            raise GateError(f"{fixture_id}: median RTF {median:.4f} is below the "
                            f"{FLOOR_RTF} floor")
        row_report = {"fixture_id": fixture_id, "median_rtf": median,
                      "baseline_median_rtf": anchor["median_rtf"],
                      "floor_rtf": FLOOR_RTF}
        threshold = anchor["median_rtf"] * (1.0 - MAX_RELATIVE_DROP)
        if median < threshold:
            allowance = matching_allowance(baseline, fixture_id, reference)
            if allowance is None:
                raise GateError(f"{fixture_id}: median RTF {median:.4f} is more than "
                                f"{int(MAX_RELATIVE_DROP * 100)} percent below the "
                                f"baseline {anchor['median_rtf']:.4f}")
            reason = allowance["reason"]
            print(f"allowance-applied:{allowance['id']}:{reason}:"
                  f"expires={allowance['expires']}")
            applied.append({"id": allowance["id"], "fixture_id": fixture_id,
                            "reason": reason, "expires": allowance["expires"]})
            row_report["allowance_applied"] = allowance["id"]
        results.append(row_report)
    payload = {
        "schema": "genewhip-phase12-rtf-gate-result-v1",
        "status": "pass",
        "host_identity": host,
        "measurement_identity_sha256": baseline["measurement_identity_sha256"],
        "floor_rtf": FLOOR_RTF,
        "max_relative_drop": MAX_RELATIVE_DROP,
        "allowances_applied": applied,
        "rows": results,
    }
    if out is not None:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    for item in results:
        print(f"{item['fixture_id']}: {item['median_rtf']:.3f}x "
              f"(baseline {item['baseline_median_rtf']:.3f}x)")
    print("performance gate: PASS")
    return payload


def report_host(report):
    rows = report.get("rows") or []
    for row in rows:
        if row.get("host_identity"):
            return row["host_identity"]
    return {}


# ---------------------------------------------------------------------------
# Measurement lane
# ---------------------------------------------------------------------------
def _preflight(build, allow_host_skip):
    """Shared measure/refresh guards: benchmark, host class and host load.

    Returns an exit code to return immediately (a visible skip), or ``None`` to
    continue. A busy or unmeasured host is a skip, never a pass.
    """
    build = Path(build)
    benchmark = build / "gw_core_benchmark"
    if not benchmark.is_file() or not os.access(benchmark, os.X_OK):
        raise GateError(f"gw_core_benchmark is absent from {_display(build)}; "
                        "build it before measuring")
    host = host_identity()
    if not in_host_class(host):
        print(f"skipped: host-not-measured: this host is {host.get('system')} "
              f"{host.get('machine')}, not {HOST_SYSTEM} {HOST_MACHINE}")
        return SKIP_RETURN_CODE if not allow_host_skip else 0
    # A real-time-factor measurement is only meaningful on a host that is not
    # already busy. Unrelated load on the same machine moved the same source and
    # build by 26 percent on 2026-12-16 (10.70 -> 9.48 -> 7.92), well beyond the
    # 10 percent relative-drop threshold this gate enforces. Skip visibly rather
    # than report contention as a regression; a dedicated CI runner stays under
    # this budget and still runs the lane.
    load1 = os.getloadavg()[0]
    cores = os.cpu_count() or 1
    load_budget = HOST_LOAD_PER_CORE * cores
    if load1 > load_budget:
        print(f"skipped: host-busy: 1-minute load average {load1:.2f} on {cores} "
              f"cores exceeds the {load_budget:.2f} measurement budget")
        return SKIP_RETURN_CODE if not allow_host_skip else 0
    return None


def _produce_report(build, out):
    """Run the focused playable measurement and write the report."""
    with tempfile.TemporaryDirectory(prefix="gw-performance-gate-") as temporary:
        row_dir = Path(temporary)
        command = [sys.executable, "-I", str(ROOT / "tools/evidence/corpus_rtf.py"),
                   "--build", str(build), "--rows", "playable", "--out", str(row_dir)]
        result = subprocess.run(command, cwd=ROOT, text=True)
        if result.returncode != 0:
            raise GateError("focused playable measurement failed")
        rows = [json.loads(path.read_text()) for path in sorted(row_dir.glob("*-rtf.json"))]
        if len(rows) != PLAYABLE_DENOMINATOR:
            raise GateError(f"measurement produced {len(rows)} rows, expected 3")
        report = {"schema": REPORT_SCHEMA, "playable_denominator": PLAYABLE_DENOMINATOR,
                  "rows": sorted(rows, key=lambda row: row["fixture_id"])}
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        return report


def measure(build, baseline_path, out, allow_host_skip=False):
    skip = _preflight(build, allow_host_skip)
    if skip is not None:
        return skip
    baseline = load_baseline(baseline_path)
    validate_baseline(baseline)
    report = _produce_report(build, out)
    check_report(report, baseline, out=None)
    print(f"measured report: {_display(out)}")
    return 0


def refresh(build, baseline_path, out, allow_host_skip=False):
    """Re-measure a stale baseline and republish it through the only writer.

    Composes ``load_baseline`` + a relaxed ``validate_baseline`` + the ``measure``
    lane + ``publish_baseline``. The stale measurement identity is a named
    finding, not a refusal; every other guard is unchanged. The dirty
    measured-input, host-class and Release+hooks refusals stay in
    ``publish_baseline``, and a busy host still returns ``SKIP_RETURN_CODE``.
    """
    baseline = load_baseline(baseline_path)
    validate_baseline(baseline, require_fresh_identity=False)
    emit_findings(freshness_findings(baseline))
    skip = _preflight(build, allow_host_skip)
    if skip is not None:
        return skip
    report = _produce_report(build, out)
    check_report(report, baseline, out=None,
                 require_fresh_identity=False, require_report_context=False)
    print(f"measured report: {_display(out)}")
    publish_baseline(out, baseline_path)
    return 0


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------
def _synthetic(identity, host=None):
    host = host or {"system": HOST_SYSTEM, "release": "25.6.0", "machine": HOST_MACHINE}
    rows = []
    for fixture in PLAYABLE_FIXTURES:
        rows.append({
            "fixture_id": fixture, "role": "playable", "method": "control",
            "measured_fields": 600, "sample_count": 5,
            "samples": [{"elapsed_ns": 23_000_000_000}] * 5,
            "median_rtf": 1.5, "min_rtf": 0.5, "max_rtf": 2.0, "spread_rtf": 1.5,
            "status": "measured",
            "measurement_identity_sha256": identity,
            "source_identity_sha256": identity,
            "source_revision": "0" * 40, "source_state": "clean",
            "build_identity": {"cmake": {"CMAKE_BUILD_TYPE": "Release", "GENEWHIP_TEST_HOOKS": "ON"}},
            "host_identity": host,
        })
    baseline = {
        "schema": BASELINE_SCHEMA, "playable_denominator": PLAYABLE_DENOMINATOR,
        "floor_rtf": FLOOR_RTF, "max_relative_drop": MAX_RELATIVE_DROP,
        "allowances": [], "source_revision": "0" * 40, "source_state": "clean",
        "source_identity_sha256": identity,
        "measured_source_identity_sha256": identity,
        "measurement_identity_sha256": identity,
        "build_identity": {"cmake": {"CMAKE_BUILD_TYPE": "Release", "GENEWHIP_TEST_HOOKS": "ON"}},
        "host_identity": host, "created": "2026-12-10", "review_by": REVIEW_BY,
        "rows": [{key: row[key] for key in
                  ("fixture_id", "role", "method", "measured_fields", "sample_count",
                   "median_rtf", "min_rtf", "max_rtf", "spread_rtf")}
                 for row in rows],
    }
    report = {"schema": REPORT_SCHEMA, "playable_denominator": PLAYABLE_DENOMINATOR,
              "rows": rows}
    return baseline, report


def _replace_row(document, fixture, **changes):
    for row in document["rows"]:
        if row["fixture_id"] == fixture:
            row.update(changes)
            return document
    raise AssertionError(f"missing synthetic row {fixture}")


def _expect_failure(label, function):
    try:
        function()
    except GateError:
        return
    raise AssertionError(f"self-test expected a failure for {label}")


def run_self_test(baseline_path=None, report_path=None):
    identity = "a" * 64
    baseline, report = _synthetic(identity)

    def validated(**mutations):
        import copy
        candidate = copy.deepcopy(baseline)
        candidate.update(mutations)
        validate_baseline(candidate)
        return candidate

    # A committed baseline must validate against the real measured-input set in
    # every structural respect. A merely stale identity is a named finding in
    # the deterministic modes rather than a failure.
    if baseline_path is not None:
        committed = load_baseline(baseline_path)
        validate_baseline(committed, require_fresh_identity=False)
        emit_findings(freshness_findings(committed))
        check_report(load_report(report_path), committed,
                     require_fresh_identity=False)
        for key in ("source_revision", "source_state", "source_identity_sha256",
                    "measured_source_identity_sha256", "measurement_identity_sha256",
                    "build_identity", "host_identity", "review_by", "created"):
            if key not in committed:
                raise AssertionError(f"committed baseline lacks {key}")
        if committed["allowances"] != []:
            raise AssertionError("committed baseline allowances are not empty")

    # Synthetic baseline validation: patched identity so the real tree matches.
    import copy
    baseline["measurement_identity_sha256"] = corpus_rtf().measurement_identity_sha256()
    baseline["source_identity_sha256"] = baseline["measurement_identity_sha256"]
    baseline["measured_source_identity_sha256"] = baseline["measurement_identity_sha256"]
    # The synthetic REPORT must describe the same measured set and build as the
    # synthetic baseline it is compared against, exactly as a real pair does.
    for row in report["rows"]:
        row["measurement_identity_sha256"] = baseline["measurement_identity_sha256"]
        row["source_identity_sha256"] = baseline["measurement_identity_sha256"]
    validated()

    _expect_failure("missing identity", lambda: validated(measurement_identity_sha256=""))
    _expect_failure("malformed identity",
                    lambda: validated(measurement_identity_sha256="deadbeef"))
    _expect_failure("stale identity",
                    lambda: validated(measurement_identity_sha256="b" * 64))

    # Relaxed freshness: a well-formed but different identity passes as a named
    # finding, while every structural check keeps failing closed.
    relaxed = copy.deepcopy(baseline)
    relaxed["measurement_identity_sha256"] = "b" * 64
    validate_baseline(relaxed, require_fresh_identity=False)
    _expect_failure("missing identity in relaxed mode",
                    lambda: validate_baseline(
                        {**baseline, "measurement_identity_sha256": ""},
                        require_fresh_identity=False))
    _expect_failure("malformed identity in relaxed mode",
                    lambda: validate_baseline(
                        {**baseline, "measurement_identity_sha256": "deadbeef"},
                        require_fresh_identity=False))
    _expect_failure("wrong drop threshold in relaxed mode",
                    lambda: validate_baseline(
                        {**baseline, "max_relative_drop": 0.5},
                        require_fresh_identity=False))
    _expect_failure("host class mismatch in relaxed mode",
                    lambda: validate_baseline(
                        {**baseline,
                         "host_identity": {"system": "Linux", "release": "6",
                                           "machine": "x86_64"}},
                        require_fresh_identity=False))
    _expect_failure("host class mismatch",
                    lambda: validated(host_identity={"system": "Linux",
                                                     "release": "6", "machine": "x86_64"}))
    _expect_failure("missing floor", lambda: validated(floor_rtf=None))
    _expect_failure("wrong drop threshold", lambda: validated(max_relative_drop=0.5))
    _expect_failure("supplementary row",
                    lambda: validated(rows=baseline["rows"][:2]))
    _expect_failure("malformed allowance",
                    lambda: validated(allowances=[{"id": "a", "fixture_id": "x"}]))
    _expect_failure("expired allowance",
                    lambda: validated(allowances=[{"id": "a", "fixture_id": "x",
                                                   "reason": "r", "expires": "2020-01-01"}],
                                      ))
    _expect_failure("expired review",
                    lambda: validate_baseline(baseline, today="2027-07-01"))

    # Synthetic report comparisons; patch identity as above for the baseline.
    import copy

    def compared(mutate_report=None, mutate_baseline=None, today=None):
        candidate_base = copy.deepcopy(baseline)
        candidate_base["measurement_identity_sha256"] = \
            corpus_rtf().measurement_identity_sha256()
        candidate_base["source_identity_sha256"] = \
            corpus_rtf().measurement_identity_sha256()
        candidate_base["measured_source_identity_sha256"] = \
            corpus_rtf().measurement_identity_sha256()
        if mutate_baseline:
            mutate_baseline(candidate_base)
        candidate = copy.deepcopy(report)
        if mutate_report:
            mutate_report(candidate)
        return check_report(candidate, candidate_base, today=today)

    compared()
    _expect_failure("floor violation",
                    lambda: compared(lambda doc: _replace_row(
                        doc, PLAYABLE_FIXTURES[0], median_rtf=0.99)))
    _expect_failure("relative drop",
                    lambda: compared(lambda doc: _replace_row(
                        doc, PLAYABLE_FIXTURES[1], median_rtf=1.34)))
    # Exactly at the 10 percent boundary passes.
    compared(lambda doc: _replace_row(doc, PLAYABLE_FIXTURES[1], median_rtf=0.9 * 1.5))
    _expect_failure("missing row",
                    lambda: compared(lambda doc: doc.update(
                        rows=[row for row in doc["rows"]
                              if row["fixture_id"] != PLAYABLE_FIXTURES[2]])))
    _expect_failure("unmeasured row",
                    lambda: compared(lambda doc: _replace_row(
                        doc, PLAYABLE_FIXTURES[2], status="unmeasured")))
    _expect_failure("host mismatch",
                    lambda: compared(lambda doc: _replace_row(
                        doc, PLAYABLE_FIXTURES[0],
                        host_identity={"system": "Linux", "release": "6",
                                       "machine": "x86_64"})))
    _expect_failure("missing baseline",
                    lambda: load_baseline(ROOT / "evidence" / "does-not-exist.json"))

    # A valid, unexpired, reasoned allowance relaxes only the relative drop.
    def with_allowance(document):
        document["allowances"] = [{"id": "rtf-1",
                                   "fixture_id": PLAYABLE_FIXTURES[1],
                                   "reason": "thermal outlier on the named host",
                                   "expires": "2027-01-31"}]
    compared(lambda doc: _replace_row(doc, PLAYABLE_FIXTURES[1], median_rtf=1.34),
             mutate_baseline=with_allowance)
    # The allowance cannot waive the floor.
    _expect_failure("allowance cannot waive floor",
                    lambda: compared(lambda doc: _replace_row(
                        doc, PLAYABLE_FIXTURES[1], median_rtf=0.99),
                        mutate_baseline=with_allowance))
    # An expired allowance is rejected even with a reason.
    def expired_allowance(document):
        document["allowances"] = [{"id": "rtf-2",
                                   "fixture_id": PLAYABLE_FIXTURES[1],
                                   "reason": "old exception",
                                   "expires": "2026-01-01"}]
    _expect_failure("expired allowance is rejected",
                    lambda: compared(lambda doc: _replace_row(
                        doc, PLAYABLE_FIXTURES[1], median_rtf=1.34),
                        mutate_baseline=expired_allowance))

    # Privacy rejection.
    _expect_failure("absolute home path",
                    lambda: audience_public({"note": "/" + "Users" + "/example/x"},
                                            "synthetic"))

    # A missing benchmark binary fails closed.
    with tempfile.TemporaryDirectory(prefix="gw-gate-selftest-") as empty:
        _expect_failure("missing benchmark",
                        lambda: measure(empty, baseline_path or DEFAULT_BASELINE,
                                        Path(empty) / "out.json"))
    print("performance gate self-test: PASS")
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--publish-baseline", action="store_true")
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--check-report", action="store_true")
    mode.add_argument("--check-freshness", action="store_true")
    mode.add_argument("--check-release-source", action="store_true")
    mode.add_argument("--measure", action="store_true")
    mode.add_argument("--refresh", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--source-tree", type=Path, default=None)
    parser.add_argument("--build", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--allow-host-skip", action="store_true")
    parser.add_argument("--today", default=None)
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            return run_self_test(args.baseline, args.report)
        if args.publish_baseline:
            publish_baseline(args.report, args.baseline, today=args.today)
            return 0
        if args.validate_only:
            baseline = load_baseline(args.baseline)
            validate_baseline(baseline, today=args.today,
                              require_fresh_identity=False)
            emit_findings(freshness_findings(baseline))
            print(f"baseline valid: {_display(args.baseline)}")
            return 0
        if args.check_freshness:
            baseline = validate_baseline(load_baseline(args.baseline),
                                         today=args.today)
            print(f"baseline fresh: {_display(args.baseline)} "
                  f"measurement={baseline['measurement_identity_sha256'][:12]}")
            return 0
        if args.check_release_source:
            if args.source_tree is None:
                raise GateError("--check-release-source requires --source-tree")
            identity = check_release_source(args.source_tree, today=args.today)
            print(f"release source fresh: measurement={identity[:12]}")
            return 0
        if args.check_report:
            payload = check_report(load_report(args.report),
                                   load_baseline(args.baseline),
                                   today=args.today, out=args.out,
                                   require_fresh_identity=False)
            return 0 if payload["status"] == "pass" else 1
        if args.measure:
            if args.build is None:
                raise GateError("--measure requires --build")
            return measure(args.build, args.baseline,
                           args.out or Path("build") / "phase12-rtf-report.json",
                           allow_host_skip=args.allow_host_skip)
        if args.refresh:
            if args.build is None:
                raise GateError("--refresh requires --build")
            return refresh(args.build, args.baseline, args.out or args.report,
                           allow_host_skip=args.allow_host_skip)
    except GateError as error:
        print(f"performance-gate: FAIL: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
