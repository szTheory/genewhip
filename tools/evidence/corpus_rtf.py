#!/usr/bin/env python3
"""Measure the Phase 12 per-fixture real-time factor.

One untimed correctness reference and five timed fresh-process samples are run
per selected row. ``RTF = (measured_fields / 59.94) / (elapsed_ns / 1e9)``.
Fewer than five finite timed samples, or a timed output identity that differs
from the untimed reference, is reported ``unmeasured`` and the publish path
exits nonzero.

The scoped ``measurement_identity_sha256`` is exported as a helper so the
performance gate (Plan 12-04) can import it and bind a baseline to exactly the
same measured-input set. It takes an optional tree root so the gate can hash
another checkout as data, with this checkout's path list.
"""
import argparse
import hashlib
import importlib.util
import json
import math
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DEFAULT = ROOT / "evidence" / "phase12-corpus.json"
EXECUTION_SCOPE = ROOT / "evidence" / "v02-execution.json"
DELIVERY_MAP = ROOT / "fixtures" / "phase6" / "recursion94-consumed-map-v1.json"
FIELD_RATE_HZ = 59.94
MINIMUM_SAMPLES = 5
ROW_SCHEMA = "genewhip-phase12-rtf-row-v1"

# The full provenance set (used for source_identity_sha256).
SOURCE_PATHS = (
    "src", "include/genewhip", "CMakeLists.txt", "tools/session",
    "tools/evidence/core_benchmark.c", "scripts/evidence/phase6_routes.py",
    "scripts/evidence/v02_scope.py", "scripts/evidence/phase4_report.py",
    "tests/fixtures/phase4_game.py", "fixtures/manifest.json",
    "fixtures/phase5-a", "fixtures/phase5-b", "fixtures/independent-game-v2",
    "fixtures/phase6/recursion94-consumed-map-v1.json",
)
# The measured-input set bound by measurement_identity_sha256. Build rules and
# tooling/test registration are deliberately excluded. `fixtures/manifest.json`
# is also excluded: it is the fixture *index*, and the fixture bytes it
# describes are measured directly below. Editing provenance metadata (a
# rightsholder backfill, or the release exporter re-pinning public revisions)
# cannot change measured runtime behaviour, and including the index made the
# identity differ between the development tree and the sanitized release
# snapshot, so no single baseline could validate in both.
MEASURED_PATHS = (
    "src", "include/genewhip", "tools/session",
    "tools/evidence/core_benchmark.c", "scripts/evidence/phase6_routes.py",
    "scripts/evidence/v02_scope.py", "scripts/evidence/phase4_report.py",
    "tests/fixtures/phase4_game.py",
    "fixtures/phase5-a", "fixtures/phase5-b", "fixtures/independent-game-v2",
    "fixtures/battery-save-v1", "fixtures/sega-mapper-v1",
    "fixtures/phase6/recursion94-consumed-map-v1.json",
)
# Tracked source subtrees that are not linked into gw_core_benchmark. The
# libretro adapter builds only the separate genewhip_libretro shared target, so
# its version string and other frontend-only edits cannot change the measured
# runtime behavior and must not stale the performance baseline.
MEASURED_EXCLUDED_PREFIXES = ("src/libretro/",)
EXCLUDED_NAMES = {"CMakeLists.txt"}


class PrivacyError(ValueError):
    pass


def _git(*args, root=ROOT):
    return subprocess.run(["git", *args], cwd=root, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def _files(paths, excluded_prefixes=(), root=ROOT):
    listing = _git("ls-files", "-z", *paths, root=root)
    files = sorted(item for item in listing.split("\0") if item)
    return [relative for relative in files
            if Path(relative).name not in EXCLUDED_NAMES
            and not relative.startswith(excluded_prefixes)
            # Generated fixture build output is not a measured input and is
            # absent from the sanitized public snapshot; excluding it keeps the
            # identity identical across the local tree and the snapshot.
            and not (Path(relative).name.startswith("raw-build-")
                     and relative.endswith(".bin"))]


def _identity(paths, excluded_prefixes=(), root=ROOT):
    digest = hashlib.sha256()
    for relative in _files(paths, excluded_prefixes, root):
        digest.update(relative.encode() + b"\0")
        digest.update((Path(root) / relative).read_bytes())
    return digest.hexdigest()


def source_identity_sha256():
    return _identity(SOURCE_PATHS)


def measured_input_files(root=ROOT):
    """The exact tracked measured-input files bound by the identity."""
    return _files(MEASURED_PATHS, MEASURED_EXCLUDED_PREFIXES, root)


def measurement_identity_sha256(root=ROOT):
    """The scoped, gate-enforced hash over the exact measured-input set."""
    return _identity(MEASURED_PATHS, MEASURED_EXCLUDED_PREFIXES, root)


def rtf_value(measured_fields, elapsed_ns):
    if not isinstance(measured_fields, int) or measured_fields <= 0:
        raise ValueError("measured_fields must be a positive integer")
    if not isinstance(elapsed_ns, (int, float)) or isinstance(elapsed_ns, bool) \
            or not math.isfinite(elapsed_ns) or elapsed_ns <= 0:
        raise ValueError("elapsed_ns must be a finite positive value")
    return (measured_fields / FIELD_RATE_HZ) / (elapsed_ns / 1e9)


def summarize_samples(measured_fields, elapsed_values, *, minimum_samples=MINIMUM_SAMPLES):
    """Return status/statistics for a set of timed samples."""
    values = list(elapsed_values)
    if len(values) < minimum_samples:
        return {"status": "unmeasured",
                "reason": f"only {len(values)} timed samples; {minimum_samples} required",
                "sample_count": len(values)}
    rtfs = []
    for elapsed in values:
        try:
            rtfs.append(rtf_value(measured_fields, elapsed))
        except ValueError as error:
            return {"status": "unmeasured", "reason": str(error),
                    "sample_count": len(values)}
    median = statistics.median(rtfs)
    if not math.isfinite(median) or median <= 0:
        return {"status": "unmeasured", "reason": "non-positive median RTF",
                "sample_count": len(values)}
    return {
        "status": "measured",
        "sample_count": len(rtfs),
        "median_rtf": median,
        "min_rtf": min(rtfs),
        "max_rtf": max(rtfs),
        "spread_rtf": max(rtfs) - min(rtfs),
    }


def child_output_identity(row):
    """Normalize the control and route benchmark identity shapes."""
    if "output_identity" in row:
        return row["output_identity"]
    return {
        "video": row.get("video_fields"),
        "pcm_frames": row.get("pcm_frames"),
        "pcm_sha256": row.get("pcm_sha256"),
        "ram_sha256": row.get("ram_sha256"),
        "machine_sha256": row.get("machine_sha256"),
    }


def identity_agrees(reference, identities):
    """True when every timed output identity equals the untimed reference."""
    return all(identity == reference for identity in identities)


REQUIRED_IDENTITY_KEYS = ("source_revision", "source_state", "source_identity_sha256",
                          "measurement_identity_sha256", "build_identity", "host_identity",
                          "input_identity", "settings_identity")


def validate_row(row):
    """Reject a row missing identity groups or carrying private content."""
    if row.get("schema") != ROW_SCHEMA:
        raise ValueError(f"row schema is not {ROW_SCHEMA}")
    missing = [key for key in REQUIRED_IDENTITY_KEYS if not row.get(key)]
    if missing:
        raise ValueError("row is missing identity groups: " + ", ".join(missing))
    if len(str(row["measurement_identity_sha256"])) != 64:
        raise ValueError("measurement identity is not a SHA-256 digest")
    assert_public(row)
    return row


def assert_public(value):
    if isinstance(value, str):
        if "/Users/" in value or "/home/" in value or "/private/var/" in value \
                or "@" in value:
            raise PrivacyError("public evidence privacy rejection")
    elif isinstance(value, dict):
        for key, item in value.items():
            assert_public(key)
            assert_public(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            assert_public(item)


def load_registry(path):
    registry = json.loads(Path(path).read_text())
    if registry.get("schema") != "genewhip-phase12-corpus-v1":
        raise SystemExit("registry schema is not genewhip-phase12-corpus-v1")
    return registry


def execution_limits():
    scope = json.loads(EXECUTION_SCOPE.read_text())
    return scope["per_child_limits"]


def load_process_module():
    spec = importlib.util.spec_from_file_location(
        "gw_corpus_rtf_process", ROOT / "scripts/evidence/phase5_process.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git_identity():
    revision = _git("rev-parse", "HEAD").strip()
    changes = _git("status", "--porcelain")
    return revision, ("clean" if not changes.strip() else "dirty")


def host_identity():
    return {"system": os.uname().sysname, "release": os.uname().release,
            "machine": os.uname().machine}


def build_identity(build):
    cache = Path(build) / "CMakeCache.txt"
    values = {}
    for line in cache.read_text(errors="replace").splitlines():
        if ":" in line and "=" in line:
            key, value = line.split("=", 1)[0].split(":", 1)[0], line.split("=", 1)[1]
            if key in {"CMAKE_BUILD_TYPE", "CMAKE_C_COMPILER", "CMAKE_C_COMPILER_ID",
                       "CMAKE_C_COMPILER_VERSION", "CMAKE_GENERATOR",
                       "GENEWHIP_BUILD_DESKTOP", "GENEWHIP_TEST_HOOKS"}:
                values[key] = value
    return {"cmake": values, "build_configuration_sha256": hashlib.sha256(
        cache.read_bytes()).hexdigest()}


def phase6_route_module():
    if not hasattr(phase6_route_module, "_module"):
        spec = importlib.util.spec_from_file_location(
            "gw_phase6_routes_rtf", ROOT / "scripts/evidence/phase6_routes.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        phase6_route_module._module = module
    return phase6_route_module._module


def compile_route(evidence_fixture, directory):
    """Lower the full-route plan with the boundary budget Phase 6 used.

    The CLI default of 1,000,000 boundary calls exhausts RECURSION94 mid-route;
    Phase 6 validated it with 100,000,000. Tank Battle stays at the default so
    its plan bytes are unchanged.
    """
    module = phase6_route_module()
    delivery_map = module.load(DELIVERY_MAP) if evidence_fixture == "recursion94" else None
    boundary = 100_000_000 if evidence_fixture == "recursion94" else 1_000_000
    roster = module.compile_routes(delivery_map, "public-core")
    route = next((item for item in roster["routes"]
                  if item["fixture"] == evidence_fixture
                  and item["case"]["id"] == "full-route"), None)
    if route is None:
        raise SystemExit(f"no full-route plan for {evidence_fixture}")
    binary, _ = module.lower_route(
        route, boundary, delivery_map if evidence_fixture == "recursion94" else None,
        "public-core")
    directory.mkdir(parents=True, exist_ok=True)
    plan = Path(directory) / f"{evidence_fixture}--full-route.gwrc"
    plan.write_bytes(binary)
    return plan


def run_child(process_module, command, limits, cwd):
    result = process_module.run(command, cwd=cwd, timeout=limits["wall_seconds"],
                                cap=min(limits["max_stdout_stderr_bytes"], 4 * 1024 * 1024))
    receipt = getattr(result, "process_receipt", None) or {}
    if result.returncode != 0:
        raise ValueError(f"child failed ({result.returncode}): {result.stderr[-2000:]}")
    if receipt.get("process_group_cleanup") != "confirmed" or receipt.get("bound_violation"):
        raise ValueError("child process group cleanup or bound was not confirmed")
    return result, receipt


def timed_row(row, build, limits, process_module, scratch):
    descriptor = row["rtf"]
    method = descriptor["method"]
    measured = int(descriptor["measured_fields"])
    bench = Path(build) / "gw_core_benchmark"
    headless = Path(build) / "tools/session/gw_headless"
    rom = ROOT / row["rom"]
    evidence_fixture = row["checkpoint"].get("evidence_fixture")

    settings = {"method": method, "measured_fields": measured, "audio_rate_hz": 48000}
    if method in ("control", "route"):
        if method == "control":
            timed_command = [bench, rom, "aggregate", "0", "120", str(measured)]
            reference_command = timed_command + ["--untimed"]
            input_identity = {
                "kind": "control-window",
                "warmup_fields": 120,
                "measured_fields": measured,
                "events": [[1, 128], [2, 0], [4, 8], [84, 0], [121, 16], [122, 0]],
            }
        else:
            plan = compile_route(evidence_fixture, scratch / "compiled")
            capture_limit = limits["max_capture_bytes"]
            timed_command = [bench, rom, "aggregate", "0", "0", str(measured),
                             "--route-plan", plan, "--route-capture-limit", str(capture_limit)]
            reference_command = timed_command + ["--untimed"]
            input_identity = {
                "kind": "route-full-route",
                "case": "full-route",
                "compiled_sha256": hashlib.sha256(plan.read_bytes()).hexdigest(),
                "measured_fields": measured,
            }
        result, _ = run_child(process_module, [str(item) for item in reference_command],
                              limits, ROOT)
        reference = json.loads(result.stdout)
        if reference.get("untimed") is not True:
            raise ValueError("reference run was not untimed")
        reference_identity = child_output_identity(reference)
        elapsed_values, identities = [], []
        for _ in range(5):
            result, _ = run_child(process_module, [str(item) for item in timed_command],
                                  limits, ROOT)
            row_record = json.loads(result.stdout)
            if row_record.get("process_ru_maxrss_bytes", 0) > limits["max_rss_bytes"]:
                raise ValueError("child exceeded the RSS cap")
            elapsed_values.append(row_record["elapsed_ns"])
            identities.append(child_output_identity(row_record))
        if any(identity != reference_identity for identity in identities):
            raise ValueError("timed output identity diverged from the untimed reference")
    elif method == "headless-direct":
        flags, settings = [], {"save": None}
        if row["fixture_id"] == "genewhip-battery-save-v1":
            # The battery-save guest writes SRAM registers; without the admitted
            # save profile it stops after field 1. No --save path is passed, so
            # nothing is written or mutated on disk.
            flags = ["--save-profile", "sram-8k"]
            settings = {"save": None, "save_profile": "sram-8k"}
        elif row["fixture_id"] == "genewhip-sega-mapper-v1":
            flags = ["--mapper", "sega"]
            settings = {"mapper": "sega"}
        command = [str(headless), str(rom), "--fields", str(measured)] + flags
        result, _ = run_child(process_module, command, limits, ROOT)
        reference_identity = final_observation(result.stdout)
        elapsed_values, identities = [], []
        for _ in range(5):
            started = time.monotonic_ns()
            result, _ = run_child(process_module, command, limits, ROOT)
            elapsed_values.append(time.monotonic_ns() - started)
            identities.append(final_observation(result.stdout))
        if any(identity != reference_identity for identity in identities):
            raise ValueError("timed headless output identity diverged from the reference")
        input_identity = {"kind": "headless-direct", "note": "no scheduled input"}
    else:
        raise ValueError(f"unknown RTF method {method}")

    summary = summarize_samples(measured, elapsed_values)
    revision, state = git_identity()
    record = {
        "schema": ROW_SCHEMA,
        "fixture_id": row["fixture_id"],
        "title": row["title"],
        "role": row["role"],
        "excluded_from_playable_denominator": row["excluded_from_playable_denominator"],
        "method": method,
        "measured_fields": measured,
        "sample_count": summary.get("sample_count"),
        "status": summary["status"],
        "source_revision": revision,
        "source_state": state,
        "source_identity_sha256": source_identity_sha256(),
        "measurement_identity_sha256": measurement_identity_sha256(),
        "build_identity": build_identity(build),
        "host_identity": host_identity(),
        "input_identity": input_identity,
        "settings_identity": settings,
        "samples": [{"elapsed_ns": value} for value in elapsed_values],
    }
    if summary["status"] == "measured":
        record.update({key: summary[key] for key in
                       ("median_rtf", "min_rtf", "max_rtf", "spread_rtf")})
    else:
        record["reason"] = summary.get("reason")
    assert_public(record)
    if len(record["measurement_identity_sha256"]) != 64:
        raise ValueError("measurement identity is not a SHA-256 digest")
    return record


def final_observation(stdout):
    final = None
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if "fields" in record:
                final = record
    if final is None:
        raise ValueError("headless run emitted no final observation")
    # A clean run omits the zero-valued unsupported/stop_reason fields entirely.
    if final.get("fields") != 600 or final.get("unsupported", 0) != 0 \
            or final.get("stop_reason", 0) != 0:
        raise ValueError(f"headless run did not complete 600 fields cleanly: {final}")
    return {"ram_fnv1a64": final.get("ram_fnv1a64"), "fields": final.get("fields"),
            "unsupported": final.get("unsupported"), "stop_reason": final.get("stop_reason"),
            "fault_address": final.get("fault_address")}


def select_rows(registry, *, rows, fixture_id):
    selected = registry["rows"]
    if fixture_id:
        selected = [row for row in selected if row["fixture_id"] == fixture_id]
        if not selected:
            raise SystemExit(f"fixture {fixture_id} is not in the registry")
        return selected
    if rows == "playable":
        return [row for row in selected if row["role"] == "playable"]
    if rows == "supplementary":
        return [row for row in selected if row["role"] == "supplementary"]
    return list(selected)


def write_row(record, out, single):
    if single:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        return [out]
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{record['fixture_id'].replace('genewhip-', '')}-rtf.json"
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return [path]


def aggregate(inputs, out, registry):
    known = {row["fixture_id"] for row in registry["rows"]}
    rows, seen = [], set()
    for path in inputs:
        row = json.loads(Path(path).read_text())
        if row.get("schema") != ROW_SCHEMA:
            raise SystemExit(f"{path} is not a {ROW_SCHEMA} row")
        fixture_id = row.get("fixture_id")
        if fixture_id not in known:
            raise SystemExit(f"row fixture {fixture_id} is not in the registry")
        if fixture_id in seen:
            raise SystemExit(f"duplicate row for {fixture_id}")
        seen.add(fixture_id)
        assert_public(row)
        rows.append(row)
    if len(seen) != len(known):
        missing = sorted(known - seen)
        raise SystemExit("aggregate row roster is incomplete: " + ", ".join(missing))
    document = {
        "schema": "genewhip-phase12-rtf-v1",
        "playable_denominator": sum(1 for row in rows if row["role"] == "playable"),
        "rows": sorted(rows, key=lambda row: row["fixture_id"]),
    }
    assert_public(document)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    return document


def main():
    os.environ.setdefault("GENEWHIP_PROCESS_CONTEXT", "host-cleanup-v1")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY_DEFAULT)
    parser.add_argument("--build", type=Path, default=None)
    parser.add_argument("--fixture-id", default=None)
    parser.add_argument("--rows", choices=("playable", "supplementary", "all"),
                        default="all")
    parser.add_argument("--inputs", type=Path, nargs="+", default=None)
    parser.add_argument("--samples", type=int, default=MINIMUM_SAMPLES)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--aggregate", action="store_true")
    parser.add_argument("--contract-self-test", action="store_true")
    args = parser.parse_args()

    if args.contract_self_test:
        if abs(rtf_value(600, int(10.0 * 1e9)) - 1.001001001) > 1e-6:
            raise SystemExit("formula self-test failed")
        print("corpus_rtf self-test: pass")
        return
    if args.inputs is not None and not args.aggregate:
        raise SystemExit("--inputs is valid only with --aggregate")
    if args.aggregate and not args.inputs:
        raise SystemExit("--aggregate requires --inputs")

    registry = load_registry(args.registry)
    if args.aggregate:
        out = args.out or ROOT / "evidence" / "phase12-rtf.json"
        aggregate(args.inputs, out, registry)
        print(f"wrote {out}")
        return

    if args.build is None:
        raise SystemExit("--build is required for measurement")
    build = args.build.resolve()
    limits = execution_limits()
    process_module = load_process_module()
    rows = select_rows(registry, rows=args.rows, fixture_id=args.fixture_id)
    if not rows:
        raise SystemExit("no rows selected")
    if args.samples < MINIMUM_SAMPLES:
        if args.out is None or len(rows) != 1:
            raise SystemExit("--samples below the five-sample floor requires --out")
        record = {
            "schema": ROW_SCHEMA,
            "fixture_id": rows[0]["fixture_id"],
            "title": rows[0]["title"],
            "role": rows[0]["role"],
            "excluded_from_playable_denominator": rows[0]["excluded_from_playable_denominator"],
            "method": rows[0]["rtf"]["method"],
            "measured_fields": rows[0]["rtf"]["measured_fields"],
            "sample_count": args.samples,
            "status": "unmeasured",
            "reason": f"only {args.samples} timed samples; {MINIMUM_SAMPLES} required",
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        raise SystemExit(1)

    single = args.fixture_id is not None or args.out is None or args.out.suffix == ".json"
    if single and args.out is None:
        raise SystemExit("--out is required for a single measured row")
    written, failed = [], False
    for row in rows:
        with tempfile.TemporaryDirectory(prefix="gw-phase12-rtf-", dir=build) as tmp:
            scratch = Path(tmp)
            record = timed_row(row, build, limits, process_module, scratch)
        if record["status"] != "measured":
            failed = True
        written += write_row(record, args.out, single)
        print(f"{row['fixture_id']}: {record['status']} "
              f"({record.get('sample_count')} samples)")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
