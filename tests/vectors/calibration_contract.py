#!/usr/bin/env python3
"""Write and check the committed full-lane calibration record.

The record is evidence, never a hand edit: `--write` aggregates the measured
authoring report's per-form timing stats, takes the exact roster from the
manifest, copies the report denominator and bounds, and records one row per
exact sub-form with its compared/short/long counts, deltas and MC68000UM
citation. `--check` is the default action and rejects a dropped form, a nonzero
deviation, a mismatched citation, an unreconciled denominator or a widened
maximum. Three in-memory corruptions prove each refusal by name.
"""
import argparse
import copy
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parents[1]
sys.path.insert(0, str(ROOT))
import timing  # noqa: E402

RECORD_PATH = ROOT / "timing_calibration.json"
SCHEMA_VERSION = 1
MAX_RSS_MIB = 256
MAX_SECONDS = 120
DENOMINATOR_KEYS = ("upstream_files", "records", "pass", "fail", "unsupported", "excluded")


class RecordError(Exception):
    """A named refusal: the record or report cannot back the exact set."""


def manifest_path():
    return ROOT / "manifest.json"


def exact_roster(manifest):
    """Every sub-form the manifest classes exact, from files[].forms."""
    roster = set()
    for entry in manifest["files"]:
        for name, policy in entry["forms"].items():
            if policy["timing_class"] == "exact":
                roster.add(name)
    return roster


def source_revision():
    """The git revision the record was written against; never guessed."""
    try:
        revision = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                                  capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        raise RecordError("source revision unavailable: %s" % error) from None
    if revision.returncode != 0:
        raise RecordError("source revision unavailable: %s" % revision.stderr.strip())
    value = revision.stdout.strip()
    if len(value) != 40 or any(character not in "0123456789abcdef" for character in value):
        raise RecordError("source revision is not a full git SHA: %r" % (value,))
    return value


def render_rows(stats, roster):
    """One row per exact form; a form without a clean compared record refuses."""
    rows = []
    for name in sorted(roster):
        cell = stats.get(name)
        if not isinstance(cell, dict) or int(cell.get("compared", 0)) <= 0:
            raise RecordError("exact form has no compared full-lane records: " + name)
        if int(cell.get("short", 0)) or int(cell.get("long", 0)):
            raise RecordError("exact form measured a deviation: %s (short %d, long %d)"
                              % (name, int(cell.get("short", 0)), int(cell.get("long", 0))))
        rows.append({"form": name,
                     "compared": int(cell["compared"]),
                     "exact": int(cell.get("exact", 0)),
                     "short": int(cell.get("short", 0)),
                     "long": int(cell.get("long", 0)),
                     "min_delta": cell.get("min_delta"),
                     "max_delta": cell.get("max_delta"),
                     "citation": timing.MANUAL_TOTAL[name]})
    return rows


def build_record(report, manifest, revision):
    """The complete record from the measured report; refuses a nonzero deviation."""
    stats = timing.aggregate_stats(report)
    roster = exact_roster(manifest)
    denominator = report.get("denominator")
    if not isinstance(denominator, dict):
        raise RecordError("report has no denominator block")
    bounds = report.get("bounds")
    if not isinstance(bounds, dict):
        raise RecordError("report has no bounds block")
    return {
        "schema_version": SCHEMA_VERSION,
        "corpus_revision": report.get("revision"),
        "source_revision": revision,
        "denominator": {key: denominator.get(key) for key in DENOMINATOR_KEYS},
        "bounds": {"peak_rss_mib": bounds.get("peak_rss_mib"),
                   "wall_seconds": bounds.get("wall_seconds"),
                   "max_rss_mib": bounds.get("max_rss_mib"),
                   "max_seconds": bounds.get("max_seconds")},
        "exact_forms": render_rows(stats, roster),
    }


def check_record(record, manifest):
    """Reject every unsupported exact claim with a named reason."""
    if record.get("schema_version") != SCHEMA_VERSION:
        raise RecordError("schema_version is not %d" % SCHEMA_VERSION)
    corpus_revision = record.get("corpus_revision")
    if not isinstance(corpus_revision, str) or len(corpus_revision) != 40:
        raise RecordError("corpus_revision is not a full SHA")
    source = record.get("source_revision")
    if not isinstance(source, str) or len(source) != 40:
        raise RecordError("source_revision is not a full SHA")
    denominator = record.get("denominator")
    if not isinstance(denominator, dict):
        raise RecordError("record has no denominator block")
    if denominator.get("upstream_files") != 127:
        raise RecordError("denominator upstream_files is not 127")
    if denominator.get("records") != 317500:
        raise RecordError("denominator records is not 317500")
    if denominator.get("fail") != 0:
        raise RecordError("denominator fail is not 0")
    total = sum(int(denominator.get(key) or 0)
                for key in ("pass", "fail", "unsupported", "excluded"))
    if total != 317500:
        raise RecordError("denominator counts do not reconcile to 317500")
    bounds = record.get("bounds")
    if not isinstance(bounds, dict):
        raise RecordError("record has no bounds block")
    if bounds.get("max_rss_mib") != MAX_RSS_MIB:
        raise RecordError("max_rss_mib widened from %d" % MAX_RSS_MIB)
    if bounds.get("max_seconds") != MAX_SECONDS:
        raise RecordError("max_seconds widened from %d" % MAX_SECONDS)
    if not isinstance(bounds.get("peak_rss_mib"), (int, float)) \
            or bounds["peak_rss_mib"] > MAX_RSS_MIB:
        raise RecordError("measured peak RSS exceeds the %d MiB maximum" % MAX_RSS_MIB)
    if not isinstance(bounds.get("wall_seconds"), (int, float)) \
            or bounds["wall_seconds"] > MAX_SECONDS:
        raise RecordError("measured wall time exceeds the %d s maximum" % MAX_SECONDS)
    rows = record.get("exact_forms")
    if not isinstance(rows, list) or not rows:
        raise RecordError("record has no exact_forms rows")
    names = [row.get("form") for row in rows]
    if len(names) != len(set(names)):
        raise RecordError("record carries a duplicate exact form")
    expected = exact_roster(manifest)
    if set(names) != expected:
        missing = sorted(expected - set(names))
        extra = sorted(set(names) - expected)
        raise RecordError("record exact roster differs from manifest: missing=%s extra=%s"
                          % (missing, extra))
    for row in rows:
        name = row["form"]
        if int(row.get("short", 0)) or int(row.get("long", 0)):
            raise RecordError("record carries a deviation for %s (short %d, long %d)"
                              % (name, int(row.get("short", 0)), int(row.get("long", 0))))
        if int(row.get("compared", 0)) <= 0:
            raise RecordError("record has zero compared records for " + name)
        if int(row.get("exact", 0)) != int(row.get("compared", 0)):
            raise RecordError("record exact count differs from compared for " + name)
        if row.get("min_delta") != 0 or row.get("max_delta") != 0:
            raise RecordError("record carries a nonzero delta for " + name)
        if row.get("citation") != timing.MANUAL_TOTAL.get(name):
            raise RecordError("record citation differs from the manual total for " + name)
    return record


def corruptions(record):
    """Each case changes exactly one invariant the checker must catch."""
    first = record["exact_forms"][0]["form"]
    return [
        ("dropped form", lambda document: document.__setitem__(
            "exact_forms", [row for row in document["exact_forms"]
                            if row["form"] != first])),
        ("nonzero deviation", lambda document: next(
            row for row in document["exact_forms"]
            if row["form"] == first).__setitem__("short", 1)),
        ("widened maximum", lambda document: document["bounds"].__setitem__(
            "max_rss_mib", 512)),
    ]


def write_record(report_path, target):
    manifest = json.loads(manifest_path().read_text())
    report = json.loads(report_path.read_text())
    record = build_record(report, manifest, source_revision())
    check_record(record, manifest)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(record, indent=2) + "\n")
    print("timing_calibration written: %s (%d exact forms, %s)"
          % (target, len(record["exact_forms"]), record["source_revision"][:12]))
    return 0


def check_target(target):
    manifest = json.loads(manifest_path().read_text())
    record = json.loads(target.read_text())
    check_record(record, manifest)
    for name, mutate in corruptions(record):
        candidate = copy.deepcopy(record)
        mutate(candidate)
        try:
            check_record(candidate, manifest)
        except (RecordError, ValueError, KeyError, TypeError) as error:
            print("corrupt record rejected: %s (%s)" % (name, error))
        else:
            raise RecordError("corrupt record accepted: %s" % name)
    print("timing_calibration: PASS (%d exact forms, bounds within %d MiB / %d s, "
          "3 corruptions rejected)"
          % (len(record["exact_forms"]), MAX_RSS_MIB, MAX_SECONDS))
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true",
                        help="write the record from a measured authoring report")
    parser.add_argument("--check", action="store_true",
                        help="check the record (the default action)")
    parser.add_argument("--report", type=pathlib.Path,
                        help="full-lane authoring report carrying timing_stats")
    parser.add_argument("--record", type=pathlib.Path, default=RECORD_PATH,
                        help="record path (default: committed timing_calibration.json)")
    arguments = parser.parse_args()
    try:
        if arguments.write:
            if not arguments.report:
                raise RecordError("--write requires --report")
            return write_record(arguments.report, arguments.record)
        return check_target(arguments.record)
    except (RecordError, OSError, ValueError, KeyError, TypeError) as error:
        print("timing_calibration: FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
