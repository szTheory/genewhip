#!/usr/bin/env python3
"""Recompute the v0.6.0 release documentation numbers from committed evidence.

Standard library only. The contract reads the vector manifest, the committed
pass baseline, the timing calibration, the measured bounds, the frozen Phase 28
RTF report, the authored C timing roster and the release prose. It downloads
nothing, builds nothing and writes nothing. The v0.6 RTF medians are recomputed
from the frozen report so refreshing the live baseline for v0.7 cannot relabel
the historical v0.6 section.

Every documented count, class and median is *derived* from its evidence file
and then matched against the prose, so a hand-edited number in any documented
sentence cannot pass. A second set of frozen expectations guards the evidence
itself so a drifted manifest, baseline, roster or report fails with a named
reason rather than silently re-deriving the prose.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

FIVE_COMPARISON_EXCLUDED = ("CLR", "MOVEfromSR", "TAS", "DIVS", "DIVU")
EXPECTED_DENOMINATOR = {
    "upstream_files": 127,
    "records": 317500,
    "pass": 60530,
    "fail": 0,
    "unsupported": 16916,
    "excluded": 240054,
}
EXPECTED_CLASS_COUNTS = {
    "state-user-trace": 237898,
    "address-error-frame": 13949,
    "state-supervisor-write": 2312,
    "exception-frame": 1891,
    "instruction-form": 920,
}
EXPECTED_TIMING = {"exact": (54, 79), "approximate": (54, 96), "excluded": (3, 5)}
EXPECTED_EXCLUDED_NAMES = ("LINEA", "LINEF", "SUBX.reg")
EXPECTED_BOUNDS = (84.64, 5.43, 256.0, 120.0)
EXPECTED_RTF_TITLES = ("Tank Battle", "RECURSION94", "independent-game-v2")
RTF_DESCRIPTORS = {
    "Tank Battle": "route",
    "RECURSION94": "route",
    "independent-game-v2": "control",
}
COMPATIBILITY_SENTENCE = (
    "43 of 43 named cases are unknown (reason: private-rom-not-available); "
    "the authored-fixture denominator is 42 and is separate and public."
)


def fail(reason):
    print("FAIL: " + reason)
    sys.exit(1)


def read_text(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def read_json(relative):
    return json.loads(read_text(relative))


def normalized(text):
    """Collapse all runs of whitespace so prose wrapped across lines matches."""
    return " ".join(text.split())


def require_sentence(haystack, sentence, label):
    if normalized(sentence) not in haystack:
        fail("%s: documented sentence is absent or its numbers changed: %s" % (label, sentence))


# ---------------------------------------------------------------- evidence ---
manifest = read_json("tests/vectors/manifest.json")
baseline = read_json("tests/vectors/vector_pass_baseline.json")
calibration = read_json("tests/vectors/timing_calibration.json")
bounds = read_json("tests/vectors/bounds.json")
# The v0.6.0 RTF medians are history. Plan 35-05 freezes the pre-refresh report
# here before refreshing the live evidence/phase27-rtf-report.json for v0.7, so
# this historical section keeps recomputing from its own record.
FROZEN_RTF_REPORT = "evidence/phase28-rtf-report.json"
rtf = read_json(FROZEN_RTF_REPORT)

denominator = manifest["denominator"]
totals = baseline["totals"]

recomputed = {
    "upstream_files": denominator["upstream_files"],
    "records": denominator["records"],
    "pass": totals["pass"],
    "fail": totals["fail"],
    "unsupported": totals["unsupported"],
    "excluded": totals["excluded"],
}
for key, expected in EXPECTED_DENOMINATOR.items():
    if recomputed[key] != expected:
        fail("evidence %s is %d, expected %d" % (key, recomputed[key], expected))

class_counts = totals["class_counts"]
if class_counts != EXPECTED_CLASS_COUNTS:
    fail("baseline class_counts %r differ from the documented classes %r"
         % (class_counts, EXPECTED_CLASS_COUNTS))

# ------------------------------------------------------------- timing class ---
pairs = {"exact": 0, "approximate": 0, "unmodeled": 0, "excluded": 0}
names = {"exact": set(), "approximate": set(), "unmodeled": set(), "excluded": set()}
for source in manifest["files"]:
    for sub_form, form in source.get("forms", {}).items():
        timing_class = form["timing_class"]
        if timing_class not in pairs:
            fail("manifest form %r carries unknown timing_class %r" % (sub_form, timing_class))
        pairs[timing_class] += 1
        names[timing_class].add(sub_form)

for timing_class, (expected_names, expected_pairs) in EXPECTED_TIMING.items():
    if len(names[timing_class]) != expected_names or pairs[timing_class] != expected_pairs:
        fail("timing class %r is %d names / %d pairs, expected %d / %d"
             % (timing_class, len(names[timing_class]), pairs[timing_class],
                expected_names, expected_pairs))

if tuple(sorted(names["excluded"])) != EXPECTED_EXCLUDED_NAMES:
    fail("excluded sub-form names are %r, expected %r"
         % (tuple(sorted(names["excluded"])), EXPECTED_EXCLUDED_NAMES))
for sub_form in EXPECTED_EXCLUDED_NAMES:
    seen = 0
    for source in manifest["files"]:
        form = source.get("forms", {}).get(sub_form)
        if form is None:
            continue
        seen += 1
        if form["timing_class"] != "excluded":
            fail("sub-form %r is not classed excluded in %s" % (sub_form, source["path"]))
    if seen == 0:
        fail("excluded sub-form %r is missing from the manifest" % sub_form)

comparison_seen = {sub_form: 0 for sub_form in FIVE_COMPARISON_EXCLUDED}
for sub_form in FIVE_COMPARISON_EXCLUDED:
    for source in manifest["files"]:
        form = source.get("forms", {}).get(sub_form)
        if form is None:
            continue
        comparison_seen[sub_form] += 1
        if form["timing_class"] != "approximate":
            fail("comparison-excluded family %r is classed %r, expected approximate"
                 % (sub_form, form["timing_class"]))
    if comparison_seen[sub_form] == 0:
        fail("comparison-excluded family %r is missing from the manifest" % sub_form)

total_pairs = sum(pairs.values())
if total_pairs != pairs["exact"] + pairs["approximate"] + pairs["excluded"] + pairs["unmodeled"]:
    fail("timing classes do not partition the manifest sub-forms")

# --------------------------------------------------------------- C roster ---
cpu_source = read_text("tests/api/cpu_timing_contract.c")
start = cpu_source.index("exact_rows[] = {")
end = cpu_source.index("\n};", start)
roster = re.findall(r'\{\s*"([^"]+)",\s*"([^"]+)"', cpu_source[start:end])
roster_rows = len(roster)
family_tokens = len({family for _, family in roster})
if roster_rows != 54 or family_tokens != 40:
    fail("C roster is %d rows across %d family tokens, expected 54 / 40"
         % (roster_rows, family_tokens))

if len(calibration["exact_forms"]) != 54:
    fail("timing calibration carries %d exact forms, expected 54"
         % len(calibration["exact_forms"]))

# -------------------------------------------------------------------- RTF ---
playable = [row for row in rtf["rows"]
            if row.get("role") == "playable"
            and not row.get("excluded_from_playable_denominator")]
if rtf["playable_denominator"] != 3 or len(playable) != 3:
    fail("playable denominator is %r / %d rows, expected 3"
         % (rtf["playable_denominator"], len(playable)))
if {row["title"] for row in playable} != set(EXPECTED_RTF_TITLES):
    fail("playable titles are %r, expected %r"
         % (sorted(row["title"] for row in playable), sorted(EXPECTED_RTF_TITLES)))
for row in playable:
    if row["sample_count"] != 5:
        fail("%s sample_count is %d, expected 5" % (row["title"], row["sample_count"]))
    if not row["min_rtf"] <= row["median_rtf"] <= row["max_rtf"]:
        fail("%s median is outside its min/max bounds" % row["title"])
    if row["min_rtf"] < 1.0:
        fail("%s min_rtf %r is below the 1.0 floor" % (row["title"], row["min_rtf"]))

medians = {row["title"]: "%.3fx" % round(row["median_rtf"], 3) for row in playable}

# -------------------------------------------------------- expected prose ---
sentence_denominator = (
    "The v0.6.0 evidence denominator is %d upstream files and %s records: "
    "%s pass, %s fail, %s unsupported and %s excluded."
    % (recomputed["upstream_files"], format(recomputed["records"], ","),
       format(recomputed["pass"], ","), format(recomputed["fail"], ","),
       format(recomputed["unsupported"], ","), format(recomputed["excluded"], ","))
)
sentence_classes = (
    "The exclusion classes are state-user-trace %s, address-error-frame %s, "
    "state-supervisor-write %s, exception-frame %s and instruction-form %s."
    % (format(class_counts["state-user-trace"], ","),
       format(class_counts["address-error-frame"], ","),
       format(class_counts["state-supervisor-write"], ","),
       format(class_counts["exception-frame"], ","),
       format(class_counts["instruction-form"], ","))
)
sentence_timing = (
    "The four timing classes are exact %d unique sub-form names across %d "
    "(file, sub-form) pairs, approximate %d across %d pairs, unmodeled %d and "
    "excluded %d across %d pairs."
    % (len(names["exact"]), pairs["exact"], len(names["approximate"]),
       pairs["approximate"], pairs["unmodeled"], len(names["excluded"]),
       pairs["excluded"])
)
excluded_names = sorted(names["excluded"])
sentence_excluded_names = (
    "%d sub-form names carry timing class excluded: %s and %s."
    % (len(excluded_names), ", ".join(excluded_names[:-1]), excluded_names[-1])
)
sentence_five = (
    "Five families (%s and %s) are excluded from timing comparison and report "
    "not_compared."
    % (", ".join(FIVE_COMPARISON_EXCLUDED[:-1]), FIVE_COMPARISON_EXCLUDED[-1])
)
sentence_roster = (
    "The authored per-form contract tests/api/cpu_timing_contract.c carries %d "
    "exact sub-forms across %d family tokens." % (roster_rows, family_tokens)
)
sentence_tas_unknown = (
    "The Genesis read-modify-write write-completion behaviour of TAS remains UNKNOWN."
)
sentence_no_claim = "No cycle-accuracy or whole-game-compatibility claim is made."

cpu_doc = normalized(read_text("docs/cpu.md"))
for label, sentence in (
    ("docs/cpu.md denominator", sentence_denominator),
    ("docs/cpu.md exclusion classes", sentence_classes),
    ("docs/cpu.md timing classes", sentence_timing),
    ("docs/cpu.md excluded names", sentence_excluded_names),
    ("docs/cpu.md five comparison-excluded families", sentence_five),
    ("docs/cpu.md C roster", sentence_roster),
    ("docs/cpu.md TAS unknown", sentence_tas_unknown),
    ("docs/cpu.md no-claim boundary", sentence_no_claim),
):
    require_sentence(cpu_doc, sentence, label)

# ----------------------------------------------------------------- delivery ---
delivery_doc = normalized(read_text("docs/delivery.md"))
for snippet in (
    "It ships three package kinds",
    "macOS arm64 SDL-free SDK/diagnostic archive",
    "macOS arm64 SDL3 Desktop archive",
    "Linux x86_64 Libretro core archive",
    "unsigned and unnotarized",
    "all 43 named cases remain `unknown` with reason `private-rom-not-available`",
):
    require_sentence(delivery_doc, snippet, "docs/delivery.md v0.6.0 section")

if "v0.6.0" not in delivery_doc:
    fail("docs/delivery.md does not name v0.6.0")

# ------------------------------------------------ published v0.6.0 section ---
PUBLISHED_HEADING = "### Published v0.6.0 release"
VECTOR_SENTENCE = (
    "The full 127-file vector lane is a release-source gate, not a "
    "downloaded-byte gate: the shipped archives contain no vector runner and "
    "no C test binary."
)

delivery_raw = read_text("docs/delivery.md")
if PUBLISHED_HEADING not in delivery_raw:
    fail("docs/delivery.md has no %r section" % PUBLISHED_HEADING)
published = normalized(delivery_raw.split(PUBLISHED_HEADING, 1)[1].split("\n## ", 1)[0])

source_evidence = read_json("evidence/phase28-release-source-evidence.json")
release_record = read_json("evidence/phase28-release.json")
adoption_record = read_json("evidence/phase28-adoption.json")

source_sha = source_evidence["merge"]["merge_commit"]
if release_record["source_sha"] != source_sha:
    fail("release record source %r does not match the release-source merge %r"
         % (release_record["source_sha"], source_sha))
require_sentence(published, source_sha, "docs/delivery.md published v0.6.0 source commit")

for label, identity in (("qualification", release_record["qualification"]),
                        ("publisher", release_record["publisher"])):
    if identity["run_attempt"] is None:
        fail("%s run attempt is not recorded" % label)
    require_sentence(published,
                     "run %s, attempt %s" % (identity["run_id"], identity["run_attempt"]),
                     "docs/delivery.md published v0.6.0 %s run" % label)

digests = release_record["asset_digests"]
if len(digests) != 11:
    fail("release record carries %d asset digests, expected 11" % len(digests))
for name, sha256 in sorted(digests.items()):
    row = "| `%s` | `%s` |" % (name, sha256)
    if row not in published:
        fail("docs/delivery.md published v0.6.0 table lacks the row %r" % row)

if adoption_record.get("release_tag") != "v0.6.0":
    fail("adoption record is not for v0.6.0")
if release_record.get("adoption") != adoption_record.get("adoption_outcome"):
    fail("release record adoption %r does not match the combined outcome %r"
         % (release_record.get("adoption"), adoption_record.get("adoption_outcome")))
require_sentence(published,
                 "the combined adoption outcome is `%s`"
                 % adoption_record["adoption_outcome"],
                 "docs/delivery.md published v0.6.0 adoption outcome")

linux_lane = adoption_record["lanes"]["linux"]
linux_run = linux_lane.get("adoption_workflow") or {}
if linux_lane.get("outcome") != "pass":
    fail("Linux adoption lane is not pass")
require_sentence(published,
                 "run %s, attempt %s" % (linux_run.get("run_id"),
                                         linux_run.get("run_attempt")),
                 "docs/delivery.md published v0.6.0 hosted Linux run")

macos_lane = read_json("evidence/phase28-adoption-macos.json")
if macos_lane.get("release_tag") != "v0.6.0":
    fail("macOS adoption record is not for v0.6.0")
if macos_lane.get("outcome") != "pass":
    fail("macOS adoption lane is not pass")
visible = macos_lane["visible_checkpoint"]
if visible.get("outcome") != "pass":
    fail("macOS visible-checkpoint proof is not pass")
sdk = macos_lane["sdk"]
sentence_visible = (
    "On macOS 26.6.2 arm64 the downloaded Desktop archive reproduced the "
    "recorded visible checkpoint from the packaged triage-control fixture: "
    "%d field hashes, %d enabled display lines, %s visible layer pixels, CRAM "
    "entry 1 at `0x%04X` and the first field-hash change at field %d."
    % (visible["fields"], visible["display_enabled_lines"],
       format(visible["visible_layer_pixels"], ","), visible["cram_entry_1"],
       visible["first_change_field"])
)
sentence_sdk = (
    "The downloaded SDK archive's shipped consumer configured with `%s`, "
    "built, linked and passed its CTest suite."
    % sdk["consumer_request"]
)
require_sentence(published, sentence_visible,
                 "docs/delivery.md published v0.6.0 macOS visible checkpoint")
require_sentence(published, sentence_sdk,
                 "docs/delivery.md published v0.6.0 macOS SDK consumer")
require_sentence(published, VECTOR_SENTENCE,
                 "docs/delivery.md published v0.6.0 vector-lane boundary")

# -------------------------------------------------------------- performance ---
measured_rss, measured_wall, max_rss, max_seconds = (
    bounds["measured_peak_rss_mib"], bounds["measured_wall_seconds"],
    bounds["max_rss_mib"], bounds["max_seconds"],
)
if (measured_rss, measured_wall, max_rss, max_seconds) != EXPECTED_BOUNDS:
    fail("bounds are %r, expected %r"
         % ((measured_rss, measured_wall, max_rss, max_seconds), EXPECTED_BOUNDS))

sentence_bounds = (
    "%.2f MiB peak RSS and %.2f s wall against the declared %.0f MiB and %.0f s maxima"
    % (measured_rss, measured_wall, max_rss, max_seconds)
)
sentence_rtf = (
    "The three RTF medians are %s for the Tank Battle route, %s for the "
    "RECURSION94 route and %s for the independent-game-v2 control"
    % (medians["Tank Battle"], medians["RECURSION94"], medians["independent-game-v2"])
)
performance_doc = normalized(read_text("docs/performance.md"))
for label, sentence in (
    ("docs/performance.md measured bounds", sentence_bounds),
    ("docs/performance.md RTF medians", sentence_rtf),
):
    require_sentence(performance_doc, sentence, label)

# -------------------------------------------------------------------- README ---
readme = read_text("README.md")
distribution_rows = [line for line in readme.splitlines() if line.startswith("| Distribution |")]
if len(distribution_rows) != 1:
    fail("README.md has %d Distribution rows, expected 1" % len(distribution_rows))
distribution = distribution_rows[0]
for token in ("v0.5.0", "v0.6.0", "unsigned and unnotarized",
              "macOS 26.6.2 arm64", "hosted Ubuntu 24.04 x86_64"):
    if token not in distribution:
        fail("README.md Distribution row lacks %r" % token)

# ------------------------------------------------------------- compatibility ---
compatibility_doc = normalized(read_text("docs/compatibility.md"))
if normalized(COMPATIBILITY_SENTENCE) not in compatibility_doc:
    fail("docs/compatibility.md is missing the unchanged 43-of-43 denominator sentence")

print("PASS: phase28_release_docs_contract")
