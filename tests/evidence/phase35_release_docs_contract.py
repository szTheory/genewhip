#!/usr/bin/env python3
"""Recompute the v0.7.0 release documentation numbers from committed evidence.

Standard library only. The contract recomputes the VDP ledger status counts and
the v0.7 delta from ``evidence/vdp_sources.json``, checks them against the
generated ``evidence/phase35-ledger-delta.json`` record, recomputes the vector
denominator and the refreshed RTF medians, and then requires every one of those
numbers and every documented limitation token in ``V07_RELEASE_BODY`` and in the
``## v0.7.0 prerelease documentation`` section of ``docs/delivery.md``. It
downloads nothing, builds nothing and writes nothing.

Every documented count is *derived* from its evidence file and then matched
against the prose, so a hand-edited number in a documented sentence cannot pass.
The published-section checks run only once ``evidence/phase35-release.json``
exists, so the pre-publication tree passes and never claims a source commit or an
asset digest it has not measured.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.release import promote  # noqa: E402

LEDGER = "evidence/vdp_sources.json"
DELTA_RECORD = "evidence/phase35-ledger-delta.json"
REGRESSION_RECORD = "evidence/phase35-regression.json"
REBASELINE_RECORD = "evidence/phase35-rtf-rebaseline.json"
RELEASE_RECORD = "evidence/phase35-release.json"
DELIVERY_DOC = "docs/delivery.md"

V07_SECTION = "## v0.7.0 prerelease documentation"
V06_SECTION = "## v0.6.0 prerelease documentation"
PUBLISHED_V07_HEADING = "### Published v0.7.0 release"

STATUSES = ("modeled", "declared-approximate", "declared-unknown", "not-implemented")
BOUND_STATUSES = ("modeled", "declared-approximate")

# The seven deferred VDP depth items stay named as unknowns rather than implied
# support. The release body and the docs section must carry each one verbatim.
DEFERRED_VDP_UNKNOWNS = (
    "Interlace mode 1",
    "window left-boundary disfigurement bug",
    "VRAM-copy/sprite-cache corruption asymmetry",
    "line-224 HINT/VINT race fallback",
    "per-tick H table",
    "CRAM mid-line effects",
    "128 KiB VRAM",
)
REQUIRED_BODY_TOKENS = (
    "unsigned and unnotarized",
    "Whole-game compatibility",
    "physical display and audio quality",
    "latency",
    "unmeasured platforms",
    "43 private commercial named rows",
    "private-rom-not-available",
    "No cycle-accuracy claim",
    "write-completion question remains UNKNOWN",
    "Phase 12 desktop stock-RetroArch lanes",
) + DEFERRED_VDP_UNKNOWNS
PACKAGE_KINDS = (
    "macOS arm64 SDL-free SDK/diagnostic archive",
    "macOS arm64 SDL3 Desktop archive",
    "Linux x86_64 Libretro core archive",
)
VECTOR_SENTENCE = (
    "The full 127-file vector lane is a release-source gate and the shipped "
    "archives contain no vector runner."
)
SIXTY_FOUR_HEX = re.compile(r"\b[0-9a-f]{64}\b")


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


def section(raw, heading):
    """Return the normalized body of one level-2 section, excluding its heading."""
    if heading not in raw:
        fail("docs/delivery.md has no %r section" % heading)
    body = raw.split(heading, 1)[1]
    body = body.split("\n## ", 1)[0]
    return normalized(body)


# ------------------------------------------------------------------ ledger ---
ledger = read_json(LEDGER)
rows = ledger["rows"]
counts = {status: 0 for status in STATUSES}
for row in rows:
    status = row.get("status")
    if status not in counts:
        fail("ledger row %r carries unknown status %r" % (row.get("behavior"), status))
    counts[status] += 1
counts["rows"] = len(rows)

delta_record = read_json(DELTA_RECORD)
if delta_record.get("ledger") != LEDGER:
    fail("delta record names ledger %r, expected %r" % (delta_record.get("ledger"), LEDGER))
if delta_record.get("schema") != "genewhip-v07-ledger-delta-v1":
    fail("delta record schema is %r" % delta_record.get("schema"))
if delta_record.get("counts") != counts:
    fail("delta record counts %r disagree with the ledger %r"
         % (delta_record.get("counts"), counts))

start = delta_record["start"]["counts"]
delta = delta_record["delta"]
for key in counts:
    if start[key] + delta[key] != counts[key]:
        fail("delta %s is %+d but %d + %+d != %d"
             % (key, delta[key], start[key], delta[key], counts[key]))

phases = delta_record["phases"]
if not phases or phases[-1].get("phase") != "current":
    fail("delta record does not end with the current phase")
if phases[0]["counts"] != start:
    fail("delta record start block disagrees with its first history phase")
if phases[-1]["counts"] != counts:
    fail("delta record current phase disagrees with the ledger counts")
for key in counts:
    if phases[-1]["counts"][key] - phases[0]["counts"][key] != delta[key]:
        fail("delta %s does not match the recorded phase chain" % key)

bound = [row for row in rows if row["status"] in BOUND_STATUSES]
both_halves = [row for row in bound
               if row.get("fixture")
               and row.get("control", {}).get("failing_before")
               and row.get("control", {}).get("passing_after")]
controls = delta_record["controls"]
if controls.get("bound_statuses") != list(BOUND_STATUSES):
    fail("delta record bound statuses are %r" % controls.get("bound_statuses"))
if controls.get("bound_rows") != len(bound):
    fail("delta record bound_rows is %r but the ledger has %d bound rows"
         % (controls.get("bound_rows"), len(bound)))
if controls.get("bound_rows_registered") != len(bound):
    fail("delta record bound_rows_registered is %r but the ledger has %d bound rows"
         % (controls.get("bound_rows_registered"), len(bound)))
# Re-derive registration instead of trusting the record's count: the roster
# contract owns the parser, and this contract requires the same answer.
from tests.evidence import control_roster_contract as _roster  # noqa: E402
_executables, _commands = _roster.registration_index()
for _row in bound:
    try:
        _roster.check_registration(_row, _executables, _commands)
    except _roster.ContractError as _error:
        fail(str(_error))
if controls.get("bound_rows_with_both_halves") != len(both_halves):
    fail("delta record bound_rows_with_both_halves is %r but the ledger has %d"
         % (controls.get("bound_rows_with_both_halves"), len(both_halves)))
if len(bound) != 48:
    fail("the ledger has %d bound rows, expected 48" % len(bound))
if delta_record.get("privacy", {}).get("scan") != "pass":
    fail("delta record privacy scan is not pass")
if delta_record.get("privacy", {}).get("forbidden_tokens") != 0:
    fail("delta record privacy scan found forbidden tokens")

# ------------------------------------------------------------------ vector ---
regression = read_json(REGRESSION_RECORD)
denominator = regression["vector"]["denominator"]
vector_outcome = regression["vector"]["baseline"]["outcome"]
if vector_outcome != "pass":
    fail("regression record vector baseline outcome is %r, expected pass" % vector_outcome)
if denominator["upstream_files"] != 127 or denominator["records"] != 317500:
    fail("regression record denominator is not the 127-file / 317500-record lane")
if denominator["fail"] != 0:
    fail("regression record vector lane has %d failures" % denominator["fail"])

# --------------------------------------------------------------------- RTF ---
rebaseline = read_json(REBASELINE_RECORD)
rtf_sentence = None
identity_sentence = None
if rebaseline.get("outcome") == "refreshed":
    # The v0.7.0 docs sentence is bound to the v0.7.0 measurement, whose history this record
    # is -- not to the live report, which a later phase may re-measure for a new measured-input
    # set (Phase 45 did). Reading the live report here made the v0.7.0 section's numbers change
    # every time the baseline was legitimately refreshed, which is not a claim about v0.7.0.
    if rebaseline.get("playable_denominator") != 3:
        fail("rebaseline record playable denominator is not 3")
    rows = rebaseline.get("rows") or {}
    expected_rows = {"genewhip-phase5-a", "genewhip-phase5-b",
                     "genewhip-independent-game-v2"}
    if set(rows) != expected_rows:
        fail("rebaseline record rows are %r" % sorted(rows))
    medians = {key: "%.3fx" % round(row["new_median_rtf"], 3)
               for key, row in rows.items()}
    rtf_sentence = (
        "The three RTF medians are %s for the Tank Battle route, %s for the "
        "RECURSION94 route and %s for the independent-game-v2 control"
        % (medians["genewhip-phase5-a"], medians["genewhip-phase5-b"],
           medians["genewhip-independent-game-v2"])
    )
    identity = rebaseline.get("new_measurement_identity_sha256") or ""
    if not re.fullmatch(r"[0-9a-f]{12,64}", identity):
        fail("rebaseline record has no measured new identity")
    # This record is the history of the v0.7.0 rebaseline event; the file it names is the live
    # baseline, which a later phase may legitimately re-measure for a new measured-input set
    # (Phase 45 did). The two identities therefore agree only until the next re-measurement, so
    # the binding asserted here is that the record names the live baseline file and that the
    # live baseline carries a well-formed identity -- never that the historical and live
    # measurements are the same one. The v0.7.0 docs sentence is still bound to *this* record's
    # identity below, which is what keeps the published claim honest about what was measured.
    if rebaseline.get("new_baseline") != "evidence/phase27-rtf-baseline.json":
        fail("rebaseline record names %r, expected evidence/phase27-rtf-baseline.json"
             % rebaseline.get("new_baseline"))
    baseline_record = read_json("evidence/phase27-rtf-baseline.json")
    live_identity = baseline_record.get("measurement_identity_sha256") or ""
    if not re.fullmatch(r"[0-9a-f]{64}", live_identity):
        fail("live baseline has no 64-hex measurement identity: %r" % live_identity)
    identity_sentence = "measured at the refreshed baseline identity `%s`" % identity[:12]
elif rebaseline.get("outcome") == "skipped":
    reason = rebaseline.get("reason") or "host-busy"
    rtf_sentence = "The v0.7.0 performance baseline remains stale (reason: %s)" % reason
else:
    fail("rebaseline record outcome is %r, expected refreshed or skipped"
         % rebaseline.get("outcome"))

# ------------------------------------------------------------ release body ---
body = promote.release_body_for("0.7.0")
if body != promote.V07_RELEASE_BODY:
    fail("0.7.0 does not select V07_RELEASE_BODY")
if promote.release_body_for("0.6.0") != promote.V06_RELEASE_BODY:
    fail("0.6.0 no longer selects V06_RELEASE_BODY")
if not body.startswith("Qualified Genewhip v0.7.0 preview artifacts"):
    fail("release body opening sentence is not the v0.7 sentence")
if "v0.6.0" in body:
    fail("release body still names v0.6.0")
for token in REQUIRED_BODY_TOKENS:
    if token not in body:
        fail("release body omits documented limitation: " + token)

# --------------------------------------------------------------- delivery ---
delivery_raw = read_text(DELIVERY_DOC)
if V06_SECTION not in delivery_raw:
    fail("docs/delivery.md lost its %r section" % V06_SECTION)
if PUBLISHED_V07_HEADING in delivery_raw and not (ROOT / RELEASE_RECORD).exists():
    fail("docs/delivery.md claims a published v0.7.0 release before %s exists"
         % RELEASE_RECORD)

delivery_section = section(delivery_raw, V07_SECTION)
for token in REQUIRED_BODY_TOKENS:
    if token not in delivery_section:
        fail("docs/delivery.md v0.7.0 section omits limitation: " + token)
for kind in PACKAGE_KINDS:
    if kind not in delivery_section:
        fail("docs/delivery.md v0.7.0 section omits package kind: " + kind)
for token in ("three package kinds", "eleven assets", "inventory.json", "SHA256SUMS",
              "checksum sidecar", "qualification receipt"):
    if token not in delivery_section:
        fail("docs/delivery.md v0.7.0 section omits release shape token: " + token)

sentence_ledger = (
    "The v0.7.0 ledger carries %d rows: %d modeled, %d declared-approximate, "
    "%d declared-unknown and %d not-implemented, a delta of %+d rows, %+d modeled, "
    "%+d declared-approximate, %+d declared-unknown and %+d not-implemented from "
    "the Phase 30 start."
    % (counts["rows"], counts["modeled"], counts["declared-approximate"],
       counts["declared-unknown"], counts["not-implemented"],
       delta["rows"], delta["modeled"], delta["declared-approximate"],
       delta["declared-unknown"], delta["not-implemented"])
)
sentence_vector = (
    "The full %d-file vector lane covers %s records: %s pass, %s fail, %s "
    "unsupported and %s excluded."
    % (denominator["upstream_files"], format(denominator["records"], ","),
       format(denominator["pass"], ","), format(denominator["fail"], ","),
       format(denominator["unsupported"], ","), format(denominator["excluded"], ","))
)
require_sentence(delivery_section, sentence_ledger,
                 "docs/delivery.md v0.7.0 ledger counts")
require_sentence(delivery_section, sentence_vector,
                 "docs/delivery.md v0.7.0 vector denominator")
require_sentence(delivery_section, VECTOR_SENTENCE,
                 "docs/delivery.md v0.7.0 vector-lane boundary")
require_sentence(delivery_section, rtf_sentence,
                 "docs/delivery.md v0.7.0 performance baseline")
if identity_sentence is not None:
    require_sentence(delivery_section, identity_sentence,
                     "docs/delivery.md v0.7.0 refreshed identity")

if SIXTY_FOUR_HEX.search(delivery_section):
    fail("docs/delivery.md v0.7.0 section claims a 64-hex asset digest before publication")

# ------------------------------------------- published v0.7.0 (guarded) ---
if (ROOT / RELEASE_RECORD).exists():
    if PUBLISHED_V07_HEADING not in delivery_raw:
        fail("docs/delivery.md has no %r section" % PUBLISHED_V07_HEADING)
    published = normalized(
        delivery_raw.split(PUBLISHED_V07_HEADING, 1)[1].split("\n## ", 1)[0])
    release_record = read_json(RELEASE_RECORD)
    source_sha = release_record["source_sha"]
    require_sentence(published, source_sha,
                     "docs/delivery.md published v0.7.0 source commit")
    digests = release_record["asset_digests"]
    if len(digests) != 11:
        fail("release record carries %d asset digests, expected 11" % len(digests))
    for name, sha256 in sorted(digests.items()):
        row = "| `%s` | `%s` |" % (name, sha256)
        if row not in published:
            fail("docs/delivery.md published v0.7.0 table lacks the row %r" % row)
    require_sentence(published, "unsigned and unnotarized",
                     "docs/delivery.md published v0.7.0 unsigned status")

# ------------------------------------------------------------------ README ---
readme = read_text("README.md")
distribution_rows = [line for line in readme.splitlines()
                     if line.startswith("| Distribution |")]
if len(distribution_rows) != 1:
    fail("README.md has %d Distribution rows, expected 1" % len(distribution_rows))
distribution = distribution_rows[0]
for token in ("v0.7.0", "v0.6.0", "unsigned and unnotarized",
              "macOS 26.6.2 arm64", "hosted Ubuntu 24.04 x86_64"):
    if token not in distribution:
        fail("README.md Distribution row lacks %r" % token)
# The task-path paragraph names every release whose downloaded-byte adoption
# passed. v0.7.0 must be in that list, not only in the Distribution row.
adoption_sentence = (
    "Those checks and the independent downloaded-byte adoption passed for "
    "v0.4.0, v0.5.0, v0.6.0 and v0.7.0 on macOS arm64 and hosted Linux."
)
if normalized(adoption_sentence) not in normalized(readme):
    fail("README.md release-task paragraph omits v0.7.0 from the adoption-passed list")

print("PASS: phase35_release_docs_contract")
