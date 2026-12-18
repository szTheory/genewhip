#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the committed VDP source ledger against its sources and fixtures.

``evidence/vdp_sources.json`` is the machine-checked record behind SRC-01..SRC-03.
The row schema belongs to ``evidence_authority`` (Phase 29), so this contract
imports that validator instead of forking it; the VDP ledger adds only the
citation ids, page form, source digest and symbol list.

Every local primary scan is re-hashed when it is present. A scan that is absent
from this checkout -- the normal state in CI, because the PDFs live under the
ignored ``build/`` tree -- is printed as ``RECORDED: source-unavailable`` and is
never counted as a PASS for that source. A present scan whose bytes differ from
the recorded SHA-256 is always a hard refusal.

``--check`` runs the binding and then proves each invariant falsifiable by
mutating an in-memory copy and requiring the named refusal token.

Standard library only. Run isolated with ``-I``.
"""
import argparse
import copy
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import evidence_authority  # noqa: E402

LEDGER_PATH = ROOT / "evidence/vdp_sources.json"
SCHEMA = "genewhip-vdp-sources-v1"
SCHEMA_VERSION = 1
HEX64 = re.compile(r"[0-9a-f]{64}")
QUOTE_PAGE = re.compile(r"quote:([1-9][0-9]*)")
BOUND_STATUSES = ("modeled", "declared-approximate")
MEASURED_ACCESS = "secondary-recorded-not-reverified"
MEASURED_KEYS = ("author", "date", "hardware_revision", "method", "access_status")


class ContractError(AssertionError):
    """A named refusal: the ledger cannot back its evidence claim."""


def check(condition, reason):
    if not condition:
        raise ContractError(reason)


def sha256_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def load_ledger_text(text):
    """Parse ledger JSON, refusing any duplicated object key.

    A repeated key silently replaces an earlier row or source, so it is a hard
    failure rather than a last-writer-wins merge.
    """

    def unique_pairs(pairs):
        document = {}
        for key, value in pairs:
            if key in document:
                raise ValueError("object-duplicate-key: " + key)
            document[key] = value
        return document

    return json.loads(text, object_pairs_hook=unique_pairs)


def ignored_by_git(path, root=ROOT):
    """True when git ignores ``path``; False when it is trackable."""
    result = subprocess.run(["git", "-C", str(root), "check-ignore", "--quiet", path],
                            capture_output=True, text=True, timeout=60)
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    raise ContractError("git-check-ignore-failed: %s (%s)"
                        % (path, result.stderr.strip()))


def check_measured_metadata(source_id, source):
    """Require the six reviewable metadata fields on a measured-secondary source."""
    thread = source.get("thread_id")
    pages = source.get("page_ids")
    has_locator = (isinstance(thread, str) and thread) or (
        isinstance(pages, list) and pages)
    check(has_locator, "measured-source-incomplete: " + source_id)
    for key in MEASURED_KEYS:
        value = source.get(key)
        check(isinstance(value, str) and value,
              "measured-source-incomplete: %s (%s)" % (source_id, key))


def verify_source(source_id, source, root=ROOT, check_ignored=True):
    """Return ``rehashed``, ``unavailable``, ``recorded`` or ``authored`` for one source."""
    if not isinstance(source, dict):
        raise ContractError("source-incomplete: " + source_id)
    access = source.get("access_status")

    if access == "local-scan":
        relative = source.get("path")
        check(isinstance(relative, str) and evidence_authority._repository_relative(relative),
              "source-path-not-relative: " + source_id)
        digest = source.get("sha256")
        check(isinstance(digest, str) and HEX64.fullmatch(digest) is not None,
              "source-digest-missing: " + source_id)
        if check_ignored:
            # A local scan may not become a tracked fixture: only a path git
            # ignores is allowed to sit in the ledger as local bytes.
            check(ignored_by_git(relative, root), "source-path-not-ignored: " + relative)

        absolute = pathlib.Path(root) / relative
        if not absolute.is_file():
            print("RECORDED: source-unavailable %s" % source_id)
            return "unavailable"
        check(sha256_file(absolute) == digest, "source-digest-mismatch: " + source_id)
        return "rehashed"

    if access == "not-available-locally":
        # A candidate pin: the digest is recorded from another record, never
        # re-checked here, so it may not back a bound row (see check_row).
        check(not source.get("path"), "source-path-unexpected: " + source_id)
        check(isinstance(source.get("digest_source"), str) and source["digest_source"],
              "source-digest-source-missing: " + source_id)
        digest = source.get("sha256")
        check(isinstance(digest, str) and HEX64.fullmatch(digest) is not None,
              "source-digest-missing: " + source_id)
        return "recorded"

    if access == "authored-in-repo":
        # A deliberately tracked project document: it is not a local scan, so
        # the ignore rule must not run on it, and it carries no digest because
        # later phases edit it.
        relative = source.get("path")
        check(isinstance(relative, str) and evidence_authority._repository_relative(relative),
              "source-path-not-relative: " + source_id)
        check(not source.get("sha256"), "source-digest-unexpected: " + source_id)
        check((pathlib.Path(root) / relative).is_file(),
              "source-path-missing: " + source_id)
        return "authored"

    if access == MEASURED_ACCESS:
        # A measured-secondary thread is not a local scan. Its integrity is the
        # committed retrieval record, re-hashed here; the recorded digest is the
        # SHA-256 of that record, never of the (unheld) forum page. The six
        # metadata fields make a thread summary reviewable, so they are required
        # before the record is trusted.
        check(source.get("authority") == "measured-secondary",
              "measured-source-incomplete: " + source_id)
        check_measured_metadata(source_id, source)
        relative = source.get("retrieval_record")
        check(isinstance(relative, str) and evidence_authority._repository_relative(relative),
              "source-path-not-relative: " + source_id)
        digest = source.get("sha256")
        check(isinstance(digest, str) and HEX64.fullmatch(digest) is not None,
              "source-digest-missing: " + source_id)
        absolute = pathlib.Path(root) / relative
        check(absolute.is_file(), "retrieval-record-missing: " + source_id)
        check(sha256_file(absolute) == digest,
              "retrieval-record-digest-mismatch: " + source_id)
        return "rehashed"

    raise ContractError("source-access-status-not-closed: " + source_id)


def resolve_citations(row, sources, behavior):
    """Resolve every citation id to its source block, or refuse by name."""
    citation_ids = row.get("citation_ids")
    if not isinstance(citation_ids, list) or not citation_ids:
        raise ContractError("citation-unresolved: " + behavior)
    cited = []
    for source_id in citation_ids:
        if not isinstance(source_id, str) or source_id not in sources:
            raise ContractError("citation-unresolved: %s" % (source_id,))
        cited.append((source_id, sources[source_id]))
    return cited


def promotable_sources(cited):
    """Cited sources that may back a bound row.

    A primary scan that is only a candidate pin (``not-available-locally``) is
    deliberately excluded: its bytes were never re-checked here.
    """
    return [(source_id, source) for source_id, source in cited
            if source.get("authority") in evidence_authority.PROMOTABLE_CLASSES
            and source.get("access_status") != "not-available-locally"]


def check_page(row, supporting, behavior):
    """Require the page form the row's promotable authority defines."""
    page = row.get("page")
    if row["authority_class"] == "primary":
        check(isinstance(page, int) and not isinstance(page, bool) and page > 0,
              "page-unresolved: " + behavior)
        recorded = row.get("source_sha256")
        if recorded is not None:
            check(recorded == supporting[1].get("sha256"),
                  "source-digest-mismatch: " + behavior)
    elif row["authority_class"] == "measured-secondary":
        check(isinstance(page, str) and QUOTE_PAGE.fullmatch(page) is not None,
              "page-unresolved: " + behavior)
    else:
        raise ContractError("page-unresolved: " + behavior)


def load_quotes(source, root=ROOT):
    """Load the quotes array a measured-secondary row's ``quote:<n>`` page indexes."""
    path = pathlib.Path(root) / source["retrieval_record"]
    record = json.loads(path.read_text(encoding="utf-8"))
    quotes = record.get("quotes")
    check(isinstance(quotes, list) and quotes, "retrieval-record-quotes-missing")
    return quotes


def check_measured_row(row, cited, behavior):
    """Bind a measured-secondary row to a cited record digest and a real quote index."""
    usable = promotable_sources(cited)
    measured = [item for item in usable if item[1].get("authority") == "measured-secondary"]
    check(measured, "source-digest-mismatch: " + behavior)
    recorded = row.get("source_sha256")
    check(isinstance(recorded, str) and recorded, "source-digest-mismatch: " + behavior)
    matching = [item for item in measured if item[1].get("sha256") == recorded]
    check(matching, "source-digest-mismatch: " + behavior)
    page = row.get("page")
    match = QUOTE_PAGE.fullmatch(page) if isinstance(page, str) else None
    check(match is not None, "page-unresolved: " + behavior)
    check(int(match.group(1)) <= len(load_quotes(matching[0][1])),
          "page-unresolved: " + behavior)


def check_row(row, sources):
    behavior = row.get("behavior")
    check(isinstance(behavior, str) and behavior,
          "behavior-missing: " + str(row.get("constant")))
    # Every row resolves its citations; a measured-secondary row is bound to a
    # record digest and a quote index even when its status is not implemented.
    cited = resolve_citations(row, sources, behavior)
    if row.get("authority_class") == "measured-secondary":
        check_measured_row(row, cited, behavior)
    if row.get("status") not in BOUND_STATUSES:
        return
    usable = promotable_sources(cited)
    check(usable, "candidate-pin-promoted: " + behavior)
    required = "primary" if row["authority_class"] == "primary" else "measured-secondary"
    supporting = [item for item in usable if item[1].get("authority") == required]
    check(supporting, "page-unresolved: " + behavior)
    check_page(row, supporting[0], behavior)
    recorded = row.get("source_sha256")
    check(isinstance(recorded, str) and recorded and
          any(source.get("sha256") == recorded for _, source in usable),
          "source-digest-mismatch: " + behavior)
    fixture = pathlib.Path(ROOT) / row["fixture"]
    check(fixture.is_file() and sha256_file(fixture) == row["fixture_digest"],
          "fixture-digest-mismatch: " + row["constant"])


def check_rows(document, sources):
    """Validate every row through the shared validator, then the VDP additions."""
    evidence_authority.validate_ledger(document)
    seen = []
    for row in document["rows"]:
        behavior = row.get("behavior")
        check(isinstance(behavior, str) and behavior,
              "behavior-missing: " + str(row.get("constant")))
        check(behavior not in seen, "behavior-duplicate: " + behavior)
        seen.append(behavior)
        check_row(row, sources)
    return len(seen)


def check_reproduction(document, sources):
    reproduction = document.get("reproduction")
    check(isinstance(reproduction, dict), "reproduction-missing: ledger")
    source = sources.get("technical-overview-1.00")
    check(isinstance(source, dict), "reproduction-source-missing: technical-overview-1.00")
    check(reproduction.get("expected_sha256") == source.get("sha256"),
          "reproduction-mismatch: expected_sha256")
    check(reproduction.get("expected_bytes") == source.get("bytes"),
          "reproduction-mismatch: expected_bytes")
    check(isinstance(reproduction.get("command"), str) and reproduction["command"],
          "reproduction-mismatch: command")
    check(isinstance(reproduction.get("note"), str) and reproduction["note"],
          "reproduction-mismatch: note")


def validate_document(document, root=ROOT, check_ignored=True):
    """Validate the whole ledger and return a one-line accounting summary."""
    check(isinstance(document, dict), "authority-ledger-empty")
    check(document.get("schema") == SCHEMA,
          "schema-mismatch: %r" % (document.get("schema"),))
    check(document.get("schema_version") == SCHEMA_VERSION,
          "schema-version-mismatch: %r" % (document.get("schema_version"),))
    sources = document.get("sources")
    check(isinstance(sources, dict) and sources, "source-registry-missing: ledger")

    outcomes = {"rehashed": 0, "unavailable": 0, "recorded": 0, "authored": 0}
    for source_id, source in sources.items():
        outcomes[verify_source(source_id, source, root, check_ignored)] += 1

    rows = check_rows(document, sources)
    check_reproduction(document, sources)
    return ("%d sources, %d rows, %d local re-hashed, %d recorded unavailable"
            % (len(sources), rows, outcomes["rehashed"], outcomes["unavailable"]))


def expect_refusal(token, function, *arguments, **keywords):
    try:
        function(*arguments, **keywords)
    except (ContractError, ValueError) as error:
        check(token in str(error), "control %s raised %r" % (token, str(error)))
        print("control ok: %s (%s)" % (token, error))
    else:
        raise ContractError("corrupt ledger accepted: " + token)


def synthetic_source(**fields):
    source = {
        "title": "synthetic control source",
        "edition": "control",
        "author": "control",
        "date": "0000-00-00",
        "authority": "primary",
    }
    source.update(fields)
    return source


def check_source_controls(document):
    """Prove source integrity, tracking and candidate-pin refusals by name."""
    missing = copy.deepcopy(document)
    missing["sources"]["synthetic-local-scan"] = synthetic_source(
        path="build/refs/control-absent.pdf", access_status="local-scan")
    expect_refusal("source-digest-missing", verify_source, "synthetic-local-scan",
                   missing["sources"]["synthetic-local-scan"])

    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        (root / "refs").mkdir()
        (root / "refs/control.pdf").write_bytes(b"not the recorded bytes")
        mismatch = copy.deepcopy(document)
        # check_ignored is off because the temporary root is not a git tree;
        # the digest comparison is the invariant under test.
        mismatch["sources"]["synthetic-local-scan"] = synthetic_source(
            path="refs/control.pdf", sha256="0" * 64, access_status="local-scan")
        expect_refusal("source-digest-mismatch", verify_source, "synthetic-local-scan",
                       mismatch["sources"]["synthetic-local-scan"], root, False)

    tracked = copy.deepcopy(document)
    # Access status is flipped on a copy only: the committed docs/video.md
    # entry stays authored-in-repo, so the ignore rule never runs on it.
    tracked["sources"]["synthetic-local-scan"] = synthetic_source(
        path="docs/video.md", sha256=sha256_file(ROOT / "docs/video.md"),
        access_status="local-scan")
    expect_refusal("source-path-not-ignored", validate_document, tracked)

    promoted = copy.deepcopy(document)
    row = promoted["rows"][0]
    row["citation"] = "Sega Genesis Software Manual Rev02/20/92 p.34"
    row["citation_ids"] = ["sega-1992-genesis-software-manual"]
    row["page"] = 34
    row["source_sha256"] = ("b70081d47ab877024a6f06c1d2024cbfc94aebdc21f51972e51d0380"
                            "26bc146a")
    expect_refusal("candidate-pin-promoted", validate_document, promoted)


def check_measured_controls(document):
    """Prove the measured-source, uniqueness and digest-binding refusals by name."""
    incomplete = copy.deepcopy(document)
    del incomplete["sources"]["gendev-t851"]["method"]
    expect_refusal("measured-source-incomplete", validate_document, incomplete)

    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        (root / "record.json").write_bytes(b'{"tampered": true}')
        source = synthetic_source(
            authority="measured-secondary", thread_id="851", author="control",
            date="2010-12-30", hardware_revision="control", method="control",
            access_status=MEASURED_ACCESS, retrieval_record="record.json",
            sha256="0" * 64)
        expect_refusal("retrieval-record-digest-mismatch", verify_source,
                       "synthetic-measured", source, root, False)

    duplicate = copy.deepcopy(document)
    duplicate["rows"][1]["behavior"] = duplicate["rows"][0]["behavior"]
    expect_refusal("behavior-duplicate", validate_document, duplicate)

    promotion = copy.deepcopy(document)
    promotion["rows"][0]["authority_class"] = "emulator-derived"
    expect_refusal("emulator-derived-promotion", validate_document, promotion)

    unresolved = copy.deepcopy(document)
    target = next(row for row in unresolved["rows"]
                  if row["authority_class"] == "measured-secondary"
                  and row["status"] in BOUND_STATUSES)
    target["page"] = "quote:99"
    expect_refusal("page-unresolved", validate_document, unresolved)


def check_controls(document):
    """Each control changes exactly one invariant the checker must catch."""
    controls = (
        ("citation-missing",
         lambda candidate: candidate["rows"][0].__setitem__("citation", "")),
        ("fixture-missing",
         lambda candidate: candidate["rows"][0].__setitem__("fixture", "")),
        ("fixture-digest-mismatch",
         lambda candidate: candidate["rows"][0].__setitem__("fixture_digest", "0" * 64)),
    )
    for token, mutate in controls:
        candidate = copy.deepcopy(document)
        mutate(candidate)
        expect_refusal(token, validate_document, candidate)
    expect_refusal("object-duplicate-key", load_ledger_text,
                   '{"rows": [{"constant": "a", "constant": "b"}]}')
    check_source_controls(document)
    check_measured_controls(document)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="check the committed ledger (the only action)")
    parser.parse_args(argv)
    try:
        document = load_ledger_text(LEDGER_PATH.read_text(encoding="utf-8"))
        summary = validate_document(document)
        check_controls(document)
        print("PASS: vdp_sources_contract (%s)" % summary)
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError,
            json.JSONDecodeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
