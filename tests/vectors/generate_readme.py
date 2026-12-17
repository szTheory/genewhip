#!/usr/bin/env python3
"""Generate the README evidence tables from committed evidence.

The counts and forms tables between the sentinel comments are generated, never
hand-edited. `--write` regenerates them from the committed baseline (or a fresh
full-lane report); `--check` regenerates them and fails with a named stale reason
when the committed bytes differ. Only the bytes between the sentinels are
rewritten, so prose edits outside them never produce a false stale result.
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
REPO_ROOT = ROOT.parents[1]
MANIFEST = ROOT / "manifest.json"
README = ROOT / "README.md"
BASELINE = ROOT / "vector_pass_baseline.json"

COUNTS_BEGIN = "<!-- counts:begin -->"
COUNTS_END = "<!-- counts:end -->"
FORMS_BEGIN = "<!-- forms:begin -->"
FORMS_END = "<!-- forms:end -->"

COUNTS_HEADER = (
    "| Source | Records | Pass | Fail | Unsupported | Excluded | "
    "state-user-trace | state-supervisor-write | address-error-frame | "
    "exception-frame | instruction-form |"
)
FORMS_HEADER = "| Source | Sub-form | Records | Applicable pass | Unsupported (all reasons) |"
CLASSES = (
    "state-user-trace",
    "state-supervisor-write",
    "address-error-frame",
    "exception-frame",
    "instruction-form",
)


def _locate(text, marker):
    """The unique index of one sentinel; absent or repeated is an error."""
    count = text.count(marker)
    if count != 1:
        raise ValueError("missing sentinel %s" % marker)
    return text.index(marker)


def replace_block(text, begin, end, table):
    """Replace only the bytes between the two sentinels with the table body."""
    start = _locate(text, begin)
    stop = _locate(text, end)
    if stop <= start:
        raise ValueError("missing sentinel %s" % begin)
    body = table.rstrip("\n")
    if not body:
        raise ValueError("empty evidence table")
    return text[:start] + begin + "\n" + body + "\n" + text[stop:]


def block_contents(text, begin, end):
    """The current table body between the sentinels, without the marker lines."""
    start = _locate(text, begin)
    stop = _locate(text, end)
    if stop <= start:
        raise ValueError("missing sentinel %s" % begin)
    inner = text[start + len(begin):stop]
    if not inner.startswith("\n") or not inner.endswith("\n"):
        raise ValueError("malformed sentinel block %s" % begin)
    return inner[1:-1]


def load_evidence(baseline, report):
    """Return (per-source/per-sub-form cells, totals) from either evidence file."""
    if baseline is not None:
        data = json.loads(pathlib.Path(baseline).read_text(encoding="utf-8"))
        cells = data["full"]
        totals = data["totals"]
        return cells, {
            "pass": int(totals.get("pass", 0)),
            "fail": int(totals.get("fail", 0)),
            "unsupported": int(totals.get("unsupported", 0)),
            "excluded": int(totals.get("excluded", 0)),
            "classes": dict(totals.get("class_counts", {})),
        }
    data = json.loads(pathlib.Path(report).read_text(encoding="utf-8"))
    denominator = data["denominator"]
    if not isinstance(denominator, dict):
        raise ValueError("report denominator is not the full-lane mapping")
    cells = data["sub_forms"]
    return cells, {
        "pass": int(denominator.get("pass", 0)),
        "fail": int(denominator.get("fail", 0)),
        "unsupported": int(denominator.get("unsupported", 0)),
        "excluded": int(denominator.get("excluded", 0)),
        "classes": dict(denominator.get("by_class", {})),
    }


def reconcile(cells, totals):
    """Reject evidence whose aggregate totals disagree with its own cells.

    The counts table renders per-source rows from ``cells`` and the ``All`` row
    from ``totals``. Without this check a file whose aggregate block disagrees
    with its cells renders a self-contradictory table that still passes
    ``--check``.
    """
    aggregate = {key: 0 for key in ("pass", "fail", "unsupported", "excluded")}
    classes = {name: 0 for name in CLASSES}
    for forms in cells.values():
        for cell in forms.values():
            for key in aggregate:
                aggregate[key] += int(cell.get(key, 0))
            for name, count in cell.get("classes", {}).items():
                if name not in classes:
                    raise ValueError("unknown exclusion class: " + name)
                classes[name] += int(count)
    for key in aggregate:
        if aggregate[key] != totals[key]:
            raise ValueError("evidence totals disagree with per-source cells: "
                             "%s %d != %d" % (key, totals[key], aggregate[key]))
    for name in CLASSES:
        if classes[name] != int(totals["classes"].get(name, 0)):
            raise ValueError("evidence class totals disagree with per-source cells: "
                             "%s %d != %d"
                             % (name, int(totals["classes"].get(name, 0)), classes[name]))
    if sum(classes.values()) != aggregate["unsupported"] + aggregate["excluded"]:
        raise ValueError("evidence classes do not reconcile with unsupported + excluded")


def declared_sources():
    """The manifest's canonical source roster and its declared sub-form names."""
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return {entry["path"]: sorted(entry["sub_forms"]) for entry in manifest["files"]}


def checked_roster(cells):
    """Reject evidence that omits or invents a source or sub-form."""
    declared = declared_sources()
    if set(cells) != set(declared):
        missing = sorted(set(declared) - set(cells))
        extra = sorted(set(cells) - set(declared))
        raise ValueError("evidence roster mismatch: missing %s extra %s" % (missing, extra))
    for path, forms in declared.items():
        if set(cells[path]) != set(forms):
            raise ValueError("evidence sub-form mismatch: " + path)
    return declared


def counts_table(cells, totals, declared):
    lines = [COUNTS_HEADER, "|" + "---|" * 11]
    for path in sorted(declared):
        aggregate = {"pass": 0, "fail": 0, "unsupported": 0, "excluded": 0, "total": 0}
        classes = {name: 0 for name in CLASSES}
        for form in sorted(declared[path]):
            cell = cells[path][form]
            for key in aggregate:
                aggregate[key] += int(cell.get(key, 0))
            for name, count in cell.get("classes", {}).items():
                if name not in classes:
                    raise ValueError("unknown exclusion class: " + name)
                classes[name] += int(count)
        row = ["`%s`" % path, str(aggregate["total"]), str(aggregate["pass"]),
               str(aggregate["fail"]), str(aggregate["unsupported"]),
               str(aggregate["excluded"])]
        row.extend(str(classes[name]) for name in CLASSES)
        lines.append("| " + " | ".join(row) + " |")
    total = ["All", str(totals["pass"] + totals["fail"] + totals["unsupported"]
                         + totals["excluded"]),
             str(totals["pass"]), str(totals["fail"]), str(totals["unsupported"]),
             str(totals["excluded"])]
    for name in CLASSES:
        if name not in totals["classes"]:
            raise ValueError("totals missing exclusion class: " + name)
        total.append(str(int(totals["classes"][name])))
    lines.append("| " + " | ".join(total) + " |")
    return "\n".join(lines)


def forms_table(cells, declared):
    lines = [FORMS_HEADER, "|---|---|---|---|---|"]
    for path in sorted(declared):
        for form in sorted(declared[path]):
            cell = cells[path][form]
            unsupported = int(cell.get("unsupported", 0)) + int(cell.get("excluded", 0))
            lines.append("| `%s` | %s | %s | %s | %s |"
                         % (path, form, cell.get("total", 0), cell.get("pass", 0),
                            unsupported))
    return "\n".join(lines)


def render(readme_text, cells, totals, declared):
    counts = counts_table(cells, totals, declared)
    forms = forms_table(cells, declared)
    text = replace_block(readme_text, COUNTS_BEGIN, COUNTS_END, counts)
    return replace_block(text, FORMS_BEGIN, FORMS_END, forms), counts, forms


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--baseline", type=pathlib.Path,
                        help="committed vector_pass_baseline.json (full section)")
    source.add_argument("--report", type=pathlib.Path,
                        help="fresh full-lane report with sub_forms and denominator")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true", help="regenerate README.md")
    action.add_argument("--check", action="store_true", help="fail when README.md is stale")
    args = parser.parse_args(argv)

    cells, totals = load_evidence(args.baseline, args.report)
    if not cells:
        raise ValueError("empty evidence table")
    reconcile(cells, totals)
    declared = checked_roster(cells)
    text = README.read_text(encoding="utf-8")

    if args.write:
        rendered, _, _ = render(text, cells, totals, declared)
        README.write_text(rendered, encoding="utf-8")
        print("README tables written from %d sources"
              % len(declared))
        return 0

    _, counts, forms = render(text, cells, totals, declared)
    stale = False
    if block_contents(text, COUNTS_BEGIN, COUNTS_END) != counts:
        print("README counts stale", file=sys.stderr)
        stale = True
    if block_contents(text, FORMS_BEGIN, FORMS_END) != forms:
        print("README forms stale", file=sys.stderr)
        stale = True
    if stale:
        return 2
    print("README tables current")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as error:
        print(json.dumps({"status": "error", "reason": str(error)}), file=sys.stderr)
        sys.exit(2)
