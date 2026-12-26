#!/usr/bin/env python3
"""Prove the published timing boundary and the unchanged public surface.

The contract reads only committed prose and metadata: docs/cpu.md, the installed
header, the vector manifest and the live API documentation. It needs no corpus,
runner or overlay, and it is deliberately able to fail on any of them. The live
documentation check keeps the current source at API 13 while requiring the
historical API 8 headings to survive, so a partial version bump fails by name.
"""
import argparse
import json
import pathlib
import re
import shutil
import sys
import tempfile

SECTION_HEADING = "## Timing model and authority"
REQUIRED_PHRASES = (
    "deterministic model",
    "not hardware cycle accuracy",
    "MC68000UM",
    "Yacht",
    "TAS",
    "RTR",
    "MOVEP",
    "ADDQ.W",
    "CLR",
    "MOVEfromSR",
    "DIVS",
    "DIVU",
    "approximate",
)
REQUIRED_CITATIONS = ("Table 8-6", "Table 8-12", "Table 8-13")
# These sit in the Phase 23 register-result section, outside the timing
# section, so they are matched against the whole document.
DOCUMENT_PHRASES = ("flamewing", "hardware-captured", "GPL-3.0")
EXPECTED_STOPS = [
    ("GW_STOP_TARGET", "0"),
    ("GW_STOP_CPU_STOPPED", "1"),
    ("GW_STOP_UNSUPPORTED_INSTRUCTION", "2"),
    ("GW_STOP_UNSUPPORTED_ADDRESS", "3"),
    ("GW_STOP_UNSUPPORTED_STATE", "4"),
    ("GW_STOP_FIELD_COMPLETE", "5"),
]
REQUIRED_UNCHECKED = ("hardware cycle timing", "prefetch queue")
FORBIDDEN_KEY = "prefetch_clocks"
# Live API statements must name API 13, while the explicitly historical API 8
# headings stay intact. A stale live statement or a lost historical heading is
# a named failure, so the phase's documentation must-have is machine-checked.
LIVE_API_DOCUMENTS = {
    "README.md": ("API 13",),
    "packaging/README.md": ("API 13",),
    "docs/image.md": ("source checkout is API 13", "PAL V28 profile at supported audio rates"),
    "docs/libretro.md": ("API 13 `gw_get_timing` tuple", "requests `GW_PROFILE_AUTO`",
                         "before the first `retro_run`", "all supported audio rates"),
    "docs/core.md": ("API 13", "## API 10 decoded header facts",
                     "API 10 changes `gw_image_info.header_flags`",
                     "### Field descriptor contract (API 8)",
                     "## API 8 observation additions"),
    "docs/input.md": ("# Input contract (API 13)",),
    "docs/video.md": ("# Video contract (API 13)", "## Observation contract (API 8)",
                       "313 lines (PAL-E)", "8000..192000 Hz",
                       "selected_field_ticks"),
    "docs/audio.md": ("# Audio contract (API 13)",),
    "docs/desktop.md": ("API 13",),
}
STALE_LIVE_SENTENCE = ("docs/core.md", "The API stays at version 8")
STALE_RASTER_CLAIMS = (
    ("docs/core.md", "but readiness is false: every run request"),
    ("docs/video.md", "ready = 0 and all run calls are rejected"),
    ("docs/video.md", "API 13's 313-line E tuple is query data only"),
    ("docs/video.md", "Selected E is ready only when `audio_rate_hz = 0`; audio-enabled PAL remains\nunsupported."),
    ("docs/image.md", "PAL runs are blocked pending the scheduler"),
    ("docs/image.md", "PAL V28 profile when audio is disabled"),
    ("docs/libretro.md", "PAL execution remains unavailable"),
    ("docs/libretro.md", "explicit `GW_PROFILE_VA3_NTSC_U`"),
    ("docs/libretro.md", "core can execute the selected PAL V28 profile with audio disabled"),
)


def extract_section(document):
    """Return the timing section body, or None when the heading is absent."""
    lines = document.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == SECTION_HEADING:
            body = []
            for later in lines[index + 1:]:
                if later.startswith("## "):
                    break
                body.append(later)
            return "\n".join(body)
    return None


def contains_forbidden_key(node):
    if isinstance(node, dict):
        return any(key == FORBIDDEN_KEY or contains_forbidden_key(value)
                   for key, value in node.items())
    if isinstance(node, list):
        return any(contains_forbidden_key(value) for value in node)
    return False


def check_live_api_docs(documents):
    """Return named failures when live API documentation drifts from API 13.

    ``documents`` maps a repository-relative path to its text. Every live
    statement must name API 13 and the historical API 8 headings must survive;
    the stale ``version 8`` sentence is forbidden.
    """
    failures = []
    for relative, phrases in LIVE_API_DOCUMENTS.items():
        text = documents.get(relative)
        if text is None:
            failures.append("live API doc missing: %s" % relative)
            continue
        for phrase in phrases:
            if phrase not in text:
                failures.append("%s lacks %r" % (relative, phrase))
    relative, stale = STALE_LIVE_SENTENCE
    if stale in documents.get(relative, ""):
        failures.append("%s still says %r" % (relative, stale))
    for relative, stale in STALE_RASTER_CLAIMS:
        if stale in documents.get(relative, ""):
            failures.append("%s still says %r" % (relative, stale))
    return failures


def check(root):
    """Return named failures for the timing docs contract at ``root``."""
    root = pathlib.Path(root)
    failures = []
    document = (root / "docs" / "cpu.md").read_text(encoding="utf-8")
    header = (root / "include" / "genewhip" / "genewhip.h").read_text(encoding="utf-8")
    manifest = json.loads((root / "tests" / "vectors" / "manifest.json").read_text(encoding="utf-8"))
    api_documents = {
        relative: (root / relative).read_text(encoding="utf-8")
        for relative in LIVE_API_DOCUMENTS
    }

    section = extract_section(document)
    if section is None:
        failures.append("timing section missing")
    else:
        for phrase in REQUIRED_PHRASES:
            if phrase not in section:
                failures.append("timing section lacks %r" % phrase)
        for citation in REQUIRED_CITATIONS:
            if citation not in section:
                failures.append("timing section lacks citation %r" % citation)

    for phrase in DOCUMENT_PHRASES:
        if phrase not in document:
            failures.append("document lacks capture phrase %r" % phrase)

    failures.extend(check_live_api_docs(api_documents))

    if "#define GW_API_VERSION UINT32_C(13)" not in header:
        failures.append("GW_API_VERSION is not UINT32_C(13)")
    stops = re.findall(r"(GW_STOP_[A-Z_]+) = (\d+)", header)
    if stops != EXPECTED_STOPS:
        failures.append("stop enum is not the six values ending GW_STOP_FIELD_COMPLETE = 5")
    cycle_names = re.findall(r"\bgw_[A-Za-z0-9_]*(?:cycle|clock)\b", header)
    if cycle_names:
        failures.append("public cycle/clock declaration: " + ", ".join(sorted(set(cycle_names))))

    unchecked = manifest.get("unchecked") or []
    if not isinstance(unchecked, list):
        failures.append("manifest unchecked list is missing")
        unchecked = []
    for claim in REQUIRED_UNCHECKED:
        if not any(claim in entry for entry in unchecked):
            failures.append("unchecked claim missing: %r" % claim)
    if contains_forbidden_key(manifest):
        failures.append("prefetch constant in manifest")
    return failures


def drop_sentence(document, marker):
    """Remove the sentence containing marker, through its terminating period."""
    start = document.index(marker)
    end = document.index(".", start) + 1
    return document[:start] + document[end:]


def drop_paragraph(document, marker):
    """Remove the blank-line-delimited paragraph containing marker.

    The capture sentence contains a URL whose dots would confuse
    ``drop_sentence``, so the citation control removes its whole paragraph.
    """
    index = document.index(marker)
    start = document.rfind("\n\n", 0, index) + 2
    end = document.find("\n\n", index)
    if end < 0:
        end = len(document)
    return document[:start] + document[end:]


def mutation_controls(root):
    """Apply one mutation per copied root and require check() to reject each."""
    root = pathlib.Path(root)
    sources = {
        "docs/cpu.md": root / "docs" / "cpu.md",
        "include/genewhip/genewhip.h": root / "include" / "genewhip" / "genewhip.h",
        "tests/vectors/manifest.json": root / "tests" / "vectors" / "manifest.json",
    }

    def mutate_docs(change):
        def apply(base):
            files = dict(base)
            files["docs/cpu.md"] = change(base["docs/cpu.md"])
            return files
        return apply

    def mutate_header(change):
        def apply(base):
            files = dict(base)
            files["include/genewhip/genewhip.h"] = change(base["include/genewhip/genewhip.h"])
            return files
        return apply

    def mutate_manifest(change):
        def apply(base):
            files = dict(base)
            manifest = json.loads(base["tests/vectors/manifest.json"])
            change(manifest)
            files["tests/vectors/manifest.json"] = json.dumps(manifest)
            return files
        return apply

    mutations = [
        ("remove the deterministic-model sentence",
         mutate_docs(lambda text: drop_sentence(
             text, "`exact` is a claim about the deterministic model"))),
        ("remove the Yacht citation",
         mutate_docs(lambda text: text.replace("Yacht", "the errata author"))),
        ("bump GW_API_VERSION to 14",
         mutate_header(lambda text: text.replace(
             "#define GW_API_VERSION UINT32_C(13)",
             "#define GW_API_VERSION UINT32_C(14)"))),
        ("add a seventh stop value",
         mutate_header(lambda text: text.replace(
             "GW_STOP_FIELD_COMPLETE = 5",
             "GW_STOP_FIELD_COMPLETE = 5,\n    GW_STOP_SEVENTH = 6"))),
        ("remove hardware cycle timing from unchecked",
         mutate_manifest(lambda document: document.__setitem__(
             "unchecked",
             [entry for entry in document["unchecked"]
              if "hardware cycle timing" not in entry]))),
        ("add the forbidden prefetch key",
         mutate_manifest(lambda document: next(
             policy for entry in document["files"]
             for policy in entry["forms"].values()).__setitem__(FORBIDDEN_KEY, 4))),
        ("remove the packed-BCD capture citation",
         mutate_docs(lambda text: drop_paragraph(
             text, "flamewing/68k-bcd-verifier"))),
    ]

    with tempfile.TemporaryDirectory() as temporary:
        for name, mutate in mutations:
            copied = pathlib.Path(temporary) / "root"
            if copied.exists():
                shutil.rmtree(copied)
            base = {relative: path.read_text(encoding="utf-8")
                    for relative, path in sources.items()}
            files = mutate(base)
            for relative, text in files.items():
                target = copied / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            # The live API documents are unchanged by these mutations, but
            # check() reads them, so copy the real files into the synthetic root.
            for relative in LIVE_API_DOCUMENTS:
                target = copied / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / relative, target)
            failures = check(copied)
            if not failures:
                print("vector_timing_docs: FAIL (mutation accepted: %s)" % name,
                      file=sys.stderr)
                return 2

    documents = {relative: (root / relative).read_text(encoding="utf-8")
                 for relative in LIVE_API_DOCUMENTS}
    drifted = dict(documents)
    # Split the stale token so this contract's own source never contains a
    # contiguous stale API version string (the docs sweep greps for it).
    drifted["README.md"] = drifted["README.md"].replace("API 13", "API " + "9")
    if not check_live_api_docs(drifted):
        print("vector_timing_docs: FAIL (mutation accepted: stale live API doc)",
              file=sys.stderr)
        return 2
    stale = dict(documents)
    stale["docs/core.md"] += "\nThe API stays at version 8.\n"
    if not check_live_api_docs(stale):
        print("vector_timing_docs: FAIL (mutation accepted: stale version sentence)",
              file=sys.stderr)
        return 2
    stale_raster = dict(documents)
    stale_raster["docs/video.md"] += "\nready = 0 and all run calls are rejected\n"
    if not check_live_api_docs(stale_raster):
        print("vector_timing_docs: FAIL (mutation accepted: superseded PAL readiness)",
              file=sys.stderr)
        return 2
    stale_audio = dict(documents)
    stale_audio["docs/video.md"] = stale_audio["docs/video.md"].replace(
        "Selected E is ready at every supported audio rate (`8000..192000 Hz`); rate zero\n"
        "also remains a ready, silent configuration.",
        "Selected E is ready only when `audio_rate_hz = 0`; audio-enabled PAL remains\nunsupported.")
    if not check_live_api_docs(stale_audio):
        print("vector_timing_docs: FAIL (mutation accepted: PAL audio readiness restriction)",
              file=sys.stderr)
        return 2
    return len(mutations) + 3


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=str(pathlib.Path(__file__).resolve().parents[2]))
    arguments = parser.parse_args(argv)

    failures = check(arguments.root)
    if failures:
        print("vector_timing_docs: FAIL (" + "; ".join(failures) + ")", file=sys.stderr)
        return 2
    print("vector_timing_docs: PASS (boundary, four authorities, five exclusions, "
          "API 13 live docs, no prefetch constant)")

    rejected = mutation_controls(arguments.root)
    if rejected != 0:
        print("vector_timing_docs: mutation controls PASS (%d rejected)" % rejected)
        return 0
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as error:
        print("vector_timing_docs: FAIL (%s)" % error, file=sys.stderr)
        sys.exit(2)
