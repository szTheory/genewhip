#!/usr/bin/env python3
"""Validate the Phase 42 image and release documentation contract.

Standard library only. The contract asserts that ``docs/image.md`` and the four
existing adopter pages carry the image contract, the authority classes and the
pre-publication v0.8.0 delivery section. The published-release and adoption
sentences are guarded on ``evidence/phase42-release.json`` and
``evidence/phase42-adoption.json``: the pre-publication tree passes without
either record, and a tree that has one must match it exactly. It downloads
nothing, builds nothing and writes nothing.
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

IMAGE_DOC = "docs/image.md"
CORE_DOC = "docs/core.md"
DELIVERY_DOC = "docs/delivery.md"
COMPATIBILITY_DOC = "docs/compatibility.md"
DESKTOP_DOC = "docs/desktop.md"
LIBRETRO_DOC = "docs/libretro.md"
RELEASE_RECORD = "evidence/phase42-release.json"
ADOPTION_RECORD = "evidence/phase42-adoption.json"

V08_SECTION = "## v0.8.0 prerelease documentation"
V07_SECTION = "## v0.7.0 prerelease documentation"
PUBLISHED_V07_HEADING = "### Published v0.7.0 release"
PUBLISHED_V08_HEADING = "### Published v0.8.0 release"
ADOPTION_SENTENCE = (
    "Downloaded-byte adoption passed for v0.8.0 on macOS arm64 and hosted Linux."
)

README_CURRENT_SENTENCE_V08 = "v0.8.0 is the current published prerelease"
README_CURRENT_SENTENCE_V09 = "v0.9.0 is the current published prerelease"
README_CURRENT_SENTENCE_V091 = "v0.9.1 is the current published prerelease"
README_CURRENT_SENTENCE_V12 = "v0.12.0 is the current published prerelease"
# The README's "current published prerelease" sentence moves to the newest
# release only once that release's record exists; the older one then becomes
# history.
PHASE48_RELEASE_RECORD = "evidence/phase48-release.json"
PHASE48_V091_RELEASE_RECORD = "evidence/phase48-v091-release.json"
V12_RELEASE_RECORD = "evidence/v12-release.json"
README_V07_HISTORY = (
    "Those checks and the independent downloaded-byte adoption passed for "
    "v0.4.0, v0.5.0, v0.6.0 and v0.7.0 on macOS arm64 and hosted Linux."
)
README_V08_ADOPTION = (
    "The v0.8.0 prerelease passed the same independent downloaded-byte adoption "
    "on macOS arm64 and hosted Linux."
)
README_IMAGE_MEMBERS = ("`save.smd`", "`save.mdx`", "`image.md`")
LIBRETRO_DOWNLOADED_RESULT = (
    "the downloaded `.smd` reached the same decoded identity, field-hash "
    "checkpoint and save word as its `.bin` twin"
)

IMAGE_TOKENS = (
    "GW_IMAGE_FORMAT_RAW",
    "GW_IMAGE_FORMAT_SMD",
    "GW_IMAGE_FORMAT_MDX",
    "GW_IMAGE_FORMAT_AUTO",
    "positive-evidence-only",
    "GW_IMAGE_FORMAT_AMBIGUOUS",
    "AA BB",
    "offsets 8..9",
    "copier type",
    "0x02..0x07",
    "0x06",
    "0x07",
    "512-byte",
    "odd-first 16 KiB de-interleave",
    "blocks * 16384",
    "image-truncated",
    "13 05 07 01",
    "0x104..0x107",
    "skips the four-byte prefix",
    "XORs every remaining byte with `0x40`",
    "(size - 4) & ~1",
    "trailing odd byte is dropped",
    "emulator-derived",
    "declared-approximate",
    "no proof against a real MDX file",
    "rom_size",
    "rom_digest",
    "input_size",
    "input_digest",
    "gw_load_rom_image_ex",
    "gw_classify_image",
    "gw_get_image_info",
    "gw_image_info",
    "`GW_API_VERSION` 13",
    "GW_MAX_IMAGE_SIZE",
    "GW_LOAD_STAGE_IMAGE",
    "GW_LOAD_STAGE_CARTRIDGE",
    "never extracts",
    "Phase 40",
    "Phase 42 downloaded-release lane",
    "PAL/SECAM",
    "Save states",
    "rewind",
    "run-ahead",
    "Byte-swapped",
    "whole-file interleave",
    "Split SMD containers",
    "ROM database",
)

CORE_TOKENS = (
    "[image.md](image.md)",
    "downloaded-release image lane",
    "emulator-derived",
    "declared-approximate",
)

DESKTOP_TOKENS = (
    "`--print-image-info`",
    "genewhip-image-v1",
    "downloaded-release",
)

LIBRETRO_TOKENS = (
    "`.info` version is `0.12.0`",
    "downloaded-release",
)
LIBRETRO_RETIRED = "stays `0.7.0`"

COMPATIBILITY_TOKENS = (
    "emulator-derived",
    "declared-approximate",
    "measured-secondary",
    "downloaded-release",
)

DELIVERY_TOKENS = (
    "three package kinds",
    "eleven assets",
    "`save.smd`",
    "`save.mdx`",
    "`image.md`",
    "unsigned and unnotarized",
    "Whole-game compatibility",
    "physical display and audio quality",
    "latency",
    "unmeasured platforms",
    "emulator-derived",
    "declared-approximate",
    "measured-secondary",
    "no-black-frame-hypothesis",
    "PAL/SECAM",
    "save/load states",
    "rewind",
    "run-ahead",
    "deferred to v0.9",
    "Interlace mode 1",
    "window left-boundary disfigurement bug",
    "VRAM-copy/sprite-cache corruption asymmetry",
    "line-224 HINT/VINT race fallback",
    "per-tick H table",
    "CRAM mid-line effects",
    "128 KiB VRAM",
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


def require_tokens(haystack, tokens, label):
    for token in tokens:
        if token not in haystack:
            fail("%s omits required token: %s" % (label, token))


def require_sentence(haystack, sentence, label):
    if normalized(sentence) not in haystack:
        fail("%s: documented sentence is absent: %s" % (label, sentence))


def section(raw, heading):
    """Return the normalized body of one section, excluding its heading."""
    if heading not in raw:
        fail("docs/delivery.md has no %r section" % heading)
    body = raw.split(heading, 1)[1]
    body = body.split("\n## ", 1)[0]
    return normalized(body)


# ------------------------------------------------------------ image page ---
require_tokens(normalized(read_text(IMAGE_DOC)), IMAGE_TOKENS, "docs/image.md")

# ------------------------------------------------------------- core page ---
require_tokens(normalized(read_text(CORE_DOC)), CORE_TOKENS, "docs/core.md")

# ------------------------------------------- desktop, libretro, compat ---
require_tokens(normalized(read_text(DESKTOP_DOC)), DESKTOP_TOKENS,
               "docs/desktop.md")
libretro = normalized(read_text(LIBRETRO_DOC))
require_tokens(libretro, LIBRETRO_TOKENS, "docs/libretro.md")
if LIBRETRO_RETIRED in libretro:
    fail("docs/libretro.md still pins the .info version with %r" % LIBRETRO_RETIRED)
require_tokens(normalized(read_text(COMPATIBILITY_DOC)), COMPATIBILITY_TOKENS,
               "docs/compatibility.md")

# --------------------------------------------- v0.8 delivery section ---
delivery_raw = read_text(DELIVERY_DOC)
if V08_SECTION not in delivery_raw:
    fail("docs/delivery.md has no %r section" % V08_SECTION)
if PUBLISHED_V07_HEADING not in delivery_raw:
    fail("docs/delivery.md lost its %r section" % PUBLISHED_V07_HEADING)
if delivery_raw.index(V08_SECTION) < delivery_raw.index(PUBLISHED_V07_HEADING):
    fail("docs/delivery.md v0.8.0 section does not follow the published v0.7.0 section")
require_tokens(section(delivery_raw, V08_SECTION), DELIVERY_TOKENS,
               "docs/delivery.md v0.8.0 section")

# ------------------------------------------------- published v0.8 (guard) ---
if (ROOT / RELEASE_RECORD).exists():
    if PUBLISHED_V08_HEADING not in delivery_raw:
        fail("docs/delivery.md has no %r section" % PUBLISHED_V08_HEADING)
    published = section(delivery_raw, PUBLISHED_V08_HEADING)
    release_record = read_json(RELEASE_RECORD)
    source_sha = release_record["source_sha"]
    require_sentence(published, source_sha,
                     "docs/delivery.md published v0.8.0 source commit")
    digests = release_record["asset_digests"]
    if len(digests) != 11:
        fail("release record carries %d asset digests, expected 11" % len(digests))
    for name, sha256 in sorted(digests.items()):
        row = "| `%s` | `%s` |" % (name, sha256)
        if row not in published:
            fail("docs/delivery.md published v0.8.0 table lacks the row %r" % row)
    require_sentence(published, "unsigned and unnotarized",
                     "docs/delivery.md published v0.8.0 unsigned status")
    for label, run in (("qualification", release_record["qualification"]),
                       ("publisher", release_record["publisher"])):
        link = "actions/runs/%s/attempts/%s" % (run["run_id"], run["run_attempt"])
        require_sentence(published, link,
                         "docs/delivery.md published v0.8.0 %s run link" % label)
    require_sentence(published, ADOPTION_SENTENCE,
                     "docs/delivery.md published v0.8.0 adoption result")

# ---------------------------------------------------- adoption (guarded) ---
if (ROOT / ADOPTION_RECORD).exists():
    require_sentence(normalized(read_text(COMPATIBILITY_DOC)), ADOPTION_SENTENCE,
                     "docs/compatibility.md downloaded-byte adoption result")

# ------------------------------------- README and libretro (guarded) ---
if (ROOT / RELEASE_RECORD).exists():
    readme = normalized(read_text("README.md"))
    if (ROOT / V12_RELEASE_RECORD).exists():
        require_sentence(readme, README_CURRENT_SENTENCE_V12,
                         "README.md current published prerelease")
    elif (ROOT / PHASE48_V091_RELEASE_RECORD).exists():
        require_sentence(readme, README_CURRENT_SENTENCE_V091,
                         "README.md current published prerelease")
    elif (ROOT / PHASE48_RELEASE_RECORD).exists():
        require_sentence(readme, README_CURRENT_SENTENCE_V09,
                         "README.md current published prerelease")
    else:
        require_sentence(readme, README_CURRENT_SENTENCE_V08,
                         "README.md current published prerelease")
    require_sentence(readme, README_V07_HISTORY,
                     "README.md v0.7.0 adoption history")
    require_sentence(readme, README_V08_ADOPTION,
                     "README.md v0.8.0 adoption result")
    require_tokens(readme, README_IMAGE_MEMBERS, "README.md image members")
    require_sentence(libretro, LIBRETRO_DOWNLOADED_RESULT,
                     "docs/libretro.md downloaded-release result")

print("PASS: phase42_release_docs_contract")
