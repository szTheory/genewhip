#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""One version-agnostic release specification shared by the release lane.

Only the values that genuinely differ between combined releases are fields of
``ReleaseSpec``. The three package-kind identity strings and the archive size
limits are invariant across every release, so they stay module-level constants
and are deliberately not per-release fields.
"""
from __future__ import annotations

import dataclasses

# The package-kind identity strings are shared by every combined release; v0.5
# literally aliased them. They are NOT part of ReleaseSpec.
V04_KIND_SDK = "SDL-free SDK/diagnostic archive"
V04_KIND_DESKTOP = "curated SDL3 desktop archive"
V04_KIND_LINUX = "linux libretro core archive"
V04_PACKAGE_KINDS = (V04_KIND_SDK, V04_KIND_DESKTOP, V04_KIND_LINUX)

V05_RELEASE_BODY = (
    "Qualified Genewhip v0.5.0 preview artifacts; see the attached package inventory and checksums.\n"
    "\n"
    "Documented limitations:\n"
    "- This release is unsigned and unnotarized.\n"
    "- Whole-game compatibility, physical display and audio quality, latency and unmeasured "
    "platforms remain unproven.\n"
    "- All 43 private commercial named rows remain unknown (reason: private-rom-not-available) "
    "and are not a compatibility pass.\n"
)
V06_RELEASE_BODY = (
    "Qualified Genewhip v0.6.0 preview artifacts; see the attached package inventory and checksums.\n"
    "\n"
    "Documented limitations:\n"
    "- This release is unsigned and unnotarized.\n"
    "- Whole-game compatibility, physical display and audio quality, latency and unmeasured "
    "platforms remain unproven.\n"
    "- All 43 private commercial named rows remain unknown (reason: private-rom-not-available) "
    "and are not a compatibility pass.\n"
    "- No cycle-accuracy claim is made; timing results describe the deterministic model only.\n"
    "- The TAS Genesis read-modify-write write-completion question remains UNKNOWN.\n"
)
V07_RELEASE_BODY = (
    "Qualified Genewhip v0.7.0 preview artifacts; see the attached package inventory and checksums.\n"
    "\n"
    "Documented limitations:\n"
    "- This release is unsigned and unnotarized.\n"
    "- Whole-game compatibility, physical display and audio quality, latency and unmeasured "
    "platforms remain unproven.\n"
    "- All 43 private commercial named rows remain unknown (reason: private-rom-not-available) "
    "and are not a compatibility pass.\n"
    "- No cycle-accuracy claim is made; timing results describe the deterministic model only.\n"
    "- The TAS Genesis read-modify-write write-completion question remains UNKNOWN.\n"
    "- Interlace mode 1 remains unknown.\n"
    "- The window left-boundary disfigurement bug remains unknown.\n"
    "- The VRAM-copy/sprite-cache corruption asymmetry remains unknown.\n"
    "- The line-224 HINT/VINT race fallback remains unknown.\n"
    "- A per-tick H table remains unknown.\n"
    "- CRAM mid-line effects remain unknown.\n"
    "- 128 KiB VRAM remains unknown.\n"
    "- The Phase 12 desktop stock-RetroArch lanes remain owner-deferred human items and are "
    "unknown.\n"
)
# The v0.7.0 delivery record's named unknowns and unproven claims. They are
# policy declarations that back the release body above, kept here so the record
# generator and its validator read one source instead of a hand-typed copy.
V07_UNKNOWNS = {
    "additional_mappers": "unknown",
    "deferred_vdp_depth": [
        "Interlace mode 1",
        "window left-boundary disfigurement bug",
        "VRAM-copy/sprite-cache corruption asymmetry",
        "line-224 HINT/VINT race fallback",
        "per-tick H table",
        "CRAM mid-line effects",
        "128 KiB VRAM",
    ],
    "machine_snapshots": "unknown",
    "phase12_desktop_stock_retroarch_lanes": "owner-deferred human items, unknown",
    "physical_device_acceptance": "unknown",
    "private_commercial_rows": "43 named rows unknown (private-rom-not-available)",
    "tas_genesis_write_completion": "unknown",
    "unmeasured_platforms": "unknown",
}
V07_UNPROVEN_CLAIMS = [
    "whole-game compatibility",
    "physical display and audio quality",
    "input latency",
    "unmeasured host platforms",
    "cycle accuracy",
]
V08_RELEASE_BODY = (
    "Qualified Genewhip v0.8.0 preview artifacts; see the attached package inventory and checksums.\n"
    "\n"
    "Documented limitations:\n"
    "- This release is unsigned and unnotarized.\n"
    "- Whole-game compatibility, physical display and audio quality, latency and unmeasured "
    "platforms remain unproven.\n"
    "- All 43 private commercial named rows remain unknown (reason: private-rom-not-available) "
    "and are not a compatibility pass.\n"
    "- No cycle-accuracy claim is made; timing results describe the deterministic model only.\n"
    "- The TAS Genesis read-modify-write write-completion question remains UNKNOWN.\n"
    "- Interlace mode 1 remains unknown.\n"
    "- The window left-boundary disfigurement bug remains unknown.\n"
    "- The VRAM-copy/sprite-cache corruption asymmetry remains unknown.\n"
    "- The line-224 HINT/VINT race fallback remains unknown.\n"
    "- A per-tick H table remains unknown.\n"
    "- CRAM mid-line effects remain unknown.\n"
    "- 128 KiB VRAM remains unknown.\n"
    "- The Phase 12 desktop stock-RetroArch lanes remain owner-deferred human items and are "
    "unknown.\n"
    "- MDX support is emulator-derived and declared approximate; it is not proven against a "
    "real MDX file.\n"
    "- The serial and Z80 word lanes are measured-secondary and declared approximate.\n"
    "- The two European post-fix observations are no-black-frame-hypothesis observations and "
    "are never compatibility passes.\n"
    "- PAL/SECAM automatic region selection is deferred to v0.9.\n"
    "- RetroArch save/load states, rewind and run-ahead are deferred to v0.9.\n"
)
# The v0.8.0 delivery record's named unknowns and unproven claims. They extend
# the v0.7.0 declarations with the MDX, region-selection, save-state, word-lane
# and post-fix observation limits, kept here so the record generator and its
# validator read one source instead of a hand-typed copy.
V08_UNKNOWNS = {
    **V07_UNKNOWNS,
    "european_post_fix_observations": (
        "no-black-frame-hypothesis observations, never compatibility passes"),
    "mdx_encoding": "emulator-derived, unknown",
    "pal_secam_region_selection": "deferred to v0.9, unknown",
    "retroarch_save_states_rewind_run_ahead": "deferred to v0.9, unknown",
    "serial_word_lane": "measured-secondary, declared-approximate",
    "z80_word_lane": "measured-secondary, declared-approximate",
}
V08_UNPROVEN_CLAIMS = [
    *V07_UNPROVEN_CLAIMS,
    "mdx correctness against a real MDX file",
]
V09_RELEASE_BODY = (
    "Qualified Genewhip v0.9.0 preview artifacts; see the attached package inventory and checksums.\n"
    "\n"
    "Documented limitations:\n"
    "- This release is unsigned and unnotarized.\n"
    "- Whole-game compatibility, physical display and audio quality, latency and unmeasured "
    "platforms remain unproven.\n"
    "- All 43 private commercial named rows remain unknown (reason: private-rom-not-available) "
    "and are not a compatibility pass.\n"
    "- No cycle-accuracy claim is made; timing results describe the deterministic model only.\n"
    "- The TAS Genesis read-modify-write write-completion question remains UNKNOWN.\n"
    "- Interlace mode 1 remains unknown.\n"
    "- The window left-boundary disfigurement bug remains unknown.\n"
    "- The VRAM-copy/sprite-cache corruption asymmetry remains unknown.\n"
    "- The line-224 HINT/VINT race fallback remains unknown.\n"
    "- A per-tick H table remains unknown.\n"
    "- CRAM mid-line effects remain unknown.\n"
    "- 128 KiB VRAM remains unknown.\n"
    "- The Phase 12 desktop stock-RetroArch lanes remain owner-deferred human items and are "
    "unknown.\n"
    "- MDX support is emulator-derived and declared approximate; it is not proven against a "
    "real MDX file.\n"
    "- The serial and Z80 word lanes are measured-secondary and declared approximate.\n"
    "- The two European post-fix observations are no-black-frame-hypothesis observations and "
    "are never compatibility passes.\n"
    "- PAL/SECAM automatic region selection remains deferred and unmodeled.\n"
    "- Save states are implemented for the admitted MIT fixtures; rewind and run-ahead remain "
    "deferred and unmodeled.\n"
)
# The v0.9.0 delivery record's named unknowns and unproven claims. They extend
# the v0.8.0 declarations: Phase 47 shipped save states for the admitted MIT
# fixtures, so the machine-snapshot entry records that implementation and the
# RetroArch state entry narrows to the still-deferred rewind and run-ahead.
# PAL/SECAM automatic region selection remains deferred and unmodeled, so it
# stays visible rather than being dropped.
V09_UNKNOWNS = {
    **V08_UNKNOWNS,
    "machine_snapshots": "implemented for admitted MIT fixtures; commercial boards unknown",
    "pal_secam_region_selection": "deferred and unmodeled, unknown",
    "retroarch_save_states_rewind_run_ahead": (
        "rewind and run-ahead deferred and unmodeled, unknown"),
}
V09_UNPROVEN_CLAIMS = [*V08_UNPROVEN_CLAIMS]
# v0.9.1 is a corrective release: it ships the same code and limitation set as
# v0.9.0, but the published v0.9.0 Desktop archive carried a stale README that
# still said "v0.4.0 playable preview". Published bytes cannot be corrected in
# place, so v0.9.1 supersedes v0.9.0 with the fixed packager output. Every
# limitation clause from the v0.9.0 body is retained verbatim.
V091_RELEASE_BODY = (
    "Qualified Genewhip v0.9.1 preview artifacts; see the attached package inventory and checksums.\n"
    "\n"
    "This release supersedes v0.9.0 to ship a corrected Desktop README. The v0.9.0 "
    "release remains as published.\n"
    "\n"
    "Documented limitations:\n"
    "- This release is unsigned and unnotarized.\n"
    "- Whole-game compatibility, physical display and audio quality, latency and unmeasured "
    "platforms remain unproven.\n"
    "- All 43 private commercial named rows remain unknown (reason: private-rom-not-available) "
    "and are not a compatibility pass.\n"
    "- No cycle-accuracy claim is made; timing results describe the deterministic model only.\n"
    "- The TAS Genesis read-modify-write write-completion question remains UNKNOWN.\n"
    "- Interlace mode 1 remains unknown.\n"
    "- The window left-boundary disfigurement bug remains unknown.\n"
    "- The VRAM-copy/sprite-cache corruption asymmetry remains unknown.\n"
    "- The line-224 HINT/VINT race fallback remains unknown.\n"
    "- A per-tick H table remains unknown.\n"
    "- CRAM mid-line effects remain unknown.\n"
    "- 128 KiB VRAM remains unknown.\n"
    "- The Phase 12 desktop stock-RetroArch lanes remain owner-deferred human items and are "
    "unknown.\n"
    "- MDX support is emulator-derived and declared approximate; it is not proven against a "
    "real MDX file.\n"
    "- The serial and Z80 word lanes are measured-secondary and declared approximate.\n"
    "- The two European post-fix observations are no-black-frame-hypothesis observations and "
    "are never compatibility passes.\n"
    "- PAL/SECAM automatic region selection remains deferred and unmodeled.\n"
    "- Save states are implemented for the admitted MIT fixtures; rewind and run-ahead remain "
    "deferred and unmodeled.\n"
)
# The corrective release carries exactly the v0.9.0 limitation set; it is a
# separate object so a later edit to either release cannot silently change the
# other's published claim.
V091_UNKNOWNS = {**V09_UNKNOWNS}
V091_UNPROVEN_CLAIMS = [*V09_UNPROVEN_CLAIMS]
# v0.12.0 selects the cartridge region and runs PAL timing, so the older region
# and save-state clauses are replaced; the other public limits carry forward.
V12_RELEASE_BODY = (
    "Qualified Genewhip v0.12.0 preview artifacts; see the attached package inventory and checksums.\n"
    "\n"
    "This release selects the cartridge region automatically (U, J or E) from the header; a "
    "blank header selects U. E runs as PAL, with 313 lines per field at about 49.70 fields per "
    "second.\n"
    "\n"
    "Upgrading from v0.9.1:\n"
    "- Back up your save states before updating. Whether a frontend's automatic save can "
    "overwrite a state that this release refuses to load is unverified.\n"
    "- v0.9.1 ran every title as NTSC-U, so its save states restore under region U. Under "
    "automatic selection, a title whose header selects J or E refuses them.\n"
    "- In libretro frontends, set the core option genewhip_region (auto, U, J or E; default "
    "auto) to U, preferably as a per-game override. It is applied when content loads, not on "
    "reset.\n"
    "- The desktop runner and gw_headless take --region auto|U|J|E.\n"
    "\n"
    "Documented limitations:\n"
    "- This release is unsigned and unnotarized.\n"
    "- 240-line (V30) video mode is not implemented and stops the machine, including in PAL. "
    "If a PAL game freezes, set region U.\n"
    "- A region header that holds only 0, 2, 8 or A (either case) is refused, and choosing a "
    "region does not override this.\n"
    "- Save-state revisions are per region profile: U and J write 1, E writes 2.\n"
    "- Input logs do not record the region. Replay a log under the region it was recorded "
    "with; use U for a log recorded with v0.9.1.\n"
    "- PAL performance is unmeasured.\n"
    "- PAL timing follows emulator and community references; the 313-line count has not been "
    "measured on hardware.\n"
    "- The behaviour of the region option in a real frontend is unverified.\n"
    "- Physical hardware behaviour remains unknown.\n"
    "- Whole-game compatibility, physical display and audio quality, latency and unmeasured "
    "platforms remain unproven.\n"
    "- All 43 private commercial named rows remain unknown (reason: private-rom-not-available) "
    "and are not a compatibility pass.\n"
    "- No cycle-accuracy claim is made; timing results describe the deterministic model only.\n"
    "- The TAS Genesis read-modify-write write-completion question remains UNKNOWN.\n"
    "- Interlace mode 1 remains unknown.\n"
    "- The window left-boundary disfigurement bug remains unknown.\n"
    "- The VRAM-copy/sprite-cache corruption asymmetry remains unknown.\n"
    "- The line-224 HINT/VINT race fallback remains unknown.\n"
    "- A per-tick H table remains unknown.\n"
    "- CRAM mid-line effects remain unknown.\n"
    "- 128 KiB VRAM remains unknown.\n"
    "- The Phase 12 desktop stock-RetroArch lanes remain owner-deferred human items and are "
    "unknown.\n"
    "- MDX support is emulator-derived and declared approximate; it is not proven against a "
    "real MDX file.\n"
    "- The serial and Z80 word lanes are measured-secondary and declared approximate.\n"
    "- The two European post-fix observations are no-black-frame-hypothesis observations and "
    "are never compatibility passes.\n"
    "- Save states are implemented for the admitted MIT fixtures; rewind and run-ahead remain "
    "deferred.\n"
)
V12_UNKNOWNS = {
    **V091_UNKNOWNS,
    "pal_secam_region_selection": (
        "U, J and E selection implemented; PAL behaviour on physical hardware unknown"),
    "pal_240_line_mode": "not implemented, stops the machine",
    "pal_line_count": "313 lines not measured on hardware, unknown",
    "pal_performance": "unmeasured, unknown",
    "region_option_in_real_frontends": "unverified, unknown",
    "auto_save_overwrite_on_upgrade": "unverified, unknown",
}
V12_UNPROVEN_CLAIMS = [
    *V091_UNPROVEN_CLAIMS,
    "PAL timing against physical hardware",
    "PAL performance",
    "region option behaviour in real frontends",
]


@dataclasses.dataclass(frozen=True)
class ReleaseSpec:
    """The per-release values one generic prepare/validate implementation needs."""

    version: str
    release_tag: str
    inventory_schema: str
    roster_path: str
    roster_schema: str
    archives: dict[str, str]
    required_jobs: frozenset[str]
    release_body: str
    delivery_schema: str
    adoption_schemas: dict[str, str]
    blocker_prefix: str


def _archives(version: str) -> dict[str, str]:
    return {
        V04_KIND_SDK: f"genewhip-{version}-sdk-diagnostic-darwin-arm64.tar.gz",
        V04_KIND_DESKTOP: f"genewhip-{version}-playable-preview-macos-arm64.tar.gz",
        V04_KIND_LINUX: f"genewhip-{version}-linux-x86_64-libretro.tar.gz",
    }


def _adoption_schemas(prefix: str) -> dict[str, str]:
    return {"macos": f"genewhip-{prefix}-adoption-macos-v1",
            "linux": f"genewhip-{prefix}-adoption-linux-v1",
            "combined": f"genewhip-{prefix}-adoption-v1"}


V04_SPEC = ReleaseSpec(
    version="0.4.0",
    release_tag="v0.4.0",
    inventory_schema="genewhip.release-inventory.v4",
    roster_path="packaging/v04-members.json",
    roster_schema="genewhip-v04-package-members-v1",
    archives=_archives("0.4.0"),
    required_jobs=frozenset({"required-ci", "v04-package", "libretro", "attestation"}),
    # Empty body selects the historical RELEASE_BODY fallback.
    release_body="",
    delivery_schema="genewhip-v04-delivery-v1",
    adoption_schemas=_adoption_schemas("v04"),
    blocker_prefix="v04",
)

V05_SPEC = ReleaseSpec(
    version="0.5.0",
    release_tag="v0.5.0",
    inventory_schema="genewhip.release-inventory.v5",
    roster_path="packaging/v05-members.json",
    roster_schema="genewhip-v05-package-members-v1",
    archives=_archives("0.5.0"),
    required_jobs=frozenset({"required-ci", "v05-package", "libretro", "attestation"}),
    release_body=V05_RELEASE_BODY,
    delivery_schema="genewhip-v05-delivery-v1",
    adoption_schemas=_adoption_schemas("v05"),
    blocker_prefix="v05",
)

V06_SPEC = ReleaseSpec(
    version="0.6.0",
    release_tag="v0.6.0",
    inventory_schema="genewhip.release-inventory.v6",
    roster_path="packaging/v06-members.json",
    roster_schema="genewhip-v06-package-members-v1",
    archives=_archives("0.6.0"),
    required_jobs=frozenset({"required-ci", "v06-package", "release-source",
                             "libretro", "attestation"}),
    release_body=V06_RELEASE_BODY,
    delivery_schema="genewhip-v06-delivery-v1",
    adoption_schemas=_adoption_schemas("v06"),
    blocker_prefix="v06",
)

V07_SPEC = ReleaseSpec(
    version="0.7.0",
    release_tag="v0.7.0",
    inventory_schema="genewhip.release-inventory.v7",
    roster_path="packaging/v07-members.json",
    roster_schema="genewhip-v07-package-members-v1",
    archives=_archives("0.7.0"),
    required_jobs=frozenset({"required-ci", "v07-package", "release-source",
                             "libretro", "attestation"}),
    release_body=V07_RELEASE_BODY,
    delivery_schema="genewhip-v07-delivery-v1",
    adoption_schemas=_adoption_schemas("v07"),
    blocker_prefix="v07",
)

V08_SPEC = ReleaseSpec(
    version="0.8.0",
    release_tag="v0.8.0",
    inventory_schema="genewhip.release-inventory.v8",
    roster_path="packaging/v08-members.json",
    roster_schema="genewhip-v08-package-members-v1",
    archives=_archives("0.8.0"),
    required_jobs=frozenset({"required-ci", "v08-package", "release-source",
                             "libretro", "attestation"}),
    release_body=V08_RELEASE_BODY,
    delivery_schema="genewhip-v08-delivery-v1",
    adoption_schemas=_adoption_schemas("v08"),
    blocker_prefix="v08",
)

V09_SPEC = ReleaseSpec(
    version="0.9.0",
    release_tag="v0.9.0",
    inventory_schema="genewhip.release-inventory.v9",
    roster_path="packaging/v09-members.json",
    roster_schema="genewhip-v09-package-members-v1",
    archives=_archives("0.9.0"),
    required_jobs=frozenset({"required-ci", "v09-package", "release-source",
                             "libretro", "attestation"}),
    release_body=V09_RELEASE_BODY,
    delivery_schema="genewhip-v09-delivery-v1",
    adoption_schemas=_adoption_schemas("v09"),
    blocker_prefix="v09",
)

V091_SPEC = ReleaseSpec(
    version="0.9.1",
    release_tag="v0.9.1",
    inventory_schema="genewhip.release-inventory.v9",
    roster_path="packaging/v091-members.json",
    roster_schema="genewhip-v091-package-members-v1",
    archives=_archives("0.9.1"),
    required_jobs=frozenset({"required-ci", "v09-package", "release-source",
                             "libretro", "attestation"}),
    release_body=V091_RELEASE_BODY,
    delivery_schema="genewhip-v09-delivery-v1",
    adoption_schemas=_adoption_schemas("v091"),
    blocker_prefix="v09",
)

V12_SPEC = ReleaseSpec(
    version="0.12.0", release_tag="v0.12.0",
    inventory_schema="genewhip.release-inventory.v10",
    roster_path="packaging/v12-members.json",
    roster_schema="genewhip-v12-package-members-v1",
    archives=_archives("0.12.0"),
    # The hosted job names carry over from v0.9. The two safety lanes make the
    # full gate a condition of publication.
    required_jobs=frozenset({"required-ci", "v09-package", "release-source",
                             "libretro", "attestation", "safety", "safety-linux"}),
    release_body=V12_RELEASE_BODY,
    delivery_schema="genewhip-v12-delivery-v1",
    adoption_schemas=_adoption_schemas("v12"),
    blocker_prefix="v12",
)

RELEASE_SPECS = {spec.version: spec
                 for spec in (V04_SPEC, V05_SPEC, V06_SPEC, V07_SPEC, V08_SPEC,
                              V09_SPEC, V091_SPEC, V12_SPEC)}

# Every version the two CLI choice lists expose. The v0.1-v0.3 releases keep
# their own explicit dispatch and are not registry entries.
RELEASE_VERSIONS = ("0.1.0", "0.2.0", "0.3.0", "0.3.1", "0.4.0", "0.5.0", "0.6.0",
                    "0.7.0", "0.8.0", "0.9.0", "0.9.1", "0.12.0")
