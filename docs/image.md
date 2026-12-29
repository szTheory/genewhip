# Image formats and classification

Genewhip accepts a cartridge image either as raw bytes or inside one of two
container forms, SMD and MDX. This page is the adopter-facing contract for that
path: what the core recognizes, how it decodes a container, what the public API
reports, which authority class backs each rule, and every remaining limit. It
does not claim whole-game compatibility or prove any container against a real
commercial file.

## Formats and classification

`gw_load_rom_image_ex` and `gw_classify_image` take a `format_hint` of
`GW_IMAGE_FORMAT_RAW`, `GW_IMAGE_FORMAT_SMD`, `GW_IMAGE_FORMAT_MDX` or
`GW_IMAGE_FORMAT_AUTO`. Any other hint returns `GW_ERROR_ARGUMENT` and leaves
the result unchanged. The hint names the expected container; it never supplies
evidence that the bytes actually are that container.

Classification is positive-evidence-only. A filename, extension, file size or
size parity never selects a transform. The SMD evidence class is the byte pair
`AA BB` at container offsets 8..9 plus a documented copier type in `0x02..0x07`
at offset 10: type `0x06` is the ROM image this version decodes, type `0x07` is
save-RAM, and `0x02..0x05` are other copier types. A bare `AA BB`, or an
`AA BB` with a type outside the documented set, is not evidence, so an ordinary
raw image whose bus-error vector happens to begin `AA BB` stays RAW. Under
`GW_IMAGE_FORMAT_AUTO` only the XOR-hidden `SEGA` marker at input offsets
`0x104..0x107` (the four bytes `13 05 07 01`) selects MDX; everything else is
RAW. An explicit `MDX` hint decodes even without the marker.

Two kinds of evidence at once, or a hint that disagrees with the content,
reports `GW_IMAGE_FORMAT_AMBIGUOUS` rather than guessing. Ambiguity is a typed
rejection, not a silent fallback.

## SMD header matrix and decode

An SMD container carries a 512-byte copier header before the image. Before any
decode the core validates the header matrix: the copier ID, `AA BB` at offsets
8..9, the image type at offset 10, the split flag and a nonzero block-count
cross-check. A split container, a save-RAM type, a non-ROM type and a
block-count mismatch return the distinct typed reasons
`image-split-unsupported`, `image-save-ram-unsupported`, `image-type-unsupported`
and `image-header-inconsistent`, while a zero-block or partial body is
`image-truncated`.

A valid type-`0x06` container decodes with the pinned odd-first 16 KiB
de-interleave: each 16 KiB block is split into two 8 KiB halves, even decoded
bytes come from the second half and odd decoded bytes from the first half.
Decoded size is exactly `blocks * 16384`; no trailing byte is trimmed, a
legitimate trailing `0xFF` survives, and a partial final block is
`image-truncated` rather than a repaired image.

## MDX transform and its authority limit

An MDX container decodes by a fixed transform. An explicit `MDX` hint selects
it even without the marker; under `AUTO` only `13 05 07 01` at input
`0x104..0x107` selects MDX. The decode skips the four-byte prefix, XORs every
remaining byte with `0x40`, and takes the decoded size as `(size - 4) & ~1`, so
a trailing odd byte is dropped rather than XORed into the image.

The MDX transform is `emulator-derived` and declared-approximate. The two MDX
rows in the evidence ledger are `declared-unknown`; the only non-emulator
publication describing the rule calls it a decision, not a fact from a source,
and a 2011 recipe conflicts with it. The fixtures prove that the transform ran
as declared, never that a real MDX file is correct. There is no proof against a
real MDX file, and this page makes no primary-source claim for MDX.

## Decoded identity versus container provenance

Every cartridge gate (size envelope, stack vector, reset PC, mapper size and
region declaration) runs on the decoded bytes through the decoded-view
accessor before any allocation. The decoded bytes become the machine ROM and
the save identity: `rom_size` and `rom_digest` describe the decoded image.
The container length and digest are retained as provenance only: `input_size`
and `input_digest` describe the exact bytes the frontend supplied. Both digests
are FNV-1a 64. They are equal for RAW and differ for a decoded SMD or MDX. The
single decoded allocation happens last; a rejected load or a failed allocation
leaves the machine, allocation count, owned-bytes current and owned-bytes peak
unchanged. A PAL notice is read from the decoded region field, not the
container header.

## Public API

The image path is exposed through `gw_load_rom_image_ex`, the pure
`gw_classify_image`, and the const post-load `gw_get_image_info`. It uses
`gw_image_info`, which is exactly 56 bytes and follows the shared
exact-size/versioned copy-out contract: zero-initialize, set
`struct_size = sizeof(struct)` and `version = GW_API_VERSION`. The published
v0.9.1 archive used API 12. The source checkout is API 13 (`GW_API_VERSION` 13).
`gw_image_info.header_flags` reports decoded SMD/MDX
header facts through the format's decoded view. The input bound is
`GW_MAX_IMAGE_SIZE` (`GW_MAX_ROM_SIZE` plus a 512-byte copier header); an input
above it is rejected at the cartridge stage with `input-too-large`, so the raw
`GW_MAX_ROM_SIZE` boundary is untouched. Every RAW outcome delegates to the
unchanged `gw_load_rom_ex` and reproduces its result byte-for-byte.

`gw_classify_image` is pure and allocation-free: it fills a `gw_image_info` for
classification outcomes and returns `GW_OK` for a recognized format, or
`GW_ERROR_ROM` for a truncated, ambiguous, unsupported or
decoded-size-unsupported outcome. `GW_OK` identifies format and size arithmetic
only; it applies no cartridge gate and does not promise the image will load.

## Typed reasons and stages

The image reasons are `image-truncated`, `image-ambiguous`,
`image-encoding-unsupported`, `image-decoded-size-unsupported`,
`image-split-unsupported`, `image-save-ram-unsupported`,
`image-type-unsupported` and `image-header-inconsistent`. They are reported at
`GW_LOAD_STAGE_IMAGE`, except a decoded cartridge-gate failure, which is
reported at `GW_LOAD_STAGE_CARTRIDGE` with the decoded vectors.
`image-encoding-unsupported` is reserved: no current classifier outcome emits
it, and the loader keeps a defensive default for a future outcome.

## Host responsibilities

Archive extraction belongs to the frontend. The core never extracts archives
and gains no archive dependency: a zipped `.smd` is extracted by the frontend,
and only the extracted bytes reach the core. The desktop runner and the
Libretro adapter follow the same rule; the Libretro adapter sets
`need_fullpath = false` and `block_extract = false` and pre-classifies the bytes
once with `gw_classify_image`.

## Evidence and limits

Evidence for the image path comes from the two MDX ledger rows, the twin
builder that constructs the committed raw/container twins, the decode mutation
gates registered in CTest, the Phase 40 release-shaped adoption lane and the
Phase 42 downloaded-release lane. The Phase 40 lane serves a release-shaped
archive over loopback, verifies the sidecar digest, safely extracts it and
proves the downloaded `.smd` reaches the same decoded identity, field-hash
checkpoint and save word as its `.bin` twin. The Phase 42 lane repeats that
check against the published v0.8.0 release assets; until that record exists the
lane and its acceptance condition are stated without a pass claim.

The following remain unsupported or unproven and are never implied by a
successful load:

- Byte-swapped normalization and whole-file interleave are not part of the
  core; only the pinned odd-first 16 KiB de-interleave is decoded.
- Split SMD containers and save-RAM container types are refused, not decoded.
- Archive extraction is the frontend's job; the core never extracts.
- There is no ROM database, no automatic download and no per-title heuristic.
- The MDX transform is `emulator-derived`/declared-approximate and is not
  proven against a real MDX file.
- The published v0.9.1 PAL/SECAM limitation remains in the release record.
  The API 12 observation admitted E with the typed notice but still ran the
  NTSC-U profile. API 13 selects U, then J, then E from the header, and selected
  E runs on the 313-line PAL V28 profile at supported audio rates. A field that
  v0.9.1 loaded still loads; a field that holds only the header digit `0`, `2`,
  `8` or `A` (either case) is refused.
  `GW_LOAD_FLAG_REGION_PAL_NOTICE` remains distinct from timing selection.
  SECAM remains unsupported.
- Save states are implemented for the admitted MIT fixtures; rewind and
  run-ahead remain deferred and unmodeled.
