# Rejection taxonomy

This document defines how a typed content-load rejection is classified,
dispositioned and kept free of any per-title behaviour. It is a static
contract over the core's closed `GW_LOAD_REASON_*` enum, not runtime behaviour.
The machine-readable table is
[evidence/rejection-taxonomy.json](../../evidence/rejection-taxonomy.json); the
[advisory header classifier](../compatibility.md) is not a second source of
truth.

### RT-1 — Six-class map

Every typed rejection maps to exactly one class from `size`, `header`, `region`,
`mapper`, `config` and `infrastructure`. The four required classes are `size`
(the input length gates), `header` (the reset and stack vectors), `region` (the
region profile) and `mapper` (the mapper policy and mapper size). `config`
carries the reset-policy reason and `infrastructure` carries the allocation
failure. A reason with zero classes or with two classes is invalid.

| Reason | Class | Stage |
|---|---|---|
| `none` | (no class) | `none` |
| `input-too-small` | `size` | `cartridge` |
| `input-too-large` | `size` | `cartridge` |
| `odd-size` | `size` | `cartridge` |
| `invalid-reset-vector` | `header` | `cartridge` |
| `invalid-stack-vector` | `header` | `cartridge` |
| `mapper-size-unsupported` | `mapper` | `cartridge` |
| `mapper-policy-unsupported` | `mapper` | `config` |
| `region-profile-unsupported` | `region` | `config` |
| `reset-policy-unsupported` | `config` | `config` |
| `memory` | `infrastructure` | `cartridge` |
| `image-truncated` | `header` | `image` |
| `image-ambiguous` | `header` | `image` |
| `image-encoding-unsupported` | `header` | `image` |
| `image-decoded-size-unsupported` | `size` | `image` |
| `image-split-unsupported` | `header` | `image` |
| `image-save-ram-unsupported` | `header` | `image` |
| `image-type-unsupported` | `header` | `image` |
| `image-header-inconsistent` | `header` | `image` |

### RT-2 — Complete coverage

The taxonomy covers every value of the core enum, including `none` and
`memory`; no reason is omitted and no second reason enum or taxonomy exists.
`none` accompanies success and validation failures that carry no content
reason. The host-only adapter literal for absent content is not a core reason
and is never part of this taxonomy. The recorded precedence is the core's
documented order: `input-too-small`, `input-too-large`, `odd-size`,
`invalid-stack-vector`, `invalid-reset-vector`, `mapper-size-unsupported`,
`memory`. The taxonomy records the class and stage without reordering that
precedence.

### RT-3 — Recorded disposition

A demonstrated general loader-policy defect lands one shared fix behind an
authored fixture and a negative control, as [NP-4](no-title-patch.md) requires.
Where no such general defect has been demonstrated, every rejection carries a
recorded disposition instead of an invented fix. The current disposition for
every non-`none` reason is
`typed-rejection-recorded-no-shared-defect-demonstrated`. A shared fix is never
claimed without an authored fixture that fails before it and passes after it.

### RT-4 — No title-conditional patch

The rules in [no-title-patch.md](no-title-patch.md) apply unchanged: NP-1
forbids per-title code paths and lookup tables, NP-2 forbids digest and
title-string conditionals, NP-3 forbids header-based profile or mapper
selection inside the core, and NP-4 requires an authored fixture for every
behaviour fix. No class mapping, disposition or taxonomy entry branches on a
cartridge digest, a title string, a serial or a header-derived identity. Content
identity may appear in private evidence for reproducibility, never as an input
to a compatibility decision here.

### RT-5 — Advisory classifier status

The classifier in [scripts/evidence/header_classify.py](../../scripts/evidence/header_classify.py)
is advisory host tooling. It reads only documented header spans, emits a closed
label vocabulary and never asserts a load outcome. It is not a second source of
truth and cannot emit a rejection label without a cited table that maps a
documented field to that rejection. Its class map agrees with this taxonomy for
every shared reason, and its labels never contradict the core's authoritative
typed reason.

### RT-6 — BASE-03 interpretation

The named content-load rejection requirement is satisfied by authored negatives
that exercise every cartridge-stage reason through the shared headless path and
the Libretro adapter log, together with the C API coverage for the config-stage
reasons. The config-stage reasons `region-profile-unsupported`,
`reset-policy-unsupported` and the config-stage `mapper-policy-unsupported` are
`gw_classify_config` and `gw_create` outcomes, not load outcomes; they are
covered at the C API boundary because the headless runner and the adapter
cannot reach them by construction. This is a reasoned scope decision, not a
silent drop, and the adapter does not pretend to emit those reasons. The named
commercial row remains unknown with reason `private-rom-not-available` pending
the private human re-run; the phase does not claim a captured commercial
rejection.

### RT-7 — Region reason reachable at two stages

`region-profile-unsupported` is reachable at `config` (an unsupported profile or
save profile) and at `cartridge` (a malformed or ambiguous declaration at
`0x1f0`–`0x1f2`). A Europe declaration (`E`/`e` first byte, including `EUR`) is
admitted with `GW_LOAD_FLAG_REGION_PAL_NOTICE` instead of this reason.
This typed admission notice reports a Europe declaration or a selected PAL E
profile; it does not select a profile or determine readiness. Selected E runs the
modeled PAL V28 profile.
The class is unchanged (`region`).
RT-1's single-stage cell, RT-2's precedence list and RT-6's "not load outcomes"
interpretation are superseded for this reason only. The historical RT-7 claim
that PAL timing remained unmodeled records the earlier API 13 baseline; it is
superseded by the profile-specific raster contract in [video.md](../video.md).
The adapter and headless
presentations already map the enum value to `region-profile-unsupported`; no
enum value, result layout or API version changes. A blank or all-zero field is
unspecified and accepted. The named region case stays `unknown` with reason
`private-rom-not-available`; this clause records a general behaviour, never a
per-title disposition.

### RT-8 — Image stage and positive-evidence classification

`gw_load_rom_image_ex` classifies the input on positive content evidence before
any raw cartridge gate runs, and reports a typed rejection at the `image` stage.
Classification is content-only: the core never sees a filename, extension or
path. The SMD evidence class is the strict copier signature: `AA BB` at `0x08`
plus the documented ROM type `0x06` at `0x0A`. A bare `AA BB`, or an `AA BB` with
any other type byte, is not evidence, so a raw image whose bus-error vector
begins `AA BB` stays raw. A copier signature whose split byte at `0x02` is
non-zero is `image-encoding-unsupported`. An MDX
container is selected only by the four bytes `13 05 07 01` at `0x104`, the
XOR-hidden `SEGA` marker. Two kinds of positive evidence at once is
`image-ambiguous`, never a guess. No filename, extension or size-parity
heuristic selects a transform, and a raw image that merely has the SMD container
shape stays raw.

The image-stage reasons are `image-truncated` (class `header`), `image-ambiguous`
(class `header`), `image-encoding-unsupported` (class `header`) and
`image-decoded-size-unsupported` (class `size`). Their evaluation order is
`image-ambiguous`, then `image-encoding-unsupported`, then `image-truncated`,
then `image-decoded-size-unsupported`, recorded as the separate image
precedence; the raw precedence in RT-2 is unchanged. Phase 37 performs no
transform: a recognized SMD or MDX container is classified and sized, then
rejected as `image-encoding-unsupported` until its decoder lands in a later
phase. RT-1's six-class map and RT-2's coverage are extended by these rows, not
superseded.

### RT-9 — SMD decode and header matrix

The SMD evidence class widens from the Phase 37 strict type-`0x06` signature to
the documented copier header: `AA BB` at `0x08`–`0x09` plus an image type in
`0x02`–`0x07` at `0x0A`. A type outside that set, and a bare `AA BB` with no
documented type, stays raw, so an ordinary raw image whose bus-error vector
begins `AA BB` is still raw and the Phase 37 bus-error control is preserved.
The 512-byte header is validated for the split flag at `0x02`, the type byte at
`0x0A`, the copier ID (`0x01` equal to `0x03`) and the nonzero block count
against `(size - 512) / 16384`. A split image returns
`image-split-unsupported`, a save-RAM type returns
`image-save-ram-unsupported` and a non-ROM type returns
`image-type-unsupported`; a zero or partial body returns `image-truncated`, and
a nonzero block-count mismatch returns `image-header-inconsistent`. The decode
is the pinned odd-first 16 KiB de-interleave: the decoded size is exactly
`blocks * 16384` and no trailing byte is trimmed.

The image evaluation order for SMD is `image-ambiguous`, then
`image-split-unsupported`, then `image-truncated`, then
`image-save-ram-unsupported`, then `image-type-unsupported`, then
`image-header-inconsistent`, then `image-encoding-unsupported`, then
`image-decoded-size-unsupported`, recorded as the separate image precedence;
the raw precedence in RT-2 is unchanged. The split check precedes the
body-shape truncation check, which precedes the type check, so a short
type-`0x07` or type-`0x00` container reports `image-truncated` rather than a
type reason.

RT-9 supersedes, for SMD only, four RT-8 statements: the strict `0x06`-only
evidence sentence, the split-byte `image-encoding-unsupported` sentence, the
`no transform until its decoder lands` sentence and the four-reason image
evaluation-order paragraph. RT-8's MDX selection, ambiguity rule and
no-filename or size-heuristic statements remain in force.

### RT-10 — MDX hint authority and XOR decode

An explicit `MDX` hint decodes MDX bytes even when the XOR-hidden `SEGA` marker
is absent; the decoded bytes then pass every cartridge gate, so a mislabeled raw
image fails with the cartridge's own typed reason. Under `AUTO`, MDX is selected
only by the four bytes `13 05 07 01` at `0x104`, the XOR-`0x40` image of `SEGA`
at decoded `0x100`; no filename, extension or size parity selects it. An
explicit `SMD` hint on MDX bytes, or a `RAW` hint on a marker-bearing MDX
container, stays `image-ambiguous`; a marker-less MDX container with no other
positive format evidence has no in-band MDX evidence, so a `RAW` hint classifies
it RAW, the same rule as `AUTO`. Documented SMD copier evidence (`AA BB` plus a
type in `0x02..0x07`) is other positive evidence, so a `RAW` hint on that
container is `image-ambiguous`. An explicit `MDX` hint on bytes that carry
positive evidence of another format is also `image-ambiguous`.

The decode skips the four-byte prefix and XORs every remaining byte with `0x40`.
The decoded size is `(size - 4) & ~1`, the largest even body: a trailing odd
byte is padding and is dropped, never rejected and never XORed into the image.
The parity rule is a declared-approximate convention, not an independently
specified fact. A container shorter than the prefix is `image-truncated`; a
decoded length outside the cartridge envelope is
`image-decoded-size-unsupported`.

Every cartridge gate (size envelope, stack vector, reset PC, mapper size and
region declaration) runs on the decoded bytes before any allocation. The decoded
bytes are the machine ROM, `rom_size`, `rom_digest` and the save identity; the
container length and digest are provenance only. The single decoded allocation
happens last, and a rejected load leaves the machine, allocation count and
owned-bytes peak unchanged. `image-encoding-unsupported` is reserved: no
current classifier outcome emits it, and the loader keeps a defensive default
for a future outcome. No new image reason is added, and RT-9's eight-reason
evaluation order is unchanged.

RT-10 supersedes RT-8's sentence "An MDX container is selected only by the four
bytes `13 05 07 01` at `0x104`, the XOR-hidden `SEGA` marker" and its "until its
decoder lands" sentence. It also supersedes the closing sentence of RT-9,
"RT-8's MDX selection, ambiguity rule and no-filename or size-heuristic
statements remain in force", only to the extent that sentence names the RT-8
MDX-selection sentence RT-10 replaces. RT-9's ambiguity-rule and no-filename or
size-heuristic statements remain in force. RT-8's and RT-9's text is preserved
unchanged on this page; RT-10 records the supersession, and history is never
deleted.
