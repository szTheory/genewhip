# Region and timing checklist

This document fixes the accepted region and PAL/SECAM policy for the v0.5
milestone before any core change. It is a normative policy contract over the
core's typed load outcome and the advisory host tooling, not a runtime
description. The machine-readable shape is
[evidence/rejection-taxonomy.json](../../evidence/rejection-taxonomy.json) and
the clause conventions are in the [no-title-patch](no-title-patch.md) and
[rejection-taxonomy](rejection-taxonomy.md) documents.

### RG-1 — The typed rejection is the default for malformed or ambiguous content

A region declaration that is malformed or ambiguous rejects with the typed reason
`region-profile-unsupported` at the `cartridge` stage. The rejection fires before
allocation, so a rejected load leaves the machine `unchanged`. A Europe
declaration is the one admitted exception and carries a typed notice instead; no
content silently runs on a PAL profile, because no PAL profile exists.

### RG-2 — Accepted region declarations

The gate reads the documented region field at `0x1f0` and its two neighbours.
A `E`/`e` first byte declares Europe and is admitted with the typed notice. A
legacy `J` or `U` letter in any of the three bytes is accepted, a
new-style 60 Hz nibble at `0x1f0` whose low bits select Japan or the Americas is
accepted, spaces in any position are ignored, and a `blank or all-zero` field is
treated as unspecified and accepted. Only a malformed or ambiguous declaration
rejects.

### RG-3 — `E`/Europe is admitted with a notice; SECAM is unsupported

An `E`-only declaration is documented as `Europe` and is admitted with
`GW_LOAD_FLAG_REGION_PAL_NOTICE`; the notice is an admission change, not
a PAL-timing fix. No distinct SECAM header code is documented, so a
SECAM-declaring cartridge is still rejected by the same check and recorded as
`unsupported`; it is never silently accepted as a Japanese or American profile.

### RG-4 — Region is a classification label, not an override

A header region is a `classification label`. It is `never` a profile, save,
mapper or timing override, and it `selects nothing` inside the core. The only
action the region field may drive is the bounded support gate that accepts or
rejects; it never chooses between two behaviours.

### RG-5 — No PAL profile exists in v0.5

A bounded PAL profile would require `sourced constants` from a cited hardware
reference and an authored PAL fixture reaching `visible progression`, and neither
`does not exist` in this milestone. REGION-03 (a full PAL/SECAM timing model) is
out of scope and no VA4-PAL timing model is added.

### RG-6 — Authored fixtures prove the gate

Each region fixture is an `authored fixture` cloned from an admitted control
with only the region bytes changed, so the region field is the only variable.
The region contract `fails before` the admit-with-notice change for the PAL
fixture and `passes after` it: the PAL fixture now loads with the typed notice
while the SECAM fixture still rejects, and a `JUE` negative control proves the
gate does not over-reject accepted content.

### RG-7 — The named private case stays unknown

The named region case is recorded as `case-037` in the private ledger with
outcome `unknown` and reason `private-rom-not-available`. The committed protocol
is its reproduction and `no verdict` is fabricated: the private ROM is absent, so
no per-title disposition is claimed, and the clause records a general behaviour
rather than any commercial title.

### RG-8 — No identity conditional

No region gate, fixture or disposition branches on a commercial `title`, a
cartridge `digest`, a serial or a header-derived identity, matching `NP-1`.
Content identity may appear in private evidence for reproducibility, never as an
input to the accept or reject decision.

### RG-9 — Advisory classifier agreement is one-directional

The header classifier remains `advisory` host tooling: it reads only a
documented header span, emits a closed label vocabulary and asserts no load
outcome. Agreement with the core is `one-directional` and the core's typed
reason is `authoritative`; the classifier may add advisory region labels but
never contradicts an accepted or rejected load.

## v0.10 region and timing policy (REG-01..REG-03)

This section records the accepted policy for region-profile selection and the
evidence for API 13. The historical API 12 baseline classified declarations, admitted E with an
unmodeled-PAL notice, and ran the built-in NTSC-U timing. RG-1..RG-9 remain the
historical v0.5 admission contract.

### Declaration matrix

The decoder examines exactly bytes `[0x1f0, 0x1f3)` after raw, SMD, or MDX
decoding. Explicit supported overrides take precedence over every declaration
below. Otherwise a sole declaration selects its corresponding profile; mixed
declarations use U, then J, then E. J means NTSC-J, U means NTSC-U, and E means
PAL Europe. `E`, `e`, and the complete `EUR` alias declare Europe. Letter
declarations can appear in any order and spaces or NUL bytes pad the field.
Blank, all-NUL, and space/NUL-only fields retain NTSC-U.

| Padded hexadecimal nibble | Policy result | Notes |
|---|---|---|
| `0` | unsupported | ASCII zero is not a blank/NUL declaration |
| `1` | NTSC-J | bit 0 |
| `2` | unsupported | reserved bit 1 only |
| `3` | NTSC-J | bit 0 plus reserved bit 1 |
| `4` | NTSC-U | bit 2 |
| `5` | NTSC-U | U precedes J |
| `6` | NTSC-U | U precedes reserved bit 1 |
| `7` | NTSC-U | U precedes J and reserved bit 1 |
| `8` | unsupported | Europe-only numeric mask remains unsupported |
| `9` | NTSC-J | J bit is set |
| `A` | unsupported | reserved bit 1 plus bit 3 |
| `B` | NTSC-J | J precedes Europe |
| `C` | NTSC-U | U precedes Europe |
| `D` | NTSC-U | U precedes J |
| `E` | PAL Europe | literal E/e takes letter precedence |
| `F` | NTSC-U | U precedes J and Europe |

The nibble bits are J=bit 0, U=bit 2, Europe=bit 3; bit 1 is unsupported.
For numeric masks, unsupported-only forms `8`, `0`, `2`, and `A` remain
unsupported, while combinations containing J or U retain admission and choose
U before J, including lowercase `c` and `f`. Literal E/e is handled as a
letter declaration before hex parsing.
The historical API 12 outcomes are separately pinned by `region_notice_contract` and
do not select or configure a timing profile.

A field the matrix does not decode still loads if v0.9.1 loaded it, so that an
upgrade does not stop a cartridge from loading. A leading `E` or `e` selects PAL
Europe; otherwise any `U` selects NTSC-U; otherwise any `J` selects NTSC-J.
Unlike a mixed declaration in the matrix, the leading `E` wins here, as it did
in v0.9.1. This covers partial aliases and letter suffixes such as `Eur`, `EUX`,
`USA`, `JAP` and `JPN`. Lowercase `usa` and `jap`, and the unsupported-only
masks above, were refused by v0.9.1 and stay refused.
`region_admission_sweep` loads all 16,777,216 field values against frozen copies
of both rules.

Malformed content is rejected before override application: a field that neither
the matrix nor the v0.9.1 rule admits, including SECAM, does not become
supported because an override was supplied. Explicit J, U, and E overrides are
the only supported override values. API 13 applies the declaration matrix, then
the v0.9.1 rule, before selecting timing.

### Independent timing evidence

`evidence/region_timing.json` is the source-bound ledger. Its values are
independent of Genewhip's compiled constants. Sega's Technical Overview p.72
and Software Manual p.143 identify upper A10001 pairs J=`00`, U=`10`, and
Europe=`11`. Sega's 32X manual printed p.52 gives 53,693,175 Hz NTSC and
53,203,424 Hz PAL clocks. The gendev t=519 measurement records 3,420 ticks per
line. The Kabuto V28 counter model is measured-secondary evidence: NTSC spans
`0x000..0x0ea` then `0x1e5..0x1ff` (235+27=262); PAL spans
`0x000..0x102` then `0x1ca..0x1ff` (259+54=313), including the documented
jump and wrap to zero. The line-register projection and field tick totals are
checked independently. Sega's 312-line PAL table remains cited; the origin of
the 312/313 disagreement is unknown. The 224 active lines are distinct from
262/313 total lines. The API 13 runtime controls exercise both field periods.

The authored E/U images are independent controls. API 12 observations are
historical failing-before evidence: E and U both reported NTSC-U guest bits and
896,040 ticks per field, with E carrying the admission notice. API 13 binds the
PAL-E guest bits, nominal clock query, V28 counter trajectory and field stop to
the E fixture and independent probe literals. The PAL clock is a nominal query
value, not an oscillator measurement. Existing VDP ledger rows bind H, blanking,
DMA, interrupt and parity controls; their declared approximations and unknowns
remain in force. This is source and model evidence, not unavailable hardware
observation.

### v0.10 PAL-E executable model

Selected E runs the 313-line V28 profile at 1,070,460 ticks per field and
53,203,424 nominal master ticks per second. The same selected clock drives PCM
position and state-grid validation; the timing query reports ready at rate zero
and supported nonzero rates, including 48,000 Hz. It publishes the same
224-line display geometry at line 224; line-end and field-stop timestamps use
the selected profile. The 312-line manual statement remains `declared-unknown`
as to mode and counting boundary. The typed
`REGION_PAL_NOTICE` flag reports declared Europe or selected PAL; it remains
present for E-declared content under explicit U but does not select E or report
readiness. Other supported display modes and the explicit-U adapter policy are
unchanged.

State evidence preserves PAL-E behaviour revision 2. The exact archived U
revision 1 save and six-field transcript remain pinned by
`evidence/region_legacy.json`. The separate Phase 51 E pre-run state is
byte-identical across the tested 0, 8,000, 22,050, 44,100, 48,000 and 192,000
Hz configurations and continues equivalently after restore in the current
probe. The old nonzero-rate E execution guard remains recorded as historical
behavior; its pre-run states are accepted only with matching ROM, profile,
revision and rate identity. These are fixture and model controls, not a claim
of general PAL hardware or arbitrary-state equivalence.
