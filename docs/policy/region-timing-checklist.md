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
`GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED`; the notice is an admission change, not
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
