# Sprite-visibility checklist

This document fixes the ordered, title-agnostic protocol for classifying a
sprite-visibility failure to its first failing stage from the frozen observation
snapshot, without guessing a cause the observation does not show. It is a host
policy over the headless observation JSON, not core behaviour. The
machine-readable table is
[evidence/sprite-protocol.json](../../evidence/sprite-protocol.json); the
advisory classifier is
[scripts/evidence/sprite_visibility_classify.py](../../scripts/evidence/sprite_visibility_classify.py).

### SV-1 — The ordered checklist is the contract

A run is classified by applying the checklist once, in order, and stopping at
the first failing stage. A later stage is never reported while an earlier stage
holds. The run yields exactly one verdict, never several and never a ranked
list. The observation guard is applied before every sprite hypothesis, not at a
fixed position in the vocabulary list.

### SV-2 — Closed verdict vocabulary

The verdict is exactly one of `load-rejected`, `unsupported-execution`,
`unsupported-vdp-mode`, `no-field-delivered`, `insufficient-observation`,
`display-disabled`, `sat-base-unconfigured-suspected`, `sprite-chain-single`,
`sprite-not-drawn`, `sprite-clipped`, `sprite-overflow`, `sprite-frame-limit`,
`sprite-palette-transparent`, `sprite-priority-unobservable` and
`no-sprite-defect-observed`. No unlisted string and no guessed cause is
admitted. A verdict whose stage lies outside this vocabulary is invalid.
`insufficient-observation` is the observation guard rather than a sprite stage:
it is evaluated before every sprite hypothesis, per SV-3, and the list above is
the closed vocabulary, not a strict evaluation order.

### SV-3 — Declared field bound and observation guard

The declared bound is 300 completed fields. An unshaped run is
`insufficient-observation`, never a sprite stage: a missing observation record, a
machine-NULL or load-unshaped observation, a missing final peek record, a
partial or mistyped counters, bases, status, registers, mode or cram sub-object,
and a run below the declared bound are all `insufficient-observation`. The
observation guard precedes every sprite hypothesis.

### SV-4 — Latched counters, never the live status bit

The verdict reads only latched per-field counters. It never reads the live
clearable `status.sprite_overflow` bit, which guest status reads can clear while
the latched overflow counter remains nonzero. The latched counter is the
reliable evidence.

### SV-5 — Ordered sprite stages

The sprite stages are evaluated in this order: a zero SAT base is
`sat-base-unconfigured-suspected`; a traversal depth of at most one entry per
enabled line with nothing drawn or clipped is `sprite-chain-single`; a longer
traversal with nothing drawn or clipped is `sprite-not-drawn`; horizontal
clipping with no overflow line is `sprite-clipped`; any overflow line is
`sprite-overflow`; the mode frame limit without overflow is `sprite-frame-limit`;
drawn sprites with an all-zero upper sprite CRAM line is
`sprite-palette-transparent`; and a black newest field with drawn sprites and a
populated upper CRAM line is `sprite-priority-unobservable`.

### SV-6 — Evidence limits

The frozen snapshot has no VRAM/SAT contents, so SAT entries, link bytes and
pattern palette bits are not observable. `sprite_pixels` counts layer coverage
before priority and S/TE composition, so a higher layer can occlude every sprite
pixel. An entry-limit overflow and a pixel-budget overflow are not separable
from each other. A frame-limit truncation and a legitimate full chain are
identical. `sprite-priority-unobservable` is emitted only for a black newest
field with drawn sprites and a populated upper CRAM line. Window interaction and
shadow/highlight are recorded as evidence only and are not sprite stages.

### SV-7 — Fail versus unknown, never a pass

`sprite-clipped` and `sprite-overflow` map to `fail`: the actors are
demonstrably lost to clipping or a limit on an authored fixture. Every
suspected or evidence-limited token, including `sat-base-unconfigured-suspected`,
`sprite-chain-single`, `sprite-not-drawn`, `sprite-frame-limit`,
`sprite-palette-transparent` and `sprite-priority-unobservable`, and the
residual `no-sprite-defect-observed`, map to `unknown`, never a pass.

### SV-8 — Record the remaining hypothesis

Where the observation does not demonstrate a shared defect, the verdict records
the first failing stage and the observed evidence and leaves the remaining
hypothesis recorded, mirroring RT-3. No fix is claimed without an authored
fixture that fails before it and passes after it.

### SV-9 — No title, digest or header conditional

No stage predicate, verdict or downstream disposition branches on a commercial
title, a cartridge digest, a serial or a header-derived identity, matching NP-1
and NP-2. Content identity may appear in private evidence for reproducibility,
never as an input to a classification here.

### SV-10 — Advisory host tooling

The classifier is advisory host tooling. It consumes only the observation JSON
and never re-runs the emulator, reads cartridge bytes, imports the core or
selects a profile. Its verdict is a first-failing-stage hypothesis that later
phases cite; it is not itself a boot-check record.
