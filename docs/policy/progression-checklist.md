# Progression checklist

This document fixes the ordered, title-agnostic protocol for classifying a
progression failure to its first failing stage from the frozen observation
snapshot, without guessing a cause the observation does not show. It is a host
policy over the per-field headless observation JSON, not core behaviour. The
machine-readable table is
[evidence/progression-protocol.json](../../evidence/progression-protocol.json);
the advisory classifier is
[scripts/evidence/progression_classify.py](../../scripts/evidence/progression_classify.py).

### PG-1 — The ordered checklist is the contract

A run is classified by applying the checklist once, in order, and stopping at
the first failing stage. A later stage is never reported while an earlier stage
holds. The run yields exactly one verdict, never several and never a ranked
list. The observation guard is applied before every progression hypothesis as a
single guard, not at a fixed position in the vocabulary list, so an unshaped run
can never select a confident-looking progression stage.

### PG-2 — Closed verdict vocabulary

The verdict is exactly one of `load-rejected`, `unsupported-execution`,
`unsupported-vdp-mode`, `no-field-delivered`, `insufficient-observation`,
`display-disabled`, `render-failure-suspected`, `cpu-stopped`, `static-frame`,
`striped-frame`, `input-not-consumed` and `no-stall-observed`. No unlisted string
and no guessed cause is admitted. A verdict whose stage lies outside this
vocabulary is invalid. The list is the closed vocabulary in the classifier's
declared order, not a strict evaluation order; `insufficient-observation` is the
observation guard evaluated before every progression hypothesis, per PG-3.

The roadmap word stall is the umbrella term over these observable signatures and
is not itself a verdict token. The frozen snapshot carries no instruction
counter, no PC history and no per-field RAM hash, so a running guest that never
progresses is indistinguishable from a running healthy guest. A bare stall token
would be a confident guess the observation cannot evidence, so the vocabulary
reports only the provable shapes and an honest residual.

### PG-3 — Declared field bound and observation guard

The declared bound is 300 completed fields. An unshaped run is
`insufficient-observation`, never a progression stage: a missing observation
record, a machine-NULL or load-unshaped observation, a missing final peek
record, a partial or mistyped counters, bases, status, registers, mode or cram
sub-object, and a run below the declared bound are all
`insufficient-observation`. The guard precedes every progression hypothesis.

### PG-4 — Unsupported execution and VDP mode are decided first

Unsupported execution and unsupported VDP mode are decided before any
progression hypothesis, from the final stop reason alone. A stop reason of an
unsupported instruction or address is `unsupported-execution`. An unsupported
state stop reason is split on the fault address: fault address bit 31 set is
`unsupported-vdp-mode`, and fault address bit 31 clear is
`unsupported-execution`. No frame hash or layer pixel count is consulted.

### PG-5 — A render failure is deferred, never reported as a static frame

A black or zero-layer newest field is `render-failure-suspected` and defers to
black_frame_classify.py. Such a run is never reported as a `static-frame` or a
`striped-frame`. The render-failure guard precedes the static, striped,
cpu-stopped and input stages, so a uniformly black field or a field whose plane
A, plane B and sprite pixel counts sum to zero is a render failure rather than a
progression shape.

### PG-6 — Declared detector constants and predicates

The detector constants are declared policy, identical for every title and never
per-title tuning: a trailing identical-hash run of 120 fields is a
`static-frame`, a 60-field stripe window whose distinct-hash set is at most 4
with at least 8 adjacent changes is a `striped-frame`, and input response is
judged over 60 fields. The constants are fractions of the 300-field bound and
the documented field period. The static-run predicate is the length of the
trailing run of identical field hashes. The stripe-set predicate is a trailing
window whose distinct-hash count is at most the set maximum, with at least the
minimum of adjacent changes and a trailing run below the static run.

The detector records six evidence-limit terms, and every verdict names the
limits its shape cannot cross: frame-change-is-not-progress, because a changing
hash does not prove the guest advanced; stall-unobservable, because a
running-but-stalled guest cannot be separated from a running healthy one;
input-consumption-unobservable, because the snapshot has no pad-read counter;
port-config-unobservable, because a run made with pads disabled delivers no
input at all; static-shape-not-cause, because an identical-hash run proves the
composed field did not change, not why; and trailing-window-only, because only
the observed window of fields is analysed.

### PG-7 — Fail versus unknown, never a pass

Every verdict token maps to unknown or fail, never a pass, because idle
animations and static title screens are genuine false positives. The residual
no-stall-observed is never a pass and never a progress claim: it means no stall
signature held, not that the guest advanced. A changing hash is not progress,
since a looping animation changes every field while the game is frozen
underneath.

### PG-8 — Record the remaining hypothesis

Where the observation does not demonstrate a shared defect, the verdict records
the first failing stage and the observed counters and leaves the remaining
hypothesis recorded. No fix is claimed without an authored fixture that fails before
it and passes after it.

### PG-9 — No title, digest or header conditional

No stage predicate, verdict or downstream disposition branches on a commercial
title, a cartridge digest, a serial, a mapper or a header-derived identity,
matching NP-1. Content identity may appear in private evidence for
reproducibility, never as an input to a classification here.

### PG-10 — Advisory host tooling

The classifier is advisory host tooling. It consumes only the observation JSON
and the committed input log, and never re-runs the emulator, reads cartridge
bytes, imports the core or selects a profile. Its verdict is a
first-failing-stage hypothesis that later phases cite; it is not itself a
boot-check record.
