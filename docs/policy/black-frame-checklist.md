# Black-frame checklist

This document fixes the ordered, title-agnostic protocol for classifying a
black-frame failure to its first failing stage from the frozen observation
snapshot, without guessing a cause the observation does not show. It is a host
policy over the headless observation JSON, not core behaviour. The
machine-readable table is
[evidence/black-frame-protocol.json](../../evidence/black-frame-protocol.json);
the advisory classifier is
[scripts/evidence/black_frame_classify.py](../../scripts/evidence/black_frame_classify.py).

### BF-1 — The ordered checklist is the contract

A run is classified by applying the checklist once, in order, and stopping at
the first failing stage. A later stage is never reported while an earlier stage
holds. The run yields exactly one verdict, never several and never a ranked
list. The `insufficient-observation` guard (BF-4) is applied before any render
hypothesis, not at a fixed position in the vocabulary list.

### BF-2 — Closed verdict vocabulary

The verdict is exactly one of `load-rejected`, `unsupported-execution`,
`unsupported-vdp-mode`, `no-field-delivered`, `insufficient-observation`,
`display-disabled`, `cram-black`, `uniform-backdrop`, `planes-unconfigured`,
`sprites-absent`, `dma-fifo-active`, `interrupt-state-observed` and
`no-black-frame-hypothesis`. No unlisted string and no guessed cause is admitted.
A verdict whose stage lies outside this vocabulary is invalid.
`insufficient-observation` is the observation guard rather than a render stage:
it is evaluated before every render hypothesis, per BF-4, and the list above is
the closed vocabulary, not a strict evaluation order.

### BF-3 — Unsupported states before any render hypothesis

Unsupported execution and unsupported VDP mode are evaluated before display,
CRAM, plane, sprite, DMA or interrupt hypotheses. The unsupported-state stop
reason is split on bit 31 of the fault address: a clear bit is an execution
stop and a set bit is a VDP-mode stop. The final peek record is mandatory; a run
without it is unshaped, because the stop reason and fault address are otherwise
absent.

### BF-4 — Declared field bound

The declared bound is 300 completed fields. A run that delivered fewer fields,
carried no observation record or carried a machine-NULL observation is
`insufficient-observation`, never a render stage. `no-field-delivered` is
reserved for an observation record that reports no completed field, and the
observation guard precedes every render hypothesis.

### BF-5 — A black frame is a fail, evidence-limited stages are unknown

A visibly black frame is `fail` per [BC-3](boot-check-rule.md); the render
stages that record a black or uniform newest field are failures. The
`sprites-absent` and `interrupt-state-observed` stages are evidence-limited and
are recorded `unknown`, never `pass`. `no-black-frame-hypothesis` is `unknown`
as well: it excludes a classified black-frame cause and does not assert a pass.

### BF-6 — Record the remaining hypothesis

Where the observation does not demonstrate a shared defect, the verdict records
the first failing stage and the observed evidence and leaves the remaining
hypothesis recorded, mirroring [RT-3](rejection-taxonomy.md). No fix is claimed
without an authored fixture that fails before it and passes after it.

### BF-7 — No title, digest or header conditional

No stage predicate, verdict or downstream disposition branches on a commercial
title, a cartridge digest, a serial or a header-derived identity, matching
[NP-1 and NP-2](no-title-patch.md). Content identity may appear in private
evidence for reproducibility, never as an input to a classification here.

### BF-8 — Advisory host tooling

The classifier is advisory host tooling. It consumes only the observation JSON
and never re-runs the emulator, reads cartridge bytes, imports the core or
selects a profile. Its verdict is a first-failing-stage hypothesis that later
phases cite; it is not itself a boot-check record.
