# Boot-check pass rule

A boot-check record answers one question: did the content demonstrate progress
that the milestone can cite as a pass? This document fixes the answer. It is the
only definition of a pass for later phases; a later phase may cite a clause but
may not lower the bar.

### BC-1 — Pass definition

A boot-check outcome is `pass` only when all four conditions hold together:

1. the cartridge load reported OK through the typed load result;
2. the guest executed without an unsupported stop (no unsupported CPU or VDP
   state fault);
3. the observation at the named checkpoint shows a visibly non-background field
   (a field with composed content, not a uniform backdrop); and
4. the run demonstrates a named progression transition under a declared input
   program within a declared bound.

The named checkpoint, input program, bound and expected transition are part of
the record. A missing one of the four conditions makes the outcome something
other than `pass`.

### BC-2 — Never a pass

Boot, logo display, title screen, 120 frames of execution and non-crash are
never a pass on their own and are not a pass in combination. Each may be
recorded as an observation or as an intermediate reached stage, but none
satisfies BC-1. A record that cites only one of these as its evidence is `fail`
or `unknown`, never `pass`.

### BC-3 — A black frame is a fail

A visibly black frame is `fail`, not `skipped` and not `unknown`. The run
executed and the observation is available, so the outcome is known to be wrong.
Reserving `skipped` and `unknown` for genuinely unmeasured cases keeps the
black-frame class countable.

### BC-4 — Six outcomes

Every record carries exactly one of the six outcomes: `pass`, `fail`,
`unsupported`, `skipped`, `unknown` and `infrastructure-error`. The spelling is
exact, including the hyphen in `infrastructure-error`. No seventh outcome and
no synonym is admitted.

### BC-5 — Five reached stages

Every record declares the highest stage it reached, exactly one of: `load`,
`boot`, `interaction`, `sustained` and `completion`. The stage is what was
reached, independent of the outcome. A `fail` can have reached `interaction`;
an `unsupported` may stop at `boot`.

### BC-6 — Authored control is scoped

An authored control fixture's `pass` is scoped to its declared visible
transition and its declared bound. It is evidence about the emulator's
documented hardware behaviour, not a commercial compatibility claim, and it is
never entered into the commercial-title denominator.

### BC-7 — Named first-visible-gameplay checkpoint

The authored control `genewhip-triage-control-v1` declares in
`fixtures/triage-controls/checkpoint.json` a named visible transition (CRAM
entry 1, red to blue), an input program (`none`) and a field bound (32 fields).
A `pass` for that control is scoped to that transition, observed within that
bound, at reached stage `interaction`. The transition is detected by a
field-hash change after field 0 and at or before the bound, together with the
final CRAM entry 1 value; it is never detected by a host clock or a partial
field.

Boot, logo display, title screen, 120 frames of execution and non-crash remain
not a pass under BC-2, and they are rejected by the executable policy checker
`scripts/evidence/boot_policy.py`, not only by this prose.

The control's manifest admission carries `expect` outcome `pass`, reason
`visible-progression` and stage `boot`. That is admission semantics for the
admitted fixture at load and boot. The checkpoint record is the named
first-visible-gameplay record at stage `interaction`. The two are reconciled
deliberately: the same outcome and the same reason, with a different declared
stage. This clause does not change the manifest admission expect.
