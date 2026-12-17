# Evidence authority

Every VDP evidence value is admissible only when a reader can trace it from a
named constant, through its authority class, to the exact fixture bytes and a
control that fails before and passes after. This document fixes that chain as a
review policy. It is executable: `tests/evidence/evidence_authority.py`
implements the enforceable half, and Phase 30's `vdp_sources.json` ledger is
validated with the same module.

### EA-1 — Constant

Every new VDP evidence row names the exact constant it asserts. A measurement
that does not identify its constant cannot be reviewed against a hardware
behaviour, so the constant is the anchor for the rest of the chain. A row
without a named constant is incomplete.

### EA-2 — Authority class

The value of a constant comes from exactly one class in the closed set
`primary`, `measured-secondary`, `emulator-derived` or `unknown`. The authority class states how the value was
obtained and how much independence it carries. A
`modeled` or `declared-approximate` row may only be promoted from a `primary`
or `measured-secondary` class; an `emulator-derived` or `unknown` class cannot
back such a row. A private observation or an unexplained literal is not
admissible.

### EA-3 — Fixture and digest

For `modeled` and `declared-approximate` rows, `fixture` names a
repository-relative path and `fixture_digest` records the fixture's full
lowercase 64-hex SHA-256 digest, binding the value to bytes rather than to a
description. The path must be relative: an absolute path, a parent-traversal
component, a drive letter or a backslash is rejected. The `citation` field names
the source the value was read from. A `declared-unknown` or `not-implemented`
row is exempt from binding but must still carry both the `fixture` and
`fixture_digest` keys.

### EA-4 — Paired control

For `modeled` and `declared-approximate` rows, `control.failing_before` must
record a control that fails before the change and `control.passing_after` must
record a control that passes after it. Both
halves together are the proof that the control exercises the asserted behaviour;
a row missing either half is incomplete. A `declared-unknown` or
`not-implemented` row is exempt from citation, fixture, digest and control, but
the keys must still be present and may be empty.

### EA-5 — Closure

An unlisted authority class, a missing fixture or a missing control is rejected
against the closed set, never defaulted. Every row must carry the same key set
in every status, so an absent key is a named refusal rather than a silent empty
value. A ledger document is an object carrying a non-empty `rows` list: a
non-object document or an empty ledger is rejected as `authority-ledger-empty`.
Duplicate constants are rejected naming the first repeat
(`authority-duplicate-constant`), never merged; rows are checked in document
order, so the first malformed row or repeated constant is the one reported.
Nothing in this chain falls back to a guessed class or a fabricated control.

### EA-6 — Adjacent rules

This policy cites the existing rules rather than restating them: `OC` defines
which expected values are admissible and independent, `NP-1` forbids a per-title
patch or digest conditional, and `PG-8` and `RG-6` establish the paired
failing-before and passing-after control pattern that EA-4 reuses. Evidence
visibility and privacy remain governed by `ES-5`.
