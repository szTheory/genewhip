# Oracle classes

An oracle is the independent source of an expected value. A test that compares a
candidate against its own output proves nothing. This document fixes which
oracles are admissible and how independent they must be.

### OC-1 — Authored documented hardware behaviour

The preferred oracle for an authored fixture is documented hardware behaviour
written into the fixture source: the expected value is derived from the
documented register, memory or timing rule, not from the emulator's current
output. The fixture source records the rule and the expected value.

### OC-2 — Guest-source-derived arithmetic

When an authored guest program computes a value from defined input, the expected
value may be derived arithmetically from the guest source and its declared
input. The derivation is recorded with the fixture so a reader can reproduce it
without running the emulator.

### OC-3 — Documented chip formulas

A documented chip formula (for example a rate, conversion or timing expression
from a published hardware reference) is an admissible oracle when the reference
and the formula are named in the repository. The formula is evaluated
independently of the emulator implementation.

### OC-4 — Private observation is design input only

A private observation (a human watching a run, a private capture or a private
run record) may inform design, but it is never an oracle for a public record and
never enters the public denominator. Its conclusions may only be promoted after
a public, independent expected value or a sanitized reproduction exists.

### OC-5 — Reference emulators are external only

A reference emulator may be consulted as an external comparison, but it is
never linked, vendored, bundled or cited as Genewhip evidence. A Genewhip record
names only admissible oracles from BC-1 and OC-1 through OC-3. Agreement with a
reference emulator is not a Genewhip evidence claim.

A negative control is required alongside any oracle: a case that must produce
the wrong or opposite result, proving the check can fail.
