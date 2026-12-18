# Genewhip evidence policy

This directory holds the milestone's public evidence policy. The documents are
committed before any diagnosis or fix so every later phase cites a stable rule
instead of inventing a per-phase standard. They are public artifacts: they
contain repository-relative references and digests only, never private
observation, commercial cartridge content, saves, screenshots or captured title
pixels.

## Documents

| Document | Clause prefix | Purpose |
|---|---|---|
| [Boot-check pass rule](boot-check-rule.md) | `BC` | What counts as a pass, and what never does |
| [Rejection taxonomy](rejection-taxonomy.md) | `RT` | How every typed load rejection is classified and dispositioned |
| [Oracle classes](oracle-classes.md) | `OC` | Which expected values are admissible and independent |
| [No title patch](no-title-patch.md) | `NP` | No per-title patch, digest conditional or header selection |
| [Evidence separation](evidence-separation.md) | `ES` | Private versus public evidence and privacy rules |
| [Invalidation matrix](invalidation-matrix.md) | `IM` | What a source or identity change invalidates |
| [Black-frame checklist](black-frame-checklist.md) | `BF` | Ordered first-failing-stage protocol for a black frame |
| [Sprite-visibility checklist](sprite-visibility-checklist.md) | `SV` | Ordered first-failing-stage protocol for a sprite-visibility failure |
| [Progression checklist](progression-checklist.md) | `PG` | Ordered first-failing-stage protocol for a progression failure |
| [Region and timing checklist](region-timing-checklist.md) | `RG` | Europe admit-with-notice, typed region rejection, no PAL profile, advisory region labels |
| [Evidence authority](evidence-authority.md) | `EA` | Constant, authority class, fixture digest and paired control for every VDP evidence row |

## Clause-ID scheme

Every normative clause is a level-three heading of the form `### {PREFIX}-{n}`,
for example `BC-1` or `IM-4`. A prefix is two uppercase letters naming the
document (`BC`, `OC`, `NP`, `ES`, `IM`, `RT`, `BF`, `SV`, `PG`, `RG`, `EA`) and the number is a positive integer.
Clause IDs are permanent and unique across the directory: a clause may be
superseded by a new ID but its ID is never reused for different text. Later
phases cite the ID, not a line number or a section title.

The automated contract `tests/evidence/policy_docs_contract.py` enforces file
presence, unique clause IDs, prefix coverage, resolving relative links and the
privacy rules in this directory.

## Scope and cross-links

The policy applies to every observation, boot-check record, evidence artifact
and release statement produced for the v0.5 milestone and later. It is derived
from the accepted requirements and roadmap. The public evidence vocabulary is
recorded in:

- [Compatibility evidence vocabulary](../compatibility.md)

Where a later phase and this policy disagree, this policy governs until it is
amended through a new unique clause ID.
