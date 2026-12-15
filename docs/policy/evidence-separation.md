# Evidence separation

Evidence has two visibility classes. Private evidence may guide work; public
evidence is what a claim stands on. This document fixes the boundary.

### ES-1 — Explicit visibility

Every record declares an explicit `visibility` of `public` or `private`. The
class is not implied by file location. The validator's public-only mode rejects
any private record, so a private record cannot be published by accident.

### ES-2 — Private observations stay out of the denominator

Private observations never enter the public denominator. A count, rate or
compatibility claim published as public is computed only from public records.
Promoting a private observation requires a public independent expected value or
a sanitized reproduction as described in the oracle-classes policy.

### ES-3 — No private content artifacts

No commercial cartridge bytes, no save data, no screenshots and no captured
title pixels are committed to the public repository or release assets. This
applies to the policy directory in particular.

### ES-4 — No personal or secret data

Public artifacts contain no personal names, no email addresses, no absolute
home paths and no secrets or credentials. A local provenance reference uses a
project name and a repository-relative path, never a machine-specific location.

### ES-5 — Repository-relative, digest-bound identities

Every persisted identity is repository-relative and bound by content digest. A
path that starts at the filesystem root, contains a parent traversal, uses a
drive letter or uses backslashes is rejected. Digest binding means a record
names the exact fixture, source, build, input and host identities it was
produced from, so a later reader can tell whether the record still applies.
