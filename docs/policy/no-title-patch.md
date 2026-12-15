# No title patch

Genewhip fixes documented hardware behaviour, not individual games. This
document forbids any compatibility shortcut that keys on the identity of a
particular cartridge.

### NP-1 — No per-title patches

There is no per-title code path, lookup table, configuration toggle or build
variant. A fix names the general hardware behaviour it corrects and applies to
every piece of content that exercises that behaviour.

### NP-2 — No digest or title-string conditionals in the core

The core never branches on a cartridge digest, a header title string, a serial
or any other content identity. Host tooling may read documented header fields
to choose a default caller profile, as NP-3 permits, but that default never
changes core behaviour and is always an ordinary explicit profile the caller
supplies. Content identity may be recorded in evidence for reproducibility, but
it never selects core behaviour.

### NP-3 — No header-based profile or mapper selection in the core

The core does not choose a region, save profile, mapper profile or timing
profile from cartridge header bytes. Profile selection is an explicit caller
decision. A host adapter may translate a documented header declaration into a
default caller profile: the Libretro adapter maps the one documented extra-memory
field to the one SRAM profile and the `SEGA SSF` system name to the one Sega
mapper profile. The resulting values are passed as ordinary `gw_config` fields
that the core validates like any other caller input; the header is never
consulted inside the core. An advisory host-side header label is permitted only
as a label and must never contradict the core's authoritative typed load result.

### NP-4 — Every fix lands with a fixture

Every behaviour fix names a general hardware behaviour and lands with an
authored fixture or a sanitized reproduction, plus an independent expected value
from an admissible oracle class and a negative control that fails before the fix
and passes after it. A fix without an independent expected value and a negative
control is not admitted.

### NP-5 — Bounded region support gate

The core consults exactly one documented header field, the region declaration at
`0x1f0`–`0x1f2`, and only through a reject-only bounded support gate that rejects
content declaring neither Japan nor the Americas. The gate returns only a typed
rejection; it never returns a region, save, mapper or timing profile, never
selects one and never chooses between two behaviours. This supersedes the final
sentence of NP-3 ("the header is never consulted inside the core") and does not
relax NP-2: no digest, title string, serial or other content identity is read. A
blank or all-zero field is unspecified and accepted.
