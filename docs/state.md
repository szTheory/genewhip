# State format (API 12)

This document is the published, frozen on-disk format for a Genewhip machine
state. Phase 44 writes it; the load path that consumes it is Phase 45. The byte
layout is a **fixed byte layout** derived from the state roster
(`src/state_roster.h`), never an image of a native C structure. Native structure
layout, padding and host byte order are never a file format.

The format is exactly **537041 bytes**: a 64-byte header followed by a
fixed-order, fixed-size body. That number is a compile-time constant, not an
estimate, and it is pinned in `tests/evidence/state_size.txt`. The `state_size`
leg of `state_contract` asserts the pinned value equals the compiled constant,
and `state_format_contract` asserts the number in this document equals the same
pin, so the prose and the constant cannot drift apart silently.

## The 64-byte header

The header is exactly 64 bytes with no padding. Every field is little-endian.
The checksum field sits at offset 32, which splits the two CRC-32 spans.

| Offset | Width | Field | Meaning |
|---|---|---|---|
| 0 | 4 | `magic` | The four ASCII bytes `GWST`, written little-endian as `47 57 53 54`. |
| 4 | 2 | `format_version` | Layout identity; must be exactly 1. |
| 6 | 2 | `header_size` | Tripwire: the header length, always 64. |
| 8 | 4 | `total_size` | Tripwire: the whole serialized length, always `state_size`. |
| 12 | 4 | `behaviour_revision` | Trajectory identity over frames, PCM, stop results and body bytes. |
| 16 | 4 | `api_version` | Recorded and informational; it is not a refusal key. |
| 20 | 4 | `rom_size` | The loaded ROM length in bytes. |
| 24 | 8 | `rom_digest` | FNV-1a64 of the loaded ROM bytes. |
| 32 | 4 | `crc32` | CRC-32 of the header and body; see the checksum rule below. |
| 36 | 4 | `flags` | Reserved flags; zero in format version 1. |
| 40 | 8 | `reserved` | Eight reserved bytes; must be zero. See the tripwire. |
| 48 | 8 | `emulated_tick` | The machine's master tick at save time. |
| 56 | 8 | `emulated_field_sequence` | The front-field sequence at save time, recorded for inspection and cross-checking only; a load resets `video.front_sequence` and a reader does not restore this value. |

`header_size` and `total_size` are kept deliberately. They let a host-side
inspector describe a state without linking the core, and they are tripwires: a
reader validates `total_size` as an equality against the constant before it
reads any field.

## Checksum rule

The `crc32` field is a standard reflected CRC-32 (polynomial `0xEDB88320`),
computed with a bitwise loop or a `static const` table — never a
lazily-initialized mutable table. The writer emits the header with the checksum
field zero, computes the CRC over the two spans `[0, 32)` and `[36,
total_size)`, and then patches the checksum field last. The computation never
mutates the caller's const buffer and never allocates a scratch copy: one CRC
state is chained across both spans.

## Version rule

`format_version` is defined over **layout only** and must be exactly 1. A reader
refuses any version it does not know, including a lower one; the test is
"not the version I know", never "not greater than 1".

`behaviour_revision` is defined over the **trajectory**: the frames, the PCM,
the stop results, and the body bytes excluding the header. It is a refusal key,
so bumping it invalidates every existing state. Because the revision is itself a
header field, the body-only definition is the only one that can fire
independently.

`api_version` is recorded in the header and is informational. It is not a
refusal key; the format identity is `format_version` plus `behaviour_revision`.

## Body rule

The body is fixed-order and fixed-size. Its order is roster order and its size
is roster-derived: the writer emits each serialized row through
`GW_STATE_ROSTER(X)` and the size fold expands the same rows, so a hole or an
overrun is impossible by construction. The body is never a struct image and
never a length-prefixed section; every multi-byte value is explicit
little-endian, written as shifts.

The six struct-array element layouts (events, SAT cache, sprite candidates, FIFO
entries, YM channels and YM operators) are the only hand-written layouts, and
each is one X-macro list that both the writer and the size fold expand. The pixel
buffer is active-only: only `buffers[video.back]` travels, because a load clears
`has_field` and the destination re-renders the inactive buffer.

For configuration, only the six canonical identity fields are written, in roster
order: `config.profile`, `config.reset_policy`, `config.port_device`,
`config.audio_rate_hz`, `config.save_profile` and `config.mapper_profile`. The
four config-derived live duplicates (`save_profile`, `audio.rate_hz`, `io.device`
and `mapper_profile`) are validated through those six and are never written,
because two serialized copies could disagree.

One derived field is excluded: `video.next_line_tick` is not stored. It is a pure
function of `video.next_line`, and the format rule is that no two serialized
fields may disagree. A reader recomputes `next_line_tick` as
`next_line * GW_LINE_TICKS` after the reset pass, with a range gate so the
multiply cannot overflow.

## Size rule

`state_size` is a compile-time constant, independent of the loaded ROM, the
configuration, the frame count and the build flags. It is asserted against the
sum of the named field byte counts, never `sizeof(struct gw_machine)`, and it is
bounded by a 1 MiB growth tripwire. The published value is the pinned number in
`tests/evidence/state_size.txt` — **537041 bytes** — which `state_contract`
asserts equals the compiled constant.

## Reserved tripwire

`reserved` must be zero. A version-1 reader refuses a nonzero reserved block;
using those eight bytes for anything requires a new `format_version`.

## Reader rules

A reader refuses any unknown `format_version`, including a lower one. There is no
skip-unknown-trailing-bytes rule and no "size greater than `state_size`"
acceptance in the core; the libretro adapter does any tail-slicing at its own
boundary. `total_size` is validated as an equality against the constant before
any field is read. The CRC-32 gate precedes the `behaviour_revision` gate: a
corrupted revision byte would otherwise be misdiagnosed as a version mismatch,
while a genuine cross-behaviour state has a valid checksum.
`emulated_field_sequence` is informational: `video.front_sequence` is excluded
from the body and reset on load, so a reader does not restore the header value
into it. The header copy exists so a host inspector can describe a save and
cross-check it against a replay or a digest; it is never authoritative state.
These reader gates
are Phase 45; Phase 44 writes the bytes and reads none.

## Integrity, portability and limits

CRC-32 and FNV-1a64 are integrity and identity checks, not tamper resistance,
and a state file is not a trust boundary. Do not treat a matching checksum as
proof that a file is trustworthy.

Little-endian on-disk order is implemented by convention and proven only by the
four-byte golden-pixel test on a little-endian host, so cross-endian loading
remains unproven. A big-endian host has not been exercised.

The observation record's `observation.partial` flag is excluded from the body. A
load that restores the machine mid-field therefore reports incomplete per-field
counters on the first published field after the restore, rather than a stale
"complete" claim.

Battery-backed SRAM travels in the body. Loading an older state performs the
documented rollback: it rolls a newer in-game save back as intended behaviour.
That rollback path is tested in Phases 45, 46 and 47, not here.

## API 12 surface

`gw_get_state_size` reports the fixed byte capacity. `gw_get_state_data` copies
exactly that many bytes into a caller buffer and fills a 64-byte
`gw_state_result` with the format identity and the header's tick, field sequence
and ROM digest. Both calls are const over the machine, bounded and
allocation-free. `gw_set_state_data`, the load path, is Phase 45.
