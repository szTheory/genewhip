# State format (API 13)

This document is the published, frozen on-disk format for a Genewhip machine
state. Phase 44 writes the bytes and Phase 45 reads them. The byte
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
trusts any body offset.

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
refusal key; the format identity is `format_version` plus
`behaviour_revision`. The load result does not repeat it: the header is the only
place the API version is recorded, and a load accepts a state whose API version
differs because the format identity, not the API version, decides compatibility.

## Bump procedure

`behaviour_revision` is bumped whenever the **trajectory** changes: the frames,
the PCM, the stop results, or the body bytes excluding the header. A change to
any of those must move `GW_STATE_BEHAVIOUR_REVISION` in `src/state.h`, both
digests in `tests/evidence/state_golden.txt` (`state_sha256` and
`trajectory_sha256`) and this document together, in one commit, because bumping
the revision invalidates every existing state.

The golden pin `tests/evidence/state_golden.txt` records the raster-toy save at
its computed mid-field tick: the fixture digest, the tick, the field count, the
format identity and two SHA-256 digests. `state_sha256` covers the emitted state
bytes. `trajectory_sha256` covers the canonical per-field continuation
transcript (start and end tick, dimensions, pitch, pixel FNV-1a64, produced
frames, first index and PCM FNV-1a64). The two are separate on purpose: a
rendering or PCM change that leaves the saved state bytes identical still moves
the trajectory digest, so an un-bumped behaviour change fails the golden
contract rather than being silently accepted.

To re-pin deliberately after a bumped behaviour change:

    python3 -I tests/evidence/state_golden_contract.py --update

To verify the committed pin:

    python3 -I tests/evidence/state_golden_contract.py --check

Trajectory revisions may be profile-specific when a profile's execution model
changes without altering the pinned NTSC-U trajectory. Revision 1 is retained
for NTSC-U/J; PAL-E uses revision 2. A future trajectory change to either
profile must update that profile's revision and its applicable golden evidence.

`behaviour_revision` is a per-profile number, not one global version: revision 2
names the PAL-E trajectory, not a newer NTSC one. Compare revisions only between
states of the same profile.

`tests/evidence/state_size.txt` moves only if the body size changes, and a
body-size change additionally requires a new `format_version` and is a separate,
larger change. `tests/evidence/vdp_free_a_manifest.json` does not move: it is
vector data, not a state pin.

## Upgrading from v0.9.1

Back up save states before updating. Whether a host that saves automatically can
overwrite a state that this release refuses to load is unverified.

v0.9.1 ran every title as NTSC-U, so a state it wrote restores only into a
machine whose resolved profile is U, with the same ROM and configuration. Under
AUTO, a title whose header selects J refuses such a state with `config-identity`,
and a title whose header selects E refuses it with `behaviour-revision`. To
restore it, request U: `GW_PROFILE_VA3_NTSC_U`, or `U` in the libretro option
`genewhip_region`. A title whose header selects U, or is blank, restores it under
AUTO.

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

API 13 resolves AUTO and explicit U/J/E selection at successful cartridge
admission. `config.profile` stores the resolved profile and is the sole profile
compatibility key; the original request and selection reason are excluded host
provenance. NTSC-U/J use trajectory revision 1. PAL-E uses revision 2 because
its raster changes continuation. The existing canonical config gate refuses
same-revision cross-profile states before application, including SRAM; differing
profile revisions refuse at the earlier trajectory gate. AUTO U and explicit U
remain compatible.
The state API word stays informational and is not a compatibility key. Legacy
API 12 bytes remain accepted only for matching NTSC-U identity and execution
configuration; J and E do not inherit that exception.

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

A load is two passes: `state_validate` runs every gate in the order below and
writes only its own out-params, then `state_apply` is the first machine write and
cannot fail, because every value was range-checked first. The order is:

1. NULL machine, bytes or result is `GW_ERROR_ARGUMENT`; a result whose
   `struct_size` or `version` is wrong is `GW_ERROR_VERSION`, before any content
   gate and leaving the result unchanged.
2. `GW_ERROR_NOT_LOADED` if no ROM has been loaded.
3. A buffer shorter than 64 bytes is refused before any header field is read.
4. `magic` must be `GWST`.
5. `header_size` must be 64.
6. `format_version` must be exactly 1 — before `total_size` is trusted, so a
   future-format state of a different length reports version, not corruption.
7. `total_size` must equal the serialized size as an **equality**, which is what
   makes every later offset provably in bounds.
8. The CRC-32 over `[0, 32)` and `[36, size)` must match; the caller's buffer is
   never patched.
9. `behaviour_revision` must equal the revision selected by the loaded profile
   (revision 1 for NTSC-U/J, revision 2 for PAL-E).
10. `rom_size` and `rom_digest` must equal the loaded ROM's, in both directions.
11. The six canonical config fields are compared and must equal the instance;
    they are never restored.
12. `flags` must be zero and `reserved` must be zero.
13. Every bounded value is range-checked: the tick bound and the `next_line`
    bound first (so the cross-field equality is reachable and the `next_line_tick`
    multiply cannot overflow), then the cross-field equality
    `audio.finalised_frames == gw_audio_frames_at_clock(tick, rate, resolved master clock)`,
    then `video.back`, `back_width` (0 before the first rendered field, otherwise
    256 or 320), the FIFO count, the event count,
    the sprite-evaluation count, `cpu.stop_reason` in its five known values,
    `dma.mode`, the audio queue head and count, every `mapper_bank` page bound, and
    finally the boolean-flag domains.
14. Only then does the apply run; it cannot fail.
15. A refusal returns `GW_ERROR_STATE` with the typed `GW_STATE_REASON_*` value in
    the result, and the machine is byte-identical — no observation, diagnostic or
    other field changed.

The CRC-32 gate precedes the `behaviour_revision` gate: a corrupted revision byte
would otherwise be misdiagnosed as a version mismatch, while a genuine
cross-behaviour state has a valid checksum. `format_version` stays before the
CRC, so a future-format state of a different length reports version, not
corruption. The residual is a corrupted `format_version` byte reported as a
version refusal, which is safe because the load is refused either way.

There is no skip-unknown-trailing-bytes rule and no "size greater than
`state_size`" acceptance in the core; the libretro adapter does any tail-slicing
at its own boundary. `emulated_field_sequence` is informational:
`video.front_sequence` is excluded from the body and reset on load, so a reader
does not restore the header value into it. The header copy exists so a host
inspector can describe a save and cross-check it against a replay or a digest; it
is never authoritative state.

## Mid-field save points

A save taken mid-field is supported. Only `buffers[video.back]` is serialized,
so on load the destination re-renders the inactive buffer. `has_field`,
`front_width` and `front_sequence` are reset coherently with the observation
snapshot, and `next_line_tick` is derived as `next_line * GW_LINE_TICKS` after the
reset pass. The first published field after a restore may therefore report
incomplete per-field counters, because `observation.partial` is excluded from the
body: the machine reports what it can prove, not a stale "complete" claim.

## Post-load video and audio semantics

On a successful load the observation snapshot resets, so `gw_get_video_field`
reports `GW_ERROR_EMPTY` until the destination publishes its first field.
Diagnostics counters and records clear. The audio-trace content clears while its
host-configured capacity is preserved, because capacity is host configuration,
not state. The audio queue, its head and count, and `audio.first_index` are
restored. The result reports the restored tick, the save-time field sequence and
the restored audio first index, so a host can re-baseline without parsing the
format. The battery SRAM is adopted from the state with the documented rollback.

## Integrity, portability and limits

CRC-32 and FNV-1a64 are integrity and identity checks, not tamper resistance,
and a state file is not a trust boundary. Do not treat a matching checksum as
proof that a file is trustworthy.

Little-endian on-disk order is implemented by convention and proven only by the
four-byte golden-pixel test on a little-endian host, so cross-endian loading
remains unproven. A big-endian host has not been exercised.

Battery-backed SRAM travels in the body. Loading an older state performs the
documented rollback: it rolls a newer in-game save back as intended behaviour.
The load-path rollback is tested in Phase 45; cross-process replay is exercised
by the Phase 46 replay contract, and the libretro adapter's state lane is
exercised by Phase 47. The release archives that ship this document are unsigned
and unnotarized.

## API 13 surface

`gw_get_state_size` reports the fixed byte capacity. `gw_get_state_data` copies
exactly that many bytes into a caller buffer and fills a 64-byte
`gw_state_result` with the format identity and the header's tick, field sequence
and ROM digest. `gw_set_state_data` validates then loads a state and fills a
72-byte `gw_state_load_result` carrying the restored tick, the save-time field
sequence, the ROM digest and the restored `audio_first_index`, with the typed
reason and `GW_ERROR_STATE` on a content refusal.

The constness is exact. `gw_get_state_size` and `gw_get_state_data` are const
over the machine, bounded and allocation-free. `gw_set_state_data` is const over
the caller's bytes and allocation-free, and writes the machine only after every
gate and the checksum pass, so a refusal leaves it byte-identical; it is not
const over the machine, because it writes the machine on success.

## Legacy timing compatibility policy (v0.10)

A v0.9.1 legacy state may be restored only into a machine proven equivalent to
its NTSC-U timing and only after the existing ROM, format, behaviour revision
and configuration identity checks pass. A state made by running an E-declaring
cartridge on the old NTSC-U core is still an NTSC-U state; the declaration alone
does not make it a PAL state. Same-ROM identity does not authorize restore into
Japan, PAL, or any profile whose equivalence has not been established. Explicit
overrides do not bypass this rule. Refusal happens before execution state or
battery SRAM changes.

This policy is distinct from the current API 13 wrong-ROM and incompatible-
configuration controls, which prove typed identity gates and atomicity across
the resolved profiles and audio rates. `evidence/region_legacy.json` records an
archive-generated U save and continuation digests; the bytes themselves are
temporary. The exact v0.9.1 input was recreated from source revision
`079aabf344f2ee8124144ca47478fea3ab577e04`: 537,041 bytes, revision 1,
save tick 1,662,136, SHA-256
`db7e8a09df9646c1ced806946ae497efe45201f01c430d5ca65e856dcab1c5d7`. The
current loader accepts those bytes under matching AUTO and explicit U, rejects
wrong ROM and J/E identities, and reproduces the pinned six-field continuation
with transcript SHA-256
`9c0303022cee8056f4367386f9d9f5c220662cce1a848ba49a4d85bc9d9eb88b`. The
documented first-swap back-buffer and CRC exception remains unchanged; later
continuation fields match.

### Phase 52 pre-run PAL-E compatibility evidence

The Phase 51 pre-run control used the authored E twin and the Phase 51 source
revision `b1e16809fd3092333be0b64a7288d60d3ffbaa70`. Immediately after ROM load,
the deterministic reset leaves the machine at tick 112 with PAL-E behaviour
revision 2, audio first index 0, and an empty PCM queue. The public state API
can save these bytes and the old loader accepts them. At nonzero rates the old
PAL-E timing query reports `ready=0`; a separate disposable instance refuses
execution as unsupported without changing its serialized state. Rate zero is
ready and produces zero queued frames.

For rates 0, 8,000, 22,050, 44,100, 48,000 and 192,000 Hz, Phase 51 pre-run
bytes are byte-identical to current pre-run bytes. A current fresh E machine and
a current machine restored from each old state produce matching field timing,
defined pixels, PCM bytes and indices, and canonical state after the second
swap. A 48,000 Hz old state is refused on a 44,100 Hz machine with
`GW_STATE_REASON_CONFIG_IDENTITY` before any destination bytes change. This
supports compatibility only for the tested authored E pre-run state and these
rates; it does not establish that arbitrary audio-enabled PAL states from the
earlier implementation have equivalent trajectories.

### Phase 52 fresh-process replay and SRAM evidence

`state_replay_process_contract` extends the independent-process check to the
authored `independent-game-v2` image (SHA-256
`7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb`). Each
child selects PAL-E or NTSC-U explicitly at 48 kHz; the E selection overrides
the image's JUE header. Both profiles are tested at the eighth completed field
stop and at eight selected field periods plus 12,345 ticks, inside active line
3. The process driver checks each child invocation, its exit status and the
exact state file before comparing continuation results.

The source seeds a nonzero 8 KiB SRAM pattern through `gw_set_save_data`. The
fresh destination seeds a different pattern, restores the source state and
checks every byte through `gw_get_save_data`, including after each continued
field. The checkpoint retains an audible PCM queue and a positive first index.
The restored queue and index, exact PCM bytes, field metadata, defined pixels,
and canonical state are compared. A future Right+B event and a later release
remain queued at save; the restored and uninterrupted guest positions and PSG
action latch match, while a no-event control differs at both guest-visible
words. The field and mid-field pairs each continue for eight stops, with the
first-swap state difference restricted to the roster-derived active pixel
buffer and CRC; state bytes match exactly after the next swap. These results
cover this pinned authored image and the stated configuration only. Host-seeded
SRAM evidence demonstrates state rollback; it does not imply guest SRAM writes.
