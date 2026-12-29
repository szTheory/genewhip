# Diagnostic core contract and limits

<a id="v04-package"></a>

## v0.12.0 package scope

Package version 0.12.0 is a distinct release label, not an API version: this source
header reports API 13, and input logs keep the independent `genewhip-input-log 1`
format. The 0.12.0 SDL-free SDK archive is built from exact clean source and contains
the installed C API, static core, CMake package files, diagnostic runner/validator,
consumer example, notices and metadata; it contains no admitted game corpus. The
0.12.0 playable desktop archive contains the SDL3 and headless runners plus the
admitted `genewhip-battery-save-v1`, `genewhip-sega-mapper-v1`, triage-control and
state-stress fixtures with their notices. Both archives are native macOS arm64,
unsigned and unnotarized. Physical Steam Deck routes, Sega CD/32X, state snapshots
for commercial titles, whole-game and commercial compatibility, and unmeasured
platforms remain unproven.

<a id="v02-embed"></a>

## Embed the exact v0.12.0 SDK

The SDK contains an external C17 consumer and C++11 header/link check. Extract the archive only after trusted provenance and the archive subject digest have been checked; a locally built archive instead uses the trusted checkout's receipt verifier. Prerequisites are a trusted checkout of the same release, the exact SDK archive/receipt/sidecar, CMake 3.27 or newer, Ninja, and C17/C++11 compilers. This consumer needs no network or developer cache:

```sh
python3 -I "$CHECKOUT/tests/package/docs_commands.py" --verify-local \
  --local-artifacts "$ARTIFACT_DIR" --archive "$SDK_ARCHIVE" --role sdk --version 0.12.0
cd "$ARTIFACT_DIR"
shasum -a 256 -c "$ARTIFACT_DIR/$SDK_ARCHIVE.sha256"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARTIFACT_DIR/$SDK_ARCHIVE" -C "$EXTRACT_DIR"
SDK_DIR="$EXTRACT_DIR/${SDK_ARCHIVE%.tar.gz}"
cmake -S "$SDK_DIR/share/genewhip/consumer" -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_PREFIX_PATH="$SDK_DIR" \
  -DGW_ROM="$SDK_DIR/share/genewhip/diagnostic.bin"
cmake --build "$BUILD_DIR"
ctest --test-dir "$BUILD_DIR" --output-on-failure --no-tests=error
```

The example checks the installed C API, compiles and links the public header from C++, and runs the diagnostic consumer. The package version is not an API version: package 0.12.0 carries API 13, while the already-published v0.2.0 SDK artifact remains API 4. Input logs independently use `genewhip-input-log 1`.

The C17 API 13 core executes original diagnostic and independent-game guests through
an instance-owned 68000 subset, ROM/RAM bus, bounded VDP path, two controller ports,
connected Z80 sound path, PSG, discrete YM2612 FM/timers/status/DAC, and deterministic
PCM. See [video](video.md), [input](input.md), and [audio](audio.md) for component
contracts. A corrected independent MIT game v2 passes six source-derived Genewhip
public-client cases (840 requested fields) plus a separate 720-field scenario. This
is bounded evidence for that guest and profile; broad game compatibility remains
unproven.

The core models Model 1 VA3, pre-TMSS, under one of three region profiles: U, J
or E. A caller requests one explicitly or asks for AUTO, which resolves it from
the cartridge header (see the integrator contract below). U and J use a nominal
53,693,175 Hz master clock. E runs as PAL at a nominal 53,203,424 Hz.
`GW_MASTER_HZ` is the U/J value; read a loaded title's clock from
`gw_get_timing`. These clocks and the CPU divider 7 are emulator conventions.
Zeroed cold RAM and registers are deterministic Genewhip policies, not power-on
hardware claims. No firmware, TMSS bypass, environment configuration or runtime
dependency is used.

## Integrator contract (API 13)

`GW_API_VERSION` is 13 and is independent of the package version, 0.12.0. The
published v0.9.1 archives used API 12 and the published v0.2.0 SDK artifact was
built at API 4; both remain historical. Input logs use the separate format string
`genewhip-input-log 1`.
Configuration/event/result structures must be
zero-initialized with `struct_size = sizeof(value)` and the current version; exact
size/version mismatches return `GW_ERROR_VERSION`. Unknown flags/invalid pointers,
overlapping caller buffers, invalid lengths and malformed events return
`GW_ERROR_ARGUMENT`; unsupported profile/reset/device choices return
`GW_ERROR_PROFILE` or `GW_ERROR_UNSUPPORTED`; malformed ROM reset vectors return
`GW_ERROR_ROM`; missing loaded content returns `GW_ERROR_NOT_LOADED`; time and
capacity bounds return `GW_ERROR_TIME` and `GW_ERROR_CAPACITY`; an absent video field
returns `GW_ERROR_EMPTY`. Check the returned `gw_status` and, for a successful run,
also inspect the `gw_run_result.stop_reason`: unsupported guest execution is a
reported stop, not a C API failure.

The caller owns the `gw_machine` after successful `gw_create` and must call
`gw_destroy` exactly once. `gw_load_rom` copies 514 bytes through 4 MiB of even-sized
ROM input and the caller may release its buffer after return. Failed replacement
leaves the existing machine unchanged. One host thread may use an instance at a
time; callers serialize access. Independent instances may run concurrently. The
core reads no host clock, environment, filesystem, network, or device service.
Create/load allocate; ordinary run/query/event/audio calls are bounded and
allocation-free.

All outputs are copied except the read-only pixel pointer from
`gw_get_video_field`. That pointer is core-owned and remains valid until the next
run, load, cold init, console reset, or destroy on that instance. Audio output is
copied interleaved native-endian `int16_t` stereo frames; master ticks use the
resolved profile's nominal clock (53,693,175 Hz for U/J and 53,203,424 Hz for E).
`gw_audio_read` reports produced frames, first sample
index, lost oldest frames, and clipping through `gw_audio_read_result`. Buffers
must be suitably aligned, valid for the stated size, and non-overlapping with one
another or machine storage. Native structure layout is not a file format; no
cross-compiler binary ABI, snapshot, or replay compatibility is promised. Because
this is pre-1.0, rebuild consumers whenever the API version or header changes.

### Field descriptor contract (API 8)

`gw_video_field` remains a per-field descriptor at 224 lines; there is no 448-line
descriptor. Field parity is `flags` bit 0, `GW_VIDEO_FIELD_FLAG_ODD` (1 = odd field,
0 = even or first field), and every other `flags` bit stays zero. `docs/video.md` owns
the interlace decision and its Phase 32 scope boundary.

## CPU and video contracts

The executed 68000 subset, addressing modes and unsupported behaviour are specified
in [cpu.md](cpu.md). Video, VDP timing and the field contract are specified in
[video.md](video.md). Unsupported encodings, odd word/long accesses and unmapped
addresses stop with an unsupported-instruction or unsupported-address reason;
address-error and bus-error frames are not modeled.

Phase 4's corrected independent v2 successor completed all six frozen schedules
through the public headless client without an unsupported stop. This is a bounded
guest result, not a general game-compatibility claim; the separate v1 command-code
7 stop remains unsupported. Public VDP bus contracts also exercise a legal control
port mirror word write and split long write, plus explicit byte-lane and odd-word
stops (`gameplay_bus_contract`).

With the default `GW_MAPPER_PROFILE_NONE`, ROM maps at zero up to its copied
length, at most 4 MiB. With the opt-in `GW_MAPPER_PROFILE_SEGA_512K_8BANK`, eight
512 KiB slots cover `0x000000..0x3FFFFF`, slot 0 is fixed to page 0, and byte
writes to `0xA130F3`, `0xA130F5`, `0xA130F7`, `0xA130F9`, `0xA130FB`, `0xA130FD`
and `0xA130FF` select six-bit pages for slots 1..7, masked by `page_count - 1`.
`0xA130F1` remains the Phase 10 SRAM/control register and never selects a page.
Only 1/2/4 MiB power-of-two images are accepted; any other size is rejected
before allocation. The Z80 nine-bit bank path remains physical and is not
translated through the 68000 mapper table. SSF2, 32X, lock-on, other mappers,
region variants and commercial compatibility remain unproven. Work RAM is 64 KiB,
mirrored in the 0xe00000–0xffffff region. CPU addresses are masked to 24 bits.
The core has no open-bus approximation or mapper fallback, with one bounded
exception: the unmodeled serial register window returns the measured reset values
(`TxDATA 0xFF`, `RxDATA 0x00`, `S-CTRL 0x00`) recorded `declared-approximate`,
and every other undecoded address stays fail-closed.
Header strings do not override an explicit profile. AUTO uses the decoded region
declaration after all malformed-input checks; Loader validation initially
requires even size 514–4,194,304, an even reset PC in loaded ROM at/after 0x200,
and an even 32-bit reset A7 whose first six-byte exception-frame span after
predecrement maps contiguously to work RAM on the 24-bit bus. The 68000 address
register remains 32 bits; validation does not rewrite it to a 24-bit value. This
admits valid one-past-RAM reset pointers such as the admitted Tank vector
0xe1000000, whose first frame begins at bus address 0xfffffa, while retaining
rejection of zero, odd, unmapped, and boundary-crossing stack vectors. These are
supported-input policies, not a complete cartridge identification test.

The write-only cartridge-control register at `0x00A130F1` has two profile-gated
behaviors. With the default `GW_SAVE_PROFILE_NONE`, a byte write of zero completes
without changing ROM; reads, other widths and nonzero values remain unsupported.
With `GW_SAVE_PROFILE_SRAM_8K_16BIT`, a byte write of 1 enables the one documented
battery-backed window and a byte write of 0 disables it; other widths and larger
values remain unsupported. The window is the linear 16-bit lane at
`0x00200000..0x00201fff`; while enabled it overlays the ROM mapping with the
instance-owned 8192-byte save buffer, bytes map directly, words use two big-endian
adjacent bytes, and an odd word start fails closed. The address role follows Sega's
1993 register description; Charles MacDonald's *Sega Genesis hardware notes* v0.8
§4.3 reports the observed zero value and ROM overlay for the no-SRAM case. This is
medium-confidence evidence for that byte operation, not proof for every board or
retail save layout. The existing four-CPU-clock bus-transfer cost is a bounded
model inference; physical byte-lane and exact timing behavior remain unverified.

The address-register width and MC68000 24-bit bus distinction follow the
[NXP-hosted M68000 User's Manual](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf),
sections 2.1 and 2.3.2.
The two bytes at the reset PC must exist. A 512-byte header alone is therefore
not executable input. An unsupported configuration profile or save profile
returns `GW_ERROR_PROFILE`; a malformed or ambiguous cartridge region declaration
returns `GW_ERROR_ROM` with `REGION_PROFILE_UNSUPPORTED` at the cartridge stage.
API 13 accepts U, J, E and AUTO requests. AUTO chooses U, then J, then E for mixed
declarations; valid explicit requests override declarations, while malformed
declarations reject before override. Blank declarations fall back to U. A field
outside the declaration matrix still loads if v0.9.1 loaded it: a leading `E` or
`e` selects E, otherwise any `U` selects U, otherwise any `J` selects J.
Lowercase `usa` and `jap` are refused, as is a field that holds only the digit
`0`, `2`, `8` or `A` (either case).
After a successful load, call `gw_get_timing` before running to read the resolved
profile, selection reason, readiness, master rate and raster tuple. Initialize
`gw_timing_info` with its exact `struct_size` and `version`; `ARGUMENT`, `VERSION`
and `NOT_LOADED` failures leave it unchanged. U and J are ready with 262 lines,
896040 ticks per field, 3420 ticks per line and a 53693175 Hz master clock. E
reports 313 lines, 1070460 ticks per field, 3420 ticks per line and 53203424 Hz,
and is ready for the implemented PAL V28 raster at every supported audio rate.
PCM sample positions use the resolved profile's nominal master clock and the
returned `actual_tick`. This is a bounded model contract,
not a claim of whole-console hardware accuracy.
`GW_LOAD_FLAG_REGION_PAL_NOTICE` is set on a successful load when the declaration
resolves to Europe or the selected profile is PAL E, so a Europe declaration
keeps it under explicit U. It is a notice and overrides nothing.
The old name `GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED` is a deprecated alias.
A successful replacement copies bytes
and cold-initializes; a failed replacement retains ROM, RAM, CPU, time, counters
and queued events.

## Time and state

Every actual ROM/RAM byte/word transfer advances four CPU clocks before sampling
or committing data. Long transfers use two high-word-first ordered accesses.
Each word independently masks its address to 24 bits and checks mapping/alignment.
A second-word fault retains the first word's time and any completed write;
the fault reports the second word's address. Public memory peeks remain
nonwrapping, all-or-nothing copies, independent of these CPU transactions.
Instruction extensions use the same bus. Internal delays are explicitly charged
for BRA/TRAP/RTE/RESET. This is an initial deterministic transaction model, **not
cycle-accurate 68000 timing**: prefetch, dummy accesses, physical exception-write
ordering and device stalls remain unqualified. STOP takes two explicit fetches.
There are no waiting devices yet; integrating one requires resumable pending bus
operations before claiming its timing. No device effects are batched to frame end.

Run calls finish at instruction boundaries and report overshoot. Do not re-use a
target less than the returned actual tick. Run-field rule (D-27, 02-01 option-d):
a call with `gw_run_result.flags == 0` also returns, with `GW_STOP_FIELD_COMPLETE`,
at the first instruction boundary at or after the next field end, so a host can
pull each field; `GW_RUN_CONTINUE_PAST_FIELD` runs to the target instead, keeps only
the latest field and increments `gw_video_field.dropped` for each superseded one.
Unknown flag bits return `GW_ERROR_ARGUMENT` before mutation. Machine results
never depend on the flag. Unsupported execution retains partial
effects and fetched PC, then remains stopped until reset/load. The dedicated
instruction address identifies the original faulting opcode even if PC advanced.
Future reset events are ordered by timestamp and insertion order and apply at the
first boundary at/after their timestamp, including the final boundary of a run
and a target equal to current time. A reset advances 112 ticks fetching vectors;
this can make more queued events due, which are also settled before return.
A supported STOP waits for a queued console reset or for an interrupt above the SR
mask (02-18): while stopped, emulated time and the VDP advance in steps of at most one
line (never past the next queued event, a scheduled VINT or HINT or the target), an accepted
interrupt resumes at the instruction after STOP through the normal interrupt entry,
and with no wake source the call returns `GW_STOP_CPU_STOPPED` at the requested target.
A field-stop request still returns `GW_STOP_FIELD_COMPLETE` at a field end while the
CPU is stopped. An unsupported stop needs a direct reset. Only console-reset
events exist, so equal-time insertion order has no distinguishable payload;
tests verify that all duplicates execute and consume their vector-fetch time.

`gw_run_result.overshoot_ticks` reports `max(actual_tick-requested_tick,0)`.
`GW_STOP_FIELD_COMPLETE` reports `actual_tick - end_tick` of the completed field.
The structure contract is exact-size at source API version 13 (API 13 adds
profile selection and the timing query; API 12 added the state load path; API 11 added the
frozen state snapshot surface; API 10 adds
decoded image header facts; API 9 adds the image entry point and classifier;
API 8 adds the
observation fields; API 7 adds the
typed load result; API 6 adds the
cartridge mapper profile; API 5 added the save
profile and exchange functions; API 4 added audio
configuration and PCM output; API 3 introduced the video field query and version 2
added `overshoot_ticks`); recompile consumers against the current header. Targets/events above
`GW_MAX_TARGET_TICK` are rejected before mutation. Reserved integer headroom
(2^32 ticks since the Phase 2 review, was 4096) is an overflow guard, not a measured overshoot
promise; it exceeds the longest single VDP stall (a 65535-word VRAM DMA, about 2.8e7 ticks) by
more than two orders of magnitude. If execution enters that
headroom, cold init/load can restart time; further run/console reset may reject.
No arbitrary-tick observation or partial-instruction continuation is exposed.

Cold init/load zero RAM, all general registers and optional counters, discard
events, restart time, then fetch vectors. Console reset preserves RAM, counters,
events and elapsed time but resets CPU registers (zero except vector SSP/PC and
SR 0x2700); unspecified hardware register contents are modeled by policy.
Guest RESET preserves CPU/RAM/events and continues; the currently modeled PSG is
not reset by that instruction, and its enabled reset counter is observable.
`tests/api/{load,time,reset}_contract.c` exercises these distinctions, invalid
requests, exact limits and permitted run chunking. A bounded private test-build
bus record observes the first 16 writes over an instance lifetime, including
ticks and RAM before each side effect. It is not public diagnostics or machine
state, and is omitted entirely when `GENEWHIP_TEST_HOOKS=OFF`.

### Phase 6 bounded safety and chunk probes

The retained [Phase 6 safety report](../evidence/phase6-safety.json) is bound to
its candidate and records the same 12 named contracts passing in native,
ASan+UBSan, and test-hooks-off builds. The finite malformed-input run reports
4096/4096 malformed-load cases with a128-tick limit. The separate finite API
safety run records16 cases,128 total steps, a180,000-tick budget, a2,048-frame
output bound,416 returned frames and16 checked guards; its maximum observed
tick was179,032. Reported process memory high-water marks remain below the1 GiB
bound; see the report for each variant's measured value. These are the recorded
bounded probes, not a claim that all malformed inputs or allocations have been
exhausted.

The [Phase6 chunk report](../evidence/phase6-chunk.json) records independent
baseline and varied-chunk instances for both complete routes. RECURSION94
compared3,631 fields,20 ordered input events and28,127,873 instruction events;
Tank Battle compared4,196 fields,22 events and48,964,930 instruction events.
Every compared field has equal full RAM, CPU state, pixel rows and complete
PCM bytes. Bounded diagnostic windows retain every instruction event, including
repeated source markers, with zero dropped records. The terminal source boundary
also has equal RAM and CPU state, including REC's last source marker after its
last completed video field. Reset and both-port segmentation cases are exercised
separately by the short three-variant contracts.

REC used37,680,953 aggregate API calls in42.04 seconds; Tank used3,381,981 in39.74
seconds, within their respective100-million/600-second and10-million/300-second
child limits. The REC pair uses an instruction-step baseline; Tank uses bounded
4,096-tick baseline windows. Both compare against varied target requests. Full
PCM and the selected frame also retain FNV-1a64 equality with the earlier
canonical captures; those cross-capture fingerprints retain their collision
limitation. Byte equality between instances establishes bounded determinism;
independent source-media evidence supplies the separate hardware corroboration.

The REC route client requests one tick at a time while its CPU is running;
the separate chunk replay varies bounded target requests. The supported-STOP
observation horizon is separately bounded to at most 308 master ticks. With no
wake source, `GW_STOP_CPU_STOPPED` means the CPU remains stopped while emulated
time advances to the requested horizon; field-stop requests still return at a
field boundary. The 308-tick route limit is a client-side observation bound, not
a general CPU timing or maximum-overshoot guarantee. See
`evidence/phase6-safety.json` and `evidence/phase6-chunk.json` for the exact
candidate identities and retained results.

Future-affecting state inventory: selected profile/reset policy, audio rate and save
profile, copied ROM and length and its FNV-1a64 digest, the 8192-byte save buffer and
its `0xA130F1` enable latch, 64 KiB RAM, D0–D7, A0–A7, PC/SR, current tick, last attempted
instruction address/opcode, terminal stop/fault, pending reset events in stable
order, and PSG period/attenuation/latch/counter/output state and next step tick.
Audio resampler continuation is instance-owned. PCM queue state is output-only and
is not part of the execution digest. Initial
vectors and optional saturating counters support observation. Allocation counter
exists only in test builds. The public state serialization is a fixed byte
layout derived from the state roster and documented in `state.md`; native
structure layout must never be used as a file format.

## State inventory (Phase 3)

These additions inventory the connected Z80 sound path and YM2612. The table describes
the current deterministic implementation; reset behavior that lacks exact VA3 wiring
evidence remains unknown for physical hardware. Output buffers and diagnostic capture do
not affect later machine execution and are excluded from the execution digest.

| State | Cold init/load | Z80 reset line | Affects execution / digest |
|---|---|---|---|
| Z80 primary/alternate registers, IX/IY, SP/PC/WZ, I/R, IFFs, IM, Q, HALT and EI delay | cleared | reset-defined subset cleared; RAM retained | yes |
| Z80 prefix decode, micro-op, pending bus cycles and instruction stage | cleared | cleared when reset is applied | yes |
| Z80 reset/BUSREQ levels, pending transitions and next-cycle tick | cleared | reflects line and arbitration transitions | yes |
| Z80 bank shift/latch and 8 KiB Z80 RAM | cleared | kept | yes |
| PSG latch, tone periods, attenuation, counters, outputs and noise LFSR | cleared | retained under current model | yes |
| YM registers, operators, channels, timers, status, busy deadline, sample grid and engine clocks | initialized from pinned ymfm reset routine | reset on asserted edge under approved provisional model | yes |
| YM shared address latch, DAC 9-bit value/enable and pending output level | cleared at cold init | DAC latch/enable retained; writes suppressed while reset held | yes |
| Held-reset write suppression and reset edge state | released | held writes ignored; repeated asserted writes do not reset again | yes |
| Audio resampler integrator and delta ring | cleared | retained; continuation across restore is deferred | yes |
| PCM queue, lost/clipped counters, first-frame index and audio-write trace | cleared | retained as output/observation | no; excluded from execution digest |
| Test-only YM sample buffers, bus events and trace records | cleared | instrumentation only | no; absent from production build |

Exact VA3 reset wiring, pulse width, envelope/phase reset replay and continuation after a
future save/restore remain unknown. See [docs/audio.md](audio.md) for the FM field inventory
and evidence boundaries.

The existing Z80 serial bank register is reachable by a granted 68000 byte write
at exact `0xA06000`; both masters use the same nine-bit bank and partial-write
count. See [Z80 mapping and model limits](z80.md#z80-memory-and-device-map-plan-03-15)
for the primary sources, ownership/reset contract, unsupported reads/widths and
unverified physical timing/partial-write behavior. This integration adds no bank
storage, mapper mode or public API.

## API 3 additions (historical)

Source API version 3 added `gw_get_video_field`, which describes the newest completed
field (`gw_video_field`: pixel format, width, height, pitch, start/end tick, sequence,
dropped count) and returns the single borrowed pointer in the API: read-only XRGB8888
pixels owned by the core, valid until the next `gw_run_until`, `gw_load_rom`,
`gw_cold_init`, `gw_console_reset` or `gw_destroy` on that machine. Every other
output is a copy. `GW_ERROR_EMPTY` is returned before the first completed field. The
byte order of a pixel and the CRAM conversion are specified in [video.md](video.md).

A machine is still one fixed allocation, now larger because it embeds VRAM, two
field buffers, a fixed PCM queue, resampler delta ring and PSG state, plus the ROM
copy. Create/load allocate; all other calls stay allocation-free.
`GW_EVENT_CAPACITY` is 64; submit events just in time, before running across their timestamp.

## API 4 audio additions

`gw_config.audio_rate_hz` selects PCM output from 8,000 through 192,000 Hz; zero
disables PCM production while chip state still advances. `gw_audio_read` copies
interleaved native-endian `int16_t` stereo frames from a bounded 8,192-frame queue.
Frame production follows the selected profile's nominal clock through
`floor(actual_tick * rate / H)` across run splits; overflow drops the oldest
frames and reports `lost` and `first_index`. The full per-profile grid and BLEP
phase formulas are in [audio.md](audio.md).
The current deterministic mix contains PSG, FM and DAC sources; YM writes can be
copied from a bounded optional trace. PSG/FM comparator deviations, fixed model
choices and exact VA3 reset-wiring uncertainty are documented in [audio.md](audio.md)
and `evidence/fm-deviation-ledger.json`. These implementation and fixture results
do not establish broad game audio compatibility or exact silicon reset behavior.
The resampler kernel and its hash check are described by
`tests/audio/resampler_kernel_hash.py`.

`gw_config.port_device[2]` and `GW_EVENT_PAD_STATE` drive the I/O device
(see [input.md](input.md) and the [GW-06-04 I/O amendment](video.md#observed-io-amendment-gw-06-04)): `GW_DEVICE_NONE` and `GW_DEVICE_PAD3` are accepted at
creation and any other value returns `GW_ERROR_UNSUPPORTED`. The VDP supports the
documented subset described in [video.md](video.md); unsupported modes stop with
`GW_STOP_UNSUPPORTED_STATE` (see also [cpu.md](cpu.md)). `tests/consumer/main.c` pulls a field
from the installed SDK. API 4 adds `audio_rate_hz`, `gw_audio_read_result`,
`gw_audio_read`, `gw_audio_write`, `gw_configure_audio_trace` and
`gw_get_audio_writes`; audio outputs are copied. The video-field pixel pointer is
the sole borrowed output.
Z80 fault encodings follow [z80.md](z80.md): bit 30 marks Z80 faults, unsupported
instructions use `0x40000000 | z80_pc` with `opcode = prefix<<8 | byte`, and
unsupported addresses use `0x40000000 | z80_address`. No broad game compatibility,
complete audio-chip coverage, cycle accuracy, physical host-quality claim, or
published release is claimed.

## API 5 save additions

API 5 adds `gw_config.save_profile` and the battery-backed save exchange:
`gw_get_save_info`, `gw_get_save_size`, `gw_get_save_data` and
`gw_set_save_data`. The only non-NONE profile is
`GW_SAVE_PROFILE_SRAM_8K_16BIT` with `GW_SAVE_SIZE_8K` (8192) bytes. The save
buffer, enable latch, profile and ROM digest are instance-owned and fixed-size;
the core never reads a save path, clock or environment. `gw_set_save_data`
validates profile, exact size, ROM size, ROM digest and reserved before copying,
returning `GW_ERROR_SAVE` (or `GW_ERROR_ARGUMENT` for a nonzero reserved field)
without mutating any save byte on mismatch. Query and exchange calls on a NONE
profile return `GW_ERROR_UNSUPPORTED`; calls before a successful load return
`GW_ERROR_NOT_LOADED`. The host owns container files; see `docs/desktop.md` and
`docs/libretro.md` for the two shipped exchange routes.

## API 6 mapper additions

API 6 adds `gw_config.mapper_profile` and the one documented opt-in cartridge
mapper profile, `GW_MAPPER_PROFILE_SEGA_512K_8BANK`. The default
`GW_MAPPER_PROFILE_NONE` keeps every pre-existing linear ROM, SRAM and Z80
behavior. With the Sega profile, eight 512 KiB slots cover
`0x000000..0x3FFFFF`, slot 0 is fixed to page 0, and byte writes to
`0xA130F3`, `0xA130F5`, `0xA130F7`, `0xA130F9`, `0xA130FB`, `0xA130FD` and
`0xA130FF` select six-bit pages for slots 1..7, masked by `page_count - 1`.
`0xA130F1` stays the SRAM/control register. Only 1/2/4 MiB power-of-two images
(2, 4 or 8 pages) are accepted; any other size returns `GW_ERROR_ROM` before
allocation. The Z80 nine-bit bank path remains physical and is independent of
the 68000 bank table. `gw_peek_memory` translates addresses below the mapper
window through the same table and rejects a span that crosses a 512 KiB slot
boundary. SSF2, 32X, lock-on, other mappers, TMSS, region variants and
commercial compatibility remain unproven.

## API 7 triage additions

API 7 adds a typed load result without changing any existing structure layout or
status value. `gw_load_rom_ex(gw_machine *, const void *, size_t, gw_load_result *)`
performs exactly the same load as `gw_load_rom` and fills the caller's copy-out
result; `gw_load_rom` remains a thin wrapper passing a NULL result. A non-NULL
result must be zero-initialized with `struct_size = sizeof(gw_load_result)` and
`version = GW_API_VERSION`; a wrong size or version returns `GW_ERROR_VERSION` and
leaves the result bytes unchanged, exactly as `GW_ERROR_ARGUMENT` (NULL machine or
bytes) does. No result field points into machine state.

`gw_load_result` is exactly 48 bytes: `struct_size`, `version`, `status` (the
returned `gw_status`), `stage`, `reason`, `flags`, the `observed_size`
(caller-provided length when known, zero otherwise), the input's
`observed_stack_vector` and `observed_reset_vector` (when the size allowed reading
them, zero otherwise), and a zero two-word reserved tail. `stage` is
`GW_LOAD_STAGE_NONE`, `GW_LOAD_STAGE_CONFIG` or `GW_LOAD_STAGE_CARTRIDGE`. On a
successful load the stage is `CARTRIDGE` and the reason is `GW_LOAD_REASON_NONE`.
`flags` is zero on input; on a successful load it carries
`GW_LOAD_FLAG_REGION_PAL_NOTICE` when the declaration resolves to Europe or the
selected profile is PAL E, and is zero otherwise. It is a typed admission notice,
not the timing selector or a readiness result. Every rejected load leaves it
zero. API 13 keeps the result layout unchanged.

The cartridge-stage reasons are reported in this fixed precedence: size below
`GW_MIN_ROM_SIZE` is `INPUT_TOO_SMALL`; size above `GW_MAX_ROM_SIZE` is
`INPUT_TOO_LARGE`; an odd size is `ODD_SIZE`; then the reset stack vector is
checked (`INVALID_STACK_VECTOR`), then the reset PC (`INVALID_RESET_VECTOR`), then
the Sega mapper size gate (`MAPPER_SIZE_UNSUPPORTED`), then the documented region
declaration, and finally an allocation failure is `MEMORY` with `GW_ERROR_MEMORY`.
A Europe declaration is admitted with `GW_LOAD_FLAG_REGION_PAL_NOTICE`; selected
E reports the executable PAL V28 tuple. A region field holding only spaces and
NUL bytes (`0x00`) is blank, and AUTO resolves it to U. A field outside the matrix
that v0.9.1 loaded still loads under the rule above, and a field that holds only
`0`, `2`, `8` or `A` (either case) stays refused. A malformed declaration rejects with `REGION_PROFILE_UNSUPPORTED` at
the cartridge stage, before explicit override. The check reads
`[0x1F0,0x1F3)`. Length and
oddness are checked before the vectors are read and before any allocation, so
every rejection leaves the machine (CPU, time, RAM, ROM, video and PCM)
unchanged. `gw_load_rom` keeps its exact prior status codes.

`gw_classify_config(const gw_config *, gw_load_result *)` is the single source of
truth for configuration validation: `gw_create` calls it and returns its status.
It applies the same order and status values as `gw_create` and fills stage
`CONFIG`: a wrong profile or save profile is `GW_ERROR_PROFILE` with
`REGION_PROFILE_UNSUPPORTED`, an unknown mapper profile is `GW_ERROR_PROFILE` with
`MAPPER_POLICY_UNSUPPORTED`, an unsupported reset policy is `GW_ERROR_UNSUPPORTED`
with `RESET_POLICY_UNSUPPORTED`, and the diagnostics/audio-rate/port checks keep
`GW_ERROR_ARGUMENT` and `GW_ERROR_UNSUPPORTED` with reason `NONE`. Success fills
`GW_OK`, stage `CONFIG` and reason `NONE`. It allocates and mutates nothing. A
config-structure version mismatch returns `GW_ERROR_VERSION` and leaves a
non-NULL result unchanged, matching the result-structure mismatch rule.

The shared `tools/session` seam stores the latest `gw_load_result`, exposes
`gw_session_load_result` plus stage/reason name mapping, and prints one
`genewhip-observation-v1` line carrying the typed load result and, when a machine
exists, the full VDP observation. Headless prints that same line after the field
loop and, on the open-failure path, prefixes the machine-NULL load-only form with
`REJECT: ` so a caller sees the typed stage and reason instead of one opaque ROM
error. Session clients default to AUTO, and `--region auto|U|J|E` selects automatic
or explicit timing. The headless and desktop `--print-timing` switch share one
`genewhip-timing-v1` formatter. Desktop host periods are derived from the ready
session tuple using floor(`field_ticks * 1,000,000,000 / master_hz`); successful
content adoption refreshes the host deadline, while failed replacement preserves
the existing session. These host waits do not enter emulated time. The core
validates the region field before applying the request. AUTO callers can query the
resolved profile and timing with `gw_get_timing`.

## API 7 observation additions

API 7 adds `gw_get_observation(const gw_machine *, gw_vdp_observation *)`, a
bounded copy-out VDP snapshot (440 bytes at API 7; API 8 grew the snapshot to 480 bytes).
The caller zero-initializes the output with `struct_size = sizeof(gw_vdp_observation)` and
`version = GW_API_VERSION`; the query validates both before writing any field, so
a wrong size/version returns `GW_ERROR_VERSION` and NULL arguments return
`GW_ERROR_ARGUMENT` with the output byte-unchanged (threat T-14-03). The snapshot
reports display enable, H32/H40 mode, the plane/window/SAT/hscroll bases (derived
from the same helpers the renderer uses), the full 24-register file, full CRAM and
VSRAM copies, status flags, diagnostic extras (`fifo_count`, `dma_mode`) and the
ten per-field render/sprite counters; `docs/video.md` defines each field and
counter.

The query is const, allocation-free, observation-only and valid before a load
(`has_field` 0). It never advances time, mutates the machine or changes
`gw_test_state_digest`: the observation counters and snapshot are excluded from
the digest (threat T-14-04), while `sprite_flags` remains hashed because it
affects execution. Counters describe the newest completed field (reset at line 0,
latched at `gw_render_publish`), are cleared by cold init/load and preserved by
console reset, and stay chunk-invariant across the idle-field fast-forward. The
public single-thread-per-instance rule is unchanged.

### Phase 1 contract amendments (API 3, historical)

Statements from the Phase 1 contract that API 3 changed, with the plan that changed each:

- `GW_MAX_TARGET_TICK` moved from `UINT64_MAX - 4096` to `UINT64_MAX - 2^32` (Phase 2 code
  review CR-03): VDP DMA and FIFO stalls advance time inside one bus access, so 4096 ticks no
  longer bounded the overshoot of an accepted target and a DMA near the old limit made
  `gw_run_until` loop on a wrapped line counter.

- Stop values are no longer an ordered scale; `GW_STOP_FIELD_COMPLETE` (5) is a
  run-result reason that is never a sticky CPU stop (02-01). The diagnostic client
  now classifies unsupported outcomes with an explicit `unsupported_stop` test
  instead of `>=` (02-04).
- The sole borrowed pointer exception is the `gw_get_video_field` pixel pointer (02-01).
- One larger fixed machine allocation, including VRAM and two field buffers (02-01).
- Event capacity 16 became 64 (02-01).
- A zero-initialised `gw_run_result` now stops at the next field end (D-27 option-d):
  the "Run calls finish at instruction boundaries and report overshoot" sentence
  above and the `gw_run_until` header comment were rewritten (02-01, 02-04).
- `tests/api/contract.h` `run()` issues the run-to-target request
  (`GW_RUN_CONTINUE_PAST_FIELD`) with `run_field()` as the field-stop helper, and the
  consumer `run()` helper does the same; Phase 1 expectations through them are
  unchanged because all their targets are below the first publish tick 766,080
  (02-01, 02-04).
- Unchanged, with reason: `tools/diagnostic/main.c` keeps zero flags because its single
  run targets tick 10,000, below the first publish tick, so no field stop can occur;
  `tests/api/bounded_fuzz.c` keeps its 128-tick budget; the `time_contract.c` error-path
  calls are unchanged because flag validation follows the target check, and its huge-target
  STOP cases still pass because idle whole fields are fast-forwarded in O(1);
  `tests/evidence/integration.py` is unchanged because it drives the diagnostic client (02-01, 02-04).
- At the time of Phase 2, `scripts/package_sdk.py` metadata recorded `api_version` 3; the
  current source header records API 13 (it recorded API 8 when this note was written),
  while the already-published v0.2.0 SDK artifact remains API 4 and their package smokes
  reject other values.

STOP behavior (02-18; STOP wake per D-22 and research Open Question 5). Each entry names
file, assertion or sentence, old expectation, new expectation and reason:

- `docs/core.md` "Time and state": old "Supported STOP can wait for a queued reset; without one
  it returns early, without inventing idle time." New: a supported STOP also wakes on an
  interrupt above the SR mask and otherwise returns at the target; reason: STOP wake.
- `docs/core.md` Phase 1 sentence "remains stopped until reset/load" (unsupported
  execution): unchanged, it describes unsupported stops, which still need reset or load.
- `docs/cpu.md` instruction table, STOP row: old "only console reset resumes this subset";
  new "console reset, or an accepted interrupt above the SR mask, resumes"; reason: STOP wake.
- `docs/cpu.md` Interrupts: old "a stopped CPU stays stopped until console reset"; new
  STOP wake paragraph (02-10 had left this for 02-18).
- `tests/api/time_contract.c` "STOP no event does not manufacture elapsed time": old
  `run(a,1000).actual_tick==168`; new `actual_tick==1000` with `GW_STOP_CPU_STOPPED`
  (renamed "STOP with no wake source advances to the target"); reason: stopped time advances.
- `tests/api/time_contract.c` "early stop has zero overshoot": old zero overshoot at the
  early return; new zero overshoot at the target.
- `tests/api/time_contract.c` "below maximum target accepted" and "maximum target accepted":
  old `actual_tick` equal to the unchanged STOP tick; new exactly `UINT64_MAX-4097` and
  `UINT64_MAX-4096`; reason: stopped runs end at their targets (one O(1) jump, no wake
  source).
- `tests/api/time_contract.c` "STOP boundary", "STOP wake at target", "STOP again" and
  "large integer event timestamp exact": unchanged, they still hold.
- `tests/api/reset_contract.c` line 29 (`GW_STOP_CPU_STOPPED && d.d[1]==7` after `run(m,1500)`)
  and `tests/consumer/main.c` lines 48-49: unchanged, they assert the stop reason and
  registers, not the stopped tick.
- `tools/diagnostic/main.c` `bounded` observation string: the `ticks-` value was 1750 in the
  Phase 1 evidence and is now the run target 10000; the predicate
  `run.actual_tick<=10000` still holds, so no predicate changed. The historical
  `01-04-diagnostic-evidence.json` stays byte-unchanged as Phase 1 history.
- `tests/vectors/cpu_interrupt.c` (plan 02-10, not Phase 1) "STOP still awaits console
  reset":
  old STOP ignores a pending VINT; new a masked interrupt keeps STOP stopped and an
  unmasked one wakes it into the handler.
- `docs/cpu.md` "Instruction subset" (moved from Phase 1 `docs/core.md` by 02-02, rewritten by
  02-10). Old: "No interrupt recognition, prefetch pipeline, privilege exception or
  user-stack switching is implemented; interrupt acceptance arrives in plan 02-10. Do not
  infer general 68000 completeness from this table." New: "Autovectored level-4 (HINT) and
  level-6 (VINT) interrupt recognition is implemented (see Interrupts); no prefetch pipeline,
  privilege exception or user-stack switching is implemented. Do not infer general 68000
  completeness from this table." Reason: autovectored interrupts per D-22 (02-10).
- Field stop while stopped: a zero-flag request still returns `GW_STOP_FIELD_COMPLETE`
  at a field end during STOP (option-d, 02-01); the `time_contract.c` STOP cases use the
  run-to-target helper and are unaffected.

## API 10 decoded header facts

API 9 added the separate image entry point and classifier without changing the
raw path. API 10 changes `gw_image_info.header_flags` to report decoded SMD/MDX
facts (through the format's decoded view) instead of RAW-only facts; the struct
layout is unchanged. `gw_load_rom_image_ex` takes the same arguments and
no-mutation guarantee as
`gw_load_rom_ex` plus a `format_hint` of `GW_IMAGE_FORMAT_RAW`, `SMD`, `MDX` or
`AUTO`; any other hint returns `GW_ERROR_ARGUMENT` with the result unchanged. An
input above `GW_MAX_IMAGE_SIZE` (`GW_MAX_ROM_SIZE` plus a 512-byte copier header)
is rejected at the cartridge stage with `INPUT_TOO_LARGE`, so the raw
`GW_MAX_ROM_SIZE` boundary is untouched. Every RAW outcome delegates to the
unchanged `gw_load_rom_ex` and reproduces its result byte-for-byte, so existing
callers see no behavior change.

Classification uses positive content evidence only. The SMD evidence class is
`AA BB` at offsets 8..9 plus a documented copier type `0x02..0x07` at offset 10;
type `0x06` is the ROM image this version decodes, `0x07` is save-RAM, and
`0x02..0x05` are other copier types. A bare `AA BB`, or an `AA BB` with a type
outside the documented set, is not evidence, so an ordinary raw image whose
bus-error vector begins `AA BB` stays RAW. An explicit `MDX` hint selects MDX
even without the marker; under `AUTO` only the XOR-hidden `SEGA` marker
(`13 05 07 01` at input offsets `0x104..0x107`) selects it, and everything else
is RAW. A filename, extension or size-parity heuristic never selects a transform,
and a raw image that merely has the SMD container shape stays RAW. Two kinds of
evidence at once, or a hint that disagrees with the content, reports
`GW_IMAGE_FORMAT_AMBIGUOUS` rather than guessing.

An SMD container is validated by the 512-byte header matrix before any decode:
the copier ID, `AA BB`, the image type, the split flag and a nonzero block-count
cross-check. A split container, a save-RAM type, a non-ROM type and a block-count
mismatch return the distinct typed reasons
`GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED`, `IMAGE_SAVE_RAM_UNSUPPORTED`,
`IMAGE_TYPE_UNSUPPORTED` and `IMAGE_HEADER_INCONSISTENT`, while a zero-block or
partial body is `IMAGE_TRUNCATED`. A valid type-`0x06` container decodes through
`gw_load_rom_image_ex` with the pinned odd-first 16 KiB de-interleave: even
decoded bytes come from the second 8 KiB half of a block and odd decoded bytes
from the first half. Decoded size is exactly `blocks * 16384`; no trailing byte
is trimmed, a legitimate trailing `0xFF` survives, and a partial final block is
`IMAGE_TRUNCATED` rather than a repaired image.

Every cartridge gate (size envelope, stack vector, reset PC, mapper size and
region declaration) runs on the decoded bytes through the decoded-view accessor
before any allocation. The decoded bytes become the machine ROM and the save
identity (`rom_size`, `rom_digest`), while the container length and digest are
retained as provenance only (`input_size`, `input_digest`). The single decoded
allocation happens last; a rejected load or a failed allocation leaves the
machine, allocation count, owned-bytes current and owned-bytes peak unchanged. The
PAL notice reflects the decoded region and the selected profile. An
MDX container is decoded by the same path: an explicit `MDX` hint decodes even
without the XOR-hidden `SEGA` marker, while under `AUTO` only `13 05 07 01` at
input `0x104` selects MDX. The decode skips the four-byte prefix and XORs every
remaining byte with `0x40`; the decoded size is `(size - 4) & ~1`, so a trailing
odd byte is dropped rather than XORed into the image. Every cartridge gate runs
on the decoded bytes, the decoded bytes are the identity, and the container
length and digest are provenance only. `IMAGE_ENCODING_UNSUPPORTED` is reserved:
no current classifier outcome emits it, and the loader keeps a defensive default
for a future outcome. The image reasons are reported at
`GW_LOAD_STAGE_IMAGE`, except a decoded cartridge-gate failure, which is reported
at `GW_LOAD_STAGE_CARTRIDGE` with the decoded vectors.

`gw_classify_image` is pure, allocation-free and takes no machine: it fills a
`gw_image_info` for classification outcomes and returns `GW_OK` for a recognized
format, or `GW_ERROR_ROM` for a truncated, ambiguous, unsupported or
decoded-size-unsupported outcome. `GW_OK` identifies format and size arithmetic
only; it applies no cartridge gate and does not promise the image will load.
`gw_get_image_info` is the const post-load query and reports `NOT_LOADED` before a
successful load.

`gw_image_info` is exactly 56 bytes and follows the shared exact-size/versioned
copy-out contract: zero-initialize, set `struct_size = sizeof(struct)` and
`version = GW_API_VERSION`. It carries `format` (`GW_IMAGE_FORMAT_*`, never
`AUTO`), `input_size`, `input_digest`, `rom_size`, `rom_digest` and
`header_flags`. Both digests are FNV-1a 64; `rom_digest` is the decoded digest and
the machine/save identity, while `input_digest` is the container/input digest and
provenance only. They are equal for RAW and differ for a decoded SMD or MDX. A
classified-but-unloaded SMD reports `rom_digest` zero; `gw_classify_image` reports
the MDX decoded digest for a decodable MDX classification and zero on every
rejection.
`header_flags` carries `GW_IMAGE_HEADER_SRAM_PROFILE` and
`GW_IMAGE_HEADER_SEGA_MAPPER` as advisory facts for RAW and decoded SMD/MDX, read
through the format's decoded view; they select no profile or mapper. `ARGUMENT` and `VERSION` leave the struct bytes unchanged.

`gw_load_rom_ex` stays raw-only and byte-identical to its API 8 behavior; a
direct raw load after an SMD load reports RAW through `gw_get_image_info`. A
headerless SMD (no 512-byte copier header) whose decoded cartridge header lacks
`SEGA` at offset `0x100` remains a documented limitation: it is not detected and
is treated as RAW, because detection requires the copier marker rather than a
decoded-header probe. Byte-swapped normalization and whole-file interleave are
not part of this contract.

The adopter-facing image contract — the format hint and positive-evidence-only
classification, the SMD header matrix and decode, the MDX transform and its
authority limit, decoded identity versus container provenance, the public API,
the typed reasons and stages, and every remaining limitation — is documented in
[image.md](image.md). Phase 42 adds the downloaded-release image lane: it
repeats the Phase 40 release-shaped check against the published v0.8.0 assets,
and until that record exists it states the lane and its acceptance condition
without a pass claim. The MDX transform remains `emulator-derived` and
declared-approximate, proven only to run as declared and never against a real
MDX file.

## API 8 observation additions

API 8 grows `gw_vdp_observation` to exactly 480 bytes by appending ten
`uint32_t` fields after `vsram` and before an untouched `reserved[8]`, which
remains the last field and must be zero. The existing offsets 0..407 do not
move. The new fields are `field_parity`, `display_height`, `vint_pending`,
`vint_counter`, `hint_pending`, `hint_counter`, `hv_h`, `hv_v`,
`sprite_overflow_entries` and `dma_bytes_remaining`; `docs/video.md` defines
each field and its sampling semantics.

The session JSON (`tools/session/session.c`, `gw_session_print_observation`)
emits the same ten fields as integers inside its `vdp` object under the
unchanged `genewhip-observation-v1` schema: `field_parity`, `display_height`,
`vint_pending`, `vint_counter`, `hint_pending`, `hint_counter`, `hv_h`, `hv_v`,
`sprite_overflow_entries` and `dma_bytes_remaining`. The integer
`vdp.vint_pending` and `vdp.hint_pending` mirror the existing `vdp.status`
booleans, and every emitted value is a pure read of the matching struct field.
The addition is additive: no existing key moves, no key becomes required, and a
record without the ten keys still parses and classifies. The keys are
observation-only or execution-affecting exactly as the struct classification
below states.

Every new field is classified execution-affecting or observation-only.
Execution-affecting mirrors (`vint_pending`, `hint_pending`, `hint_counter`,
`dma_bytes_remaining`) report state that `src/state_digest.c` already hashes;
`vint_counter` is a live countdown derived from the hashed `vint_scheduled` and
`vint_tick`. Observation-only values (`field_parity`, `display_height`, `hv_h`, `hv_v`,
`sprite_overflow_entries`) are derived from already-hashed state or latched per
field and are never hashed themselves; the whole snapshot stays excluded from
the digest. `vint_counter` is nonzero from the line-224 VINT schedule until its due
tick and 0 when no VINT is scheduled. The
idle-field fast-forward predicate tests both `vint_scheduled` and `hint_scheduled`:
a scheduled interrupt of either kind blocks the skip, and the skip sets
`vint_pending` unconditionally. Model conformance is not hardware truth; emulator output is a hypothesis only and is never a constant, a pass oracle or a denominator entry.

The query keeps its rejection path: a wrong `struct_size` (including the old
440-byte API 7 size) or `version` returns `GW_ERROR_VERSION` before any field is
written, and NULL arguments return `GW_ERROR_ARGUMENT`, both leaving the
caller's output byte-unchanged. `gw_get_observation` remains const and
digest-neutral: it never advances time or mutates machine state.

## Diagnostic and oracle

Optional local instruction records use a fixed 256-entry instance buffer.
`config.diagnostics=0` disables counters and recording; setting it to 1 uses the
maximum capacity. `gw_configure_diagnostics` selects any capacity 0–256 and clears
observations without changing CPU, RAM, time or queued events. A capacity of zero
disables both counters and records. No event is constructed in the disabled run
path, and the core has no formatting or transport calls.

Each attempted instruction produces a numeric record at its CPU boundary,
including unsupported attempts; repeated calls on a sticky stop produce no new
attempt. Records retain the earliest entries and drop newer entries on overflow,
with a saturating dropped count. Copy-out requires room for all retained entries
and never consumes records. No borrowed pointer or allocation is involved.
Cold init/load clears observations; console reset preserves them. The buffer is
observation-only state and does not affect future machine execution. Threading
and non-overlap rules in the public header also apply to these calls.

`tests/diagnostics/diagnostics_contract.c` compares all CPU registers, run results,
time and all 64 KiB RAM between enabled and disabled copies of the original
diagnostic with identical scheduled reset events. It tests exact/over capacity,
independent buffers, rejected reads/configuration and allocation-free observation.

`diagnostic.S` is original MIT-licensed data-directive assembly with annotated
68000 instruction encodings. The original bounded C emitter `build_rom.c` writes
the declared big-endian words/longwords and zero-fills gaps. It does not execute
instructions or generate expectations; no cross-assembler download is required.
The 1 KiB ROM is rebuilt from source during the native CMake test build.

The independent constants in `tests/consumer/main.c` specify reset PC 0x200,
SSP 0xffff00, byte lanes 0x1234, longword 0x89abcdef, handler marker 0xcafe,
post-RTE marker 0xbeef, saved SR 0x2704 and return PC 0x22a. The consumer also
inspects the real six-byte stack frame, interleaves a second ROM variant, and
checks private allocation counters. A negative control corrupts the expected
word and requires the specific RAM-lanes assertion to fail. These tests establish
this authored scenario, not physical-board truth or broad game compatibility.
Fixture manifest/versioned evidence admission follows in the later Phase 1 plan.

The separate [CPU vector lane](../tests/vectors/README.md) enumerates all 127
pinned SingleStepTests files and their 317,500 records against a MAME-derived
oracle: 125 files are admitted and 2 line-A/F files are excluded at file level but
keep their records visible in the denominator. It compares supported register
semantics, including a seeded-and-compared USP, with explicit PC
normalization/relocation under adapter protocol `v4` (`<index> <observed_clocks>
<verdict>`, with each input record carrying the family's defined-CCR mask); it
does not qualify prefetch, bus timing or independently measured hardware. Every non-pass/non-fail record carries exactly one of five record
classes in precedence order: `state-user-trace`, `state-supervisor-write`,
`address-error-frame`, `exception-frame`, `instruction-form`. A pass or fail is a
semantic observation and carries none. `upstream-caveat` is
a per-file marker beside those classes, not a sixth record class. Unsupported state
is attributed to its class and is never reported as user or trace.

Semantics were consulted in the manufacturer's
[M68000 programmer reference](https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf)
(MOVE, MOVEQ, BRA, TRAP, RESET, RTE, STOP) and
[MC68000 user manual](https://www.nxp.com/docs/en/reference-manual/MC68000UM.pdf)
(reset and exception frames). No emulator implementation was copied.

## State inventory (Phase 2 plus PSG)

The paragraph above lists the CPU-side inventory. Phase 2 adds the VDP, I/O and video output
state below. "Affects execution" means a later run can differ if the item differs; there is
now a public state serialization, a fixed byte layout derived from the roster and documented
in `state.md`, so native layouts must not be serialized.

| State | Cold init / load | Console reset | Affects execution |
|---|---|---|---|
| CPU registers, PC, SR, stop/fault | cleared, then vectors fetched | zeroed except vector SSP/PC, SR 0x2700 | yes |
| 64 KiB work RAM, optional counters | cleared | kept | yes |
| Event queue (reset and pad events) | discarded | kept | yes |
| Master tick, raster phase | restarts at 0 | kept (timeline continues, A1) | yes |
| VDP registers (24) incl. interrupt enables | cleared | cleared (A8) | yes |
| VRAM (64 KiB), CRAM (64 words), VSRAM (40 words) | cleared | kept | yes |
| Command latch, active code and address | cleared | cleared | yes |
| FIFO (4 entries) and its commit ticks | cleared | cleared | yes |
| DMA state (68000, fill, copy) | cleared | cleared | yes |
| VINT/HINT pending, scheduled VINT and HINT, HINT counter, pending register-10 reload | cleared | cleared | yes |
| Sprite overflow/collision flags | cleared | kept (cleared by a status read) | yes (status) |
| Sprite attribute cache (80 x Y/size/link) | cleared | cleared | yes |
| Sprite line evaluation buffer (selected slots, fetched pattern/X, overflow/mask) | cleared | cleared | yes |
| Latched interlace mode 2 (register 12 LSM 11) | cleared | cleared (registers cleared) | yes |
| VDP advance tick | cleared | kept | yes |
| I/O data and control latches (two pads plus unconnected EXT GPIO) | cleared | cleared | yes |
| CPU USP (explicit supervisor MOVE access only) | zero policy | zero policy | yes, tagged nonzero extension |
| Held buttons per port | cleared | kept | yes |
| Port device configuration, version register | from `gw_config`; 0xA0 | kept | yes |
| Save profile (`gw_config.save_profile`) | from `gw_config`; kept | kept | yes |
| 8 KiB save buffer | zeroed by a successful load; kept by cold init | kept | yes |
| Save enable latch (`0xA130F1` bit 0) | cleared by load and cold init | kept | yes |
| ROM FNV-1a64 digest | recomputed on load; kept | kept | yes |
| Field buffers (2 x 224 lines, XRGB8888), widths, has-field | cleared | kept (completed field survives) | no, output only |
| Field sequence and dropped counters | cleared | kept | no, output only |
| PSG tone periods, attenuation, latch, counters, outputs and next step | cleared | kept | yes |
| Audio rate, resampler integrator and delta ring | from `gw_config`; cleared | kept | yes |
| PCM queue, first index, loss and clip observations | cleared | kept | no, output only |
| Per-run scratch (`fields_this_run`, next line tick) | cleared | kept | no, derived each run |
| Field parity (derived from `front_sequence`) | 0 | kept | no; the source `front_sequence` is hashed |
| Display height (224) | constant | constant | no |
| VINT counter (ticks to the scheduled VINT) | 0 | 0 | no; derived from the hashed `vint_scheduled` and `vint_tick` |
| HINT counter (lines to the next HINT) | cleared | cleared | yes (already in the VINT/HINT row) |
| HV position H/V | derived from tick | derived from tick | no |
| Sprite overflow entry count | cleared at line 0 | kept (latched at publish) | no |
| DMA bytes remaining | 0 | 0 | yes; mirror of hashed `dma.remaining` |

See [State roster (v0.9)](#state-roster-v09) for the serialization class of every field; the Phase 2 columns above answer cold-init/reset semantics only and are not the serialization roster.

The raw digest includes all 24 VDP registers, so writes to registers 6, 8, 9 and
14 change it even though no execution or render path reads them; the inert-register
contract compares a four-byte-normalized copy and the rendered behavior, and the
digest is not weakened.

The declared-approximate and declared-unknown behaviors are `access-slots`, `shadow-highlight-operators`, `sprite-line-limit`, `sprite-pixel-budget`, `sprite-evaluation-order`, `plane-size-code-2`, `hscroll-mode-1`, `cram-levels`, `sprite-partial-pixel-budget`, `sprite-x0-masking`, `sprite-overflow-pixel-source`, `sprite-cache-copy-mechanism`, `sprite-cache-erratic`, `slot-spacing`, `dma-fill-rate-current`, `dma-contention`, `dma-length-zero`, `vint-band`, `vint-tick`, `hint-tick`, `hv-v-interlace-field`, `line-224-race`, `line-event-order`, `hv-h-map-between-anchors`, `hblank-window`, `interlace-mode2-sprite-y`, `interlace-mode2-vsram-bit0`, `interlace-mode2-hscroll`, `interlace-mode2-midframe` and `vsram-past-40`; [video.md](video.md#evidence-status-by-behavior) gives the authority class and reason for each.

Guest `RESET` resets neither the VDP, I/O devices nor PSG, and preserves the save
buffer, enable latch and save profile. A successful load zeroes the save buffer,
clears the latch and recomputes the ROM digest; cold init preserves the buffer and
profile but clears the latch; console reset preserves all three. Session state (input
log, held masks, field cadence) belongs to the host layer, not the core
(`docs/desktop.md`).

GW-06-04 adds on-chip EXT data/control latches without a third public pad or
serial device. Nonzero EXT latches append a tagged little-endian extension to
the private digest; default zero preserves old control values. Digest hashes
are comparisons with collision risk, not a state serialization/proof of equality.
See the [current I/O amendment](video.md#observed-io-amendment-gw-06-04).

The private route tools support `--route-instruction-probe PC` (decimal),
retaining at most the first identified boundary pair and the last boundary pair,
each with at most64 spans of64bytes. No cumulative instruction dump is retained.
`--route-probe-only` requires that option and a GWRC descriptor; it stops at that
specific instruction and labels the result `diagnostic-prefix`. Evidence
validators reject such a prefix as route evidence. All original descriptors,
source clocks and host input handlers stay in use.

Headless `--route-probe-stack-before-a7` requires an instruction probe and a
GWRC descriptor. It adds four one-byte reads at the original A7 minus four
before and after that first probe; read errors remain explicit. It can accompany
a continuing capture or `--route-probe-only`. The observer itself does not
change termination: a full capture retains the later stop separately, while a
prefix remains diagnostic evidence and cannot satisfy capture acceptance.

Running CPUs use target=current+1. A STOP-only horizon up to308 master ticks
cannot cross a modeled44-clock interrupt entry and then retire an instruction:
GWRC has only pad events, no queued resets, and entry faults stop immediately.
STOP requests honor field stops so field callbacks, meta input and PCM draining
remain at the same boundary. `--route-stop-horizon 1` retains the reference path;
the default is308. Original IRQ/marker/stack-fault guests compare exact source,
input, field and PCM observations in both clients. The first243 real RECURSION
source samples match the measured unoptimized prefix exactly. This changes
tool call frequency, not the core scheduler or emulated clock.

## State roster (v0.9)

The [Phase 2 plus PSG inventory](#state-inventory-phase-2-plus-psg) answers
cold-init/reset semantics and whether an item affects execution; this section
answers a different question — the serialization class of every `struct
gw_machine` leaf. The exhaustive list is `src/state_roster.h`; the tables here
are a grouped summary, and the roster contract derives every published count
from that header.

| Class | Rows | Serialized? | Load policy |
|---|---|---|---|
| execution | 147 | yes | restored byte for byte |
| output-continuation | 9 | yes | restored byte for byte so delivered pictures and PCM continue; `video.buffers` is active-only |
| identity | 3 | no | validated and refused on mismatch |
| config | 10 | six canonical identity fields | validated and refused on mismatch, never restored |
| excluded | 57 | no | disposition below |

An excluded row carries one of five dispositions:

| Disposition | Rows | Meaning |
|---|---|---|
| none | 12 | not in the state; the destination value is left unchanged — pure constants, host-configured capacities, image provenance, request profile and selection reason |
| reset | 42 | zeroed on load: observation counters, diagnostics counters, `has_field`/`front_width`/`front_sequence`, sprite deltas, fast-forward count, and the derived `next_line_tick` |
| clear-preserve-capacity | 2 | content cleared, host-configured capacity preserved: diagnostic records and audio trace |
| per-run-scratch | 1 | zeroed; not machine state: `fields_this_run` |
| test-only | 0 | the `GW_TEST_HOOKS` tail is not rostered |

A serialized row carries `none`, or `active-only` for `video.buffers` alone.
`active-only` means only the element selected by `video.back` is serialized and
restored; the other element is neither written nor read, and the destination
re-renders it after the load clears `has_field`.

The roster reaches every subsystem: the VDP (`reg`, `vram`, `cram`, `vsram`,
`sat_cache`, `sprite_eval`, `fifo`, DMA, interrupt scheduling, `advanced_tick`),
the Z80 (register file, prefix/micro-op state, arbitration), the YM2612
(registers, operators, channels, timers, DAC), the mapper (`mapper_bank`), the
video buffers (`buffers[video.back]` only), and the PSG, I/O, save, audio and CPU
state.

Five points are worth stating explicitly. `video.buffers` is one roster row with
the `active-only` disposition: only `buffers[video.back]` travels as
output-continuation. `buffers[video.back^1]`
is not serialized because a load clears `has_field`, so the destination
re-renders it. `io.version` and `ym.waveform` are pure constants excluded with
the `none` disposition because every machine already holds the identical value.
The `GW_TEST_HOOKS` tail is not production state. Phase 44 freezes the serializer,
the byte layout and the size constant and documents them in `state.md`.

The Phase 2 plus PSG table is the historical cold-init/reset record and is not
the serialization roster; where the two differ, the roster's class governs
serialization. Two Phase 2 cells answer a different question than the roster
answers: the `Field buffers (2 x 224 lines, XRGB8888), widths, has-field` row's
`output only` answer and the `Per-run scratch (`fields_this_run`, next line
tick)` row's `derived each run` answer. The resolution runs in one direction:
`next_line` is execution state — the raster authority, hashed by the digest —
while `next_line_tick` is derived on load as `next_line * GW_LINE_TICKS`, so it
is excluded and reset rather than stored; `has_field`, `front_width` and
`front_sequence` are reset on load (the header's `emulated_field_sequence`
records the save-time value for inspection and cross-checking only, and a reader
does not restore it into `front_sequence`), and `buffers[video.back]` is
output-continuation. The execution digest still hashes `next_line_tick` as
execution-affecting even though the format derives it from `next_line`, so the
two classifications do not contradict: the digest answers "does execution
differ", while the format answers "what must be stored".

## Consolidated limitations (Phase 2/4)

Each item links to the document that states the details and what is, and is not, independently
checked. Evidence counts, including every unknown, unsupported and skipped outcome, are in
the source-bound Phase 4 reports described in `evidence/README.md`.

- CPU ([docs/cpu.md](cpu.md)): a subset of the 68000 instruction set; unsupported forms stop
  fail-closed. When this Phase 2/4 list was recorded, 41097 of 210000 pinned vector records
  passed and 168903 were reported unsupported; the current lane and its denominators are under
  [Diagnostic and oracle](#diagnostic-and-oracle). Timing is a deterministic transaction
  model, not cycle accuracy.
- Video ([docs/video.md](video.md)): FIFO/DMA slot rates, the VINT sub-line tick, the HINT
  due tick, the HV counter anchors and between-anchor map, and sprite
  limits are model-scoped; the p.45 DMA Transfer Capacity table is reconciled against the
  model's 166/204 slot table with only memory-VBlank and fill-active differing; the fill
  active rate stays declared-approximate against the manual's 15/17 while VBlank fill and
  both copy rates match; the exact VINT tick, the line-224 interrupt race and the exact
  interlace V sequence are `unknown`; shadow/highlight is a Genewhip convention; several
  status bits and edge cases are class unknown in the seams; left-column blanking and
  interlace mode 2 are model-scoped, while mid-line effects are not implemented.
- Input ([docs/input.md](input.md)): only the three-button pad; no six-button protocol or other
  peripherals; no controller settling delay; TH does not raise an interrupt.
- Desktop ([docs/desktop.md](desktop.md)): PSG playback is automated through the SDL stream; keyboard and gamepad paths are covered by
  scripts, not physical devices; the display path also passes an opt-in real-window lane locally;
  the hosted desktop job has not run. Actual vsync, renderer readback, physical scanout,
  acoustic quality and latency remain unknown.
- Game compatibility: the corrected independent-game-v2 has a separate six-case,
  840-requested-field Genewhip gameplay result and a 720-field sustained case through
  headless and desktop clients. That exact guest/profile/scenario result does not imply
  broad compatibility; CPU/VDP subsets, other games, hardware timing and other hosts
  remain unproven. See the Phase 4 report, `evidence/phase4-gameplay.json`, in the source
  repository.
- Evidence environment: the independent-game admission and consumer checks (CTest label `mame`)
  were run against a source-built signed MAME 0.289 for the corrected v2 fixture. The
  exact v1 executable is no longer available for a fresh historical probe: its current
  probe reports 2 skipped and 77 unknown, which is not a pass. The unresolved BUSREQ
  status-polarity conflict between two Sega primary manuals also remains visible in
  [z80.md](z80.md); current seam outcomes are model-conformance evidence, not hardware truth.

## Development and portability

Use C17, fixed-width unsigned arithmetic, explicit sign extension and byte decode.
Avoid signed-overflow arithmetic, unaligned casts, packed structs, hidden mutable
globals, VLAs and compiler extensions. Core allocations belong only in the private
helpers in `src/core.c`; no steady run/reset/inspection/event allocation is allowed.
Public ownership, size/version, threading and lifetime rules live in the installed
header. Static library packaging requires recompilation for incompatible 0.x
API changes; no binary ABI across compilers is promised.

Native tests exercise the current host toolchain only. Core-only CMake 3.24 is the
declared build floor, not evidence it was run. Evidence tools/tests require CMake
3.27+ and single-config Unix Makefiles or Ninja to bind generated target settings.
Cross-compilation with `BUILD_TESTING=OFF` and `GENEWHIP_BUILD_TOOLS=OFF` does not
require a host fixture generator or C++ compiler.

## Bounded source-step route tracer

The headless and SDL clients accept `--route-plan FILE --route-report FILE` for
the tool-private GWRP v1 tracer. The plan has a 12-byte header, at most 4096
operations, and a file-size limit of 1 MiB. Each operation observes 1–64
nonwrapping memory spans of 1–64 bytes at completed instruction boundaries,
with an instruction budget no greater than 100000. Addresses are 24-bit bus
addresses checked against the public read range. Dispatch masks are full
three-button pad states; explicit ticks must be nondecreasing, within the
public target-tick limit, and no earlier than the current session tick. A
`UINT64_MAX` tick selects the observed boundary. The parser rejects malformed,
truncated, oversized, or unknown operation data before opening or mutating a
session. GWRP is not a public API or evidence interchange format.

Reports from the route compiler keep load, boot, interaction, sustained, and
completion outcomes separate. Each stage can be pass, fail, unsupported,
skipped, unknown, or infrastructure-error and records whether it was reached.
An unreached stage remains visible; sustained play never implies completion.
`scripts/evidence/phase6_routes.py --validate REPORT` checks the frozen case
denominator, D-118/admission identities, source definitions, clocks, host
receipts, and stage evidence. `--self-test` exercises corrupt report mutants
without loading a game ROM. `--compile DIRECTORY` validates and lowers all twelve
admitted cases into executable `.gwrc` files, provenance sidecars and `roster.json`.
Pass receipts bind the compiled digest and a digest-checked native sample report;
the validator recomputes oracle facts from signal rows. A claimed predicate or
completion flag alone cannot establish a pass. Absence claims require the entire
declared observation window. Tank has no independently defined completion predicate.

GWRC v1 is the shared native frozen-controller format, accepted by both clients
through the same flags. Its 128-byte header and records contain little-endian
u32 words. Header words are: magic `GWRC`, version1, clock kind (1 field state
count, 2 completed source steps, 3 field schedule), total fields, active limit,
boot bound, eight section counts, state/attempt/tick/phase signal indices,
ticks per attempt, active/terminal state values, launch field/release interval/
port/button, render kind/field/attempt/tick/state, boundary-call limit, zero
reserved word. The eight sections have these record layouts:

| Section | u32 fields per record |
|---|---|
| Signals | source effective address, low24 bus address, byte width1/2, endian0 big/1 little |
| Markers | completed instruction PC, opcode (CLR.W absolute long, 0x4279) |
| Actions | first condition, condition count, first step, step count, physical-field timeout |
| Steps | first target, target count |
| Targets | port, single button bit, first condition, condition count |
| Conditions | signal index (0xFFFFFFFF means active ticks), comparison0 EQ/1 GE/2 LT, value |
| Events | attempt, source tick (physical field for kind3), state, port, button, asserted0/1 |
| Predicates | signal index, equals, inclusive lower/upper active-clock bounds |

At most4096 total records and1MiB are accepted. At most128 signal aliases are
read through at most64 nonwrapping spans, each at most64 bytes. Effective source
addresses remain in the descriptor and sidecar; tool reads explicitly use the
documented low24 CPU bus mapping. `gw_peek_memory` remains strict and rejects
addresses above0xFFFFFF. When `GW_MAPPER_PROFILE_SEGA_512K_8BANK` is active,
spans below `0x400000` are translated through the 68000 bank table, and a span
whose first and last bytes fall in different 512 KiB slots is rejected. All structure/index/clock/capacity checks precede session
creation; source marker bytes are also checked against the loaded ROM before
execution. Unknown versions, kinds, reserved words, truncated/trailing records,
malformed buttons and nonmonotonic event clocks are rejected as `route-plan`.

Tank snapshots guest state once per published field, increments active ticks
only in state1, and releases each parallel target independently. Completed steps
advance on the next field. RECURSION recognizes the four source-proven completed
phase clears from the pinned ROM, ignores reset/duplicate publications, requires
contiguous attempt/tick progression, and dispatches ordered events at or beyond
their declared tick before the next guest instruction. Field callbacks dispatch
only C while the source UI/reset is paused; they never supply world predicates
or source ticks. Its B target remains the frozen D118 value695. Supported STOP
waits continue under the bounds; they are not unsupported instructions.

Native reports retain raw signal samples, desired/effective input masks, clock
counts, render requests, boundary-call/queue measurements and exact first
unsupported-stop tick separately from final tick. These are observations, not
automatic gameplay or stage passes. The bounded runner retains per-field PCM
draining and SDL presentation. Source observation uses one safe instruction
boundary at a time, including STOP waits; no device timing is guessed. Maximum
physical/active counts are7200/3600 (Tank uses4500/3600), and at most64 pad events
can be pending. The Python subprocess harness enforces600s,1MiB stdout/stderr,
8MiB reports and process-group termination. No real-game success beyond existing
load/CPU stops is established by the authored controller contracts.

### RECURSION94 Plan49 public-core tracer

The first bounded current-source RECURSION94 run used the unchanged B01 ROM,
source archive, input program and oracle. It reached all four declared
predicates and consumed7200 fields, but the final guest became terminal at
attempt4/tick719 after3599 observed completed source steps; the frozen
acceptance remains3600. The terminal transition is included: the four pinned
markers include the `.program_stable` phase clear, and the controller counts
each retired listed marker. The current evidence therefore does not indicate a
missing terminal marker or a CPU/bus stop, and does not justify changing the
observer, input timing, ROM or oracle. The route's declared24-step final B
interaction starting at observed tick696 predicts completion at tick720, while
this run completed at tick719; the one-step acceptance gap remains unresolved.

The retained causal public-core guest separately verifies poll, guest latch,
completed marker, host event dispatch and next poll: the sampled port word was
`0x7f`, `0x77`, `0x7f` for release/press/release, with marker words1/2/3 and
effective masks8/0/0. This establishes the small input seam only. It does not
qualify the route, its withheld-input cases, rendered frame or PCM evidence.
See `evidence/phase6-recursion49.json` and its checked companion for the
source-bound partial result; the six-run qualification and media/whole-phase
obligations remain pending.

### RECURSION94 Plan50 mapped delivery receipt

Plan50 adds `fixtures/phase6/recursion94-consumed-map-v1.json`: nineteen
source-ordered events with a separate source target, public-client dispatch,
consumed poll, expected mask and per-row provenance. The source is the pinned
Phase5-B input program at revision `459bf06`, bound by its SHA-256 in each row.
Sparse MAME observations remain marked unknown except for the retained final B
hold. Cleanup release is a separate controller action, not a twentieth map
event. The source-derived client schedule dispatches final B after tick696 so
the guest consumes it at tick697 through720; MAME's retained effective start
is tick697. This is a client delivery distinction, not a new CPU timing claim.
Paused C/meta requests use the source attempt/tick/state at eligible completed
field or source-marker boundaries. The frozen reference's field numbers stay
in `reference_request`; they are not native absolute-field predictions. The
consumer checks terminal publication, paused completed-step counts, C release,
and the next attempt's first completed step against the retained raw report.

The mapped public-core REC receipt passes 3600 completed source steps and the
four pinned predicates. It records 3631 observed fields (within the 7200-field
cap), 32,044,795 boundary calls, and queue high-water2. The final B poll is
observed at tick697 and the hold continues through tick720. This is one
developmental route receipt, not repeated title qualification or a phase
compatibility claim. `evidence/phase6-tracer-reviewed.json` revalidates the exact
retained raw execution under the corrected C/meta metadata and stricter
consumer, with its own immutable candidate snapshot. Its execution origin
links the unchanged original `evidence/phase6-tracer.json`; it is not another
game run or a corrected SDL game result.

The early SDL software diagnostic used a virtual hat without an explicit SDL
gamepad mapping. Its complete child reports show the core process completed,
but directional masks were not effective through `SDL_Gamepad`, so the mapped
guest route failed. The diagnostic still retained 3631 presentations and
center-pixel readback samples, 2,908,428 submitted PCM frames, and disk-audio
device activity; these observations do not make the input route pass. The
later no-ROM virtual-input contract adds explicit SDL GUID bindings and checks
all nineteen requested masks through the actual SDL event handler and
`sample_port`; it passes, but it does not repeat the guest, renderer or audio
route. The prior diagnostic and post-child wrapper exception remain preserved
in `evidence/phase6-sdl-diagnostic.json` and
`evidence/phase6-sdl-diagnostic-reconciled.json`. Those early diagnostic results
remain failed. Current full core/media and software/native SDL qualification
is recorded separately in the Plan51–53 reports and independent phase review.


### Retained Tank instruction observation (Plan 47, rejected checkpoint)

A single current headless run retained the PEA at `0x00ec32` (`0x4879`):
A7 decreased from `0xe0fffdf4` to `0xe0fffdf0`, the observed stack bytes became
`0006923c`, and the instruction consumed 140 master ticks. The later stop was
`GW_STOP_UNSUPPORTED_ADDRESS` at PC `0x02006c`, opcode `0x13fc`, for address
`0x00a130f1`, at master tick 8,724,688. This is an observed unsupported address;
it does not establish a hardware bus-error exception or route success.

The checkpoint was rejected: it selected at most 128 native boundary calls,
but the serialized route retained a 1,000,000,000-call ceiling and the run
reported 163,937 calls. The limit was checked after execution instead of being
enforced by the launched descriptor. This launch-contract defect remains open;
source and workload slots are frozen, and the two conditional control runs did
not start. The PEA prefix itself required 163,874 retired instructions, so
simply enforcing 128 calls would prevent reaching the observation. A future
useful checkpoint needs a deliberately selected suitable bound and matching
runtime enforcement; this result does not authorize another run.

See `evidence/phase6-tank-checkpoint47.json` and its rejected checked companion
for raw identities, observations, and limits. The corrected no-process contract
passed 71 checks, and native and sanitizer preparation each passed seven named
core contracts. Those checks and this retained prefix do not complete PLAY-02,
HOST-04, SAFE-02, the two-title/control/PCM denominator, actual-host evidence,
or full safety and chunk-determinism duties.

Phase6 canonical reports keep the immutable execution candidate separate from
current offline reader and media-expectation identities. A reader correction
revalidates retained raw plans, owned process receipts, complete stdout field
streams and captures without launching the emulator again. Changed native
runtime or controller bytes invalidate affected execution proof.

The Tank field120 media observation corroborates all70 arena wall cells visible
in the independently pinned reference PNG, the source/SGDK-selected red wall
palette, and source-guaranteed empty corridors. The procedural arena draw is
still in progress at that field; no visible tank or exact whole-frame agreement
is asserted. Source tile indices and actual palettes take precedence over color
comments. Native and host exact pixel equality is a separate obligation. The
short Tank shot gate corroborates source packets and PCM onset/mute; stable
pitch remains unknown when the gate is shorter than10ms.

CMake inputs in a Phase6 execution manifest retain their exact frozen provenance
snapshots. Freshness checks use the current runtime sources, executable bytes,
cache and runtime configuration. Test-registration metadata can change without
rerunning an identical native executable; runtime changes require affected proof
to be refreshed. Current host evidence also binds each selected run to its exact
completed process receipt, limits and confirmed group cleanup.

Renderer capture diagnostics retain the first coarse host failure stage. The
additive host JSON integer `renderer_capture_substage` identifies only that
first failure when it is stage13 (`renderer-capture`): 1 logical-query, 2 crop,
3 readback, 4 surface-shape, 5 size, 6 allocation, 7 conversion, 8 exclusive-open,
9 write, 10 close. Zero means no capture substage was the first host failure.
The bounded native-prefix public comparison projects these integers to the
listed fixed strings. Missing legacy fields, malformed types (including boolean
integers), unknown values and inconsistent stage/detail pairs become
`unavailable`; legacy public comparisons without the optional detail still
validate. The established one-case public schema remains unchanged. No SDL error
text, renderer/device name or output path is added to public diagnostics.

The offline `renderer_capture_contract` CTest runs the same private capture
implementation with fake SDL and file leaves, including each failure substage,
cleanup precedence, size boundaries and successful byte output. It runs without
SDL, ROMs or devices in the default build. These controls establish reporting
behavior; they do not identify any earlier hosted capture failure. Capture
acceptance, nearest sampling, output format, field timing and the 80MiB limit
are unchanged. Changed runtime bytes invalidate future reuse of old source-bound
readiness; retained historical outcomes keep their original scope.

Desktop builds also register `renderer_capture_sdl_contract`, which uses the
pinned SDL software renderer entirely offscreen. Integer-sized and odd-sized
targets at several scales must yield the same complete canonical frame and
hash. Capture origins follow SDL's floored viewport origin; rounding a
half-pixel letterbox offset upward can clip an edge during readback. Invalid
logical rectangles fail before integer conversion. These checks require no
window, device or guest program and do not qualify a native backend.
