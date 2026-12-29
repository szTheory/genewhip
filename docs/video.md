# Video contract (API 13)

This page is the contract for the field query, VDP timing, write FIFO, DMA,
unsupported-mode stops, background planes A and B, the window plane, scrolling, priority,
sprites and shadow/highlight. Consolidated Phase 2 limitations are at the end of this page.

## Observed I/O amendment (GW-06-04)

The existing [input contract](input.md) will be consolidated in06-07. The current
shared bus now permits aligned word reads of the implemented version, pad and
EXT GPIO registers; long reads perform two independent ordered word reads.
Existing canonical byte accesses remain. Odd word accesses, unsupported serial
registers and public pad port2 remain rejected. Word writes and even-byte
accesses are still unsupported; no broader I/O completeness is implied.

Sega's Genesis Software Manual, Rev02/20/92, printedp74, permits byte/word
I/O access and specifies only the meaningful lower byte. The retrieved primary
scan is [Sega/Ozisoft's1992 manual](https://drive.google.com/uc?export=download&id=1wcpCpxszzCYjdhlHMcmoiA3XU9FLeKwV),
SHA256 `b70081d47ab877024a6f06c1d2024cbfc94aebdc21f51972e51d038026bc146a`,
PDFp84. It is research material, not redistributed as a project fixture.
[Charles MacDonald's hardware notes v0.8, section3](https://www.neperos.com/article/picov96e5792f069)
independently report even/odd read aliases and cold control00/data7F.
Duplicating a register byte into the unused upper word lane is an explicit
coherent model inference from those aliases, not a manufacturer word-lane claim.

The unconnected EXT pair at0xA10007/0xA1000D has separate instance-owned data
and direction latches. Input pins read high; output pins read the data latch,
with bit7 latch-backed as in the existing model. Load/cold/reset clear the
latches as deterministic policy; this does not establish physical VA3 reset
wiring. No EXT peripheral, third host pad or serial behavior is implemented.
The private digest distinguishes every nonzero latch bit using a tagged
zero-default-compatible extension. Original guests check independent pad
latches, read lanes, reset, state discrimination and rejected third-pad events.

## Field contract

`gw_get_video_field(machine, &field, &pixels)` describes the newest completed field and
borrows its pixels from core-owned storage.

| Descriptor field | Meaning |
|---|---|
| `pixel_format` | `GW_PIXEL_XRGB8888` (1) |
| `width` | 256 (H32) or 320 (H40); no width is fixed in the header |
| `height` | 224 |
| `pitch_bytes` | Distance between rows; at least `width * 4`. Only `width * 4` bytes of each row are defined |
| `start_tick` | Start tick of line 0 of the field |
| `end_tick` | Start tick of line 224 of the same field (first blank line), i.e. `field_index * selected_field_ticks + 224 * 3420` |
| `sequence` | Field index from zero since cold init |
| `dropped` | Fields superseded inside one run call (see below) |
| `flags` | Bit 0 is `GW_VIDEO_FIELD_FLAG_ODD` (1 = odd field, 0 = even or first field); every other `flags` bit is zero |
| `reserved` | Zero |

Pixel layout is defined byte-wise (a Genewhip convention, D-28): each pixel is one
`uint32_t` holding `0x00RRGGBB` in host byte order. In memory the bytes are B, G, R,
0x00 on little-endian hosts and 0x00, R, G, B on big-endian hosts. Rows are
`pitch_bytes` apart.

### Selected raster and transfer schedule

The selected profile supplies the field length: NTSC-U/J is 262 lines and
896,040 ticks; PAL-E is 313 lines and 1,070,460 ticks. A field publishes at the
start of line 224, the first blank line, so `end_tick = field_index * field_ticks +
224 * 3420`; the descriptor remains 224 lines high for both profiles. The run
result's `actual_tick` is the instruction-boundary tick. `overshoot_ticks` is
`max(actual_tick - requested_tick, 0)`, while a field stop reports
`actual_tick - end_tick` and can overshoot the publish tick.

The V28 vertical counter uses NTSC ranges `0x000..0x0ea`, `0x1e5..0x1ff`
(262 lines), and PAL ranges `0x000..0x102`, `0x1ca..0x1ff` (313 lines), then
projects the low byte. The PAL jump is between lines 258 and 259 and wraps at line 313.
The Sega software manual's 312-line PAL table remains a documented disagreement;
the model does not resolve its mode or counting boundary. H32 and H40 keep the
existing 16/166 and 18/204 access-slot tables. Those slots pace FIFO and DMA
through active/blank and field-wrap edges; slot spacing and the shared transfer
schedule remain model-scoped approximations.

The implemented display contract is Mode 5 V28, 224 active lines, H32/H40, and
the existing interlace-mode-2 model. V30, interlace mode 1, and the prohibited
LSM 10 stop as unsupported. Mid-line V increments and exact hardware transfer
contention remain unknown. The typed PAL admission notice reports a Europe
declaration or a selected PAL E profile; it does not select timing or mean the
selected E profile is unready. Explicit U remains NTSC-U even for E-declared
content.

The call returns `GW_ERROR_EMPTY` before the first completed field after load or cold
init, `GW_ERROR_ARGUMENT` for NULL arguments and `GW_ERROR_VERSION` for a wrong
`struct_size`/`version`; outputs stay unchanged on any failure. The pixel pointer is
valid until the next `gw_run_until`, `gw_load_rom`, `gw_cold_init`, `gw_console_reset`
or `gw_destroy` on that machine.

### Run requests and `dropped` (D-27)

- Field-stop request (`gw_run_result.flags == 0`, the default): the call returns
  `GW_STOP_FIELD_COMPLETE` at the first safe boundary at or after `end_tick`.
  `overshoot_ticks` is then `actual_tick - end_tick`. If the target precedes the field
  end, the stop reason is `GW_STOP_TARGET`.
- Run-to-target request (`GW_RUN_CONTINUE_PAST_FIELD`): the call runs to the target
  and keeps only the newest field. `dropped` grows by the number of fields completed
  in that call minus one.
- `dropped` is a host observation. Machine state (CPU, RAM, ticks, published pixels
  for a given sequence) never depends on the request type or on how a run is split.
- Unknown flag bits return `GW_ERROR_ARGUMENT` before any mutation.

## Observation contract (API 8)

`gw_get_observation(const gw_machine *machine, gw_vdp_observation *observation)`
copies a bounded, versioned VDP snapshot that `gw_peek_memory` cannot reach. It is
const, copy-out, allocation-free and observation-only: it never advances time,
never mutates machine state and never changes the execution digest. It is valid
before a load, reporting `has_field` 0. `struct_size` must equal
`sizeof(gw_vdp_observation)` (480 bytes) and `version` must equal
`GW_API_VERSION`; a mismatch returns `GW_ERROR_VERSION` before any field is
written, NULL arguments return `GW_ERROR_ARGUMENT`, and both leave the caller's
output byte-unchanged.

| Field | Meaning |
|---|---|
| `has_field` | 1 after the first completed field since cold init/load, else 0 |
| `display_enabled` | Register 1 bit 6 (display enable) |
| `mode` | `GW_OBSERVATION_MODE_H32` (1) or `GW_OBSERVATION_MODE_H40` (2) from register 12 bit 0 |
| `plane_a_base`, `plane_b_base`, `window_base`, `sat_base`, `hscroll_base` | The exact renderer base masks: `(reg2 & 0x38) << 10`, `(reg4 & 0x07) << 13`, `(reg3 & (H40 ? 0x3c : 0x3e)) << 10`, `(reg5 & (H40 ? 0x7e : 0x7f)) << 9`, `(reg13 & 0x3f) << 10` |
| `status_flags` | `GW_OBSERVATION_STATUS_*`: sprite overflow, sprite collision, VINT pending, HINT pending; PAL is always clear on the NTSC profile |
| `field_sequence` | Sequence of the newest completed field; 0 before the first |
| `registers` | Full 24-register file as `uint32_t` |
| `cram`, `vsram` | Full 64-word CRAM and 40-word VSRAM copies |
| `fifo_count`, `dma_mode` | Diagnostic extras: current FIFO occupancy and `GW_VDP_DMA_IDLE`/`68K`/`FILL`/`COPY` |
| `sprite_visited` | Sprite entries examined by the traversal loop (bounded to 64 H32 / 80 H40 per line) |
| `sprite_drawn` | Sprites that wrote at least one opaque pixel |
| `sprite_clipped` | Sprites affected by the per-line entry limit, the pixel budget, horizontal off-screen clipping, or an X = 0 entry; counted once per sprite even when several causes apply |
| `sprite_overflow_lines` | Lines on which the entry limit or pixel budget was exceeded (once per line) |
| `sprite_collision_pixels` | Opaque sprite pixels that landed on an already-owned pixel |
| `plane_a_pixels`, `plane_b_pixels` | Pixels whose plane A or plane B layer index is nonzero (the window replaces plane A where it covers) |
| `sprite_pixels` | Pixels whose sprite layer index is nonzero (operator colours included) |
| `display_enabled_lines`, `display_disabled_lines` | Active lines rendered with register 1 bit 6 set or clear |
| `field_parity` | `front_sequence` bit 0: 0 = even or first field, 1 = odd field; sampled at query time |
| `display_height` | 224 (`GW_ACTIVE_LINES`) for every field; constant |
| `vint_pending`, `hint_pending` | Live 1/0 mirrors of the VINT and HINT pending flags at query time |
| `vint_counter` | Ticks remaining until the scheduled VINT at query time: nonzero between the line-224 schedule and the due tick, 0 when none is scheduled |
| `hint_counter` | Lines until the next HINT at query time; reads 0 between the expiry and `hint_tick` and the reloaded value after the due tick |
| `hv_h`, `hv_v` | Live HV counter H and V bytes at query time from `gw_vdp_hv_word` |
| `sprite_overflow_entries` | Entries dropped by the per-line sprite entry limit in the newest completed field, latched at publish |
| `dma_bytes_remaining` | Fill or copy bytes still to deliver at query time; 0 when idle |

The eleven render/sprite counters are per field. They are reset to zero when
line 0 renders and latched at `gw_render_publish`, so a query always describes
the newest completed field, never a partial one. `sprite_overflow_entries`
follows the same rule and counts only entries dropped by the per-line entry
limit; pixel-budget clipping stays in `sprite_clipped`. The timing, HV and DMA
observables (`vint_pending`, `hint_pending`, `hint_counter`,
`hv_h`, `hv_v`, `dma_bytes_remaining`) are sampled at query time from
already-hashed execution state, while the counters are latched. `vint_counter`
is the live countdown to the scheduled VINT: it is nonzero from the line-224
schedule until the due tick and 0 when no VINT is scheduled. `hint_counter` reads
0 during the window between the HINT expiry and its sub-line due tick, and the
reloaded register-10 value after the due tick. `reserved[8]`
remains the last field and must be zero. Cold init/load clears the counters;
console reset preserves them, matching the diagnostics policy. The idle-field
fast-forward skips fields without rendering them, but every skipped field would
render identically to the fully simulated field that follows, so the latched
counters stay chunk-invariant. Each count is a bounded integer: visited, drawn
and clipped are at most 224 * 80, and every pixel counter is at most 224 * 320,
so no `uint32_t` can wrap in one field.

The session JSON (`gw_session_print_observation`) emits the same ten API 8
fields as integers inside its `vdp` object: `field_parity`, `display_height`,
`vint_pending`, `vint_counter`, `hint_pending`, `hint_counter`, `hv_h`, `hv_v`,
`sprite_overflow_entries` and `dma_bytes_remaining`. The integer
`vdp.vint_pending` and `vdp.hint_pending` mirror the `vdp.status` booleans, and
each value is a pure read of the struct field above. The addition is additive
under `genewhip-observation-v1`: the schema string and every existing key are
unchanged, and a frozen record without the ten keys still classifies.

The observation block is excluded from the private execution digest
(`src/state_digest.c`), which continues to hash `sprite_flags` because that bit
state already affects execution. The public single-thread-per-instance rule is
unchanged: callers serialize access to one instance; independent instances may be
queried concurrently.

Writes to registers 6, 8, 9 and 14 change the raw digest through the
register-file hash in `src/state_digest.c`, but they cannot change a published
pixel, a field counter, the sprite flags or the status and HV words: no renderer
or execution path reads those four bytes. The `reg6-8-9-14-inert` contract proves
both halves, comparing rendered behavior and a copy normalized on exactly those
four bytes without weakening the digest.

## Evidence status by behavior

Model conformance is not hardware truth; emulator output is a hypothesis only and is never a constant, a pass oracle or a denominator entry. Only `primary` sources and measured `measured-secondary` sources back a modeled or declared-approximate row; every other behavior stays declared. The machine-checked ledger is [`evidence/vdp_sources.json`](../evidence/vdp_sources.json), validated by `tests/evidence/vdp_sources_contract.py`; the behavior ids below are copied verbatim from it.

| Behavior id | Authority class | Status | Reason |
|---|---|---|---|
| `plane-size-code-2` | primary | declared-unknown | Register 16 code `1 0` is PROHIBITED; Genewhip reads it as 32 cells because no hardware behavior is documented |
| `hscroll-mode-1` | primary | declared-unknown | Register 11 HSCR = 1 is PROHIBITED; Genewhip reads it as full-screen scroll |
| `cram-levels` | unknown | declared-unknown | The 15-level table and S/TE indexing are an authored Genewhip convention (A5), not measured DAC output |
| `shadow-highlight-operators` | measured-secondary | declared-approximate | The operator roles come from a community summary; the analog intensity curve is a separate authored convention |
| `sprite-line-limit` | primary | declared-approximate | The manual's status text conflicts (16/20 versus 17/21), so the line limit stays approximate |
| `sprite-pixel-budget` | measured-secondary | declared-approximate | A community summary states the budget; the exact dot-overflow cut is not measured |
| `sprite-partial-pixel-budget` | unknown | declared-unknown | The leftmost-columns clipping rule is authored |
| `sprite-cache` | measured-secondary | modeled | Y/size/link are cached write-through, X and pattern stay live, a register-5 change does not reload the cache and a copy bypasses it (gendev t=1291) |
| `sprite-evaluation-order` | unknown | declared-unknown | Select-at-tail and fetch-at-head is an authored Genewhip model order; no retrieved source measures traversal phase order and the exact H-border positions of both taps are unknown |
| `sprite-x0-masking` | unknown | declared-unknown | The X = 0 rule is community-measured, but no admitted pixel oracle backs the drawable-count reading of "first" |
| `sprite-cache-copy-mechanism` | unknown | declared-unknown | Only the coarse copy-bypasses-cache rule is modeled; the per-entry corruption mechanism is unknown |
| `sprite-overflow-pixel-source` | unknown | declared-unknown | The pixel limit does not set SOVR in Genewhip; whether hardware's pixel limit does is unresolved, with both candidates recorded |
| `sprite-cache-erratic` | unknown | declared-unknown | H32 entries 64-79 and lists of 80 or more entries stay unresolved; the 64/80 bound is what Genewhip does, not measured behaviour |
| `access-slots` | measured-secondary | declared-approximate | The model's 166/204 slot table is a model-scoped one-slot reservation; the measured record reports 167+4/205+5 VBlank external slots and the manual reports 167/205 transfer bytes |
| `slot-spacing` | unknown | declared-unknown | Even slot spacing is a model-scoped choice, not a measured schedule |
| `dma-fill-rate-current` | primary | declared-approximate | Technical Overview p.45 records fill 15/166 H32 and 17/204 H40; the model's one-slot cost gives 16/166 and 18/204, so active is one above the manual while VBlank matches |
| `dma-copy-rate-current` | primary | modeled | Technical Overview p.45 records copy 8/83 H32 and 9/102 H40; two slots per copy byte give exactly those values |
| `dma-capacity-manual` | primary | modeled | The p.45 DMA Transfer Capacity table is encoded as `GW_VDP_DMA_CAPACITY_*`; the model's 166/204 slot table remains the sole pacing authority |
| `dma-contention` | unknown | declared-unknown | Data-port and new-command contention is a model choice |
| `dma-length-zero` | unknown | declared-unknown | A zero-length DMA transfers nothing in Genewhip; the hardware meaning is unknown (A10) |
| `vint-band` | primary | declared-approximate | The manual's 14.7 usec interval converts to about 789 master ticks; the exact tick inside it is unknown |
| `vint-tick` | emulator-derived | declared-unknown | The 770 (H32) / 788 (H40) tick is an emulator-derived hypothesis; the exact tick stays unknown and it is never a pass oracle |
| `hint-tick` | measured-secondary | declared-approximate | The H 0x86/0xA6 measurement is secondary; the tick conversion through the linear H map is model-scoped |
| `hv-v-map` | measured-secondary | modeled | The line-based V sequence is anchored at the measured bytes; the mid-line increment is recorded but not implemented |
| `hv-h-map-between-anchors` | measured-secondary | declared-unknown | The linear interpolation between measured H-counter anchors is a model choice |
| `hv-v-interlace-field` | primary | declared-approximate | Only the documented interlace field bit is modeled; the exact external interlace V sequence is unknown |
| `line-224-race` | unknown | declared-unknown | The line-224 HINT/VINT hardware race is authored; the hardware outcome is unknown |
| `line-event-order` | unknown | declared-unknown | The per-line event order is an authored model order, not hardware evidence |
| `hblank-window` | unknown | declared-unknown | The linear HBLANK map is model-scoped |
| `lcb` | measured-secondary | modeled | Register 0 bit 5 blanks x=0..7 after composition; the stale-line explanation is inferred and the eight-pixel width is a Genewhip convention |
| `display-edges` | primary | modeled | The 224/262 field structure is documented; the linear tick map and the exact HBLANK tick stay model-scoped |
| `reg6-8-9-14-inert` | primary | modeled | Registers 6, 8, 9 and 14 are documented all-zero and have no reader in the renderer or execution path; the raw digest still hashes them |
| `window-matrix` | primary | modeled | The left/right and top/bottom regions and the union are documented; the matrix is proved from rendered pixels |
| `window-h40-base-bit1` | primary | modeled | WD11 is ignored in H40 and kept in H32, as the register description states |
| `interlace-mode-2` | primary | modeled | Two 224-line fields sample 16 source rows per 8x16 cell (448 distinct source lines); there is no 448-line descriptor, and the mode-2 window mapping is model-scoped |
| `interlace-mode2-status-odd` | primary | modeled | Status bit 4 (ODD) is documented; it is set only in the latched interlace-2 mode on an odd field |
| `interlace-mode2-sprite-y` | emulator-derived | declared-unknown | Bits 9-1 (Y+2 is one field line) come from community/emulator reports; the absolute origin and the pattern base are model choices |
| `interlace-mode2-vsram-bit0` | emulator-derived | declared-unknown | Bit 0 is ignored under the locked decision; Technical Overview p.50 describes an 11-bit effective V scroll, so the conflict stays open |
| `interlace-mode2-hscroll` | emulator-derived | declared-unknown | One entry per frame-line pair is community-derived; the per-field index is unchanged and cell-mode grouping is model-scoped |
| `interlace-mode2-midframe` | unknown | declared-unknown | A mid-field LSM change keeps the latched mode; the hardware outcome is unknown |
| `vsram-past-40` | unknown | declared-unknown | Entries 40 and above read 0 by Genewhip convention; not hardware evidence |

## Timing model

The desktop host defaults to AUTO and paces from the selected field tuple. API 13
exposes the decoded selection through `gw_get_timing`: AUTO can select E and report
the PAL tuple. Host field periods use the floored integer nanosecond conversion of
`field_ticks * 1,000,000,000 / master_hz`; this deadline does not alter the guest's
integer tick targets. A successful content replacement refreshes the host period.
Selected E is ready at every supported audio rate (`8000..192000 Hz`); rate zero
also remains a ready, silent configuration. A Europe declaration loaded under explicit U still carries
`GW_LOAD_FLAG_REGION_PAL_NOTICE`; the PAL status bit
(`GW_OBSERVATION_STATUS_PAL`) remains clear on the running NTSC-U profile. The
typed notice is not a timing selector or
a speed-correctness claim. The historical 312/313-line source disagreement remains
unknown; the supported V28 model follows the 313-line target.

- Stopped CPU (plan 02-18): while the CPU is in STOP, time advances to the next of the
  next line boundary, a scheduled VINT or HINT, the next queued event and the run target,
  so fields keep publishing and a VINT or HINT above the mask wakes the CPU. When no VDP interrupt can
  wake it and the request is run-to-target, the whole span is one advance (idle fields are
  fast-forwarded).
- Lines are 3420 master ticks; a field has 262 lines (NTSC) = 896,040 ticks or
  313 lines (PAL-E) = 1,070,460 ticks. Lines 0 to 223 are active and the field
  publishes at the start of line 224 (first blank line).
- Each line renders from VDP state sampled at its line-start tick (D-19). The VDP is
  advanced to bus time before every port access and at every CPU boundary, so results
  do not depend on how a run is split.
- Tick 0 is line 0 of field 0 after cold init. Console reset keeps the tick timeline
  and the raster phase (assumption A1). Line 0 at tick 0 renders from power-on
  registers, so field 0 reports width 256 unless a register write precedes it.
- Width is latched at line 0 of each field; a change takes effect on the next field.
- Data-port writes queue in a 4-entry FIFO (D-20) capturing code and address at
  enqueue; each lands at a modeled external-access slot tick. A write to a full FIFO
  holds the CPU until the oldest entry lands.
- Console reset (assumption A8) clears VDP registers, command latch, FIFO and DMA state
  and keeps VRAM, CRAM, VSRAM and the completed field.

### Write FIFO and DMA (plan GW-02-08, D-20, D-21)

One slot table paces everything the VDP does on behalf of the guest. It is the evenly
spaced external-access slot table above; slot `k` of `n` on a line is at
`line_start + k * 3420 / n`. No rate is taken from, or checked against, a reference
emulator, and Genewhip's table is authored independently.

- **FIFO.** A data-port write queues an entry holding its code, address and data at
  enqueue; each lands at the next access slot after the previous entry. A write to a
  full FIFO holds the CPU, through bus time, until the oldest entry lands, so occupancy
  never exceeds four. The status register shows FIFO empty (`0x200`) and full (`0x100`).
  Blanking has far more slots per line than active display, so the same burst that fills
  the FIFO in active display does not in blanking.
- **DMA command.** A control-port command with CD5 set and register 1 M1 set starts a
  DMA kind chosen by register 23 bits 7-6: `0x` 68000-to-VDP transfer (VRAM code `0x21`,
  CRAM `0x23`, VSRAM `0x25`), `10` VRAM fill (code `0x21`), `11` VRAM copy (code `0x30`).
  Length is registers 19/20; a 68000 source is registers 21/22/23 (bit 6 of register 23 is
  source word-address bit 22). A mismatch between register 23 and the command code and DMA
  with a read code stop with `GW_STOP_UNSUPPORTED_ADDRESS` and the control-port address as
  `fault_address`. With M1 clear a CD5 command starts no transfer but still updates the
  address and code registers; the access code keeps CD4..CD0 (only CD5 is gated), so normal
  transfer codes become their VRAM/CRAM/VSRAM access and CD4-bearing copy codes remain
  unmodeled and stop (Charles
  MacDonald, genvdp.txt §11: nothing happens when a DMA command is sent with M1 clear;
  SpritesMind VDP internals t=1291: control-port writes still update the command and
  address registers, only CD5 is gated; Genesis Plus GX is a behavioural check). Games use
  this to re-point the VDP after a transfer: Alisia Dragoon re-issues its VRAM DMA command
  with M1 clear and then writes one data word (v0.7 alisia-vdp-control-latch).
- **68000-to-VDP transfer.** The CPU is halted for the whole transfer: words are delivered
  at consecutive access slots (two per VRAM word, one per CRAM or VSRAM word), every line
  elapsing during the halt still renders from the VRAM contents at its start tick, and
  bus time ends at the last delivery. Source words are fetched through the bus mapping
  checks (`gw_bus_span`) without adding bus ticks: only ROM within its loaded size and
  work RAM are mapped, and any other source stops with `GW_STOP_UNSUPPORTED_ADDRESS` and
  the source byte address as `fault_address`, never reading out of bounds. The 23-bit word
  source increments in its low 16 bits only, so it wraps inside its 128 KiB block. A VRAM
  destination at an odd address stays fail-closed like a data-port write.
- **Fill.** The command only arms the fill. The data-port write that follows lands as an
  ordinary VRAM word through the FIFO; the high byte of that word then fills `length`
  bytes from the next address, stepping by register 15, one byte per slot. That gives
  H32 16 active / 166 blank and H40 18 / 204 bytes per line; Technical Overview p.45
  records fill 15/166 and 17/204, so VBlank matches exactly and active is one byte higher
  (declared-approximate, ledger row `dma-fill-rate-current`). The CPU keeps
  running and the status DMA bit (`0x02`) is set until the last byte lands. Any other
  command disarms an unstarted fill.
- **Copy.** The command itself starts a copy of `length` VRAM bytes from the byte address in
  registers 21/22 to the command address, destination stepping by register 15, two slots
  per byte. That gives H32 8 active / 83 blank and H40 9 / 102 bytes per line, exactly the
  Technical Overview p.45 values (ledger row `dma-copy-rate-current`). The CPU keeps
  running and the DMA bit is set while it runs.
- **Contention (model-scoped).** While a fill or copy is running, a data-port write or read
  and a new DMA command hold the CPU until it finishes. Hardware behaviour here is not
  independently sourced and the seam reports it `unknown`. Length 0 transfers nothing in
  Genewhip; the hardware meaning is likewise `unknown` (assumption A10).

### Timing constants

| Constant | Value | Source or class |
|---|---|---|
| Line length | 3420 master ticks | gendev t=519 hardware video measurements |
| Lines per field | 262 (224 active) | Sega documentation, NTSC raster |
| Access slots per line, H32 | 16 active / 166 blank | model-scoped 166 external-access slots; the measured record reports 16 active and 167+4 VBlank external slots, and Technical Overview p.45 reports 167 memory-to-VRAM transfer bytes |
| Access slots per line, H40 | 18 active / 204 blank | model-scoped 204 external-access slots; the measured record reports 18 active and 205+5 VBlank external slots, and Technical Overview p.45 reports 205 memory-to-VRAM transfer bytes |
| Slot spacing within a line | even | model-scoped approximation, not a measured schedule |
| 68000-to-VDP transfer rate, bytes per line | H32 16 active / 166 blank, H40 18 / 204 (`GW_VDP_DMA_RATE_*`) | Technical Overview 1.00 p.45 (digest-bound, ledger row `dma-capacity-manual`) records memory-to-VRAM 16/167 H32 and 18/205 H40; the plus-one VBlank difference is definitional (transfer bytes versus external-access slots) and no slot count changes |
| 68000-to-VDP slot cost per word | VRAM 2 slots (two byte accesses); CRAM and VSRAM 1 slot (`GW_VDP_DMA_COST_*`) | VRAM word = two byte accesses per the same measurements; CRAM/VSRAM one slot per word is Genewhip-authored, model-scoped |
| VRAM fill rate | 1 slot per byte: H32 16 active / 166 blank, H40 18 / 204 | Technical Overview p.45 records fill 15/166 H32 and 17/204 H40; VBlank matches exactly and the minus-one active difference is declared-approximate (`dma-fill-rate-current`) |
| VRAM copy rate | 2 slots per byte: H32 8 active / 83 blank, H40 9 / 102 | Technical Overview p.45 records copy 8/83 H32 and 9/102 H40; the model matches exactly (`dma-copy-rate-current`) |
| FIFO depth | 4 | Sega documentation |
| VINT assertion tick, `GW_VDP_VINT_OFFSET_TICKS_H32` / `_H40` | 770 ticks into line 224 (H32), 788 (H40) | model-scoped; the exact tick is `unknown`. The documented 14.7 usec interval (SDM v2 p.15) is about 789 master ticks, and the model asserts at the start of that band. Genesis Plus GX 770/788 is an emulator-derived hypothesis, Eke's gendev t=787 pending VINT is at HC 0x02 and Charles MacDonald's recalled genvdp.txt value is roughly HC 0x08; the conflict is recorded, not resolved |
| HINT due tick, `GW_VDP_HINT_OFFSET_TICKS_H32` / `_H40` | 2680 ticks (H32, HC 0x86), 2690 (H40, rounded HC 0xA6), with a latched register-10 reload | measured H point (gendev t=787, Eke); the tick conversion through the linear H map is model-scoped. The floor H map reports HC 0xA5 at 2690 |
| HINT counter | expiry on lines 0..224, fire at the sub-line due tick, reload from register 10; reload on lines 225..261 | assumption A3, community hardware observation (SpritesMind forum posts, Sega Retro VDP article); the sources disagree on the exact line range, so absolute counts are `REF-derived` in the seam |
| Interrupt entry | 44 clocks = 308 ticks, fixed | MC68000UM exception timing "Interrupt 44(5/3)" with a 4-clock acknowledge cycle; acknowledge variability is not modeled (A11) |
| HBLANK window | last `(total - active) / total` of the line, H32 342/256 and H40 420/320 pixels | pixel counts per Charles MacDonald, genvdp.txt (recalled, not re-read); linear map onto ticks is model-scoped |
| HV counter V | `0x00..0xEA` then `0xE5..0xFF` over the 262 NTSC lines; exact anchors `0xEA` on line 234, `0xE5` on line 235 and `0xFF` on line 261 | MacDonald, genvdp.txt (recalled) and gendev t=768 (measured-secondary); the mid-line V increment at H `0x85`/`0xA5` is recorded as an anchor but is not implemented in Phase 31. The interlace field bit (V low bit: 0 even field, 1 odd field) follows Technical Overview p.35; the exact external interlace V sequence is `unknown` |
| HV counter H | H32 `0x00..0x93,0xE9..0xFF`, H40 `0x00..0xB6,0xE4..0xFF`, exact measured bytes at every anchor and jump tick, linear between anchors | anchors measured-secondary (gendev t=768); the between-anchor interpolation is model-scoped. The real value at an arbitrary tick is unknown, so the seam reports it as `unknown` |
| CRAM channel table | 15 levels; normal `2 * v`, shadow `v`, highlight `v + 7` | Genewhip convention (assumption A5), not a measured curve |

#### DMA Transfer Capacity (Technical Overview 1.00 p.45)

| Transfer | H32 active | H32 VBlank | H40 active | H40 VBlank | Model bytes per line |
|---|---|---|---|---|---|
| Memory to VRAM, manual | 16 | 167 | 18 | 205 | H32 16 / 166, H40 18 / 204 (`GW_VDP_DMA_RATE_*`) |
| VRAM fill, manual | 15 | 166 | 17 | 204 | H32 16 / 166, H40 18 / 204 (one slot per byte) |
| VRAM copy, manual | 8 | 83 | 9 | 102 | H32 8 / 83, H40 9 / 102 (two slots per byte) |

The manual table and the model's 166/204 slot table differ in exactly two cells in
both widths: memory VBlank is plus one and fill active is minus one. Every other cell
matches, and no slot count changes.

The 770/788 VINT tick is recorded `emulator-derived` and declared `unknown`, so it is
never a pass oracle; otherwise no constant is attributed to a reference emulator and
Genesis Plus GX is a behavioural reference only.

### Display-edge regions

One private helper, `gw_vdp_region`, is the single source of the display-edge
arithmetic behind `slots_for_line`, `status_word` and the render/publish
classification in `gw_vdp_line_step`. Every span is field-relative, in master ticks,
and inclusive at both endpoints. The vertical spans repeat every field; the horizontal
spans repeat identically in the next field.

| Region | Start (inclusive) | End (inclusive) |
|---|---|---|
| `GW_VDP_REGION_ACTIVE_LINES` | 0 | `GW_ACTIVE_LINES * GW_LINE_TICKS - 1` = 766079 |
| `GW_VDP_REGION_VBLANK` | `GW_ACTIVE_LINES * GW_LINE_TICKS` = 766080 | `GW_FIELD_TICKS - 1` = 896039 |
| `GW_VDP_REGION_ACTIVE_DOTS` (line `f`) | `f * 3420` | last offset whose `offset * total < active * 3420`; H32 line 0 ends at 2559, H40 at 2605 |
| `GW_VDP_REGION_HBLANK` (line `f`) | first offset whose `offset * total >= active * 3420`; H32 line 0 starts at 2560, H40 at 2606 | `f * 3420 + 3419` |

`total`/`active` are the H32 342/256 and H40 420/320 pixel counts and the line-to-tick
mapping is linear. The exact HBLANK tick therefore remains model-scoped
(`hblank-window`); this table does not promote pixel-level HBLANK timing.
`tests/devices/display_region_contract.c` pins the endpoints and the line-223/224/225
classification from independent literals.

### CRAM to XRGB8888

A CRAM word is `0000 BBB0 GGG0 RRR0`: R from bits 3-1, G from 7-5, B from 11-9. Each
3-bit value `v` maps to level `{0,27,49,71,87,103,119,130,146,157,174,190,206,228,255}[2 * v]`.
The backdrop is CRAM entry `register 7 & 0x3F`.

### Shadow and highlight (plan GW-02-19, D-28)

Setting register 12 bit 3 (S/TE) turns shadow/highlight on. The core resolves it to final
XRGB8888 itself; the host never sees an intensity. **The table is a Genewhip convention
(assumption A5), not measured hardware DAC output.** The same 15-level table is indexed by
intensity: normal `level[2v]`, shadow `level[v]`, highlight `level[v + 7]` (so highlight of
channel value 7 is 255, and black stays black when shadowed). Strictly, shadow < normal for
`v >= 1` and normal < highlight for `v <= 6`; at the endpoints the levels coincide.

With S/TE set, per pixel:

| Winning layer | Intensity |
|---|---|
| high-priority plane or sprite pixel | normal |
| low-priority plane or sprite pixel, and the backdrop | shadow |
| sprite pixel of palette 3 colour 14 (highlight operator) | not drawn; moves the pixel below up one step: shadow becomes normal, normal becomes highlight |
| sprite pixel of palette 3 colour 15 (shadow operator) | not drawn; the pixel below becomes shadow |

Operator sprites follow the usual sprite rules (link order, limits, first drawn wins, the
collision flag) and take effect on whatever lies below them. With S/TE clear, palette 3 colours
14 and 15 are ordinary colours. The operator colours and the priority rule follow the community
description in plutiedev; per-priority sprite shadowing and operator interaction with sprites
below are conventions chosen here and not independently verified.

`cram_expansion` (a Genewhip convention test, not hardware evidence) renders in-memory ROMs
through the public video output and checks exact black (`0x0000`) and white (`0x0EEE`), the
table ordering for every channel value, and each row of the table above. The raster toy turns
S/TE on at handler run 80; `raster_toy_planes` samples field 81 in full and requires pixels of
both shadow and normal intensity.

## Unsupported modes (D-23)

At each line render point (lines 0 to 223) the core stops with
`GW_STOP_UNSUPPORTED_STATE` instead of approximating when the guest has programmed:
V30 (register 1 bit 3), interlace mode 1 (register 12 LSM 01), the prohibited LSM 10
(register 12 bits 2-1 = 10), mismatched RS0/RS1 (register 12 bits 7 and 0), or a
display-enabled non-Mode-5 setting (register 1 bit 6 set, bit 2 clear). LSM 11 runs as
interlace mode 2. The stop is sticky until reset/load and
`fault_address = 0x80000000 | (register << 8) | value` (bit 31 is never a 24-bit bus
address). Transient writes between render points do not stop.

The V30 stop applies under PAL-E as well as NTSC: a PAL title that selects the
240-line mode stops the machine.

### Interlace field descriptor decision (Phase 30)

The descriptor is per-field 224 lines with an explicit parity flag. Each field is a
frame at 224 lines and there is no 448-line descriptor; `gw_video_field.height` stays
224 and `GW_FIELD_TICKS` stays 896040. `gw_video_field.flags` bit 0 is
`GW_VIDEO_FIELD_FLAG_ODD` where 1 means an odd field and 0 means an even or first
field, and all other flag bits stay zero. `gw_vdp_observation.field_parity` and
`display_height` mirror the same published field. The first completed field
(sequence 0) is even. Frontends keep per-field 224-line buffers and no consumer
needs a 448-line allocation.

Scope: the `mode_ok` gate now admits interlace mode 2, and interlace mode 2 runs as
two 224-line fields with an explicit parity flag. Each 8x16 cell is two 8-row tiles,
and a field line samples source row `2*(field_row & 7) + parity`, so the two fields
read complementary rows of the same 64-byte cell for 448 distinct source lines. Sprite
Y uses bits 9-1 (Y+2 is one field line, Y+1 does not move), a two-cell-tall sprite
reads every tile through the source row including the whole-sprite V-flip, VSRAM bit 0
is ignored, status bit 4 (ODD) is set on an odd field, and each per-line hscroll entry
covers the two field lines of a frame-line pair (the per-field index is unchanged).
VSRAM bit 0 conflicts with Technical Overview p.50, which describes an 11-bit effective
V scroll; the ignored bit is the locked model rule and stays declared-unknown. The
window matrix stays non-interlaced and the mode-2 window mapping is model-scoped.
The field's interlace mode is latched with the line-0 selection at the tail of line 261,
so the select and draw taps share one mode for the field; a change during vblank takes
effect on that field's line 0. Interlace mode 1 is a follow-on rather than part of ILACE-02. Ledger behavior ids
`interlace-stop`, `interlace-mode-2`, `interlace-mode2-status-odd`,
`interlace-mode2-sprite-y`, `interlace-mode2-vsram-bit0`, `interlace-mode2-hscroll`
and `interlace-mode2-midframe`; sources Technical Overview p.24, p.69-70, p.54, p.50,
p.19 and p.35.

## Ports (plan GW-02-03)

- Data port (`0xC00000`, mirror `0xC00002`): word and long accesses (a long is two word
  transfers). Reads need a read code (VRAM, CRAM or VSRAM); the CPU first waits, in
  emulated ticks, until the FIFO has drained. Each access applies the register-15
  auto-increment with 16-bit wrap. CRAM and VSRAM ignore address bit 0; VSRAM entries
  40 and above read 0 (a defined Genewhip value, class `unknown` in the seam).
- Control port (`0xC00004`, mirror `0xC00006`): writes as before. Reads return the
  status word: FIFO empty `0x200`, FIFO full `0x100`, VINT `0x80` (set from the VINT
  assertion until acknowledgement, see Interrupts), sprite overflow `0x40` and collision `0x20` (cleared by the read),
  VBLANK `0x08` (line 224 and later, or display disabled), HBLANK `0x04` (model-scoped
  window, see the constants table), DMA `0x02` (set while a fill or copy runs), PAL `0x01`
  (0 on the NTSC profile). Bits 15-10 read 0.
- HV counter (`0xC00008..0xC0000F`): word reads only; see the constants table.
- Any data, status or HV read clears a pending first command word. Whether hardware
  does this is not stated in the cited documentation; the behavior follows the reference
  emulator and the seam labels it `REF-derived`.

## Unmodeled VDP accesses

Byte accesses, malformed DMA commands (register 23 disagreeing with a CD5 code, or a
read code with M1 set), undefined command codes, data reads under a write code, data
writes under a read code, odd-address VRAM word accesses and writes to the HV range stop with
`GW_STOP_UNSUPPORTED_ADDRESS` and the bus address as `fault_address`. A long access at
`0xC00006` also touches `0xC00008`, so it behaves as the hardware address map implies.

## Seam diagnostics

Seam ROMs live in `tests/devices/roms/`, are assembled by the pinned GNU Binutils 2.47
`m68k-elf-as` (`scripts/fixtures/build-original-roms.sh`), and are admitted as
`original-rom` rows in `fixtures/manifest.json`. `gw_seam_runner` runs a ROM to a tick
through the public API and prints a work-RAM window; `seam_check.py` judges it against
`NAME.expect.json`, which is authored from the cited documentation and never from
Genewhip output. Outcomes are `pass`, `fail`, `unknown`, `unsupported` and
`infrastructure-error` over a fixed denominator; oracle classes are `documented`,
`REF-derived` and `unknown`. A `REF-derived` pass is reported under its own class and is
not documented hardware evidence. `vdp_ports_seam_negative_control` flips one expected
byte of the first documented case and requires exactly that case to fail with `mismatch`.
Any unsupported stop marks every case `unsupported`.

The `ports` seam (13 cases):

| Case | Class | Basis |
|---|---|---|
| `vram-write-readback` | documented | plutiedev vdp-commands; Sega manual data-port read |
| `cram-write-readback` | documented | plutiedev vdp-commands; CRAM word format |
| `vsram-write-readback` | documented | plutiedev vdp-commands |
| `autoincrement-4` | documented | plutiedev vdp-registers, register 15 |
| `port-mirrors-c00002-c00006` | documented | plutiedev vdp-setup, vdp-commands |
| `status-fifo-empty-dma-pal` | documented | Sega manual status layout (mask `0x0203`) |
| `status-via-c00006` | documented | control-port mirror (mask `0x0203`) |
| `status-vblank-display-disabled` | REF-derived | reference emulator; manual defines VB only for vertical blanking |
| `latch-cleared-by-status-read` | REF-derived | reference emulator; plutiedev is silent |
| `status-upper-bits-and-hblank` | unknown | undocumented bits and Genewhip instruction timing |
| `hv-counter-word` | unknown | depends on Genewhip instruction timing |
| `vsram-entry-40-read` | unknown | undocumented past 40 entries |
| `completion-marker` | documented | ROM control flow reached the final store |

The FIFO-full status bit, which no `ports` case asserts, is covered by the `fifo` seam below.

The `fifo` seam (`genewhip-seam-fifo-v1`, 7 cases; tests `vdp_fifo_seam` and its negative
control). Its authored expectations assert orderings and relationships, never absolute
slot positions or instruction counts:

| Case | Class | Basis |
|---|---|---|
| `fifo-burst-order` | documented | plutiedev vdp-commands; Sega documentation: queued writes keep order |
| `fifo-full-flag-in-burst` | documented | Sega status bit 8; gendev t=851 slot rates: a sustained burst outruns the slots (mask `0x0100`) |
| `fifo-empty-flag-after-wait` | documented | Sega status bits 9 and 8 after polling (mask `0x0300`) |
| `fifo-no-full-in-blanking` | documented | the model's 166 blank slots per line versus 16 active; gendev t=851 reports 167+4 VBlank external slots (mask `0x0100`) |
| `fifo-address-change-pending` | documented | Sega documentation: each entry carries its own address and data |
| `fifo-status-per-write` | unknown | instruction count before the full flag first reads set is not independently known |
| `completion-marker` | documented | control flow reached the final store |

The `dma` seam (`genewhip-seam-dma-v1`, 25 cases; tests `vdp_dma_seam` and its negative
control). Documented rows come from the plutiedev dma-transfer, vdp-registers and
vdp-commands pages and the Sega status layout; the table words are fixed by the ROM's
construction (`dma.s`):

| Case | Class | Basis |
|---|---|---|
| `dma68k-vram-first`, `-middle`, `-last`, `-past-end-untouched` | documented | plutiedev dma-transfer: word units, VRAM DMA command, length bound |
| `dma68k-cpu-halt-hv-counter` | unknown | HV counter before and after depends on the unmeasured slot schedule; the halt itself is a model check in `vdp_timing_contract` |
| `dma68k-cram-first`, `-last` | documented | plutiedev dma-transfer: CRAM DMA command `0xC0000080` |
| `dma68k-vsram-first`, `-last` | documented | plutiedev dma-transfer: VSRAM DMA command `0x40000090` |
| `dma68k-source-128k-wrap` | REF-derived | plutiedev documents only that a source must not cross a 128 KiB boundary; the data read by a crossing transfer is commonly reported behaviour not re-read here, so it is not counted as documented evidence |
| `fill-interior-words`, `fill-bounded-by-length` | documented | plutiedev vdp-registers: DMD `10` = fill, length registers; edges excluded |
| `fill-busy-flag-set`, `fill-busy-flag-clear-after-poll` | documented | Sega status bit 1 (mask `0x0002`) |
| `fill-edge-first-word`, `fill-edge-last-word` | unknown | trigger-word and length-edge conventions are not independently sourced |
| `copy-busy-flag-set`, `copy-busy-flag-clear-after-poll` | documented | Sega status bit 1 (mask `0x0002`) |
| `copy-first-word`, `copy-middle-word`, `copy-last-word` | documented | plutiedev vdp-registers: DMD `11` = copy, source registers 21/22 |
| `dma-length-zero` | unknown | meaning of length 0 not independently sourced (assumption A10) |
| `fill-trigger-byte-replication` | unknown | byte lane and replication with a distinct-byte trigger word not sourced |
| `fill-data-port-write-during-fill` | unknown | CPU data-port access during a fill not sourced |
| `completion-marker` | documented | control flow reached the final store |

`vdp_timing_contract` (hooks builds only) is labelled Genewhip model conformance, not
hardware evidence: it restates the authored slot table and FIFO in the test and requires
exact tick equality for the FIFO stall in active display and its absence in blanking, the
halt duration of a 68000 transfer, fill and copy not halting the CPU, the wait of a later
data-port write, fail-closed unmapped sources and the 128 KiB wrap. The bounded fuzz mode
`gw_bounded_fuzz vdp-stream` (4096 random register, command, data and DMA streams, one
field each, run in the extended gate under ASan/UBSan) permits only target, field-complete
and unsupported address or state stops.

## Interrupts (plan GW-02-10, D-22)

HINT and VINT have separate pending, enable and acknowledge state. The CPU side is in
[cpu.md](cpu.md) (Interrupts).

- **VINT.** Scheduled at the start tick of line 224 plus `GW_VDP_VINT_OFFSET_TICKS_H32`
  (770) or `_H40` (788) and asserted at that due tick. The offset is model-scoped and
  the exact tick is `unknown`: the documented 14.7 usec band spans about 789 ticks, the
  model chooses its start, and the Genesis Plus GX hypothesis (770/788), Eke's HC 0x02
  and MacDonald's recalled HC 0x08 are recorded rather than reconciled. The ledger
  splits the documented band (`vint-band`, primary, declared-approximate) from the
  tick (`vint-tick`, emulator-derived, declared-unknown). It pends whether
  or not register 1 bit 5 (IE0) is set; the request level is 6 only while IE0 is set. The
  status VINT bit (`0x80`) reads set from the assertion until the interrupt is
  acknowledged, so a masked or disabled pending VINT stays visible. A status read does not
  clear it. Whether hardware clears the flag on a status read is not independently
  established and is reported `unknown` in the seam.
- **HINT.** Assumption A3. A counter is evaluated at the start of every line: on lines 0 to
  224 a counter at 0 schedules the HINT at the sub-line due tick (2680 H32 / 2690 H40,
  the measured HC 0x86/0xA6 point through the linear H map) and latches register 10,
  otherwise it decrements; on lines 225 to 261 it reloads. The pending flag is raised at
  the due tick, and a register-10 write between expiry and that tick is deferred to the
  next reload. HINT pends regardless of register 0 bit 4 (IE1); the request level is 4 only
  while IE1 is set. With register 10 = N and a fresh counter that is one HINT every N + 1
  lines, `floor(225 / (N + 1))` per field. Skipped idle fields (fast-forward) keep the same
  pending effects, run only when the counter equals register 10 at the field start, and are
  refused while a HINT or VINT is scheduled.
- **Priority and acknowledgement.** `gw_vdp_irq_level` returns 6 for an enabled pending
  VINT, else 4 for an enabled pending HINT, else 0. At a shared tick the model asserts the
  HINT before the VINT. Acceptance acknowledges only the taken
  source; the other is re-evaluated by the next level query, so VINT is taken before HINT and
  the pending HINT follows after the handler's RTE restores the mask. The line-224 hardware
  race and the delayed-ack outcome are `unknown`; the model asserts its own deterministic
  order, never a hardware claim.
- **Enable and mask timing.** Enabling IE0 or IE1 on an already-pending source and lowering
  the SR mask (MOVE to SR, ANDI to SR, RTE) both let the interrupt in at the next
  instruction boundary. Hardware measurements (gendev forum t=2202) report an instruction
  latency for the enable case that is not independently re-read, so Genewhip's immediate
  boundary rule is model-scoped and the seam reports the immediate counts `unknown`.
- **Console reset (A8)** clears both pending flags, the HINT counter and, with the
  registers, both enable bits.

### Interrupt seam (`genewhip-seam-irq-v1`, `vdp_irq_seam`)

One 2 KiB original ROM with level-4 and level-6 handlers that count entries, record the
HINT count and HV counter word at each VINT entry and append markers. Authored expectations
in `tests/devices/roms/irq.expect.json`; 22 cases are 15 documented, 4 REF-derived
(counted separately, never as hardware evidence) and 3 unknown.

| Case | Class | Basis |
|---|---|---|
| `vint-count-3`, `vint-at-vblank-start` | documented | plutiedev IE0; Sega documentation; MacDonald V counter `0xE0` on line 224 (V byte only) |
| `vint-handler-sr`, `hint-handler-sr` | documented | MC68000UM: S set, mask raised to the level (upper SR byte `0x26`, `0x24`) |
| `hint-count-reg10-0`, `-7`, `-223`, `hint-count-next-window` | REF-derived | assumption A3 (225, 28, 1 entries between consecutive VINT entries); community sources disagree on the line range |
| `hint-count-order-and-range`, `hint-count-range-flags` | documented | plutiedev register 10 (one HINT per register-10 + 1 lines); guest-computed tolerance of one line on 224/(N+1) |
| `vint-priority-over-hint` | documented | MC68000UM highest level first; VINT level 6, HINT level 4 |
| `mask-6-blocks-vint-status-set`, `mask-6-blocks-vint-count` | documented | Sega status bit 7; MC68000UM equal level postponed |
| `mask-6-status-after-delay` | unknown | whether the flag survives a status read is not independently established |
| `mask-lowered-takes-vint` | documented | MC68000UM: taken once the level exceeds the mask (settle of about 500 clocks) |
| `mask-lowered-latency-instructions`, `enable-pending-latency-instructions` | unknown | gendev t=2202 instruction latency not re-read; Genewhip uses the next boundary |
| `disabled-vint-not-taken`, `enable-pending-vint-taken` | documented | plutiedev IE0 gating |
| `marker-order-across-rte`, `rte-restores-mask` | documented | MC68000UM RTE restores SR and PC; the interrupted program continues |
| `completion-marker` | documented | control flow reached the final store |

The authored `cpu_interrupt` test (hooks builds) checks frame layout, SR bits, autovector
addresses `0x70` and `0x78`, the 308-tick entry, postponement at equal or lower level and
the status-bit rule. The ROM was built with the pinned assembler through
`scripts/fixtures/build-original-roms.sh`.

## Planes, window, scroll and priority (plan GW-02-11, D-19)

Each line renders from the registers, VRAM, CRAM and VSRAM sampled at its start tick. With
display disabled (register 1 bit 6 clear) the line is the backdrop only.

- **Name tables.** Plane A base `(reg2 & 0x38) << 10`, plane B base `(reg4 & 0x07) << 13`.
  Plane size from register 16: width bits 1-0 and height bits 5-4, code 0 = 32, 1 = 64,
  3 = 128 cells. Code 2 is prohibited; Genewhip reads it as 32 (class unknown). Entries
  are big-endian words: priority bit 15, palette 14-13, V-flip 12, H-flip 11, tile 10-0.
  Both planes share one size. Every derived VRAM address is masked to 16 bits.
- **Tiles.** 32 bytes, 8 rows of 4 bytes, 4 bits per pixel, leftmost pixel in the high
  nibble. Colour 0 of any palette line is transparent. The colour index is
  `palette * 16 + pixel` into CRAM, then the conversion above.
- **Horizontal scroll.** Table at `(reg13 & 0x3f) << 10`, plane A word then plane B word
  per entry, 4 bytes per line. Register 11 bits 1-0: 0 one entry for the screen, 2 one per
  8-line cell, 3 one per line, 1 prohibited (read as 0, class unknown). Cell mode keeps the
  per-line layout and reads the entry of the first line of the cell, line `y & ~7`, at byte
  offset `(y >> 3) * 32` (YaVDP: "every 8th line, two words in the horizontal scroll table
  affect the scrolling of the corresponding cell"). plutiedev's VDP register page describes
  register 11 mode 01 as "scroll eight lines, then repeat" (a repeating 8-entry pattern);
  Genewhip still reads mode 01 as full screen (class unknown) and is not changed by that
  description. Value 10 bits; positive moves
  the plane right, so screen x shows plane x `(x - scroll) mod width`.
- **Vertical scroll.** VSRAM 10-bit values; register 11 bit 2 clear: entry 0 (A) and 1 (B)
  for the screen; set: entries `2k` and `2k + 1` for each 16-pixel column `k`. Positive
  moves the plane up: line y shows plane y `(y + scroll) mod height`.
- **Window.** Replaces plane A where it covers. Region (registers 17, 18): horizontally x is
  covered left of (RIGHT = 0) or from (RIGHT = 1) `16 * (reg17 & 0x1f)` pixels, vertically
  likewise with `8 * (reg18 & 0x1f)` lines; a pixel is covered when either holds. The name
  table is 64 cells wide in H40 and 32 in H32, base `(reg3 & 0x3c) << 10` in H40 (bit 1
  ignored) and `(reg3 & 0x3e) << 10` in H32. It does not scroll.

**Window edge matrix (plan GW-32-04).** `tests/devices/window_matrix_contract.c` renders
each cell from authored register values and compares the published pixel against an
authored rectangle, never a second copy of the region predicate. Each row flips exactly
one register bit and requires the old coverage to be false. The matrix is non-interlaced;
`x` spans the active width of the width under test (256 in H32, 320 in H40).

| Register 17 (RIGT/WHP) | Register 18 (DOWN/WVP) | Covered region | Proved span |
|---|---|---|---|
| `0x01` (RIGT 0, WHP 1) | `0x00` | x < 16, all lines | x = 0..15 covered, x = 16 not |
| `0x81` (RIGT 1, WHP 1) | `0x00` | x >= 16, all lines | x = 16..end covered, x = 15 not |
| `0x02` (RIGT 0, WHP 2) | `0x00` | x < 32, all lines | x = 0..31 covered, x = 32 not |
| `0x82` (RIGT 1, WHP 2) | `0x00` | x >= 32, all lines | x = 32..end covered, x = 31 not |
| `0x80` (RIGT 1, WHP 0) | `0x01` (DOWN 0, WVP 1) | all x, so all lines | line 100, x = 200 covered |
| `0x00` | `0x01` (DOWN 0, WVP 1) | lines < 8 | lines 0..7 covered, line 8 not |
| `0x00` | `0x02` (DOWN 0, WVP 2) | lines < 16 | lines 0..15 covered, line 16 not |
| `0x00` | `0x81` (DOWN 1, WVP 1) | lines >= 8 | lines 8..223 covered, line 7 not |
| `0x00` | `0x00` | empty | no pixel covered |
| `0x00` | `0x80` (DOWN 1, WVP 0) | all lines | lines 0..223 covered |

The union cell uses register 17 `0x01` (x < 16) with register 18 `0x88` (DOWN 1, WVP 8,
so line >= 64): line 0 x = 4 (horizontal only) and line 100 x = 200 (vertical only) are
both window, line 0 x = 200 (neither) is not, and line 100 x = 4 (both) is. An
intersection implementation fails the two single-condition probes. The absolute-column
cell programs a nonzero plane A hscroll and still requires the window tile's column-0
colour at x = 0; a window sampled through plane A's scroll would move to another column.

The base mask is `(reg3 & 0x3c) << 10` in H40, so register 3 bit 1 is ignored while bit 2
still moves the base: `0x02` gives 0x0000 and `0x04` gives 0x1000. In H32 the mask is
`0x3e`, so `0x02` gives 0x0800. The H40 rule follows the documented register text; it is
not independently hardware-verified.

- **Priority.** Front to back: plane A high, plane B high, plane A low, plane B low,
  backdrop (CRAM entry `reg7 & 0x3f`); a transparent pixel falls through. Sprites join the
  order as sprite high above everything and sprite low between plane B high and plane A low
  (see Sprites). Shadow and highlight (register 12 bit 3) are resolved in the core; see Shadow and highlight.
- **Left-column blanking.** Register 0 bit 5 blanks the first eight composed pixels of
  every active line with that line's backdrop intensity, in H32 and H40 identically. It is
  applied after every layer, sprite and counter path has run, so it is output-only: no
  pixel counter, collision or overflow flag and no status bit can observe the mask, and
  pixels from x = 8 onward are unchanged. With S/TE set the fill resolves at shadow
  intensity, matching a backdrop pixel on the same line. The rule is backed by the
  measured-secondary gendev t=740 inference (ledger row `lcb`); the eight-pixel mask width
  and the exact hardware stale-line cause stay model-scoped, and
  `tests/devices/display_contract.c` proves the set/clear equality for plane, window and
  sprite pixels in both widths.

**Assumption A4** (name-table, tile and priority layouts): the formats above are exercised
only through the raster toy (`fixtures/raster-toy`), whose expectations come from
`scenario.json` and these formats, never from Genewhip output (oracle
`guest-source-derived-arithmetic`). The toy does not establish hardware behaviour for
register-11 mode 1 or plane-size code 2; those rows are class unknown and untested. The
horizontal window region, the `RIGHT`/`DOWN` edges with non-zero positions and the union
rule are proved separately from rendered pixels by the window edge matrix above (rows
`window-matrix` and `window-h40-base-bit1`).

**Raster toy evidence.** `raster_toy_planes` compares field 3 pixel for pixel and requires
that the compared frame exercises backdrop, window, A over B, high B over low A, high A over
high B, H and V flips and all four palette lines. `raster_toy_scroll` compares full frames at
fields 3, 10 (full-screen scroll, VINT-driven), 20 (cell scroll), 37 (line scroll with 2-cell
vertical scroll), 50 (32x32 planes) and 66 (128x32 planes), plus a sparse grid on fields 1 to
69, and requires fields 1 to 16 to differ from their successors. `raster_toy_negative_control`
alters one expected palette word and requires the comparison to fail. The handler run count
equals the field sequence because the toy finishes start-up inside field 0, a property of
Genewhip's model-scoped timing. `raster_toy_sprites` replays the scenario's recorded port-1
input log through `gw_headless --replay` and requires, on fields 1 to 40, that the sprite
(colour 15 of palette 0, used by no other layer) covers exactly the 8x8 pixels at the position
`start + 2 * sum(held directions)` computed from `scenario.json`, or no pixel while nothing has
been pressed; the handler of run `c` observes entries with field `<= c - 1` and the sprite is
first drawn in field `c`. `raster_toy_sprites_negative_control` shifts the expectation by one
pixel and requires failure.

## Sprites (plan GW-02-12, D-24, D-30)

**Model.** The sprite table is at `(reg5 & 0x7f) << 9` (register 5 bit 0 is ignored in H40).
An entry is 8 bytes: Y (word, 10 bits, screen line + 128), size (byte: width in cells minus 1
in bits 3-2, height minus 1 in bits 1-0), link (byte, 7 bits), pattern word (priority bit 15,
palette 14-13, V-flip 12, H-flip 11, first tile 10-0) and X (word, 9 bits, screen column +
128). A sprite's tiles run column-major (tile + column * height + row); a flip mirrors the
whole sprite. Colour 0 of a palette line is transparent. Format and limits follow the
plutiedev sprites page; every address read from the table is masked to 16 bits and every x
is clipped to the active width before it indexes a line buffer.

**Traversal.** Each line walks the list from entry 0 following links until a link of 0 or
the per-frame bound: at most 80 entries in H40 and 64 in H32 are visited. Because the bound
counts visits, a cyclic list (for example 0 -> 1 -> 2 -> 1) ends at the bound, the field still
publishes, and the repeated entries are simply drawn again. Entries past the bound are never
drawn.

**Attribute cache and evaluation order.** An 80-entry attribute cache holds each entry's Y,
size and link (the first four bytes). X and pattern stay live from VRAM at the current base, so
a register-5 base change does not reload the cache: cached Y/size/link from the old window mix
with X and pattern from the new one. Every VRAM byte enters through one source-tagged write:
FIFO, 68k DMA and fill writes update the cache, while a VRAM copy writes VRAM only and leaves
the cache untouched, so a copy-filled sprite table renders the pre-copy sprites until a
rebuild. Evaluation runs one line ahead in two taps: select binds cached Y/size at the tail of
line N, fetch reads live pattern/X at the head of N+1. The commit tick therefore splits
into three buckets. A write committed before N+1's select is visible on N+1 in both the
cached and the live fields. A write committed between the taps leaves N+1's bound cached
Y/size/link stale but is visible to its live X/pattern, so the cached fields first take
effect on N+2. A write committed after N+1's fetch first affects N+2. The exact H-border
positions of both taps are unknown and no retrieved source measures traversal phase order,
so the order is recorded as declared-unknown: it is an authored Genewhip model convention. H32 entries 64-79
and lists of 80 or more entries stay declared-unknown: Genewhip keeps the 64/80 traversal
bound, updates all 80 slots on writes and never selects entries 64-79 in H32. The per-entry
copy-corruption mechanism is unknown; only the coarse copy-bypasses-cache rule is modeled.

**Per-line limits.** A line admits at most 20 (H40) or 16 (H32) touching entries, in
traversal order and counting X = 0 entries; the next touching entry sets the overflow flag
(`sprite_overflow`, status bit `0x40`) and ends the walk for that line. That count is the only
source of the overflow flag. A line also spends at most 320 (H40) or 256 (H32) sprite pixel
columns, counted per sprite width including clipped columns; a sprite that does not fit draws
only its leftmost columns that still do, is charged to `sprite_clipped` and increments
`sprite_overflow_lines`, but does not set the overflow flag. The pixel budget and the
leftmost-columns cut are Genewhip conventions, not hardware evidence: the exact pixel-limit cut
and whether the pixel limit raises SOVR remain unknown. The first sprite drawn owns a pixel; an
opaque pixel of a later sprite on an already owned position sets the collision flag
(`sprite_collision`, status bit `0x20`). Both flags are set while the field renders and cleared
by a status read.

**X = 0 masking.** An X word of 0 (screen column -128) is parsed and counted toward the
per-line and per-frame limits and in `sprite_visited`, but it is never drawn, never sets
`sprite_collision` and never consumes the pixel budget. When it follows a drawable entry it
also suppresses every lower entry on that line and re-enables on the next line; an X = 0 entry
that precedes any drawable entry masks nothing. "First" is therefore the drawable-count
reading, so consecutive leading X = 0 entries all mask nothing. That reading is a model
convention: the community description is positional ("after a sprite") while its trigger is
"read after a sprite with X != 0". Select owns the masking decision with the X read at select
time, so a guest write that changes X between the select and fetch taps masks with the
select-time X while the draw stage uses the X fetched at the head of the line.

**Priority.** A sprite pixel layers by its pattern priority bit: high above plane A high,
low between plane B high and plane A low (see Planes). Shadow and highlight operator sprites are
described under Shadow and highlight.

**Sprite seam (`genewhip-seam-sprites-v1`, `vdp_sprites_seam`).** `sprites.s` runs twelve
phases of one field each; at each field's end it reads the status register twice into work
RAM, and the checker also samples pixels of the field published at the end of each phase
(`gw_seam_runner --dump-field`, expectation key `field_samples`; the expected pixel is the
conversion of a stated CRAM word). 46 cases: 36 pass, 10 report `unknown`.
`vdp_sprites_seam_negative_control` flips one expected byte of the first documented case
and requires only that case to fail. The sprite cache and evaluation work added no expected
value to any `unknown` case; the loader rejects an unknown case that carries an expectation.

| Phase / case | Class | Basis |
|---|---|---|
| 1 link order 0 -> 2 -> 1: entry 2 wins the overlap, unlinked entry 3 is not drawn | documented | plutiedev sprites: link byte gives the next sprite, drawn in order |
| 2, 3 H40 20 sprites per line all drawn, the 21st is not | documented | plutiedev sprites: 20 per line |
| 4, 5 H32 16 sprites per line drawn, the 17th is not | documented | plutiedev sprites: 16 per line |
| 6 H40 chain of 100: entries 0..79 drawn, 80 and 99 not | documented | plutiedev sprites: 80 per frame |
| 7 H32 chain of 70: entry 63 drawn, 64 and 69 not | documented | plutiedev sprites: 64 per frame |
| 8 H40 ten 32-pixel sprites drawn, the eleventh is not | documented | plutiedev sprites: 320 sprite pixels per line |
| 9 H32 eight 32-pixel sprites drawn, the ninth is not | documented | plutiedev sprites: 256 sprite pixels per line |
| 12 cyclic list 0 -> 1 -> 2 -> 1 terminates, all three drawn, ROM finishes | documented | plutiedev sprites: at most 80 sprites per frame |
| status: collision (phase 1), overflow at 21 and 17 sprites, no flag at exactly 20 and 16, flags cleared by the read | REF-derived | reference-emulator behaviour recorded in 02-RESEARCH.md; plutiedev is silent on the status bits; no reference trace was captured in this plan |
| status flags after the frame bound, pixel limit, partial sprite, X = 0 and cyclic phases | unknown | no independent expectation; the pixel-limit and partial-sprite cases report their observed value under the count-only SOVR convention and the X = 0 case under the modeled masking rule |
| partial sprite at the pixel limit (leftmost columns drawn) | unknown | undocumented; the count-only model convention leaves SOVR clear and the leftmost-columns cut is Genewhip-defined; observed value reported |
| sprite after an X = 0 entry | unknown | modeled masking rule (lower entries suppressed after a non-first X = 0); observed value reported |

**Port-2 toy sprite (plan GW-02-19, INP-01).** The toy keeps two linked 8x8 sprites at VRAM
`0xF000` and `0xF008`: sprite 0 (palette 0, 2 pixels per pressed run) follows port 1, sprite 1
(palette 2, 3 pixels per pressed run) follows port 2, each read from its own data register
with TH high. `raster_toy_sprites` replays one recorded input log with entries for both ports
and, for every field 1-40, requires the exact 8x8 pixel set of each sprite at the position
computed from `scenario.json` alone (start + step x pressed runs, with the one-field stamping
latency stated in the toy source), and that each sprite moved on fields where the other port was
released. Its negative control shifts every expected start by one pixel and must fail.

**Sprite-table fuzz.** `gw_bounded_fuzz sprite-table` runs 4096 random ROMs (fixed seed
`53505254`): each DMAs random tiles and a random 128-entry sprite table (Y mostly on screen,
any size including the maximal 4x4, arbitrary links with self and two-entry cycles, H32 or H40,
S/TE on or off) and renders two fields. A field must complete with a documented stop reason,
publish the latched width, and every 64th ROM must reproduce the same pixel checksum. The
extended gate runs it under ASan/UBSan; the summary reports `fail: 0`.

The cyclic case follows the hardware link rule that a link of 0 ends the list, so a cycle
needs two entries other than 0 that link to each other.

## Limitations at this commit

- Mid-line register changes appear on the next line; width changes on the next field.
- Planes, window, scroll and priority are implemented (see above); mid-line register changes
  appear on the next line, so per-line effects need a line boundary; the window edge matrix
  contract covers left/right, top/bottom, both WVP/DOWN pairs, the union and the H40 base
  mask; the H40 window base rule is as stated above, not independently verified.
- Not implemented: HV latch (register 0 bit 1). Registers 6, 8, 9 and 14 are stored and
  hashed but behaviorally inert, with no reader in the renderer or execution path (see the
  `reg6-8-9-14-inert` ledger row). Shadow/highlight is a Genewhip convention (see above); its
  S/TE effect applies per line from the register value at that line.
- Sprites: the attribute cache and one-line-ahead evaluation are implemented with the
  boundaries stated above. Still unknown: the per-entry cache corruption a VRAM copy causes,
  H32 entries 64-79 and lists of 80 or more entries, whether the pixel limit sets SOVR (the
  count source is the only modeled one), how a sprite crossing the pixel limit is cut, and
  sprite-table reads during DMA beyond the pinned borrow point. The X = 0 masking rule is a
  community-measured convention, not hardware truth. The raster toy (sprite 0 follows port 1,
  sprite 1 follows port 2) and the seam ROM cover only the cases tabulated above.
- Interlace mode 2 renders as two 224-line fields; the sprite-Y encoding, VSRAM bit 0,
  two-line hscroll and mid-field LSM behaviour stay declared-unknown
  (`interlace-mode2-sprite-y`, `interlace-mode2-vsram-bit0`, `interlace-mode2-hscroll`,
  `interlace-mode2-midframe`), with the Technical Overview p.50 V-scroll conflict recorded.
- Interrupts: the VINT sub-line tick and the HINT line range are model-scoped or
  community-observed (see Interrupts); no per-tick H table and no cycle-accuracy claim is
  made; the line-224 HINT/VINT hardware race is `unknown`; the Z80 interrupt line, external
  (level 2) interrupts and acknowledge-cycle variability are not modeled; a pending flag is
  one bit per source, so a second assertion before acknowledgement merges with the first.
- The HV counter H map is model-scoped between the measured anchors, and the HBLANK window
  is a model-scoped map. The exact external interlace V sequence is `unknown`; only the
  documented field bit is modeled.
- Byte accesses to VDP ports and PSG/Z80 mirrors stay fail-closed.
- Guest `RESET` does not reset the VDP.
- Access slots are an evenly spaced approximation, not a measured schedule.
- Absolute slot positions, FIFO commit ticks and DMA cycle counts are model-scoped; the seams
  assert only orderings and relationships. Slot rates are one shared evenly spaced table.
- DMA edge cases during active display (sprite and tile fetch interleaving, mid-line effects)
  are not modeled; a 68000 transfer holds the CPU for its whole duration and adds no other bus
  contention (no Z80 or refresh interaction).
- Length 0 transfers nothing (hardware meaning unknown), odd-address VRAM word destinations of
  a 68000 transfer stop fail-closed, a fill or copy that targets CRAM or VSRAM is unmodeled
  (the command stops), and fill byte-lane, odd-address replication and the last-byte edge
  are unknown.
- CPU data-port access, and a new DMA command, while a fill or copy is running hold the CPU
  until it ends; the hardware behaviour is unknown.
- **Fill and copy citation gap (D-21, closed).** Technical Overview 1.00 p.45 DMA
  Transfer Capacity is digest-bound in the ledger (row `dma-capacity-manual`, fixture
  `tests/devices/vdp_dma_timing_contract.c`) and encoded as `GW_VDP_DMA_CAPACITY_*`:
  memory to VRAM 16/167 H32 and 18/205 H40, fill 15/166 and 17/204, copy 8/83 and 9/102.
  Against the model's 166/204 slot table exactly two cells differ in both widths — memory
  VBlank plus one and fill active minus one — while fill VBlank and both copy rates match.
  The gap is documented; the model's slot table remains the sole pacing authority.
