# Triage control fixture notices

All eighteen ROMs in this directory are solely authored for Genewhip under the
repository MIT license (`../../LICENSE`). They are small 68000 programs built
from these sources:

- `src/control.s` — positive control: documented VDP setup, plane A row 0 with
  tile 1, and one bounded CRAM entry 1 rewrite from red to blue.
- `src/display-disabled.s` — negative control: the same content with the display
  disabled in register 1.
- `src/cram-black.s` — negative control: display enabled, CRAM and name table
  left zero, so the composed field is uniformly black.
- `src/unsupported-mode.s` — negative control: register 12 selects interlace,
  which the core's documented mode policy does not model.
- `src/display-enable-before-vblank.s` — positive fixture: field 0 is
  legitimately black with the display off, then the VINT handler enables the
  display during the first VBlank so the newest field is visible.
- `src/display-enable-before-vblank-missing.s` — defective negative control: the
  same guest without the display-enable write in the VINT handler, so the
  newest field stays display-disabled.
- `src/sprite-visible.s` — positive fixture: plane A row 0 plus two linked 8x8
  sprites on screen, sprite palette line 1 colour 1 (CRAM index 17 populated),
  so the sprite counters prove both draw.
- `src/sprite-offscreen.s` — negative control: the same sprites with an X word of
  zero (left edge -128), so both are horizontally clipped with no overflow.
- `src/sprite-overflow-line.s` — negative control: 21 8x8 sprites on one H40
  line, one beyond the documented 20-per-line limit.
- `src/sprite-overflow-line-control.s` — control for the overflow predicate:
  exactly 20 sprites on one line, no overflow.
- `src/sprite-palette-transparent.s` — negative control: a nonzero tile colour
  mapped to an all-zero sprite palette line 1.
- `src/sprite-palette-visible.s` — control for the palette predicate: CRAM
  index 17 (sprite palette line 1, colour 1) populated nonzero.
- `src/progression-static-frame.s` — positive fixture: a visible H40 field with
  plane A row 0 and CRAM entry 1 populated, whose guest loops on a work-RAM
  counter and never writes the VDP again, so the composed field never changes.
- `src/progression-advance.s` — control for the static-run predicate: the same
  field with the full 32-bit counter written to CRAM entries 1 and 2 every
  iteration, so the composed field changes across the observed window.
- `src/progression-striped.s` — negative fixture: the same field with only the
  counter's low bit written to CRAM entry 1 once per VBlank, so the field
  alternates within a closed set of two nonzero colours.
- `src/progression-cpu-stopped.s` — negative control for the stop predicate: the
  static field's pixels with the CPU halted by a masked `stop` and no work-RAM
  write.
- `src/region-pal.s` — negative fixture: the triage control with only the region
  field at `0x1f0` changed to the Europe declaration `E  `.
- `src/region-secam.s` — negative fixture: the same control with the documented
  Europe 50 Hz declaration `8  `; no distinct SECAM header code is documented.

No third-party code, data, graphics or sound is included. No bundled assets are
present. The ROMs contain no commercial ROM bytes, saves, screenshots or title
pixel captures, and none is derived from any emulator output.

## Assets and tool provenance

- The ROMs are built with the source-built GNU Binutils 2.47 `m68k-elf-as`
  pinned by `../independent-game/toolchain.lock`, through
  `scripts/fixtures/build-original-roms.sh`. No Binutils source or executable is
  bundled or linked into a ROM; upstream GPL-3.0-or-later notices are identified
  by path and digest in that lock.
- Each ROM carries the standard `SEGA MEGA DRIVE` header and no mapper-selecting
  `SEGA SSF` marker or extra-memory header bytes.
- These fixtures are synthetic authored-hardware controls. A control pass is
  scoped to its declared visible transition and is never commercial-title
  compatibility evidence.
