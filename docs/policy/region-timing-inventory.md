# Fixed timing consumer inventory (v0.10)

This inventory records fixed NTSC timing consumers before profile work. It is a
searchable source map, not evidence that a future profile is implemented. The
source values remain `GW_MASTER_HZ=53693175`, `GW_LINE_TICKS=3420`,
`GW_ACTIVE_LINES=224`, `GW_LINES_PER_FIELD=262`, `GW_FIELD_TICKS=896040`, and
`IO_VERSION_VALUE=0xa0`.

Reproduce the symbol and derived-value search from the repository root:

```sh
rg -n 'GW_MASTER_HZ|GW_LINE_TICKS|GW_ACTIVE_LINES|GW_LINES_PER_FIELD|GW_FIELD_TICKS|IO_VERSION_VALUE|53693175|3420|262|224|896040|53203424|313|312' include src tools
```

The scan is intentionally wider than direct macro references. Literal values in
tools and derived expressions can make timing assumptions without naming the
public macro.

| Consumer | Fixed values and source path | Use and profile consequence |
|---|---|---|
| Master tick scheduler | `GW_FIELD_TICKS`, `GW_LINE_TICKS`, `GW_ACTIVE_LINES`; `src/core.c`, `src/vdp.c` | `gw_run_until` is driven by integer ticks; field publication and active display end derive from the 262-line field. Stop reasons are tied to the field boundary. |
| 68000 and Z80 timing | `src/cpu68000.c`, `src/z80.c`, `src/z80_bus.c` | The 68000 consumes tick budgets from the core scheduler. Z80 bus access computes VBlank from `GW_FIELD_TICKS` and `224 * GW_LINE_TICKS`; it is a direct region-sensitive consumer. CPU opcode cycle constants are not separate region clocks. |
| VDP counters, FIFO and interrupts | `GW_LINE_TICKS`, `GW_LINES_PER_FIELD`, `GW_ACTIVE_LINES`, `GW_FIELD_TICKS`; `src/vdp.c`, `src/vdp.h` | HV counter line/offset projection, FIFO catch-up, DMA progression, active/blank transitions, H/V interrupts, field skip and status odd/even are tied to fixed NTSC geometry. The HV anchor tests pin existing counter stops. |
| Rendering and field publication | `GW_ACTIVE_LINES`, `GW_LINES_PER_FIELD`, `GW_FIELD_TICKS`; `src/render.c`, `src/core.c`, `src/vdp.h` | Buffer dimensions, line rendering, front sequence, field start/end and video height use the fixed raster. Pitch padding is not a timing input. |
| Audio and PCM conversion | `GW_MASTER_HZ`; `src/audio_out.c`, `src/core.c`, `src/ym2612.c`, `src/psg.c` | Master ticks map to finalized sample indices using the fixed oscillator. Chip clock dividers are emulated device rules; output frame conversion is the direct master-clock consumer. |
| State reconstruction | `GW_LINE_TICKS`, `GW_FIELD_TICKS`; `src/state.c`, `src/state_roster.h` | `video.next_line_tick` is derived from `next_line * GW_LINE_TICKS`; the state format and validation bounds assume the current field horizon. Legacy state compatibility therefore requires a proven equivalent timing profile. |
| Libretro region and FPS | `GW_ACTIVE_LINES`, `GW_FIELD_TICKS`, `GW_MASTER_HZ`; `src/libretro/adapter.c` | Geometry reports 224 lines and FPS is `master_hz / field_ticks`; the API 12 adapter can report PAL declaration metadata while still advertising NTSC timing. Region reporting and core profile selection are separate. |
| Desktop pacing | `GW_FIELD_TICKS`, `GW_MASTER_HZ`; `tools/desktop/main_sdl.c` | Host pacing period derives from fixed ticks and clock. This is display pacing, not permission for host time to drive emulated ticks. |
| Diagnostic and evidence tools | `GW_FIELD_TICKS`; `tools/session/session.c`, `tools/session/route_controller.c`, `tools/evidence/core_benchmark.c`, `tools/evidence/core_benchmark.py` | Session targets and benchmark routes advance by fixed fields. The Python benchmark's literal `896040` is a reporting/evidence assumption and must move with a future timing profile. |
| Checked non-consumers | `src/cpu68000.c`, `src/psg.c`, `src/ym2612.c`, `src/image.c`, `tools/evidence/fixture_manifest.py` | 68000 instruction timing does not define a separate NTSC/PAL clock; PSG/YM register divider periods are chip behavior rather than field length; image decoding and fixture provenance do not select machine timing. Their callers and downstream tick conversion remain consumers as listed above. |

`IO_VERSION_VALUE` in `src/io.c` reports the API 12 A10001 upper pair as NTSC-U
(`0x80` under mask `0xc0`) and carries the current version bits. It is not a
region detector. `src/core.c` admission sees the decoded header declaration,
but that classification remains separate from this fixed guest register.

The scan also finds unrelated uses of `period`, `period_ns`, `224`, `262`, and
`896040` in comments, audio chip dividers, diagnostics and evidence records.
Each match was classified by its consumer row above; search hits alone are not
proof of a timing dependency. The source paths and values are checked by
`tests/evidence/region_probe_contract.py`, including a missing-row negative
control and an immutable raster-toy golden pin identity.
