# Region timing consumer inventory (v0.10)

This inventory records profile-aware timing consumers and remaining fixed
assumptions. U/J select 53,693,175 Hz, 262 lines and 896,040 ticks; E selects
53,203,424 Hz, 313 lines and 1,070,460 ticks. All profiles use 3,420 ticks per
line and 224 active display lines. `IO_VERSION_VALUE=0xa0` remains a guest
register value, not a timing profile selector.

Reproduce the symbol and derived-value search from the repository root:

```sh
rg -n 'GW_MASTER_HZ|GW_LINE_TICKS|GW_ACTIVE_LINES|GW_LINES_PER_FIELD|GW_FIELD_TICKS|IO_VERSION_VALUE|53693175|3420|262|224|896040|53203424|313|312' include src tools
```

The scan is intentionally wider than direct macro references. Literal values in
tools and derived expressions can make timing assumptions without naming the
public macro.

| Consumer | Fixed values and source path | Use and profile consequence |
|---|---|---|
| Master tick scheduler | Profile accessors in `src/core.c`, `src/vdp.c` | `gw_run_until`, field publication and stop reasons use the selected profile's field length. Line and active-display lengths remain shared. |
| 68000 and Z80 timing | `src/cpu68000.c`, `src/z80.c`, `src/z80_bus.c` | CPU work consumes the core's integer tick budget. Z80 VBlank uses selected field ticks and the shared 224-line boundary. Opcode cycle constants are not separate region clocks. |
| VDP counters, FIFO and interrupts | Profile accessors; `src/vdp.c`, `src/vdp.h` | HV projection, FIFO catch-up, DMA, active/blank transitions, H/V interrupts, field skip and parity use the selected field length. H32/H40 slot counts stay 16/166 and 18/204; their spacing and shared transfer pacing remain approximate. |
| Rendering and field publication | Profile accessors; `src/render.c`, `src/core.c`, `src/vdp.h` | The fixed 224-line buffers are published at line 224 with profile-spaced start ticks and sequence. Pitch padding is not a timing input. |
| Audio and PCM conversion | Per-machine master rate; `src/audio_out.c`, `src/core.c`, `src/ym2612.c`, `src/psg.c` | Master ticks map to sample indices and 64-phase BLEP positions using the selected nominal rate (U/J 53,693,175 Hz; E 53,203,424 Hz). Counts finalize through actual run ticks; zero disables PCM production while chip state advances. Chip divider periods are separate emulated device rules. |
| State reconstruction | `GW_LINE_TICKS`, selected field profile; `src/state.c`, `src/state_roster.h` | `video.next_line_tick` derives from the shared line length. Profile identity is part of state compatibility; a load cannot silently substitute timing profiles. |
| Libretro AV, region and field delivery | `selected_timing` from `gw_get_timing(candidate, &timing)`; `src/libretro/adapter.c`, `tests/libretro/host.c` | Successful AUTO admission adopts the candidate's profile, master rate and field ticks before publication. The first and later AV queries and `retro_run` targets follow that tuple; E advisory flags do not choose timing or region. Audio remains 48,000 Hz and geometry remains bounded at 320 by 224. Rejection, unload and deinit clear the tuple. |
| Desktop pacing | `gw_session_field_period_ns(&r.session.timing, &period_ns)`; `tools/desktop/main_sdl.c` | AUTO selection supplies the live tuple used for integer host-deadline increments. The deadline paces callbacks but does not drive emulated ticks. |
| Session and route execution | `session->timing.field_ticks`; `tools/session/session.c`, `tools/session/route_controller.c`, `tools/headless/main.c` | Live session targets, route boundaries and reports follow the selected tuple. Fixed benchmark targets remain explicitly NTSC evidence where named. |
| Diagnostic and historical evidence | `GW_FIELD_TICKS`; `tools/evidence/core_benchmark.c`, `tools/evidence/core_benchmark.py`, pinned NTSC evidence records | Historical benchmark and archive pins retain their fixed NTSC target. They are controls and do not define live session, desktop or Libretro timing. |
| Checked non-consumers | `src/cpu68000.c`, `src/psg.c`, `src/ym2612.c`, `src/image.c`, `tools/evidence/fixture_manifest.py` | CPU opcode costs and PSG/YM dividers do not choose field length; image decoding and fixture provenance do not select machine timing. |

`IO_VERSION_VALUE` in `src/io.c` reports the selected profile's guest region
bits and current version bits. Header admission, the typed E advisory, and the
selected timing profile remain separate decisions. The advisory is not a timing
source; the selected profile is obtained from the admitted machine's timing API.

The scan also finds NTSC-specific `262` and `896040` values in historical
baselines, named benchmark routes and expected fixture data. They remain scoped
to their identified NTSC artifacts and are not live raster consumers. Search
hits alone are not proof of a timing dependency. The source paths and values are checked by
`tests/evidence/region_probe_contract.py`, including source-bound live consumer
rows, stale-clock and notice-substitution negative controls, and an immutable
raster-toy golden pin identity.
