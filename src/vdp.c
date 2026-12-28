/* SPDX-License-Identifier: MIT
 * Original VDP port, FIFO, DMA and raster-advance model. Semantics informed by
 * plutiedev and Sega documentation; Genesis Plus GX is a behavioural reference
 * only and no third-party code or data is used. See docs/video.md.
 */
#include "internal.h"

/* Timing constants. Each is a model-scoped approximation of independent sources:
 * - 3420 master ticks per line (GW_LINE_TICKS): hardware video measurements,
 *   gendev forum thread t=519, cited via .planning/research/HARDWARE.md.
 * - External-access slots per line (GW_VDP_DMA_RATE_*, vdp.h): Nemesis VRAM-access
 *   hardware measurements, gendev forum thread t=851. H32: 16 active / 166 blank;
 *   H40: 18 active / 204 blank. Slots are spaced evenly within the line here, which
 *   is a Genewhip simplification (model-scoped), not a measured slot schedule. The
 *   same slot table paces FIFO commits and every DMA kind; per-unit slot costs are
 *   GW_VDP_DMA_COST_* (vdp.h). No rate is taken from a reference emulator. */

enum { CODE_VRAM_READ = 0, CODE_VRAM_WRITE = 1, CODE_CRAM_WRITE = 3, CODE_VSRAM_READ = 4,
       CODE_VSRAM_WRITE = 5, CODE_CRAM_READ = 8 };

void gw_vdp_cold_init(gw_machine *m)
{
    memset(&m->vdp, 0, sizeof(m->vdp));
    memset(&m->video, 0, sizeof(m->video));
    /* Observation counters are observation-only; cold init/load clears them and
     * console reset preserves them (see docs/video.md). */
    memset(&m->observation, 0, sizeof(m->observation));
}

void gw_vdp_console_reset(gw_machine *m)
{
    /* Policy A8: registers, command latch and FIFO clear; memories and the
     * completed field survive; the raster phase and tick timeline continue. */
    memset(m->vdp.reg, 0, sizeof(m->vdp.reg));
    m->vdp.latch_pending = 0;
    m->vdp.latch_first = 0;
    m->vdp.code = 0;
    m->vdp.address = 0;
    m->vdp.fifo_count = 0;
    m->vdp.vint_pending = m->vdp.hint_pending = m->vdp.vint_scheduled = 0; /* Registers cleared: IE bits too. */
    m->vdp.vint_tick = 0;
    m->vdp.hint_counter = 0;
    m->vdp.hint_scheduled = 0;
    m->vdp.hint_reload = 0;
    m->vdp.hint_tick = 0;
    m->vdp.interlace2 = 0; /* Registers cleared: the latch clears with them. */
    /* Console reset clears register 5, moving the SAT base; a retained cache would
     * render entries the reset state never asked for. Cold init clears it through
     * the whole-struct memset. */
    memset(m->vdp.sat_cache, 0, sizeof(m->vdp.sat_cache));
    /* Console reset also clears the one-line evaluation buffer: a selection made
     * before the reset would otherwise render after the reg[5] base moved. Cold
     * init clears it through the whole-struct memset. */
    memset(&m->vdp.sprite_eval, 0, sizeof(m->vdp.sprite_eval));
    memset(&m->vdp.dma, 0, sizeof(m->vdp.dma)); /* A8: reset also clears DMA. */
}

/* One source of truth for the display-edge intervals (see vdp.h for the declared
 * sampling points). All arithmetic is 64-bit; `total` and `active` are the
 * H32 342/256 and H40 420/320 pixel counts, and the line is mapped linearly
 * onto ticks, which is model-scoped. The first blank dot offset is the ceiling
 * of active times GW_LINE_TICKS divided by total; the last active offset is one
 * less. */
gw_vdp_region_span gw_vdp_region(const gw_machine *m, gw_vdp_region_kind kind,
                                 uint32_t field_line)
{
    uint64_t field_ticks = gw_field_ticks(m);
    uint64_t line_start = (uint64_t)field_line * GW_LINE_TICKS;
    uint64_t total = gw_vdp_h40(&m->vdp) ? 420u : 342u;
    uint64_t active = gw_vdp_h40(&m->vdp) ? 320u : 256u;
    uint64_t first_blank = (active * GW_LINE_TICKS + total - 1u) / total;
    gw_vdp_region_span span;

    switch (kind) {
    case GW_VDP_REGION_ACTIVE_LINES:
        span.start = 0;
        span.end = (uint64_t)GW_ACTIVE_LINES * GW_LINE_TICKS - 1u;
        break;
    case GW_VDP_REGION_VBLANK:
        span.start = (uint64_t)GW_ACTIVE_LINES * GW_LINE_TICKS;
        span.end = field_ticks - 1u;
        break;
    case GW_VDP_REGION_ACTIVE_DOTS:
        span.start = line_start;
        span.end = line_start + first_blank - 1u;
        break;
    default: /* GW_VDP_REGION_HBLANK */
        span.start = line_start + first_blank;
        span.end = line_start + GW_LINE_TICKS - 1u;
        break;
    }
    return span;
}

static unsigned slots_for_line(const gw_machine *m, uint64_t line_index)
{
    gw_vdp_region_span active_lines = gw_vdp_region(m, GW_VDP_REGION_ACTIVE_LINES, 0);
    uint32_t field_line = (uint32_t)(line_index % gw_field_lines(m));
    uint64_t line_tick = (uint64_t)field_line * GW_LINE_TICKS;
    int h40 = m->vdp.reg[12] & 1u;
    int active = line_tick >= active_lines.start && line_tick <= active_lines.end &&
                 (m->vdp.reg[1] & 0x40u);
    return h40 ? (active ? GW_VDP_DMA_RATE_H40_ACTIVE : GW_VDP_DMA_RATE_H40_BLANK)
               : (active ? GW_VDP_DMA_RATE_H32_ACTIVE : GW_VDP_DMA_RATE_H32_BLANK);
}

uint64_t gw_vdp_next_slot(const gw_machine *m, uint64_t tick)
{
    for (;;) {
        uint64_t line = tick / GW_LINE_TICKS, start = line * GW_LINE_TICKS;
        uint64_t n = slots_for_line(m, line);
        uint64_t k = (tick - start) * n / GW_LINE_TICKS;
        while (k < n && start + k * GW_LINE_TICKS / n < tick) ++k;
        if (k < n) return start + k * GW_LINE_TICKS / n;
        tick = start + GW_LINE_TICKS;
    }
}

/* HINT counter (assumption A3, community hardware observation: SpritesMind forum posts
 * and the Sega Retro VDP article; the sources disagree on the exact line range, so the
 * seam classes the absolute counts REF-derived). The line start only makes the counter
 * decision: on lines 0..224 an expired counter (0) schedules the HINT at the measured
 * H-code anchor (HC 0x86/0xA6, 2680/2690 ticks in) and latches register 10 into
 * hint_reload; otherwise it decrements; from line 225 through the selected field's last
 * line (261 NTSC-U/J, 312 PAL-E) it reloads. The pending flag is
 * raised only when the stored due tick is reached. Register 10 therefore takes effect at
 * the expiry latch, and a write between expiry and the due tick is deferred to the next
 * reload. HINT pends regardless of IE1 (enable gates only the level). The counter reads 0
 * during the window between expiry and the due tick and the reloaded value after it. */
static void hint_due(gw_vdp *v, uint64_t tick)
{
    if (v->hint_scheduled && v->hint_tick <= tick) {
        v->hint_pending = 1;
        v->hint_counter = v->hint_reload;
        v->hint_scheduled = 0;
    }
}

/* Line events for `phase`. Flush a HINT that came due between line boundaries before the
 * new counter decision, so a target landing exactly on a line start cannot lose or
 * overwrite it. Never overwrite an already-scheduled hint_tick. */
static void hint_line(gw_machine *m, uint32_t phase, uint64_t line_tick)
{
    gw_vdp *v = &m->vdp;
    hint_due(v, line_tick);
    if (phase > GW_ACTIVE_LINES) {
        v->hint_counter = v->reg[10];
    } else if (v->hint_counter == 0) {
        if (!v->hint_scheduled) {
            v->hint_scheduled = 1;
            v->hint_tick = line_tick + (gw_vdp_h40(v) ? GW_VDP_HINT_OFFSET_TICKS_H40
                                                      : GW_VDP_HINT_OFFSET_TICKS_H32);
            v->hint_reload = v->reg[10];
        }
    } else {
        --v->hint_counter;
    }
}

/* VINT is raised once per field at the start of active line 224 plus the per-width
 * GW_VDP_VINT_OFFSET_TICKS_H32/H40 schedule. */
static void vint_due(gw_vdp *v, uint64_t tick)
{
    if (v->vint_scheduled && v->vint_tick <= tick) {
        v->vint_pending = 1;
        v->vint_scheduled = 0;
    }
}

/* Phase 2 (fetch) tap: line N's live pattern/X are read from the current SAT base
 * at the head of line N, after the selection made at the tail of line N-1. Lines
 * 224 through the selected field's final line (261 NTSC-U/J, 312 PAL-E) never render, so they are never
 * fetched (and cannot inflate the traversal counters). */
static void sprite_fetch_line(gw_machine *m, uint32_t phase)
{
    if (phase >= GW_ACTIVE_LINES) return;
    gw_render_sprite_fetch(m, phase);
}

/* Phase 1 (select) tap: select the entries for the next line from cached
 * Y/size/link at the tail of `phase`. Vblank lines never render, so only the
 * wrap from the selected field's last line (261 NTSC-U/J, 312 PAL-E) to line 0 is selected. */
static void evaluate_line(gw_machine *m, uint32_t phase)
{
    uint32_t target = (phase + 1u) % gw_field_lines(m);
    if (target >= GW_ACTIVE_LINES && target != 0u) return;
    gw_render_sprite_select(m, target);
}

int gw_vdp_irq_level(const gw_machine *m)
{
    const gw_vdp *v = &m->vdp;
    if (v->vint_pending && (v->reg[1] & 0x20u)) return 6;
    if (v->hint_pending && (v->reg[0] & 0x10u)) return 4;
    return 0;
}

void gw_vdp_irq_ack(gw_machine *m, int level)
{
    if (level == 6) m->vdp.vint_pending = 0;
    else if (level == 4) m->vdp.hint_pending = 0;
}

/* Map a VRAM byte address into the current sprite attribute window. The offset is
 * computed in uint16_t so a base near 0xFE00 (H32 register 5 = 0x7f) wraps inside
 * the window; the window is 80 entries (0x280 bytes) and an address outside it is
 * rejected before any cache index is derived. */
static int sat_cache_slot(const gw_vdp *v, uint16_t address, unsigned *slot, unsigned *byte)
{
    uint16_t off = (uint16_t)(address - (uint16_t)gw_vdp_sat_base(v));
    if (off >= GW_VDP_SAT_ENTRIES * 8u) return 0;
    *slot = off >> 3;
    *byte = off & 7u;
    return 1;
}

void gw_vdp_vram_write(gw_vdp *v, uint16_t address, uint8_t value, gw_vdp_vram_source source)
{
    unsigned slot, byte;
    gw_vdp_sat_entry *e;
    v->vram[address] = value;
    if (source == GW_VDP_VRAM_COPY) return; /* A copy writes VRAM only. */
    if (!sat_cache_slot(v, address, &slot, &byte)) return;
    if (byte >= 4u) return; /* Pattern/X bytes stay live in VRAM. */
    e = &v->sat_cache[slot];
    switch (byte) {
    case 0: e->y = (uint16_t)((e->y & 0x00ffu) | ((unsigned)value << 8)); break;
    case 1: e->y = (uint16_t)((e->y & 0xff00u) | value); break;
    case 2: e->size = value; break;
    default: e->link = (uint8_t)(value & 0x7fu); break;
    }
}

static void commit(gw_vdp *v, const gw_vdp_fifo_entry *e, gw_vdp_vram_source source)
{
    unsigned index;
    switch (e->code) {
    case CODE_VRAM_WRITE:
        /* Odd addresses are rejected at enqueue; the address is even here. */
        gw_vdp_vram_write(v, e->address, (uint8_t)(e->data >> 8), source);
        gw_vdp_vram_write(v, (uint16_t)((e->address + 1u) & 0xffffu), (uint8_t)e->data, source);
        break;
    case CODE_CRAM_WRITE:
        v->cram[((unsigned)e->address & 0x7fu) >> 1] = (uint16_t)(e->data & 0x0eeeu);
        break;
    case CODE_VSRAM_WRITE:
        index = ((unsigned)e->address & 0x7fu) >> 1;
        if (index < 40) v->vsram[index] = (uint16_t)(e->data & 0x07ffu);
        break;
    default:
        break; /* Unreachable: other codes are rejected at enqueue. */
    }
}

static void drain(gw_vdp *v, uint64_t tick)
{
    unsigned i;
    while (v->fifo_count && v->fifo[0].commit_tick <= tick) {
        commit(v, &v->fifo[0], GW_VDP_VRAM_FIFO);
        --v->fifo_count;
        for (i = 0; i < v->fifo_count; ++i) v->fifo[i] = v->fifo[i + 1];
    }
}

/* Consume `count` consecutive access slots from `*cursor`; returns the tick of the last
 * one and leaves the cursor just past it. Work is bounded by count and the line table. */
static uint64_t dma_take_slots(const gw_machine *m, uint64_t *cursor, unsigned count)
{
    uint64_t at = *cursor;
    while (count--) {
        at = gw_vdp_next_slot(m, *cursor);
        *cursor = at + 1;
    }
    return at;
}

/* Advance a running fill or copy: one VRAM byte per scheduled slot group, due ticks
 * at or before `tick`. The one-slot fill and two-slot copy costs cite Sega Technical
 * Overview 1.00 p.45. VRAM indices are 16-bit by construction. */
static void dma_step(gw_machine *m, uint64_t tick)
{
    gw_vdp *v = &m->vdp;
    gw_vdp_dma *d = &v->dma;
    while ((d->mode == GW_VDP_DMA_FILL || d->mode == GW_VDP_DMA_COPY) && d->next_tick <= tick) {
        uint64_t cursor = d->next_tick + 1u;
        if (d->mode == GW_VDP_DMA_FILL) {
            gw_vdp_vram_write(v, d->dest, d->fill_byte, GW_VDP_VRAM_FILL);
        } else {
            gw_vdp_vram_write(v, d->dest, v->vram[d->source & 0xffffu], GW_VDP_VRAM_COPY);
            d->source = (d->source + 1u) & 0xffffu;
        }
        d->dest = (uint16_t)(d->dest + d->increment);
        if (--d->remaining == 0) {
            d->mode = GW_VDP_DMA_IDLE;
            return;
        }
        d->next_tick = dma_take_slots(m, &cursor,
            d->mode == GW_VDP_DMA_FILL ? GW_VDP_DMA_COST_FILL_BYTE : GW_VDP_DMA_COST_COPY_BYTE);
    }
}

/* D-23: V28 H32/H40 Mode 5 output is modeled, including interlace mode 2 (LSM 11)
 * as two 224-line fields; interlace mode 1 and the prohibited LSM 10 still stop.
 * Evaluated at line render points so transient initialization writes never stop
 * the guest. Returns 1 when supported; otherwise sets the sticky unsupported-state
 * stop with fault_address = 0x80000000 | register << 8 | value (bit 31 is never a
 * 24-bit bus address). Non-Mode-5 is only fatal while the display is enabled. */
static int mode_ok(gw_machine *m)
{
    const uint8_t *r = m->vdp.reg;
    unsigned lsm = (unsigned)(r[12] & 0x06u);
    unsigned reg = 0;
    if (r[1] & 0x08u) reg = 1;                                        /* V30 */
    else if (lsm != 0u && lsm != 0x06u) reg = 12;                     /* interlace 1 / prohibited LSM 10 */
    else if (((r[12] & 1u) != 0) != ((r[12] & 0x80u) != 0)) reg = 12; /* RS0 != RS1 */
    else if ((r[1] & 0x40u) && !(r[1] & 0x04u)) reg = 1;              /* display, not Mode 5 */
    if (!reg) return 1;
    m->cpu.stop_reason = GW_STOP_UNSUPPORTED_STATE;
    m->cpu.fault_address = UINT32_C(0x80000000) | ((uint32_t)reg << 8) | r[reg];
    return 0;
}

/* One line of the raster, in the one reviewable order: drain the write FIFO, step DMA,
 * evaluate the line events (HINT counter decision and, on line 224, the VINT schedule),
 * assert any scheduled interrupt that is due with HINT before VINT at a shared tick,
 * fetch the head-of-line sprite pattern/X tap, render the active line, run the
 * tail-of-line select tap for the next line, then publish at line 224. The order is
 * contract-enforced by tests/evidence/vdp_event_order_contract.py. Returns 0 when a
 * render point sets the unsupported-state stop, so the caller stops at the same tick as
 * before. */
static int gw_vdp_line_step(gw_machine *m, uint32_t phase, uint64_t line_tick)
{
    gw_vdp *v = &m->vdp;
    gw_video_out *o = &m->video;
    uint64_t field_tick = (uint64_t)phase * GW_LINE_TICKS;
    gw_vdp_region_span active_lines = gw_vdp_region(m, GW_VDP_REGION_ACTIVE_LINES, 0);
    gw_vdp_region_span vblank = gw_vdp_region(m, GW_VDP_REGION_VBLANK, 0);
    int active = field_tick >= active_lines.start && field_tick <= active_lines.end;
    drain(v, line_tick);
    dma_step(m, line_tick);
    hint_line(m, phase, line_tick);
    hint_due(v, line_tick);
    if (phase == GW_ACTIVE_LINES) {
        v->vint_scheduled = 1;
        v->vint_tick = line_tick +
            (gw_vdp_h40(v) ? GW_VDP_VINT_OFFSET_TICKS_H40 : GW_VDP_VINT_OFFSET_TICKS_H32);
    }
    vint_due(v, line_tick);
    sprite_fetch_line(m, phase);
    if (active) {
        if (!mode_ok(m)) return 0;
        gw_render_line(m, phase);
    }
    evaluate_line(m, phase);
    if (field_tick == vblank.start)
        gw_render_publish(m, o->next_line / gw_field_lines(m));
    return 1;
}

void gw_vdp_advance(gw_machine *m, uint64_t tick)
{
    gw_vdp *v = &m->vdp;
    gw_video_out *o = &m->video;
    uint32_t lines = gw_field_lines(m);
    while (tick >= o->next_line_tick) {
        uint32_t phase = (uint32_t)(o->next_line % lines);
        if (gw_stop_is_unsupported(m->cpu.stop_reason)) return;
        if (phase == 0 && v->fifo_count == 0 && v->dma.mode == GW_VDP_DMA_IDLE &&
            v->hint_counter == v->reg[10] && v->vint_scheduled == 0 &&
            v->hint_scheduled == 0) {
            /* Fast-forward whole fields: with no writes pending, no scheduled interrupt
             * (VINT or HINT) and no guest access possible inside this call, skipped
             * fields are unobservable. They are never published, so no observation
             * sample, interlace latch or counter is taken from them; the mandatory
             * trailing field (the skip always leaves at least `lines` line boundaries,
             * line boundaries) is processed line by line and re-derives hint_tick,
             * hint_reload, hint_counter and the latched interlace mode. The line-0
             * selection made at the pre-skip field's last line is discarded below, so
             * the trailing field re-selects and re-latches from the current registers
             * instead of carrying the skipped field's geometry into its line 0. Only
             * the per-field pending flags are synthesized here, and that trailing
             * field reproduces them. Phase is preserved. Both scheduled-interrupt
             * guards are required so a stored due tick cannot be skipped over between
             * field boundaries. Note that fields do NOT render identically under interlace
             * mode 2: render parity makes consecutive fields sample complementary
             * source rows, so this equivalence rests on the skipped fields being
             * unobservable, not on their pixels matching. */
            uint64_t pending = (tick - o->next_line_tick) / GW_LINE_TICKS + 1;
            if (pending >= 3u * lines) {
                uint64_t skip;
                if (!mode_ok(m)) return; /* Same stop point as line-by-line advance. */
                skip = pending / lines - 1;
                /* Each skipped field raises VINT and, when the HINT period fits in lines
                 * 0..224, HINT; the counter is back at its reload value at phase 0. */
                v->vint_pending = 1;
                v->vint_scheduled = 0;
                if (v->reg[10] <= GW_ACTIVE_LINES) v->hint_pending = 1;
                v->fast_forward_fields += skip;
                o->next_line += skip * lines;
                o->next_line_tick = o->next_line * GW_LINE_TICKS;
                o->fields_this_run = o->fields_this_run > UINT64_MAX - skip
                    ? UINT64_MAX : o->fields_this_run + skip;
                /* The skipped fields included the final-line select for the trailing
                 * field's line 0. Invalidate it so the trailing field re-selects and
                 * re-latches the interlace mode from the registers current now, as the
                 * line-by-line path would. The select's own memset rebuilds the rest. */
                v->sprite_eval.valid = 0;
                v->sprite_eval.fetched = 0;
                continue;
            }
        }
        if (!gw_vdp_line_step(m, phase, o->next_line_tick)) return;
        ++o->next_line;
        o->next_line_tick += GW_LINE_TICKS;
    }
    drain(v, tick);
    dma_step(m, tick);
    hint_due(v, tick);
    vint_due(v, tick);
    v->advanced_tick = tick;
}

static int unsupported_access(gw_machine *m, uint32_t address)
{
    m->cpu.stop_reason = GW_STOP_UNSUPPORTED_ADDRESS;
    m->cpu.fault_address = address;
    return 0;
}

/* Hold the CPU, through bus time, until a running fill or copy has finished. Model-scoped
 * contention rule: the data port and a new DMA command wait for the previous
 * fill/copy (what hardware does is classed unknown in the DMA seam; Sega Technical
 * Overview 1.00 p.38 and p.42 describe the transfer, not the contention outcome). */
static int vdp_dma_wait_idle(gw_machine *m)
{
    gw_vdp_dma *d = &m->vdp.dma;
    while (d->mode == GW_VDP_DMA_FILL || d->mode == GW_VDP_DMA_COPY) {
        if (d->next_tick > m->tick) m->tick = d->next_tick;
        gw_vdp_advance(m, m->tick);
        if (gw_stop_is_unsupported(m->cpu.stop_reason)) return 0;
    }
    return 1;
}

/* Status register bits (Sega documentation layout; see docs/video.md). */
enum { STATUS_PAL = 0x01, STATUS_DMA = 0x02, STATUS_HBLANK = 0x04, STATUS_VBLANK = 0x08,
       STATUS_ODD = 0x10, STATUS_SCOL = 0x20, STATUS_SOVR = 0x40, STATUS_VINT = 0x80,
       STATUS_FIFO_FULL = 0x100, STATUS_FIFO_EMPTY = 0x200 };

/* Data-port read: wait (advancing CPU time) until the FIFO has drained, then
 * return the word at the active address for the active read code and apply the
 * register-15 auto-increment. Odd VRAM word addresses stay fail-closed; CRAM and
 * VSRAM ignore address bit 0 like their writes. VSRAM entries 40 and above read 0
 * (a defined Genewhip value; the real value is undocumented, see the seam). */
static int read_data(gw_machine *m, uint32_t address, uint32_t *value)
{
    gw_vdp *v = &m->vdp;
    unsigned index;
    if (v->code != CODE_VRAM_READ && v->code != CODE_CRAM_READ && v->code != CODE_VSRAM_READ)
        return unsupported_access(m, address);
    if (!vdp_dma_wait_idle(m)) return 0;
    if (v->fifo_count) {
        uint64_t last = v->fifo[v->fifo_count - 1].commit_tick;
        if (last > m->tick) m->tick = last;
        gw_vdp_advance(m, m->tick);
        if (gw_stop_is_unsupported(m->cpu.stop_reason)) return 0;
    }
    switch (v->code) {
    case CODE_VRAM_READ:
        if (v->address & 1u) return unsupported_access(m, address);
        *value = ((uint32_t)v->vram[v->address] << 8) | v->vram[(v->address + 1u) & 0xffffu];
        break;
    case CODE_CRAM_READ:
        *value = v->cram[((unsigned)v->address & 0x7fu) >> 1];
        break;
    default:
        index = ((unsigned)v->address & 0x7fu) >> 1;
        *value = index < 40 ? v->vsram[index] : 0u;
        break;
    }
    v->address = (uint16_t)(v->address + v->reg[15]);
    return 1;
}

/* Position of bus time inside the selected raster. */
static uint32_t raster_line(const gw_machine *m)
{
    return (uint32_t)((m->tick / GW_LINE_TICKS) % gw_field_lines(m));
}

/* Model-scoped horizontal timing: pixels per line and active pixels per line are
 * H32 342/256 and H40 420/320 (Charles MacDonald, genvdp.txt; recalled, not
 * re-read for this plan). The line is mapped linearly, which is a Genewhip
 * simplification: H40 dot clocks differ inside blanking. */
static uint32_t line_offset(const gw_machine *m) { return (uint32_t)(m->tick % GW_LINE_TICKS); }

static unsigned status_word(gw_machine *m)
{
    const gw_vdp *v = &m->vdp;
    uint32_t field_line = raster_line(m);
    uint64_t field_tick = (uint64_t)field_line * GW_LINE_TICKS + line_offset(m);
    gw_vdp_region_span hblank = gw_vdp_region(m, GW_VDP_REGION_HBLANK, field_line);
    gw_vdp_region_span vblank = gw_vdp_region(m, GW_VDP_REGION_VBLANK, 0);
    unsigned status = 0;
    if (v->fifo_count == 0) status |= STATUS_FIFO_EMPTY;
    if (v->fifo_count == GW_VDP_FIFO_DEPTH) status |= STATUS_FIFO_FULL;
    status |= v->sprite_flags & (STATUS_SOVR | STATUS_SCOL);
    /* ODD (bit 4): set only while the latched display mode is interlace 2 and the
     * field being read is the odd one. The parity comes from m->tick because the
     * status word answers at the current read time; render parity uses the line
     * index instead. ODD is not set in non-interlaced mode and is not exposed in
     * the observation struct. */
    if (v->interlace2 && ((m->tick / gw_field_ticks(m)) & 1u)) status |= STATUS_ODD;
    if ((uint64_t)field_line * GW_LINE_TICKS >= vblank.start || !(v->reg[1] & 0x40u))
        status |= STATUS_VBLANK;
    if (field_tick >= hblank.start && field_tick <= hblank.end) status |= STATUS_HBLANK;
    /* Busy while a fill or copy is scheduled. A 68000 transfer halts the CPU, so the
     * guest never observes it in flight. The VINT bit reads set from the assertion until
     * the interrupt is acknowledged, so a masked or disabled VINT stays visible (it can
     * read set before acceptance). PAL is 0 on the NTSC profile. */
    if (m->config.profile == GW_PROFILE_VA3_PAL_E) status |= STATUS_PAL;
    if (v->vint_pending) status |= STATUS_VINT;
    if (v->dma.mode == GW_VDP_DMA_FILL || v->dma.mode == GW_VDP_DMA_COPY) status |= STATUS_DMA;
    return status;
}

/* Measured-secondary H-counter anchors for the external H byte. The byte values are
 * from the gendev t=768 record (Nemesis, 2010-07-26); Technical Overview p.35 supplies
 * the counter structure and the internal 7-bit ranges, not these external values. Each
 * tick is model-scoped: it is the line offset at which this model's existing linear
 * tick-to-H-unit formula first reaches that measured byte. The repeated hold entries
 * (H32 2940/2959, H40 2950/2966) keep the pre-jump byte through its last tick so the
 * jump to the sync range is a discrete next-tick step, never a slope through unmeasured
 * bytes. Between anchors the value is a linear interpolation (model-scoped); there is
 * no per-tick hardware table and no cycle-accuracy claim (HV-01, HV-03). */
typedef struct gw_vdp_h_anchor {
    uint32_t tick;
    uint8_t h;
} gw_vdp_h_anchor;

static const gw_vdp_h_anchor h32_anchors[] = {
    {   0u, 0x00u }, {  80u, 0x04u }, { 100u, 0x05u }, {2660u, 0x85u },
    {2940u, 0x93u }, {2959u, 0x93u }, {2960u, 0xE9u }, {3400u, 0xFFu },
};

static const gw_vdp_h_anchor h40_anchors[] = {
    {   0u, 0x00u }, {  82u, 0x05u }, {  98u, 0x06u }, {2675u, 0xA5u },
    {2950u, 0xB6u }, {2966u, 0xB6u }, {2967u, 0xE4u }, {3404u, 0xFFu },
};

/* Pick the last anchor at or before `tick`; the final anchor holds to the line end.
 * Otherwise interpolate linearly to the next anchor (the between-anchor rule). */
static unsigned h_anchor_value(const gw_vdp_h_anchor *anchors, size_t count, uint32_t tick)
{
    size_t i = 0;
    while (i + 1u < count && anchors[i + 1u].tick <= tick) ++i;
    if (i + 1u == count) return (unsigned)anchors[i].h;
    return (unsigned)anchors[i].h +
        ((unsigned)anchors[i + 1u].h - (unsigned)anchors[i].h) * (tick - anchors[i].tick) /
        (anchors[i + 1u].tick - anchors[i].tick);
}

/* HV counter word: V byte then H byte. NTSC follows the V28 sequence 0x00..0xEA
 * then 0xE5..0xFF. PAL follows 0x000..0x102 then 0x1CA..0x1FF before the external
 * low-byte projection. Both are the measured-secondary V28 sequences.
 * H is the const per-width anchor table above. The measured mid-line V increment at
 * H 0x85/0xA5 is recorded as an H anchor but not implemented here: the V byte stays a
 * function of the raster line, so the vblank-start assertion still reads 0xE0 (Phase 32
 * input). In interlace mode the V low bit is replaced by the current field parity, the
 * only interlace claim made here; the exact external interlace sequence is unknown
 * (Phase 32). */
unsigned gw_vdp_hv_word(const gw_machine *m)
{
    int h40 = m->vdp.reg[12] & 1u;
    uint32_t line = raster_line(m), offset = line_offset(m);
    unsigned vcount;
    if (m->config.profile == GW_PROFILE_VA3_PAL_E)
        vcount = line <= 258u ? line : 0x1CAu + (line - 259u);
    else
        vcount = line <= 0xeau ? line : 0xe5u + (line - 0xebu);
    vcount &= 0xffu;
    unsigned hcount = h40
        ? h_anchor_value(h40_anchors, sizeof(h40_anchors) / sizeof(h40_anchors[0]), offset)
        : h_anchor_value(h32_anchors, sizeof(h32_anchors) / sizeof(h32_anchors[0]), offset);
    if ((m->vdp.reg[12] & 0x06u) != 0u)
        vcount = (vcount & ~1u) | (unsigned)((m->tick / gw_field_ticks(m)) & 1u);
    return (vcount << 8) | hcount;
}

int gw_vdp_read(gw_machine *m, uint32_t address, unsigned size, uint32_t *value)
{
    if (size != 2) return unsupported_access(m, address);
    m->vdp.latch_pending = 0; /* Data, status and HV reads all clear the pending command word. */
    switch (address & 0xcu) {
    case 0x0:
        return read_data(m, address, value);
    case 0x4:
        *value = status_word(m);
        m->vdp.sprite_flags = 0;
        return 1;
    default:
        *value = gw_vdp_hv_word(m);
        return 1;
    }
}

/* A write to a full FIFO holds the CPU through bus time until the oldest entry lands at its
 * modeled access slot (D-20). Occupancy therefore never exceeds GW_VDP_FIFO_DEPTH. */
static int vdp_fifo_wait_slot(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    if (v->fifo_count == GW_VDP_FIFO_DEPTH) {
        if (v->fifo[0].commit_tick > m->tick) m->tick = v->fifo[0].commit_tick;
        gw_vdp_advance(m, m->tick);
        if (gw_stop_is_unsupported(m->cpu.stop_reason)) return 0;
    }
    return 1;
}

static int dma_fill_start(gw_machine *m, uint64_t after_tick, uint16_t data);

static int enqueue_data(gw_machine *m, uint32_t address, uint16_t data)
{
    gw_vdp *v = &m->vdp;
    uint64_t base;
    gw_vdp_fifo_entry *e;
    if (v->code != CODE_VRAM_WRITE && v->code != CODE_CRAM_WRITE && v->code != CODE_VSRAM_WRITE)
        return unsupported_access(m, address);
    if (v->code == CODE_VRAM_WRITE && (v->address & 1u)) return unsupported_access(m, address);
    if (!vdp_dma_wait_idle(m) || !vdp_fifo_wait_slot(m)) return 0;
    base = m->tick;
    if (v->fifo_count && v->fifo[v->fifo_count - 1].commit_tick >= base)
        base = v->fifo[v->fifo_count - 1].commit_tick + 1;
    e = &v->fifo[v->fifo_count++];
    e->commit_tick = gw_vdp_next_slot(m, base);
    e->address = v->address;
    e->data = data;
    e->code = v->code;
    v->address = (uint16_t)(v->address + v->reg[15]);
    if (v->dma.fill_pending) return dma_fill_start(m, e->commit_tick, data);
    return 1;
}

/* Fetch one DMA source word through the mapping checks of the CPU bus path but without
 * charging bus time: DMA time is governed by access slots, not by 68000 transfers
 * (Pattern 4, 02-RESEARCH). Only ROM within its loaded size and work RAM are mapped;
 * anything else stops with the byte address as fault and never reads out of bounds.
 * `gw_bus_span` speaks logical bus addresses and already translated the mapper window,
 * but `gw_bus_peek` is physical, so the same translation must be applied here. */
static int vdp_dma_source_word(gw_machine *m, uint32_t byte_address, uint16_t *word)
{
    uint32_t physical;
    if (!gw_bus_span(m, byte_address, 2, 0)) return unsupported_access(m, byte_address);
    physical = gw_mapper_rom_offset(m, byte_address);
    *word = (uint16_t)(((unsigned)gw_bus_peek(m, physical) << 8) |
                       gw_bus_peek(m, physical + 1u));
    return 1;
}

static uint32_t dma_length(const gw_vdp *v) { return (uint32_t)v->reg[19] | ((uint32_t)v->reg[20] << 8); }

/* 68000-to-VDP transfer (D-21). The CPU is halted for the whole transfer (Sega Technical
 * Overview 1.00 p.36): words are delivered at consecutive access slots (VRAM two per
 * word, CRAM/VSRAM one), every elapsed line renders through gw_vdp_advance before the
 * word that follows it lands, and
 * m->tick ends at the last delivery. The 23-bit word source increments within its
 * 128 KiB block (low 16 bits only). Length 0 transfers nothing (model-scoped; the
 * hardware meaning is unknown, see docs/video.md). */
static int vdp_dma_68k(gw_machine *m, uint32_t fault)
{
    gw_vdp *v = &m->vdp;
    gw_vdp_dma *d = &v->dma;
    uint32_t count = dma_length(v);
    unsigned cost = v->code == CODE_VRAM_WRITE ? GW_VDP_DMA_COST_VRAM_WORD : GW_VDP_DMA_COST_CRAM_WORD;
    uint64_t cursor = m->tick, last = m->tick;
    int ok = 1;
    if (v->fifo_count && v->fifo[v->fifo_count - 1].commit_tick >= cursor)
        cursor = v->fifo[v->fifo_count - 1].commit_tick + 1u; /* Queued writes land first. */
    d->mode = GW_VDP_DMA_68K;
    d->target_code = v->code;
    d->source = ((uint32_t)(v->reg[23] & 0x7fu) << 16) | ((uint32_t)v->reg[22] << 8) | v->reg[21];
    d->remaining = count;
    while (ok && d->remaining) {
        uint16_t word;
        gw_vdp_fifo_entry e;
        if (!vdp_dma_source_word(m, d->source << 1, &word)) { ok = 0; break; }
        if (v->code == CODE_VRAM_WRITE && (v->address & 1u)) { ok = unsupported_access(m, fault); break; }
        last = dma_take_slots(m, &cursor, cost);
        if (last - 1u > v->advanced_tick) {
            gw_vdp_advance(m, last - 1u); /* Lines before this delivery see the older VRAM. */
            if (gw_stop_is_unsupported(m->cpu.stop_reason)) { ok = 0; break; }
        }
        e.commit_tick = last;
        e.address = v->address;
        e.data = word;
        e.code = v->code;
        commit(v, &e, GW_VDP_VRAM_DMA68K);
        v->address = (uint16_t)(v->address + v->reg[15]);
        d->source = (d->source & UINT32_C(0x7f0000)) | ((d->source + 1u) & 0xffffu);
        --d->remaining;
    }
    d->mode = GW_VDP_DMA_IDLE;
    d->remaining = 0;
    if (!ok) return 0;
    if (last > m->tick) m->tick = last;
    gw_vdp_advance(m, m->tick);
    return !gw_stop_is_unsupported(m->cpu.stop_reason);
}

/* Fill: the command only arms it. The data-port write that follows lands as an ordinary
 * VRAM word through the FIFO; the high byte of that word then fills `length` bytes from
 * the next address, stepping by register 15, at one byte per slot with the CPU running
 * and the DMA status bit set. Byte-lane and odd-address details are unknown (docs/video.md). */
static int dma_fill_start(gw_machine *m, uint64_t after_tick, uint16_t data)
{
    gw_vdp *v = &m->vdp;
    gw_vdp_dma *d = &v->dma;
    uint64_t cursor = after_tick + 1u;
    d->fill_pending = 0;
    if (d->remaining == 0) return 1; /* Length 0: nothing (model-scoped). */
    d->mode = GW_VDP_DMA_FILL;
    d->fill_byte = (uint8_t)(data >> 8);
    d->dest = v->address;
    d->increment = v->reg[15];
    d->next_tick = dma_take_slots(m, &cursor, GW_VDP_DMA_COST_FILL_BYTE);
    return 1;
}

/* Copy: VRAM byte range to the current address, started by the command itself at the
 * copy rate (two slots per byte). The source is the 16-bit byte address in registers 21/22. */
static void dma_copy_start(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    gw_vdp_dma *d = &v->dma;
    uint64_t cursor = m->tick;
    if (v->fifo_count && v->fifo[v->fifo_count - 1].commit_tick >= cursor)
        cursor = v->fifo[v->fifo_count - 1].commit_tick + 1u;
    d->remaining = dma_length(v);
    if (d->remaining == 0) return;
    d->mode = GW_VDP_DMA_COPY;
    d->source = ((uint32_t)v->reg[22] << 8) | v->reg[21];
    d->dest = v->address;
    d->increment = v->reg[15];
    d->next_tick = dma_take_slots(m, &cursor, GW_VDP_DMA_COST_COPY_BYTE);
}

/* A completed control-port command with CD5 set and register 1 M1 set. `code` is the 6-bit
 * CD5..CD0 value. The DMA mode comes from register 23 and must agree with the code;
 * mismatches and read-direction DMA are unmodeled and stop fail-closed. M1-free commands
 * never reach here: hardware still updates the command/address registers, but only the M1
 * bit gates the transfer itself, so `write_control` runs them as their CD3..CD0 access. */
static int vdp_dma_command(gw_machine *m, uint32_t fault, unsigned code, uint16_t address)
{
    gw_vdp *v = &m->vdp;
    unsigned dmd = (unsigned)v->reg[23] >> 6;
    int is_write_target = code == (0x20u | CODE_VRAM_WRITE) || code == (0x20u | CODE_CRAM_WRITE) ||
                          code == (0x20u | CODE_VSRAM_WRITE);
    if (dmd < 2u ? !is_write_target : dmd == 2u ? code != (0x20u | CODE_VRAM_WRITE) : code != 0x30u)
        return unsupported_access(m, fault);
    if (!vdp_dma_wait_idle(m)) return 0;
    v->address = address;
    if (dmd < 2u) {
        v->code = (uint8_t)(code & 0x0fu);
        return vdp_dma_68k(m, fault);
    }
    if (dmd == 2u) {
        v->code = CODE_VRAM_WRITE;
        v->dma.fill_pending = 1;
        v->dma.remaining = dma_length(v);
        return 1;
    }
    v->code = 0x30; /* Data-port access after a copy stays fail-closed until a new command. */
    dma_copy_start(m);
    return 1;
}

static int write_control(gw_machine *m, uint32_t address, uint16_t word)
{
    gw_vdp *v = &m->vdp;
    unsigned code;
    if ((word & 0xc000u) == 0x8000u) { /* Register write clears a pending latch. */
        unsigned reg = (word >> 8) & 0x1fu;
        v->latch_pending = 0;
        if (reg < GW_VDP_REGISTERS) v->reg[reg] = (uint8_t)word;
        return 1;
    }
    if (!v->latch_pending) {
        v->latch_first = word;
        v->latch_pending = 1;
        return 1;
    }
    v->latch_pending = 0;
    code = (unsigned)(v->latch_first >> 14) | (((unsigned)(word >> 4) & 0xfu) << 2);
    v->dma.fill_pending = 0; /* Any new command disarms an unstarted fill. */
    if (code & 0x20u) {
        if (v->reg[1] & 0x10u)
            return vdp_dma_command(m, address, code,
                (uint16_t)((v->latch_first & 0x3fffu) | (((unsigned)word & 3u) << 14)));
        /* M1 clear: only CD5 is gated, so the command/address registers still update
         * but no DMA starts (Charles MacDonald, genvdp.txt; SpritesMind t=1291). The
         * following data accesses use CD4..CD0; CD4-bearing copy codes stay unmodeled
         * and fail closed below. Some games rely on this to re-point the VDP after a
         * transfer. */
        code &= 0x1fu;
    }
    if (code != CODE_VRAM_READ && code != CODE_VRAM_WRITE && code != CODE_CRAM_WRITE &&
        code != CODE_VSRAM_READ && code != CODE_VSRAM_WRITE && code != CODE_CRAM_READ)
        return unsupported_access(m, address); /* Undefined codes. */
    v->code = (uint8_t)code;
    v->address = (uint16_t)((v->latch_first & 0x3fffu) | (((unsigned)word & 3u) << 14));
    return 1;
}

int gw_vdp_write(gw_machine *m, uint32_t address, unsigned size, uint32_t value)
{
    if (size != 2) return unsupported_access(m, address); /* Byte writes not modeled. */
    switch (address & 0xcu) {
    case 0x0:
        m->vdp.latch_pending = 0;
        return enqueue_data(m, address, (uint16_t)value);
    case 0x4:
        return write_control(m, address, (uint16_t)value);
    default:
        return unsupported_access(m, address); /* HV counter / PSG range. */
    }
}
