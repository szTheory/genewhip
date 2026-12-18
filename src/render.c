/* SPDX-License-Identifier: MIT
 * Original per-line renderer and field publisher. Conventions follow the other
 * core modules; the CRAM conversion table is a Genewhip convention (see
 * docs/video.md), not a measured hardware transfer curve. Name-table, tile and
 * scroll formats follow the documented layouts summarised in docs/video.md.
 * Sprites follow the format and limits in the sprite model comment below.
 * Every VRAM address derived from guest-controlled tables is masked to 16 bits and
 * every scroll value to the plane size, so no guest value can index outside VRAM.
 */
#include "internal.h"

/* Genewhip convention: 3-bit CRAM channel v maps to level table[2 * v]. */
static const uint8_t level_table[15] = {
    0, 27, 49, 71, 87, 103, 119, 130, 146, 157, 174, 190, 206, 228, 255
};

/* Shadow/highlight (register 12 bit 3, S/TE) resolves inside the core to final XRGB8888 with
 * the same 15-level table, a Genewhip convention (assumption A5, never measured DAC output):
 * normal level_table[2v], shadow level_table[v], highlight level_table[v + 7]. The intensity
 * is validated and the index is at most 14, so no input indexes outside the table. */
static unsigned intensity_level(unsigned v, unsigned intensity)
{
    unsigned index = intensity == GW_INTENSITY_SHADOW ? v : intensity == GW_INTENSITY_HIGHLIGHT ? v + 7u : 2u * v;
    return level_table[index > 14u ? 14u : index];
}

uint32_t gw_cram_to_xrgb_intensity(uint16_t cram_word, unsigned intensity)
{
    uint32_t r = intensity_level((cram_word >> 1) & 7u, intensity);
    uint32_t g = intensity_level((cram_word >> 5) & 7u, intensity);
    uint32_t b = intensity_level((cram_word >> 9) & 7u, intensity);
    return (r << 16) | (g << 8) | b;
}

uint32_t gw_cram_to_xrgb(uint16_t cram_word)
{
    return gw_cram_to_xrgb_intensity(cram_word, GW_INTENSITY_NORMAL);
}


enum { PLANE_A = 0, PLANE_B = 1 };

/* Plane dimension in cells from a register-16 size code. Code 2 is documented as
 * prohibited; Genewhip treats it as 32 cells (Genewhip-defined, class unknown). */
static unsigned plane_cells(unsigned code)
{
    return code == 1u ? 64u : code == 3u ? 128u : 32u;
}

static unsigned vram_word(const gw_vdp *v, unsigned address)
{
    address &= 0xffffu;
    return ((unsigned)v->vram[address] << 8) | v->vram[(address + 1u) & 0xffffu];
}

/* Render-time field parity for interlace mode 2. Derived from the absolute index
 * of the line being rendered (o->next_line is that index while gw_render_line
 * runs), not from m->tick: gw_vdp_advance may already hold a far target tick, so
 * only the line index identifies which field this line belongs to. The status
 * and HV read paths stay on m->tick because they answer at the current time. */
static unsigned render_parity(const gw_machine *m)
{
    return (unsigned)((m->video.next_line / GW_LINES_PER_FIELD) & 1u);
}

/* Mode-2 (interlace mode 2) source row inside one 8x16 cell. A field line that
 * maps to plane/window row `py` samples source row 2*(py & 7) + parity, so the
 * two fields read complementary rows of the same 64-byte, two-tile cell. A
 * V-flip mirrors the whole 16-row cell, not one 8-row tile. */
static unsigned mode2_source_row(unsigned py, unsigned parity, unsigned entry)
{
    unsigned source_row = 2u * (py & 7u) + parity;
    return (entry & 0x1000u) ? 15u - source_row : source_row;
}

/* The tile entry to hand tile_pixel for a mode-2 source row: the cell's second
 * 8-row tile is the tile number plus source_row >> 3, the H-flip bit is kept and
 * the V-flip bit is cleared because the source row already carries the flip. */
static unsigned mode2_tile_entry(unsigned entry, unsigned source_row)
{
    unsigned tile = ((entry & 0x7ffu) + (source_row >> 3)) & 0x7ffu;
    return (entry & 0x0800u) | tile;
}

/* Horizontal scroll of a plane for a line (register 11 bits 1-0: 0 full screen, 2 per
 * 8-line cell, 3 per line; 1 is prohibited and read as full screen, class unknown).
 * The table at register 13 holds plane A then plane B per line (4 bytes); cell mode reads
 * the entry of the first line of the cell, line & ~7 (YaVDP; see docs/video.md). */
static unsigned hscroll_for_line(const gw_vdp *v, unsigned line, unsigned plane)
{
    unsigned mode = v->reg[11] & 3u;
    unsigned entry = mode == 3u ? line * 4u : mode == 2u ? (line & ~7u) * 4u : 0u;
    return vram_word(v, gw_vdp_hscroll_base(v) + entry + plane * 2u) & 0x3ffu;
}

/* Vertical scroll of a plane for the 16-pixel column holding pixel x (register 11 bit 2:
 * 0 full screen, entry 0/1; 1 per 2-cell column, entries 2k/2k+1). */
static unsigned vscroll_for_column(const gw_vdp *v, unsigned x, unsigned plane)
{
    unsigned index = (v->reg[11] & 4u) ? (x >> 4) * 2u + plane : plane;
    return index < 40u ? (unsigned)v->vsram[index] & 0x3ffu : 0u;
}

/* One 4-bpp pattern pixel (8 pixels per 32-bit row, leftmost in the high nibble). */
static unsigned tile_pixel(const gw_vdp *v, unsigned entry, unsigned px, unsigned py)
{
    unsigned row = (entry & 0x1000u) ? 7u - (py & 7u) : (py & 7u);
    unsigned col = (entry & 0x0800u) ? 7u - (px & 7u) : (px & 7u);
    unsigned byte = v->vram[((entry & 0x7ffu) * 32u + row * 4u + (col >> 1)) & 0xffffu];
    return (col & 1u) ? byte & 15u : byte >> 4;
}

/* Fill index (palette line * 16 + colour, 0 = transparent) and priority for one line. */
static void render_plane(gw_machine *m, unsigned line, unsigned plane, uint8_t *priority, uint8_t *index)
{
    const gw_vdp *v = &m->vdp;
    unsigned base = plane == PLANE_B ? gw_vdp_plane_b_base(v) : gw_vdp_plane_a_base(v);
    unsigned w = plane_cells(v->reg[16] & 3u), h = plane_cells((v->reg[16] >> 4) & 3u);
    unsigned hs = hscroll_for_line(v, line, plane), parity = render_parity(m), x;
    for (x = 0; x < m->video.back_width; ++x) {
        unsigned px = (x - hs) & (w * 8u - 1u);
        unsigned entry, colour;
        if (m->vdp.interlace2) {
            /* Bit 0 of the vertical scroll is ignored; the field line maps to a
             * source row of the two-tile cell (the name-table row is py >> 3). */
            unsigned py = (line + (vscroll_for_column(v, x, plane) >> 1u)) & (h * 8u - 1u);
            unsigned source_row;
            entry = vram_word(v, base + ((py >> 3) * w + (px >> 3)) * 2u);
            source_row = mode2_source_row(py, parity, entry);
            colour = tile_pixel(v, mode2_tile_entry(entry, source_row), px, source_row & 7u);
        } else {
            unsigned py = (line + vscroll_for_column(v, x, plane)) & (h * 8u - 1u);
            entry = vram_word(v, base + ((py >> 3) * w + (px >> 3)) * 2u);
            colour = tile_pixel(v, entry, px, py);
        }
        index[x] = (uint8_t)(colour ? ((entry >> 9) & 0x30u) + colour : 0u);
        priority[x] = (uint8_t)(entry >> 15);
    }
}

/* Window region test (registers 17 and 18): horizontally x is covered left of (RIGHT = 0) or
 * from (RIGHT = 1) twice the position in cells; vertically the same with 8-line units. A
 * pixel is in the window when either condition holds. */
static int window_covers(const gw_vdp *v, unsigned x, unsigned line)
{
    unsigned hp = ((unsigned)v->reg[17] & 0x1fu) * 16u, vp = ((unsigned)v->reg[18] & 0x1fu) * 8u;
    int h = (v->reg[17] & 0x80u) ? x >= hp : x < hp;
    int d = (v->reg[18] & 0x80u) ? line >= vp : line < vp;
    return h || d;
}

/* The window plane replaces plane A where it covers. It does not scroll. Its name table
 * is 64 cells wide in H40 and 32 in H32; the H40 base ignores register 3 bit 1. In
 * interlace mode 2 the same 8x16 source-row mapping as the planes applies. No separate
 * mode-2 window fixture exists: the window matrix is a non-interlaced contract and this
 * mapping is declared model-scoped in the ledger and docs/video.md. */
static void render_window(gw_machine *m, unsigned line, uint8_t *priority, uint8_t *index)
{
    const gw_vdp *v = &m->vdp;
    int h40 = (v->reg[12] & 1u) != 0;
    unsigned base = gw_vdp_window_base(v), w = h40 ? 64u : 32u, parity = render_parity(m), x;
    for (x = 0; x < m->video.back_width; ++x) {
        unsigned entry, colour;
        if (!window_covers(v, x, line)) continue;
        entry = vram_word(v, base + ((line >> 3) * w + (x >> 3)) * 2u);
        if (m->vdp.interlace2) {
            unsigned source_row = mode2_source_row(line, parity, entry);
            colour = tile_pixel(v, mode2_tile_entry(entry, source_row), x, source_row & 7u);
        } else {
            colour = tile_pixel(v, entry, x, line);
        }
        index[x] = (uint8_t)(colour ? ((entry >> 9) & 0x30u) + colour : 0u);
        priority[x] = (uint8_t)(entry >> 15);
    }
}

/* Sprite model (plutiedev sprites for the entry format and limits; masking, overflow and
 * collision semantics are reference-derived or unknown, see docs/video.md). The table is at
 * register 5 << 9 (register 5 bit 0 is ignored in H40). An 8-byte entry is: Y (word, 10 bits,
 * offset 128), size (byte: width cells - 1 in bits 3-2, height cells - 1 in bits 1-0), link
 * (byte, 7 bits, 0 ends the list), pattern word (priority 15, palette 14-13, V-flip 12, H-flip
 * 11, first tile 10-0) and X (word, 9 bits, offset 128). Tiles run column-major. Evaluation is
 * two explicit taps: select for line N runs at the tail of line N-1 and reads Y, size and link
 * from the write-through sat_cache (a register-5 base change does not reload it), binding the
 * cached Y/size into each candidate; fetch for line N runs at its head and reads only pattern
 * and X from the current base. Traversal starts at entry 0, follows cached links and visits at
 * most 80 (H40) or 64 (H32) entries, so a cyclic list terminates; a link past the 80-entry
 * cache ends the walk because those entries are outside the modelled window (the hardware case
 * is declared-unknown, docs/video.md). A line admits at most 20 (H40) or 16 (H32) touching
 * entries, X=0 included; the 21st/17th touching entry sets sprite_overflow and is dropped, so
 * sprite_overflow comes from the count source only. An X=0 entry is parsed, counted toward the
 * per-line and per-frame limits and counted in sprite_visited, but it is not drawn and never
 * sets sprite_collision or consumes the pixel budget. When it follows a drawable entry it also
 * suppresses every lower entry on that line (eval masked) and re-enables on the next line,
 * while a leading X=0 masks nothing ("first" means no drawable entry selected yet). Select owns
 * that decision with the X it reads at select time, so a guest X write between the taps can
 * mask lower entries using the select-time X while the sprite itself stays unselected. The
 * pixel budget (320/256 columns) is a Genewhip convention, not evidence: a sprite crossing it
 * draws its leftmost remaining columns, is charged to sprite_clipped and increments
 * sprite_overflow_lines, but never sets sprite_overflow. The first sprite drawn wins a pixel;
 * two opaque sprite pixels on one position set sprite_collision. Every address is masked to
 * 16 bits and every x is clipped to the active width before it indexes a line buffer. */
enum { SPRITE_OVERFLOW = 0x40, SPRITE_COLLISION = 0x20 };

/* Sprite Y to top-of-screen line. In interlace mode 2 only bits 9-1 are used: bit 0
 * is ignored, Y = 256 is the top of the screen and Y + 2 moves one field line. The
 * absolute origin and the 11-bit pattern base stay model choices; the encoding is
 * emulator-derived/declared-unknown (ledger row interlace-mode2-sprite-y). */
static int sprite_top(const gw_machine *m, unsigned y_word)
{
    return m->vdp.interlace2 ? (int)((y_word & 0x3feu) >> 1u) - 128
                             : (int)(y_word & 0x3ffu) - 128;
}

#ifdef GW_TEST_HOOKS
/* Hooks-only coherence helper: rebuild the attribute cache from the SAT window that
 * register 5 currently selects. It reads VRAM and writes only sat_cache; it is never
 * called by a core path, so it cannot become a live-VRAM fallback for the renderer. */
void gw_test_sat_cache_rebuild(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    unsigned slot;
    for (slot = 0; slot < GW_VDP_SAT_ENTRIES; ++slot) {
        unsigned at = (unsigned)((gw_vdp_sat_base(v) + slot * 8u) & 0xffffu);
        v->sat_cache[slot].y =
            (uint16_t)(((unsigned)v->vram[at] << 8) | v->vram[(at + 1u) & 0xffffu]);
        v->sat_cache[slot].size = v->vram[(at + 2u) & 0xffffu];
        v->sat_cache[slot].link = (uint8_t)(v->vram[(at + 3u) & 0xffffu] & 0x7fu);
    }
}
#endif

/* Phase 1 (select) for `line`: traverse the cached Y/size/link chain and bind the
 * touching entries into the eval buffer. This runs at the tail of the previous
 * line, so a guest write committed after it cannot change this line's position or
 * shape. It never reads pattern/X for the draw and never touches observation.partial
 * or sprite_flags; the per-line deltas are applied by the draw stage.
 *
 * Two per-line counters: `slots` counts every touching entry (X=0 included) toward
 * the per-line limit, and e->count counts the drawable entries bound for drawing.
 * The X word is read here, from the current SAT base, only to apply the X=0 rule;
 * the draw still uses the X fetched at line head. An X=0 entry is parsed and counted
 * but not bound; when a drawable entry was already selected it also stops the
 * traversal (eval masked) so lower entries are neither drawn nor visited. A leading
 * X=0 masks nothing. Re-initialising the buffer each call clears masked, which is
 * what re-enables masking on the next line. The 64/80 frame bound wraps the whole
 * loop, so an X=0 list cannot make it unbounded. */
void gw_render_sprite_select(gw_machine *m, uint32_t line)
{
    gw_vdp *v = &m->vdp;
    gw_vdp_sprite_eval *e = &v->sprite_eval;
    int h40 = (v->reg[12] & 1u) != 0;
    unsigned frame_limit = h40 ? 80u : 64u, line_limit = h40 ? 20u : 16u;
    unsigned entry = 0, visits, slots = 0;
    uint32_t base = gw_vdp_sat_base(v);
    /* Selecting line 0 is the field boundary: latch the field's interlace mode
     * here so the select and line 0's draw (which reuses this latch) bind and
     * render candidates under one mode. */
    if (line == 0u) v->interlace2 = (v->reg[12] & 0x06u) == 0x06u;
    memset(e, 0, sizeof(*e));
    e->line = (uint16_t)line;
    e->valid = 1;
    for (visits = 0; visits < frame_limit; ++visits) {
        const gw_vdp_sat_entry *sat = &v->sat_cache[entry];
        int top = sprite_top(m, sat->y);
        unsigned size = sat->size, link = sat->link & 0x7fu;
        int rows = (int)((size & 3u) + 1u) * 8, row = (int)line - top;
        ++e->visited_delta;
        if (row >= 0 && row < rows) {
            unsigned x;
            if (slots == line_limit) { /* The 21st (H40) / 17th (H32) touching entry. */
                e->overflow = 1;
                ++e->clipped_delta;           /* This sprite is dropped by the per-line limit. */
                ++e->overflow_entries_delta;  /* Entries dropped by the per-line limit only. */
                break;
            }
            x = vram_word(v, base + entry * 8u + 6u) & 0x1ffu;
            if (x == 0u) { /* Parsed and counted, but never drawn. */
                ++slots;
                ++e->clipped_delta;
                if (e->count > 0u) {
                    e->masked = 1; /* Suppress every lower entry on this line. */
                    break;
                }
            } else {
                ++slots;
                e->entries[e->count].y = sat->y;
                e->entries[e->count].size = sat->size;
                e->entries[e->count].slot = (uint8_t)entry;
                e->entries[e->count].pattern = 0u;
                e->entries[e->count].x = 0u;
                ++e->count;
            }
        }
        if (link == 0) break;
        if (link >= GW_VDP_SAT_ENTRIES) break; /* Outside the modelled cache window. */
        entry = link;
    }
}

/* Phase 2 (fetch) for `line`: fill each selected candidate's pattern and X from
 * the current SAT base, leaving the bound Y/size untouched. Re-selects first when
 * no selection exists for this line (the direct gw_render_line path). */
void gw_render_sprite_fetch(gw_machine *m, uint32_t line)
{
    gw_vdp *v = &m->vdp;
    gw_vdp_sprite_eval *e = &v->sprite_eval;
    unsigned base = gw_vdp_sat_base(v), i;
    if (!e->valid || e->line != (uint16_t)line) gw_render_sprite_select(m, line);
    if (e->fetched) return; /* Already fetched for this line: do not re-read. */
    for (i = 0; i < e->count; ++i) {
        unsigned at = base + (unsigned)e->entries[i].slot * 8u;
        e->entries[i].pattern = (uint16_t)vram_word(v, at + 4u);
        e->entries[i].x = (uint16_t)vram_word(v, at + 6u);
    }
    e->fetched = 1;
}

static void render_sprites(gw_machine *m, unsigned line, uint8_t *priority, uint8_t *index)
{
    gw_vdp *v = &m->vdp;
    gw_vdp_field_counters *c = &m->observation.partial;
    gw_vdp_sprite_eval *e = &v->sprite_eval;
    int h40 = (v->reg[12] & 1u) != 0;
    unsigned pixel_budget = h40 ? 320u : 256u, parity = render_parity(m);
    unsigned n, x;
    int overflow;
    for (x = 0; x < m->video.back_width; ++x) {
        index[x] = 0;
        priority[x] = 0;
    }
    /* Direct-call compatibility: gw_render_line may be used without the line loop,
     * so re-derive the fetch (which re-selects when needed) for this line. */
    if (!e->valid || e->line != (uint16_t)line || !e->fetched)
        gw_render_sprite_fetch(m, line);
    /* One counting site per event: select computed the deltas, this stage applies
     * them after the line-0 observation reset has already run. */
    c->sprite_visited += e->visited_delta;
    c->sprite_clipped += e->clipped_delta;
    c->sprite_overflow_entries += e->overflow_entries_delta;
    if (e->overflow) v->sprite_flags |= SPRITE_OVERFLOW; /* sprite_overflow: line limit exceeded */
    overflow = e->overflow;
    for (n = 0; n < e->count; ++n) {
        const gw_vdp_sprite_candidate *cand = &e->entries[n];
        unsigned size = cand->size, pattern = cand->pattern;
        unsigned w_cells = ((size >> 2) & 3u) + 1u, h_cells = (size & 3u) + 1u, i;
        int left = (int)(cand->x & 0x1ffu) - 128;
        unsigned py = (unsigned)((int)line - sprite_top(m, cand->y));
        unsigned columns = w_cells * 8u;
        unsigned row_value, column_stride, row_stride;
        int drew = 0, clipped = 0;
        if (pixel_budget < columns) {
            /* Genewhip pixel-budget convention (not evidence): draw the leftmost
             * columns left in the budget and charge the cut to sprite_clipped and
             * sprite_overflow_lines. It deliberately does NOT set sprite_overflow:
             * SOVR is the count source's flag only. The alternative "either limit
             * sets SOVR" outcome stays a recorded candidate, not an expectation. */
            overflow = 1;
            clipped = 1;
            columns = pixel_budget;
        }
        pixel_budget -= columns;
        if (m->vdp.interlace2) {
            /* A 2-cell-tall sprite spans h_cells 8x16 cells: the source row runs over
             * the whole sprite (0 .. h_cells*16-1), the column stride is two tiles per
             * cell and the vertical term is source_row >> 3, so rows 8..15 read the
             * second cell's tiles instead of re-reading cell 0. The V-flip mirrors the
             * whole sprite across h_cells*16 rows, not one 16-row cell. */
            unsigned source_row = 2u * py + parity;
            if (pattern & 0x1000u) source_row = h_cells * 16u - 1u - source_row;
            row_value = source_row & 7u;
            column_stride = h_cells * 2u;
            row_stride = source_row >> 3;
        } else {
            if (pattern & 0x1000u) py = h_cells * 8u - 1u - py;
            row_value = py;
            column_stride = h_cells;
            row_stride = py >> 3;
        }
        for (i = 0; i < columns; ++i) {
            int sx = left + (int)i;
            unsigned px = (pattern & 0x0800u) ? w_cells * 8u - 1u - i : i;
            unsigned tile = ((pattern & 0x7ffu) + (px >> 3) * column_stride + row_stride) & 0x7ffu;
            unsigned colour;
            if (sx < 0 || sx >= (int)m->video.back_width) { clipped = 1; continue; }
            colour = tile_pixel(v, tile, px, row_value);
            if (!colour) continue;
            if (index[sx]) {
                v->sprite_flags |= SPRITE_COLLISION; /* sprite_collision: opaque pixels overlap */
                ++c->sprite_collision_pixels;
                continue;
            }
            index[sx] = (uint8_t)(((pattern >> 9) & 0x30u) + colour);
            priority[sx] = (uint8_t)(pattern >> 15);
            drew = 1;
        }
        if (drew) ++c->sprite_drawn;
        if (clipped) ++c->sprite_clipped;
    }
    if (overflow) ++c->sprite_overflow_lines;
    /* Consumed: a repeated direct render re-derives rather than double-counts. */
    e->valid = 0;
    e->fetched = 0;
}

/* Layer order, front to back: sprite high, A high, B high, sprite low, A low, B low, backdrop.
 * Index 0 of a layer is transparent. With S/TE (register 12 bit 3) the winning layer's priority
 * bit selects the base intensity (high normal, low or backdrop shadow) and sprite pixels of
 * palette 3 colour 14 (highlight operator) and 15 (shadow operator) are not drawn: they move
 * the intensity of whatever lies below (highlight: shadow to normal, normal to highlight;
 * shadow: always shadow). Genewhip convention, see docs/video.md. */
enum { OP_HIGHLIGHT = 0x3e, OP_SHADOW = 0x3f };

static void compose_line(gw_machine *m, uint32_t *row, uint16_t backdrop_word,
    const uint8_t *a_pri, const uint8_t *a_idx, const uint8_t *b_pri, const uint8_t *b_idx,
    const uint8_t *s_pri, const uint8_t *s_idx)
{
    const gw_vdp *v = &m->vdp;
    gw_vdp_field_counters *c = &m->observation.partial;
    int sh = (v->reg[12] & 8u) != 0;
    unsigned x;
    for (x = 0; x < m->video.back_width; ++x) {
        unsigned pick = 0, high = 0, op = 0, spr = s_idx[x], intensity = GW_INTENSITY_NORMAL;
        /* Layer coverage counts every nonzero layer index, independent of the
         * final priority and shadow/highlight resolution. */
        if (a_idx[x]) ++c->plane_a_pixels;
        if (b_idx[x]) ++c->plane_b_pixels;
        if (s_idx[x]) ++c->sprite_pixels;
        if (sh && (spr == OP_HIGHLIGHT || spr == OP_SHADOW)) { op = spr; spr = 0; }
        if (spr && s_pri[x]) { pick = spr; high = 1; }
        else if (a_idx[x] && a_pri[x]) { pick = a_idx[x]; high = 1; }
        else if (b_idx[x] && b_pri[x]) { pick = b_idx[x]; high = 1; }
        else if (spr) pick = spr;
        else if (a_idx[x]) pick = a_idx[x];
        else if (b_idx[x]) pick = b_idx[x];
        if (sh) {
            intensity = high ? GW_INTENSITY_NORMAL : GW_INTENSITY_SHADOW;
            if (op == OP_HIGHLIGHT) intensity = intensity == GW_INTENSITY_SHADOW ? GW_INTENSITY_NORMAL : GW_INTENSITY_HIGHLIGHT;
            else if (op == OP_SHADOW) intensity = GW_INTENSITY_SHADOW;
        }
        row[x] = gw_cram_to_xrgb_intensity(pick ? v->cram[pick] : backdrop_word, intensity);
    }
}

void gw_render_line(gw_machine *m, uint32_t line)
{
    gw_video_out *o = &m->video;
    const gw_vdp *v = &m->vdp;
    uint32_t *row = o->buffers[o->back][line];
    uint32_t backdrop, x;
    uint16_t backdrop_word;
    uint8_t a_pri[GW_VDP_MAX_WIDTH], a_idx[GW_VDP_MAX_WIDTH];
    uint8_t b_pri[GW_VDP_MAX_WIDTH], b_idx[GW_VDP_MAX_WIDTH];
    uint8_t s_pri[GW_VDP_MAX_WIDTH], s_idx[GW_VDP_MAX_WIDTH];
    if (line == 0) {
        o->back_width = (v->reg[12] & 1u) ? 320u : 256u; /* Latched per field. */
        /* The interlace mode is latched with the field's line-0 selection (see
         * gw_render_sprite_select), so the select tap and this draw tap use one
         * mode. A direct render without that selection latches it here. */
        if (!v->sprite_eval.valid || v->sprite_eval.line != 0u)
            m->vdp.interlace2 = (v->reg[12] & 0x06u) == 0x06u; /* LSM 11 latched per field. */
        memset(&m->observation.partial, 0, sizeof(m->observation.partial));
    }
    backdrop_word = v->cram[v->reg[7] & 0x3fu];
    backdrop = gw_cram_to_xrgb(backdrop_word);
    if (!(v->reg[1] & 0x40u)) { /* Display disabled: backdrop only. */
        ++m->observation.partial.display_disabled_lines;
        for (x = 0; x < o->back_width; ++x) row[x] = backdrop;
        return;
    }
    ++m->observation.partial.display_enabled_lines;
    render_plane(m, line, PLANE_A, a_pri, a_idx);
    render_plane(m, line, PLANE_B, b_pri, b_idx);
    render_window(m, line, a_pri, a_idx);
    render_sprites(m, line, s_pri, s_idx);
    compose_line(m, row, backdrop_word, a_pri, a_idx, b_pri, b_idx, s_pri, s_idx);
    /* Left-column blanking (register 0 bit 5). This is the only provably output-only
     * insertion point: compose_line and render_sprites have already produced every
     * pixel counter and sprite flag, so overwriting the first eight composed pixels
     * here cannot suppress a counter increment, a collision or a pixel-budget charge.
     * The fill matches compose_line's backdrop intensity (shadow under S/TE), so a
     * blanked column looks like a backdrop column on the same line. The eight-pixel
     * width is a Genewhip convention and the stale-line cause is inferred, not
     * measured (docs/video.md, ledger row lcb). */
    if (v->reg[0] & 0x20u) {
        int sh = (v->reg[12] & 8u) != 0;
        uint32_t blank = gw_cram_to_xrgb_intensity(
            backdrop_word, sh ? GW_INTENSITY_SHADOW : GW_INTENSITY_NORMAL);
        for (x = 0; x < 8u && x < o->back_width; ++x) row[x] = blank;
    }
}

void gw_render_publish(gw_machine *m, uint64_t sequence)
{
    gw_video_out *o = &m->video;
    /* Latch the per-field counters before the buffers swap. Observation-only. */
    m->observation.last = m->observation.partial;
    m->observation.last_field_sequence = sequence;
    o->front_width = o->back_width;
    o->front_sequence = sequence;
    o->has_field = 1;
    o->back ^= 1u;
    ++o->fields_this_run;
}
