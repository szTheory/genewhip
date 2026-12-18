/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the window edge matrix (plan GW-32-04,
 * DISP-05). This is not hardware evidence: the Technical Overview documents the
 * RIGT/DOWN regions and their union, and this fixture proves the renderer covers
 * exactly the authored rectangle for each cell, with a per-cell negative control.
 *
 * One H32 and one H40 scene program distinct VRAM bases for plane A, plane B, the
 * window, the SAT and the hscroll table, each asserted through the shared helpers
 * before rendering. Every layer is filled so every sampled x and line resolves to
 * that layer's colour; the window tile carries a column ramp so a horizontally
 * shifted sample differs.
 *
 * Cells cover left/right edges at two WHP values, top/bottom edges at two WVP
 * values, both WVP=0/DOWN pairs, the empty region, the union rule, absolute-column
 * indexing under a nonzero plane A hscroll, and the H40 base bit-1/bit-2 masks.
 * Each cell flips exactly one register bit and requires the old coverage to be
 * false. Expectations are authored rectangles observed in rendered pixels, never a
 * second copy of the renderer predicate.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("window_matrix_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

/* Authored colour literals, never read back from the renderer. Each is the
 * documented table value for its CRAM word at normal intensity (docs/video.md). */
#define PLANE_A_WORD   0x0EEEu /* grey v = 7 -> 0xFFFFFF */
#define PLANE_B_WORD   0x00E0u /* green v = 7 -> 0x00FF00 */
#define BACKDROP_WORD  0x0222u /* grey v = 1 -> 0x313131 */

#define PLANE_A_COLOUR 0xFFFFFFu

/* The window tile is a column ramp: colour c = 1..8 maps to red level v = c & 7. */
#define WINDOW_WORD_BASE(v) ((uint16_t)((v) << 1))
#define WINDOW_COLOUR_0 0x310000u /* colour 1, red v = 1 */
#define WINDOW_COLOUR_1 0x570000u /* colour 2, red v = 2 */
#define WINDOW_COLOUR_2 0x770000u /* colour 3, red v = 3 */
#define WINDOW_COLOUR_3 0x920000u /* colour 4, red v = 4 */
#define WINDOW_COLOUR_4 0xAE0000u /* colour 5, red v = 5 */
#define WINDOW_COLOUR_5 0xCE0000u /* colour 6, red v = 6 */
#define WINDOW_COLOUR_6 0xFF0000u /* colour 7, red v = 7 */
#define WINDOW_COLOUR_7 0x000000u /* colour 8, red v = 0 */

#define LAST_X   0xFFFFu /* probe sentinel: the last active column for the width */
#define NO_POINT 0xFFFFu /* table sentinel: no probe on this slot */

static const uint32_t window_colours[8] = {
    WINDOW_COLOUR_0, WINDOW_COLOUR_1, WINDOW_COLOUR_2, WINDOW_COLOUR_3,
    WINDOW_COLOUR_4, WINDOW_COLOUR_5, WINDOW_COLOUR_6, WINDOW_COLOUR_7
};

static void put_word(gw_vdp *v, unsigned address, unsigned word)
{
    v->vram[address & 0xffffu] = (uint8_t)(word >> 8);
    v->vram[(address + 1u) & 0xffffu] = (uint8_t)word;
}

static void put_tile(gw_vdp *v, unsigned tile, uint8_t byte)
{
    unsigned i;
    for (i = 0; i < 32u; ++i) v->vram[(tile * 32u + i) & 0xffffu] = byte;
}

/* Tile 0x484: every row's four bytes are 0x12 0x34 0x56 0x78, so columns 0..7
 * resolve to colours 1..8. A sample taken at a shifted column differs. */
static void put_ramp_tile(gw_vdp *v, unsigned tile)
{
    static const uint8_t ramp[4] = {0x12u, 0x34u, 0x56u, 0x78u};
    unsigned row, i;
    for (row = 0; row < 8u; ++row)
        for (i = 0; i < 4u; ++i)
            v->vram[(tile * 32u + row * 4u + i) & 0xffffu] = ramp[i];
}

static void fill_name_table(gw_vdp *v, unsigned base, unsigned entries, unsigned word)
{
    unsigned i;
    for (i = 0; i < entries; ++i) put_word(v, base + i * 2u, word);
}

/* Programs a Mode-5 scene without executing guest code. Every layer gets a
 * distinct VRAM base so no two structures alias, and the window name table is
 * fully programmed so a covered pixel can never read transparent tile 0. */
static gw_machine *scene(int h40)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    gw_vdp *v = &m->vdp;
    unsigned window_base;

    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    v->reg[1] = 0x44u;                  /* Mode 5 selected, display enabled. */
    v->reg[12] = h40 ? 0x81u : 0x00u;   /* RS0 == RS1; bit 0 selects the width. */
    v->reg[2] = 0x20u;                  /* Plane A base 0x8000. */
    v->reg[3] = h40 ? 0x08u : 0x0Cu;    /* Window base 0x2000 (H40) / 0x3000 (H32). */
    v->reg[4] = 0x05u;                  /* Plane B base 0xA000. */
    v->reg[5] = 0x20u;                  /* SAT base 0x4000. */
    v->reg[7] = 0u;                     /* Backdrop CRAM index. */
    v->reg[11] = 0x00u;                 /* Full-screen hscroll unless a cell says otherwise. */
    v->reg[13] = 0x30u;                 /* Hscroll base 0xC000. */
    v->reg[15] = 2u;                    /* Auto-increment. */
    v->reg[16] = 0x00u;                 /* 32x32 planes. */
    v->reg[17] = 0x00u;                 /* Window off until a cell sets it. */
    v->reg[18] = 0x00u;

    CHECK(gw_vdp_plane_a_base(v) == 0x8000u, "plane A base 0x8000");
    CHECK(gw_vdp_plane_b_base(v) == 0xA000u, "plane B base 0xA000");
    window_base = h40 ? 0x2000u : 0x3000u;
    CHECK(gw_vdp_window_base(v) == window_base, "window base is distinct");
    CHECK(gw_vdp_sat_base(v) == 0x4000u, "SAT base 0x4000");
    CHECK(gw_vdp_hscroll_base(v) == 0xC000u, "hscroll base 0xC000");

    v->cram[0] = BACKDROP_WORD;
    v->cram[2] = PLANE_A_WORD;
    v->cram[0x12] = PLANE_B_WORD;
    v->cram[0x31] = WINDOW_WORD_BASE(1u);
    v->cram[0x32] = WINDOW_WORD_BASE(2u);
    v->cram[0x33] = WINDOW_WORD_BASE(3u);
    v->cram[0x34] = WINDOW_WORD_BASE(4u);
    v->cram[0x35] = WINDOW_WORD_BASE(5u);
    v->cram[0x36] = WINDOW_WORD_BASE(6u);
    v->cram[0x37] = WINDOW_WORD_BASE(7u);
    v->cram[0x38] = WINDOW_WORD_BASE(0u);

    /* Tile data sits from 0x9000 upward, above the plane A table and below plane B. */
    put_tile(v, 0x480u, 0x22u);         /* Plane A pixels resolve to CRAM index 2. */
    put_tile(v, 0x482u, 0x22u);         /* Plane B pixels resolve to CRAM index 0x12. */
    put_ramp_tile(v, 0x484u);           /* Window pixels resolve to CRAM 0x31..0x38. */

    fill_name_table(v, gw_vdp_plane_a_base(v), 32u * 32u, 0x8480u);
    fill_name_table(v, gw_vdp_plane_b_base(v), 32u * 32u, 0x2482u);
    fill_name_table(v, window_base, h40 ? 64u * 32u : 32u * 32u, 0x6484u);
    return m;
}

static unsigned resolve_x(gw_machine *m, unsigned x)
{
    return x == LAST_X ? m->video.back_width - 1u : x;
}

static uint32_t pixel_at(gw_machine *m, unsigned line, unsigned x)
{
    return m->video.buffers[m->video.back][line][x];
}

/* A covered pixel is the window's column-ramp colour; an uncovered pixel is the
 * uniform plane A colour. Both are authored literals, not renderer reads. */
static void check_covered(gw_machine *m, unsigned line, unsigned x, int covered,
                          const char *name)
{
    unsigned column = resolve_x(m, x);
    uint32_t pixel = pixel_at(m, line, column);
    if (covered)
        CHECK(pixel == window_colours[column & 7u], name);
    else
        CHECK(pixel == PLANE_A_COLOUR, name);
}

typedef struct cell {
    const char *name;
    uint8_t r17, r18;
    unsigned line_a, x_a;   /* first probe */
    unsigned line_b, x_b;   /* second probe, NO_POINT when unused */
    unsigned edge_line, edge_x; /* a point expected uncovered, NO_POINT when none */
    int initial_covered;    /* expectation at every probe above */
    uint8_t mut_reg;        /* 3, 17 or 18: exactly one relevant register */
    uint8_t mut_value;
    unsigned ctrl_line, ctrl_x; /* probe that must flip after the mutation */
} cell;

/* Left/right and top/bottom edges at two positions each, both WVP=0/DOWN pairs,
 * and the empty region. Each row mutates one register bit and requires the old
 * coverage at the control point to become false (or, for the empty row, true). */
static const cell cells[] = {
    {"left edge x < 16", 0x01u, 0x00u, 0u, 0u, 0u, 15u, 0u, 16u, 1, 17, 0x81u, 0u, 15u},
    {"right edge x >= 16", 0x81u, 0x00u, 0u, 16u, 0u, LAST_X, 0u, 15u, 1, 17, 0x01u, 0u, 16u},
    {"left edge x < 32", 0x02u, 0x00u, 0u, 0u, 0u, 31u, 0u, 32u, 1, 17, 0x82u, 0u, 31u},
    {"right edge x >= 32", 0x82u, 0x00u, 0u, 32u, 0u, LAST_X, 0u, 31u, 1, 17, 0x02u, 0u, 32u},
    {"all x", 0x80u, 0x01u, 0u, 0u, 100u, 200u, NO_POINT, NO_POINT, 1, 17, 0x00u, 100u, 200u},
    {"top lines < 8", 0x00u, 0x01u, 0u, 100u, 7u, 100u, 8u, 100u, 1, 18, 0x81u, 0u, 100u},
    {"top lines < 16", 0x00u, 0x02u, 0u, 100u, 15u, 100u, 16u, 100u, 1, 18, 0x82u, 0u, 100u},
    {"bottom lines >= 8", 0x00u, 0x81u, 8u, 100u, 223u, 100u, 7u, 100u, 1, 18, 0x01u, 8u, 100u},
    {"empty region", 0x00u, 0x00u, 0u, 0u, 100u, 200u, NO_POINT, NO_POINT, 0, 18, 0x80u, 0u, 0u},
    {"bottom all lines", 0x00u, 0x80u, 0u, 100u, 223u, 100u, NO_POINT, NO_POINT, 1, 18, 0x00u, 0u, 100u},
};

static void run_cell(const cell *c, int h40)
{
    gw_machine *m = scene(h40);
    char label[128];

    m->vdp.reg[17] = c->r17;
    m->vdp.reg[18] = c->r18;
    gw_render_line(m, 0u); /* Latch back_width for the width under test. */

    snprintf(label, sizeof(label), "%s: first probe", c->name);
    gw_render_line(m, c->line_a);
    check_covered(m, c->line_a, c->x_a, c->initial_covered, label);

    if (c->x_b != NO_POINT) {
        snprintf(label, sizeof(label), "%s: second probe", c->name);
        gw_render_line(m, c->line_b);
        check_covered(m, c->line_b, c->x_b, c->initial_covered, label);
    }
    if (c->edge_x != NO_POINT) {
        snprintf(label, sizeof(label), "%s: one step outside", c->name);
        gw_render_line(m, c->edge_line);
        check_covered(m, c->edge_line, c->edge_x, !c->initial_covered, label);
    }

    snprintf(label, sizeof(label), "%s: negative control flips one bit", c->name);
    switch (c->mut_reg) {
    case 17u: m->vdp.reg[17] = c->mut_value; break;
    case 18u: m->vdp.reg[18] = c->mut_value; break;
    default:  m->vdp.reg[3] = c->mut_value; break;
    }
    gw_render_line(m, c->ctrl_line);
    check_covered(m, c->ctrl_line, c->ctrl_x, !c->initial_covered, label);

    gw_destroy(m);
}

/* Union rule (T-32-10): RIGT=0/WHP=1 makes the horizontal condition x < 16, and
 * DOWN=1/WVP=8 makes the vertical condition line >= 64. A horizontal-only pixel
 * (line 0, x = 4) and a vertical-only pixel (line 100, x = 200) must both be
 * window; a pixel covered by neither (line 0, x = 200) must not; a pixel covered
 * by both (line 100, x = 4) must be. An intersection implementation fails the
 * first two probes, and the neither probe proves the scene is not covering all. */
static void union_cell(int h40)
{
    gw_machine *m = scene(h40);

    m->vdp.reg[17] = 0x01u;
    m->vdp.reg[18] = 0x88u;
    gw_render_line(m, 0u); /* Latch width. */

    gw_render_line(m, 0u);
    check_covered(m, 0u, 4u, 1, "union: horizontal-only pixel is window");
    check_covered(m, 0u, 200u, 0, "union: pixel covered by neither is not window");
    gw_render_line(m, 100u);
    check_covered(m, 100u, 200u, 1, "union: vertical-only pixel is window");
    check_covered(m, 100u, 4u, 1, "union: pixel covered by both is window");

    /* RIGT flipped: the horizontal-only probe loses its only condition. */
    m->vdp.reg[17] = 0x81u;
    gw_render_line(m, 0u);
    check_covered(m, 0u, 4u, 0, "union control: RIGT flip drops the horizontal-only pixel");
    m->vdp.reg[17] = 0x01u;

    /* DOWN cleared: the vertical-only probe becomes line < 8 and line 100 misses. */
    m->vdp.reg[18] = 0x08u;
    gw_render_line(m, 100u);
    check_covered(m, 100u, 200u, 0, "union control: DOWN flip drops the vertical-only pixel");

    gw_destroy(m);
}

/* Absolute-column indexing (T-32-11): the window does not scroll. A nonzero plane
 * A per-line hscroll is programmed; the window pixel at x = 0 must still be the
 * window tile's column-0 colour. An implementation that sampled the window through
 * plane A's scroll would read column 3 here, and column 7 for the second scene. */
static void absolute_column_cell(int h40)
{
    gw_machine *a = scene(h40);
    gw_machine *b = scene(h40);

    a->vdp.reg[17] = 0x01u;
    a->vdp.reg[11] = 0x03u; /* Per-line hscroll. */
    put_word(&a->vdp, 0xC000u, 5u);
    b->vdp.reg[17] = 0x01u;
    b->vdp.reg[11] = 0x03u;
    put_word(&b->vdp, 0xC000u, 1u);

    gw_render_line(a, 0u);
    CHECK(pixel_at(a, 0u, 0u) == WINDOW_COLOUR_0,
          "absolute column: x=0 is window column 0 with hscroll 5");
    CHECK(pixel_at(a, 0u, 7u) == WINDOW_COLOUR_7,
          "absolute column: x=7 is window column 7 with hscroll 5");

    gw_render_line(b, 0u);
    CHECK(pixel_at(b, 0u, 0u) == WINDOW_COLOUR_0,
          "absolute column: hscroll 1 leaves the x=0 sample on column 0");

    /* Negative control: clearing RIGT removes the window at x = 0. */
    a->vdp.reg[17] = 0x81u;
    gw_render_line(a, 0u);
    CHECK(pixel_at(a, 0u, 0u) == PLANE_A_COLOUR,
          "absolute column control: RIGT flip drops the window at x=0");

    gw_destroy(a);
    gw_destroy(b);
}

/* Base-mask cells (T-32-12): H40 ignores register 3 bit 1 and keeps bit 2; H32
 * keeps bit 1. Literal bases, asserted through the shared helper. */
static void base_mask_cells(void)
{
    gw_machine *m = scene(1); /* H40 */

    m->vdp.reg[3] = 0x00u;
    CHECK(gw_vdp_window_base(&m->vdp) == 0x0000u, "H40 reg3 0x00 -> base 0");
    m->vdp.reg[3] = 0x02u;
    CHECK(gw_vdp_window_base(&m->vdp) == 0x0000u, "H40 bit 1 does not move the base");
    m->vdp.reg[3] = 0x04u;
    CHECK(gw_vdp_window_base(&m->vdp) == 0x1000u, "H40 bit 2 moves the base");
    CHECK(gw_vdp_window_base(&m->vdp) != 0x0000u,
          "H40 control: bit 2 differs from bit 1");
    gw_destroy(m);

    m = scene(0); /* H32 */
    m->vdp.reg[3] = 0x00u;
    CHECK(gw_vdp_window_base(&m->vdp) == 0x0000u, "H32 reg3 0x00 -> base 0");
    m->vdp.reg[3] = 0x02u;
    CHECK(gw_vdp_window_base(&m->vdp) == 0x0800u, "H32 bit 1 moves the base");
    CHECK(gw_vdp_window_base(&m->vdp) != 0x0000u,
          "H32 control: bit 1 differs from reg3 0x00");
    m->vdp.reg[3] = 0x04u;
    CHECK(gw_vdp_window_base(&m->vdp) == 0x1000u, "H32 bit 2 moves the base");
    gw_destroy(m);
}

int main(void)
{
    unsigned i, h40;
    for (h40 = 0; h40 < 2u; ++h40) {
        for (i = 0; i < sizeof(cells) / sizeof(cells[0]); ++i) run_cell(&cells[i], (int)h40);
        union_cell((int)h40);
        absolute_column_cell((int)h40);
    }
    base_mask_cells();
    puts("window_matrix_contract: PASS");
    return 0;
}
#endif
