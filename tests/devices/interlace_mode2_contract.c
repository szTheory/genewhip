/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for interlace mode 2 (plan GW-32-06,
 * ILACE-02 geometry half). This is not hardware evidence. The 8x16 cell, the 448
 * source lines across two 224-line fields and the ODD status bit are
 * primary-document facts; sprite Y bits 9-1, VSRAM bit 0 ignored and the two-line
 * hscroll entry are emulator-derived/declared-unknown, and the Technical Overview
 * p.50 describes an 11-bit effective V scroll, so the ignored bit is a locked
 * model rule rather than a resolved hardware claim. The mode-2 window mapping is
 * model-scoped and has no separate fixture.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("interlace_mode2_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

#define FIELD_LINES 224u
#define FRAME_LINES 262u

/* Authored CRAM words with distinct XRGB values, the same literals the earlier
 * display contracts verify against the conversion table (docs/video.md). */
#define BACKDROP_WORD  0x0E2Au
#define BACKDROP_COLOUR 0xAE31FFu
#define COLOUR1_WORD   0x000Eu /* red */
#define COLOUR2_WORD   0x00E0u /* green */
#define COLOUR3_WORD   0x0E00u /* blue */
#define COLOUR4_WORD   0x0EE0u /* cyan */
#define COLOUR5_WORD   0x0E0Eu /* magenta */
#define COLOUR6_WORD   0x00EEu /* yellow */
#define COLOUR7_WORD   0x0222u /* grey level 1 */
#define COLOUR8_WORD   0x0444u /* grey level 2 */
#define COLOUR1_COLOUR 0xFF0000u
#define COLOUR3_COLOUR 0x0000FFu
#define COLOUR4_COLOUR 0x00FFFFu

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

static void fill_name_table(gw_vdp *v, unsigned base, unsigned entries, unsigned word)
{
    unsigned i;
    for (i = 0; i < entries; ++i) put_word(v, base + i * 2u, word);
}

/* Every rendered mode-2 scene programs a distinct VRAM base for each structure
 * and asserts it through the shared helpers before rendering. */
static gw_machine *plain_scene(int interlace)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    gw_vdp *v = &m->vdp;
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    v->reg[1] = 0x44u;                  /* Mode 5 selected, display enabled. */
    v->reg[12] = interlace ? 0x87u : 0x81u; /* LSM 11 + H40, or H40 non-interlaced. */
    v->reg[2] = 0x20u;                  /* Plane A base 0x8000. */
    v->reg[3] = 0x0Cu;                  /* Window base 0x3000 (H40 mask 0x3c). */
    v->reg[4] = 0x05u;                  /* Plane B base 0xA000. */
    v->reg[5] = 0x20u;                  /* SAT base 0x4000. */
    v->reg[7] = 0u;                     /* Backdrop CRAM index. */
    v->reg[11] = 0x00u;                 /* Full-screen scroll unless a case sets it. */
    v->reg[13] = 0x30u;                 /* Hscroll base 0xC000. */
    v->reg[15] = 2u;                    /* Auto-increment. */
    v->reg[16] = 0x00u;                 /* 32x32 planes. */
    v->reg[17] = 0x00u;                 /* Window off. */
    v->reg[18] = 0x00u;
    CHECK(gw_vdp_plane_a_base(v) == 0x8000u, "plane A base 0x8000");
    CHECK(gw_vdp_plane_b_base(v) == 0xA000u, "plane B base 0xA000");
    CHECK(gw_vdp_window_base(v) == 0x3000u, "window base 0x3000");
    CHECK(gw_vdp_sat_base(v) == 0x4000u, "SAT base 0x4000");
    CHECK(gw_vdp_hscroll_base(v) == 0xC000u, "hscroll base 0xC000");
    return m;
}

static void set_sprite_cram(gw_vdp *v)
{
    v->cram[0] = BACKDROP_WORD;
    v->cram[1] = COLOUR1_WORD;
    v->cram[2] = COLOUR2_WORD;
    v->cram[3] = COLOUR3_WORD;
    v->cram[4] = COLOUR4_WORD;
}

/* --------------------------------------------------------------------------------
 * Field-wide 448 source lines across two 224-line fields
 * -------------------------------------------------------------------------------- */

/* Two 15-level digits per source row are not enough to hold a 0..447 index, so
 * each of the eight pixels carries a base-15 digit + 1 (never transparent). The
 * whole 8-pixel tuple then uniquely encodes (cell row, source row). */
static void put_cell(gw_vdp *v, unsigned cell_row)
{
    unsigned tile = 0x480u + cell_row * 2u, src, j;
    for (src = 0; src < 16u; ++src) {
        unsigned value = cell_row * 16u + src;
        unsigned rowtile = tile + (src >> 3u), row = src & 7u;
        for (j = 0; j < 8u; ++j) {
            unsigned digit = value % 15u + 1u;
            unsigned byte = (rowtile * 32u + row * 4u + (j >> 1u)) & 0xffffu;
            value /= 15u;
            v->vram[byte] = (j & 1u) ? (uint8_t)(v->vram[byte] | digit)
                                     : (uint8_t)(digit << 4);
        }
    }
}

/* Distinct CRAM words for indices 1..15: the channel pair (G = i/8, R = i%8)
 * uniquely identifies i, so every digit maps to a distinct XRGB pixel. */
static void set_geometry_cram(gw_vdp *v)
{
    unsigned i;
    for (i = 1; i < 16u; ++i)
        v->cram[i] = (uint16_t)((((i / 8u) & 7u) << 5) | (((i % 8u) & 7u) << 1));
}

static uint32_t hash_row(const uint32_t *row)
{
    uint32_t h = 2166136261u;
    unsigned i;
    for (i = 0; i < 8u; ++i) { h ^= row[i]; h *= 16777619u; }
    return h;
}

static const uint32_t *advance_to(gw_machine *m, uint64_t tick, unsigned phase)
{
    m->tick = tick;
    gw_vdp_advance(m, tick);
    CHECK(!gw_stop_is_unsupported(m->cpu.stop_reason),
          "mode 2 runs without an unsupported stop");
    return m->video.buffers[m->video.back][phase];
}

static void geometry_448(void)
{
    gw_machine *m = plain_scene(1);
    gw_vdp *v = &m->vdp;
    uint32_t field0[FIELD_LINES], field1[FIELD_LINES];
    gw_video_field f = {0};
    const uint32_t *pixels = NULL;
    unsigned cell_row, line, i, j;
    CHECK(GW_FIELD_TICKS == (uint64_t)896040, "GW_FIELD_TICKS stays 896040");
    set_geometry_cram(v);
    for (cell_row = 0; cell_row < FIELD_LINES / 8u; ++cell_row) {
        put_word(v, 0x8000u + cell_row * 64u, 0x8000u | (0x480u + cell_row * 2u));
        put_cell(v, cell_row);
    }
    for (line = 0; line < FIELD_LINES; ++line)
        field0[line] = hash_row(advance_to(m, (uint64_t)line * GW_LINE_TICKS, line));
    for (line = 0; line < FIELD_LINES; ++line)
        field1[line] = hash_row(advance_to(m,
            (uint64_t)(FRAME_LINES + line) * GW_LINE_TICKS, line));
    for (i = 0; i < FIELD_LINES; ++i)
        for (j = i + 1u; j < FIELD_LINES; ++j) {
            CHECK(field0[i] != field0[j], "field 0 samples 224 distinct source rows");
            CHECK(field1[i] != field1[j], "field 1 samples 224 distinct source rows");
        }
    for (i = 0; i < FIELD_LINES; ++i)
        for (j = 0; j < FIELD_LINES; ++j)
            CHECK(field0[i] != field1[j],
                  "the two fields sample disjoint source rows (448 distinct lines)");
    m->tick = (uint64_t)(FRAME_LINES + FIELD_LINES) * GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
    f.struct_size = (uint32_t)sizeof(f);
    f.version = GW_API_VERSION;
    CHECK(gw_get_video_field(m, &f, &pixels) == GW_OK && pixels != NULL, "published field");
    CHECK(f.height == FIELD_LINES && f.width == 320u, "descriptor stays 224 lines at width 320");
    gw_destroy(m);
}

/* --------------------------------------------------------------------------------
 * Sprite Y bits 9-1 and the two-cell-tall source row
 * -------------------------------------------------------------------------------- */

/* One opaque 8x8 sprite at x = 0. render_sprites draws in SAT order and the first
 * opaque sprite wins each pixel, so three shared machines are required to prove
 * all three Y facts. */
static gw_machine *sprite_scene(int interlace, unsigned y_word)
{
    gw_machine *m = plain_scene(interlace);
    gw_vdp *v = &m->vdp;
    unsigned at = gw_vdp_sat_base(v);
    set_sprite_cram(v);
    put_tile(v, 0x480u, 0x11u); /* Every sprite pixel is colour 1. */
    put_word(v, at, y_word);
    v->vram[(at + 2u) & 0xffffu] = 0x00u; /* 1x1 cell: 8x8. */
    v->vram[(at + 3u) & 0xffffu] = 0x00u; /* Link 0 ends the list after entry 0. */
    put_word(v, at + 4u, 0x0480u);        /* Palette 0, no flip, tile 0x480. */
    put_word(v, at + 6u, 128u);           /* X word 128 -> left 0. */
    gw_test_sat_cache_rebuild(m);
    return m;
}

static uint32_t rendered_pixel(gw_machine *m, unsigned line)
{
    gw_render_line(m, line);
    return m->video.buffers[m->video.back][line][0];
}

static void sprite_y(void)
{
    gw_machine *a = sprite_scene(1, 256u); /* top 0 */
    gw_machine *b = sprite_scene(1, 258u); /* top 1 */
    gw_machine *c = sprite_scene(1, 257u); /* bit 0 ignored -> top 0 */
    gw_machine *d = sprite_scene(0, 128u);
    gw_machine *e = sprite_scene(0, 129u);
    CHECK(rendered_pixel(a, 0u) == COLOUR1_COLOUR, "Y=256 is the top of the screen");
    CHECK(rendered_pixel(b, 0u) == BACKDROP_COLOUR, "Y+2 does not draw at line 0");
    CHECK(rendered_pixel(b, 1u) == COLOUR1_COLOUR, "Y+2 moves one field line");
    CHECK(rendered_pixel(c, 0u) == COLOUR1_COLOUR, "Y+1 does not move (bit 0 ignored)");
    CHECK(rendered_pixel(d, 0u) == COLOUR1_COLOUR, "non-interlaced Y=128 draws at line 0");
    CHECK(rendered_pixel(e, 0u) == BACKDROP_COLOUR, "non-interlaced Y=129 does not draw at line 0");
    CHECK(rendered_pixel(e, 1u) == COLOUR1_COLOUR, "non-interlaced Y=129 moves one line");
    gw_destroy(a);
    gw_destroy(b);
    gw_destroy(c);
    gw_destroy(d);
    gw_destroy(e);
}

/* A guest LSM change during vblank must not split the line-0 taps. The select
 * for line 0 runs at the tail of line 261 and must use the same latched mode
 * that line 0's draw will use; otherwise the select binds candidates under the
 * previous field's geometry and the draw renders them under the new one. Each
 * direction changes LSM after line 229 and asserts the selection for line 0 is
 * empty under the new mode, then that line 0 renders backdrop. */
static void field_latch_consistency(void)
{
    gw_machine *m = plain_scene(0); /* Non-interlaced first: Y=128 covers line 0. */
    gw_vdp *v = &m->vdp;
    unsigned at = gw_vdp_sat_base(v);
    set_sprite_cram(v);
    put_tile(v, 0x480u, 0x11u);
    put_tile(v, 0x488u, 0x22u); /* A stale line-0 draw would read this tile. */
    put_word(v, at, 128u);
    v->vram[(at + 2u) & 0xffffu] = 0x00u; /* 1x1 cell: 8x8. */
    v->vram[(at + 3u) & 0xffffu] = 0x00u; /* End of list. */
    put_word(v, at + 4u, 0x0480u);
    put_word(v, at + 6u, 128u);
    gw_test_sat_cache_rebuild(m);
    m->tick = (uint64_t)(FIELD_LINES + 5u) * GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);            /* Through the first field's vblank. */
    v->reg[12] = 0x87u;                    /* LSM 11 during vblank: mode 2. */
    m->tick = (uint64_t)FRAME_LINES * GW_LINE_TICKS - 1u;
    gw_vdp_advance(m, m->tick);            /* Runs the line-261 select for line 0. */
    CHECK(m->vdp.sprite_eval.valid == 1u && m->vdp.sprite_eval.line == 0u,
          "the line-0 selection exists before its draw");
    CHECK(m->vdp.sprite_eval.count == 0u,
          "non-interlaced -> mode 2: the line-0 select uses the new mode (Y=128 is off-screen)");
    m->tick = (uint64_t)FRAME_LINES * GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);            /* Draws line 0 of the second field. */
    CHECK(m->video.buffers[m->video.back][0][0] == BACKDROP_COLOUR,
          "non-interlaced -> mode 2: line 0 does not keep the old mode's sprite");
    gw_destroy(m);

    m = plain_scene(1); /* Mode 2 first: Y=256 covers line 0. */
    v = &m->vdp;
    at = gw_vdp_sat_base(v);
    set_sprite_cram(v);
    put_tile(v, 0x480u, 0x11u);
    put_word(v, at, 256u);
    v->vram[(at + 2u) & 0xffffu] = 0x00u;
    v->vram[(at + 3u) & 0xffffu] = 0x00u;
    put_word(v, at + 4u, 0x0480u);
    put_word(v, at + 6u, 128u);
    gw_test_sat_cache_rebuild(m);
    m->tick = (uint64_t)(FIELD_LINES + 5u) * GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
    v->reg[12] = 0x81u;                    /* Back to non-interlaced: Y=256 is off-screen. */
    m->tick = (uint64_t)FRAME_LINES * GW_LINE_TICKS - 1u;
    gw_vdp_advance(m, m->tick);
    CHECK(m->vdp.sprite_eval.valid == 1u && m->vdp.sprite_eval.line == 0u,
          "the second field's line-0 selection exists before its draw");
    CHECK(m->vdp.sprite_eval.count == 0u,
          "mode 2 -> non-interlaced: the line-0 select uses the new mode (Y=256 is off-screen)");
    m->tick = (uint64_t)FRAME_LINES * GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
    CHECK(m->video.buffers[m->video.back][0][0] == BACKDROP_COLOUR,
          "mode 2 -> non-interlaced: line 0 drops the sprite the new mode does not cover");
    gw_destroy(m);
}

/* A whole-field fast-forward must discard the selection it skipped past. The
 * select for the next field's line 0 runs at the tail of line 261; a guest LSM
 * change after that select and a multi-field skip must not carry the old
 * selection (and its latch) into the trailing field. The trailing field must
 * render exactly as the same window advanced one line at a time: its line-0
 * select re-latches the new mode, so the non-interlaced Y=128 sprite is
 * off-screen and line 0 is backdrop. Before the fast-forward branch invalidates
 * the carried selection, the trailing field keeps the stale non-interlaced
 * latch and draws the sprite (0xff0000, 64 sprite pixels) while the line-by-line
 * path draws backdrop (0xae31ff, 0 sprite pixels). */
static gw_machine *fast_forward_scene(void)
{
    gw_machine *m = plain_scene(0); /* Non-interlaced: Y=128 covers line 0. */
    gw_vdp *v = &m->vdp;
    unsigned at = gw_vdp_sat_base(v);
    set_sprite_cram(v);
    put_tile(v, 0x480u, 0x11u);
    put_word(v, at, 128u);                /* Non-interlaced top 0; mode-2 top -64. */
    v->vram[(at + 2u) & 0xffffu] = 0x00u; /* 1x1 cell: 8x8. */
    v->vram[(at + 3u) & 0xffffu] = 0x00u; /* End of list. */
    put_word(v, at + 4u, 0x0480u);
    put_word(v, at + 6u, 128u);
    gw_test_sat_cache_rebuild(m);
    return m;
}

static void fast_forward_latch(void)
{
    gw_machine *fast = fast_forward_scene();
    gw_machine *stepped = fast_forward_scene();
    uint64_t end = (uint64_t)(4u * FRAME_LINES - 1u) * GW_LINE_TICKS;
    uint64_t line;

    /* Run out field 0 so its line-261 select for line 0 is bound under the
     * non-interlaced latch, then change LSM during vblank. */
    fast->tick = stepped->tick = (uint64_t)FRAME_LINES * GW_LINE_TICKS - 1u;
    gw_vdp_advance(fast, fast->tick);
    gw_vdp_advance(stepped, stepped->tick);
    CHECK(fast->vdp.sprite_eval.valid == 1u && fast->vdp.sprite_eval.line == 0u,
          "the pre-skip line-0 selection exists before the register change");
    fast->vdp.reg[12] = 0x87u;            /* LSM 11: Y=128 is off-screen. */
    stepped->vdp.reg[12] = 0x87u;

    /* One idle call spans fields 1 and 2 (the skip) and processes the trailing
     * field 3 line by line. */
    fast->tick = end;
    gw_vdp_advance(fast, end);
    CHECK(fast->vdp.fast_forward_fields == 2u,
          "the probe skips two whole fields before the trailing field");
    CHECK(!gw_stop_is_unsupported(fast->cpu.stop_reason),
          "the fast-forward probe runs without an unsupported stop");

    /* The identical window advanced one line at a time never fast-forwards. */
    for (line = FRAME_LINES; line <= 4u * FRAME_LINES - 1u; ++line) {
        stepped->tick = line * GW_LINE_TICKS;
        gw_vdp_advance(stepped, stepped->tick);
    }
    CHECK(stepped->vdp.fast_forward_fields == 0u,
          "line-by-line stepping never enters the fast-forward branch");

    CHECK(fast->video.front_sequence == 3u && stepped->video.front_sequence == 3u,
          "both paths publish the trailing field 3");
    /* The published field's line 0 is in the buffer that is no longer back. */
    CHECK(fast->video.buffers[fast->video.back ^ 1u][0][0] == BACKDROP_COLOUR,
          "fast-forward trailing line 0 re-latches mode 2 (Y=128 is off-screen)");
    CHECK(stepped->video.buffers[stepped->video.back ^ 1u][0][0] == BACKDROP_COLOUR,
          "line-by-line trailing line 0 renders the same backdrop");
    CHECK(fast->video.buffers[fast->video.back ^ 1u][0][0] ==
          stepped->video.buffers[stepped->video.back ^ 1u][0][0],
          "fast-forward and line-by-line trailing line 0 agree");
    CHECK(fast->observation.last.sprite_pixels == stepped->observation.last.sprite_pixels,
          "fast-forward and line-by-line publish the same sprite-pixel counter");
    CHECK(fast->observation.last.sprite_pixels == 0u,
          "neither path draws the mode-2 Y=128 sprite");
    gw_destroy(fast);
    gw_destroy(stepped);
}

/* The PAL path has a distinct absolute field stride: field 1 begins at line 313.
 * Compare a multi-field fast-forward with every intervening line stepped, including
 * the line-312 sprite selection that wraps to the trailing field's line zero. */
static gw_machine *row_scene(int interlace, unsigned vsram0);
static void pal_fast_forward_and_parity(void)
{
    gw_machine *fast = fast_forward_scene();
    gw_machine *stepped = fast_forward_scene();
    uint64_t end = (uint64_t)(7u * 313u - 1u) * GW_LINE_TICKS;
    uint64_t line;
    fast->config.profile = GW_PROFILE_VA3_PAL_E;
    stepped->config.profile = GW_PROFILE_VA3_PAL_E;
    fast->tick = stepped->tick = (uint64_t)313u * GW_LINE_TICKS - 1u;
    gw_vdp_advance(fast, fast->tick);
    gw_vdp_advance(stepped, stepped->tick);
    CHECK(fast->vdp.sprite_eval.valid && fast->vdp.sprite_eval.line == 0u,
          "PAL line 312 selects the next field line zero");
    fast->vdp.reg[12] = 0x87u;
    stepped->vdp.reg[12] = 0x87u;
    gw_vdp_advance(fast, end);
    CHECK(fast->vdp.fast_forward_fields == 5u,
          "PAL fast-forward skips five complete 313-line fields");
    for (line = 313u; line <= 7u * 313u - 1u; ++line)
        gw_vdp_advance(stepped, line * GW_LINE_TICKS);
    CHECK(fast->video.front_sequence == 6u && stepped->video.front_sequence == 6u,
          "PAL fast-forward and stepped paths publish field six");
    CHECK(fast->video.next_line == stepped->video.next_line,
          "PAL fast-forward and stepped paths retain the same absolute line cursor");
    CHECK(fast->video.buffers[fast->video.back ^ 1u][0][0] ==
          stepped->video.buffers[stepped->video.back ^ 1u][0][0],
          "PAL fast-forward and stepped trailing field pixels match");
    CHECK(fast->video.buffers[fast->video.back ^ 1u][0][0] == BACKDROP_COLOUR,
          "PAL trailing field reselects the changed sprite mode at line zero");
    CHECK(fast->observation.last.sprite_pixels == stepped->observation.last.sprite_pixels,
          "PAL fast-forward preserves sprite selection metadata");
    CHECK(fast->vdp.vint_pending == stepped->vdp.vint_pending &&
          fast->vdp.hint_pending == stepped->vdp.hint_pending,
          "PAL fast-forward preserves pending interrupts");
    gw_destroy(fast);
    gw_destroy(stepped);

    {
        gw_machine *m = row_scene(1, 0u);
        uint32_t even, odd, even_six;
        m->config.profile = GW_PROFILE_VA3_PAL_E;
        even = advance_to(m, 0u, 0u)[0];
        odd = advance_to(m, UINT64_C(313) * GW_LINE_TICKS, 0u)[0];
        even_six = advance_to(m, UINT64_C(6) * UINT64_C(313) * GW_LINE_TICKS, 0u)[0];
        CHECK(even != odd,
              "PAL mode-2 fields sample complementary source rows at line zero");
        CHECK(even_six == even,
              "PAL field six returns to even source rows after the long raster stride");
        gw_destroy(m);
    }
}

/* A 1-cell-wide, 2-cell-tall sprite: four distinct tiles run column-major, so
 * line 8 must read the second cell's first tile and a whole-sprite V-flip must
 * read the last source row of the second cell. Without the vertical term rows
 * 8..15 would re-read cell 0. */
static void sprite_two_cell(int vflip)
{
    gw_machine *m = plain_scene(1);
    gw_vdp *v = &m->vdp;
    unsigned at = gw_vdp_sat_base(v);
    set_sprite_cram(v);
    put_tile(v, 0x480u, 0x11u); /* cell 0 first tile: colour 1 */
    put_tile(v, 0x481u, 0x22u); /* cell 0 second tile: colour 2 */
    put_tile(v, 0x482u, 0x33u); /* cell 1 first tile: colour 3 */
    put_tile(v, 0x483u, 0x44u); /* cell 1 second tile: colour 4 */
    put_word(v, at, 256u);
    v->vram[(at + 2u) & 0xffffu] = 0x01u; /* 1 wide, 2 tall. */
    v->vram[(at + 3u) & 0xffffu] = 0x00u;
    put_word(v, at + 4u, 0x0480u | (vflip ? 0x1000u : 0u));
    put_word(v, at + 6u, 128u);
    gw_test_sat_cache_rebuild(m);
    gw_render_line(m, 0u); /* Latch interlace2. */
    if (vflip) {
        gw_render_line(m, 0u);
        CHECK(m->video.buffers[m->video.back][0][0] == COLOUR4_COLOUR,
              "whole-sprite V-flip reads the last source row of the second cell");
    } else {
        gw_render_line(m, 8u);
        CHECK(m->video.buffers[m->video.back][8][0] == COLOUR3_COLOUR,
              "line 8 reads the second cell's first tile through the source row");
    }
    gw_destroy(m);
}

/* --------------------------------------------------------------------------------
 * VSRAM bit 0
 * -------------------------------------------------------------------------------- */

/* Each source row of tile 0x480 is a single distinct colour (row + 1). A one-line
 * vertical shift therefore changes the sampled colour in non-interlace and leaves
 * it unchanged in mode 2, where bit 0 of VSRAM is ignored. */
static void put_row_ramp(gw_vdp *v, unsigned tile)
{
    unsigned row, i;
    for (row = 0; row < 8u; ++row)
        for (i = 0; i < 4u; ++i)
            v->vram[(tile * 32u + row * 4u + i) & 0xffffu] =
                (uint8_t)(((row + 1u) << 4) | (row + 1u));
}

static void set_row_cram(gw_vdp *v)
{
    v->cram[1] = COLOUR1_WORD; v->cram[2] = COLOUR2_WORD;
    v->cram[3] = COLOUR3_WORD; v->cram[4] = COLOUR4_WORD;
    v->cram[5] = COLOUR5_WORD; v->cram[6] = COLOUR6_WORD;
    v->cram[7] = COLOUR7_WORD; v->cram[8] = COLOUR8_WORD;
}

static gw_machine *row_scene(int interlace, unsigned vsram0)
{
    gw_machine *m = plain_scene(interlace);
    gw_vdp *v = &m->vdp;
    set_row_cram(v);
    put_row_ramp(v, 0x480u);
    fill_name_table(v, gw_vdp_plane_a_base(v), 32u * 32u, 0x0480u);
    v->vsram[0] = (uint16_t)vsram0;
    return m;
}

static void vsram_bit0(void)
{
    gw_machine *a = row_scene(1, 0x0000u), *b = row_scene(1, 0x0001u);
    gw_machine *c = row_scene(0, 0x0000u), *d = row_scene(0, 0x0001u);
    gw_render_line(a, 0u); gw_render_line(a, 3u);
    gw_render_line(b, 0u); gw_render_line(b, 3u);
    CHECK(a->video.buffers[a->video.back][3][0] ==
          b->video.buffers[b->video.back][3][0],
          "a VSRAM bit-0 difference leaves mode-2 plane pixels identical");
    gw_render_line(c, 0u); gw_render_line(c, 3u);
    gw_render_line(d, 0u); gw_render_line(d, 3u);
    CHECK(c->video.buffers[c->video.back][3][0] !=
          d->video.buffers[d->video.back][3][0],
          "the same VSRAM bit-0 difference moves the non-interlaced plane");
    gw_destroy(a); gw_destroy(b); gw_destroy(c); gw_destroy(d);
}

/* --------------------------------------------------------------------------------
 * Two-line hscroll entries
 * -------------------------------------------------------------------------------- */

static void put_column_ramp(gw_vdp *v, unsigned tile)
{
    static const uint8_t ramp[4] = {0x12u, 0x34u, 0x56u, 0x78u};
    unsigned row, i;
    for (row = 0; row < 8u; ++row)
        for (i = 0; i < 4u; ++i)
            v->vram[(tile * 32u + row * 4u + i) & 0xffffu] = ramp[i];
}

static void hscroll_pair(void)
{
    gw_machine *m = plain_scene(1);
    gw_vdp *v = &m->vdp;
    uint32_t f00, f01, f10, f11;
    set_row_cram(v);
    v->reg[11] = 0x03u; /* Per-line hscroll. */
    put_column_ramp(v, 0x480u);
    fill_name_table(v, gw_vdp_plane_a_base(v), 32u * 32u, 0x0480u);
    put_word(v, 0xC000u, 0u); /* entry 0: no shift */
    put_word(v, 0xC004u, 1u); /* entry 1: one-pixel shift */
    f00 = advance_to(m, 0u, 0u)[0];
    f01 = advance_to(m, (uint64_t)GW_LINE_TICKS, 1u)[0];
    f10 = advance_to(m, (uint64_t)FRAME_LINES * GW_LINE_TICKS, 0u)[0];
    f11 = advance_to(m, (uint64_t)(FRAME_LINES + 1u) * GW_LINE_TICKS, 1u)[0];
    CHECK(f10 == f00, "field 1 line 0 uses hscroll entry 0");
    CHECK(f11 == f01, "field 1 line 1 uses hscroll entry 1");
    CHECK(f10 != f01, "field 1 line 0 does not use entry 1 (negative control)");
    gw_destroy(m);
}

/* --------------------------------------------------------------------------------
 * Status ODD bit
 * -------------------------------------------------------------------------------- */

static unsigned read_status(gw_machine *m)
{
    uint32_t status = 0;
    CHECK(gw_vdp_read(m, 0x4u, 2, &status) == 1, "status read succeeds");
    return status;
}

static void status_odd(void)
{
    gw_machine *m = plain_scene(1);
    gw_machine *n = plain_scene(0);
    m->tick = (uint64_t)10u * GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
    CHECK((read_status(m) & 0x10u) == 0u, "ODD is clear in field 0");
    m->tick = (uint64_t)(FRAME_LINES + 10u) * GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
    CHECK((read_status(m) & 0x10u) != 0u, "ODD is set in field 1");
    n->tick = (uint64_t)(FRAME_LINES + 10u) * GW_LINE_TICKS;
    gw_vdp_advance(n, n->tick);
    CHECK((read_status(n) & 0x10u) == 0u, "ODD is clear in non-interlaced mode");
    gw_destroy(m);
    gw_destroy(n);

    m = plain_scene(1);
    m->config.profile = GW_PROFILE_VA3_PAL_E;
    m->tick = UINT64_C(313) * GW_LINE_TICKS + UINT64_C(10) * GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
    CHECK((read_status(m) & 0x10u) != 0u,
          "PAL ODD status uses the selected 313-line field parity");
    gw_destroy(m);
}

int main(void)
{
    geometry_448();
    sprite_y();
    field_latch_consistency();
    fast_forward_latch();
    pal_fast_forward_and_parity();
    sprite_two_cell(0);
    sprite_two_cell(1);
    vsram_bit0();
    hscroll_pair();
    status_odd();
    puts("interlace_mode2_contract: PASS (model conformance; sprite-Y and VSRAM bit-0 are declared-unknown)");
    return 0;
}
#endif
