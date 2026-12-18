/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for left-column blanking (plan GW-32-01,
 * DISP-01 and DISP-02). This is not hardware evidence: the ledger's lcb row is
 * measured-secondary, the eight-pixel mask width is a Genewhip convention, and
 * the stale-line explanation is inferred rather than measured. The contract proves
 * left-column blanking (register 0 bit 5) is output-only: a mask-set run and a
 * mask-clear run publish identical counters, sprite flags and status and differ
 * only in the first eight pixels of each composed line, in H32 and H40.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("display_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

/* Authored colour literals, never read back from the renderer. Each is the documented
 * table value for its CRAM word: normal level[2v], shadow level[v] (docs/video.md). */
#define BACKDROP_WORD  0x0E2Au
#define PLANE_A_WORD   0x0EEEu
#define WINDOW_WORD    0x000Eu
#define SPRITE_A_WORD  0x0E00u
#define SPRITE_B_WORD  0x0EE0u

#define BACKDROP_NORMAL 0xAE31FFu /* CRAM[1] 0x0E2A at normal intensity */
#define BACKDROP_SHADOW 0x671B82u /* CRAM[1] 0x0E2A at shadow intensity */
#define PLANE_A_COLOUR  0xFFFFFFu /* CRAM[2] 0x0EEE */
#define WINDOW_COLOUR   0xFF0000u /* CRAM[3] 0x000E */
#define SPRITE_A_COLOUR 0x0000FFu /* CRAM[4] 0x0E00 */
#define SPRITE_B_COLOUR 0x00FFFFu /* CRAM[5] 0x0EE0 */

#define LCB_MASK 0x20u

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

typedef struct field_view {
    const uint32_t *pixels;
    unsigned width, height, pitch;
} field_view;

static field_view pull_field(gw_machine *m)
{
    gw_video_field f = {0};
    const uint32_t *pixels = NULL;
    field_view view;
    f.struct_size = sizeof(f);
    f.version = GW_API_VERSION;
    CHECK(gw_get_video_field(m, &f, &pixels) == GW_OK && pixels != NULL, "published field");
    view.pixels = pixels;
    view.width = f.width;
    view.height = f.height;
    view.pitch = f.pitch_bytes;
    return view;
}

static uint32_t field_pixel(const field_view *f, unsigned y, unsigned x)
{
    const unsigned char *row = (const unsigned char *)f->pixels +
        (size_t)y * f->pitch;
    return ((const uint32_t *)row)[x];
}

/* Every latched field counter plus the sprite flags, which live outside the block.
 * The counter block is the complete observable accounting the mask must not move. */
static int counters_equal(const gw_vdp_field_counters *a, const gw_vdp_field_counters *b,
                          unsigned a_flags, unsigned b_flags)
{
    return a->sprite_visited == b->sprite_visited &&
           a->sprite_drawn == b->sprite_drawn &&
           a->sprite_clipped == b->sprite_clipped &&
           a->sprite_overflow_lines == b->sprite_overflow_lines &&
           a->sprite_collision_pixels == b->sprite_collision_pixels &&
           a->plane_a_pixels == b->plane_a_pixels &&
           a->plane_b_pixels == b->plane_b_pixels &&
           a->sprite_pixels == b->sprite_pixels &&
           a->display_enabled_lines == b->display_enabled_lines &&
           a->display_disabled_lines == b->display_disabled_lines &&
           a->sprite_overflow_entries == b->sprite_overflow_entries &&
           a_flags == b_flags;
}

/* Programs a Mode-5 machine without executing guest code. Every layer gets a distinct
 * VRAM base so no two structures alias, and each base is asserted through the shared
 * helper before rendering. Plane A name-table entries 0 and 1 hold tile 0x480 with the
 * priority bit set, so x = 0..15 is an opaque plane pixel and everything else is the
 * transparent colour 0 (backdrop). */
static gw_machine *scene(int h40, int lcb, int ste)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    gw_vdp *v = &m->vdp;
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    v->reg[1] = 0x44u;                  /* Mode 5 selected, display enabled. */
    v->reg[12] = h40 ? 0x81u : 0x00u;   /* RS0 == RS1; bit 0 selects the width. */
    if (ste) v->reg[12] |= 0x08u;       /* S/TE. */
    v->reg[0] = lcb ? LCB_MASK : 0x00u;
    v->reg[2] = 0x20u;                  /* Plane A base 0x8000. */
    v->reg[3] = h40 ? 0x08u : 0x0Cu;    /* Window base 0x2000 (H40) / 0x3000 (H32). */
    v->reg[4] = 0x05u;                  /* Plane B base 0xA000. */
    v->reg[5] = 0x20u;                  /* SAT base 0x4000. */
    v->reg[7] = 1u;                     /* Backdrop CRAM index. */
    v->reg[13] = 0x30u;                 /* Hscroll base 0xC000. */
    v->reg[15] = 2u;
    v->reg[16] = 0x00u;                 /* 32x32 planes. */
    v->reg[17] = 0x00u;                 /* Window off: RIGT 0 with WHP 0 covers nothing. */
    v->reg[18] = 0x00u;
    CHECK(gw_vdp_plane_a_base(v) == 0x8000u, "plane A base 0x8000");
    CHECK(gw_vdp_plane_b_base(v) == 0xA000u, "plane B base 0xA000");
    CHECK(gw_vdp_window_base(v) == (h40 ? 0x2000u : 0x3000u), "window base is distinct");
    CHECK(gw_vdp_sat_base(v) == 0x4000u, "SAT base 0x4000");
    CHECK(gw_vdp_hscroll_base(v) == 0xC000u, "hscroll base 0xC000");
    v->cram[1] = BACKDROP_WORD;
    v->cram[2] = PLANE_A_WORD;
    v->cram[3] = WINDOW_WORD;
    v->cram[4] = SPRITE_A_WORD;
    v->cram[5] = SPRITE_B_WORD;
    put_word(v, 0x8000u, 0x8480u);
    put_word(v, 0x8002u, 0x8480u);
    put_tile(v, 0x480u, 0x22u);         /* Every plane A pixel resolves to CRAM index 2. */
    return m;
}

/* Left window covering x = 0..15 (RIGT 0, WHP 1; DOWN 0 with WVP 0 covers no line).
 * The window name table is 32 cells wide in H32 and 64 in H40, at the distinct base. */
static void add_window(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    v->reg[17] = 0x01u;
    v->reg[18] = 0x00u;
    put_word(v, gw_vdp_window_base(v), 0x0481u);
    put_word(v, gw_vdp_window_base(v) + 2u, 0x0481u);
    put_tile(v, 0x481u, 0x33u);         /* Window pixels resolve to CRAM index 3. */
}

/* Two 8x8 high-priority sprites on lines 0..7: X word 128 (x = 0) and 136 (x = 8),
 * with distinct palette colours and a link from the first to the second. */
static void add_sprites(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    unsigned base = gw_vdp_sat_base(v);
    put_word(v, base, 128u);            /* Y word 128 -> line 0. */
    v->vram[base + 2u] = 0x00u;         /* 1x1 cell: 8x8. */
    v->vram[base + 3u] = 0x01u;         /* Link to entry 1. */
    put_word(v, base + 4u, 0x8482u);    /* Priority set, palette 0, tile 0x482. */
    put_word(v, base + 6u, 128u);       /* X word 128 -> x = 0. */
    put_word(v, base + 8u, 128u);
    v->vram[base + 10u] = 0x00u;
    v->vram[base + 11u] = 0x00u;        /* End of list. */
    put_word(v, base + 12u, 0x8483u);
    put_word(v, base + 14u, 136u);      /* X word 136 -> x = 8. */
    put_tile(v, 0x482u, 0x44u);         /* Sprite 0 pixels resolve to CRAM index 4. */
    put_tile(v, 0x483u, 0x55u);         /* Sprite 1 pixels resolve to CRAM index 5. */
    gw_test_sat_cache_rebuild(m);
}

/* A third sprite over x = 0..7 with an opaque pixel on the position sprite 0 already
 * owns, so the full-field scene sets the collision flag and counts collision pixels. */
static void add_collision_sprite(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    unsigned base = gw_vdp_sat_base(v);
    v->vram[base + 11u] = 0x02u;        /* Extend the list: entry 1 links to entry 2. */
    put_word(v, base + 16u, 128u);
    v->vram[base + 18u] = 0x00u;
    v->vram[base + 19u] = 0x00u;
    put_word(v, base + 20u, 0x8484u);
    put_word(v, base + 22u, 128u);
    put_tile(v, 0x484u, 0x66u);         /* Opaque over sprite 0; the collision path. */
    gw_test_sat_cache_rebuild(m);
}

static uint32_t line_pixel(const gw_machine *m, unsigned line, unsigned x)
{
    return m->video.buffers[m->video.back][line][x];
}

static void advance_field(gw_machine *m)
{
    m->tick = GW_FIELD_TICKS;
    gw_vdp_advance(m, GW_FIELD_TICKS);
    CHECK(m->video.has_field == 1u, "line 224 published a field");
}

/* The mask changes only the emitted pixels: x = 0..7 becomes the line's backdrop
 * colour, x = 8..15 keeps the plane A pixel, and every counter, sprite flag and
 * status bit is identical between the two runs. */
static void mask_is_output_only(int h40)
{
    gw_machine *clear = scene(h40, 0, 0);
    gw_machine *set = scene(h40, 1, 0);
    field_view cf, sf;
    uint32_t clear_status, set_status;
    unsigned y;
    advance_field(clear);
    advance_field(set);
    cf = pull_field(clear);
    sf = pull_field(set);
    CHECK(cf.width == (h40 ? 320u : 256u) && sf.width == cf.width, "width honoured");
    for (y = 0; y < 8u; ++y) {
        unsigned x;
        for (x = 0; x < 8u; ++x) {
            CHECK(field_pixel(&cf, y, x) == PLANE_A_COLOUR,
                  "clear run keeps plane A at x = 0..7");
            CHECK(field_pixel(&sf, y, x) == BACKDROP_NORMAL,
                  "masked run is the backdrop at x = 0..7");
        }
        for (x = 8u; x < 16u; ++x)
            CHECK(field_pixel(&cf, y, x) == PLANE_A_COLOUR &&
                  field_pixel(&sf, y, x) == PLANE_A_COLOUR,
                  "x = 8..15 is unchanged by the mask");
    }
    CHECK(clear->observation.last.display_enabled_lines == GW_ACTIVE_LINES &&
          set->observation.last.display_enabled_lines == GW_ACTIVE_LINES,
          "every active line counted");
    CHECK(clear->observation.last.display_disabled_lines == 0u &&
          set->observation.last.display_disabled_lines == 0u,
          "no disabled line counted");
    CHECK(counters_equal(&set->observation.last, &clear->observation.last,
                         set->vdp.sprite_flags, clear->vdp.sprite_flags),
          "counters and sprite flags are identical with and without the mask");
    {
        /* Negative control: an authored one-count change in a copy of the mask-set
         * block must be detected, so the equality predicate is not vacuous. */
        gw_vdp_field_counters mutated = set->observation.last;
        mutated.sprite_pixels += 1u;
        CHECK(counters_equal(&mutated, &clear->observation.last,
                             set->vdp.sprite_flags, clear->vdp.sprite_flags) == 0,
              "the equality predicate rejects a one-count change");
    }
    set_status = clear_status = 0u;
    CHECK(gw_vdp_read(set, 0x4u, 2, &set_status) == 1, "status read, mask set");
    CHECK(gw_vdp_read(clear, 0x4u, 2, &clear_status) == 1, "status read, mask clear");
    CHECK(set_status == clear_status && clear_status != 0u, "status word is identical");
    gw_destroy(clear);
    gw_destroy(set);
}

/* Re-render one line with the mask clear then set, so each layer's pixels can be
 * compared in both bands without a second machine per layer. */
static void plane_line_mask(int h40)
{
    gw_machine *m = scene(h40, 0, 0);
    unsigned x;
    gw_render_line(m, 0); /* Latches the per-field width. */
    gw_render_line(m, 3);
    for (x = 0; x < 8u; ++x) {
        CHECK(line_pixel(m, 3, x) == PLANE_A_COLOUR, "plane A x = 0..7 before the mask");
        CHECK(line_pixel(m, 3, x + 8u) == PLANE_A_COLOUR, "plane A x = 8..15 before the mask");
    }
    m->vdp.reg[0] = LCB_MASK;
    gw_render_line(m, 3);
    for (x = 0; x < 8u; ++x) {
        CHECK(line_pixel(m, 3, x) == BACKDROP_NORMAL,
              "plane A x = 0..7 is the backdrop with the mask");
        CHECK(line_pixel(m, 3, x + 8u) == PLANE_A_COLOUR,
              "plane A x = 8..15 survives the mask");
    }
    gw_destroy(m);
}

static void window_line_mask(int h40)
{
    gw_machine *m = scene(h40, 0, 0);
    unsigned x;
    add_window(m);
    gw_render_line(m, 0);
    gw_render_line(m, 3);
    for (x = 0; x < 16u; ++x)
        CHECK(line_pixel(m, 3, x) == WINDOW_COLOUR, "window x = 0..15 before the mask");
    m->vdp.reg[0] = LCB_MASK;
    gw_render_line(m, 3);
    for (x = 0; x < 8u; ++x) {
        CHECK(line_pixel(m, 3, x) == BACKDROP_NORMAL,
              "window x = 0..7 is the backdrop with the mask");
        CHECK(line_pixel(m, 3, x + 8u) == WINDOW_COLOUR,
              "window x = 8..15 survives the mask");
    }
    gw_destroy(m);
}

static void sprite_line_mask(int h40)
{
    gw_machine *m = scene(h40, 0, 0);
    unsigned x;
    add_sprites(m);
    gw_render_line(m, 0);
    gw_render_line(m, 3);
    for (x = 0; x < 8u; ++x) {
        CHECK(line_pixel(m, 3, x) == SPRITE_A_COLOUR, "sprite 0 at x = 0..7 before the mask");
        CHECK(line_pixel(m, 3, x + 8u) == SPRITE_B_COLOUR, "sprite 1 at x = 8..15 before the mask");
    }
    m->vdp.reg[0] = LCB_MASK;
    gw_render_line(m, 3);
    for (x = 0; x < 8u; ++x) {
        CHECK(line_pixel(m, 3, x) == BACKDROP_NORMAL,
              "sprite x = 0..7 is the backdrop with the mask");
        CHECK(line_pixel(m, 3, x + 8u) == SPRITE_B_COLOUR,
              "sprite x = 8..15 survives the mask");
    }
    gw_destroy(m);
}

/* With S/TE set the high-priority plane stays at normal intensity and the backdrop
 * resolves at shadow intensity, so the mask must use the shadow backdrop literal. */
static void shadow_mask_corner(int h40)
{
    gw_machine *clear = scene(h40, 0, 1);
    gw_machine *set = scene(h40, 1, 1);
    field_view cf, sf;
    unsigned x;
    advance_field(clear);
    advance_field(set);
    cf = pull_field(clear);
    sf = pull_field(set);
    for (x = 0; x < 8u; ++x) {
        CHECK(field_pixel(&sf, 3, x) == BACKDROP_SHADOW,
              "masked x = 0..7 is the shadow backdrop");
        CHECK(field_pixel(&cf, 3, x) == PLANE_A_COLOUR,
              "clear x = 0..7 is the high-priority normal plane");
        CHECK(field_pixel(&sf, 3, x + 8u) == PLANE_A_COLOUR,
              "masked x = 8..15 stays the normal plane");
    }
    gw_destroy(clear);
    gw_destroy(set);
}

/* A full field with the window, two layer sprites and a colliding third sprite repeats
 * the counter equality, so collision and pixel accounting are proven mask-independent. */
static void sprite_window_field_counters(int h40)
{
    gw_machine *clear = scene(h40, 0, 0);
    gw_machine *set = scene(h40, 1, 0);
    gw_vdp_field_counters mutated;
    add_window(clear);
    add_sprites(clear);
    add_collision_sprite(clear);
    add_window(set);
    add_sprites(set);
    add_collision_sprite(set);
    advance_field(clear);
    advance_field(set);
    CHECK(clear->observation.last.sprite_collision_pixels != 0u,
          "the scene exercises sprite collision");
    CHECK(set->observation.last.sprite_collision_pixels ==
          clear->observation.last.sprite_collision_pixels,
          "the mask does not suppress collision accounting");
    CHECK(counters_equal(&set->observation.last, &clear->observation.last,
                         set->vdp.sprite_flags, clear->vdp.sprite_flags) == 1,
          "the mask leaves every counter and sprite flag unchanged");
    mutated = set->observation.last;
    mutated.sprite_pixels += 1u;
    CHECK(counters_equal(&mutated, &clear->observation.last,
                         set->vdp.sprite_flags, clear->vdp.sprite_flags) == 0,
          "the counter predicate detects a changed sprite total");
    gw_destroy(clear);
    gw_destroy(set);
}

int main(void)
{
    unsigned h40;
    mask_is_output_only(0);
    mask_is_output_only(1);
    for (h40 = 0; h40 < 2u; ++h40) {
        plane_line_mask((int)h40);
        window_line_mask((int)h40);
        sprite_line_mask((int)h40);
        shadow_mask_corner((int)h40);
        sprite_window_field_counters((int)h40);
    }
    puts("display_contract: PASS");
    return 0;
}
#endif
