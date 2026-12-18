/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the inert VDP registers (plan GW-32-03,
 * DISP-04). This is not hardware evidence: the Technical Overview documents registers
 * 6, 8, 9 and 14 as all-zero, and this fixture proves that the model stores and hashes
 * them but reads them on no renderer or execution path.
 *
 * Two machines run one identical field; the treatment machine additionally writes 0xFF
 * to registers 6, 8, 9 and 14. Every published pixel, field counter, sprite flag, status
 * word and HV word must be identical. The raw execution digest must differ because the
 * register file is hashed; the digest of a copy with exactly those four bytes zeroed must
 * be identical. A register-7 negative control proves the fixture can see a meaningful
 * register change, and src/state_digest.c is left untouched.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("inert_registers_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"
#include "state_digest.h"

/* Authored colour literals, never read back from the renderer. Each is the documented
 * table value for its CRAM word at normal intensity (docs/video.md). */
#define BACKDROP_WORD      0x0E2Au /* CRAM[1] -> 0xAE31FF */
#define PLANE_A_WORD       0x0EEEu /* CRAM[2] -> 0xFFFFFF */
#define SPRITE_WORD        0x0C4Cu /* CRAM[3] -> 0xCE57CE */
#define CONTROL_BACKDROP_WORD 0x0FC0u /* CRAM[15] -> 0x00CEFF */

#define BACKDROP_COLOUR      0xAE31FFu
#define PLANE_A_COLOUR       0xFFFFFFu
#define SPRITE_COLOUR        0xCE57CEu
#define CONTROL_BACKDROP_COLOUR 0x00CEFFu

#define CONTROL_LINE 7u /* The last row of an 8x8 sprite and of the plane tile. */
#define CONTROL_X    0u /* The one backdrop pixel line 7 leaves unpainted. */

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

/* Programs a Mode-5 scene without executing guest code. Every layer gets a distinct
 * VRAM base so no two structures alias. Plane A name-table entry 0 holds tile 0x480 with
 * the priority bit set (x = 0..7), the sprite covers x = 8..15 on lines 0..7, and tile
 * 0x480's last row starts with colour 0 so line 7 x = 0 is the only unpainted backdrop
 * pixel. That pixel is what the register-7 control observes. */
static gw_machine *scene(int h40)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    gw_vdp *v = &m->vdp;
    unsigned base;

    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    v->reg[1] = 0x44u;                  /* Mode 5 selected, display enabled. */
    v->reg[12] = h40 ? 0x81u : 0x00u;   /* RS0 == RS1; bit 0 selects the width. */
    v->reg[2] = 0x20u;                  /* Plane A base 0x8000. */
    v->reg[3] = h40 ? 0x08u : 0x0Cu;    /* Window base 0x2000 (H40) / 0x3000 (H32). */
    v->reg[4] = 0x05u;                  /* Plane B base 0xA000. */
    v->reg[5] = 0x20u;                  /* SAT base 0x4000. */
    v->reg[7] = 1u;                     /* Backdrop CRAM index. */
    v->reg[13] = 0x30u;                 /* Hscroll base 0xC000. */
    v->reg[15] = 2u;                    /* Auto-increment. */
    v->reg[16] = 0x00u;                 /* 32x32 planes. */
    v->reg[17] = 0x00u;                 /* Window off. */
    v->reg[18] = 0x00u;
    CHECK(gw_vdp_plane_a_base(v) == 0x8000u, "plane A base 0x8000");
    CHECK(gw_vdp_plane_b_base(v) == 0xA000u, "plane B base 0xA000");
    CHECK(gw_vdp_window_base(v) == (h40 ? 0x2000u : 0x3000u), "window base is distinct");
    CHECK(gw_vdp_sat_base(v) == 0x4000u, "SAT base 0x4000");
    CHECK(gw_vdp_hscroll_base(v) == 0xC000u, "hscroll base 0xC000");

    v->cram[1] = BACKDROP_WORD;
    v->cram[2] = PLANE_A_WORD;
    v->cram[3] = SPRITE_WORD;
    v->cram[15] = CONTROL_BACKDROP_WORD;

    put_word(v, 0x8000u, 0x8480u);      /* Tile 0x480, priority 1, palette 0. */
    put_tile(v, 0x480u, 0x22u);         /* Plane A pixels resolve to CRAM index 2. */
    v->vram[0x901Cu] = 0x02u;           /* Tile 0x480 row 7, x = 0: colour 0. */

    base = gw_vdp_sat_base(v);
    put_word(v, base, 128u);            /* Y word 128 -> line 0. */
    v->vram[base + 2u] = 0x00u;         /* Size 0: 8x8. */
    v->vram[base + 3u] = 0x00u;         /* End of the sprite list. */
    put_word(v, base + 4u, 0x8481u);    /* Priority 1, palette 0, tile 0x481. */
    put_word(v, base + 6u, 136u);       /* X word 136 -> x = 8..15. */
    put_tile(v, 0x481u, 0x33u);         /* Sprite pixels resolve to CRAM index 3. */
    gw_test_sat_cache_rebuild(m);
    return m;
}

static void advance_field(gw_machine *m)
{
    m->tick = GW_FIELD_TICKS;
    gw_vdp_advance(m, GW_FIELD_TICKS);
    CHECK(m->video.has_field == 1u, "line 224 published a field");
}

static const uint32_t *published(gw_machine *m, gw_video_field *f)
{
    const uint32_t *pixels = NULL;
    *f = (gw_video_field){0};
    f->struct_size = sizeof(*f);
    f->version = GW_API_VERSION;
    CHECK(gw_get_video_field(m, f, &pixels) == GW_OK && pixels != NULL, "published field");
    return pixels;
}

static uint32_t field_pixel(const gw_video_field *f, const uint32_t *pixels,
                            unsigned y, unsigned x)
{
    const unsigned char *row = (const unsigned char *)pixels + (size_t)y * f->pitch_bytes;
    return ((const uint32_t *)row)[x];
}

/* Every latched field counter plus the sprite flags, which live outside the block. */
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

/* The two published fields differ in at least one defined pixel. */
static int video_differs(const gw_video_field *af, const uint32_t *ap,
                         const gw_video_field *bf, const uint32_t *bp)
{
    unsigned y, x;
    for (y = 0; y < af->height; ++y)
        for (x = 0; x < af->width; ++x)
            if (field_pixel(af, ap, y, x) != field_pixel(bf, bp, y, x)) return 1;
    return 0;
}

/* The raw digest hashes all 24 registers, so an all-ones write to 6, 8, 9 and 14 must
 * move it. The normalized digest is taken over heap copies of both machines with exactly
 * those four bytes zeroed; it must be identical, proving nothing else changed. The digest
 * implementation and its register-file loop are not touched. */
static void digest_is_normalized(const gw_machine *a, const gw_machine *b)
{
    gw_machine *ca = (gw_machine *)malloc(sizeof(*ca));
    gw_machine *cb = (gw_machine *)malloc(sizeof(*cb));
    uint64_t raw_a, raw_b, normalized_a, normalized_b;
    CHECK(ca != NULL && cb != NULL, "normalization copies allocate");
    raw_a = gw_test_state_digest(a);
    raw_b = gw_test_state_digest(b);
    CHECK(raw_a != raw_b, "the raw digest moves with the register-file writes");
    *ca = *a;
    *cb = *b;
    ca->vdp.reg[6] = ca->vdp.reg[8] = ca->vdp.reg[9] = ca->vdp.reg[14] = 0u;
    cb->vdp.reg[6] = cb->vdp.reg[8] = cb->vdp.reg[9] = cb->vdp.reg[14] = 0u;
    normalized_a = gw_test_state_digest(ca);
    normalized_b = gw_test_state_digest(cb);
    CHECK(normalized_a == normalized_b,
          "the four-byte-normalized digest is identical");
    free(ca);
    free(cb);
}

/* The all-ones treatment must leave the published field, every counter, the sprite flags,
 * the status word and the HV word unchanged. */
static void inert_treatment(int h40)
{
    gw_machine *a = scene(h40);
    gw_machine *b = scene(h40);
    gw_video_field af, bf;
    const uint32_t *ap, *bp;
    uint32_t status_a = 0u, status_b = 0u;

    b->vdp.reg[6] = b->vdp.reg[8] = b->vdp.reg[9] = b->vdp.reg[14] = 0xFFu;
    CHECK(a->vdp.reg[6] == 0u && a->vdp.reg[8] == 0u && a->vdp.reg[9] == 0u &&
          a->vdp.reg[14] == 0u, "the treatment is confined to four registers");
    advance_field(a);
    advance_field(b);

    ap = published(a, &af);
    bp = published(b, &bf);
    CHECK(af.width == bf.width && af.height == bf.height &&
          af.pitch_bytes == bf.pitch_bytes && af.start_tick == bf.start_tick &&
          af.end_tick == bf.end_tick && af.sequence == bf.sequence,
          "same field metadata");
    CHECK(video_differs(&af, ap, &bf, bp) == 0, "same published pixels");
    same(a, b);
    CHECK(counters_equal(&a->observation.last, &b->observation.last,
                         a->vdp.sprite_flags, b->vdp.sprite_flags),
          "counters and sprite flags are identical");
    CHECK(a->vdp.sprite_flags == b->vdp.sprite_flags, "sprite flags are identical");
    CHECK(gw_vdp_read(a, 0x4u, 2, &status_a) == 1, "status read, base");
    CHECK(gw_vdp_read(b, 0x4u, 2, &status_b) == 1, "status read, treatment");
    CHECK(status_a == status_b && status_a != 0u, "status word is identical");
    CHECK(gw_vdp_hv_word(a) == gw_vdp_hv_word(b), "HV word is identical");

    digest_is_normalized(a, b);
    gw_destroy(a);
    gw_destroy(b);
}

/* Negative control: the one unpainted pixel on line 7 is the CRAM[1] backdrop. Writing
 * register 7 = 0x0F moves it to the CRAM[15] literal and the pixel comparison detects the
 * difference, so the fixture can see a meaningful register. */
static void reg7_control(int h40)
{
    gw_machine *a = scene(h40);
    gw_machine *c = scene(h40);
    gw_video_field af, cf;
    const uint32_t *ap, *cp;

    c->vdp.reg[7] = 0x0Fu;
    advance_field(a);
    advance_field(c);
    ap = published(a, &af);
    cp = published(c, &cf);
    CHECK(field_pixel(&af, ap, CONTROL_LINE, CONTROL_X) == BACKDROP_COLOUR,
          "the control pixel is the CRAM[1] backdrop");
    CHECK(field_pixel(&cf, cp, CONTROL_LINE, CONTROL_X) == CONTROL_BACKDROP_COLOUR,
          "register 7 moves the control pixel to the CRAM[15] backdrop");
    CHECK(video_differs(&af, ap, &cf, cp) == 1,
          "the register-7 write is detected as a pixel difference");
    gw_destroy(a);
    gw_destroy(c);
}

int main(void)
{
    unsigned h40;
    for (h40 = 0; h40 < 2u; ++h40) {
        inert_treatment((int)h40);
        reg7_control((int)h40);
    }
    puts("inert_registers_contract: PASS");
    return 0;
}
#endif
