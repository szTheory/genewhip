/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the sprite attribute cache (plan GW-33-01,
 * SPR-02). This is not hardware evidence: the cache's stale-on-base-change behaviour
 * is documented, while the per-entry copy-corruption mechanism and the H32 entries
 * 64-79 and 80-plus-entry cases stay declared-unknown (docs/video.md). The fixture
 * proves the cache is execution-affecting and hashed, observation counters are not,
 * writes are current-window-only (including the uint16 wrap at base 0xFE00), the
 * H32/H40 traversal bounds and cyclic termination, that a register-5 change does not
 * reload it, that a coherent rebuild changes nothing, and that a 68k-DMA fill and a
 * copy fill of the same final SAT bytes render differently until a rebuild
 * reconciles them.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("sprite_cache_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"
#include "state_digest.h"

static gw_machine *loaded(void)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    return m;
}

static void reg_write(gw_machine *m, unsigned reg, unsigned value)
{
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, 0x8000u | (reg << 8) | (value & 0xffu)) == 1,
          "register write");
}

static void vram_word_write(gw_vdp *v, unsigned address, unsigned word,
                            gw_vdp_vram_source source)
{
    gw_vdp_vram_write(v, (uint16_t)address, (uint8_t)(word >> 8), source);
    gw_vdp_vram_write(v, (uint16_t)((address + 1u) & 0xffffu), (uint8_t)word, source);
}

static void solid_tile(gw_vdp *v, unsigned tile)
{
    unsigned i;
    for (i = 0; i < 32u; ++i) v->vram[(tile * 32u + i) & 0xffffu] = 0x11u;
}

/* Each cached field is hashed; the observation-only counter is not. */
static void digest_sensitivity(void)
{
    gw_machine *m = loaded();
    gw_machine *c = (gw_machine *)malloc(sizeof(*c));
    uint64_t base;
    CHECK(c != NULL, "normalization copy allocates");
    *c = *m;
    base = gw_test_state_digest(c);
    c->vdp.sat_cache[5].y ^= 0x0100u;
    CHECK(gw_test_state_digest(c) != base, "the cached Y is hashed");
    c->vdp.sat_cache[5].y ^= 0x0100u;
    CHECK(gw_test_state_digest(c) == base, "restoring the cached Y matches");
    c->vdp.sat_cache[5].size ^= 1u;
    CHECK(gw_test_state_digest(c) != base, "the cached size is hashed");
    c->vdp.sat_cache[5].size ^= 1u;
    c->vdp.sat_cache[5].link ^= 1u;
    CHECK(gw_test_state_digest(c) != base, "the cached link is hashed");
    c->vdp.sat_cache[5].link ^= 1u;
    CHECK(gw_test_state_digest(c) == base, "restoring every cached field matches");
    c->observation.last.sprite_overflow_entries = 123u;
    CHECK(gw_test_state_digest(c) == base, "the observation-only counter is not hashed");
    free(c);
    gw_destroy(m);
}

/* Only the current register-5 window writes the cache; the offset wraps in uint16. */
static void current_window(void)
{
    gw_machine *m = loaded();
    gw_vdp_sat_entry before[GW_VDP_SAT_ENTRIES];
    reg_write(m, 5, 0x20u);
    CHECK(gw_vdp_sat_base(&m->vdp) == 0x4000u, "SAT base 0x4000");
    memcpy(before, m->vdp.sat_cache, sizeof(before));
    vram_word_write(&m->vdp, 0x4280u, 0x0128u, GW_VDP_VRAM_FIFO);
    CHECK(memcmp(before, m->vdp.sat_cache, sizeof(before)) == 0,
          "base + 0x280 is outside the window");
    vram_word_write(&m->vdp, 0x3ffeu, 0x0128u, GW_VDP_VRAM_FIFO);
    CHECK(memcmp(before, m->vdp.sat_cache, sizeof(before)) == 0,
          "base - 2 is outside the window");
    vram_word_write(&m->vdp, 0x4278u, 0x0345u, GW_VDP_VRAM_FIFO);
    CHECK(m->vdp.sat_cache[79].y == 0x0345u, "the last entry's Y updates");

    /* H32 register 5 = 0x7f makes the base 0xFE00: the window wraps through 0x007F. */
    memset(m->vdp.sat_cache, 0, sizeof(m->vdp.sat_cache));
    reg_write(m, 5, 0x7fu);
    CHECK(gw_vdp_sat_base(&m->vdp) == 0xfe00u, "wrapped SAT base 0xFE00");
    vram_word_write(&m->vdp, 0xfe00u, 0x0128u, GW_VDP_VRAM_FIFO);
    CHECK(m->vdp.sat_cache[0].y == 0x0128u, "wrapped slot 0 updates");
    vram_word_write(&m->vdp, 0x0078u, 0x0345u, GW_VDP_VRAM_FIFO);
    CHECK(m->vdp.sat_cache[79].y == 0x0345u, "wrapped last slot updates");
    memcpy(before, m->vdp.sat_cache, sizeof(before));
    vram_word_write(&m->vdp, 0x0080u, 0x0999u, GW_VDP_VRAM_FIFO);
    CHECK(memcmp(before, m->vdp.sat_cache, sizeof(before)) == 0,
          "one byte past the wrapped window is rejected");
    gw_destroy(m);
}

/* A chain longer than the frame limit, or a cyclic one, still terminates within the
 * H32 64 / H40 80 bound and the field publishes. */
static void fill_chain(gw_vdp *v, int cyclic)
{
    unsigned i;
    for (i = 0; i < GW_VDP_SAT_ENTRIES; ++i) {
        v->sat_cache[i].y = 0u;    /* Top -128: never visible, so only traversal runs. */
        v->sat_cache[i].size = 0u;
        v->sat_cache[i].link = (uint8_t)(i + 1u < GW_VDP_SAT_ENTRIES ? i + 1u : 0u);
    }
    if (cyclic) {
        v->sat_cache[0].link = 1u;
        v->sat_cache[1].link = 2u;
        v->sat_cache[2].link = 1u; /* 0 -> 1 -> 2 -> 1 ... */
    }
}

static void bounds(int h40, int cyclic, uint64_t limit)
{
    gw_machine *m = loaded();
    reg_write(m, 1, 0x44u);             /* Mode 5, display on. */
    reg_write(m, 12, h40 ? 0x81u : 0x00u);
    reg_write(m, 5, 0x20u);
    fill_chain(&m->vdp, cyclic);
    m->tick = GW_FIELD_TICKS;
    gw_vdp_advance(m, GW_FIELD_TICKS);
    CHECK(m->video.has_field == 1u, "the field publishes");
    CHECK(m->observation.last.sprite_visited > 0u, "the traversal actually visited");
    CHECK(m->observation.last.sprite_visited <= (uint64_t)GW_ACTIVE_LINES * limit,
          "the traversal stays within the per-line bound");
    gw_destroy(m);
}

/* A register-5 change keeps the cached Y while the new base supplies the pattern and X. */
static void base_change_no_reload(void)
{
    gw_machine *m = loaded();
    gw_vdp_sat_entry before[GW_VDP_SAT_ENTRIES];
    reg_write(m, 1, 0x44u);
    reg_write(m, 12, 0x00u);
    reg_write(m, 5, 0x20u); /* Base A = 0x4000. */
    m->vdp.cram[1] = 0x0e00u; /* Blue at normal intensity: 0x0000FF. */
    solid_tile(&m->vdp, 0x480u);
    vram_word_write(&m->vdp, 0x4000u, 128u, GW_VDP_VRAM_FIFO); /* Cached Y: line 0. */
    gw_vdp_vram_write(&m->vdp, 0x4002u, 0x00u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(&m->vdp, 0x4003u, 0x00u, GW_VDP_VRAM_FIFO);
    /* Distinct live fields at base B = 0x8000, written while register 5 still selects A
     * so the current-window predicate leaves the cache alone. */
    vram_word_write(&m->vdp, 0x8000u, 400u, GW_VDP_VRAM_FIFO); /* Y top 272: off-screen. */
    vram_word_write(&m->vdp, 0x8004u, 0x0480u, GW_VDP_VRAM_FIFO);
    vram_word_write(&m->vdp, 0x8006u, 128u, GW_VDP_VRAM_FIFO);
    memcpy(before, m->vdp.sat_cache, sizeof(before));
    reg_write(m, 5, 0x40u); /* Base B = 0x8000. */
    CHECK(memcmp(before, m->vdp.sat_cache, sizeof(before)) == 0,
          "a register-5 change leaves every cache byte unchanged");
    gw_render_line(m, 0u);
    CHECK(m->video.buffers[m->video.back][0][0] == 0x0000ffu,
          "the old cached Y draws the new base's pattern at line 0");
    gw_destroy(m);
}

/* A rebuild from coherent VRAM changes neither the digest nor the rendered line. */
static void rebuild_coherence(void)
{
    gw_machine *m = loaded();
    uint32_t row[GW_VDP_MAX_WIDTH];
    uint64_t before;
    unsigned x;
    reg_write(m, 1, 0x44u);
    reg_write(m, 12, 0x00u);
    reg_write(m, 5, 0x20u);
    m->vdp.cram[1] = 0x0e00u;
    solid_tile(&m->vdp, 0x480u);
    vram_word_write(&m->vdp, 0x4000u, 128u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(&m->vdp, 0x4002u, 0x00u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(&m->vdp, 0x4003u, 0x00u, GW_VDP_VRAM_FIFO);
    vram_word_write(&m->vdp, 0x4004u, 0x0480u, GW_VDP_VRAM_FIFO);
    vram_word_write(&m->vdp, 0x4006u, 128u, GW_VDP_VRAM_FIFO);
    gw_render_line(m, 0u);
    for (x = 0; x < m->video.back_width; ++x) row[x] = m->video.buffers[m->video.back][0][x];
    before = gw_test_state_digest(m);
    gw_test_sat_cache_rebuild(m);
    CHECK(gw_test_state_digest(m) == before, "a coherent rebuild leaves the digest unchanged");
    gw_render_line(m, 0u);
    for (x = 0; x < m->video.back_width; ++x)
        CHECK(m->video.buffers[m->video.back][0][x] == row[x],
              "the same line renders identically after the rebuild");
    gw_destroy(m);
}

/* --- 68k-DMA versus copy asymmetry (Task 2) ------------------------------- */

#define SAT_WINDOW       0x4000u
#define DMA_SOURCE_BLOCK 0x8000u
#define SPRITE_OLD_Y     128u /* Top 0: covers lines 0..7. */
#define SPRITE_NEW_Y     136u /* Top 8: covers lines 8..15. */
#define SPRITE_COLOUR    0x0000ffu
#define BACKDROP_COLOUR  0x000000u

static int line_region(const gw_machine *m, unsigned line, unsigned start, unsigned count,
                       uint32_t colour)
{
    unsigned x;
    for (x = start; x < start + count; ++x)
        if (m->video.buffers[m->video.back][line][x] != colour) return 0;
    return 1;
}

/* A ROM whose word source at byte 0x100 holds the final SAT entry. */
static gw_machine *loaded_dma_source(void)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    rom_init(rom, sizeof(rom));
    rom[0x100] = 0x00u;
    rom[0x101] = (uint8_t)SPRITE_NEW_Y;
    rom[0x102] = 0x00u;
    rom[0x103] = 0x00u;
    rom[0x104] = 0x04u;
    rom[0x105] = 0x80u;
    rom[0x106] = 0x00u;
    rom[0x107] = 0x80u;
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    return m;
}

/* Shared scene: the same registers, CRAM, tile and a pre-copy SAT entry written
 * through the FIFO/cache path, so both machines start with the old cached Y. */
static void scene_common(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    reg_write(m, 1, 0x44u);
    reg_write(m, 12, 0x00u);
    reg_write(m, 15, 2u);
    reg_write(m, 5, 0x20u);
    reg_write(m, 7, 0x00u);
    v->cram[1] = 0x0e00u;
    solid_tile(v, 0x480u);
    vram_word_write(v, SAT_WINDOW, SPRITE_OLD_Y, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(v, 0x4002u, 0x00u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(v, 0x4003u, 0x00u, GW_VDP_VRAM_FIFO);
    vram_word_write(v, 0x4004u, 0x0480u, GW_VDP_VRAM_FIFO);
    vram_word_write(v, 0x4006u, 128u, GW_VDP_VRAM_FIFO);
}

/* Fill the SAT entry through a real 68000-to-VRAM DMA (registers 21/22/23, M1 set). */
static void fill_by_dma(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    reg_write(m, 1, 0x54u); /* Mode 5, display on, M1 set. */
    reg_write(m, 19, 0x04u);
    reg_write(m, 20, 0x00u);
    reg_write(m, 21, 0x80u); /* Source word address 0x0080 -> ROM byte 0x100. */
    reg_write(m, 22, 0x00u);
    reg_write(m, 23, 0x00u); /* DMD 00: 68k to VRAM. */
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, 0x4000u) == 1, "dma command first word");
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, 0x0081u) == 1, "dma command second word");
    CHECK(v->dma.mode == GW_VDP_DMA_IDLE, "the 68k DMA completed");
    CHECK(v->sat_cache[0].y == SPRITE_NEW_Y, "the 68k DMA updated the cache");
}

/* Fill the same SAT entry by copying an 8-byte source block already in VRAM. */
static void fill_by_copy(gw_machine *m)
{
    gw_vdp *v = &m->vdp;
    vram_word_write(v, DMA_SOURCE_BLOCK, SPRITE_NEW_Y, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(v, 0x8002u, 0x00u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(v, 0x8003u, 0x00u, GW_VDP_VRAM_FIFO);
    vram_word_write(v, 0x8004u, 0x0480u, GW_VDP_VRAM_FIFO);
    vram_word_write(v, 0x8006u, 128u, GW_VDP_VRAM_FIFO);
    reg_write(m, 15, 1u);   /* Contiguous copy: one destination byte per step. */
    reg_write(m, 1, 0x54u);
    reg_write(m, 19, 0x08u); /* Eight bytes. */
    reg_write(m, 20, 0x00u);
    reg_write(m, 21, 0x00u); /* Source byte 0x8000. */
    reg_write(m, 22, 0x80u);
    reg_write(m, 23, 0xc0u); /* DMD 11: copy. */
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, 0x0000u) == 1, "copy command first word");
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, 0x00c1u) == 1, "copy command second word");
    reg_write(m, 15, 2u);   /* Restore the shared auto-increment for parity. */
    gw_vdp_advance(m, m->tick + 8u * GW_LINE_TICKS);
    CHECK(v->dma.mode == GW_VDP_DMA_IDLE, "the copy completed");
    CHECK(v->sat_cache[0].y == SPRITE_OLD_Y, "the copy left the cache at the old Y");
}

/* The decisive SPR-03 pair: byte-identical final VRAM, different rendered Y, and a
 * rebuild that reconciles the copy machine with the DMA machine. */
static void dma_vs_copy(void)
{
    gw_machine *dma = loaded_dma_source();
    gw_machine *copy = loaded_dma_source();
    gw_machine *mut;
    unsigned x;
    int line;

    scene_common(dma);
    scene_common(copy);
    fill_by_dma(dma);
    fill_by_copy(copy);
    CHECK(memcmp(dma->vdp.vram + SAT_WINDOW, copy->vdp.vram + SAT_WINDOW, GW_VDP_SAT_ENTRIES * 8u) == 0,
          "the two SAT windows are byte-identical before rendering");
    CHECK(dma->vdp.sat_cache[0].y == SPRITE_NEW_Y, "the DMA cache holds the new Y");
    CHECK(copy->vdp.sat_cache[0].y == SPRITE_OLD_Y, "the copy cache still holds the old Y");

    gw_render_line(dma, 0u);
    gw_render_line(copy, 0u);
    gw_render_line(dma, 8u);
    gw_render_line(copy, 8u);
    CHECK(line_region(dma, 8u, 0u, 8u, SPRITE_COLOUR),
          "the DMA machine draws the sprite at the new Y");
    CHECK(line_region(copy, 8u, 0u, 8u, BACKDROP_COLOUR),
          "the copy machine does not draw the new Y");
    CHECK(line_region(copy, 0u, 0u, 8u, SPRITE_COLOUR),
          "the copy machine still draws its pre-copy sprite");
    CHECK(line_region(dma, 0u, 0u, 8u, BACKDROP_COLOUR),
          "the DMA machine no longer draws the old Y");

    /* A rebuild reconciles the copy machine's cache with its final VRAM. */
    gw_test_sat_cache_rebuild(copy);
    CHECK(copy->vdp.sat_cache[0].y == SPRITE_NEW_Y, "the rebuild reloads the copied entry");
    memset(&dma->observation.partial, 0, sizeof(dma->observation.partial));
    memset(&copy->observation.partial, 0, sizeof(copy->observation.partial));
    gw_render_line(dma, 0u);
    gw_render_line(copy, 0u);
    gw_render_line(dma, 8u);
    gw_render_line(copy, 8u);
    for (line = 0; line <= 8; line += 8)
        for (x = 0; x < dma->video.back_width; ++x)
            CHECK(dma->video.buffers[dma->video.back][(unsigned)line][x] ==
                  copy->video.buffers[copy->video.back][(unsigned)line][x],
                  "the rebuilt copy machine matches the DMA pixels");
    CHECK(memcmp(&dma->observation.partial, &copy->observation.partial,
                 sizeof(dma->observation.partial)) == 0,
          "the rebuilt copy machine matches every DMA counter");

    /* Control: mutating one cached Y byte after the rebuild changes the render. */
    mut = (gw_machine *)malloc(sizeof(*mut));
    CHECK(mut != NULL, "the mutant copy allocates");
    *mut = *copy;
    mut->vdp.sat_cache[0].y ^= 0x0100u;
    gw_render_line(mut, 0u);
    gw_render_line(mut, 8u);
    CHECK(line_region(mut, 8u, 0u, 8u, BACKDROP_COLOUR),
          "control: a mutated cached Y drops the rebuilt render");
    for (x = 0; x < 8u; ++x)
        CHECK(mut->video.buffers[mut->video.back][8u][x] !=
              dma->video.buffers[dma->video.back][8u][x],
              "control: the mutant differs from the DMA render on the sprite columns");
    free(mut);
    gw_destroy(dma);
    gw_destroy(copy);
}

/* A rebuild of an already-coherent cache is identity across pixels, every field
 * counter and the execution digest. */
static void coherent_rebuild_all(void)
{
    gw_machine *m = loaded();
    uint32_t row[GW_VDP_MAX_WIDTH];
    gw_vdp_field_counters counters;
    uint64_t before;
    unsigned x;
    reg_write(m, 1, 0x44u);
    reg_write(m, 12, 0x00u);
    reg_write(m, 5, 0x20u);
    m->vdp.cram[1] = 0x0e00u;
    solid_tile(&m->vdp, 0x480u);
    vram_word_write(&m->vdp, 0x4000u, 128u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(&m->vdp, 0x4002u, 0x00u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(&m->vdp, 0x4003u, 0x00u, GW_VDP_VRAM_FIFO);
    vram_word_write(&m->vdp, 0x4004u, 0x0480u, GW_VDP_VRAM_FIFO);
    vram_word_write(&m->vdp, 0x4006u, 128u, GW_VDP_VRAM_FIFO);
    gw_render_line(m, 0u);
    for (x = 0; x < m->video.back_width; ++x) row[x] = m->video.buffers[m->video.back][0][x];
    counters = m->observation.partial;
    before = gw_test_state_digest(m);
    gw_test_sat_cache_rebuild(m);
    gw_render_line(m, 0u);
    for (x = 0; x < m->video.back_width; ++x)
        CHECK(m->video.buffers[m->video.back][0][x] == row[x],
              "a coherent rebuild leaves every pixel identical");
    CHECK(memcmp(&m->observation.partial, &counters, sizeof(counters)) == 0,
          "a coherent rebuild leaves every field counter identical");
    CHECK(gw_test_state_digest(m) == before,
          "a coherent rebuild leaves the digest identical");
    gw_destroy(m);
}

int main(void)
{
    digest_sensitivity();
    current_window();
    bounds(0, 0, 64u);
    bounds(0, 1, 64u);
    bounds(1, 0, 80u);
    base_change_no_reload();
    rebuild_coherence();
    dma_vs_copy();
    coherent_rebuild_all();
    puts("sprite_cache_contract: PASS");
    return 0;
}
#endif
