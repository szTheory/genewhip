/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for console-reset clearing of the sprite
 * attribute cache and the one-line evaluation buffer (plans GW-33-01/GW-33-02,
 * SPR-02/SPR-04). This is not hardware evidence: the reset policy is a Genewhip
 * convention (docs/video.md), and the cache's stale-on-base-change and copy
 * behaviours keep their own rows.
 *
 * The fixture writes a live entry through the write-through cache, binds a line-0
 * selection, then resets the console. Both records must be zeroed: a retained
 * cache entry would be re-selected from the reset base and a retained selection
 * would render without a new select. The pre-reset assertions make the post-reset
 * checks discriminating rather than vacuous.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("sprite_reset_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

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

static void vram_word_write(gw_vdp *v, unsigned address, unsigned word)
{
    gw_vdp_vram_write(v, (uint16_t)address, (uint8_t)(word >> 8), GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(v, (uint16_t)((address + 1u) & 0xffffu), (uint8_t)word, GW_VDP_VRAM_FIFO);
}

/* A pre-reset cache entry and a pre-reset selection are both discarded. */
static void console_reset_clears(void)
{
    gw_machine *m = loaded();
    gw_vdp_sat_entry cache_zero[GW_VDP_SAT_ENTRIES];
    gw_vdp_sprite_eval eval_zero;

    reg_write(m, 1, 0x44u);   /* Mode 5, display enabled. */
    reg_write(m, 12, 0x00u);  /* H32. */
    reg_write(m, 5, 0x20u);   /* SAT base 0x4000. */

    /* Entry 0: Y top 0, 8x8, end of list, authored pattern, screen x 0. */
    vram_word_write(&m->vdp, 0x4000u, 128u);
    vram_word_write(&m->vdp, 0x4002u, 0x0000u);
    vram_word_write(&m->vdp, 0x4004u, 0x0480u);
    vram_word_write(&m->vdp, 0x4006u, 128u);
    CHECK(m->vdp.sat_cache[0].y == 128u, "the cache holds a pre-reset entry");

    gw_render_sprite_fetch(m, 0u);
    CHECK(m->vdp.sprite_eval.valid == 1u && m->vdp.sprite_eval.count == 1u,
          "a pre-reset selection exists");

    memset(cache_zero, 0, sizeof(cache_zero));
    memset(&eval_zero, 0, sizeof(eval_zero));
    gw_vdp_console_reset(m);
    CHECK(memcmp(m->vdp.sat_cache, cache_zero, sizeof(cache_zero)) == 0,
          "console reset clears every sprite attribute cache byte");
    CHECK(memcmp(&m->vdp.sprite_eval, &eval_zero, sizeof(eval_zero)) == 0,
          "console reset clears the whole evaluation buffer");

    gw_destroy(m);
}

int main(void)
{
    console_reset_clears();
    puts("sprite_reset_contract: PASS");
    return 0;
}
#endif
