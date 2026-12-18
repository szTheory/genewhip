/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the unified VRAM write path and the
 * sprite attribute cache (plan GW-33-01, SPR-01). This is not hardware evidence:
 * the copy-vs-cache asymmetry is documented as behaviour whose per-entry mechanism
 * stays declared-unknown (docs/video.md). The fixture proves that CPU/FIFO, 68000
 * DMA and fill reach the cache, that a copy writes VRAM without touching it, that a
 * pattern word leaves it unchanged, and that a register-5 base change does not
 * reload it.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("vdp_vram_write_path_contract: SKIPPED (hooks off)"); return 0; }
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

/* CD5..CD0 = 000001 selects a VRAM write; the two control words carry the address. */
static void address_vram(gw_machine *m, unsigned address)
{
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, (address & 0x3fffu) | (1u << 14)) == 1,
          "address low word");
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, (address >> 14) & 3u) == 1, "address high word");
}

static void data_write(gw_machine *m, unsigned value)
{
    CHECK(gw_vdp_write(m, VDP_DATA, 2, value) == 1, "data write");
}

static void drain_fifo(gw_machine *m)
{
    m->tick = GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
}

static void setup(gw_machine *m, unsigned reg5)
{
    reg_write(m, 1, 0x00u);  /* Display off: no rendering, slots still pace writes. */
    reg_write(m, 12, 0x00u); /* H32. */
    reg_write(m, 5, reg5);
    reg_write(m, 15, 2u);    /* Auto-increment. */
    CHECK(gw_vdp_sat_base(&m->vdp) == 0x4000u, "SAT base is 0x4000 after register 5 = 0x20");
}

static void run_fill(gw_machine *m, unsigned dest, uint8_t byte)
{
    m->vdp.dma.mode = GW_VDP_DMA_FILL;
    m->vdp.dma.fill_byte = byte;
    m->vdp.dma.dest = (uint16_t)dest;
    m->vdp.dma.increment = 1u;
    m->vdp.dma.remaining = 1u;
    m->vdp.dma.next_tick = 0u;
    m->tick = GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
}

static void run_copy(gw_machine *m, unsigned source, unsigned dest)
{
    m->vdp.dma.mode = GW_VDP_DMA_COPY;
    m->vdp.dma.source = source;
    m->vdp.dma.dest = (uint16_t)dest;
    m->vdp.dma.increment = 1u;
    m->vdp.dma.remaining = 1u;
    m->vdp.dma.next_tick = 0u;
    m->tick = GW_LINE_TICKS;
    gw_vdp_advance(m, m->tick);
}

/* CPU/FIFO word writes: the real data port with auto-increment 2. The Y word at
 * offset 0 and the size/link word at offset 2 both update VRAM and the cache; the
 * pattern word at offset 4 updates VRAM only. */
static void fifo_case(void)
{
    gw_machine *m = loaded();
    setup(m, 0x20u);
    address_vram(m, 0x4000u);
    data_write(m, 0x0128u); /* Entry 0 Y word. */
    data_write(m, 0x0181u); /* Entry 0 size = 1, link = 1. */
    drain_fifo(m);
    CHECK(m->vdp.vram[0x4000u] == 0x01u && m->vdp.vram[0x4001u] == 0x28u,
          "FIFO writes the Y word to VRAM");
    CHECK(m->vdp.sat_cache[0].y == 0x0128u, "FIFO updates the cached Y");
    CHECK(m->vdp.vram[0x4002u] == 0x01u && m->vdp.vram[0x4003u] == 0x81u,
          "FIFO writes size/link to VRAM");
    CHECK(m->vdp.sat_cache[0].size == 0x01u && m->vdp.sat_cache[0].link == 0x01u,
          "FIFO updates the cached size and masked link");
    data_write(m, 0x8480u); /* Entry 0 pattern word (offset 4). */
    drain_fifo(m);
    CHECK(m->vdp.vram[0x4004u] == 0x84u && m->vdp.vram[0x4005u] == 0x80u,
          "FIFO writes the pattern word to VRAM");
    CHECK(m->vdp.sat_cache[0].y == 0x0128u && m->vdp.sat_cache[0].size == 0x01u &&
          m->vdp.sat_cache[0].link == 0x01u,
          "a pattern-word write leaves the cache unchanged");
    gw_destroy(m);
}

/* 68000-to-VRAM DMA commits through the same write function with its own source. */
static void dma68k_case(void)
{
    gw_machine *m = loaded();
    setup(m, 0x20u);
    gw_vdp_vram_write(&m->vdp, 0x4000u, 0x01u, GW_VDP_VRAM_DMA68K);
    gw_vdp_vram_write(&m->vdp, 0x4001u, 0x28u, GW_VDP_VRAM_DMA68K);
    CHECK(m->vdp.vram[0x4000u] == 0x01u && m->vdp.vram[0x4001u] == 0x28u,
          "68k DMA writes the Y word to VRAM");
    CHECK(m->vdp.sat_cache[0].y == 0x0128u, "68k DMA updates the cached Y");
    gw_destroy(m);
}

/* A fill byte inside the window updates VRAM and the cached byte; one past the
 * window (base + 0x280) updates VRAM only. */
static void fill_case(void)
{
    gw_machine *inside = loaded();
    gw_machine *outside = loaded();
    gw_vdp_sat_entry zero = {0u, 0u, 0u};
    setup(inside, 0x20u);
    setup(outside, 0x20u);
    run_fill(inside, 0x4000u, 0x12u);
    run_fill(outside, 0x4280u, 0x12u);
    CHECK(inside->vdp.vram[0x4000u] == 0x12u, "fill writes VRAM inside the window");
    CHECK(inside->vdp.sat_cache[0].y == 0x1200u, "fill updates the cached Y high byte");
    CHECK(outside->vdp.vram[0x4280u] == 0x12u, "fill writes VRAM past the window");
    CHECK(memcmp(&outside->vdp.sat_cache[0], &zero, sizeof(zero)) == 0,
          "a fill past the window leaves the cache untouched");
    gw_destroy(inside);
    gw_destroy(outside);
}

/* A copy byte inside the window writes the same raw VRAM byte as a DMA write but
 * leaves the cached byte unchanged. */
static void copy_case(void)
{
    gw_machine *dma = loaded();
    gw_machine *copy = loaded();
    setup(dma, 0x20u);
    setup(copy, 0x20u);
    gw_vdp_vram_write(&dma->vdp, 0x4000u, 0x12u, GW_VDP_VRAM_DMA68K);
    copy->vdp.vram[0x5000u] = 0x12u;
    run_copy(copy, 0x5000u, 0x4000u);
    CHECK(dma->vdp.vram[0x4000u] == 0x12u && copy->vdp.vram[0x4000u] == 0x12u,
          "copy writes the same raw VRAM byte as the DMA write");
    CHECK(dma->vdp.sat_cache[0].y == 0x1200u, "the DMA byte updates the cached Y");
    CHECK(copy->vdp.sat_cache[0].y == 0x0000u, "the copy byte leaves the cached Y unchanged");
    gw_destroy(dma);
    gw_destroy(copy);
}

/* Changing register 5 moves the base but does not reload the cache. */
static void base_change_case(void)
{
    gw_machine *m = loaded();
    gw_vdp_sat_entry before[GW_VDP_SAT_ENTRIES];
    setup(m, 0x20u);
    gw_vdp_vram_write(&m->vdp, 0x4000u, 0x01u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(&m->vdp, 0x4001u, 0x28u, GW_VDP_VRAM_FIFO);
    memcpy(before, m->vdp.sat_cache, sizeof(before));
    reg_write(m, 5, 0x40u);
    CHECK(gw_vdp_sat_base(&m->vdp) == 0x8000u, "the new base is selected");
    CHECK(memcmp(before, m->vdp.sat_cache, sizeof(before)) == 0,
          "a register-5 change does not reload the cache");
    gw_destroy(m);
}

int main(void)
{
    fifo_case();
    dma68k_case();
    fill_case();
    copy_case();
    base_change_case();
    puts("vdp_vram_write_path_contract: PASS");
    return 0;
}
#endif
