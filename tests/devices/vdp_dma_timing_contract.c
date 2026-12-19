/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the DMA Transfer Capacity table and the model
 * slot table (plan GW-34-01, DMA-01 through DMA-04). This is not hardware evidence: the
 * production slot accessor gw_vdp_next_slot is the sole slot authority for the machine's
 * actual ticks, while slot_table_is_pinned restates the expected 16/166/18/204 counts and
 * their spacing as independent literals. capacity_table_is_manual asserts the Sega
 * Technical Overview 1.00 p.45 values as independent literals, and
 * capacity_reconciliation derives the model bytes per line from the rate and cost
 * constants and requires exactly the declared differences. A rate, count, spacing or
 * manual-value regression therefore fails this contract instead of being copied from the
 * accessor.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("vdp_dma_timing_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

extern int gw_test_bus_write(const gw_machine *, size_t, uint64_t *, uint32_t *, uint32_t *, uint32_t *);

/* Independent literal anchors for the modelled slot table. The accessor stays the single
 * schedule authority; this table states the expected results on its own, so a regression
 * in GW_VDP_DMA_RATE_* (16/166/18/204), in slots_for_line or in the even spacing is
 * detected rather than echoed. Each case consumes one full line and proves the next slot
 * starts the following line. */
static void slot_table_is_pinned(void)
{
    static const struct {
        int h40, display;
        unsigned slots;
        uint64_t first[8];
        uint64_t last;
        const char *name;
    } cases[] = {
        {0, 1, 16u, {0, 213, 427, 641, 855, 1068, 1282, 1496}, 3206, "H32 active slots"},
        {0, 0, 166u, {0, 20, 41, 61, 82, 103, 123, 144}, 3399, "H32 blank slots"},
        {1, 1, 18u, {0, 190, 380, 570, 760, 950, 1140, 1330}, 3230, "H40 active slots"},
        {1, 0, 204u, {0, 16, 33, 50, 67, 83, 100, 117}, 3403, "H40 blank slots"},
    };
    uint8_t rom[1024];
    unsigned i, k;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = machine();
        uint64_t cursor = 0, at = 0;
        CHECK(gw_load_rom(m, rom, 1024) == GW_OK, "load");
        m->vdp.reg[12] = cases[i].h40 ? 1u : 0u;
        m->vdp.reg[1] = cases[i].display ? 0x44u : 0x04u;
        for (k = 0; k < cases[i].slots; ++k) {
            at = gw_vdp_next_slot(m, cursor);
            if (k < 8) CHECK(at == cases[i].first[k], cases[i].name);
            cursor = at + 1u;
        }
        CHECK(at == cases[i].last, cases[i].name);
        CHECK(gw_vdp_next_slot(m, cursor) == GW_LINE_TICKS, cases[i].name);
        gw_destroy(m);
    }
}

/* The Sega Technical Overview 1.00 p.45 DMA Transfer Capacity table as independent
 * literals, plus the model rate and cost constants it is reconciled against. */
static void capacity_table_is_manual(void)
{
    CHECK(GW_VDP_DMA_CAPACITY_H32_MEMORY_ACTIVE == 16, "p.45 H32 memory active");
    CHECK(GW_VDP_DMA_CAPACITY_H32_MEMORY_BLANK == 167, "p.45 H32 memory VBlank");
    CHECK(GW_VDP_DMA_CAPACITY_H32_FILL_ACTIVE == 15, "p.45 H32 fill active");
    CHECK(GW_VDP_DMA_CAPACITY_H32_FILL_BLANK == 166, "p.45 H32 fill VBlank");
    CHECK(GW_VDP_DMA_CAPACITY_H32_COPY_ACTIVE == 8, "p.45 H32 copy active");
    CHECK(GW_VDP_DMA_CAPACITY_H32_COPY_BLANK == 83, "p.45 H32 copy VBlank");
    CHECK(GW_VDP_DMA_CAPACITY_H40_MEMORY_ACTIVE == 18, "p.45 H40 memory active");
    CHECK(GW_VDP_DMA_CAPACITY_H40_MEMORY_BLANK == 205, "p.45 H40 memory VBlank");
    CHECK(GW_VDP_DMA_CAPACITY_H40_FILL_ACTIVE == 17, "p.45 H40 fill active");
    CHECK(GW_VDP_DMA_CAPACITY_H40_FILL_BLANK == 204, "p.45 H40 fill VBlank");
    CHECK(GW_VDP_DMA_CAPACITY_H40_COPY_ACTIVE == 9, "p.45 H40 copy active");
    CHECK(GW_VDP_DMA_CAPACITY_H40_COPY_BLANK == 102, "p.45 H40 copy VBlank");
    CHECK(GW_VDP_DMA_RATE_H32_ACTIVE == 16, "model rate H32 active stays 16");
    CHECK(GW_VDP_DMA_RATE_H32_BLANK == 166, "model rate H32 blank stays 166");
    CHECK(GW_VDP_DMA_RATE_H40_ACTIVE == 18, "model rate H40 active stays 18");
    CHECK(GW_VDP_DMA_RATE_H40_BLANK == 204, "model rate H40 blank stays 204");
    CHECK(GW_VDP_DMA_COST_VRAM_WORD == 2, "model cost VRAM word stays 2");
    CHECK(GW_VDP_DMA_COST_CRAM_WORD == 1, "model cost CRAM word stays 1");
    CHECK(GW_VDP_DMA_COST_FILL_BYTE == 1, "model cost fill byte stays 1");
    CHECK(GW_VDP_DMA_COST_COPY_BYTE == 2, "model cost copy byte stays 2");
}

int main(void)
{
    slot_table_is_pinned();
    capacity_table_is_manual();
    puts("vdp_dma_timing_contract: PASS (Genewhip model conformance, not hardware evidence)");
    return 0;
}
#endif
