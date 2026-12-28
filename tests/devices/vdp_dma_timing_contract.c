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
 * The CPU relationships (plan GW-34-03, DMA-04) are observed through authored guest-ROM
 * markers read back with the private test hook gw_test_bus_write: a 68000-to-VDP transfer
 * halts the CPU to the last delivery slot, while fill and copy return to the CPU
 * immediately. The model's data-port wait during a running fill or copy is proved as
 * model conformance only; the hardware outcome stays declared-unknown.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("vdp_dma_timing_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

extern int gw_test_bus_write(const gw_machine *, size_t, uint64_t *, uint32_t *, uint32_t *, uint32_t *);

/* Direct-seam helpers in the shape of tests/devices/vdp_dma_m1_contract.c:22-30. A word
 * write to the VDP ports charges the modeled bus time and brings the VDP to it, exactly
 * as the guest path does, so these cases observe the production schedule. */
static void write_word(gw_machine *m, uint32_t address, uint16_t value)
{
    CHECK(gw_bus_write(m, address, 2, value), "word write accepted");
}

static void write_reg(gw_machine *m, unsigned reg, unsigned value)
{
    write_word(m, VDP_CTRL, (uint16_t)(0x8000u | (reg << 8) | value));
}

static gw_machine *load_machine(void)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, 1024) == GW_OK, "load");
    return m;
}

#define UNIT UINT64_C(140) /* move.w #imm,(abs).l: five 4-clock transfers of 28 ticks */

static uint64_t marker_tick(gw_machine *m, size_t index)
{
    uint64_t tick; uint32_t address, value, prior;
    CHECK(gw_test_bus_write(m, index, &tick, &address, &value, &prior), "marker store exists");
    return tick;
}

static gw_machine *load(const uint8_t *rom)
{
    gw_machine *m = machine();
    CHECK(gw_load_rom(m, rom, 1024) == GW_OK, "load");
    return m;
}

/* Stores marker `n` (a word to work RAM 0xFF0000 + 2n); each marker is one UNIT long. */
static void marker(rom_emit *e, unsigned n) { emit_move_w(e, n, 0x00ff0000u + 2u * n); }
static void data_word(rom_emit *e, unsigned w) { emit_move_w(e, w, VDP_DATA); }

/* Commands below use VRAM destinations; vdp registers 19-23 are programmed first. */
static void dma_regs(rom_emit *e, unsigned len, unsigned src, unsigned r23)
{
    emit_reg(e, 19, len & 0xffu); emit_reg(e, 20, (len >> 8) & 0xffu);
    emit_reg(e, 21, src & 0xffu); emit_reg(e, 22, (src >> 8) & 0xffu);
    emit_reg(e, 23, ((src >> 16) & 0x7fu) | r23);
}

/* 68000-to-VDP transfer halts the CPU through bus time (DMA-04). The transfer is
 * synchronous inside the halting bus write (src/vdp.c vdp_dma_68k), so it cannot be
 * observed mid-flight: the marker after the command proves the halt by landing exactly
 * one instruction (UNIT) after the last delivery slot. The marker ticks and the last
 * delivery slot are independent literals anchored by slot_table_is_pinned, so a slot
 * spacing or instruction-cadence regression fails here instead of being echoed from
 * gw_vdp_next_slot.
 * Register 12 is 0x00 for H32 and 0x81 for H40 (RS0 = RS1 = 1; the bare width bit 0x01 is
 * an RS0/RS1 mismatch that mode_ok rejects on the first active line, which would stop the
 * transfer before marker 1). */
static void dma68k_halts_to_last_slot(void)
{
    static const struct {
        int h40;
        unsigned words;
        uint64_t marker0, last, marker1;
        const char *name;
    } cases[] = {
        {0, 8, 1372, 4916, 5056, "H32 active 68000 transfer halts to the last slot"},
        {1, 9, 1372, 4940, 5080, "H40 active 68000 transfer halts to the last slot"},
    };
    unsigned i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint8_t rom[1024];
        rom_emit e;
        gw_machine *m;
        uint64_t m0, m1;
        rom_begin(&e, rom);
        emit_reg(&e, 15, 2);
        emit_reg(&e, 1, 0x54);                     /* DISP, M1, Mode 5: active slots */
        emit_reg(&e, 12, cases[i].h40 ? 0x81 : 0x00);
        dma_regs(&e, cases[i].words, 0x300u >> 1, 0x00);
        marker(&e, 0);
        emit_move_w(&e, 0x6000, VDP_CTRL);         /* VRAM DMA to 0x2000, first word */
        emit_move_w(&e, 0x0080, VDP_CTRL);         /* second word starts the transfer */
        marker(&e, 1);
        emit_bra_self(&e);
        m = load(rom);
        (void)run(m, 200000);
        m0 = marker_tick(m, 0);
        m1 = marker_tick(m, 1);
        CHECK(m0 == cases[i].marker0, cases[i].name);
        CHECK(m1 == cases[i].marker1, cases[i].name);
        CHECK(m1 == cases[i].last + UNIT, cases[i].name);
        CHECK(m->vdp.dma.mode == GW_VDP_DMA_IDLE, cases[i].name);
        CHECK(m->vdp.dma.remaining == 0, cases[i].name);
        gw_destroy(m);
    }
}

/* Fill ROM: 0x0080 arms a 64-byte fill and the 0xAAAA data word starts it; the later
 * 0x7777 data-port word is the access that must wait. */
static void author_fill_rom(uint8_t *rom)
{
    rom_emit e;
    rom_begin(&e, rom);
    emit_reg(&e, 15, 1);
    emit_reg(&e, 1, 0x14);                     /* M1, Mode 5, display off */
    dma_regs(&e, 64, 0, 0x80);                 /* DMD = fill, 64 bytes */
    marker(&e, 0);
    emit_move_w(&e, 0x7010, VDP_CTRL);         /* fill destination 0x3010 */
    emit_move_w(&e, 0x0080, VDP_CTRL);         /* arms the fill */
    data_word(&e, 0xaaaa);                     /* trigger */
    marker(&e, 1);
    emit_move_w(&e, 0x7500, VDP_CTRL);         /* ordinary VRAM write command, 0x3500 */
    emit_move_w(&e, 0x0000, VDP_CTRL);
    data_word(&e, 0x7777);                     /* waits for the fill to finish */
    marker(&e, 2);
    emit_bra_self(&e);
}

/* Copy ROM: 0x00c0 starts a 32-byte copy from VRAM 0x2000; the later 0x7777 data-port
 * word is the access that must wait. */
static void author_copy_rom(uint8_t *rom)
{
    rom_emit e;
    rom_begin(&e, rom);
    emit_reg(&e, 15, 1);
    emit_reg(&e, 1, 0x14);
    dma_regs(&e, 32, 0x2000, 0xc0);            /* DMD = copy, 32 bytes from VRAM 0x2000 */
    marker(&e, 0);
    emit_move_w(&e, 0x3100, VDP_CTRL);         /* copy destination 0x3100 */
    emit_move_w(&e, 0x00c0, VDP_CTRL);         /* starts the copy */
    marker(&e, 1);
    emit_move_w(&e, 0x7500, VDP_CTRL);
    emit_move_w(&e, 0x0000, VDP_CTRL);
    data_word(&e, 0x7777);                     /* waits for the copy to finish */
    marker(&e, 2);
    emit_bra_self(&e);
}

/* Fill and copy return to the CPU immediately (DMA-04): the marker after the trigger or
 * command is a fixed instruction count later while the transfer is still running, and a
 * second machine stopped just after that marker is still mid-transfer. */
static void fill_copy_run_with_cpu(void)
{
    uint8_t rom[1024];
    gw_machine *m;
    uint64_t m0, m1;
    /* Fill: three intervening instructions run without waiting. */
    author_fill_rom(rom);
    m = load(rom);
    (void)run(m, 200000);
    m0 = marker_tick(m, 0); m1 = marker_tick(m, 1);
    CHECK(m1 == m0 + 4u * UNIT, "fill runs with the CPU continuing (no halt)");
    {
        gw_machine *mid = load(rom);
        (void)run(mid, m1 + 1u);
        CHECK(mid->vdp.dma.mode == GW_VDP_DMA_FILL, "fill is still running after the CPU continues");
        CHECK(mid->vdp.dma.remaining != 0, "fill has bytes left after the CPU continues");
        gw_destroy(mid);
    }
    gw_destroy(m);
    /* Copy: two intervening command words run without waiting. */
    author_copy_rom(rom);
    m = load(rom);
    (void)run(m, 200000);
    m0 = marker_tick(m, 0); m1 = marker_tick(m, 1);
    CHECK(m1 == m0 + 3u * UNIT, "copy runs with the CPU continuing (no halt)");
    {
        gw_machine *mid = load(rom);
        (void)run(mid, m1 + 1u);
        CHECK(mid->vdp.dma.mode == GW_VDP_DMA_COPY, "copy is still running after the CPU continues");
        CHECK(mid->vdp.dma.remaining != 0, "copy has bytes left after the CPU continues");
        gw_destroy(mid);
    }
    gw_destroy(m);
}

/* A data-port write issued after the marker waits for the last delivery slot of the
 * running fill or copy. This wait is the model's model-scoped contention rule
 * (src/vdp.c vdp_dma_wait_idle): what hardware does with a data-port access during fill
 * or copy is unknown, so the ledger row dma-contention stays declared-unknown. These
 * cases state model conformance, not hardware evidence, and program no register that
 * would promote the contention rule. The marker and resume ticks are independent
 * literals anchored by slot_table_is_pinned; gw_vdp_next_slot is not called here. */
static void data_port_waits_for_fill_copy(void)
{
    uint8_t rom[1024];
    gw_machine *m;
    uint64_t m0, m2;
    /* Fill: marker 0 at 1232; the trigger word commits at 1668 and the 64 fill bytes
     * take the following slots through 2987, so the waiting data-port write resumes one
     * UNIT later at 3127. */
    author_fill_rom(rom);
    m = load(rom);
    (void)run(m, 200000);
    m0 = marker_tick(m, 0); m2 = marker_tick(m, 2);
    CHECK(m0 == 1232u, "fill marker 0 tick");
    CHECK(m2 == 2987u + UNIT, "data-port write waits for the last fill slot");
    gw_destroy(m);
    /* Copy: marker 0 at 1232; the second command word starts the copy at 1512 and 32
     * bytes (64 slots) run through 2822, so the waiting data-port write resumes one UNIT
     * later at 2962. */
    author_copy_rom(rom);
    m = load(rom);
    (void)run(m, 200000);
    m0 = marker_tick(m, 0); m2 = marker_tick(m, 2);
    CHECK(m0 == 1232u, "copy marker 0 tick");
    CHECK(m2 == 2822u + UNIT, "data-port write waits for the last copy slot");
    gw_destroy(m);
}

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
        m->vdp.reg[12] = cases[i].h40 ? 0x81u : 0x00u; /* RS0 = RS1 = 1 for H40 */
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

/* The p.45 manual table and the model bytes per line reconcile with exactly two
 * differences, each present in both widths: memory VBlank is one above the model's
 * 166/204 slot table and fill active is one below the model's 16/18. The model value is
 * derived from the sole slot authority (memory = the slot count; fill = slots divided by
 * the one-slot cost; copy = slots divided by the two-slot cost). Every other cell must
 * match. No slot count changes and this block is not a pacing input. */
static void capacity_reconciliation(void)
{
    /* Classify each row by the cell it reconciles so a reordered or extended table
     * cannot attribute the differences to the wrong cells. */
    enum { CELL_MATCH, CELL_MEMORY_BLANK, CELL_FILL_ACTIVE };
    static const struct {
        int manual, model;
        int delta;
        int kind;
        const char *name;
    } rows[] = {
        {GW_VDP_DMA_CAPACITY_H32_MEMORY_ACTIVE, GW_VDP_DMA_RATE_H32_ACTIVE, 0, CELL_MATCH, "H32 memory active matches"},
        {GW_VDP_DMA_CAPACITY_H32_MEMORY_BLANK, GW_VDP_DMA_RATE_H32_BLANK, 1, CELL_MEMORY_BLANK, "H32 memory VBlank is model + 1"},
        {GW_VDP_DMA_CAPACITY_H32_FILL_ACTIVE, GW_VDP_DMA_RATE_H32_ACTIVE / GW_VDP_DMA_COST_FILL_BYTE, -1, CELL_FILL_ACTIVE, "H32 fill active is model - 1"},
        {GW_VDP_DMA_CAPACITY_H32_FILL_BLANK, GW_VDP_DMA_RATE_H32_BLANK / GW_VDP_DMA_COST_FILL_BYTE, 0, CELL_MATCH, "H32 fill VBlank matches"},
        {GW_VDP_DMA_CAPACITY_H32_COPY_ACTIVE, GW_VDP_DMA_RATE_H32_ACTIVE / GW_VDP_DMA_COST_COPY_BYTE, 0, CELL_MATCH, "H32 copy active matches"},
        {GW_VDP_DMA_CAPACITY_H32_COPY_BLANK, GW_VDP_DMA_RATE_H32_BLANK / GW_VDP_DMA_COST_COPY_BYTE, 0, CELL_MATCH, "H32 copy VBlank matches"},
        {GW_VDP_DMA_CAPACITY_H40_MEMORY_ACTIVE, GW_VDP_DMA_RATE_H40_ACTIVE, 0, CELL_MATCH, "H40 memory active matches"},
        {GW_VDP_DMA_CAPACITY_H40_MEMORY_BLANK, GW_VDP_DMA_RATE_H40_BLANK, 1, CELL_MEMORY_BLANK, "H40 memory VBlank is model + 1"},
        {GW_VDP_DMA_CAPACITY_H40_FILL_ACTIVE, GW_VDP_DMA_RATE_H40_ACTIVE / GW_VDP_DMA_COST_FILL_BYTE, -1, CELL_FILL_ACTIVE, "H40 fill active is model - 1"},
        {GW_VDP_DMA_CAPACITY_H40_FILL_BLANK, GW_VDP_DMA_RATE_H40_BLANK / GW_VDP_DMA_COST_FILL_BYTE, 0, CELL_MATCH, "H40 fill VBlank matches"},
        {GW_VDP_DMA_CAPACITY_H40_COPY_ACTIVE, GW_VDP_DMA_RATE_H40_ACTIVE / GW_VDP_DMA_COST_COPY_BYTE, 0, CELL_MATCH, "H40 copy active matches"},
        {GW_VDP_DMA_CAPACITY_H40_COPY_BLANK, GW_VDP_DMA_RATE_H40_BLANK / GW_VDP_DMA_COST_COPY_BYTE, 0, CELL_MATCH, "H40 copy VBlank matches"},
    };
    unsigned i, differences = 0, memory_blank = 0, fill_active = 0;
    CHECK(GW_VDP_DMA_CAPACITY_H32_MEMORY_BLANK == 167 &&
          GW_VDP_DMA_CAPACITY_H40_MEMORY_BLANK == 205, "manual memory VBlank is 167/205");
    CHECK(GW_VDP_DMA_CAPACITY_H32_FILL_ACTIVE == 15 &&
          GW_VDP_DMA_CAPACITY_H40_FILL_ACTIVE == 17, "manual fill active is 15/17");
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i) {
        int difference = rows[i].manual - rows[i].model;
        CHECK(difference == rows[i].delta, rows[i].name);
        if (difference != 0) {
            ++differences;
            if (rows[i].kind == CELL_MEMORY_BLANK) ++memory_blank;
            if (rows[i].kind == CELL_FILL_ACTIVE) ++fill_active;
        }
    }
    CHECK(differences == 4u, "exactly two differences, each present in both widths");
    CHECK(memory_blank == 2u && fill_active == 2u,
          "the four are the two memory VBlank cells and the two fill active cells");
}

/* Memory-to-VRAM per-line capacity (DMA-03). The 68000 transfer is synchronous inside
 * the halting bus write (src/vdp.c vdp_dma_68k) and cannot be paused mid-flight, so this
 * case proves the per-line capacity at the line boundary instead of observing a transfer
 * in progress: a transfer of exactly one line's byte capacity ends at that line's last
 * access slot, and one more word lands in the following line. Every expected tick is an
 * independent literal restating the slot pin above, never a call to gw_vdp_next_slot.
 * Register 12 is 0x81 for H40 (RS0 = RS1 = 1; the bare width bit 0x01 is an RS0/RS1
 * mismatch that mode_ok rejects on the first active line) and 0x00 for H32. */
static void memory_per_line_boundary(void)
{
    static const struct {
        int h40, display;
        uint64_t start;
        unsigned words;
        uint64_t capacity_last, one_more_last;
        const char *name;
    } cases[] = {
        {0, 1, 3420, 8, 6626, 7053, "H32 active memory"},
        {1, 1, 3420, 9, 6650, 7030, "H40 active memory"},
        {0, 1, 766080, 83, 769479, 769520, "H32 VBlank memory"},
        {1, 1, 766080, 102, 769483, 769516, "H40 VBlank memory"},
        {0, 0, 3420, 83, 6819, 6860, "H32 display-disabled memory"},
        {1, 0, 3420, 102, 6823, 6856, "H40 display-disabled memory"},
    };
    unsigned i, k;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint64_t expect[2];
        expect[0] = cases[i].capacity_last;
        expect[1] = cases[i].one_more_last;
        for (k = 0; k < 2; ++k) {
            unsigned words = cases[i].words + k;
            /* A fresh machine per sub-case keeps both runs on the same forward timeline;
             * reusing one machine would rewind m->tick below the tick the first transfer
             * advanced it to, leaving the raster ahead of the transfer. */
            gw_machine *m = load_machine();
            write_reg(m, 15, 2);
            write_reg(m, 12, cases[i].h40 ? 0x81 : 0x00);
            write_reg(m, 1, cases[i].display ? 0x54 : 0x14);
            write_reg(m, 19, words & 0xffu);
            write_reg(m, 20, (words >> 8) & 0xffu);
            write_reg(m, 21, 0x00); /* source word 0x7f8000 -> byte 0xff0000 (work RAM) */
            write_reg(m, 22, 0x80);
            write_reg(m, 23, 0x7f);
            /* The two control words below charge 2 * 4 * GW_CPU_DIVIDER ticks, so the
             * transfer starts exactly at the case's start tick. */
            m->tick = cases[i].start - 2u * 4u * GW_CPU_DIVIDER;
            gw_vdp_advance(m, m->tick);
            write_word(m, VDP_CTRL, 0x6000); /* VRAM DMA to 0x2000 */
            write_word(m, VDP_CTRL, 0x0080); /* starts the transfer */
            CHECK(m->tick == expect[k], cases[i].name);
            CHECK(m->vdp.dma.mode == GW_VDP_DMA_IDLE, cases[i].name);
            CHECK(m->vdp.dma.remaining == 0, cases[i].name);
            gw_destroy(m);
        }
    }
}

/* Fill per-line capacity (DMA-03). The command only arms the fill; the following
 * data-port word lands as an ordinary FIFO write and its high byte starts the transfer
 * from the next access slot (src/vdp.c dma_fill_start). A trigger that commits on a
 * line's slot 0 therefore consumes that slot and the line delivers one byte fewer (the
 * 15-byte partial line), while a trigger on the last slot of the previous line starts
 * the fill at the next line's slot 0. Every expected tick and byte count is an
 * independent literal; gw_vdp_next_slot is never called here. Register 12 is 0x81 for
 * H40 and 0x00 for H32. */
static void fill_per_line(void)
{
    static const struct {
        int h40, display;
        uint32_t profile;
        uint64_t trigger, first_byte;
        unsigned capacity;
        uint64_t line_end, next_line;
        const char *name;
    } cases[] = {
        {0, 1, GW_PROFILE_VA3_NTSC_U, 3206, 3420, 16, 6839, 6840, "H32 active fill"},
        {0, 1, GW_PROFILE_VA3_NTSC_U, 3420, 3633, 15, 6839, 6840, "H32 active fill partial trigger"},
        {1, 1, GW_PROFILE_VA3_NTSC_U, 3230, 3420, 18, 6839, 6840, "H40 active fill"},
        {0, 1, GW_PROFILE_VA3_PAL_E, 765866, 766080, 166, 769499, 769500, "PAL H32 crosses active-to-blank"},
        {1, 1, GW_PROFILE_VA3_PAL_E, 765866, 766080, 204, 769499, 769500, "PAL H40 crosses active-to-blank"},
        {0, 1, GW_PROFILE_VA3_PAL_E, 1070439, 1070460, 16, 1073879, 1073880, "PAL H32 crosses field wrap"},
        {1, 1, GW_PROFILE_VA3_PAL_E, 1070443, 1070460, 18, 1073879, 1073880, "PAL H40 crosses field wrap"},
        {0, 1, GW_PROFILE_VA3_NTSC_U, 765866, 766080, 166, 769499, 769500, "H32 VBlank fill"},
        {1, 1, GW_PROFILE_VA3_NTSC_U, 765890, 766080, 204, 769499, 769500, "H40 VBlank fill"},
        {0, 0, GW_PROFILE_VA3_NTSC_U, 3399, 3420, 166, 6839, 6840, "H32 display-disabled fill"},
        {1, 0, GW_PROFILE_VA3_NTSC_U, 3403, 3420, 204, 6839, 6840, "H40 display-disabled fill"},
    };
    unsigned i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = load_machine();
        uint32_t before;
        m->config.profile = cases[i].profile;
        write_reg(m, 15, 1);
        write_reg(m, 12, cases[i].h40 ? 0x81 : 0x00);
        write_reg(m, 1, cases[i].display ? 0x54 : 0x14);
        write_reg(m, 19, 0x00); /* length 256 bytes */
        write_reg(m, 20, 0x01);
        write_reg(m, 23, 0x80); /* DMD = fill */
        write_word(m, VDP_CTRL, 0x7010); /* fill destination 0x3010 */
        write_word(m, VDP_CTRL, 0x0080); /* arms the fill */
        /* The trigger data write charges 4 * GW_CPU_DIVIDER ticks, landing exactly on
         * the case's trigger commit tick. */
        m->tick = cases[i].trigger - 4u * GW_CPU_DIVIDER;
        gw_vdp_advance(m, m->tick);
        write_word(m, VDP_DATA, 0xAAAA);
        CHECK(m->vdp.dma.mode == GW_VDP_DMA_FILL, cases[i].name);
        CHECK(m->vdp.dma.next_tick == cases[i].first_byte, cases[i].name);
        before = m->vdp.dma.remaining;
        m->tick = cases[i].line_end;
        gw_vdp_advance(m, m->tick);
        CHECK(before - m->vdp.dma.remaining == cases[i].capacity, cases[i].name);
        if (m->vdp.dma.remaining != 0)
            CHECK(m->vdp.dma.next_tick == cases[i].next_line, cases[i].name);
        gw_destroy(m);
    }
}

/* Copy per-line capacity (DMA-03): two access slots per byte (read plus write), started
 * by the command itself at the next slot. Every expected tick and byte count is an
 * independent literal; gw_vdp_next_slot is never called here. Register 12 is 0x81 for
 * H40 and 0x00 for H32. */
static void copy_per_line(void)
{
    static const struct {
        int h40, display;
        uint32_t profile;
        uint64_t start, first_byte;
        unsigned capacity;
        uint64_t line_end, next_byte;
        const char *name;
    } cases[] = {
        {0, 1, GW_PROFILE_VA3_NTSC_U, 3420, 3633, 8, 6839, 7053, "H32 active copy"},
        {1, 1, GW_PROFILE_VA3_NTSC_U, 3420, 3610, 9, 6839, 7030, "H40 active copy"},
        {0, 1, GW_PROFILE_VA3_PAL_E, 765866, 766080, 83, 769499, 769500, "PAL H32 crosses active-to-blank"},
        {1, 1, GW_PROFILE_VA3_PAL_E, 765866, 766080, 102, 769499, 769500, "PAL H40 crosses active-to-blank"},
        {0, 1, GW_PROFILE_VA3_PAL_E, 1070439, 1070460, 8, 1073879, 1073880, "PAL H32 crosses field wrap"},
        {1, 1, GW_PROFILE_VA3_PAL_E, 1070443, 1070460, 9, 1073879, 1073880, "PAL H40 crosses field wrap"},
        {0, 1, GW_PROFILE_VA3_NTSC_U, 766080, 766100, 83, 769499, 769520, "H32 VBlank copy"},
        {1, 1, GW_PROFILE_VA3_NTSC_U, 766080, 766096, 102, 769499, 769516, "H40 VBlank copy"},
        {0, 0, GW_PROFILE_VA3_NTSC_U, 3420, 3440, 83, 6839, 6860, "H32 display-disabled copy"},
        {1, 0, GW_PROFILE_VA3_NTSC_U, 3420, 3436, 102, 6839, 6856, "H40 display-disabled copy"},
    };
    unsigned i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = load_machine();
        uint32_t before;
        m->config.profile = cases[i].profile;
        write_reg(m, 15, 1);
        write_reg(m, 12, cases[i].h40 ? 0x81 : 0x00);
        write_reg(m, 1, cases[i].display ? 0x54 : 0x14);
        write_reg(m, 19, 0x00); /* length 256 bytes */
        write_reg(m, 20, 0x01);
        write_reg(m, 21, 0x00); /* source VRAM 0x2000 */
        write_reg(m, 22, 0x20);
        write_reg(m, 23, 0xc0); /* DMD = copy */
        /* The two control words charge 2 * 4 * GW_CPU_DIVIDER ticks, so the copy starts
         * exactly at the case's start tick. */
        m->tick = cases[i].start - 2u * 4u * GW_CPU_DIVIDER;
        gw_vdp_advance(m, m->tick);
        write_word(m, VDP_CTRL, 0x3100); /* copy destination 0x3100 */
        write_word(m, VDP_CTRL, 0x00c0); /* starts the copy */
        CHECK(m->tick == cases[i].start, cases[i].name);
        CHECK(m->vdp.dma.mode == GW_VDP_DMA_COPY, cases[i].name);
        CHECK(m->vdp.dma.next_tick == cases[i].first_byte, cases[i].name);
        before = m->vdp.dma.remaining;
        m->tick = cases[i].line_end;
        gw_vdp_advance(m, m->tick);
        CHECK(before - m->vdp.dma.remaining == cases[i].capacity, cases[i].name);
        if (m->vdp.dma.remaining != 0)
            CHECK(m->vdp.dma.next_tick == cases[i].next_byte, cases[i].name);
        gw_destroy(m);
    }
}

/* A two-byte copy crosses each selected-profile edge. One-shot catch-up and stepping at
 * the independently pinned first and second delivery ticks must produce identical bytes
 * and both clear the busy state exactly on the last byte. */
static void copy_field_edges_are_chunk_invariant(void)
{
    static const struct {
        uint32_t profile;
        int h40;
        uint64_t first, second;
        const char *name;
    } cases[] = {
        {GW_PROFILE_VA3_NTSC_U, 0, 765866, 766100, "NTSC H32 active-to-blank copy"},
        {GW_PROFILE_VA3_NTSC_U, 1, 765890, 766096, "NTSC H40 active-to-blank copy"},
        {GW_PROFILE_VA3_PAL_E, 0, 765866, 766100, "PAL H32 active-to-blank copy"},
        {GW_PROFILE_VA3_PAL_E, 1, 765890, 766096, "PAL H40 active-to-blank copy"},
        {GW_PROFILE_VA3_NTSC_U, 0, 896019, 896253, "NTSC H32 field-wrap copy"},
        {GW_PROFILE_VA3_NTSC_U, 1, 896023, 896230, "NTSC H40 field-wrap copy"},
        {GW_PROFILE_VA3_PAL_E, 0, 1070439, 1070673, "PAL H32 field-wrap copy"},
        {GW_PROFILE_VA3_PAL_E, 1, 1070443, 1070650, "PAL H40 field-wrap copy"},
    };
    uint8_t rom[1024];
    unsigned i;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *one = load_machine(), *stepped = load_machine();
        gw_machine *machines[] = {one, stepped};
        unsigned path;
        for (path = 0; path < 2; ++path) {
            gw_machine *m = machines[path];
            CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "copy edge ROM loads");
            m->config.profile = cases[i].profile;
            m->vdp.reg[1] = 0x44;
            m->vdp.reg[12] = cases[i].h40 ? 0x81u : 0x00u;
            m->vdp.vram[0x2000] = 0x12;
            m->vdp.vram[0x2001] = 0x34;
            m->vdp.dma.mode = GW_VDP_DMA_COPY;
            m->vdp.dma.source = 0x2000;
            m->vdp.dma.dest = 0x3000;
            m->vdp.dma.increment = 1;
            m->vdp.dma.remaining = 2;
            m->vdp.dma.next_tick = cases[i].first;
        }
        gw_vdp_advance(one, cases[i].second);
        gw_vdp_advance(stepped, cases[i].first);
        CHECK(stepped->vdp.dma.mode == GW_VDP_DMA_COPY &&
              stepped->vdp.dma.remaining == 1, cases[i].name);
        gw_vdp_advance(stepped, cases[i].second);
        CHECK(one->vdp.dma.mode == GW_VDP_DMA_IDLE && one->vdp.dma.remaining == 0 &&
              stepped->vdp.dma.mode == GW_VDP_DMA_IDLE && stepped->vdp.dma.remaining == 0,
              cases[i].name);
        CHECK(memcmp(one->vdp.vram + 0x3000, "\x12\x34", 2) == 0 &&
              memcmp(stepped->vdp.vram + 0x3000, "\x12\x34", 2) == 0,
              cases[i].name);
        CHECK(memcmp(one->vdp.vram + 0x3000, stepped->vdp.vram + 0x3000, 2) == 0,
              cases[i].name);
        gw_destroy(one);
        gw_destroy(stepped);
    }
}

int main(void)
{
    slot_table_is_pinned();
    dma68k_halts_to_last_slot();
    fill_copy_run_with_cpu();
    data_port_waits_for_fill_copy();
    memory_per_line_boundary();
    fill_per_line();
    copy_per_line();
    copy_field_edges_are_chunk_invariant();
    capacity_table_is_manual();
    capacity_reconciliation();
    puts("vdp_dma_timing_contract: PASS (Genewhip model conformance, not hardware evidence)");
    return 0;
}
#endif
