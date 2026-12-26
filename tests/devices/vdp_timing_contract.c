/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the VDP write FIFO and DMA scheduling
 * (plan GW-02-08, D-20, D-21). This is not hardware evidence: the production slot
 * accessor gw_vdp_next_slot is the sole slot authority for the machine's actual
 * ticks, while slot_table_is_pinned restates the expected 16/166/18/204 counts and
 * their even spacing as independent literals. A rate, count or spacing regression
 * therefore fails this contract instead of being copied from the accessor. The
 * documented hardware relationships live in the fifo and dma seam ROMs instead.
 *
 * Observation uses only the private test hook gw_test_bus_write, which logs the tick
 * of work-RAM stores: marker stores placed around the VDP accesses bracket their
 * timing. Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("vdp_timing_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

extern int gw_test_bus_write(const gw_machine *, size_t, uint64_t *, uint32_t *, uint32_t *, uint32_t *);

#define BURST 24u /* long enough that writes (140 ticks apart) outrun 18 slots per line */
#define UNIT UINT64_C(140) /* move.w #imm,(abs).l: five 4-clock transfers of 28 ticks */

/* Consume `count` consecutive slots from *cursor; returns the last slot tick. The slot
 * schedule comes only from the production accessor, never from a local formula. */
static uint64_t take(gw_machine *m, uint64_t *cursor, unsigned count)
{
    uint64_t at = *cursor;
    while (count--) { at = gw_vdp_next_slot(m, *cursor); *cursor = at + 1; }
    return at;
}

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

/* Independent literal anchors for the modelled slot table. The accessor stays the
 * single schedule authority; this table states the expected results on its own, so a
 * regression in GW_VDP_DMA_RATE_* (16/166/18/204), in slots_for_line or in the even
 * spacing is detected rather than echoed. Each case consumes one full line and proves
 * the next slot starts the following line. */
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
        gw_machine *m = load(rom);
        uint64_t cursor = 0, at = 0;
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

/* Field-edge slot transitions are pinned independently for both profiles. PAL adds
 * blank lines after the 224-line active picture; line 312 wraps to line 0 at the next
 * 313-line field boundary. The edge itself uses the existing slot authority. */
static void field_edge_slots_are_pinned(void)
{
    static const struct {
        uint32_t profile;
        uint32_t line;
        int h40;
        uint64_t first, last;
        unsigned count;
        const char *name;
    } cases[] = {
        {GW_PROFILE_VA3_NTSC_U, 223, 0, 762660, 765866, 16, "NTSC H32 last active line"},
        {GW_PROFILE_VA3_NTSC_U, 224, 0, 766080, 769479, 166, "NTSC H32 first blank line"},
        {GW_PROFILE_VA3_NTSC_U, 261, 0, 892620, 896019, 166, "NTSC H32 last blank line"},
        {GW_PROFILE_VA3_NTSC_U, 262, 0, 896040, 899246, 16, "NTSC H32 field wrap"},
        {GW_PROFILE_VA3_NTSC_U, 223, 1, 762660, 765890, 18, "NTSC H40 last active line"},
        {GW_PROFILE_VA3_NTSC_U, 224, 1, 766080, 769483, 204, "NTSC H40 first blank line"},
        {GW_PROFILE_VA3_NTSC_U, 261, 1, 892620, 896023, 204, "NTSC H40 last blank line"},
        {GW_PROFILE_VA3_NTSC_U, 262, 1, 896040, 899270, 18, "NTSC H40 field wrap"},
        {GW_PROFILE_VA3_PAL_E, 223, 0, 762660, 765866, 16, "PAL H32 last active line"},
        {GW_PROFILE_VA3_PAL_E, 224, 0, 766080, 769479, 166, "PAL H32 first blank line"},
        {GW_PROFILE_VA3_PAL_E, 261, 0, 892620, 896019, 166, "PAL H32 blank line 261"},
        {GW_PROFILE_VA3_PAL_E, 262, 0, 896040, 899439, 166, "PAL H32 blank line 262"},
        {GW_PROFILE_VA3_PAL_E, 312, 0, 1067040, 1070439, 166, "PAL H32 last blank line"},
        {GW_PROFILE_VA3_PAL_E, 313, 0, 1070460, 1073666, 16, "PAL H32 field wrap"},
        {GW_PROFILE_VA3_PAL_E, 223, 1, 762660, 765890, 18, "PAL H40 last active line"},
        {GW_PROFILE_VA3_PAL_E, 224, 1, 766080, 769483, 204, "PAL H40 first blank line"},
        {GW_PROFILE_VA3_PAL_E, 261, 1, 892620, 896023, 204, "PAL H40 blank line 261"},
        {GW_PROFILE_VA3_PAL_E, 262, 1, 896040, 899443, 204, "PAL H40 blank line 262"},
        {GW_PROFILE_VA3_PAL_E, 312, 1, 1067040, 1070443, 204, "PAL H40 last blank line"},
        {GW_PROFILE_VA3_PAL_E, 313, 1, 1070460, 1073690, 18, "PAL H40 field wrap"},
    };
    uint8_t rom[1024];
    unsigned i;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = machine();
        uint64_t at = cases[i].first;
        unsigned k;
        CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "edge slot ROM loads");
        m->config.profile = cases[i].profile;
        m->vdp.reg[1] = 0x44;
        m->vdp.reg[12] = cases[i].h40 ? 0x81u : 0x00u;
        CHECK(gw_vdp_next_slot(m, at) == cases[i].first, cases[i].name);
        for (k = 1; k < cases[i].count; ++k)
            at = gw_vdp_next_slot(m, at + 1u);
        if (at != cases[i].last) fprintf(stderr, "edge %s got %llu expected %llu\n",
                                         cases[i].name, (unsigned long long)at,
                                         (unsigned long long)cases[i].last);
        CHECK(at == cases[i].last, cases[i].name);
        CHECK(gw_vdp_next_slot(m, at + 1u) == cases[i].first + GW_LINE_TICKS,
              cases[i].name);
        gw_destroy(m);
    }
}

static void fifo_catches_up_across_field_edges(void)
{
    static const struct {
        uint32_t profile;
        uint64_t before, first_after;
        const char *name;
    } cases[] = {
        {GW_PROFILE_VA3_NTSC_U, 765866, 766080, "NTSC active-to-blank FIFO catch-up"},
        {GW_PROFILE_VA3_NTSC_U, 896019, 896040, "NTSC field-wrap FIFO catch-up"},
        {GW_PROFILE_VA3_PAL_E, 765866, 766080, "PAL active-to-blank FIFO catch-up"},
        {GW_PROFILE_VA3_PAL_E, 1070439, 1070460, "PAL field-wrap FIFO catch-up"},
    };
    uint8_t rom[1024];
    unsigned i;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *one = machine(), *stepped = machine();
        unsigned path;
        gw_machine *machines[] = {one, stepped};
        CHECK(gw_load_rom(one, rom, sizeof(rom)) == GW_OK, "one-shot FIFO ROM loads");
        CHECK(gw_load_rom(stepped, rom, sizeof(rom)) == GW_OK, "stepped FIFO ROM loads");
        for (path = 0; path < 2; ++path) {
            gw_machine *m = machines[path];
            unsigned n;
            m->config.profile = cases[i].profile;
            m->vdp.reg[1] = 0x44;
            m->vdp.fifo_count = 2;
            for (n = 0; n < 2; ++n) {
                m->vdp.fifo[n].commit_tick = n ? cases[i].first_after : cases[i].before;
                m->vdp.fifo[n].address = (uint16_t)(0x4000u + 2u * n);
                m->vdp.fifo[n].data = (uint16_t)(0x1100u + n);
                m->vdp.fifo[n].code = 1;
            }
        }
        gw_vdp_advance(one, cases[i].first_after);
        gw_vdp_advance(stepped, cases[i].before);
        CHECK(stepped->vdp.fifo_count == 1u, cases[i].name);
        gw_vdp_advance(stepped, cases[i].first_after);
        CHECK(one->vdp.fifo_count == 0u && stepped->vdp.fifo_count == 0u, cases[i].name);
        CHECK(memcmp(one->vdp.vram + 0x4000, stepped->vdp.vram + 0x4000, 4) == 0,
              cases[i].name);
        CHECK(one->vdp.vram[0x4000] == 0x11u && one->vdp.vram[0x4002] == 0x11u,
              cases[i].name);
        gw_destroy(one);
        gw_destroy(stepped);
    }
}

/* Stores marker `n` (a word to work RAM 0xFF0000 + 2n); each marker is one UNIT long. */
static void marker(rom_emit *e, unsigned n) { emit_move_w(e, n, 0x00ff0000u + 2u * n); }
static void data_word(rom_emit *e, unsigned w) { emit_move_w(e, w, VDP_DATA); }

/* A burst of data-port word writes bracketed by markers, display on or off. */
static void fifo_burst(int display_on)
{
    uint8_t rom[1024];
    rom_emit e;
    gw_machine *m;
    uint64_t m0, m1, c, oldest_free[4], t, last = 0, expect;
    unsigned count = 0, i, j;
    rom_begin(&e, rom);
    emit_reg(&e, 12, 0x81);                        /* H40: 18 active / 204 blank slots */
    emit_reg(&e, 15, 2);
    emit_reg(&e, 1, display_on ? 0x44 : 0x04);
    emit_move_l(&e, 0x50000000u, VDP_CTRL);        /* VRAM write, address 0x1000 */
    marker(&e, 0);
    for (i = 0; i < BURST; ++i) data_word(&e, 0x0101u * (i + 1u));
    marker(&e, 1);
    emit_bra_self(&e);
    m = load(rom);
    (void)run(m, 40000);
    m0 = marker_tick(m, 0);
    m1 = marker_tick(m, 1);
    /* Restate the authored FIFO: commit = first slot at or after max(now, last commit + 1). */
    c = m0;
    for (i = 0; i < BURST; ++i) {
        t = c + UNIT;                              /* the write transfer completes here */
        while (count && oldest_free[0] <= t) {     /* drain entries that have landed */
            for (j = 1; j < count; ++j) oldest_free[j - 1] = oldest_free[j];
            --count;
        }
        if (count == 4) {                          /* full: hold the CPU until the oldest lands */
            t = oldest_free[0];
            for (j = 1; j < count; ++j) oldest_free[j - 1] = oldest_free[j];
            --count;
        }
        {
            uint64_t base = t;
            if (count && last >= base) base = last + 1;
            last = gw_vdp_next_slot(m, base);
            oldest_free[count++] = last;
            CHECK(count <= 4, "FIFO occupancy never exceeds four");
        }
        c = t;
    }
    expect = c + UNIT;
    CHECK(m1 == expect, display_on ? "active-display burst matches the authored FIFO stall"
                                   : "blanking burst matches the authored FIFO (no stall)");
    if (display_on) CHECK(m1 > m0 + (BURST + 1u) * UNIT, "active display stalls the CPU on a full FIFO");
    else CHECK(m1 == m0 + (BURST + 1u) * UNIT, "blanking drains faster than the burst: no stall");
    gw_destroy(m);
}

/* Commands below use VRAM destinations; vdp register 23/19-22 are programmed first. */
static void dma_regs(rom_emit *e, unsigned len, unsigned src, unsigned r23)
{
    emit_reg(e, 19, len & 0xffu); emit_reg(e, 20, (len >> 8) & 0xffu);
    emit_reg(e, 21, src & 0xffu); emit_reg(e, 22, (src >> 8) & 0xffu);
    emit_reg(e, 23, ((src >> 16) & 0x7fu) | r23);
}

static void dma68k_halts_cpu(void)
{
    uint8_t rom[1024];
    rom_emit e;
    gw_machine *m;
    uint64_t m0, m1, cursor, last;
    rom_begin(&e, rom);
    emit_reg(&e, 15, 2);
    emit_reg(&e, 1, 0x14);                         /* M1, Mode 5, display off: blank slots */
    dma_regs(&e, 64, 0x300u >> 1, 0x00);
    marker(&e, 0);
    emit_move_w(&e, 0x6000, VDP_CTRL);             /* VRAM DMA to 0x2000, first word */
    emit_move_w(&e, 0x0080, VDP_CTRL);             /* second word starts the transfer */
    marker(&e, 1);
    emit_bra_self(&e);
    m = load(rom);
    (void)run(m, 200000);
    m0 = marker_tick(m, 0);
    m1 = marker_tick(m, 1);
    cursor = m0 + 2u * UNIT;                       /* tick at the second command write */
    last = take(m, &cursor, 128);                  /* 64 VRAM words, two slots each */
    CHECK(m1 == last + UNIT, "68000 transfer halts the CPU to the last authored slot");
    gw_destroy(m);
}

static void fill_and_copy_do_not_halt(void)
{
    uint8_t rom[1024];
    rom_emit e;
    gw_machine *m;
    uint64_t m0, m1, m2, cursor, trigger, last;
    /* Fill: the CPU keeps running; a later data-port write waits for the fill (model rule). */
    rom_begin(&e, rom);
    emit_reg(&e, 15, 1);
    emit_reg(&e, 1, 0x14);
    dma_regs(&e, 64, 0, 0x80);                     /* DMD = 10, fill, 64 bytes */
    marker(&e, 0);
    emit_move_w(&e, 0x7010, VDP_CTRL);             /* fill destination 0x3010 */
    emit_move_w(&e, 0x0080, VDP_CTRL);
    data_word(&e, 0xaaaa);                         /* trigger */
    marker(&e, 1);
    emit_move_w(&e, 0x7500, VDP_CTRL);             /* ordinary VRAM write command, 0x3500 */
    emit_move_w(&e, 0x0000, VDP_CTRL);
    data_word(&e, 0x7777);                         /* waits for the fill to finish */
    marker(&e, 2);
    emit_bra_self(&e);
    m = load(rom);
    (void)run(m, 200000);
    m0 = marker_tick(m, 0); m1 = marker_tick(m, 1); m2 = marker_tick(m, 2);
    CHECK(m1 == m0 + 4u * UNIT, "fill runs with the CPU continuing (no halt)");
    trigger = gw_vdp_next_slot(m, m0 + 3u * UNIT); /* trigger word commit slot (FIFO empty) */
    cursor = trigger + 1u;
    last = take(m, &cursor, 64);                   /* one slot per fill byte */
    CHECK(m2 == last + UNIT, "data-port write waits for the last fill slot");
    gw_destroy(m);
    /* Copy: two slots per byte, started by the command itself, CPU continues. */
    rom_begin(&e, rom);
    emit_reg(&e, 15, 1);
    emit_reg(&e, 1, 0x14);
    dma_regs(&e, 32, 0x2000, 0xc0);                /* DMD = 11, copy, 32 bytes from VRAM 0x2000 */
    marker(&e, 0);
    emit_move_w(&e, 0x3100, VDP_CTRL);             /* copy destination 0x3100 */
    emit_move_w(&e, 0x00c0, VDP_CTRL);
    marker(&e, 1);
    emit_move_w(&e, 0x7500, VDP_CTRL);
    emit_move_w(&e, 0x0000, VDP_CTRL);
    data_word(&e, 0x7777);                         /* waits for the copy to finish */
    marker(&e, 2);
    emit_bra_self(&e);
    m = load(rom);
    (void)run(m, 200000);
    m0 = marker_tick(m, 0); m1 = marker_tick(m, 1); m2 = marker_tick(m, 2);
    CHECK(m1 == m0 + 3u * UNIT, "copy runs with the CPU continuing (no halt)");
    cursor = m0 + 2u * UNIT;                       /* the second command word starts the copy */
    last = take(m, &cursor, 64);                   /* two slots per byte */
    CHECK(m2 == last + UNIT, "data-port write waits for the last copy slot");
    gw_destroy(m);
}

static void unmapped_sources_stop(void)
{
    static const struct { unsigned len, src, r23; uint32_t fault; const char *name; } cases[] = {
        {4, 0x280000u, 0x00, 0x500000u, "source beyond the ROM"},
        {4, 0x600000u, 0x00, 0xc00000u, "source in the VDP port range"},
        {2, 0x1ffu, 0x00, 0x400u, "second word past the loaded ROM"},
    };
    unsigned i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint8_t rom[1024];
        rom_emit e;
        gw_machine *m;
        gw_run_result r;
        rom_begin(&e, rom);
        emit_reg(&e, 15, 2);
        emit_reg(&e, 1, 0x14);
        dma_regs(&e, cases[i].len, cases[i].src, cases[i].r23);
        emit_move_w(&e, 0x6000, VDP_CTRL);
        emit_move_w(&e, 0x0080, VDP_CTRL);
        marker(&e, 0);
        emit_bra_self(&e);
        m = load(rom);
        r = run(m, 100000);
        CHECK(r.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, cases[i].name);
        CHECK(r.fault_address == cases[i].fault, cases[i].name);
        { uint64_t t; uint32_t a, v, p; CHECK(!gw_test_bus_write(m, 0, &t, &a, &v, &p), "no instruction after the fault"); }
        gw_destroy(m);
    }
}

/* The word source increments inside its 128 KiB block: a transfer from the last two RAM words
 * continues at the first RAM words instead of leaving the address space (model behaviour). */
static void source_wraps_within_block(void)
{
    uint8_t rom[1024], got[8];
    rom_emit e;
    gw_machine *m;
    unsigned i;
    rom_begin(&e, rom);
    emit_reg(&e, 15, 2);
    emit_reg(&e, 1, 0x14);
    emit_move_w(&e, 0x1111, 0x00ff0000u); emit_move_w(&e, 0x2222, 0x00ff0002u);
    emit_move_w(&e, 0x3333, 0x00fffffcu); emit_move_w(&e, 0x4444, 0x00fffffeu);
    dma_regs(&e, 4, 0x7ffffeu, 0x00);              /* word address of byte 0xFFFFFC */
    emit_move_w(&e, 0x6200, VDP_CTRL);             /* VRAM DMA to 0x2200 */
    emit_move_w(&e, 0x0080, VDP_CTRL);
    emit_move_l(&e, 0x22000000u, VDP_CTRL);        /* VRAM read 0x2200 */
    for (i = 0; i < 4; ++i) { emit16(&e, 0x33f9); emit32(&e, VDP_DATA); emit32(&e, 0x00ff0100u + 2u * i); }
    emit_bra_self(&e);
    m = load(rom);
    (void)run(m, 200000);
    CHECK(gw_peek_memory(m, 0xff0100, got, 8) == GW_OK, "peek read-back");
    CHECK(got[0] == 0x33 && got[1] == 0x33 && got[2] == 0x44 && got[3] == 0x44 &&
          got[4] == 0x11 && got[5] == 0x11 && got[6] == 0x22 && got[7] == 0x22,
          "source wraps from 0xFFFFFE to 0xFE0000 (work RAM start)");
    gw_destroy(m);
}

/* A 65535-word DMA issued just before GW_MAX_TARGET_TICK stalls the CPU far past the
 * target; time must stay below 2^64 and the run must return (review CR-03). Reaches
 * the window cheaply: a STOPped guest advances to the target, then a reset event reruns
 * the program, which sees its boot flag and starts the DMA instead of stopping again. */
static void dma_near_maximum_target_terminates(void)
{
    static const unsigned back[] = {1300, 1500, 1800, 2100, 2500};
    uint64_t longest = 0;
    for (size_t i = 0; i < sizeof(back) / sizeof(back[0]); ++i) {
        uint8_t rom[1024];
        rom_emit e;
        gw_machine *m;
        gw_run_result r;
        gw_event ev;
        uint64_t t0 = GW_MAX_TARGET_TICK - back[i];
        rom_begin(&e, rom);
        emit16(&e, 0x4a39); emit32(&e, 0x00ff0000u);    /* tst.b (0xFF0000).l */
        emit16(&e, 0x660c);                              /* bne.s +12: skip the first-boot block */
        emit16(&e, 0x13fc); emit16(&e, 0x0001); emit32(&e, 0x00ff0000u); /* move.b #1,(0xFF0000).l */
        emit16(&e, 0x4e72); emit16(&e, 0x2700);          /* stop #$2700 */
        emit_reg(&e, 15, 2);
        emit_reg(&e, 1, 0x14);                           /* DMA enabled, Mode 5, display off */
        dma_regs(&e, 0xffffu, 0xff0000u >> 1, 0x00);     /* 65535 words from work RAM (wraps in its block) */
        emit_move_w(&e, 0x6000, VDP_CTRL);               /* VRAM DMA command, first word */
        emit_move_w(&e, 0x0080, VDP_CTRL);               /* second word starts the transfer */
        emit_bra_self(&e);
        m = load(rom);
        CHECK(run(m, 1000).stop_reason == GW_STOP_CPU_STOPPED, "first boot stops");
        CHECK(run(m, t0).actual_tick == t0, "stopped guest reaches the window");
        memset(&ev, 0, sizeof(ev));
        ev.struct_size = sizeof(ev); ev.version = GW_API_VERSION;
        ev.tick = t0; ev.type = GW_EVENT_CONSOLE_RESET;
        CHECK(gw_schedule_event(m, &ev) == GW_OK, "schedule reset");
        r = run(m, GW_MAX_TARGET_TICK);
        CHECK(r.stop_reason == GW_STOP_TARGET, "run returned at the target");
        CHECK(r.actual_tick >= GW_MAX_TARGET_TICK, "time never wrapped");
        CHECK(r.actual_tick - GW_MAX_TARGET_TICK < (UINT64_C(1) << 26), "stall bounded below the headroom");
        if (r.overshoot_ticks > longest) longest = r.overshoot_ticks;
        gw_destroy(m);
    }
    CHECK(longest > 1000000u, "a DMA straddled the target");
}

int main(void)
{
    slot_table_is_pinned();
    field_edge_slots_are_pinned();
    fifo_catches_up_across_field_edges();
    dma_near_maximum_target_terminates();
    fifo_burst(1);
    fifo_burst(0);
    dma68k_halts_cpu();
    fill_and_copy_do_not_halt();
    unmapped_sources_stop();
    source_wraps_within_block();
    puts("vdp_timing_contract: PASS (Genewhip model conformance, not hardware evidence)");
    return 0;
}
#endif
