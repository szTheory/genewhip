/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the VDP timing spine (plans GW-31-01 and
 * GW-31-02, IRQ-01 through IRQ-04). This is not hardware evidence: the exact VINT tick
 * inside the documented 14.7 microsecond band is unknown, and the hardware outcome of a
 * HINT due inside line 224 is unknown. The contract pins the emulator-derived due ticks as
 * independent literals (3420 ticks per line, 770/788 VINT, 2680/2690 HINT) so a
 * regression fails here rather than echoing the scheduled value back from the state under
 * test.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("vdp_timing_spine_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

#define LINE224 (UINT64_C(224) * UINT64_C(3420))
#define LINE_486 (UINT64_C(486) * UINT64_C(3420)) /* line 224 of the next field */

static gw_machine *load(const uint8_t *rom)
{
    gw_machine *m = machine();
    CHECK(gw_load_rom(m, rom, 1024) == GW_OK, "load");
    return m;
}

/* H40 requires RS0 == RS1 (register 12 bit 7 and bit 0); the display stays disabled so a
 * transient mode value never sets the unsupported-state stop during the advance. */
static void configure_width(gw_machine *m, int h40)
{
    m->vdp.reg[12] = h40 ? 0x81u : 0x00u;
    m->vdp.reg[1] = 0x04u; /* Mode 5 selected, display disabled. */
}

static void obs_init(gw_vdp_observation *o)
{
    memset(o, 0, sizeof(*o));
    o->struct_size = (uint32_t)sizeof(*o);
    o->version = GW_API_VERSION;
}

static void observe(gw_machine *m, gw_vdp_observation *o)
{
    obs_init(o);
    CHECK(gw_get_observation(m, o) == GW_OK, "observation query succeeds");
}

/* Independent literal anchors for the scheduled VINT: line 224 starts at 224 * 3420,
 * and the due tick is 770 (H32) or 788 (H40) master ticks later. The countdown is non-
 * zero between scheduling and the due tick, zero before and after. */
static void vint_due_tick_is_pinned(void)
{
    static const struct { int h40; uint64_t offset; const char *name; } cases[] = {
        {0, UINT64_C(770), "H32 VINT due tick"},
        {1, UINT64_C(788), "H40 VINT due tick"},
    };
    uint8_t rom[1024];
    unsigned i;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = load(rom);
        gw_vdp_observation o;
        uint64_t due = LINE224 + cases[i].offset;
        configure_width(m, cases[i].h40);
        /* Negative control: no VINT is scheduled before line 224. */
        m->tick = UINT64_C(100) * UINT64_C(3420);
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.vint_scheduled == 0u, "no VINT is scheduled before line 224");
        m->tick = LINE224;
        gw_vdp_advance(m, LINE224);
        CHECK(m->vdp.vint_scheduled == 1u, cases[i].name);
        CHECK(m->vdp.vint_tick == due, cases[i].name);
        observe(m, &o);
        CHECK(o.vint_counter == cases[i].offset, cases[i].name);
        CHECK(o.vint_pending == 0u, cases[i].name);
        m->tick = due - 1u;
        gw_vdp_advance(m, due - 1u);
        CHECK(m->vdp.vint_pending == 0u, cases[i].name);
        m->tick = due;
        gw_vdp_advance(m, due);
        CHECK(m->vdp.vint_pending == 1u, cases[i].name);
        CHECK(m->vdp.vint_scheduled == 0u, cases[i].name);
        observe(m, &o);
        CHECK(o.vint_counter == 0u, cases[i].name);
        /* Negative control: line 224 is the only schedule point in the field, so the
         * following lines must not schedule a second VINT before the next field. */
        m->tick = UINT64_C(230) * UINT64_C(3420);
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.vint_scheduled == 0u, "no second VINT before the next field's line 224");
        gw_destroy(m);
    }
}

/* The chosen offsets sit inside the documented 14.7 microsecond interval: 14.7 us at
 * 53.693175 MHz is 789.3 master ticks, rounded here to the independent literal 789. The
 * expected bounds and the 18-tick width difference stay literals; the values compared are
 * the production constants, so moving either offset out of the band fails this case. */
static void band_is_respected(void)
{
    CHECK(GW_VDP_VINT_OFFSET_TICKS_H32 <= UINT64_C(789), "H32 offset is inside the documented band");
    CHECK(GW_VDP_VINT_OFFSET_TICKS_H40 <= UINT64_C(789), "H40 offset is inside the documented band");
    CHECK(GW_VDP_VINT_OFFSET_TICKS_H40 < GW_LINE_TICKS, "H40 offset is inside line 224");
    CHECK(GW_VDP_VINT_OFFSET_TICKS_H32 < GW_VDP_VINT_OFFSET_TICKS_H40, "H32 offset precedes H40");
    CHECK(GW_VDP_VINT_OFFSET_TICKS_H40 - GW_VDP_VINT_OFFSET_TICKS_H32 == UINT64_C(18),
        "the widths differ by 18 ticks");
}

/* The ordered helper still publishes the field and asserts VINT only at its due tick. */
static void order_outcome_is_observed(void)
{
    static const struct { int h40; uint64_t offset; const char *name; } cases[] = {
        {0, UINT64_C(770), "H32 ordered outcome"},
        {1, UINT64_C(788), "H40 ordered outcome"},
    };
    uint8_t rom[1024];
    unsigned i;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = load(rom);
        configure_width(m, cases[i].h40);
        m->tick = LINE224;
        gw_vdp_advance(m, LINE224);
        CHECK(m->video.has_field == 1u, cases[i].name);
        CHECK(m->video.front_sequence == 0u, cases[i].name);
        CHECK(m->vdp.vint_pending == 0u, cases[i].name);
        m->tick = LINE224 + cases[i].offset - 1u;
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.vint_pending == 0u, cases[i].name);
        m->tick = LINE224 + cases[i].offset;
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.vint_pending == 1u, cases[i].name);
        /* A full field later the next publish advances the sequence, so the ordered
         * helper still publishes after the VINT schedule moved inside the line. */
        m->tick = LINE_486;
        gw_vdp_advance(m, LINE_486);
        CHECK(m->video.front_sequence == 1u, cases[i].name);
        gw_destroy(m);
    }
}

/* ---------------------------------------------------------------------------------
 * HINT schedule (plan GW-31-02, IRQ-03 and IRQ-04)
 * --------------------------------------------------------------------------------- */

/* Independent literal anchors for the scheduled HINT: HC 0x86 (H32) and HC 0xA6 (H40)
 * convert through the linear H map to 2680 and 2690 master ticks. 2690 is the rounded
 * conversion of measured HC 0xA6, and the floor H map reports 0xA5 at that tick, so this
 * fixture asserts the due tick and never HC 0xA6 at the due tick. */
static void hint_due_tick_is_pinned(void)
{
    static const struct { int h40; uint64_t offset; const char *name; } cases[] = {
        {0, UINT64_C(2680), "H32 HINT due tick"},
        {1, UINT64_C(2690), "H40 HINT due tick"},
    };
    uint8_t rom[1024];
    unsigned i;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = load(rom);
        uint64_t line10 = UINT64_C(10) * UINT64_C(3420);
        uint64_t due = line10 + cases[i].offset;
        configure_width(m, cases[i].h40);
        m->tick = line10 - 1u;
        gw_vdp_advance(m, m->tick); /* lines 0..9 are behind the cursor */
        m->vdp.reg[10] = 0;
        m->vdp.hint_counter = 0;
        m->vdp.hint_pending = 0;
        m->vdp.hint_scheduled = 0;
        m->tick = line10;
        gw_vdp_advance(m, m->tick); /* the line-10 helper schedules the HINT */
        CHECK(m->vdp.hint_scheduled == 1u, cases[i].name);
        CHECK(m->vdp.hint_tick == due, cases[i].name);
        m->tick = due - 1u;
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.hint_pending == 0u, cases[i].name);
        m->tick = due;
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.hint_pending == 1u, cases[i].name);
        CHECK(m->vdp.hint_scheduled == 0u, cases[i].name);
        CHECK(m->vdp.hint_counter == m->vdp.hint_reload, cases[i].name);
        gw_destroy(m);
    }
}

/* Lines 225..261 reload without scheduling; lines 0..224 schedule when the counter is 0.
 * The reload is applied at the due tick, not at the line start. */
static void reload_range_is_pinned(void)
{
    static const struct { int h40; uint64_t offset; const char *name; } cases[] = {
        {0, UINT64_C(2680), "H32 line 0 schedule"},
        {1, UINT64_C(2690), "H40 line 0 schedule"},
    };
    uint8_t rom[1024];
    unsigned i;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = load(rom);
        uint64_t line225 = UINT64_C(225) * UINT64_C(3420);
        configure_width(m, cases[i].h40);
        m->tick = line225 - 1u;
        gw_vdp_advance(m, m->tick); /* lines 0..224 are behind the cursor */
        m->vdp.reg[10] = 5;
        m->vdp.hint_counter = 2;
        m->tick = line225;
        gw_vdp_advance(m, m->tick); /* line 225 is in the reload range */
        CHECK(m->vdp.hint_counter == 5u, "line 225 reloads register 10");
        CHECK(m->vdp.hint_scheduled == 0u, "the reload range does not schedule");
        gw_destroy(m);
    }
    /* The reload range is 225 through 261: the last line of the field must reload too,
     * not decrement or schedule. */
    {
        gw_machine *m = load(rom);
        uint64_t line261 = UINT64_C(261) * UINT64_C(3420);
        configure_width(m, 0);
        m->tick = line261 - 1u;
        gw_vdp_advance(m, m->tick); /* lines 0..260 are behind the cursor */
        m->vdp.reg[10] = 5;
        m->vdp.hint_counter = 2;
        m->tick = line261;
        gw_vdp_advance(m, m->tick); /* the last line of the reload range */
        CHECK(m->vdp.hint_counter == 5u, "line 261 reloads register 10");
        CHECK(m->vdp.hint_scheduled == 0u, "line 261 does not schedule");
        gw_destroy(m);
    }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        gw_machine *m = load(rom);
        configure_width(m, cases[i].h40);
        m->vdp.reg[10] = 0;
        m->vdp.hint_counter = 0;
        m->tick = 0;
        gw_vdp_advance(m, 0); /* a fresh machine processes line 0 */
        CHECK(m->vdp.hint_scheduled == 1u, cases[i].name);
        CHECK(m->vdp.hint_tick == cases[i].offset, cases[i].name);
        CHECK(m->vdp.hint_pending == 0u, cases[i].name);
        gw_destroy(m);
    }
}

/* A register-10 write between the expiry latch and the due tick is deferred: the current
 * period keeps hint_reload 3, and the next latch captures 7. */
static void reg10_write_deferral(void)
{
    uint8_t rom[1024];
    gw_machine *m;
    uint64_t line10 = UINT64_C(10) * UINT64_C(3420);
    uint64_t due10 = line10 + UINT64_C(2680);
    uint64_t due14 = UINT64_C(14) * UINT64_C(3420) + UINT64_C(2680);
    rom_init(rom, sizeof(rom));
    m = load(rom);
    configure_width(m, 0);
    m->tick = line10 - 1u;
    gw_vdp_advance(m, m->tick);
    m->vdp.reg[10] = 3;
    m->vdp.hint_counter = 0;
    m->vdp.hint_pending = 0;
    m->vdp.hint_scheduled = 0;
    m->tick = line10;
    gw_vdp_advance(m, m->tick); /* the expiry latch captures 3 */
    CHECK(m->vdp.hint_reload == 3u, "the expiry latch captures register 10");
    CHECK(m->vdp.hint_counter == 0u, "the counter waits at 0 until the due tick");
    m->vdp.reg[10] = 7; /* between expiry and the due tick */
    m->tick = due10;
    gw_vdp_advance(m, m->tick);
    CHECK(m->vdp.hint_counter == 3u, "the latched reload survives a later register-10 write");
    m->tick = due14; /* the counter decremented from 3 to 0 and latched 7 */
    gw_vdp_advance(m, m->tick);
    CHECK(m->vdp.hint_counter == 7u, "the next latch captures the new register 10");
    gw_destroy(m);
}

/* The model asserts HINT before VINT at a shared tick, while the 68000 accepts the
 * higher level (VINT, 6) before the lower (HINT, 4). Both facts are asserted separately;
 * no HINT-handler-first order is claimed. */
static void same_tick_order(void)
{
    uint8_t rom[1024];
    gw_machine *m;
    rom_init(rom, sizeof(rom));
    m = load(rom);
    m->vdp.reg[1] |= 0x20u; /* IE0 */
    m->vdp.reg[0] |= 0x10u; /* IE1: both levels are observable */
    m->video.next_line = 1;
    m->video.next_line_tick = UINT64_C(3420); /* the advance loop body does not run */
    m->vdp.hint_pending = m->vdp.vint_pending = 0;
    m->vdp.hint_scheduled = 1;
    m->vdp.hint_tick = 0;
    m->vdp.hint_reload = 1;
    m->vdp.vint_scheduled = 1;
    m->vdp.vint_tick = 0;
    m->tick = 0;
    gw_vdp_advance(m, 0);
    CHECK(m->vdp.hint_pending == 1u, "the shared-tick HINT is asserted");
    CHECK(m->vdp.vint_pending == 1u, "the shared-tick VINT is asserted");
    CHECK(gw_vdp_irq_level(m) == 6, "VINT is accepted before HINT");
    gw_vdp_irq_ack(m, 6);
    CHECK(m->vdp.hint_pending == 1u, "the level-6 acknowledgement leaves HINT pending");
    CHECK(gw_vdp_irq_level(m) == 4, "HINT is taken after VINT");
    gw_destroy(m);
}

/* Both scheduled sources come due inside line 224. The model loses neither; the hardware
 * outcome of that race is unknown and no hardware match is claimed. */
static void line224_delayed_ack(void)
{
    uint8_t rom[1024];
    gw_machine *m;
    rom_init(rom, sizeof(rom));
    m = load(rom);
    m->vdp.reg[1] |= 0x20u; /* IE0 */
    m->vdp.reg[0] |= 0x10u; /* IE1 */
    m->vdp.reg[10] = 0;
    m->vdp.hint_counter = 0;
    m->tick = LINE224;
    gw_vdp_advance(m, LINE224);
    CHECK(m->vdp.hint_scheduled == 1u, "line 224 schedules the HINT");
    CHECK(m->vdp.hint_tick == LINE224 + UINT64_C(2680), "the line-224 HINT is due at 2680");
    CHECK(m->vdp.vint_scheduled == 1u, "line 224 schedules the VINT");
    CHECK(m->vdp.vint_tick == LINE224 + UINT64_C(770), "the line-224 VINT is due at 770");
    m->vdp.hint_pending = m->vdp.vint_pending = 0;
    m->tick = LINE224 + UINT64_C(3000);
    gw_vdp_advance(m, m->tick); /* one call past both due ticks */
    CHECK(m->vdp.hint_pending == 1u, "the line-224 HINT is not lost");
    CHECK(m->vdp.vint_pending == 1u, "the line-224 VINT is not lost");
    CHECK(gw_vdp_irq_level(m) == 6, "VINT is level 6 on line 224");
    gw_vdp_irq_ack(m, 6);
    CHECK(m->vdp.hint_pending == 1u, "the level-6 acknowledgement leaves the line-224 HINT");
    CHECK(gw_vdp_irq_level(m) == 4, "HINT is level 4 after the line-224 VINT");
    gw_destroy(m);
}

/* A target that lands exactly on a line start asserts the HINT from the previous line
 * before the new counter decision, and the new decision gets its own due tick. */
static void line_start_flush(void)
{
    uint8_t rom[1024];
    gw_machine *m;
    uint64_t line10 = UINT64_C(10) * UINT64_C(3420);
    uint64_t line11 = UINT64_C(11) * UINT64_C(3420);
    rom_init(rom, sizeof(rom));
    m = load(rom);
    configure_width(m, 0);
    m->tick = line10 - 1u;
    gw_vdp_advance(m, m->tick);
    m->vdp.reg[10] = 0;
    m->vdp.hint_counter = 0;
    m->vdp.hint_pending = 0;
    m->vdp.hint_scheduled = 0;
    m->tick = line10;
    gw_vdp_advance(m, m->tick);
    CHECK(m->vdp.hint_scheduled == 1u, "line 10 schedules a HINT");
    m->tick = line11;
    gw_vdp_advance(m, m->tick);
    CHECK(m->vdp.hint_pending == 1u, "the line-start flush asserts the due HINT");
    CHECK(m->vdp.hint_scheduled == 1u, "line 11 schedules the next HINT");
    CHECK(m->vdp.hint_tick == line11 + UINT64_C(2680),
        "the flush does not overwrite the new due tick");
    gw_destroy(m);
}

/* The STOP wake candidate ends the wait exactly at hint_tick, and the CPU accepts the
 * HINT at level 4. */
static void stop_wake_at_hint(void)
{
    uint8_t rom[1024];
    gw_machine *m;
    gw_run_result r = {0};
    uint64_t line10 = UINT64_C(10) * UINT64_C(3420);
    uint64_t due;
    rom_init(rom, sizeof(rom));
    m = load(rom);
    m->vdp.reg[0] |= 0x10u; /* IE1 */
    m->vdp.reg[10] = 0;
    m->vdp.hint_counter = 0;
    m->tick = line10;
    gw_vdp_advance(m, m->tick);
    CHECK(m->vdp.hint_scheduled == 1u, "line 10 schedules the wake tick");
    due = m->vdp.hint_tick;
    CHECK(due == line10 + UINT64_C(2680), "the wake tick is the HINT due tick");
    m->vdp.hint_pending = 0;
    m->vdp.vint_pending = 0;
    m->vdp.vint_scheduled = 0;
    m->cpu.stop_reason = GW_STOP_CPU_STOPPED;
    m->cpu.sr = 0x2000u; /* interrupt mask 0 */
    r.struct_size = (uint32_t)sizeof(r);
    r.version = GW_API_VERSION;
    r.flags = GW_RUN_CONTINUE_PAST_FIELD;
    CHECK(gw_run_until(m, due + GW_INTERRUPT_TICKS, &r) == GW_OK, "the stop run succeeds");
    CHECK(r.stop_reason == GW_STOP_TARGET, "the STOP wait resumes on the HINT");
    CHECK(r.actual_tick == due + GW_INTERRUPT_TICKS,
        "the run ends exactly at the due tick plus the entry");
    CHECK(((m->cpu.sr >> 8) & 7u) == 4u, "the CPU accepts level 4");
    CHECK(m->vdp.hint_pending == 0u, "the accepted HINT is acknowledged");
    gw_destroy(m);
}

/* One shared HINT offset cannot satisfy both widths: the production constants differ by
 * exactly 10 ticks. The literal expectation stays independent of the macros. */
static void hint_widths_differ(void)
{
    CHECK(GW_VDP_HINT_OFFSET_TICKS_H40 - GW_VDP_HINT_OFFSET_TICKS_H32 == UINT64_C(10),
        "the HINT widths differ by exactly 10 ticks");
    CHECK(GW_VDP_HINT_OFFSET_TICKS_H32 < GW_VDP_HINT_OFFSET_TICKS_H40,
        "the H32 HINT offset precedes the H40 offset");
    CHECK(GW_VDP_HINT_OFFSET_TICKS_H40 < GW_LINE_TICKS, "the H40 HINT offset is inside its line");
}

static void pal_interrupts_follow_selected_field(void)
{
    uint8_t rom[1024];
    unsigned width;
    rom_init(rom, sizeof(rom));
    for (width = 0; width < 2; ++width) {
        gw_machine *m = load(rom);
        uint64_t line224 = UINT64_C(224) * UINT64_C(3420);
        uint64_t offset = width ? UINT64_C(788) : UINT64_C(770);
        uint64_t due = line224 + offset;
        configure_width(m, (int)width);
        m->config.profile = GW_PROFILE_VA3_PAL_E;
        m->vdp.reg[10] = 255u;
        m->vdp.hint_counter = 255u;
        m->tick = line224;
        gw_vdp_advance(m, line224);
        CHECK(m->vdp.vint_scheduled == 1u && m->vdp.vint_tick == due,
              "PAL VINT keeps the independently pinned width offset");
        m->tick = due - 1u;
        gw_vdp_advance(m, due - 1u);
        CHECK(m->vdp.vint_pending == 0u, "PAL VINT stays clear one tick before due");
        m->tick = due;
        gw_vdp_advance(m, due);
        CHECK(m->vdp.vint_pending == 1u, "PAL VINT asserts at its due tick");
        m->tick = UINT64_C(312) * UINT64_C(3420);
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.vint_scheduled == 0u,
              "PAL does not schedule a second VINT in its long blank interval");
        m->tick = (UINT64_C(313) + UINT64_C(224)) * UINT64_C(3420);
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.vint_scheduled == 1u &&
              m->vdp.vint_tick == m->tick + offset,
              "the next PAL VINT begins only at next field line 224");
        gw_destroy(m);
    }
    {
        gw_machine *m = machine();
        m->config.profile = GW_PROFILE_VA3_PAL_E;
        m->vdp.reg[1] = 0x04u;
        m->vdp.reg[10] = 5u;
        m->vdp.hint_counter = 2u;
        m->video.next_line = 312u;
        m->video.next_line_tick = UINT64_C(312) * UINT64_C(3420);
        m->tick = m->video.next_line_tick;
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.hint_counter == 5u,
              "PAL HINT reload range includes the final blank line 312");
        m->tick = UINT64_C(313) * UINT64_C(3420);
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.hint_counter == 4u,
              "PAL HINT leaves the blank reload range at wrapped line zero");
        gw_destroy(m);
    }
}

static void pal_vint_wakes_and_mask_preserves_stop(void)
{
    uint8_t rom[1024];
    uint64_t field2_line224 = (UINT64_C(2) * UINT64_C(1070460)) +
                              UINT64_C(224) * UINT64_C(3420);
    unsigned masked;
    rom_init(rom, sizeof(rom));
    for (masked = 0; masked < 2; ++masked) {
        gw_machine *m = load(rom);
        gw_run_result r = {0};
        configure_width(m, 0);
        m->config.profile = GW_PROFILE_VA3_PAL_E;
        m->vdp.reg[1] |= 0x20u; /* VINT enable. */
        m->vdp.reg[10] = 255u;
        m->vdp.hint_counter = 255u;
        m->tick = field2_line224 + UINT64_C(770);
        gw_vdp_advance(m, m->tick);
        CHECK(m->vdp.vint_pending == 1u,
              "PAL VINT is pending at the third field's selected line-224 edge");
        m->cpu.stop_reason = GW_STOP_CPU_STOPPED;
        m->cpu.sr = masked ? 0x2700u : 0x2000u;
        r.struct_size = sizeof(r); r.version = GW_API_VERSION;
        r.flags = GW_RUN_CONTINUE_PAST_FIELD;
        CHECK(gw_run_until(m, m->tick + GW_INTERRUPT_TICKS, &r) == GW_OK,
              "PAL STOP wait advances across selected field boundary");
        if (masked) {
            CHECK(r.stop_reason == GW_STOP_CPU_STOPPED && m->vdp.vint_pending == 1u,
                  "masked PAL VINT leaves STOP sticky and the request pending");
        } else {
            CHECK(r.stop_reason == GW_STOP_TARGET && m->vdp.vint_pending == 0u &&
                  ((m->cpu.sr >> 8) & 7u) == 6u,
                  "enabled PAL VINT wakes STOP and is acknowledged at level 6");
        }
        gw_destroy(m);
    }
}

int main(void)
{
    vint_due_tick_is_pinned();
    band_is_respected();
    order_outcome_is_observed();
    hint_due_tick_is_pinned();
    reload_range_is_pinned();
    reg10_write_deferral();
    same_tick_order();
    line224_delayed_ack();
    line_start_flush();
    stop_wake_at_hint();
    hint_widths_differ();
    pal_interrupts_follow_selected_field();
    pal_vint_wakes_and_mask_preserves_stop();
    puts("vdp_timing_spine_contract: PASS (Genewhip model conformance, not hardware evidence; "
         "exact VINT tick and the line-224 hardware race unknown)");
    return 0;
}
#endif
