/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the VDP timing spine (plan GW-31-01, IRQ-01
 * and IRQ-02). This is not hardware evidence: the exact VINT tick inside the documented
 * 14.7 microsecond band is unknown. The contract pins the emulator-derived due tick as
 * independent literals (3420 ticks per line, 770 H32, 788 H40) so a regression fails
 * here rather than echoing the scheduled value back from the state under test.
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
        gw_destroy(m);
    }
}

/* The chosen offsets sit inside the documented 14.7 microsecond interval: 14.7 us at
 * 53.693175 MHz is 789.3 master ticks, rounded here to the independent literal 789. The
 * two widths differ by exactly 18 ticks, so one shared offset cannot satisfy both cases. */
static void band_is_respected(void)
{
    CHECK(UINT64_C(770) <= UINT64_C(789), "H32 offset is inside the documented band");
    CHECK(UINT64_C(788) <= UINT64_C(789), "H40 offset is inside the documented band");
    CHECK(UINT64_C(788) < UINT64_C(3420), "H40 offset is inside line 224");
    CHECK(UINT64_C(788) - UINT64_C(770) == UINT64_C(18), "the widths differ by 18 ticks");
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

int main(void)
{
    vint_due_tick_is_pinned();
    band_is_respected();
    order_outcome_is_observed();
    puts("vdp_timing_spine_contract: PASS (Genewhip model conformance, not hardware evidence; "
         "exact VINT tick unknown)");
    return 0;
}
#endif
