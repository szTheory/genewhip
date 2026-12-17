/* SPDX-License-Identifier: MIT
 * Authored control for the timing scaffold. Proves instruction_clocks fills
 * upward only, and that PEA still costs the MC68000UM table 8-10 totals of 12
 * clocks for (An), 16 for d16(An) and 20 for d8(An,Xn) after the refactor.
 * The PEA arithmetic is measured through the public run loop; no trace hook is
 * used.
 */
#include "../../src/internal.h"
#include "../../src/cpu_helpers.h"
#include "contract.h"

static void w16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

typedef struct { uint8_t rom[2048]; unsigned at, setup; } guest;

static void g_word(guest *g, unsigned v) { w16(g->rom + g->at, v); g->at += 2; }
static void g_long(guest *g, uint32_t v) { put32(g->rom + g->at, v); g->at += 4; }
static void g_movea_l(guest *g, unsigned an, uint32_t v)
{
    g_word(g, 0x207cu | (an << 9));
    g_long(g, v);
    ++g->setup;
}
static void g_begin(guest *g)
{
    memset(g, 0, sizeof(*g));
    rom_init(g->rom, sizeof(g->rom));
    g->at = 512;
    g->setup = 0;
}
static gw_machine *g_load(guest *g)
{
    gw_machine *m = machine();
    g_word(g, 0x4afcu); /* unsupported sentinel */
    CHECK(gw_load_rom(m, g->rom, sizeof(g->rom)) == GW_OK, "load authoring guest");
    return m;
}
static void g_run_setup(gw_machine *m, const guest *g)
{
    for (unsigned i = 0; i < g->setup; ++i)
        CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "guest setup step");
}
static uint32_t peek(gw_machine *m, uint32_t address, unsigned size)
{
    uint8_t b[4];
    uint32_t v = 0;
    CHECK(gw_peek_memory(m, address, b, size) == GW_OK, "public memory read");
    for (unsigned i = 0; i < size; ++i) v = (v << 8) | b[i];
    return v;
}

/* Fill semantics: the caller's start_tick is post-fetch, so the four-clock
 * opcode fetch is added back. A 12-clock total fills eight clocks. */
static void fill_semantics(void)
{
    gw_machine *m = machine();
    uint64_t t = UINT64_C(100000);
    m->tick = t;
    instruction_clocks(m, t, 12);
    CHECK(m->tick == t + 8u * GW_CPU_DIVIDER, "12-clock total fills eight clocks");
    m->tick = t + 8u * GW_CPU_DIVIDER;
    instruction_clocks(m, t, 12);
    CHECK(m->tick == t + 8u * GW_CPU_DIVIDER, "already-filled total is unchanged");
    m->tick = t + 40u * GW_CPU_DIVIDER;
    instruction_clocks(m, t, 12);
    CHECK(m->tick == t + 40u * GW_CPU_DIVIDER, "over-target time is never reduced");
    m->tick = t;
    instruction_clocks(m, t, 4);
    CHECK(m->tick == t, "four-clock total already covered by the fetch");
    gw_destroy(m);
}

/* One PEA guest: initialize A7 and A0 with real MOVEA.L instructions, then run
 * exactly one PEA through the public loop. */
static void pea_case(unsigned op, uint32_t base, unsigned ext, unsigned extbytes,
                     unsigned clocks)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ffff00u); /* initial supervisor stack */
    g_movea_l(&g, 0, base);
    unsigned main_pc = g.at;
    g_word(&g, op);
    if (extbytes == 2) g_word(&g, ext);
    uint32_t expected = base;
    if (op == 0x4868u) expected = base + (uint32_t)(int32_t)(int16_t)(uint16_t)ext;
    if (op == 0x4870u) expected = base + base + (ext & 0xffu); /* A0 long index */

    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "setup ends at the PEA");
    CHECK(m->cpu.a[7] == 0x00ffff00u, "stack pointer before PEA");

    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "PEA executes");
    uint64_t delta = m->tick - before;
    if (delta != (uint64_t)clocks * GW_CPU_DIVIDER) {
        fprintf(stderr, "FAIL: PEA opcode 0x%04x delta %llu clocks, expected %u\n",
                op, (unsigned long long)(delta / GW_CPU_DIVIDER), clocks);
        exit(1);
    }
    CHECK(m->cpu.pc == main_pc + 2u + extbytes, "PEA extension PC");
    uint32_t sp = 0x00ffff00u - 4u;
    CHECK(m->cpu.a[7] == sp, "PEA predecrement by four");
    CHECK(peek(m, sp, 4) == expected, "PEA writes the control effective address");
    gw_destroy(m);
}

int main(void)
{
    fill_semantics();
    pea_case(0x4850u, 0x00ff1000u, 0, 0, 12);          /* PEA (An) */
    pea_case(0x4868u, 0x00ff0ff0u, 0x0010u, 2, 16);    /* PEA d16(An) */
    pea_case(0x4870u, 0x00ff0000u, 0x8808u, 2, 20);    /* PEA d8(An,Xn) */
    puts("cpu_timing_scaffold_contract: PASS (12/16/20 totals; fill is monotone)");
    return 0;
}
