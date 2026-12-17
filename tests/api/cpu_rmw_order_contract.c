/* SPDX-License-Identifier: MIT
 * Authored control for the ordered hooks-only bus access trace. A live
 * NEG.B (A0)+ proves exactly one operand read followed by one operand write at
 * the same address, with the opcode fetch excluded by fetch()'s suppression, and
 * that ea_rmw resolves the EA once.
 */
#include "../../src/internal.h"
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
    g_word(g, 0x207cu | (an << 9)); /* MOVEA.L #imm,An */
    g_long(g, v);
    ++g->setup;
}
static void g_begin(guest *g)
{
    memset(g, 0, sizeof(*g));
    rom_init(g->rom, sizeof(g->rom));
    g->at = 512;
}
static gw_machine *g_load(guest *g)
{
    gw_machine *m = machine();
    g_word(g, 0x4afcu); /* trailing ILLEGAL */
    CHECK(gw_load_rom(m, g->rom, sizeof(g->rom)) == GW_OK, "load authoring guest");
    return m;
}
static void g_run_setup(gw_machine *m, const guest *g)
{
    for (unsigned i = 0; i < g->setup; ++i)
        CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "guest setup step");
}

typedef struct {
    uint64_t tick;
    uint32_t address, value;
    unsigned size;
    int write;
} access;

static access entry(gw_machine *m, size_t index)
{
    access a;
    CHECK(gw_test_bus_access(m, index, &a.tick, &a.address, &a.value, &a.size, &a.write) == 1,
          "trace entry present");
    return a;
}

static void fresh_machine_is_empty(void)
{
    gw_machine *m = machine();
    CHECK(gw_test_bus_access_count(m) == 0, "fresh machine has no trace entries");
    CHECK(gw_test_bus_access_overflow(m) == 0, "fresh machine has no trace overflow");
    gw_destroy(m);
}

/* NEG.B (A0)+ on the plain RAM leaf: the trace must hold the operand read and
 * the operand write at one address, with the opcode fetch absent. */
static void neg_byte_postincrement_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1000u);
    unsigned main_pc = g.at;
    g_word(&g, 0x4418u); /* NEG.B (A0)+ */
    gw_machine *m = g_load(&g);
    m->ram[0x1000] = 0x01;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1000u, "NEG setup");
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "NEG.B (A0)+ executes");
    CHECK(m->cpu.a[0] == 0x00ff1001u, "ea_rmw advances A0 by exactly one");
    CHECK(gw_test_bus_access_count(m) == 2, "exactly the operand read and write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00ff1000u && read.value == 0x01u &&
          read.size == 1, "entry 0 is the operand read");
    CHECK(write.write == 1 && write.address == 0x00ff1000u && write.value == 0xffu &&
          write.size == 1, "entry 1 is the operand write back");
    CHECK(read.tick <= write.tick, "the read precedes the write in time");
    CHECK(gw_test_bus_access_overflow(m) == 0, "the trace did not overflow");
    gw_destroy(m);
}

/* NEGX.B (A0)+ on plain RAM: 0 - 0x01 - X(0) = 0xff, so the trace must hold one
 * operand read then one operand write at one address, A0 advancing by one. */
static void negx_byte_postincrement_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1000u);
    unsigned main_pc = g.at;
    g_word(&g, 0x4018u); /* NEGX.B (A0)+ */
    gw_machine *m = g_load(&g);
    m->ram[0x1000] = 0x01;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1000u, "NEGX setup");
    CHECK((m->cpu.sr & 0x10u) == 0, "NEGX setup leaves X clear");
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "NEGX.B (A0)+ executes");
    CHECK(m->cpu.a[0] == 0x00ff1001u, "NEGX advances A0 by exactly one");
    CHECK(gw_test_bus_access_count(m) == 2, "NEGX records one operand read and one write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00ff1000u && read.value == 0x01u &&
          read.size == 1, "NEGX entry 0 is the operand read");
    CHECK(write.write == 1 && write.address == 0x00ff1000u && write.value == 0xffu &&
          write.size == 1, "NEGX entry 1 is the operand write back");
    CHECK(read.tick <= write.tick, "NEGX reads before it writes");
    CHECK(gw_test_bus_access_overflow(m) == 0, "NEGX trace did not overflow");
    gw_destroy(m);
}

/* ROXL.W (A0): rotate 0x8001 through X(0) left one bit -> word 0x0002 and X=1.
 * The trace holds one operand read then one operand write at the same address;
 * A0 is unchanged because the EA is indirect with no postincrement. */
static void roxl_word_indirect_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1000u);
    unsigned main_pc = g.at;
    g_word(&g, 0xe5d0u); /* ROXL.W (A0) */
    gw_machine *m = g_load(&g);
    m->ram[0x1000] = 0x80;
    m->ram[0x1001] = 0x01;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1000u, "ROXL setup");
    CHECK((m->cpu.sr & 0x10u) == 0, "ROXL setup leaves X clear");
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "ROXL.W (A0) executes");
    CHECK(m->cpu.a[0] == 0x00ff1000u, "ROXL.W (A0) leaves A0 unchanged");
    CHECK(gw_test_bus_access_count(m) == 2, "ROXL records exactly one read and one write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00ff1000u && read.value == 0x8001u &&
          read.size == 2, "ROXL entry 0 is the operand read");
    CHECK(write.write == 1 && write.address == 0x00ff1000u && write.value == 0x0002u &&
          write.size == 2, "ROXL entry 1 is the rotated result write");
    CHECK(read.tick <= write.tick, "ROXL reads before it writes");
    CHECK((m->cpu.sr & 0x10u) != 0 && (m->cpu.sr & 1u) != 0, "ROXL C = X = 1");
    CHECK(gw_test_bus_access_overflow(m) == 0, "ROXL trace did not overflow");
    gw_destroy(m);
}

/* NEG.B (A7)+ must advance A7 by two: a byte through A7 is a word-aligned step,
 * and a duplicated EA resolution would show a second access pair and a larger
 * advance. */
static void neg_byte_a7_postincrement_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff2000u);
    unsigned main_pc = g.at;
    g_word(&g, 0x441fu); /* NEG.B (A7)+ */
    gw_machine *m = g_load(&g);
    m->ram[0x2000] = 0x02;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff2000u, "A7 NEG setup");
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "NEG.B (A7)+ executes");
    CHECK(m->cpu.a[7] == 0x00ff2002u, "NEG.B (A7)+ advances A7 by exactly two");
    CHECK(gw_test_bus_access_count(m) == 2, "A7 case records one read and one write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00ff2000u && read.value == 0x02u,
          "A7 entry 0 is the operand read");
    CHECK(write.write == 1 && write.address == 0x00ff2000u && write.value == 0xfeu,
          "A7 entry 1 is the negated byte write");
    gw_destroy(m);
}

/* The vector adapter runs on the sparse overlay, which returns before the plain
 * RAM trace. An overlay-resident NEG.B (A0) proves the capture reaches it. */
static void overlay_rmw_ordered(void)
{
    gw_machine *m = machine();
    uint8_t rom[1024];
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "overlay guest ROM");
    gw_test_memory_reset(m);
    CHECK(gw_test_memory_set(m, 0x00001000u, 0x44), "opcode high byte listed");
    CHECK(gw_test_memory_set(m, 0x00001001u, 0x10), "opcode low byte listed");
    CHECK(gw_test_memory_set(m, 0x00001234u, 0x01), "operand listed");
    m->cpu.pc = 0x00001000u;
    m->cpu.a[0] = 0x00001234u;
    m->cpu.sr = 0x2700u;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "overlay NEG.B (A0) executes");
    CHECK(gw_test_bus_access_count(m) == 2, "overlay records one read and one write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00001234u && read.value == 0x01u,
          "overlay entry 0 is the operand read");
    CHECK(write.write == 1 && write.address == 0x00001234u && write.value == 0xffu,
          "overlay entry 1 is the operand write");
    CHECK(gw_test_bus_access_overflow(m) == 0, "overlay case did not overflow");
    uint8_t stored = 0;
    CHECK(gw_test_memory_get(m, 0x00001234u, &stored) == 1 && stored == 0xffu,
          "overlay operand holds the negated byte");
    gw_destroy(m);
}

/* Boundary: the 32nd access is recorded and the 33rd sets access_overflow without
 * overwriting earlier entries. */
static void capacity_overflow_is_observable(void)
{
    gw_machine *m = machine();
    gw_test_memory_reset(m);
    for (unsigned i = 0; i < 33; ++i)
        CHECK(gw_test_memory_set(m, 0x00002000u + i, (uint8_t)i), "overlay byte listed");
    gw_test_bus_access_reset(m);
    uint32_t value = 0;
    for (unsigned i = 0; i < 33; ++i)
        CHECK(gw_bus_read(m, 0x00002000u + i, 1, &value) == 1 && value == i,
              "overlay byte read");
    CHECK(gw_test_bus_access_count(m) == GW_TEST_ACCESS_CAPACITY, "the 32nd access is recorded");
    CHECK(gw_test_bus_access_overflow(m) == 1, "the 33rd access sets access_overflow");
    access first = entry(m, 0), last = entry(m, GW_TEST_ACCESS_CAPACITY - 1);
    CHECK(first.address == 0x00002000u && first.value == 0u,
          "the first entry survives the overflow");
    CHECK(last.address == 0x0000201fu && last.value == 31u,
          "the 32nd entry is the last recorded access");
    gw_destroy(m);
}

/* Adjacency: the existing write-only trace still records the plain RAM write
 * beside the ordered trace. */
static void plain_write_trace_still_records(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff3000u);
    g_word(&g, 0x4418u); /* NEG.B (A0)+ */
    gw_machine *m = g_load(&g);
    m->ram[0x3000] = 0x01;
    g_run_setup(m, &g);
    size_t before = m->write_count;
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "plain NEG.B (A0)+ executes");
    CHECK(m->write_count == before + 1u, "the write-only trace records the bus write");
    uint64_t tick;
    uint32_t address, value, prior_long;
    tick = m->writes[before].tick;
    address = m->writes[before].address;
    value = m->writes[before].value;
    prior_long = m->writes[before].prior_long;
    CHECK(address == 0x00ff3000u && value == 0xffu,
          "the write-only trace sees the plain RAM write");
    gw_destroy(m);
}

int main(void)
{
    fresh_machine_is_empty();
    neg_byte_postincrement_ordered();
    negx_byte_postincrement_ordered();
    roxl_word_indirect_ordered();
    neg_byte_a7_postincrement_ordered();
    overlay_rmw_ordered();
    capacity_overflow_is_observable();
    plain_write_trace_still_records();
    puts("cpu_rmw_order_contract: PASS (NEG, NEGX and ROXL ordered read then write, A7 step, overlay, capacity, write trace)");
    return 0;
}
