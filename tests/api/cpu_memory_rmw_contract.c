/* SPDX-License-Identifier: MIT
 * Authored ordered-access control for the Phase 25 memory and read-modify-write
 * families. Every case executes a live opcode through the dispatcher and asserts
 * the exact hooks-only operand trace (read before write, one EA resolution), the
 * final state, the flags and the documented clock total. Plan 25-01 adds the
 * memory Scc cases; later plans grow this file with TAS, ADDX/SUBX, CMPM, MOVEP
 * and ABCD/SBCD. Every family failure message starts with the family token so a
 * removed dispatch branch names the family it belongs to.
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
/* ANDI then ORI to CCR establish an exact low five bits: ANDI clears, ORI sets,
 * so the instruction under test sees X, N, Z, V and C as authored. */
static void g_andi_ccr(guest *g, unsigned v)
{
    g_word(g, 0x023cu);
    g_word(g, v & 0x1fu);
    ++g->setup;
}
static void g_ori_ccr(guest *g, unsigned v)
{
    g_word(g, 0x003cu);
    g_word(g, v & 0x1fu);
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

static void ccr_check(const gw_cpu *cpu, int x, int n, int z, int v, int c,
                      const char *what)
{
    unsigned got = cpu->sr & 0x1fu;
    unsigned want = (x ? 0x10u : 0u) | (n ? 8u : 0u) | (z ? 4u : 0u) |
                    (v ? 2u : 0u) | (c ? 1u : 0u);
    if (got != want) {
        fprintf(stderr, "FAIL: %s CCR 0x%02x, expected 0x%02x\n", what, got, want);
        exit(1);
    }
}
static void clocks_check(uint64_t delta, unsigned clocks, const char *what)
{
    if (delta != (uint64_t)clocks * GW_CPU_DIVIDER) {
        fprintf(stderr, "FAIL: %s delta %llu, expected %u clocks\n", what,
                (unsigned long long)(delta / GW_CPU_DIVIDER), clocks);
        exit(1);
    }
}

/* Scc (A0) writes 0xff for a true condition and 0x00 for a false one, but the
 * destination is read first: a write-only implementation records one access and
 * fails here. Both forms leave the low five CCR bits exactly as authored. */
static void scc_mem_condition_case(unsigned opcode, int take, uint32_t old,
                                   unsigned ccr_in, const char *what)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    unsigned main_pc = g.at;
    g_word(&g, opcode); /* Scc (A0) */
    gw_machine *m = g_load(&g);
    m->ram[0x1000] = (uint8_t)old;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1000u, "Scc setup");
    CHECK((m->cpu.sr & 0x1fu) == ccr_in, "Scc setup CCR");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, what);
    clocks_check(m->tick - before, 12, what);
    CHECK(gw_test_bus_access_count(m) == 2, "Scc records exactly the operand read and write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00ff1000u && read.value == old &&
          read.size == 1, "Scc entry 0 is the destination read of the old byte");
    CHECK(write.write == 1 && write.address == 0x00ff1000u &&
          write.value == (take ? 0xffu : 0x00u) && write.size == 1,
          "Scc entry 1 is the condition byte write at the same address");
    CHECK(read.tick <= write.tick, "Scc reads before it writes");
    CHECK(m->ram[0x1000] == (uint8_t)(take ? 0xffu : 0x00u), "Scc destination holds the condition byte");
    ccr_check(&m->cpu, (int)((ccr_in >> 4) & 1u), (int)((ccr_in >> 3) & 1u),
              (int)((ccr_in >> 2) & 1u), (int)((ccr_in >> 1) & 1u),
              (int)(ccr_in & 1u), "Scc flags unchanged");
    CHECK(gw_test_bus_access_overflow(m) == 0, "Scc trace did not overflow");
    gw_destroy(m);
}

/* Scc.B (A7)+ must read and write the pre-increment address and advance A7 by
 * exactly two: the byte step through A7 is word-aligned. */
static void scc_byte_a7_postincrement_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff2000u);
    unsigned main_pc = g.at;
    g_word(&g, 0x50dfu); /* Scc.B (A7)+ (ST) */
    gw_machine *m = g_load(&g);
    m->ram[0x2000] = 0x77;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff2000u, "Scc A7 setup");
    const uint16_t sr_before = m->cpu.sr;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "Scc.B (A7)+ executes");
    CHECK(m->cpu.a[7] == 0x00ff2002u, "Scc.B (A7)+ advances A7 by exactly two");
    CHECK(m->cpu.sr == sr_before, "Scc.B (A7)+ leaves every CCR bit unchanged");
    CHECK(gw_test_bus_access_count(m) == 2, "Scc A7 case records one read and one write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00ff2000u && read.value == 0x77u,
          "Scc A7 entry 0 reads the pre-increment address");
    CHECK(write.write == 1 && write.address == 0x00ff2000u && write.value == 0xffu,
          "Scc A7 entry 1 writes the condition byte at the pre-increment address");
    CHECK(gw_test_bus_access_overflow(m) == 0, "Scc A7 trace did not overflow");
    gw_destroy(m);
}

/* The sparse overlay returns before the plain RAM trace, so an overlay-resident
 * Scc (A0) proves the ordered capture reaches it too. */
static void scc_overlay_ordered(void)
{
    gw_machine *m = machine();
    uint8_t rom[1024];
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "Scc overlay guest ROM");
    gw_test_memory_reset(m);
    CHECK(gw_test_memory_set(m, 0x00001000u, 0x50), "Scc opcode high byte listed");
    CHECK(gw_test_memory_set(m, 0x00001001u, 0xd0), "Scc opcode low byte listed");
    CHECK(gw_test_memory_set(m, 0x00001234u, 0x01), "Scc operand listed");
    m->cpu.pc = 0x00001000u;
    m->cpu.a[0] = 0x00001234u;
    m->cpu.sr = 0x2700u;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "Scc overlay (A0) executes");
    CHECK(m->cpu.pc == 0x00001002u, "Scc overlay consumes exactly the opcode word");
    CHECK(gw_test_bus_access_count(m) == 2, "Scc overlay records one read and one write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00001234u && read.value == 0x01u,
          "Scc overlay entry 0 is the operand read");
    CHECK(write.write == 1 && write.address == 0x00001234u && write.value == 0xffu,
          "Scc overlay entry 1 is the condition byte write");
    uint8_t stored = 0;
    CHECK(gw_test_memory_get(m, 0x00001234u, &stored) == 1 && stored == 0xffu,
          "Scc overlay operand holds the condition byte");
    CHECK(gw_test_bus_access_overflow(m) == 0, "Scc overlay case did not overflow");
    gw_destroy(m);
}

/* An unmapped Scc destination stops with GW_STOP_UNSUPPORTED_ADDRESS, records the
 * fault address, leaves every flag unchanged and performs no write. */
static void scc_unmapped_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00400000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x17u);
    unsigned main_pc = g.at;
    g_word(&g, 0x50d0u); /* Scc (A0) */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.sr == 0x2717u, "Scc fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "Scc unmapped destination stops unsupported");
    CHECK(m->cpu.fault_address == 0x00400000u, "Scc fault records the destination address");
    CHECK(m->cpu.sr == before.sr, "Scc fault leaves the flags unchanged");
    CHECK(!memcmp(m->cpu.d, before.d, sizeof(before.d)) &&
          !memcmp(m->cpu.a, before.a, sizeof(before.a)),
          "Scc fault leaves every general register unchanged");
    CHECK(gw_test_bus_access_count(m) == 0, "Scc fault records no operand write");
    gw_destroy(m);
}

/* TAS D0 derives N and Z from the old low byte, keeps X, clears V and C, writes
 * old|0x80 into the low byte and preserves the upper 24 bits. The register form
 * performs no bus access and retires in four clocks. */
static void tas_register_old_byte_flags(void)
{
    guest g;
    g_begin(&g);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x17u); /* X set; N/Z/V/C set so TAS must keep X and clear V/C */
    unsigned main_pc = g.at;
    g_word(&g, 0x4ac0u); /* TAS D0 */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    m->cpu.d[0] = 0x12345639u;
    CHECK(m->cpu.pc == main_pc && m->cpu.sr == 0x2717u, "TAS register setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "TAS D0 executes");
    clocks_check(m->tick - before, 4, "TAS D0 retires in four clocks");
    CHECK(m->cpu.d[0] == 0x123456b9u,
          "TAS D0 writes old|0x80 and preserves the upper 24 bits");
    ccr_check(&m->cpu, 1, 0, 0, 0, 0,
              "TAS D0 derives N/Z from the old byte, keeps X, clears V/C");
    CHECK(gw_test_bus_access_count(m) == 0, "TAS D0 records no operand bus access");
    CHECK(gw_test_bus_access_overflow(m) == 0, "TAS D0 trace did not overflow");
    gw_destroy(m);
}

/* TAS (A0) reads the old byte, derives N/Z from it and writes old|0x80 at the
 * address resolved once. The trace pins the read-before-write order; the total
 * is 10+EA, which for (A0) is fourteen clocks. */
static void tas_mem_old_byte_case(unsigned old, unsigned ccr_in, int n, int z)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    unsigned main_pc = g.at;
    g_word(&g, 0x4ad0u); /* TAS (A0) */
    gw_machine *m = g_load(&g);
    m->ram[0x1000] = (uint8_t)old;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1000u, "TAS memory setup");
    CHECK((m->cpu.sr & 0x1fu) == ccr_in, "TAS memory setup CCR");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "TAS (A0) executes");
    clocks_check(m->tick - before, 14, "TAS (A0) retires in ten plus EA clocks");
    CHECK(gw_test_bus_access_count(m) == 2,
          "TAS records exactly the operand read and write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00ff1000u && read.value == old &&
          read.size == 1, "TAS entry 0 is the old-byte read");
    CHECK(write.write == 1 && write.address == 0x00ff1000u &&
          write.value == (old | 0x80u) && write.size == 1,
          "TAS entry 1 is old|0x80 written at the same address");
    CHECK(read.tick <= write.tick, "TAS reads before it writes");
    CHECK(m->ram[0x1000] == (uint8_t)(old | 0x80u),
          "TAS destination holds old|0x80");
    ccr_check(&m->cpu, (int)((ccr_in >> 4) & 1u), n, z, 0, 0,
              "TAS memory derives N/Z from the old byte");
    CHECK(gw_test_bus_access_overflow(m) == 0, "TAS memory trace did not overflow");
    gw_destroy(m);
}

/* TAS.B (A7)+ must read and write the pre-increment address and advance A7 by
 * exactly two: the byte step through A7 is word-aligned. */
static void tas_byte_a7_postincrement_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff2000u);
    unsigned main_pc = g.at;
    g_word(&g, 0x4adfu); /* TAS.B (A7)+ */
    gw_machine *m = g_load(&g);
    m->ram[0x2000] = 0x01;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff2000u, "TAS A7 setup");
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "TAS.B (A7)+ executes");
    CHECK(m->cpu.a[7] == 0x00ff2002u, "TAS.B (A7)+ advances A7 by exactly two");
    CHECK(m->ram[0x2000] == 0x81u, "TAS.B (A7)+ writes old|0x80 at the pre-increment address");
    CHECK(gw_test_bus_access_count(m) == 2, "TAS A7 case records one read and one write");
    access read = entry(m, 0), write = entry(m, 1);
    CHECK(read.write == 0 && read.address == 0x00ff2000u && read.value == 0x01u,
          "TAS A7 entry 0 reads the pre-increment address");
    CHECK(write.write == 1 && write.address == 0x00ff2000u && write.value == 0x81u,
          "TAS A7 entry 1 writes old|0x80 at the pre-increment address");
    CHECK(gw_test_bus_access_overflow(m) == 0, "TAS A7 trace did not overflow");
    gw_destroy(m);
}

/* An unmapped TAS operand stops with GW_STOP_UNSUPPORTED_ADDRESS before the
 * flags change or any write is recorded. */
static void tas_unmapped_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00400000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x4ad0u); /* TAS (A0) */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.sr == 0x271fu, "TAS fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "TAS unmapped operand stops unsupported");
    CHECK(m->cpu.fault_address == 0x00400000u, "TAS fault records the operand address");
    CHECK(m->cpu.sr == before.sr, "TAS fault leaves the flags unchanged");
    CHECK(!memcmp(m->cpu.d, before.d, sizeof(before.d)) &&
          !memcmp(m->cpu.a, before.a, sizeof(before.a)),
          "TAS fault leaves every general register unchanged");
    CHECK(gw_test_bus_access_count(m) == 0, "TAS fault records no operand write");
    gw_destroy(m);
}

/* A family-style failure: the family token leads every message so a removed
 * dispatch branch names the family it belongs to in ctest output. */
static void fam_fail(const char *family, const char *text, int line)
{
    fprintf(stderr, "FAIL: %s %s (line %d)\n", family, text, line);
    exit(1);
}
#define FAM(cond, family, text) do { if (!(cond)) fam_fail(family, text, __LINE__); } while (0)

static void fam_ccr(const gw_cpu *cpu, int x, int n, int z, int v, int c,
                    const char *family, const char *text)
{
    unsigned got = cpu->sr & 0x1fu;
    unsigned want = (x ? 0x10u : 0u) | (n ? 8u : 0u) | (z ? 4u : 0u) |
                    (v ? 2u : 0u) | (c ? 1u : 0u);
    if (got != want) {
        fprintf(stderr, "FAIL: %s %s CCR 0x%02x, expected 0x%02x\n",
                family, text, got, want);
        exit(1);
    }
}

/* Seed and read a size-sized big-endian value in the 64 KiB RAM leaf. */
static void seed(gw_machine *m, uint32_t address, unsigned size, uint32_t value)
{
    for (unsigned i = 0; i < size; ++i)
        m->ram[(address + i) & 0xffffu] = (uint8_t)(value >> (8u * (size - 1u - i)));
}

static uint32_t read_back(gw_machine *m, uint32_t address, unsigned size)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < size; ++i)
        value = (value << 8) | m->ram[(address + i) & 0xffffu];
    return value;
}

/* ADDX/SUBX.B -(A0),-(A1): the source predecrement is resolved and read before
 * the destination predecrement, and only the destination is written. X is an
 * input, X and C both take the carry/borrow, and Z is cumulative. The fixed
 * total is 18 clocks and is independent of the pair EA mode. */
static void pair_byte_case(const char *family, uint32_t opcode, int subtract,
                           unsigned src_value, unsigned dst_value,
                           unsigned ccr_in, unsigned ccr_out, const char *what)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1002u);
    g_movea_l(&g, 1, 0x00ff2002u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    unsigned main_pc = g.at;
    g_word(&g, opcode);
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1001u, 1, src_value);
    seed(m, 0x00ff2001u, 1, dst_value);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1002u &&
        m->cpu.a[1] == 0x00ff2002u && (m->cpu.sr & 0x1fu) == ccr_in,
        family, "pair byte setup");
    unsigned x = (ccr_in >> 4) & 1u;
    unsigned expected = subtract ? ((dst_value - src_value - x) & 0xffu)
                                 : ((src_value + dst_value + x) & 0xffu);
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, family, what);
    FAM(m->tick - before == 18u * GW_CPU_DIVIDER, family,
        "byte pair retires in 18 clocks");
    FAM(m->cpu.a[0] == 0x00ff1001u && m->cpu.a[1] == 0x00ff2001u, family,
        "byte pair predecrements each address register once");
    FAM(gw_test_bus_access_count(m) == 3, family,
        "byte pair records the source read, destination read and destination write");
    access rs = entry(m, 0), rd = entry(m, 1), w = entry(m, 2);
    FAM(rs.write == 0 && rs.address == 0x00ff1001u && rs.value == src_value &&
        rs.size == 1, family, "entry 0 is the source predecrement read");
    FAM(rd.write == 0 && rd.address == 0x00ff2001u && rd.value == dst_value &&
        rd.size == 1, family, "entry 1 is the destination predecrement read");
    FAM(w.write == 1 && w.address == 0x00ff2001u && w.value == expected &&
        w.size == 1, family, "entry 2 writes only the destination");
    FAM(rs.tick <= rd.tick && rd.tick <= w.tick, family,
        "reads the source then the destination before writing");
    FAM(read_back(m, 0x00ff1001u, 1) == src_value, family,
        "leaves the source byte unchanged");
    FAM(read_back(m, 0x00ff2001u, 1) == expected, family,
        "destination holds the X-aware result");
    fam_ccr(&m->cpu, (int)((ccr_out >> 4) & 1u), (int)((ccr_out >> 3) & 1u),
            (int)((ccr_out >> 2) & 1u), (int)((ccr_out >> 1) & 1u),
            (int)(ccr_out & 1u), family, "X input, X/C output and cumulative Z");
    FAM(gw_test_bus_access_overflow(m) == 0, family, "byte pair trace did not overflow");
    gw_destroy(m);
}

/* ADDX.B -(A0),-(A0): one address register supplies both operands through two
 * sequential predecrements. The source is read at A-step, the destination at
 * A-2*step, the write goes to A-2*step, and the final address register is
 * A-2*step. A shared single read would fail every assertion here. */
static void addx_mem_alias_case(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1004u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x10u); /* X set, N/Z/V/C clear */
    unsigned main_pc = g.at;
    g_word(&g, 0xd108u); /* ADDX.B -(A0),-(A0) */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1003u, 1, 0x01u);
    seed(m, 0x00ff1002u, 1, 0x02u);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1004u &&
          (m->cpu.sr & 0x1fu) == 0x10u, "ADDX alias setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET,
          "ADDX.B -(A0),-(A0) executes");
    clocks_check(m->tick - before, 18, "ADDX.B -(A0),-(A0) retires in 18 clocks");
    CHECK(m->cpu.a[0] == 0x00ff1002u,
          "ADDX alias leaves the address register at A-2*step");
    CHECK(gw_test_bus_access_count(m) == 3,
          "ADDX alias records two sequential predecrement reads and one write");
    access rs = entry(m, 0), rd = entry(m, 1), w = entry(m, 2);
    CHECK(rs.write == 0 && rs.address == 0x00ff1003u && rs.value == 0x01u,
          "ADDX alias entry 0 reads the source at A-step");
    CHECK(rd.write == 0 && rd.address == 0x00ff1002u && rd.value == 0x02u,
          "ADDX alias entry 1 reads the destination at A-2*step");
    CHECK(w.write == 1 && w.address == 0x00ff1002u && w.value == 0x04u,
          "ADDX alias writes only the destination at A-2*step");
    CHECK(rs.tick <= rd.tick && rd.tick <= w.tick,
          "ADDX alias reads the source before the destination before writing");
    CHECK(m->ram[0x1003] == 0x01u && m->ram[0x1002] == 0x04u,
          "ADDX alias keeps the source and writes the destination");
    ccr_check(&m->cpu, 0, 0, 0, 0, 0,
              "ADDX alias consumes X with no carry and a fresh zero flag");
    CHECK(gw_test_bus_access_overflow(m) == 0, "ADDX alias trace did not overflow");
    gw_destroy(m);
}

/* ADDX.W / SUBX.B -(A7),-(A7): the byte and word A7 step is two per
 * predecrement, so the pair moves A7 by four total, reading A-2 then A-4 and
 * writing A-4. */
static void pair_a7_alias_case(const char *family, uint32_t opcode, unsigned size,
                               unsigned src_value, unsigned dst_value, int subtract,
                               unsigned ccr_in, unsigned ccr_out)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff2000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    unsigned main_pc = g.at;
    g_word(&g, opcode);
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1ffeu, size, src_value);
    seed(m, 0x00ff1ffcu, size, dst_value);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff2000u, family, "A7 alias setup");
    unsigned x = (ccr_in >> 4) & 1u, mask = size == 2 ? 0xffffu : 0xffu;
    unsigned expected = subtract ? ((dst_value - src_value - x) & mask)
                                 : ((src_value + dst_value + x) & mask);
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, family, "A7 alias executes");
    FAM(m->tick - before == 18u * GW_CPU_DIVIDER, family, "A7 alias retires in 18 clocks");
    FAM(m->cpu.a[7] == 0x00ff1ffcu, family,
        "A7 moves by four through two sequential predecrements");
    FAM(gw_test_bus_access_count(m) == 3, family, "A7 alias records three accesses");
    access rs = entry(m, 0), rd = entry(m, 1), w = entry(m, 2);
    FAM(rs.write == 0 && rs.address == 0x00ff1ffeu && rs.value == src_value &&
        rs.size == size, family, "entry 0 reads the source at A-2");
    FAM(rd.write == 0 && rd.address == 0x00ff1ffcu && rd.value == dst_value &&
        rd.size == size, family, "entry 1 reads the destination at A-4");
    FAM(w.write == 1 && w.address == 0x00ff1ffcu && w.value == expected &&
        w.size == size, family, "entry 2 writes only the destination at A-4");
    FAM(read_back(m, 0x00ff1ffeu, size) == src_value, family,
        "A7 alias leaves the source unchanged");
    FAM(read_back(m, 0x00ff1ffcu, size) == expected, family,
        "A7 alias destination holds the X-aware result");
    fam_ccr(&m->cpu, (int)((ccr_out >> 4) & 1u), (int)((ccr_out >> 3) & 1u),
            (int)((ccr_out >> 2) & 1u), (int)((ccr_out >> 1) & 1u),
            (int)(ccr_out & 1u), family, "A7 alias flags");
    FAM(gw_test_bus_access_overflow(m) == 0, family, "A7 alias trace did not overflow");
    gw_destroy(m);
}

/* ADDX.L -(A0),-(A1): each long operand is two word transfers, so the trace is
 * two source reads, two destination reads and two destination writes (six
 * entries) and the fixed total is 30 clocks. */
static void addx_mem_long_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1008u);
    g_movea_l(&g, 1, 0x00ff2008u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x10u); /* X set */
    unsigned main_pc = g.at;
    g_word(&g, 0xd388u); /* ADDX.L -(A0),-(A1) */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1004u, 4, 0x00000001u);
    seed(m, 0x00ff2004u, 4, 0x00000002u);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1008u &&
          m->cpu.a[1] == 0x00ff2008u, "ADDX long setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "ADDX.L -(A0),-(A1) executes");
    clocks_check(m->tick - before, 30, "ADDX.L pair retires in 30 clocks");
    CHECK(m->cpu.a[0] == 0x00ff1004u && m->cpu.a[1] == 0x00ff2004u,
          "ADDX long predecrements each address register by four");
    CHECK(gw_test_bus_access_count(m) == 6,
          "ADDX long records two source reads, two destination reads and two destination writes");
    static const struct { uint32_t address; uint32_t value; int write; } want[6] = {
        { 0x00ff1004u, 0x0000u, 0 }, { 0x00ff1006u, 0x0001u, 0 },
        { 0x00ff2004u, 0x0000u, 0 }, { 0x00ff2006u, 0x0002u, 0 },
        { 0x00ff2004u, 0x0000u, 1 }, { 0x00ff2006u, 0x0004u, 1 },
    };
    for (unsigned i = 0; i < 6; ++i) {
        access e = entry(m, i);
        if (e.write != want[i].write || e.address != want[i].address ||
            e.value != want[i].value || e.size != 2) {
            fprintf(stderr, "FAIL: ADDX long trace entry %u mismatch\n", i);
            exit(1);
        }
    }
    CHECK(entry(m, 0).tick <= entry(m, 5).tick,
          "ADDX long reads both source words before the destination write");
    CHECK(read_back(m, 0x00ff1004u, 4) == 0x00000001u, "ADDX long leaves the source unchanged");
    CHECK(read_back(m, 0x00ff2004u, 4) == 0x00000004u,
          "ADDX long destination holds the X-aware sum");
    ccr_check(&m->cpu, 0, 0, 0, 0, 0, "ADDX long consumes X without carry");
    CHECK(gw_test_bus_access_overflow(m) == 0, "ADDX long trace did not overflow");
    gw_destroy(m);
}

/* A source read fault leaves the source register decremented, the destination
 * untouched, the flags unchanged and no write recorded. */
static void addx_mem_source_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00400000u);
    g_movea_l(&g, 1, 0x00ff2002u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0xd308u); /* ADDX.B -(A0),-(A1) */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff2001u, 1, 0x02u);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00400000u, "ADDX source fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "ADDX source fault stops unsupported");
    CHECK(m->cpu.fault_address == 0x003fffffu,
          "ADDX source fault records the decremented source address");
    CHECK(m->cpu.a[0] == 0x003fffffu && m->cpu.a[1] == 0x00ff2002u,
          "ADDX source fault leaves the destination register untouched");
    CHECK(m->cpu.sr == before.sr, "ADDX source fault leaves the flags unchanged");
    CHECK(gw_test_bus_access_count(m) == 0, "ADDX source fault records no operand access");
    gw_destroy(m);
}

/* A destination read fault leaves both registers decremented, the flags
 * unchanged and no write recorded; the source read is the only access. */
static void addx_mem_destination_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1002u);
    g_movea_l(&g, 1, 0x00400000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0xd308u); /* ADDX.B -(A0),-(A1) */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1001u, 1, 0x01u);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1002u, "ADDX destination fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "ADDX destination fault stops unsupported");
    CHECK(m->cpu.fault_address == 0x003fffffu,
          "ADDX destination fault records the decremented destination address");
    CHECK(m->cpu.a[0] == 0x00ff1001u && m->cpu.a[1] == 0x003fffffu,
          "ADDX destination fault leaves both registers decremented");
    CHECK(m->cpu.sr == before.sr, "ADDX destination fault leaves the flags unchanged");
    CHECK(gw_test_bus_access_count(m) == 1, "ADDX destination fault records only the source read");
    access rs = entry(m, 0);
    CHECK(rs.write == 0 && rs.address == 0x00ff1001u && rs.value == 0x01u,
          "ADDX destination fault keeps the completed source read");
    gw_destroy(m);
}

/* CMPM.B (A0)+,(A1)+ with distinct address registers: the source postincrement
 * read comes first, the destination postincrement read second, and no write is
 * ever recorded. X is kept; N/Z/V/C describe destination minus source. The fixed
 * total is 12 clocks and is independent of the pair EA mode. */
static void cmpm_byte_case(const char *family, uint32_t opcode,
                           unsigned src_value, unsigned dst_value,
                           unsigned ccr_in, unsigned ccr_out, const char *what)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1000u);
    g_movea_l(&g, 1, 0x00ff2000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    unsigned main_pc = g.at;
    g_word(&g, opcode);
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1000u, 1, src_value);
    seed(m, 0x00ff2000u, 1, dst_value);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1000u &&
        m->cpu.a[1] == 0x00ff2000u && (m->cpu.sr & 0x1fu) == ccr_in,
        family, "byte setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, family, what);
    FAM(m->tick - before == 12u * GW_CPU_DIVIDER, family,
        "byte case retires in 12 clocks");
    FAM(m->cpu.a[0] == 0x00ff1001u && m->cpu.a[1] == 0x00ff2001u, family,
        "byte case postincrements each address register once");
    FAM(gw_test_bus_access_count(m) == 2, family,
        "byte case records exactly the two operand reads");
    access rs = entry(m, 0), rd = entry(m, 1);
    FAM(rs.write == 0 && rs.address == 0x00ff1000u && rs.value == src_value &&
        rs.size == 1, family, "entry 0 is the source postincrement read");
    FAM(rd.write == 0 && rd.address == 0x00ff2000u && rd.value == dst_value &&
        rd.size == 1, family, "entry 1 is the destination postincrement read");
    FAM(rs.tick <= rd.tick, family, "reads the source before the destination");
    fam_ccr(&m->cpu, (int)((ccr_out >> 4) & 1u), (int)((ccr_out >> 3) & 1u),
            (int)((ccr_out >> 2) & 1u), (int)((ccr_out >> 1) & 1u),
            (int)(ccr_out & 1u), family,
            "destination minus source with X kept");
    FAM(gw_test_bus_access_overflow(m) == 0, family, "byte case trace did not overflow");
    gw_destroy(m);
}

/* CMPM.B (A0)+,(A0)+: the two postincrements are sequential, so the source is
 * read at A, the destination at A+1 and A0 ends at A+2. A shared single read or
 * a stray write fails every assertion here. */
static void cmpm_mem_alias_case(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1004u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x10u); /* X set, N/Z/V/C clear */
    unsigned main_pc = g.at;
    g_word(&g, 0xb108u); /* CMPM.B (A0)+,(A0)+ */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1004u, 1, 0x01u);
    seed(m, 0x00ff1005u, 1, 0x02u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1004u &&
        (m->cpu.sr & 0x1fu) == 0x10u, "CMPM", "alias setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "CMPM",
        "alias case executes");
    clocks_check(m->tick - before, 12, "CMPM alias retires in 12 clocks");
    FAM(m->cpu.a[0] == 0x00ff1006u, "CMPM",
        "alias leaves the address register at A+2*step");
    FAM(gw_test_bus_access_count(m) == 2, "CMPM",
        "alias records two sequential postincrement reads and no write");
    access rs = entry(m, 0), rd = entry(m, 1);
    FAM(rs.write == 0 && rs.address == 0x00ff1004u && rs.value == 0x01u,
        "CMPM", "alias entry 0 reads the source at A");
    FAM(rd.write == 0 && rd.address == 0x00ff1005u && rd.value == 0x02u,
        "CMPM", "alias entry 1 reads the destination at A+step");
    FAM(rs.tick <= rd.tick, "CMPM", "alias reads the source before the destination");
    fam_ccr(&m->cpu, 1, 0, 0, 0, 0, "CMPM", "alias compares destination minus source and keeps X");
    FAM(gw_test_bus_access_overflow(m) == 0, "CMPM", "alias trace did not overflow");
    gw_destroy(m);
}

/* CMPM.B (A7)+,(A0)+: the A7 byte step is two for the source postincrement
 * while A0 advances by one for the destination. */
static void cmpm_a7_byte_case(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff1000u);
    g_movea_l(&g, 0, 0x00ff2000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x00u);
    unsigned main_pc = g.at;
    g_word(&g, 0xb10fu); /* CMPM.B (A7)+,(A0)+ */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1000u, 1, 0x01u);
    seed(m, 0x00ff2000u, 1, 0x02u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff1000u &&
        m->cpu.a[0] == 0x00ff2000u, "CMPM", "A7 byte setup");
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "CMPM",
        "A7 byte case executes");
    FAM(m->cpu.a[7] == 0x00ff1002u, "CMPM",
        "A7 byte postincrement advances by two");
    FAM(m->cpu.a[0] == 0x00ff2001u, "CMPM",
        "A0 byte postincrement advances by one");
    FAM(gw_test_bus_access_count(m) == 2, "CMPM",
        "A7 byte case records two reads and no write");
    access rs = entry(m, 0), rd = entry(m, 1);
    FAM(rs.write == 0 && rs.address == 0x00ff1000u && rs.value == 0x01u,
        "CMPM", "A7 byte entry 0 reads the source through A7");
    FAM(rd.write == 0 && rd.address == 0x00ff2000u && rd.value == 0x02u,
        "CMPM", "A7 byte entry 1 reads the destination through A0");
    gw_destroy(m);
}

/* CMPM.W and CMPM.L alias cases: consecutive addresses with the size step, so
 * word reads A and A+2 while long reads four consecutive word transfers. */
static void cmpm_size_alias_case(uint32_t opcode, unsigned size,
                                 unsigned src_value, unsigned dst_value,
                                 unsigned clocks, unsigned expected_a)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x00u);
    unsigned main_pc = g.at;
    g_word(&g, opcode);
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1000u, size, src_value);
    seed(m, 0x00ff1000u + size, size, dst_value);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1000u, "CMPM", "size alias setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "CMPM",
        "size alias case executes");
    clocks_check(m->tick - before, clocks, "CMPM size alias total");
    FAM(m->cpu.a[0] == expected_a, "CMPM",
        "size alias advances the address register by two operands");
    unsigned words = size / 2u;
    FAM(gw_test_bus_access_count(m) == words * 2u, "CMPM",
        "size alias records every word transfer and no write");
    for (unsigned i = 0; i < gw_test_bus_access_count(m); ++i) {
        access a = entry(m, i);
        FAM(a.write == 0, "CMPM", "size alias trace entry is a read");
        FAM(a.address == 0x00ff1000u + 2u * i, "CMPM",
            "size alias reads consecutive word addresses");
    }
    FAM(gw_test_bus_access_overflow(m) == 0, "CMPM", "size alias trace did not overflow");
    gw_destroy(m);
}

/* A source read fault leaves Ay incremented, Ax untouched, the flags unchanged
 * and no operand read recorded. */
static void cmpm_source_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00400000u);
    g_movea_l(&g, 1, 0x00ff2000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0xb308u); /* CMPM.B (A0)+,(A1)+ */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff2000u, 1, 0x02u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00400000u, "CMPM",
        "source fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "CMPM",
        "source fault stops unsupported");
    FAM(m->cpu.fault_address == 0x00400000u, "CMPM",
        "source fault records the source address");
    FAM(m->cpu.a[0] == 0x00400001u && m->cpu.a[1] == 0x00ff2000u, "CMPM",
        "source fault leaves Ay incremented and Ax untouched");
    FAM(m->cpu.sr == before.sr, "CMPM", "source fault leaves the flags unchanged");
    FAM(gw_test_bus_access_count(m) == 0, "CMPM",
        "source fault records no operand read");
    gw_destroy(m);
}

/* A destination read fault leaves both registers incremented, the flags
 * unchanged and only the completed source read recorded. */
static void cmpm_destination_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1000u);
    g_movea_l(&g, 1, 0x00400000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0xb308u); /* CMPM.B (A0)+,(A1)+ */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1000u, 1, 0x01u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1000u, "CMPM",
        "destination fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "CMPM",
        "destination fault stops unsupported");
    FAM(m->cpu.fault_address == 0x00400000u, "CMPM",
        "destination fault records the destination address");
    FAM(m->cpu.a[0] == 0x00ff1001u && m->cpu.a[1] == 0x00400001u, "CMPM",
        "destination fault leaves both registers incremented");
    FAM(m->cpu.sr == before.sr, "CMPM",
        "destination fault leaves the flags unchanged");
    FAM(gw_test_bus_access_count(m) == 1, "CMPM",
        "destination fault records only the source read");
    access rs = entry(m, 0);
    FAM(rs.write == 0 && rs.address == 0x00ff1000u && rs.value == 0x01u,
        "CMPM", "destination fault keeps the completed source read");
    gw_destroy(m);
}

/* MOVEP.W (d16,A0),D0 reads the two alternating bytes at base and base+2 in
 * ascending order, assembles the low word MSB-first and preserves the upper 16
 * bits of D0. The displacement is fetched once and the address register is not
 * updated. Both base parities are legal, so the same case runs at an even and an
 * odd base. The total is 16 clocks and the flags are unchanged. */
static void movep_word_load_case(uint32_t base)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, base);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu); /* every flag set: MOVEP must leave them unchanged */
    unsigned main_pc = g.at;
    g_word(&g, 0x0108u); /* MOVEP.W (d16,A0),D0 */
    g_word(&g, 0x0004u); /* d16 = +4 */
    gw_machine *m = g_load(&g);
    m->cpu.d[0] = 0xdead0000u;
    seed(m, base + 4u, 1, 0x7cu);
    seed(m, base + 6u, 1, 0x02u);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == base && m->cpu.sr == 0x271fu,
          "MOVEP word load setup");
    const uint16_t sr_before = m->cpu.sr;
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET,
          "MOVEP.W (d16,A0),D0 executes");
    clocks_check(m->tick - before, 16, "MOVEP word load retires in 16 clocks");
    CHECK(m->cpu.pc == main_pc + 4u,
          "MOVEP word consumes the opcode and one displacement word");
    CHECK(gw_test_bus_access_count(m) == 2,
          "MOVEP word load records the two ascending byte reads");
    access read0 = entry(m, 0), read1 = entry(m, 1);
    CHECK(read0.write == 0 && read0.address == base + 4u && read0.value == 0x7cu &&
          read0.size == 1, "MOVEP word entry 0 reads the most significant byte at base");
    CHECK(read1.write == 0 && read1.address == base + 6u && read1.value == 0x02u &&
          read1.size == 1, "MOVEP word entry 1 reads base+2 in ascending order");
    CHECK(read0.tick <= read1.tick, "MOVEP word reads ascending addresses in order");
    CHECK(m->cpu.d[0] == 0xdead7c02u,
          "MOVEP word assembles MSB-first and preserves the upper 16 bits");
    CHECK(m->cpu.a[0] == base, "MOVEP word load leaves the address register unchanged");
    CHECK(m->cpu.sr == sr_before, "MOVEP word load leaves every flag unchanged");
    CHECK(gw_test_bus_access_overflow(m) == 0, "MOVEP word load trace did not overflow");
    gw_destroy(m);
}

/* MOVEP.W D0,(d16,A0) writes the low word of D0 as two bytes at base and
 * base+2 in ascending MSB-first order. The address register is not updated and
 * the flags are unchanged. */
static void movep_word_store_case(uint32_t base)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, base);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x0188u); /* MOVEP.W D0,(d16,A0) */
    g_word(&g, 0x0000u);
    gw_machine *m = g_load(&g);
    m->cpu.d[0] = 0x1234954cu;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == base, "MOVEP word store setup");
    const uint16_t sr_before = m->cpu.sr;
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET,
          "MOVEP.W D0,(d16,A0) executes");
    clocks_check(m->tick - before, 16, "MOVEP word store retires in 16 clocks");
    CHECK(gw_test_bus_access_count(m) == 2,
          "MOVEP word store records the two ascending byte writes");
    access write0 = entry(m, 0), write1 = entry(m, 1);
    CHECK(write0.write == 1 && write0.address == base && write0.value == 0x95u &&
          write0.size == 1, "MOVEP word store entry 0 writes the low word high byte at base");
    CHECK(write1.write == 1 && write1.address == base + 2u && write1.value == 0x4cu &&
          write1.size == 1, "MOVEP word store entry 1 writes the low word low byte at base+2");
    CHECK(write0.tick <= write1.tick, "MOVEP word store writes ascending addresses in order");
    CHECK(read_back(m, base, 1) == 0x95u && read_back(m, base + 2u, 1) == 0x4cu,
          "MOVEP word store leaves the two bytes in ascending memory order");
    CHECK(m->cpu.d[0] == 0x1234954cu, "MOVEP word store leaves D0 unchanged");
    CHECK(m->cpu.a[0] == base, "MOVEP word store leaves the address register unchanged");
    CHECK(m->cpu.sr == sr_before, "MOVEP word store leaves every flag unchanged");
    CHECK(gw_test_bus_access_overflow(m) == 0, "MOVEP word store trace did not overflow");
    gw_destroy(m);
}

/* MOVEP.L (d16,A0),D0 reads four alternating bytes at base, base+2, base+4 and
 * base+6 in ascending order and replaces all 32 bits of D0. */
static void movep_long_load_case(uint32_t base)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, base);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x0148u); /* MOVEP.L (d16,A0),D0 */
    g_word(&g, 0x0000u);
    gw_machine *m = g_load(&g);
    m->cpu.d[0] = 0x11111111u;
    seed(m, base, 1, 0xa8u);
    seed(m, base + 2u, 1, 0x4fu);
    seed(m, base + 4u, 1, 0xfcu);
    seed(m, base + 6u, 1, 0xbcu);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == base, "MOVEP long load setup");
    const uint16_t sr_before = m->cpu.sr;
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET,
          "MOVEP.L (d16,A0),D0 executes");
    clocks_check(m->tick - before, 24, "MOVEP long load retires in 24 clocks");
    CHECK(gw_test_bus_access_count(m) == 4,
          "MOVEP long load records the four ascending byte reads");
    static const uint32_t want[4] = { 0xa8u, 0x4fu, 0xfcu, 0xbcu };
    for (unsigned i = 0; i < 4; ++i) {
        access e = entry(m, i);
        if (e.write != 0 || e.address != base + 2u * i || e.value != want[i] ||
            e.size != 1) {
            fprintf(stderr, "FAIL: MOVEP long load trace entry %u mismatch\n", i);
            exit(1);
        }
    }
    CHECK(entry(m, 0).tick <= entry(m, 3).tick,
          "MOVEP long load reads the four ascending addresses in order");
    CHECK(m->cpu.d[0] == 0xa84ffcbcu,
          "MOVEP long load assembles MSB-first and replaces all 32 bits");
    CHECK(m->cpu.a[0] == base, "MOVEP long load leaves the address register unchanged");
    CHECK(m->cpu.sr == sr_before, "MOVEP long load leaves every flag unchanged");
    CHECK(gw_test_bus_access_overflow(m) == 0, "MOVEP long load trace did not overflow");
    gw_destroy(m);
}

/* MOVEP.L D0,(d16,A0) writes all 32 bits of D0 as four bytes at base, base+2,
 * base+4 and base+6 in ascending MSB-first order at an odd base. */
static void movep_long_store_case(uint32_t base)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, base);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x01c8u); /* MOVEP.L D0,(d16,A0) */
    g_word(&g, 0x0000u);
    gw_machine *m = g_load(&g);
    m->cpu.d[0] = 0xa84ffcbcu;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == base, "MOVEP long store setup");
    const uint16_t sr_before = m->cpu.sr;
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET,
          "MOVEP.L D0,(d16,A0) executes");
    clocks_check(m->tick - before, 24, "MOVEP long store retires in 24 clocks");
    CHECK(gw_test_bus_access_count(m) == 4,
          "MOVEP long store records the four ascending byte writes");
    static const uint32_t want[4] = { 0xa8u, 0x4fu, 0xfcu, 0xbcu };
    for (unsigned i = 0; i < 4; ++i) {
        access e = entry(m, i);
        if (e.write != 1 || e.address != base + 2u * i || e.value != want[i] ||
            e.size != 1) {
            fprintf(stderr, "FAIL: MOVEP long store trace entry %u mismatch\n", i);
            exit(1);
        }
    }
    CHECK(entry(m, 0).tick <= entry(m, 3).tick,
          "MOVEP long store writes the four ascending addresses in order");
    CHECK(read_back(m, base, 1) == 0xa8u && read_back(m, base + 2u, 1) == 0x4fu &&
          read_back(m, base + 4u, 1) == 0xfcu && read_back(m, base + 6u, 1) == 0xbcu,
          "MOVEP long store leaves the four bytes in ascending memory order");
    CHECK(m->cpu.d[0] == 0xa84ffcbcu, "MOVEP long store leaves D0 unchanged");
    CHECK(m->cpu.a[0] == base, "MOVEP long store leaves the address register unchanged");
    CHECK(m->cpu.sr == sr_before, "MOVEP long store leaves every flag unchanged");
    CHECK(gw_test_bus_access_overflow(m) == 0, "MOVEP long store trace did not overflow");
    gw_destroy(m);
}

/* A memory-to-register fault on the first byte read stops with
 * GW_STOP_UNSUPPORTED_ADDRESS and leaves Dx unchanged because the register is
 * written only after every byte has been read. */
static void movep_load_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00400000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x0108u); /* MOVEP.W (d16,A0),D0 */
    g_word(&g, 0x0000u);
    gw_machine *m = g_load(&g);
    m->cpu.d[0] = 0xdeadbeefu;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00400000u, "MOVEP load fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "MOVEP load fault stops unsupported");
    CHECK(m->cpu.fault_address == 0x00400000u,
          "MOVEP load fault records the first byte address");
    CHECK(m->cpu.d[0] == 0xdeadbeefu, "MOVEP load fault leaves Dx unchanged");
    CHECK(m->cpu.a[0] == 0x00400000u,
          "MOVEP load fault leaves the address register unchanged");
    CHECK(m->cpu.sr == before.sr, "MOVEP load fault leaves the flags unchanged");
    CHECK(gw_test_bus_access_count(m) == 0, "MOVEP load fault records no operand access");
    gw_destroy(m);
}

/* A register-to-memory fault on the second byte leaves the first byte written,
 * the address register unchanged and Dx unchanged. The bus wraps base+2 past the
 * 24-bit space onto the read-only ROM at zero, so the second write faults. */
static void movep_store_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00fffffeu);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x0188u); /* MOVEP.W D0,(d16,A0) */
    g_word(&g, 0x0000u);
    gw_machine *m = g_load(&g);
    m->cpu.d[0] = 0x12345678u;
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00fffffeu, "MOVEP store fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "MOVEP store fault stops unsupported");
    CHECK(m->cpu.fault_address == 0x00000000u,
          "MOVEP store fault records the wrapped second byte address");
    CHECK(gw_test_bus_access_count(m) == 1, "MOVEP store fault keeps the completed first write");
    access w0 = entry(m, 0);
    CHECK(w0.write == 1 && w0.address == 0x00fffffeu && w0.value == 0x56u,
          "MOVEP store fault wrote the high byte of the low word before the fault");
    CHECK(m->ram[0xfffe] == 0x56u, "MOVEP store fault leaves the first byte written");
    CHECK(m->cpu.d[0] == 0x12345678u, "MOVEP store fault leaves Dx unchanged");
    CHECK(m->cpu.a[0] == 0x00fffffeu,
          "MOVEP store fault leaves the address register unchanged");
    CHECK(m->cpu.sr == before.sr, "MOVEP store fault leaves the flags unchanged");
    gw_destroy(m);
}

/* ABCD.B / SBCD.B -(A0),-(A1): the source predecrement is resolved and read
 * before the destination predecrement, and only the destination is written.
 * X is an input and X and C both take the decimal carry/borrow, Z is cumulative,
 * N is bcd_n and V follows the captured transition; SR bits 5-15 are unchanged
 * and the defined mask is 0xFFF5. The fixed total is 18 clocks. */
static void bcd_pair_byte_case(const char *family, uint32_t opcode, int subtract,
                               unsigned src_value, unsigned dst_value,
                               unsigned ccr_in, unsigned ccr_out,
                               unsigned expected, const char *what)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1002u);
    g_movea_l(&g, 1, 0x00ff2002u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    unsigned main_pc = g.at;
    g_word(&g, opcode);
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1001u, 1, src_value);
    seed(m, 0x00ff2001u, 1, dst_value);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1002u &&
        m->cpu.a[1] == 0x00ff2002u && (m->cpu.sr & 0x1fu) == ccr_in,
        family, "pair byte setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, family, what);
    FAM(m->tick - before == 18u * GW_CPU_DIVIDER, family,
        "byte pair retires in 18 clocks");
    FAM(m->cpu.a[0] == 0x00ff1001u && m->cpu.a[1] == 0x00ff2001u, family,
        "byte pair predecrements each address register once");
    FAM(gw_test_bus_access_count(m) == 3, family,
        "byte pair records the source read, destination read and destination write");
    access rs = entry(m, 0), rd = entry(m, 1), w = entry(m, 2);
    FAM(rs.write == 0 && rs.address == 0x00ff1001u && rs.value == src_value &&
        rs.size == 1, family, "entry 0 is the source predecrement read");
    FAM(rd.write == 0 && rd.address == 0x00ff2001u && rd.value == dst_value &&
        rd.size == 1, family, "entry 1 is the destination predecrement read");
    FAM(w.write == 1 && w.address == 0x00ff2001u && w.value == expected &&
        w.size == 1, family, "entry 2 writes only the destination");
    FAM(rs.tick <= rd.tick && rd.tick <= w.tick, family,
        "reads the source then the destination before writing");
    FAM(read_back(m, 0x00ff1001u, 1) == src_value, family,
        "leaves the source byte unchanged");
    FAM(read_back(m, 0x00ff2001u, 1) == expected, family,
        "destination holds the packed-BCD result");
    fam_ccr(&m->cpu, (int)((ccr_out >> 4) & 1u), (int)((ccr_out >> 3) & 1u),
            (int)((ccr_out >> 2) & 1u), (int)((ccr_out >> 1) & 1u),
            (int)(ccr_out & 1u), family,
            "X input, X/C decimal carry, cumulative Z and captured N/V");
    FAM((m->cpu.sr & 0xffe0u) == 0x2700u, family,
        "leaves SR bits 5-15 unchanged");
    FAM(gw_test_bus_access_overflow(m) == 0, family, "byte pair trace did not overflow");
    gw_destroy(m);
}

/* ABCD.B -(A0),-(A0): one address register supplies both operands through two
 * sequential predecrements. The source is read at A-step, the destination at
 * A-2*step, the write goes to A-2*step, and the final address register is
 * A-2*step. A shared single read would fail every assertion here. */
static void bcd_abcd_alias_case(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1004u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x10u); /* X set, N/Z/V/C clear */
    unsigned main_pc = g.at;
    g_word(&g, 0xc108u); /* ABCD.B -(A0),-(A0) */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1003u, 1, 0x01u);
    seed(m, 0x00ff1002u, 1, 0x02u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1004u &&
        (m->cpu.sr & 0x1fu) == 0x10u, "ABCD", "alias setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "ABCD",
        "alias case executes");
    FAM(m->tick - before == 18u * GW_CPU_DIVIDER, "ABCD",
        "alias case retires in 18 clocks");
    FAM(m->cpu.a[0] == 0x00ff1002u, "ABCD",
        "alias leaves the address register at A-2*step");
    FAM(gw_test_bus_access_count(m) == 3, "ABCD",
        "alias records two sequential predecrement reads and one write");
    access rs = entry(m, 0), rd = entry(m, 1), w = entry(m, 2);
    FAM(rs.write == 0 && rs.address == 0x00ff1003u && rs.value == 0x01u,
        "ABCD", "alias entry 0 reads the source at A-step");
    FAM(rd.write == 0 && rd.address == 0x00ff1002u && rd.value == 0x02u,
        "ABCD", "alias entry 1 reads the destination at A-2*step");
    FAM(w.write == 1 && w.address == 0x00ff1002u && w.value == 0x04u,
        "ABCD", "alias writes only the destination at A-2*step");
    FAM(rs.tick <= rd.tick && rd.tick <= w.tick, "ABCD",
        "alias reads the source before the destination before writing");
    FAM(m->ram[0x1003] == 0x01u && m->ram[0x1002] == 0x04u, "ABCD",
        "alias keeps the source and writes the destination");
    fam_ccr(&m->cpu, 0, 0, 0, 0, 0, "ABCD",
            "alias consumes X with no carry and a fresh zero flag");
    FAM((m->cpu.sr & 0xffe0u) == 0x2700u, "ABCD",
        "alias leaves SR bits 5-15 unchanged");
    FAM(gw_test_bus_access_overflow(m) == 0, "ABCD", "alias trace did not overflow");
    gw_destroy(m);
}

/* ABCD.B -(A7),-(A7): the byte step is two per predecrement, so the pair moves
 * A7 by four total, reading A-2 then A-4 and writing A-4. */
static void bcd_pair_a7_alias_case(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff2000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x00u);
    unsigned main_pc = g.at;
    g_word(&g, 0xcf0fu); /* ABCD.B -(A7),-(A7) */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1ffeu, 1, 0x01u);
    seed(m, 0x00ff1ffcu, 1, 0x02u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff2000u, "ABCD", "A7 alias setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "ABCD", "A7 alias executes");
    FAM(m->tick - before == 18u * GW_CPU_DIVIDER, "ABCD", "A7 alias retires in 18 clocks");
    FAM(m->cpu.a[7] == 0x00ff1ffcu, "ABCD",
        "A7 moves by four through two sequential predecrements");
    FAM(gw_test_bus_access_count(m) == 3, "ABCD", "A7 alias records three accesses");
    access rs = entry(m, 0), rd = entry(m, 1), w = entry(m, 2);
    FAM(rs.write == 0 && rs.address == 0x00ff1ffeu && rs.value == 0x01u,
        "ABCD", "entry 0 reads the source at A-2");
    FAM(rd.write == 0 && rd.address == 0x00ff1ffcu && rd.value == 0x02u,
        "ABCD", "entry 1 reads the destination at A-4");
    FAM(w.write == 1 && w.address == 0x00ff1ffcu && w.value == 0x03u,
        "ABCD", "entry 2 writes only the destination at A-4");
    FAM(m->ram[0x1ffe] == 0x01u && m->ram[0x1ffc] == 0x03u, "ABCD",
        "A7 alias keeps the source and writes the destination");
    FAM(gw_test_bus_access_overflow(m) == 0, "ABCD", "A7 alias trace did not overflow");
    gw_destroy(m);
}

/* SBCD.B -(A0),-(A0): the borrow direction and the same two-sequential-
 * predecrement alias rule. 0x02 - 0x05 borrows to packed BCD 0x97 with X, C and
 * N set; the write goes to A-2*step and the final A0 is A-2*step. */
static void bcd_sbcd_alias_case(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00ff1004u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x00u);
    unsigned main_pc = g.at;
    g_word(&g, 0x8108u); /* SBCD.B -(A0),-(A0) */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1003u, 1, 0x05u);
    seed(m, 0x00ff1002u, 1, 0x02u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00ff1004u, "SBCD", "alias setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "SBCD",
        "alias case executes");
    FAM(m->tick - before == 18u * GW_CPU_DIVIDER, "SBCD",
        "alias case retires in 18 clocks");
    FAM(m->cpu.a[0] == 0x00ff1002u, "SBCD",
        "alias leaves the address register at A-2*step");
    FAM(gw_test_bus_access_count(m) == 3, "SBCD",
        "alias records two sequential predecrement reads and one write");
    access rs = entry(m, 0), rd = entry(m, 1), w = entry(m, 2);
    FAM(rs.write == 0 && rs.address == 0x00ff1003u && rs.value == 0x05u,
        "SBCD", "alias entry 0 reads the source at A-step");
    FAM(rd.write == 0 && rd.address == 0x00ff1002u && rd.value == 0x02u,
        "SBCD", "alias entry 1 reads the destination at A-2*step");
    FAM(w.write == 1 && w.address == 0x00ff1002u && w.value == 0x97u,
        "SBCD", "alias writes only the destination at A-2*step");
    FAM(m->ram[0x1003] == 0x05u && m->ram[0x1002] == 0x97u, "SBCD",
        "alias keeps the source and writes the borrowed destination");
    fam_ccr(&m->cpu, 1, 1, 0, 0, 1, "SBCD",
            "borrow sets X, C and N with cumulative Z cleared");
    FAM((m->cpu.sr & 0xffe0u) == 0x2700u, "SBCD",
        "alias leaves SR bits 5-15 unchanged");
    FAM(gw_test_bus_access_overflow(m) == 0, "SBCD", "alias trace did not overflow");
    gw_destroy(m);
}

/* A source read fault leaves the source register decremented, the destination
 * untouched, the flags unchanged and no write recorded. */
static void bcd_mem_source_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 0, 0x00400000u);
    g_movea_l(&g, 1, 0x00ff2002u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0xc308u); /* ABCD.B -(A0),-(A1) */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff2001u, 1, 0x02u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[0] == 0x00400000u, "ABCD",
        "source fault setup");
    const gw_cpu before = m->cpu;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "ABCD",
        "source fault stops unsupported");
    FAM(m->cpu.fault_address == 0x003fffffu, "ABCD",
        "source fault records the decremented source address");
    FAM(m->cpu.a[0] == 0x003fffffu && m->cpu.a[1] == 0x00ff2002u, "ABCD",
        "source fault leaves the destination register untouched");
    FAM(m->cpu.sr == before.sr, "ABCD", "source fault leaves the flags unchanged");
    FAM(gw_test_bus_access_count(m) == 0, "ABCD",
        "source fault records no operand access");
    gw_destroy(m);
}

/* LINK A7 must save the pre-decrement A7. With initial A7 = X the two word
 * writes at X-4 and X-2 carry X, not X-4; the frame pointer then moves to the
 * saved slot and the signed displacement applies. 16 clocks, no operand read,
 * no flag change. */
static void link_a7_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff2000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x4e57u); /* LINK A7,#d16 */
    g_word(&g, 0x0010u);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff2000u &&
        (m->cpu.sr & 0x1fu) == 0x1fu, "LINK A7", "setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "LINK A7",
        "executes and retires");
    FAM(m->tick - before == 16u * GW_CPU_DIVIDER, "LINK A7",
        "retires in 16 clocks");
    FAM(m->cpu.a[7] == 0x00ff200cu, "LINK A7",
        "final A7 is (X-4) plus the signed displacement");
    FAM(gw_test_bus_access_count(m) == 2, "LINK A7",
        "records the two word writes and no operand read");
    access w0 = entry(m, 0), w1 = entry(m, 1);
    FAM(w0.write == 1 && w0.address == 0x00ff1ffcu && w0.value == 0x00ffu &&
        w0.size == 2, "LINK A7", "entry 0 writes the pre-decrement high word at X-4");
    FAM(w1.write == 1 && w1.address == 0x00ff1ffeu && w1.value == 0x2000u &&
        w1.size == 2, "LINK A7", "entry 1 writes the pre-decrement low word at X-2");
    FAM(w0.tick <= w1.tick, "LINK A7", "writes the high word before the low word");
    FAM(read_back(m, 0x00ff1ffcu, 4) == 0x00ff2000u, "LINK A7",
        "saves the old A7, not the decremented frame pointer");
    FAM((m->cpu.sr & 0x1fu) == 0x1fu, "LINK A7", "leaves every flag unchanged");
    FAM(gw_test_bus_access_overflow(m) == 0, "LINK A7", "trace did not overflow");
    gw_destroy(m);
}

/* UNLK A7 performs move-then-pop: it reads the longword at A7, advances A7 by
 * four and then takes the popped value as the new A7. Two word reads, no write,
 * 12 clocks, flags unchanged. */
static void unlk_a7_ordered(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff1000u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x4e5fu); /* UNLK A7 */
    gw_machine *m = g_load(&g);
    seed(m, 0x00ff1000u, 4, 0x00ff2000u);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff1000u &&
        (m->cpu.sr & 0x1fu) == 0x1fu, "UNLK A7", "setup");
    uint64_t before = m->tick;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "UNLK A7",
        "executes and retires");
    FAM(m->tick - before == 12u * GW_CPU_DIVIDER, "UNLK A7",
        "retires in 12 clocks");
    FAM(m->cpu.a[7] == 0x00ff2000u, "UNLK A7",
        "final A7 is the popped value, not X plus four");
    FAM(gw_test_bus_access_count(m) == 2, "UNLK A7",
        "records the two word reads and no write");
    access r0 = entry(m, 0), r1 = entry(m, 1);
    FAM(r0.write == 0 && r0.address == 0x00ff1000u && r0.value == 0x00ffu &&
        r0.size == 2, "UNLK A7", "entry 0 reads the high word at X");
    FAM(r1.write == 0 && r1.address == 0x00ff1002u && r1.value == 0x2000u &&
        r1.size == 2, "UNLK A7", "entry 1 reads the low word at X+2");
    FAM(r0.tick <= r1.tick, "UNLK A7", "reads the high word before the low word");
    FAM((m->cpu.sr & 0x1fu) == 0x1fu, "UNLK A7", "leaves every flag unchanged");
    FAM(gw_test_bus_access_overflow(m) == 0, "UNLK A7", "trace did not overflow");
    gw_destroy(m);
}

/* LINK A7 #0 followed by UNLK A7 restores A7 to X and leaves the saved
 * pre-decrement longword visible at X-4. */
static void frame_a7_round_trip(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff1000u);
    unsigned main_pc = g.at;
    g_word(&g, 0x4e57u); /* LINK A7,#0 */
    g_word(&g, 0x0000u);
    g_word(&g, 0x4e5fu); /* UNLK A7 */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ff1000u,
        "LINK A7", "round-trip setup");
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "LINK A7",
        "round-trip LINK executes");
    FAM(m->cpu.a[7] == 0x00ff0ffcu, "LINK A7",
        "round-trip LINK #0 leaves A7 at X-4");
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "UNLK A7",
        "round-trip UNLK executes");
    FAM(m->cpu.a[7] == 0x00ff1000u, "UNLK A7",
        "round-trip restores A7 to the original X");
    FAM(read_back(m, 0x00ff0ffcu, 4) == 0x00ff1000u, "UNLK A7",
        "round-trip leaves the saved pre-decrement longword visible at X-4");
    gw_destroy(m);
}

/* A LINK A7 write fault stops with GW_STOP_UNSUPPORTED_ADDRESS, leaves A7 at
 * the decremented odd address, leaves flags and unrelated registers unchanged
 * and does not retire. */
static void link_a7_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ffff01u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x4e57u); /* LINK A7,#d16 */
    g_word(&g, 0xfff0u);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ffff01u &&
        (m->cpu.sr & 0x1fu) == 0x1fu, "LINK A7", "fault setup");
    const gw_cpu before = m->cpu;
    uint64_t instructions = m->instructions;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
        "LINK A7", "write fault stops unsupported");
    FAM(m->cpu.fault_address == 0x00fffefdu, "LINK A7",
        "fault records the decremented stack address");
    FAM(m->cpu.a[7] == 0x00fffefdu, "LINK A7",
        "fault leaves A7 at the decremented address");
    FAM(m->cpu.sr == before.sr, "LINK A7", "fault leaves the flags unchanged");
    FAM(!memcmp(m->cpu.d, before.d, sizeof(before.d)) &&
        !memcmp(m->cpu.a, before.a, 7u * sizeof(before.a[0])),
        "LINK A7", "fault leaves the unrelated registers unchanged");
    FAM(m->instructions == instructions, "LINK A7", "fault does not retire");
    gw_destroy(m);
}

/* An UNLK A7 read fault stops with GW_STOP_UNSUPPORTED_ADDRESS, leaves A7
 * unchanged, leaves the flags unchanged and does not retire. */
static void unlk_a7_fault(void)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ffff01u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1fu);
    unsigned main_pc = g.at;
    g_word(&g, 0x4e5fu); /* UNLK A7 */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    FAM(m->cpu.pc == main_pc && m->cpu.a[7] == 0x00ffff01u &&
        (m->cpu.sr & 0x1fu) == 0x1fu, "UNLK A7", "fault setup");
    const gw_cpu before = m->cpu;
    uint64_t instructions = m->instructions;
    gw_test_bus_access_reset(m);
    FAM(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
        "UNLK A7", "read fault stops unsupported");
    FAM(m->cpu.fault_address == 0x00ffff01u, "UNLK A7",
        "fault records the unchanged frame address");
    FAM(m->cpu.a[7] == 0x00ffff01u, "UNLK A7", "fault leaves A7 unchanged");
    FAM(m->cpu.sr == before.sr, "UNLK A7", "fault leaves the flags unchanged");
    FAM(!memcmp(m->cpu.d, before.d, sizeof(before.d)) &&
        !memcmp(m->cpu.a, before.a, sizeof(before.a)),
        "UNLK A7", "fault leaves every general register unchanged");
    FAM(m->instructions == instructions, "UNLK A7", "fault does not retire");
    gw_destroy(m);
}

int main(void)
{
    scc_mem_condition_case(0x50d0u, 1, 0x5au, 0x17u, "Scc (A0) true condition executes");
    scc_mem_condition_case(0x51d0u, 0, 0xa5u, 0x17u, "Scc (A0) false condition executes");
    scc_byte_a7_postincrement_ordered();
    scc_overlay_ordered();
    scc_unmapped_fault();
    tas_register_old_byte_flags();
    tas_mem_old_byte_case(0x39u, 0x17u, 0, 0);
    tas_mem_old_byte_case(0x9eu, 0x00u, 1, 0);
    tas_mem_old_byte_case(0x00u, 0x15u, 0, 1);
    tas_byte_a7_postincrement_ordered();
    tas_unmapped_fault();
    pair_byte_case("ADDX", 0xd308u, 0, 0x01u, 0x02u, 0x00u, 0x00u,
                   "ADDX.B no-carry case executes");
    pair_byte_case("ADDX", 0xd308u, 0, 0x00u, 0xffu, 0x14u, 0x15u,
                   "ADDX.B carry case keeps cumulative Z");
    pair_byte_case("ADDX", 0xd308u, 0, 0xffu, 0x01u, 0x10u, 0x11u,
                   "ADDX.B zero result clears a clear Z");
    addx_mem_alias_case();
    pair_a7_alias_case("ADDX", 0xdf4fu, 2, 0x0001u, 0x0002u, 0, 0x10u, 0x00u);
    addx_mem_long_ordered();
    addx_mem_source_fault();
    addx_mem_destination_fault();
    pair_byte_case("SUBX", 0x9308u, 1, 0x01u, 0x02u, 0x00u, 0x00u,
                   "SUBX.B no-borrow case executes");
    pair_byte_case("SUBX", 0x9308u, 1, 0x02u, 0x01u, 0x00u, 0x19u,
                   "SUBX.B borrow case sets N and C");
    pair_byte_case("SUBX", 0x9308u, 1, 0x00u, 0x00u, 0x14u, 0x19u,
                   "SUBX.B consumes X and clears Z on a nonzero result");
    pair_byte_case("SUBX", 0x9308u, 1, 0x00u, 0x00u, 0x04u, 0x04u,
                   "SUBX.B keeps Z for a zero result when old Z was set");
    pair_a7_alias_case("SUBX", 0x9f0fu, 1, 0x01u, 0x02u, 1, 0x00u, 0x00u);
    cmpm_byte_case("CMPM", 0xb308u, 0x01u, 0x02u, 0x10u, 0x10u,
                   "CMPM.B (A0)+,(A1)+ executes and keeps X");
    cmpm_byte_case("CMPM", 0xb308u, 0x02u, 0x01u, 0x00u, 0x09u,
                   "CMPM.B borrow sets N and C from destination minus source");
    cmpm_byte_case("CMPM", 0xb308u, 0x05u, 0x05u, 0x00u, 0x04u,
                   "CMPM.B equal operands set Z");
    cmpm_mem_alias_case();
    cmpm_a7_byte_case();
    cmpm_size_alias_case(0xb148u, 2, 0x0001u, 0x0002u, 12, 0x00ff1004u);
    cmpm_size_alias_case(0xb188u, 4, 0x00000001u, 0x00000002u, 20, 0x00ff1008u);
    cmpm_source_fault();
    cmpm_destination_fault();
    movep_word_load_case(0x00ff1000u);
    movep_word_load_case(0x00ff1001u);
    movep_word_store_case(0x00ff1000u);
    movep_word_store_case(0x00ff1001u);
    movep_long_load_case(0x00ff1000u);
    movep_long_store_case(0x00ff1001u);
    movep_load_fault();
    movep_store_fault();
    bcd_pair_byte_case("ABCD", 0xc308u, 0, 0x00u, 0x41u, 0x10u, 0x00u, 0x42u,
                       "ABCD.B consumes X with no decimal carry");
    bcd_pair_byte_case("ABCD", 0xc308u, 0, 0x01u, 0x99u, 0x00u, 0x11u, 0x00u,
                       "ABCD.B decimal carry sets X and C");
    bcd_pair_byte_case("ABCD", 0xc308u, 0, 0x00u, 0x00u, 0x04u, 0x04u, 0x00u,
                       "ABCD.B keeps cumulative Z for a zero result");
    bcd_pair_byte_case("ABCD", 0xc308u, 0, 0x01u, 0x79u, 0x00u, 0x0au, 0x80u,
                       "ABCD.B sets N and the captured V transition");
    bcd_abcd_alias_case();
    bcd_pair_a7_alias_case();
    bcd_pair_byte_case("SBCD", 0x8308u, 1, 0x15u, 0x42u, 0x00u, 0x00u, 0x27u,
                       "SBCD.B no-borrow decimal difference");
    bcd_sbcd_alias_case();
    bcd_mem_source_fault();
    link_a7_ordered();
    unlk_a7_ordered();
    frame_a7_round_trip();
    link_a7_fault();
    unlk_a7_fault();
    puts("cpu_memory_rmw_contract: PASS (Scc true/false read then write, A7 byte step, overlay, "
         "TAS old-byte flags, read then write, A7 step, unmapped fault, "
         "ADDX/SUBX source-before-destination pair, alias two predecrements, A7 step, "
         "long trace and fault partial state, "
         "CMPM source-before-destination postincrement pair with two or four reads, "
         "no write, alias consecutive addresses, A7 byte step and fault partial state, "
         "MOVEP word/long both directions at both parities with MSB-first ascending byte "
         "lanes, upper-half preservation, unchanged flags and address register, 16/24 clocks "
         "and fault partial state, "
         "ABCD/SBCD source-before-destination predecrement pairs reusing the packed-BCD "
         "core, alias two predecrements, A7 step, X/C decimal carry, cumulative Z, "
         "0xFFF5 mask, 18 clocks and fault partial state, "
         "LINK/UNLK A7 alias saving the pre-decrement A7, move-then-pop final A7, "
         "round trip and fault partial state)");
    return 0;
}
