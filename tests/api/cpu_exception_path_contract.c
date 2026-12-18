/* SPDX-License-Identifier: MIT
 * Authored control for the Phase 24 exception-path policy. Every would-be
 * group-2 exception either retires with its documented total or stops through
 * exception_unavailable before any destination, flag, memory or retirement
 * mutation. CHK, TRAPV and RTE cases execute real instructions through the
 * dispatcher; CHECK text starts with its family token (CHK, TRAPV, RTE) in that
 * case order so a removed dispatch branch is reported against its family.
 */
#include "../../src/internal.h"
#include "../../src/cpu_helpers.h"
#include "contract.h"

/* Public-surface pin (EXCP-03): the exception path reuses the existing stop
 * reason and adds no enum value or API-version change. */
_Static_assert(GW_API_VERSION == UINT32_C(8), "GW_API_VERSION must remain 8");
_Static_assert(GW_STOP_TARGET == 0, "stop enum value 0");
_Static_assert(GW_STOP_CPU_STOPPED == 1, "stop enum value 1");
_Static_assert(GW_STOP_UNSUPPORTED_INSTRUCTION == 2, "stop enum value 2");
_Static_assert(GW_STOP_UNSUPPORTED_ADDRESS == 3, "stop enum value 3");
_Static_assert(GW_STOP_UNSUPPORTED_STATE == 4, "stop enum value 4");
_Static_assert(GW_STOP_FIELD_COMPLETE == 5, "stop enum value 5");

static void w16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

typedef struct { uint8_t rom[2048]; unsigned at, setup; } guest;

static void g_word(guest *g, unsigned v) { w16(g->rom + g->at, v); g->at += 2; }
static void g_long(guest *g, uint32_t v) { put32(g->rom + g->at, v); g->at += 4; }
static void g_move_l_d(guest *g, unsigned dn, uint32_t v)
{
    g_word(g, 0x203cu | (dn << 9));
    g_long(g, v);
    ++g->setup;
}
static void g_movea_l(guest *g, unsigned an, uint32_t v)
{
    g_word(g, 0x207cu | (an << 9));
    g_long(g, v);
    ++g->setup;
}
/* ANDI then ORI to CCR establish an exact low five bits. */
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
    g_word(g, 0x4afcu); /* ILLEGAL closes the guest */
    CHECK(gw_load_rom(m, g->rom, sizeof(g->rom)) == GW_OK, "load authoring guest");
    return m;
}
static void g_run_setup(gw_machine *m, const guest *g)
{
    for (unsigned i = 0; i < g->setup; ++i)
        CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "guest setup step");
}
static void mem_write(gw_machine *m, uint32_t address, unsigned size, uint32_t value)
{
    for (unsigned i = 0; i < size; ++i)
        m->ram[(address + i) & 0xffffu] =
            (uint8_t)(value >> (8u * (size - 1u - i)));
}
static void clocks_check(uint64_t delta, unsigned clocks, const char *what)
{
    if (delta != (uint64_t)clocks * GW_CPU_DIVIDER) {
        fprintf(stderr, "FAIL: %s delta %llu, expected %u clocks\n", what,
                (unsigned long long)(delta / GW_CPU_DIVIDER), clocks);
        exit(1);
    }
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

#define PROBE_ADDRESS 0x00ff0010u
#define PROBE_SIZE 16u

typedef struct {
    uint32_t d[8], a[8], pc, usp, instruction_address, opcode, fault_address;
    uint16_t sr;
    uint64_t instructions;
    uint8_t probe[PROBE_SIZE];
} stop_snapshot;

static void snapshot_cpu(const gw_machine *m, stop_snapshot *s)
{
    memcpy(s->d, m->cpu.d, sizeof(s->d));
    memcpy(s->a, m->cpu.a, sizeof(s->a));
    s->pc = m->cpu.pc;
    s->usp = m->cpu.usp;
    s->sr = m->cpu.sr;
    s->instruction_address = m->cpu.instruction_address;
    s->opcode = m->cpu.opcode;
    s->fault_address = m->cpu.fault_address;
    s->instructions = m->instructions;
    memcpy(s->probe, m->ram + (PROBE_ADDRESS & 0xffffu), PROBE_SIZE);
}

/* Assert the uniform stop and the full non-mutation invariant. `family` leads
 * every failure message so a removed branch names the family it belongs to. */
static void check_stop_and_unmutated(const gw_machine *m, const stop_snapshot *b,
                                     uint32_t opcode, uint32_t main_pc,
                                     uint32_t post_fetch_pc,
                                     const char *family, const char *what)
{
    char detail[160];
#define FAM(cond, text) do { if (!(cond)) { \
    snprintf(detail, sizeof(detail), "%s %s: %s", family, what, text); \
    fprintf(stderr, "FAIL: %s (line %d)\n", detail, __LINE__); exit(1); } } while (0)
    FAM(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_STATE, "uniform stop reason");
    FAM(m->cpu.opcode == opcode, "stop carries the faulting opcode");
    FAM(m->cpu.instruction_address == main_pc, "stop carries the faulting instruction address");
    FAM(m->cpu.pc == post_fetch_pc, "post-fetch PC unchanged");
    for (unsigned i = 0; i < 8u; ++i)
        FAM(m->cpu.d[i] == b->d[i], "data register unchanged");
    for (unsigned i = 0; i < 8u; ++i)
        FAM(m->cpu.a[i] == b->a[i], "address register (including A7) unchanged");
    FAM(m->cpu.sr == b->sr, "SR unchanged");
    FAM(m->cpu.usp == b->usp, "USP unchanged");
    FAM(m->instructions == b->instructions, "instruction counter unchanged");
    FAM(memcmp(m->ram + (PROBE_ADDRESS & 0xffffu), b->probe, PROBE_SIZE) == 0,
        "probe memory unchanged");
#undef FAM
}

/* CHK.W D0,D1: D0 low word supplies the bound, D1 low word the compared value. */
static gw_machine *chk_reg_guest(uint32_t dn_value, uint32_t bound, unsigned ccr,
                                 unsigned *main_pc)
{
    guest g;
    g_begin(&g);
    g_move_l_d(&g, 0, bound);
    g_move_l_d(&g, 1, dn_value);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr);
    *main_pc = g.at;
    g_word(&g, 0x4380u); /* CHK.W D0,D1 */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == *main_pc, "CHK register setup ends at the instruction");
    return m;
}

static void chk_in_range_register(void)
{
    unsigned main_pc;
    gw_machine *m = chk_reg_guest(4u, 5u, 0x1du, &main_pc);
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "CHK in-range register retires");
    CHECK(m->cpu.d[1] == 4u, "CHK in-range leaves the destination unchanged");
    ccr_check(&m->cpu, 1, 0, 1, 0, 1, "CHK in-range clears N and keeps X/Z/V/C");
    clocks_check(m->tick - before, 10, "CHK in-range register total");
    gw_destroy(m);
}

static void chk_trap_register(const char *what)
{
    unsigned main_pc;
    gw_machine *m = chk_reg_guest(5u, 4u, 0x1du, &main_pc);
    stop_snapshot before;
    snapshot_cpu(m, &before);
    gw_run_result r = run(m, m->tick + 1);
    CHECK(r.stop_reason == GW_STOP_UNSUPPORTED_STATE, "CHK register trap stops");
    check_stop_and_unmutated(m, &before, 0x4380u, main_pc, main_pc + 2u, "CHK", what);
    gw_destroy(m);
}

static void chk_bound_edges(void)
{
    unsigned main_pc;
    gw_machine *m;

    /* Exact bound is in range. */
    m = chk_reg_guest(4u, 4u, 0x1du, &main_pc);
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "CHK exact bound is in range");
    CHECK(m->cpu.d[1] == 4u, "CHK exact bound leaves the destination unchanged");
    ccr_check(&m->cpu, 1, 0, 1, 0, 1, "CHK exact bound clears N");
    clocks_check(m->tick - before, 10, "CHK exact bound total");
    gw_destroy(m);

    /* One above the bound traps. */
    m = chk_reg_guest(5u, 4u, 0x1du, &main_pc);
    stop_snapshot b;
    snapshot_cpu(m, &b);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "CHK bound-plus-one traps");
    check_stop_and_unmutated(m, &b, 0x4380u, main_pc, main_pc + 2u, "CHK",
                             "bound-plus-one trap");
    gw_destroy(m);

    /* A negative destination (low word 0xFFFF) traps. */
    m = chk_reg_guest(0xffffu, 4u, 0x1du, &main_pc);
    snapshot_cpu(m, &b);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "CHK negative destination traps");
    check_stop_and_unmutated(m, &b, 0x4380u, main_pc, main_pc + 2u, "CHK",
                             "negative-destination trap");
    gw_destroy(m);
}

/* CHK.W #bound,D0 with an even, in-range comparison: 10 + immediate EA (4). */
static void chk_immediate_in_range(void)
{
    guest g;
    g_begin(&g);
    g_move_l_d(&g, 0, 3u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1du);
    unsigned main_pc = g.at;
    g_word(&g, 0x41bcu); /* CHK.W #imm,D0 */
    g_word(&g, 5u);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "CHK immediate setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "CHK immediate in-range retires");
    CHECK(m->cpu.d[0] == 3u, "CHK immediate in-range leaves the destination unchanged");
    ccr_check(&m->cpu, 1, 0, 1, 0, 1, "CHK immediate clears N");
    clocks_check(m->tick - before, 14, "CHK immediate in-range total");
    gw_destroy(m);
}

static void chk_cases(void)
{
    chk_in_range_register();
    chk_immediate_in_range();
    chk_trap_register("value trap");
    chk_bound_edges();
}

/* TRAPV with V clear retires in exactly four clocks and leaves SR byte-identical. */
static void trapv_v_clear(void)
{
    guest g;
    g_begin(&g);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x15u); /* V clear, X/N/Z/C set to prove they survive */
    unsigned main_pc = g.at;
    g_word(&g, 0x4e76u);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "TRAPV V-clear setup ends at the instruction");
    uint16_t sr_before = m->cpu.sr;
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "TRAPV V clear retires");
    CHECK(m->cpu.sr == sr_before, "TRAPV V clear leaves SR byte-identical");
    clocks_check(m->tick - before, 4, "TRAPV V clear total");
    gw_destroy(m);
}

/* TRAPV with V set is the uniform non-mutating stop. */
static void trapv_v_set(const char *what)
{
    guest g;
    g_begin(&g);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x17u); /* V set */
    unsigned main_pc = g.at;
    g_word(&g, 0x4e76u);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "TRAPV V-set setup ends at the instruction");
    stop_snapshot before;
    snapshot_cpu(m, &before);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "TRAPV V set stops");
    check_stop_and_unmutated(m, &before, 0x4e76u, main_pc, main_pc + 2u, "TRAPV", what);
    gw_destroy(m);
}

static void trapv_cases(void)
{
    trapv_v_clear();
    trapv_v_set("V-set trap");
}

/* RTE with a supervisor stacked SR and the given stacked return PC. */
static gw_machine *rte_guest(uint32_t stacked_sr, uint32_t stacked_pc,
                             unsigned *main_pc)
{
    guest g;
    g_begin(&g);
    g_movea_l(&g, 7, 0x00ff2000u);
    *main_pc = g.at;
    g_word(&g, 0x4e73u);
    gw_machine *m = g_load(&g);
    mem_write(m, 0x00ff2000u, 2, stacked_sr);
    mem_write(m, 0x00ff2002u, 4, stacked_pc);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == *main_pc, "RTE setup ends at the instruction");
    CHECK(m->cpu.a[7] == 0x00ff2000u, "RTE setup leaves A7 at the stack");
    return m;
}

/* Odd stacked return PC: address-error refusal after the supervisor check and
 * before A7, SR or PC is written. */
static void rte_odd_pc(const char *what)
{
    unsigned main_pc;
    gw_machine *m = rte_guest(0x2700u, 0x00000511u, &main_pc);
    uint16_t sr_before = m->cpu.sr;
    uint32_t a7_before = m->cpu.a[7];
    uint64_t instructions_before = m->instructions;
    gw_run_result r = run(m, m->tick + 1);
    CHECK(r.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "RTE odd PC stops as unsupported address");
    CHECK(r.fault_address == 0x00000511u, "RTE odd PC fault address is the odd PC");
    CHECK(m->cpu.a[7] == a7_before, "RTE odd PC leaves A7 unchanged");
    CHECK(m->cpu.sr == sr_before, "RTE odd PC leaves SR unchanged");
    CHECK(m->cpu.pc == main_pc + 2u, "RTE odd PC leaves the post-fetch PC unchanged");
    CHECK(m->instructions == instructions_before, "RTE odd PC does not retire");
    (void)what;
    gw_destroy(m);
}

/* Even stacked return PC still returns with the documented 20-clock total. */
static void rte_even_pc(void)
{
    unsigned main_pc;
    gw_machine *m = rte_guest(0x2700u, 0x00000510u, &main_pc);
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "RTE even PC returns");
    CHECK(m->cpu.a[7] == 0x00ff2006u, "RTE even PC advances A7 by 6");
    CHECK(m->cpu.sr == 0x2700u, "RTE even PC installs the stacked SR");
    CHECK(m->cpu.pc == 0x00000510u, "RTE even PC installs the stacked PC");
    clocks_check(m->tick - before, 20, "RTE even PC total");
    (void)main_pc;
    gw_destroy(m);
}

/* A user/trace stacked SR stops as unsupported state before the odd-PC check:
 * the supervisor check keeps precedence. */
static void rte_supervisor_precedence(void)
{
    unsigned main_pc;
    gw_machine *m = rte_guest(0x0000u, 0x00000511u, &main_pc);
    uint16_t sr_before = m->cpu.sr;
    uint32_t a7_before = m->cpu.a[7];
    uint64_t instructions_before = m->instructions;
    gw_run_result r = run(m, m->tick + 1);
    CHECK(r.stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "RTE user/trace SR stops as unsupported state before the odd-PC check");
    CHECK(m->cpu.a[7] == a7_before, "RTE precedence leaves A7 unchanged");
    CHECK(m->cpu.sr == sr_before, "RTE precedence leaves SR unchanged");
    CHECK(m->cpu.pc == main_pc + 2u, "RTE precedence leaves the post-fetch PC unchanged");
    CHECK(m->instructions == instructions_before, "RTE precedence does not retire");
    gw_destroy(m);
}

static void rte_cases(void)
{
    rte_odd_pc("odd return PC");
    rte_even_pc();
    rte_supervisor_precedence();
}

/* CHK.W #imm,D0 trap: destination low word 0xFFFF, immediate bound 0x0001. */
static void chk_immediate_trap(void)
{
    guest g;
    g_begin(&g);
    g_move_l_d(&g, 0, 0xffffu);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1du);
    unsigned main_pc = g.at;
    g_word(&g, 0x41bcu); /* CHK.W #imm,D0 */
    g_word(&g, 0x0001u);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "CHK immediate-trap setup ends at the instruction");
    stop_snapshot before;
    snapshot_cpu(m, &before);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "CHK immediate trap stops");
    check_stop_and_unmutated(m, &before, 0x41bcu, main_pc, main_pc + 4u, "CHK",
                             "immediate-source trap");
    gw_destroy(m);
}

/* DIVU.W D0,D1 with a zero divisor. */
static void divu_zero_matrix(void)
{
    guest g;
    g_begin(&g);
    g_move_l_d(&g, 0, 0x00000000u);
    g_move_l_d(&g, 1, 0x00010002u);
    unsigned main_pc = g.at;
    g_word(&g, 0x82c0u); /* DIVU.W D0,D1 */
    const uint32_t opcode = 0x82c0u;
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "DIVU matrix setup ends at the instruction");
    stop_snapshot before;
    snapshot_cpu(m, &before);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "DIVU zero stops");
    check_stop_and_unmutated(m, &before, opcode, main_pc, main_pc + 2u, "DIVU",
                             "divide-by-zero");
    gw_destroy(m);
}

/* DIVS.W D1,D0 with a zero divisor. */
static void divs_zero_matrix(void)
{
    guest g;
    g_begin(&g);
    g_move_l_d(&g, 0, 0x00010002u); /* dividend D0 */
    g_move_l_d(&g, 1, 0x00000000u); /* divisor D1 */
    unsigned main_pc = g.at;
    g_word(&g, 0x81c1u); /* DIVS.W D1,D0 */
    const uint32_t opcode = 0x81c1u;
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "DIVS matrix setup ends at the instruction");
    stop_snapshot before;
    snapshot_cpu(m, &before);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "DIVS zero stops");
    check_stop_and_unmutated(m, &before, opcode, main_pc, main_pc + 2u, "DIVS",
                             "divide-by-zero");
    gw_destroy(m);
}

/* CHK.W (A0)+,D0 trap: the EA post-increment is the documented partial effect,
 * asserted separately from the strict no-mutation invariant. */
static void chk_postincrement_trap(void)
{
    guest g;
    g_begin(&g);
    g_move_l_d(&g, 0, 0xffffu);       /* D0 low word: negative destination */
    g_movea_l(&g, 0, 0x00ff2000u);    /* A0 source pointer */
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1du);
    unsigned main_pc = g.at;
    g_word(&g, 0x4198u);              /* CHK.W (A0)+,D0 */
    gw_machine *m = g_load(&g);
    mem_write(m, 0x00ff2000u, 2, 4u); /* bound 4 */
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "CHK (An)+ setup ends at the instruction");
    uint32_t d0 = m->cpu.d[0];
    uint16_t sr_before = m->cpu.sr;
    uint64_t instructions_before = m->instructions;
    gw_run_result r = run(m, m->tick + 1);
    CHECK(r.stop_reason == GW_STOP_UNSUPPORTED_STATE, "CHK (An)+ trap stops");
    CHECK(r.opcode == 0x4198u, "CHK (An)+ stop carries the opcode");
    CHECK(r.instruction_address == main_pc, "CHK (An)+ stop carries the instruction address");
    CHECK(m->cpu.a[0] == 0x00ff2002u,
          "CHK (An)+ post-increment is the documented EA side effect");
    CHECK(m->cpu.d[0] == d0, "CHK (An)+ trap leaves the destination unchanged");
    CHECK(m->cpu.sr == sr_before, "CHK (An)+ trap leaves SR unchanged");
    CHECK(m->instructions == instructions_before, "CHK (An)+ trap does not retire");
    gw_destroy(m);
}

/* CHK.W (A0),D0 trap whose operand word lives inside the memory probe region:
 * the stop must not write the bound word's location. Unlike the register and
 * immediate cases, this call site makes check_stop_and_unmutated's memory
 * assertion falsifiable instead of tautological. */
static void chk_memory_source_trap_memory(void)
{
    guest g;
    g_begin(&g);
    g_move_l_d(&g, 0, 0xffffu);       /* D0 low word: negative destination */
    g_movea_l(&g, 0, PROBE_ADDRESS);  /* A0 source pointer inside the probe */
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x1du);
    unsigned main_pc = g.at;
    g_word(&g, 0x4190u);              /* CHK.W (A0),D0 */
    gw_machine *m = g_load(&g);
    mem_write(m, PROBE_ADDRESS, 2, 4u); /* bound 4 lives in the probe region */
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "CHK memory-source setup ends at the instruction");
    uint16_t operand = (uint16_t)(((unsigned)m->ram[PROBE_ADDRESS & 0xffffu] << 8) |
                                  m->ram[(PROBE_ADDRESS + 1u) & 0xffffu]);
    CHECK(operand == 4u, "CHK memory-source operand is present before the trap");
    stop_snapshot before;
    snapshot_cpu(m, &before);
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "CHK memory-source trap stops");
    check_stop_and_unmutated(m, &before, 0x4190u, main_pc, main_pc + 2u, "CHK",
                             "memory-source trap");
    uint16_t after = (uint16_t)(((unsigned)m->ram[PROBE_ADDRESS & 0xffffu] << 8) |
                                m->ram[(PROBE_ADDRESS + 1u) & 0xffffu]);
    CHECK(after == operand, "CHK memory-source trap does not write the operand word");
    gw_destroy(m);
}

static void uniform_stop_matrix(void)
{
    chk_trap_register("matrix register-source trap");
    chk_immediate_trap();
    trapv_v_set("matrix trap");
    divu_zero_matrix();
    divs_zero_matrix();
    chk_postincrement_trap();
    chk_memory_source_trap_memory();
}

int main(void)
{
    chk_cases();
    trapv_cases();
    rte_cases();
    uniform_stop_matrix();
    puts("cpu_exception_path_contract: PASS (CHK, TRAPV, RTE, uniform stop)");
    return 0;
}
