/* SPDX-License-Identifier: MIT
 * Authored control for the Phase 23 register-result families. Every case
 * executes a real instruction through the dispatcher and checks result, CCR and
 * the documented clock total. NEGX is the first family; plans 23-04/05/06 grow
 * this file with the packed-BCD, EXG, ROX, DIVS.W and RTR matrices.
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
    g_word(g, 0x4afcu); /* ILLEGAL closes the guest */
    CHECK(gw_load_rom(m, g->rom, sizeof(g->rom)) == GW_OK, "load authoring guest");
    return m;
}
static void g_run_setup(gw_machine *m, const guest *g)
{
    for (unsigned i = 0; i < g->setup; ++i)
        CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "guest setup step");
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
static uint32_t mem_read(const gw_machine *m, uint32_t address, unsigned size)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < size; ++i)
        v = (v << 8) | m->ram[(address + i) & 0xffffu];
    return v;
}
static void mem_write(gw_machine *m, uint32_t address, unsigned size, uint32_t value)
{
    for (unsigned i = 0; i < size; ++i)
        m->ram[(address + i) & 0xffffu] =
            (uint8_t)(value >> (8u * (size - 1u - i)));
}
static uint32_t size_mask_of(unsigned size)
{
    return size == 1 ? 0xffu : size == 2 ? 0xffffu : UINT32_MAX;
}
static void clocks_check(uint64_t delta, unsigned clocks, const char *what)
{
    if (delta != (uint64_t)clocks * GW_CPU_DIVIDER) {
        fprintf(stderr, "FAIL: %s delta %llu, expected %u clocks\n", what,
                (unsigned long long)(delta / GW_CPU_DIVIDER), clocks);
        exit(1);
    }
}

/* NEGX D0 with the low size bytes of an authored value. */
static void negx_register_case(unsigned sizecode, unsigned size, uint32_t initial,
                               unsigned ccr_in, uint32_t expected,
                               int x, int n, int z, int v, int c,
                               unsigned clocks, const char *what)
{
    guest g;
    unsigned main_pc;
    g_begin(&g);
    g_move_l_d(&g, 0, initial);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x4000u | (sizecode << 6)); /* NEGX.size D0 */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "NEGX register setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "NEGX register executes");
    uint32_t mask = size_mask_of(size);
    uint32_t sign = size == 1 ? 0x80u : size == 2 ? 0x8000u : UINT32_C(0x80000000);
    if ((m->cpu.d[0] & mask) != expected) {
        fprintf(stderr, "FAIL: %s result 0x%x, expected 0x%x\n", what,
                m->cpu.d[0] & mask, expected);
        exit(1);
    }
    if ((n != 0) != ((expected & sign) != 0)) {
        fprintf(stderr, "FAIL: %s N does not match the result sign bit\n", what);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
    clocks_check(m->tick - before, clocks, what);
    gw_destroy(m);
}

/* NEGX.size <ea> for a data-alterable memory mode. `ext` is the extension word
 * for modes 5/6 and the address for mode 7; `long_ext` selects abs.l. */
static void negx_memory_case(unsigned mode, unsigned sizecode, unsigned size,
                             uint32_t a0_init, uint32_t d1_init,
                             uint32_t ext, int long_ext,
                             uint32_t address, uint32_t initial,
                             unsigned ccr_in,
                             uint32_t expected, uint32_t expected_a0,
                             int x, int n, int z, int v, int c,
                             unsigned clocks, const char *what)
{
    guest g;
    unsigned main_pc;
    unsigned reg = mode == 7u ? (long_ext ? 1u : 0u) : 0u;
    g_begin(&g);
    g_move_l_d(&g, 0, 0);
    g_move_l_d(&g, 1, d1_init);
    g_movea_l(&g, 0, a0_init);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x4000u | (sizecode << 6) | (mode << 3) | reg);
    if (mode == 5u || mode == 6u) {
        g_word(&g, ext);
    } else if (mode == 7u) {
        if (long_ext) g_long(&g, ext);
        else g_word(&g, ext);
    }
    gw_machine *m = g_load(&g);
    mem_write(m, address, size, initial);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "NEGX memory setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "NEGX memory executes");
    uint32_t got = mem_read(m, address, size);
    uint32_t sign = size == 1 ? 0x80u : size == 2 ? 0x8000u : UINT32_C(0x80000000);
    if (got != expected) {
        fprintf(stderr, "FAIL: %s memory 0x%x, expected 0x%x\n", what, got, expected);
        exit(1);
    }
    if ((n != 0) != ((expected & sign) != 0)) {
        fprintf(stderr, "FAIL: %s N does not match the result sign bit\n", what);
        exit(1);
    }
    if (m->cpu.a[0] != expected_a0) {
        fprintf(stderr, "FAIL: %s A0 0x%08x, expected 0x%08x\n", what,
                m->cpu.a[0], expected_a0);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
    clocks_check(m->tick - before, clocks, what);
    gw_destroy(m);
}

/* Byte/word/long register forms, including the X=0/X=1 zero boundary, the
 * 0xff boundary and the most-negative overflow that sets V. */
static void negx_register_matrix(void)
{
    negx_register_case(0, 1, 0x00u, 0x04u, 0x00u, 0, 0, 1, 0, 0, 4,
                       "NEGX.B D0 0x00 X=0 old-Z=1");
    negx_register_case(0, 1, 0x00u, 0x14u, 0xffu, 1, 1, 0, 0, 1, 4,
                       "NEGX.B D0 0x00 X=1 old-Z=1");
    negx_register_case(0, 1, 0xffu, 0x00u, 0x01u, 1, 0, 0, 0, 1, 4,
                       "NEGX.B D0 0xff X=0");
    negx_register_case(0, 1, 0xffu, 0x10u, 0x00u, 1, 0, 0, 0, 1, 4,
                       "NEGX.B D0 0xff X=1 old-Z=0");
    negx_register_case(0, 1, 0xffu, 0x14u, 0x00u, 1, 0, 1, 0, 1, 4,
                       "NEGX.B D0 0xff X=1 old-Z=1");
    negx_register_case(1, 2, 0x0001u, 0x10u, 0xfffeu, 1, 1, 0, 0, 1, 4,
                       "NEGX.W D0 0x0001 X=1");
    negx_register_case(1, 2, 0x8000u, 0x00u, 0x8000u, 1, 1, 0, 1, 1, 4,
                       "NEGX.W D0 0x8000 most-negative overflow");
    negx_register_case(2, 4, 0x00000001u, 0x10u, 0xfffffffeu, 1, 1, 0, 0, 1, 6,
                       "NEGX.L D0 0x00000001 X=1");
    negx_register_case(2, 4, 0x80000000u, 0x00u, 0x80000000u, 1, 1, 0, 1, 1, 6,
                       "NEGX.L D0 0x80000000 most-negative overflow");
    /* CR-01: 0 - 0xFFFFFFFF - 1 wraps the 32-bit subtract; the borrow must
     * still be 1, so X = C = 1 and the result is zero. The unfixed alu_x
     * computed sub in 32 bits (sub = 0), yielding C = X = 0. */
    negx_register_case(2, 4, 0xffffffffu, 0x10u, 0x00000000u, 1, 0, 0, 0, 1, 6,
                       "NEGX.L D0 0xFFFFFFFF X=1 borrows");
}

/* Byte memory matrix: 0 - 0x01 - X(1) = 0xfe, X=C=N=1, V=0, Z=0. */
static void negx_memory_byte(void)
{
    negx_memory_case(2, 0, 1, 0x00ff1000u, 0, 0, 0, 0x00ff1000u, 0x01u, 0x10u,
                     0xfeu, 0x00ff1000u, 1, 1, 0, 0, 1, 12, "NEGX.B (An)");
    negx_memory_case(3, 0, 1, 0x00ff1000u, 0, 0, 0, 0x00ff1000u, 0x01u, 0x10u,
                     0xfeu, 0x00ff1001u, 1, 1, 0, 0, 1, 12, "NEGX.B (An)+");
    negx_memory_case(4, 0, 1, 0x00ff1001u, 0, 0, 0, 0x00ff1000u, 0x01u, 0x10u,
                     0xfeu, 0x00ff1000u, 1, 1, 0, 0, 1, 14, "NEGX.B -(An)");
    negx_memory_case(5, 0, 1, 0x00ff1000u, 0, 0x0100u, 0, 0x00ff1100u, 0x01u, 0x10u,
                     0xfeu, 0x00ff1000u, 1, 1, 0, 0, 1, 16, "NEGX.B d16(An)");
    negx_memory_case(6, 0, 1, 0x00ff1000u, 0x00000100u, 0x1080u, 0,
                     0x00ff1080u, 0x01u, 0x10u,
                     0xfeu, 0x00ff1000u, 1, 1, 0, 0, 1, 18, "NEGX.B d8(An,Xn)");
    negx_memory_case(7, 0, 1, 0x00ff1000u, 0, 0xf000u, 0, 0xfffff000u, 0x01u, 0x10u,
                     0xfeu, 0x00ff1000u, 1, 1, 0, 0, 1, 16, "NEGX.B abs.w");
    negx_memory_case(7, 0, 1, 0x00ff1000u, 0, 0x00ff2000u, 1, 0x00ff2000u, 0x01u, 0x10u,
                     0xfeu, 0x00ff1000u, 1, 1, 0, 0, 1, 20, "NEGX.B abs.l");
}

/* Word memory matrix: 0 - 0x0001 - X(1) = 0xfffe. */
static void negx_memory_word(void)
{
    negx_memory_case(2, 1, 2, 0x00ff1000u, 0, 0, 0, 0x00ff1000u, 0x0001u, 0x10u,
                     0xfffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 12, "NEGX.W (An)");
    negx_memory_case(3, 1, 2, 0x00ff1000u, 0, 0, 0, 0x00ff1000u, 0x0001u, 0x10u,
                     0xfffeu, 0x00ff1002u, 1, 1, 0, 0, 1, 12, "NEGX.W (An)+");
    negx_memory_case(4, 1, 2, 0x00ff1002u, 0, 0, 0, 0x00ff1000u, 0x0001u, 0x10u,
                     0xfffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 14, "NEGX.W -(An)");
    negx_memory_case(5, 1, 2, 0x00ff1000u, 0, 0x0100u, 0, 0x00ff1100u, 0x0001u, 0x10u,
                     0xfffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 16, "NEGX.W d16(An)");
    negx_memory_case(6, 1, 2, 0x00ff1000u, 0x00000100u, 0x1080u, 0,
                     0x00ff1080u, 0x0001u, 0x10u,
                     0xfffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 18, "NEGX.W d8(An,Xn)");
    negx_memory_case(7, 1, 2, 0x00ff1000u, 0, 0xf000u, 0, 0xfffff000u, 0x0001u, 0x10u,
                     0xfffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 16, "NEGX.W abs.w");
    negx_memory_case(7, 1, 2, 0x00ff1000u, 0, 0x00ff2000u, 1, 0x00ff2000u, 0x0001u, 0x10u,
                     0xfffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 20, "NEGX.W abs.l");
}

/* Long memory matrix: 0 - 0x00000001 - X(1) = 0xfffffffe; the documented long
 * total adds the extra long transfer to the table EA time. */
static void negx_memory_long(void)
{
    negx_memory_case(2, 2, 4, 0x00ff1000u, 0, 0, 0, 0x00ff1000u, 0x00000001u, 0x10u,
                     0xfffffffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 20, "NEGX.L (An)");
    /* CR-01 through the memory compute path: same wrapped-borrow operand. */
    negx_memory_case(2, 2, 4, 0x00ff1000u, 0, 0, 0, 0x00ff1000u, 0xffffffffu, 0x10u,
                     0x00000000u, 0x00ff1000u, 1, 0, 0, 0, 1, 20,
                     "NEGX.L (An) 0xFFFFFFFF X=1 borrows");
    negx_memory_case(3, 2, 4, 0x00ff1000u, 0, 0, 0, 0x00ff1000u, 0x00000001u, 0x10u,
                     0xfffffffeu, 0x00ff1004u, 1, 1, 0, 0, 1, 20, "NEGX.L (An)+");
    negx_memory_case(4, 2, 4, 0x00ff1004u, 0, 0, 0, 0x00ff1000u, 0x00000001u, 0x10u,
                     0xfffffffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 22, "NEGX.L -(An)");
    negx_memory_case(5, 2, 4, 0x00ff1000u, 0, 0x0100u, 0, 0x00ff1100u, 0x00000001u, 0x10u,
                     0xfffffffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 24, "NEGX.L d16(An)");
    negx_memory_case(6, 2, 4, 0x00ff1000u, 0x00000100u, 0x1080u, 0,
                     0x00ff1080u, 0x00000001u, 0x10u,
                     0xfffffffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 26, "NEGX.L d8(An,Xn)");
    negx_memory_case(7, 2, 4, 0x00ff1000u, 0, 0xf000u, 0, 0xfffff000u, 0x00000001u, 0x10u,
                     0xfffffffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 24, "NEGX.L abs.w");
    negx_memory_case(7, 2, 4, 0x00ff1000u, 0, 0x00ff2000u, 1, 0x00ff2000u, 0x00000001u, 0x10u,
                     0xfffffffeu, 0x00ff1000u, 1, 1, 0, 0, 1, 28, "NEGX.L abs.l");
}

/* ABCD.reg is 0xC1xx, SBCD.reg is 0x81xx: the low three bits are the source
 * data register and bits 11-9 the destination. */
static unsigned bcd_reg_opcode(unsigned dst, unsigned src, int subtract)
{
    return (subtract ? 0x8100u : 0xc100u) | (dst << 9) | src;
}

/* ABCD/SBCD register form. Both registers are preloaded with a high marker byte
 * so the case also proves only the low byte of the destination moves. */
static void bcd_reg_case(unsigned dst, unsigned src, int subtract,
                         unsigned dst_init, unsigned src_init,
                         unsigned ccr_in, uint8_t expected,
                         int x, int n, int z, int v, int c,
                         unsigned clocks, const char *what)
{
    guest g;
    unsigned main_pc;
    g_begin(&g);
    g_move_l_d(&g, dst, 0x0000aa00u | dst_init);
    if (src != dst) g_move_l_d(&g, src, 0x0000bb00u | src_init);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, bcd_reg_opcode(dst, src, subtract));
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "BCD register setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, what);
    if ((uint8_t)(m->cpu.d[dst] & 0xffu) != expected) {
        fprintf(stderr, "FAIL: %s result 0x%02x, expected 0x%02x\n", what,
                (unsigned)(m->cpu.d[dst] & 0xffu), (unsigned)expected);
        exit(1);
    }
    if ((m->cpu.d[dst] & UINT32_C(0xffffff00)) != UINT32_C(0x0000aa00)) {
        fprintf(stderr, "FAIL: %s clobbered the destination high bytes\n", what);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
    clocks_check(m->tick - before, clocks, what);
    gw_destroy(m);
}

/* NBCD register form (0x4800 | reg). */
static void nbcd_reg_case(unsigned reg, unsigned init, unsigned ccr_in,
                          uint8_t expected, int x, int n, int z, int v, int c,
                          unsigned clocks, const char *what)
{
    guest g;
    unsigned main_pc;
    g_begin(&g);
    g_move_l_d(&g, reg, 0x0000aa00u | init);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x4800u | reg);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "NBCD register setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "NBCD register executes");
    if ((uint8_t)(m->cpu.d[reg] & 0xffu) != expected) {
        fprintf(stderr, "FAIL: %s result 0x%02x, expected 0x%02x\n", what,
                (unsigned)(m->cpu.d[reg] & 0xffu), (unsigned)expected);
        exit(1);
    }
    if ((m->cpu.d[reg] & UINT32_C(0xffffff00)) != UINT32_C(0x0000aa00)) {
        fprintf(stderr, "FAIL: %s clobbered the register high bytes\n", what);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
    clocks_check(m->tick - before, clocks, what);
    gw_destroy(m);
}

/* NBCD.B <ea>: byte-only unary memory form. `ext` is the extension word for
 * modes 5/6 and the address for mode 7; `long_ext` selects abs.l. */
static void nbcd_memory_case(unsigned mode, uint32_t a0_init, uint32_t ext,
                             int long_ext, uint32_t address, uint32_t initial,
                             unsigned ccr_in, uint32_t expected,
                             uint32_t expected_a0,
                             int x, int n, int z, int v, int c,
                             unsigned clocks, const char *what)
{
    guest g;
    unsigned main_pc;
    unsigned reg = mode == 7u ? (long_ext ? 1u : 0u) : 0u;
    g_begin(&g);
    g_movea_l(&g, 0, a0_init);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x4800u | (mode << 3) | reg);
    if (mode == 5u || mode == 6u) {
        g_word(&g, ext);
    } else if (mode == 7u) {
        if (long_ext) g_long(&g, ext);
        else g_word(&g, ext);
    }
    gw_machine *m = g_load(&g);
    mem_write(m, address, 1, initial);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "NBCD memory setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "NBCD memory executes");
    uint32_t got = mem_read(m, address, 1);
    if (got != expected) {
        fprintf(stderr, "FAIL: %s memory 0x%02x, expected 0x%02x\n", what,
                got, expected);
        exit(1);
    }
    if (m->cpu.a[0] != expected_a0) {
        fprintf(stderr, "FAIL: %s A0 0x%08x, expected 0x%08x\n", what,
                m->cpu.a[0], expected_a0);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
    clocks_check(m->tick - before, clocks, what);
    gw_destroy(m);
}

/* ABCD/SBCD register matrix: the plan's edge cases, one invalid-nibble pair per
 * family, and the self-alias case that doubles the old low byte. */
static void bcd_register_matrix(void)
{
    bcd_reg_case(3, 1, 0, 0x4du, 0x4du, 0x10u, 0x01u, 1, 0, 0, 0, 1, 6,
                 "ABCD.B D1,D3 0x4d+0x4d X=1");
    bcd_reg_case(3, 1, 1, 0xb2u, 0xadu, 0x00u, 0xffu, 1, 1, 0, 0, 1, 6,
                 "SBCD.B D1,D3 0xb2-0xad X=0");
    bcd_reg_case(0, 0, 0, 0x4du, 0x4du, 0x10u, 0x01u, 1, 0, 0, 0, 1, 6,
                 "ABCD.B D0,D0 self-alias 0x4d+0x4d X=1");
    bcd_reg_case(3, 1, 0, 0x0au, 0x0fu, 0x00u, 0x1fu, 0, 0, 0, 0, 0, 6,
                 "ABCD.B D1,D3 invalid nibbles 0x0a+0x0f X=0");
    bcd_reg_case(3, 1, 1, 0x0au, 0x0fu, 0x00u, 0x95u, 1, 1, 0, 0, 1, 6,
                 "SBCD.B D1,D3 invalid nibbles 0x0a-0x0f X=0");
}

/* NBCD register matrix: the plan's zero/Z case plus the 0x99 and 0xff edges. */
static void bcd_nbcd_register_matrix(void)
{
    nbcd_reg_case(3, 0x00u, 0x04u, 0x00u, 0, 0, 1, 0, 0, 6,
                  "NBCD.B D3 0x00 X=0 old-Z=1");
    nbcd_reg_case(3, 0x99u, 0x00u, 0x01u, 1, 0, 0, 0, 1, 6,
                  "NBCD.B D3 0x99 X=0");
    nbcd_reg_case(3, 0xffu, 0x00u, 0x9bu, 1, 1, 0, 0, 1, 6,
                  "NBCD.B D3 0xff X=0");
}

/* NBCD unary memory matrix: byte step and 8+EA clocks. */
static void bcd_nbcd_memory_matrix(void)
{
    nbcd_memory_case(2, 0x00ff1000u, 0, 0, 0x00ff1000u, 0x00u, 0x04u,
                     0x00u, 0x00ff1000u, 0, 0, 1, 0, 0, 12, "NBCD.B (A0) 0x00");
    nbcd_memory_case(3, 0x00ff1000u, 0, 0, 0x00ff1000u, 0x01u, 0x10u,
                     0x98u, 0x00ff1001u, 1, 1, 0, 0, 1, 12, "NBCD.B (A0)+ 0x01 X=1");
    nbcd_memory_case(5, 0x00ff1000u, 0x0100u, 0, 0x00ff1100u, 0x00u, 0x04u,
                     0x00u, 0x00ff1000u, 0, 0, 1, 0, 0, 16, "NBCD.B d16(A0) 0x00");
    nbcd_memory_case(7, 0x00ff1000u, 0xf000u, 0, 0xfffff000u, 0x99u, 0x00u,
                     0x01u, 0x00ff1000u, 1, 0, 0, 0, 1, 16, "NBCD.B abs.w 0x99");
}

/* Binary-adjust transcription guard for the exhaustive instruction section.
 * It is written as a separate expression (the low-digit correction is decided
 * from the two nibbles, the decimal carry from the adjusted high digit) and
 * shares no code with bcd_add/bcd_sub/nbcd, but it is the same algebra as the
 * core, so it guards transcription rather than re-deriving the rule. */
static uint8_t ref_bcd_add2(uint8_t dst, uint8_t src, int x_in, int *x_out)
{
    int bin = (int)dst + (int)src + x_in;
    int low_sum = (dst & 0x0f) + (src & 0x0f) + x_in;
    int adj = bin + ((low_sum > 9) ? 6 : 0);
    int carry_high = (adj >> 4) > 9;
    *x_out = carry_high;
    return (uint8_t)((adj + (carry_high ? 0x60 : 0)) & 0xff);
}

static uint8_t ref_bcd_sub2(uint8_t dst, uint8_t src, int x_in, int *x_out)
{
    int low_diff = (dst & 0x0f) - (src & 0x0f) - x_in;
    int borrow_low = low_diff < 0;
    int high_diff = (dst >> 4) - (src >> 4) - (borrow_low ? 1 : 0);
    int borrow_high = high_diff < 0;
    int res = (int)dst - (int)src - x_in -
              (borrow_low ? 6 : 0) - (borrow_high ? 0x60 : 0);
    *x_out = (res < 0) ? 1 : 0;
    return (uint8_t)(unsigned)res;
}

static uint8_t ref_nbcd2(uint8_t dst, int x_in, int *x_out)
{
    return ref_bcd_sub2(0x00u, dst, x_in, x_out);
}

/* One machine per form, with the instruction at the reset entry (0x200) and an
 * ILLEGAL immediately after it. Cases reset only registers, SR, PC and the
 * operand bytes; the ROM is loaded once. */
static gw_machine *bcd_probe_machine(unsigned op)
{
    guest g;
    g_begin(&g);
    g_word(&g, op);
    g_word(&g, 0x4afcu); /* ILLEGAL */
    return g_load(&g);
}

static void bcd_expect(const gw_machine *m, unsigned result_reg, uint8_t want,
                       int x, int n, int z, int v, int c, const char *what)
{
    if ((uint8_t)(m->cpu.d[result_reg] & 0xffu) != want) {
        fprintf(stderr, "FAIL: %s result 0x%02x, expected 0x%02x\n", what,
                (unsigned)(m->cpu.d[result_reg] & 0xffu), (unsigned)want);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
}

/* Exhaustive register ABCD.B/SBCD.B over 256 x 256 x X, both old Z values, and
 * exhaustive NBCD.B over 256 x X. Every case asserts result, X, C, Z, N and V
 * against the transcription guard, and rejects the unreachable N/V classes. */
static void bcd_exhaustive_instruction(void)
{
    gw_machine *m = bcd_probe_machine(bcd_reg_opcode(3, 1, 0));
    for (unsigned d = 0; d < 256u; ++d) {
        for (unsigned s = 0; s < 256u; ++s) {
            for (int x = 0; x < 2; ++x) {
                for (int z = 0; z < 2; ++z) {
                    int carry;
                    uint8_t want = ref_bcd_add2((uint8_t)d, (uint8_t)s, x, &carry);
                    uint8_t binary = (uint8_t)(d + s + (unsigned)x);
                    int n = (want & 0x80u) != 0;
                    int v = (binary & 0x80u) == 0 && (want & 0x80u) != 0;
                    int wz = z && want == 0;
                    m->cpu.d[3] = UINT32_C(0x0000aa00) | d;
                    m->cpu.d[1] = UINT32_C(0x0000bb00) | s;
                    m->cpu.sr = (uint16_t)(0x2700u | (x ? 0x10u : 0u) |
                                           (z ? 0x04u : 0u));
                    m->cpu.pc = 0x200u;
                    uint64_t before = m->tick;
                    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET,
                          "exhaustive ABCD.B step");
                    bcd_expect(m, 3, want, carry, n, wz, v, carry,
                               "exhaustive ABCD.B");
                    /* Read the model's actual SR: the ABCD class (N=0,V=1) is
                     * unreachable, so a divergence here is a real defect. */
                    CHECK(!((m->cpu.sr & 0x8u) == 0 && (m->cpu.sr & 0x2u) != 0),
                          "ABCD never reaches (N=0,V=1)");
                }
            }
        }
    }
    gw_destroy(m);

    m = bcd_probe_machine(bcd_reg_opcode(3, 1, 1));
    for (unsigned d = 0; d < 256u; ++d) {
        for (unsigned s = 0; s < 256u; ++s) {
            for (int x = 0; x < 2; ++x) {
                for (int z = 0; z < 2; ++z) {
                    int carry;
                    uint8_t want = ref_bcd_sub2((uint8_t)d, (uint8_t)s, x, &carry);
                    uint8_t binary = (uint8_t)(d - s - (unsigned)x);
                    int n = (want & 0x80u) != 0;
                    int v = (binary & 0x80u) != 0 && (want & 0x80u) == 0;
                    int wz = z && want == 0;
                    m->cpu.d[3] = UINT32_C(0x0000aa00) | d;
                    m->cpu.d[1] = UINT32_C(0x0000bb00) | s;
                    m->cpu.sr = (uint16_t)(0x2700u | (x ? 0x10u : 0u) |
                                           (z ? 0x04u : 0u));
                    m->cpu.pc = 0x200u;
                    uint64_t before = m->tick;
                    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET,
                          "exhaustive SBCD.B step");
                    bcd_expect(m, 3, want, carry, n, wz, v, carry,
                               "exhaustive SBCD.B");
                    CHECK(!((m->cpu.sr & 0x8u) != 0 && (m->cpu.sr & 0x2u) != 0),
                          "SBCD never reaches (N=1,V=1)");
                }
            }
        }
    }
    gw_destroy(m);

    m = bcd_probe_machine(0x4800u | 3u); /* NBCD.B D3 */
    for (unsigned d = 0; d < 256u; ++d) {
        for (int x = 0; x < 2; ++x) {
            for (int z = 0; z < 2; ++z) {
                int carry;
                uint8_t want = ref_nbcd2((uint8_t)d, x, &carry);
                uint8_t binary = (uint8_t)(0u - d - (unsigned)x);
                int n = (want & 0x80u) != 0;
                int v = (binary & 0x80u) != 0 && (want & 0x80u) == 0;
                int wz = z && want == 0;
                m->cpu.d[3] = UINT32_C(0x0000aa00) | d;
                m->cpu.sr = (uint16_t)(0x2700u | (x ? 0x10u : 0u) |
                                       (z ? 0x04u : 0u));
                m->cpu.pc = 0x200u;
                uint64_t before = m->tick;
                CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET,
                      "exhaustive NBCD.B step");
                bcd_expect(m, 3, want, carry, n, wz, v, carry,
                           "exhaustive NBCD.B");
                CHECK(!((m->cpu.sr & 0x8u) != 0 && (m->cpu.sr & 0x2u) != 0),
                      "NBCD never reaches (N=1,V=1)");
            }
        }
    }
    gw_destroy(m);
}

/* Explicit boundary pairs for the instruction path: 0x00, 0x99 and 0xFF with
 * X=0 and X=1, plus one invalid-nibble pair per family. The exhaustive loop
 * covers these too, but the named cases keep the manual boundary visible. */
static void bcd_boundary_pairs(void)
{
    static const uint8_t pairs[][2] = {
        {0x00u, 0x00u}, {0x99u, 0x99u}, {0xffu, 0xffu}, {0x0au, 0x0fu}
    };
    gw_machine *m = bcd_probe_machine(bcd_reg_opcode(3, 1, 0));
    for (unsigned p = 0; p < 4u; ++p) {
        for (int x = 0; x < 2; ++x) {
            int carry;
            uint8_t want = ref_bcd_add2(pairs[p][0], pairs[p][1], x, &carry);
            uint8_t binary = (uint8_t)(pairs[p][0] + pairs[p][1] + (unsigned)x);
            int v = (binary & 0x80u) == 0 && (want & 0x80u) != 0;
            m->cpu.d[3] = 0x0000aa00u | pairs[p][0];
            m->cpu.d[1] = 0x0000bb00u | pairs[p][1];
            m->cpu.sr = (uint16_t)(0x2700u | (x ? 0x10u : 0u));
            m->cpu.pc = 0x200u;
            uint64_t before = m->tick;
            CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET,
                  "ABCD boundary step");
            bcd_expect(m, 3, want, carry, (want & 0x80u) != 0, 0, v, carry,
                       "ABCD boundary pair");
        }
    }
    gw_destroy(m);

    m = bcd_probe_machine(bcd_reg_opcode(3, 1, 1));
    for (unsigned p = 0; p < 4u; ++p) {
        for (int x = 0; x < 2; ++x) {
            int carry;
            uint8_t want = ref_bcd_sub2(pairs[p][0], pairs[p][1], x, &carry);
            uint8_t binary = (uint8_t)(pairs[p][0] - pairs[p][1] - (unsigned)x);
            int v = (binary & 0x80u) != 0 && (want & 0x80u) == 0;
            m->cpu.d[3] = 0x0000aa00u | pairs[p][0];
            m->cpu.d[1] = 0x0000bb00u | pairs[p][1];
            m->cpu.sr = (uint16_t)(0x2700u | (x ? 0x10u : 0u));
            m->cpu.pc = 0x200u;
            uint64_t before = m->tick;
            CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET,
                  "SBCD boundary step");
            bcd_expect(m, 3, want, carry, (want & 0x80u) != 0, 0, v, carry,
                       "SBCD boundary pair");
        }
    }
    gw_destroy(m);
}

/* EXG forms: D-D (0xC140), A-A (0xC148), D-A (0xC188). Both registers carry a
 * full 32-bit pattern so the case proves the whole register moves, and the CCR
 * is captured before the instruction to prove it is unchanged bit for bit. */
static void exg_case(unsigned form, unsigned r1, unsigned r2,
                     uint32_t v1, uint32_t v2, unsigned ccr_in,
                     const char *what)
{
    guest g;
    unsigned main_pc, op;
    g_begin(&g);
    if (form == 1u) {
        g_movea_l(&g, r1, v1);
        g_movea_l(&g, r2, v2);
    } else if (form == 2u) {
        g_move_l_d(&g, r1, v1);
        g_movea_l(&g, r2, v2);
    } else {
        g_move_l_d(&g, r1, v1);
        g_move_l_d(&g, r2, v2);
    }
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    op = (form == 1u ? 0xc148u : form == 2u ? 0xc188u : 0xc140u) |
         (r1 << 9) | r2;
    g_word(&g, op);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "EXG setup ends at the instruction");
    uint16_t sr_before = m->cpu.sr;
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "EXG executes");
    uint32_t got1 = form == 1u ? m->cpu.a[r1] : m->cpu.d[r1];
    uint32_t got2 = form == 0u ? m->cpu.d[r2] : m->cpu.a[r2];
    if (got1 != v2 || got2 != v1) {
        fprintf(stderr, "FAIL: %s swapped 0x%08x/0x%08x, expected 0x%08x/0x%08x\n",
                what, got1, got2, v2, v1);
        exit(1);
    }
    if (m->cpu.sr != sr_before) {
        fprintf(stderr, "FAIL: %s changed the CCR\n", what);
        exit(1);
    }
    clocks_check(m->tick - before, 6, what);
    gw_destroy(m);
}

static void exg_matrix(void)
{
    exg_case(0, 0, 1, 0x12345678u, 0x9abcdef0u, 0x1du, "EXG DD D0,D1");
    exg_case(1, 0, 2, 0x00ff1000u, 0xdeadbeefu, 0x15u, "EXG AA A0,A2");
    exg_case(2, 2, 0, 0x0badf00du, 0xfffff000u, 0x00u, "EXG DA D2,A0");
}

/* Independent ROX reference: the masked operand and X form one
 * (bits+1)-bit value that rotates by count mod (bits+1). The new X is the bit
 * that landed at position 0, and C equals the new X. Shares no code with
 * rox_execute. */
static uint32_t ref_rox(uint32_t value, unsigned size, unsigned count, int left,
                        int x_in, int *x_out)
{
    unsigned bits = (size == 1 ? 8u : size == 2 ? 16u : 32u) + 1u;
    unsigned n = count % bits;
    uint64_t mask = ((uint64_t)1u << bits) - 1u;
    uint64_t v = ((uint64_t)(value & size_mask_of(size)) << 1) |
                 (x_in ? 1u : 0u);
    uint64_t w = left ? ((v << n) | (v >> (bits - n)))
                      : ((v >> n) | (v << (bits - n)));
    w &= mask;
    *x_out = (int)(w & 1u);
    return (uint32_t)((w >> 1) & size_mask_of(size));
}

/* Register ROX opcode: destination D1, count from D0 when reg_count is set,
 * otherwise the 3-bit immediate in bits 11-9 (0 encodes 8 in this core). */
static unsigned rox_reg_op(unsigned left, unsigned sizecode, int reg_count,
                           unsigned count_field)
{
    unsigned op = 0xe000u | (left ? 0x100u : 0u) | (sizecode << 6) |
                  (2u << 3) | 1u;
    if (reg_count) op |= 0x20u;
    else op |= (count_field & 7u) << 9;
    return op;
}

/* ROXL/ROXR register form checked against the independent reference. */
static void rox_reg_case(unsigned left, unsigned sizecode, unsigned size,
                         int reg_count, unsigned count_field, uint32_t d0_value,
                         uint32_t init, unsigned ccr_in, const char *what)
{
    guest g;
    unsigned main_pc;
    uint32_t mask = size_mask_of(size);
    uint32_t sign = size == 1 ? 0x80u : size == 2 ? 0x8000u : UINT32_C(0x80000000);
    uint32_t base = size == 1 ? UINT32_C(0xaaaaaa00)
                  : size == 2 ? UINT32_C(0xaaaa0000) : 0u;
    unsigned count = reg_count ? (d0_value & 63u)
                               : (count_field == 0 ? 8u : count_field);
    int x_in = (ccr_in & 0x10u) != 0;
    int x_out = 0;
    uint32_t expected = ref_rox(init, size, count, (int)left, x_in, &x_out);
    uint32_t full = base | (init & mask);
    g_begin(&g);
    if (reg_count) g_move_l_d(&g, 0, d0_value);
    g_move_l_d(&g, 1, full);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, rox_reg_op(left, sizecode, reg_count, count_field));
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "ROX register setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "ROX register executes");
    if ((m->cpu.d[1] & mask) != expected) {
        fprintf(stderr, "FAIL: %s result 0x%x, expected 0x%x\n", what,
                m->cpu.d[1] & mask, expected);
        exit(1);
    }
    if ((m->cpu.d[1] & ~mask) != base) {
        fprintf(stderr, "FAIL: %s clobbered the high bytes\n", what);
        exit(1);
    }
    ccr_check(&m->cpu, x_out, (expected & sign) != 0, expected == 0, 0, x_out,
              what);
    clocks_check(m->tick - before, (size == 4 ? 8u : 6u) + 2u * count, what);
    gw_destroy(m);
}

/* Every direction, size and count of the plan; count 0 and 63 use a register
 * count and count 1 uses the immediate form. */
static void rox_register_matrix(void)
{
    static const unsigned counts[4] = {0u, 1u, 8u, 63u};
    static const uint32_t inits[3] = {0x80u, 0x1234u, 0x12345678u};
    static const unsigned sizecodes[3] = {0u, 1u, 2u};
    static const unsigned sizes[3] = {1u, 2u, 4u};
    static const char suffix[3] = {'b', 'w', 'l'};
    for (unsigned left = 0; left < 2u; ++left) {
        for (unsigned si = 0; si < 3u; ++si) {
            for (unsigned ci = 0; ci < 4u; ++ci) {
                unsigned count = counts[ci];
                int reg_count = count != 1u;
                unsigned ccr_in = (ci & 1u) ? 0x10u : 0x07u;
                char what[64];
                snprintf(what, sizeof(what), "ROX %s.%c count %u",
                         left ? "ROXL" : "ROXR", suffix[si], count);
                rox_reg_case(left, sizecodes[si], sizes[si], reg_count,
                             reg_count ? 0u : 1u, count, inits[si], ccr_in,
                             what);
            }
        }
    }
}

/* The decisive count-0 case: a register count of zero with X=1 must leave the
 * operand unchanged and report C=1. The non-ROX shift count-0 path leaves
 * carry = 0 and would report C=0 here. */
static void rox_count_zero_edge(void)
{
    guest g;
    unsigned main_pc;
    g_begin(&g);
    g_move_l_d(&g, 0, 0);                 /* register count = 0 */
    g_move_l_d(&g, 1, 0x00000080u);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, 0x10u);                 /* X = 1 */
    main_pc = g.at;
    g_word(&g, 0xe131u);                  /* ROXL.B D0,D1 */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "ROX count-0 edge setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "ROX count-0 executes");
    if (m->cpu.d[1] != 0x00000080u) {
        fprintf(stderr, "FAIL: ROX count 0 changed the operand to 0x%08x\n",
                m->cpu.d[1]);
        exit(1);
    }
    ccr_check(&m->cpu, 1, 1, 0, 0, 1, "ROX count 0 C=X");
    CHECK((m->cpu.sr & 1u) != 0, "ROX count 0 keeps C = X (old path clears C)");
    clocks_check(m->tick - before, 6, "ROX count 0");
    gw_destroy(m);
}

/* ROX word memory: (A0) or (A0)+, count fixed at 1, 8 + EA clocks. */
static void rox_memory_case(unsigned op, unsigned mode, uint32_t a0_init,
                            uint32_t initial, unsigned ccr_in, int left,
                            unsigned clocks, const char *what)
{
    guest g;
    unsigned main_pc;
    int x_in = (ccr_in & 0x10u) != 0;
    int x_out = 0;
    uint32_t expected = ref_rox(initial, 2, 1, left, x_in, &x_out);
    g_begin(&g);
    g_movea_l(&g, 0, a0_init);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, op | (mode << 3));
    gw_machine *m = g_load(&g);
    mem_write(m, a0_init, 2, initial);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "ROX memory setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "ROX memory executes");
    uint32_t got = mem_read(m, a0_init, 2);
    if (got != expected) {
        fprintf(stderr, "FAIL: %s memory 0x%04x, expected 0x%04x\n", what, got,
                expected);
        exit(1);
    }
    ccr_check(&m->cpu, x_out, (expected & 0x8000u) != 0, expected == 0, 0, x_out,
              what);
    clocks_check(m->tick - before, clocks, what);
    gw_destroy(m);
}

static void rox_memory_matrix(void)
{
    rox_memory_case(0xe5d0u, 2, 0x00ff1000u, 0x8001u, 0x00u, 1, 12,
                    "ROX ROXL.W (A0)");
    rox_memory_case(0xe4d0u, 2, 0x00ff1000u, 0x0001u, 0x10u, 0, 12,
                    "ROX ROXR.W (A0)");
    rox_memory_case(0xe5d0u, 3, 0x00ff1000u, 0x8001u, 0x00u, 1, 12,
                    "ROX ROXL.W (A0)+");
}

/* RTR: stack word at SP and return long at SP+2. The upper SR must survive and
 * only the low five CCR bits may change. sr_in keeps S set and T clear. */
static void rtr_case(uint32_t sp, unsigned stacked_ccr, uint32_t ret_pc,
                     uint16_t sr_in, const char *what)
{
    guest g;
    g_begin(&g);
    g_word(&g, 0x4e77u);
    g_word(&g, 0x4afcu); /* ILLEGAL closes the guest if control ever reaches it */
    gw_machine *m = g_load(&g);
    mem_write(m, sp, 2, stacked_ccr);
    mem_write(m, sp + 2u, 4, ret_pc);
    m->cpu.a[7] = sp;
    m->cpu.sr = sr_in;
    m->cpu.pc = 0x200u;
    uint64_t before = m->tick;
    gw_run_result r = run(m, before + 1);
    CHECK(r.stop_reason == GW_STOP_TARGET, "RTR executes");
    if (m->cpu.a[7] != sp + 6u) {
        fprintf(stderr, "FAIL: %s SP 0x%08x, expected 0x%08x\n", what,
                m->cpu.a[7], sp + 6u);
        exit(1);
    }
    if (m->cpu.pc != ret_pc) {
        fprintf(stderr, "FAIL: %s PC 0x%08x, expected 0x%08x\n", what,
                m->cpu.pc, ret_pc);
        exit(1);
    }
    uint16_t want = (uint16_t)((sr_in & 0xffe0u) | (stacked_ccr & 0x1fu));
    if (m->cpu.sr != want) {
        fprintf(stderr, "FAIL: %s SR 0x%04x, expected 0x%04x\n", what,
                m->cpu.sr, want);
        exit(1);
    }
    CHECK((m->cpu.sr & 0x2000u) != 0, "RTR preserves S from a stacked CCR word");
    CHECK((m->cpu.sr & 0x8000u) == 0, "RTR never sets T");
    clocks_check(m->tick - before, 20, what);
    gw_destroy(m);
}

static void rtr_matrix(void)
{
    rtr_case(0x00ff2000u, 0x0000u, 0x00ff0400u, 0x2738u,
             "RTR stacked CCR 0x0000 keeps S");
    rtr_case(0x00ff2000u, 0xffffu, 0x00000400u, 0x2700u,
             "RTR stacked CCR 0xffff");
    rtr_case(0x00ff2100u, 0x0015u, 0x00000600u, 0x2738u,
             "RTR stacked CCR 0x0015");
}

/* DIVS.W register source: signed 32-bit dividend in Ddst, signed word divisor
 * in Dsrc. On success the high word holds the remainder, the low word the
 * quotient, N/Z follow the quotient, and X is preserved. On overflow the
 * destination is untouched, V is set and C is cleared. */
static void divs_reg_case(unsigned dst, unsigned src, uint32_t dividend,
                          uint32_t divisor, unsigned ccr_in,
                          uint32_t expected_d, int x, int n, int z, int v, int c,
                          const char *what)
{
    guest g;
    unsigned main_pc;
    g_begin(&g);
    g_move_l_d(&g, dst, dividend);
    g_move_l_d(&g, src, divisor & 0xffffu);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x81c0u | (dst << 9) | src); /* DIVS.W Dsrc,Ddst */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "DIVS register setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "DIVS register executes");
    if (m->cpu.d[dst] != expected_d) {
        fprintf(stderr, "FAIL: %s D%u 0x%08x, expected 0x%08x\n", what, dst,
                m->cpu.d[dst], expected_d);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
    clocks_check(m->tick - before, 158, what);
    gw_destroy(m);
}

/* DIVS.W with a zero divisor must stop through the unavailable-exception path
 * before any destination, SR or retirement mutation. */
static void divs_zero_case(uint32_t dividend, unsigned ccr_in, const char *what)
{
    guest g;
    unsigned main_pc;
    g_begin(&g);
    g_move_l_d(&g, 0, dividend);
    g_move_l_d(&g, 1, 0);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x81c0u | 1u); /* DIVS.W D1,D0 */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "DIVS zero-divisor setup ends at the instruction");
    uint16_t sr_before = m->cpu.sr;
    uint64_t instructions_before = m->instructions;
    uint64_t before = m->tick;
    gw_run_result r = run(m, before + 1);
    CHECK(r.stop_reason == GW_STOP_UNSUPPORTED_STATE, "DIVS zero divisor stops early");
    if (m->cpu.d[0] != dividend) {
        fprintf(stderr, "FAIL: %s mutated D0 to 0x%08x\n", what, m->cpu.d[0]);
        exit(1);
    }
    if (m->cpu.sr != sr_before) {
        fprintf(stderr, "FAIL: %s SR 0x%04x, expected unchanged 0x%04x\n", what,
                m->cpu.sr, sr_before);
        exit(1);
    }
    if (m->instructions != instructions_before) {
        fprintf(stderr, "FAIL: %s retired on the zero-divisor path\n", what);
        exit(1);
    }
    CHECK(m->cpu.instruction_address == main_pc, "DIVS stop keeps the instruction visible");
    gw_destroy(m);
}

/* DIVS.W with a (An)+ source and a zero divisor. The guarantee is destination,
 * SR and retirement are untouched; the EA's post-increment is applied by
 * ea_address before the divisor is tested, so A0 must advance by 2 anyway. */
static void divs_zero_memory_case(uint32_t dividend, uint32_t a0_init,
                                  unsigned ccr_in, const char *what)
{
    guest g;
    unsigned main_pc;
    g_begin(&g);
    g_move_l_d(&g, 0, dividend);
    g_movea_l(&g, 0, a0_init);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x81c0u | (3u << 3)); /* DIVS.W (A0)+,D0 */
    gw_machine *m = g_load(&g);
    mem_write(m, a0_init, 2, 0);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "DIVS memory zero-divisor setup ends at the instruction");
    uint16_t sr_before = m->cpu.sr;
    uint64_t instructions_before = m->instructions;
    uint64_t before = m->tick;
    gw_run_result r = run(m, before + 1);
    CHECK(r.stop_reason == GW_STOP_UNSUPPORTED_STATE,
          "DIVS (An)+ zero divisor stops early");
    if (m->cpu.d[0] != dividend) {
        fprintf(stderr, "FAIL: %s mutated D0 to 0x%08x\n", what, m->cpu.d[0]);
        exit(1);
    }
    if (m->cpu.a[0] != a0_init + 2u) {
        fprintf(stderr, "FAIL: %s A0 0x%08x, expected post-increment 0x%08x\n", what,
                m->cpu.a[0], a0_init + 2u);
        exit(1);
    }
    if (m->cpu.sr != sr_before) {
        fprintf(stderr, "FAIL: %s SR 0x%04x, expected unchanged 0x%04x\n", what,
                m->cpu.sr, sr_before);
        exit(1);
    }
    if (m->instructions != instructions_before) {
        fprintf(stderr, "FAIL: %s retired on the zero-divisor path\n", what);
        exit(1);
    }
    CHECK(m->cpu.instruction_address == main_pc,
          "DIVS memory stop keeps the instruction visible");
    gw_destroy(m);
}

/* Task 1 behavior set: quotient/remainder packing, both overflow shapes and the
 * zero-divisor stop. */
static void divs_behavior_matrix(void)
{
    divs_reg_case(0, 1, 0x00008000u, 0x0002u, 0x17u, 0x00004000u,
                  1, 0, 0, 0, 0, "DIVS 0x00008000 / 2 packs 0x00004000");
    divs_reg_case(0, 1, 0x80000000u, 0xffffu, 0x1fu, 0x80000000u,
                  1, 1, 1, 1, 0, "DIVS 0x80000000 / -1 overflows and preserves D0");
    divs_reg_case(0, 1, 0x7fffffffu, 0x0001u, 0x00u, 0x7fffffffu,
                  0, 0, 0, 1, 0, "DIVS 0x7fffffff / 1 overflows and preserves D0");
    divs_reg_case(0, 1, 0xfffffff9u, 0x0002u, 0x00u, 0xfffffffdU,
                  0, 1, 0, 0, 0, "DIVS -7 / 2 packs 0xFFFFFFFD");
    divs_zero_case(0x00010000u, 0x15u, "DIVS / 0 stops without mutation");
    divs_zero_memory_case(0x00020000u, 0x00ff1000u, 0x15u,
                          "DIVS (A0)+ / 0 stops without destination mutation");
}

/* DIVS.W d16(A0) source: the divisor lives in memory and the EA calculation
 * time is 8 clocks, so the approximate total is 166. */
static void divs_memory_case(unsigned disp, uint32_t a0_init, uint32_t dividend,
                             uint32_t divisor, unsigned ccr_in,
                             uint32_t expected_d, int x, int n, int z, int v, int c,
                             const char *what)
{
    guest g;
    unsigned main_pc;
    uint32_t address = (a0_init + disp) & 0xffffu;
    g_begin(&g);
    g_move_l_d(&g, 0, dividend);
    g_movea_l(&g, 0, a0_init);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x81c0u | (5u << 3)); /* DIVS.W d16(A0),D0 */
    g_word(&g, disp);
    gw_machine *m = g_load(&g);
    mem_write(m, address, 2, divisor);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "DIVS memory setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "DIVS memory executes");
    if (m->cpu.d[0] != expected_d) {
        fprintf(stderr, "FAIL: %s D0 0x%08x, expected 0x%08x\n", what,
                m->cpu.d[0], expected_d);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
    clocks_check(m->tick - before, 158u + 8u, what);
    gw_destroy(m);
}

/* DIVS.W immediate source: the extension word is the divisor and the EA
 * calculation time is 4 clocks, so the approximate total is 162. */
static void divs_immediate_case(uint32_t dividend, uint32_t divisor,
                                unsigned ccr_in, uint32_t expected_d,
                                int x, int n, int z, int v, int c,
                                const char *what)
{
    guest g;
    unsigned main_pc;
    g_begin(&g);
    g_move_l_d(&g, 0, dividend);
    g_andi_ccr(&g, 0);
    g_ori_ccr(&g, ccr_in);
    main_pc = g.at;
    g_word(&g, 0x81c0u | (7u << 3) | 4u); /* DIVS.W #imm,D0 */
    g_word(&g, divisor);
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "DIVS immediate setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "DIVS immediate executes");
    if (m->cpu.d[0] != expected_d) {
        fprintf(stderr, "FAIL: %s D0 0x%08x, expected 0x%08x\n", what,
                m->cpu.d[0], expected_d);
        exit(1);
    }
    ccr_check(&m->cpu, x, n, z, v, c, what);
    clocks_check(m->tick - before, 158u + 4u, what);
    gw_destroy(m);
}

/* Full DIVS.W boundary set. UBSan in the build/phase23-asan lane is the
 * independent check that no signed-overflow UB occurs: 0x80000000 / -1 would
 * overflow a 32-bit signed division but is representable in int64, and the
 * quotient range test happens before any destination write. */
static void divs_boundary_matrix(void)
{
    /* The most-negative dividend against -1: representable in int64, the
     * quotient overflows the 16-bit field, destination preserved. */
    divs_reg_case(0, 1, 0x80000000u, 0xffffu, 0x1fu, 0x80000000u,
                  1, 1, 1, 1, 0, "DIVS boundary 0x80000000 / -1");
    /* Largest positive dividend against 1 overflows 16 bits. */
    divs_reg_case(0, 1, 0x7fffffffu, 0x0001u, 0x15u, 0x7fffffffu,
                  1, 0, 1, 1, 0, "DIVS boundary 0x7fffffff / 1");
    /* Quotient 49152 is exactly one past the positive field. */
    divs_reg_case(0, 1, 0x00018000u, 0x0002u, 0x15u, 0x00018000u,
                  1, 0, 1, 1, 0, "DIVS boundary 0x00018000 / 2 overflows");
    /* 0xffff8000 is -32768; the quotient -16384 fits and packs. */
    divs_reg_case(0, 1, 0xffff8000u, 0x0002u, 0x11u, 0x0000c000u,
                  1, 1, 0, 0, 0, "DIVS boundary 0xffff8000 / 2 packs 0x0000C000");
    /* A zero dividend over the negative divisor is a clean zero result. */
    divs_reg_case(0, 1, 0x00000000u, 0xffffu, 0x10u, 0x00000000u,
                  1, 0, 1, 0, 0, "DIVS boundary 0 / -1 packs zero");
    /* Exactly the negative quotient limit. */
    divs_reg_case(0, 1, 0xffff0000u, 0x0002u, 0x10u, 0x00008000u,
                  1, 1, 0, 0, 0, "DIVS boundary quotient exactly -32768");
    /* Exactly the positive quotient limit. */
    divs_reg_case(0, 1, 0x0000fffeu, 0x0002u, 0x11u, 0x00007fffu,
                  1, 0, 0, 0, 0, "DIVS boundary quotient exactly 32767");
    /* Remainder sign follows the dividend under truncation toward zero. */
    divs_reg_case(0, 1, 0xfffffff9u, 0x0002u, 0x10u, 0xfffffffdU,
                  1, 1, 0, 0, 0, "DIVS boundary -7 / 2 packs 0xFFFFFFFD");
    divs_reg_case(0, 1, 0x00000007u, 0xfffeu, 0x00u, 0x0001fffdu,
                  0, 1, 0, 0, 0, "DIVS boundary 7 / -2 packs 0x0001FFFD");
    /* Zero divisor stops with no mutation, from the boundary dividend. */
    divs_zero_case(0x00010000u, 0x15u, "DIVS boundary 0x00010000 / 0");
    /* Non-register sources exercise the EA-time term of the approximation. */
    divs_memory_case(0x20u, 0x00ff1000u, 0x00008000u, 0x0002u, 0x15u,
                     0x00004000u, 1, 0, 0, 0, 0, "DIVS d16(A0) source packs");
    divs_immediate_case(0xfffffff9u, 0x0002u, 0x00u, 0xfffffffdU,
                        0, 1, 0, 0, 0, "DIVS immediate source packs");
}

int main(void)
{
    negx_register_matrix();
    negx_memory_byte();
    negx_memory_word();
    negx_memory_long();
    bcd_register_matrix();
    bcd_nbcd_register_matrix();
    bcd_nbcd_memory_matrix();
    bcd_exhaustive_instruction();
    bcd_boundary_pairs();
    exg_matrix();
    rox_register_matrix();
    rox_count_zero_edge();
    rox_memory_matrix();
    rtr_matrix();
    divs_behavior_matrix();
    divs_boundary_matrix();
    puts("cpu_register_families_contract: PASS (NEGX, packed-BCD, EXG, ROX, DIVS and RTR)");
    return 0;
}
