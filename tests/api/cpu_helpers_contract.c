/* SPDX-License-Identifier: MIT
 * Authored control for the shared helpers. Direct alu_x cases pin X
 * participation, C == X out, N/V from the result and cumulative Z. Authored
 * guests prove the ADDX wiring, the single-EA ea_rmw wiring (NEG.B (A0)+) and
 * that a DIVU by zero stops through exception_unavailable without mutating
 * destination, SR, PC or the instruction counter.
 *
 * Packed-BCD N/V provenance: the rule is hardware-captured, not
 * manual-defined. Source is the flamewing/68k-bcd-verifier capture, commit
 * 39a01be (2018-08-31), captured on a Sega Genesis Model 1 and replicated on a
 * Model 3 VA2. That source is GPL-3.0 *data*: only the rule is cited here and
 * in src/cpu_helpers.h, and it is reimplemented in original C. No GPL table,
 * code or data is copied into this repository.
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
    g_word(g, 0x4afcu);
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

static void alu_x_case(int kind, uint32_t src, uint32_t dst, unsigned size, int x,
                       int z_in, uint32_t result_expected, int c, int n, int z,
                       int v, const char *what)
{
    gw_cpu cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.sr = (uint16_t)(0x2700u | (z_in ? 4u : 0u));
    uint32_t r = alu_x(&cpu, kind, src, dst, size, x);
    if (r != result_expected) {
        fprintf(stderr, "FAIL: %s result 0x%x, expected 0x%x\n", what, r, result_expected);
        exit(1);
    }
    ccr_check(&cpu, c, n, z, v, c, what); /* X == C for both kinds */
}

static void direct_alu_x(void)
{
    /* ADD, byte. */
    alu_x_case(ALU_ADD, 0x0f, 0x01, 1, 0, 1, 0x10, 0, 0, 0, 0, "add.b nonzero result clears old Z");
    alu_x_case(ALU_ADD, 0x01, 0xff, 1, 0, 1, 0x00, 1, 0, 1, 0, "add.b 0xff+0x01 carry and sticky Z");
    alu_x_case(ALU_ADD, 0x7f, 0x01, 1, 1, 0, 0x81, 0, 1, 0, 1, "add.b X=1 overflows");
    alu_x_case(ALU_ADD, 0x00, 0x00, 1, 1, 1, 0x01, 0, 0, 0, 0, "add.b X participates");
    alu_x_case(ALU_ADD, 0x01, 0x01, 1, 0, 0, 0x02, 0, 0, 0, 0, "add.b zero result with old Z clear stays 0");
    /* ADD, word. */
    alu_x_case(ALU_ADD, 0xffff, 0x0001, 2, 0, 1, 0x0000, 1, 0, 1, 0, "add.w carry and sticky Z");
    alu_x_case(ALU_ADD, 0x7fff, 0x0001, 2, 1, 0, 0x8001, 0, 1, 0, 1, "add.w overflow with X=1");
    /* ADD, long. */
    alu_x_case(ALU_ADD, 0xffffffffu, 0x00000001u, 4, 0, 1, 0x00000000u, 1, 0, 1, 0, "add.l carry and sticky Z");
    alu_x_case(ALU_ADD, 0x7fffffffu, 0x00000001u, 4, 0, 0, 0x80000000u, 0, 1, 0, 1, "add.l overflow");

    /* SUB, byte: dst - src - X. */
    alu_x_case(ALU_SUB, 0x01, 0x02, 1, 0, 1, 0x01, 0, 0, 0, 0, "sub.b nonzero result clears old Z");
    alu_x_case(ALU_SUB, 0x01, 0x00, 1, 0, 0, 0xff, 1, 1, 0, 0, "sub.b borrow");
    alu_x_case(ALU_SUB, 0x00, 0x00, 1, 1, 0, 0xff, 1, 1, 0, 0, "sub.b X participates");
    /* SUB, word. */
    alu_x_case(ALU_SUB, 0x0001, 0x0000, 2, 0, 0, 0xffff, 1, 1, 0, 0, "sub.w borrow");
    alu_x_case(ALU_SUB, 0x8000, 0x0000, 2, 0, 0, 0x8000, 1, 1, 0, 1, "sub.w overflow");
    /* SUB, long. */
    alu_x_case(ALU_SUB, 0x00000001u, 0x00000000u, 4, 0, 0, 0xffffffffu, 1, 1, 0, 0, "sub.l borrow");
    alu_x_case(ALU_SUB, 0x00000001u, 0x80000000u, 4, 0, 0, 0x7fffffffu, 0, 0, 0, 1, "sub.l overflow");
}

static void addx_guest(unsigned sizecode, unsigned size, uint32_t src_v, uint32_t dst_v,
                       unsigned flag_or, uint32_t result_expected, int c, int n, int z,
                       int v, unsigned clocks, const char *what)
{
    guest g;
    unsigned main_pc;
    uint32_t mask = size == 1 ? 0xffu : size == 2 ? 0xffffu : UINT32_MAX;
    g_begin(&g);
    g_move_l_d(&g, 0, src_v);
    g_move_l_d(&g, 1, dst_v);
    g_ori_ccr(&g, flag_or);
    main_pc = g.at;
    g_word(&g, 0xd100u | (1u << 9) | (sizecode << 6));
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "ADDX setup ends at the instruction");
    uint64_t before = m->tick;
    CHECK(run(m, before + 1).stop_reason == GW_STOP_TARGET, "ADDX executes");
    uint64_t delta = m->tick - before;
    if ((m->cpu.d[1] & mask) != result_expected) {
        fprintf(stderr, "FAIL: %s result 0x%x, expected 0x%x\n", what,
                m->cpu.d[1] & mask, result_expected);
        exit(1);
    }
    ccr_check(&m->cpu, c, n, z, v, c, what);
    if (delta != (uint64_t)clocks * GW_CPU_DIVIDER) {
        fprintf(stderr, "FAIL: %s delta %llu, expected %u clocks\n", what,
                (unsigned long long)(delta / GW_CPU_DIVIDER), clocks);
        exit(1);
    }
    gw_destroy(m);
}

static void addx_wiring(void)
{
    /* byte/word: four-clock fetch only. long: the preserved four-clock add. */
    addx_guest(0, 1, 0x01, 0x02, 0x04, 0x03, 0, 0, 0, 0, 4, "ADDX.B X=0");
    addx_guest(0, 1, 0x01, 0xff, 0x14, 0x01, 1, 0, 0, 0, 4, "ADDX.B X=1 carry");
    addx_guest(1, 2, 0x0001, 0x7fff, 0x00, 0x8000, 0, 1, 0, 1, 4, "ADDX.W overflow");
    addx_guest(1, 2, 0xffff, 0x0000, 0x14, 0x0000, 1, 0, 1, 0, 4, "ADDX.W X=1 wrap sticky Z");
    addx_guest(2, 4, 0x00000001u, 0x7fffffffu, 0x00, 0x80000000u, 0, 1, 0, 1, 8, "ADDX.L overflow");
    addx_guest(2, 4, 0xffffffffu, 0x00000000u, 0x14, 0x00000000u, 1, 0, 1, 0, 8, "ADDX.L X=1 wrap sticky Z");
}

/* NEG.B (A0)+ proves ea_rmw resolves the EA once (byte step is one) and still
 * writes the byte. */
static void neg_postincrement(void)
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
    CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "NEG.B (A0)+ executes");
    CHECK(m->cpu.a[0] == 0x00ff1001u, "ea_rmw advances the EA exactly once");
    if (peek(m, 0x00ff1000u, 1) != 0xffu) {
        fprintf(stderr, "FAIL: NEG.B did not write the negated byte\n");
        exit(1);
    }
    ccr_check(&m->cpu, 1, 1, 0, 0, 1, "NEG.B flags");
    gw_destroy(m);
}

static void divu_zero(void)
{
    guest g;
    g_begin(&g);
    g_move_l_d(&g, 0, 0x00000000u);      /* divisor */
    g_move_l_d(&g, 1, 0x00010002u);      /* dividend */
    unsigned main_pc = g.at;
    g_word(&g, 0x82c0u);                 /* DIVU.W D0,D1 */
    gw_machine *m = g_load(&g);
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "DIVU setup");
    uint32_t d1 = m->cpu.d[1], sr = m->cpu.sr;
    uint64_t instructions = m->instructions;
    uint8_t ram_before = m->ram[0x1000];
    gw_run_result r = run(m, m->tick + 1);
    CHECK(r.stop_reason == GW_STOP_UNSUPPORTED_STATE, "DIVU by zero stops");
    CHECK(r.opcode == 0x82c0u, "DIVU by zero stop carries the opcode");
    CHECK(r.instruction_address == main_pc, "DIVU by zero stop carries the instruction address");
    CHECK(m->cpu.d[1] == d1, "DIVU by zero leaves the destination unchanged");
    CHECK(m->cpu.sr == sr, "DIVU by zero leaves SR unchanged");
    CHECK(m->instructions == instructions, "DIVU by zero does not retire");
    CHECK(m->cpu.pc == main_pc + 2u, "DIVU by zero PC at the faulting instruction end");
    CHECK(m->ram[0x1000] == ram_before, "DIVU by zero leaves RAM unchanged");
    gw_destroy(m);
}

/* Binary-adjust transcription guard. It is written as a separate expression
 * (the decimal carry/borrow is derived digit-wise from the two nibbles, while
 * the core tests the whole-byte magic constants) and shares no code with
 * bcd_add/bcd_sub/nbcd, but it is the same binary-adjust algebra as the core.
 * It therefore catches transcription slips, not a systematic error in the rule
 * itself. */
static int ref_bcd_add(uint8_t dst, uint8_t src, int x_in, int *x_out)
{
    int bin = (int)dst + (int)src + x_in;
    int low_sum = (dst & 0x0f) + (src & 0x0f) + x_in;
    int adj = bin + ((low_sum > 9) ? 6 : 0);
    int carry_high = (adj >> 4) > 9;   /* decimal carry from the high digit */
    *x_out = carry_high;
    return (adj + (carry_high ? 0x60 : 0)) & 0xff;
}

static int ref_bcd_sub(uint8_t dst, uint8_t src, int x_in, int *x_out)
{
    int low_diff = (dst & 0x0f) - (src & 0x0f) - x_in;
    int borrow_low = low_diff < 0;
    int high_diff = (dst >> 4) - (src >> 4) - (borrow_low ? 1 : 0);
    int borrow_high = high_diff < 0;
    int res = (int)dst - (int)src - x_in -
              (borrow_low ? 6 : 0) - (borrow_high ? 0x60 : 0);
    *x_out = (res < 0) ? 1 : 0;
    return (int)(uint8_t)(unsigned)res;
}

static int ref_nbcd(uint8_t dst, int x_in, int *x_out)
{
    return ref_bcd_sub(0x00u, dst, x_in, x_out);
}

/* The captured N/V rule, asserted independently of the helper bodies: N is the
 * corrected bit 7, V is the correction's bit-7 transition from the uncorrected
 * binary value. Reachability: add can never produce (N=0,V=1); subtract and
 * NBCD can never produce (N=1,V=1). */
static void bcd_nv_check(int add, uint8_t binary, uint8_t corrected,
                         unsigned dst, unsigned src, int x)
{
    int n = bcd_n(corrected);
    int v = add ? bcd_v_add(binary, corrected) : bcd_v_sub(binary, corrected);
    int want_n = (corrected & 0x80u) != 0;
    int want_v = add ? ((binary & 0x80u) == 0 && (corrected & 0x80u) != 0)
                     : ((binary & 0x80u) != 0 && (corrected & 0x80u) == 0);
    if (n != want_n || v != want_v) {
        fprintf(stderr, "FAIL: bcd N/V %s(%02x,%02x,%d) N=%d V=%d\n",
                add ? "add" : "sub", dst, src, x, n, v);
        exit(1);
    }
    if (add && n == 0 && v == 1) {
        fprintf(stderr, "FAIL: bcd add reachable class (N=0,V=1) at %02x+%02x+%d\n",
                dst, src, x);
        exit(1);
    }
    if (!add && n == 1 && v == 1) {
        fprintf(stderr, "FAIL: bcd sub reachable class (N=1,V=1) at %02x-%02x-%d\n",
                dst, src, x);
        exit(1);
    }
}


static void bcd_cases(void)
{
    for (unsigned d = 0; d < 256u; ++d) {
        for (unsigned s = 0; s < 256u; ++s) {
            for (int x = 0; x < 2; ++x) {
                for (int z = 0; z < 2; ++z) {
                    int xr;
                    int ra = ref_bcd_add((uint8_t)d, (uint8_t)s, x, &xr);
                    bcd_result a = bcd_add((uint8_t)d, (uint8_t)s, x, z);
                    if (a.result != (uint8_t)ra || a.x != xr || a.z != (z && ra == 0)) {
                        fprintf(stderr, "FAIL: bcd_add(%02x,%02x,%d,%d)\n", d, s, x, z);
                        exit(1);
                    }
                    bcd_nv_check(1, (uint8_t)(d + s + (unsigned)x), a.result, d, s, x);
                    int rs = ref_bcd_sub((uint8_t)d, (uint8_t)s, x, &xr);
                    bcd_result b = bcd_sub((uint8_t)d, (uint8_t)s, x, z);
                    if (b.result != (uint8_t)rs || b.x != xr || b.z != (z && rs == 0)) {
                        fprintf(stderr, "FAIL: bcd_sub(%02x,%02x,%d,%d)\n", d, s, x, z);
                        exit(1);
                    }
                    bcd_nv_check(0, (uint8_t)(d - s - (unsigned)x), b.result, d, s, x);
                }
            }
        }
    }
    for (unsigned d = 0; d < 256u; ++d) {
        for (int x = 0; x < 2; ++x) {
            for (int z = 0; z < 2; ++z) {
                int xr;
                int rs = ref_nbcd((uint8_t)d, x, &xr);
                bcd_result n = nbcd((uint8_t)d, x, z);
                if (n.result != (uint8_t)rs || n.x != xr || n.z != (z && rs == 0)) {
                    fprintf(stderr, "FAIL: nbcd(%02x,%d,%d)\n", d, x, z);
                    exit(1);
                }
                bcd_nv_check(0, (uint8_t)(0u - d - (unsigned)x), n.result, 0, d, x);
            }
        }
    }
    bcd_result carry = bcd_add(0x99, 0x01, 0, 0);
    CHECK(carry.result == 0x00 && carry.x == 1 && carry.z == 0, "0x99 + 0x01 carries to 0x00");
    bcd_result borrow = bcd_sub(0x00, 0x01, 0, 0);
    CHECK(borrow.result == 0x99 && borrow.x == 1 && borrow.z == 0, "0x00 - 0x01 borrows to 0x99");
    /* Invalid-nibble operands: the Phase 22 nibble core got these wrong. */
    bcd_result inv_add = bcd_add(0x4d, 0x4d, 1, 0);
    CHECK(inv_add.result == 0x01 && inv_add.x == 1 && inv_add.z == 0,
          "0x4d + 0x4d + X=1 -> 0x01 with X=1 (binary adjust)");
    bcd_result inv_sub = bcd_sub(0xb2, 0xad, 0, 0);
    CHECK(inv_sub.result == 0xff && inv_sub.x == 1 && inv_sub.z == 0,
          "0xb2 - 0xad -> 0xff with X=1 (binary adjust)");
}

static void rox_ref(uint32_t value, unsigned size, unsigned count, int left, int x_in,
                    rox_result *expected)
{
    uint32_t mask = size == 1 ? 0xffu : size == 2 ? 0xffffu : UINT32_MAX;
    uint32_t sign = size == 1 ? 0x80u : size == 2 ? 0x8000u : UINT32_C(0x80000000);
    uint32_t result = value & mask;
    int x = x_in != 0 ? 1 : 0;
    for (unsigned i = 0; i < count; ++i) {
        int out;
        if (left) {
            out = (result & sign) != 0;
            result = ((result << 1) & mask) | (uint32_t)(x != 0);
        } else {
            out = (result & 1u) != 0;
            result = (result >> 1) | (x ? sign : 0u);
        }
        x = out;
    }
    expected->result = result;
    expected->c = x;
    expected->x = x;
    expected->v = 0;
    expected->n = (result & sign) != 0;
    expected->z = result == 0;
}

static void rox_cases(void)
{
    static const uint32_t values[] = {
        0x00000000u, 0x00000001u, 0x00000080u, 0x000000ffu, 0x00001234u,
        0x00008000u, 0x0000ffffu, 0x80000000u, 0xffffffffu, 0x12345678u
    };
    static const unsigned counts[] = {0, 1, 8, 63};
    for (unsigned v = 0; v < sizeof(values) / sizeof(values[0]); ++v) {
        for (unsigned size = 1; size <= 4; size = size == 1 ? 2 : size == 2 ? 4 : 8) {
            for (unsigned k = 0; k < sizeof(counts) / sizeof(counts[0]); ++k) {
                for (int left = 0; left < 2; ++left) {
                    for (int x = 0; x < 2; ++x) {
                        rox_result want;
                        rox_ref(values[v], size, counts[k], left, x, &want);
                        rox_result got = rox_execute(values[v], size, counts[k], left, x);
                        if (got.result != want.result || got.n != want.n || got.z != want.z ||
                            got.v != want.v || got.c != want.c || got.x != want.x) {
                            fprintf(stderr,
                                    "FAIL: rox value 0x%08x size %u count %u left %d X %d\n",
                                    values[v], size, counts[k], left, x);
                            exit(1);
                        }
                    }
                }
            }
        }
    }
    rox_result zero = rox_execute(0x80u, 1, 0, 1, 1);
    CHECK(zero.result == 0x80 && zero.c == 1 && zero.x == 1 && zero.v == 0 &&
          zero.n == 1 && zero.z == 0, "ROXL #0 with X=1 sets C=X, keeps X and V=0");
    /* The old clear-C count-0 shift path would report C=0 here; the decisive
     * assertion above is exactly that distinction. */
    CHECK(zero.c != 0, "ROX count 0 does not reuse the clear-C shift path");
}

int main(void)
{
    direct_alu_x();
    addx_wiring();
    neg_postincrement();
    divu_zero();
    bcd_cases();
    rox_cases();
    puts("cpu_helpers_contract: PASS (alu_x, ea_rmw, exception_unavailable, bcd, rox)");
    return 0;
}
