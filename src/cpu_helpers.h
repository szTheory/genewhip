/* SPDX-License-Identifier: MIT
 * Private shared helpers for the 68000 core. Never installed and never part of
 * the public API. Phases 23-26 compose these rather than inventing their own
 * clock totals, flag rules, exception stops or packed-BCD/ROX arithmetic.
 */
#ifndef GW_CPU_HELPERS_H
#define GW_CPU_HELPERS_H
#include "internal.h"

static inline uint32_t size_mask(unsigned size)
{
    return size == 1 ? 0xffu : size == 2 ? 0xffffu : UINT32_MAX;
}

static inline uint32_t size_sign(unsigned size)
{
    return size == 1 ? 0x80u : size == 2 ? 0x8000u : UINT32_C(0x80000000);
}

enum { ALU_ADD, ALU_SUB, ALU_CMP };

static inline void set_ccr(gw_cpu *cpu, int x, int n, int z, int v, int c, int keep_x)
{
    uint16_t sr = (uint16_t)(cpu->sr & (keep_x ? 0xfff0u : 0xffe0u));
    if (!keep_x && x) sr |= 0x10u;
    if (n) sr |= 8u;
    if (z) sr |= 4u;
    if (v) sr |= 2u;
    if (c) sr |= 1u;
    cpu->sr = sr;
}

/* X-aware add/subtract: result = dst +/- src +/- X. X and C both take the
 * carry/borrow (as ADDX/SUBX require), N and V come from the result, and Z is
 * cumulative: the old Z is preserved only through a zero result. Operands are
 * pre-masked by the caller, matching alu. */
static inline uint32_t alu_x(gw_cpu *cpu, int kind, uint32_t src, uint32_t dst,
                             unsigned size, int x_in)
{
    uint32_t mask = size_mask(size), sign = size_sign(size), res;
    uint32_t x = x_in != 0 ? 1u : 0u;
    int v, c, z;
    if (kind == ALU_ADD) {
        uint64_t sum = (uint64_t)dst + src + x;
        res = (uint32_t)(sum & mask);
        c = sum > mask;
        v = ((src ^ res) & (dst ^ res) & sign) != 0;
    } else {
        uint64_t sub = (uint64_t)src + x;
        res = (uint32_t)(((uint64_t)dst - sub) & mask);
        c = (uint64_t)dst < sub;
        v = ((src ^ dst) & (res ^ dst) & sign) != 0;
    }
    z = (cpu->sr & 4u) && res == 0;
    set_ccr(cpu, c, (res & sign) != 0, z, v, c, 0);
    return res;
}

/* Fill internal clocks so the whole instruction reaches a documented total.
 * The dispatcher already charged the four-clock opcode fetch before the
 * handler captured start_tick, so that fetch is added back to the elapsed
 * time. Never subtracts and never assigns, so time never moves backwards. */
static inline void instruction_clocks(gw_machine *m, uint64_t start_tick,
                                      unsigned total_clocks)
{
    uint64_t target = (uint64_t)total_clocks * GW_CPU_DIVIDER;
    uint64_t elapsed = m->tick - start_tick + 4u * GW_CPU_DIVIDER;
    if (elapsed < target) m->tick += target - elapsed;
}

/* MC68000UM Table 8-1 effective-address calculation time. The index is the
 * mode number 0-6, then 7 + reg for the mode-7 forms (abs.w, abs.l, d16(PC),
 * d8(PC,Xn), immediate). Pure lookup; the caller adds its documented base
 * total and applies the result through instruction_clocks. */
static inline unsigned ea_calc_clocks(unsigned mode, unsigned reg)
{
    static const unsigned ea_clocks[12] = {
        0u, 0u, 4u, 4u, 6u, 8u, 10u, 8u, 12u, 8u, 10u, 4u
    };
    unsigned index = mode < 7u ? mode : 7u + reg;
    return index < 12u ? ea_clocks[index] : 0u;
}

/* Packed-BCD decimal core (Phase 23). Binary-adjust algorithm: the correction
 * is driven by the binary sum/difference, so invalid nibbles are handled the
 * way the hardware does. Validated against every applicable ABCD/SBCD/NBCD
 * record of the pinned corpus. N and V are architecturally undefined here and
 * are supplied by the captured-rule helpers below. Z is sticky. */
typedef struct { uint8_t result; int x, z; } bcd_result;

static inline bcd_result bcd_add(uint8_t dst, uint8_t src, int x_in, int z_in)
{
    unsigned x = x_in != 0 ? 1u : 0u;
    int low = (int)(dst & 0x0fu) + (int)(src & 0x0fu) + (int)x;
    int res = (int)dst + (int)src + (int)x;
    int carry;
    if (low > 9) res += 6;
    if (res > 0x9f) res += 0x60;
    carry = res > 0xff;
    bcd_result r;
    r.result = (uint8_t)(unsigned)res;
    r.x = carry;
    r.z = (z_in != 0) && r.result == 0;
    return r;
}

static inline bcd_result bcd_sub(uint8_t dst, uint8_t src, int x_in, int z_in)
{
    unsigned x = x_in != 0 ? 1u : 0u;
    int low_borrow = ((int)(dst & 0x0fu) - (int)(src & 0x0fu) - (int)x) < 0;
    int high_borrow = ((int)(dst >> 4) - (int)(src >> 4) - (low_borrow ? 1 : 0)) < 0;
    int res = (int)dst - (int)src - (int)x;
    if (low_borrow) res -= 6;
    if (high_borrow) res -= 0x60;
    bcd_result r;
    r.result = (uint8_t)(unsigned)res;   /* well-defined modulo conversion */
    r.x = res < 0;
    r.z = (z_in != 0) && r.result == 0;
    return r;
}

static inline bcd_result nbcd(uint8_t dst, int x_in, int z_in)
{
    return bcd_sub((uint8_t)0x00u, dst, x_in, z_in);
}

/* Hardware-captured packed-BCD N/V rule. N is bit 7 of the corrected result.
 * V on add is the correction's 0->1 transition of bit 7; V on subtract/NBCD is
 * the inverse 1->0 transition. `binary` is the uncorrected value the caller
 * computes: (uint8_t)((unsigned)dst + src + x) for add and
 * (uint8_t)((unsigned)dst - src - x) for subtract/NBCD.
 *
 * Provenance: flamewing/68k-bcd-verifier, commit 39a01be (2018-08-31), captured
 * on a Sega Genesis Model 1 and confirmed on a Model 3 VA2. GPL-3.0 data: the
 * rule is cited as hardware-captured and reimplemented here in original C; no
 * table or code is copied. The rule is not independently re-verified here:
 * N and V are compared only through the family's defined-CCR mask (0xFFF5),
 * so the pinned corpus checks the result, X, C and Z, never N or V. */
static inline int bcd_n(uint8_t corrected)
{
    return (corrected & 0x80u) != 0;
}

static inline int bcd_v_add(uint8_t binary, uint8_t corrected)
{
    return (binary & 0x80u) == 0 && (corrected & 0x80u) != 0;
}

static inline int bcd_v_sub(uint8_t binary, uint8_t corrected)
{
    return (binary & 0x80u) != 0 && (corrected & 0x80u) == 0;
}

/* Rotate through X. Count 0 returns the masked operand unchanged with C = X,
 * X unchanged, V cleared and N/Z from the operand. Count > 0 rotates one bit
 * per step; the outgoing bit becomes both C and X. */
typedef struct { uint32_t result; int n, z, v, c, x; } rox_result;

static inline rox_result rox_execute(uint32_t value, unsigned size, unsigned count,
                                     int left, int x_in)
{
    uint32_t mask = size_mask(size), sign = size_sign(size);
    uint32_t result = value & mask;
    unsigned x = x_in != 0 ? 1u : 0u;
    rox_result r;
    if (count == 0) {
        r.result = result;
        r.c = (int)x;
        r.x = (int)x;
        r.v = 0;
        r.n = (result & sign) != 0;
        r.z = result == 0;
        return r;
    }
    for (unsigned i = 0; i < count; ++i) {
        int out = left ? (result & sign) != 0 : (result & 1u) != 0;
        if (left) result = ((result << 1) & mask) | x;
        else result = (result >> 1) | (x ? sign : 0u);
        x = (unsigned)out;
    }
    r.result = result;
    r.c = (int)x;
    r.x = (int)x;
    r.v = 0;
    r.n = (result & sign) != 0;
    r.z = result == 0;
    return r;
}

#endif
