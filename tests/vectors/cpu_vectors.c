/* SPDX-License-Identifier: MIT
 * Private CPU semantic adapter (protocol v4). No new installed API or alternate
 * CPU engine. Built only with GW_TEST_HOOKS: every vector runs against the sparse
 * memory overlay, which serves exactly the addresses the vector lists.
 *
 * One vector per input record:
 *   opcode, 18 initial registers, 18 final registers, initial PC, final PC, mask,
 *   initial RAM count + (address value) pairs, final RAM count + pairs
 * Registers: D0-D7, A0-A6, USP, SSP, SR. Upstream PC is four bytes past the
 * opcode word (two prefetch words), so execution starts at initial PC - 4.
 * The mask is the family's defined-CCR boundary: only SR bits it sets are
 * compared, and a difference confined to the masked-out bits is reported as
 * "PASS undefined-bit" rather than a register mismatch.
 *
 * Output: a single "v4" banner line, then one "<index> <clocks> <verdict>" line
 * per input record. clocks is the instruction's observable tick delta divided by
 * GW_CPU_DIVIDER; the adapter observes m->tick and never changes how it is charged.
 */
#include "../../src/internal.h"
#include "../api/contract.h"
#include <inttypes.h>

#define MAX_PAIRS GW_TEST_MEMORY_CAPACITY

typedef struct { uint32_t address, value; } pair;

static size_t read_pairs(pair *out)
{
    uint32_t count;
    CHECK(scanf("%" SCNu32, &count) == 1, "RAM pair count");
    CHECK(count <= MAX_PAIRS, "RAM pair count within overlay bound");
    for (size_t i = 0; i < count; ++i) {
        CHECK(scanf("%" SCNu32 " %" SCNu32, &out[i].address, &out[i].value) == 2, "RAM pair");
        CHECK(out[i].address <= UINT32_C(0xffffff) && out[i].value <= 0xffu, "RAM pair range");
    }
    return count;
}

static const pair *find_pair(const pair *list, size_t count, uint32_t address)
{
    for (size_t i = 0; i < count; ++i) if (list[i].address == address) return &list[i];
    return NULL;
}

static const char *verdict(gw_machine *m, const uint32_t *final, uint32_t final_pc,
                           uint32_t mask, const pair *before, size_t before_count,
                           const pair *after, size_t after_count)
{
    uint16_t defined_mask = (uint16_t)mask;
    uint16_t undefined_mask = (uint16_t)~mask;
    uint32_t address;
    uint8_t byte;
    int stopped = m->cpu.stop_reason == GW_STOP_CPU_STOPPED;
    if (gw_test_memory_miss(m, &address)) return "unlisted memory read";
    if (m->cpu.stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION) return "UNSUPPORTED instruction";
    if (m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS) return "UNSUPPORTED address";
    if (m->cpu.stop_reason == GW_STOP_UNSUPPORTED_STATE) return "UNSUPPORTED state";
    if (m->cpu.stop_reason != GW_STOP_TARGET && !stopped) return "register mismatch";
    for (size_t i = 0; i < 8; ++i) if (m->cpu.d[i] != final[i]) return "register mismatch";
    for (size_t i = 0; i < 7; ++i) if (m->cpu.a[i] != final[8 + i]) return "register mismatch";
    /* Ordinary instructions advance the core PC four bytes behind upstream's
     * final PC; a stopped CPU leaves the PC at the upstream final value. */
    if (m->cpu.a[7] != final[16]
            || (m->cpu.sr & defined_mask) != ((uint16_t)final[17] & defined_mask)
            || m->cpu.pc != (stopped ? final_pc : final_pc - 4u))
        return "register mismatch";
    if (m->cpu.usp != final[15]) return "register mismatch";
    for (size_t i = 0; i < after_count; ++i)
        if (!gw_test_memory_get(m, after[i].address, &byte) || byte != after[i].value)
            return "memory mismatch";
    /* Any byte the instruction touched beyond the final list must be an
     * unchanged initial byte. */
    for (size_t i = 0; i < m->test_memory_count; ++i) {
        const pair *listed = find_pair(after, after_count, m->test_memory[i].address);
        if (listed) continue;
        listed = find_pair(before, before_count, m->test_memory[i].address);
        if (!listed || listed->value != m->test_memory[i].value) return "memory mismatch";
    }
    /* All defined bits agree; a difference confined to the masked-out bits is
     * its own observation class, never a mismatch. */
    if (((m->cpu.sr ^ (uint16_t)final[17]) & undefined_mask) != 0)
        return "PASS undefined-bit";
    return stopped ? "STOPPED" : "PASS";
}

int main(void)
{
    gw_machine *m = machine();
    uint8_t rom[1024];
    uint32_t op, initial[18], final[18], pc, final_pc, mask;
    static pair before[MAX_PAIRS], after[MAX_PAIRS];
    size_t index = 0;
    rom_init(rom, sizeof(rom));
    CHECK(gw_configure_diagnostics(m, 0) == GW_OK, "disable instrumentation");
    printf("v4\n");
    while (scanf("%" SCNu32, &op) == 1) {
        size_t before_count, after_count;
        uint64_t start;
        uint32_t clocks;
        for (size_t i = 0; i < 18; ++i) CHECK(scanf("%" SCNu32, &initial[i]) == 1, "initial fields");
        for (size_t i = 0; i < 18; ++i) CHECK(scanf("%" SCNu32, &final[i]) == 1, "final fields");
        CHECK(scanf("%" SCNu32 " %" SCNu32 " %" SCNu32, &pc, &final_pc, &mask) == 3,
              "PC and mask fields");
        CHECK(mask <= 0xffffu, "mask range");
        before_count = read_pairs(before);
        after_count = read_pairs(after);
        (void)op; /* the opcode word is in the overlay at PC - 4 */
        m->test_memory_active = 0; /* the reset vector fetch must see the ROM */
        CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "adapter ROM");
        gw_test_memory_reset(m);
        for (size_t i = 0; i < before_count; ++i)
            CHECK(gw_test_memory_set(m, before[i].address, (uint8_t)before[i].value), "overlay capacity");
        for (size_t i = 0; i < 8; ++i) m->cpu.d[i] = initial[i];
        for (size_t i = 0; i < 7; ++i) m->cpu.a[i] = initial[8 + i];
        m->cpu.usp = initial[15];
        m->cpu.a[7] = initial[16];
        m->cpu.sr = (uint16_t)initial[17];
        m->cpu.pc = pc - 4u;
        start = m->tick;
        gw_cpu_step(m);
        CHECK(m->tick >= start, "tick must not run backwards");
        clocks = (uint32_t)((m->tick - start) / GW_CPU_DIVIDER);
        printf("%zu %" PRIu32 " %s\n", index++, clocks,
               verdict(m, final, final_pc, mask, before, before_count, after, after_count));
    }
    CHECK(feof(stdin), "invalid adapter input");
    CHECK(index > 0, "nonempty applicable denominator");
    gw_destroy(m);
    return 0;
}
