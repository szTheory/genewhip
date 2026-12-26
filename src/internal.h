/* SPDX-License-Identifier: MIT */
#ifndef GW_INTERNAL_H
#define GW_INTERNAL_H
#include "genewhip/genewhip.h"
#include "audio_out.h"
#include "io.h"
#include "psg.h"
#include "ym2612.h"
#include "z80.h"
#include "vdp.h"
#include <limits.h>
#include <string.h>

_Static_assert(CHAR_BIT == 8, "Genewhip requires 8-bit bytes");
_Static_assert(sizeof(uint32_t) == 4 && sizeof(uint64_t) == 8, "Exact integer widths required");

/* MC68000UM: interrupt exception processing takes 44 clock periods (5 reads, 3 writes),
 * assuming a 4-clock acknowledge cycle; acknowledge-cycle variability is not modeled (A11). */
#define GW_INTERRUPT_TICKS (44u * GW_CPU_DIVIDER)

#ifdef GW_TEST_HOOKS
#define GW_TEST_MEMORY_CAPACITY 512
#define GW_TEST_ACCESS_CAPACITY 32
#endif

typedef struct gw_cpu {
    uint32_t d[8], a[8], pc, usp;
    uint16_t sr;
    uint32_t instruction_address, opcode, fault_address, stop_reason;
} gw_cpu;

struct gw_machine {
    gw_config config;
    /* Request and declaration reason are host-facing selection provenance,
     * not serialized execution state. config.profile is the resolved identity. */
    uint32_t requested_profile;
    uint32_t selection_reason;
    gw_cpu cpu;
    uint8_t ram[GW_RAM_SIZE];
    uint8_t *rom;
    size_t rom_size;
    uint64_t tick;
    uint32_t initial_ssp, initial_pc;
    gw_event events[GW_EVENT_CAPACITY];
    size_t event_count;
    uint64_t instructions, exceptions, exception_returns, external_resets;
    gw_diagnostic_event diagnostic_events[GW_DIAGNOSTIC_CAPACITY];
    size_t diagnostic_capacity, diagnostic_count;
    uint64_t diagnostic_dropped;
    gw_io io;
    gw_vdp vdp;
    gw_video_out video;
    /* Observation-only per-field counters. Never read by execution and excluded
     * from gw_test_state_digest; see src/vdp.h and docs/video.md. */
    gw_vdp_observation_state observation;
    gw_psg psg;
    gw_ym2612 ym;
    gw_z80 z80;
    gw_audio audio;
    /* Instance-owned battery-backed save. Only the SRAM_8K_16BIT profile serves
     * it; save_enabled is the 0x00a130f1 latch. rom_digest binds the save to the
     * exact copied ROM bytes. */
    uint8_t save[GW_SAVE_SIZE_8K];
    uint8_t save_enabled;
    uint32_t save_profile;
    uint64_t rom_digest;
    /* Observation-only image identity for gw_get_image_info. Never read by
     * execution and excluded from the state digest; gw_create's memset leaves
     * them zero (GW_IMAGE_FORMAT_NONE). The raw commit stores RAW with the ROM
     * bytes as both input and decoded identity; the SMD commit stores the
     * container length/digest as provenance and the decoded digest as the
     * machine/save identity. */
    uint32_t image_format;
    uint64_t image_input_size;
    uint64_t image_input_digest;
    /* Instance-owned cartridge mapper. Only GW_MAPPER_PROFILE_SEGA_512K_8BANK
     * uses the table; slot 0 is always page 0 and slots 1-7 are selected by
     * byte writes to 0x00a130f3..0x00a130ff. Eight inline bytes, no allocation. */
    uint32_t mapper_profile;
    uint8_t mapper_bank[GW_MAPPER_SLOTS];
#ifdef GW_TEST_HOOKS
    uint64_t allocations;
    size_t owned_bytes_current;
    size_t owned_bytes_peak;
    int fail_next_rom_allocation;
    gw_test_z80_arb_event z80_arb_events[256];
    size_t z80_arb_event_count;
    /* Bounded private test observations; never installed or used by the core. */
    struct { uint64_t tick; uint32_t address, value, prior_long; } writes[16];
    size_t write_count;
    /* Ordered operand-access observations for read-modify-write order proofs.
     * Instruction-stream reads are excluded by test_trace_suppress, raised in
     * src/cpu68000.c fetch() around the opcode/extension/immediate reads. */
    struct { uint64_t tick; uint32_t address, value; uint8_t size, write; }
        accesses[GW_TEST_ACCESS_CAPACITY];
    size_t access_count;
    int access_overflow;
    unsigned test_trace_suppress;
    /* Sparse byte overlay for vector adapters. When active it replaces ROM/RAM/
     * device decode so every address a vector lists is served and nothing else. */
    struct { uint32_t address; uint8_t value; } test_memory[GW_TEST_MEMORY_CAPACITY];
    size_t test_memory_count;
    int test_memory_active, test_memory_miss;
    uint32_t test_memory_miss_address;
    struct { uint16_t address; uint8_t value; } z80_overlay[GW_TEST_MEMORY_CAPACITY];
    size_t z80_overlay_count;
    struct { uint16_t address; uint8_t value; } z80_ports[GW_TEST_MEMORY_CAPACITY];
    size_t z80_port_count;
    gw_test_z80_transaction z80_transactions[128];
    size_t z80_transaction_count;
    int32_t ym_test_output[2];
    uint64_t ym_test_sample_count;
    uint8_t z80_overlay_active, z80_overlay_miss;
    uint16_t z80_overlay_miss_address;
#endif
};

/* Resolved per-machine raster timing. These accessors deliberately stay
 * internal so the public API layout and NTSC default constants remain stable. */
uint32_t gw_field_lines(const gw_machine *m);
uint64_t gw_field_ticks(const gw_machine *m);
uint64_t gw_master_hz(const gw_machine *m);

static inline uint32_t gw_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
/* Stop values are unordered identifiers; use this instead of >= comparisons. */
static inline int gw_stop_is_unsupported(uint32_t reason)
{
    return reason == GW_STOP_UNSUPPORTED_INSTRUCTION || reason == GW_STOP_UNSUPPORTED_ADDRESS ||
           reason == GW_STOP_UNSUPPORTED_STATE;
}
static inline void gw_count(gw_machine *m, uint64_t *counter)
{
    if (m->config.diagnostics && *counter != UINT64_MAX) ++*counter;
}

int gw_bus_read(gw_machine *m, uint32_t address, unsigned size, uint32_t *value);
uint8_t gw_profile_guest_version(uint32_t profile);
int gw_bus_write(gw_machine *m, uint32_t address, unsigned size, uint32_t value);
int gw_z80_bus_decodes(uint32_t address);
int gw_z80_bus_access(gw_machine *m, uint32_t address, unsigned size, int write, uint32_t *value);
int gw_z80_mem_read(gw_machine *m, uint16_t address, uint8_t *value, uint8_t cycle, uint8_t t_states);
int gw_z80_mem_write(gw_machine *m, uint16_t address, uint8_t value, uint8_t t_states);
int gw_z80_io_read(gw_machine *m, uint16_t address, uint8_t *value);
int gw_z80_io_write(gw_machine *m, uint16_t address, uint8_t value);
void gw_z80_sync(gw_machine *m, uint64_t tick);
int gw_bus_span(const gw_machine *m, uint32_t address, size_t size, int write);
/* Physical peek: the address must already be in ROM/RAM space. Mapper-window
 * addresses are logical; translate them with gw_mapper_rom_offset first. */
uint8_t gw_bus_peek(const gw_machine *m, uint32_t address);
/* Profile-gated 68000 cartridge translation. Identity for NONE or addresses
 * outside 0x000000..0x3FFFFF; otherwise (mapper_bank[slot] * 512 KiB) + offset. */
uint32_t gw_mapper_rom_offset(const gw_machine *m, uint32_t address);
#ifdef GW_TEST_HOOKS
/* Private vector-adapter seam; absent from hooks-off builds. */
size_t gw_test_owned_bytes_current(const gw_machine *m);
size_t gw_test_owned_bytes_peak(const gw_machine *m);
uint64_t gw_test_allocation_count(const gw_machine *m);
void gw_test_fail_next_rom_allocation(gw_machine *m);
void gw_test_memory_reset(gw_machine *m);
int gw_test_memory_set(gw_machine *m, uint32_t address, uint8_t value);
int gw_test_memory_get(const gw_machine *m, uint32_t address, uint8_t *value);
int gw_test_memory_miss(const gw_machine *m, uint32_t *address);
size_t gw_test_bus_access_count(const gw_machine *m);
int gw_test_bus_access(const gw_machine *m, size_t index, uint64_t *tick,
                       uint32_t *address, uint32_t *value, unsigned *size, int *write);
int gw_test_bus_access_overflow(const gw_machine *m);
void gw_test_bus_access_reset(gw_machine *m);
/* Re-derive gw_vdp.sat_cache from the current SAT window in VRAM. Hooks-only test
 * helper: the core never calls it, so it is not a live-VRAM fallback. */
void gw_test_sat_cache_rebuild(gw_machine *m);
#endif
void gw_cpu_step(gw_machine *m);
/* Autovectored interrupt entry at an instruction boundary (level 4 or 6); the caller has
 * checked level > SR mask. Returns 0 with an unsupported stop if the frame or vector
 * access fails. Charges GW_INTERRUPT_TICKS in total. */
int gw_cpu_accept_interrupt(gw_machine *m, int level);
void gw_cpu_reset(gw_machine *m);
void gw_diagnostics_clear(gw_machine *m);
void gw_diagnostics_record(gw_machine *m);
#endif
