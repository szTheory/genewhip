/* SPDX-License-Identifier: MIT */
#ifndef GW_TEST_CONTRACT_H
#define GW_TEST_CONTRACT_H
#include "genewhip/genewhip.h"
/* src/state.h declares the internal writer and the hooks-only validate cursor
 * used by state_save_and_validate below; it pulls internal.h so the hooks-off
 * scratch can read m->config, m->rom and m->rom_size. The relative include keeps
 * every contract compiling without a CMake include directory.
 *
 * Deliberate decision: the include is unconditional, so every test that includes
 * contract.h also sees the internal struct and roster macros. Splitting the
 * helper into a saving-only header would restore public-API-only isolation, but
 * these are test-only translation units and the shipped core never sees this
 * header, so the widening is accepted rather than restructured. */
#include "../../src/state.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c, name) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d)\n", name, __LINE__); exit(1); } } while (0)
static inline void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline void rom_init(uint8_t *rom, size_t size)
{
    memset(rom, 0, size);
    put32(rom, 0xffff00); put32(rom + 4, 0x200);
    rom[512] = 0x60; rom[513] = 0xfe; /* BRA self */
}
static inline gw_machine *machine(void)
{
    gw_machine *m = NULL;
    gw_config c = {
        .struct_size = sizeof(c), .version = GW_API_VERSION,
        .profile = GW_PROFILE_VA3_NTSC_U, .reset_policy = GW_RESET_DETERMINISTIC_ZERO,
        .diagnostics = 1
    };
    CHECK(gw_create(&c, &m) == GW_OK, "create");
    return m;
}
static inline gw_diagnostic_record snapshot(gw_machine *m)
{
    gw_diagnostic_record d = {0}; d.struct_size = sizeof(d); d.version = GW_API_VERSION;
    CHECK(gw_get_diagnostics(m, &d) == GW_OK, "snapshot"); return d;
}
/* Phase 1 amendment (02-01): zero flags -> explicit run request. */
static inline gw_run_result run(gw_machine *m, uint64_t target)
{
    gw_run_result r = {0}; r.struct_size = sizeof(r); r.version = GW_API_VERSION;
    r.flags = GW_RUN_CONTINUE_PAST_FIELD; /* Run-to-target request. */
    CHECK(gw_run_until(m, target, &r) == GW_OK, "run"); return r;
}
/* Phase 1 amendment (02-01): zero flags -> explicit run request. */
static inline gw_run_result run_field(gw_machine *m, uint64_t target)
{
    gw_run_result r = {0}; r.struct_size = sizeof(r); r.version = GW_API_VERSION;
    /* Field-stop request: flags 0. */
    CHECK(gw_run_until(m, target, &r) == GW_OK, "run_field"); return r;
}
/* PROOF-07: every saving test validates the loader against the bytes the writer
 * just produced. The caller owns the GW_STATE_SIZE buffer and receives the
 * validated bytes in it, so the same buffer is what it hands to
 * gw_set_state_data; this helper never allocates or frees it. The hooks build
 * runs the validate-only cursor on the const source (it writes nothing); the
 * hooks-off build creates a scratch machine from the same config and ROM and
 * requires the public loader to accept the bytes. Returns GW_STATE_SIZE. */
static inline size_t state_save_and_validate(gw_machine *m, uint8_t *buffer)
{
    CHECK(gw_state_write(m, buffer) == (size_t)GW_STATE_SIZE,
          "save writes exactly GW_STATE_SIZE bytes");
#ifdef GW_TEST_HOOKS
    CHECK(gw_test_state_validate_cursor(m, buffer, GW_STATE_SIZE) ==
          (size_t)GW_STATE_SIZE, "save validates against its own bytes");
#else
    {
        gw_machine *scratch = NULL;
        gw_state_load_result r;
        CHECK(gw_create(&m->config, &scratch) == GW_OK, "scratch create");
        CHECK(gw_load_rom(scratch, m->rom, m->rom_size) == GW_OK,
              "scratch ROM load");
        memset(&r, 0, sizeof r);
        r.struct_size = sizeof r;
        r.version = GW_API_VERSION;
        CHECK(gw_set_state_data(scratch, buffer, GW_STATE_SIZE, &r) == GW_OK,
              "save validates against its own bytes");
        gw_destroy(scratch);
    }
#endif
    return (size_t)GW_STATE_SIZE;
}
static inline void same(gw_machine *a, gw_machine *b)
{
    gw_diagnostic_record x = snapshot(a), y = snapshot(b);
    uint8_t ax[GW_RAM_SIZE], bx[GW_RAM_SIZE];
    CHECK(memcmp(&x, &y, sizeof(x)) == 0, "same CPU/time/counters");
    CHECK(gw_peek_memory(a, 0xff0000, ax, sizeof(ax)) == GW_OK, "read RAM a");
    CHECK(gw_peek_memory(b, 0xff0000, bx, sizeof(bx)) == GW_OK, "read RAM b");
    CHECK(memcmp(ax, bx, sizeof(ax)) == 0, "same RAM");
}
/* Compare the complete borrowed raster immediately, while both API pointers
 * remain valid. Only the defined width-by-height pixels enter the comparison. */
static inline void same_video(gw_machine *a, gw_machine *b)
{
    gw_video_field af = {0}, bf = {0};
    const uint32_t *ap = NULL, *bp = NULL;
    af.struct_size = bf.struct_size = sizeof(af);
    af.version = bf.version = GW_API_VERSION;
    CHECK(gw_get_video_field(a, &af, &ap) == GW_OK &&
          gw_get_video_field(b, &bf, &bp) == GW_OK, "video available");
    CHECK(af.pixel_format == bf.pixel_format && af.width == bf.width && af.height == bf.height &&
          af.pitch_bytes == bf.pitch_bytes && af.start_tick == bf.start_tick &&
          af.end_tick == bf.end_tick && af.sequence == bf.sequence, "same video metadata");
    for (uint32_t y = 0; y < af.height; ++y)
        CHECK(memcmp((const uint8_t *)ap + (size_t)y * af.pitch_bytes,
                     (const uint8_t *)bp + (size_t)y * bf.pitch_bytes,
                     (size_t)af.width * sizeof(*ap)) == 0, "same defined borrowed video pixels");
}
#endif
