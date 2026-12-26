/* SPDX-License-Identifier: MIT
 * Region admission-notice contract. Proves the four-way region classifier
 * through gw_load_rom_ex with synthetic 1024-byte headers only:
 *
 *   60 Hz declarations (legacy J/U, the accepted hex nibbles, blank) load with
 *   flags 0; Europe declarations ('E'/'e', including "EUR") load with
 *   GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED; malformed declarations still
 *   reject with REGION_PROFILE_UNSUPPORTED and flags 0.
 *
 * The expectations are independent literals, never a second copy of the core
 * classifier. The same flag bit is also proven to be output-only: a later 60 Hz
 * load clears a prior Europe notice, and API 12 / the 48-byte result layout are
 * unchanged. No private ROM bytes or paths enter this file.
 */
#include "contract.h"

static void init_result(gw_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

/* Load one synthetic header with the given three region bytes and return the
 * typed result. The buffer is a fresh rom_init image every call. */
static gw_status load_region(gw_machine *m, const char bytes[3], gw_load_result *r)
{
    uint8_t rom[1024];
    rom_init(rom, sizeof(rom));
    memcpy(rom + 0x1F0, bytes, 3);
    init_result(r);
    return gw_load_rom_ex(m, rom, sizeof(rom), r);
}

static void expect_class(gw_machine *m, const char bytes[3], gw_status status,
    uint32_t flags)
{
    gw_load_result r;
    CHECK(load_region(m, bytes, &r) == status, "region case status");
    CHECK(r.status == status, "region case result status");
    CHECK(r.stage == GW_LOAD_STAGE_CARTRIDGE, "region case stage");
    CHECK(r.flags == flags, "region case flags");

    if (status == GW_OK) {
        CHECK(r.reason == GW_LOAD_REASON_NONE, "admitted region reason");
        CHECK(r.reserved[0] == 0 && r.reserved[1] == 0, "admitted region reserved");
    } else {
        CHECK(status == GW_ERROR_ROM, "rejected region status class");
        CHECK(r.reason == GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED,
              "rejected region typed reason");
        CHECK(r.observed_size == 1024, "rejected region observed size");
        CHECK(r.observed_stack_vector == 0xffff00u, "rejected region stack vector");
        CHECK(r.observed_reset_vector == 0x200u, "rejected region reset vector");
    }
}

int main(void)
{
    gw_machine *m = machine();
    gw_load_result r;

    /* Layout stays API 12 and 48 bytes: the notice is an output-only use of the
     * existing flags field, not a struct change. */
    CHECK(GW_API_VERSION == 12, "API version 12");
    CHECK(sizeof(gw_load_result) == 48, "load result stays 48 bytes");
    CHECK(GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED == 1, "notice is bit 0");

    /* 60 Hz declarations: no notice. */
    {
        static const char *const sixty[] = {
            "JUE", "JU ", "UE ", " J ", "U  ", "J  ",
            "1  ", "3  ", "4  ", "5  ", "6  ", "7  ", "9  ", "B  ",
            "C  ", "D  ", "F  ", "b  ", "c  ", "d  ", "f  ",
            "\0\0", "   ",
        };
        for (size_t i = 0; i < sizeof(sixty) / sizeof(sixty[0]); ++i)
            expect_class(m, sixty[i], GW_OK, 0);
    }

    /* Europe declarations: admitted with the typed PAL-timing notice. */
    expect_class(m, "E  ", GW_OK, GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED);
    expect_class(m, "e  ", GW_OK, GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED);
    expect_class(m, "EUR", GW_OK, GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED);

    /* Malformed declarations still fail closed with a zero flag. */
    {
        static const char *const malformed[] = {
            "8  ", "0  ", "2  ", "A  ", "S  ", "u  ",
        };
        for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i)
            expect_class(m, malformed[i], GW_ERROR_ROM, 0);
    }

    /* Explicit negative control: Europe sets the notice, JU does not, and a
     * later JU load clears a prior Europe notice because the result is fully
     * rewritten, not accumulated. */
    init_result(&r);
    {
        uint8_t rom[1024];
        rom_init(rom, sizeof(rom));
        memcpy(rom + 0x1F0, "EUR", 3);
        CHECK(gw_load_rom_ex(m, rom, sizeof(rom), &r) == GW_OK,
              "negative control Europe loads");
        CHECK(r.flags == GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED,
              "negative control Europe sets the notice");

        memcpy(rom + 0x1F0, "JU ", 3);
        CHECK(gw_load_rom_ex(m, rom, sizeof(rom), &r) == GW_OK,
              "negative control JU loads");
        CHECK(r.flags == 0, "negative control JU does not set the notice");
        CHECK(r.reason == GW_LOAD_REASON_NONE, "negative control JU reason");
    }

    /* A NULL result is the gw_load_rom wrapper path and still admits Europe. */
    {
        uint8_t rom[1024];
        rom_init(rom, sizeof(rom));
        memcpy(rom + 0x1F0, "E  ", 3);
        CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK,
              "NULL-result wrapper admits Europe");
    }

    gw_destroy(m);
    puts("region_notice_contract: PASS");
    return 0;
}
