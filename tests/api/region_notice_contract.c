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

static void exercise_fixture(gw_machine *m, const char *path, uint32_t expected_profile)
{
    FILE *file = fopen(path, "rb");
    uint8_t *bytes = (uint8_t *)malloc(GW_MAX_ROM_SIZE);
    size_t size;
    gw_load_result load;
    gw_timing_info timing = { sizeof(timing), GW_API_VERSION };
    CHECK(file != NULL && bytes != NULL, "open fixture and allocate buffer");
    size = fread(bytes, 1, GW_MAX_ROM_SIZE, file);
    CHECK(!ferror(file) && feof(file), "fixture fits bounded buffer");
    fclose(file);
    init_result(&load);
    CHECK(gw_load_rom_ex(m, bytes, size, &load) == GW_OK, "load real fixture");
    CHECK(gw_get_timing(m, &timing) == GW_OK, "query real fixture timing");
    CHECK(timing.profile == expected_profile, "real fixture profile");
    free(bytes);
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

int main(int argc, char **argv)
{
    gw_machine *m = NULL;
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_AUTO,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_NONE, GW_DEVICE_NONE }, 0 };
    gw_load_result r;

    /* Layout stays API 12 and 48 bytes: the notice is an output-only use of the
     * existing flags field, not a struct change. */
    CHECK(GW_API_VERSION == 13, "API version 13");
    CHECK(sizeof(gw_load_result) == 48, "load result stays 48 bytes");
    CHECK(GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED == 1, "notice is bit 0");
    CHECK(gw_create(&c, &m) == GW_OK, "create AUTO machine");
    CHECK(argc == 1 || argc == 3, "zero or two fixture arguments");
    {
        gw_timing_info t;
        memset(&t, 0x5a, sizeof(t));
        t.struct_size = sizeof(t);
        t.version = GW_API_VERSION;
        CHECK(gw_get_timing(m, &t) == GW_ERROR_NOT_LOADED, "unloaded timing query");
        CHECK(t.profile == UINT32_C(0x5a5a5a5a), "unloaded query preserves output");
        t.struct_size--;
        CHECK(gw_get_timing(m, &t) == GW_ERROR_VERSION, "timing size version gate");
        CHECK(t.profile == UINT32_C(0x5a5a5a5a), "size refusal preserves output");
        t.struct_size = sizeof(t);
        t.version = GW_API_VERSION + 1u;
        CHECK(gw_get_timing(m, &t) == GW_ERROR_VERSION, "timing API version gate");
        CHECK(gw_get_timing(NULL, &t) == GW_ERROR_ARGUMENT, "NULL machine rejected first");
        CHECK(gw_get_timing(m, NULL) == GW_ERROR_ARGUMENT, "NULL timing output rejected");
    }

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

    if (argc == 3) {
        exercise_fixture(m, argv[1], GW_PROFILE_VA3_PAL_E);
        exercise_fixture(m, argv[2], GW_PROFILE_VA3_NTSC_U);
    }

    /* Europe declarations: admitted with the typed PAL-timing notice. */
    expect_class(m, "E  ", GW_OK, GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED);
    expect_class(m, "e  ", GW_OK, GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED);
    expect_class(m, "EUR", GW_OK, GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED);

    /* AUTO resolves the declaration matrix and exposes timing before execution. */
    {
        static const struct { const char *field; uint32_t profile; uint32_t reason; } cases[] = {
            { "1  ", GW_PROFILE_VA3_NTSC_J, GW_TIMING_REASON_DECLARATION },
            { "3  ", GW_PROFILE_VA3_NTSC_J, GW_TIMING_REASON_DECLARATION },
            { "4  ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
            { "5  ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
            { "6  ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
            { "7  ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
            { "9  ", GW_PROFILE_VA3_NTSC_J, GW_TIMING_REASON_DECLARATION },
            { "B  ", GW_PROFILE_VA3_NTSC_J, GW_TIMING_REASON_DECLARATION },
            { "C  ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
            { "D  ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
            { "F  ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
            { "e  ", GW_PROFILE_VA3_PAL_E, GW_TIMING_REASON_DECLARATION },
            { "EJU", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
            { "\0\0", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_BLANK_FALLBACK },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            gw_timing_info t = { sizeof(t), GW_API_VERSION };
            CHECK(load_region(m, cases[i].field, &r) == GW_OK, "AUTO selection load");
            CHECK(gw_get_timing(m, &t) == GW_OK, "AUTO timing query");
            CHECK(t.profile == cases[i].profile && t.reason == cases[i].reason,
                  "AUTO profile and reason");
            CHECK(t.line_ticks == 3420, "common line timing");
            CHECK(t.ready == (cases[i].profile == GW_PROFILE_VA3_PAL_E ? 0u : 1u),
                  "profile readiness");
            CHECK(t.lines_per_field == (t.ready ? 262u : 313u) &&
                  t.field_ticks == (t.ready ? 896040u : 1070460u) &&
                  t.master_hz == (t.ready ? UINT64_C(53693175) : UINT64_C(53203424)),
                  "profile timing tuple");
            if (cases[i].profile == GW_PROFILE_VA3_PAL_E) {
                gw_run_result run_result = {0};
                uint64_t tick = m->tick;
                run_result.struct_size = sizeof(run_result);
                run_result.version = GW_API_VERSION;
                run_result.requested_tick = UINT64_C(0x1234);
                run_result.actual_tick = UINT64_C(0x5678);
                CHECK(gw_run_until(m, tick, &run_result) == GW_ERROR_UNSUPPORTED,
                      "PAL zero-distance run blocked");
                CHECK(m->tick == tick && m->event_count == 0,
                      "PAL rejection leaves tick and events unchanged");
                CHECK(run_result.requested_tick == UINT64_C(0x1234) &&
                      run_result.actual_tick == UINT64_C(0x5678),
                      "PAL rejection leaves run result unchanged");
            }
        }
    }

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

    /* An explicit U override wins over a valid E declaration, while retaining
     * the E-only notice and the legacy executable trajectory. */
    {
        gw_machine *explicit_u = NULL;
        gw_config explicit_config = c;
        uint8_t rom[1024];
        gw_timing_info timing = { sizeof(timing), GW_API_VERSION };
        gw_run_result run_result = {0};
        explicit_config.profile = GW_PROFILE_VA3_NTSC_U;
        CHECK(gw_create(&explicit_config, &explicit_u) == GW_OK,
              "create explicit U machine");
        rom_init(rom, sizeof(rom));
        memcpy(rom + 0x1F0, "E  ", 3);
        init_result(&r);
        CHECK(gw_load_rom_ex(explicit_u, rom, sizeof(rom), &r) == GW_OK,
              "explicit U admits E declaration");
        CHECK(r.flags == GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED,
              "explicit U retains E notice");
        CHECK(gw_get_timing(explicit_u, &timing) == GW_OK &&
              timing.profile == GW_PROFILE_VA3_NTSC_U &&
              timing.reason == GW_TIMING_REASON_EXPLICIT && timing.ready == 1,
              "explicit U timing query");
        run_result.struct_size = sizeof(run_result);
        run_result.version = GW_API_VERSION;
        run_result.flags = GW_RUN_CONTINUE_PAST_FIELD;
        CHECK(gw_run_until(explicit_u, 300, &run_result) == GW_OK,
              "explicit U run succeeds");
        gw_destroy(explicit_u);
    }

    gw_destroy(m);
    puts("region_notice_contract: PASS");
    return 0;
}
