/* SPDX-License-Identifier: MIT
 * API 7 typed load-result contract. Exercises gw_load_rom_ex and
 * gw_classify_config: the copy-out result, every typed reason at its boundary,
 * the documented precedence, config-stage mapping, no-mutation and the
 * VERSION/ARGUMENT output-unchanged rule.
 */
#include "contract.h"
#ifdef GW_TEST_HOOKS
#include "internal.h"
#endif

static void init_result(gw_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

static void check_reserved_zero(const gw_load_result *r, const char *name)
{
    CHECK(r->flags == 0 && r->reserved[0] == 0 && r->reserved[1] == 0, name);
}

/* Machine-state no-mutation check for a typed cartridge-stage rejection. */
static void rejected(gw_machine *m, const void *rom, size_t size, gw_status expected,
    uint32_t reason)
{
    gw_diagnostic_record before = snapshot(m), after;
    uint8_t ram_before[GW_RAM_SIZE], ram_after[GW_RAM_SIZE];
    uint8_t rom_before[1024], rom_after[1024];
    gw_load_result r;
    gw_status actual;
    init_result(&r);
    CHECK(gw_peek_memory(m, 0xff0000, ram_before, sizeof(ram_before)) == GW_OK, "prior RAM");
    CHECK(gw_peek_memory(m, 0, rom_before, sizeof(rom_before)) == GW_OK, "prior ROM");
    actual = gw_load_rom_ex(m, rom, size, &r);
    CHECK(actual == expected, "stable typed load error");
    CHECK(r.status == expected && r.stage == GW_LOAD_STAGE_CARTRIDGE && r.reason == reason,
          "typed cartridge outcome");
    check_reserved_zero(&r, "reserved words zero on rejection");
    after = snapshot(m);
    CHECK(memcmp(&before, &after, sizeof(before)) == 0,
          "rejected load preserves CPU/time/counters");
    CHECK(gw_peek_memory(m, 0xff0000, ram_after, sizeof(ram_after)) == GW_OK, "retained RAM");
    CHECK(gw_peek_memory(m, 0, rom_after, sizeof(rom_after)) == GW_OK, "retained ROM");
    CHECK(memcmp(ram_before, ram_after, sizeof(ram_after)) == 0,
          "rejected load preserves RAM");
    CHECK(memcmp(rom_before, rom_after, sizeof(rom_after)) == 0,
          "rejected load preserves ROM");
}

static int reason_is(const gw_load_result *r, uint32_t reason)
{
    return r->reason == reason;
}

static void negative_control(gw_machine *m, const uint8_t *rom)
{
    gw_load_result r;
    init_result(&r);
    CHECK(gw_load_rom_ex(m, rom, 4, &r) == GW_ERROR_ROM, "negative control baseline status");
    CHECK(reason_is(&r, GW_LOAD_REASON_INPUT_TOO_SMALL),
          "negative control baseline: correct reason detected");
    CHECK(!reason_is(&r, GW_LOAD_REASON_ODD_SIZE),
          "negative control: a wrong expected reason is rejected");
    puts("negative control (reason): PASS");
}

/* One config-stage case: classify fills stage/config reason and gw_create
 * returns the same status with the result unchanged. */
static void config_case(gw_config *c, gw_status expected, uint32_t reason)
{
    gw_load_result r;
    gw_machine *out = NULL;
    init_result(&r);
    CHECK(gw_classify_config(c, &r) == expected, "classify config status");
    CHECK(r.status == expected && r.stage == GW_LOAD_STAGE_CONFIG && r.reason == reason,
          "classify config typed outcome");
    check_reserved_zero(&r, "reserved zero on config rejection");
    CHECK(gw_classify_config(c, NULL) == expected, "classify config NULL result same status");
    CHECK(gw_create(c, &out) == expected && out == NULL, "gw_create same status, no machine");
}

int main(void)
{
    uint8_t rom[1024], bad[1024];
    gw_machine *m = machine();
    gw_machine *mapper;
    gw_load_result r;
    gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 0, {0, 0}, 0};

    CHECK(sizeof(gw_load_result) == 48, "load result is 48 bytes");
    /* The image stage and the eight image reasons are append-only values; the
     * 48-byte layout above and every existing reason value are unchanged. */
    CHECK(GW_LOAD_STAGE_IMAGE == 3, "image stage is value 3");
    CHECK(GW_LOAD_REASON_IMAGE_TRUNCATED == 11 &&
          GW_LOAD_REASON_IMAGE_AMBIGUOUS == 12 &&
          GW_LOAD_REASON_IMAGE_ENCODING_UNSUPPORTED == 13 &&
          GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED == 14 &&
          GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED == 15 &&
          GW_LOAD_REASON_IMAGE_SAVE_RAM_UNSUPPORTED == 16 &&
          GW_LOAD_REASON_IMAGE_TYPE_UNSUPPORTED == 17 &&
          GW_LOAD_REASON_IMAGE_HEADER_INCONSISTENT == 18,
          "image reason values are exactly 11..18");
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "baseline load");
    /* rom_init leaves the region field at 0x1F0 zero; an unspecified (blank)
     * field must load. This named assertion guards against "fixing" rom_init. */
    CHECK(rom[0x1F0] == 0 && rom[0x1F1] == 0 && rom[0x1F2] == 0,
          "rom_init leaves the region field zero");
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "blank region field accepted");

    /* Success fills size, vectors and zero reserved words. */
    init_result(&r);
    CHECK(gw_load_rom_ex(m, rom, sizeof(rom), &r) == GW_OK, "valid load");
    CHECK(r.status == GW_OK && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
          r.reason == GW_LOAD_REASON_NONE, "success typed outcome");
    CHECK(r.observed_size == sizeof(rom), "observed size");
    CHECK(r.observed_stack_vector == 0xffff00u && r.observed_reset_vector == 0x200u,
          "observed vectors");
    check_reserved_zero(&r, "reserved words zero on success");

    /* Size gates precede oddness: these odd sizes under the minimum are too
     * small, not odd. */
    {
        const size_t sizes[] = {0, 4, 511, 513};
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
            rejected(m, rom, sizes[i], GW_ERROR_ROM, GW_LOAD_REASON_INPUT_TOO_SMALL);
            init_result(&r);
            CHECK(gw_load_rom_ex(m, rom, sizes[i], &r) == GW_ERROR_ROM &&
                  r.observed_size == sizes[i], "too-small observed size");
        }
    }

    /* Oversize is rejected before any dereference. */
    rejected(m, rom, (size_t)GW_MAX_ROM_SIZE + 1, GW_ERROR_ROM,
             GW_LOAD_REASON_INPUT_TOO_LARGE);
    rejected(m, rom, SIZE_MAX, GW_ERROR_ROM, GW_LOAD_REASON_INPUT_TOO_LARGE);
    init_result(&r);
    CHECK(gw_load_rom_ex(m, rom, SIZE_MAX, &r) == GW_ERROR_ROM &&
          r.reason == GW_LOAD_REASON_INPUT_TOO_LARGE &&
          r.observed_size == (uint64_t)SIZE_MAX, "SIZE_MAX observed size");

    /* Oddness after the size gates. */
    {
        const size_t sizes[] = {515, 1023, (size_t)GW_MAX_ROM_SIZE - 1};
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
            rejected(m, rom, sizes[i], GW_ERROR_ROM, GW_LOAD_REASON_ODD_SIZE);
    }

    /* Stack vector: odd, below 0xe00006, and a frame outside work RAM. */
    {
        const uint32_t sps[] = {0xe00007u, 0xe00004u, 0x01000002u};
        for (size_t i = 0; i < sizeof(sps) / sizeof(sps[0]); ++i) {
            memcpy(bad, rom, sizeof(bad));
            put32(bad, sps[i]);
            rejected(m, bad, sizeof(bad), GW_ERROR_ROM, GW_LOAD_REASON_INVALID_STACK_VECTOR);
            init_result(&r);
            CHECK(gw_load_rom_ex(m, bad, sizeof(bad), &r) == GW_ERROR_ROM &&
                  r.observed_stack_vector == sps[i] && r.observed_reset_vector == 0x200u,
                  "stack vector observed on rejection");
        }
    }

    /* Reset vector: odd, below 512, and past size - 2. */
    {
        const uint32_t pcs[] = {0x201u, 0x100u, 1024u};
        for (size_t i = 0; i < sizeof(pcs) / sizeof(pcs[0]); ++i) {
            memcpy(bad, rom, sizeof(bad));
            put32(bad + 4, pcs[i]);
            rejected(m, bad, sizeof(bad), GW_ERROR_ROM, GW_LOAD_REASON_INVALID_RESET_VECTOR);
            init_result(&r);
            CHECK(gw_load_rom_ex(m, bad, sizeof(bad), &r) == GW_ERROR_ROM &&
                  r.observed_stack_vector == 0xffff00u && r.observed_reset_vector == pcs[i],
                  "reset vector observed on rejection");
        }
    }

    /* Mapper size gate: valid vectors and 1024 bytes under the Sega profile. */
    {
        gw_config mc = {sizeof(mc), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
            GW_RESET_DETERMINISTIC_ZERO, 0, {0, 0}, 0};
        mc.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
        mapper = NULL;
        CHECK(gw_create(&mc, &mapper) == GW_OK, "mapper machine create");
        init_result(&r);
        CHECK(gw_load_rom_ex(mapper, rom, sizeof(rom), &r) == GW_ERROR_ROM,
              "mapper size rejected");
        CHECK(r.status == GW_ERROR_ROM && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_MAPPER_SIZE_UNSUPPORTED, "mapper size typed");
        CHECK(r.observed_size == sizeof(rom) && r.observed_stack_vector == 0xffff00u &&
              r.observed_reset_vector == 0x200u, "mapper rejection observed values");
        check_reserved_zero(&r, "reserved zero on mapper rejection");
        gw_destroy(mapper);
    }

    /* Region gate: [0x1F0,0x1F3) accept/reject matrix. J/U in any byte accepts;
     * a space-padded 60 Hz hex nibble accepts (either case); E/e and the first
     * three bytes of EUROPE ("EUR") are admitted as Europe with the typed
     * notice in gw_load_rom_ex (gw_load_rom only reports success); unknown
     * bytes reject; blank and all-zero load. */
    {
        static const struct { char bytes[3]; int accepted; } region_cases[] = {
            {"JUE", 1}, {"JU ", 1}, {"UE ", 1}, {" J ", 1}, {"U  ", 1}, {"J  ", 1},
            {"1  ", 1}, {"4  ", 1}, {"5  ", 1}, {"7  ", 1}, {"C  ", 1}, {"D  ", 1},
            {"F  ", 1}, {"c  ", 1}, {"f  ", 1}, {"\0\0", 1}, {"   ", 1},
            {"E  ", 1}, {"e  ", 1}, {"EUR", 1},
            {"8  ", 0}, {"0  ", 0}, {"2  ", 0}, {"A  ", 0}, {"S  ", 0}, {"u  ", 0},
        };
        for (size_t i = 0; i < sizeof(region_cases) / sizeof(region_cases[0]); ++i) {
            memcpy(bad, rom, sizeof(bad));
            memcpy(bad + 0x1F0, region_cases[i].bytes, 3);
            if (region_cases[i].accepted)
                CHECK(gw_load_rom(m, bad, sizeof(bad)) == GW_OK,
                      "accepted region declaration");
            else
                rejected(m, bad, sizeof(bad), GW_ERROR_ROM,
                         GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED);
        }
    }

    /* Precedence: size before vectors, stack before reset; the region gate
     * loses to every earlier gate. */
    {
        memcpy(bad, rom, sizeof(bad));
        put32(bad, 0xe00007u); /* odd stack */
        put32(bad + 4, 0x201u); /* odd reset */
        rejected(m, bad, 513, GW_ERROR_ROM, GW_LOAD_REASON_INPUT_TOO_SMALL);
        rejected(m, bad, sizeof(bad), GW_ERROR_ROM, GW_LOAD_REASON_INVALID_STACK_VECTOR);

        /* A malformed region declaration loses to the stack vector gate. */
        memcpy(bad, rom, sizeof(bad));
        memcpy(bad + 0x1F0, "S  ", 3);
        put32(bad, 0xe00007u); /* odd stack */
        rejected(m, bad, sizeof(bad), GW_ERROR_ROM, GW_LOAD_REASON_INVALID_STACK_VECTOR);

        /* ... and to the reset vector gate. */
        memcpy(bad, rom, sizeof(bad));
        memcpy(bad + 0x1F0, "S  ", 3);
        put32(bad + 4, 0x201u); /* odd reset */
        rejected(m, bad, sizeof(bad), GW_ERROR_ROM, GW_LOAD_REASON_INVALID_RESET_VECTOR);

        /* ... and to the Sega mapper size gate (1024 bytes under the profile). */
        {
            gw_config pc = {sizeof(pc), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
                GW_RESET_DETERMINISTIC_ZERO, 0, {0, 0}, 0};
            gw_machine *pm = NULL;
            pc.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
            CHECK(gw_create(&pc, &pm) == GW_OK, "mapper precedence machine create");
            memcpy(bad, rom, sizeof(bad));
            memcpy(bad + 0x1F0, "S  ", 3);
            init_result(&r);
            CHECK(gw_load_rom_ex(pm, bad, sizeof(bad), &r) == GW_ERROR_ROM &&
                  r.stage == GW_LOAD_STAGE_CARTRIDGE &&
                  r.reason == GW_LOAD_REASON_MAPPER_SIZE_UNSUPPORTED,
                  "region loses to mapper size gate");
            gw_destroy(pm);
        }
    }

    /* Config-stage mapping: each field rejected through gw_classify_config and
     * gw_create with the same status. These four cases are the API-level
     * coverage for the config-stage rejection taxonomy reasons: they are
     * gw_classify_config/gw_create outcomes, not load outcomes. */
    c.profile = 2;
    config_case(&c, GW_ERROR_PROFILE, GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED);
    c.profile = GW_PROFILE_VA3_NTSC_U;
    c.save_profile = 99;
    config_case(&c, GW_ERROR_PROFILE, GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED);
    c.save_profile = GW_SAVE_PROFILE_NONE;
    c.mapper_profile = 99;
    config_case(&c, GW_ERROR_PROFILE, GW_LOAD_REASON_MAPPER_POLICY_UNSUPPORTED);
    c.mapper_profile = GW_MAPPER_PROFILE_NONE;
    c.reset_policy = 0;
    config_case(&c, GW_ERROR_UNSUPPORTED, GW_LOAD_REASON_RESET_POLICY_UNSUPPORTED);
    c.reset_policy = GW_RESET_DETERMINISTIC_ZERO;

    /* A valid cartridge loaded through gw_load_rom_ex never reports a
     * config-stage reason; a load outcome stays cartridge-stage. */
    init_result(&r);
    CHECK(gw_load_rom_ex(m, rom, sizeof(rom), &r) == GW_OK,
          "valid cartridge loads after the config negatives");
    CHECK(r.stage == GW_LOAD_STAGE_CARTRIDGE && r.reason == GW_LOAD_REASON_NONE,
          "valid cartridge never reports a config-stage reason");

    /* Valid config: classify NULL result matches gw_create success. */
    init_result(&r);
    CHECK(gw_classify_config(&c, &r) == GW_OK && r.status == GW_OK &&
          r.stage == GW_LOAD_STAGE_CONFIG && r.reason == GW_LOAD_REASON_NONE,
          "valid config typed outcome");
    CHECK(gw_classify_config(&c, NULL) == GW_OK, "valid config NULL result");
    {
        gw_machine *out = NULL;
        CHECK(gw_create(&c, &out) == GW_OK && out != NULL, "valid config creates");
        gw_destroy(out);
    }

    /* Wrong result size/version and ARGUMENT leave the result bytes unchanged. */
    {
        uint8_t before[48], after[48];
        memset(&r, 0xa5, sizeof(r));
        memcpy(before, &r, sizeof(before));
        CHECK(gw_load_rom_ex(m, rom, sizeof(rom), &r) == GW_ERROR_VERSION,
              "wrong result size/version rejected");
        memcpy(after, &r, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "VERSION leaves result bytes unchanged");

        init_result(&r);
        r.status = 0xdeadbeefu;
        memcpy(before, &r, sizeof(before));
        CHECK(gw_load_rom_ex(NULL, rom, sizeof(rom), &r) == GW_ERROR_ARGUMENT,
              "NULL machine");
        memcpy(after, &r, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "ARGUMENT leaves result bytes unchanged");

        init_result(&r);
        r.status = 0xdeadbeefu;
        memcpy(before, &r, sizeof(before));
        CHECK(gw_load_rom_ex(m, NULL, sizeof(rom), &r) == GW_ERROR_ARGUMENT,
              "NULL bytes");
        memcpy(after, &r, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "NULL bytes leaves result bytes unchanged");
    }

    /* A config-structure VERSION mismatch (wrong size or wrong version) leaves
     * the result unchanged, mirroring the result-structure VERSION rule. */
    {
        uint8_t before[48], after[48];
        gw_config bad = c;

        bad.version = GW_API_VERSION + 1;
        init_result(&r);
        r.status = 0xdeadbeefu;
        memcpy(before, &r, sizeof(before));
        CHECK(gw_classify_config(&bad, &r) == GW_ERROR_VERSION,
              "config version mismatch rejected");
        memcpy(after, &r, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "config VERSION leaves result bytes unchanged");

        bad = c;
        bad.struct_size = sizeof(bad) + 1;
        init_result(&r);
        r.status = 0xdeadbeefu;
        memcpy(before, &r, sizeof(before));
        CHECK(gw_classify_config(&bad, &r) == GW_ERROR_VERSION,
              "config size mismatch rejected");
        memcpy(after, &r, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "config size VERSION leaves result bytes unchanged");
    }

    /* gw_load_rom remains the NULL-result wrapper with unchanged status codes. */
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "wrapper success");
    CHECK(gw_load_rom(m, rom, 4) == GW_ERROR_ROM, "wrapper preserves ROM error");

#ifdef GW_TEST_HOOKS
    /* Forced allocation failure reports the typed memory reason. */
    gw_test_fail_next_rom_allocation(m);
    rejected(m, rom, sizeof(rom), GW_ERROR_MEMORY, GW_LOAD_REASON_MEMORY);
#endif

    negative_control(m, rom);
    gw_destroy(m);
    puts("load_result_contract: PASS");
    return 0;
}
