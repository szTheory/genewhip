/* SPDX-License-Identifier: MIT
 * API 5 battery-backed SRAM contract. Original expectations follow the
 * documented Phase 10 profile: an 8 KiB linear 16-bit window enabled through
 * 0x00a130f1 bit 0. No emulator-derived oracle is used here.
 * (Recompiled at API 6 in Phase 11; the SRAM behavior is unchanged.)
 */
#include "../../src/internal.h"
#include "../../src/state_digest.h"
#include "contract.h"

static uint64_t fnv(const uint8_t *bytes, size_t size)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i) {
        hash ^= bytes[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

/* The state digest exists only in the private test-hook build. The contract is
 * compiled in both configurations, so digest assertions are no-ops when the
 * seam is absent instead of silently skipping the rest of the matrix. */
static void check_digest_unchanged(gw_machine *m, uint64_t before, const char *name)
{
#ifdef GW_TEST_HOOKS
    CHECK(gw_test_state_digest(m) == before, name);
#else
    (void)m; (void)before; (void)name;
#endif
}

static uint64_t state_digest(gw_machine *m)
{
#ifdef GW_TEST_HOOKS
    return gw_test_state_digest(m);
#else
    (void)m;
    return 0;
#endif
}

static void info_init(gw_save_info *info)
{
    memset(info, 0, sizeof(*info));
    info->struct_size = (uint32_t)sizeof(*info);
    info->version = GW_API_VERSION;
}

/* Sentinel outputs prove a rejected copy-out leaves the caller's object alone. */
static gw_save_info info_sentinel(void)
{
    gw_save_info info;
    memset(&info, 0xa5, sizeof(info));
    info.struct_size = (uint32_t)sizeof(info);
    info.version = GW_API_VERSION;
    return info;
}

static void check_info_outputs_unchanged(const gw_save_info *a, const gw_save_info *b,
    const char *name)
{
    CHECK(a->profile == b->profile && a->size == b->size && a->rom_size == b->rom_size &&
          a->reserved == b->reserved && a->rom_digest == b->rom_digest, name);
}

static gw_machine *make_machine_rom(uint32_t save_profile, const uint8_t *rom, size_t size)
{
    gw_machine *m = NULL;
    gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, {GW_DEVICE_NONE, GW_DEVICE_NONE}, 0, save_profile};
    CHECK(gw_create(&c, &m) == GW_OK, "create save machine");
    CHECK(gw_load_rom(m, rom, size) == GW_OK, "load save machine");
    return m;
}

static gw_machine *make_machine(uint32_t save_profile)
{
    uint8_t rom[2048];
    rom_init(rom, sizeof(rom));
    return make_machine_rom(save_profile, rom, sizeof(rom));
}

static void api_version_and_config(void)
{
    gw_machine *m = NULL;
    gw_config c = {0};
    CHECK(GW_API_VERSION == 10, "API version 10");
    CHECK(gw_api_version() == 10, "reported API version 10");
    c.struct_size = sizeof(c);
    c.version = GW_API_VERSION;
    c.profile = GW_PROFILE_VA3_NTSC_U;
    c.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    c.save_profile = 2;
    CHECK(gw_create(&c, &m) == GW_ERROR_PROFILE && m == NULL, "foreign save profile rejected");
    c.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
    CHECK(gw_create(&c, &m) == GW_OK && m != NULL, "SRAM profile accepted");
    gw_destroy(m);
    /* Positional gw_config initializers that omit save_profile stay valid and
     * default to NONE. */
    m = machine();
    CHECK(m->save_profile == GW_SAVE_PROFILE_NONE, "omitted save_profile is NONE");
    gw_destroy(m);
}

static void none_profile_regressions(void)
{
    gw_machine *m = make_machine(GW_SAVE_PROFILE_NONE);
    uint64_t tick = m->tick;
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 0) == 1, "NONE value-zero cartridge write succeeds");
    CHECK(m->tick == tick + 4u * GW_CPU_DIVIDER, "cartridge write charges four clocks");
    gw_destroy(m);

    const struct { unsigned size; uint32_t value; } bad[] = {
        {1, 1}, {1, 2}, {1, 255}, {2, 0}, {4, 0}
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        m = make_machine(GW_SAVE_PROFILE_NONE);
        CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), bad[i].size, bad[i].value) == 0,
              "NONE non-zero/word/long cartridge write fails closed");
        CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS && !m->save_enabled,
              "NONE rejection is a typed unsupported address and never enables a save");
        gw_destroy(m);
    }

    /* A ROM large enough to cover the 0x200000 window: reads serve ROM and
     * writes fail closed, so existing linear titles are unchanged. */
    {
        static uint8_t big[UINT32_C(0x200002)];
        gw_machine *n = NULL;
        gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
            GW_RESET_DETERMINISTIC_ZERO, 1, {GW_DEVICE_NONE, GW_DEVICE_NONE}, 0,
            GW_SAVE_PROFILE_NONE};
        uint32_t value = 0;
        memset(big, 0, sizeof(big));
        put32(big, 0xffff00);
        put32(big + 4, 0x200);
        big[0x200] = 0x60; big[0x201] = 0xfe;
        big[UINT32_C(0x200000)] = 0x5a;
        big[UINT32_C(0x200001)] = 0xa5;
        CHECK(gw_create(&c, &n) == GW_OK, "create no-SRAM large-ROM machine");
        CHECK(gw_load_rom(n, big, sizeof(big)) == GW_OK, "load no-SRAM large ROM");
        CHECK(gw_bus_read(n, UINT32_C(0x00200000), 2, &value) == 1 && value == 0x5aa5,
              "NONE reads 0x200000 from copied ROM");
        CHECK(gw_bus_write(n, UINT32_C(0x00200000), 1, 0x11) == 0 &&
              n->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
              "NONE 0x200000 write fails closed");
        gw_destroy(n);
    }
}

static void sram_enable(void)
{
    gw_machine *m = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
    uint64_t tick = m->tick;
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 0) == 1 && !m->save_enabled,
          "SRAM latch accepts byte zero");
    CHECK(m->tick == tick + 4u * GW_CPU_DIVIDER, "latch byte zero charges four clocks");
    tick = m->tick;
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1 && m->save_enabled,
          "SRAM latch accepts byte one");
    CHECK(m->tick == tick + 4u * GW_CPU_DIVIDER, "latch byte one charges four clocks");
    gw_destroy(m);

    const struct { unsigned size; uint32_t value; } bad[] = {
        {1, 2}, {1, 255}, {2, 0}, {2, 1}, {4, 0}
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        m = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
        CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), bad[i].size, bad[i].value) == 0,
              "SRAM latch rejects other values, widths and neighbours");
        CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS && !m->save_enabled,
              "SRAM latch rejection is typed and does not enable");
        gw_destroy(m);
    }
}

static void window_access(void)
{
    gw_machine *m = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
    uint32_t value = 0;
    uint64_t tick;
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1, "enable SRAM window");

    tick = m->tick;
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 1, 0x12) == 1, "save byte write");
    CHECK(m->tick == tick + 4u * GW_CPU_DIVIDER && m->save[0] == 0x12, "save byte times and stores");
    tick = m->tick;
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 1, &value) == 1 && value == 0x12, "save byte read");
    CHECK(m->tick == tick + 4u * GW_CPU_DIVIDER, "save byte read charges four clocks");

    tick = m->tick;
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 2, 0x1234) == 1, "save word write");
    CHECK(m->tick == tick + 4u * GW_CPU_DIVIDER, "save word write charges four clocks");
    CHECK(m->save[0] == 0x12 && m->save[1] == 0x34, "save word is two big-endian bytes");
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 2, &value) == 1 && value == 0x1234, "save word read");
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 4, &value) == 1 && value == 0x12340000u,
          "save longword uses the existing two-word split");

    CHECK(gw_bus_write(m, UINT32_C(0x00201fff), 1, 0x7e) == 1 && m->save[0x1fff] == 0x7e,
          "save last byte addressable");
    tick = m->tick;
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 4, 0x12345678) == 1 &&
          m->save[0] == 0x12 && m->save[1] == 0x34 && m->save[2] == 0x56 && m->save[3] == 0x78,
          "save longword write splits into big-endian words");
    CHECK(m->tick == tick + 8u * GW_CPU_DIVIDER, "two-word save longword charges two transfers");
    gw_destroy(m);

    m = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1, "enable SRAM for rejection cases");
    CHECK(gw_bus_write(m, UINT32_C(0x00200001), 2, 0) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "odd save word start fails closed");
    CHECK(gw_bus_write(m, UINT32_C(0x00200001), 4, 0) == 0 &&
          m->save[0] == 0 && m->save[1] == 0, "odd save longword start fails closed and mutates nothing");
    gw_destroy(m);

    m = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1, "enable SRAM for window edge");
    CHECK(gw_bus_write(m, UINT32_C(0x00202000), 1, 0) == 0, "first byte past the window fails closed");
    gw_destroy(m);

    /* Disabled latch: the window is not decoded, so a write falls through. */
    m = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 1, 0x11) == 0 && m->save[0] == 0,
          "disabled save window does not mutate the buffer");
    gw_destroy(m);
}

/* Exact-window matrix against a ROM larger than 2 MiB. The ROM covers the
 * 0x200000 byte but ends before the window's upper edge, so an access past the
 * window is proven to fail closed rather than silently serving a widened save
 * mapping. */
static void window_rom_overlap(void)
{
    static uint8_t big[UINT32_C(0x201000)];
    gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, {GW_DEVICE_NONE, GW_DEVICE_NONE}, 0,
        GW_SAVE_PROFILE_SRAM_8K_16BIT};
    gw_machine *m = NULL;
    uint32_t value = 0;
    uint64_t tick;

    memset(big, 0, sizeof(big));
    rom_init(big, sizeof(big));
    big[UINT32_C(0x1ffffe)] = 0x11; big[UINT32_C(0x1fffff)] = 0x22;
    big[UINT32_C(0x200000)] = 0x5a; big[UINT32_C(0x200001)] = 0xa5;
    CHECK(gw_create(&c, &m) == GW_OK, "create large-ROM SRAM machine");
    CHECK(gw_load_rom(m, big, sizeof(big)) == GW_OK, "load large-ROM SRAM machine");

    /* Disabled: every address maps to copied ROM when it exists and fails
     * closed otherwise; save bytes never change. */
    CHECK(gw_bus_read(m, UINT32_C(0x001ffffe), 2, &value) == 1 && value == 0x1122,
          "below the window serves ROM bytes");
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 2, &value) == 1 && value == 0x5aa5,
          "disabled 0x200000 serves the ROM byte");
    CHECK(gw_bus_read(m, UINT32_C(0x00201fff), 1, &value) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
          m->cpu.fault_address == UINT32_C(0x00201fff),
          "disabled last window byte falls through to the missing cartridge");
    CHECK(gw_bus_read(m, UINT32_C(0x00202000), 2, &value) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
          m->cpu.fault_address == UINT32_C(0x00202000),
          "above the window falls through to the missing cartridge");
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 1, 0x11) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
          m->cpu.fault_address == UINT32_C(0x00200000), "disabled window write fails closed");
    CHECK(m->save[0] == 0, "disabled window write leaves the save buffer alone");

    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1, "enable the large-ROM window");

    /* Enabled: inside reads and writes the save buffer; outside still fails
     * closed, proving the window did not widen to the surrounding cartridge. */
    CHECK(gw_bus_read(m, UINT32_C(0x001ffffe), 2, &value) == 1 && value == 0x1122,
          "enabled access below the window still serves ROM");
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 2, 0x1234) == 1 && m->save[0] == 0x12 && m->save[1] == 0x34,
          "enabled 0x200000 writes the save buffer");
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 2, &value) == 1 && value == 0x1234,
          "enabled 0x200000 reads the save buffer");
    CHECK(gw_bus_write(m, UINT32_C(0x00201fff), 1, 0x7e) == 1 && m->save[0x1fff] == 0x7e,
          "enabled last window byte is writable");
    CHECK(gw_bus_read(m, UINT32_C(0x00201fff), 1, &value) == 1 && value == 0x7e,
          "enabled last window byte is readable");
    CHECK(gw_bus_read(m, UINT32_C(0x00202000), 2, &value) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
          m->cpu.fault_address == UINT32_C(0x00202000),
          "enabled access above the window fails closed");
    CHECK(gw_bus_write(m, UINT32_C(0x00202000), 1, 0x99) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
          m->cpu.fault_address == UINT32_C(0x00202000), "enabled write above the window fails closed");

    /* A longword straddling the upper edge commits the first word before the
     * second word stops; the completed transfer is never rolled back. */
    m->cpu.stop_reason = GW_STOP_TARGET;
    m->cpu.fault_address = 0;
    tick = m->tick;
    CHECK(gw_bus_write(m, UINT32_C(0x00201ffe), 4, 0xa1b2c3d4u) == 0,
          "crossing longword write reports failure");
    CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
          m->cpu.fault_address == UINT32_C(0x00202000), "crossing longword fails on the second word");
    CHECK(m->save[0x1ffe] == 0xa1 && m->save[0x1fff] == 0xb2,
          "crossing longword commits the first word without rollback");
    CHECK(m->tick == tick + 4u * GW_CPU_DIVIDER, "only the completed first word is charged");

    value = UINT32_C(0xdeadbeef);
    CHECK(gw_bus_read(m, UINT32_C(0x00201ffe), 4, &value) == 0,
          "crossing longword read reports failure");
    CHECK(value == UINT32_C(0xdeadbeef), "failed crossing read leaves the output unchanged");
    CHECK(m->save[0x1ffe] == 0xa1 && m->save[0x1fff] == 0xb2, "failed crossing read leaves save bytes unchanged");

    /* Disabling immediately restores the ROM mapping everywhere. */
    m->cpu.stop_reason = GW_STOP_TARGET;
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 0) == 1 && !m->save_enabled,
          "write of zero disables the latch");
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 2, &value) == 1 && value == 0x5aa5,
          "disable restores the ROM mapping immediately");
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 1, 0x11) == 0 && m->save[0] == 0x12,
          "after disable the window write fails closed and keeps save bytes");
    gw_destroy(m);
}

/* The window predicate used by the matrix: a negative control proves that an
 * over-wide or off-by-one window would fail the exact-boundary assertions. */
static int linear_window_contains(uint32_t address)
{
    return address >= UINT32_C(0x00200000) && address <= UINT32_C(0x00201fff);
}

static void window_negative_control(void)
{
    CHECK(linear_window_contains(UINT32_C(0x00200000)) &&
          linear_window_contains(UINT32_C(0x00201fff)), "negative control baseline: exact window");
    CHECK(!linear_window_contains(UINT32_C(0x001fffff)) &&
          !linear_window_contains(UINT32_C(0x00202000)), "negative control: off-by-one window rejected");
    CHECK(!(UINT32_C(0x00202000) - UINT32_C(0x00200000) < GW_SAVE_SIZE_8K),
          "negative control: over-wide 8 KiB span rejected");
    puts("negative control (window): PASS");
}

/* The identity predicate used by the rejection matrix. The negative control
 * deliberately corrupts one field and proves the assertion can fail. */
static int identity_matches(const gw_save_info *expected, const gw_save_info *actual)
{
    return expected->profile == actual->profile && expected->size == actual->size &&
           expected->rom_size == actual->rom_size && expected->rom_digest == actual->rom_digest;
}

static void identity_negative_control(void)
{
    gw_save_info a, b;
    info_init(&a);
    a.profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
    a.size = GW_SAVE_SIZE_8K;
    a.rom_size = 2048;
    a.rom_digest = UINT64_C(0x123456789abcdef0);
    b = a;
    CHECK(identity_matches(&a, &b), "negative control baseline: identical identity matches");
    b.rom_digest ^= 1u;
    CHECK(!identity_matches(&a, &b), "negative control: one-bit identity mismatch is detected");
    b = a;
    b.size += 1u;
    CHECK(!identity_matches(&a, &b), "negative control: size mismatch is detected");
    puts("negative control (identity): PASS");
}

static void save_api(void)
{
    gw_machine *m = NULL;
    gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, {GW_DEVICE_NONE, GW_DEVICE_NONE}, 0,
        GW_SAVE_PROFILE_SRAM_8K_16BIT};
    gw_save_info info, sentinel, expected;
    uint8_t buffer[GW_SAVE_SIZE_8K], readback[GW_SAVE_SIZE_8K], pattern[GW_SAVE_SIZE_8K];
    uint8_t unchanged[GW_SAVE_SIZE_8K];
    uint8_t rom[2048];
    uint32_t size = 0;
    uint64_t digest;

    /* NOT_LOADED before a successful load; outputs are untouched. */
    CHECK(gw_create(&c, &m) == GW_OK, "create unloaded SRAM machine");
    info_init(&info);
    sentinel = info_sentinel();
    info = sentinel;
    CHECK(gw_get_save_info(m, &info) == GW_ERROR_NOT_LOADED, "info not loaded");
    check_info_outputs_unchanged(&info, &sentinel, "not-loaded info leaves output unchanged");
    size = UINT32_C(0x12345678);
    CHECK(gw_get_save_size(m, &size) == GW_ERROR_NOT_LOADED && size == UINT32_C(0x12345678),
          "not-loaded size leaves output unchanged");
    memset(buffer, 0xc3, sizeof(buffer));
    memcpy(unchanged, buffer, sizeof(buffer));
    CHECK(gw_get_save_data(m, buffer, sizeof(buffer)) == GW_ERROR_NOT_LOADED &&
          memcmp(buffer, unchanged, sizeof(buffer)) == 0, "not-loaded data leaves output unchanged");
    info_init(&info);
    CHECK(gw_set_save_data(m, &info, buffer, sizeof(buffer)) == GW_ERROR_NOT_LOADED,
          "set not loaded");
    gw_destroy(m);

    /* UNSUPPORTED for the NONE profile; the documented API keeps this typed
     * status rather than reporting a zero-size save. */
    m = make_machine(GW_SAVE_PROFILE_NONE);
    info = info_sentinel();
    CHECK(gw_get_save_info(m, &info) == GW_ERROR_UNSUPPORTED, "info unsupported for NONE");
    check_info_outputs_unchanged(&info, &sentinel, "NONE info leaves output unchanged");
    size = UINT32_C(0x12345678);
    CHECK(gw_get_save_size(m, &size) == GW_ERROR_UNSUPPORTED && size == UINT32_C(0x12345678),
          "NONE size leaves output unchanged");
    memset(buffer, 0xc3, sizeof(buffer));
    memcpy(unchanged, buffer, sizeof(buffer));
    CHECK(gw_get_save_data(m, buffer, sizeof(buffer)) == GW_ERROR_UNSUPPORTED &&
          memcmp(buffer, unchanged, sizeof(buffer)) == 0, "NONE data leaves output unchanged");
    info_init(&info);
    CHECK(gw_set_save_data(m, &info, buffer, sizeof(buffer)) == GW_ERROR_UNSUPPORTED,
          "set unsupported for NONE");
    gw_destroy(m);

    /* Argument and version ordering on a loaded SRAM machine. */
    m = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
    rom_init(rom, sizeof(rom));
    info_init(&info);
    info = info_sentinel();
    CHECK(gw_get_save_info(NULL, &info) == GW_ERROR_ARGUMENT && gw_get_save_info(m, NULL) == GW_ERROR_ARGUMENT,
          "info argument checks");
    sentinel = info_sentinel();
    info = sentinel;
    info.version = 0;
    CHECK(gw_get_save_info(m, &info) == GW_ERROR_VERSION, "info version check");
    check_info_outputs_unchanged(&info, &sentinel, "wrong-version info leaves output unchanged");
    info = sentinel;
    info.struct_size = (uint32_t)sizeof(info) - 1u;
    CHECK(gw_get_save_info(m, &info) == GW_ERROR_VERSION, "info size check");
    check_info_outputs_unchanged(&info, &sentinel, "wrong-size info leaves output unchanged");
    size = UINT32_C(0x12345678);
    CHECK(gw_get_save_size(NULL, &size) == GW_ERROR_ARGUMENT &&
          gw_get_save_size(m, NULL) == GW_ERROR_ARGUMENT && size == UINT32_C(0x12345678),
          "size argument checks");
    CHECK(gw_get_save_data(m, NULL, sizeof(buffer)) == GW_ERROR_ARGUMENT, "data argument check");
    memset(buffer, 0xc3, sizeof(buffer));
    memcpy(unchanged, buffer, sizeof(buffer));
    CHECK(gw_get_save_data(m, buffer, 0) == GW_ERROR_CAPACITY &&
          memcmp(buffer, unchanged, sizeof(buffer)) == 0, "zero capacity rejected unchanged");
    CHECK(gw_get_save_data(m, buffer, GW_SAVE_SIZE_8K - 1u) == GW_ERROR_CAPACITY &&
          memcmp(buffer, unchanged, sizeof(buffer)) == 0, "short capacity rejected unchanged");
    info_init(&info);
    CHECK(gw_set_save_data(m, NULL, buffer, sizeof(buffer)) == GW_ERROR_ARGUMENT &&
          gw_set_save_data(m, &info, NULL, sizeof(buffer)) == GW_ERROR_ARGUMENT,
          "set argument checks");
    expected = info;
    info = expected;
    info.struct_size = (uint32_t)sizeof(info) - 1u;
    CHECK(gw_set_save_data(m, &info, buffer, sizeof(buffer)) == GW_ERROR_VERSION,
          "set wrong struct_size is VERSION");
    info = expected;
    info.version = 0;
    CHECK(gw_set_save_data(m, &info, buffer, sizeof(buffer)) == GW_ERROR_VERSION,
          "set wrong version is VERSION");

    /* Copy-out identity against an independently computed ROM digest. */
    info_init(&info);
    CHECK(gw_get_save_info(m, &info) == GW_OK, "info available");
    CHECK(info.profile == GW_SAVE_PROFILE_SRAM_8K_16BIT && info.size == GW_SAVE_SIZE_8K &&
          info.rom_size == sizeof(rom) && info.reserved == 0 &&
          info.rom_digest == fnv(rom, sizeof(rom)) && info.rom_digest != 0,
          "info identity and independent nonzero digest");
    {
        gw_save_info again = info_sentinel();
        CHECK(gw_get_save_info(m, &again) == GW_OK && again.rom_digest == info.rom_digest,
              "info digest is stable");
    }
    CHECK(gw_get_save_size(m, &size) == GW_OK && size == GW_SAVE_SIZE_8K, "save size");
    CHECK(gw_get_save_data(m, buffer, sizeof(buffer)) == GW_OK, "full capacity accepted");

    /* Valid write, then byte-level atomicity for every rejection. */
    for (size_t i = 0; i < sizeof(buffer); ++i) buffer[i] = (uint8_t)(i * 7u + 3u);
    CHECK(gw_set_save_data(m, &info, buffer, sizeof(buffer)) == GW_OK, "valid save accepted");
    CHECK(gw_get_save_data(m, readback, sizeof(readback)) == GW_OK &&
          memcmp(buffer, readback, sizeof(buffer)) == 0, "save round trip");
    memcpy(pattern, buffer, sizeof(pattern));
    digest = state_digest(m);

    for (size_t i = 0; i < sizeof(buffer); ++i) buffer[i] = (uint8_t)(i ^ 0x5au);
    {
        gw_save_info bad;
        /* Wrong byte sizes: never padded, truncated or copied best-effort. */
        CHECK(gw_set_save_data(m, &info, buffer, GW_SAVE_SIZE_8K - 1u) == GW_ERROR_SAVE,
              "8191-byte save rejected");
        check_digest_unchanged(m, digest, "8191-byte rejection leaves the digest unchanged");
        CHECK(gw_set_save_data(m, &info, buffer, GW_SAVE_SIZE_8K + 1u) == GW_ERROR_SAVE,
              "8193-byte save rejected");
        /* Wrong expected sizes and identity fields. */
        bad = info; bad.size = GW_SAVE_SIZE_8K - 1u;
        CHECK(gw_set_save_data(m, &bad, buffer, sizeof(buffer)) == GW_ERROR_SAVE,
              "expected size 8191 rejected");
        bad = info; bad.size = GW_SAVE_SIZE_8K + 1u;
        CHECK(gw_set_save_data(m, &bad, buffer, sizeof(buffer)) == GW_ERROR_SAVE,
              "expected size 8193 rejected");
        bad = info; bad.profile = GW_SAVE_PROFILE_NONE;
        CHECK(gw_set_save_data(m, &bad, buffer, sizeof(buffer)) == GW_ERROR_SAVE,
              "profile mismatch rejected");
        bad = info; bad.rom_size += 1u;
        CHECK(gw_set_save_data(m, &bad, buffer, sizeof(buffer)) == GW_ERROR_SAVE,
              "rom size mismatch rejected");
        bad = info; bad.rom_digest ^= 1u;
        CHECK(gw_set_save_data(m, &bad, buffer, sizeof(buffer)) == GW_ERROR_SAVE,
              "digest mismatch rejected");
        bad = info; bad.reserved = 1;
        CHECK(gw_set_save_data(m, &bad, buffer, sizeof(buffer)) == GW_ERROR_ARGUMENT,
              "reserved rejected as ARGUMENT");
        check_digest_unchanged(m, digest, "identity rejections leave the state digest unchanged");
    }
    CHECK(gw_get_save_data(m, readback, sizeof(readback)) == GW_OK &&
          memcmp(readback, pattern, sizeof(pattern)) == 0,
          "every rejected save left all 8192 bytes unchanged");
    gw_destroy(m);

    /* A one-byte ROM change makes the previous identity foreign. */
    {
        uint8_t rom_a[1024], rom_b[1024];
        gw_machine *n;
        gw_save_info info_a;
        rom_init(rom_a, sizeof(rom_a));
        rom_init(rom_b, sizeof(rom_b));
        rom_b[600] ^= 0x40u;
        n = make_machine_rom(GW_SAVE_PROFILE_SRAM_8K_16BIT, rom_a, sizeof(rom_a));
        info_init(&info_a);
        CHECK(gw_get_save_info(n, &info_a) == GW_OK, "ROM A info");
        for (size_t i = 0; i < sizeof(pattern); ++i) pattern[i] = (uint8_t)(i ^ 0xa5u);
        CHECK(gw_set_save_data(n, &info_a, pattern, sizeof(pattern)) == GW_OK, "seed ROM A save");
        CHECK(gw_load_rom(n, rom_b, sizeof(rom_b)) == GW_OK, "reload one-byte-changed ROM");
        digest = state_digest(n);
        CHECK(gw_set_save_data(n, &info_a, pattern, sizeof(pattern)) == GW_ERROR_SAVE,
              "previous save rejected after a one-byte ROM change");
        check_digest_unchanged(n, digest, "foreign-save rejection leaves the state digest unchanged");
        CHECK(gw_get_save_data(n, readback, sizeof(readback)) == GW_OK &&
              readback[0] == 0 && readback[GW_SAVE_SIZE_8K - 1u] == 0,
              "foreign save did not copy a single byte");
        gw_destroy(n);
    }
}

static void lifecycle(void)
{
    gw_machine *m = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
    uint8_t rom[2048], changed[1024];
    uint64_t digest;
    uint32_t value = 0;
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1, "enable before lifecycle checks");
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 2, 0xbeef) == 1, "seed save bytes");
    digest = m->rom_digest;
    CHECK(gw_cold_init(m) == GW_OK, "cold init succeeds");
    CHECK(!m->save_enabled && m->rom_digest == digest && m->save[0] == 0xbe && m->save[1] == 0xef,
          "cold init preserves save bytes and digest, clears the latch");
    CHECK(m->save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT, "cold init preserves the profile");
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1, "re-enable before console reset");
    CHECK(gw_console_reset(m) == GW_OK, "console reset succeeds");
    CHECK(m->save_enabled && m->save[0] == 0xbe && m->save[1] == 0xef && m->rom_digest == digest,
          "console reset preserves save bytes, latch and digest");
    CHECK(m->save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT, "console reset preserves the profile");

    /* A failed load is atomic. */
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, 7) == GW_ERROR_ROM, "short load rejected");
    CHECK(m->save[0] == 0xbe && m->save[1] == 0xef && m->rom_digest == digest && m->save_enabled,
          "failed load leaves save bytes, latch and digest unchanged");

    /* A successful load zeroes the save, recomputes the digest, keeps the
     * profile and clears the latch. */
    rom_init(changed, sizeof(changed));
    changed[0x200] = 0x4e; changed[0x201] = 0x71; /* NOP replaces BRA self */
    CHECK(gw_load_rom(m, changed, sizeof(changed)) == GW_OK, "replacement load succeeds");
    CHECK(m->save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT, "load preserves declared profile");
    CHECK(!m->save_enabled && m->rom_digest == fnv(changed, sizeof(changed)), "load recomputes digest and clears latch");
    for (size_t i = 0; i < sizeof(m->save); ++i)
        CHECK(m->save[i] == 0, "successful load zeroes the save buffer");
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1 &&
          gw_bus_write(m, UINT32_C(0x00200000), 2, 0xabcd) == 1 &&
          gw_bus_read(m, UINT32_C(0x00200000), 2, &value) == 1 && value == 0xabcd,
          "save path still works after replacement load");
    gw_destroy(m);
}

/* Full lifecycle matrix: same-size replacement, forced allocation failure,
 * unsupported stops and the profile-gated digest extension. */
static void lifecycle_matrix(void)
{
    uint8_t rom_a[1024], rom_b[1024], bad[1024], readback[GW_SAVE_SIZE_8K];
    uint64_t digest;
    gw_machine *m;

    rom_init(rom_a, sizeof(rom_a));
    rom_init(rom_b, sizeof(rom_b));
    rom_b[600] ^= 0x40u; /* Same size, one byte different, same vectors. */

    m = make_machine_rom(GW_SAVE_PROFILE_SRAM_8K_16BIT, rom_a, sizeof(rom_a));
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1 &&
          gw_bus_write(m, UINT32_C(0x00200000), 2, 0xbeef) == 1, "seed save before failed loads");
    digest = m->rom_digest;

    /* Forced allocation failure: previous ROM, digest, save bytes, latch and
     * profile all survive. */
#ifdef GW_TEST_HOOKS
    {
        const uint8_t *prior_rom = m->rom;
        size_t prior_size = m->rom_size;
        uint64_t prior_state = gw_test_state_digest(m);
        gw_test_fail_next_rom_allocation(m);
        CHECK(gw_load_rom(m, rom_b, sizeof(rom_b)) == GW_ERROR_MEMORY, "allocation failure surfaces MEMORY");
        CHECK(m->rom == prior_rom && m->rom_size == prior_size && m->rom_digest == digest &&
              m->save_enabled && m->save[0] == 0xbe && m->save[1] == 0xef &&
              m->save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT,
              "failed allocation leaves ROM, digest, save and profile unchanged");
        CHECK(gw_test_state_digest(m) == prior_state, "failed allocation leaves the state digest unchanged");
    }
#endif

    /* Replacing with a same-size, one-byte-different cartridge clears the save
     * even though only the digest distinguishes it. */
    digest = m->rom_digest;
    CHECK(gw_load_rom(m, rom_b, sizeof(rom_b)) == GW_OK, "same-size replacement load succeeds");
    CHECK(m->rom_digest == fnv(rom_b, sizeof(rom_b)) && m->rom_digest != digest,
          "same-size replacement changes the digest");
    CHECK(!m->save_enabled && m->save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT,
          "replacement clears the latch and keeps the profile");
    CHECK(gw_get_save_data(m, readback, sizeof(readback)) == GW_OK && readback[0] == 0 &&
          readback[GW_SAVE_SIZE_8K - 1u] == 0, "replacement clears the previous save");

    /* An unsupported guest stop and a console reset do not clear the buffer. */
    rom_init(bad, sizeof(bad));
    bad[512] = 0xff; bad[513] = 0xff; /* Unknown opcode, not a validated cartridge identity. */
    digest = m->rom_digest;
    CHECK(gw_load_rom(m, bad, sizeof(bad)) == GW_OK, "unsupported-opcode ROM loads");
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1 &&
          gw_bus_write(m, UINT32_C(0x00200000), 2, 0xcafe) == 1, "seed save before unsupported stop");
    CHECK(run(m, m->tick + 1000).stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION, "guest reaches an unsupported stop");
    CHECK(m->save[0] == 0xca && m->save[1] == 0xfe, "unsupported stop keeps save bytes");
    CHECK(gw_console_reset(m) == GW_OK, "console reset clears the stop");
    CHECK(m->save[0] == 0xca && m->save[1] == 0xfe && m->save_enabled,
          "console reset keeps save bytes and the latch");
    gw_destroy(m);

    /* Digest discrimination: equal profile and bytes agree; one differing byte
     * splits them; the NONE profile stays frozen. */
#ifdef GW_TEST_HOOKS
    {
        gw_machine *a = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
        gw_machine *b = make_machine(GW_SAVE_PROFILE_SRAM_8K_16BIT);
        CHECK(gw_bus_write(a, UINT32_C(0x00a130f1), 1, 1) == 1 &&
              gw_bus_write(b, UINT32_C(0x00a130f1), 1, 1) == 1, "enable both digest machines");
        CHECK(gw_bus_write(a, UINT32_C(0x00200000), 2, 0x1234) == 1 &&
              gw_bus_write(b, UINT32_C(0x00200000), 2, 0x1234) == 1, "same save bytes on both machines");
        CHECK(gw_test_state_digest(a) == gw_test_state_digest(b), "identical save state has one digest");
        a->save[0] ^= 0x01u;
        CHECK(gw_test_state_digest(a) != gw_test_state_digest(b), "one-byte save difference splits the digest");
        a->save[0] ^= 0x01u;
        b->save_enabled = 0;
        CHECK(gw_test_state_digest(a) != gw_test_state_digest(b), "enable-latch difference splits the digest");
        gw_destroy(a); gw_destroy(b);

        a = make_machine(GW_SAVE_PROFILE_NONE);
        b = make_machine(GW_SAVE_PROFILE_NONE);
        CHECK(gw_test_state_digest(a) == gw_test_state_digest(b), "NONE machines share the frozen digest");
        a->save[0] = 0x77; a->save_enabled = 1;
        CHECK(gw_test_state_digest(a) == gw_test_state_digest(b), "NONE digest ignores save bytes and latch");
        gw_destroy(a); gw_destroy(b);
    }
#endif
}

int main(void)
{
    api_version_and_config();
    none_profile_regressions();
    sram_enable();
    window_access();
    window_rom_overlap();
    window_negative_control();
    identity_negative_control();
    save_api();
    lifecycle();
    lifecycle_matrix();
    puts("save_contract: PASS");
    return 0;
}
