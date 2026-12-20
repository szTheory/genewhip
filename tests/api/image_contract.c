/* SPDX-License-Identifier: MIT
 * Phase 37 image contract. Exercises the public image entry point, the pure
 * positive-evidence classifier, the post-load image-info query and the
 * no-mutation guarantees. One RAW load must reproduce the legacy result
 * byte-for-byte; a recognized container must never reach the raw loader.
 */
#include "contract.h"
#ifdef GW_TEST_HOOKS
#include "internal.h"
#endif

#define RAW_SIZE 65536u
#define SMD_SIZE (512u + 16384u)

static void init_info(gw_image_info *info)
{
    memset(info, 0, sizeof(*info));
    info->struct_size = sizeof(*info);
    info->version = GW_API_VERSION;
}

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

static void smd_fixture(uint8_t *buf, size_t size)
{
    memset(buf, 0, size);
    buf[0x08] = 0xaa;
    buf[0x09] = 0xbb;
    buf[0x0a] = 0x06;
}

/* Machine-state no-mutation check for an image-path rejection. The machine must
 * already hold a loaded ROM so the ROM bytes can be compared. */
static void rejected_image(gw_machine *m, const void *rom, size_t size, uint32_t hint,
    gw_status expected, uint32_t expected_reason, const char *name)
{
    gw_diagnostic_record before = snapshot(m), after;
    uint8_t ram_before[GW_RAM_SIZE], ram_after[GW_RAM_SIZE];
    uint8_t rom_before[1024], rom_after[1024];
    gw_load_result r;
#ifdef GW_TEST_HOOKS
    uint64_t alloc_before = gw_test_allocation_count(m);
    size_t owned_before = gw_test_owned_bytes_current(m);
#endif

    init_result(&r);
    CHECK(gw_peek_memory(m, 0xff0000, ram_before, sizeof(ram_before)) == GW_OK,
          "prior RAM for image rejection");
    CHECK(gw_peek_memory(m, 0, rom_before, sizeof(rom_before)) == GW_OK,
          "prior ROM for image rejection");
    CHECK(gw_load_rom_image_ex(m, rom, size, hint, &r) == expected, name);
    CHECK(r.status == expected && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
          r.reason == expected_reason, name);
    CHECK(r.observed_size == (uint64_t)size, name);
    check_reserved_zero(&r, name);
    after = snapshot(m);
    CHECK(memcmp(&before, &after, sizeof(before)) == 0, name);
    CHECK(gw_peek_memory(m, 0xff0000, ram_after, sizeof(ram_after)) == GW_OK, name);
    CHECK(gw_peek_memory(m, 0, rom_after, sizeof(rom_after)) == GW_OK, name);
    CHECK(memcmp(ram_before, ram_after, sizeof(ram_after)) == 0, name);
    CHECK(memcmp(rom_before, rom_after, sizeof(rom_after)) == 0, name);
#ifdef GW_TEST_HOOKS
    CHECK(gw_test_allocation_count(m) == alloc_before, name);
    CHECK(gw_test_owned_bytes_current(m) == owned_before, name);
#endif
}

static void task1_raw_identity(void)
{
    uint8_t raw[RAW_SIZE];
    gw_machine *a = machine();
    gw_machine *b = machine();
    gw_load_result ra, rb;
    gw_image_info info;

    rom_init(raw, sizeof(raw));
    init_result(&ra);
    init_result(&rb);
    CHECK(gw_load_rom_ex(a, raw, sizeof(raw), &ra) == GW_OK, "legacy raw load");
    CHECK(gw_load_rom_image_ex(b, raw, sizeof(raw), GW_IMAGE_FORMAT_RAW, &rb) == GW_OK,
          "image raw load");
    CHECK(memcmp(&ra, &rb, sizeof(ra)) == 0,
          "image raw result is byte-identical to legacy");
    same(a, b);

    {
        gw_machine *fresh = machine();
        init_info(&info);
        CHECK(gw_get_image_info(fresh, &info) == GW_ERROR_NOT_LOADED,
              "image info before load is not-loaded");
        gw_destroy(fresh);
    }

    init_info(&info);
    CHECK(gw_get_image_info(b, &info) == GW_OK, "image info after raw load");
    CHECK(info.format == GW_IMAGE_FORMAT_RAW, "image info reports raw");
    CHECK(info.input_size == RAW_SIZE && info.rom_size == RAW_SIZE,
          "image info reports input and decoded size");
    CHECK(info.input_digest == info.rom_digest, "raw input and decoded digests are equal");
    CHECK(info.header_flags == 0, "plain raw fixture has no advisory header flags");
    CHECK(info.flags == 0 && info.reserved[0] == 0 && info.reserved[1] == 0,
          "image info reserved words are zero");

    {
        uint8_t before[sizeof(info)], after[sizeof(info)];
        memset(&info, 0xa5, sizeof(info));
        memcpy(before, &info, sizeof(before));
        CHECK(gw_get_image_info(b, &info) == GW_ERROR_VERSION,
              "image info version mismatch rejected");
        memcpy(after, &info, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "image info version leaves bytes unchanged");

        init_info(&info);
        info.version = GW_API_VERSION + 1;
        info.format = 0xdeadbeefu;
        memcpy(before, &info, sizeof(before));
        CHECK(gw_get_image_info(b, &info) == GW_ERROR_VERSION,
              "image info wrong version rejected");
        memcpy(after, &info, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "image info wrong version leaves bytes unchanged");

        init_info(&info);
        info.struct_size = sizeof(info) + 1;
        info.format = 0xdeadbeefu;
        memcpy(before, &info, sizeof(before));
        CHECK(gw_get_image_info(b, &info) == GW_ERROR_VERSION,
              "image info wrong size rejected");
        memcpy(after, &info, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "image info wrong size leaves bytes unchanged");

        init_info(&info);
        info.format = 0xdeadbeefu;
        memcpy(before, &info, sizeof(before));
        CHECK(gw_get_image_info(NULL, &info) == GW_ERROR_ARGUMENT,
              "image info NULL machine rejected");
        memcpy(after, &info, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "image info NULL machine leaves bytes unchanged");
    }

    CHECK(gw_get_image_info(b, NULL) == GW_ERROR_ARGUMENT, "image info NULL output rejected");

    /* A recognized container is never delegated to the raw loader. */
    {
        gw_machine *seed = machine();
        uint8_t seed_raw[1024];
        uint8_t smd[SMD_SIZE];
        rom_init(seed_raw, sizeof(seed_raw));
        CHECK(gw_load_rom_ex(seed, seed_raw, sizeof(seed_raw), NULL) == GW_OK,
              "container seed load");
        smd_fixture(smd, sizeof(smd));
        rejected_image(seed, smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO,
            GW_ERROR_UNSUPPORTED, GW_LOAD_REASON_NONE,
            "recognized SMD container is never loaded as raw");
        gw_destroy(seed);
    }

    gw_destroy(a);
    gw_destroy(b);
}

int main(void)
{
    CHECK(sizeof(gw_image_info) == 56, "image info is 56 bytes");
    CHECK(sizeof(gw_load_result) == 48, "load result stays 48 bytes");

    task1_raw_identity();

    puts("image_contract: PASS");
    return 0;
}
