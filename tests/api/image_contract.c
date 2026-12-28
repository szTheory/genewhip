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

static gw_machine *save_machine(void)
{
    gw_machine *m = NULL;
    gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, {0, 0}, 0};
    c.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
    CHECK(gw_create(&c, &m) == GW_OK, "save machine create");
    return m;
}

static gw_machine *auto_machine(void)
{
    gw_machine *m = NULL;
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_AUTO,
        GW_RESET_DETERMINISTIC_ZERO, 1, { 0, 0 }, 0 };
    CHECK(gw_create(&c, &m) == GW_OK, "AUTO profile machine create");
    return m;
}

static void check_resolved_region(gw_machine *m, uint32_t profile, uint32_t version_byte)
{
    gw_timing_info timing = { sizeof(timing), GW_API_VERSION };
    uint32_t value = 0;
    CHECK(gw_get_timing(m, &timing) == GW_OK, "resolved timing query");
    CHECK(timing.profile == profile, "resolved profile is expected");
    CHECK(gw_bus_read(m, 0xa10001u, 1, &value), "guest version register read");
    CHECK(value == version_byte, "guest region version bits are expected");
}

static void smd_fixture(uint8_t *buf, size_t size)
{
    memset(buf, 0, size);
    buf[0x01] = 0x03; /* 68000 copier ID; the header matrix gates on it. */
    buf[0x08] = 0xaa;
    buf[0x09] = 0xbb;
    buf[0x0a] = 0x06;
}

static void mdx_fixture(uint8_t *buf, size_t size)
{
    memset(buf, 0, size);
    buf[0x104] = 0x13;
    buf[0x105] = 0x05;
    buf[0x106] = 0x07;
    buf[0x107] = 0x01;
}

/* Independent odd-first encoder written from the construction, never from the
 * internal primitives: the first 8 KiB half holds the odd decoded bytes and the
 * second half the even decoded bytes. */
static void encode_block(const uint8_t *raw, uint8_t *block)
{
    for (size_t i = 0; i < 8192u; ++i) {
        block[i] = raw[2u * i + 1u];
        block[8192u + i] = raw[2u * i];
    }
}

static void smd_from_raw(uint8_t *container, const uint8_t *raw, size_t blocks)
{
    memset(container, 0, 512u);
    container[0x01] = 0x03;
    container[0x08] = 0xaa;
    container[0x09] = 0xbb;
    container[0x0a] = 0x06;
    for (size_t b = 0; b < blocks; ++b)
        encode_block(raw + b * 16384u, container + 512u + b * 16384u);
}

/* Independent skip-4/XOR-0x40 encoder written from the construction; the
 * production lane cannot call the internal decoder. */
static void mdx_from_raw(uint8_t *container, const uint8_t *raw, size_t raw_size)
{
    container[0] = 0xde;
    container[1] = 0xad;
    container[2] = 0xbe;
    container[3] = 0xef;
    for (size_t i = 0; i < raw_size; ++i)
        container[4u + i] = (uint8_t)(raw[i] ^ 0x40u);
}

/* Classify and check the status, format, decoded size and input size. */
static void classify_case(const uint8_t *bytes, size_t size, uint32_t hint,
    gw_status expected, uint32_t format, uint32_t rom_size, const char *name)
{
    gw_image_info info;
    init_info(&info);
    CHECK(gw_classify_image(bytes, size, hint, &info) == expected, name);
    CHECK(info.format == format, name);
    CHECK(info.rom_size == rom_size, name);
    CHECK(info.input_size == (uint64_t)size, name);
}

/* Machine-state no-mutation check for an image-path rejection. The machine must
 * already hold a loaded ROM so the ROM bytes can be compared. */
static void rejected_image(gw_machine *m, const void *rom, size_t size, uint32_t hint,
    gw_status expected, uint32_t expected_stage, uint32_t expected_reason, const char *name)
{
    gw_diagnostic_record before = snapshot(m), after;
    uint8_t ram_before[GW_RAM_SIZE], ram_after[GW_RAM_SIZE];
    uint8_t rom_before[1024], rom_after[1024];
    gw_load_result r;
#ifdef GW_TEST_HOOKS
    uint64_t alloc_before = gw_test_allocation_count(m);
    size_t owned_before = gw_test_owned_bytes_current(m);
    size_t peak_before = gw_test_owned_bytes_peak(m);
#endif

    init_result(&r);
    CHECK(gw_peek_memory(m, 0xff0000, ram_before, sizeof(ram_before)) == GW_OK,
          "prior RAM for image rejection");
    CHECK(gw_peek_memory(m, 0, rom_before, sizeof(rom_before)) == GW_OK,
          "prior ROM for image rejection");
    CHECK(gw_load_rom_image_ex(m, rom, size, hint, &r) == expected, name);
    CHECK(r.status == expected && r.stage == expected_stage &&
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
    CHECK(gw_test_owned_bytes_peak(m) == peak_before, name);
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
        /* A valid header now decodes; the all-zero body fails the decoded
         * stack-vector cartridge gate rather than reaching the raw loader. */
        rejected_image(seed, smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO,
            GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INVALID_STACK_VECTOR,
            "recognized SMD container decodes and is gated on decoded bytes");
        gw_destroy(seed);
    }

    gw_destroy(a);
    gw_destroy(b);
}

static void task2_classification_matrix(void)
{
    uint8_t raw[1024];
    uint8_t smd[SMD_SIZE];
    uint8_t small_smd[513];
    uint8_t small_mdx[264];
    uint8_t valid_mdx[1028];
    uint8_t odd_mdx[1029];
    gw_image_info first, second;

    rom_init(raw, sizeof(raw));
    smd_fixture(smd, sizeof(smd));

    /* Strict SMD signature selects SMD and reports the decoded size. */
    classify_case(smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_SMD, 16384, "SMD decoded size is size minus 512");

    /* Two kinds of evidence is ambiguous, never a guess. */
    {
        uint8_t ambiguous[SMD_SIZE];
        memcpy(ambiguous, smd, sizeof(ambiguous));
        memcpy(ambiguous + 0x100, "SEGA", 4);
        classify_case(ambiguous, sizeof(ambiguous), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
            GW_IMAGE_FORMAT_AMBIGUOUS, 0, "ambiguous SMD and raw evidence reports ambiguous");
    }

    /* A raw image with the SMD container shape stays raw and still loads. */
    {
        uint8_t shaped[SMD_SIZE];
        gw_machine *m = machine();
        rom_init(shaped, sizeof(shaped));
        memcpy(shaped + 0x100, "SEGA", 4);
        classify_case(shaped, sizeof(shaped), GW_IMAGE_FORMAT_AUTO, GW_OK,
            GW_IMAGE_FORMAT_RAW, SMD_SIZE, "raw-with-SMD-shape stays raw");
        CHECK(gw_load_rom_ex(m, shaped, sizeof(shaped), NULL) == GW_OK,
              "raw-with-SMD-shape loads through the legacy raw loader");
        gw_destroy(m);
    }

    /* A recognized signature with an unusable body is truncated. */
    smd_fixture(small_smd, sizeof(small_smd));
    classify_case(small_smd, sizeof(small_smd), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_SMD, 0, "truncated SMD reports a zero decoded size");

    /* A split byte on a genuine copier signature is a typed split rejection; a
     * documented non-ROM type is evidence and returns its own typed rejection;
     * a type outside the documented copier set is not evidence at all and
     * stays raw. */
    {
        uint8_t split[SMD_SIZE];
        uint8_t other_type[SMD_SIZE];
        memcpy(split, smd, sizeof(split));
        split[0x02] = 0x01;
        classify_case(split, sizeof(split), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
            GW_IMAGE_FORMAT_SMD, 0, "split copier is a typed split rejection");
        memcpy(other_type, smd, sizeof(other_type));
        other_type[0x0a] = 0x07;
        /* Type 0x07 is documented evidence (save RAM), so it classifies as SMD
         * and is rejected by the header matrix rather than staying raw. */
        classify_case(other_type, sizeof(other_type), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
            GW_IMAGE_FORMAT_SMD, 0,
            "save-RAM copier type is a typed SMD rejection");
    }

    /* The header matrix runs before the truncation/envelope branches. */
    {
        uint8_t overlap[513];
        smd_fixture(overlap, sizeof(overlap));
        overlap[0x02] = 0x01;
        classify_case(overlap, sizeof(overlap), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
            GW_IMAGE_FORMAT_SMD, 0,
            "split-and-truncated overlap reports split before truncation");
    }

    /* The split-byte test is gated on the copier marker. */
    {
        uint8_t nonzero_raw[1024];
        rom_init(nonzero_raw, sizeof(nonzero_raw));
        nonzero_raw[0x02] = 0x40;
        classify_case(nonzero_raw, sizeof(nonzero_raw), GW_IMAGE_FORMAT_AUTO, GW_OK,
            GW_IMAGE_FORMAT_RAW, 1024,
            "raw-with-nonzero-0x02 stays raw");
    }

    /* A bare AA BB in a raw image's bus-error vector is not copier evidence when
     * the type byte is outside the documented copier types. */
    {
        uint8_t bus_error_raw[1024];
        gw_machine *m = machine();
        rom_init(bus_error_raw, sizeof(bus_error_raw));
        memcpy(bus_error_raw + 0x100, "SEGA", 4);
        bus_error_raw[0x08] = 0xaa;
        bus_error_raw[0x09] = 0xbb;
        bus_error_raw[0x0a] = 0x00;
        classify_case(bus_error_raw, sizeof(bus_error_raw), GW_IMAGE_FORMAT_AUTO, GW_OK,
            GW_IMAGE_FORMAT_RAW, sizeof(bus_error_raw),
            "raw bus-error AA BB with a non-copier type stays raw");
        CHECK(gw_load_rom_image_ex(m, bus_error_raw, sizeof(bus_error_raw),
              GW_IMAGE_FORMAT_AUTO, NULL) == GW_OK,
              "raw bus-error AA BB loads through the image path");
        gw_destroy(m);
    }

    /* An explicit SMD hint on AA BB with an unknown type returns the precise
     * header-inconsistent reason; AUTO keeps the raw bus-error control and
     * loads through the image path. */
    {
        uint8_t hint_unknown[SMD_SIZE];
        gw_machine *m = machine();
        rom_init(hint_unknown, sizeof(hint_unknown));
        hint_unknown[0x08] = 0xaa;
        hint_unknown[0x09] = 0xbb;
        hint_unknown[0x0a] = 0x00;
        classify_case(hint_unknown, sizeof(hint_unknown), GW_IMAGE_FORMAT_SMD,
            GW_ERROR_ROM, GW_IMAGE_FORMAT_SMD, 0,
            "explicit SMD hint on AA BB type 0x00 is header-inconsistent");
        classify_case(hint_unknown, sizeof(hint_unknown), GW_IMAGE_FORMAT_AUTO,
            GW_OK, GW_IMAGE_FORMAT_RAW, sizeof(hint_unknown),
            "AUTO on AA BB type 0x00 stays raw");
        CHECK(gw_load_rom_image_ex(m, hint_unknown, sizeof(hint_unknown),
              GW_IMAGE_FORMAT_AUTO, NULL) == GW_OK,
              "AUTO AA BB type 0x00 loads through the image path");
        hint_unknown[0x0a] = 0x08;
        classify_case(hint_unknown, sizeof(hint_unknown), GW_IMAGE_FORMAT_SMD,
            GW_ERROR_ROM, GW_IMAGE_FORMAT_SMD, 0,
            "explicit SMD hint on AA BB type 0x08 is header-inconsistent");
        gw_destroy(m);
    }

    /* A raw image that merely begins AA BB with a non-documented type stays RAW
     * under a RAW hint and reproduces the legacy load. */
    {
        uint8_t raw_aa[SMD_SIZE];
        gw_machine *m = machine();
        rom_init(raw_aa, sizeof(raw_aa));
        raw_aa[0x08] = 0xaa;
        raw_aa[0x09] = 0xbb;
        raw_aa[0x0a] = 0x00;
        classify_case(raw_aa, sizeof(raw_aa), GW_IMAGE_FORMAT_RAW, GW_OK,
            GW_IMAGE_FORMAT_RAW, sizeof(raw_aa),
            "RAW hint on AA BB non-documented type stays raw");
        CHECK(gw_load_rom_image_ex(m, raw_aa, sizeof(raw_aa),
              GW_IMAGE_FORMAT_RAW, NULL) == GW_OK,
              "RAW hint AA BB non-documented type loads through the image path");
        gw_destroy(m);
    }

    /* A documented non-ROM type under AUTO selects SMD and its typed rejection. */
    {
        uint8_t doc[SMD_SIZE];
        smd_fixture(doc, sizeof(doc));
        doc[0x0a] = 0x02;
        classify_case(doc, sizeof(doc), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
            GW_IMAGE_FORMAT_SMD, 0, "documented type 0x02 under AUTO selects SMD");
    }

    /* A copier marker plus a valid MDX signature is ambiguous, not SMD. */
    {
        uint8_t copier_mdx[1028];
        mdx_fixture(copier_mdx, sizeof(copier_mdx));
        copier_mdx[0x08] = 0xaa;
        copier_mdx[0x09] = 0xbb;
        copier_mdx[0x0a] = 0x06;
        classify_case(copier_mdx, sizeof(copier_mdx), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
            GW_IMAGE_FORMAT_AMBIGUOUS, 0,
            "copier marker with a valid MDX signature is ambiguous");
    }

    /* MDX marker selects MDX; small, valid and odd-trailing-byte sizes. */
    mdx_fixture(small_mdx, sizeof(small_mdx));
    classify_case(small_mdx, sizeof(small_mdx), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_MDX, 260, "small MDX reports its decoded size");
    mdx_fixture(valid_mdx, sizeof(valid_mdx));
    classify_case(valid_mdx, sizeof(valid_mdx), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_MDX, 1024, "valid MDX decoded size");
    mdx_fixture(odd_mdx, sizeof(odd_mdx));
    classify_case(odd_mdx, sizeof(odd_mdx), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_MDX, 1024, "odd-trailing-byte MDX decoded size");

    /* The classifier reports the decoded digest for a decodable MDX and zero on
     * every rejection. The public lane pins nonzero and distinct from the
     * container digest; image_mdx_contract pins the exact decoded value. */
    {
        gw_image_info mdx_info;
        init_info(&mdx_info);
        CHECK(gw_classify_image(valid_mdx, sizeof(valid_mdx), GW_IMAGE_FORMAT_AUTO,
              &mdx_info) == GW_OK, "MDX classification for the digest");
        CHECK(mdx_info.rom_digest != 0 && mdx_info.rom_digest != mdx_info.input_digest,
              "classifier reports a distinct decoded MDX digest");
        init_info(&mdx_info);
        CHECK(gw_classify_image(small_mdx, sizeof(small_mdx), GW_IMAGE_FORMAT_AUTO,
              &mdx_info) == GW_ERROR_ROM, "small MDX rejection for the digest");
        CHECK(mdx_info.rom_digest == 0,
              "classifier leaves the MDX digest zero on rejection");
    }

    /* No size parity or length heuristic selects MDX under AUTO: a marker-less
     * 1028-byte and 1029-byte input stay RAW. */
    {
        uint8_t no_marker_1028[1028];
        uint8_t no_marker_1029[1029];
        rom_init(no_marker_1028, sizeof(no_marker_1028));
        classify_case(no_marker_1028, sizeof(no_marker_1028), GW_IMAGE_FORMAT_AUTO,
            GW_OK, GW_IMAGE_FORMAT_RAW, sizeof(no_marker_1028),
            "marker-less 1028 bytes under AUTO stays RAW");
        rom_init(no_marker_1029, sizeof(no_marker_1029));
        classify_case(no_marker_1029, sizeof(no_marker_1029), GW_IMAGE_FORMAT_AUTO,
            GW_OK, GW_IMAGE_FORMAT_RAW, sizeof(no_marker_1029),
            "marker-less 1029 bytes under AUTO stays RAW");
    }

    /* A raw image carrying SEGA at 0x100 under an explicit MDX hint is
     * ambiguous: the plain SEGA marker is positive RAW evidence. */
    {
        uint8_t sega_raw[1024];
        rom_init(sega_raw, sizeof(sega_raw));
        memcpy(sega_raw + 0x100, "SEGA", 4);
        classify_case(sega_raw, sizeof(sega_raw), GW_IMAGE_FORMAT_MDX, GW_ERROR_ROM,
            GW_IMAGE_FORMAT_AMBIGUOUS, 0,
            "SEGA-bearing raw under an MDX hint is ambiguous");
    }

    /* The decoded-size envelope: a container at GW_MAX_IMAGE_SIZE decodes to
     * GW_MAX_IMAGE_SIZE - 4, which exceeds GW_MAX_ROM_SIZE. */
    {
        size_t max_size = (size_t)GW_MAX_IMAGE_SIZE;
        uint8_t *max_mdx = malloc(max_size);
        CHECK(max_mdx != NULL, "max MDX container allocation");
        memset(max_mdx, 0, max_size);
        classify_case(max_mdx, max_size, GW_IMAGE_FORMAT_MDX, GW_ERROR_ROM,
            GW_IMAGE_FORMAT_MDX, (uint32_t)(max_size - 4u),
            "max-image-size MDX exceeds the ROM envelope");
        free(max_mdx);
    }

    /* Hint controls: any hint/content disagreement is ambiguous. */
    classify_case(smd, sizeof(smd), GW_IMAGE_FORMAT_RAW, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_AMBIGUOUS, 0, "RAW hint on SMD evidence is ambiguous");
    classify_case(valid_mdx, sizeof(valid_mdx), GW_IMAGE_FORMAT_SMD, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_AMBIGUOUS, 0, "SMD hint on MDX evidence is ambiguous");
    classify_case(smd, sizeof(smd), GW_IMAGE_FORMAT_MDX, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_AMBIGUOUS, 0, "MDX hint on SMD evidence is ambiguous");
    classify_case(raw, sizeof(raw), GW_IMAGE_FORMAT_SMD, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_AMBIGUOUS, 0, "SMD hint on raw evidence is ambiguous");
    classify_case(raw, sizeof(raw), GW_IMAGE_FORMAT_MDX, GW_OK,
        GW_IMAGE_FORMAT_MDX, 1020, "MDX hint on raw evidence decodes the even body");
    classify_case(valid_mdx, sizeof(valid_mdx), GW_IMAGE_FORMAT_MDX, GW_OK,
        GW_IMAGE_FORMAT_MDX, 1024, "MDX hint on MDX evidence loads");
    classify_case(valid_mdx, sizeof(valid_mdx), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_MDX, 1024, "AUTO hint on MDX evidence selects MDX");

    /* An unknown hint is an argument error and leaves the struct unchanged. */
    {
        uint8_t before[sizeof(first)], after[sizeof(first)];
        uint32_t hints[2];
        hints[0] = GW_IMAGE_FORMAT_NONE;
        hints[1] = 99u;
        for (size_t i = 0; i < 2; ++i) {
            init_info(&first);
            first.format = 0xdeadbeefu;
            memcpy(before, &first, sizeof(before));
            CHECK(gw_classify_image(smd, sizeof(smd), hints[i], &first) == GW_ERROR_ARGUMENT,
                  "unknown format hint rejected");
            memcpy(after, &first, sizeof(after));
            CHECK(memcmp(before, after, sizeof(before)) == 0,
                  "unknown format hint leaves info unchanged");
        }
    }

    /* Short input classifies as raw: classification is not a cartridge gate. */
    {
        uint8_t tiny[4] = {0, 0, 0, 0};
        classify_case(tiny, sizeof(tiny), GW_IMAGE_FORMAT_AUTO, GW_OK,
            GW_IMAGE_FORMAT_RAW, 4, "short input classifies as raw");
    }

    /* An invalid hint is ARGUMENT before the size ceiling; info is unchanged. */
    {
        uint8_t one_byte = 0;
        uint8_t before[sizeof(first)], after[sizeof(first)];
        size_t declared = (size_t)GW_MAX_IMAGE_SIZE + 1;
        init_info(&first);
        first.format = 0xdeadbeefu;
        memcpy(before, &first, sizeof(before));
        CHECK(gw_classify_image(&one_byte, declared, GW_IMAGE_FORMAT_NONE, &first) ==
              GW_ERROR_ARGUMENT, "invalid hint precedes the classifier size ceiling");
        memcpy(after, &first, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "invalid hint on an oversized size leaves info unchanged");
    }

    /* Oversized declared size fills NONE without reading the buffer. */
    {
        uint8_t one_byte = 0;
        size_t declared = (size_t)GW_MAX_IMAGE_SIZE + 1;
        init_info(&first);
        CHECK(gw_classify_image(&one_byte, declared, GW_IMAGE_FORMAT_AUTO, &first) ==
              GW_ERROR_ROM, "oversized declared size rejected");
        CHECK(first.format == GW_IMAGE_FORMAT_NONE, "oversized declared size reports NONE");
        CHECK(first.input_size == (uint64_t)declared,
              "oversized declared size reports the caller size");
        CHECK(first.rom_size == 0 && first.input_digest == 0 && first.rom_digest == 0 &&
              first.header_flags == 0, "oversized declared size zeroes the digests");
    }

    /* The query has no hidden state: two identical passes are byte-identical. */
    init_info(&first);
    init_info(&second);
    CHECK(gw_classify_image(smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO, &first) == GW_OK,
          "repeat classification pass one");
    CHECK(gw_classify_image(smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO, &second) == GW_OK,
          "repeat classification pass two");
    CHECK(memcmp(&first, &second, sizeof(first)) == 0,
          "repeated classification is byte-identical");
}

static void task3_post_load_and_rejections(void)
{
    uint8_t raw[RAW_SIZE];
    uint8_t flags_raw[RAW_SIZE];
    uint8_t smd[SMD_SIZE];
    uint8_t ambiguous[SMD_SIZE];
    uint8_t truncated[513];
    uint8_t split[SMD_SIZE];
    uint8_t other_type[SMD_SIZE];
    uint8_t overlap[513];
    uint8_t small_mdx[264];
    uint8_t valid_mdx[1028];
    uint8_t copier_mdx[1028];
    gw_machine *m = save_machine();
    gw_machine *seed = machine();
    gw_image_info info;
    gw_save_info save;
    gw_load_result legacy, image;

    /* A save-profile machine reports the same identity as gw_get_save_info. */
    rom_init(raw, sizeof(raw));
    CHECK(gw_load_rom_image_ex(m, raw, sizeof(raw), GW_IMAGE_FORMAT_RAW, NULL) == GW_OK,
          "save-profile raw image load");
    init_info(&info);
    CHECK(gw_get_image_info(m, &info) == GW_OK, "save-profile image info");
    memset(&save, 0, sizeof(save));
    save.struct_size = sizeof(save);
    save.version = GW_API_VERSION;
    CHECK(gw_get_save_info(m, &save) == GW_OK, "save info after raw load");
    CHECK(info.format == GW_IMAGE_FORMAT_RAW, "save-profile image info reports raw");
    CHECK(info.input_size == RAW_SIZE && info.rom_size == RAW_SIZE,
          "save-profile input and decoded sizes");
    CHECK(info.input_digest == info.rom_digest,
          "save-profile input and decoded digests are equal");
    CHECK(info.rom_digest == save.rom_digest,
          "save-profile decoded digest matches the save identity");
    CHECK(info.header_flags == 0, "plain save-profile fixture has no header flags");

    /* Advisory header facts are reported for both documented fields. */
    rom_init(flags_raw, sizeof(flags_raw));
    memcpy(flags_raw + 0x0100, "SEGA SSF", 8);
    flags_raw[0x01b0] = 'R';
    flags_raw[0x01b1] = 'A';
    flags_raw[0x01b2] = 0xe0;
    flags_raw[0x01b3] = 0x20;
    flags_raw[0x01b4] = 0x00;
    flags_raw[0x01b5] = 0x20;
    flags_raw[0x01b6] = 0x00;
    flags_raw[0x01b7] = 0x00;
    flags_raw[0x01b8] = 0x00;
    flags_raw[0x01b9] = 0x20;
    flags_raw[0x01ba] = 0x1f;
    flags_raw[0x01bb] = 0xff;
    CHECK(gw_load_rom_image_ex(m, flags_raw, sizeof(flags_raw), GW_IMAGE_FORMAT_RAW,
          NULL) == GW_OK, "advisory header fixture loads");
    init_info(&info);
    CHECK(gw_get_image_info(m, &info) == GW_OK, "advisory header image info");
    CHECK((info.header_flags & GW_IMAGE_HEADER_SRAM_PROFILE) != 0,
          "advisory SRAM profile bit is reported");
    CHECK((info.header_flags & GW_IMAGE_HEADER_SEGA_MAPPER) != 0,
          "advisory SEGA mapper bit is reported");

    /* Seed a loaded ROM so the no-mutation ROM comparison is meaningful. */
    rom_init(raw, sizeof(raw));
    CHECK(gw_load_rom_ex(seed, raw, sizeof(raw), NULL) == GW_OK, "seed raw load");

    smd_fixture(smd, sizeof(smd));
    memcpy(ambiguous, smd, sizeof(ambiguous));
    memcpy(ambiguous + 0x100, "SEGA", 4);
    smd_fixture(truncated, sizeof(truncated));
    memcpy(split, smd, sizeof(split));
    split[0x02] = 0x01;
    memcpy(other_type, smd, sizeof(other_type));
    other_type[0x0a] = 0x07;
    smd_fixture(overlap, sizeof(overlap));
    overlap[0x02] = 0x01;
    mdx_fixture(small_mdx, sizeof(small_mdx));
    mdx_fixture(valid_mdx, sizeof(valid_mdx));
    mdx_fixture(copier_mdx, sizeof(copier_mdx));
    copier_mdx[0x08] = 0xaa;
    copier_mdx[0x09] = 0xbb;
    copier_mdx[0x0a] = 0x06;

    /* Each typed image reason is asserted at the image stage by a distinct
     * fixture; every rejection leaves the machine unchanged. */
    rejected_image(seed, smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
        GW_LOAD_REASON_INVALID_STACK_VECTOR,
        "valid SMD header decodes to a rejected decoded stack vector");
    rejected_image(seed, valid_mdx, sizeof(valid_mdx), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
        GW_LOAD_REASON_INVALID_STACK_VECTOR,
        "valid MDX container decodes to a rejected decoded stack vector");
    rejected_image(seed, ambiguous, sizeof(ambiguous), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
        GW_LOAD_REASON_IMAGE_AMBIGUOUS,
        "ambiguous evidence is a typed image rejection");
    rejected_image(seed, copier_mdx, sizeof(copier_mdx), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
        GW_LOAD_REASON_IMAGE_AMBIGUOUS,
        "copier marker plus MDX evidence is a typed ambiguous rejection");
    rejected_image(seed, truncated, sizeof(truncated), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
        GW_LOAD_REASON_IMAGE_TRUNCATED,
        "truncated SMD is a typed image rejection");
    rejected_image(seed, split, sizeof(split), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
        GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED,
        "split copier is a typed split rejection");
    rejected_image(seed, other_type, sizeof(other_type), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
        GW_LOAD_REASON_IMAGE_SAVE_RAM_UNSUPPORTED,
        "save-RAM copier type is a typed image rejection");
    rejected_image(seed, overlap, sizeof(overlap), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
        GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED,
        "split precedes truncation in the image path");
    rejected_image(seed, small_mdx, sizeof(small_mdx), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
        GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED,
        "small MDX decoded size is unsupported");

    /* A marker-less raw buffer under an explicit MDX hint is decoded, not
     * ambiguous. The skip-4 mapping makes decoded offset 0 read container bytes
     * 4..7 (00 00 02 00) and decoded offset 4 read bytes 8..11 (00 00 00 00),
     * both XORed with 0x40, so the vectors are the decoded ones. */
    {
        gw_load_result decoded;
        init_result(&decoded);
        CHECK(gw_load_rom_image_ex(seed, raw, sizeof(raw), GW_IMAGE_FORMAT_MDX,
              &decoded) == GW_ERROR_ROM,
              "marker-less raw under an MDX hint decodes and rejects");
        CHECK(decoded.stage == GW_LOAD_STAGE_CARTRIDGE &&
              decoded.reason == GW_LOAD_REASON_INVALID_STACK_VECTOR,
              "marker-less raw under an MDX hint rejects at the cartridge stage");
        CHECK(decoded.observed_stack_vector == 0x40404240u,
              "decoded SSP skips the four-byte prefix");
        CHECK(decoded.observed_reset_vector == 0x40404040u,
              "decoded reset PC skips the four-byte prefix");
    }

    /* The valid-SMD control is now a decoded load: a block-aligned container
     * built from a rom_init raw twin loads and its bytes match the twin. */
    {
        uint8_t raw_twin[16384];
        uint8_t decoded[SMD_SIZE];
        uint8_t peeked[16384];
        gw_machine *decoded_machine = machine();
        gw_load_result decoded_result;
        rom_init(raw_twin, sizeof(raw_twin));
        smd_from_raw(decoded, raw_twin, 1);
        init_result(&decoded_result);
        CHECK(gw_load_rom_image_ex(decoded_machine, decoded, sizeof(decoded),
              GW_IMAGE_FORMAT_AUTO, &decoded_result) == GW_OK,
              "block-aligned SMD twin decodes and loads");
        CHECK(decoded_result.stage == GW_LOAD_STAGE_CARTRIDGE &&
              decoded_result.reason == GW_LOAD_REASON_NONE,
              "decoded SMD success is a cartridge-stage load");
        CHECK(gw_peek_memory(decoded_machine, 0, peeked, sizeof(peeked)) == GW_OK,
              "decoded SMD bytes are readable");
        CHECK(memcmp(peeked, raw_twin, sizeof(raw_twin)) == 0,
              "decoded SMD bytes match the authored raw twin");
        gw_destroy(decoded_machine);
    }

    /* A block-aligned SMD whose decoded SSP is invalid rejects at the cartridge
     * stage with the decoded vector. The container header's first four bytes are
     * 00 03 00 00 (a valid copier ID), so a container-byte read would report a
     * different vector; observed_stack_vector must be the decoded SSP. */
    {
        uint8_t raw_twin[16384];
        uint8_t decoded[SMD_SIZE];
        gw_load_result decoded_result;
        rom_init(raw_twin, sizeof(raw_twin));
        put32(raw_twin, 0x00000000); /* even but below 0xe00006: invalid SSP */
        smd_from_raw(decoded, raw_twin, 1);
        init_result(&decoded_result);
        CHECK(gw_load_rom_image_ex(seed, decoded, sizeof(decoded),
              GW_IMAGE_FORMAT_AUTO, &decoded_result) == GW_ERROR_ROM,
              "decoded invalid stack vector rejects");
        CHECK(decoded_result.status == GW_ERROR_ROM &&
              decoded_result.stage == GW_LOAD_STAGE_CARTRIDGE &&
              decoded_result.reason == GW_LOAD_REASON_INVALID_STACK_VECTOR,
              "decoded invalid stack vector is a cartridge-stage rejection");
        CHECK(decoded_result.observed_stack_vector == 0x00000000u,
              "observed stack vector is the decoded SSP, not the container header");
        CHECK(decoded_result.observed_reset_vector == 0x00000200u,
              "observed reset vector is the decoded PC");
    }

    /* Public decoded-gate control: a marker-bearing MDX whose decoded bytes are
     * valid loads with a cartridge success and its peeked bytes equal the
     * authored twin; the same container with an invalid decoded SSP rejects at
     * the cartridge stage with the decoded vector, not the container prefix. */
    {
        uint8_t raw_twin[16384];
        uint8_t decoded_container[4u + 16384u];
        uint8_t peeked[16384];
        gw_machine *decoded_machine = machine();
        gw_load_result decoded_result;

        rom_init(raw_twin, sizeof(raw_twin));
        memcpy(raw_twin + 0x100, "SEGA", 4);
        mdx_from_raw(decoded_container, raw_twin, sizeof(raw_twin));
        CHECK(decoded_container[0x104] == 0x13 &&
              decoded_container[0x105] == 0x05 &&
              decoded_container[0x106] == 0x07 &&
              decoded_container[0x107] == 0x01,
              "marker-bearing MDX container carries the XOR-hidden SEGA marker");
        init_result(&decoded_result);
        CHECK(gw_load_rom_image_ex(decoded_machine, decoded_container,
              sizeof(decoded_container), GW_IMAGE_FORMAT_AUTO,
              &decoded_result) == GW_OK,
              "valid decoded MDX loads through the public image path");
        CHECK(decoded_result.stage == GW_LOAD_STAGE_CARTRIDGE &&
              decoded_result.reason == GW_LOAD_REASON_NONE,
              "valid decoded MDX is a cartridge success");
        CHECK(gw_peek_memory(decoded_machine, 0, peeked, sizeof(peeked)) == GW_OK,
              "decoded MDX bytes are readable");
        CHECK(memcmp(peeked, raw_twin, sizeof(raw_twin)) == 0,
              "decoded MDX bytes equal the authored twin");
        gw_destroy(decoded_machine);
    }
    {
        uint8_t raw_twin[16384];
        uint8_t decoded_container[4u + 16384u];
        gw_machine *decoded_machine = machine();
        gw_load_result decoded_result;

        rom_init(raw_twin, sizeof(raw_twin));
        memcpy(raw_twin + 0x100, "SEGA", 4);
        put32(raw_twin, 0x00000000u); /* even but below 0xe00006 */
        mdx_from_raw(decoded_container, raw_twin, sizeof(raw_twin));
        init_result(&decoded_result);
        CHECK(gw_load_rom_image_ex(decoded_machine, decoded_container,
              sizeof(decoded_container), GW_IMAGE_FORMAT_AUTO,
              &decoded_result) == GW_ERROR_ROM,
              "marker-bearing MDX with an invalid decoded SSP rejects");
        CHECK(decoded_result.stage == GW_LOAD_STAGE_CARTRIDGE &&
              decoded_result.reason == GW_LOAD_REASON_INVALID_STACK_VECTOR,
              "invalid decoded SSP is a cartridge-stage rejection");
        CHECK(decoded_result.observed_stack_vector == 0x00000000u,
              "observed stack vector is the decoded SSP, not the container prefix");
        gw_destroy(decoded_machine);
    }

    /* Classification precedes the raw size gates: the same 513-byte SMD-shaped
     * input is input-too-small through the legacy loader but truncated through
     * the image entry point, and the legacy result is unchanged. */
    {
        init_result(&legacy);
        CHECK(gw_load_rom_ex(seed, truncated, sizeof(truncated), &legacy) == GW_ERROR_ROM,
              "legacy 513-byte SMD-shaped input rejects");
        CHECK(legacy.stage == GW_LOAD_STAGE_CARTRIDGE &&
              legacy.reason == GW_LOAD_REASON_INPUT_TOO_SMALL,
              "legacy 513-byte input is input-too-small");
        init_result(&image);
        CHECK(gw_load_rom_image_ex(seed, truncated, sizeof(truncated),
              GW_IMAGE_FORMAT_AUTO, &image) == GW_ERROR_ROM,
              "image 513-byte SMD-shaped input rejects");
        CHECK(image.stage == GW_LOAD_STAGE_IMAGE &&
              image.reason == GW_LOAD_REASON_IMAGE_TRUNCATED,
              "image 513-byte input is truncated");
    }

    /* Controls: the ambiguous fixture is never collapsed to
     * encoding-unsupported, and the valid SMD header is decoded and rejected by
     * the decoded stack-vector gate rather than as an image-stage reason. */
    {
        gw_load_result control;
        init_result(&control);
        CHECK(gw_load_rom_image_ex(seed, ambiguous, sizeof(ambiguous),
              GW_IMAGE_FORMAT_AUTO, &control) == GW_ERROR_ROM,
              "ambiguous control rejects");
        CHECK(control.reason != GW_LOAD_REASON_IMAGE_ENCODING_UNSUPPORTED,
              "ambiguous is not reported as encoding-unsupported");
        init_result(&control);
        CHECK(gw_load_rom_image_ex(seed, smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO,
              &control) == GW_ERROR_ROM,
              "valid SMD control decodes and rejects at the cartridge stage");
        CHECK(control.stage == GW_LOAD_STAGE_CARTRIDGE &&
              control.reason == GW_LOAD_REASON_INVALID_STACK_VECTOR,
              "valid SMD header is decoded, not rejected as encoding-unsupported");
    }

    /* An unknown hint is an argument error with the result byte-identical. */
    {
        uint8_t before[48], after[48];
        uint32_t hints[2];
        hints[0] = GW_IMAGE_FORMAT_NONE;
        hints[1] = 99u;
        for (size_t i = 0; i < 2; ++i) {
            init_result(&image);
            image.status = 0xdeadbeefu;
            memcpy(before, &image, sizeof(before));
            CHECK(gw_load_rom_image_ex(seed, raw, sizeof(raw), hints[i], &image) ==
                  GW_ERROR_ARGUMENT, "image entry unknown hint rejected");
            memcpy(after, &image, sizeof(after));
            CHECK(memcmp(before, after, sizeof(before)) == 0,
                  "image entry unknown hint leaves result unchanged");
        }
    }

    /* An invalid hint is ARGUMENT before the size ceiling on the entry point. */
    {
        uint8_t one_byte = 0;
        uint8_t before[48], after[48];
        size_t declared = (size_t)GW_MAX_IMAGE_SIZE + 1;
        init_result(&image);
        image.status = 0xdeadbeefu;
        memcpy(before, &image, sizeof(before));
        CHECK(gw_load_rom_image_ex(seed, &one_byte, declared, GW_IMAGE_FORMAT_NONE,
              &image) == GW_ERROR_ARGUMENT,
              "image entry invalid hint precedes the size ceiling");
        memcpy(after, &image, sizeof(after));
        CHECK(memcmp(before, after, sizeof(before)) == 0,
              "image entry invalid hint on an oversized size leaves result unchanged");
    }

    /* The image ceiling rejects before any read; a one-byte buffer is safe. */
    {
        uint8_t one_byte = 0;
        size_t declared = (size_t)GW_MAX_IMAGE_SIZE + 1;
        rejected_image(seed, &one_byte, declared, GW_IMAGE_FORMAT_AUTO,
            GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INPUT_TOO_LARGE,
            "image ceiling rejects the declared size without reading the buffer");
        init_info(&info);
        CHECK(gw_classify_image(&one_byte, declared, GW_IMAGE_FORMAT_AUTO, &info) ==
              GW_ERROR_ROM, "classifier ceiling rejected");
        CHECK(info.format == GW_IMAGE_FORMAT_NONE &&
              info.input_size == (uint64_t)declared,
              "classifier ceiling fills NONE and the caller size");
    }

    /* The MDX hint does not bypass the image ceiling: the size check precedes
     * classification. */
    {
        uint8_t one_byte = 0;
        size_t declared = (size_t)GW_MAX_IMAGE_SIZE + 1;
        rejected_image(seed, &one_byte, declared, GW_IMAGE_FORMAT_MDX,
            GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INPUT_TOO_LARGE,
            "MDX hint above the image ceiling rejects as input-too-large");
    }

    /* The decoded-size ceiling allocates nothing: an MDX container at
     * GW_MAX_IMAGE_SIZE decodes above GW_MAX_ROM_SIZE and rejects at the image
     * stage with the machine and every allocation counter unchanged. */
    {
        size_t max_size = (size_t)GW_MAX_IMAGE_SIZE;
        uint8_t *max_mdx = malloc(max_size);
        CHECK(max_mdx != NULL, "max-image-size MDX load fixture allocation");
        memset(max_mdx, 0, max_size);
        rejected_image(seed, max_mdx, max_size, GW_IMAGE_FORMAT_MDX,
            GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
            GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED,
            "max-image-size MDX decoded size rejects without allocating");
        free(max_mdx);
    }

    /* The legacy raw ceiling is unchanged and reproduced through a RAW hint. */
    {
        init_result(&legacy);
        init_result(&image);
        CHECK(gw_load_rom_ex(seed, raw, (size_t)GW_MAX_ROM_SIZE + 1, &legacy) ==
              GW_ERROR_ROM, "legacy raw ceiling unchanged");
        CHECK(legacy.reason == GW_LOAD_REASON_INPUT_TOO_LARGE,
              "legacy raw ceiling reason");
        CHECK(gw_load_rom_image_ex(seed, raw, (size_t)GW_MAX_ROM_SIZE + 1,
              GW_IMAGE_FORMAT_RAW, &image) == GW_ERROR_ROM,
              "image raw ceiling reproduces the legacy status");
        CHECK(memcmp(&legacy, &image, sizeof(legacy)) == 0,
              "image raw ceiling reproduces the legacy result byte-for-byte");
    }

    gw_destroy(seed);
    gw_destroy(m);
}

static void region_profile_container_parity(void)
{
    uint8_t raw[16384], smd[512u + 16384u], mdx[4u + 16384u];
    uint8_t malformed[sizeof(raw)];
    gw_machine *m = auto_machine();
    gw_load_result result;
    gw_timing_info before = { sizeof(before), GW_API_VERSION };

    rom_init(raw, sizeof(raw));
    memcpy(raw + 0x1f0, "E  ", 3);
    memcpy(raw + 0x100, "SEGA", 4);
    smd_from_raw(smd, raw, 1);
    mdx_from_raw(mdx, raw, sizeof(raw));
    init_result(&result);
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), &result) == GW_OK,
          "raw E region load");
    CHECK(result.flags == GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED,
          "raw E notice");
    check_resolved_region(m, GW_PROFILE_VA3_PAL_E, 0xe0u);
    init_result(&result);
    CHECK(gw_load_rom_image_ex(m, smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO,
          &result) == GW_OK, "SMD E region load");
    check_resolved_region(m, GW_PROFILE_VA3_PAL_E, 0xe0u);
    init_result(&result);
    CHECK(gw_load_rom_image_ex(m, mdx, sizeof(mdx), GW_IMAGE_FORMAT_AUTO,
          &result) == GW_OK, "MDX E region load");
    check_resolved_region(m, GW_PROFILE_VA3_PAL_E, 0xe0u);

    CHECK(gw_console_reset(m) == GW_OK, "E profile console reset");
    check_resolved_region(m, GW_PROFILE_VA3_PAL_E, 0xe0u);
    memcpy(malformed, raw, sizeof(raw));
    memcpy(malformed + 0x1f0, "S? ", 3);
    CHECK(gw_get_timing(m, &before) == GW_OK, "save E identity before failure");
    init_result(&result);
    CHECK(gw_load_rom_ex(m, malformed, sizeof(malformed), &result) == GW_ERROR_ROM,
          "malformed replacement rejects");
    {
        gw_timing_info after = { sizeof(after), GW_API_VERSION };
        CHECK(gw_get_timing(m, &after) == GW_OK && after.profile == before.profile &&
              after.reason == before.reason, "failed replacement preserves E identity");
    }
#ifdef GW_TEST_HOOKS
    gw_test_fail_next_rom_allocation(m);
    memcpy(raw + 0x1f0, "4  ", 3);
    init_result(&result);
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), &result) == GW_ERROR_MEMORY,
          "injected replacement allocation failure");
    {
        gw_timing_info after = { sizeof(after), GW_API_VERSION };
        CHECK(gw_get_timing(m, &after) == GW_OK && after.profile == before.profile,
              "allocation failure preserves selected profile");
    }
#endif
    memcpy(raw + 0x1f0, "4  ", 3);
    init_result(&result);
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), &result) == GW_OK,
          "successful profile replacement to U");
    check_resolved_region(m, GW_PROFILE_VA3_NTSC_U, 0xa0u);
    gw_destroy(m);

    /* Two live AUTO instances keep their independent selection through
     * interleaved loads and reads. */
    {
        gw_machine *e_machine = auto_machine();
        gw_machine *u_machine = auto_machine();
        uint8_t e_rom[16384], u_rom[16384];
        rom_init(e_rom, sizeof(e_rom));
        rom_init(u_rom, sizeof(u_rom));
        memcpy(e_rom + 0x1f0, "E  ", 3);
        memcpy(u_rom + 0x1f0, "4  ", 3);
        CHECK(gw_load_rom_ex(e_machine, e_rom, sizeof(e_rom), NULL) == GW_OK,
              "independent E load");
        CHECK(gw_load_rom_ex(u_machine, u_rom, sizeof(u_rom), NULL) == GW_OK,
              "independent U load");
        check_resolved_region(e_machine, GW_PROFILE_VA3_PAL_E, 0xe0u);
        check_resolved_region(u_machine, GW_PROFILE_VA3_NTSC_U, 0xa0u);
        CHECK(gw_console_reset(u_machine) == GW_OK, "interleaved U reset");
        check_resolved_region(e_machine, GW_PROFILE_VA3_PAL_E, 0xe0u);
        check_resolved_region(u_machine, GW_PROFILE_VA3_NTSC_U, 0xa0u);
        gw_destroy(u_machine);
        gw_destroy(e_machine);
    }
}

int main(void)
{
    CHECK(GW_API_VERSION == 13, "API version 13");
    CHECK(gw_api_version() == 13, "reported API version 13");
    CHECK(sizeof(gw_image_info) == 56, "image info is 56 bytes");
    CHECK(sizeof(gw_load_result) == 48, "load result stays 48 bytes");

    task1_raw_identity();
    task2_classification_matrix();
    task3_post_load_and_rejections();
    region_profile_container_parity();

    puts("image_contract: PASS");
    return 0;
}
