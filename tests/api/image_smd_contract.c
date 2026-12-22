/* SPDX-License-Identifier: MIT
 * Phase 38 SMD contract. Exercises the widened evidence rule, the pure 512-byte
 * header matrix and its five typed reasons through both the classifier and the
 * image entry point. The decoder primitives are proved in task2, the hint and
 * bounds matrix in task3. Plan 38-03 replaces the recorded failing-before
 * encoding-unsupported control with a decoded load: task4 proves the decoded
 * bytes and identity end to end.
 */
#include "contract.h"
#ifdef GW_TEST_HOOKS
#include "internal.h"
#include "image.h"
#endif

#define SMD_BLOCK 16384u
#define SMD_HEADER 512u
#define SMD_ONE (SMD_HEADER + SMD_BLOCK)
#define SMD_MAX (SMD_HEADER + 4194304u)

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

/* A container of the given size with the documented header fields authored. */
static void smd_container(uint8_t *buf, size_t size, uint8_t type, uint8_t split,
    uint8_t count, uint8_t copier)
{
    memset(buf, 0, size);
    buf[0x00] = count;
    buf[0x01] = copier;
    buf[0x02] = split;
    buf[0x08] = 0xaa;
    buf[0x09] = 0xbb;
    buf[0x0a] = type;
}

/* Classify and check status, format, decoded size and input size. */
static void expect_classify(const uint8_t *bytes, size_t size, uint32_t hint,
    gw_status expected, uint32_t format, uint32_t rom_size, const char *name)
{
    gw_image_info info;
    init_info(&info);
    CHECK(gw_classify_image(bytes, size, hint, &info) == expected, name);
    CHECK(info.format == format, name);
    CHECK(info.rom_size == rom_size, name);
    CHECK(info.input_size == (uint64_t)size, name);
}

/* Load-path rejection: distinct reason at the expected stage and no machine,
 * allocation-count or owned-bytes change. */
static void expect_reject_at(gw_machine *m, const uint8_t *rom, size_t size,
    uint32_t hint, uint32_t stage, uint32_t reason, const char *name)
{
    gw_diagnostic_record before = snapshot(m), after;
    uint8_t ram_before[GW_RAM_SIZE], ram_after[GW_RAM_SIZE];
    uint8_t rom_before[1024], rom_after[1024];
    gw_load_result r;
    uint64_t alloc_before = gw_test_allocation_count(m);
    size_t owned_before = gw_test_owned_bytes_current(m);
    size_t peak_before = gw_test_owned_bytes_peak(m);

    CHECK(gw_peek_memory(m, 0xff0000, ram_before, sizeof(ram_before)) == GW_OK,
          "prior RAM for SMD rejection");
    CHECK(gw_peek_memory(m, 0, rom_before, sizeof(rom_before)) == GW_OK,
          "prior ROM for SMD rejection");
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, rom, size, hint, &r) == GW_ERROR_ROM, name);
    CHECK(r.status == GW_ERROR_ROM && r.stage == stage && r.reason == reason, name);
    CHECK(r.observed_size == (uint64_t)size, name);
    CHECK(r.flags == 0 && r.reserved[0] == 0 && r.reserved[1] == 0, name);
    after = snapshot(m);
    CHECK(memcmp(&before, &after, sizeof(before)) == 0, name);
    CHECK(gw_peek_memory(m, 0xff0000, ram_after, sizeof(ram_after)) == GW_OK, name);
    CHECK(gw_peek_memory(m, 0, rom_after, sizeof(rom_after)) == GW_OK, name);
    CHECK(memcmp(ram_before, ram_after, sizeof(ram_after)) == 0, name);
    CHECK(memcmp(rom_before, rom_after, sizeof(rom_after)) == 0, name);
    CHECK(gw_test_allocation_count(m) == alloc_before, name);
    CHECK(gw_test_owned_bytes_current(m) == owned_before, name);
    CHECK(gw_test_owned_bytes_peak(m) == peak_before, name);
}

static void expect_reject(gw_machine *m, const uint8_t *rom, size_t size,
    uint32_t hint, uint32_t reason, const char *name)
{
    expect_reject_at(m, rom, size, hint, GW_LOAD_STAGE_IMAGE, reason, name);
}

static gw_machine *seeded_machine(void)
{
    uint8_t raw[1024];
    gw_machine *m = machine();
    rom_init(raw, sizeof(raw));
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), NULL) == GW_OK, "seed raw load");
    return m;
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

static gw_machine *mapper_machine(void)
{
    gw_machine *m = NULL;
    gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, {0, 0}, 0};
    c.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
    CHECK(gw_create(&c, &m) == GW_OK, "mapper machine create");
    return m;
}

static void task1_header_matrix(void)
{
    uint8_t smd[SMD_ONE];
    uint8_t split[SMD_ONE];
    uint8_t save_ram[SMD_ONE];
    uint8_t other_type[SMD_ONE];
    uint8_t zero_body[SMD_HEADER];
    uint8_t partial[SMD_HEADER + 1u];
    uint8_t partial_save[SMD_HEADER + 1u];
    uint8_t partial_unknown[SMD_HEADER + 1u];
    uint8_t count_mismatch[SMD_ONE];
    uint8_t bad_copier[SMD_ONE];
    uint8_t aa_bb[10];
    uint8_t *max_smd;
    gw_machine *m = seeded_machine();

    /* A valid 1-block SMD classifies SMD. Its all-zero body decodes and is then
     * rejected by the decoded stack-vector cartridge gate, proving the interim
     * image-encoding-unsupported rejection is gone. */
    smd_container(smd, sizeof(smd), 0x06, 0x00, 0x00, 0x03);
    expect_classify(smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_SMD, SMD_BLOCK, "valid SMD classifies with decoded size");
    expect_reject_at(m, smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_STAGE_CARTRIDGE, GW_LOAD_REASON_INVALID_STACK_VECTOR,
        "valid SMD header decodes to a rejected decoded stack vector");

    /* Split flag: split before truncation. */
    smd_container(split, sizeof(split), 0x06, 0x01, 0x00, 0x03);
    expect_classify(split, sizeof(split), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_SMD, 0, "split flag classifies as a typed SMD rejection");
    expect_reject(m, split, sizeof(split), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED, "split flag is image-split-unsupported");

    /* Save-RAM type on a block-aligned body. */
    smd_container(save_ram, sizeof(save_ram), 0x07, 0x00, 0x00, 0x03);
    expect_classify(save_ram, sizeof(save_ram), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_SMD, 0, "save-RAM type classifies as a typed SMD rejection");
    expect_reject(m, save_ram, sizeof(save_ram), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_REASON_IMAGE_SAVE_RAM_UNSUPPORTED,
        "save-RAM type is image-save-ram-unsupported");

    /* Other documented copier types 0x02..0x05. */
    for (uint8_t type = 0x02; type <= 0x05; ++type) {
        char name[64];
        snprintf(name, sizeof(name), "other copier type 0x%02x is image-type-unsupported",
            (unsigned)type);
        smd_container(other_type, sizeof(other_type), type, 0x00, 0x00, 0x03);
        expect_classify(other_type, sizeof(other_type), GW_IMAGE_FORMAT_AUTO,
            GW_ERROR_ROM, GW_IMAGE_FORMAT_SMD, 0, name);
        expect_reject(m, other_type, sizeof(other_type), GW_IMAGE_FORMAT_AUTO,
            GW_LOAD_REASON_IMAGE_TYPE_UNSUPPORTED, name);
    }

    /* Zero body and a partial body are truncation. */
    smd_container(zero_body, sizeof(zero_body), 0x06, 0x00, 0x00, 0x03);
    expect_classify(zero_body, sizeof(zero_body), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_IMAGE_FORMAT_SMD, 0, "zero-block body classifies truncated");
    expect_reject(m, zero_body, sizeof(zero_body), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_REASON_IMAGE_TRUNCATED, "zero-block body is image-truncated");

    smd_container(partial, sizeof(partial), 0x06, 0x00, 0x00, 0x03);
    expect_classify(partial, sizeof(partial), GW_IMAGE_FORMAT_AUTO, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_SMD, 0, "partial body classifies truncated");
    expect_reject(m, partial, sizeof(partial), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_REASON_IMAGE_TRUNCATED, "partial body is image-truncated");

    /* The body-shape check precedes the type check: a 513-byte type-0x07
     * container and a 513-byte unknown-type container under an explicit SMD
     * hint are truncated, not type reasons. */
    smd_container(partial_save, sizeof(partial_save), 0x07, 0x00, 0x00, 0x03);
    expect_reject(m, partial_save, sizeof(partial_save), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_REASON_IMAGE_TRUNCATED,
        "513-byte type-0x07 container is truncated before the type check");

    smd_container(partial_unknown, sizeof(partial_unknown), 0x00, 0x00, 0x00, 0x03);
    expect_reject(m, partial_unknown, sizeof(partial_unknown), GW_IMAGE_FORMAT_SMD,
        GW_LOAD_REASON_IMAGE_TRUNCATED,
        "513-byte unknown-type container is truncated before the type check");

    /* A nonzero block count that disagrees with the size is inconsistent. */
    smd_container(count_mismatch, sizeof(count_mismatch), 0x06, 0x00, 0x02, 0x03);
    expect_classify(count_mismatch, sizeof(count_mismatch), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_IMAGE_FORMAT_SMD, 0,
        "block-count mismatch classifies as a typed SMD rejection");
    expect_reject(m, count_mismatch, sizeof(count_mismatch), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_REASON_IMAGE_HEADER_INCONSISTENT,
        "block-count mismatch is image-header-inconsistent");

    /* A nonzero count that agrees with the size is accepted. */
    smd_container(count_mismatch, sizeof(count_mismatch), 0x06, 0x00, 0x01, 0x03);
    expect_classify(count_mismatch, sizeof(count_mismatch), GW_IMAGE_FORMAT_AUTO,
        GW_OK, GW_IMAGE_FORMAT_SMD, SMD_BLOCK,
        "matching block count classifies as SMD");

    /* Copier ID other than 0x03 is inconsistent. */
    smd_container(bad_copier, sizeof(bad_copier), 0x06, 0x00, 0x00, 0x00);
    expect_classify(bad_copier, sizeof(bad_copier), GW_IMAGE_FORMAT_AUTO,
        GW_ERROR_ROM, GW_IMAGE_FORMAT_SMD, 0,
        "copier ID mismatch classifies as a typed SMD rejection");
    expect_reject(m, bad_copier, sizeof(bad_copier), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_REASON_IMAGE_HEADER_INCONSISTENT,
        "copier ID mismatch is image-header-inconsistent");

    /* A 10-byte AA BB buffer under an explicit SMD hint is truncated: the type
     * byte at 0x0A is unreadable and must not be read. */
    memset(aa_bb, 0, sizeof(aa_bb));
    aa_bb[0x08] = 0xaa;
    aa_bb[0x09] = 0xbb;
    expect_classify(aa_bb, sizeof(aa_bb), GW_IMAGE_FORMAT_SMD, GW_ERROR_ROM,
        GW_IMAGE_FORMAT_SMD, 0, "10-byte AA BB under an SMD hint classifies truncated");
    expect_reject(m, aa_bb, sizeof(aa_bb), GW_IMAGE_FORMAT_SMD,
        GW_LOAD_REASON_IMAGE_TRUNCATED,
        "10-byte AA BB under an SMD hint is image-truncated without reading 0x0A");

    /* A 4 MiB container (256 blocks) with a zero header count classifies with
     * the exact decoded size; the 8-bit count is 0x00 above 255 blocks. */
    max_smd = malloc(SMD_MAX);
    CHECK(max_smd != NULL, "4 MiB container allocation");
    smd_container(max_smd, SMD_MAX, 0x06, 0x00, 0x00, 0x03);
    expect_classify(max_smd, SMD_MAX, GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_SMD, 4194304u,
        "4 MiB container with a zero header count decodes to 4194304");
    free(max_smd);

    gw_destroy(m);
}

/* Independent encoder: first half holds the odd decoded bytes, the second half
 * the even decoded bytes. It never calls the decoder, so a shared wrong polarity
 * cannot cancel out. */
static void encode_block(const uint8_t *raw, uint8_t *block)
{
    for (size_t i = 0; i < 8192u; ++i) {
        block[i] = raw[2u * i + 1u];       /* first half  = odd decoded  */
        block[8192u + i] = raw[2u * i];    /* second half = even decoded */
    }
}

/* Build a valid SMD container from a block-aligned raw twin. The header carries
 * the documented shape: copier ID 0x03, AA BB at 0x08/0x09, ROM type 0x06, a
 * zero split byte and a zero block count. */
static void smd_from_raw(uint8_t *container, const uint8_t *raw, size_t blocks)
{
    memset(container, 0, SMD_HEADER);
    container[0x01] = 0x03;
    container[0x08] = 0xaa;
    container[0x09] = 0xbb;
    container[0x0a] = 0x06;
    for (size_t b = 0; b < blocks; ++b)
        encode_block(raw + b * SMD_BLOCK, container + SMD_HEADER + b * SMD_BLOCK);
}

static void task2_decode_primitives(void)
{
    uint8_t raw[SMD_BLOCK];
    uint8_t known[SMD_BLOCK];
    uint8_t container[SMD_ONE];
    uint8_t out[SMD_BLOCK];
    uint8_t read_buf[16];
    size_t i;

    /* One-block round trip against an authored raw twin. */
    for (i = 0; i < sizeof(raw); ++i) raw[i] = (uint8_t)(i * 31u + 7u);
    smd_from_raw(container, raw, 1);
    gw_image_smd_materialize(container, sizeof(container), out);
    CHECK(memcmp(out, raw, sizeof(raw)) == 0,
          "one-block SMD materialize reproduces the authored raw twin");

    /* Hand-computed known-answer block: raw[i] = i & 0xFF. The expected bytes
     * come from the construction, not a shared decoder constant. */
    for (i = 0; i < sizeof(known); ++i) known[i] = (uint8_t)i;
    smd_from_raw(container, known, 1);
    /* The encoder's polarity by construction: container first half at 0x00 is
     * the odd decoded byte, the second half at 0x2000 is the even decoded byte. */
    CHECK(container[SMD_HEADER + 0u] == known[1],
          "known-answer first half holds the odd decoded byte");
    CHECK(container[SMD_HEADER + 8192u] == known[0],
          "known-answer second half holds the even decoded byte");
    gw_image_smd_materialize(container, sizeof(container), out);
    for (i = 0; i < sizeof(known); ++i) {
        if (out[i] != (uint8_t)i) break;
    }
    CHECK(i == sizeof(known), "known-answer block materializes to raw[i] = i & 0xFF");

    /* Three-block twin with a distinct marker at each block's decoded start,
     * proving the decoder processes block 1 and later. */
    {
        uint8_t raw3[3u * SMD_BLOCK];
        uint8_t container3[SMD_HEADER + 3u * SMD_BLOCK];
        uint8_t out3[3u * SMD_BLOCK];
        for (i = 0; i < sizeof(raw3); ++i) raw3[i] = (uint8_t)(i * 13u + 5u);
        raw3[0] = 0xa0;
        raw3[SMD_BLOCK] = 0xa1;
        raw3[2u * SMD_BLOCK] = 0xa2;
        smd_from_raw(container3, raw3, 3);
        gw_image_smd_materialize(container3, sizeof(container3), out3);
        CHECK(memcmp(out3, raw3, sizeof(raw3)) == 0,
              "three-block SMD materialize reproduces the raw twin");
        CHECK(out3[0] == 0xa0 && out3[SMD_BLOCK] == 0xa1 && out3[2u * SMD_BLOCK] == 0xa2,
              "block-0, block-1 and block-2 markers appear at their decoded offsets");
    }

    /* A legitimate trailing 0xFF survives; no trailing byte is trimmed. */
    for (i = 0; i < sizeof(raw); ++i) raw[i] = (uint8_t)(i ^ 0x5au);
    raw[sizeof(raw) - 1u] = 0xff;
    smd_from_raw(container, raw, 1);
    gw_image_smd_materialize(container, sizeof(container), out);
    CHECK(out[sizeof(out) - 1u] == 0xff, "trailing 0xFF survives the decode");
    CHECK(gw_image_smd_decoded_size(sizeof(container)) == SMD_BLOCK,
          "one-block decoded size is exactly 16384");

    /* Exact decoded-size arithmetic: blocks * 16384, zero for a partial body. */
    CHECK(gw_image_smd_decoded_size(SMD_HEADER + 1u) == 0,
          "partial 513-byte body has a zero decoded size");
    CHECK(gw_image_smd_decoded_size(SMD_HEADER + SMD_BLOCK + 100u) == 0,
          "non-multiple body has a zero decoded size");
    CHECK(gw_image_smd_decoded_size(SMD_HEADER) == 0,
          "zero-block body has a zero decoded size");
    CHECK(gw_image_smd_decoded_size(SMD_HEADER + 2u * SMD_BLOCK) == 2u * SMD_BLOCK,
          "two-block decoded size is exactly 32768");

    /* Accessor/materialize agreement over the gate spans: reset vectors,
     * region declaration and the two advisory header spans. */
    smd_from_raw(container, raw, 1);
    gw_image_smd_materialize(container, sizeof(container), out);
    {
        const size_t spans[4][2] = {
            {0x000u, 8u}, {0x1f0u, 3u}, {0x100u, 8u}, {0x1b0u, 12u}
        };
        for (size_t s = 0; s < 4; ++s) {
            size_t off = spans[s][0], len = spans[s][1];
            for (i = 0; i < len; ++i)
                CHECK(gw_image_smd_byte(container, off + i) == out[off + i],
                      "gw_image_smd_byte agrees with materialize over a gate span");
            gw_image_smd_read(container, off, read_buf, len);
            CHECK(memcmp(read_buf, out + off, len) == 0,
                  "gw_image_smd_read agrees with materialize over a gate span");
        }
    }
}

/* A successful load through the image path (a raw classification delegates to
 * the legacy loader). */
static void expect_load_ok(gw_machine *m, const uint8_t *rom, size_t size,
    uint32_t hint, const char *name)
{
    gw_load_result r;
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, rom, size, hint, &r) == GW_OK, name);
    CHECK(r.status == GW_OK && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
          r.reason == GW_LOAD_REASON_NONE, name);
}

static void task3_hint_and_bounds(void)
{
    uint8_t unknown00[SMD_ONE];
    uint8_t unknown08[SMD_ONE];
    uint8_t auto00[SMD_ONE];
    uint8_t auto08[SMD_ONE];
    uint8_t evidence[SMD_ONE];
    uint8_t raw_plain[1024];
    uint8_t tiny[4] = {0, 0, 0, 0};
    uint8_t shaped[SMD_ONE];
    gw_machine *m = seeded_machine();

    /* An explicit SMD hint on AA BB with an unknown type returns the precise
     * header-inconsistent reason instead of ambiguity. */
    smd_container(unknown00, sizeof(unknown00), 0x00, 0x00, 0x00, 0x03);
    expect_classify(unknown00, sizeof(unknown00), GW_IMAGE_FORMAT_SMD,
        GW_ERROR_ROM, GW_IMAGE_FORMAT_SMD, 0,
        "explicit SMD hint on AA BB type 0x00 classifies as a typed rejection");
    expect_reject(m, unknown00, sizeof(unknown00), GW_IMAGE_FORMAT_SMD,
        GW_LOAD_REASON_IMAGE_HEADER_INCONSISTENT,
        "explicit SMD hint on AA BB type 0x00 is image-header-inconsistent");

    smd_container(unknown08, sizeof(unknown08), 0x08, 0x00, 0x00, 0x03);
    expect_classify(unknown08, sizeof(unknown08), GW_IMAGE_FORMAT_SMD,
        GW_ERROR_ROM, GW_IMAGE_FORMAT_SMD, 0,
        "explicit SMD hint on AA BB type 0x08 classifies as a typed rejection");
    expect_reject(m, unknown08, sizeof(unknown08), GW_IMAGE_FORMAT_SMD,
        GW_LOAD_REASON_IMAGE_HEADER_INCONSISTENT,
        "explicit SMD hint on AA BB type 0x08 is image-header-inconsistent");

    /* AUTO on the same inputs stays RAW and loads through the image path,
     * preserving the Phase 37 bus-error control. */
    rom_init(auto00, sizeof(auto00));
    auto00[0x08] = 0xaa;
    auto00[0x09] = 0xbb;
    auto00[0x0a] = 0x00;
    expect_classify(auto00, sizeof(auto00), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_RAW, sizeof(auto00),
        "AUTO on AA BB type 0x00 stays raw");
    expect_load_ok(m, auto00, sizeof(auto00), GW_IMAGE_FORMAT_AUTO,
        "AUTO on AA BB type 0x00 loads through the image path");

    rom_init(auto08, sizeof(auto08));
    auto08[0x08] = 0xaa;
    auto08[0x09] = 0xbb;
    auto08[0x0a] = 0x08;
    expect_classify(auto08, sizeof(auto08), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_RAW, sizeof(auto08),
        "AUTO on AA BB type 0x08 stays raw");
    expect_load_ok(m, auto08, sizeof(auto08), GW_IMAGE_FORMAT_AUTO,
        "AUTO on AA BB type 0x08 loads through the image path");

    /* An explicit RAW hint on documented evidence is ambiguous. */
    smd_container(evidence, sizeof(evidence), 0x06, 0x00, 0x00, 0x03);
    expect_classify(evidence, sizeof(evidence), GW_IMAGE_FORMAT_RAW,
        GW_ERROR_ROM, GW_IMAGE_FORMAT_AMBIGUOUS, 0,
        "RAW hint on documented SMD evidence is ambiguous");

    /* An explicit RAW hint on a bare AA BB non-documented type stays RAW and
     * reproduces the legacy load. */
    expect_classify(auto00, sizeof(auto00), GW_IMAGE_FORMAT_RAW, GW_OK,
        GW_IMAGE_FORMAT_RAW, sizeof(auto00),
        "RAW hint on AA BB non-documented type stays raw");
    expect_load_ok(m, auto00, sizeof(auto00), GW_IMAGE_FORMAT_RAW,
        "RAW hint on AA BB non-documented type loads through the image path");

    /* An SMD hint on a plain raw buffer is ambiguous (the hint disagrees with
     * the content). An MDX hint is not: the marker is not required, so the raw
     * bytes are decoded and the decoded stack vector rejects at the cartridge
     * stage. The skip-4 mapping reads container bytes 4..7 (00 00 02 00) and
     * 8..11 (00 00 00 00), both XORed with 0x40. */
    rom_init(raw_plain, sizeof(raw_plain));
    expect_classify(raw_plain, sizeof(raw_plain), GW_IMAGE_FORMAT_SMD,
        GW_ERROR_ROM, GW_IMAGE_FORMAT_AMBIGUOUS, 0,
        "SMD hint on a raw buffer is ambiguous");
    expect_classify(raw_plain, sizeof(raw_plain), GW_IMAGE_FORMAT_MDX, GW_OK,
        GW_IMAGE_FORMAT_MDX, 1020,
        "MDX hint on a raw buffer decodes the even body length");
    expect_reject_at(m, raw_plain, sizeof(raw_plain), GW_IMAGE_FORMAT_MDX,
        GW_LOAD_STAGE_CARTRIDGE, GW_LOAD_REASON_INVALID_STACK_VECTOR,
        "MDX hint on a raw buffer decodes and the decoded stack vector rejects");
    {
        gw_load_result decoded;
        init_result(&decoded);
        CHECK(gw_load_rom_image_ex(m, raw_plain, sizeof(raw_plain),
              GW_IMAGE_FORMAT_MDX, &decoded) == GW_ERROR_ROM,
              "MDX hint on a raw buffer rejects at the cartridge stage");
        CHECK(decoded.observed_stack_vector == 0x40404240u,
              "decoded SSP skips the four-byte prefix");
        CHECK(decoded.observed_reset_vector == 0x40404040u,
              "decoded reset PC skips the four-byte prefix");
    }

    /* A documented type 0x02..0x07 under AUTO selects SMD; a type outside that
     * set selects RAW. */
    for (uint8_t type = 0x02; type <= 0x07; ++type) {
        uint8_t buf[SMD_ONE];
        gw_image_info info;
        char name[72];
        smd_container(buf, sizeof(buf), type, 0x00, 0x00, 0x03);
        init_info(&info);
        snprintf(name, sizeof(name),
            "documented type 0x%02x under AUTO selects SMD", (unsigned)type);
        if (type == 0x06) {
            CHECK(gw_classify_image(buf, sizeof(buf), GW_IMAGE_FORMAT_AUTO,
                  &info) == GW_OK, name);
            CHECK(info.format == GW_IMAGE_FORMAT_SMD && info.rom_size == SMD_BLOCK,
                name);
        } else {
            CHECK(gw_classify_image(buf, sizeof(buf), GW_IMAGE_FORMAT_AUTO,
                  &info) == GW_ERROR_ROM, name);
            CHECK(info.format == GW_IMAGE_FORMAT_SMD && info.rom_size == 0, name);
        }
    }
    for (uint8_t type = 0x00; type <= 0x01; ++type) {
        uint8_t buf[SMD_ONE];
        char name[72];
        rom_init(buf, sizeof(buf));
        buf[0x08] = 0xaa;
        buf[0x09] = 0xbb;
        buf[0x0a] = type;
        snprintf(name, sizeof(name),
            "type 0x%02x under AUTO selects RAW", (unsigned)type);
        expect_classify(buf, sizeof(buf), GW_IMAGE_FORMAT_AUTO, GW_OK,
            GW_IMAGE_FORMAT_RAW, sizeof(buf), name);
    }

    /* A short input below the evidence offsets is RAW. */
    expect_classify(tiny, sizeof(tiny), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_RAW, sizeof(tiny), "short input below the evidence offsets is raw");

    /* An SMD-shaped input with no AA BB stays RAW even at a block-aligned size,
     * so no size heuristic selects a transform. */
    rom_init(shaped, sizeof(shaped));
    expect_classify(shaped, sizeof(shaped), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_RAW, sizeof(shaped),
        "raw-with-SMD-shape and no AA BB stays raw at a block-aligned size");

    gw_destroy(m);
}

/* The decoded load end to end: a one-block SMD built from a rom_init raw twin
 * loads, the decoded bytes become the machine ROM, the image query reports the
 * container as provenance and the decoded bytes as identity, and a direct raw
 * load afterwards reports RAW again. */
static void task4_decoded_load(void)
{
    uint8_t raw[SMD_BLOCK];
    uint8_t container[SMD_ONE];
    uint8_t peeked[SMD_BLOCK];
    gw_machine *m = machine();
    gw_machine *raw_save = save_machine();
    gw_load_result r;
    gw_image_info info;
    gw_save_info save;

    rom_init(raw, sizeof(raw));
    smd_from_raw(container, raw, 1);

    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
          GW_IMAGE_FORMAT_AUTO, &r) == GW_OK, "one-block SMD loads through the image path");
    CHECK(r.status == GW_OK && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
          r.reason == GW_LOAD_REASON_NONE, "decoded SMD result is a cartridge success");
    CHECK(r.observed_size == (uint64_t)sizeof(container),
          "decoded SMD reports the container length as observed size");

    CHECK(gw_peek_memory(m, 0, peeked, sizeof(peeked)) == GW_OK,
          "decoded SMD ROM is readable");
    CHECK(memcmp(peeked, raw, sizeof(raw)) == 0,
          "gw_peek_memory returns the authored raw twin bytes");

    init_info(&info);
    CHECK(gw_get_image_info(m, &info) == GW_OK, "decoded SMD image info");
    CHECK(info.format == GW_IMAGE_FORMAT_SMD, "decoded SMD reports format SMD");
    CHECK(info.input_size == (uint64_t)sizeof(container),
          "decoded SMD input size is the container length");
    CHECK(info.rom_size == SMD_BLOCK, "decoded SMD rom size is the decoded length");
    CHECK(info.input_digest != info.rom_digest,
          "container and decoded digests differ for an SMD");
    CHECK(info.header_flags == 0, "decoded SMD reports no advisory header flags");

    /* The decoded digest is the save identity: it equals a raw twin's. */
    CHECK(gw_load_rom_ex(raw_save, raw, sizeof(raw), NULL) == GW_OK,
          "raw twin loads on a save machine");
    memset(&save, 0, sizeof(save));
    save.struct_size = sizeof(save);
    save.version = GW_API_VERSION;
    CHECK(gw_get_save_info(raw_save, &save) == GW_OK, "raw twin save info");
    CHECK(info.rom_digest == save.rom_digest,
          "decoded SMD digest equals the raw twin's save identity");
    CHECK(info.rom_size == save.rom_size, "decoded SMD size equals the raw twin's");

    /* A direct raw load after an SMD load reports RAW through the query. */
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), NULL) == GW_OK,
          "direct raw load after an SMD load");
    init_info(&info);
    CHECK(gw_get_image_info(m, &info) == GW_OK, "image info after direct raw load");
    CHECK(info.format == GW_IMAGE_FORMAT_RAW, "direct raw load after SMD reports RAW");
    CHECK(info.input_size == info.rom_size && info.input_digest == info.rom_digest,
          "direct raw load reports equal input and decoded identity");

    gw_destroy(raw_save);
    gw_destroy(m);
}

/* Allocation discipline: a successful replacement allocates the decoded ROM
 * exactly once and last, so the peak is base + old ROM + decoded ROM and no
 * decode temporary exists. A failed decoded allocation leaves the machine and
 * every counter unchanged. */
static void task5_allocation_discipline(void)
{
    uint8_t raw[SMD_BLOCK];
    uint8_t container[SMD_ONE];
    gw_machine *m = machine();
    gw_load_result r;
    size_t base_peak, after_raw;

    rom_init(raw, sizeof(raw));
    smd_from_raw(container, raw, 1);

    base_peak = gw_test_owned_bytes_peak(m);
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), NULL) == GW_OK, "raw twin load for peak");
    after_raw = gw_test_owned_bytes_peak(m);
    CHECK(after_raw == base_peak + sizeof(raw), "raw load peak is base plus the ROM");
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
          GW_IMAGE_FORMAT_AUTO, &r) == GW_OK, "SMD twin replacement loads");
    CHECK(gw_test_owned_bytes_peak(m) == base_peak + 2u * sizeof(raw),
          "SMD replacement peak is base + old ROM + decoded ROM");
    CHECK(gw_test_owned_bytes_current(m) == base_peak + sizeof(raw),
          "SMD replacement current is base + decoded ROM");
    gw_destroy(m);

    /* A failed decoded allocation is a memory rejection with no state change. */
    {
        uint8_t seed[1024];
        gw_machine *f = machine();
        gw_diagnostic_record before, after;
        uint8_t ram_before[GW_RAM_SIZE], ram_after[GW_RAM_SIZE];
        uint8_t rom_before[1024], rom_after[1024];
        uint64_t alloc_before;
        size_t owned_before, peak_before;

        rom_init(seed, sizeof(seed));
        CHECK(gw_load_rom_ex(f, seed, sizeof(seed), NULL) == GW_OK, "failure seed load");
        before = snapshot(f);
        CHECK(gw_peek_memory(f, 0xff0000, ram_before, sizeof(ram_before)) == GW_OK,
              "failure prior RAM");
        CHECK(gw_peek_memory(f, 0, rom_before, sizeof(rom_before)) == GW_OK,
              "failure prior ROM");
        alloc_before = gw_test_allocation_count(f);
        owned_before = gw_test_owned_bytes_current(f);
        peak_before = gw_test_owned_bytes_peak(f);

        gw_test_fail_next_rom_allocation(f);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(f, container, sizeof(container),
              GW_IMAGE_FORMAT_AUTO, &r) == GW_ERROR_MEMORY,
              "failed decoded allocation returns GW_ERROR_MEMORY");
        CHECK(r.status == GW_ERROR_MEMORY && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_MEMORY,
              "failed decoded allocation reports the memory reason");
        after = snapshot(f);
        CHECK(memcmp(&before, &after, sizeof(before)) == 0,
              "failed decoded allocation leaves the machine unchanged");
        CHECK(gw_peek_memory(f, 0xff0000, ram_after, sizeof(ram_after)) == GW_OK,
              "failure post RAM");
        CHECK(gw_peek_memory(f, 0, rom_after, sizeof(rom_after)) == GW_OK,
              "failure post ROM");
        CHECK(memcmp(ram_before, ram_after, sizeof(ram_after)) == 0,
              "failed decoded allocation leaves RAM unchanged");
        CHECK(memcmp(rom_before, rom_after, sizeof(rom_after)) == 0,
              "failed decoded allocation leaves ROM unchanged");
        CHECK(gw_test_allocation_count(f) == alloc_before,
              "failed decoded allocation leaves the allocation count unchanged");
        CHECK(gw_test_owned_bytes_current(f) == owned_before,
              "failed decoded allocation leaves owned bytes unchanged");
        CHECK(gw_test_owned_bytes_peak(f) == peak_before,
              "failed decoded allocation leaves the owned-bytes peak unchanged");
        gw_destroy(f);
    }
}

/* Discriminating decoded-gate fixtures: the container bytes and the decoded
 * bytes disagree, so a gate that read the container fails by name. */
static void task6_discriminating_gates(void)
{
    /* 4 MiB SMD at the container bound with a zero header block count. */
    {
        const size_t raw_size = 4194304u;
        uint8_t *raw = malloc(raw_size);
        uint8_t *container = malloc(raw_size + SMD_HEADER);
        gw_machine *m = machine();
        gw_load_result r;
        gw_image_info info;
        CHECK(raw && container, "4 MiB fixture allocation");
        rom_init(raw, raw_size);
        smd_from_raw(container, raw, raw_size / SMD_BLOCK);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, raw_size + SMD_HEADER,
              GW_IMAGE_FORMAT_AUTO, &r) == GW_OK,
              "4 MiB SMD at the container bound loads");
        init_info(&info);
        CHECK(gw_get_image_info(m, &info) == GW_OK, "4 MiB SMD image info");
        CHECK(info.rom_size == 4194304u, "4 MiB SMD reports decoded size 4194304");
        CHECK(info.input_size == (uint64_t)(raw_size + SMD_HEADER),
              "4 MiB SMD input size is the container bound");
        gw_destroy(m);
        free(raw);
        free(container);
    }

    /* 1 MiB mapper SMD: the container length is not a mapper size, but the
     * decoded length is, so the gate must read decoded bytes. */
    {
        const size_t raw_size = 0x100000u;
        uint8_t *raw = malloc(raw_size);
        uint8_t *container = malloc(raw_size + SMD_HEADER);
        gw_machine *raw_machine = mapper_machine();
        gw_machine *smd_machine = mapper_machine();
        gw_load_result r;
        gw_image_info info;
        CHECK(raw && container, "1 MiB mapper fixture allocation");
        rom_init(raw, raw_size);
        smd_from_raw(container, raw, raw_size / SMD_BLOCK);
        CHECK(gw_load_rom_ex(raw_machine, raw, raw_size, NULL) == GW_OK,
              "1 MiB raw twin loads under the mapper profile");
        init_result(&r);
        CHECK(gw_load_rom_image_ex(smd_machine, container, raw_size + SMD_HEADER,
              GW_IMAGE_FORMAT_AUTO, &r) == GW_OK,
              "1 MiB SMD loads under the mapper profile through decoded size");
        init_info(&info);
        CHECK(gw_get_image_info(smd_machine, &info) == GW_OK, "1 MiB SMD image info");
        CHECK(info.rom_size == 0x100000u, "1 MiB SMD reports the decoded size");
        gw_destroy(raw_machine);
        gw_destroy(smd_machine);
        free(raw);
        free(container);
    }

    /* PAL notice read from the decoded region field while the container byte
     * differs. */
    {
        uint8_t raw[SMD_BLOCK];
        uint8_t container[SMD_ONE];
        gw_machine *m = machine();
        gw_load_result r;
        rom_init(raw, sizeof(raw));
        raw[0x1f0] = 'E';
        smd_from_raw(container, raw, 1);
        CHECK(container[0x1f0] != 'E',
              "PAL fixture container byte differs from the decoded region");
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_AUTO, &r) == GW_OK, "PAL SMD loads");
        CHECK(r.flags == GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED,
              "PAL notice is read from the decoded region field");
        gw_destroy(m);
    }

    /* A decoded reset PC out of range rejects at the cartridge stage with the
     * decoded vector, and the matching raw twin keeps its existing behavior. */
    {
        uint8_t raw[SMD_BLOCK];
        uint8_t container[SMD_ONE];
        gw_machine *m = machine();
        gw_load_result r;
        rom_init(raw, sizeof(raw));
        put32(raw + 4, 0x4000u); /* 16384 > decoded size - 2 */
        smd_from_raw(container, raw, 1);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_AUTO, &r) == GW_ERROR_ROM,
              "decoded out-of-range reset vector rejects");
        CHECK(r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_INVALID_RESET_VECTOR,
              "decoded reset vector is a cartridge-stage rejection");
        CHECK(r.observed_reset_vector == 0x4000u,
              "observed reset vector is the decoded PC");
        init_result(&r);
        CHECK(gw_load_rom_ex(m, raw, sizeof(raw), &r) == GW_ERROR_ROM,
              "matching raw twin rejects too");
        CHECK(r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_INVALID_RESET_VECTOR &&
              r.observed_reset_vector == 0x4000u,
              "raw twin keeps the invalid reset vector reason");
        gw_destroy(m);
    }

    /* Decoded stack-vector pair: the container header encodes a different
     * (invalid) SP, so a successful load proves the gate reads the decoded SSP
     * and the rejection reports the decoded SSP. */
    {
        uint8_t raw[SMD_BLOCK];
        uint8_t container[SMD_ONE];
        gw_machine *ok_machine = machine();
        gw_machine *bad_machine = machine();
        gw_load_result r;
        rom_init(raw, sizeof(raw));
        smd_from_raw(container, raw, 1);
        CHECK(container[0] == 0 && container[1] == 0x03 && container[2] == 0 &&
              container[3] == 0, "container header encodes a different SP");
        init_result(&r);
        CHECK(gw_load_rom_image_ex(ok_machine, container, sizeof(container),
              GW_IMAGE_FORMAT_AUTO, &r) == GW_OK,
              "valid decoded SSP loads while the container header SP is invalid");
        put32(raw, 0x00000000u); /* even but below 0xe00006: invalid SSP */
        smd_from_raw(container, raw, 1);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(bad_machine, container, sizeof(container),
              GW_IMAGE_FORMAT_AUTO, &r) == GW_ERROR_ROM,
              "invalid decoded SSP rejects");
        CHECK(r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_INVALID_STACK_VECTOR,
              "invalid decoded SSP is a cartridge-stage rejection");
        CHECK(r.observed_stack_vector == 0x00000000u,
              "observed stack vector is the decoded SSP, not the container header");
        gw_destroy(ok_machine);
        gw_destroy(bad_machine);
    }

    /* Save binding: the .bin and .smd twins report the same decoded identity. */
    {
        uint8_t raw[SMD_BLOCK];
        uint8_t container[SMD_ONE];
        gw_machine *raw_save = save_machine();
        gw_machine *smd_save = save_machine();
        gw_save_info raw_info, smd_info;
        rom_init(raw, sizeof(raw));
        smd_from_raw(container, raw, 1);
        CHECK(gw_load_rom_ex(raw_save, raw, sizeof(raw), NULL) == GW_OK,
              "raw save twin loads");
        CHECK(gw_load_rom_image_ex(smd_save, container, sizeof(container),
              GW_IMAGE_FORMAT_AUTO, NULL) == GW_OK, "SMD save twin loads");
        memset(&raw_info, 0, sizeof(raw_info));
        raw_info.struct_size = sizeof(raw_info);
        raw_info.version = GW_API_VERSION;
        memset(&smd_info, 0, sizeof(smd_info));
        smd_info.struct_size = sizeof(smd_info);
        smd_info.version = GW_API_VERSION;
        CHECK(gw_get_save_info(raw_save, &raw_info) == GW_OK, "raw save info");
        CHECK(gw_get_save_info(smd_save, &smd_info) == GW_OK, "SMD save info");
        CHECK(raw_info.rom_size == smd_info.rom_size,
              "raw and SMD twins report the same save rom size");
        CHECK(raw_info.rom_digest == smd_info.rom_digest,
              "raw and SMD twins report the same save digest");
        gw_destroy(raw_save);
        gw_destroy(smd_save);
    }
}

/* Three-block known-answer load through the public image entry point. The raw
 * twin starts from rom_init so the decoded reset vectors and the blank region
 * field pass the cartridge gates, then carries the known-answer pattern on every
 * non-gate byte and a distinct 16-byte marker at the start of blocks 1 and 2.
 * This is the first function main() calls, so each decoder mutation's first
 * failing assertion is deterministic. */
static void multiblock_known_answer(void)
{
    static const uint8_t marker1[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0, 0x01
    };
    static const uint8_t marker2[16] = {
        0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98,
        0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f, 0x10
    };
    uint8_t raw[3u * SMD_BLOCK];
    uint8_t container[SMD_HEADER + 3u * SMD_BLOCK];
    uint8_t decoded[3u * SMD_BLOCK];
    uint8_t peeked[16];
    gw_machine *m = machine();
    gw_load_result r;
    gw_image_info info;
    size_t i;

    /* rom_init supplies the valid reset stack vector (0x00FFFF00), the reset PC
     * (0x200) and the blank region field; the pattern covers every other byte. */
    rom_init(raw, sizeof(raw));
    for (i = 0; i < sizeof(raw); ++i) {
        if (i < 8u || (i >= 0x1f0u && i <= 0x1f2u))
            continue;
        raw[i] = (uint8_t)i;
    }
    memcpy(raw + SMD_BLOCK, marker1, sizeof(marker1));
    memcpy(raw + 2u * SMD_BLOCK, marker2, sizeof(marker2));
    smd_from_raw(container, raw, 3);

    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
          GW_IMAGE_FORMAT_AUTO, &r) == GW_OK, "three-block SMD load succeeds");
    CHECK(r.status == GW_OK && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
          r.reason == GW_LOAD_REASON_NONE,
          "three-block SMD result is a cartridge success");

    init_info(&info);
    CHECK(gw_get_image_info(m, &info) == GW_OK, "three-block SMD image info");
    CHECK(info.rom_size == 3u * SMD_BLOCK, "three-block decoded size is 49152");

    CHECK(gw_peek_memory(m, 0, decoded, sizeof(decoded)) == GW_OK,
          "three-block decoded ROM is readable");
    CHECK(memcmp(decoded, raw, SMD_BLOCK) == 0,
          "known-answer block 0 matches the authored twin");

    CHECK(gw_peek_memory(m, SMD_BLOCK, peeked, sizeof(peeked)) == GW_OK,
          "block 1 marker is readable");
    CHECK(memcmp(peeked, marker1, sizeof(marker1)) == 0,
          "block 1 marker appears at decoded 16384");

    CHECK(gw_peek_memory(m, 2u * SMD_BLOCK, peeked, sizeof(peeked)) == GW_OK,
          "block 2 marker is readable");
    CHECK(memcmp(peeked, marker2, sizeof(marker2)) == 0,
          "block 2 marker appears at decoded 32768");

    CHECK(memcmp(decoded, raw, sizeof(raw)) == 0,
          "three-block round-trip matches the authored twin");

    gw_destroy(m);
}

int main(void)
{
    multiblock_known_answer();
    task1_header_matrix();
    task2_decode_primitives();
    task3_hint_and_bounds();
    task4_decoded_load();
    task5_allocation_discipline();
    task6_discriminating_gates();
    puts("image_smd_contract: PASS");
    return 0;
}
