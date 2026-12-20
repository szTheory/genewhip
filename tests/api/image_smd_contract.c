/* SPDX-License-Identifier: MIT
 * Phase 38 SMD contract. Exercises the widened evidence rule, the pure 512-byte
 * header matrix and its five typed reasons through both the classifier and the
 * image entry point. The decoder primitives are proved in task2, the hint and
 * bounds matrix in task3. A valid SMD is still rejected as
 * image-encoding-unsupported at this plan's tip: that is the recorded
 * failing-before control plan 38-03 replaces with a decoded load.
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

/* Load-path rejection: distinct reason at the image stage and no machine,
 * allocation-count or owned-bytes change. */
static void expect_reject(gw_machine *m, const uint8_t *rom, size_t size,
    uint32_t hint, uint32_t reason, const char *name)
{
    gw_diagnostic_record before = snapshot(m), after;
    gw_load_result r;
    uint64_t alloc_before = gw_test_allocation_count(m);
    size_t owned_before = gw_test_owned_bytes_current(m);

    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, rom, size, hint, &r) == GW_ERROR_ROM, name);
    CHECK(r.status == GW_ERROR_ROM && r.stage == GW_LOAD_STAGE_IMAGE &&
          r.reason == reason, name);
    CHECK(r.observed_size == (uint64_t)size, name);
    CHECK(r.flags == 0 && r.reserved[0] == 0 && r.reserved[1] == 0, name);
    after = snapshot(m);
    CHECK(memcmp(&before, &after, sizeof(before)) == 0, name);
    CHECK(gw_test_allocation_count(m) == alloc_before, name);
    CHECK(gw_test_owned_bytes_current(m) == owned_before, name);
}

static gw_machine *seeded_machine(void)
{
    uint8_t raw[1024];
    gw_machine *m = machine();
    rom_init(raw, sizeof(raw));
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), NULL) == GW_OK, "seed raw load");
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

    /* A valid 1-block SMD classifies SMD and is still rejected as
     * image-encoding-unsupported at this plan's tip. */
    smd_container(smd, sizeof(smd), 0x06, 0x00, 0x00, 0x03);
    expect_classify(smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO, GW_OK,
        GW_IMAGE_FORMAT_SMD, SMD_BLOCK, "valid SMD classifies with decoded size");
    expect_reject(m, smd, sizeof(smd), GW_IMAGE_FORMAT_AUTO,
        GW_LOAD_REASON_IMAGE_ENCODING_UNSUPPORTED,
        "valid SMD is the recorded failing-before encoding-unsupported control");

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

int main(void)
{
    task1_header_matrix();
    puts("image_smd_contract: PASS");
    return 0;
}
