/* SPDX-License-Identifier: MIT
 * Phase 40 save-twin contract. Proves the decoded identity is the save binding:
 * a container written from the raw twin continues on the SMD twin because both
 * report the same decoded rom_size and rom_digest, while the container digest
 * stays provenance only. A named negative control flips one bit of the decoded
 * digest and requires gw_set_save_data to reject the save with GW_ERROR_SAVE
 * without touching the machine's bytes.
 */
#include "contract.h"

#define RAW_BYTES 16384u
#define SMD_BYTES 16896u

static void read_exact(const char *path, uint8_t *buffer, size_t size)
{
    FILE *file = fopen(path, "rb");
    CHECK(file != NULL, "open fixture");
    CHECK(fread(buffer, 1, size, file) == size, "read fixture bytes");
    CHECK(fgetc(file) == EOF, "fixture has no trailing byte");
    CHECK(fclose(file) == 0, "close fixture");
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

static void init_image(gw_image_info *info)
{
    memset(info, 0, sizeof(*info));
    info->struct_size = sizeof(*info);
    info->version = GW_API_VERSION;
}

static void init_save(gw_save_info *info)
{
    memset(info, 0, sizeof(*info));
    info->struct_size = sizeof(*info);
    info->version = GW_API_VERSION;
}

int main(int argc, char **argv)
{
    char raw_path[1024], smd_path[1024];
    uint8_t raw[RAW_BYTES], smd[SMD_BYTES];
    uint8_t raw_save[GW_SAVE_SIZE_8K], readback[GW_SAVE_SIZE_8K];
    uint8_t before[GW_SAVE_SIZE_8K], after[GW_SAVE_SIZE_8K];
    gw_machine *raw_machine, *smd_machine, *fresh;
    gw_load_result result;
    gw_image_info raw_info, smd_info;
    gw_save_info raw_save_info, smd_save_info, mutated;

    CHECK(argc == 2, "fixture directory argument");
    CHECK(snprintf(raw_path, sizeof(raw_path), "%s/save.bin", argv[1]) > 0,
        "compose raw twin path");
    CHECK(snprintf(smd_path, sizeof(smd_path), "%s/save.smd", argv[1]) > 0,
        "compose SMD twin path");
    read_exact(raw_path, raw, sizeof(raw));
    read_exact(smd_path, smd, sizeof(smd));

    raw_machine = save_machine();
    smd_machine = save_machine();

    memset(&result, 0, sizeof(result));
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    CHECK(gw_load_rom_ex(raw_machine, raw, sizeof(raw), &result) == GW_OK,
        "raw twin loads");
    memset(&result, 0, sizeof(result));
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    CHECK(gw_load_rom_image_ex(smd_machine, smd, sizeof(smd),
        GW_IMAGE_FORMAT_AUTO, &result) == GW_OK, "SMD twin loads through the image path");

    init_image(&raw_info);
    CHECK(gw_get_image_info(raw_machine, &raw_info) == GW_OK, "raw image info");
    CHECK(raw_info.format == GW_IMAGE_FORMAT_RAW, "raw twin reports format RAW");
    CHECK(raw_info.input_size == raw_info.rom_size,
        "raw twin input and decoded sizes agree");
    CHECK(raw_info.input_digest == raw_info.rom_digest,
        "raw twin input and decoded digests agree");

    init_image(&smd_info);
    CHECK(gw_get_image_info(smd_machine, &smd_info) == GW_OK, "SMD image info");
    CHECK(smd_info.format == GW_IMAGE_FORMAT_SMD, "SMD twin reports format SMD");
    CHECK(smd_info.input_size == (uint64_t)SMD_BYTES,
        "SMD container length is the input size");
    CHECK(smd_info.rom_size == RAW_BYTES, "SMD decoded size is the raw twin length");
    CHECK(smd_info.input_digest != smd_info.rom_digest,
        "SMD container digest stays provenance only");
    CHECK((smd_info.header_flags & GW_IMAGE_HEADER_SRAM_PROFILE) != 0,
        "SMD decoded view reports the SRAM profile header flag");

    init_save(&raw_save_info);
    init_save(&smd_save_info);
    CHECK(gw_get_save_info(raw_machine, &raw_save_info) == GW_OK, "raw save identity");
    CHECK(gw_get_save_info(smd_machine, &smd_save_info) == GW_OK, "SMD save identity");
    CHECK(raw_save_info.rom_size == smd_save_info.rom_size,
        "raw and SMD save identity sizes agree before continuation");
    CHECK(raw_save_info.rom_digest == smd_save_info.rom_digest,
        "raw and SMD save identity digests agree before continuation");
    CHECK(raw_save_info.rom_size == smd_info.rom_size,
        "save identity uses the decoded SMD size");
    CHECK(raw_save_info.rom_digest == smd_info.rom_digest,
        "save identity uses the decoded SMD digest");

    CHECK(gw_get_save_data(raw_machine, raw_save, sizeof(raw_save)) == GW_OK,
        "copy the raw twin's save bytes");
    CHECK(gw_set_save_data(smd_machine, &raw_save_info, raw_save,
        GW_SAVE_SIZE_8K) == GW_OK, "the raw twin's save continues on the SMD twin");
    CHECK(gw_get_save_data(smd_machine, readback, sizeof(readback)) == GW_OK,
        "read the continued save bytes");
    CHECK(memcmp(readback, raw_save, sizeof(readback)) == 0,
        "continuation copied the raw twin's bytes");

    /* Negative control: a one-bit decoded-digest change must be rejected by
     * name, and the fresh machine's save bytes must stay untouched. */
    mutated = raw_save_info;
    mutated.rom_digest ^= UINT64_C(1);
    fresh = save_machine();
    memset(&result, 0, sizeof(result));
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    CHECK(gw_load_rom_image_ex(fresh, smd, sizeof(smd),
        GW_IMAGE_FORMAT_AUTO, &result) == GW_OK, "fresh SMD machine loads");
    CHECK(gw_get_save_data(fresh, before, sizeof(before)) == GW_OK,
        "read the fresh SMD machine's save bytes");
    CHECK(gw_set_save_data(fresh, &mutated, raw_save, GW_SAVE_SIZE_8K) ==
        GW_ERROR_SAVE, "mutated decoded identity is rejected");
    CHECK(gw_get_save_data(fresh, after, sizeof(after)) == GW_OK,
        "re-read the fresh SMD machine's save bytes");
    CHECK(memcmp(before, after, sizeof(before)) == 0,
        "a rejected save leaves the machine bytes unchanged");

    gw_destroy(fresh);
    gw_destroy(smd_machine);
    gw_destroy(raw_machine);
    puts("save_twin_contract: PASS");
    return 0;
}
