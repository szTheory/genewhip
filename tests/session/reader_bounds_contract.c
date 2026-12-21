/* SPDX-License-Identifier: MIT
 * Reader bounds and typed-reason contract: the host reader accepts the image
 * capacity, no longer pre-rejects an odd length, and a core rejection reports
 * its typed stage/reason through the session reporters.
 */
#define _POSIX_C_SOURCE 200809L
#include "contract.h"
#include "rom_file.h"
#include "session.h"
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

static uint8_t buffer[GW_MAX_IMAGE_SIZE];

static void write_fill(const char *path, size_t size)
{
    uint8_t chunk[4096];
    memset(chunk, 0, sizeof(chunk));
    FILE *file = fopen(path, "wb");
    CHECK(file != NULL, "open temp file for writing");
    for (size_t done = 0; done < size;) {
        size_t batch = size - done < sizeof(chunk) ? size - done : sizeof(chunk);
        CHECK(fwrite(chunk, 1u, batch, file) == batch, "write temp file");
        done += batch;
    }
    CHECK(fclose(file) == 0, "close temp file");
}

static void write_bytes(const char *path, const uint8_t *bytes, size_t size)
{
    FILE *file = fopen(path, "wb");
    CHECK(file != NULL, "open temp bytes file");
    CHECK(fwrite(bytes, 1u, size, file) == size, "write temp bytes");
    CHECK(fclose(file) == 0, "close temp bytes file");
}

static void read_all(FILE *file, char *out, size_t capacity)
{
    size_t got;
    CHECK(fflush(file) == 0, "flush captured output");
    rewind(file);
    got = fread(out, 1u, capacity - 1u, file);
    out[got] = '\0';
}

static gw_config session_config(void)
{
    gw_config config = {sizeof(config), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 0, {GW_DEVICE_PAD3, GW_DEVICE_PAD3}, 0, 0, 0};
    return config;
}

int main(int argc, char **argv)
{
    char dir[64];
    char path[256], output[1024];
    const char *reason = NULL;
    size_t size = 0;
    gw_session session;
    gw_load_result result;
    gw_config config = session_config();
    FILE *capture;
    const char *fixtures = argc > 1 ? argv[1] : NULL;

    CHECK(fixtures != NULL, "fixture directory argument");
    snprintf(dir, sizeof(dir), "reader_bounds_files.%ld", (long)getpid());
    CHECK(mkdir(dir, 0700) == 0 || errno == EEXIST, "private temp directory");

    /* The reader accepts a file at the full image capacity. */
    snprintf(path, sizeof(path), "%s/capacity.bin", dir);
    write_fill(path, (size_t)GW_MAX_IMAGE_SIZE);
    CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) == 0,
          "image-capacity file reads");
    CHECK(size == (size_t)GW_MAX_IMAGE_SIZE, "image-capacity size");
    CHECK(remove(path) == 0, "remove capacity file");

    /* One byte over the capacity is a host too-large. */
    snprintf(path, sizeof(path), "%s/over.bin", dir);
    write_fill(path, (size_t)GW_MAX_IMAGE_SIZE + 1u);
    CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) != 0
          && !strcmp(reason, "too-large"), "over-capacity is too-large");
    CHECK(remove(path) == 0, "remove over-capacity file");

    /* An odd length is no longer a host pre-reject; the core types it. */
    snprintf(path, sizeof(path), "%s/odd.bin", dir);
    write_fill(path, 1025u);
    CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) == 0
          && size == 1025u, "odd-length file reads without a host reason");
    CHECK(gw_session_open(&session, &config, buffer, size) != 0, "odd-length core rejection");
    CHECK(gw_session_load_result(&session, &result) == 0, "odd-length load result");
    CHECK(result.stage == GW_LOAD_STAGE_CARTRIDGE, "odd-length stage is cartridge");
    CHECK(result.reason == GW_LOAD_REASON_ODD_SIZE, "odd-length reason is odd-size");
    CHECK(!strcmp(gw_session_load_stage_name(result.stage), "cartridge"), "stage name");
    CHECK(!strcmp(gw_session_load_reason_name(result.reason), "odd-size"), "reason name");
    CHECK(remove(path) == 0, "remove odd file");

    /* The committed SMD twin loads and reports format SMD plus the image line. */
    snprintf(path, sizeof(path), "%s/save.smd", fixtures);
    CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) == 0, "read SMD twin");
    CHECK(gw_session_open(&session, &config, buffer, size) == 0, "SMD twin opens");
    CHECK(gw_session_load_result(&session, &result) == 0, "SMD load result");
    CHECK(result.stage == GW_LOAD_STAGE_CARTRIDGE && result.reason == GW_LOAD_REASON_NONE,
          "SMD load is a cartridge success");
    capture = tmpfile();
    CHECK(capture != NULL, "image-info capture file");
    CHECK(gw_session_print_image_info(&session, capture, "reader-bounds") == 0, "print image info");
    read_all(capture, output, sizeof(output));
    CHECK(fclose(capture) == 0, "close image-info capture");
    CHECK(strstr(output, "\"schema\":\"genewhip-image-v1\"") != NULL, "image-info schema");
    CHECK(strstr(output, "\"format\":2") != NULL, "image-info format is SMD");
    gw_session_close(&session);

    /* A truncated SMD header is a typed image rejection. */
    {
        uint8_t header[512];
        memset(header, 0, sizeof(header));
        header[0x01] = 0x03;
        header[0x08] = 0xAA;
        header[0x09] = 0xBB;
        header[0x0A] = 0x06;
        snprintf(path, sizeof(path), "%s/truncated.smd", dir);
        write_bytes(path, header, sizeof(header));
        CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) == 0,
              "read truncated SMD");
        CHECK(gw_session_open(&session, &config, buffer, size) != 0,
              "truncated SMD core rejection");
        CHECK(gw_session_load_result(&session, &result) == 0, "truncated load result");
        CHECK(result.stage == GW_LOAD_STAGE_IMAGE, "truncated stage is image");
        CHECK(result.reason == GW_LOAD_REASON_IMAGE_TRUNCATED, "truncated reason");
        capture = tmpfile();
        CHECK(capture != NULL, "rejection capture file");
        CHECK(gw_session_print_load_rejection(&session, capture, "truncated.smd") == 0,
              "print load rejection");
        read_all(capture, output, sizeof(output));
        CHECK(fclose(capture) == 0, "close rejection capture");
        CHECK(strncmp(output, "REJECT: image/image-truncated ", 30) == 0, "rejection prefix");
        CHECK(strstr(output, "truncated.smd") != NULL, "rejection names the file");
        CHECK(remove(path) == 0, "remove truncated file");
    }

    CHECK(rmdir(dir) == 0, "remove private temp directory");
    printf("PASS: reader_bounds_contract\n");
    return 0;
}
