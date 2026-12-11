/* SPDX-License-Identifier: MIT
 * Host save-container reader/writer: round trip, every typed rejection and the
 * atomic-write guarantee.
 */
#define _POSIX_C_SOURCE 200809L
#include "contract.h"
#include "save_file.h"
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

static char dir[256];
static char path[512];

static void w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8u * i));
}
static void w64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8u * i));
}

static void build(uint8_t *out, uint8_t *payload)
{
    memset(out, 0, GW_SAVE_FILE_SIZE);
    memcpy(out, "GWSV", 4);
    w16(out + 4, 1);
    w16(out + 6, (uint16_t)GW_SAVE_FILE_HEADER_SIZE);
    w32(out + 8, GW_SAVE_PROFILE_SRAM_8K_16BIT);
    w32(out + 12, GW_SAVE_FILE_PAYLOAD_SIZE);
    w32(out + 16, 2048);
    w64(out + 20, UINT64_C(0x1122334455667788));
    for (size_t i = 0; i < GW_SAVE_FILE_PAYLOAD_SIZE; ++i) {
        payload[i] = (uint8_t)(i * 3u + 1u);
        out[GW_SAVE_FILE_HEADER_SIZE + i] = payload[i];
    }
}

static void write_bytes(const uint8_t *bytes, size_t size)
{
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL, "open temp");
    CHECK(fwrite(bytes, 1, size, f) == size, "write temp");
    CHECK(fclose(f) == 0, "close temp");
}

static void expect_reject(const uint8_t *bytes, size_t size, const char *want, const char *name)
{
    const char *reason = NULL;
    gw_save_info info = {0};
    uint8_t buffer[GW_SAVE_FILE_PAYLOAD_SIZE];
    write_bytes(bytes, size);
    CHECK(gw_save_file_read(path, buffer, sizeof(buffer), &info, &reason) != 0, name);
    CHECK(reason != NULL && strcmp(reason, want) == 0, name);
}

int main(void)
{
    static uint8_t container[GW_SAVE_FILE_SIZE];
    static uint8_t oversized[GW_SAVE_FILE_SIZE + 1];
    uint8_t payload[GW_SAVE_FILE_PAYLOAD_SIZE];
    uint8_t readback[GW_SAVE_FILE_PAYLOAD_SIZE];
    gw_save_info info = {0};
    const char *reason = NULL;
    char template[256];
    char missing[576], missing_parent[576];
    char directory_path[576], unreadable[576];
    size_t original_size;
    uint8_t *original;

    (void)snprintf(template, sizeof(template), "/tmp/gw-save-file-contract-%ld", (long)getpid());
    (void)rmdir(template);
    CHECK(mkdir(template, 0700) == 0, "mkdir temp");
    (void)snprintf(dir, sizeof(dir), "%s", template);
    (void)snprintf(path, sizeof(path), "%s/container.gwsv", dir);
    (void)snprintf(missing, sizeof(missing), "%s/absent.gwsv", dir);
    (void)snprintf(missing_parent, sizeof(missing_parent), "%s/no-such-dir/container.gwsv", dir);

    build(container, payload);

    /* Positive round trip. */
    write_bytes(container, GW_SAVE_FILE_SIZE);
    CHECK(gw_save_file_read(path, readback, sizeof(readback), &info, &reason) == 0 && reason == NULL,
          "valid container reads");
    CHECK(info.struct_size == sizeof(info) && info.version == GW_API_VERSION &&
          info.profile == GW_SAVE_PROFILE_SRAM_8K_16BIT && info.size == GW_SAVE_FILE_PAYLOAD_SIZE &&
          info.rom_size == 2048 && info.reserved == 0 &&
          info.rom_digest == UINT64_C(0x1122334455667788), "container identity fields");
    CHECK(memcmp(readback, payload, sizeof(payload)) == 0, "container payload matches");

    /* Reader rejections, each with its own stable reason. */
    reason = NULL;
    CHECK(gw_save_file_read(missing, readback, sizeof(readback), &info, &reason) != 0 &&
          reason && strcmp(reason, "missing") == 0, "missing file");

    memset(container, 0, sizeof(container));
    build(container, payload);
    expect_reject(container, 10, "short-header", "short header");

    build(container, payload);
    container[0] = 'X';
    expect_reject(container, GW_SAVE_FILE_SIZE, "magic", "wrong magic");

    build(container, payload);
    w16(container + 4, 2);
    expect_reject(container, GW_SAVE_FILE_SIZE, "version", "wrong container version");

    build(container, payload);
    w16(container + 6, 35);
    expect_reject(container, GW_SAVE_FILE_SIZE, "header-size", "wrong header size field");

    build(container, payload);
    w32(container + 8, 2);
    expect_reject(container, GW_SAVE_FILE_SIZE, "profile", "wrong profile");

    build(container, payload);
    w32(container + 12, GW_SAVE_FILE_PAYLOAD_SIZE - 1u);
    expect_reject(container, GW_SAVE_FILE_SIZE, "payload-size", "declared payload size");

    build(container, payload);
    container[28] = 1;
    expect_reject(container, GW_SAVE_FILE_SIZE, "reserved", "nonzero reserved");

    build(container, payload);
    expect_reject(container, GW_SAVE_FILE_SIZE - 1u, "payload-size", "truncated 8191 payload");

    build(container, payload);
    memcpy(oversized, container, sizeof(container));
    oversized[GW_SAVE_FILE_SIZE] = 0;
    expect_reject(oversized, sizeof(oversized), "payload-size", "oversized 8193 payload");

    /* Capacity smaller than the fixed payload is rejected without reading. */
    write_bytes(container, GW_SAVE_FILE_SIZE);
    reason = NULL;
    CHECK(gw_save_file_read(path, readback, GW_SAVE_FILE_PAYLOAD_SIZE - 1u, &info, &reason) != 0 &&
          reason && strcmp(reason, "payload-size") == 0, "short output capacity");

    /* Reader argument and file-kind errors are distinct from "missing". */
    reason = NULL;
    CHECK(gw_save_file_read(NULL, readback, sizeof(readback), &info, &reason) != 0 &&
          reason && strcmp(reason, "argument") == 0, "null path is an argument error");
    reason = NULL;
    CHECK(gw_save_file_read(path, NULL, sizeof(readback), &info, &reason) != 0 &&
          reason && strcmp(reason, "argument") == 0, "null buffer is an argument error");
    reason = NULL;
    CHECK(gw_save_file_read(path, readback, sizeof(readback), NULL, &reason) != 0 &&
          reason && strcmp(reason, "argument") == 0, "null info is an argument error");

    (void)snprintf(directory_path, sizeof(directory_path), "%s/not-a-file", dir);
    CHECK(mkdir(directory_path, 0700) == 0, "mkdir non-regular target");
    reason = NULL;
    CHECK(gw_save_file_read(directory_path, readback, sizeof(readback), &info, &reason) != 0 &&
          reason && strcmp(reason, "not-regular") == 0, "directory is not a regular save");
    CHECK(rmdir(directory_path) == 0, "rmdir non-regular target");

    if (geteuid() != 0) {
        FILE *f;
        (void)snprintf(unreadable, sizeof(unreadable), "%s/unreadable.gwsv", dir);
        f = fopen(unreadable, "wb");
        CHECK(f != NULL, "open unreadable target");
        CHECK(fwrite(container, 1, GW_SAVE_FILE_SIZE, f) == GW_SAVE_FILE_SIZE,
              "write unreadable target");
        CHECK(fclose(f) == 0, "close unreadable target");
        CHECK(chmod(unreadable, 0) == 0, "chmod unreadable target");
        reason = NULL;
        CHECK(gw_save_file_read(unreadable, readback, sizeof(readback), &info, &reason) != 0 &&
              reason && strcmp(reason, "unreadable") == 0,
              "permission-denied save is unreadable, not missing");
        CHECK(chmod(unreadable, 0600) == 0, "restore unreadable target");
        CHECK(unlink(unreadable) == 0, "unlink unreadable target");
    }

    /* Writer round trip leaves no temporary sibling. */
    CHECK(gw_save_file_read(path, readback, sizeof(readback), &info, &reason) == 0, "re-read for writer identity");
    reason = NULL;
    CHECK(gw_save_file_write(path, &info, payload, sizeof(payload), &reason) == 0 && reason == NULL,
          "atomic container write");
    {
        DIR *d = opendir(dir);
        struct dirent *entry;
        unsigned count = 0;
        CHECK(d != NULL, "open temp directory");
        while ((entry = readdir(d)) != NULL)
            if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) ++count;
        CHECK(closedir(d) == 0, "close temp directory");
        CHECK(count == 1, "no temporary file remains after a successful write");
    }

    /* A failed write must leave the destination bytes untouched. */
    original_size = (size_t)GW_SAVE_FILE_SIZE;
    original = (uint8_t *)malloc(original_size);
    CHECK(original != NULL, "allocate original snapshot");
    {
        FILE *f = fopen(path, "rb");
        CHECK(f != NULL, "open destination");
        CHECK(fread(original, 1, original_size, f) == original_size, "snapshot destination");
        CHECK(fclose(f) == 0, "close destination");
    }
    reason = NULL;
    CHECK(gw_save_file_write(missing_parent, &info, payload, sizeof(payload), &reason) != 0 &&
          reason && strcmp(reason, "write") == 0, "writer reports write failure");
    {
        FILE *f = fopen(path, "rb");
        CHECK(f != NULL, "reopen destination");
        CHECK(fread(readback, 1, sizeof(readback), f) == sizeof(readback), "read destination");
        CHECK(fclose(f) == 0, "close reopened destination");
    }
    CHECK(memcmp(original, readback, sizeof(readback)) == 0, "failed write left destination bytes unchanged");
    free(original);

    /* Writer argument checks. */
    reason = NULL;
    CHECK(gw_save_file_write(path, &info, payload, GW_SAVE_FILE_PAYLOAD_SIZE - 1u, &reason) != 0 &&
          reason && strcmp(reason, "write") == 0, "writer rejects short payload");

    (void)unlink(path);
    (void)rmdir(dir);
    puts("PASS: save_file_contract");
    return 0;
}
