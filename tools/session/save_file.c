/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "save_file.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int fail(const char **reason, const char *why)
{
    if (reason) *reason = why;
    return 1;
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t le64(const uint8_t *p)
{
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8u * i));
}

static void put64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8u * i));
}

static int read_exact(int fd, uint8_t *out, size_t size)
{
    size_t done = 0;
    while (done < size) {
        ssize_t got = read(fd, out + done, size - done);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return -1;
        done += (size_t)got;
    }
    return 0;
}

int gw_save_file_read(const char *path, uint8_t *buffer, size_t capacity,
    gw_save_info *info, const char **reason)
{
    struct stat st;
    uint8_t header[GW_SAVE_FILE_HEADER_SIZE];
    uint32_t profile, save_size, rom_size;
    uint64_t rom_digest;
    int fd;

    if (!path || !buffer || !info) return fail(reason, "argument");
    fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        /* Only ENOENT means "no save yet"; every other open error is a real
         * problem the caller must surface instead of starting from zero. */
        return fail(reason, errno == ENOENT ? "missing" : "unreadable");
    }
    if (fstat(fd, &st) != 0) {
        (void)close(fd);
        return fail(reason, "unreadable");
    }
    if (!S_ISREG(st.st_mode)) {
        (void)close(fd);
        return fail(reason, "not-regular");
    }
    if (st.st_size < (off_t)GW_SAVE_FILE_HEADER_SIZE) {
        (void)close(fd);
        return fail(reason, "short-header");
    }
    if (read_exact(fd, header, sizeof(header)) != 0) {
        (void)close(fd);
        return fail(reason, "unreadable");
    }
    if (memcmp(header, "GWSV", 4) != 0) { (void)close(fd); return fail(reason, "magic"); }
    if (le16(header + 4) != 1u) { (void)close(fd); return fail(reason, "version"); }
    if (le16(header + 6) != GW_SAVE_FILE_HEADER_SIZE) { (void)close(fd); return fail(reason, "header-size"); }
    profile = le32(header + 8);
    if (profile != GW_SAVE_PROFILE_SRAM_8K_16BIT) { (void)close(fd); return fail(reason, "profile"); }
    save_size = le32(header + 12);
    if (save_size != GW_SAVE_FILE_PAYLOAD_SIZE) { (void)close(fd); return fail(reason, "payload-size"); }
    rom_size = le32(header + 16);
    rom_digest = le64(header + 20);
    for (unsigned i = 28; i < GW_SAVE_FILE_HEADER_SIZE; ++i) {
        if (header[i] != 0) { (void)close(fd); return fail(reason, "reserved"); }
    }
    if (st.st_size != (off_t)GW_SAVE_FILE_SIZE || capacity < GW_SAVE_FILE_PAYLOAD_SIZE) {
        (void)close(fd);
        return fail(reason, "payload-size");
    }
    if (read_exact(fd, buffer, GW_SAVE_FILE_PAYLOAD_SIZE) != 0) {
        (void)close(fd);
        return fail(reason, "unreadable");
    }
    (void)close(fd);
    memset(info, 0, sizeof(*info));
    info->struct_size = sizeof(*info);
    info->version = GW_API_VERSION;
    info->profile = profile;
    info->size = save_size;
    info->rom_size = rom_size;
    info->reserved = 0;
    info->rom_digest = rom_digest;
    return 0;
}

static int write_exact(int fd, const uint8_t *bytes, size_t size)
{
    size_t done = 0;
    while (done < size) {
        ssize_t put = write(fd, bytes + done, size - done);
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) return -1;
        done += (size_t)put;
    }
    return 0;
}

int gw_save_file_write(const char *path, const gw_save_info *info,
    const uint8_t *buffer, size_t size, const char **reason)
{
    uint8_t header[GW_SAVE_FILE_HEADER_SIZE];
    char temp[4096];
    const char *slash;
    size_t dir_length;
    int fd = -1, ok = 0;

    if (!path || !info || !buffer || size != GW_SAVE_FILE_PAYLOAD_SIZE)
        return fail(reason, "write");
    if (info->reserved || info->profile != GW_SAVE_PROFILE_SRAM_8K_16BIT ||
        info->size != GW_SAVE_FILE_PAYLOAD_SIZE || info->rom_size == 0)
        return fail(reason, "write");

    memcpy(header, "GWSV", 4);
    put16(header + 4, 1u);
    put16(header + 6, (uint16_t)GW_SAVE_FILE_HEADER_SIZE);
    put32(header + 8, info->profile);
    put32(header + 12, info->size);
    put32(header + 16, info->rom_size);
    put64(header + 20, info->rom_digest);
    memset(header + 28, 0, GW_SAVE_FILE_HEADER_SIZE - 28u);

    slash = strrchr(path, '/');
    dir_length = slash ? (size_t)(slash - path) + 1u : 0u;
    if (dir_length + sizeof(".gwsave.XXXXXX") > sizeof(temp)) return fail(reason, "write");
    if (dir_length) memcpy(temp, path, dir_length);
    memcpy(temp + dir_length, ".gwsave.XXXXXX", sizeof(".gwsave.XXXXXX"));

    fd = mkstemp(temp);
    if (fd < 0) return fail(reason, "write");
    if (write_exact(fd, header, sizeof(header)) == 0 &&
        write_exact(fd, buffer, size) == 0 &&
        fsync(fd) == 0) {
        ok = 1;
    }
    if (close(fd) != 0) ok = 0;
    if (ok && rename(temp, path) == 0) return 0;
    (void)unlink(temp);
    return fail(reason, "write");
}
