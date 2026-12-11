/* SPDX-License-Identifier: MIT
 * Host-owned battery-save container. The core never reads or writes files; this
 * fixed little-endian layout is the only bytes that cross a process boundary.
 *
 * Layout (all integers little-endian):
 *   0   magic "GWSV"
 *   4   uint16 container version (1)
 *   6   uint16 header size (36)
 *   8   uint32 save profile (GW_SAVE_PROFILE_SRAM_8K_16BIT)
 *   12  uint32 save size (GW_SAVE_SIZE_8K)
 *   16  uint32 ROM size
 *   20  uint64 ROM FNV-1a 64 digest
 *   28  8 reserved zero bytes
 *   36  exactly 8192 raw save bytes
 */
#ifndef GENEWHIP_SAVE_FILE_H
#define GENEWHIP_SAVE_FILE_H

#include <genewhip/genewhip.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GW_SAVE_FILE_HEADER_SIZE 36u
#define GW_SAVE_FILE_PAYLOAD_SIZE 8192u
#define GW_SAVE_FILE_SIZE (GW_SAVE_FILE_HEADER_SIZE + GW_SAVE_FILE_PAYLOAD_SIZE)

/* Reason strings: "argument", "missing", "unreadable", "not-regular",
 * "short-header", "magic", "version", "header-size", "profile", "payload-size",
 * "reserved", "write". Only "missing" (ENOENT) means the file is absent; callers
 * must not replace an existing save on any other reason. */
enum {
    GW_SAVE_FILE_OK = 0,
    GW_SAVE_FILE_MISSING = 1,
    GW_SAVE_FILE_SHORT_HEADER = 2,
    GW_SAVE_FILE_MAGIC = 3,
    GW_SAVE_FILE_VERSION = 4,
    GW_SAVE_FILE_ERR_HEADER_SIZE = 5,
    GW_SAVE_FILE_PROFILE = 6,
    GW_SAVE_FILE_ERR_PAYLOAD_SIZE = 7,
    GW_SAVE_FILE_RESERVED = 8,
    GW_SAVE_FILE_WRITE = 9
};

/* Read one container into buffer (capacity >= 8192) and fill info with a value
 * directly usable by gw_set_save_data. Returns 0 on success, or nonzero with
 * *reason set to a stable reason string. Never trusts the file length: each
 * header field is parsed explicitly and the payload must be exactly 8192. Only
 * "missing" means the path does not exist; any other failure means an existing
 * save was intentionally not replaced. */
int gw_save_file_read(const char *path, uint8_t *buffer, size_t capacity,
    gw_save_info *info, const char **reason);

/* Write one container atomically through a same-directory temporary file and
 * rename. Returns 0 on success, or nonzero with *reason "write"; on failure any
 * pre-existing destination bytes are untouched. */
int gw_save_file_write(const char *path, const gw_save_info *info,
    const uint8_t *buffer, size_t size, const char **reason);

#ifdef __cplusplus
}
#endif
#endif
