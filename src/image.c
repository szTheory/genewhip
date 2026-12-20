/* SPDX-License-Identifier: MIT
 * Pure image classifier and image-info query. Phase 37 classifies only: no
 * transform, no allocation and no machine access happens here.
 */
#include "image.h"
#include <string.h>

uint64_t gw_image_digest(const void *bytes, size_t size)
{
    const uint8_t *input = bytes;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i) {
        hash ^= input[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static void set_outcome(gw_image_classification *out, uint32_t format,
    uint32_t outcome, size_t decoded_size)
{
    out->format = format;
    out->outcome = outcome;
    out->decoded_size = decoded_size;
}

static gw_status ambiguous(gw_image_classification *out)
{
    set_outcome(out, GW_IMAGE_FORMAT_AMBIGUOUS, GW_IMAGE_CLASS_AMBIGUOUS, 0);
    return GW_OK;
}

static int valid_format_hint(uint32_t format_hint)
{
    return format_hint == GW_IMAGE_FORMAT_RAW || format_hint == GW_IMAGE_FORMAT_SMD ||
        format_hint == GW_IMAGE_FORMAT_MDX || format_hint == GW_IMAGE_FORMAT_AUTO;
}

/* One documented evaluation order: hint/content disagreement, then two-or-more
 * positive evidence kinds, then encoding-unsupported, then truncated, then
 * decoded-size-unsupported, then a usable container, then RAW. */
gw_status gw_image_classify(const void *bytes, size_t size, uint32_t format_hint,
    gw_image_classification *out)
{
    static const uint8_t mdx_marker[4] = {0x13u, 0x05u, 0x07u, 0x01u};
    const uint8_t *input = bytes;
    int smd_marker, copier_marker, smd_signature, mdx_signature, raw_marker;
    int unsupported_copier;
    int evidence_count;

    if (!valid_format_hint(format_hint))
        return GW_ERROR_ARGUMENT;

    /* Evidence. Each read is gated on the smallest size that makes it valid.
     * One SMD evidence class: the documented AA BB copier marker with a
     * documented copier type byte (0x06 normal, 0x07 split). A bare AA BB is the
     * bus-error vector of an ordinary raw image, so it is not evidence. */
    smd_marker = size >= (size_t)0x0a && input[0x08] == 0xaau && input[0x09] == 0xbbu;
    copier_marker = smd_marker && size >= (size_t)0x0b &&
        (input[0x0a] == 0x06u || input[0x0a] == 0x07u);
    smd_signature = copier_marker && input[0x0a] == 0x06u;
    mdx_signature = size >= (size_t)0x108 &&
        memcmp(input + 0x104, mdx_marker, sizeof(mdx_marker)) == 0;
    raw_marker = size >= (size_t)0x104 && memcmp(input + 0x100, "SEGA", 4) == 0;
    /* The split-byte test is gated on the copier marker, so an arbitrary 0x02
     * byte in a raw image is never evidence. */
    unsupported_copier = copier_marker &&
        (input[0x0a] != 0x06u || input[0x02] != 0u);

    /* A hint that disagrees with the content is ambiguous, never a transform. */
    if (format_hint == GW_IMAGE_FORMAT_RAW && (copier_marker || mdx_signature))
        return ambiguous(out);
    if (format_hint == GW_IMAGE_FORMAT_SMD &&
        (!copier_marker || mdx_signature || raw_marker))
        return ambiguous(out);
    if (format_hint == GW_IMAGE_FORMAT_MDX &&
        (!mdx_signature || copier_marker || raw_marker))
        return ambiguous(out);

    evidence_count = (copier_marker ? 1 : 0) + (mdx_signature ? 1 : 0) +
        (raw_marker ? 1 : 0);
    if (evidence_count >= 2)
        return ambiguous(out);

    if (unsupported_copier) {
        set_outcome(out, GW_IMAGE_FORMAT_SMD, GW_IMAGE_CLASS_UNSUPPORTED, 0);
        return GW_OK;
    }

    if (smd_signature) {
        size_t body;
        if (size < (size_t)512) {
            set_outcome(out, GW_IMAGE_FORMAT_SMD, GW_IMAGE_CLASS_TRUNCATED, 0);
            return GW_OK;
        }
        body = size - (size_t)512;
        if (body == 0 || body % (size_t)16384 != 0) {
            set_outcome(out, GW_IMAGE_FORMAT_SMD, GW_IMAGE_CLASS_TRUNCATED, 0);
            return GW_OK;
        }
        if (body < (size_t)GW_MIN_ROM_SIZE || body > (size_t)GW_MAX_ROM_SIZE) {
            set_outcome(out, GW_IMAGE_FORMAT_SMD,
                GW_IMAGE_CLASS_DECODED_SIZE_UNSUPPORTED, body);
            return GW_OK;
        }
        set_outcome(out, GW_IMAGE_FORMAT_SMD, GW_IMAGE_CLASS_SMD, body);
        return GW_OK;
    }

    if (mdx_signature) {
        /* MDX skips a four-byte prefix and XOR-encodes the remainder; the decoded
         * length is the even part of the bounded container length. */
        size_t decoded = (size - (size_t)4) & ~(size_t)1;
        if (decoded < (size_t)GW_MIN_ROM_SIZE || decoded > (size_t)GW_MAX_ROM_SIZE) {
            set_outcome(out, GW_IMAGE_FORMAT_MDX,
                GW_IMAGE_CLASS_DECODED_SIZE_UNSUPPORTED, decoded);
            return GW_OK;
        }
        set_outcome(out, GW_IMAGE_FORMAT_MDX, GW_IMAGE_CLASS_MDX, decoded);
        return GW_OK;
    }

    /* No positive container evidence: raw. The container shape alone is never
     * evidence. */
    set_outcome(out, GW_IMAGE_FORMAT_RAW, GW_IMAGE_CLASS_RAW, size);
    return GW_OK;
}

uint32_t gw_image_header_flags(const void *bytes, size_t size)
{
    static const uint8_t extra_start[4] = {0x00u, 0x20u, 0x00u, 0x00u};
    static const uint8_t extra_end[4] = {0x00u, 0x20u, 0x1fu, 0xffu};
    const uint8_t *input = bytes;
    uint32_t flags = 0;

    if (size >= (size_t)0x01bc &&
        input[0x01b0] == 0x52u && input[0x01b1] == 0x41u &&
        input[0x01b2] == 0xe0u && input[0x01b3] == 0x20u &&
        memcmp(input + 0x01b4, extra_start, sizeof(extra_start)) == 0 &&
        memcmp(input + 0x01b8, extra_end, sizeof(extra_end)) == 0)
        flags |= GW_IMAGE_HEADER_SRAM_PROFILE;
    if (size >= (size_t)0x0108 && memcmp(input + 0x0100, "SEGA SSF", 8) == 0)
        flags |= GW_IMAGE_HEADER_SEGA_MAPPER;
    return flags;
}

gw_status gw_classify_image(const void *bytes, size_t size, uint32_t format_hint,
    gw_image_info *info)
{
    gw_image_classification classification;
    gw_status status;

    if (!bytes || !info) return GW_ERROR_ARGUMENT;
    if (info->struct_size != sizeof(*info) || info->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (!valid_format_hint(format_hint))
        return GW_ERROR_ARGUMENT; /* ARGUMENT leaves the caller's bytes unchanged. */
    if (size > (size_t)GW_MAX_IMAGE_SIZE) {
        /* Ceiling check precedes every read. */
        info->format = GW_IMAGE_FORMAT_NONE;
        info->flags = 0;
        info->input_size = (uint64_t)size;
        info->input_digest = 0;
        info->rom_size = 0;
        info->header_flags = 0;
        info->rom_digest = 0;
        info->reserved[0] = 0;
        info->reserved[1] = 0;
        return GW_ERROR_ROM;
    }
    status = gw_image_classify(bytes, size, format_hint, &classification);
    if (status != GW_OK)
        return status; /* ARGUMENT leaves the caller's bytes unchanged. */

    info->format = classification.format;
    info->flags = 0;
    info->input_size = (uint64_t)size;
    info->input_digest = gw_image_digest(bytes, size);
    info->rom_size = (uint32_t)classification.decoded_size;
    info->header_flags = classification.format == GW_IMAGE_FORMAT_RAW
        ? gw_image_header_flags(bytes, size) : 0;
    info->rom_digest = classification.format == GW_IMAGE_FORMAT_RAW
        ? info->input_digest : 0;
    info->reserved[0] = 0;
    info->reserved[1] = 0;

    if (classification.outcome == GW_IMAGE_CLASS_RAW ||
        classification.outcome == GW_IMAGE_CLASS_SMD ||
        classification.outcome == GW_IMAGE_CLASS_MDX)
        return GW_OK;
    return GW_ERROR_ROM;
}
