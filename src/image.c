/* SPDX-License-Identifier: MIT
 * Image classification, the pure SMD header matrix and the odd-first decoded
 * view. Classification and the decoded-view reads allocate nothing and touch no
 * machine state; the materializing decode writes only into a caller-provided
 * buffer.
 */
#include "image.h"
#include <string.h>

/* MDX transform constants. The prefix is skipped and every remaining byte is
 * XORed with 0x40. They live here, not in the header, so the mutation gate can
 * target the single expression in gw_image_mdx_byte. */
#define GW_IMAGE_MDX_PREFIX ((size_t)4)
#define GW_IMAGE_MDX_XOR UINT8_C(0x40)

/* The shared FNV-1a 64 loop body. gw_image_digest and gw_image_mdx_digest both
 * call it, so the two constants appear exactly once. */
static uint64_t digest_byte(uint64_t hash, uint8_t value)
{
    hash ^= value;
    return hash * UINT64_C(1099511628211);
}

uint64_t gw_image_digest(const void *bytes, size_t size)
{
    const uint8_t *input = bytes;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i)
        hash = digest_byte(hash, input[i]);
    return hash;
}

static void set_outcome(gw_image_classification *out, uint32_t format,
    uint32_t outcome, size_t decoded_size)
{
    out->format = format;
    out->outcome = outcome;
    out->decoded_size = decoded_size;
    out->header_outcome = GW_SMD_HEADER_OK;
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
 * positive evidence kinds, then the SMD header matrix, then truncated, then
 * decoded-size-unsupported, then a usable container, then RAW. */
gw_status gw_image_classify(const void *bytes, size_t size, uint32_t format_hint,
    gw_image_classification *out)
{
    static const uint8_t mdx_marker[4] = {0x13u, 0x05u, 0x07u, 0x01u};
    const uint8_t *input = bytes;
    int smd_marker, documented_type, copier_marker, smd_signature;
    int mdx_signature, raw_marker;
    int evidence_count;

    if (!valid_format_hint(format_hint))
        return GW_ERROR_ARGUMENT;

    /* Evidence. Each read is gated on the smallest size that makes it valid.
     * The SMD evidence class is ``AA BB`` at 0x08/0x09 plus a documented copier
     * type 0x02..0x07 at 0x0A. A bare ``AA BB`` (the bus-error vector of an
     * ordinary raw image) and a type outside the documented set are not
     * positive evidence, so they stay RAW. */
    smd_marker = size >= (size_t)0x0a && input[0x08] == 0xaau && input[0x09] == 0xbbu;
    documented_type = size >= (size_t)0x0b && input[0x0a] >= 0x02u &&
        input[0x0a] <= 0x07u;
    copier_marker = smd_marker && documented_type;
    mdx_signature = size >= (size_t)0x108 &&
        memcmp(input + 0x104, mdx_marker, sizeof(mdx_marker)) == 0;
    raw_marker = size >= (size_t)0x104 && memcmp(input + 0x100, "SEGA", 4) == 0;

    /* A hint that disagrees with the content is ambiguous, never a transform.
     * The RAW ambiguity is keyed on the widened documented-type evidence, never
     * on the bare ``AA BB``, so a raw image that merely begins ``AA BB`` with a
     * non-documented type still reproduces the legacy RAW result. An explicit
     * SMD hint on ``AA BB`` with an unknown type proceeds to the header
     * validator so the caller gets a precise reason. */
    if (format_hint == GW_IMAGE_FORMAT_RAW && (copier_marker || mdx_signature))
        return ambiguous(out);
    if (format_hint == GW_IMAGE_FORMAT_SMD &&
        (!smd_marker || mdx_signature || raw_marker))
        return ambiguous(out);
    if (format_hint == GW_IMAGE_FORMAT_MDX &&
        (copier_marker || raw_marker))
        return ambiguous(out);

    evidence_count = (copier_marker ? 1 : 0) + (mdx_signature ? 1 : 0) +
        (raw_marker ? 1 : 0);
    if (evidence_count >= 2)
        return ambiguous(out);

    /* An explicit SMD hint may select the transform on the marker alone; the
     * header matrix below is the decodability decision. */
    smd_signature = copier_marker ||
        (format_hint == GW_IMAGE_FORMAT_SMD && smd_marker);

    if (smd_signature) {
        enum gw_smd_header_outcome header = gw_image_smd_header(input, size);
        size_t body;

        if (header != GW_SMD_HEADER_OK) {
            /* The matrix runs before the truncation/envelope branches, so a
             * split 513-byte container reports its split reason and a zero-block
             * container reports truncation, never a collapsed encoding reason. */
            set_outcome(out, GW_IMAGE_FORMAT_SMD,
                header == GW_SMD_HEADER_TRUNCATED
                    ? GW_IMAGE_CLASS_TRUNCATED : GW_IMAGE_CLASS_UNSUPPORTED, 0);
            out->header_outcome = (uint32_t)header;
            return GW_OK;
        }
        body = size - (size_t)512;
        /* A header-valid body is a positive multiple of 16384 within the
         * container bound, so this envelope cannot fire for SMD today. It is
         * kept as a defensive gate: it is the only place that would catch a
         * future decoder accepting a body outside the raw ROM envelope, and
         * image-decoded-size-unsupported remains reachable for MDX. */
        if (body < (size_t)GW_MIN_ROM_SIZE || body > (size_t)GW_MAX_ROM_SIZE) {
            set_outcome(out, GW_IMAGE_FORMAT_SMD,
                GW_IMAGE_CLASS_DECODED_SIZE_UNSUPPORTED, body);
            return GW_OK;
        }
        set_outcome(out, GW_IMAGE_FORMAT_SMD, GW_IMAGE_CLASS_SMD, body);
        return GW_OK;
    }

    /* An explicit MDX hint is sufficient authority even without the marker; the
     * cartridge gates then validate the decoded bytes. Under AUTO only the
     * XOR-hidden marker selects MDX. */
    if (mdx_signature || format_hint == GW_IMAGE_FORMAT_MDX) {
        size_t decoded;

        if (size < GW_IMAGE_MDX_PREFIX) {
            /* The prefix cannot be skipped, so the container is truncated. This
             * guard runs before the subtraction so it can never underflow. */
            set_outcome(out, GW_IMAGE_FORMAT_MDX, GW_IMAGE_CLASS_TRUNCATED, 0);
            return GW_OK;
        }
        decoded = gw_image_mdx_decoded_size(size);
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

uint32_t gw_image_header_flags_view(const uint8_t *input, size_t size, uint32_t format)
{
    uint8_t span[0x01bc];
    size_t decoded;

    if (format == GW_IMAGE_FORMAT_RAW)
        return gw_image_header_flags(input, size);
    if (format == GW_IMAGE_FORMAT_SMD)
        decoded = gw_image_smd_decoded_size(size);
    else if (format == GW_IMAGE_FORMAT_MDX)
        decoded = gw_image_mdx_decoded_size(size);
    else
        return 0;
    if (decoded < (size_t)0x01bc) return 0;
    if (format == GW_IMAGE_FORMAT_SMD)
        gw_image_smd_read(input, 0, span, sizeof(span));
    else
        gw_image_mdx_read(input, 0, span, sizeof(span));
    return gw_image_header_flags(span, sizeof(span));
}

/* Pure 512-byte SMD header matrix. This order is the recorded precedence:
 * split before truncation, truncation before the type check, and the type check
 * before the copier/count inconsistency, so a 513-byte type-0x07 or type-0x00
 * container is image-truncated, not a type reason. Bytes 0x03..0x07 and
 * 0x0B..0x1FF are documented-zero but are never a hard gate (wild variants do
 * not zero them and the format has no header checksum). */
enum gw_smd_header_outcome gw_image_smd_header(const uint8_t *input, size_t size)
{
    size_t body;
    size_t blocks;

    /* Guards 0x00, 0x01 and 0x02. */
    if (size < (size_t)0x0a) return GW_SMD_HEADER_TRUNCATED;
    if (input[0x02] != 0u) return GW_SMD_HEADER_SPLIT;
    /* Guards 0x0A. */
    if (size < (size_t)0x0b) return GW_SMD_HEADER_TRUNCATED;
    if (size < (size_t)512) return GW_SMD_HEADER_TRUNCATED;
    body = size - (size_t)512;
    if (body == 0 || body % (size_t)16384 != 0) return GW_SMD_HEADER_TRUNCATED;
    if (input[0x0a] == 0x07u) return GW_SMD_HEADER_SAVE_RAM;
    if (input[0x0a] >= 0x02u && input[0x0a] <= 0x05u) return GW_SMD_HEADER_TYPE;
    if (input[0x0a] != 0x06u) return GW_SMD_HEADER_INCONSISTENT;
    if (input[0x01] != 0x03u) return GW_SMD_HEADER_INCONSISTENT;
    blocks = body / (size_t)16384;
    /* The 8-bit count is 0x00 above 255 blocks; cross-check only when nonzero. */
    if (input[0x00] != 0u && (size_t)input[0x00] != blocks)
        return GW_SMD_HEADER_INCONSISTENT;
    return GW_SMD_HEADER_OK;
}

uint32_t gw_image_smd_reason(enum gw_smd_header_outcome outcome)
{
    switch (outcome) {
    case GW_SMD_HEADER_SPLIT: return GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED;
    case GW_SMD_HEADER_SAVE_RAM: return GW_LOAD_REASON_IMAGE_SAVE_RAM_UNSUPPORTED;
    case GW_SMD_HEADER_TYPE: return GW_LOAD_REASON_IMAGE_TYPE_UNSUPPORTED;
    case GW_SMD_HEADER_TRUNCATED: return GW_LOAD_REASON_IMAGE_TRUNCATED;
    case GW_SMD_HEADER_INCONSISTENT: return GW_LOAD_REASON_IMAGE_HEADER_INCONSISTENT;
    case GW_SMD_HEADER_OK:
    default: return GW_LOAD_REASON_NONE;
    }
}

/* The odd-first mapping. Even decoded bytes come from the second 8 KiB half of
 * the block; odd decoded bytes come from the first half. This is the only place
 * the polarity and the per-block stride are expressed. */
size_t gw_image_smd_source_offset(size_t block, size_t within)
{
    return (size_t)512 + block * (size_t)16384 +
        ((within & 1u) ? within / 2u : (size_t)8192 + within / 2u);
}

uint8_t gw_image_smd_byte(const uint8_t *input, size_t decoded_offset)
{
    return input[gw_image_smd_source_offset(decoded_offset / (size_t)16384,
        decoded_offset % (size_t)16384)];
}

void gw_image_smd_read(const uint8_t *input, size_t decoded_offset, void *out,
    size_t length)
{
    uint8_t *dst = out;
    for (size_t i = 0; i < length; ++i)
        dst[i] = gw_image_smd_byte(input, decoded_offset + i);
}

size_t gw_image_smd_decoded_size(size_t container_size)
{
    if (container_size < (size_t)512) return 0;
    if ((container_size - (size_t)512) % (size_t)16384 != 0) return 0;
    return container_size - (size_t)512;
}

void gw_image_smd_materialize(const uint8_t *input, size_t container_size,
    uint8_t *out)
{
    /* Precondition: a header-validated container, so the size is at least the
     * 512-byte header plus one whole block. The guard mirrors the one in
     * gw_image_smd_decoded_size so the subtraction can never underflow. */
    size_t blocks = 0;
    if (container_size < (size_t)512) return;
    blocks = (container_size - (size_t)512) / (size_t)16384;
    for (size_t block = 0; block < blocks; ++block) {
        for (size_t within = 0; within < (size_t)16384; ++within) {
            out[block * (size_t)16384 + within] =
                input[gw_image_smd_source_offset(block, within)];
        }
    }
}

/* The single MDX mapping. The prefix skip and the XOR are expressed here and
 * nowhere else, so a mutation moves the gates, the digest and the materialized
 * bytes together. */
uint8_t gw_image_mdx_byte(const uint8_t *input, size_t decoded_offset)
{
    return input[GW_IMAGE_MDX_PREFIX + decoded_offset] ^ GW_IMAGE_MDX_XOR;
}

void gw_image_mdx_read(const uint8_t *input, size_t decoded_offset, void *out,
    size_t length)
{
    uint8_t *dst = out;
    for (size_t i = 0; i < length; ++i)
        dst[i] = gw_image_mdx_byte(input, decoded_offset + i);
}

size_t gw_image_mdx_decoded_size(size_t container_size)
{
    /* The guard makes the subtraction safe: a container shorter than the prefix
     * reports zero instead of underflowing. */
    if (container_size < GW_IMAGE_MDX_PREFIX) return 0;
    return (container_size - GW_IMAGE_MDX_PREFIX) & ~(size_t)1;
}

uint64_t gw_image_mdx_digest(const uint8_t *input, size_t container_size)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t decoded = gw_image_mdx_decoded_size(container_size);
    for (size_t i = 0; i < decoded; ++i)
        hash = digest_byte(hash, gw_image_mdx_byte(input, i));
    return hash;
}

void gw_image_mdx_materialize(const uint8_t *input, size_t container_size,
    uint8_t *out)
{
    /* Precondition: a classification-selected container. The decoded-size helper
     * already drops the odd trailing byte and guards the short container, so the
     * loop writes exactly the decoded length. */
    size_t decoded = gw_image_mdx_decoded_size(container_size);
    for (size_t i = 0; i < decoded; ++i)
        out[i] = gw_image_mdx_byte(input, i);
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
    switch (classification.outcome) {
    case GW_IMAGE_CLASS_RAW:
        info->header_flags = gw_image_header_flags(bytes, size);
        break;
    case GW_IMAGE_CLASS_SMD:
        info->header_flags = gw_image_header_flags_view(bytes, size, GW_IMAGE_FORMAT_SMD);
        break;
    case GW_IMAGE_CLASS_MDX:
        info->header_flags = gw_image_header_flags_view(bytes, size, GW_IMAGE_FORMAT_MDX);
        break;
    default:
        info->header_flags = 0;
        break;
    }
    if (classification.format == GW_IMAGE_FORMAT_RAW)
        info->rom_digest = info->input_digest;
    else if (classification.format == GW_IMAGE_FORMAT_MDX &&
        classification.outcome == GW_IMAGE_CLASS_MDX)
        info->rom_digest = gw_image_mdx_digest(bytes, size);
    else
        info->rom_digest = 0;
    info->reserved[0] = 0;
    info->reserved[1] = 0;

    if (classification.outcome == GW_IMAGE_CLASS_RAW ||
        classification.outcome == GW_IMAGE_CLASS_SMD ||
        classification.outcome == GW_IMAGE_CLASS_MDX)
        return GW_OK;
    return GW_ERROR_ROM;
}
