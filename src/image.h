/* SPDX-License-Identifier: MIT */
#ifndef GW_IMAGE_H
#define GW_IMAGE_H
#include "genewhip/genewhip.h"

/* Internal classification outcome. The public status/format pair is derived from
 * it; the outcome keeps the encoding-unsupported and truncated cases distinct
 * from a decoded-size rejection. */
enum {
    GW_IMAGE_CLASS_RAW = 0,
    GW_IMAGE_CLASS_SMD = 1,
    GW_IMAGE_CLASS_MDX = 2,
    GW_IMAGE_CLASS_AMBIGUOUS = 3,
    GW_IMAGE_CLASS_TRUNCATED = 4,
    GW_IMAGE_CLASS_UNSUPPORTED = 5,
    GW_IMAGE_CLASS_DECODED_SIZE_UNSUPPORTED = 6
};

/* Internal SMD header-matrix outcome. OK means the container may be decoded;
 * every other value maps to one public typed image reason through
 * gw_image_smd_reason. */
enum gw_smd_header_outcome {
    GW_SMD_HEADER_OK = 0,
    GW_SMD_HEADER_SPLIT,
    GW_SMD_HEADER_SAVE_RAM,
    GW_SMD_HEADER_TYPE,
    GW_SMD_HEADER_TRUNCATED,
    GW_SMD_HEADER_INCONSISTENT
};

typedef struct gw_image_classification {
    uint32_t format;     /* GW_IMAGE_FORMAT_* reported to the caller. */
    uint32_t outcome;    /* GW_IMAGE_CLASS_* */
    size_t decoded_size; /* Decoded length when computable, else zero. */
    uint32_t header_outcome; /* GW_SMD_HEADER_* when outcome is the SMD-header
                              * rejection class, else GW_SMD_HEADER_OK. */
} gw_image_classification;

/* FNV-1a 64 over the exact bytes; the single digest implementation. */
uint64_t gw_image_digest(const void *bytes, size_t size);
/* Pure, allocation-free positive-evidence classifier. Returns GW_ERROR_ARGUMENT
 * for a hint outside RAW/SMD/MDX/AUTO and GW_OK otherwise. Every fixed-offset
 * read is gated on a minimum size. */
gw_status gw_image_classify(const void *bytes, size_t size, uint32_t format_hint,
    gw_image_classification *out);
/* Advisory GW_IMAGE_HEADER_* facts, bounds-checked per field. */
uint32_t gw_image_header_flags(const void *bytes, size_t size);
/* Advisory GW_IMAGE_HEADER_* facts for an SMD or MDX container read through the
 * format's decoded view. The classifier calls this only for those two formats;
 * RAW reads the bytes directly through gw_image_header_flags. Returns 0 when the
 * decoded length cannot cover the 0x01bc-byte header span. */
uint32_t gw_image_header_flags_view(const uint8_t *input, size_t size, uint32_t format);

/* Pure 512-byte SMD header-matrix validator. Every fixed-offset read is guarded
 * by an explicit size check; the caller's container bytes are never mutated. */
enum gw_smd_header_outcome gw_image_smd_header(const uint8_t *input, size_t size);
/* Internal outcome-to-public-reason mapping; OK maps to GW_LOAD_REASON_NONE. */
uint32_t gw_image_smd_reason(enum gw_smd_header_outcome outcome);
/* The single odd-first source-offset mapping. Both accessors and the
 * materialize loop call this, so a mutation to the polarity or the per-block
 * stride changes the gates, the digest and the materialized bytes together.
 * The polarity is pinned by the EAGN artifact and the v0.8 research, not copied
 * from an emulator. */
size_t gw_image_smd_source_offset(size_t block, size_t within);
/* O(1) decoded-view accessor: decoded offset -> container byte. */
uint8_t gw_image_smd_byte(const uint8_t *input, size_t decoded_offset);
/* Bounded span read through the same mapping (vectors, region, header facts). */
void gw_image_smd_read(const uint8_t *input, size_t decoded_offset, void *out,
    size_t length);
/* Exact decoded length: blocks * 16384, or zero for a non-block-aligned body. */
size_t gw_image_smd_decoded_size(size_t container_size);
/* Materializing odd-first de-interleave into a caller-provided buffer. */
void gw_image_smd_materialize(const uint8_t *input, size_t container_size,
    uint8_t *out);

/* MDX decoded view: the four-byte opaque prefix is skipped and every remaining
 * byte is XORed with 0x40. This is the single place the transform is expressed;
 * the accessors, the digest and the materialize loop all call it. */
size_t gw_image_mdx_decoded_size(size_t container_size);
/* O(1) decoded-view accessor: decoded offset -> container byte. */
uint8_t gw_image_mdx_byte(const uint8_t *input, size_t decoded_offset);
/* Bounded span read through the same mapping (vectors, region, header facts). */
void gw_image_mdx_read(const uint8_t *input, size_t decoded_offset, void *out,
    size_t length);
/* FNV-1a 64 over the decoded bytes; zero length hashes the empty span. */
uint64_t gw_image_mdx_digest(const uint8_t *input, size_t container_size);
/* Materializing skip-4/XOR-0x40 decode into a caller-provided buffer. */
void gw_image_mdx_materialize(const uint8_t *input, size_t container_size,
    uint8_t *out);

#endif
