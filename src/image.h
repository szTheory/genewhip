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

typedef struct gw_image_classification {
    uint32_t format;     /* GW_IMAGE_FORMAT_* reported to the caller. */
    uint32_t outcome;    /* GW_IMAGE_CLASS_* */
    size_t decoded_size; /* Decoded length when computable, else zero. */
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

#endif
