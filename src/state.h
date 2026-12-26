/* SPDX-License-Identifier: MIT */
#ifndef GW_STATE_H
#define GW_STATE_H

#include "genewhip/genewhip.h"
#include "internal.h"
#include "state_roster.h"
#include <stddef.h>
#include <stdint.h>

/*
 * The frozen on-disk state layout: a 64-byte little-endian header followed by a
 * fixed-order, fixed-size body generated from `GW_STATE_ROSTER(X)`. The body
 * order is roster order; every multi-byte value is explicit little-endian; the
 * header and the six struct-array element layouts are the only hand-written
 * layouts. `GW_STATE_SIZE` is the sum of named field byte counts, never
 * `sizeof(struct gw_machine)` and never a hooks-conditional field, so the
 * constant is identical in hooks-on and hooks-off builds.
 *
 * KIND is the single fact that decides whether a row enters the body:
 * `SCALAR`, `ARRAY` and `HDR_U64` are the "no body form" tokens and fold to
 * zero bytes. A CONFIG row is written exactly when it carries an on-disk KIND,
 * so the six canonical identity rows travel and the four config-derived live
 * duplicates do not. `video.next_line_tick` is EXCLUDED, RESET and is derived
 * on load; it is never written.
 */

/* One X-macro per struct-array element layout. Each entry is
 * X(element, field, kind); the writer expands the same list it sizes. */
#define GW_STATE_EVENT_FIELDS(X, e) \
    X(e, tick, U64) \
    X(e, type, U32) \
    X(e, port, U32) \
    X(e, mask, U32)

#define GW_STATE_SAT_FIELDS(X, e) \
    X(e, y, U16) \
    X(e, size, U8) \
    X(e, link, U8)

#define GW_STATE_CAND_FIELDS(X, e) \
    X(e, y, U16) \
    X(e, size, U8) \
    X(e, slot, U8) \
    X(e, pattern, U16) \
    X(e, x, U16)

#define GW_STATE_FIFO_FIELDS(X, e) \
    X(e, commit_tick, U64) \
    X(e, address, U16) \
    X(e, data, U16) \
    X(e, code, U8)

#define GW_STATE_YM_CH_FIELDS(X, e) \
    X(e, choffs, U32) \
    X(e, feedback[0], I16) \
    X(e, feedback[1], I16) \
    X(e, feedback_in, I16) \
    X(e, op[0], U8) \
    X(e, op[1], U8) \
    X(e, op[2], U8) \
    X(e, op[3], U8)

#define GW_STATE_YM_OP_FIELDS(X, e) \
    X(e, choffs, U32) \
    X(e, opoffs, U32) \
    X(e, phase, U32) \
    X(e, env_attenuation, U16) \
    X(e, env_state, U32) \
    X(e, ssg_inverted, U8) \
    X(e, key_state, U8) \
    X(e, keyon_live, U8) \
    X(e, cache.phase_step, U32) \
    X(e, cache.total_level, U32) \
    X(e, cache.block_freq, U32) \
    X(e, cache.detune, I32) \
    X(e, cache.multiple, U32) \
    X(e, cache.eg_sustain, U32) \
    X(e, cache.eg_rate[0], U8) \
    X(e, cache.eg_rate[1], U8) \
    X(e, cache.eg_rate[2], U8) \
    X(e, cache.eg_rate[3], U8) \
    X(e, cache.eg_rate[4], U8) \
    X(e, cache.eg_rate[5], U8) \
    X(e, cache.eg_shift, U8)

/* Per-kind on-disk byte widths. SCALAR, ARRAY and HDR_U64 have no body form. */
#define GW_STATE_KIND_BYTES_U8 1u
#define GW_STATE_KIND_BYTES_U16 2u
#define GW_STATE_KIND_BYTES_U32 4u
#define GW_STATE_KIND_BYTES_U64 8u
#define GW_STATE_KIND_BYTES_I16 2u
#define GW_STATE_KIND_BYTES_I32 4u
#define GW_STATE_KIND_BYTES_I64 8u
#define GW_STATE_KIND_BYTES_SCALAR 0u
#define GW_STATE_KIND_BYTES_ARRAY 0u
#define GW_STATE_KIND_BYTES_HDR_U64 0u

/* Sum one element's bytes from the same field list the writer emits. */
#define GW_STATE_FIELD_BYTES(e, field, kind) + GW_STATE_KIND_BYTES_##kind
#define GW_STATE_ELEM_BYTES(list) (0u list(GW_STATE_FIELD_BYTES, 0))

/* Size fold: class dispatch, then disposition, then KIND. Only NONE and
 * ACTIVE_ONLY reach a serialized class; SCALAR/ARRAY/HDR_U64 contribute 0. */
#define GW_STATE_SIZE_ROW(path, klass, disp, kind) \
    + GW_STATE_SIZE_##klass(path, disp, kind)
#define GW_STATE_SIZE_EXECUTION(path, disp, kind) GW_STATE_SIZE_DISP_##disp(path, kind)
#define GW_STATE_SIZE_OUTPUT_CONTINUATION(path, disp, kind) \
    GW_STATE_SIZE_DISP_##disp(path, kind)
#define GW_STATE_SIZE_CONFIG(path, disp, kind) GW_STATE_SIZE_DISP_##disp(path, kind)
#define GW_STATE_SIZE_IDENTITY(path, disp, kind) 0u
#define GW_STATE_SIZE_EXCLUDED(path, disp, kind) 0u
#define GW_STATE_SIZE_DISP_NONE(path, kind) GW_STATE_SIZE_##kind(path)
#define GW_STATE_SIZE_DISP_ACTIVE_ONLY(path, kind) GW_STATE_SIZE_ACTIVE_##kind(path)

#define GW_STATE_SIZE_U8(path) 1u
#define GW_STATE_SIZE_U16(path) 2u
#define GW_STATE_SIZE_U32(path) 4u
#define GW_STATE_SIZE_U64(path) 8u
#define GW_STATE_SIZE_I16(path) 2u
#define GW_STATE_SIZE_I32(path) 4u
#define GW_STATE_SIZE_I64(path) 8u
#define GW_STATE_SIZE_SCALAR(path) 0u
#define GW_STATE_SIZE_ARRAY(path) 0u
#define GW_STATE_SIZE_HDR_U64(path) 0u

#define GW_STATE_SIZE_ARR_U8(path) \
    (sizeof(((gw_machine *)0)->path) / sizeof(uint8_t))
#define GW_STATE_SIZE_ARR_U16(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(uint16_t)) * 2u)
#define GW_STATE_SIZE_ARR_U32(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(uint32_t)) * 4u)
#define GW_STATE_SIZE_ARR_U64(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(uint64_t)) * 8u)
#define GW_STATE_SIZE_ARR_I16(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(int16_t)) * 2u)
#define GW_STATE_SIZE_ARR_I32(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(int32_t)) * 4u)
#define GW_STATE_SIZE_ARR_I64(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(int64_t)) * 8u)
#define GW_STATE_SIZE_ACTIVE_ARR_U32(path) \
    ((sizeof(((gw_machine *)0)->path[0]) / sizeof(uint32_t)) * 4u)

#define GW_STATE_SIZE_ARR_EVENT(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(gw_event)) * \
     GW_STATE_ELEM_BYTES(GW_STATE_EVENT_FIELDS))
#define GW_STATE_SIZE_ARR_SAT(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(gw_vdp_sat_entry)) * \
     GW_STATE_ELEM_BYTES(GW_STATE_SAT_FIELDS))
#define GW_STATE_SIZE_ARR_CAND(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(gw_vdp_sprite_candidate)) * \
     GW_STATE_ELEM_BYTES(GW_STATE_CAND_FIELDS))
#define GW_STATE_SIZE_ARR_FIFO(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(gw_vdp_fifo_entry)) * \
     GW_STATE_ELEM_BYTES(GW_STATE_FIFO_FIELDS))
#define GW_STATE_SIZE_ARR_YM_CH(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(gw_ym_channel)) * \
     GW_STATE_ELEM_BYTES(GW_STATE_YM_CH_FIELDS))
#define GW_STATE_SIZE_ARR_YM_OP(path) \
    ((sizeof(((gw_machine *)0)->path) / sizeof(gw_ym_operator)) * \
     GW_STATE_ELEM_BYTES(GW_STATE_YM_OP_FIELDS))

#define GW_STATE_HEADER_SIZE 64u
#define GW_STATE_BODY_SIZE (0u GW_STATE_ROSTER(GW_STATE_SIZE_ROW))
#define GW_STATE_SIZE (GW_STATE_HEADER_SIZE + GW_STATE_BODY_SIZE)
#define GW_STATE_MAX_SIZE (UINT32_C(1) << 20) /* 1 MiB growth tripwire */

/* Header field offsets, frozen. The CRC field at 32 splits the two spans. */
#define GW_STATE_OFF_MAGIC 0u
#define GW_STATE_OFF_FORMAT_VERSION 4u
#define GW_STATE_OFF_HEADER_SIZE 6u
#define GW_STATE_OFF_TOTAL_SIZE 8u
#define GW_STATE_OFF_BEHAVIOUR_REVISION 12u
#define GW_STATE_OFF_API_VERSION 16u
#define GW_STATE_OFF_ROM_SIZE 20u
#define GW_STATE_OFF_ROM_DIGEST 24u
#define GW_STATE_OFF_CRC32 32u
#define GW_STATE_OFF_FLAGS 36u
#define GW_STATE_OFF_RESERVED 40u
#define GW_STATE_OFF_EMULATED_TICK 48u
#define GW_STATE_OFF_FIELD_SEQUENCE 56u

#define GW_STATE_FORMAT_VERSION UINT32_C(1)
/* NTSC-U/J keep trajectory revision 1 and its historical golden bytes. PAL-E
 * is revision 2 because the selected raster changes its continuation. */
#define GW_STATE_BEHAVIOUR_REVISION UINT32_C(1)
#define GW_STATE_BEHAVIOUR_REVISION_PAL_E UINT32_C(2)
/* "GWST" written little-endian: bytes 47 57 53 54. */
#define GW_STATE_MAGIC UINT32_C(0x54535747)

/* GW_STATE_SIZE is defined as GW_STATE_HEADER_SIZE + GW_STATE_BODY_SIZE, so
 * that identity is definitional and needs no compile-time assertion. The
 * meaningful checks are the fixed header/result sizes and the growth bound;
 * the writer's cursor-equals-GW_STATE_SIZE invariant is proven by state_contract. */
_Static_assert(GW_STATE_HEADER_SIZE == 64u, "state header is 64 bytes");
_Static_assert(sizeof(gw_state_result) == 64u, "gw_state_result is 64 bytes");
_Static_assert(sizeof(gw_state_load_result) == 72u, "gw_state_load_result is 72 bytes");
_Static_assert(GW_STATE_SIZE <= GW_STATE_MAX_SIZE, "state fits the published bound");

/* Serialize `machine` into `buffer`, which must hold at least GW_STATE_SIZE
 * bytes. Returns the bytes written (always GW_STATE_SIZE). Read-only and
 * allocation-free. */
size_t gw_state_write(const gw_machine *machine, uint8_t *buffer);

#ifdef GW_TEST_HOOKS
/* Test-only cursor accessors. The validate accessor is validate-only: it takes
 * a const machine and runs the gate sequence without writing, so its const
 * signature is honest and a caller can run it on the live source machine. The
 * apply accessor runs validate then apply on the machine it is given. Both
 * return the body cursor (GW_STATE_SIZE on success, 0 on refusal). */
size_t gw_test_state_validate_cursor(const gw_machine *machine,
    const uint8_t *bytes, size_t size);
size_t gw_test_state_apply_cursor(gw_machine *machine, const uint8_t *bytes,
    size_t size);
/* Nonzero when `state_capture` recognizes `path` as a range/domain-gate scalar.
 * Lets a contract test prove the string-keyed capture list still names live
 * roster rows, so a roster rename fails by name rather than silently passing. */
int gw_test_state_capture_recognizes(const char *path);
#endif

#endif
