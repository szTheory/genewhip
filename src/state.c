/* SPDX-License-Identifier: MIT */
#include "internal.h"
#include "state.h"

/*
 * The roster-derived state serializer. The body is expanded from
 * `GW_STATE_ROSTER(X)` so a serialized row cannot be omitted; the header and the
 * six struct-array element layouts are the only hand-written layouts. Every
 * multi-byte value is written little-endian through the scalar writers below;
 * no struct image, struct padding, pointer or host-endian value reaches the
 * buffer. The writer is `const` over the machine and allocates nothing.
 */

typedef struct state_writer {
    uint8_t *base;
    size_t offset;
} state_writer;

static void state_put_u8(state_writer *w, uint8_t value)
{
    w->base[w->offset++] = value;
}

static void state_put_u16(state_writer *w, uint16_t value)
{
    w->base[w->offset++] = (uint8_t)value;
    w->base[w->offset++] = (uint8_t)(value >> 8);
}

static void state_put_u32(state_writer *w, uint32_t value)
{
    for (unsigned i = 0; i < 4u; ++i)
        w->base[w->offset++] = (uint8_t)(value >> (i * 8u));
}

static void state_put_u64(state_writer *w, uint64_t value)
{
    for (unsigned i = 0; i < 8u; ++i)
        w->base[w->offset++] = (uint8_t)(value >> (i * 8u));
}

static void state_patch_u32(uint8_t *base, size_t offset, uint32_t value)
{
    for (unsigned i = 0; i < 4u; ++i)
        base[offset + i] = (uint8_t)(value >> (i * 8u));
}

/* Bitwise CRC-32 (0xEDB88320, init/final 0xFFFFFFFF). Never mutates its input
 * and never allocates. The load path will reuse it over the const buffer. */
static uint32_t crc32_span(uint32_t crc, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        crc ^= (uint32_t)p[i];
        for (unsigned k = 0; k < 8u; ++k)
            crc = (crc >> 1) ^
                  (UINT32_C(0xEDB88320) & (uint32_t)-(int32_t)(crc & 1u));
    }
    return crc;
}

static void write_header(state_writer *w, const gw_machine *m)
{
    state_put_u32(w, GW_STATE_MAGIC);
    state_put_u16(w, (uint16_t)GW_STATE_FORMAT_VERSION);
    state_put_u16(w, (uint16_t)GW_STATE_HEADER_SIZE);
    state_put_u32(w, (uint32_t)GW_STATE_SIZE);
    state_put_u32(w, GW_STATE_BEHAVIOUR_REVISION);
    state_put_u32(w, GW_API_VERSION);
    state_put_u32(w, (uint32_t)m->rom_size);
    state_put_u64(w, m->rom_digest);
    state_put_u32(w, 0u); /* crc32, patched last */
    state_put_u32(w, 0u); /* flags */
    for (unsigned i = 0; i < 8u; ++i) state_put_u8(w, 0u); /* reserved tripwire */
    state_put_u64(w, m->tick);                    /* emulated_tick */
    state_put_u64(w, m->video.front_sequence);    /* emulated_field_sequence */
}

/* Scalar writers. The cast is explicit so -Wconversion stays quiet and the
 * on-disk width is the KIND width, not sizeof(field). */
#define GW_STATE_WRITE_U8(path) state_put_u8(w, (uint8_t)(m->path))
#define GW_STATE_WRITE_U16(path) state_put_u16(w, (uint16_t)(m->path))
#define GW_STATE_WRITE_U32(path) state_put_u32(w, (uint32_t)(m->path))
#define GW_STATE_WRITE_U64(path) state_put_u64(w, (uint64_t)(m->path))
#define GW_STATE_WRITE_I16(path) state_put_u16(w, (uint16_t)(m->path))
#define GW_STATE_WRITE_I32(path) state_put_u32(w, (uint32_t)(m->path))
#define GW_STATE_WRITE_I64(path) state_put_u64(w, (uint64_t)(m->path))
/* No body form: a non-serialized CONFIG row, an IDENTITY row, or `tick`. */
#define GW_STATE_WRITE_SCALAR(path) ((void)0)
#define GW_STATE_WRITE_ARRAY(path) ((void)0)
#define GW_STATE_WRITE_HDR_U64(path) ((void)0)

/* Scalar-array writers: flatten multi-dimensional arrays by element type and
 * write each element little-endian. Never a memcpy of a multi-byte value. */
#define GW_STATE_WRITE_ARR_U8(path) do { \
    const uint8_t *p = (const uint8_t *)(const void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path); ++i) state_put_u8(w, p[i]); \
} while (0)
#define GW_STATE_WRITE_ARR_U16(path) do { \
    const uint16_t *p = (const uint16_t *)(const void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint16_t); ++i) \
        state_put_u16(w, p[i]); \
} while (0)
#define GW_STATE_WRITE_ARR_U32(path) do { \
    const uint32_t *p = (const uint32_t *)(const void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint32_t); ++i) \
        state_put_u32(w, p[i]); \
} while (0)
#define GW_STATE_WRITE_ARR_U64(path) do { \
    const uint64_t *p = (const uint64_t *)(const void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint64_t); ++i) \
        state_put_u64(w, p[i]); \
} while (0)
#define GW_STATE_WRITE_ARR_I16(path) do { \
    const int16_t *p = (const int16_t *)(const void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(int16_t); ++i) \
        state_put_u16(w, (uint16_t)p[i]); \
} while (0)
#define GW_STATE_WRITE_ARR_I32(path) do { \
    const int32_t *p = (const int32_t *)(const void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(int32_t); ++i) \
        state_put_u32(w, (uint32_t)p[i]); \
} while (0)
#define GW_STATE_WRITE_ARR_I64(path) do { \
    const int64_t *p = (const int64_t *)(const void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(int64_t); ++i) \
        state_put_u64(w, (uint64_t)p[i]); \
} while (0)

/* ACTIVE_ONLY: only the element selected by video.back is written. The other
 * element is neither written nor read; the load clears has_field so the
 * destination re-renders it. */
#define GW_STATE_WRITE_ACTIVE_ARR_U32(path) do { \
    const uint32_t *p = \
        (const uint32_t *)(const void *)&(m->path[m->video.back][0][0]); \
    for (size_t i = 0; i < sizeof(m->path[0]) / sizeof(uint32_t); ++i) \
        state_put_u32(w, p[i]); \
} while (0)

/* Struct-array element writers: one X-macro per element layout. */
#define GW_STATE_PUT_U8(v) state_put_u8(w, (uint8_t)(v))
#define GW_STATE_PUT_U16(v) state_put_u16(w, (uint16_t)(v))
#define GW_STATE_PUT_U32(v) state_put_u32(w, (uint32_t)(v))
#define GW_STATE_PUT_U64(v) state_put_u64(w, (uint64_t)(v))
#define GW_STATE_PUT_I16(v) state_put_u16(w, (uint16_t)(v))
#define GW_STATE_PUT_I32(v) state_put_u32(w, (uint32_t)(v))
#define GW_STATE_PUT_I64(v) state_put_u64(w, (uint64_t)(v))
#define GW_STATE_WRITE_ELEMENT(e, field, kind) GW_STATE_PUT_##kind(e->field);

#define GW_STATE_WRITE_ARR_EVENT(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_event); ++i) { \
        const gw_event *e = &(m->path)[i]; \
        GW_STATE_EVENT_FIELDS(GW_STATE_WRITE_ELEMENT, e) \
    } \
} while (0)
#define GW_STATE_WRITE_ARR_SAT(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_vdp_sat_entry); ++i) { \
        const gw_vdp_sat_entry *e = &(m->path)[i]; \
        GW_STATE_SAT_FIELDS(GW_STATE_WRITE_ELEMENT, e) \
    } \
} while (0)
#define GW_STATE_WRITE_ARR_CAND(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_vdp_sprite_candidate); ++i) { \
        const gw_vdp_sprite_candidate *e = &(m->path)[i]; \
        GW_STATE_CAND_FIELDS(GW_STATE_WRITE_ELEMENT, e) \
    } \
} while (0)
#define GW_STATE_WRITE_ARR_FIFO(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_vdp_fifo_entry); ++i) { \
        const gw_vdp_fifo_entry *e = &(m->path)[i]; \
        GW_STATE_FIFO_FIELDS(GW_STATE_WRITE_ELEMENT, e) \
    } \
} while (0)
#define GW_STATE_WRITE_ARR_YM_CH(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_ym_channel); ++i) { \
        const gw_ym_channel *e = &(m->path)[i]; \
        GW_STATE_YM_CH_FIELDS(GW_STATE_WRITE_ELEMENT, e) \
    } \
} while (0)
#define GW_STATE_WRITE_ARR_YM_OP(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_ym_operator); ++i) { \
        const gw_ym_operator *e = &(m->path)[i]; \
        GW_STATE_YM_OP_FIELDS(GW_STATE_WRITE_ELEMENT, e) \
    } \
} while (0)

/* Class dispatch, then disposition, then KIND. IDENTITY and EXCLUDED rows write
 * nothing. There is no CONFIG special case: a CONFIG row is written exactly
 * when it carries an on-disk KIND, so the four config-derived duplicates (which
 * keep SCALAR/ARRAY) write nothing. */
#define GW_STATE_WRITE_ROW(path, klass, disp, kind) \
    GW_STATE_WRITE_##klass(path, disp, kind);
#define GW_STATE_WRITE_EXECUTION(path, disp, kind) GW_STATE_WRITE_DISP_##disp(path, kind)
#define GW_STATE_WRITE_OUTPUT_CONTINUATION(path, disp, kind) \
    GW_STATE_WRITE_DISP_##disp(path, kind)
#define GW_STATE_WRITE_CONFIG(path, disp, kind) GW_STATE_WRITE_DISP_##disp(path, kind)
#define GW_STATE_WRITE_IDENTITY(path, disp, kind) ((void)0)
#define GW_STATE_WRITE_EXCLUDED(path, disp, kind) ((void)0)
#define GW_STATE_WRITE_DISP_NONE(path, kind) GW_STATE_WRITE_##kind(path)
#define GW_STATE_WRITE_DISP_ACTIVE_ONLY(path, kind) \
    GW_STATE_WRITE_ACTIVE_##kind(path)

static void write_body(state_writer *w, const gw_machine *m)
{
    GW_STATE_ROSTER(GW_STATE_WRITE_ROW)
}

size_t gw_state_write(const gw_machine *machine, uint8_t *buffer)
{
    state_writer writer = { buffer, 0u };
    state_writer *w = &writer;
    uint32_t crc;

    write_header(w, machine);
    write_body(w, machine);

    crc = UINT32_C(0xFFFFFFFF);
    crc = crc32_span(crc, buffer, GW_STATE_OFF_CRC32);
    crc = crc32_span(crc, buffer + GW_STATE_OFF_FLAGS,
                     (size_t)GW_STATE_SIZE - GW_STATE_OFF_FLAGS);
    crc ^= UINT32_C(0xFFFFFFFF);
    state_patch_u32(buffer, GW_STATE_OFF_CRC32, crc);

    return w->offset;
}

/* The published API 11 surface. The gate order is the save path's: NULL, then a
 * wrong result size/version, then not-loaded, then capacity, and only then the
 * one write. Every refusal that has a result leaves the result or the caller
 * buffer unchanged; nothing here allocates. */
gw_status gw_get_state_size(const gw_machine *machine, uint32_t *size)
{
    if (!machine || !size) return GW_ERROR_ARGUMENT;
    if (!machine->rom) return GW_ERROR_NOT_LOADED;
    *size = (uint32_t)GW_STATE_SIZE;
    return GW_OK;
}

gw_status gw_get_state_data(const gw_machine *machine, void *buffer,
    size_t capacity, gw_state_result *result)
{
    if (!machine || !buffer || !result) return GW_ERROR_ARGUMENT;
    if (result->struct_size != sizeof(*result) ||
        result->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (!machine->rom) {
        result->status = GW_ERROR_NOT_LOADED;
        result->reason = GW_STATE_REASON_NONE;
        return GW_ERROR_NOT_LOADED;
    }
    if (capacity < (size_t)GW_STATE_SIZE) {
        result->status = GW_ERROR_CAPACITY;
        result->reason = GW_STATE_REASON_NONE;
        return GW_ERROR_CAPACITY;
    }
    (void)gw_state_write(machine, (uint8_t *)buffer);
    result->status = GW_OK;
    result->reason = GW_STATE_REASON_NONE;
    result->flags = 0;
    result->state_size = (uint32_t)GW_STATE_SIZE;
    result->format_version = GW_STATE_FORMAT_VERSION;
    result->behaviour_revision = GW_STATE_BEHAVIOUR_REVISION;
    result->emulated_tick = machine->tick;
    result->emulated_field_sequence = machine->video.front_sequence;
    result->rom_digest = machine->rom_digest;
    result->reserved[0] = 0;
    result->reserved[1] = 0;
    return GW_OK;
}
