/* SPDX-License-Identifier: MIT */
#include "internal.h"
#include "state.h"

static uint32_t state_behaviour_revision(const gw_machine *m)
{
    return m->config.profile == GW_PROFILE_VA3_PAL_E
        ? GW_STATE_BEHAVIOUR_REVISION_PAL_E : GW_STATE_BEHAVIOUR_REVISION;
}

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
    state_put_u32(w, state_behaviour_revision(m));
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

/* The published API 12 surface. The gate order is the save path's: NULL, then a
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
        /* No cartridge is a state of the instance, not a defect in the caller's
         * buffer: the status carries it, so the reason stays NONE. */
        result->status = GW_ERROR_NOT_LOADED;
        result->reason = GW_STATE_REASON_NONE;
        return GW_ERROR_NOT_LOADED;
    }
    if (capacity < (size_t)GW_STATE_SIZE) {
        result->status = GW_ERROR_CAPACITY;
        /* A short buffer is a typed save refusal, not an untyped one: the closed
         * reason set names it. NONE accompanies success and the statuses that
         * already say what happened (ARGUMENT, VERSION, NOT_LOADED); every other
         * refusal names its own reason. */
        result->reason = GW_STATE_REASON_CAPACITY;
        return GW_ERROR_CAPACITY;
    }
    (void)gw_state_write(machine, (uint8_t *)buffer);
    result->status = GW_OK;
    result->reason = GW_STATE_REASON_NONE;
    result->flags = 0;
    result->state_size = (uint32_t)GW_STATE_SIZE;
    result->format_version = GW_STATE_FORMAT_VERSION;
    result->behaviour_revision = state_behaviour_revision(machine);
    result->emulated_tick = machine->tick;
    result->emulated_field_sequence = machine->video.front_sequence;
    result->rom_digest = machine->rom_digest;
    result->reserved[0] = 0;
    result->reserved[1] = 0;
    return GW_OK;
}

/*
 * The roster-derived state reader. The body is read from the same
 * `GW_STATE_ROSTER(X)` rows the writer emits, so a serialized row cannot be
 * written and not read. The reader is deliberately not a mechanical inverse:
 * the six canonical CONFIG rows are compared and refused, never restored;
 * IDENTITY rows are header-validated; `tick` comes from the header; and
 * `video.buffers` appears in roster order before `video.back`, so the validate
 * pass skips the pixel array and the apply pass indexes it with the validated
 * `back`, never the destination's stale index.
 *
 * The two passes are separate functions: `state_validate` is const over the
 * machine and the buffer, runs every gate in the locked order and writes only
 * its out-params; `state_apply` has no refusal return, so a gate cannot be
 * bypassed by an apply-time failure. The apply is the first machine write.
 */

typedef struct state_reader {
    const uint8_t *base;
    size_t offset;
} state_reader;

/* Explicit little-endian reads through `const uint8_t *`; the caller buffer is
 * never cast to a wider type, so an unaligned buffer is safe. */
static uint8_t state_get_u8(state_reader *r)
{
    return r->base[r->offset++];
}

static uint16_t state_get_u16(state_reader *r)
{
    uint16_t value = (uint16_t)r->base[r->offset];
    value |= (uint16_t)((uint16_t)r->base[r->offset + 1u] << 8);
    r->offset += 2u;
    return value;
}

static uint32_t state_get_u32(state_reader *r)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4u; ++i)
        value |= (uint32_t)r->base[r->offset + i] << (i * 8u);
    r->offset += 4u;
    return value;
}

static uint64_t state_get_u64(state_reader *r)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8u; ++i)
        value |= (uint64_t)r->base[r->offset + i] << (i * 8u);
    r->offset += 8u;
    return value;
}

/* The gate scalars captured from the body. Every value here is either an index
 * the apply/reset passes use (video.back) or a bounded value range-checked
 * after the body walk. Bulk data is re-read by the apply pass, not stored. */
typedef struct state_validated {
    uint8_t back;
    uint32_t back_width;
    uint8_t fifo_count;
    uint32_t event_count;
    uint8_t sprite_count;
    uint32_t stop_reason;
    uint8_t dma_mode;
    uint32_t queue_head;
    uint32_t queue_count;
    uint64_t finalised_frames;
    uint64_t next_line;
    uint64_t tick;
    uint64_t field_sequence;
    uint8_t mapper_bank[GW_MAPPER_SLOTS];
    uint8_t vint_pending;
    uint8_t hint_pending;
    uint8_t vint_scheduled;
    uint8_t hint_scheduled;
    uint8_t sprite_overflow;
    uint8_t sprite_masked;
    uint8_t sprite_valid;
    uint8_t sprite_fetched;
    uint8_t latch_pending;
    uint8_t dma_fill_pending;
    uint8_t interlace2;
} state_validated;

/* The parsed 64-byte header. `api_version` is read but never gated: it is the
 * informational LOAD-03 record, not a compatibility gate. */
typedef struct state_header {
    uint32_t magic;
    uint16_t format_version;
    uint16_t header_size;
    uint32_t total_size;
    uint32_t behaviour_revision;
    uint32_t api_version;
    uint32_t rom_size;
    uint64_t rom_digest;
    uint32_t crc32;
    uint32_t flags;
    uint8_t reserved[8];
    uint64_t tick;
    uint64_t field_sequence;
} state_header;

/* Capture the gated scalars during the roster walk. The walk is the only field
 * traversal; this switch is the gate list, not a second serialization list. */
static void state_capture(state_validated *v, const char *path, uint64_t value)
{
    if (strcmp(path, "video.back") == 0) v->back = (uint8_t)value;
    else if (strcmp(path, "video.back_width") == 0) v->back_width = (uint32_t)value;
    else if (strcmp(path, "video.next_line") == 0) v->next_line = value;
    else if (strcmp(path, "vdp.fifo_count") == 0) v->fifo_count = (uint8_t)value;
    else if (strcmp(path, "vdp.sprite_eval.count") == 0) v->sprite_count = (uint8_t)value;
    else if (strcmp(path, "cpu.stop_reason") == 0) v->stop_reason = (uint32_t)value;
    else if (strcmp(path, "vdp.dma.mode") == 0) v->dma_mode = (uint8_t)value;
    else if (strcmp(path, "audio.queue_head") == 0) v->queue_head = (uint32_t)value;
    else if (strcmp(path, "audio.queue_count") == 0) v->queue_count = (uint32_t)value;
    else if (strcmp(path, "audio.finalised_frames") == 0) v->finalised_frames = value;
    else if (strcmp(path, "event_count") == 0) v->event_count = (uint32_t)value;
    else if (strcmp(path, "vdp.vint_pending") == 0) v->vint_pending = (uint8_t)value;
    else if (strcmp(path, "vdp.hint_pending") == 0) v->hint_pending = (uint8_t)value;
    else if (strcmp(path, "vdp.vint_scheduled") == 0) v->vint_scheduled = (uint8_t)value;
    else if (strcmp(path, "vdp.hint_scheduled") == 0) v->hint_scheduled = (uint8_t)value;
    else if (strcmp(path, "vdp.sprite_eval.overflow") == 0) v->sprite_overflow = (uint8_t)value;
    else if (strcmp(path, "vdp.sprite_eval.masked") == 0) v->sprite_masked = (uint8_t)value;
    else if (strcmp(path, "vdp.sprite_eval.valid") == 0) v->sprite_valid = (uint8_t)value;
    else if (strcmp(path, "vdp.sprite_eval.fetched") == 0) v->sprite_fetched = (uint8_t)value;
    else if (strcmp(path, "vdp.latch_pending") == 0) v->latch_pending = (uint8_t)value;
    else if (strcmp(path, "vdp.dma.fill_pending") == 0) v->dma_fill_pending = (uint8_t)value;
    else if (strcmp(path, "vdp.interlace2") == 0) v->interlace2 = (uint8_t)value;
}

/* Validate walk: class, then disposition, then KIND. CONFIG rows compare; every
 * other serialized row advances the cursor and captures the gate scalars. */
#define GW_STATE_VALIDATE_ROW(path, klass, disp, kind) \
    GW_STATE_VALIDATE_##klass(path, disp, kind);
#define GW_STATE_VALIDATE_EXECUTION(path, disp, kind) \
    GW_STATE_VALIDATE_DISP_##disp(path, kind)
#define GW_STATE_VALIDATE_OUTPUT_CONTINUATION(path, disp, kind) \
    GW_STATE_VALIDATE_DISP_##disp(path, kind)
#define GW_STATE_VALIDATE_CONFIG(path, disp, kind) GW_STATE_VALIDATE_CFG_##kind(path)
#define GW_STATE_VALIDATE_IDENTITY(path, disp, kind) ((void)0)
#define GW_STATE_VALIDATE_EXCLUDED(path, disp, kind) ((void)0)
#define GW_STATE_VALIDATE_DISP_NONE(path, kind) GW_STATE_VALIDATE_##kind(path)
#define GW_STATE_VALIDATE_DISP_ACTIVE_ONLY(path, kind) \
    GW_STATE_VALIDATE_ACTIVE_##kind(path)

/* A CONFIG row is compared to the destination's value and refused on a
 * difference; the apply pass leaves it untouched. */
#define GW_STATE_VALIDATE_CFG_U32(path) do { \
    uint32_t value = state_get_u32(&r); \
    if (value != (uint32_t)(m->path)) { \
        *reason = GW_STATE_REASON_CONFIG_IDENTITY; \
        return GW_ERROR_STATE; \
    } \
} while (0)
#define GW_STATE_VALIDATE_CFG_ARR_U32(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint32_t); ++i) { \
        uint32_t value = state_get_u32(&r); \
        if (value != (uint32_t)(m->path[i])) { \
            *reason = GW_STATE_REASON_CONFIG_IDENTITY; \
            return GW_ERROR_STATE; \
        } \
    } \
} while (0)
#define GW_STATE_VALIDATE_CFG_SCALAR(path) ((void)0)
#define GW_STATE_VALIDATE_CFG_ARRAY(path) ((void)0)

#define GW_STATE_VALIDATE_U8(path) do { \
    uint8_t value = state_get_u8(&r); \
    state_capture(v, #path, value); \
} while (0)
#define GW_STATE_VALIDATE_U16(path) ((void)state_get_u16(&r))
#define GW_STATE_VALIDATE_U32(path) do { \
    uint32_t value = state_get_u32(&r); \
    state_capture(v, #path, value); \
} while (0)
#define GW_STATE_VALIDATE_U64(path) do { \
    uint64_t value = state_get_u64(&r); \
    state_capture(v, #path, value); \
} while (0)
#define GW_STATE_VALIDATE_I16(path) ((void)state_get_u16(&r))
#define GW_STATE_VALIDATE_I32(path) ((void)state_get_u32(&r))
#define GW_STATE_VALIDATE_I64(path) ((void)state_get_u64(&r))
#define GW_STATE_VALIDATE_SCALAR(path) ((void)0)
#define GW_STATE_VALIDATE_ARRAY(path) ((void)0)
#define GW_STATE_VALIDATE_HDR_U64(path) ((void)0)

/* Bulk arrays are skipped by their on-disk byte count (never read): the struct
 * arrays have padding, so the KIND size fold is the only correct width. The one
 * gated ARR_U8 row is mapper_bank, captured for the mapper range gate. */
#define GW_STATE_VALIDATE_ARR_U8(path) do { \
    if (strcmp(#path, "mapper_bank") == 0) { \
        for (unsigned i = 0; i < GW_MAPPER_SLOTS; ++i) \
            v->mapper_bank[i] = state_get_u8(&r); \
    } else { \
        r.offset += GW_STATE_SIZE_ARR_U8(path); \
    } \
} while (0)
#define GW_STATE_VALIDATE_ARR_U16(path) (r.offset += GW_STATE_SIZE_ARR_U16(path))
#define GW_STATE_VALIDATE_ARR_U32(path) (r.offset += GW_STATE_SIZE_ARR_U32(path))
#define GW_STATE_VALIDATE_ARR_U64(path) (r.offset += GW_STATE_SIZE_ARR_U64(path))
#define GW_STATE_VALIDATE_ARR_I16(path) (r.offset += GW_STATE_SIZE_ARR_I16(path))
#define GW_STATE_VALIDATE_ARR_I32(path) (r.offset += GW_STATE_SIZE_ARR_I32(path))
#define GW_STATE_VALIDATE_ARR_I64(path) (r.offset += GW_STATE_SIZE_ARR_I64(path))
#define GW_STATE_VALIDATE_ARR_SAT(path) (r.offset += GW_STATE_SIZE_ARR_SAT(path))
#define GW_STATE_VALIDATE_ARR_CAND(path) (r.offset += GW_STATE_SIZE_ARR_CAND(path))
#define GW_STATE_VALIDATE_ARR_FIFO(path) (r.offset += GW_STATE_SIZE_ARR_FIFO(path))
#define GW_STATE_VALIDATE_ARR_EVENT(path) (r.offset += GW_STATE_SIZE_ARR_EVENT(path))
#define GW_STATE_VALIDATE_ARR_YM_CH(path) (r.offset += GW_STATE_SIZE_ARR_YM_CH(path))
#define GW_STATE_VALIDATE_ARR_YM_OP(path) (r.offset += GW_STATE_SIZE_ARR_YM_OP(path))
#define GW_STATE_VALIDATE_ACTIVE_ARR_U32(path) \
    (r.offset += GW_STATE_SIZE_ACTIVE_ARR_U32(path))

static gw_status state_validate_body(const gw_machine *m, const uint8_t *bytes,
    state_validated *v, uint32_t *reason, size_t *cursor)
{
    state_reader r = { bytes, GW_STATE_HEADER_SIZE };

    GW_STATE_ROSTER(GW_STATE_VALIDATE_ROW)
    *cursor = r.offset;
    return GW_OK;
}

/* Apply walk: assign every serialized row, then reset the excluded rows, then
 * derive next_line_tick. CONFIG is compared, so its apply is a no-op. The
 * ACTIVE_ONLY pixel array is written through the validated back, never the
 * destination's stale one. */
#define GW_STATE_READ_ROW(path, klass, disp, kind) GW_STATE_READ_##klass(path, disp, kind);
#define GW_STATE_READ_EXECUTION(path, disp, kind) GW_STATE_READ_DISP_##disp(path, kind)
#define GW_STATE_READ_OUTPUT_CONTINUATION(path, disp, kind) \
    GW_STATE_READ_DISP_##disp(path, kind)
#define GW_STATE_READ_CONFIG(path, disp, kind) GW_STATE_READ_CFG_##kind(path)
#define GW_STATE_READ_IDENTITY(path, disp, kind) ((void)0)
#define GW_STATE_READ_EXCLUDED(path, disp, kind) ((void)0)
#define GW_STATE_READ_DISP_NONE(path, kind) GW_STATE_READ_##kind(path)
#define GW_STATE_READ_DISP_ACTIVE_ONLY(path, kind) GW_STATE_READ_ACTIVE_##kind(path)

/* A CONFIG row is compared, so the apply neither assigns nor refuses it; it
 * still advances the cursor over the serialized config bytes. */
#define GW_STATE_READ_CFG_U32(path) ((void)state_get_u32(&r))
#define GW_STATE_READ_CFG_ARR_U32(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint32_t); ++i) \
        (void)state_get_u32(&r); \
} while (0)
#define GW_STATE_READ_CFG_SCALAR(path) ((void)0)
#define GW_STATE_READ_CFG_ARRAY(path) ((void)0)

#define GW_STATE_READ_U8(path) (m->path = (uint8_t)state_get_u8(&r))
#define GW_STATE_READ_U16(path) (m->path = (uint16_t)state_get_u16(&r))
#define GW_STATE_READ_U32(path) (m->path = state_get_u32(&r))
#define GW_STATE_READ_U64(path) (m->path = state_get_u64(&r))
#define GW_STATE_READ_I16(path) (m->path = (int16_t)state_get_u16(&r))
#define GW_STATE_READ_I32(path) (m->path = (int32_t)state_get_u32(&r))
#define GW_STATE_READ_I64(path) (m->path = (int64_t)state_get_u64(&r))
#define GW_STATE_READ_SCALAR(path) ((void)0)
#define GW_STATE_READ_ARRAY(path) ((void)0)
#define GW_STATE_READ_HDR_U64(path) ((void)0)

#define GW_STATE_READ_ARR_U8(path) do { \
    uint8_t *dst = (uint8_t *)(void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint8_t); ++i) \
        dst[i] = state_get_u8(&r); \
} while (0)
#define GW_STATE_READ_ARR_U16(path) do { \
    uint16_t *dst = (uint16_t *)(void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint16_t); ++i) \
        dst[i] = (uint16_t)state_get_u16(&r); \
} while (0)
#define GW_STATE_READ_ARR_U32(path) do { \
    uint32_t *dst = (uint32_t *)(void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint32_t); ++i) \
        dst[i] = state_get_u32(&r); \
} while (0)
#define GW_STATE_READ_ARR_U64(path) do { \
    uint64_t *dst = (uint64_t *)(void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(uint64_t); ++i) \
        dst[i] = state_get_u64(&r); \
} while (0)
#define GW_STATE_READ_ARR_I16(path) do { \
    int16_t *dst = (int16_t *)(void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(int16_t); ++i) \
        dst[i] = (int16_t)state_get_u16(&r); \
} while (0)
#define GW_STATE_READ_ARR_I32(path) do { \
    int32_t *dst = (int32_t *)(void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(int32_t); ++i) \
        dst[i] = (int32_t)state_get_u32(&r); \
} while (0)
#define GW_STATE_READ_ARR_I64(path) do { \
    int64_t *dst = (int64_t *)(void *)&(m->path); \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(int64_t); ++i) \
        dst[i] = (int64_t)state_get_u64(&r); \
} while (0)

/* Struct-array element reads, reusing the six element X-macros. */
#define GW_STATE_GET_U8() state_get_u8(&r)
#define GW_STATE_GET_U16() state_get_u16(&r)
#define GW_STATE_GET_U32() state_get_u32(&r)
#define GW_STATE_GET_U64() state_get_u64(&r)
#define GW_STATE_GET_I16() ((int16_t)state_get_u16(&r))
#define GW_STATE_GET_I32() ((int32_t)state_get_u32(&r))
#define GW_STATE_GET_I64() ((int64_t)state_get_u64(&r))
#define GW_STATE_ELEM_ASSIGN(e, field, kind) ((e)->field = GW_STATE_GET_##kind());

#define GW_STATE_READ_ARR_EVENT(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_event); ++i) { \
        gw_event *e = &(m->path)[i]; \
        GW_STATE_EVENT_FIELDS(GW_STATE_ELEM_ASSIGN, e) \
    } \
} while (0)
#define GW_STATE_READ_ARR_SAT(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_vdp_sat_entry); ++i) { \
        gw_vdp_sat_entry *e = &(m->path)[i]; \
        GW_STATE_SAT_FIELDS(GW_STATE_ELEM_ASSIGN, e) \
    } \
} while (0)
#define GW_STATE_READ_ARR_CAND(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_vdp_sprite_candidate); ++i) { \
        gw_vdp_sprite_candidate *e = &(m->path)[i]; \
        GW_STATE_CAND_FIELDS(GW_STATE_ELEM_ASSIGN, e) \
    } \
} while (0)
#define GW_STATE_READ_ARR_FIFO(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_vdp_fifo_entry); ++i) { \
        gw_vdp_fifo_entry *e = &(m->path)[i]; \
        GW_STATE_FIFO_FIELDS(GW_STATE_ELEM_ASSIGN, e) \
    } \
} while (0)
#define GW_STATE_READ_ARR_YM_CH(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_ym_channel); ++i) { \
        gw_ym_channel *e = &(m->path)[i]; \
        GW_STATE_YM_CH_FIELDS(GW_STATE_ELEM_ASSIGN, e) \
    } \
} while (0)
#define GW_STATE_READ_ARR_YM_OP(path) do { \
    for (size_t i = 0; i < sizeof(m->path) / sizeof(gw_ym_operator); ++i) { \
        gw_ym_operator *e = &(m->path)[i]; \
        GW_STATE_YM_OP_FIELDS(GW_STATE_ELEM_ASSIGN, e) \
    } \
} while (0)

#define GW_STATE_READ_ACTIVE_ARR_U32(path) do { \
    uint32_t *dst = (uint32_t *)(void *)&(m->path[v->back][0][0]); \
    for (size_t i = 0; i < sizeof(m->path[0]) / sizeof(uint32_t); ++i) \
        dst[i] = state_get_u32(&r); \
} while (0)

/* Reset walk: dispatch purely on the roster disposition. RESET, CLEAR and
 * PER_RUN_SCRATCH zero their member; ACTIVE_ONLY zeroes the buffer the validated
 * back did not select; NONE and TEST_ONLY are no-ops. The capacity scalars are
 * separate NONE rows and survive. */
#define GW_STATE_RESET_ROW(path, klass, disp, kind) GW_STATE_RESET_##disp(path);
#define GW_STATE_RESET_NONE(path) ((void)0)
#define GW_STATE_RESET_RESET(path) (memset(&m->path, 0, sizeof m->path))
#define GW_STATE_RESET_CLEAR_PRESERVE_CAPACITY(path) \
    (memset(&m->path, 0, sizeof m->path))
#define GW_STATE_RESET_PER_RUN_SCRATCH(path) (memset(&m->path, 0, sizeof m->path))
#define GW_STATE_RESET_TEST_ONLY(path) ((void)0)
#define GW_STATE_RESET_ACTIVE_ONLY(path) \
    (memset(&(m->path[v->back ^ 1u]), 0, sizeof m->path[0]))

static void state_apply(gw_machine *m, const uint8_t *bytes, size_t size,
    const state_validated *v, size_t *cursor)
{
    state_reader r = { bytes, GW_STATE_HEADER_SIZE };

    (void)size;
    GW_STATE_ROSTER(GW_STATE_READ_ROW)
    m->tick = v->tick;
    *cursor = r.offset;
    GW_STATE_ROSTER(GW_STATE_RESET_ROW)
    /* video.next_line_tick is EXCLUDED, RESET: derive it after the reset pass so
     * the RESET row does not zero it. next_line was gated so the multiply cannot
     * overflow. */
    m->video.next_line_tick = m->video.next_line * GW_LINE_TICKS;
}

/* Parse the 64-byte header in field order. Safe only after size >= 64. */
static void state_parse_header(const uint8_t *bytes, state_header *h)
{
    state_reader r = { bytes, 0 };

    h->magic = state_get_u32(&r);
    h->format_version = state_get_u16(&r);
    h->header_size = state_get_u16(&r);
    h->total_size = state_get_u32(&r);
    h->behaviour_revision = state_get_u32(&r);
    h->api_version = state_get_u32(&r);
    h->rom_size = state_get_u32(&r);
    h->rom_digest = state_get_u64(&r);
    h->crc32 = state_get_u32(&r);
    h->flags = state_get_u32(&r);
    for (unsigned i = 0; i < 8u; ++i) h->reserved[i] = state_get_u8(&r);
    h->tick = state_get_u64(&r);
    h->field_sequence = state_get_u64(&r);
}

/* The locked 16-step gate order. Const over the machine and the buffer; writes
 * only `v`, `reason` and `cursor`. Returns GW_OK or the refusal status. */
static gw_status state_validate(const gw_machine *m, const uint8_t *bytes,
    size_t size, state_validated *v, uint32_t *reason, size_t *cursor)
{
    state_header h;
    uint32_t crc;
    unsigned i;

    *reason = GW_STATE_REASON_NONE;
    if (!m || !bytes || !v) return GW_ERROR_ARGUMENT;
    /* 3: not loaded. */
    if (!m->rom) {
        *reason = GW_STATE_REASON_NOT_LOADED;
        return GW_ERROR_NOT_LOADED;
    }
    /* 4: a short buffer is refused before any header read. */
    if (size < GW_STATE_HEADER_SIZE) {
        *reason = GW_STATE_REASON_INPUT_TOO_SMALL;
        return GW_ERROR_STATE;
    }
    state_parse_header(bytes, &h);
    /* 5-8: identity and size, format_version before total_size is trusted. */
    if (h.magic != GW_STATE_MAGIC) {
        *reason = GW_STATE_REASON_MAGIC;
        return GW_ERROR_STATE;
    }
    if (h.header_size != (uint16_t)GW_STATE_HEADER_SIZE) {
        *reason = GW_STATE_REASON_HEADER_SIZE;
        return GW_ERROR_STATE;
    }
    if (h.format_version != (uint16_t)GW_STATE_FORMAT_VERSION) {
        *reason = GW_STATE_REASON_FORMAT_VERSION;
        return GW_ERROR_STATE;
    }
    if (size != (size_t)GW_STATE_SIZE || h.total_size != (uint32_t)GW_STATE_SIZE) {
        *reason = GW_STATE_REASON_TOTAL_SIZE;
        return GW_ERROR_STATE;
    }
    /* 9: CRC-32 over [0,32) + [36,size). The caller buffer is never patched. */
    crc = UINT32_C(0xFFFFFFFF);
    crc = crc32_span(crc, bytes, GW_STATE_OFF_CRC32);
    crc = crc32_span(crc, bytes + GW_STATE_OFF_FLAGS,
                     size - (size_t)GW_STATE_OFF_FLAGS);
    crc ^= UINT32_C(0xFFFFFFFF);
    if (crc != h.crc32) {
        *reason = GW_STATE_REASON_CHECKSUM;
        return GW_ERROR_STATE;
    }
    /* 10-11: trajectory identity, then ROM identity in both directions. */
    if (h.behaviour_revision != state_behaviour_revision(m)) {
        *reason = GW_STATE_REASON_BEHAVIOUR_REVISION;
        return GW_ERROR_STATE;
    }
    if (h.rom_size != (uint32_t)m->rom_size || h.rom_digest != m->rom_digest) {
        *reason = GW_STATE_REASON_ROM_IDENTITY;
        return GW_ERROR_STATE;
    }
    /* 12: the six canonical CONFIG rows are compared and refused, never
     * restored. The walk also captures the gate scalars; a config refusal
     * returns before any range gate, so config precedes range. */
    {
        gw_status status = state_validate_body(m, bytes, v, reason, cursor);
        if (status != GW_OK) return status;
    }
    v->tick = h.tick;
    v->field_sequence = h.field_sequence;
    /* 13: header tripwires. */
    if (h.flags != 0u) {
        *reason = GW_STATE_REASON_FLAGS;
        return GW_ERROR_STATE;
    }
    for (i = 0; i < 8u; ++i) {
        if (h.reserved[i] != 0u) {
            *reason = GW_STATE_REASON_RESERVED;
            return GW_ERROR_STATE;
        }
    }
    /* 14: every bounded value, tick and next_line first so the cross-field
     * equality is reachable and next_line * GW_LINE_TICKS cannot overflow. */
    if (v->tick > GW_MAX_TARGET_TICK) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if (v->next_line > GW_MAX_TARGET_TICK / (uint64_t)GW_LINE_TICKS) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if (v->finalised_frames !=
        gw_audio_frames_at_clock(v->tick, m->config.audio_rate_hz,
            gw_master_hz(m))) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if (v->back > 1u) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    /* 0 = no field rendered yet: `back_width` is latched per field from register
     * 12 at line 0, so a state saved before the first line legitimately carries
     * 0 and the next field re-latches 256/320. The renderer is the only writer,
     * so 0 is a real reachable value, not a missing default. */
    if (v->back_width != 0u && v->back_width != 256u && v->back_width != 320u) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if ((uint32_t)v->fifo_count > GW_VDP_FIFO_DEPTH) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if (v->event_count > GW_EVENT_CAPACITY) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if ((uint32_t)v->sprite_count > GW_VDP_SPRITES_MAX) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if (v->stop_reason > (uint32_t)GW_STOP_UNSUPPORTED_STATE) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if ((uint32_t)v->dma_mode > (uint32_t)GW_VDP_DMA_COPY) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if (v->queue_head >= GW_AUDIO_QUEUE_FRAMES) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if (v->queue_count > GW_AUDIO_QUEUE_FRAMES) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    if (m->config.mapper_profile == GW_MAPPER_PROFILE_SEGA_512K_8BANK) {
        uint32_t page_count = (uint32_t)(m->rom_size / (size_t)GW_MAPPER_PAGE_SIZE);
        for (i = 0; i < GW_MAPPER_SLOTS; ++i) {
            if ((uint32_t)v->mapper_bank[i] >= page_count) {
                *reason = GW_STATE_REASON_RANGE;
                return GW_ERROR_STATE;
            }
        }
        /* The guest can never write slot 0, so a non-zero page there is corrupt. */
        if (v->mapper_bank[0] != 0u) {
            *reason = GW_STATE_REASON_RANGE;
            return GW_ERROR_STATE;
        }
    }
    /* 15: boolean-flag domain gates. fill_pending and interlace2 are 0-or-1
     * domains only; they are never related to dma.mode or a register value,
     * because those relations are not invariants and a legitimate mid-run
     * fill-pending or stale scheduled tick must still load. */
    if (v->vint_pending > 1u || v->hint_pending > 1u || v->vint_scheduled > 1u ||
        v->hint_scheduled > 1u || v->sprite_overflow > 1u ||
        v->sprite_masked > 1u || v->sprite_valid > 1u || v->sprite_fetched > 1u ||
        v->latch_pending > 1u || v->dma_fill_pending > 1u || v->interlace2 > 1u) {
        *reason = GW_STATE_REASON_RANGE;
        return GW_ERROR_STATE;
    }
    return GW_OK;
}

/* Validate, apply, then fill the result. NULL and a wrong result size/version
 * are refused by the wrapper before any content gate. */
gw_status gw_set_state_data(gw_machine *machine, const void *bytes, size_t size,
    gw_state_load_result *result)
{
    state_validated validated;
    uint32_t reason = GW_STATE_REASON_NONE;
    size_t cursor = 0;
    gw_status status;

    if (!machine || !bytes || !result) return GW_ERROR_ARGUMENT;
    if (result->struct_size != sizeof(*result) ||
        result->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    memset(&validated, 0, sizeof validated);
    status = state_validate(machine, (const uint8_t *)bytes, size, &validated,
                            &reason, &cursor);
    if (status != GW_OK) {
        result->status = status;
        result->reason = (uint32_t)reason;
        result->flags = 0u;
        return status;
    }
    state_apply(machine, (const uint8_t *)bytes, size, &validated, &cursor);
    result->status = GW_OK;
    result->reason = GW_STATE_REASON_NONE;
    result->flags = 0u;
    result->state_size = (uint32_t)GW_STATE_SIZE;
    result->format_version = GW_STATE_FORMAT_VERSION;
    result->behaviour_revision = state_behaviour_revision(machine);
    result->emulated_tick = machine->tick;
    result->emulated_field_sequence = validated.field_sequence;
    result->rom_digest = machine->rom_digest;
    result->audio_first_index = machine->audio.first_index;
    result->reserved[0] = 0u;
    result->reserved[1] = 0u;
    return GW_OK;
}

#ifdef GW_TEST_HOOKS
size_t gw_test_state_validate_cursor(const gw_machine *machine,
    const uint8_t *bytes, size_t size)
{
    state_validated validated;
    uint32_t reason = GW_STATE_REASON_NONE;
    size_t cursor = 0;

    if (!machine || !bytes) return 0;
    memset(&validated, 0, sizeof validated);
    if (state_validate(machine, bytes, size, &validated, &reason, &cursor) !=
        GW_OK)
        return 0;
    return cursor;
}

size_t gw_test_state_apply_cursor(gw_machine *machine, const uint8_t *bytes,
    size_t size)
{
    state_validated validated;
    uint32_t reason = GW_STATE_REASON_NONE;
    size_t cursor = 0;

    if (!machine || !bytes) return 0;
    memset(&validated, 0, sizeof validated);
    if (state_validate(machine, bytes, size, &validated, &reason, &cursor) !=
        GW_OK)
        return 0;
    state_apply(machine, bytes, size, &validated, &cursor);
    return cursor;
}

/* Test hook: does `state_capture` recognize this roster path? The range and
 * domain gates are keyed by stringified roster paths, so a roster rename that
 * misses the capture list would silently disable a bound. state_load_contract
 * walks the roster and asks this for every expected gate name, so a rename fails
 * by name instead of passing. */
int gw_test_state_capture_recognizes(const char *path)
{
    state_validated zero;
    state_validated captured;

    if (!path) return 0;
    memset(&zero, 0, sizeof zero);
    memset(&captured, 0, sizeof captured);
    state_capture(&captured, path, 1u);
    return memcmp(&captured, &zero, sizeof captured) != 0;
}
#endif
