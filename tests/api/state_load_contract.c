/* SPDX-License-Identifier: MIT
 * The state loader contract: a valid state saved from one machine loads into a
 * fresh same-config machine through the public gw_set_state_data and
 * re-serializes to the same body bytes. The destination is a fresh machine with
 * the same deterministic ROM and config, so the ROM and config identity gates
 * pass and the apply is the only write.
 *
 * The test includes the private struct and the serializer header by relative
 * path, so it needs no CMake include directory. The hooks-only cursor accessors
 * and allocation counters are used only in the hooks build; the lane registers
 * unconditionally so the hooks-off production build exercises the same public
 * surface.
 */
#include "../../src/internal.h"
#include "../../src/state.h"
#include "../../src/state_roster.h"
#include "../../src/state_digest.h"
#include "contract.h"

static gw_config load_config(void)
{
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_PAD3, GW_DEVICE_PAD3 }, 22050 };
    return c;
}

/* A deterministic minimal machine: a 2048-byte BRA-self cartridge, cold init.
 * Every call builds the same ROM bytes, so two machines share rom_size and
 * rom_digest and the ROM identity gate passes. */
static gw_machine *make_machine(void)
{
    gw_config c = load_config();
    uint8_t rom[2048];
    gw_machine *m = NULL;
    rom_init(rom, sizeof(rom));
    CHECK(gw_create(&c, &m) == GW_OK, "create machine");
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load rom");
    return m;
}

static void init_load_result(gw_state_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

/* Which roster classes the loaded machine and the reference policy copy are
 * compared field by field. Identity (the copied ROM and its digest) and config
 * travel with the copy but are not part of the serialized differential; excluded
 * rows never travel. Copied from tests/api/state_roster_replay.c so the loader is
 * checked against an independent statement of the policy rather than the code it
 * is meant to match. */
#define GW_STATE_SERIALIZED_EXECUTION 1
#define GW_STATE_SERIALIZED_OUTPUT_CONTINUATION 1
#define GW_STATE_SERIALIZED_IDENTITY 0
#define GW_STATE_SERIALIZED_CONFIG 0
#define GW_STATE_SERIALIZED_EXCLUDED 0

/* First serialized roster row whose bytes differ, or NULL when they all agree.
 * ACTIVE_ONLY compares only the element selected by video.back, and both sides
 * must agree on that selector first. */
static const char *first_divergence(const gw_machine *a, const gw_machine *b)
{
#define GW_STATE_DIVERGE_FULL(path, klass)                                      \
    do {                                                                        \
        if (GW_STATE_SERIALIZED_##klass &&                                      \
            memcmp(&a->path, &b->path, sizeof a->path) != 0)                    \
            return #path;                                                       \
    } while (0);
#define GW_STATE_DIVERGE_NONE GW_STATE_DIVERGE_FULL
#define GW_STATE_DIVERGE_RESET GW_STATE_DIVERGE_FULL
#define GW_STATE_DIVERGE_CLEAR_PRESERVE_CAPACITY GW_STATE_DIVERGE_FULL
#define GW_STATE_DIVERGE_PER_RUN_SCRATCH GW_STATE_DIVERGE_FULL
#define GW_STATE_DIVERGE_TEST_ONLY GW_STATE_DIVERGE_FULL
#define GW_STATE_DIVERGE_ACTIVE_ONLY(path, klass)                               \
    do {                                                                        \
        if (GW_STATE_SERIALIZED_##klass &&                                      \
            (a->video.back != b->video.back ||                                  \
             memcmp(&a->path[a->video.back], &b->path[b->video.back],            \
                   sizeof a->path[0]) != 0))                                     \
            return #path;                                                       \
    } while (0);
#define DIVERGE_ROW(path, klass, disp, kind) GW_STATE_DIVERGE_##disp(path, klass)
    GW_STATE_ROSTER(DIVERGE_ROW)
    return NULL;
}

/* The roster's load policy: excluded content is reset or cleared, per-run
 * scratch is cleared, and everything else is carried forward. ACTIVE_ONLY zeroes
 * the destination's other element; next_line_tick is derived last, exactly as
 * src/state.c's state_apply does. */
#define GW_STATE_APPLY_NONE(path) ((void)0)
#define GW_STATE_APPLY_RESET(path) (memset(&dst->path, 0, sizeof dst->path))
#define GW_STATE_APPLY_CLEAR_PRESERVE_CAPACITY(path) \
    (memset(&dst->path, 0, sizeof dst->path))
#define GW_STATE_APPLY_PER_RUN_SCRATCH(path) \
    (memset(&dst->path, 0, sizeof dst->path))
#define GW_STATE_APPLY_TEST_ONLY(path) ((void)0)
#define GW_STATE_APPLY_ACTIVE_ONLY(path) \
    (memset(&dst->path[dst->video.back ^ 1u], 0, sizeof dst->path[0]))
#define APPLY_ROW(path, klass, disp, kind) GW_STATE_APPLY_##disp(path);

static void apply_load_policy(gw_machine *dst)
{
    GW_STATE_ROSTER(APPLY_ROW)
    dst->video.next_line_tick = dst->video.next_line * GW_LINE_TICKS;
}

static int has_nonzero_byte(const void *p, size_t n)
{
    const uint8_t *bytes = (const uint8_t *)p;
    for (size_t i = 0; i < n; ++i)
        if (bytes[i]) return 1;
    return 0;
}

/* A valid state round-trips: run the source past one published field, advance
 * audio.first_index through gw_audio_read so the LOAD-05 equality is non-zero,
 * save, load into a fresh machine, and re-serialize. */
static void happy_path(void)
{
    gw_machine *source = make_machine();
    gw_machine *dest = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    uint8_t *reserialized = malloc(GW_STATE_SIZE);
    gw_state_load_result r;
    gw_audio_read_result ar;
    int16_t pcm[2 * 64];
    size_t i;
    int body_same = 1;
    int header_same = 1;

    CHECK(buffer != NULL && reserialized != NULL, "happy path buffers");
    /* Two field periods publish field 1, so front_sequence is non-zero and the
     * save-time field-sequence assertion cannot pass as 0 == 0. */
    run(source, (uint64_t)2 * GW_FIELD_TICKS);
    CHECK(source->video.front_sequence > 0,
          "source published at least one field");
    memset(&ar, 0, sizeof(ar));
    ar.struct_size = sizeof(ar);
    ar.version = GW_API_VERSION;
    CHECK(gw_audio_read(source, pcm, 64, &ar) == GW_OK, "source audio read");
    CHECK(source->audio.first_index > 0, "source audio first index advanced");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "save source state");

    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "load into a fresh machine");
    CHECK(r.status == GW_OK, "result status GW_OK");
    CHECK(r.reason == GW_STATE_REASON_NONE, "result reason NONE");
    CHECK(r.flags == 0, "result flags zero");
    CHECK(r.state_size == (uint32_t)GW_STATE_SIZE, "result state_size");
    CHECK(r.format_version == GW_STATE_FORMAT_VERSION, "result format_version");
    CHECK(r.behaviour_revision == GW_STATE_BEHAVIOUR_REVISION,
          "result behaviour_revision");
    CHECK(r.emulated_tick == source->tick && r.emulated_tick != 0,
          "result emulated_tick equals the restored non-zero tick");
    CHECK(r.audio_first_index == source->audio.first_index &&
          r.audio_first_index > 0,
          "result audio_first_index equals the restored non-zero source index");
    CHECK(r.rom_digest == source->rom_digest, "result rom_digest");
    CHECK(dest->audio.first_index == source->audio.first_index,
          "restored audio first index");
    CHECK(r.emulated_field_sequence == source->video.front_sequence &&
          r.emulated_field_sequence > 0,
          "result field sequence is the non-zero save-time value");
    CHECK(dest->video.front_sequence == 0,
          "loaded front_sequence is reset, not restored");
    CHECK(r.reserved[0] == 0 && r.reserved[1] == 0, "result reserved zero");

    CHECK(gw_state_write(dest, reserialized) == (size_t)GW_STATE_SIZE,
          "re-serialize the loaded machine");
    for (i = GW_STATE_HEADER_SIZE; i < GW_STATE_SIZE; ++i)
        if (buffer[i] != reserialized[i]) body_same = 0;
    for (i = 0; i < GW_STATE_HEADER_SIZE; ++i) {
        if (i >= GW_STATE_OFF_CRC32 && i < GW_STATE_OFF_FLAGS) continue;
        if (i >= GW_STATE_OFF_FIELD_SEQUENCE && i < GW_STATE_HEADER_SIZE)
            continue;
        if (buffer[i] != reserialized[i]) header_same = 0;
    }
    CHECK(body_same, "loaded machine re-serializes to the same body");
    CHECK(header_same,
          "loaded machine re-serializes to the same header outside crc and "
          "field sequence");

#ifdef GW_TEST_HOOKS
    /* The validate accessor runs on the const source itself: it writes nothing,
     * so the const signature is load-bearing. The apply accessor runs on a
     * disposable heap copy, freed with free() because the ROM is shared. */
    CHECK(gw_test_state_validate_cursor(source, buffer, GW_STATE_SIZE) ==
          (size_t)GW_STATE_SIZE, "validate cursor ends at GW_STATE_SIZE");
    {
        gw_machine *scratch = make_machine();
        gw_machine *copy = malloc(sizeof(struct gw_machine));
        CHECK(copy != NULL, "cursor copy allocation");
        memcpy(copy, scratch, sizeof(struct gw_machine));
        CHECK(gw_test_state_apply_cursor(copy, buffer, GW_STATE_SIZE) ==
              (size_t)GW_STATE_SIZE, "apply cursor ends at GW_STATE_SIZE");
        free(copy);
        gw_destroy(scratch);
    }
#endif

    free(buffer);
    free(reserialized);
    gw_destroy(dest);
    gw_destroy(source);
    puts("happy path: PASS");
}

/* LOAD-05/LOAD-06: the result carries the restored tick, save-time field
 * sequence, restored audio first index and ROM digest; the post-load machine
 * resets observation coherently; and the loaded machine matches the replay's
 * apply_load_policy on every serialized row. The reference copy is built by
 * copying the source and applying the policy, so the comparison is against an
 * independent statement of the reset order rather than the loader itself. */
static void result_reset_equivalence(void)
{
    gw_machine *source = make_machine();
    gw_machine *dest = make_machine();
    gw_machine *copy;
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result r;
    gw_audio_read_result ar;
    int16_t pcm[2 * 64];
    const char *diverged;

    CHECK(buffer != NULL, "equivalence buffer");
    /* Two field periods publish field 1, so the save-time field sequence is
     * non-zero and the LOAD-05 field-sequence equality cannot pass as 0 == 0. */
    run(source, (uint64_t)2 * GW_FIELD_TICKS);
    CHECK(source->video.front_sequence > 0,
          "equivalence source published a field");
    memset(&ar, 0, sizeof ar);
    ar.struct_size = sizeof ar;
    ar.version = GW_API_VERSION;
    CHECK(gw_audio_read(source, pcm, 64, &ar) == GW_OK, "equivalence audio read");
    CHECK(source->audio.first_index > 0,
          "equivalence source audio first index advanced");
    /* The capacity scalars are host-configured and preserved by a load, so both
     * machines must carry a non-zero value for the preservation leg to be real. */
    CHECK(gw_configure_audio_trace(source, 64) == GW_OK, "source trace capacity");
    CHECK(gw_configure_audio_trace(dest, 64) == GW_OK, "dest trace capacity");
    CHECK(source->audio.trace_capacity == 64u, "source trace capacity set");
    CHECK(source->diagnostic_capacity != 0, "source diagnostic capacity set");

    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "equivalence save");
    CHECK(source->audio.first_index > 0,
          "the audio first index is non-zero immediately before the load");

    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "equivalence load");

    /* Result leg. */
    CHECK(r.status == GW_OK, "result status GW_OK");
    CHECK(r.reason == GW_STATE_REASON_NONE, "result reason NONE");
    CHECK(r.flags == 0, "result flags zero");
    CHECK(r.state_size == (uint32_t)GW_STATE_SIZE, "result state_size");
    CHECK(r.format_version == GW_STATE_FORMAT_VERSION, "result format_version");
    CHECK(r.behaviour_revision == GW_STATE_BEHAVIOUR_REVISION,
          "result behaviour_revision");
    CHECK(r.emulated_tick == source->tick, "result tick is the restored tick");
    CHECK(r.audio_first_index == source->audio.first_index &&
          r.audio_first_index > 0, "result audio first index");
    CHECK(r.rom_digest == source->rom_digest, "result rom digest");
    CHECK(r.reserved[0] == 0 && r.reserved[1] == 0, "result reserved zero");
    CHECK(r.emulated_field_sequence == source->video.front_sequence &&
          r.emulated_field_sequence > 0,
          "result carries the save-time field sequence");
    CHECK(dest->video.front_sequence == 0,
          "the loaded front_sequence is reset, not restored");

    /* Equivalence against the replay reference. */
    copy = malloc(sizeof(struct gw_machine));
    CHECK(copy != NULL, "equivalence copy allocation");
    memcpy(copy, source, sizeof(struct gw_machine));
    apply_load_policy(copy);
    diverged = first_divergence(dest, copy);
    CHECK(diverged == NULL,
          diverged ? diverged : "loaded machine matches the load policy");
    free(copy);

    /* Post-load semantics. */
    CHECK(dest->video.has_field == 0, "has_field reset");
    CHECK(dest->video.front_width == 0, "front_width reset");
    CHECK(dest->video.next_line_tick == dest->video.next_line * GW_LINE_TICKS,
          "next_line_tick is derived from next_line");
    CHECK(!has_nonzero_byte(dest->video.buffers[dest->video.back ^ 1u],
                            sizeof dest->video.buffers[0]),
          "the inactive buffer is cleared");
    CHECK(dest->audio.trace_capacity == source->audio.trace_capacity,
          "the audio trace capacity survives");
    CHECK(dest->diagnostic_capacity == source->diagnostic_capacity,
          "the diagnostic capacity survives");
    {
        gw_video_field f = {0};
        const uint32_t *pixels = NULL;
        f.struct_size = sizeof f;
        f.version = GW_API_VERSION;
        CHECK(gw_get_video_field(dest, &f, &pixels) == GW_ERROR_EMPTY,
              "gw_get_video_field reports EMPTY after a load");
    }
    {
        gw_vdp_observation o = {0};
        o.struct_size = sizeof o;
        o.version = GW_API_VERSION;
        CHECK(gw_get_observation(dest, &o) == GW_OK,
              "gw_get_observation succeeds after a load");
        CHECK(o.has_field == 0, "observation reports no completed field");
        CHECK(o.field_sequence == 0, "observation field sequence is reset");
    }

    free(buffer);
    gw_destroy(dest);
    gw_destroy(source);
    puts("result, reset and equivalence: PASS");
}

/* An independent CRC-32, written here rather than shared with the core, so the
 * refusal legs cannot inherit a bug from the implementation they check. */
static uint32_t crc32_bytes(uint32_t crc, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        crc ^= (uint32_t)p[i];
        for (unsigned k = 0; k < 8u; ++k)
            crc = (crc >> 1) ^
                  (UINT32_C(0xEDB88320) & (uint32_t)-(int32_t)(crc & 1u));
    }
    return crc;
}

static uint32_t compute_crc32(const uint8_t *buffer)
{
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    crc = crc32_bytes(crc, buffer, GW_STATE_OFF_CRC32);
    crc = crc32_bytes(crc, buffer + GW_STATE_OFF_FLAGS,
                      (size_t)GW_STATE_SIZE - GW_STATE_OFF_FLAGS);
    return crc ^ UINT32_C(0xFFFFFFFF);
}

static void patch_crc(uint8_t *buffer)
{
    uint32_t crc = compute_crc32(buffer);
    for (unsigned i = 0; i < 4u; ++i)
        buffer[GW_STATE_OFF_CRC32 + i] = (uint8_t)(crc >> (i * 8u));
}

static void put_le16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static void put_le32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4u; ++i) p[i] = (uint8_t)(value >> (i * 8u));
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le64(uint8_t *p, uint64_t value)
{
    for (unsigned i = 0; i < 8u; ++i) p[i] = (uint8_t)(value >> (i * 8u));
}

static uint64_t get_le64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8u; ++i) value |= (uint64_t)p[i] << (i * 8u);
    return value;
}

/* The composite refusal oracle. A whole-struct memcmp of gw_machine is
 * prohibited (the caller's config padding, the ROM pointer and the
 * hooks-conditional test tail are not state), so the oracle captures the
 * canonical serialization plus the ROM identity, the allocation counters and the
 * public-query answers, and compares each. */
typedef struct machine_snapshot {
    uint8_t *state;                   /* gw_state_write, GW_STATE_SIZE bytes */
    gw_vdp_observation observation;   /* gw_get_observation, whole struct */
    gw_status field_status;           /* gw_get_video_field return */
    gw_video_field field;
    uint8_t *pixels;                  /* field pixels when field_status == GW_OK */
    size_t pixels_bytes;
    gw_diagnostic_record diagnostics; /* gw_get_diagnostics */
    gw_timing_info timing;
    gw_status timing_status;
    uint8_t guest_version;
    uint8_t *ram;                     /* gw_peek_memory over GW_RAM_SIZE */
    uint8_t *sram;
    uint8_t *rom;
    size_t rom_size;
    uint64_t rom_digest;
    uint8_t has_field;
    uint64_t front_sequence;
    uint32_t front_width;
    size_t audio_trace_capacity;
    size_t diagnostic_capacity;
#ifdef GW_TEST_HOOKS
    uint64_t alloc_count;
    size_t owned_current;
    size_t owned_peak;
#endif
} machine_snapshot;

static void snapshot_capture(gw_machine *m, machine_snapshot *s)
{
    const uint32_t *px = NULL;

    memset(s, 0, sizeof *s);
    s->state = malloc(GW_STATE_SIZE);
    s->ram = malloc(GW_RAM_SIZE);
    s->sram = malloc(GW_SAVE_SIZE_8K);
    CHECK(s->state != NULL && s->ram != NULL && s->sram != NULL,
          "oracle snapshot buffers");
    memcpy(s->sram, m->save, GW_SAVE_SIZE_8K);
    memset(&s->timing, 0, sizeof s->timing);
    s->timing.struct_size = sizeof s->timing;
    s->timing.version = GW_API_VERSION;
    s->timing_status = gw_get_timing(m, &s->timing);
    s->guest_version = m->io.version;
    CHECK(gw_state_write(m, s->state) == (size_t)GW_STATE_SIZE,
          "oracle canonical serialization");
    memset(&s->observation, 0, sizeof s->observation);
    s->observation.struct_size = sizeof s->observation;
    s->observation.version = GW_API_VERSION;
    CHECK(gw_get_observation(m, &s->observation) == GW_OK,
          "oracle observation");
    memset(&s->field, 0, sizeof s->field);
    s->field.struct_size = sizeof s->field;
    s->field.version = GW_API_VERSION;
    s->field_status = gw_get_video_field(m, &s->field, &px);
    if (s->field_status == GW_OK) {
        s->pixels_bytes = (size_t)s->field.pitch_bytes * s->field.height;
        s->pixels = malloc(s->pixels_bytes);
        CHECK(s->pixels != NULL, "oracle pixel buffer");
        memcpy(s->pixels, px, s->pixels_bytes);
    }
    memset(&s->diagnostics, 0, sizeof s->diagnostics);
    s->diagnostics.struct_size = sizeof s->diagnostics;
    s->diagnostics.version = GW_API_VERSION;
    CHECK(gw_get_diagnostics(m, &s->diagnostics) == GW_OK, "oracle diagnostics");
    CHECK(gw_peek_memory(m, 0xff0000u, s->ram, GW_RAM_SIZE) == GW_OK,
          "oracle RAM peek");
    s->rom = m->rom;
    s->rom_size = m->rom_size;
    s->rom_digest = m->rom_digest;
    s->has_field = m->video.has_field;
    s->front_sequence = m->video.front_sequence;
    s->front_width = m->video.front_width;
    s->audio_trace_capacity = m->audio.trace_capacity;
    s->diagnostic_capacity = m->diagnostic_capacity;
#ifdef GW_TEST_HOOKS
    s->alloc_count = gw_test_allocation_count(m);
    s->owned_current = gw_test_owned_bytes_current(m);
    s->owned_peak = gw_test_owned_bytes_peak(m);
#endif
}

/* Non-zero when anything the oracle captures changed since `s` was taken. */
static int snapshot_differs(gw_machine *m, const machine_snapshot *s)
{
    uint8_t *now = malloc(GW_STATE_SIZE);
    uint8_t *ram_now = malloc(GW_RAM_SIZE);
    gw_vdp_observation obs;
    gw_video_field field;
    gw_diagnostic_record diag;
    gw_timing_info timing;
    gw_status field_status;
    const uint32_t *px = NULL;
    int differs = 0;

    CHECK(now != NULL && ram_now != NULL, "oracle recheck buffers");
    if (gw_state_write(m, now) != (size_t)GW_STATE_SIZE ||
        memcmp(now, s->state, GW_STATE_SIZE) != 0) differs = 1;
    if (memcmp(m->save, s->sram, GW_SAVE_SIZE_8K) != 0) differs = 1;
    if (m->rom != s->rom || m->rom_size != s->rom_size ||
        m->rom_digest != s->rom_digest) differs = 1;
#ifdef GW_TEST_HOOKS
    if (gw_test_allocation_count(m) != s->alloc_count ||
        gw_test_owned_bytes_current(m) != s->owned_current ||
        gw_test_owned_bytes_peak(m) != s->owned_peak) differs = 1;
#endif
    memset(&obs, 0, sizeof obs);
    obs.struct_size = sizeof obs;
    obs.version = GW_API_VERSION;
    if (gw_get_observation(m, &obs) != GW_OK ||
        memcmp(&obs, &s->observation, sizeof obs) != 0) differs = 1;
    memset(&timing, 0, sizeof timing);
    timing.struct_size = sizeof timing;
    timing.version = GW_API_VERSION;
    if (gw_get_timing(m, &timing) != s->timing_status ||
        (s->timing_status == GW_OK &&
         memcmp(&timing, &s->timing, sizeof timing) != 0) ||
        m->io.version != s->guest_version) differs = 1;
    memset(&field, 0, sizeof field);
    field.struct_size = sizeof field;
    field.version = GW_API_VERSION;
    field_status = gw_get_video_field(m, &field, &px);
    if (field_status != s->field_status) differs = 1;
    if (field_status == GW_OK &&
        (s->pixels == NULL ||
         s->pixels_bytes != (size_t)field.pitch_bytes * field.height ||
         memcmp(px, s->pixels, s->pixels_bytes) != 0)) differs = 1;
    memset(&diag, 0, sizeof diag);
    diag.struct_size = sizeof diag;
    diag.version = GW_API_VERSION;
    if (gw_get_diagnostics(m, &diag) != GW_OK ||
        memcmp(&diag, &s->diagnostics, sizeof diag) != 0) differs = 1;
    if (gw_peek_memory(m, 0xff0000u, ram_now, GW_RAM_SIZE) != GW_OK ||
        memcmp(ram_now, s->ram, GW_RAM_SIZE) != 0) differs = 1;
    if (m->video.has_field != s->has_field ||
        m->video.front_sequence != s->front_sequence ||
        m->video.front_width != s->front_width ||
        m->audio.trace_capacity != s->audio_trace_capacity ||
        m->diagnostic_capacity != s->diagnostic_capacity) differs = 1;

    free(now);
    free(ram_now);
    return differs;
}

static void snapshot_free(machine_snapshot *s)
{
    free(s->state);
    free(s->ram);
    free(s->pixels);
    free(s->sram);
    memset(s, 0, sizeof *s);
}

/* A candidate load, either the real one or a deliberately faulty one. */
typedef gw_status (*load_candidate)(gw_machine *m, const void *bytes,
                                    size_t size, gw_state_load_result *r);

/* Run `candidate` and report whether the machine is unchanged from the
 * pre-captured snapshot. The caller asserts the status and typed reason. */
static int oracle_unchanged(gw_machine *m, const machine_snapshot *before,
    load_candidate candidate, const uint8_t *bytes, size_t size,
    gw_state_load_result *r)
{
    candidate(m, bytes, size, r);
    return !snapshot_differs(m, before);
}

static gw_machine *make_profile_machine(uint32_t profile)
{
    gw_config c = load_config();
    uint8_t rom[2048];
    gw_machine *m = NULL;
    c.profile = profile;
    rom_init(rom, sizeof(rom));
    CHECK(gw_create(&c, &m) == GW_OK, "profile create");
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "profile ROM load");
    m->video.back_width = 320u;
    return m;
}

static void pal_audio_grid_range(void)
{
    const uint64_t pal_hz = UINT64_C(53203424);
    const uint64_t ntsc_hz = UINT64_C(53693175);
    gw_machine *source = make_profile_machine(GW_PROFILE_VA3_PAL_E);
    gw_machine *dest = make_profile_machine(GW_PROFILE_VA3_PAL_E);
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result r;
    CHECK(buffer != NULL, "PAL range buffer");
    source->tick = UINT64_C(1234567);
    source->audio.finalised_frames = gw_audio_frames_at_clock(source->tick,
        source->config.audio_rate_hz, pal_hz);
    CHECK(source->audio.finalised_frames != gw_audio_frames_at_clock(source->tick,
        source->config.audio_rate_hz, ntsc_hz), "PAL and NTSC counts differ");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
        "PAL state write");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
        "PAL grid state accepted");
    source->audio.finalised_frames = gw_audio_frames_at_clock(source->tick,
        source->config.audio_rate_hz, ntsc_hz);
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
        "wrong-grid state write repairs checksum");
    {
        machine_snapshot before;
        snapshot_capture(dest, &before);
        init_load_result(&r);
        CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_ERROR_STATE &&
            r.reason == GW_STATE_REASON_RANGE, "NTSC count refused for PAL state");
        CHECK(!snapshot_differs(dest, &before), "wrong-grid refusal preserves destination");
        snapshot_free(&before);
    }
    free(buffer);
    gw_destroy(dest);
    gw_destroy(source);
    puts("PAL audio grid range: PASS");
}

static uint64_t expected_pal_frames(uint64_t tick)
{
    const uint64_t hz = UINT64_C(53203424);
    return (tick / hz) * UINT64_C(48000) +
        ((tick % hz) * UINT64_C(48000)) / hz;
}

static gw_machine *make_with_config(gw_config c);

static void pal_live_audio_grid_and_reset(void)
{
    gw_config config = load_config();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_machine *source, *dest;
    gw_run_result run = { sizeof(run), GW_API_VERSION };
    gw_state_load_result result;
    uint64_t previous, current;
    int crossed = 0;
    CHECK(buffer != NULL, "live PAL state buffer");
    config.profile = GW_PROFILE_VA3_PAL_E;
    config.audio_rate_hz = 48000u;
    source = make_with_config(config);
    dest = make_with_config(config);
    {
        gw_status live_status = gw_run_until(source, UINT64_C(1070460), &run);
        if (live_status != GW_OK || run.stop_reason != GW_STOP_FIELD_COMPLETE ||
            run.actual_tick < UINT64_C(766080))
            fprintf(stderr, "PAL live run status=%u stop=%u actual=%llu request=%llu\n",
                (unsigned)live_status, run.stop_reason,
                (unsigned long long)run.actual_tick, (unsigned long long)run.requested_tick);
        CHECK(live_status == GW_OK && run.stop_reason == GW_STOP_FIELD_COMPLETE &&
              run.actual_tick >= UINT64_C(766080),
              "audio-enabled PAL completes a real field");
    }
    previous = expected_pal_frames(run.actual_tick);
    CHECK(source->audio.finalised_frames == previous,
          "PAL field loader count follows the actual tick and PAL denominator");
    for (unsigned i = 0; i < 64 && !crossed; ++i) {
        CHECK(gw_console_reset(source) == GW_OK, "PAL console reset crosses clock grid");
        current = expected_pal_frames(source->tick);
        CHECK(source->audio.finalised_frames == current,
              "PAL reset keeps finalised frames on the PAL denominator");
        crossed = current > previous;
        previous = current;
    }
    CHECK(crossed, "a PAL console reset crosses a PCM sample boundary");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "save live PAL post-reset state");
    init_load_result(&result);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &result) == GW_OK,
          "live PAL post-reset state loads");
    source->audio.finalised_frames = gw_audio_frames_at_clock(source->tick,
        source->config.audio_rate_hz, UINT64_C(53693175));
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "wrong-grid PAL state write repairs checksum");
    {
        machine_snapshot before;
        snapshot_capture(dest, &before);
        init_load_result(&result);
        CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &result) == GW_ERROR_STATE &&
              result.reason == GW_STATE_REASON_RANGE,
              "live PAL state with repaired NTSC frame count is refused");
        CHECK(!snapshot_differs(dest, &before),
              "wrong-clock PAL refusal leaves destination unchanged");
        snapshot_free(&before);
    }
    free(buffer);
    gw_destroy(dest);
    gw_destroy(source);
    puts("PAL live field and reset audio grid: PASS");
}

/* A test-local loader that writes before validating: it copies the header tick
 * into the machine, then reports the refusal the real loader gives for the same
 * checksum-invalid input. The oracle must see the early write. */
static gw_status bad_loader_apply_before_validate(gw_machine *m,
    const void *bytes, size_t size, gw_state_load_result *r)
{
    const uint8_t *b = bytes;
    (void)size;
    m->tick = get_le64(b + GW_STATE_OFF_EMULATED_TICK) + 1u;
    if (r) {
        r->status = GW_ERROR_STATE;
        r->reason = GW_STATE_REASON_CHECKSUM;
        r->flags = 0u;
    }
    return GW_ERROR_STATE;
}

/* A fresh machine that is otherwise valid. back_width is 0 here and the range
 * gate accepts 0 (no field has rendered yet), so nothing is pre-armed: a state
 * saved from this machine must load as-is. tick 0 and finalised_frames 0 satisfy
 * the cross-field equality at rate 22050, and every other bounded value is zero. */
static gw_machine *valid_source(void)
{
    gw_machine *m = make_machine();
    m->video.back_width = 320u;
    return m;
}

/* CR-01: a machine that has never rendered a field carries video.back_width == 0
 * (the renderer latches 256/320 at line 0 of the next field, so 0 is a real
 * reachable value, not a missing default). Saving that pre-first-field state and
 * loading it into a fresh machine must succeed; the loader used to require
 * 256/320 and refused every save taken before the first line. */
static void save_before_first_field(void)
{
    gw_machine *source = make_machine();   /* back_width stays 0 */
    gw_machine *dest = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result r;

    CHECK(buffer != NULL, "pre-field buffer");
    CHECK(source->video.back_width == 0u,
          "a cold-init machine has no latched back_width");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "pre-field save");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "a state saved before the first field loads");
    CHECK(r.status == GW_OK && r.reason == GW_STATE_REASON_NONE,
          "pre-field load result is OK/NONE");
    CHECK(dest->video.back_width == 0u,
          "the unlatched width travels unchanged");
    free(buffer);
    gw_destroy(dest);
    gw_destroy(source);
    puts("save before first field: PASS");
}

/* CR-01 (companion): a state saved immediately after a load — before any field
 * has rendered on the destination — must itself be loadable. The destination's
 * back_width is whatever the buffer carried (0 for a pre-field source), so this
 * proves the round trip does not depend on a latched width. */
static void save_after_load_round_trip(void)
{
    gw_machine *source = make_machine();   /* back_width 0 */
    gw_machine *mid = make_machine();
    gw_machine *dest = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    uint8_t *again = malloc(GW_STATE_SIZE);
    gw_state_load_result r;

    CHECK(buffer != NULL && again != NULL, "post-load round-trip buffers");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "round-trip source save");
    init_load_result(&r);
    CHECK(gw_set_state_data(mid, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "round-trip first load");
    CHECK(mid->video.back_width == 0u,
          "the loaded machine has no latched width until a field renders");
    CHECK(gw_state_write(mid, again) == (size_t)GW_STATE_SIZE,
          "save immediately after load");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, again, GW_STATE_SIZE, &r) == GW_OK,
          "a state saved right after a load loads again");
    CHECK(r.status == GW_OK && r.reason == GW_STATE_REASON_NONE,
          "post-load re-save result is OK/NONE");
    free(buffer);
    free(again);
    gw_destroy(dest);
    gw_destroy(mid);
    gw_destroy(source);
    puts("save after load round trip: PASS");
}

/* CR-02: gw_console_reset advances tick by the two long vector fetches without
 * running a field, so the sound chips must be carried to the new tick or the
 * loader's audio.finalised_frames == frames_at(tick) gate refuses a save taken
 * right after a reset. Reset until one crosses a frame boundary (the case that
 * actually breaks the equality), then save and load. */
/* Loading the SAME bytes twice must be idempotent: the second load starts from a
 * machine the first load already produced, and must leave it identical. This is
 * LOAD-01/LOAD-06's repeated-load property; save_after_load_round_trip loads a
 * re-saved state, not the same input twice, so it does not cover this. */
static void repeated_load_is_idempotent(void)
{
    gw_machine *source = make_machine();
    gw_machine *dest = make_machine();
    machine_snapshot before;
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result r;

    CHECK(buffer != NULL, "repeated-load buffer");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "repeated-load source save");

    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "repeated-load first load");
    snapshot_capture(dest, &before);

    /* The same bytes, into the machine the first load already built. */
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "repeated-load second load");
    CHECK(!snapshot_differs(dest, &before),
          "a second load of the same bytes leaves the machine identical");

    snapshot_free(&before);
    free(buffer);
    gw_destroy(dest);
    gw_destroy(source);
    puts("repeated load is idempotent: PASS");
}

static void save_after_console_reset(void)
{
    gw_machine *source = make_machine();
    gw_machine *dest = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result r;
    uint64_t prev, now;
    int crossed = 0;
    int i;

    CHECK(buffer != NULL, "post-reset buffer");
    run(source, (uint64_t)2 * GW_FIELD_TICKS);
    prev = gw_audio_frames_at_clock(source->tick, source->config.audio_rate_hz,
        gw_master_hz(source));
    /* Each reset adds 112 ticks and the frame period at 22050 Hz is ~2435, so a
     * crossing lands well within 64 resets. Stop at the first crossing: that is
     * the reset after which the pre-fix finalised_frames lagged frames_at. */
    for (i = 0; i < 64 && !crossed; ++i) {
        CHECK(gw_console_reset(source) == GW_OK, "console reset");
        now = gw_audio_frames_at_clock(source->tick, source->config.audio_rate_hz,
            gw_master_hz(source));
        if (now > prev) crossed = 1;
        prev = now;
    }
    CHECK(crossed, "a console reset crossed a frame boundary");
    CHECK(source->audio.finalised_frames ==
          gw_audio_frames_at_clock(source->tick, source->config.audio_rate_hz,
              gw_master_hz(source)),
          "finalised_frames tracks frames_at after console resets");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "post-reset save");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "a state saved after console reset loads");
    CHECK(r.status == GW_OK && r.reason == GW_STATE_REASON_NONE,
          "post-reset load result is OK/NONE");
    free(buffer);
    gw_destroy(dest);
    gw_destroy(source);
    puts("save after console reset: PASS");
}

/* Load `buffer` into `dest` and prove the refusal: the exact status and typed
 * reason and an unchanged machine under the composite oracle (canonical
 * serialization, ROM identity, allocation counters and public queries). Never a
 * whole-struct memcmp (the caller's config padding, ROM pointer and hooks tail
 * are not state). */
static void assert_content_refused(gw_machine *dest, const uint8_t *buffer,
    size_t size, uint32_t want_reason, const char *name)
{
    machine_snapshot before;
    gw_config config0 = dest->config;
    gw_state_load_result r;

    snapshot_capture(dest, &before);
    init_load_result(&r);
    if (!oracle_unchanged(dest, &before, gw_set_state_data, buffer, size, &r)) {
        fprintf(stderr,
                "FAIL: %s changed the machine on refusal (line %d)\n",
                name, __LINE__);
        exit(1);
    }
    if (r.status != GW_ERROR_STATE || r.reason != want_reason) {
        fprintf(stderr,
                "FAIL: %s returned status=%u reason=%u, expected state/%u "
                "(line %d)\n", name, (unsigned)r.status, (unsigned)r.reason,
                (unsigned)want_reason, __LINE__);
        exit(1);
    }
    CHECK(r.flags == 0, "refusal flags zero");
    CHECK(memcmp(&dest->config, &config0, sizeof config0) == 0,
          "a refusal never writes the config");
    snapshot_free(&before);
}

/* Every header and body gate: the mutation is applied to a valid state, the CRC
 * is repaired where the gate sits after the checksum gate, and the refusal is
 * proved typed and side-effect-free. */
static void header_and_body_refusals(void)
{
    gw_machine *source = valid_source();
    gw_machine *dest = make_machine();
    uint8_t *base = malloc(GW_STATE_SIZE);
    uint8_t *m = malloc(GW_STATE_SIZE + 1u);
    gw_state_load_result before;
    gw_state_load_result r;
    gw_state_load_result sentinel;
    gw_machine *unloaded = machine(); /* created, never loaded */

    CHECK(base != NULL && m != NULL, "refusal buffers");
    CHECK(gw_state_write(source, base) == (size_t)GW_STATE_SIZE,
          "valid base state");

    /* Gate 5: magic. */
    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_OFF_MAGIC] ^= 0xFFu;
    assert_content_refused(dest, m, GW_STATE_SIZE, GW_STATE_REASON_MAGIC,
                           "magic");

    /* Gate 6: header_size. */
    memcpy(m, base, GW_STATE_SIZE);
    put_le16(m + GW_STATE_OFF_HEADER_SIZE, 63u);
    assert_content_refused(dest, m, GW_STATE_SIZE, GW_STATE_REASON_HEADER_SIZE,
                           "header_size");

    /* Gate 7: format_version, before total_size is trusted. */
    memcpy(m, base, GW_STATE_SIZE);
    put_le16(m + GW_STATE_OFF_FORMAT_VERSION, 2u);
    assert_content_refused(dest, m, GW_STATE_SIZE,
                           GW_STATE_REASON_FORMAT_VERSION, "format_version");

    /* Gate 8: the total_size field, a short length and an oversized length. */
    memcpy(m, base, GW_STATE_SIZE);
    put_le32(m + GW_STATE_OFF_TOTAL_SIZE, (uint32_t)GW_STATE_SIZE + 1u);
    assert_content_refused(dest, m, GW_STATE_SIZE, GW_STATE_REASON_TOTAL_SIZE,
                           "total_size field");
    assert_content_refused(dest, base, GW_STATE_SIZE - 1u,
                           GW_STATE_REASON_TOTAL_SIZE, "truncated length");
    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_SIZE] = 0u;
    assert_content_refused(dest, m, GW_STATE_SIZE + 1u,
                           GW_STATE_REASON_TOTAL_SIZE, "oversized length");

    /* Gate 9: a body byte flip fails the checksum (no CRC repair). */
    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_SIZE / 2u] ^= 0xFFu;
    assert_content_refused(dest, m, GW_STATE_SIZE, GW_STATE_REASON_CHECKSUM,
                           "body checksum");

    /* Gate 10: behaviour_revision, after the CRC, so repair it. */
    memcpy(m, base, GW_STATE_SIZE);
    put_le32(m + GW_STATE_OFF_BEHAVIOUR_REVISION, 2u);
    patch_crc(m);
    assert_content_refused(dest, m, GW_STATE_SIZE,
                           GW_STATE_REASON_BEHAVIOUR_REVISION,
                           "behaviour_revision");

    /* Gate 11: ROM identity in both directions. */
    memcpy(m, base, GW_STATE_SIZE);
    put_le32(m + GW_STATE_OFF_ROM_SIZE,
             (uint32_t)source->rom_size + 1u);
    patch_crc(m);
    assert_content_refused(dest, m, GW_STATE_SIZE,
                           GW_STATE_REASON_ROM_IDENTITY, "rom_size");
    memcpy(m, base, GW_STATE_SIZE);
    put_le64(m + GW_STATE_OFF_ROM_DIGEST,
             get_le64(base + GW_STATE_OFF_ROM_DIGEST) ^ UINT64_C(1));
    patch_crc(m);
    assert_content_refused(dest, m, GW_STATE_SIZE,
                           GW_STATE_REASON_ROM_IDENTITY, "rom_digest");

    /* Gate 12: each of the six canonical config rows (seven comparisons,
     * counting both ports), at its body offset. profile at 0, reset_policy at
     * 4, port_device[0..1] at 8/12, audio_rate_hz at 16, save_profile at 20,
     * mapper_profile at 24. */
    {
        static const size_t config_offsets[] = { 0u, 4u, 8u, 12u, 16u, 20u, 24u };
        for (size_t c = 0; c < sizeof(config_offsets) / sizeof(config_offsets[0]);
             ++c) {
            memcpy(m, base, GW_STATE_SIZE);
            m[GW_STATE_HEADER_SIZE + config_offsets[c]] ^= 1u;
            patch_crc(m);
            assert_content_refused(dest, m, GW_STATE_SIZE,
                                   GW_STATE_REASON_CONFIG_IDENTITY,
                                   "config identity");
        }
    }

    /* Gate 13: flags and reserved, after the CRC. */
    memcpy(m, base, GW_STATE_SIZE);
    put_le32(m + GW_STATE_OFF_FLAGS, 1u);
    patch_crc(m);
    assert_content_refused(dest, m, GW_STATE_SIZE, GW_STATE_REASON_FLAGS,
                           "flags");
    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_OFF_RESERVED] = 1u;
    patch_crc(m);
    assert_content_refused(dest, m, GW_STATE_SIZE, GW_STATE_REASON_RESERVED,
                           "reserved");

    /* Pre-content gates: NULL and a wrong result size/version, which leave the
     * result byte-unchanged; and a machine with no ROM. */
    init_load_result(&r);
    CHECK(gw_set_state_data(NULL, base, GW_STATE_SIZE, &r) ==
          GW_ERROR_ARGUMENT, "NULL machine is ARGUMENT");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, NULL, GW_STATE_SIZE, &r) ==
          GW_ERROR_ARGUMENT, "NULL bytes is ARGUMENT");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, base, GW_STATE_SIZE, NULL) ==
          GW_ERROR_ARGUMENT, "NULL result is ARGUMENT");

    memset(&sentinel, 0xa5, sizeof sentinel);
    sentinel.struct_size = sizeof(sentinel) - 1u;
    sentinel.version = GW_API_VERSION;
    before = sentinel;
    CHECK(gw_set_state_data(dest, base, GW_STATE_SIZE, &sentinel) ==
          GW_ERROR_VERSION, "wrong struct_size is VERSION");
    CHECK(memcmp(&sentinel, &before, sizeof sentinel) == 0,
          "wrong struct_size leaves the result unchanged");

    memset(&sentinel, 0xa5, sizeof sentinel);
    sentinel.struct_size = sizeof(sentinel);
    sentinel.version = GW_API_VERSION + 1u;
    before = sentinel;
    CHECK(gw_set_state_data(dest, base, GW_STATE_SIZE, &sentinel) ==
          GW_ERROR_VERSION, "wrong version is VERSION");
    CHECK(memcmp(&sentinel, &before, sizeof sentinel) == 0,
          "wrong version leaves the result unchanged");

    init_load_result(&r);
    CHECK(gw_set_state_data(unloaded, base, GW_STATE_SIZE, &r) ==
          GW_ERROR_NOT_LOADED, "a machine with no ROM is NOT_LOADED");
    CHECK(r.status == GW_ERROR_NOT_LOADED &&
          r.reason == GW_STATE_REASON_NOT_LOADED,
          "NOT_LOADED carries the typed reason");

    free(base);
    free(m);
    gw_destroy(unloaded);
    gw_destroy(dest);
    gw_destroy(source);
    puts("header and body refusals: PASS");
}

/* Every bounded value is RANGE. Each case mutates the source before
 * serialization so the writer emits a checksum-valid but absurd state. */
static void range_refusals(void)
{
    gw_machine *dest = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_machine *src;

    CHECK(buffer != NULL, "range buffer");
#define RANGE_CASE(mutation) do { \
    src = valid_source(); \
    mutation; \
    CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE, \
          "range source write"); \
    assert_content_refused(dest, buffer, GW_STATE_SIZE, \
                           GW_STATE_REASON_RANGE, #mutation); \
    gw_destroy(src); \
} while (0)
    RANGE_CASE(src->video.back_width = 257u);
    RANGE_CASE(src->vdp.fifo_count = (uint8_t)(GW_VDP_FIFO_DEPTH + 1u));
    RANGE_CASE(src->event_count = (size_t)GW_EVENT_CAPACITY + 1u);
    RANGE_CASE(src->vdp.sprite_eval.count = (uint8_t)(GW_VDP_SPRITES_MAX + 1u));
    RANGE_CASE(src->cpu.stop_reason = (uint32_t)GW_STOP_FIELD_COMPLETE);
    RANGE_CASE(src->vdp.dma.mode = (uint8_t)(GW_VDP_DMA_COPY + 1u));
    RANGE_CASE(src->audio.queue_head = GW_AUDIO_QUEUE_FRAMES);
    RANGE_CASE(src->audio.queue_count = GW_AUDIO_QUEUE_FRAMES + 1u);
    RANGE_CASE(src->audio.finalised_frames =
        gw_audio_frames_at_clock(src->tick, src->config.audio_rate_hz,
            gw_master_hz(src)) + 1u);
    RANGE_CASE(src->video.next_line =
        GW_MAX_TARGET_TICK / (uint64_t)GW_LINE_TICKS + 1u);
#undef RANGE_CASE

    free(buffer);
    gw_destroy(dest);
    puts("range refusals: PASS");
}

/* The tick bound on a rate-0 machine: finalised_frames is 0 and
 * gw_audio_frames_at_clock(tick, 0) is 0, so the cross-field equality holds and
 * the tick gate is the one that fires. The companion positive at the bound proves
 * the refusal is isolated to the tick value. */
static gw_machine *make_rate0_machine(void)
{
    gw_config c = load_config();
    uint8_t rom[2048];
    gw_machine *m = NULL;
    c.audio_rate_hz = 0;
    rom_init(rom, sizeof(rom));
    CHECK(gw_create(&c, &m) == GW_OK, "rate-0 create");
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "rate-0 rom");
    m->video.back_width = 320u;
    return m;
}

static void tick_gate(void)
{
    gw_machine *src = make_rate0_machine();
    gw_machine *dest = make_rate0_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result r;

    CHECK(buffer != NULL, "tick buffer");
    src->tick = GW_MAX_TARGET_TICK + 1u;
    CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
          "tick source write");
    assert_content_refused(dest, buffer, GW_STATE_SIZE, GW_STATE_REASON_RANGE,
                           "tick bound");

    src->tick = GW_MAX_TARGET_TICK;
    CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
          "tick-bound source write");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "tick at the bound loads");
    CHECK(dest->tick == GW_MAX_TARGET_TICK, "tick at the bound restored");

    free(buffer);
    gw_destroy(dest);
    gw_destroy(src);
    puts("tick gate: PASS");
}

/* video.back selects the buffer the writer reads, so it is not set before
 * serialization. Two machines differing only in back 0 vs 1 isolate the single
 * serialized back byte; patching it to 2 must be a RANGE refusal. */
static void video_back_differential(void)
{
    gw_machine *a = valid_source();
    gw_machine *b = valid_source();
    gw_machine *dest = make_machine();
    uint8_t *ba = malloc(GW_STATE_SIZE);
    uint8_t *bb = malloc(GW_STATE_SIZE);
    uint8_t *m = malloc(GW_STATE_SIZE);
    size_t first = GW_STATE_SIZE;
    size_t count = 0;
    size_t i;

    CHECK(ba != NULL && bb != NULL && m != NULL, "back differential buffers");
    b->video.back = 1u;
    CHECK(gw_state_write(a, ba) == (size_t)GW_STATE_SIZE, "back 0 write");
    CHECK(gw_state_write(b, bb) == (size_t)GW_STATE_SIZE, "back 1 write");
    for (i = GW_STATE_HEADER_SIZE; i < GW_STATE_SIZE; ++i) {
        if (ba[i] != bb[i]) {
            if (first == GW_STATE_SIZE) first = i;
            ++count;
        }
    }
    CHECK(count == 1u,
          "back 0 vs back 1 differ in exactly the video.back body byte");
    memcpy(m, ba, GW_STATE_SIZE);
    m[first] = 2u;
    patch_crc(m);
    assert_content_refused(dest, m, GW_STATE_SIZE, GW_STATE_REASON_RANGE,
                           "video.back 2");

    free(ba);
    free(bb);
    free(m);
    gw_destroy(dest);
    gw_destroy(b);
    gw_destroy(a);
    puts("video.back differential: PASS");
}

static gw_machine *make_1mib_machine(uint32_t mapper_profile)
{
    gw_config c = load_config();
    uint8_t *rom = malloc((size_t)0x100000);
    gw_machine *m = NULL;
    CHECK(rom != NULL, "1 MiB rom buffer");
    rom_init(rom, (size_t)0x100000);
    c.mapper_profile = mapper_profile;
    CHECK(gw_create(&c, &m) == GW_OK, "1 MiB create");
    CHECK(gw_load_rom(m, rom, (size_t)0x100000) == GW_OK, "1 MiB rom");
    free(rom);
    m->video.back_width = 320u;
    return m;
}

static gw_machine *make_mapper_machine(void)
{
    return make_1mib_machine(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
}

/* A machine built from an explicit config over the deterministic minimal ROM. */
static gw_machine *make_with_config(gw_config c)
{
    uint8_t rom[2048];
    gw_machine *m = NULL;
    rom_init(rom, sizeof(rom));
    CHECK(gw_create(&c, &m) == GW_OK, "config machine create");
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "config machine rom");
    m->video.back_width = 320u;
    return m;
}

static gw_machine *make_region_machine(uint32_t requested_profile, uint32_t rate)
{
    gw_config c = load_config();
    c.profile = requested_profile;
    c.audio_rate_hz = rate;
    c.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
    return make_with_config(c);
}

static void seed_public_save(gw_machine *m, uint8_t fill)
{
    gw_save_info info = {0};
    uint8_t bytes[GW_SAVE_SIZE_8K];
    info.struct_size = sizeof(info);
    info.version = GW_API_VERSION;
    memset(bytes, fill, sizeof(bytes));
    CHECK(gw_get_save_info(m, &info) == GW_OK, "get public save identity");
    CHECK(gw_set_save_data(m, &info, bytes, sizeof(bytes)) == GW_OK,
          "seed SRAM through public save API");
}

static void profile_state_refusal(uint32_t source_profile, uint32_t source_rate,
    uint32_t dest_profile, uint32_t dest_rate, uint32_t expected_reason,
    int repair_revision)
{
    gw_machine *source = make_region_machine(source_profile, source_rate);
    gw_machine *dest = make_region_machine(dest_profile, dest_rate);
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    machine_snapshot before;
    gw_state_load_result result;
    gw_event pending = {0};
    CHECK(buffer != NULL, "profile mismatch state buffer");
    seed_public_save(source, 0x35u);
    seed_public_save(dest, 0x9au);
    CHECK(gw_run_until(source, 4096u, &(gw_run_result){
              .struct_size = sizeof(gw_run_result), .version = GW_API_VERSION,
              .flags = GW_RUN_CONTINUE_PAST_FIELD }) == GW_OK,
          "advance audio source before save");
    CHECK(gw_run_until(dest, 4096u, &(gw_run_result){
              .struct_size = sizeof(gw_run_result), .version = GW_API_VERSION,
              .flags = GW_RUN_CONTINUE_PAST_FIELD }) == GW_OK,
          "advance audio destination before snapshot");
    pending.struct_size = sizeof(pending);
    pending.version = GW_API_VERSION;
    pending.tick = 5000u;
    pending.type = GW_EVENT_PAD_STATE;
    pending.port = 0u;
    pending.mask = GW_BUTTON_B;
    CHECK(gw_schedule_event(source, &pending) == GW_OK &&
          gw_schedule_event(dest, &pending) == GW_OK,
          "leave a future input event queued on both machines");
    CHECK((source_rate == 0u ? source->audio.queue_count == 0u :
           source->audio.queue_count != 0u) &&
          (dest_rate == 0u ? dest->audio.queue_count == 0u :
           dest->audio.queue_count != 0u),
          "rate-zero leaves PCM empty and enabled audio leaves queued PCM");
    CHECK((source_rate == 0u ? source->audio.finalised_frames == 0u :
           source->audio.finalised_frames != 0u) &&
          (dest_rate == 0u ? dest->audio.finalised_frames == 0u :
           dest->audio.finalised_frames != 0u),
          "rate-zero produces zero frames and enabled audio advances its index");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "write post-run mismatch state");
    snapshot_capture(dest, &before);
    if (repair_revision) {
        put_le32(buffer + GW_STATE_OFF_BEHAVIOUR_REVISION,
                 dest_profile == GW_PROFILE_VA3_PAL_E ?
                 GW_STATE_BEHAVIOUR_REVISION_PAL_E : GW_STATE_BEHAVIOUR_REVISION);
        patch_crc(buffer);
        expected_reason = GW_STATE_REASON_CONFIG_IDENTITY;
    }
    init_load_result(&result);
    CHECK(oracle_unchanged(dest, &before, gw_set_state_data, buffer,
              GW_STATE_SIZE, &result),
          "profile and rate refusal preserves canonical bytes and observations");
    CHECK(result.status == GW_ERROR_STATE && result.reason == expected_reason,
          "profile and rate refusal reports the first typed reason");
    snapshot_free(&before);
    free(buffer);
    gw_destroy(dest);
    gw_destroy(source);
}

static void resolved_profile_state_identity(void)
{
    static const uint32_t profiles[] = {
        GW_PROFILE_VA3_NTSC_U, GW_PROFILE_VA3_NTSC_J, GW_PROFILE_VA3_PAL_E
    };
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result result;
    CHECK(buffer != NULL, "profile state buffer");

    /* All six directed same-ROM profile mismatches at 48 kHz refuse before
     * applying the execution body or battery SRAM. E has its own revision. */
    for (size_t from = 0; from < 3; ++from) {
        for (size_t to = 0; to < 3; ++to) {
            if (from == to) continue;
            profile_state_refusal(profiles[from], 48000u, profiles[to], 48000u,
                (profiles[from] == GW_PROFILE_VA3_PAL_E ||
                 profiles[to] == GW_PROFILE_VA3_PAL_E) ?
                 GW_STATE_REASON_BEHAVIOUR_REVISION : GW_STATE_REASON_CONFIG_IDENTITY,
                0);
        }
    }

    /* Rate identity is checked in both directions for every profile, including
     * the silent and audible boundaries, and between two distinct audible rates. */
    for (size_t profile = 0; profile < 3; ++profile) {
        profile_state_refusal(profiles[profile], 0u, profiles[profile], 48000u,
            GW_STATE_REASON_CONFIG_IDENTITY, 0);
        profile_state_refusal(profiles[profile], 48000u, profiles[profile], 0u,
            GW_STATE_REASON_CONFIG_IDENTITY, 0);
        profile_state_refusal(profiles[profile], 22050u, profiles[profile], 48000u,
            GW_STATE_REASON_CONFIG_IDENTITY, 0);
        profile_state_refusal(profiles[profile], 48000u, profiles[profile], 22050u,
            GW_STATE_REASON_CONFIG_IDENTITY, 0);
    }

    /* When a crafted E revision is repaired to the U revision and its CRC is
     * recomputed, the remaining profile difference is reported as config identity. */
    profile_state_refusal(GW_PROFILE_VA3_PAL_E, 48000u,
        GW_PROFILE_VA3_NTSC_U, 48000u, GW_STATE_REASON_CONFIG_IDENTITY, 1);

    /* A PAL state restores its absolute line cursor, derives the excluded tick
     * horizon at the shared 3420-tick stride, and publishes after the next PAL
     * blank boundary. The completed field is invalidated by a successful load. */
    {
        gw_machine *source = make_region_machine(GW_PROFILE_VA3_PAL_E, 0u);
        gw_machine *dest = make_region_machine(GW_PROFILE_VA3_PAL_E, 0u);
        gw_video_field field = { sizeof(field), GW_API_VERSION };
        const uint32_t *pixels = NULL;
        source->tick = UINT64_C(1070460);
        source->video.next_line = 313u;
        CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
              "write PAL next-field state");
        init_load_result(&result);
        CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &result) == GW_OK,
              "restore same-profile PAL state");
        CHECK(result.behaviour_revision == GW_STATE_BEHAVIOUR_REVISION_PAL_E,
              "PAL restore result carries revision 2");
        CHECK(dest->video.next_line == 313u &&
              dest->video.next_line_tick == UINT64_C(1070460),
              "PAL next-line horizon derives at field boundary");
        CHECK(gw_get_video_field(dest, &field, &pixels) == GW_ERROR_EMPTY,
              "restore invalidates prior completed field");
        CHECK(gw_run_until(dest, UINT64_C(1836540), &(gw_run_result){
                  .struct_size = sizeof(gw_run_result), .version = GW_API_VERSION }) == GW_OK,
              "PAL restore reaches next field stop");
        field.struct_size = sizeof(field);
        field.version = GW_API_VERSION;
        CHECK(gw_get_video_field(dest, &field, &pixels) == GW_OK &&
              field.start_tick == UINT64_C(1070460) &&
              field.end_tick == UINT64_C(1836540),
              "PAL restored field publishes at next PAL boundary");
        gw_destroy(dest);
        gw_destroy(source);
    }

    /* AUTO and explicit U share the resolved identity in both directions; the
     * destination keeps its own selection reason after a successful restore. */
    for (unsigned direction = 0; direction < 2; ++direction) {
        gw_machine *source = make_region_machine(direction == 0 ? GW_PROFILE_AUTO :
                                                  GW_PROFILE_VA3_NTSC_U, 48000u);
        gw_machine *dest = make_region_machine(direction == 0 ? GW_PROFILE_VA3_NTSC_U :
                                                GW_PROFILE_AUTO, 48000u);
        uint32_t dest_reason = dest->selection_reason;
        memset(source->save, 0x5a, GW_SAVE_SIZE_8K);
        memset(dest->save, 0xa5, GW_SAVE_SIZE_8K);
        CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
              "write equivalent U request state");
        init_load_result(&result);
        CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &result) == GW_OK,
              "AUTO U and explicit U states are compatible");
        CHECK(memcmp(dest->save, source->save, GW_SAVE_SIZE_8K) == 0,
              "matching state adopts source SRAM");
        CHECK(dest->selection_reason == dest_reason,
              "matching restore retains destination selection reason");
        gw_destroy(dest);
        gw_destroy(source);
    }

    /* A checksummed unknown canonical profile is still stopped at the same
     * config identity gate; API version is informational even when changed. */
    {
        gw_machine *source = make_region_machine(GW_PROFILE_VA3_NTSC_U, 48000u);
        gw_machine *dest = make_region_machine(GW_PROFILE_VA3_NTSC_U, 48000u);
        CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
              "write source for unknown profile");
        put_le32(buffer + GW_STATE_HEADER_SIZE, UINT32_C(99));
        patch_crc(buffer);
        init_load_result(&result);
        CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &result) == GW_ERROR_STATE &&
              result.reason == GW_STATE_REASON_CONFIG_IDENTITY,
              "checksummed unknown profile refuses as config identity");
        CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
              "restore source bytes for API-word control");
        put_le32(buffer + GW_STATE_OFF_API_VERSION, GW_API_VERSION + 1u);
        patch_crc(buffer);
        init_load_result(&result);
        CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &result) == GW_OK,
              "API-word-only change with valid CRC is informational");
        gw_destroy(dest);
        gw_destroy(source);
    }
    free(buffer);
    puts("resolved profile state identity: PASS");
}

/* The mapper-bank bound is a real range gate, never an assert. */
static void mapper_bank_range(void)
{
    gw_machine *src = make_mapper_machine();
    gw_machine *dest = make_mapper_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    uint32_t page_count;

    CHECK(buffer != NULL, "mapper buffer");
    page_count = (uint32_t)(src->rom_size / (size_t)GW_MAPPER_PAGE_SIZE);
    CHECK(page_count == 2u, "1 MiB mapper has two pages");
    src->mapper_bank[1] = (uint8_t)page_count;
    CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
          "mapper source write");
    assert_content_refused(dest, buffer, GW_STATE_SIZE, GW_STATE_REASON_RANGE,
                           "mapper_bank page");

    free(buffer);
    gw_destroy(dest);
    gw_destroy(src);
    puts("mapper bank range: PASS");
}

/* Every boolean VDP flag is a 0-or-1 domain. The fill_pending == 1 positive
 * proves the new domain gate is not an accidental "must be zero" rule, and the
 * stale scheduled tick positive proves the scheduled flags are not related to
 * their tick values. */
static void flag_domain(void)
{
    gw_machine *dest = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_machine *src;
    gw_state_load_result r;

    CHECK(buffer != NULL, "flag buffer");
#define FLAG_CASE(mutation) do { \
    src = valid_source(); \
    mutation; \
    CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE, \
          "flag source write"); \
    assert_content_refused(dest, buffer, GW_STATE_SIZE, \
                           GW_STATE_REASON_RANGE, #mutation); \
    gw_destroy(src); \
} while (0)
    FLAG_CASE(src->vdp.vint_pending = 2u);
    FLAG_CASE(src->vdp.hint_pending = 2u);
    FLAG_CASE(src->vdp.vint_scheduled = 2u);
    FLAG_CASE(src->vdp.hint_scheduled = 2u);
    FLAG_CASE(src->vdp.sprite_eval.overflow = 2u);
    FLAG_CASE(src->vdp.sprite_eval.masked = 2u);
    FLAG_CASE(src->vdp.sprite_eval.valid = 2u);
    FLAG_CASE(src->vdp.sprite_eval.fetched = 2u);
    FLAG_CASE(src->vdp.latch_pending = 2u);
    FLAG_CASE(src->vdp.dma.fill_pending = 2u);
    FLAG_CASE(src->vdp.interlace2 = 2u);
#undef FLAG_CASE

    src = valid_source();
    src->vdp.dma.mode = GW_VDP_DMA_IDLE;
    src->vdp.dma.fill_pending = 1u;
    CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
          "fill_pending positive write");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "dma.fill_pending == 1 with an idle mode loads");
    CHECK(dest->vdp.dma.fill_pending == 1u, "fill_pending restored");
    gw_destroy(src);

    src = valid_source();
    src->vdp.vint_scheduled = 0u;
    src->vdp.vint_tick = 123456u;
    src->vdp.hint_scheduled = 0u;
    src->vdp.hint_tick = 654321u;
    CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
          "stale scheduled tick write");
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "a cleared scheduled flag with a stale tick loads");
    gw_destroy(src);

    free(buffer);
    gw_destroy(dest);
    puts("flag domain: PASS");
}

/* WR-02: the loader's range and domain gates read `state_capture`'s
 * string-keyed path list. A roster rename that misses that list silently
 * disables a bound (video.back is the dangerous one: the apply/reset passes would
 * then use a zero back), so pin the expected gate-name set and prove every name
 * is a live roster row — and, in the hooks build, that the capture list itself
 * still recognizes it. A rename now fails here by name. */
static void capture_names_match_roster(void)
{
    static const char *const gated[] = {
        "video.back", "video.back_width", "video.next_line",
        "vdp.fifo_count", "vdp.sprite_eval.count", "cpu.stop_reason",
        "vdp.dma.mode", "audio.queue_head", "audio.queue_count",
        "audio.finalised_frames", "event_count", "vdp.vint_pending",
        "vdp.hint_pending", "vdp.vint_scheduled", "vdp.hint_scheduled",
        "vdp.sprite_eval.overflow", "vdp.sprite_eval.masked",
        "vdp.sprite_eval.valid", "vdp.sprite_eval.fetched",
        "vdp.latch_pending", "vdp.dma.fill_pending", "vdp.interlace2"
    };
    size_t i;

    for (i = 0; i < sizeof(gated) / sizeof(gated[0]); ++i) {
        const char *want = gated[i];
        unsigned hits = 0;
#define ROSTER_COUNT_ROW(path, klass, disp, kind) \
        do { if (strcmp(#path, want) == 0) ++hits; } while (0);
        GW_STATE_ROSTER(ROSTER_COUNT_ROW)
#undef ROSTER_COUNT_ROW
        CHECK(hits == 1, want);   /* exactly one live roster row by this name */
#ifdef GW_TEST_HOOKS
        CHECK(gw_test_state_capture_recognizes(want), want);
#endif
    }
    puts("capture names match roster: PASS");
}

/* The cursor accessors: a valid state ends both at GW_STATE_SIZE; a short body
 * is refused by the validate accessor, which returns 0. */
static void cursor_legs(void)
{
#ifdef GW_TEST_HOOKS
    gw_machine *source = valid_source();
    gw_machine *dest = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);

    CHECK(buffer != NULL, "cursor buffer");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "cursor source write");
    CHECK(gw_test_state_validate_cursor(source, buffer, GW_STATE_SIZE) ==
          (size_t)GW_STATE_SIZE, "valid validate cursor");
    CHECK(gw_test_state_validate_cursor(dest, buffer, GW_STATE_SIZE - 1u) == 0u,
          "short body validate cursor is 0");

    free(buffer);
    gw_destroy(dest);
    gw_destroy(source);
    puts("cursor legs: PASS");
#endif
}

#ifdef GW_TEST_HOOKS
/* gw_cold_init normalises the gw_event scaffolding even though the serializer
 * emits only tick/type/port/mask and the digest hashes only those four below
 * event_count. The proof must be falsifiable: comparing two identically
 * cold-initialised machines is equal by construction, so machine B's
 * non-serialized scaffolding is deliberately perturbed and A and B must still
 * hash and serialize identically. The scheduled-event leg then shows the queue
 * clear resets the four serialized fields. */
static void event_scaffolding(void)
{
    gw_machine *a = make_machine();
    gw_machine *b = make_machine();
    uint8_t *sa = malloc(GW_STATE_SIZE);
    uint8_t *sb = malloc(GW_STATE_SIZE);
    uint8_t *base = malloc(GW_STATE_SIZE);
    uint8_t *after = malloc(GW_STATE_SIZE);
    gw_event event;
    size_t i;

    CHECK(sa != NULL && sb != NULL && base != NULL && after != NULL,
          "event scaffolding buffers");

    for (i = 0; i < GW_EVENT_CAPACITY; ++i) {
        CHECK(a->events[i].struct_size == (uint32_t)sizeof(gw_event),
              "cold init sets the event struct_size");
        CHECK(a->events[i].version == GW_API_VERSION,
              "cold init sets the event version");
        CHECK(a->events[i].reserved == 0, "cold init zeroes event reserved");
        CHECK(a->events[i].tick == 0 && a->events[i].type == 0 &&
              a->events[i].port == 0 && a->events[i].mask == 0,
              "cold init leaves the serialized event fields zero");
    }

    /* Perturb only B's scaffolding, leaving the four serialized fields zero. */
    for (i = 0; i < GW_EVENT_CAPACITY; ++i) {
        b->events[i].struct_size = (uint32_t)sizeof(gw_event) - 1u;
        b->events[i].version = GW_API_VERSION + 1u;
        b->events[i].reserved = 0xA5A5A5A5u;
    }
    CHECK(gw_test_state_digest(a) == gw_test_state_digest(b),
          "event scaffolding is digest-neutral");
    CHECK(gw_state_write(a, sa) == (size_t)GW_STATE_SIZE, "scaffolding save a");
    CHECK(gw_state_write(b, sb) == (size_t)GW_STATE_SIZE, "scaffolding save b");
    CHECK(memcmp(sa, sb, GW_STATE_SIZE) == 0,
          "event scaffolding is not serialized");

    /* A scheduled event followed by a cold init serializes identically to the
     * pre-schedule save, so the queue clear resets the serialized fields. */
    CHECK(gw_state_write(a, base) == (size_t)GW_STATE_SIZE, "pre-schedule save");
    memset(&event, 0, sizeof event);
    event.struct_size = sizeof event;
    event.version = GW_API_VERSION;
    event.type = GW_EVENT_PAD_STATE;
    event.port = 0;
    event.mask = GW_BUTTON_A;
    event.tick = a->tick;
    CHECK(gw_schedule_event(a, &event) == GW_OK, "scaffolding schedule");
    CHECK(a->event_count == 1, "the event is queued");
    CHECK(gw_cold_init(a) == GW_OK, "scaffolding recold init");
    CHECK(a->events[0].struct_size == (uint32_t)sizeof(gw_event) &&
          a->events[0].version == GW_API_VERSION && a->events[0].reserved == 0,
          "cold init re-normalises the scaffolding after a schedule");
    CHECK(gw_state_write(a, after) == (size_t)GW_STATE_SIZE,
          "post-cold-init save");
    CHECK(memcmp(base, after, GW_STATE_SIZE) == 0,
          "cold init resets the serialized event fields");

    free(sa);
    free(sb);
    free(base);
    free(after);
    gw_destroy(b);
    gw_destroy(a);
    puts("event scaffolding: PASS");
}
#endif

static void read_exact(const char *path, uint8_t *buffer, size_t size)
{
    FILE *file = fopen(path, "rb");
    CHECK(file != NULL, "open fixture");
    CHECK(fread(buffer, 1, size, file) == size, "read fixture bytes");
    CHECK(fgetc(file) == EOF, "fixture has no trailing byte");
    CHECK(fclose(file) == 0, "close fixture");
}

/* LOAD-02: the decoded ROM digest is the identity. A raw/SMD twin pair decodes
 * to the same size and digest, so a state saved from one loads into the other;
 * a different decoded ROM is refused in both directions with ROM_IDENTITY, and
 * the ROM pointer, size and digest are unchanged. */
static void twin_identity(const char *dir)
{
    char raw_path[1024];
    char smd_path[1024];
    uint8_t raw[16384];
    uint8_t smd[16896];
    gw_machine *raw_m;
    gw_machine *smd_m;
    gw_machine *minimal;
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    machine_snapshot snap;
    gw_state_load_result r;

    CHECK(buffer != NULL, "twin buffers");
    CHECK(snprintf(raw_path, sizeof raw_path, "%s/save.bin", dir) > 0,
          "compose raw twin path");
    CHECK(snprintf(smd_path, sizeof smd_path, "%s/save.smd", dir) > 0,
          "compose SMD twin path");
    read_exact(raw_path, raw, sizeof raw);
    read_exact(smd_path, smd, sizeof smd);

    {
        gw_config c = load_config();
        gw_load_result lr;
        CHECK(gw_create(&c, &raw_m) == GW_OK, "raw twin create");
        CHECK(gw_create(&c, &smd_m) == GW_OK, "SMD twin create");
        CHECK(gw_load_rom(raw_m, raw, sizeof raw) == GW_OK, "raw twin loads");
        memset(&lr, 0, sizeof lr);
        lr.struct_size = sizeof(lr);
        lr.version = GW_API_VERSION;
        CHECK(gw_load_rom_image_ex(smd_m, smd, sizeof smd,
              GW_IMAGE_FORMAT_AUTO, &lr) == GW_OK, "SMD twin loads");
        raw_m->video.back_width = 320u;
        smd_m->video.back_width = 320u;
    }
    CHECK(raw_m->rom_size == smd_m->rom_size,
          "the twins decode to the same ROM size");
    CHECK(raw_m->rom_digest == smd_m->rom_digest,
          "the twins decode to the same ROM digest");

    /* Positive: a state saved from the raw twin loads into the SMD twin. */
    CHECK(gw_state_write(raw_m, buffer) == (size_t)GW_STATE_SIZE,
          "raw twin save");
    init_load_result(&r);
    CHECK(gw_set_state_data(smd_m, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "the same decoded digest loads across the twins");

    /* Negative, both directions: a different decoded ROM is refused, and the
     * composite oracle shows the twin's ROM pointer, size, digest and every
     * other captured value are unchanged. */
    minimal = valid_source();
    CHECK(gw_state_write(minimal, buffer) == (size_t)GW_STATE_SIZE,
          "minimal save");

    snapshot_capture(smd_m, &snap);
    init_load_result(&r);
    CHECK(oracle_unchanged(smd_m, &snap, gw_set_state_data, buffer,
                           GW_STATE_SIZE, &r),
          "a wrong digest leaves the twin unchanged");
    CHECK(r.status == GW_ERROR_STATE &&
          r.reason == GW_STATE_REASON_ROM_IDENTITY, "wrong digest reason");
    snapshot_free(&snap);

    /* The other direction: save from the twin, load into the minimal machine. */
    CHECK(gw_state_write(smd_m, buffer) == (size_t)GW_STATE_SIZE,
          "twin save for the reverse direction");
    snapshot_capture(minimal, &snap);
    init_load_result(&r);
    CHECK(oracle_unchanged(minimal, &snap, gw_set_state_data, buffer,
                           GW_STATE_SIZE, &r),
          "a wrong digest leaves the minimal machine unchanged");
    CHECK(r.status == GW_ERROR_STATE &&
          r.reason == GW_STATE_REASON_ROM_IDENTITY,
          "reverse wrong digest reason");
    snapshot_free(&snap);

    free(buffer);
    gw_destroy(minimal);
    gw_destroy(smd_m);
    gw_destroy(raw_m);
    puts("twin identity: PASS");
}

/* LOAD-07: each of the six canonical config rows is compared at its exact value
 * and refused before apply. profile and reset_policy each have exactly one valid
 * value, so their destinations are built by a direct test-only config write; the
 * other five go through gw_config. */
static void config_identity(void)
{
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result r;
    gw_config c;

    CHECK(buffer != NULL, "config buffer");

    /* profile: direct destination mutation. */
    {
        gw_machine *src = valid_source();
        gw_machine *dst = valid_source();
        dst->config.profile ^= 1u; /* test-only: gw_create accepts one profile */
        CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
              "profile save");
        assert_content_refused(dst, buffer, GW_STATE_SIZE,
                               GW_STATE_REASON_CONFIG_IDENTITY, "profile");
        CHECK(dst->config.profile == (GW_PROFILE_VA3_NTSC_U ^ 1u),
              "profile refusal leaves the config");
        gw_destroy(dst);
        gw_destroy(src);
    }
    /* reset_policy: direct destination mutation. */
    {
        gw_machine *src = valid_source();
        gw_machine *dst = valid_source();
        dst->config.reset_policy ^= 1u;
        CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
              "reset_policy save");
        assert_content_refused(dst, buffer, GW_STATE_SIZE,
                               GW_STATE_REASON_CONFIG_IDENTITY, "reset_policy");
        gw_destroy(dst);
        gw_destroy(src);
    }
    /* port_device[0] through gw_config. */
    {
        gw_machine *src = valid_source();
        c = load_config();
        c.port_device[0] = GW_DEVICE_NONE;
        gw_machine *dst = make_with_config(c);
        CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
              "port_device[0] save");
        assert_content_refused(dst, buffer, GW_STATE_SIZE,
                               GW_STATE_REASON_CONFIG_IDENTITY,
                               "port_device[0]");
        gw_destroy(dst);
        gw_destroy(src);
    }
    /* port_device[1] through gw_config. */
    {
        gw_machine *src = valid_source();
        c = load_config();
        c.port_device[1] = GW_DEVICE_NONE;
        gw_machine *dst = make_with_config(c);
        CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
              "port_device[1] save");
        assert_content_refused(dst, buffer, GW_STATE_SIZE,
                               GW_STATE_REASON_CONFIG_IDENTITY,
                               "port_device[1]");
        gw_destroy(dst);
        gw_destroy(src);
    }
    /* audio_rate_hz through gw_config. */
    {
        gw_machine *src = valid_source();
        c = load_config();
        c.audio_rate_hz = 44100u;
        gw_machine *dst = make_with_config(c);
        CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
              "audio_rate_hz save");
        assert_content_refused(dst, buffer, GW_STATE_SIZE,
                               GW_STATE_REASON_CONFIG_IDENTITY,
                               "audio_rate_hz");
        gw_destroy(dst);
        gw_destroy(src);
    }
    /* save_profile through gw_config. */
    {
        gw_machine *src = valid_source();
        c = load_config();
        c.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
        gw_machine *dst = make_with_config(c);
        CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
              "save_profile save");
        assert_content_refused(dst, buffer, GW_STATE_SIZE,
                               GW_STATE_REASON_CONFIG_IDENTITY,
                               "save_profile");
        gw_destroy(dst);
        gw_destroy(src);
    }
    /* mapper_profile through gw_config, on a matching 1 MiB ROM so ROM identity
     * passes and the config gate is the one that fires. */
    {
        gw_machine *src = make_1mib_machine(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
        gw_machine *dst = make_1mib_machine(GW_MAPPER_PROFILE_NONE);
        CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE,
              "mapper_profile save");
        assert_content_refused(dst, buffer, GW_STATE_SIZE,
                               GW_STATE_REASON_CONFIG_IDENTITY,
                               "mapper_profile");
        CHECK(dst->config.mapper_profile == GW_MAPPER_PROFILE_NONE,
              "mapper_profile refusal leaves the config");
        gw_destroy(dst);
        gw_destroy(src);
    }

    free(buffer);
    puts("config identity: PASS");
}

/* LOAD-07 SRAM adoption (the newer-save rollback): a save-profile source with
 * distinct non-zero SRAM loads over a destination holding a different non-zero
 * pattern, so adoption is distinguishable from a no-op. save_profile is config
 * and stays the destination's. */
static void sram_adoption(void)
{
    static const size_t positions[] = { 0u, 100u, 4096u, GW_SAVE_SIZE_8K - 1u };
    gw_config c = load_config();
    gw_machine *src;
    gw_machine *dst;
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_load_result r;
    size_t i;

    CHECK(buffer != NULL, "sram buffer");
    c.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
    src = make_with_config(c);
    dst = make_with_config(c);
    for (i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
        src->save[positions[i]] = 0x5Au;
        dst->save[positions[i]] = 0xA5u;
    }
    CHECK(gw_state_write(src, buffer) == (size_t)GW_STATE_SIZE, "sram save");
    init_load_result(&r);
    CHECK(gw_set_state_data(dst, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "a save-profile state loads");
    for (i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
        CHECK(dst->save[positions[i]] == src->save[positions[i]],
              "the destination adopts the source SRAM");
        CHECK(dst->save[positions[i]] != 0xA5u,
              "the destination's pre-load pattern is overwritten");
    }
    CHECK(dst->save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT,
          "save_profile is config and is not restored");

    free(buffer);
    gw_destroy(dst);
    gw_destroy(src);
    puts("sram adoption: PASS");
}

/* Two controls that share their input, so neither can pass vacuously. A
 * checksum-invalid state (one body byte flipped, stored CRC left stale) is
 * refused by the real loader; a checksum-valid state is applied by it.
 *
 * Control A proves the differ can fail: a successful load is supposed to change
 * the machine, so an oracle that reported "unchanged" there would be blind.
 *
 * Control B proves the guard is load-bearing: a test-local loader writes before
 * validating, so it fails the oracle on the checksum-invalid input; the real
 * loader on that same input must not. Both runs take an input the loader refuses,
 * so the early write is the only observable difference; running the real loader
 * on a valid state here would fail for the right reason but prove the wrong
 * thing. */
static void oracle_controls(void)
{
    gw_machine *source = valid_source();
    gw_machine *valid_dest = make_machine();
    gw_machine *bad_dest = make_machine();
    gw_machine *refuse_dest = make_machine();
    uint8_t *valid = malloc(GW_STATE_SIZE);
    uint8_t *invalid = malloc(GW_STATE_SIZE);
    machine_snapshot snap;
    gw_state_load_result r;

    CHECK(valid != NULL && invalid != NULL, "control buffers");
    /* One field makes the valid state differ from a fresh destination in tick,
     * audio and pixels, so the successful load is observable. */
    run(source, GW_FIELD_TICKS);
    CHECK(gw_state_write(source, valid) == (size_t)GW_STATE_SIZE,
          "control valid save");
    memcpy(invalid, valid, GW_STATE_SIZE);
    invalid[GW_STATE_SIZE / 2u] ^= 0xFFu; /* body flip, stored CRC stale */

    /* Control A: the differ can fail. */
    snapshot_capture(valid_dest, &snap);
    init_load_result(&r);
    CHECK(!oracle_unchanged(valid_dest, &snap, gw_set_state_data, valid,
                            GW_STATE_SIZE, &r),
          "control A: a successful load changes the machine");
    CHECK(r.status == GW_OK, "control A: the valid state loads");
    snapshot_free(&snap);

    /* Control B: a loader that writes before validating fails the oracle. */
    snapshot_capture(bad_dest, &snap);
    init_load_result(&r);
    CHECK(!oracle_unchanged(bad_dest, &snap, bad_loader_apply_before_validate,
                            invalid, GW_STATE_SIZE, &r),
          "control B: the bad loader's early write fails the oracle");
    CHECK(r.status == GW_ERROR_STATE && r.reason == GW_STATE_REASON_CHECKSUM,
          "control B: the bad loader reports CHECKSUM");
    snapshot_free(&snap);

    /* Control B: the real loader leaves the same input unchanged. */
    snapshot_capture(refuse_dest, &snap);
    init_load_result(&r);
    CHECK(oracle_unchanged(refuse_dest, &snap, gw_set_state_data, invalid,
                           GW_STATE_SIZE, &r),
          "control B: the real loader leaves the same input unchanged");
    CHECK(r.status == GW_ERROR_STATE && r.reason == GW_STATE_REASON_CHECKSUM,
          "control B: the real loader refuses the input with CHECKSUM");
    snapshot_free(&snap);

    free(valid);
    free(invalid);
    gw_destroy(refuse_dest);
    gw_destroy(bad_dest);
    gw_destroy(valid_dest);
    gw_destroy(source);
    puts("refusal oracle controls: PASS");
}

int main(int argc, char **argv)
{
    CHECK(argc == 2, "fixture directory argument");
    happy_path();
    save_before_first_field();
    save_after_load_round_trip();
    repeated_load_is_idempotent();
    save_after_console_reset();
    pal_audio_grid_range();
    pal_live_audio_grid_and_reset();
    result_reset_equivalence();
    header_and_body_refusals();
    range_refusals();
    tick_gate();
    video_back_differential();
    mapper_bank_range();
    flag_domain();
    capture_names_match_roster();
    cursor_legs();
#ifdef GW_TEST_HOOKS
    event_scaffolding();
#endif
    twin_identity(argv[1]);
    config_identity();
    resolved_profile_state_identity();
    sram_adoption();
    oracle_controls();
    puts("state_load_contract: PASS");
    return 0;
}
