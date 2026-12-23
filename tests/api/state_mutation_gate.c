/* SPDX-License-Identifier: MIT
 * In-memory serialized-byte mutation gate (PROOF-04).
 *
 * Every serialized KIND, the header-carried tick, the one ACTIVE_ONLY
 * disposition and every header gate get one fixed mutation case. For a body case
 * a second machine differing only in the chosen field is serialized; the body
 * bytes are located by diffing the two serializations, the base serialization is
 * mutated in place at exactly those offsets, and the CRC is repaired. The load
 * must then either refuse with its pinned typed reason and leave the destination
 * byte-identical, or succeed with first_divergence(dest, expected) naming the
 * mutated roster row, where expected is the unmutated source with the load policy
 * applied.
 *
 * Scope (deliberate, locked in 46-CONTEXT): this gate proves every serialized
 * KIND, both serialized dispositions (NONE and ACTIVE_ONLY), every header gate
 * and the header-carried tick, plus the fields the replay and soak continuation
 * comparisons exercise. It does NOT run one mutation per serialized row: per-row
 * mutation coverage is not claimed. state_replay_roster narrows that gap by
 * memcmp-ing every serialized row at the raster-toy tick.
 *
 * A mutation that changes no serialized byte is `control invalid: <case>`, never
 * a pass. Nothing is copied to a tree and nothing is rebuilt: the gate mutates
 * serialized bytes in memory and repairs the CRC, so it can run under ASan/UBSan
 * where a missing bound becomes a memory error rather than a silent acceptance.
 *
 * The source is the committed raster-toy fixture run to eight fields plus fifty
 * lines plus one hundred ticks, so the sprite cache, sprite candidates, FIFO,
 * event array and audio queue are populated. XOR and increment mutations change
 * the byte regardless of the current value, so the anti-vacuity requirement does
 * not depend on a field being non-zero.
 *
 * The lane prints one line per case and one summary line with the fixed 29-case
 * denominator. It writes no files and commits no state, ROM or save bytes.
 */
#include "contract.h"
#include "../../src/internal.h"
#include "../../src/state.h"
#include "../../src/state_roster.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef GW_TEST_HOOKS

/* ---- Independent CRC-32, copied from state_load_fuzz.c -------------------- */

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

static void put_le64(uint8_t *p, uint64_t value)
{
    for (unsigned i = 0; i < 8u; ++i) p[i] = (uint8_t)(value >> (i * 8u));
}

static uint32_t get_le32(const uint8_t *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4u; ++i) value |= (uint32_t)p[i] << (i * 8u);
    return value;
}

static uint64_t get_le64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8u; ++i) value |= (uint64_t)p[i] << (i * 8u);
    return value;
}

/* ---- Machines ------------------------------------------------------------ */

static gw_config replay_config(void)
{
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_PAD3, GW_DEVICE_PAD3 }, 22050 };
    return c;
}

static gw_machine *load_title(const char *path)
{
    gw_config c = replay_config();
    gw_machine *m = NULL;
    FILE *file = fopen(path, "rb");
    uint8_t *bytes;
    long length;

    CHECK(file != NULL, "gate ROM open");
    CHECK(fseek(file, 0, SEEK_END) == 0, "gate ROM seek");
    length = ftell(file);
    CHECK(length >= (long)GW_MIN_ROM_SIZE, "gate ROM size");
    CHECK(fseek(file, 0, SEEK_SET) == 0, "gate ROM rewind");
    bytes = malloc((size_t)length);
    CHECK(bytes != NULL, "gate ROM buffer");
    CHECK(fread(bytes, 1, (size_t)length, file) == (size_t)length,
          "gate ROM read");
    CHECK(fclose(file) == 0, "gate ROM close");
    CHECK(gw_create(&c, &m) == GW_OK, "gate machine create");
    CHECK(gw_load_rom(m, bytes, (size_t)length) == GW_OK, "gate ROM load");
    CHECK(gw_configure_audio_trace(m, 64) == GW_OK, "gate audio trace configure");
    free(bytes);
    return m;
}

static void init_load_result(gw_state_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

/* ---- Contract-class divergence oracle ------------------------------------ */

/* The contract class table: identity and config are not part of the serialized
 * differential, excluded rows never travel, and execution plus output
 * continuation are compared. This is the state_load_contract table, not the
 * broader state_load_fuzz one. */
#define GW_STATE_SERIALIZED_EXECUTION 1
#define GW_STATE_SERIALIZED_OUTPUT_CONTINUATION 1
#define GW_STATE_SERIALIZED_IDENTITY 0
#define GW_STATE_SERIALIZED_CONFIG 0
#define GW_STATE_SERIALIZED_EXCLUDED 0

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
#undef DIVERGE_ROW
    return NULL;
}

/* The roster's load policy: excluded content is reset or cleared, per-run scratch
 * is cleared, everything else is carried forward, and next_line_tick is derived
 * last exactly as src/state.c's state_apply does. */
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

static int refused_unchanged(gw_machine *dest, const gw_machine *pristine,
    const uint8_t *bytes, size_t size, uint32_t want_reason, const char *name)
{
    gw_state_load_result r;
    gw_status status;
    const char *diverged;
    int ok;

    init_load_result(&r);
    status = gw_set_state_data(dest, bytes, size, &r);
    diverged = first_divergence(dest, pristine);
    ok = status == GW_ERROR_STATE && r.status == GW_ERROR_STATE &&
         r.reason == want_reason && r.flags == 0u && diverged == NULL;
    if (!ok) {
        fprintf(stderr, "  %s: status=%u reason=%u want=%u diverged=%s\n", name,
                (unsigned)status, (unsigned)r.reason, (unsigned)want_reason,
                diverged ? diverged : "none");
    }
    return ok;
}

static int accepted(gw_machine *dest, const uint8_t *bytes, size_t size)
{
    gw_state_load_result r;

    init_load_result(&r);
    return gw_set_state_data(dest, bytes, size, &r) == GW_OK &&
           r.status == GW_OK && r.reason == GW_STATE_REASON_NONE &&
           r.flags == 0u;
}

/* ---- Case bookkeeping ---------------------------------------------------- */

static unsigned gate_cases;
static unsigned gate_fail;

#define GATE(cond, name) do { \
    ++gate_cases; \
    if (!(cond)) { \
        ++gate_fail; \
        fprintf(stderr, "FAIL: case %s\n", (name)); \
    } else { \
        printf("case ok: %s\n", (name)); \
    } \
} while (0)

/* ---- Body mutators, one per serialized KIND ------------------------------ */

static void mut_fifo_count(gw_machine *m) { m->vdp.fifo_count = 5u; }
static void mut_dma_dest(gw_machine *m) { m->vdp.dma.dest ^= 1u; }
static void mut_dma_source(gw_machine *m) { m->vdp.dma.source ^= 1u; }
static void mut_dma_next_tick(gw_machine *m) { m->vdp.dma.next_tick += 1u; }
static void mut_io_data(gw_machine *m) { m->io.data[0] ^= 0xFFu; }
static void mut_cram(gw_machine *m) { m->vdp.cram[0] ^= 1u; }
static void mut_cpu_d(gw_machine *m) { m->cpu.d[0] ^= 1u; }
static void mut_ym_timer_tick(gw_machine *m) { m->ym.timer_tick[0] += 1u; }
static void mut_audio_queue(gw_machine *m) { m->audio.queue[0][0] += 1; }
static void mut_ym_last_output(gw_machine *m) { m->ym.last_output[0] += 1; }
static void mut_audio_integrator(gw_machine *m) { m->audio.integrator[0] += 1; }
static void mut_sat_cache(gw_machine *m) { m->vdp.sat_cache[0].y ^= 1u; }
static void mut_sprite_entries(gw_machine *m) { m->vdp.sprite_eval.entries[0].y ^= 1u; }
static void mut_fifo(gw_machine *m) { m->vdp.fifo[0].address ^= 1u; }
static void mut_events(gw_machine *m) { m->events[0].mask ^= 1u; }
static void mut_ym_channel(gw_machine *m) { m->ym.channel[0].choffs ^= 1u; }
static void mut_ym_operator(gw_machine *m) { m->ym.operator[0].opoffs ^= 1u; }
static void mut_video_buffers(gw_machine *m)
{
    m->video.buffers[m->video.back][0][0] ^= 1u;
}

typedef struct body_case {
    const char *name;
    void (*mutate)(gw_machine *m);
    int expect_refuse;
    uint32_t expect_reason;
    const char *expect_path;
} body_case;

/* One representative per serialized KIND. Only vdp.fifo_count (U8) is pinned to a
 * refusal; every other row loads and diverges by its own roster path. */
static const body_case BODY_CASES[] = {
    { "U8 vdp.fifo_count", mut_fifo_count, 1, GW_STATE_REASON_RANGE, NULL },
    { "U16 vdp.dma.dest", mut_dma_dest, 0, 0, "vdp.dma.dest" },
    { "U32 vdp.dma.source", mut_dma_source, 0, 0, "vdp.dma.source" },
    { "U64 vdp.dma.next_tick", mut_dma_next_tick, 0, 0, "vdp.dma.next_tick" },
    { "ARR_U8 io.data", mut_io_data, 0, 0, "io.data" },
    { "ARR_U16 vdp.cram", mut_cram, 0, 0, "vdp.cram" },
    { "ARR_U32 cpu.d", mut_cpu_d, 0, 0, "cpu.d" },
    { "ARR_U64 ym.timer_tick", mut_ym_timer_tick, 0, 0, "ym.timer_tick" },
    { "ARR_I16 audio.queue", mut_audio_queue, 0, 0, "audio.queue" },
    { "ARR_I32 ym.last_output", mut_ym_last_output, 0, 0, "ym.last_output" },
    { "ARR_I64 audio.integrator", mut_audio_integrator, 0, 0, "audio.integrator" },
    { "ARR_SAT vdp.sat_cache", mut_sat_cache, 0, 0, "vdp.sat_cache" },
    { "ARR_CAND vdp.sprite_eval.entries", mut_sprite_entries, 0, 0,
      "vdp.sprite_eval.entries" },
    { "ARR_FIFO vdp.fifo", mut_fifo, 0, 0, "vdp.fifo" },
    { "ARR_EVENT events", mut_events, 0, 0, "events" },
    { "ARR_YM_CH ym.channel", mut_ym_channel, 0, 0, "ym.channel" },
    { "ARR_YM_OP ym.operator", mut_ym_operator, 0, 0, "ym.operator" },
};

/* Locate the body bytes that the mutation changed, copy them into the base
 * serialization, repair the CRC, load, and require the pinned outcome. A diff
 * that locates nothing is `control invalid`, never a pass. */
static int run_body_case(const gw_machine *source, const gw_machine *expected,
    const body_case *c, gw_machine *dest, const gw_machine *pristine,
    uint8_t *base, uint8_t *mutated, uint8_t *m)
{
    gw_machine *copy = malloc(sizeof *copy);
    size_t offsets[64];
    const size_t max_offsets = sizeof offsets / sizeof offsets[0];
    size_t count = 0;
    int overflow = 0;
    int ok = 0;

    if (copy == NULL) {
        fprintf(stderr, "FAIL: case %s allocation\n", c->name);
        return 0;
    }
    memcpy(copy, source, sizeof *copy);
    c->mutate(copy);
    if (gw_state_write(source, base) != (size_t)GW_STATE_SIZE ||
        gw_state_write(copy, mutated) != (size_t)GW_STATE_SIZE) {
        fprintf(stderr, "FAIL: case %s serialization\n", c->name);
        free(copy);
        return 0;
    }
    for (size_t i = GW_STATE_HEADER_SIZE; i < GW_STATE_SIZE; ++i) {
        if (base[i] == mutated[i])
            continue;
        if (count < max_offsets)
            offsets[count++] = i;
        else
            overflow = 1;
    }
    if (count == 0) {
        fprintf(stderr, "control invalid: %s\n", c->name);
        free(copy);
        return 0;
    }
    if (overflow) {
        /* A silent cap would apply only the first max_offsets bytes and could
         * still pass; make a truncated mutation a loud failure instead. */
        fprintf(stderr, "control invalid: %s offset overflow (>%zu changed bytes)\n",
                c->name, max_offsets);
        free(copy);
        return 0;
    }
    memcpy(m, base, GW_STATE_SIZE);
    for (size_t i = 0; i < count; ++i)
        m[offsets[i]] = mutated[offsets[i]];
    patch_crc(m);
    if (c->expect_refuse) {
        ok = refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                               c->expect_reason, c->name);
    } else if (!accepted(dest, m, GW_STATE_SIZE)) {
        fprintf(stderr, "  %s: load was not accepted\n", c->name);
    } else {
        const char *diverged = first_divergence(dest, expected);
        ok = diverged != NULL && strcmp(diverged, c->expect_path) == 0;
        if (!ok)
            fprintf(stderr, "  %s: diverged=%s want=%s\n", c->name,
                    diverged ? diverged : "none", c->expect_path);
    }
    free(copy);
    return ok;
}

int main(int argc, char **argv)
{
    gw_machine *source;
    gw_machine *expected;
    gw_machine *pristine;
    uint8_t *base;
    uint8_t *mutated;
    uint8_t *m;
    uint64_t tick = 8u * (uint64_t)GW_FIELD_TICKS +
                    50u * (uint64_t)GW_LINE_TICKS + 100u;

    CHECK(argc == 2, "usage: state_mutation_gate <fixture>");

    source = load_title(argv[1]);
    run(source, tick);
    CHECK(source->video.has_field > 0, "source published a field");

    expected = malloc(sizeof *expected);
    CHECK(expected != NULL, "expected machine allocation");
    memcpy(expected, source, sizeof *expected);
    apply_load_policy(expected);

    pristine = load_title(argv[1]);
    base = malloc(GW_STATE_SIZE);
    mutated = malloc(GW_STATE_SIZE);
    m = malloc(GW_STATE_SIZE);
    CHECK(base != NULL && mutated != NULL && m != NULL, "gate buffers");

    /* 17 body-KIND representatives, each on a fresh destination. */
    for (size_t i = 0; i < sizeof BODY_CASES / sizeof BODY_CASES[0]; ++i) {
        gw_machine *dest = load_title(argv[1]);
        GATE(run_body_case(source, expected, &BODY_CASES[i], dest, pristine,
                           base, mutated, m), BODY_CASES[i].name);
        gw_destroy(dest);
    }

    /* The one ACTIVE_ONLY row: only buffers[video.back] is serialized. */
    {
        static const body_case active = {
            "ACTIVE_ONLY video.buffers", mut_video_buffers, 0, 0, "video.buffers"
        };
        gw_machine *dest = load_title(argv[1]);
        GATE(run_body_case(source, expected, &active, dest, pristine, base,
                           mutated, m), active.name);
        gw_destroy(dest);
    }

    /* The header-carried tick row: over-max is a deterministic RANGE refusal
     * (the tick bound is checked before the cross-field finalised_frames
     * equality, and GW_MAX_TARGET_TICK + 1 does not overflow u64). */
    CHECK(gw_state_write(source, base) == (size_t)GW_STATE_SIZE,
          "base serialization");
    {
        gw_machine *dest = load_title(argv[1]);
        memcpy(m, base, GW_STATE_SIZE);
        put_le64(m + GW_STATE_OFF_EMULATED_TICK, GW_MAX_TARGET_TICK + 1u);
        patch_crc(m);
        GATE(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                               GW_STATE_REASON_RANGE, "HDR_U64 tick"),
             "HDR_U64 tick");
        gw_destroy(dest);
    }

    /* 10 header gates. Gates before the checksum are mutated without patching;
     * gates after it repair the CRC so the named gate is the one that fires. A
     * mutation that changes no byte is `control invalid` and fails the case, so
     * a header gate can never pass vacuously after a constant bump. */
#define HEADER_CASE(name, reason, patch, mutation) do { \
    gw_machine *dest = load_title(argv[1]); \
    int changed; \
    memcpy(m, base, GW_STATE_SIZE); \
    mutation; \
    changed = memcmp(m, base, GW_STATE_SIZE) != 0; \
    if (!changed) \
        fprintf(stderr, "control invalid: %s changed no byte\n", (name)); \
    if (changed && (patch)) patch_crc(m); \
    GATE(changed && refused_unchanged(dest, pristine, m, GW_STATE_SIZE, \
                                      (reason), (name)), (name)); \
    gw_destroy(dest); \
} while (0)
    HEADER_CASE("HDR magic", GW_STATE_REASON_MAGIC, 0,
                (m[GW_STATE_OFF_MAGIC] ^= 0xFFu));
    HEADER_CASE("HDR header_size", GW_STATE_REASON_HEADER_SIZE, 0,
                put_le16(m + GW_STATE_OFF_HEADER_SIZE, 63u));
    HEADER_CASE("HDR format_version", GW_STATE_REASON_FORMAT_VERSION, 0,
                put_le16(m + GW_STATE_OFF_FORMAT_VERSION,
                         (uint16_t)(GW_STATE_FORMAT_VERSION + 1u)));
    HEADER_CASE("HDR total_size", GW_STATE_REASON_TOTAL_SIZE, 0,
                put_le32(m + GW_STATE_OFF_TOTAL_SIZE,
                         (uint32_t)GW_STATE_SIZE + 1u));
    HEADER_CASE("HDR checksum", GW_STATE_REASON_CHECKSUM, 0,
                (m[GW_STATE_HEADER_SIZE + 1000u] ^= 0xFFu));
    HEADER_CASE("HDR behaviour_revision", GW_STATE_REASON_BEHAVIOUR_REVISION, 1,
                put_le32(m + GW_STATE_OFF_BEHAVIOUR_REVISION,
                         GW_STATE_BEHAVIOUR_REVISION + 1u));
    HEADER_CASE("HDR rom_size", GW_STATE_REASON_ROM_IDENTITY, 1,
                put_le32(m + GW_STATE_OFF_ROM_SIZE,
                         get_le32(base + GW_STATE_OFF_ROM_SIZE) ^ UINT32_C(1)));
    HEADER_CASE("HDR rom_digest", GW_STATE_REASON_ROM_IDENTITY, 1,
                put_le64(m + GW_STATE_OFF_ROM_DIGEST,
                         get_le64(base + GW_STATE_OFF_ROM_DIGEST) ^ UINT64_C(1)));
    HEADER_CASE("HDR flags", GW_STATE_REASON_FLAGS, 1,
                put_le32(m + GW_STATE_OFF_FLAGS, 1u));
    HEADER_CASE("HDR reserved", GW_STATE_REASON_RESERVED, 1,
                (m[GW_STATE_OFF_RESERVED] = 1u));
#undef HEADER_CASE

    CHECK(gate_cases == 29u, "fixed 29-case denominator");
    printf("{\"mode\":\"state-mutation-gate\",\"denominator\":29,\"cases\":%u,"
           "\"fail\":%u,\"body_kinds\":17,\"header_tick\":1,\"active_only\":1,"
           "\"header_gates\":10}\n", gate_cases, gate_fail);

    free(m);
    free(mutated);
    free(base);
    gw_destroy(pristine);
    free(expected);
    gw_destroy(source);
    return gate_fail ? 1 : 0;
}

#endif /* GW_TEST_HOOKS */
