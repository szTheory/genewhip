/* SPDX-License-Identifier: MIT
 * Fixed-seed, bounded, body-aware mutation and fuzz lane for the state loader.
 *
 * LOAD-04: truncated, oversized, malformed and corrupt states must be typed
 * refusals, and every index or bound must be validated. This lane builds a
 * valid state, mutates it in body-aware ways (the serialized body and the header
 * fields the gates read, never random bytes that almost always fail at the
 * magic), and proves each refusal is typed and leaves the destination
 * byte-identical while each acceptance can be run a few hundred ticks without a
 * memory or undefined-behaviour error.
 *
 * The lane is built with NDEBUG defined explicitly. The mapper-bank bound is an
 * `assert` in src/bus.c that disappears under NDEBUG, so the curated mapper case
 * is what proves the real range gate, not the assert, is the protector; run
 * under ASan/UBSan a missing gate becomes a memory error instead of a silently
 * accepted absurd state.
 *
 * The seed is fixed, the denominator is fixed and the lane prints one JSON
 * summary line. It writes no files and commits no state bytes, ROM or save data.
 */
#include "../../src/internal.h"
#include "../../src/state.h"
#include "contract.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { FUZZ_CASES = 4096 };
#define FUZZ_SEED UINT32_C(0x534c4f44)

static uint32_t fuzz_state = FUZZ_SEED;

static uint32_t next(void)
{
    fuzz_state ^= fuzz_state << 13;
    fuzz_state ^= fuzz_state >> 17;
    fuzz_state ^= fuzz_state << 5;
    return fuzz_state;
}

/* ---- Curated bookkeeping ------------------------------------------------- */

static unsigned curated_cases;
static unsigned curated_fail;

#define CURATED(cond, name) do { \
    ++curated_cases; \
    if (!(cond)) { \
        ++curated_fail; \
        fprintf(stderr, "FAIL: curated %s (line %d)\n", (name), __LINE__); \
    } \
} while (0)

/* ---- Independent CRC-32, copied so the lane cannot inherit a core bug ---- */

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

static gw_config load_config(uint32_t rate_hz)
{
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_PAD3, GW_DEVICE_PAD3 },
        rate_hz };
    return c;
}

/* A deterministic minimal machine: a 2048-byte BRA-self cartridge, cold init.
 * back_width is 0 (no field has rendered) and the range gate accepts 0, so this
 * machine is a valid save source with nothing pre-armed. */
static gw_machine *make_machine(uint32_t rate_hz)
{
    gw_config c = load_config(rate_hz);
    uint8_t rom[2048];
    gw_machine *m = NULL;
    rom_init(rom, sizeof(rom));
    CHECK(gw_create(&c, &m) == GW_OK, "create machine");
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load rom");
    m->video.back_width = 320u;
    return m;
}

static gw_machine *make_1mib_machine(void)
{
    gw_config c = load_config(22050);
    uint8_t *rom = malloc((size_t)0x100000);
    gw_machine *m = NULL;
    CHECK(rom != NULL, "1 MiB rom buffer");
    rom_init(rom, (size_t)0x100000);
    c.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
    CHECK(gw_create(&c, &m) == GW_OK, "1 MiB create");
    CHECK(gw_load_rom(m, rom, (size_t)0x100000) == GW_OK, "1 MiB rom");
    free(rom);
    m->video.back_width = 320u;
    return m;
}

static void init_load_result(gw_state_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

/* ---- Refusal oracle ------------------------------------------------------ */

/* The canonical serialization is a deterministic encoding of the machine's
 * state-bearing fields, so "byte-identical to its pre-call serialization" is
 * proven by comparing those fields to a pristine machine: every serialized row
 * (EXECUTION, OUTPUT_CONTINUATION and the six canonical CONFIG rows), the
 * header-derived scalars (rom identity, tick and the save-time field sequence)
 * and the EXCLUDED rows the load resets. The ROM pointer is skipped because it
 * is an identity, not state; the config padding and the hooks-only test tail are
 * never compared. This is the state_load_contract oracle pattern. It is stronger
 * than comparing the serialized bytes alone (it also covers the EXCLUDED rows a
 * refusal must not touch and the header-derived scalars), but it is narrower than
 * the full contract oracle: the ACTIVE_ONLY arm compares only buffers[back] and
 * the back selector, so the inactive buffer, the ROM pointer and the allocation
 * counters are not checked here. */
#define GW_STATE_SERIALIZED_EXECUTION 1
#define GW_STATE_SERIALIZED_OUTPUT_CONTINUATION 1
#define GW_STATE_SERIALIZED_IDENTITY 0
#define GW_STATE_SERIALIZED_CONFIG 1
#define GW_STATE_SERIALIZED_EXCLUDED 1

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
    /* The header carries these; rom_size and rom_digest are IDENTITY rows and
     * the ROM pointer is an allocation, not state, so compare the two scalars
     * explicitly and never the pointer. */
    if (a->rom_size != b->rom_size || a->rom_digest != b->rom_digest ||
        a->tick != b->tick ||
        a->video.front_sequence != b->video.front_sequence)
        return "header";
    return NULL;
}

/* A refusal must be GW_ERROR_STATE with the exact typed reason and leave the
 * destination unchanged from the pristine machine. Every curated and broad
 * refusal runs on a fresh destination, so the pristine machine is its pre-call
 * state. */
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
        fprintf(stderr,
                "  %s: status=%u reason=%u want=%u diverged=%s\n", name,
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

/* Every stop a loaded machine may reach in a bounded run. FIELD_COMPLETE is
 * included because the run flags make it unreachable here; listing it keeps the
 * predicate honest about the published vocabulary. */
static int documented_stop(uint32_t reason)
{
    return reason == GW_STOP_TARGET || reason == GW_STOP_CPU_STOPPED ||
           reason == GW_STOP_UNSUPPORTED_INSTRUCTION ||
           reason == GW_STOP_UNSUPPORTED_ADDRESS ||
           reason == GW_STOP_UNSUPPORTED_STATE ||
           reason == GW_STOP_FIELD_COMPLETE;
}

/* Run a loaded machine a few hundred ticks so the range gates are exercised in a
 * state that executes, not only at the parse boundary. A tick already at the
 * published bound cannot advance, so that case passes without a run. */
static int run_a_few_ticks(gw_machine *m)
{
    gw_run_result r;
    uint64_t target = m->tick + 300u;

    if (target > GW_MAX_TARGET_TICK) target = GW_MAX_TARGET_TICK;
    if (target <= m->tick) return 1;
    memset(&r, 0, sizeof r);
    r.struct_size = sizeof r;
    r.version = GW_API_VERSION;
    r.flags = GW_RUN_CONTINUE_PAST_FIELD;
    if (gw_run_until(m, target, &r) != GW_OK) return 0;
    return documented_stop(r.stop_reason);
}

/* ---- Curated semantic refusals ------------------------------------------ */

static void curated_range_refusals(const gw_machine *pristine, gw_machine *dest)
{
    uint8_t *buf = malloc(GW_STATE_SIZE);

    CHECK(buf != NULL, "curated buffer");
#define CURATED_RANGE(mutation) do { \
    gw_machine *src = make_machine(22050); \
    mutation; \
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE, "curated write"); \
    CURATED(refused_unchanged(dest, pristine, buf, GW_STATE_SIZE, \
                              GW_STATE_REASON_RANGE, #mutation), #mutation); \
    gw_destroy(src); \
} while (0)
    CURATED_RANGE(src->video.back_width = 257u);
    CURATED_RANGE(src->video.back_width = 319u);
    CURATED_RANGE(src->vdp.fifo_count = (uint8_t)(GW_VDP_FIFO_DEPTH + 1u));
    CURATED_RANGE(src->event_count = (size_t)GW_EVENT_CAPACITY + 1u);
    CURATED_RANGE(src->vdp.sprite_eval.count =
        (uint8_t)(GW_VDP_SPRITES_MAX + 1u));
    CURATED_RANGE(src->cpu.stop_reason = 5u);
    CURATED_RANGE(src->vdp.dma.mode = (uint8_t)(GW_VDP_DMA_COPY + 1u));
    CURATED_RANGE(src->audio.queue_head = GW_AUDIO_QUEUE_FRAMES);
    CURATED_RANGE(src->audio.queue_count = GW_AUDIO_QUEUE_FRAMES + 1u);
    CURATED_RANGE(src->audio.finalised_frames =
        gw_audio_frames_at_clock(src->tick, src->config.audio_rate_hz,
            gw_master_hz(src)) + 1u);
    CURATED_RANGE(src->video.next_line =
        GW_MAX_TARGET_TICK / (uint64_t)GW_LINE_TICKS + 1u);
#undef CURATED_RANGE
    free(buf);
}

/* Every boolean VDP flag is a 0-or-1 domain, including the two the audit called
 * out (fill_pending and interlace2). */
static void curated_flag_domain(const gw_machine *pristine, gw_machine *dest)
{
    uint8_t *buf = malloc(GW_STATE_SIZE);

    CHECK(buf != NULL, "flag buffer");
#define CURATED_FLAG(mutation) do { \
    gw_machine *src = make_machine(22050); \
    mutation; \
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE, "flag write"); \
    CURATED(refused_unchanged(dest, pristine, buf, GW_STATE_SIZE, \
                              GW_STATE_REASON_RANGE, #mutation), #mutation); \
    gw_destroy(src); \
} while (0)
    CURATED_FLAG(src->vdp.vint_pending = 2u);
    CURATED_FLAG(src->vdp.hint_scheduled = 2u);
    CURATED_FLAG(src->vdp.sprite_eval.valid = 2u);
    CURATED_FLAG(src->vdp.latch_pending = 2u);
    CURATED_FLAG(src->vdp.dma.fill_pending = 2u);
    CURATED_FLAG(src->vdp.interlace2 = 2u);
#undef CURATED_FLAG
    free(buf);
}

/* Legitimate model states that a "must be zero" rule would wrongly refuse: a
 * mid-run fill-pending with an idle DMA mode, and a cleared scheduled flag with
 * a stale tick. */
static void curated_positives(void)
{
    uint8_t *buf = malloc(GW_STATE_SIZE);
    gw_machine *src;
    gw_machine *dest;

    CHECK(buf != NULL, "positive buffer");

    src = make_machine(22050);
    src->vdp.dma.mode = GW_VDP_DMA_IDLE;
    src->vdp.dma.fill_pending = 1u;
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE,
          "fill_pending positive write");
    dest = make_machine(22050);
    CURATED(accepted(dest, buf, GW_STATE_SIZE),
            "dma.fill_pending == 1 with an idle mode loads");
    CURATED(dest->vdp.dma.fill_pending == 1u, "fill_pending restored");
    CURATED(run_a_few_ticks(dest), "fill_pending positive runs");
    gw_destroy(dest);
    gw_destroy(src);

    src = make_machine(22050);
    src->vdp.vint_scheduled = 0u;
    src->vdp.vint_tick = 123456u;
    src->vdp.hint_scheduled = 0u;
    src->vdp.hint_tick = 654321u;
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE,
          "stale scheduled write");
    dest = make_machine(22050);
    CURATED(accepted(dest, buf, GW_STATE_SIZE),
            "a cleared scheduled flag with a stale tick loads");
    CURATED(run_a_few_ticks(dest), "stale scheduled positive runs");
    gw_destroy(dest);
    gw_destroy(src);

    free(buf);
}

/* The tick bound is isolated on a rate-0 machine: gw_audio_frames_at_clock(tick, 0)
 * is 0 and a fresh machine's finalised_frames is 0, so the step-14 equality
 * holds and the tick gate is the one that fires. The companion at exactly
 * GW_MAX_TARGET_TICK must load, proving the refusal is the bound and not a
 * neighbouring gate. */
static void curated_tick_bound(void)
{
    uint8_t *buf = malloc(GW_STATE_SIZE);
    gw_machine *src = make_machine(0);
    gw_machine *dest = make_machine(0);
    gw_machine *pristine = make_machine(0);

    CHECK(buf != NULL, "tick buffer");

    src->tick = GW_MAX_TARGET_TICK + 1u;
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE, "tick-bound write");
    CURATED(refused_unchanged(dest, pristine, buf, GW_STATE_SIZE,
                              GW_STATE_REASON_RANGE, "tick bound"),
            "tick GW_MAX_TARGET_TICK+1");
    gw_destroy(src);

    src = make_machine(0);
    src->tick = GW_MAX_TARGET_TICK;
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE,
          "tick-at-bound write");
    CURATED(accepted(dest, buf, GW_STATE_SIZE),
            "tick at GW_MAX_TARGET_TICK loads");
    CURATED(dest->tick == GW_MAX_TARGET_TICK, "tick at the bound restored");
    gw_destroy(src);

    free(buf);
    gw_destroy(pristine);
    gw_destroy(dest);
}

/* The mapper-bank bound is a real range gate, never an assert. The positive
 * proves the mapper path executes under NDEBUG with a valid page selected. */
static void curated_mapper_bank(void)
{
    uint8_t *buf = malloc(GW_STATE_SIZE);
    gw_machine *src = make_1mib_machine();
    gw_machine *dest = make_1mib_machine();
    gw_machine *pristine = make_1mib_machine();
    uint32_t page_count;

    CHECK(buf != NULL, "mapper buffer");
    page_count = (uint32_t)(src->rom_size / (size_t)GW_MAPPER_PAGE_SIZE);
    CURATED(page_count == 2u, "the 1 MiB mapper has two pages");

    src->mapper_bank[1] = (uint8_t)page_count;
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE,
          "mapper source write");
    CURATED(refused_unchanged(dest, pristine, buf, GW_STATE_SIZE,
                              GW_STATE_REASON_RANGE, "mapper bank"),
            "mapper_bank[1] == page_count");

    src->mapper_bank[1] = 1u;
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE,
          "mapper positive write");
    CURATED(accepted(dest, buf, GW_STATE_SIZE), "a valid mapper page loads");
    CURATED(run_a_few_ticks(dest), "the loaded mapper machine runs");

    free(buf);
    gw_destroy(pristine);
    gw_destroy(dest);
    gw_destroy(src);
}

/* video.back selects the buffer the writer reads, so two cold machines that
 * differ only in back 0 vs 1 isolate the single serialized back byte; patching
 * it to 2 must be a RANGE refusal. */
static void curated_video_back(const gw_machine *pristine, gw_machine *dest)
{
    gw_machine *a = make_machine(22050);
    gw_machine *b = make_machine(22050);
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
    CURATED(count == 1u,
            "back 0 vs back 1 differ in exactly the video.back body byte");
    if (count == 1u) {
        memcpy(m, ba, GW_STATE_SIZE);
        m[first] = 2u;
        patch_crc(m);
        CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                                  GW_STATE_REASON_RANGE, "video.back 2"),
                "video.back 2");
    }

    free(m);
    free(bb);
    free(ba);
    gw_destroy(b);
    gw_destroy(a);
}

/* ---- Curated header cases ------------------------------------------------ */

static void curated_header_cases(const uint8_t *base,
    const gw_machine *pristine, gw_machine *dest)
{
    uint8_t *m = malloc(GW_STATE_SIZE + 1u);
    gw_machine *soft_dest = make_machine(22050);

    CHECK(m != NULL, "header buffer");

    /* Gates before the checksum: a header mutation is refused by its own gate
     * even though it also changes the CRC. */
    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_OFF_MAGIC] ^= 0xFFu;
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_MAGIC, "magic"), "magic");

    memcpy(m, base, GW_STATE_SIZE);
    put_le16(m + GW_STATE_OFF_HEADER_SIZE, 63u);
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_HEADER_SIZE, "header_size"),
            "header_size");

    memcpy(m, base, GW_STATE_SIZE);
    put_le16(m + GW_STATE_OFF_FORMAT_VERSION, 2u);
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_FORMAT_VERSION, "format_version"),
            "format_version");

    memcpy(m, base, GW_STATE_SIZE);
    put_le32(m + GW_STATE_OFF_TOTAL_SIZE, (uint32_t)GW_STATE_SIZE + 1u);
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_TOTAL_SIZE, "total_size field"),
            "total_size field");

    /* Truncated below the header, truncated body and oversized body. */
    CURATED(refused_unchanged(dest, pristine, base, 63u,
                              GW_STATE_REASON_INPUT_TOO_SMALL, "short buffer"),
            "truncated below the header");
    CURATED(refused_unchanged(dest, pristine, base, (size_t)GW_STATE_SIZE - 1u,
                              GW_STATE_REASON_TOTAL_SIZE, "short body"),
            "truncated body");
    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_SIZE] = 0u;
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE + 1u,
                              GW_STATE_REASON_TOTAL_SIZE, "oversized body"),
            "oversized body");

    /* A body byte flip with a stale CRC is corruption. */
    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_SIZE / 2u] ^= 0xFFu;
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_CHECKSUM, "body checksum"),
            "body checksum");

    /* Gates after the checksum: repair the CRC so the named gate is reached. */
    memcpy(m, base, GW_STATE_SIZE);
    put_le32(m + GW_STATE_OFF_BEHAVIOUR_REVISION, 2u);
    patch_crc(m);
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_BEHAVIOUR_REVISION,
                              "behaviour_revision"),
            "behaviour_revision");

    memcpy(m, base, GW_STATE_SIZE);
    put_le32(m + GW_STATE_OFF_ROM_SIZE,
             get_le32(base + GW_STATE_OFF_ROM_SIZE) ^ UINT32_C(1));
    patch_crc(m);
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_ROM_IDENTITY, "rom_size"),
            "rom_size");

    memcpy(m, base, GW_STATE_SIZE);
    put_le64(m + GW_STATE_OFF_ROM_DIGEST,
             get_le64(base + GW_STATE_OFF_ROM_DIGEST) ^ UINT64_C(1));
    patch_crc(m);
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_ROM_IDENTITY, "rom_digest"),
            "rom_digest");

    memcpy(m, base, GW_STATE_SIZE);
    put_le32(m + GW_STATE_OFF_FLAGS, 1u);
    patch_crc(m);
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_FLAGS, "flags"), "flags");

    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_OFF_RESERVED] = 1u;
    patch_crc(m);
    CURATED(refused_unchanged(dest, pristine, m, GW_STATE_SIZE,
                              GW_STATE_REASON_RESERVED, "reserved"),
            "reserved");

    /* A body byte flip with a repaired CRC is either accepted (a data byte) or
     * a typed refusal (a gated scalar); a crash or an untyped failure is not
     * allowed. A separate destination keeps the curated oracle's `dest` fresh. */
    memcpy(m, base, GW_STATE_SIZE);
    m[GW_STATE_HEADER_SIZE + 1000u] ^= 0x01u;
    patch_crc(m);
    {
        gw_state_load_result r;
        gw_status status;
        init_load_result(&r);
        status = gw_set_state_data(soft_dest, m, GW_STATE_SIZE, &r);
        if (status == GW_OK) {
            CURATED(r.status == GW_OK && r.reason == GW_STATE_REASON_NONE,
                    "a repaired body flip is accepted as a typed success");
            CURATED(run_a_few_ticks(soft_dest),
                    "an accepted repaired body flip runs");
        } else {
            const char *diverged = first_divergence(soft_dest, pristine);
            CURATED(status == GW_ERROR_STATE && r.status == GW_ERROR_STATE &&
                    diverged == NULL,
                    "a repaired body flip refusal is typed and unchanged");
        }
    }

    gw_destroy(soft_dest);
    free(m);
}

/* ---- Broad body-aware mutation loop ------------------------------------- */

/* A curated semantic mutation, applied to a fresh valid source and serialized,
 * so the state is checksum-valid and only the semantic gate can refuse. */
static void semantic_case(unsigned index, uint8_t *buf)
{
    gw_machine *src = make_machine(22050);

    switch (index % 10u) {
    case 0u: src->video.back_width = 257u; break;
    case 1u: src->vdp.fifo_count = (uint8_t)(GW_VDP_FIFO_DEPTH + 1u); break;
    case 2u: src->event_count = (size_t)GW_EVENT_CAPACITY + 1u; break;
    case 3u: src->vdp.sprite_eval.count =
        (uint8_t)(GW_VDP_SPRITES_MAX + 1u); break;
    case 4u: src->cpu.stop_reason = 5u; break;
    case 5u: src->vdp.dma.mode = (uint8_t)(GW_VDP_DMA_COPY + 1u); break;
    case 6u: src->audio.queue_head = GW_AUDIO_QUEUE_FRAMES; break;
    case 7u: src->audio.queue_count = GW_AUDIO_QUEUE_FRAMES + 1u; break;
    case 8u: src->video.next_line =
        GW_MAX_TARGET_TICK / (uint64_t)GW_LINE_TICKS + 1u; break;
    default: src->vdp.dma.fill_pending = 2u; break;
    }
    CHECK(gw_state_write(src, buf) == (size_t)GW_STATE_SIZE,
          "semantic case write");
    gw_destroy(src);
}

static void broad_loop(const uint8_t *base, const gw_machine *pristine,
    unsigned *pass_out, unsigned *fail_out, unsigned *accepted_out,
    unsigned *refused_out)
{
    uint8_t *mut = malloc(GW_STATE_SIZE + 1u);
    unsigned pass = 0, fail = 0, accepted_count = 0, refused_count = 0;

    CHECK(mut != NULL, "broad loop buffer");
    for (unsigned i = 0; i < (unsigned)FUZZ_CASES; ++i) {
        unsigned kind = i % 5u;
        size_t size = GW_STATE_SIZE;
        int ok = 1;
        gw_machine *dest;

        if (kind == 4u) {
            semantic_case(i / 5u, mut);
        } else {
            memcpy(mut, base, GW_STATE_SIZE);
            switch (kind) {
            case 0u: { /* one random bit in the serialized body */
                size_t off = GW_STATE_HEADER_SIZE +
                    (size_t)(next() % (GW_STATE_SIZE - GW_STATE_HEADER_SIZE));
                mut[off] ^= (uint8_t)(1u << (next() & 7u));
                break;
            }
            case 1u: { /* one random 8-byte field overwrite */
                size_t off = GW_STATE_HEADER_SIZE +
                    (size_t)(next() %
                        (GW_STATE_SIZE - GW_STATE_HEADER_SIZE - 8u));
                for (unsigned b = 0; b < 8u; ++b)
                    mut[off + b] = (uint8_t)next();
                break;
            }
            case 2u: /* truncate */
                size = (size_t)(next() % (uint32_t)GW_STATE_SIZE);
                break;
            default: /* 3: extend by one byte */
                mut[GW_STATE_SIZE] = (uint8_t)next();
                size = GW_STATE_SIZE + 1u;
                break;
            }
            /* Half the same-length mutations get a valid checksum, so both the
             * checksum and the semantic paths are hit. */
            if ((kind == 0u || kind == 1u) && (next() & 1u))
                patch_crc(mut);
        }

        dest = make_machine(22050);
        {
            gw_state_load_result r;
            gw_status status;
            init_load_result(&r);
            status = gw_set_state_data(dest, mut, size, &r);
            if (status == GW_OK) {
                ++accepted_count;
                if (r.status != GW_OK || r.reason != GW_STATE_REASON_NONE ||
                    r.flags != 0u || !run_a_few_ticks(dest))
                    ok = 0;
            } else if (status == GW_ERROR_STATE) {
                ++refused_count;
                if (r.status != GW_ERROR_STATE || r.flags != 0u ||
                    first_divergence(dest, pristine) != NULL)
                    ok = 0;
            } else {
                ok = 0;
            }
        }
        gw_destroy(dest);
        if (ok) {
            ++pass;
        } else {
            ++fail;
            fprintf(stderr, "FAIL: broad case %u (kind %u, size %zu)\n",
                    i, kind, size);
        }
    }
    free(mut);
    *pass_out = pass;
    *fail_out = fail;
    *accepted_out = accepted_count;
    *refused_out = refused_count;
}

int main(void)
{
    uint8_t *base = malloc(GW_STATE_SIZE);
    gw_machine *pristine = make_machine(22050);
    gw_machine *dest = make_machine(22050);
    gw_machine *check = make_machine(22050);
    gw_state_load_result r;
    unsigned broad_pass = 0, broad_fail = 0;
    unsigned broad_accepted = 0, broad_refused = 0;

    CHECK(base != NULL, "lane buffer");

    /* Base state: run past one published field so the base carries a non-zero
     * tick, audio and pixels, then serialize it. */
    {
        gw_machine *source = make_machine(22050);
        run(source, (uint64_t)2 * GW_FIELD_TICKS);
        CHECK(gw_state_write(source, base) == (size_t)GW_STATE_SIZE,
              "base write");
        gw_destroy(source);
    }

    /* Controls that keep the oracle falsifiable: two fresh machines agree (so a
     * refusal can be proven unchanged), the base loads (so every mutation starts
     * from a valid state) and a successful load is observable as a divergence
     * (so an oracle that always reported "unchanged" would fail). */
    { const char *d = first_divergence(dest, pristine);
      CHECK(d == NULL, d ? d : "two fresh machines agree"); }
    init_load_result(&r);
    CHECK(gw_set_state_data(check, base, GW_STATE_SIZE, &r) == GW_OK,
          "the base state loads");
    CHECK(first_divergence(check, pristine) != NULL,
          "a successful load changes the machine");

    curated_range_refusals(pristine, dest);
    curated_flag_domain(pristine, dest);
    curated_positives();
    curated_tick_bound();
    curated_mapper_bank();
    curated_video_back(pristine, dest);
    curated_header_cases(base, pristine, dest);

    broad_loop(base, pristine, &broad_pass, &broad_fail, &broad_accepted,
               &broad_refused);

    printf("{\"mode\":\"state-load\",\"seed\":\"534c4f44\",\"denominator\":%u,"
           "\"pass\":%u,\"fail\":%u,\"unknown\":0,\"skipped\":0,"
           "\"accepted\":%u,\"refused\":%u,\"curated_cases\":%u,"
           "\"curated_fail\":%u}\n",
           (unsigned)FUZZ_CASES, broad_pass, broad_fail, broad_accepted,
           broad_refused, curated_cases, curated_fail);

    free(base);
    gw_destroy(check);
    gw_destroy(dest);
    gw_destroy(pristine);
    return (broad_fail || curated_fail) ? 1 : 0;
}
