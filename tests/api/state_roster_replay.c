/* SPDX-License-Identifier: MIT
 * In-process struct-copy differential replay of the leaf state roster.
 *
 * A raw struct copy is identical by construction, so a replay that copies and
 * compares everything is vacuous. This test therefore applies the roster's load
 * policy to the heap copy first: excluded content is reset or cleared, the
 * host-configured capacities and the copied ROM identity are left alone, and the
 * execution and output-continuation rows are carried forward. The one ACTIVE_ONLY
 * row carries only `buffers[video.back]`; the policy leaves the other element
 * zero and the comparator ignores it. A field the roster wrongly excludes
 * produces a divergence when the copy is run beside its source.
 *
 * Sampling is bounded and fixed-seed: the LCG seed is 0x43u and the sample fields
 * are 10, 30 and 60, so every tick stays inside the first 90 fields of each title.
 * The sampled tick is mid-field (never a field boundary) and both machines then run
 * two continuation fields. The three-title corpus is the tracked Tank Battle,
 * RECURSION94 and independent-game-v2 fixtures, passed as argv[1..3]. The lane
 * prints pass/fail and row names only; no state, ROM or PCM bytes are committed.
 *
 * The replay is hooks-only: it reads struct gw_machine internals and needs
 * gw_test_state_digest for the STATE-02 control.
 */
#include "contract.h"
#ifdef GW_TEST_HOOKS
#include "internal.h"
#include "state_roster.h"
#include "state_digest.h"
#endif

/* Which roster classes are serialized and therefore compared field by field.
 * Identity (the copied ROM and its digest) and config travel with the copy but
 * are not part of the differential comparison; excluded rows never travel. */
#define GW_STATE_SERIALIZED_EXECUTION 1
#define GW_STATE_SERIALIZED_OUTPUT_CONTINUATION 1
#define GW_STATE_SERIALIZED_IDENTITY 0
#define GW_STATE_SERIALIZED_CONFIG 0
#define GW_STATE_SERIALIZED_EXCLUDED 0

/* First serialized roster row whose bytes differ, or NULL when they all agree.
 * The returned token is the roster path, so a failure names the field.
 * ACTIVE_ONLY compares only the element selected by video.back: the load policy
 * never writes the other element, so comparing it would invent a divergence.
 * Both machines must also agree on video.back first: the selector is a compared
 * execution row, and indexing each side by a different back would compare two
 * different array elements and could miss a real divergence. */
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
             memcmp(&a->path[a->video.back], &b->path[a->video.back],            \
                   sizeof a->path[0]) != 0))                                     \
            return #path;                                                       \
    } while (0);
#define DIVERGE_ROW(path, klass, disp, kind) GW_STATE_DIVERGE_##disp(path, klass)
    GW_STATE_ROSTER(DIVERGE_ROW)
    return NULL;
}

/* The roster's load policy: excluded content is reset or cleared, per-run scratch
 * is cleared, and everything else (config, identity, execution and
 * output-continuation state) is carried forward unchanged. Clearing a content
 * array leaves its host-configured capacity scalar untouched by a separate
 * EXCLUDED, NONE row. ACTIVE_ONLY carries the active element and leaves the
 * destination's other element zero, as a restore from the serialized bytes does. */
#define GW_STATE_APPLY_NONE(path) ((void)0)
#define GW_STATE_APPLY_RESET(path) (memset(&dst->path, 0, sizeof dst->path))
#define GW_STATE_APPLY_CLEAR_PRESERVE_CAPACITY(path) (memset(&dst->path, 0, sizeof dst->path))
#define GW_STATE_APPLY_PER_RUN_SCRATCH(path) (memset(&dst->path, 0, sizeof dst->path))
#define GW_STATE_APPLY_TEST_ONLY(path) ((void)0)
#define GW_STATE_APPLY_ACTIVE_ONLY(path) \
    (memset(&dst->path[dst->video.back ^ 1u], 0, sizeof dst->path[0]))
#define APPLY_ROW(path, klass, disp, kind) GW_STATE_APPLY_##disp(path);

static void apply_load_policy(gw_machine *dst)
{
    GW_STATE_ROSTER(APPLY_ROW)
    /* video.next_line_tick is EXCLUDED, RESET and never stored: the format
     * derives it as next_line * GW_LINE_TICKS. Derive it after the reset pass so
     * the copy's gw_vdp_advance does not re-process from line 0 and diverge. The
     * source machines are valid, so the multiply cannot overflow. */
    dst->video.next_line_tick = dst->video.next_line * GW_LINE_TICKS;
}

static uint32_t lcg_state = 0x43u;
static uint32_t lcg(void)
{
    lcg_state = lcg_state * 1664525u + 1013904223u;
    return lcg_state >> 8;
}

/* Audio-enabled machine creation, matching tests/api/load_contract.c, so the PCM
 * continuation is observable. The corpus ROMs are heap-sized and gw_load_rom
 * copies them, so the file buffer is freed immediately after the load. */
static gw_machine *load_title(const char *path)
{
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_PAD3, GW_DEVICE_PAD3 }, 22050 };
    gw_machine *m = NULL;
    FILE *file = fopen(path, "rb");
    uint8_t *bytes;
    long length;
    CHECK(file != NULL, "corpus ROM open");
    CHECK(fseek(file, 0, SEEK_END) == 0, "corpus ROM seek");
    length = ftell(file);
    CHECK(length >= (long)GW_MIN_ROM_SIZE, "corpus ROM size");
    CHECK(fseek(file, 0, SEEK_SET) == 0, "corpus ROM rewind");
    bytes = malloc((size_t)length);
    CHECK(bytes != NULL, "corpus ROM buffer");
    CHECK(fread(bytes, 1, (size_t)length, file) == (size_t)length, "corpus ROM read");
    CHECK(fclose(file) == 0, "corpus ROM close");
    CHECK(gw_create(&c, &m) == GW_OK, "corpus machine create");
    CHECK(gw_load_rom(m, bytes, (size_t)length) == GW_OK, "corpus ROM load");
    /* gw_configure_audio_trace is the only writer of audio.trace_capacity; without
     * this call the capacity-preservation assertion would compare 0 to 0. */
    CHECK(gw_configure_audio_trace(m, 64) == GW_OK, "corpus audio trace configure");
    free(bytes);
    return m;
}

/* A policy-applied copy must advertise no field: gw_get_video_field reports EMPTY
 * and has_field/front_width/front_sequence are zero, so stale front pixels can
 * never be read from a restored machine. */
static void expect_empty_video(const gw_machine *m)
{
    gw_video_field f = {0};
    const uint32_t *pixels = NULL;
    f.struct_size = sizeof(f);
    f.version = GW_API_VERSION;
    CHECK(gw_get_video_field(m, &f, &pixels) == GW_ERROR_EMPTY,
          "load policy resets field publication");
}

/* Compare the delivered picture. sequence and dropped are excluded by design, so
 * only the metadata both machines derive from the same absolute field index and
 * the defined width-by-height pixels enter the comparison. */
static void compare_video(const gw_machine *a, const gw_machine *b)
{
    gw_video_field af = {0}, bf = {0};
    const uint32_t *ap = NULL, *bp = NULL;
    af.struct_size = bf.struct_size = sizeof(af);
    af.version = bf.version = GW_API_VERSION;
    CHECK(gw_get_video_field(a, &af, &ap) == GW_OK, "delivered picture a");
    CHECK(gw_get_video_field(b, &bf, &bp) == GW_OK, "delivered picture b");
    CHECK(af.pixel_format == bf.pixel_format && af.width == bf.width &&
          af.height == bf.height && af.pitch_bytes == bf.pitch_bytes &&
          af.start_tick == bf.start_tick && af.end_tick == bf.end_tick,
          "delivered picture metadata");
    for (uint32_t y = 0; y < af.height; ++y)
        CHECK(memcmp((const uint8_t *)ap + (size_t)y * af.pitch_bytes,
                     (const uint8_t *)bp + (size_t)y * bf.pitch_bytes,
                     (size_t)af.width * sizeof(*ap)) == 0,
              "delivered picture pixels");
}

/* Compare the PCM stream. first_index is output-continuation and must match; the
 * loss and clipping counters are excluded and reset by the policy, so they are not
 * compared. */
static void compare_pcm(gw_machine *a, gw_machine *b)
{
    int16_t *aa = malloc(sizeof(int16_t) * 2u * GW_AUDIO_QUEUE_FRAMES);
    int16_t *ba = malloc(sizeof(int16_t) * 2u * GW_AUDIO_QUEUE_FRAMES);
    gw_audio_read_result ar = {0}, br = {0};
    CHECK(aa != NULL && ba != NULL, "PCM buffers");
    ar.struct_size = br.struct_size = sizeof(ar);
    ar.version = br.version = GW_API_VERSION;
    CHECK(gw_audio_read(a, aa, GW_AUDIO_QUEUE_FRAMES, &ar) == GW_OK, "PCM read a");
    CHECK(gw_audio_read(b, ba, GW_AUDIO_QUEUE_FRAMES, &br) == GW_OK, "PCM read b");
    CHECK(ar.produced == br.produced, "PCM produced frames agree");
    CHECK(ar.first_index == br.first_index, "PCM first_index continuation agrees");
    CHECK(memcmp(aa, ba, (size_t)ar.produced * 2u * sizeof(int16_t)) == 0,
          "PCM samples agree");
    free(aa);
    free(ba);
}

static int has_nonzero_byte(const void *p, size_t n)
{
    const uint8_t *bytes = (const uint8_t *)p;
    for (size_t i = 0; i < n; ++i)
        if (bytes[i]) return 1;
    return 0;
}

/* Control 1: zeroing a copied execution row must make the comparator fail and name
 * that row. vdp.sat_cache is the documented re-derivation trap: it is live
 * execution state the renderer draws from, so a wrong exclusion would be silent.
 * The control is itself vacuous if the sampled cache is already zero, so it
 * requires a non-zero byte and advances up to four fields before giving up. */
static void control_sat_cache(const char *path)
{
    gw_machine *source = load_title(path);
    gw_machine *copy;
    const char *diverged;
    /* The independent-game-v2 fixture populates the sprite attribute cache early;
     * Tank Battle's cache stays empty for at least 120 fields, which would make
     * this control vacuous. The target is mid-field inside the first five fields. */
    uint64_t target = 5u * (uint64_t)GW_FIELD_TICKS + 12345u;
    unsigned attempt;
    run(source, target);
    copy = malloc(sizeof(struct gw_machine));
    CHECK(copy != NULL, "sat_cache control copy allocation");
    memcpy(copy, source, sizeof(struct gw_machine));
    apply_load_policy(copy);
    for (attempt = 0; attempt < 4; ++attempt) {
        uint64_t next;
        if (has_nonzero_byte(copy->vdp.sat_cache, sizeof copy->vdp.sat_cache)) break;
        next = source->tick + (uint64_t)GW_FIELD_TICKS;
        run(source, next);
        run(copy, next);
    }
    CHECK(attempt < 4, "control invalid: vdp.sat_cache empty");
    memset(copy->vdp.sat_cache, 0, sizeof copy->vdp.sat_cache);
    diverged = first_divergence(source, copy);
    CHECK(diverged != NULL && strcmp(diverged, "vdp.sat_cache") == 0,
          diverged ? diverged : "sat_cache control did not diverge");
    free(copy);
    gw_destroy(source);
    puts("control ok: vdp.sat_cache divergence is named");
}

/* Control 2: the execution comparator covers cpu.stop_reason, the field STATE-02
 * adds to the digest. */
static void control_stop_reason(const char *path)
{
    gw_machine *source = load_title(path);
    gw_machine *copy;
    const char *diverged;
    run(source, 10u * (uint64_t)GW_FIELD_TICKS + 54321u);
    copy = malloc(sizeof(struct gw_machine));
    CHECK(copy != NULL, "stop_reason control copy allocation");
    memcpy(copy, source, sizeof(struct gw_machine));
    apply_load_policy(copy);
    copy->cpu.stop_reason ^= 1u;
    diverged = first_divergence(source, copy);
    CHECK(diverged != NULL && strcmp(diverged, "cpu.stop_reason") == 0,
          diverged ? diverged : "stop_reason control did not diverge");
    free(copy);
    gw_destroy(source);
    puts("control ok: cpu.stop_reason divergence is named");
}

/* Control 3: two otherwise identical machines that differ only in cpu.stop_reason
 * must hash differently, proving the unconditional digest insertion is observable. */
static void control_digest(const char *path)
{
    gw_machine *a = load_title(path);
    gw_machine *b = load_title(path);
    uint64_t target = 10u * (uint64_t)GW_FIELD_TICKS + 54321u;
    run(a, target);
    run(b, target);
    CHECK(a->tick == b->tick && gw_test_state_digest(a) == gw_test_state_digest(b),
          "digest control baseline");
    a->cpu.stop_reason ^= 1u;
    CHECK(gw_test_state_digest(a) != gw_test_state_digest(b),
          "digest distinguishes cpu.stop_reason");
    gw_destroy(a);
    gw_destroy(b);
    puts("control ok: digest distinguishes cpu.stop_reason");
}

/* Control 4: the ACTIVE_ONLY row. The policy zeroes the inactive buffer, so the
 * comparator must ignore it; zeroing the active buffer must still diverge and
 * name video.buffers. Both halves are needed: the first proves the comparator
 * does not silently compare the whole array, the second proves the row is still
 * compared at all. */
static void control_video_buffers(const char *path)
{
    gw_machine *source = load_title(path);
    gw_machine *copy;
    const char *diverged;
    uint64_t target = 5u * (uint64_t)GW_FIELD_TICKS + 12345u;
    unsigned attempt;
    run(source, target);
    for (attempt = 0; attempt < 4; ++attempt) {
        if (has_nonzero_byte(source->video.buffers[source->video.back ^ 1u],
                             sizeof source->video.buffers[0]))
            break;
        run(source, source->tick + (uint64_t)GW_FIELD_TICKS);
    }
    CHECK(attempt < 4, "control invalid: inactive video buffer is empty");
    copy = malloc(sizeof(struct gw_machine));
    CHECK(copy != NULL, "video buffers control copy allocation");
    memcpy(copy, source, sizeof(struct gw_machine));
    apply_load_policy(copy);
    CHECK(!has_nonzero_byte(copy->video.buffers[copy->video.back ^ 1u],
                            sizeof copy->video.buffers[0]),
          "active-only policy drops the inactive buffer");
    diverged = first_divergence(source, copy);
    CHECK(diverged == NULL, diverged ? diverged : "inactive buffer is not compared");
    memset(copy->video.buffers[copy->video.back], 0, sizeof copy->video.buffers[0]);
    diverged = first_divergence(source, copy);
    CHECK(diverged != NULL && strcmp(diverged, "video.buffers") == 0,
          diverged ? diverged : "video buffers control did not diverge");
    free(copy);
    gw_destroy(source);
    puts("control ok: video.buffers compares only the active buffer");
}

/* Control 5: a differing video.back is itself a named divergence. Without the
 * back-equality check the ACTIVE_ONLY comparator would index each machine by a
 * different selector, so on a static screen it could compare two equal elements
 * and miss the real difference. The control equalises the two copied buffers
 * first, leaving the selector check as the only thing that can catch it. */
static void control_video_back(const char *path)
{
    gw_machine *source = load_title(path);
    gw_machine *copy;
    const char *diverged;
    run(source, 5u * (uint64_t)GW_FIELD_TICKS + 12345u);
    copy = malloc(sizeof(struct gw_machine));
    CHECK(copy != NULL, "video back control copy allocation");
    memcpy(copy, source, sizeof(struct gw_machine));
    apply_load_policy(copy);
    memcpy(copy->video.buffers[copy->video.back ^ 1u],
           copy->video.buffers[copy->video.back],
           sizeof copy->video.buffers[0]);
    copy->video.back ^= 1u;
    diverged = first_divergence(source, copy);
    CHECK(diverged != NULL && strcmp(diverged, "video.buffers") == 0,
          diverged ? diverged : "video back control did not diverge");
    free(copy);
    gw_destroy(source);
    puts("control ok: a differing video.back is a named divergence");
}

int main(int argc, char **argv)
{
    static const unsigned sample_fields[] = { 10u, 30u, 60u };
    CHECK(argc == 4, "usage: state_roster_replay "
          "<phase5-a/game.bin> <phase5-b/game.bin> <independent-game-v2/game.bin>");
    control_sat_cache(argv[3]);
    control_stop_reason(argv[1]);
    control_digest(argv[1]);
    control_video_buffers(argv[3]);
    control_video_back(argv[3]);
    for (size_t title = 0; title < 3; ++title) {
        for (size_t sample = 0; sample < sizeof(sample_fields) / sizeof(sample_fields[0]);
             ++sample) {
            gw_machine *source = load_title(argv[title + 1]);
            uint64_t target = (uint64_t)sample_fields[sample] * (uint64_t)GW_FIELD_TICKS +
                              1u + (uint64_t)(lcg() % (GW_FIELD_TICKS - 1u));
            gw_machine *copy;
            const char *diverged;
            run(source, target);
            copy = malloc(sizeof(struct gw_machine));
            CHECK(copy != NULL, "replay copy allocation");
            memcpy(copy, source, sizeof(struct gw_machine));
            apply_load_policy(copy);
            CHECK(copy->video.has_field == 0 && copy->video.front_sequence == 0 &&
                  copy->video.front_width == 0, "load policy resets field publication");
            CHECK(!has_nonzero_byte(copy->video.buffers[copy->video.back ^ 1u],
                                    sizeof copy->video.buffers[0]),
                  "active-only load drops the inactive buffer");
            expect_empty_video(copy);
            CHECK(source->diagnostic_capacity != 0 && source->audio.trace_capacity != 0,
                  "host-configured capacities are non-zero");
            CHECK(copy->diagnostic_capacity == source->diagnostic_capacity,
                  "diagnostic capacity preserved");
            CHECK(copy->audio.trace_capacity == source->audio.trace_capacity,
                  "audio trace capacity preserved");
            run(source, target + 2u * (uint64_t)GW_FIELD_TICKS);
            run(copy, target + 2u * (uint64_t)GW_FIELD_TICKS);
            CHECK(source->tick == copy->tick, "continuation tick agrees");
            CHECK(source->cpu.stop_reason == copy->cpu.stop_reason,
                  "continuation stop reason agrees");
            diverged = first_divergence(source, copy);
            CHECK(diverged == NULL, diverged ? diverged : "serialized roster rows agree");
            compare_video(source, copy);
            compare_pcm(source, copy);
            free(copy);
            gw_destroy(source);
        }
    }
    puts("state_roster_replay: PASS (sat_cache, stop_reason, digest, video-buffers "
         "and video-back controls, three-title corpus)");
    return 0;
}
