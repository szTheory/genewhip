/* SPDX-License-Identifier: MIT
 * Hooks companion to the serialized replay (PROOF-01 diagnostic).
 *
 * state_replay_equivalence proves equivalence through the public API and cannot
 * say which field diverged when one does. This lane restores the same bytes into
 * a fresh machine and compares it, roster row by roster row, against an
 * independently built expected machine (a copy of the source with the roster's
 * load policy applied). first_divergence names the diverging row, including the
 * header scalars, so a restore defect fails by field rather than by picture.
 *
 * The delivered-picture and PCM comparison adds five per-dimension controls:
 * picture metadata (start_tick), one defined pixel, produced frame count,
 * audio.first_index and one PCM sample. Each flips one side of an otherwise
 * equal comparison and requires the comparator to name that dimension; a
 * control that cannot fire reports `control invalid: <dimension>` and fails the
 * lane rather than passing vacuously.
 *
 * The lane is hooks-only: it reads struct gw_machine internals and walks the
 * roster. It uses a single raster-toy save tick and two continuation fields to
 * stay inside its timeout. No state, ROM or PCM bytes are committed.
 */
#include "contract.h"
#ifdef GW_TEST_HOOKS
#include "internal.h"
#include "state_roster.h"
#endif

#define REPLAY_FIELDS 2u
#define REPLAY_SAVE_FIELD 8u
#define REPLAY_SAVE_OFFSET 12345u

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

    CHECK(file != NULL, "replay ROM open");
    CHECK(fseek(file, 0, SEEK_END) == 0, "replay ROM seek");
    length = ftell(file);
    CHECK(length >= (long)GW_MIN_ROM_SIZE, "replay ROM size");
    CHECK(fseek(file, 0, SEEK_SET) == 0, "replay ROM rewind");
    bytes = malloc((size_t)length);
    CHECK(bytes != NULL, "replay ROM buffer");
    CHECK(fread(bytes, 1, (size_t)length, file) == (size_t)length,
          "replay ROM read");
    CHECK(fclose(file) == 0, "replay ROM close");
    CHECK(gw_create(&c, &m) == GW_OK, "replay machine create");
    CHECK(gw_load_rom(m, bytes, (size_t)length) == GW_OK, "replay ROM load");
    CHECK(gw_configure_audio_trace(m, 64) == GW_OK, "replay audio trace configure");
    free(bytes);
    return m;
}

static void init_load_result(gw_state_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

static uint64_t replay_save_tick(void)
{
    uint64_t tick = (uint64_t)REPLAY_SAVE_FIELD * GW_FIELD_TICKS +
                    REPLAY_SAVE_OFFSET;
    uint64_t within = tick % GW_FIELD_TICKS;
    CHECK(within != 0, "save tick is not a field boundary");
    CHECK(within < (uint64_t)GW_ACTIVE_LINES * GW_LINE_TICKS,
          "save tick is inside the active lines");
    return tick;
}

/* Which roster classes are serialized and therefore compared field by field.
 * Identity (the copied ROM and its digest) and config travel with the copy but
 * are not part of the serialized differential; excluded rows never travel.
 * Copied from tests/api/state_load_contract.c so this lane states the policy
 * independently of the loader it checks. */
#define GW_STATE_SERIALIZED_EXECUTION 1
#define GW_STATE_SERIALIZED_OUTPUT_CONTINUATION 1
#define GW_STATE_SERIALIZED_IDENTITY 0
#define GW_STATE_SERIALIZED_CONFIG 0
#define GW_STATE_SERIALIZED_EXCLUDED 0

/* First serialized roster row whose bytes differ, or NULL when they all agree.
 * ACTIVE_ONLY compares only the element selected by video.back, and both sides
 * must agree on that selector first. The header scalars are compared explicitly
 * (never the ROM pointer) so a header divergence is also named. */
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
    /* The header carries these; rom_size and rom_digest are IDENTITY rows and the
     * ROM pointer is an allocation, not state, so compare the scalars explicitly. */
    if (a->rom_size != b->rom_size || a->rom_digest != b->rom_digest ||
        a->tick != b->tick ||
        a->video.front_sequence != b->video.front_sequence)
        return "header";
    return NULL;
}

/* The roster's load policy, matching src/state.c's state_apply: excluded content
 * is reset or cleared, per-run scratch is cleared, everything else is carried
 * forward, and video.next_line_tick is derived last. */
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

/* A delivered picture and PCM stream captured into owned storage, so one
 * dimension can be flipped and compared without draining a live machine twice. */
typedef struct delivered {
    uint32_t pixel_format;
    uint32_t width;
    uint32_t height;
    uint32_t pitch_bytes;
    uint64_t start_tick;
    uint64_t end_tick;
    uint32_t *pixels; /* width * height, tightly packed */
    uint32_t pcm_produced;
    uint64_t pcm_first_index;
    int16_t *pcm; /* produced * 2 interleaved samples, capacity GW_AUDIO_QUEUE_FRAMES+1 */
} delivered;

static void capture(gw_machine *m, delivered *d)
{
    gw_video_field f = {0};
    const uint32_t *pixels = NULL;
    gw_audio_read_result ar = {0};
    int16_t *tmp;

    memset(d, 0, sizeof(*d));
    f.struct_size = sizeof(f);
    f.version = GW_API_VERSION;
    CHECK(gw_get_video_field(m, &f, &pixels) == GW_OK, "capture picture");
    d->pixel_format = f.pixel_format;
    d->width = f.width;
    d->height = f.height;
    d->pitch_bytes = f.pitch_bytes;
    d->start_tick = f.start_tick;
    d->end_tick = f.end_tick;
    d->pixels = malloc((size_t)f.width * f.height * sizeof(uint32_t));
    CHECK(d->pixels != NULL, "capture pixel buffer");
    for (uint32_t y = 0; y < f.height; ++y)
        memcpy(d->pixels + (size_t)y * f.width,
               (const uint8_t *)pixels + (size_t)y * f.pitch_bytes,
               (size_t)f.width * sizeof(uint32_t));

    ar.struct_size = sizeof(ar);
    ar.version = GW_API_VERSION;
    d->pcm = malloc(sizeof(int16_t) * 2u * (GW_AUDIO_QUEUE_FRAMES + 1u));
    CHECK(d->pcm != NULL, "capture PCM buffer");
    tmp = malloc(sizeof(int16_t) * 2u * GW_AUDIO_QUEUE_FRAMES);
    CHECK(tmp != NULL, "capture PCM read buffer");
    CHECK(gw_audio_read(m, tmp, GW_AUDIO_QUEUE_FRAMES, &ar) == GW_OK,
          "capture audio read");
    d->pcm_produced = ar.produced;
    d->pcm_first_index = ar.first_index;
    memcpy(d->pcm, tmp, (size_t)ar.produced * 2u * sizeof(int16_t));
    free(tmp);
}

/* The first differing delivered dimension, or NULL when both agree. Metadata is
 * checked before pixels so a tick or geometry change is named distinctly. */
static const char *compare_delivered(const delivered *a, const delivered *b)
{
    if (a->pixel_format != b->pixel_format || a->width != b->width ||
        a->height != b->height || a->pitch_bytes != b->pitch_bytes ||
        a->start_tick != b->start_tick || a->end_tick != b->end_tick)
        return "picture.metadata";
    if (memcmp(a->pixels, b->pixels,
               (size_t)a->width * a->height * sizeof(uint32_t)) != 0)
        return "picture.pixels";
    if (a->pcm_produced != b->pcm_produced)
        return "pcm.produced";
    if (a->pcm_first_index != b->pcm_first_index)
        return "pcm.first_index";
    if (memcmp(a->pcm, b->pcm,
               (size_t)a->pcm_produced * 2u * sizeof(int16_t)) != 0)
        return "pcm.samples";
    return NULL;
}

static void require_named(const char *got, const char *token, const char *name)
{
    CHECK(got != NULL && strcmp(got, token) == 0,
          got ? got : name);
}

/* Control 1: picture metadata. start_tick is derived from the absolute field
 * index, so flipping it must be named before any pixel is examined. */
static void control_metadata(delivered *a, const delivered *b)
{
    uint64_t saved = a->start_tick;
    a->start_tick = saved ^ 1u;
    require_named(compare_delivered(a, b), "picture.metadata",
                  "picture metadata control did not diverge");
    a->start_tick = saved;
    puts("control ok: picture metadata divergence is named");
}

/* Control 2: one defined pixel. */
static void control_pixel(delivered *a, const delivered *b)
{
    uint32_t saved;
    CHECK(a->width > 0 && a->height > 0, "control invalid: picture pixel");
    saved = a->pixels[0];
    a->pixels[0] = saved ^ UINT32_C(0xFFFFFFFF);
    require_named(compare_delivered(a, b), "picture.pixels",
                  "picture pixel control did not diverge");
    a->pixels[0] = saved;
    puts("control ok: picture pixel divergence is named");
}

/* Control 3: produced frame count. The buffer carries capacity+1 frames, so the
 * +1 cannot overrun even when the capture is full; produced is checked before
 * any sample is read. */
static void control_produced(delivered *a, const delivered *b)
{
    uint32_t saved = a->pcm_produced;
    a->pcm_produced = saved + 1u;
    require_named(compare_delivered(a, b), "pcm.produced",
                  "pcm produced control did not diverge");
    a->pcm_produced = saved;
    puts("control ok: pcm produced divergence is named");
}

/* Control 4: audio.first_index continuation. */
static void control_first_index(delivered *a, const delivered *b)
{
    uint64_t saved = a->pcm_first_index;
    a->pcm_first_index = saved ^ 1u;
    require_named(compare_delivered(a, b), "pcm.first_index",
                  "pcm first_index control did not diverge");
    a->pcm_first_index = saved;
    puts("control ok: pcm first_index divergence is named");
}

/* Control 5: one PCM sample. A silent capture cannot exercise this dimension, so
 * it reports control invalid rather than passing. */
static void control_sample(delivered *a, const delivered *b)
{
    int16_t saved;
    CHECK(a->pcm_produced > 0, "control invalid: pcm sample");
    saved = a->pcm[0];
    a->pcm[0] = (int16_t)(saved ^ (int16_t)0x7fff);
    require_named(compare_delivered(a, b), "pcm.samples",
                  "pcm sample control did not diverge");
    a->pcm[0] = saved;
    puts("control ok: pcm sample divergence is named");
}

int main(int argc, char **argv)
{
    gw_machine *source;
    gw_machine *restored;
    gw_machine *expected;
    uint8_t *buffer;
    gw_state_load_result r;
    uint64_t tick;
    const char *diverged;
    delivered a, b;

    CHECK(argc == 2, "usage: state_replay_roster <raster-toy/toy.bin>");

    source = load_title(argv[1]);
    tick = replay_save_tick();
    run(source, tick);

    buffer = malloc(GW_STATE_SIZE);
    CHECK(buffer != NULL, "state buffer");
    CHECK(state_save_and_validate(source, buffer) == (size_t)GW_STATE_SIZE,
          "save validates against its own bytes");

    /* Expected post-load machine: a copy of the source with the roster's load
     * policy applied. The copy shares the source's ROM, so the source is kept
     * alive until the copy is freed. */
    expected = malloc(sizeof(struct gw_machine));
    CHECK(expected != NULL, "expected machine allocation");
    memcpy(expected, source, sizeof(struct gw_machine));
    apply_load_policy(expected);

    restored = load_title(argv[1]);
    init_load_result(&r);
    CHECK(gw_set_state_data(restored, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "restore into a fresh same-config machine");
    CHECK(r.reason == GW_STATE_REASON_NONE, "restore reason NONE");
    diverged = first_divergence(restored, expected);
    CHECK(diverged == NULL,
          diverged ? diverged : "restored machine matches the load policy");
    free(buffer);

    /* Two continuation fields on both, then compare the delivered picture and
     * PCM stream dimension by dimension. */
    for (unsigned i = 1; i <= REPLAY_FIELDS; ++i) {
        uint64_t target = tick + (uint64_t)i * GW_FIELD_TICKS;
        run_field(restored, target);
        run_field(expected, target);
    }
    capture(restored, &a);
    capture(expected, &b);
    diverged = compare_delivered(&a, &b);
    CHECK(diverged == NULL,
          diverged ? diverged : "delivered pictures and PCM agree");

    control_metadata(&a, &b);
    control_pixel(&a, &b);
    control_produced(&a, &b);
    control_first_index(&a, &b);
    control_sample(&a, &b);

    free(a.pixels);
    free(a.pcm);
    free(b.pixels);
    free(b.pcm);
    free(expected);
    gw_destroy(restored);
    gw_destroy(source);
    puts("state_replay_roster: PASS (restored machine matches the load policy "
         "field by field; metadata, pixel, produced, first_index and sample "
         "controls fire)");
    return 0;
}
