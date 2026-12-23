/* SPDX-License-Identifier: MIT
 * Public-API serialized replay equivalence (PROOF-01).
 *
 * One machine saves its state at a computed mid-field tick; a second machine with
 * the identical config and ROM bytes restores those bytes through
 * gw_set_state_data. Both then step by whole fields and must deliver the same N
 * published pictures and the same PCM stream. The comparison is the public API
 * only (gw_get_video_field, gw_audio_read, gw_set_state_data), so this lane
 * registers unconditionally and proves the acceptance path in the hooks-off
 * production build.
 *
 * The comparator starts at the first publish after the save, never at the save
 * tick: a load resets video.has_field/front_width/front_sequence, so
 * gw_get_video_field reports GW_ERROR_EMPTY until the restored machine publishes
 * its next field. The absolute field index is re-derived from the restored
 * video.next_line, so both machines publish the same start_tick/end_tick and the
 * verbatim comparator applies.
 *
 * The fresh-session control advances a cold, never-loaded machine the same N
 * fields from tick 0 and requires its pixels to differ from the restored
 * continuation with the tick metadata excluded. A non-divergence fails by name
 * (`control invalid: fresh session did not diverge`), so a comparator that
 * compares nothing cannot pass. The pictures/pcm/non-uniform counters keep the
 * control and the positive path from being vacuous on a static or silent fixture.
 *
 * Fixture: fixtures/raster-toy/toy.bin (MIT, byte-frozen). No state, ROM or PCM
 * bytes are committed; the saved bytes live in a heap buffer freed before exit.
 */
#include "contract.h"
/* internal.h compiles in both lanes and exposes video.next_line, which the
 * mid-field predicate reads. The acceptance path is not gated on GW_TEST_HOOKS. */
#include "../../src/internal.h"

#define REPLAY_FIELDS 8u
#define REPLAY_SAVE_FIELD 8u
#define REPLAY_SAVE_OFFSET 12345u

static gw_config replay_config(void)
{
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_PAD3, GW_DEVICE_PAD3 }, 22050 };
    return c;
}

/* Audio-enabled machine creation, matching tests/api/state_roster_replay.c. Both
 * machines are built from the same config and the same committed file, so the
 * config- and ROM-identity gates cannot refuse a legitimate restore. */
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

/* A computed mid-field tick: strictly inside a field, inside the active-line
 * span, so the save is neither a field boundary nor a blanking point. */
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

/* Compare the PCM stream and return the frames compared, so the caller can prove
 * the stream was non-empty. first_index is output-continuation and must match;
 * the loss and clipping counters are excluded and reset by the load, so they are
 * not compared. */
static uint32_t compare_pcm(gw_machine *a, gw_machine *b)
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
    return ar.produced;
}

/* A picture is non-uniform when at least one defined pixel differs from the
 * first. On a static or solid fixture this is false, which keeps the positive
 * path's non_uniform_pictures assertion from passing as 0 == 0. */
static int picture_non_uniform(const gw_machine *m)
{
    gw_video_field f = {0};
    const uint32_t *pixels = NULL;
    uint32_t first;
    f.struct_size = sizeof(f);
    f.version = GW_API_VERSION;
    CHECK(gw_get_video_field(m, &f, &pixels) == GW_OK, "non-uniform picture probe");
    first = pixels[0];
    for (uint32_t y = 0; y < f.height; ++y) {
        const uint32_t *row = (const uint32_t *)((const uint8_t *)pixels +
                                                 (size_t)y * f.pitch_bytes);
        for (uint32_t x = 0; x < f.width; ++x)
            if (row[x] != first) return 1;
    }
    return 0;
}

/* The fresh-session control's comparator: it deliberately omits start_tick and
 * end_tick (which would encode the animation-phase difference) and compares only
 * the picture format and the defined pixels. Returns 1 when the two pictures
 * differ, 0 when they are identical. */
static int pictures_differ(const gw_machine *a, const gw_machine *b)
{
    gw_video_field af = {0}, bf = {0};
    const uint32_t *ap = NULL, *bp = NULL;
    af.struct_size = bf.struct_size = sizeof(af);
    af.version = bf.version = GW_API_VERSION;
    CHECK(gw_get_video_field(a, &af, &ap) == GW_OK, "control picture a");
    CHECK(gw_get_video_field(b, &bf, &bp) == GW_OK, "control picture b");
    if (af.pixel_format != bf.pixel_format || af.width != bf.width ||
        af.height != bf.height || af.pitch_bytes != bf.pitch_bytes)
        return 1;
    for (uint32_t y = 0; y < af.height; ++y)
        if (memcmp((const uint8_t *)ap + (size_t)y * af.pitch_bytes,
                   (const uint8_t *)bp + (size_t)y * bf.pitch_bytes,
                   (size_t)af.width * sizeof(*ap)) != 0)
            return 1;
    return 0;
}

int main(int argc, char **argv)
{
    gw_machine *source;
    gw_machine *dest;
    gw_machine *fresh;
    uint8_t *state;
    gw_state_load_result r;
    uint64_t tick;
    unsigned pictures_compared = 0;
    unsigned non_uniform_pictures = 0;
    uint64_t pcm_frames_compared = 0;

    CHECK(argc == 2, "usage: state_replay_equivalence <raster-toy/toy.bin>");

    source = load_title(argv[1]);
    tick = replay_save_tick();
    run(source, tick);
    CHECK(source->video.front_sequence > 0, "source published a field before the save");
    {
        /* Advance audio.first_index through a read so the restored non-zero
         * equality cannot pass as 0 == 0 (as the loader contract's happy path
         * does). Both machines drain identically after the restore. */
        gw_audio_read_result ar = {0};
        int16_t pcm[2 * 64];
        ar.struct_size = sizeof(ar);
        ar.version = GW_API_VERSION;
        CHECK(gw_audio_read(source, pcm, 64, &ar) == GW_OK,
              "source audio read before the save");
        CHECK(source->audio.first_index > 0,
              "source audio first index advanced before the save");
    }

    state = malloc(GW_STATE_SIZE);
    CHECK(state != NULL, "state buffer");
    CHECK(state_save_and_validate(source, state) == (size_t)GW_STATE_SIZE,
          "save validates against its own bytes");

    dest = load_title(argv[1]);
    init_load_result(&r);
    CHECK(gw_set_state_data(dest, state, GW_STATE_SIZE, &r) == GW_OK,
          "restore into a fresh same-config machine");
    CHECK(r.status == GW_OK, "result status GW_OK");
    CHECK(r.reason == GW_STATE_REASON_NONE, "result reason NONE");
    CHECK(r.flags == 0, "result flags zero");
    CHECK(r.emulated_tick == source->tick && r.emulated_tick != 0,
          "result emulated_tick equals the restored non-zero tick");
    CHECK(r.audio_first_index == source->audio.first_index &&
          r.audio_first_index > 0,
          "result audio_first_index equals the restored non-zero source index");
    CHECK(dest->video.has_field == 0 && dest->video.front_sequence == 0 &&
          dest->video.front_width == 0,
          "restored machine has published no field yet");
    {
        gw_video_field f = {0};
        const uint32_t *pixels = NULL;
        f.struct_size = sizeof(f);
        f.version = GW_API_VERSION;
        CHECK(gw_get_video_field(dest, &f, &pixels) == GW_ERROR_EMPTY,
              "restored machine reports EMPTY until its first publish");
    }

    for (unsigned i = 0; i < REPLAY_FIELDS; ++i) {
        uint64_t target = tick + (uint64_t)(i + 1u) * GW_FIELD_TICKS;
        run_field(source, target);
        run_field(dest, target);
        compare_video(source, dest);
        ++pictures_compared;
        non_uniform_pictures += (unsigned)picture_non_uniform(dest);
        pcm_frames_compared += compare_pcm(source, dest);
    }
    CHECK(pictures_compared == REPLAY_FIELDS,
          "compared exactly the requested published field count");
    CHECK(pcm_frames_compared > 0, "compared a non-empty PCM stream");
    CHECK(non_uniform_pictures > 0, "at least one compared picture is non-uniform");

    /* Fresh-session control: a cold machine that never loaded the bytes and is
     * not advanced to the save tick. It publishes fields 1..8 from tick 0 while
     * the restored machine continues into fields 9..16, so their animation
     * phases differ. The pixels must differ; if they do not, the control is
     * invalid, never a pass. */
    fresh = load_title(argv[1]);
    for (unsigned i = 0; i < REPLAY_FIELDS; ++i)
        run_field(fresh, (uint64_t)(i + 1u) * GW_FIELD_TICKS);
    CHECK(pictures_differ(dest, fresh),
          "control invalid: fresh session did not diverge");

    free(state);
    gw_destroy(fresh);
    gw_destroy(dest);
    gw_destroy(source);
    puts("state_replay_equivalence: PASS (8 published pictures and a non-empty "
         "PCM stream equal between a restored machine and the straight "
         "continuation; fresh-session control diverges)");
    return 0;
}
