/* SPDX-License-Identifier: MIT
 * Public-API serialized replay equivalence (PROOF-01, PROOF-03, PROOF-06).
 *
 * One machine saves its state at a computed tick; a second machine with the
 * identical config and ROM bytes restores those bytes through
 * gw_set_state_data. Both then step by whole fields and must deliver the same N
 * published pictures and the same PCM stream. The comparison is the public API
 * only (gw_get_video_field, gw_audio_read, gw_set_state_data), so this lane
 * registers unconditionally and proves the acceptance path in the hooks-off
 * production build.
 *
 * PROOF-01: the original raster-toy row. A computed mid-field tick is saved and
 * restored; the continuation matches, and a fresh cold session's picture must
 * differ from the restored continuation (`control invalid` otherwise).
 *
 * PROOF-03: five awkward save points on the committed state-stress ROM
 * (fixtures/state-stress/state-stress.bin, genewhip-state-stress-v1). Each row
 * asserts the live internal predicate BEFORE it saves, so the save point is not
 * a convenient one: mid-field (an active line is rendering), mid-fill DMA
 * (mode FILL, remaining > 0), mid-copy DMA (mode COPY, remaining > 0), mid-FIFO
 * (fifo_count > 0) and mid-HINT (hint_scheduled == 1, hint_tick > tick). A
 * predicate that misses after its bounded retry exits `control invalid:
 * <condition>`, never a pass. There is deliberately no mid-68k-DMA row: that
 * transfer completes synchronously inside one write (src/vdp.c).
 *
 * PROOF-06: a fixed-seed (0x46) differential soak over the three-title corpus
 * (fixtures/phase5-a, phase5-b, independent-game-v2). A fixed number of cases
 * per title save at random interior mid-field ticks and compare two continuation
 * fields of pictures and PCM; at least one title's fresh-session control must
 * diverge, else `control invalid: soak fresh control did not diverge`.
 *
 * The comparator starts at the first publish after the save, never at the save
 * tick: a load resets video.has_field/front_width/front_sequence, so
 * gw_get_video_field reports GW_ERROR_EMPTY until the restored machine publishes
 * its next field. The absolute field index is re-derived from the restored
 * video.next_line, so both machines publish the same start_tick/end_tick and the
 * verbatim comparator applies.
 *
 * The fill clobbers nearly all VRAM (a recorded fixture limitation), so only the
 * mid-field row asserts a non-uniform picture; the clobbered rows still have to
 * match because both sessions read the identical clobbered VRAM.
 *
 * No state, ROM or PCM bytes are committed; the saved bytes live in a heap
 * buffer freed before exit.
 */
#include "contract.h"
/* internal.h compiles in both lanes and exposes the serialized fields the
 * PROOF-03 predicates read (vdp.dma.mode/remaining, vdp.fifo_count,
 * vdp.hint_scheduled/hint_tick, video.next_line). The acceptance path is not
 * gated on GW_TEST_HOOKS. */
#include "../../src/internal.h"

/* The base PROOF-01 acceptance row compares eight published pictures, as 46-01
 * specified; the stress rows and the soak need only two continuation fields to
 * show that an in-flight condition restores, and the soak's breadth comes from
 * its case denominator rather than its per-case depth. */
#define REPLAY_FIELDS_BASE 8u
#define REPLAY_FIELDS 2u
#define REPLAY_SAVE_FIELD 8u
#define REPLAY_SAVE_OFFSET 12345u

#define SOAK_SEED 0x46u
#define SOAK_CASES_PER_TITLE 6u
#define SOAK_TITLES 3u
#define SOAK_DENOMINATOR (SOAK_CASES_PER_TITLE * SOAK_TITLES)

#define ROW_NON_UNIFORM (1u << 0)
#define ROW_FRESH_CONTROL (1u << 1)
#define ROW_QUIET (1u << 2)

typedef struct row_result {
    unsigned pictures;
    unsigned non_uniform;
    uint64_t pcm_frames;
    uint64_t tick;
    int fresh_diverged;
} row_result;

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

/* Every predicate also requires the machine did not stop on an unsupported
 * instruction, address or state: a stopped machine would serialize a settled
 * snapshot rather than an in-flight one. */
static int machine_running(const gw_machine *m)
{
    return !gw_stop_is_unsupported(m->cpu.stop_reason);
}

/* PROOF-03 mid-field: an interior tick inside the active-line span, and the
 * renderer is between line 0 and the end of the active lines. video.next_line is
 * an absolute line index, so reduce it to the line inside the current field. */
static int pred_mid_field(const gw_machine *m)
{
    uint64_t within = m->tick % GW_FIELD_TICKS;
    uint64_t field_line = m->video.next_line % GW_LINES_PER_FIELD;
    return within != 0 &&
           within < (uint64_t)GW_ACTIVE_LINES * GW_LINE_TICKS &&
           field_line >= 1 &&
           field_line < GW_ACTIVE_LINES &&
           machine_running(m);
}

/* PROOF-03 mid-fill: a VRAM fill DMA is in flight with bytes left. */
static int pred_mid_fill(const gw_machine *m)
{
    return m->vdp.dma.mode == GW_VDP_DMA_FILL && m->vdp.dma.remaining > 0 &&
           machine_running(m);
}

/* PROOF-03 mid-copy: a VRAM copy DMA is in flight with bytes left. */
static int pred_mid_copy(const gw_machine *m)
{
    return m->vdp.dma.mode == GW_VDP_DMA_COPY && m->vdp.dma.remaining > 0 &&
           machine_running(m);
}

/* PROOF-03 mid-FIFO: the write FIFO holds at least one uncommitted word. */
static int pred_mid_fifo(const gw_machine *m)
{
    return m->vdp.fifo_count > 0 && machine_running(m);
}

/* PROOF-03 mid-HINT: a HINT is scheduled and not yet due. */
static int pred_mid_hint(const gw_machine *m)
{
    return m->vdp.hint_scheduled == 1 && m->vdp.hint_tick > m->tick &&
           machine_running(m);
}

/* PROOF-03 mid-HINT restore oracle: the restored machine's in-flight HINT fields
 * must equal the source's. The picture/PCM comparator cannot observe a dropped
 * hint_tick because the stress ROM's HINT handler only increments a work-RAM
 * counter that is neither rendered nor sounded, so this asserts the serialized
 * fields the save must carry. Added to the picture/PCM comparison, never instead
 * of it. */
static void check_restored_hint(const gw_machine *source, const gw_machine *dest)
{
    CHECK(dest->vdp.hint_scheduled == source->vdp.hint_scheduled,
          "restored hint_scheduled equals the source");
    CHECK(dest->vdp.hint_tick == source->vdp.hint_tick,
          "restored hint_tick equals the source");
}

/* PROOF-03 mid-FIFO restore oracle: the restored machine's FIFO count and entries
 * must equal the source's. The FIFO phase writes to an unused VRAM address, so a
 * dropped FIFO restore changes neither picture nor PCM; this asserts the
 * serialized FIFO directly. Added to the picture/PCM comparison, never instead of
 * it. */
static void check_restored_fifo(const gw_machine *source, const gw_machine *dest)
{
    CHECK(dest->vdp.fifo_count == source->vdp.fifo_count,
          "restored fifo_count equals the source");
    CHECK(memcmp(dest->vdp.fifo, source->vdp.fifo, sizeof source->vdp.fifo) == 0,
          "restored FIFO entries equal the source");
}

/* PROOF-06 soak: an interior tick that is neither a field nor a line boundary.
 * The sampler places every target 100 ticks into a line, so the deterministic
 * instruction overshoot cannot land on either boundary either. */
static int pred_soak(const gw_machine *m)
{
    uint64_t within = m->tick % GW_FIELD_TICKS;
    return within != 0 && within % GW_LINE_TICKS != 0 && machine_running(m);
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

/* One save/restore/compare row. A fresh source machine runs to save_tick (plus
 * `attempt * retry_spacing` on each of `retries` fresh attempts); the predicate
 * is asserted on the live machine BEFORE anything is saved. A predicate that
 * never holds exits `control invalid: <condition>`. The row then saves, validates
 * the bytes against their own writer, restores into a fresh same-config machine,
 * and compares REPLAY_FIELDS published pictures and the PCM stream after each.
 * `post_restore`, when set, additionally asserts in-flight fields immediately
 * after the restore, before any continuation runs.
 *
 * `retries` is 1 for a fixed window and 4 for the FIFO row, whose interior is
 * retried at GW_LINE_TICKS spacing with a freshly created machine each time; the
 * predicate is never weakened to make an attempt pass. */
static row_result replay_row(const char *path, uint64_t save_tick,
                             const char *condition,
                             int (*predicate)(const gw_machine *),
                             void (*post_restore)(const gw_machine *,
                                                  const gw_machine *),
                             uint64_t retry_spacing, unsigned retries,
                             unsigned flags, unsigned fields)
{
    row_result result;
    gw_machine *source;
    gw_machine *dest;
    uint8_t *state;
    gw_state_load_result r;
    uint64_t actual;
    unsigned attempt;
    char message[96];

    memset(&result, 0, sizeof result);

    source = load_title(path);
    for (attempt = 0;; ++attempt) {
        run(source, save_tick + (uint64_t)attempt * retry_spacing);
        if (predicate(source)) break;
        if (attempt + 1u >= retries) {
            snprintf(message, sizeof message, "control invalid: %s", condition);
            CHECK(0, message);
        }
        gw_destroy(source);
        source = load_title(path);
    }
    actual = source->tick;
    result.tick = actual;
    /* has_field, not front_sequence: field 0's publish sets front_sequence to 0
     * (it is the field index), and the state-stress mid-field row saves while
     * only field 0 has been published. */
    CHECK(source->video.has_field > 0,
          "source published a field before the save");

    /* One line per row naming the condition, the actual tick and the predicate
     * values that held, so a later reader can see the window was real. */
    if (!(flags & ROW_QUIET))
        printf("stress ok: %s at tick %llu (dma.mode=%u dma.remaining=%u "
               "fifo=%u hint_scheduled=%u hint_tick=%llu next_line=%llu)\n",
               condition, (unsigned long long)actual,
               (unsigned)source->vdp.dma.mode,
               (unsigned)source->vdp.dma.remaining,
               (unsigned)source->vdp.fifo_count,
               (unsigned)source->vdp.hint_scheduled,
               (unsigned long long)source->vdp.hint_tick,
               (unsigned long long)source->video.next_line);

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

    dest = load_title(path);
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
    /* Assert the row's in-flight fields immediately after the restore, before any
     * continuation, so a dropped serialized field is caught even when the
     * picture/PCM oracle cannot observe it. */
    if (post_restore != NULL)
        post_restore(source, dest);

    for (unsigned i = 0; i < fields; ++i) {
        uint64_t target = actual + (uint64_t)(i + 1u) * GW_FIELD_TICKS;
        run_field(source, target);
        run_field(dest, target);
        compare_video(source, dest);
        ++result.pictures;
        if (flags & ROW_NON_UNIFORM)
            result.non_uniform += (unsigned)picture_non_uniform(dest);
        result.pcm_frames += compare_pcm(source, dest);
    }
    CHECK(result.pictures == fields,
          "compared exactly the requested published field count");
    CHECK(result.pcm_frames > 0, "compared a non-empty PCM stream");

    if (flags & ROW_FRESH_CONTROL) {
        /* A cold machine that never loaded the bytes and is not advanced to the
         * save tick publishes fields 1..REPLAY_FIELDS from tick 0 while the
         * restored machine continues into a later field range, so their animation
         * phases differ. The pixels must differ; if they do not, the control is
         * invalid, never a pass. */
        gw_machine *fresh = load_title(path);
        for (unsigned i = 0; i < fields; ++i)
            run_field(fresh, (uint64_t)(i + 1u) * GW_FIELD_TICKS);
        result.fresh_diverged = pictures_differ(dest, fresh);
        gw_destroy(fresh);
    }

    free(state);
    gw_destroy(dest);
    gw_destroy(source);
    return result;
}

static uint32_t lcg_state = SOAK_SEED;
static uint32_t lcg(void)
{
    lcg_state = lcg_state * 1664525u + 1013904223u;
    return lcg_state >> 8;
}

int main(int argc, char **argv)
{
    row_result r;
    unsigned soak_cases = 0;
    unsigned soak_pictures = 0;
    uint64_t soak_pcm = 0;
    unsigned soak_fresh_diverged = 0;

    CHECK(argc == 6,
          "usage: state_replay_equivalence <raster-toy> <state-stress> "
          "<corpus-a> <corpus-b> <corpus-c>");

    /* PROOF-01: the original raster-toy row, now the shared replay_row path. */
    r = replay_row(argv[1], replay_save_tick(), "mid-field",
                   pred_mid_field, NULL, 0u, 1u, ROW_NON_UNIFORM | ROW_FRESH_CONTROL, REPLAY_FIELDS_BASE);
    CHECK(r.non_uniform > 0, "mid-field picture is non-uniform");
    CHECK(r.fresh_diverged, "control invalid: fresh session did not diverge");

    /* PROOF-03: five awkward save points on the committed state-stress ROM. The
     * ticks are the measured windows from 46-02, not the plan's estimates. */
    r = replay_row(argv[2],
                   1u * (uint64_t)GW_FIELD_TICKS + 50u * GW_LINE_TICKS + 100u,
                   "mid-field", pred_mid_field, NULL, 0u, 1u, ROW_NON_UNIFORM, REPLAY_FIELDS);
    CHECK(r.non_uniform > 0, "mid-field stress picture is non-uniform");
    replay_row(argv[2],
               4u * (uint64_t)GW_FIELD_TICKS + 50u * GW_LINE_TICKS + 100u,
               "mid-fill DMA", pred_mid_fill, NULL, 0u, 1u, 0u, REPLAY_FIELDS);
    replay_row(argv[2],
               24u * (uint64_t)GW_FIELD_TICKS + 50u * GW_LINE_TICKS + 100u,
               "mid-copy DMA", pred_mid_copy, NULL, 0u, 1u, 0u, REPLAY_FIELDS);
    replay_row(argv[2],
               48u * (uint64_t)GW_FIELD_TICKS + 50u * GW_LINE_TICKS + 100u,
               "mid-FIFO", pred_mid_fifo, check_restored_fifo, GW_LINE_TICKS, 4u, 0u, REPLAY_FIELDS);
    replay_row(argv[2],
               40u * (uint64_t)GW_FIELD_TICKS + 100u * GW_LINE_TICKS + 100u,
               "mid-HINT", pred_mid_hint, check_restored_hint, 0u, 1u, 0u, REPLAY_FIELDS);

    /* PROOF-06: fixed-seed differential soak over the three-title corpus. Each
     * case samples a random field and a random line, then saves 100 ticks into
     * that line so the deterministic instruction overshoot cannot touch a line or
     * field boundary (the flagged unverified edge). */
    lcg_state = SOAK_SEED;
    for (unsigned title = 0; title < SOAK_TITLES; ++title) {
        const char *path = argv[3 + title];
        for (unsigned c = 0; c < SOAK_CASES_PER_TITLE; ++c) {
            uint64_t field = 1u + (uint64_t)(lcg() % 80u);
            uint64_t line = (uint64_t)(lcg() % (GW_FIELD_TICKS / GW_LINE_TICKS));
            uint64_t save_tick = field * (uint64_t)GW_FIELD_TICKS +
                                 line * GW_LINE_TICKS + 100u;
            r = replay_row(path, save_tick, "soak", pred_soak, NULL, 0u, 1u, ROW_QUIET, REPLAY_FIELDS);
            ++soak_cases;
            soak_pictures += r.pictures;
            soak_pcm += r.pcm_frames;
        }
    }
    CHECK(soak_cases == SOAK_DENOMINATOR, "fixed non-zero soak denominator");
    CHECK(soak_pictures == SOAK_DENOMINATOR * REPLAY_FIELDS,
          "every soak case compared its continuation fields");
    CHECK(soak_pcm > 0, "the soak compared a non-empty PCM stream");

    /* One fresh-session control per title; at least one must diverge, so a
     * comparator that compares nothing cannot pass the soak. The control saves
     * at a deeper field than the soak's early rows: the corpus titles can still
     * be on a static boot screen at field 1, so a cold machine's first fields
     * would match the continuation and prove nothing. Field 60 is well past boot
     * on all three, while a cold machine's fields 0..REPLAY_FIELDS stay early. */
    for (unsigned title = 0; title < SOAK_TITLES; ++title) {
        r = replay_row(argv[3 + title],
                       60u * (uint64_t)GW_FIELD_TICKS +
                           50u * GW_LINE_TICKS + 100u,
                       "soak fresh control", pred_soak, NULL, 0u, 1u,
                       ROW_QUIET | ROW_FRESH_CONTROL, REPLAY_FIELDS);
        soak_fresh_diverged += (unsigned)r.fresh_diverged;
        printf("soak fresh control: title %u diverged=%d\n", title,
               r.fresh_diverged);
    }
    CHECK(soak_fresh_diverged > 0,
          "control invalid: soak fresh control did not diverge");

    printf("soak ok: %u cases, %u pictures, %llu PCM frames; %u of %u fresh "
           "controls diverged\n",
           soak_cases, soak_pictures, (unsigned long long)soak_pcm,
           soak_fresh_diverged, (unsigned)SOAK_TITLES);
    puts("state_replay_equivalence: PASS (five stress rows and the seeded soak "
         "continue identically; fresh-session controls diverge)");
    return 0;
}
