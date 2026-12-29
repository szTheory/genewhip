/* SPDX-License-Identifier: MIT
 * Public-API save/restore probe for a downloaded SDK; v12_sdk_restore.py builds
 * and drives it. It includes only the installed public header.
 *
 *   sdk_restore save    <image> <auto|U|J|E> <state-file>
 *   sdk_restore restore <image> <auto|U|J|E> <state-file>
 *   sdk_restore restore-skip <image> <auto|U|J|E> <state-file>
 *   sdk_restore refuse <image> <auto|U|J|E> <state-file> <flip-offset|->
 *
 * save runs four fields, writes the state and runs four more. restore creates a
 * fresh machine, runs nine fields, confirms that its state differs from the
 * file, loads the file and runs four fields. Every field must stop with
 * GW_STOP_FIELD_COMPLETE. Output is one JSON object per line; the lines that
 * start with "field" for fields 4 onwards are the trace the driver compares.
 * Both end with a digest of the whole serialized machine, which the driver also
 * compares: these fixtures draw and often sound the same from field to field,
 * so the trace alone says little about what was restored.
 *
 * restore-skip is the negative control: the same process without the load, so
 * its trace and final state must differ. refuse offers a state the machine must not accept
 * (optionally with the low bit of one body byte flipped) and reports the status,
 * the typed reason and whether the serialized machine stayed byte-identical.
 */
#include <genewhip/genewhip.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AUDIO_RATE_HZ UINT32_C(48000)
#define SAVE_AFTER_FIELDS 4u
#define TRACE_FIELDS 4u
#define FRESH_FIELDS 9u
#define PEEK_AFTER_FIELDS 3u
#define REFUSE_AFTER_FIELDS 2u
#define STATE_HEADER_SIZE 64ul
#define FNV_OFFSET UINT64_C(14695981039346656037)
#define FNV_PRIME UINT64_C(1099511628211)

static int16_t audio_frames[2u * GW_AUDIO_QUEUE_FRAMES];

static void die(const char *what)
{
    fprintf(stderr, "sdk_restore: %s\n", what);
    exit(2);
}

static uint64_t fnv1a64(uint64_t hash, const void *bytes, size_t size)
{
    const unsigned char *at = bytes;
    size_t i;

    for (i = 0; i < size; ++i) {
        hash = (hash ^ at[i]) * FNV_PRIME;
    }
    return hash;
}

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    uint8_t *bytes;
    long length;

    if (file == NULL || fseek(file, 0, SEEK_END) != 0) {
        die("cannot open input");
    }
    length = ftell(file);
    if (length <= 0 || fseek(file, 0, SEEK_SET) != 0) {
        die("cannot size input");
    }
    bytes = malloc((size_t)length);
    if (bytes == NULL || fread(bytes, 1, (size_t)length, file) != (size_t)length) {
        die("cannot read input");
    }
    if (fclose(file) != 0) {
        die("cannot close input");
    }
    *size = (size_t)length;
    return bytes;
}

static void write_file(const char *path, const void *bytes, size_t size)
{
    FILE *file = fopen(path, "wb");

    if (file == NULL || fwrite(bytes, 1, size, file) != size || fclose(file) != 0) {
        die("cannot write output");
    }
}

static uint32_t parse_profile(const char *name)
{
    if (strcmp(name, "auto") == 0) {
        return GW_PROFILE_AUTO;
    }
    if (strcmp(name, "U") == 0) {
        return GW_PROFILE_VA3_NTSC_U;
    }
    if (strcmp(name, "J") == 0) {
        return GW_PROFILE_VA3_NTSC_J;
    }
    if (strcmp(name, "E") == 0) {
        return GW_PROFILE_VA3_PAL_E;
    }
    die("unknown profile");
    return 0;
}

static gw_machine *open_machine(const char *image, uint32_t profile,
                                gw_timing_info *timing)
{
    gw_config config;
    gw_machine *machine = NULL;
    size_t size = 0;
    uint8_t *bytes = read_file(image, &size);

    memset(&config, 0, sizeof(config));
    config.struct_size = sizeof(config);
    config.version = GW_API_VERSION;
    config.profile = profile;
    config.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    config.port_device[0] = GW_DEVICE_PAD3;
    config.port_device[1] = GW_DEVICE_PAD3;
    config.audio_rate_hz = AUDIO_RATE_HZ;
    if (gw_api_version() != GW_API_VERSION) {
        die("header and library API versions differ");
    }
    if (gw_create(&config, &machine) != GW_OK) {
        die("create refused");
    }
    if (gw_load_rom(machine, bytes, size) != GW_OK) {
        die("load refused");
    }
    free(bytes);
    memset(timing, 0, sizeof(*timing));
    timing->struct_size = sizeof(*timing);
    timing->version = GW_API_VERSION;
    if (gw_get_timing(machine, timing) != GW_OK || timing->ready != 1u) {
        die("timing unavailable");
    }
    return machine;
}

/* Run field k (counted from cold init) and, when asked, print what it produced. */
static void run_field(gw_machine *machine, const gw_timing_info *timing,
                      unsigned k, int print)
{
    gw_run_result run;
    gw_video_field video;
    gw_audio_read_result audio;
    const uint32_t *pixels = NULL;
    uint64_t video_hash = FNV_OFFSET;
    uint64_t audio_hash = FNV_OFFSET;
    uint32_t y;

    memset(&run, 0, sizeof(run));
    run.struct_size = sizeof(run);
    run.version = GW_API_VERSION;
    if (gw_run_until(machine, (uint64_t)(k + 2u) * timing->field_ticks, &run) != GW_OK) {
        die("run refused");
    }
    if (run.stop_reason != GW_STOP_FIELD_COMPLETE) {
        die("run did not stop at a completed field");
    }
    memset(&video, 0, sizeof(video));
    video.struct_size = sizeof(video);
    video.version = GW_API_VERSION;
    if (gw_get_video_field(machine, &video, &pixels) != GW_OK) {
        die("no video field");
    }
    video_hash = fnv1a64(video_hash, &video.width, sizeof(video.width));
    video_hash = fnv1a64(video_hash, &video.height, sizeof(video.height));
    for (y = 0; y < video.height; ++y) {
        video_hash = fnv1a64(video_hash,
                             (const unsigned char *)pixels + (size_t)y * video.pitch_bytes,
                             (size_t)video.width * sizeof(uint32_t));
    }
    memset(&audio, 0, sizeof(audio));
    audio.struct_size = sizeof(audio);
    audio.version = GW_API_VERSION;
    if (gw_audio_read(machine, audio_frames, GW_AUDIO_QUEUE_FRAMES, &audio) != GW_OK ||
        audio.lost != 0) {
        die("audio read failed or lost frames");
    }
    audio_hash = fnv1a64(audio_hash, audio_frames,
                         (size_t)audio.produced * 2u * sizeof(int16_t));
    if (print) {
        printf("{\"field\":%u,\"end_tick\":%" PRIu64
               ",\"video_fnv1a64\":\"%016" PRIx64 "\",\"audio_frames\":%" PRIu32
               ",\"audio_fnv1a64\":\"%016" PRIx64 "\",\"first_pixel\":\"%06" PRIx32 "\"}\n",
               k, video.end_tick, video_hash, audio.produced, audio_hash,
               pixels[0] & UINT32_C(0x00ffffff));
    }
}

static void print_timing(const gw_timing_info *timing)
{
    printf("{\"timing\":{\"profile\":%" PRIu32 ",\"master_hz\":%" PRIu64
           ",\"lines_per_field\":%" PRIu32 ",\"field_ticks\":%" PRIu32 "}}\n",
           timing->profile, timing->master_hz, timing->lines_per_field,
           timing->field_ticks);
}

/* Work RAM 0xff0000 at the documented sampling point: three whole field periods
 * after cold init, where gw_headless --fields 3 stops. That is past the third
 * vertical blank, so the guest has counted three fields; at the third field's
 * own publish boundary it has not yet. A second machine takes the sample, so the
 * traced one is not disturbed. */
static void print_peek(const char *image, uint32_t profile)
{
    gw_timing_info timing;
    gw_machine *machine = open_machine(image, profile, &timing);
    gw_run_result run;
    uint8_t bytes[4];

    memset(&run, 0, sizeof(run));
    run.struct_size = sizeof(run);
    run.version = GW_API_VERSION;
    run.flags = GW_RUN_CONTINUE_PAST_FIELD;
    if (gw_run_until(machine, (uint64_t)PEEK_AFTER_FIELDS * timing.field_ticks,
                     &run) != GW_OK || run.stop_reason != GW_STOP_TARGET) {
        die("run to the peek point failed");
    }
    if (gw_peek_memory(machine, UINT32_C(0xff0000), bytes, sizeof(bytes)) != GW_OK) {
        die("peek refused");
    }
    printf("{\"peek\":\"%02x%02x%02x%02x\"}\n", (unsigned)bytes[0],
           (unsigned)bytes[1], (unsigned)bytes[2], (unsigned)bytes[3]);
    gw_destroy(machine);
}

static uint8_t *copy_state(const gw_machine *machine, size_t *size)
{
    gw_state_result result;
    uint32_t capacity = 0;
    uint8_t *state;

    if (gw_get_state_size(machine, &capacity) != GW_OK || capacity == 0u) {
        die("state size unavailable");
    }
    state = malloc(capacity);
    if (state == NULL) {
        die("out of memory");
    }
    memset(&result, 0, sizeof(result));
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    if (gw_get_state_data(machine, state, capacity, &result) != GW_OK) {
        die("state save refused");
    }
    *size = capacity;
    return state;
}

static void print_state_digest(const gw_machine *machine)
{
    size_t size = 0;
    uint8_t *state = copy_state(machine, &size);

    printf("{\"state_fnv1a64\":\"%016" PRIx64 "\"}\n",
           fnv1a64(FNV_OFFSET, state, size));
    free(state);
}

static void run_save(const char *image, uint32_t profile, const char *path)
{
    gw_timing_info timing;
    gw_machine *machine = open_machine(image, profile, &timing);
    uint8_t *state;
    size_t size = 0;
    unsigned k;

    print_timing(&timing);
    print_peek(image, profile);
    for (k = 0; k < SAVE_AFTER_FIELDS; ++k) {
        run_field(machine, &timing, k, 1);
    }
    state = copy_state(machine, &size);
    write_file(path, state, size);
    free(state);
    for (k = SAVE_AFTER_FIELDS; k < SAVE_AFTER_FIELDS + TRACE_FIELDS; ++k) {
        run_field(machine, &timing, k, 1);
    }
    print_state_digest(machine);
    gw_destroy(machine);
}

static void run_restore(const char *image, uint32_t profile, const char *path,
                        int load)
{
    gw_timing_info timing;
    gw_machine *machine = open_machine(image, profile, &timing);
    gw_state_load_result loaded;
    uint8_t *saved;
    uint8_t *fresh;
    size_t saved_size = 0;
    size_t fresh_size = 0;
    unsigned first = SAVE_AFTER_FIELDS;
    unsigned k;

    for (k = 0; k < FRESH_FIELDS; ++k) {
        run_field(machine, &timing, k, 0);
    }
    saved = read_file(path, &saved_size);
    fresh = copy_state(machine, &fresh_size);
    if (fresh_size == saved_size && memcmp(fresh, saved, saved_size) == 0) {
        die("the fresh machine already matches the saved state");
    }
    free(fresh);
    if (load) {
        memset(&loaded, 0, sizeof(loaded));
        loaded.struct_size = sizeof(loaded);
        loaded.version = GW_API_VERSION;
        if (gw_set_state_data(machine, saved, saved_size, &loaded) != GW_OK) {
            die("state load refused");
        }
    } else {
        first = FRESH_FIELDS;
    }
    free(saved);
    for (k = first; k < first + TRACE_FIELDS; ++k) {
        run_field(machine, &timing, k, 1);
    }
    print_state_digest(machine);
    gw_destroy(machine);
}

static void run_refuse(const char *image, uint32_t profile, const char *path,
                       const char *flip)
{
    gw_timing_info timing;
    gw_machine *machine = open_machine(image, profile, &timing);
    gw_state_load_result loaded;
    gw_status status;
    uint8_t *offered;
    uint8_t *before;
    uint8_t *after;
    size_t offered_size = 0;
    size_t before_size = 0;
    size_t after_size = 0;
    unsigned k;

    for (k = 0; k < REFUSE_AFTER_FIELDS; ++k) {
        run_field(machine, &timing, k, 0);
    }
    offered = read_file(path, &offered_size);
    if (strcmp(flip, "-") != 0) {
        char *end = NULL;
        unsigned long offset = strtoul(flip, &end, 10);

        if (*flip == '\0' || *end != '\0' || offset < STATE_HEADER_SIZE ||
            offset >= offered_size) {
            die("flip offset is not a body byte");
        }
        offered[offset] = (uint8_t)(offered[offset] ^ 1u);
    }
    before = copy_state(machine, &before_size);
    memset(&loaded, 0, sizeof(loaded));
    loaded.struct_size = sizeof(loaded);
    loaded.version = GW_API_VERSION;
    status = gw_set_state_data(machine, offered, offered_size, &loaded);
    if (status != loaded.status) {
        die("returned status and result status differ");
    }
    after = copy_state(machine, &after_size);
    printf("{\"status\":%" PRIu32 ",\"reason\":%" PRIu32 ",\"machine_unchanged\":%s}\n",
           status, loaded.reason,
           before_size == after_size && memcmp(before, after, before_size) == 0
               ? "true" : "false");
    free(offered);
    free(before);
    free(after);
    gw_destroy(machine);
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "save") == 0) {
        run_save(argv[2], parse_profile(argv[3]), argv[4]);
    } else if (argc == 5 && strcmp(argv[1], "restore") == 0) {
        run_restore(argv[2], parse_profile(argv[3]), argv[4], 1);
    } else if (argc == 5 && strcmp(argv[1], "restore-skip") == 0) {
        run_restore(argv[2], parse_profile(argv[3]), argv[4], 0);
    } else if (argc == 6 && strcmp(argv[1], "refuse") == 0) {
        run_refuse(argv[2], parse_profile(argv[3]), argv[4], argv[5]);
    } else {
        die("usage: sdk_restore save|restore|restore-skip|refuse "
            "<image> <auto|U|J|E> <state-file> [flip-offset|-]");
    }
    return fflush(stdout) == 0 ? 0 : 2;
}
