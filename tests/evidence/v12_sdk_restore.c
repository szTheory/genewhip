/* SPDX-License-Identifier: MIT
 * Public-API save/restore probe for a downloaded SDK; v12_sdk_restore.py builds
 * and drives it. It includes only the installed public header.
 *
 *   sdk_restore save    <image> <auto|U|J|E> <state-file>
 *   sdk_restore restore <image> <auto|U|J|E> <state-file>
 *
 * save runs four fields, writes the state and runs four more. restore creates a
 * fresh machine, runs nine fields, confirms that its state differs from the
 * file, loads the file and runs four fields. Every field must stop with
 * GW_STOP_FIELD_COMPLETE. Output is one JSON object per line; the lines that
 * start with "field" for fields 4 onwards are the trace the driver compares.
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

static void print_peek(const gw_machine *machine)
{
    uint8_t bytes[4];

    if (gw_peek_memory(machine, UINT32_C(0xff0000), bytes, sizeof(bytes)) != GW_OK) {
        die("peek refused");
    }
    printf("{\"peek\":\"%02x%02x%02x%02x\"}\n", (unsigned)bytes[0],
           (unsigned)bytes[1], (unsigned)bytes[2], (unsigned)bytes[3]);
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

static void run_save(const char *image, uint32_t profile, const char *path)
{
    gw_timing_info timing;
    gw_machine *machine = open_machine(image, profile, &timing);
    uint8_t *state;
    size_t size = 0;
    unsigned k;

    print_timing(&timing);
    for (k = 0; k < SAVE_AFTER_FIELDS; ++k) {
        run_field(machine, &timing, k, 1);
        if (k + 1u == PEEK_AFTER_FIELDS) {
            print_peek(machine);
        }
    }
    state = copy_state(machine, &size);
    write_file(path, state, size);
    free(state);
    for (k = SAVE_AFTER_FIELDS; k < SAVE_AFTER_FIELDS + TRACE_FIELDS; ++k) {
        run_field(machine, &timing, k, 1);
    }
    gw_destroy(machine);
}

static void run_restore(const char *image, uint32_t profile, const char *path)
{
    gw_timing_info timing;
    gw_machine *machine = open_machine(image, profile, &timing);
    gw_state_load_result loaded;
    uint8_t *saved;
    uint8_t *fresh;
    size_t saved_size = 0;
    size_t fresh_size = 0;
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
    memset(&loaded, 0, sizeof(loaded));
    loaded.struct_size = sizeof(loaded);
    loaded.version = GW_API_VERSION;
    if (gw_set_state_data(machine, saved, saved_size, &loaded) != GW_OK) {
        die("state load refused");
    }
    free(saved);
    for (k = SAVE_AFTER_FIELDS; k < SAVE_AFTER_FIELDS + TRACE_FIELDS; ++k) {
        run_field(machine, &timing, k, 1);
    }
    gw_destroy(machine);
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        die("usage: sdk_restore save|restore <image> <auto|U|J|E> <state-file>");
    }
    if (strcmp(argv[1], "save") == 0) {
        run_save(argv[2], parse_profile(argv[3]), argv[4]);
    } else if (strcmp(argv[1], "restore") == 0) {
        run_restore(argv[2], parse_profile(argv[3]), argv[4]);
    } else {
        die("unknown mode");
    }
    return fflush(stdout) == 0 ? 0 : 2;
}
