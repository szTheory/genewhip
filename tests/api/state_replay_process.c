/* SPDX-License-Identifier: MIT
 * Cross-process state replay helper (PROOF-02).
 *
 * A test-only CLI with no test hooks: one process serializes a computed mid-field
 * state to a caller-supplied path and prints the eight-field transcript that
 * follows the save; a second, independent process restores those exact bytes and
 * prints the same transcript. The Python driver compares the two transcripts line
 * for line, so the state is proven to cross a real process boundary.
 *
 * Modes (each prints JSON lines to stdout and nothing else):
 *   --constants
 *       One line with the public enum values the driver must not hardcode.
 *   --emit <rom> <tick> <state-out>
 *       Run to exactly <tick> with GW_RUN_CONTINUE_PAST_FIELD (the zero-flag
 *       field-stop mode stops at the first field end at/after the target and
 *       cannot reach a mid-field tick), save the validated bytes, write exactly
 *       GW_STATE_SIZE bytes to <state-out>, then continue eight whole fields.
 *   --consume <rom> <state-in>
 *       Create the same machine, serialize its pre-call bytes, read <state-in>,
 *       call gw_set_state_data, serialize the post-call bytes, print
 *       dest_unchanged (1 when the two serializations are identical), and on
 *       success continue eight whole fields.
 *   --emit-pointer <rom> <tick> <state-out>
 *       As --emit, but overwrite the eight rom_digest bytes with the ROM pointer
 *       and repair the CRC. This deliberately invalid identity must be refused by
 *       the loader at GW_STATE_REASON_ROM_IDENTITY.
 *
 * gw_state_write is called directly only for --emit-pointer (deliberately
 * invalid) and for the --consume pre/post serialization; --emit goes through the
 * shared state_save_and_validate helper. The helper writes only to the path it is
 * given and prints repository-relative names, process addresses and digests,
 * never home paths, ROM bytes or PCM bytes.
 */
#include "contract.h"
#include "../../src/internal.h"
#include "../../src/state.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define REPLAY_FIELDS 8u
#define FNV_OFFSET UINT64_C(0xcbf29ce484222325)
#define FNV_PRIME UINT64_C(0x100000001b3)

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

/* Independent little-endian 64-bit helpers, copied from state_load_fuzz.c; the
 * independent implementation is the point. --emit-pointer writes the ROM pointer
 * into the rom_digest field through put_le64. */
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

/* ---- Machines ------------------------------------------------------------ */

static gw_config replay_config(void)
{
    gw_config c = { .struct_size = sizeof(c), .version = GW_API_VERSION,
        .profile = GW_PROFILE_VA3_NTSC_U, .reset_policy = GW_RESET_DETERMINISTIC_ZERO,
        .diagnostics = 1, .port_device = { GW_DEVICE_PAD3, GW_DEVICE_PAD3 },
        .audio_rate_hz = 22050 };
    return c;
}

/* Audio-enabled machine creation, matching tests/api/state_replay_equivalence.c.
 * Both processes load the same committed fixture with the same config, so the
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
    free(bytes);
    return m;
}

static gw_machine *load_profile_title(const char *path, uint32_t profile)
{
    gw_config c = replay_config();
    c.profile = profile;
    c.audio_rate_hz = 48000;
    gw_machine *m = NULL;
    FILE *file = fopen(path, "rb");
    uint8_t *bytes;
    long length;
    CHECK(file != NULL, "profile replay ROM open");
    CHECK(fseek(file, 0, SEEK_END) == 0, "profile replay ROM seek");
    length = ftell(file);
    CHECK(length >= (long)GW_MIN_ROM_SIZE && length <= (long)GW_MAX_ROM_SIZE,
          "profile replay ROM size is bounded");
    CHECK(fseek(file, 0, SEEK_SET) == 0, "profile replay ROM rewind");
    bytes = malloc((size_t)length);
    CHECK(bytes != NULL, "profile replay ROM buffer");
    CHECK(fread(bytes, 1, (size_t)length, file) == (size_t)length,
          "profile replay ROM read");
    CHECK(fclose(file) == 0, "profile replay ROM close");
    c.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
    CHECK(gw_create(&c, &m) == GW_OK,
          "profile replay machine create with explicit SRAM profile");
    CHECK(gw_load_rom(m, bytes, (size_t)length) == GW_OK,
          "profile replay explicit profile load");
    free(bytes);
    return m;
}

static void init_load_result(gw_state_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

/* ---- Canonical transcript ------------------------------------------------ */

static uint64_t fnv1a64(uint64_t hash, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        hash ^= (uint64_t)p[i];
        hash *= FNV_PRIME;
    }
    return hash;
}

/* Hash only the defined width-by-height pixels, so the excluded counters and the
 * padding past the defined width never enter the transcript. */
static uint64_t hash_pixels(const gw_video_field *f, const uint32_t *pixels)
{
    uint64_t hash = FNV_OFFSET;
    for (uint32_t y = 0; y < f->height; ++y)
        hash = fnv1a64(hash,
                       (const uint8_t *)pixels + (size_t)y * f->pitch_bytes,
                       (size_t)f->width * sizeof(uint32_t));
    return hash;
}

/* Hash only the produced interleaved stereo frames. */
static uint64_t hash_pcm(const int16_t *frames, uint32_t produced)
{
    return fnv1a64(FNV_OFFSET, (const uint8_t *)frames,
                   (size_t)produced * 2u * sizeof(int16_t));
}

/* Continue `count` whole fields with zero-flag field stops and print one
 * canonical line per field. The targets are anchored at the machine's tick at
 * entry, so both processes compute the same field ends from the same restored
 * tick. Returns the number of field lines printed. */
static unsigned emit_field_lines(gw_machine *m, unsigned count)
{
    uint64_t base = m->tick;
    int16_t *pcm = malloc(sizeof(int16_t) * 2u * GW_AUDIO_QUEUE_FRAMES);
    unsigned printed = 0;

    CHECK(pcm != NULL, "transcript PCM buffer");
    for (unsigned i = 0; i < count; ++i) {
        gw_video_field f = {0};
        const uint32_t *pixels = NULL;
        gw_audio_read_result ar = {0};
        uint64_t target = base + (uint64_t)(i + 1u) * GW_FIELD_TICKS;

        run_field(m, target);
        f.struct_size = sizeof(f);
        f.version = GW_API_VERSION;
        CHECK(gw_get_video_field(m, &f, &pixels) == GW_OK, "field picture");
        ar.struct_size = sizeof(ar);
        ar.version = GW_API_VERSION;
        CHECK(gw_audio_read(m, pcm, GW_AUDIO_QUEUE_FRAMES, &ar) == GW_OK,
              "field PCM");
        printf("{\"field\":%u,\"start_tick\":%" PRIu64 ",\"end_tick\":%" PRIu64
               ",\"width\":%u,\"height\":%u,\"pitch\":%u,\"pixels\":\"%016" PRIx64
               "\",\"produced\":%u,\"first_index\":%" PRIu64 ",\"pcm\":\"%016"
               PRIx64 "\"}\n",
               i, f.start_tick, f.end_tick, f.width, f.height, f.pitch_bytes,
               hash_pixels(&f, pixels), ar.produced, ar.first_index,
               hash_pcm(pcm, ar.produced));
        ++printed;
    }
    free(pcm);
    return printed;
}

static void print_summary(const char *mode, const gw_machine *m, unsigned fields,
                          uint32_t status, uint32_t reason, int dest_unchanged)
{
    printf("{\"summary\":1,\"mode\":\"%s\",\"machine\":\"0x%" PRIxPTR
           "\",\"rom\":\"0x%" PRIxPTR "\",\"tick\":%" PRIu64 ",\"fields\":%u,"
           "\"status\":%u,\"reason\":%u,\"dest_unchanged\":%d}\n",
           mode, (uintptr_t)(const void *)m, (uintptr_t)(const void *)m->rom,
           m->tick, fields, (unsigned)status, (unsigned)reason, dest_unchanged);
}

/* ---- File helpers -------------------------------------------------------- */

static void write_state_file(const char *path, const uint8_t *bytes)
{
    FILE *file = fopen(path, "wb");

    CHECK(file != NULL, "state file create");
    CHECK(fwrite(bytes, 1, GW_STATE_SIZE, file) == (size_t)GW_STATE_SIZE,
          "state file write");
    CHECK(fclose(file) == 0, "state file close");
}

static uint8_t *read_state_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *bytes;

    CHECK(file != NULL, "state file open");
    CHECK(fseek(file, 0, SEEK_END) == 0, "state file seek");
    length = ftell(file);
    CHECK(length == (long)GW_STATE_SIZE, "state file size");
    CHECK(fseek(file, 0, SEEK_SET) == 0, "state file rewind");
    bytes = malloc((size_t)length);
    CHECK(bytes != NULL, "state file buffer");
    CHECK(fread(bytes, 1, (size_t)length, file) == (size_t)length,
          "state file read");
    CHECK(fclose(file) == 0, "state file close");
    *size = (size_t)length;
    return bytes;
}

/* Run to exactly `tick` with the run-to-target flag. The zero-flag field-stop
 * mode would stop at the first field end at/after the target, so it cannot reach
 * a mid-field tick. */
static void run_to_tick(gw_machine *m, uint64_t tick)
{
    gw_run_result r;

    memset(&r, 0, sizeof r);
    r.struct_size = sizeof r;
    r.version = GW_API_VERSION;
    r.flags = GW_RUN_CONTINUE_PAST_FIELD;
    CHECK(gw_run_until(m, tick, &r) == GW_OK, "run to the requested tick");
}

/* ---- Modes --------------------------------------------------------------- */

static int mode_constants(void)
{
    printf("{\"constants\":1,\"error_state\":%u,\"error_argument\":%u,"
           "\"reason_none\":%u,\"reason_rom_identity\":%u}\n",
           (unsigned)GW_ERROR_STATE, (unsigned)GW_ERROR_ARGUMENT,
           (unsigned)GW_STATE_REASON_NONE,
           (unsigned)GW_STATE_REASON_ROM_IDENTITY);
    return 0;
}

static int mode_emit(const char *rom, uint64_t tick, const char *state_out)
{
    gw_machine *m = load_title(rom);
    gw_machine *scratch;
    gw_state_load_result r;
    uint8_t *state = malloc(GW_STATE_SIZE);
    unsigned fields;

    CHECK(state != NULL, "emit state buffer");
    run_to_tick(m, tick);
    CHECK(state_save_and_validate(m, state) == (size_t)GW_STATE_SIZE,
          "emit save validates against its own bytes");
    write_state_file(state_out, state);
    /* Report the real load status of the bytes just written, not a literal, so
     * the driver's status and reason assertions can fail rather than pass
     * vacuously. */
    scratch = load_title(rom);
    init_load_result(&r);
    CHECK(gw_set_state_data(scratch, state, GW_STATE_SIZE, &r) == GW_OK,
          "emit state loads back");
    gw_destroy(scratch);
    free(state);
    fields = emit_field_lines(m, REPLAY_FIELDS);
    print_summary("emit", m, fields, (uint32_t)r.status, r.reason, 0);
    gw_destroy(m);
    return 0;
}

static int mode_consume(const char *rom, const char *state_in)
{
    gw_machine *m = load_title(rom);
    uint8_t *pre = malloc(GW_STATE_SIZE);
    uint8_t *post = malloc(GW_STATE_SIZE);
    uint8_t *bytes;
    size_t size = 0;
    gw_state_load_result r;
    gw_status status;
    int dest_unchanged;
    unsigned fields = 0;

    CHECK(pre != NULL && post != NULL, "consume serialization buffers");
    CHECK(gw_state_write(m, pre) == (size_t)GW_STATE_SIZE,
          "consume pre-call serialization");
    bytes = read_state_file(state_in, &size);
    init_load_result(&r);
    status = gw_set_state_data(m, bytes, size, &r);
    CHECK(gw_state_write(m, post) == (size_t)GW_STATE_SIZE,
          "consume post-call serialization");
    dest_unchanged = memcmp(pre, post, GW_STATE_SIZE) == 0;
    free(bytes);
    free(post);
    free(pre);
    if (status == GW_OK)
        fields = emit_field_lines(m, REPLAY_FIELDS);
    print_summary("consume", m, fields, (uint32_t)status, r.reason,
                  dest_unchanged);
    gw_destroy(m);
    return 0;
}

static int mode_emit_pointer(const char *rom, uint64_t tick, const char *state_out)
{
    gw_machine *m = load_title(rom);
    uint8_t *state = malloc(GW_STATE_SIZE);
    uint64_t pointer;

    CHECK(state != NULL, "pointer state buffer");
    run_to_tick(m, tick);
    CHECK(gw_state_write(m, state) == (size_t)GW_STATE_SIZE,
          "pointer base write");
    pointer = (uint64_t)(uintptr_t)m->rom;
    put_le64(state + GW_STATE_OFF_ROM_DIGEST, pointer);
    patch_crc(state);
    /* Prove the pointer was actually written, not a coincidentally valid digest. */
    CHECK(get_le64(state + GW_STATE_OFF_ROM_DIGEST) == pointer,
          "pointer identity written little-endian");
    write_state_file(state_out, state);
    free(state);
    print_summary("emit-pointer", m, 0, GW_OK, GW_STATE_REASON_NONE, 0);
    gw_destroy(m);
    return 0;
}

static void profile_event(gw_machine *m, uint64_t tick, uint32_t mask)
{
    gw_event event = {0};
    event.struct_size = sizeof(event);
    event.version = GW_API_VERSION;
    event.tick = tick;
    event.type = GW_EVENT_PAD_STATE;
    event.port = 0;
    event.mask = mask;
    CHECK(gw_schedule_event(m, &event) == GW_OK, "profile input event queued");
}

static void write_bytes(const char *path, const void *bytes, size_t size)
{
    FILE *file = fopen(path, "wb");
    CHECK(file != NULL, "profile artifact create");
    CHECK(fwrite(bytes, 1, size, file) == size, "profile artifact write");
    CHECK(fclose(file) == 0, "profile artifact close");
}

static void write_pixels(const char *path, const gw_video_field *field,
                         const uint32_t *pixels)
{
    FILE *file = fopen(path, "wb");
    CHECK(file != NULL, "defined pixel artifact create");
    for (uint32_t y = 0; y < field->height; ++y)
        CHECK(fwrite((const uint8_t *)pixels + (size_t)y * field->pitch_bytes,
                     sizeof(uint32_t), field->width, file) == field->width,
              "defined pixel row write");
    CHECK(fclose(file) == 0, "defined pixel artifact close");
}

static uint64_t hash_bytes(const void *data, size_t size)
{
    return fnv1a64(FNV_OFFSET, (const uint8_t *)data, size);
}

static gw_audio_read_result read_audio(gw_machine *m, const char *path)
{
    int16_t *pcm = malloc(sizeof(int16_t) * 2u * GW_AUDIO_QUEUE_FRAMES);
    gw_audio_read_result ar = {0};
    CHECK(pcm != NULL, "profile PCM buffer");
    ar.struct_size = sizeof(ar);
    ar.version = GW_API_VERSION;
    CHECK(gw_audio_read(m, pcm, GW_AUDIO_QUEUE_FRAMES, &ar) == GW_OK,
          "profile PCM read");
    write_bytes(path, pcm, (size_t)ar.produced * 2u * sizeof(int16_t));
    printf("{\"audio\":1,\"produced\":%u,\"first_index\":%" PRIu64
           ",\"lost\":%" PRIu64 ",\"clipped\":%" PRIu64
           ",\"pcm\":\"%016" PRIx64 "\"}\n", ar.produced,
           ar.first_index, ar.lost, ar.clipped,
           hash_bytes(pcm, (size_t)ar.produced * 2u * sizeof(int16_t)));
    free(pcm);
    return ar;
}

static uint32_t profile_for_name(const char *name)
{
    if (strcmp(name, "E") == 0) return GW_PROFILE_VA3_PAL_E;
    if (strcmp(name, "U") == 0) return GW_PROFILE_VA3_NTSC_U;
    CHECK(0, "profile is exactly E or U");
    return 0;
}

static gw_run_result profile_run(gw_machine *m, uint64_t target, int field_stop)
{
    gw_run_result r = {0};
    r.struct_size = sizeof(r);
    r.version = GW_API_VERSION;
    if (!field_stop) r.flags = GW_RUN_CONTINUE_PAST_FIELD;
    CHECK(gw_run_until(m, target, &r) == GW_OK, "profile run reaches target");
    return r;
}

static void profile_guest_words(gw_machine *m, uint16_t *position, uint16_t *latch)
{
    uint8_t bytes[4];
    CHECK(gw_peek_memory(m, UINT32_C(0x00ff0002), bytes, sizeof(bytes)) == GW_OK,
          "read guest-visible position and action latch");
    *position = (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
    *latch = (uint16_t)(((uint16_t)bytes[2] << 8) | bytes[3]);
}

static size_t profile_pixel_state_offset(void)
{
    size_t cursor = GW_STATE_HEADER_SIZE;
    size_t pixel_offset = 0;
#define PROFILE_OFFSET_ROW(path, klass, disp, kind) do { \
    if (strcmp(#path, "video.buffers") == 0) pixel_offset = cursor; \
    cursor += GW_STATE_SIZE_##klass(path, disp, kind); \
} while (0);
    GW_STATE_ROSTER(PROFILE_OFFSET_ROW)
#undef PROFILE_OFFSET_ROW
    CHECK(cursor == GW_STATE_SIZE && pixel_offset >= GW_STATE_HEADER_SIZE,
          "pixel byte span is derived from the canonical roster");
    return pixel_offset;
}

static void artifact_path(char *path, size_t capacity, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int written = vsnprintf(path, capacity, format, args);
    va_end(args);
    CHECK(written >= 0 && (size_t)written < capacity, "profile artifact path fits");
}

static int mode_profile(const char *mode, const char *rom, const char *profile_name,
                        const char *checkpoint, const char *state_path,
                        const char *artifact_dir)
{
    const uint32_t profile = profile_for_name(profile_name);
    const int emit = strcmp(mode, "emit") == 0;
    const int mid = strcmp(checkpoint, "mid") == 0;
    gw_machine *m = load_profile_title(rom, profile);
    gw_timing_info timing = { .struct_size = sizeof(timing), .version = GW_API_VERSION };
    gw_save_info save_info = { .struct_size = sizeof(save_info), .version = GW_API_VERSION };
    uint8_t source_sram[GW_SAVE_SIZE_8K], destination_sram[GW_SAVE_SIZE_8K];
    uint8_t readback[GW_SAVE_SIZE_8K];
    uint8_t *state = malloc(GW_STATE_SIZE);
    uint64_t period, checkpoint_tick, pending_tick;
    uint32_t saved_queue_count = 0;
    uint64_t saved_first_index = 0;
    unsigned drained = 0;
    char path[1024];
    CHECK(strlen(artifact_dir) < sizeof(path) - sizeof("/destination-inactive.bin"),
          "profile artifact directory fits");

    CHECK(state != NULL, "profile state allocation");
    CHECK(gw_get_timing(m, &timing) == GW_OK && timing.ready == 1u &&
          timing.profile == profile && timing.line_ticks == 3420u,
          "explicit profile timing ready");
    if (profile == GW_PROFILE_VA3_PAL_E)
        CHECK(timing.lines_per_field == 313u && timing.field_ticks == 1070460u &&
              timing.master_hz == UINT64_C(53203424), "explicit E timing literals");
    else
        CHECK(timing.lines_per_field == 262u && timing.field_ticks == 896040u &&
              timing.master_hz == UINT64_C(53693175), "explicit U timing literals");
    period = timing.field_ticks;
    checkpoint_tick = 8u * period + (mid ? UINT64_C(12345) : 0u);
    CHECK(gw_get_save_info(m, &save_info) == GW_OK &&
          save_info.profile == GW_SAVE_PROFILE_SRAM_8K_16BIT &&
          save_info.size == GW_SAVE_SIZE_8K, "public SRAM identity");

    for (uint32_t i = 0; i < GW_SAVE_SIZE_8K; ++i)
        source_sram[i] = (uint8_t)((i * 29u + 17u) & 0xffu);
    if (emit) {
        CHECK(gw_set_save_data(m, &save_info, source_sram,
                               sizeof(source_sram)) == GW_OK,
              "seed nonzero source SRAM through public API");
        profile_event(m, period, GW_BUTTON_START);
        profile_event(m, 2u * period, 0);
        profile_event(m, 4u * period, GW_BUTTON_B);
        profile_event(m, 6u * period, 0);
    } else {
        for (uint32_t i = 0; i < GW_SAVE_SIZE_8K; ++i)
            destination_sram[i] = (uint8_t)((i * 11u + 203u) & 0xffu);
        CHECK(gw_set_save_data(m, &save_info, destination_sram,
                               sizeof(destination_sram)) == GW_OK,
              "seed distinct destination SRAM through public API");
        {
            gw_video_field empty = { .struct_size = sizeof(empty), .version = GW_API_VERSION };
            const uint32_t *pixels = NULL;
            CHECK(gw_get_video_field(m, &empty, &pixels) == GW_ERROR_EMPTY,
                  "fresh destination exposes no stale picture before load");
        }
    }

    if (emit) {
        /* Drain startup fields, then retain audio from the final checkpoint span. */
        for (unsigned i = 1; i <= 6u; ++i) {
            gw_run_result r = profile_run(m, (uint64_t)i * period, 1);
            CHECK(r.stop_reason == GW_STOP_FIELD_COMPLETE, "startup field stop");
            (void)read_audio(m, "/dev/null");
            ++drained;
        }
        if (mid) profile_run(m, checkpoint_tick, 0);
        else {
            (void)profile_run(m, 7u * period, 1);
            {
                gw_run_result eighth = profile_run(m, 8u * period, 1);
                CHECK(eighth.stop_reason == GW_STOP_FIELD_COMPLETE &&
                      m->video.front_sequence == 7u,
                      "checkpoint is the actual eighth field stop");
            }
        }
        if (mid) {
            uint64_t within = m->tick % period;
            CHECK(within > 0u && within < (uint64_t)224u * timing.line_ticks &&
                  within / timing.line_ticks < 224u,
                  "mid-field checkpoint is inside active display");
        }
        pending_tick = m->tick + UINT64_C(10000);
        profile_event(m, pending_tick, GW_BUTTON_RIGHT | GW_BUTTON_B);
        profile_event(m, 11u * period + UINT64_C(10000), GW_BUTTON_RIGHT);
        CHECK(m->event_count == 2u && m->events[0].tick == pending_tick &&
              m->events[1].tick == 11u * period + UINT64_C(10000),
              "future Right+B and later release are pending before save");
        CHECK(m->audio.queue_count > 0u && m->audio.first_index > 0u,
              "checkpoint retains queued PCM with positive index");
        CHECK(state_save_and_validate(m, state) == GW_STATE_SIZE,
              "profile checkpoint validates");
        write_state_file(state_path, state);
        artifact_path(path, sizeof(path), "%s/prior-front.bin", artifact_dir);
        write_bytes(path, m->video.buffers[m->video.back ^ 1u],
                    sizeof(m->video.buffers[0]));
        saved_queue_count = m->audio.queue_count;
        saved_first_index = m->audio.first_index;
        artifact_path(path, sizeof(path), "%s/checkpoint.pcm", artifact_dir);
        (void)read_audio(m, path);
        printf("{\"checkpoint\":1,\"profile\":\"%s\",\"kind\":\"%s\","
               "\"tick\":%" PRIu64 ",\"pending_tick\":%" PRIu64
               ",\"release_tick\":%" PRIu64
               ",\"queue_before_read\":%u,\"first_index_before_read\":%" PRIu64
               ",\"drained_fields\":%u,\"line\":%" PRIu64
               ",\"period\":%" PRIu64 "}\n",
               profile_name, checkpoint, m->tick, pending_tick,
               11u * period + UINT64_C(10000),
               saved_queue_count, saved_first_index, drained,
               (m->tick % period) / timing.line_ticks,
               period);
        {
            gw_machine *probe = load_profile_title(rom, profile);
            gw_machine *control = load_profile_title(rom, profile);
            gw_state_load_result probe_result = { .struct_size = sizeof(probe_result), .version = GW_API_VERSION };
            gw_state_load_result control_result = { .struct_size = sizeof(control_result), .version = GW_API_VERSION };
            uint16_t with_position, with_latch, without_position, without_latch;
            CHECK(gw_set_state_data(probe, state, GW_STATE_SIZE, &probe_result) == GW_OK &&
                  gw_set_state_data(control, state, GW_STATE_SIZE, &control_result) == GW_OK,
                  "no-event control loads exact checkpoint bytes");
            control->event_count = 0;
            for (unsigned step = 0; step < (mid ? 2u : 1u); ++step) {
                (void)profile_run(probe, probe->tick + period, 1);
                (void)profile_run(control, control->tick + period, 1);
            }
            profile_guest_words(probe, &with_position, &with_latch);
            profile_guest_words(control, &without_position, &without_latch);
            CHECK(with_position != without_position && with_latch == 1u &&
                  without_latch == 0u,
                  "future Right+B event changes position and PSG action latch vs no-event control");
            printf("{\"event_control\":1,\"position\":%u,\"control_position\":%u,"
                   "\"action_latch\":%u,\"control_action_latch\":%u}\n",
                   (unsigned)with_position, (unsigned)without_position,
                   (unsigned)with_latch, (unsigned)without_latch);
            printf("{\"state_span\":1,\"pixel_offset\":%zu,\"pixel_bytes\":%zu}\n",
                   profile_pixel_state_offset(), sizeof(probe->video.buffers[0]));
            gw_destroy(probe);
            gw_destroy(control);
        }
    } else {
        size_t state_size = 0;
        uint8_t *loaded = read_state_file(state_path, &state_size);
        gw_state_load_result result = { .struct_size = sizeof(result), .version = GW_API_VERSION };
        CHECK(state_size == GW_STATE_SIZE, "consume exact state byte count");
        memcpy(state, loaded, GW_STATE_SIZE);
        CHECK(gw_set_state_data(m, loaded, state_size, &result) == GW_OK &&
              result.reason == GW_STATE_REASON_NONE, "fresh process state restore");
        free(loaded);
        CHECK(m->tick == (uint64_t)state[48] + ((uint64_t)state[49] << 8) +
              ((uint64_t)state[50] << 16) + ((uint64_t)state[51] << 24) +
              ((uint64_t)state[52] << 32) + ((uint64_t)state[53] << 40) +
              ((uint64_t)state[54] << 48) + ((uint64_t)state[55] << 56),
              "restored tick matches exact saved header bytes");
        CHECK(m->event_count == 2u && m->events[0].tick > m->tick &&
              m->events[1].tick > m->events[0].tick,
              "both pending events restore with original future timestamps");
        CHECK(gw_get_save_data(m, readback, sizeof(readback)) == GW_OK &&
              memcmp(readback, source_sram, sizeof(readback)) == 0,
              "state load adopts full host-seeded SRAM over destination seed");
        artifact_path(path, sizeof(path), "%s/destination-inactive.bin", artifact_dir);
        write_bytes(path, m->video.buffers[m->video.back ^ 1u],
                    sizeof(m->video.buffers[0]));
        saved_queue_count = m->audio.queue_count;
        saved_first_index = m->audio.first_index;
        artifact_path(path, sizeof(path), "%s/checkpoint.pcm", artifact_dir);
        (void)read_audio(m, path);
        printf("{\"restored\":1,\"profile\":\"%s\",\"kind\":\"%s\","
               "\"tick\":%" PRIu64 ",\"pending_tick\":%" PRIu64
               ",\"release_tick\":%" PRIu64
               ",\"queue_before_read\":%u,\"first_index_before_read\":%" PRIu64
               ",\"period\":%" PRIu64 "}\n", profile_name, checkpoint,
               m->tick, m->events[0].tick, m->events[1].tick,
               saved_queue_count, saved_first_index, period);
    }

    /* The emit child is the uninterrupted continuation; consume starts from the
     * same state bytes. Each field writes exact PCM and state bytes to scratch. */
    for (unsigned i = 0; i < REPLAY_FIELDS; ++i) {
        gw_run_result r = profile_run(m, m->tick + period, 1);
        gw_video_field field = { .struct_size = sizeof(field), .version = GW_API_VERSION };
        const uint32_t *pixels = NULL;
        uint8_t *canonical = malloc(GW_STATE_SIZE);
        CHECK(canonical != NULL, "canonical state allocation");
        CHECK(r.stop_reason == GW_STOP_FIELD_COMPLETE,
              "continuation stops at actual field boundary");
        CHECK(gw_get_video_field(m, &field, &pixels) == GW_OK,
              "continuation publishes video field");
        CHECK(state_save_and_validate(m, canonical) == GW_STATE_SIZE,
              "canonical continuation state validates and writes");
        artifact_path(path, sizeof(path), "%s/field-%u.state", artifact_dir, i);
        write_bytes(path, canonical, GW_STATE_SIZE);
        free(canonical);
        artifact_path(path, sizeof(path), "%s/field-%u.pixels", artifact_dir, i);
        write_pixels(path, &field, pixels);
        artifact_path(path, sizeof(path), "%s/field-%u.pcm", artifact_dir, i);
        gw_audio_read_result ar = read_audio(m, path);
        CHECK(ar.lost == 0u, "continuation PCM has no loss");
        CHECK(gw_get_save_data(m, readback, sizeof(readback)) == GW_OK &&
              memcmp(readback, source_sram, sizeof(readback)) == 0,
              "full host-seeded SRAM remains adopted after each field");
        if (i == (mid ? 1u : 0u)) {
            uint16_t position, latch;
            profile_guest_words(m, &position, &latch);
            CHECK(m->event_count == 1u &&
                  m->events[0].tick == 11u * period + UINT64_C(10000),
                  "pending Right+B event applied and later release remains queued");
            printf("{\"effects\":1,\"position\":%u,\"psg_latch\":%u,"
                   "\"remaining_events\":%zu}\n", (unsigned)position,
                   (unsigned)latch, m->event_count);
        }
        printf("{\"field\":%u,\"start_tick\":%" PRIu64
               ",\"end_tick\":%" PRIu64 ",\"width\":%u,\"height\":%u,"
               "\"sequence\":%" PRIu64 ",\"parity\":%u,\"stop_reason\":%u,"
               "\"actual_tick\":%" PRIu64 ","
               "\"pixels_hash\":\"%016" PRIx64 "\",\"pcm_frames\":%u,"
               "\"first_index\":%" PRIu64 ",\"lost\":%" PRIu64
               ",\"clipped\":%" PRIu64 "}\n", i, field.start_tick,
               field.end_tick, field.width, field.height,
               field.sequence, field.flags & GW_VIDEO_FIELD_FLAG_ODD,
               r.stop_reason, r.actual_tick, hash_pixels(&field, pixels),
               ar.produced, ar.first_index, ar.lost, ar.clipped);
    }
    CHECK(m->event_count == 0u,
          "future release is consumed during the eight-field continuation");
    if (gw_get_save_data(m, readback, sizeof(readback)) == GW_OK)
        printf("{\"sram\":1,\"digest\":\"%016" PRIx64 "\"}\n",
               hash_bytes(readback, sizeof(readback)));
    free(state);
    gw_destroy(m);
    return 0;
}

static uint64_t parse_tick(const char *text)
{
    char *end = NULL;
    unsigned long long value = strtoull(text, &end, 0);

    CHECK(end != NULL && *end == '\0', "tick argument is a number");
    return (uint64_t)value;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--constants") == 0)
        return mode_constants();
    if (argc == 5 && strcmp(argv[1], "--emit") == 0)
        return mode_emit(argv[2], parse_tick(argv[3]), argv[4]);
    if (argc == 5 && strcmp(argv[1], "--emit-pointer") == 0)
        return mode_emit_pointer(argv[2], parse_tick(argv[3]), argv[4]);
    if (argc == 4 && strcmp(argv[1], "--consume") == 0)
        return mode_consume(argv[2], argv[3]);
    if (argc == 7 && strcmp(argv[1], "--emit-profile") == 0)
        return mode_profile("emit", argv[2], argv[3], argv[4], argv[5], argv[6]);
    if (argc == 7 && strcmp(argv[1], "--consume-profile") == 0)
        return mode_profile("consume", argv[2], argv[3], argv[4], argv[5], argv[6]);
    fprintf(stderr, "usage: %s --constants | --emit <rom> <tick> <out> | "
                    "--emit-pointer <rom> <tick> <out> | --consume <rom> <in> | "
                    "--emit-profile <rom> <E|U> <field|mid> <state> <dir> | "
                    "--consume-profile <rom> <E|U> <field|mid> <state> <dir>\n",
            argv[0]);
    return 2;
}
