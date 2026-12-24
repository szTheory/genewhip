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
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_PAD3, GW_DEVICE_PAD3 }, 22050 };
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
    CHECK(length > 0, "state file size");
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
    fprintf(stderr, "usage: %s --constants | --emit <rom> <tick> <out> | "
                    "--emit-pointer <rom> <tick> <out> | --consume <rom> <in>\n",
            argv[0]);
    return 2;
}
