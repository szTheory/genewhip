/* SPDX-License-Identifier: MIT */
#include "contract.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define INIT(t) { .struct_size = sizeof(t), .version = GW_API_VERSION }
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "region probe failed at %d: %s\n", __LINE__, #x); return 1; } } while (0)

static int read_image(const char *path, unsigned char bytes[16384])
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(bytes, 1, 16384, f);
    int extra = fgetc(f);
    int failed = ferror(f);
    fclose(f);
    return n == 16384 && extra == EOF && !failed;
}

typedef struct { unsigned bits, ticks, counter, pcm, notice; uint32_t color; } Observation;

static int run_image(const char *path, unsigned char expected_region, Observation *out)
{
    unsigned char rom[16384];
    REQUIRE(read_image(path, rom));
    REQUIRE(rom[0x1f0] == expected_region);
    gw_config cfg = INIT(gw_config);
    cfg.profile = GW_PROFILE_VA3_NTSC_U;
    cfg.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    cfg.port_device[0] = GW_DEVICE_PAD3;
    cfg.audio_rate_hz = 48000;
    gw_machine *m = NULL;
    REQUIRE(gw_create(&cfg, &m) == GW_OK);
    gw_load_result result = INIT(gw_load_result);
    REQUIRE(gw_load_rom_ex(m, rom, sizeof(rom), &result) == GW_OK);
    uint32_t expected_notice = expected_region == 'E' ?
        GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED : 0;
    REQUIRE(result.flags == expected_notice);
    gw_timing_info timing = INIT(gw_timing_info);
    REQUIRE(gw_get_timing(m, &timing) == GW_OK);
    REQUIRE(timing.profile == GW_PROFILE_VA3_NTSC_U && timing.ready == 1 &&
            timing.field_ticks == GW_FIELD_TICKS);
    uint64_t first_start = 0;
    uint32_t color = 0, pcm = 0;
    uint64_t period = 0;
    uint8_t ram[4];
    int16_t samples[GW_AUDIO_QUEUE_FRAMES * 2];
    for (unsigned i = 0; i < 2; ++i) {
        gw_diagnostic_record info = INIT(gw_diagnostic_record);
        REQUIRE(gw_get_diagnostics(m, &info) == GW_OK);
        gw_event pad = INIT(gw_event);
        pad.tick = info.tick;
        pad.type = GW_EVENT_PAD_STATE;
        REQUIRE(gw_schedule_event(m, &pad) == GW_OK);
        gw_run_result run = INIT(gw_run_result);
        REQUIRE(gw_run_until(m, info.tick + GW_FIELD_TICKS, &run) == GW_OK);
        REQUIRE(run.stop_reason == GW_STOP_FIELD_COMPLETE);
        gw_video_field field = INIT(gw_video_field);
        const uint32_t *pixels = NULL;
        REQUIRE(gw_get_video_field(m, &field, &pixels) == GW_OK);
        REQUIRE(field.width == 256 && field.height == 224 && field.pitch_bytes == 1280);
        if (i == 0) first_start = field.start_tick;
        if (i == 1) {
            color = pixels[112 * 320 + 128];
            period = field.start_tick - first_start;
        }
        gw_audio_read_result audio = INIT(gw_audio_read_result);
        REQUIRE(gw_audio_read(m, samples, GW_AUDIO_QUEUE_FRAMES, &audio) == GW_OK);
        REQUIRE(audio.lost == 0 && audio.produced > 0);
        if (i == 1) REQUIRE(audio.produced == 801);
        pcm = audio.produced;
        REQUIRE(gw_peek_memory(m, 0xff0000, ram, sizeof(ram)) == GW_OK);
        REQUIRE(ram[0] == 0xa0 && ram[3] == i);
    }
    REQUIRE(color == 0xff0000);
    out->bits = ram[0] & 0xc0;
    out->ticks = (unsigned)period;
    out->counter = ram[3];
    out->color = color;
    out->pcm = pcm;
    out->notice = result.flags;
    gw_destroy(m);
    return 0;
}

/* Silent AUTO run: the PAL clock is independently checked from the public
 * timing query and consecutive published V28 fields. The pad is pressed at
 * the second field boundary, after the first field has already been published. */
static int run_silent_image(const char *path, unsigned char expected_region,
                            uint32_t profile, uint32_t lines, uint64_t period,
                            unsigned expected_color, unsigned expected_bits)
{
    unsigned char rom[16384];
    REQUIRE(read_image(path, rom) && rom[0x1f0] == expected_region);
    gw_config cfg = INIT(gw_config);
    cfg.profile = GW_PROFILE_AUTO;
    cfg.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    cfg.port_device[0] = GW_DEVICE_PAD3;
    cfg.audio_rate_hz = 0;
    gw_machine *m = NULL;
    REQUIRE(gw_create(&cfg, &m) == GW_OK);
    gw_load_result load = INIT(gw_load_result);
    REQUIRE(gw_load_rom_ex(m, rom, sizeof(rom), &load) == GW_OK);
    REQUIRE(load.flags == (expected_region == 'E' ?
            GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED : 0));
    gw_timing_info timing = INIT(gw_timing_info);
    REQUIRE(gw_get_timing(m, &timing) == GW_OK);
    REQUIRE(timing.profile == profile && timing.ready == 1 &&
            timing.lines_per_field == lines && timing.field_ticks == period);
    for (unsigned i = 0; i < 4; ++i) {
        gw_diagnostic_record diag = INIT(gw_diagnostic_record);
        REQUIRE(gw_get_diagnostics(m, &diag) == GW_OK);
        gw_event pad = INIT(gw_event);
        pad.tick = diag.tick;
        pad.type = GW_EVENT_PAD_STATE;
        pad.mask = i == 1 ? GW_BUTTON_B : 0;
        REQUIRE(gw_schedule_event(m, &pad) == GW_OK);
        gw_run_result run = INIT(gw_run_result);
        uint64_t requested = diag.tick + period;
        REQUIRE(gw_run_until(m, requested, &run) == GW_OK);
        REQUIRE(run.stop_reason == GW_STOP_FIELD_COMPLETE);
        gw_video_field field = INIT(gw_video_field);
        const uint32_t *pixels = NULL;
        REQUIRE(gw_get_video_field(m, &field, &pixels) == GW_OK);
        REQUIRE(field.sequence == i && field.flags == (i & 1u));
        REQUIRE(field.width == 256 && field.height == 224 && field.pitch_bytes == 1280);
        REQUIRE(field.start_tick == (uint64_t)i * period);
        REQUIRE(field.end_tick == field.start_tick + UINT64_C(766080));
        REQUIRE(run.actual_tick >= field.end_tick &&
                run.overshoot_ticks == run.actual_tick - field.end_tick);
        REQUIRE(field.dropped == 0);
        uint8_t ram[4];
        REQUIRE(gw_peek_memory(m, 0xff0000, ram, sizeof(ram)) == GW_OK);
        REQUIRE((ram[0] & 0xc0u) == expected_bits);
        /* The first published field precedes the guest's first VBlank sample. */
        REQUIRE(ram[2] == 0 && ram[3] == i);
        if (i == 1) REQUIRE((ram[1] & GW_BUTTON_B) == 0);
        if (i >= 2) REQUIRE((ram[1] & GW_BUTTON_B) != 0);
        if (i >= 1) {
            uint32_t expected = i == 1 ? UINT32_C(0x0000ff) : expected_color;
            if (pixels[112u * 320u + 128u] != expected)
                fprintf(stderr, "silent %c field %u pixel=%06x expected=%06x tick=%llu end=%llu pad=%02x counter=%u\n",
                        expected_region, i, pixels[112u * 320u + 128u], expected,
                        (unsigned long long)run.actual_tick,
                        (unsigned long long)field.end_tick, ram[1], ram[3]);
            REQUIRE(pixels[112u * 320u + 128u] == expected);
        }
        printf("silent-%c,%u,%llu,%llu,%llu,%llu,%llu,%02x,%06x,%u\n",
               expected_region, i, (unsigned long long)field.start_tick,
               (unsigned long long)field.end_tick, (unsigned long long)run.actual_tick,
               (unsigned long long)run.overshoot_ticks,
               (unsigned long long)field.sequence, ram[1],
               pixels[112u * 320u + 128u], ram[3]);
    }
    gw_destroy(m);
    return 0;
}

static int run_audio_enabled_auto_e(const char *path)
{
    unsigned char rom[16384];
    REQUIRE(read_image(path, rom) && rom[0x1f0] == 'E');
    gw_config cfg = INIT(gw_config);
    cfg.profile = GW_PROFILE_AUTO;
    cfg.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    cfg.port_device[0] = GW_DEVICE_PAD3;
    cfg.audio_rate_hz = 48000;
    gw_machine *m = NULL;
    REQUIRE(gw_create(&cfg, &m) == GW_OK);
    gw_load_result loaded = INIT(gw_load_result);
    REQUIRE(gw_load_rom_ex(m, rom, sizeof(rom), &loaded) == GW_OK);
    REQUIRE(loaded.flags == GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED);
    puts("Audio-enabled AUTO E retains the PAL admission notice and runs at the PAL clock");
    gw_timing_info timing = INIT(gw_timing_info);
    REQUIRE(gw_get_timing(m, &timing) == GW_OK);
    REQUIRE(timing.profile == GW_PROFILE_VA3_PAL_E && timing.ready == 1 &&
            timing.lines_per_field == 313 && timing.field_ticks == UINT64_C(1070460) &&
            timing.master_hz == UINT64_C(53203424));
    uint64_t prior_count = 0;
    for (unsigned i = 0; i < 4; ++i) {
        gw_diagnostic_record info = INIT(gw_diagnostic_record);
        gw_event pad = INIT(gw_event);
        gw_run_result run = INIT(gw_run_result);
        REQUIRE(gw_get_diagnostics(m, &info) == GW_OK);
        pad.tick = info.tick + 1u;
        pad.type = GW_EVENT_PAD_STATE;
        pad.mask = i == 1 ? GW_BUTTON_B : 0;
        REQUIRE(gw_schedule_event(m, &pad) == GW_OK);
        uint64_t requested = info.tick + UINT64_C(1070460);
        REQUIRE(gw_run_until(m, requested, &run) == GW_OK);
        REQUIRE(run.stop_reason == GW_STOP_FIELD_COMPLETE);
        gw_video_field field = INIT(gw_video_field);
        const uint32_t *pixels = NULL;
        REQUIRE(gw_get_video_field(m, &field, &pixels) == GW_OK);
        REQUIRE(field.sequence == i && field.start_tick == (uint64_t)i * UINT64_C(1070460));
        REQUIRE(field.end_tick == field.start_tick + UINT64_C(766080));
        REQUIRE(run.actual_tick >= UINT64_C(766080) && run.actual_tick >= field.end_tick &&
                run.overshoot_ticks == run.actual_tick - field.end_tick);
        uint8_t ram[4];
        REQUIRE(gw_peek_memory(m, 0xff0000, ram, sizeof(ram)) == GW_OK);
        REQUIRE((ram[0] & 0xc0u) == 0xc0u && ram[3] == i);
        REQUIRE(ram[1] == (i == 0 ? 0x00u : (i == 1 ? 0x6fu : 0x7fu)));
        REQUIRE(pixels[112u * 320u + 128u] ==
                (i == 0 ? UINT32_C(0x00ff00) :
                 (i == 1 ? UINT32_C(0x0000ff) : UINT32_C(0x00ff00))));
        int16_t samples[GW_AUDIO_QUEUE_FRAMES * 2];
        gw_audio_read_result audio = INIT(gw_audio_read_result);
        REQUIRE(gw_audio_read(m, samples, GW_AUDIO_QUEUE_FRAMES, &audio) == GW_OK);
        uint64_t expected = (run.actual_tick / UINT64_C(53203424)) * UINT64_C(48000) +
            ((run.actual_tick % UINT64_C(53203424)) * UINT64_C(48000)) / UINT64_C(53203424);
        REQUIRE(audio.first_index == prior_count && audio.produced == expected - prior_count &&
                audio.lost == 0);
        prior_count = expected;
        printf("audio-E,%u,%llu,%llu,%llu,%llu,%llu,%u,%llu,%llu,%02x,%02x,%06x,%u\n", i,
            (unsigned long long)field.start_tick, (unsigned long long)field.end_tick,
            (unsigned long long)run.actual_tick, (unsigned long long)run.overshoot_ticks,
            (unsigned long long)audio.first_index, audio.produced,
            (unsigned long long)expected, (unsigned long long)audio.lost, ram[0] & 0xc0u, ram[1],
            pixels[112u * 320u + 128u], ram[3]);
    }
    gw_destroy(m);
    return 0;
}

static int read_state_file(const char *path, unsigned char *bytes, uint32_t size)
{
    FILE *file = fopen(path, "rb");
    int ok;
    if (!file) return 0;
    ok = fread(bytes, 1, size, file) == size && fgetc(file) == EOF && !ferror(file);
    fclose(file);
    return ok;
}

static int write_state_file(const char *path, const unsigned char *bytes, uint32_t size)
{
    FILE *file = fopen(path, "wb");
    size_t wrote;
    int closed;
    if (!file) return 0;
    wrote = fwrite(bytes, 1, size, file);
    closed = fclose(file);
    return wrote == size && closed == 0;
}

static int create_e_machine(const char *rom_path, uint32_t rate, gw_machine **out,
    gw_timing_info *timing)
{
    unsigned char rom[16384];
    gw_config config = INIT(gw_config);
    gw_load_result loaded = INIT(gw_load_result);
    if (!read_image(rom_path, rom) || rom[0x1f0] != 'E') return 0;
    config.profile = GW_PROFILE_AUTO;
    config.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    config.port_device[0] = GW_DEVICE_PAD3;
    config.audio_rate_hz = rate;
    if (gw_create(&config, out) != GW_OK) return 0;
    if (gw_load_rom_ex(*out, rom, sizeof(rom), &loaded) != GW_OK ||
        loaded.flags != GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED ||
        gw_get_timing(*out, timing) != GW_OK ||
        timing->profile != GW_PROFILE_VA3_PAL_E || timing->field_ticks != UINT64_C(1070460)) {
        gw_destroy(*out);
        *out = NULL;
        return 0;
    }
    return 1;
}

static int get_state_bytes(gw_machine *machine, unsigned char **bytes, uint32_t *size)
{
    *bytes = NULL;
    if (gw_get_state_size(machine, size) != GW_OK || *size != GW_STATE_SIZE) return 0;
    *bytes = malloc(*size);
    if (!*bytes) return 0;
    return state_save_and_validate(machine, *bytes) == *size;
}

static int save_prerun(const char *rom_path, uint32_t rate, const char *state_path)
{
    gw_machine *machine = NULL;
    gw_timing_info timing = INIT(gw_timing_info);
    gw_diagnostic_record diagnostics = INIT(gw_diagnostic_record);
    gw_audio_read_result audio = INIT(gw_audio_read_result);
    unsigned char *bytes = NULL;
    int16_t samples[2];
    uint32_t size = 0;
    REQUIRE(create_e_machine(rom_path, rate, &machine, &timing));
    REQUIRE(gw_get_diagnostics(machine, &diagnostics) == GW_OK);
    REQUIRE(gw_audio_read(machine, samples, 1u, &audio) == GW_OK &&
            audio.produced == 0u && audio.first_index == 0u && audio.lost == 0u);

    /* The Phase 51 unready guard must reject a run before changing any state.
     * Use a disposable instance so the actual saved state remains pre-run. */
    if (!timing.ready) {
        gw_machine *guard = NULL;
        gw_timing_info guard_timing = INIT(gw_timing_info);
        unsigned char *before = NULL, *after = NULL;
        uint32_t guard_size = 0;
        gw_diagnostic_record guard_diagnostics = INIT(gw_diagnostic_record);
        gw_run_result run = INIT(gw_run_result);
        REQUIRE(create_e_machine(rom_path, rate, &guard, &guard_timing));
        REQUIRE(gw_get_diagnostics(guard, &guard_diagnostics) == GW_OK);
        REQUIRE(get_state_bytes(guard, &before, &guard_size));
        run.flags = GW_RUN_CONTINUE_PAST_FIELD;
        REQUIRE(gw_run_until(guard, guard_diagnostics.tick + 1u, &run) ==
                GW_ERROR_UNSUPPORTED);
        REQUIRE(get_state_bytes(guard, &after, &guard_size));
        REQUIRE(memcmp(before, after, guard_size) == 0);
        free(before); free(after); gw_destroy(guard);
    }
    REQUIRE(get_state_bytes(machine, &bytes, &size));
    {
        gw_machine *validator = NULL;
        gw_timing_info validate_timing = INIT(gw_timing_info);
        gw_state_load_result load = INIT(gw_state_load_result);
        REQUIRE(create_e_machine(rom_path, rate, &validator, &validate_timing));
        REQUIRE(gw_set_state_data(validator, bytes, size, &load) == GW_OK);
        REQUIRE(load.behaviour_revision == GW_STATE_BEHAVIOUR_REVISION_PAL_E &&
                load.emulated_tick == diagnostics.tick);
        gw_destroy(validator);
    }
    REQUIRE(write_state_file(state_path, bytes, size));
    printf("prerun,%u,%u,%llu,%u,%u,%llu,%u,%u\n", rate, timing.profile,
        (unsigned long long)diagnostics.tick, GW_STATE_BEHAVIOUR_REVISION_PAL_E, 0u,
        (unsigned long long)audio.first_index, audio.produced, timing.ready);
    free(bytes);
    gw_destroy(machine);
    return 0;
}

static int compare_prerun_execution(gw_machine *restored, gw_machine *fresh,
    const gw_timing_info *timing)
{
    uint32_t state_size = 0;
    REQUIRE(gw_get_state_size(fresh, &state_size) == GW_OK);
    for (unsigned field_index = 0; field_index < 3u; ++field_index) {
        gw_diagnostic_record fresh_diag = INIT(gw_diagnostic_record);
        gw_diagnostic_record restored_diag = INIT(gw_diagnostic_record);
        gw_event fresh_event = INIT(gw_event);
        gw_event restored_event = INIT(gw_event);
        gw_run_result fresh_run = INIT(gw_run_result);
        gw_run_result restored_run = INIT(gw_run_result);
        gw_video_field fresh_field = INIT(gw_video_field);
        gw_video_field restored_field = INIT(gw_video_field);
        const uint32_t *fresh_pixels = NULL, *restored_pixels = NULL;
        int16_t *fresh_pcm = malloc((size_t)GW_AUDIO_QUEUE_FRAMES * 2u * sizeof(int16_t));
        int16_t *restored_pcm = malloc((size_t)GW_AUDIO_QUEUE_FRAMES * 2u * sizeof(int16_t));
        gw_audio_read_result fresh_audio = INIT(gw_audio_read_result);
        gw_audio_read_result restored_audio = INIT(gw_audio_read_result);
        REQUIRE(fresh_pcm != NULL && restored_pcm != NULL);
        REQUIRE(gw_get_diagnostics(fresh, &fresh_diag) == GW_OK &&
                gw_get_diagnostics(restored, &restored_diag) == GW_OK &&
                fresh_diag.tick == restored_diag.tick);
        fresh_event.tick = restored_event.tick = fresh_diag.tick;
        fresh_event.type = restored_event.type = GW_EVENT_PAD_STATE;
        fresh_event.mask = restored_event.mask = field_index == 0u ? 0u : GW_BUTTON_B;
        REQUIRE(gw_schedule_event(fresh, &fresh_event) == GW_OK &&
                gw_schedule_event(restored, &restored_event) == GW_OK);
        REQUIRE(gw_run_until(fresh, fresh_diag.tick + timing->field_ticks, &fresh_run) == GW_OK &&
                gw_run_until(restored, restored_diag.tick + timing->field_ticks,
                             &restored_run) == GW_OK);
        REQUIRE(fresh_run.actual_tick == restored_run.actual_tick &&
                fresh_run.stop_reason == restored_run.stop_reason &&
                fresh_run.stop_reason == GW_STOP_FIELD_COMPLETE);
        REQUIRE(gw_get_video_field(fresh, &fresh_field, &fresh_pixels) == GW_OK &&
                gw_get_video_field(restored, &restored_field, &restored_pixels) == GW_OK);
        REQUIRE(fresh_field.width == restored_field.width &&
                fresh_field.height == restored_field.height &&
                fresh_field.pitch_bytes == restored_field.pitch_bytes &&
                fresh_field.start_tick == restored_field.start_tick &&
                fresh_field.end_tick == restored_field.end_tick &&
                fresh_field.sequence == restored_field.sequence);
        for (uint32_t y = 0; y < fresh_field.height; ++y)
            REQUIRE(memcmp((const uint8_t *)fresh_pixels + (size_t)y * fresh_field.pitch_bytes,
                           (const uint8_t *)restored_pixels +
                               (size_t)y * restored_field.pitch_bytes,
                           (size_t)fresh_field.width * sizeof(*fresh_pixels)) == 0);
        REQUIRE(gw_audio_read(fresh, fresh_pcm, GW_AUDIO_QUEUE_FRAMES, &fresh_audio) == GW_OK &&
                gw_audio_read(restored, restored_pcm, GW_AUDIO_QUEUE_FRAMES,
                              &restored_audio) == GW_OK);
        REQUIRE(memcmp(&fresh_audio, &restored_audio, sizeof(fresh_audio)) == 0 &&
                memcmp(fresh_pcm, restored_pcm,
                       (size_t)fresh_audio.produced * 2u * sizeof(int16_t)) == 0);
        free(fresh_pcm); free(restored_pcm);
        if (field_index == 1u) {
            unsigned char *fresh_bytes = malloc(state_size);
            unsigned char *restored_bytes = malloc(state_size);
            REQUIRE(fresh_bytes != NULL && restored_bytes != NULL);
            REQUIRE(state_save_and_validate(fresh, fresh_bytes) == state_size &&
                    state_save_and_validate(restored, restored_bytes) == state_size);
            REQUIRE(memcmp(fresh_bytes, restored_bytes, state_size) == 0);
            free(fresh_bytes); free(restored_bytes);
        }
    }
    {
        unsigned char *fresh_bytes = malloc(state_size);
        unsigned char *restored_bytes = malloc(state_size);
        REQUIRE(fresh_bytes != NULL && restored_bytes != NULL);
        REQUIRE(state_save_and_validate(fresh, fresh_bytes) == state_size &&
                state_save_and_validate(restored, restored_bytes) == state_size);
        REQUIRE(memcmp(fresh_bytes, restored_bytes, state_size) == 0);
        free(fresh_bytes); free(restored_bytes);
    }
    return 0;
}

static int restore_prerun(const char *rom_path, uint32_t rate, const char *state_path,
    int expect_rate_refusal)
{
    gw_machine *restored = NULL, *fresh = NULL;
    gw_timing_info timing = INIT(gw_timing_info), fresh_timing = INIT(gw_timing_info);
    gw_state_load_result loaded = INIT(gw_state_load_result);
    unsigned char *bytes = NULL;
    uint32_t size = 0;
    REQUIRE(create_e_machine(rom_path, rate, &restored, &timing));
    REQUIRE(create_e_machine(rom_path, rate, &fresh, &fresh_timing));
    REQUIRE(get_state_bytes(restored, &bytes, &size));
    REQUIRE(read_state_file(state_path, bytes, size));
    if (expect_rate_refusal) {
        unsigned char *before = malloc(size), *after = malloc(size);
        REQUIRE(before != NULL && after != NULL);
        REQUIRE(state_save_and_validate(restored, before) == size);
        REQUIRE(gw_set_state_data(restored, bytes, size, &loaded) == GW_ERROR_STATE &&
                loaded.reason == GW_STATE_REASON_CONFIG_IDENTITY);
        REQUIRE(state_save_and_validate(restored, after) == size &&
                memcmp(before, after, size) == 0);
        printf("prerun-refusal,%u,%u,%llu\n", rate, loaded.reason,
               (unsigned long long)loaded.emulated_tick);
        free(before); free(after); free(bytes); gw_destroy(fresh); gw_destroy(restored);
        return 0;
    }
    REQUIRE(gw_set_state_data(restored, bytes, size, &loaded) == GW_OK &&
            loaded.behaviour_revision == GW_STATE_BEHAVIOUR_REVISION_PAL_E &&
            loaded.emulated_tick == fresh->tick);
    REQUIRE(memcmp(&timing, &fresh_timing, sizeof(timing)) == 0);
    REQUIRE(compare_prerun_execution(restored, fresh, &timing) == 0);
    printf("prerun-continue,%u,%u,%llu\n", rate, loaded.behaviour_revision,
           (unsigned long long)loaded.emulated_tick);
    free(bytes); gw_destroy(fresh); gw_destroy(restored);
    return 0;
}

/* One state as the v0.9.1 adapter configured every title: NTSC-U. The digest
 * recorded in evidence/region_legacy.json depends on every step of this recipe. */
static int save_upgrade(const char *rom_path, const char *state_path)
{
    unsigned char rom[16384];
    gw_config config = INIT(gw_config);
    gw_load_result loaded = INIT(gw_load_result);
    gw_run_result run = INIT(gw_run_result);
    gw_machine *machine = NULL;
    unsigned char *bytes = NULL;
    uint32_t size = 0;

    REQUIRE(read_image(rom_path, rom) && (rom[0x1f0] == 'E' || rom[0x1f0] == 'J'));
    config.profile = GW_PROFILE_VA3_NTSC_U;
    config.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    config.port_device[0] = GW_DEVICE_PAD3;
    config.port_device[1] = GW_DEVICE_PAD3;
    config.audio_rate_hz = 48000;
    REQUIRE(gw_create(&config, &machine) == GW_OK);
    REQUIRE(gw_load_rom_ex(machine, rom, sizeof(rom), &loaded) == GW_OK);
    run.flags = GW_RUN_CONTINUE_PAST_FIELD;
    REQUIRE(gw_run_until(machine, UINT64_C(1662136), &run) == GW_OK);
    REQUIRE(get_state_bytes(machine, &bytes, &size));
    REQUIRE(write_state_file(state_path, bytes, size));
    free(bytes);
    gw_destroy(machine);
    return 0;
}

static int state_mode(int argc, char **argv)
{
    int saving = strcmp(argv[1], "--save-two") == 0;
    int saving_e = strcmp(argv[1], "--save-two-e") == 0;
    int wrong_rom = strcmp(argv[1], "--reject-wrong-rom") == 0;
    int reject_profile = strcmp(argv[1], "--reject-profile") == 0;
    int consuming_e = strcmp(argv[1], "--consume-two-e") == 0;
    int auto_profile = strstr(argv[1], "-auto") != NULL;
    int e_mode = saving_e || consuming_e;
    int consuming = wrong_rom || reject_profile || consuming_e ||
        strcmp(argv[1], "--consume-two") == 0 || strcmp(argv[1], "--consume-two-auto") == 0;
    int trajectory = strcmp(argv[1], "--trajectory") == 0 || strcmp(argv[1], "--trajectory-auto") == 0;
    int restored_trajectory = strcmp(argv[1], "--trajectory-restore") == 0 ||
        strcmp(argv[1], "--trajectory-restore-auto") == 0;
    if (reject_profile ? argc != 5 : (saving || saving_e || consuming) ? argc != 4 :
        (restored_trajectory ? (argc != 4 && argc != 5) :
         (trajectory ? (argc != 3 && argc != 4) : 1))) return 2;
    unsigned char rom[16384];
    if (!read_image(argv[2], rom) || rom[0x1f0] != ((wrong_rom || e_mode) ? 'E' : 'U')) return 3;
    gw_config cfg = INIT(gw_config);
    cfg.profile = (auto_profile || e_mode) ? GW_PROFILE_AUTO :
        (reject_profile ? (uint32_t)strtoul(argv[4], NULL, 0) : GW_PROFILE_VA3_NTSC_U);
    cfg.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    cfg.port_device[0] = GW_DEVICE_PAD3;
    cfg.audio_rate_hz = e_mode ? 0u : 48000u;
    gw_machine *m = NULL;
    if (gw_create(&cfg, &m) != GW_OK) return 4;
    gw_load_result loaded = INIT(gw_load_result);
    uint32_t expected_flags = (wrong_rom || e_mode ||
        (reject_profile && cfg.profile == GW_PROFILE_VA3_PAL_E)) ?
        GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED : 0;
    if (gw_load_rom_ex(m, rom, sizeof(rom), &loaded) != GW_OK ||
        loaded.flags != expected_flags) return 5;
    if (saving || saving_e) {
        gw_timing_info timing = INIT(gw_timing_info);
        if (gw_get_timing(m, &timing) != GW_OK) return 6;
        for (unsigned i = 0; i < 2; ++i) {
            gw_diagnostic_record info = INIT(gw_diagnostic_record);
            gw_event pad = INIT(gw_event);
            gw_run_result run = INIT(gw_run_result);
            if (gw_get_diagnostics(m, &info) != GW_OK) return 6;
            pad.tick = info.tick; pad.type = GW_EVENT_PAD_STATE;
            if (gw_schedule_event(m, &pad) != GW_OK ||
                gw_run_until(m, info.tick + timing.field_ticks, &run) != GW_OK ||
                run.stop_reason != GW_STOP_FIELD_COMPLETE) return 7;
        }
        uint32_t size = 0;
        if (gw_get_state_size(m, &size) != GW_OK || size != 537041) return 8;
        unsigned char *bytes = malloc(size);
        if (!bytes) return 9;
        if (state_save_and_validate(m, bytes) != size) { free(bytes); return 10; }
        FILE *f = fopen(argv[3], "wb");
        int ok = 0;
        if (f) {
            size_t wrote = fwrite(bytes, 1, size, f);
            int closed = fclose(f);
            ok = wrote == size && closed == 0;
        }
        free(bytes);
        gw_destroy(m);
        return ok ? 0 : 11;
    }
    if (consuming || restored_trajectory) {
        FILE *f = fopen(argv[3], "rb");
        uint32_t size = 0;
        if (!f || gw_get_state_size(m, &size) != GW_OK) return 12;
        unsigned char *bytes = malloc(size);
        if (!bytes) return 13;
        int ok = fread(bytes, 1, size, f) == size && fgetc(f) == EOF && !ferror(f);
        fclose(f);
        if (wrong_rom || reject_profile) {
            REQUIRE(ok && size == GW_STATE_SIZE);
            unsigned char *before = malloc(size);
            unsigned char *after = malloc(size);
            REQUIRE(before && after);
            state_save_and_validate(m, before);
            gw_state_load_result refusal = INIT(gw_state_load_result);
            REQUIRE(gw_set_state_data(m, bytes, size, &refusal) == GW_ERROR_STATE);
            REQUIRE(refusal.reason == (wrong_rom ? GW_STATE_REASON_ROM_IDENTITY :
                (cfg.profile == GW_PROFILE_VA3_PAL_E ? GW_STATE_REASON_BEHAVIOUR_REVISION :
                 GW_STATE_REASON_CONFIG_IDENTITY)));
            state_save_and_validate(m, after);
            REQUIRE(memcmp(before, after, size) == 0);
            free(before);
            free(after);
            free(bytes);
            gw_destroy(m);
            return 0;
        }
        gw_state_load_result result = INIT(gw_state_load_result);
        gw_status loaded_state = ok ? gw_set_state_data(m, bytes, size, &result) : GW_ERROR_UNSUPPORTED;
        if (!ok || loaded_state != GW_OK ||
            (!consuming_e && result.emulated_tick != 1662136u) ||
            (consuming_e && result.behaviour_revision != GW_STATE_BEHAVIOUR_REVISION_PAL_E)) {
            fprintf(stderr, "state consume status=%u reason=%u tick=%llu\n", loaded_state,
                result.reason, (unsigned long long)result.emulated_tick);
            free(bytes); gw_destroy(m); return 14;
        }
        free(bytes);
        if (consuming) { gw_destroy(m); return 0; }
    }
    if (saving) return 15;
    if (!consuming && !restored_trajectory) {
        for (unsigned i = 0; i < 2; ++i) {
            gw_diagnostic_record info = INIT(gw_diagnostic_record);
            gw_event pad = INIT(gw_event);
            gw_run_result run = INIT(gw_run_result);
            if (gw_get_diagnostics(m, &info) != GW_OK) return 16;
            pad.tick = info.tick; pad.type = GW_EVENT_PAD_STATE;
            if (gw_schedule_event(m, &pad) != GW_OK ||
                gw_run_until(m, info.tick + GW_FIELD_TICKS, &run) != GW_OK ||
                run.stop_reason != GW_STOP_FIELD_COMPLETE) return 17;
        }
    }
    for (unsigned i = 0; i < 6; ++i) {
        gw_diagnostic_record info = INIT(gw_diagnostic_record);
        gw_event pad = INIT(gw_event);
        gw_run_result run = INIT(gw_run_result);
        if (gw_get_diagnostics(m, &info) != GW_OK) return 18;
        pad.tick = info.tick; pad.type = GW_EVENT_PAD_STATE;
        pad.mask = (i < 2) ? 16u : 0u;
        if (gw_schedule_event(m, &pad) != GW_OK ||
            gw_run_until(m, info.tick + GW_FIELD_TICKS, &run) != GW_OK ||
            run.stop_reason != GW_STOP_FIELD_COMPLETE) return 19;
        gw_video_field field = INIT(gw_video_field);
        const uint32_t *pixels = NULL;
        if (gw_get_video_field(m, &field, &pixels) != GW_OK) return 20;
        uint64_t pixel_hash = UINT64_C(0xcbf29ce484222325);
        for (unsigned y = 0; y < field.height; ++y)
            for (unsigned x = 0; x < field.width; ++x) {
                uint32_t pixel = pixels[(size_t)y * (field.pitch_bytes / 4u) + x];
                for (unsigned shift = 0; shift < 32; shift += 8) {
                    pixel_hash ^= (uint8_t)(pixel >> shift);
                    pixel_hash *= UINT64_C(0x100000001b3);
                }
            }
        int16_t samples[GW_AUDIO_QUEUE_FRAMES * 2];
        gw_audio_read_result audio = INIT(gw_audio_read_result);
        if (gw_audio_read(m, samples, GW_AUDIO_QUEUE_FRAMES, &audio) != GW_OK || audio.lost != 0) return 21;
        uint64_t pcm_hash = UINT64_C(0xcbf29ce484222325);
        for (uint32_t j = 0; j < audio.produced * 2u; ++j) {
            uint16_t sample = (uint16_t)samples[j];
            pcm_hash ^= (uint8_t)sample; pcm_hash *= UINT64_C(0x100000001b3);
            pcm_hash ^= (uint8_t)(sample >> 8); pcm_hash *= UINT64_C(0x100000001b3);
        }
        uint32_t size = 0;
        if (gw_get_state_size(m, &size) != GW_OK) return 22;
        unsigned char *state = malloc(size);
        if (!state) return 23;
        if (state_save_and_validate(m, state) != size) { free(state); return 24; }
        const char *state_dir = trajectory ? (argc == 4 ? argv[3] : NULL) :
            (restored_trajectory ? (argc == 5 ? argv[4] : NULL) : NULL);
        if (state_dir) {
            char state_path[4096];
            int length = snprintf(state_path, sizeof(state_path), "%s/field-%u.state", state_dir, i);
            if (length < 0 || (size_t)length >= sizeof(state_path)) { free(state); return 26; }
            FILE *state_file = fopen(state_path, "wb");
            int wrote_ok = 0;
            if (state_file) {
                size_t wrote = fwrite(state, 1, size, state_file);
                int closed = fclose(state_file);
                wrote_ok = wrote == size && closed == 0;
            }
            if (!wrote_ok) { free(state); return 27; }
        }
        uint64_t state_hash = UINT64_C(0xcbf29ce484222325);
        uint64_t body_hash = UINT64_C(0xcbf29ce484222325);
        for (uint32_t j = 0; j < size; ++j) {
            state_hash ^= state[j]; state_hash *= UINT64_C(0x100000001b3);
        }
        for (uint32_t j = 64; j < size; ++j) {
            body_hash ^= state[j]; body_hash *= UINT64_C(0x100000001b3);
        }
        uint32_t crc = (uint32_t)state[32] | ((uint32_t)state[33] << 8) |
            ((uint32_t)state[34] << 16) | ((uint32_t)state[35] << 24);
        uint64_t sequence = 0;
        for (unsigned j = 0; j < 8; ++j) sequence |= (uint64_t)state[56 + j] << (j * 8);
        free(state);
        uint8_t ram[4];
        if (gw_peek_memory(m, 0xff0000, ram, sizeof(ram)) != GW_OK) return 25;
        printf("%u,%llu,%llu,%u,%02x%02x%02x%02x,%016llx,%u,%016llx,%016llx,%016llx,%llu,%08x\n",
            i, (unsigned long long)run.actual_tick,
            (unsigned long long)(field.end_tick - field.start_tick), run.stop_reason,
            ram[0], ram[1], ram[2], ram[3], (unsigned long long)pixel_hash,
            audio.produced, (unsigned long long)pcm_hash, (unsigned long long)state_hash,
            (unsigned long long)body_hash, (unsigned long long)sequence, crc);
    }
    gw_destroy(m);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--save-upgrade") == 0)
        return save_upgrade(argv[2], argv[3]);
    if (argc == 5 && (strcmp(argv[1], "--save-prerun") == 0 ||
                      strcmp(argv[1], "--restore-prerun") == 0 ||
                      strcmp(argv[1], "--reject-prerun-rate") == 0)) {
        char *end = NULL;
        unsigned long parsed = strtoul(argv[3], &end, 10);
        if (!end || *end != '\0' || parsed > UINT32_MAX) return 2;
        if (strcmp(argv[1], "--save-prerun") == 0)
            return save_prerun(argv[2], (uint32_t)parsed, argv[4]);
        return restore_prerun(argv[2], (uint32_t)parsed, argv[4],
                              strcmp(argv[1], "--reject-prerun-rate") == 0);
    }
    if (argc > 1 && (strcmp(argv[1], "--reject-wrong-rom") == 0 ||
                     strcmp(argv[1], "--reject-profile") == 0 ||
                     strcmp(argv[1], "--save-two") == 0 ||
                     strcmp(argv[1], "--save-two-e") == 0 ||
                     strcmp(argv[1], "--consume-two-e") == 0 ||
                     strcmp(argv[1], "--consume-two") == 0 ||
                     strcmp(argv[1], "--consume-two-auto") == 0 ||
                     strcmp(argv[1], "--trajectory") == 0 ||
                     strcmp(argv[1], "--trajectory-auto") == 0 ||
                     strcmp(argv[1], "--trajectory-restore") == 0 ||
                     strcmp(argv[1], "--trajectory-restore-auto") == 0))
        return state_mode(argc, argv);
    if (argc != 3 || gw_api_version() != 13) return 2;
    Observation e = {0}, u = {0};
    if (run_image(argv[1], 'E', &e) || run_image(argv[2], 'U', &u) ||
        run_silent_image(argv[1], 'E', GW_PROFILE_VA3_PAL_E, 313,
                         UINT64_C(1070460), 0x00ff00u, 0xc0u) ||
        run_silent_image(argv[2], 'U', GW_PROFILE_VA3_NTSC_U, 262,
                         UINT64_C(896040), 0xff0000u, 0x80u) ||
        run_audio_enabled_auto_e(argv[1])) return 3;
    if (e.bits != 0x80 || e.ticks != 896040 || e.notice != GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED ||
        u.bits != 0x80 || u.ticks != 896040 || u.notice != 0) return 4;
    if (e.counter != 1 || u.counter != 1 || e.color != 0xff0000 || u.color != 0xff0000 || e.pcm != 801 || u.pcm != 801) {
        fprintf(stderr, "E counter=%u color=%06x PCM=%u; U counter=%u color=%06x PCM=%u\n",
            e.counter, e.color, e.pcm, u.counter, u.color, u.pcm);
        return 5;
    }
    puts("Explicit U keeps E notice and its 801-frame audio baseline; silent AUTO E runs PAL cadence");
    puts("Audio-enabled explicit-U E/U stay 80/896040 with PCM=801 and zero loss");
    puts("E silent fields use C0/1070460; U silent fields retain 80/896040 and the legacy baseline");
    puts("Silent E/U reach four published fields with B sampled low, blue response, release and zero drops");
    return 0;
}
