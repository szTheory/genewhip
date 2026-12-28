/* SPDX-License-Identifier: MIT
 * D-55/D-57 properties for PCM, audio trace and execution-state hashing. */
#include "contract.h"
#ifdef GW_TEST_HOOKS
#include "state_digest.h"
#endif
#include <stdlib.h>

#define MODES 6u
#define TEST_RATE 48000u

typedef struct profile_case {
    uint32_t id;
    uint64_t hz;
    uint32_t field_ticks;
    unsigned fields;
} profile_case;
static size_t expected_trace_count;
static int expect_fm_reset;

typedef struct measured {
    uint64_t pcm_hash;
    uint64_t frames;
    uint64_t final_tick;
    uint64_t digest;
    uint64_t trace_dropped;
    uint64_t clipped;
    size_t trace_count;
    int16_t *pcm;
    size_t pcm_samples;
    size_t pcm_capacity;
    gw_audio_write trace[GW_AUDIO_TRACE_CAPACITY];
} measured;

static uint8_t rom_image[GW_MAX_ROM_SIZE];
static size_t rom_size;

static uint64_t hash_byte(uint64_t hash, uint8_t value)
{
    return (hash ^ value) * UINT64_C(1099511628211);
}

static uint64_t hash_u16le(uint64_t hash, uint16_t value)
{
    hash = hash_byte(hash, (uint8_t)value);
    return hash_byte(hash, (uint8_t)(value >> 8));
}

static uint64_t frames_at(uint64_t tick, uint32_t rate, uint64_t hz)
{
    uint64_t q = tick / hz;
    uint64_t r = tick % hz;
    return q * rate + (r * rate) / hz;
}

static uint64_t machine_tick(gw_machine *m)
{
    return snapshot(m).tick;
}

static gw_machine *fresh(uint32_t rate, const profile_case *profile)
{
    gw_machine *m = NULL;
    gw_config c = {0};
    c.struct_size = sizeof(c); c.version = GW_API_VERSION; c.profile = profile->id;
    c.reset_policy = GW_RESET_DETERMINISTIC_ZERO; c.diagnostics = 1;
    c.port_device[0] = GW_DEVICE_PAD3; c.port_device[1] = GW_DEVICE_PAD3;
    c.audio_rate_hz = rate;
    CHECK(gw_create(&c, &m) == GW_OK, "create machine");
    CHECK(gw_load_rom(m, rom_image, rom_size) == GW_OK, "load sweep ROM");
    {
        gw_timing_info timing = {0};
        timing.struct_size = sizeof(timing); timing.version = GW_API_VERSION;
        CHECK(gw_get_timing(m, &timing) == GW_OK && timing.ready,
            "loaded profile timing is ready");
        CHECK(timing.master_hz == profile->hz && timing.field_ticks == profile->field_ticks &&
            timing.lines_per_field == (profile->id == GW_PROFILE_VA3_PAL_E ? 313u : 262u),
            "loaded timing matches independent profile literals");
    }
    CHECK(gw_configure_audio_trace(m, GW_AUDIO_TRACE_CAPACITY) == GW_OK, "enable full audio trace");
    return m;
}

static void drain(gw_machine *m, measured *result, int disabled)
{
    int16_t samples[GW_AUDIO_QUEUE_FRAMES][2];
    gw_audio_read_result read = {0};
    read.struct_size = sizeof(read);
    read.version = GW_API_VERSION;
    CHECK(gw_audio_read(m, &samples[0][0], GW_AUDIO_QUEUE_FRAMES, &read) == GW_OK, "drain PCM");
    CHECK(read.lost == 0, "no PCM queue loss");
    CHECK(read.first_index == result->frames, "continuous PCM frame indices");
    CHECK(read.flags == (disabled ? GW_AUDIO_FLAG_DISABLED : 0u), "PCM enabled state flag");
    CHECK(read.clipped >= result->clipped, "clip observation is monotonic");
    result->clipped = read.clipped;
    if (read.produced != 0 && result->pcm_samples + read.produced * 2u > result->pcm_capacity) {
        size_t capacity = result->pcm_capacity ? result->pcm_capacity * 2u : 4096u;
        while (capacity < result->pcm_samples + read.produced * 2u) capacity *= 2u;
        result->pcm = (int16_t *)realloc(result->pcm, capacity * sizeof(*result->pcm));
        CHECK(result->pcm != NULL, "grow bounded PCM comparison");
        result->pcm_capacity = capacity;
    }
    if (read.produced != 0)
        memcpy(result->pcm + result->pcm_samples, samples, read.produced * sizeof(samples[0]));
    result->pcm_samples += read.produced * 2u;
    for (uint32_t i = 0; i < read.produced; ++i) {
        result->pcm_hash = hash_u16le(result->pcm_hash, (uint16_t)samples[i][0]);
        result->pcm_hash = hash_u16le(result->pcm_hash, (uint16_t)samples[i][1]);
    }
    result->frames += read.produced;
}

static gw_run_result advance(gw_machine *m, uint64_t target, uint32_t flags)
{
    gw_run_result run_result = {0};
    run_result.struct_size = sizeof(run_result);
    run_result.version = GW_API_VERSION;
    run_result.flags = flags;
    CHECK(gw_run_until(m, target, &run_result) == GW_OK, "run to chunk target");
    return run_result;
}

static uint32_t xorshift(uint32_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

enum { MODE_TICK, MODE_LINE, MODE_FIELD, MODE_RANDOM, MODE_INSTRUCTION, MODE_FIELD_STOP };

static void run_variant(unsigned mode, const profile_case *profile, measured *out)
{
    const uint64_t target_ticks = (uint64_t)profile->field_ticks * profile->fields;
    gw_machine *m = fresh(TEST_RATE, profile);
    uint32_t random_state = UINT32_C(0x7a51c3d9);
    uint64_t random_chunks[20];
    unsigned random_index = 0;
    uint64_t initial_digest = 0;
    memset(out, 0, sizeof(*out));
    out->pcm_hash = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < 20; ++i)
        random_chunks[i] = 1000u + (xorshift(&random_state) % 100000u);
#ifdef GW_TEST_HOOKS
    initial_digest = gw_test_state_digest(m);
    if (mode == 0) {
        gw_machine *twin = fresh(TEST_RATE, profile);
        CHECK(gw_test_state_digest(twin) == initial_digest, "fresh identical machines have equal digests");
        gw_destroy(twin);
    }
#endif
    while (machine_tick(m) < target_ticks) {
        uint64_t now = machine_tick(m), goal;
        uint64_t chunk = 1;
        gw_diagnostic_record before = {0};
        gw_diagnostic_record after = {0};
        gw_run_result run_result;
        if (mode == MODE_LINE) chunk = GW_LINE_TICKS;
        else if (mode == MODE_FIELD) chunk = profile->field_ticks;
        else if (mode == MODE_RANDOM) {
            chunk = random_chunks[random_index];
            random_index = (random_index + 1u) % 20u;
        }
        if (mode == MODE_FIELD_STOP) {
            before.struct_size = sizeof(before);
            before.version = GW_API_VERSION;
            CHECK(gw_get_diagnostics(m, &before) == GW_OK, "read pre-stop state");
            run_result = advance(m, target_ticks, 0);
        } else {
            goal = chunk > target_ticks - now ? target_ticks : now + chunk;
            if (mode == MODE_INSTRUCTION) {
                before.struct_size = sizeof(before);
                before.version = GW_API_VERSION;
                CHECK(gw_get_diagnostics(m, &before) == GW_OK, "read pre-instruction state");
            }
            run_result = advance(m, goal, GW_RUN_CONTINUE_PAST_FIELD);
        }
        CHECK(run_result.actual_tick > now, "each chunk makes forward progress");
        drain(m, out, 0);
        if (mode == MODE_INSTRUCTION) {
            after.struct_size = sizeof(after);
            after.version = GW_API_VERSION;
            CHECK(gw_get_diagnostics(m, &after) == GW_OK, "read post-instruction state");
            /* The 68000 external reset clears diagnostics counters in the long
             * FM fixture, so validate the requested one-step boundary by time. */
            CHECK(after.tick > before.tick && after.tick - before.tick <= 2000u,
                "one-instruction mode advances by one bounded CPU step");
        }
        if (mode == MODE_FIELD_STOP && run_result.actual_tick < target_ticks)
            CHECK(run_result.stop_reason == GW_STOP_FIELD_COMPLETE, "field-stop mode stops at a field");
    }
    out->final_tick = machine_tick(m);
    CHECK(out->final_tick >= target_ticks, "all chunk modes reach the requested field horizon");
    CHECK(out->frames == frames_at(out->final_tick, TEST_RATE, profile->hz),
        "cumulative N(T) matches final tick");
    CHECK(gw_get_audio_writes(m, out->trace, GW_AUDIO_TRACE_CAPACITY,
        &out->trace_count, &out->trace_dropped) == GW_OK, "copy chip-write trace");
    CHECK(out->trace_count > 0, "sweep emitted PSG trace records");
    CHECK(out->frames > 0, "guest emitted nonempty PCM");
    if (expected_trace_count)
        CHECK(out->trace_count == expected_trace_count, "fixture emitted its full expected trace");
    if (!expect_fm_reset && profile->id == GW_PROFILE_VA3_NTSC_U)
        CHECK(out->trace_dropped == 0, "original U sweep trace remains within capacity");
    if (expect_fm_reset) {
        uint8_t marker[2] = {0};
        CHECK(gw_peek_memory(m, 0xff0000, marker, sizeof(marker)) == GW_OK,
            "read FM reset marker");
        CHECK(marker[0] == 0 && marker[1] == 64,
            "all chunk modes reach the post-reset 64-field marker");
    }
#ifdef GW_TEST_HOOKS
    out->digest = gw_test_state_digest(m);
    if (mode == 0) {
        CHECK(out->trace_count > 0, "guest-driven audio activity observed");
        CHECK(out->digest != initial_digest, "RAM, PSG, VDP and time changes alter the state digest");
    }
#else
    (void)initial_digest;
#endif
    gw_destroy(m);
}

static int same_write(const gw_audio_write *a, const gw_audio_write *b)
{
    return a->tick == b->tick && a->chip == b->chip && a->reg == b->reg &&
        a->value == b->value && a->source == b->source;
}

static int schedules_match(const measured *a, const measured *b)
{
    if (a->final_tick != b->final_tick || a->frames != b->frames ||
        a->pcm_hash != b->pcm_hash || a->clipped != b->clipped ||
        a->pcm_samples == 0 || a->pcm_samples != b->pcm_samples ||
        memcmp(a->pcm, b->pcm, a->pcm_samples * sizeof(*a->pcm)) != 0 ||
        a->trace_count != b->trace_count || a->trace_dropped != b->trace_dropped)
        return 0;
    for (size_t i = 0; i < a->trace_count; ++i)
        if (!same_write(&a->trace[i], &b->trace[i])) return 0;
#ifdef GW_TEST_HOOKS
    if (a->digest != b->digest) return 0;
#endif
    return 1;
}

static void compare_modes(const measured *a, const measured *b)
{
    CHECK(a->final_tick == b->final_tick, "chunk modes reach identical final ticks");
    CHECK(a->frames == b->frames && a->pcm_hash == b->pcm_hash,
        "chunk modes produce identical PCM counts and hashes");
    CHECK(a->clipped == b->clipped, "chunk modes have identical clip observations");
    CHECK(a->pcm_samples == b->pcm_samples && a->pcm_samples > 0 &&
        memcmp(a->pcm, b->pcm, a->pcm_samples * sizeof(*a->pcm)) == 0,
        "chunk modes produce identical PCM bytes");
    CHECK(a->trace_count == b->trace_count && a->trace_dropped == b->trace_dropped,
        "chunk modes retain identical trace denominators");
    for (size_t i = 0; i < a->trace_count; ++i)
        CHECK(same_write(&a->trace[i], &b->trace[i]), "chunk modes produce identical trace records");
#ifdef GW_TEST_HOOKS
    CHECK(a->digest == b->digest, "chunk modes produce identical machine-state digests");
#endif
}

static void run_chunks(unsigned requested_fields, int include_pal)
{
    measured results[MODES];
    const profile_case profiles[] = {
        {GW_PROFILE_VA3_NTSC_U, UINT64_C(53693175), UINT32_C(896040), requested_fields},
        {GW_PROFILE_VA3_PAL_E, UINT64_C(53203424), UINT32_C(1070460), requested_fields}
    };
    const size_t profile_count = include_pal ? 2u : 1u;
    for (size_t p = 0; p < profile_count; ++p) {
        for (unsigned mode = 0; mode < MODES; ++mode)
            run_variant(mode, &profiles[p], &results[mode]);
        for (unsigned mode = 1; mode < MODES; ++mode) compare_modes(&results[0], &results[mode]);
        {
            measured altered = results[0];
            int16_t *changed = (int16_t *)malloc(results[0].pcm_samples * sizeof(*changed));
            uint64_t other_hz = p == 0 ? UINT64_C(53203424) : UINT64_C(53693175);
            CHECK(changed != NULL, "allocate PCM mutation control");
            memcpy(changed, results[0].pcm, results[0].pcm_samples * sizeof(*changed));
            changed[0] ^= 1;
            altered.pcm = changed;
            CHECK(!schedules_match(&results[0], &altered),
                "PCM byte mutation control is detected");
            altered = results[0];
            altered.frames = frames_at(results[0].final_tick, TEST_RATE, other_hz);
            CHECK(!schedules_match(&results[0], &altered),
                "other-profile field-period substitution control is detected");
            free(changed);
        }
        for (unsigned mode = 0; mode < MODES; ++mode) free(results[mode].pcm);
    }
}

#ifdef GW_TEST_HOOKS
static void compare_traces(gw_machine *a, gw_machine *b)
{
    gw_audio_write left[GW_AUDIO_TRACE_CAPACITY], right[GW_AUDIO_TRACE_CAPACITY];
    size_t left_count = 0, right_count = 0;
    uint64_t left_dropped = 0, right_dropped = 0;
    CHECK(gw_get_audio_writes(a, left, GW_AUDIO_TRACE_CAPACITY, &left_count, &left_dropped) == GW_OK,
        "copy enabled trace");
    CHECK(gw_get_audio_writes(b, right, GW_AUDIO_TRACE_CAPACITY, &right_count, &right_dropped) == GW_OK,
        "copy disabled trace");
    CHECK(left_count == right_count && left_dropped == right_dropped,
        "audio-rate variants have equal trace denominators");
    CHECK(left_count > 0, "disabled counterpart retains nonempty chip trace");
    for (size_t i = 0; i < left_count; ++i)
        CHECK(same_write(&left[i], &right[i]), "audio-rate variants have equal trace records");
}

static void run_disabled(const profile_case *profile)
{
    gw_machine *disabled = fresh(0, profile), *enabled = fresh(TEST_RATE, profile);
    measured disabled_samples = {0}, enabled_samples = {0};
    disabled_samples.pcm_hash = enabled_samples.pcm_hash = UINT64_C(14695981039346656037);
    CHECK(gw_test_state_digest(disabled) == gw_test_state_digest(enabled),
        "audio rate is excluded from fresh machine digest");
    for (unsigned field = 1; field <= 4; ++field) {
        uint64_t target = (uint64_t)field * profile->field_ticks;
        gw_run_result a = advance(disabled, target, GW_RUN_CONTINUE_PAST_FIELD);
        gw_run_result b = advance(enabled, target, GW_RUN_CONTINUE_PAST_FIELD);
        CHECK(a.actual_tick == b.actual_tick, "audio-rate variants reach equal field ticks");
        drain(disabled, &disabled_samples, 1);
        drain(enabled, &enabled_samples, 0);
        CHECK(disabled_samples.frames == 0, "disabled machine produces no PCM");
        CHECK(enabled_samples.frames == frames_at(b.actual_tick, TEST_RATE, profile->hz),
            "enabled machine produces N(T) frames");
        CHECK(gw_test_state_digest(disabled) == gw_test_state_digest(enabled),
            "audio enabled and disabled state digests match at every field");
        compare_traces(disabled, enabled);
    }
    {
        uint64_t before = gw_test_state_digest(enabled);
        int16_t samples[GW_AUDIO_QUEUE_FRAMES][2];
        gw_audio_read_result read = {0};
        read.struct_size = sizeof(read);
        read.version = GW_API_VERSION;
        CHECK(gw_audio_read(enabled, &samples[0][0], GW_AUDIO_QUEUE_FRAMES, &read) == GW_OK,
            "read audio observation");
        CHECK(gw_configure_audio_trace(enabled, 0) == GW_OK, "clear audio trace observation");
        CHECK(gw_configure_audio_trace(enabled, GW_AUDIO_TRACE_CAPACITY) == GW_OK,
            "restore audio trace capacity");
        CHECK(gw_configure_diagnostics(enabled, 0) == GW_OK, "clear diagnostics observation");
        CHECK(gw_test_state_digest(enabled) == before,
            "PCM reads, trace configuration and diagnostics are excluded from digest");
    }
    gw_destroy(disabled);
    gw_destroy(enabled);
    free(disabled_samples.pcm);
    free(enabled_samples.pcm);
}

static void event_digest_changes(void)
{
    const profile_case profile = {GW_PROFILE_VA3_NTSC_U, UINT64_C(53693175),
        UINT32_C(896040), 4};
    gw_machine *a = fresh(0, &profile);
    gw_machine *b = fresh(0, &profile);
    gw_event event = {sizeof(event), GW_API_VERSION, 1000, GW_EVENT_PAD_STATE, 0, GW_BUTTON_A, 0};
    uint64_t before = gw_test_state_digest(a);
    CHECK(before == gw_test_state_digest(b), "same fresh inputs have same digest");
    CHECK(gw_schedule_event(a, &event) == GW_OK, "queue an input event");
    CHECK(before != gw_test_state_digest(a), "queued event changes digest");
    gw_destroy(a);
    gw_destroy(b);
}
#endif

int main(int argc, char **argv)
{
    FILE *file;
    unsigned requested_fields = 4;
    CHECK((argc >= 3 && argc <= 5) &&
          (argc == 3 || (strcmp(argv[1], "chunk") == 0 && strtoul(argv[3], NULL, 10) > 0)),
          "usage: audio_chunk_equivalence chunk|disabled ROM [chunk-field-count [trace-count]]");
    file = fopen(argv[2], "rb");
    CHECK(file != NULL, "open sweep ROM");
    rom_size = fread(rom_image, 1, sizeof(rom_image), file);
    CHECK(rom_size >= GW_MIN_ROM_SIZE && fclose(file) == 0, "read sweep ROM");
    if (strcmp(argv[1], "chunk") == 0) {
        if (argc >= 4) {
            char *end = NULL;
            unsigned long fields = strtoul(argv[3], &end, 10);
            CHECK(end != argv[3] && *end == '\0' && fields > 0 && fields <= 1000,
                "chunk field count is a bounded positive integer");
            requested_fields = (unsigned)fields;
        }
        if (argc == 5) {
            char *end = NULL;
            unsigned long count = strtoul(argv[4], &end, 10);
            CHECK(end != argv[4] && *end == '\0' && count > 0,
                "trace count is a positive integer");
            expected_trace_count = (size_t)count;
        }
        expect_fm_reset = strstr(argv[2], "fm_script") != NULL;
        run_chunks(requested_fields, strstr(argv[2], "psg_sweep") != NULL);
#ifdef GW_TEST_HOOKS
        event_digest_changes();
#endif
    } else if (strcmp(argv[1], "disabled") == 0) {
#ifdef GW_TEST_HOOKS
        {
            const profile_case u = {GW_PROFILE_VA3_NTSC_U, UINT64_C(53693175),
                UINT32_C(896040), 4};
            const profile_case e = {GW_PROFILE_VA3_PAL_E, UINT64_C(53203424),
                UINT32_C(1070460), 4};
            run_disabled(&u);
            run_disabled(&e);
        }
#else
        CHECK(0, "disabled mode requires test hooks");
#endif
    } else {
        CHECK(0, "unknown mode");
    }
    puts("audio_chunk_equivalence: PASS");
    return 0;
}
