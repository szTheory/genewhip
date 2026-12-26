/* SPDX-License-Identifier: MIT */
#include "../api/contract.h"
#include "../../src/audio_out.h"

typedef struct u128_pair { uint64_t hi, lo; } u128_pair;

static u128_pair multiply_u64_u32(uint64_t a, uint32_t b)
{
    uint64_t low = (uint64_t)(uint32_t)a * b;
    uint64_t high = (a >> 32) * b;
    u128_pair p;
    p.lo = low + (high << 32);
    p.hi = (high >> 32) + (p.lo < low);
    return p;
}

static uint64_t divide_u128_u64(u128_pair n, uint64_t d)
{
    uint64_t rem = 0, quotient = 0;
    int bit;
    for (bit = 127; bit >= 0; --bit) {
        uint64_t incoming = bit >= 64 ? ((n.hi >> (bit - 64)) & 1u) :
            ((n.lo >> bit) & 1u);
        rem = rem * 2u + incoming;
        if (rem >= d) {
            rem -= d;
            if (bit < 64) quotient |= UINT64_C(1) << bit;
            else CHECK(0, "frame quotient fits uint64");
        }
    }
    return quotient;
}

static uint64_t expected_frames(uint64_t tick, uint32_t rate)
{
    return divide_u128_u64(multiply_u64_u32(tick, rate), GW_MASTER_HZ);
}

static uint64_t expected_clock_frames(uint64_t tick, uint32_t rate, uint64_t hz)
{
    return divide_u128_u64(multiply_u64_u32(tick, rate), hz);
}

static gw_machine *create_rate(uint32_t rate)
{
    gw_config config = {0};
    gw_machine *m = NULL;
    config.struct_size = sizeof(config);
    config.version = GW_API_VERSION;
    config.profile = GW_PROFILE_VA3_NTSC_U;
    config.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    config.audio_rate_hz = rate;
    CHECK(gw_create(&config, &m) == GW_OK, "create rate");
    return m;
}

static gw_machine *create_profile_rate(uint32_t rate, uint32_t profile)
{
    gw_config config = {0};
    gw_machine *m = NULL;
    config.struct_size = sizeof(config);
    config.version = GW_API_VERSION;
    config.profile = profile;
    config.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    config.audio_rate_hz = rate;
    CHECK(gw_create(&config, &m) == GW_OK, "create profile rate");
    return m;
}

static void load_spin_rom(gw_machine *m)
{
    uint8_t rom[1024];
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load spin ROM");
}

static gw_audio_read_result read_audio(gw_machine *m, int16_t *out, uint32_t capacity)
{
    gw_audio_read_result result = {0};
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    CHECK(gw_audio_read(m, out, capacity, &result) == GW_OK, "audio read");
    return result;
}

static void api_contract(void)
{
    const uint32_t accepted[] = {0, 8000, 192000};
    uint8_t rom[1024];
    size_t i;
    for (i = 0; i < sizeof(accepted) / sizeof(accepted[0]); ++i) {
        gw_machine *m = create_rate(accepted[i]);
        gw_destroy(m);
    }
    {
        const uint32_t rejected[] = {7999, 192001};
        for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i) {
            gw_config config = {0};
            gw_machine *m = (gw_machine *)(uintptr_t)0x1234;
            config.struct_size = sizeof(config); config.version = GW_API_VERSION;
            config.profile = GW_PROFILE_VA3_NTSC_U;
            config.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
            config.audio_rate_hz = rejected[i];
            CHECK(gw_create(&config, &m) == GW_ERROR_ARGUMENT, "out-of-range rate rejected");
            CHECK(m == (gw_machine *)(uintptr_t)0x1234, "failed create preserves output");
        }
    }
    rom_init(rom, sizeof(rom));
    {
        gw_machine *unloaded = create_rate(48000);
        int16_t out[8];
        gw_audio_read_result result;
        int16_t before_out[8];
        memset(out, 0xa5, sizeof(out)); memcpy(before_out, out, sizeof(out));
        memset(&result, 0x5a, sizeof(result));
        result.struct_size = sizeof(result); result.version = GW_API_VERSION;
        {
            gw_audio_read_result before = result;
            CHECK(gw_audio_read(unloaded, out, 8, &result) == GW_ERROR_NOT_LOADED,
                "unloaded read rejected");
            CHECK(memcmp(&result, &before, sizeof(result)) == 0 &&
                memcmp(out, before_out, sizeof(out)) == 0, "unloaded read preserves outputs");
        }
        gw_destroy(unloaded);
    }
    {
        gw_machine *m = create_rate(48000);
        int16_t out[8];
        gw_audio_read_result result, before;
        memset(out, 0xa5, sizeof(out));
        memset(&result, 0x6b, sizeof(result)); result.struct_size = sizeof(result);
        result.version = GW_API_VERSION; before = result;
        CHECK(gw_audio_read(NULL, out, 8, &result) == GW_ERROR_ARGUMENT, "null machine");
        CHECK(memcmp(&result, &before, sizeof(result)) == 0, "null machine output unchanged");
        CHECK(gw_audio_read(m, NULL, 8, &result) == GW_ERROR_ARGUMENT, "null output");
        CHECK(memcmp(&result, &before, sizeof(result)) == 0, "null output result unchanged");
        CHECK(gw_audio_read(m, out, 8, NULL) == GW_ERROR_ARGUMENT, "null result");
        CHECK(gw_audio_read(m, out, 0, &result) == GW_ERROR_ARGUMENT, "zero capacity");
        CHECK(memcmp(&result, &before, sizeof(result)) == 0, "argument failures unchanged");
        if (SIZE_MAX == UINT32_MAX) {
            CHECK(gw_audio_read(m, out, UINT32_MAX, &result) == GW_ERROR_ARGUMENT,
                "byte-size overflow rejected");
            CHECK(memcmp(&result, &before, sizeof(result)) == 0, "overflow failure unchanged");
        }
        result.struct_size--;
        CHECK(gw_audio_read(m, out, 8, &result) == GW_ERROR_VERSION, "wrong size rejected");
        result = before; result.version--;
        CHECK(gw_audio_read(m, out, 8, &result) == GW_ERROR_VERSION, "wrong version rejected");
        CHECK(memcmp(out, (int16_t[8]){(int16_t)0xa5a5,(int16_t)0xa5a5,(int16_t)0xa5a5,
            (int16_t)0xa5a5,(int16_t)0xa5a5,(int16_t)0xa5a5,(int16_t)0xa5a5,
            (int16_t)0xa5a5}, sizeof(out)) == 0, "failed reads preserve buffer");
        gw_destroy(m);
    }
    {
        gw_machine *disabled = create_rate(0);
        int16_t out[8];
        gw_audio_read_result result;
        load_spin_rom(disabled);
        CHECK(run_field(disabled, GW_FIELD_TICKS).stop_reason == GW_STOP_FIELD_COMPLETE,
            "disabled audio field run");
        result = read_audio(disabled, out, 8);
        CHECK(result.produced == 0 && result.flags == GW_AUDIO_FLAG_DISABLED,
            "disabled read shape");
        gw_destroy(disabled);
    }
    {
        gw_machine *m = create_rate(48000);
        int16_t out[GW_AUDIO_QUEUE_FRAMES * 2];
        gw_audio_read_result part, rest;
        gw_run_result r;
        load_spin_rom(m);
        r = run_field(m, GW_FIELD_TICKS);
        part = read_audio(m, out, 100);
        rest = read_audio(m, out, GW_AUDIO_QUEUE_FRAMES);
        CHECK(part.first_index == 0 && part.produced == 100, "first partial read");
        CHECK(rest.first_index == 100 && rest.produced > 0, "partial read indices continue");
        CHECK(part.first_index + part.produced == rest.first_index, "partial indices contiguous");
        CHECK(rest.mix_id == GW_AUDIO_MIX_V1 && rest.filter_id == GW_AUDIO_FILTER_BLEP_V1,
            "mix and filter identity");
        (void)r;
        gw_destroy(m);
    }
    {
        gw_machine *m = create_rate(48000);
        int16_t out[GW_AUDIO_QUEUE_FRAMES * 2];
        gw_audio_read_result first, after_reset, after_load;
        load_spin_rom(m);
        run_field(m, GW_FIELD_TICKS);
        first = read_audio(m, out, 100);
        CHECK(gw_console_reset(m) == GW_OK, "console reset preserves audio state");
        run_field(m, 2u * (uint64_t)GW_FIELD_TICKS);
        after_reset = read_audio(m, out, GW_AUDIO_QUEUE_FRAMES);
        CHECK(after_reset.first_index >= first.first_index + first.produced,
            "console reset keeps absolute index");
        CHECK(gw_cold_init(m) == GW_OK, "cold init resets audio indices");
        run_field(m, GW_FIELD_TICKS);
        after_load = read_audio(m, out, GW_AUDIO_QUEUE_FRAMES);
        CHECK(after_load.first_index == 0 && after_load.lost == 0,
            "cold init restarts audio indices");
        CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "reload ROM resets audio indices");
        run_field(m, GW_FIELD_TICKS);
        after_load = read_audio(m, out, GW_AUDIO_QUEUE_FRAMES);
        CHECK(after_load.first_index == 0 && after_load.lost == 0, "load restarts audio indices");
        gw_destroy(m);
    }
}

static void count_contract(void)
{
#ifdef GW_TEST_HOOKS
    const uint32_t rates[] = {0, 8000, 22050, 44100, 48000, 192000};
    const uint32_t profiles[] = {GW_PROFILE_VA3_NTSC_U,
        GW_PROFILE_VA3_NTSC_J, GW_PROFILE_VA3_PAL_E};
    const uint64_t clocks[] = {UINT64_C(53693175), UINT64_C(53693175),
        UINT64_C(53203424)};
    const uint64_t fields[] = {UINT64_C(896040), UINT64_C(896040),
        UINT64_C(1070460)};
    uint64_t seed = UINT64_C(0x9e3779b97f4a7c15);
    size_t p, r, i;
    CHECK(gw_test_audio_frames_at(UINT64_C(1234567), 22050) == 506u &&
        gw_test_audio_frames_at_clock(UINT64_C(1234567), 22050,
            UINT64_C(53203424)) == 511u,
        "failing-before NTSC grid differs from independent PAL grid");
    CHECK(gw_test_audio_phase_at_clock(38u, 22050, UINT64_C(53693175)) == 0u &&
        gw_test_audio_phase_at_clock(38u, 22050, UINT64_C(53203424)) == 1u,
        "same-frame PAL phase differs from old NTSC placement");
    for (p = 0; p < sizeof(profiles) / sizeof(profiles[0]); ++p) {
        for (r = 0; r < sizeof(rates) / sizeof(rates[0]); ++r) {
            uint64_t ticks[] = {0, 1, clocks[p] / (rates[r] ? rates[r] : 1u) -
                    (rates[r] ? 1u : 0u), clocks[p] / (rates[r] ? rates[r] : 1u),
                clocks[p] - 1u, clocks[p], clocks[p] + 1u,
                fields[p] - 1u, fields[p], fields[p] + 1u,
                2u * fields[p] - 1u, 2u * fields[p], 2u * fields[p] + 1u,
                GW_MAX_TARGET_TICK};
            for (i = 0; i < sizeof(ticks) / sizeof(ticks[0]); ++i) {
                uint64_t want = expected_clock_frames(ticks[i], rates[r], clocks[p]);
                CHECK(gw_test_audio_frames_at_clock(ticks[i], rates[r], clocks[p]) == want,
                    "independent profile frame count exact");
                {
                    uint64_t rem = (ticks[i] % clocks[p]) * rates[r];
                    uint32_t want_phase = (uint32_t)((rem % clocks[p]) * 64u /
                        clocks[p]);
                    CHECK(gw_test_audio_phase_at_clock(ticks[i], rates[r], clocks[p]) ==
                        want_phase, "independent profile phase exact");
                }
                if (p != 2u)
                    CHECK(gw_test_audio_frames_at(ticks[i], rates[r]) ==
                        expected_clock_frames(ticks[i], rates[r], UINT64_C(53693175)),
                        "original NTSC count pin retained");
            }
        }
    }
    for (i = 0; i < 10000; ++i) {
        uint64_t tick;
        uint32_t rate;
        size_t profile;
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        tick = seed & GW_MAX_TARGET_TICK;
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        rate = (uint32_t)(seed % (192000u + 1u));
        profile = i % 3u;
        CHECK(gw_test_audio_frames_at_clock(tick, rate, clocks[profile]) ==
            expected_clock_frames(tick, rate, clocks[profile]),
            "random profile frame count exact");
    }

    /* The pinned cumulative kernel is differenced into the ring at the
     * independently derived index and phase. Signed residuals must sum exactly
     * to each channel delta, including wrapped slots. */
    {
        const uint32_t rate = 48000;
        const uint64_t hz = UINT64_C(53203424);
        const uint32_t ring_frames = GW_AUDIO_QUEUE_FRAMES + GW_BLEP_TAPS;
        uint64_t ticks[] = {0, (UINT64_C(63) * hz + rate * 64u - 1u) /
                (rate * 64u), (uint64_t)(ring_frames - 4u) * hz / rate};
        size_t t;
        for (t = 0; t < sizeof(ticks) / sizeof(ticks[0]); ++t) {
            gw_machine *m = create_profile_rate(rate, GW_PROFILE_VA3_PAL_E);
            int32_t expected[GW_AUDIO_QUEUE_FRAMES + GW_BLEP_TAPS][2] = {{0}};
            uint64_t frame = expected_clock_frames(ticks[t], rate, hz);
            uint64_t rem = (ticks[t] % hz) * rate;
            uint32_t phase = (uint32_t)((rem % hz) * 64u / hz);
            int64_t added_l = 0, added_r = 0;
            uint32_t j;
            load_spin_rom(m);
            gw_audio_add_step(m, ticks[t], -12345, 23456);
            if (t == 0u || t == 1u)
                CHECK(phase == (t == 0u ? 0u : 63u),
                    "phase 0 and 63 controls selected");
            for (j = 0; j < GW_BLEP_TAPS; ++j) {
                int32_t prior = j ? gw_blep_kernel[phase][j - 1u] : 0;
                int32_t impulse = gw_blep_kernel[phase][j] - prior;
                uint32_t slot = (uint32_t)((frame + j) % ring_frames);
                int32_t left, right;
                if (j + 1u == GW_BLEP_TAPS) {
                    left = (int32_t)(-12345 - added_l);
                    right = (int32_t)(23456 - added_r);
                } else {
                    left = (int32_t)((int64_t)-12345 * impulse / GW_BLEP_SCALE);
                    right = (int32_t)((int64_t)23456 * impulse / GW_BLEP_SCALE);
                    added_l += left; added_r += right;
                }
                expected[slot][0] += left; expected[slot][1] += right;
            }
            for (j = 0; j < ring_frames; ++j)
                CHECK(m->audio.delta_ring[j][0] == expected[j][0] &&
                    m->audio.delta_ring[j][1] == expected[j][1],
                    "step ring matches indexed kernel and residual");
            CHECK(added_l + (-12345 - added_l) == -12345 &&
                added_r + (23456 - added_r) == 23456,
                "signed tap residual preserves both deltas");
            gw_destroy(m);
        }
    }
    {
        gw_machine *pal = create_profile_rate(48000, GW_PROFILE_VA3_PAL_E);
        gw_machine *disabled = create_profile_rate(0, GW_PROFILE_VA3_PAL_E);
        const uint64_t tick = UINT64_C(1234567);
        load_spin_rom(pal);
        load_spin_rom(disabled);
        gw_audio_finalise(pal, tick);
        gw_audio_finalise(disabled, tick);
        CHECK(pal->audio.finalised_frames == expected_clock_frames(tick, 48000,
            UINT64_C(53203424)), "direct PAL finalise uses selected clock");
        CHECK(disabled->audio.finalised_frames == 0 && disabled->audio.queue_count == 0,
            "zero rate remains disabled");
        gw_destroy(disabled);
        gw_destroy(pal);
    }
#endif
    {
        gw_machine *m = create_rate(48000);
        uint64_t seed = UINT64_C(0xd1b54a32d192ed03);
        uint64_t target = 0, drained = 0;
        int16_t out[GW_AUDIO_QUEUE_FRAMES * 2];
        size_t i;
        load_spin_rom(m);
        for (i = 0; i < 50; ++i) {
            gw_run_result run_result;
            gw_audio_read_result audio;
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            target = (target > snapshot(m).tick ? target : snapshot(m).tick) +
                1000u + (seed % GW_FIELD_TICKS);
            run_result = run(m, target);
            audio = read_audio(m, out, GW_AUDIO_QUEUE_FRAMES);
            CHECK(audio.first_index == drained, "cumulative first index");
            CHECK(audio.produced == expected_frames(run_result.actual_tick, 48000) - drained,
                "public count follows actual tick");
            CHECK(audio.lost == 0, "small split run has no loss");
            drained += audio.produced;
        }
        gw_destroy(m);
    }
    {
        const uint32_t rates[] = {0, 8000, 22050, 44100, 48000, 192000};
        const uint32_t profiles[] = {GW_PROFILE_VA3_NTSC_U,
            GW_PROFILE_VA3_NTSC_J, GW_PROFILE_VA3_PAL_E};
        const uint64_t clocks[] = {UINT64_C(53693175), UINT64_C(53693175),
            UINT64_C(53203424)};
        const uint64_t fields[] = {UINT64_C(896040), UINT64_C(896040),
            UINT64_C(1070460)};
        size_t p, r;
        for (p = 0; p < 3; ++p) for (r = 0; r < 6; ++r) {
            gw_machine *m = create_profile_rate(rates[r], profiles[p]);
            uint64_t drained = 0, observed = 0, target = 0, field;
            int16_t out[GW_AUDIO_QUEUE_FRAMES * 2];
            load_spin_rom(m);
            for (field = 1; field <= 120; ++field) {
                uint64_t end = field * fields[p];
                const uint64_t offsets[] = {fields[p] / 3u + 1u,
                    (2u * fields[p]) / 3u + 7u, fields[p]};
                size_t part;
                for (part = 0; part < 3; ++part) {
                    gw_run_result rr = run(m, (field - 1u) * fields[p] + offsets[part]);
                    uint64_t expected = expected_clock_frames(rr.actual_tick, rates[r], clocks[p]);
                    CHECK(rr.actual_tick >= target && rr.actual_tick <= end + 2000u,
                        "split run stays within bounded field target");
                    CHECK(expected >= observed, "cumulative frame oracle is monotonic");
                    observed = expected;
                    target = rr.actual_tick;
                    if (part == 2u && ((field + p + r) % 2u == 0u)) {
                        gw_audio_read_result audio = read_audio(m, out, GW_AUDIO_QUEUE_FRAMES);
                        CHECK(audio.first_index == drained, "profile count first index");
                        CHECK(audio.produced == observed - drained, "profile count follows actual tick");
                        CHECK(audio.lost == 0, "profile count drain has no loss");
                        CHECK((audio.flags & GW_AUDIO_FLAG_DISABLED) == (rates[r] == 0 ?
                            GW_AUDIO_FLAG_DISABLED : 0u), "profile count disabled flag");
                        drained += audio.produced;
                    }
                }
            }
            {
                gw_audio_read_result audio = read_audio(m, out, GW_AUDIO_QUEUE_FRAMES);
                CHECK(audio.first_index == drained, "final profile residual index");
                CHECK(audio.produced == observed - drained, "final profile residual count");
                CHECK(audio.lost == 0, "120 fields retain no loss");
                CHECK((audio.flags & GW_AUDIO_FLAG_DISABLED) == (rates[r] == 0 ?
                    GW_AUDIO_FLAG_DISABLED : 0u), "final disabled flag");
                CHECK(observed == expected_clock_frames(target, rates[r], clocks[p]),
                    "profile total matches independent wide oracle");
                if (rates[r] != 0) {
                    size_t other = p == 2u ? 0u : 2u;
                    CHECK(observed != expected_clock_frames(target, rates[r], clocks[other]),
                        "substituted profile denominator negative control differs");
                }
            }
            gw_destroy(m);
        }
    }
}

static size_t read_rom_file(const char *path, uint8_t *rom, size_t capacity)
{
    FILE *file = fopen(path, "rb");
    size_t size;
    CHECK(file != NULL, "open audible sweep ROM");
    size = fread(rom, 1, capacity, file);
    CHECK(!ferror(file) && fclose(file) == 0 && size >= GW_MIN_ROM_SIZE,
        "read audible sweep ROM");
    return size;
}

static void append_audio_ring(int16_t *ring, uint64_t *total,
    const int16_t *samples, uint32_t frames)
{
    for (uint32_t i = 0; i < frames; ++i) {
        size_t slot = (size_t)((*total + i) % GW_AUDIO_QUEUE_FRAMES);
        ring[slot * 2u] = samples[i * 2u];
        ring[slot * 2u + 1u] = samples[i * 2u + 1u];
    }
    *total += frames;
}

static void queue_overflow_profile(const char *sweep_path, uint32_t profile,
    uint64_t clock, uint64_t field_ticks)
{
    uint8_t *rom = (uint8_t *)malloc(GW_MAX_ROM_SIZE);
    size_t rom_size;
    gw_machine *undrained = create_profile_rate(192000, profile);
    gw_machine *drained = create_profile_rate(192000, profile);
    int16_t out[GW_AUDIO_QUEUE_FRAMES * 2];
    uint64_t target = 0, continuous_count = 0, continuous_clipped = 0;
    gw_run_result last_undrained = {0}, last_drained = {0};
    int16_t *continuous = (int16_t *)calloc((size_t)GW_AUDIO_QUEUE_FRAMES * 2u,
        sizeof(*continuous));
    CHECK(rom != NULL && continuous != NULL, "allocate bounded overflow comparisons");
    rom_size = read_rom_file(sweep_path, rom, GW_MAX_ROM_SIZE);
    CHECK(gw_load_rom(undrained, rom, rom_size) == GW_OK &&
        gw_load_rom(drained, rom, rom_size) == GW_OK, "load same audible sweep");
    free(rom);
    for (unsigned field = 0; field < 5; ++field) {
        gw_audio_read_result audio;
        uint8_t ram_a[GW_RAM_SIZE], ram_b[GW_RAM_SIZE];
        target += field_ticks;
        last_undrained = run_field(undrained, target);
        last_drained = run_field(drained, target);
        audio = read_audio(drained, out, GW_AUDIO_QUEUE_FRAMES);
        CHECK(audio.lost == 0 && audio.first_index == continuous_count,
            "per-field drain avoids loss and keeps indices");
        append_audio_ring(continuous, &continuous_count, out, audio.produced);
        continuous_clipped = audio.clipped;
        CHECK(last_undrained.actual_tick == last_drained.actual_tick &&
            last_undrained.stop_reason == last_drained.stop_reason,
            "field drain does not change run result");
        CHECK(gw_peek_memory(undrained, 0xff0000, ram_a, sizeof(ram_a)) == GW_OK &&
            gw_peek_memory(drained, 0xff0000, ram_b, sizeof(ram_b)) == GW_OK &&
            memcmp(ram_a, ram_b, sizeof(ram_a)) == 0, "drain does not change work RAM");
    }
    {
        gw_audio_read_result result = {0};
        uint64_t expected = expected_clock_frames(last_undrained.actual_tick, 192000, clock);
        unsigned nonzero = 0;
        result.struct_size = sizeof(result); result.version = GW_API_VERSION;
        CHECK(last_undrained.actual_tick == last_drained.actual_tick &&
            last_undrained.stop_reason == last_drained.stop_reason,
            "overflow does not change execution");
        CHECK(gw_audio_read(undrained, out, GW_AUDIO_QUEUE_FRAMES, &result) == GW_OK,
            "read overflow queue");
        CHECK(expected > GW_AUDIO_QUEUE_FRAMES && result.lost == expected - GW_AUDIO_QUEUE_FRAMES,
            "exact initial overflow loss");
        CHECK(result.produced == GW_AUDIO_QUEUE_FRAMES &&
            result.first_index == expected - GW_AUDIO_QUEUE_FRAMES,
            "overflow retains newest frame indices");
        CHECK(result.clipped == continuous_clipped, "overflow clip count matches drained control");
        CHECK(continuous_count == expected, "continuous control contains every frame");
        for (unsigned i = 0; i < result.produced * 2u; ++i) if (out[i] != 0) ++nonzero;
        CHECK(nonzero > 0, "audible overflow signal is nonzero");
        for (uint32_t i = 0; i < GW_AUDIO_QUEUE_FRAMES; ++i) {
            size_t slot = (size_t)((expected - GW_AUDIO_QUEUE_FRAMES + i) % GW_AUDIO_QUEUE_FRAMES);
            CHECK(out[i * 2u] == continuous[slot * 2u] &&
                out[i * 2u + 1u] == continuous[slot * 2u + 1u],
                "overflow retains exact newest audible stereo suffix");
        }
        {
            gw_audio_read_result first = {0}, second = {0}, drained_after;
            uint64_t before, total_read = GW_AUDIO_QUEUE_FRAMES + 3072u;
            target += 3u * field_ticks;
            last_undrained = run(undrained, target);
            before = expected_clock_frames(last_undrained.actual_tick, 192000, clock);
            while (last_drained.actual_tick < last_undrained.actual_tick) {
                uint64_t goal = last_drained.actual_tick + field_ticks;
                gw_audio_read_result part;
                if (goal > last_undrained.actual_tick) goal = last_undrained.actual_tick;
                last_drained = run(drained, goal);
                part = read_audio(drained, out, GW_AUDIO_QUEUE_FRAMES);
                CHECK(part.lost == 0, "continued one-field drains avoid overflow");
                append_audio_ring(continuous, &continuous_count, out, part.produced);
                continuous_clipped = part.clipped;
            }
            first.struct_size = sizeof(first); first.version = GW_API_VERSION;
            CHECK(gw_audio_read(undrained, out, 3072, &first) == GW_OK &&
                first.first_index == before - GW_AUDIO_QUEUE_FRAMES && first.produced == 3072,
                "overflow partial first read");
            target += 2u * field_ticks;
            last_undrained = run(undrained, target);
            while (last_drained.actual_tick < last_undrained.actual_tick) {
                uint64_t goal = last_drained.actual_tick + field_ticks;
                gw_audio_read_result part;
                if (goal > last_undrained.actual_tick) goal = last_undrained.actual_tick;
                last_drained = run(drained, goal);
                part = read_audio(drained, out, GW_AUDIO_QUEUE_FRAMES);
                CHECK(part.lost == 0, "continued drained control avoids overflow");
                append_audio_ring(continuous, &continuous_count, out, part.produced);
                continuous_clipped = part.clipped;
                drained_after = part;
            }
            second.struct_size = sizeof(second); second.version = GW_API_VERSION;
            CHECK(gw_audio_read(undrained, out, GW_AUDIO_QUEUE_FRAMES, &second) == GW_OK,
                "overflow resumed read");
            expected = expected_clock_frames(last_undrained.actual_tick, 192000, clock);
            CHECK(last_undrained.actual_tick == last_drained.actual_tick &&
                last_undrained.stop_reason == last_drained.stop_reason,
                "resumed drain does not change execution");
            CHECK(second.first_index == expected - GW_AUDIO_QUEUE_FRAMES,
                "overflow resumed absolute index");
            CHECK(second.lost == expected - total_read - GW_AUDIO_QUEUE_FRAMES,
                "overflow resumed cumulative loss accounts for reads");
            CHECK(second.clipped == drained_after.clipped,
                "resumed overflow clip count matches drained control");
            CHECK(continuous_count == expected, "resumed continuous control count");
            for (uint32_t i = 0; i < GW_AUDIO_QUEUE_FRAMES; ++i) {
                size_t slot = (size_t)((second.first_index + i) % GW_AUDIO_QUEUE_FRAMES);
                CHECK(out[i * 2u] == continuous[slot * 2u] &&
                    out[i * 2u + 1u] == continuous[slot * 2u + 1u],
                    "resumed overflow retains exact continuous stereo suffix");
            }
        }
    }
    free(continuous);
    gw_destroy(undrained); gw_destroy(drained);
}

static void queue_overflow(const char *sweep_path)
{
    queue_overflow_profile(sweep_path, GW_PROFILE_VA3_NTSC_U,
        UINT64_C(53693175), UINT64_C(896040));
    queue_overflow_profile(sweep_path, GW_PROFILE_VA3_PAL_E,
        UINT64_C(53203424), UINT64_C(1070460));
}

int main(int argc, char **argv)
{
    CHECK((argc == 2 && strcmp(argv[1], "overflow") != 0) ||
        (argc == 3 && strcmp(argv[1], "overflow") == 0),
        "usage: audio_contract {api|count|overflow [sweep-rom]}");
    if (strcmp(argv[1], "api") == 0) api_contract();
    else if (strcmp(argv[1], "count") == 0) count_contract();
    else if (strcmp(argv[1], "overflow") == 0) queue_overflow(argv[2]);
    else CHECK(0, "unknown audio contract mode");
    printf("audio_contract %s: PASS\n", argv[1]);
    return 0;
}
