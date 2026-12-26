/* SPDX-License-Identifier: MIT */
#include <genewhip/genewhip.h>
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

int main(int argc, char **argv)
{
    if (argc != 3 || gw_api_version() != 12) return 2;
    Observation e = {0}, u = {0};
    if (run_image(argv[1], 'E', &e) || run_image(argv[2], 'U', &u)) return 3;
    if (e.bits != 0x80 || e.ticks != 896040 || e.notice != GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED ||
        u.bits != 0x80 || u.ticks != 896040 || u.notice != 0) return 4;
    if (e.counter != 1 || u.counter != 1 || e.color != 0xff0000 || u.color != 0xff0000 || e.pcm != 801 || u.pcm != 801) {
        fprintf(stderr, "E counter=%u color=%06x PCM=%u; U counter=%u color=%06x PCM=%u\n",
            e.counter, e.color, e.pcm, u.counter, u.color, u.pcm);
        return 5;
    }
    puts("E observed bits=80 ticks=896040 (expected C0/1070460); U observed bits=80 ticks=896040 (expected 80/896040)");
    puts("Both reach field two with counter=1, red=ff0000, PCM=801, zero loss and field-complete stop");
    return 0;
}
