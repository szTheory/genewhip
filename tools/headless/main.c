/* SPDX-License-Identifier: MIT
 * gw_headless: runs a cartridge through the SDL-free session and prints one
 * JSON line per field plus a final line, so a desktop session recorded with an
 * input log can be reproduced and compared exactly.
 */
#include "input_log.h"
#include "rom_file.h"
#include "save_file.h"
#include "session.h"
#include "route_controller.h"
#include <dirent.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#define GW_MAX_FIELD_ROW_BYTES (320u * 4u)
#define GW_ROUTE_CAPTURE_AUDIO_MAX_BYTES (16u * 1024u * 1024u)

static uint8_t rom_buffer[GW_MAX_IMAGE_SIZE];
static uint8_t save_buffer[GW_SAVE_SIZE_8K];
static gw_audio_write audio_trace[GW_AUDIO_TRACE_CAPACITY];

static int usage(void)
{
    fputs("usage: gw_headless ROM --fields N [--replay LOG] [--record LOG] [--port-device P1 P2]\n"
          "                 [--route-plan FILE --route-report FILE]\n"
          "                 [--route-instruction-probe PC [--route-probe-stack-before-a7] [--route-probe-only]]\n"
          "                 [--dump-fields DIR [--capture-field N | --capture-attempt-tick A T]] [--peek ADDRESS LENGTH]\n"
          "                 [--audio-rate N] [--dump-audio FILE] [--dump-audio-trace FILE]\n"
          "                 [--dump-instruction-trace FILE]\n"
          "                 [--save FILE --save-profile none|sram-8k]\n"
          "                 [--region auto|U|J|E] [--print-timing]\n"
          "                 [--stop-on-unsupported]\n"
          "                 [--print-image-info]\n"
          "                 [--mapper none|sega]\n"
          "  devices: pad3 | none\n", stderr);
    return 2;
}

static int parse_count(const char *text, unsigned long long max, unsigned long long *value)
{
    char *end = NULL;
    unsigned long long parsed;
    if (!text || !text[0] || text[0] == '-') return 0;
    parsed = strtoull(text, &end, 10);
    if (!end || *end || parsed > max) return 0;
    *value = parsed;
    return 1;
}

static int dump_audio_frames(FILE *out, const int16_t *frames, uint32_t count)
{
    uint8_t bytes[4096];
    uint32_t offset = 0;
    while (offset < count) {
        uint32_t batch = count - offset;
        if (batch > sizeof(bytes) / 4u) batch = (uint32_t)(sizeof(bytes) / 4u);
        for (uint32_t i = 0; i < batch; ++i) {
            uint16_t left = (uint16_t)frames[2u * (offset + i)];
            uint16_t right = (uint16_t)frames[2u * (offset + i) + 1u];
            bytes[4u * i] = (uint8_t)left;
            bytes[4u * i + 1u] = (uint8_t)(left >> 8);
            bytes[4u * i + 2u] = (uint8_t)right;
            bytes[4u * i + 3u] = (uint8_t)(right >> 8);
        }
        if (fwrite(bytes, 4u, batch, out) != batch) return 1;
        offset += batch;
    }
    return 0;
}

static int dump_audio_trace(const gw_machine *machine, const char *path)
{
    size_t count = 0;
    uint64_t dropped = 0;
    FILE *out;
    if (gw_get_audio_writes(machine, audio_trace, GW_AUDIO_TRACE_CAPACITY, &count, &dropped) != GW_OK) return 1;
    out = fopen(path, "wbx");
    if (!out) return 1;
    for (size_t i = 0; i < count; ++i) {
        const gw_audio_write *r = &audio_trace[i];
        if (fprintf(out, "{\"tick\":%llu,\"chip\":%u,\"reg\":%u,\"value\":%u,\"source\":%u}\n",
            (unsigned long long)r->tick, (unsigned)r->chip, (unsigned)r->reg,
            (unsigned)r->value, (unsigned)r->source) < 0) { fclose(out); return 1; }
    }
    if (fprintf(out, "{\"dropped\":%llu}\n", (unsigned long long)dropped) < 0) { fclose(out); return 1; }
    return fclose(out) != 0;
}

static int dump_instruction_trace(const gw_machine *machine, const char *path)
{
    gw_diagnostic_event events[GW_DIAGNOSTIC_CAPACITY];
    size_t count = 0;
    uint64_t dropped = 0;
    FILE *out = fopen(path, "wb");
    if (!out) return 1;
    if (gw_get_diagnostic_events(machine, events, GW_DIAGNOSTIC_CAPACITY, &count, &dropped) != GW_OK) {
        fclose(out);
        return 1;
    }
    for (size_t i = 0; i < count; ++i) {
        const gw_diagnostic_event *r = &events[i];
        if (fprintf(out, "{\"tick\":%llu,\"pc\":%u,\"opcode\":%u,\"stop_reason\":%u,\"fault_address\":%u}\n",
            (unsigned long long)r->tick, (unsigned)r->instruction_address,
            (unsigned)r->opcode, (unsigned)r->stop_reason, (unsigned)r->fault_address) < 0) {
            fclose(out);
            return 1;
        }
    }
    gw_diagnostic_record state;
    memset(&state, 0, sizeof(state));
    state.struct_size = sizeof(state);
    state.version = GW_API_VERSION;
    if (gw_get_diagnostics(machine, &state) != GW_OK) { fclose(out); return 1; }
    if (fprintf(out, "{\"count\":%zu,\"dropped\":%llu,\"state\":{\"tick\":%llu,\"pc\":%u,\"sr\":%u,\"d\":[",
        count, (unsigned long long)dropped, (unsigned long long)state.tick,
        (unsigned)state.pc, (unsigned)state.sr) < 0) { fclose(out); return 1; }
    for (size_t i = 0; i < 8; ++i)
        if (fprintf(out, "%s%u", i ? "," : "", (unsigned)state.d[i]) < 0) { fclose(out); return 1; }
    if (fputs("],\"a\":[", out) == EOF) { fclose(out); return 1; }
    for (size_t i = 0; i < 8; ++i)
        if (fprintf(out, "%s%u", i ? "," : "", (unsigned)state.a[i]) < 0) { fclose(out); return 1; }
    if (fprintf(out, "],\"stop_reason\":%u}}\n", (unsigned)state.stop_reason) < 0) {
        fclose(out);
        return 1;
    }
    return fclose(out) != 0;
}

/* Writes field-<sequence>.bin (height rows of width*4 bytes, pitch removed, each pixel
 * 0x00RRGGBB as four little-endian bytes) and field-<sequence>.json into an existing
 * directory. File names come from the integer sequence only. Returns 0 on success. */
static int dump_field(const gw_session *session, const char *dir, int exclusive)
{
    gw_video_field field;
    const uint32_t *pixels = NULL;
    char path[4096];
    FILE *out;
    uint8_t row[GW_MAX_FIELD_ROW_BYTES];
    if (gw_session_field(session, &field, &pixels) != 0) return 1;
    if (!field.width || field.width > sizeof(row) / 4u ||
        (exclusive && (field.width != 320u || field.height != 224u))) return 1;
    if (snprintf(path, sizeof(path), "%s/field-%llu.bin", dir, (unsigned long long)field.sequence) >= (int)sizeof(path)) return 1;
    out = fopen(path, exclusive ? "wbx" : "wb");
    if (!out) return 1;
    for (uint32_t y = 0; y < field.height; ++y) {
        const uint32_t *src = (const uint32_t *)((const uint8_t *)pixels + (size_t)y * field.pitch_bytes);
        for (uint32_t x = 0; x < field.width; ++x) {
            row[x * 4u] = (uint8_t)(src[x] & 0xffu);
            row[x * 4u + 1u] = (uint8_t)((src[x] >> 8) & 0xffu);
            row[x * 4u + 2u] = (uint8_t)((src[x] >> 16) & 0xffu);
            row[x * 4u + 3u] = (uint8_t)(src[x] >> 24);
        }
        if (fwrite(row, 1, field.width * 4u, out) != field.width * 4u) { fclose(out); return 1; }
    }
    if (fclose(out) != 0) return 1;
    if (snprintf(path, sizeof(path), "%s/field-%llu.json", dir, (unsigned long long)field.sequence) >= (int)sizeof(path)) return 1;
    out = fopen(path, exclusive ? "wbx" : "wb");
    if (!out) return 1;
    if (fprintf(out, "{\"sequence\":%llu,\"width\":%u,\"height\":%u,\"row_bytes\":%u,"
            "\"pixel\":\"uint32 0x00RRGGBB little-endian\",\"end_tick\":%llu}\n",
            (unsigned long long)field.sequence, (unsigned)field.width, (unsigned)field.height,
            (unsigned)(field.width * 4u), (unsigned long long)field.end_tick) < 0) { (void)fclose(out); return 1; }
    return fclose(out) != 0;
}

static int route_capture_directory_ready(const char *dir)
{
    struct stat info;
    DIR *directory;
    struct dirent *entry;
#ifndef _WIN32
    if (lstat(dir, &info) != 0 || !S_ISDIR(info.st_mode) || S_ISLNK(info.st_mode) || info.st_uid != geteuid()) return 0;
#else
    if (stat(dir, &info) != 0 || !S_ISDIR(info.st_mode)) return 0;
#endif
    directory = opendir(dir);
    if (!directory) return 0;
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
            (void)closedir(directory);
            return 0;
        }
    }
    if (closedir(directory) != 0) return 0;
    return 1;
}

typedef struct route_capture {
    FILE *audio_out;
    const char *field_dir;
    unsigned long long field_sequence;
    unsigned long long source_attempt;
    unsigned long long source_tick;
    uint64_t audio_bytes;
    int captured;
    const char *capture_identity;
} route_capture;

static int route_capture_field(void *context, const gw_session *session)
{
    route_capture *capture = (route_capture *)context;
    if (gw_session_print_field(session, stdout) != 0) return 1;
    if (capture->field_dir) {
        uint32_t observed_attempt = 0, observed_tick = 0;
        int selected = !capture->captured && capture->field_sequence && session->fields == capture->field_sequence;
        if (capture->source_attempt) {
            uint8_t attempt[2], tick[2];
            if (gw_peek_memory(session->machine, 0x00ff140e, attempt, sizeof(attempt)) != GW_OK ||
                gw_peek_memory(session->machine, 0x00ff1410, tick, sizeof(tick)) != GW_OK) return 1;
            observed_attempt = (uint32_t)((uint16_t)attempt[0] << 8 | attempt[1]);
            observed_tick = (uint32_t)((uint16_t)tick[0] << 8 | tick[1]);
            selected = !capture->captured && observed_attempt == capture->source_attempt && observed_tick >= capture->source_tick;
        }
        if (selected) {
            gw_video_field field;
            const uint32_t *pixels = NULL;
            uint8_t actor_x[2], actor_y[2], tank_p1x[2], tank_p1y[2], tank_p2x[2], tank_p2y[2];
            uint32_t actor_x_px = 0, actor_y_px = 0;
            uint32_t p1x = 0, p1y = 0, p2x = 0, p2y = 0;
            char path[4096];
            FILE *metadata;
            if (!route_capture_directory_ready(capture->field_dir) || dump_field(session, capture->field_dir, 1) != 0 ||
                gw_session_field(session, &field, &pixels) != 0) return 1;
            (void)pixels;
            if (capture->source_attempt) {
                if (gw_peek_memory(session->machine, 0x00ff18c5, actor_x, sizeof(actor_x)) != GW_OK ||
                    gw_peek_memory(session->machine, 0x00ff18c9, actor_y, sizeof(actor_y)) != GW_OK) return 1;
                actor_x_px = (uint32_t)actor_x[0] * 256u + actor_x[1];
                actor_y_px = (uint32_t)actor_y[0] * 256u + actor_y[1];
            } else {
                if (gw_peek_memory(session->machine, 0x00ff042c, tank_p1x, sizeof(tank_p1x)) != GW_OK ||
                    gw_peek_memory(session->machine, 0x00ff042e, tank_p1y, sizeof(tank_p1y)) != GW_OK ||
                    gw_peek_memory(session->machine, 0x00ff0438, tank_p2x, sizeof(tank_p2x)) != GW_OK ||
                    gw_peek_memory(session->machine, 0x00ff043a, tank_p2y, sizeof(tank_p2y)) != GW_OK) return 1;
                p1x = (uint32_t)tank_p1x[0] * 256u + tank_p1x[1];
                p1y = (uint32_t)tank_p1y[0] * 256u + tank_p1y[1];
                p2x = (uint32_t)tank_p2x[0] * 256u + tank_p2x[1];
                p2y = (uint32_t)tank_p2y[0] * 256u + tank_p2y[1];
            }
            if (snprintf(path, sizeof(path), "%s/route-capture.json", capture->field_dir) >= (int)sizeof(path)) return 1;
            metadata = fopen(path, "wbx");
            if (!metadata) return 1;
            if (capture->source_attempt) {
                if (fprintf(metadata, "{\"schema\":\"genewhip-phase6-route-capture-v1\",\"candidate_sha256\":\"%s\",\"field_sequence\":%llu,\"field\":%llu,\"attempt\":%u,\"source_tick\":%u,\"actor_x_px\":%u,\"actor_y_px\":%u}\n",
                    capture->capture_identity ? capture->capture_identity : "", (unsigned long long)field.sequence,
                    (unsigned long long)session->fields, observed_attempt, observed_tick, actor_x_px, actor_y_px) < 0) {
                    (void)fclose(metadata); return 1;
                }
            } else if (fprintf(metadata, "{\"schema\":\"genewhip-phase6-route-capture-v1\",\"candidate_sha256\":\"%s\",\"field_sequence\":%llu,\"field\":%llu,\"p1_x\":%u,\"p1_y\":%u,\"p2_x\":%u,\"p2_y\":%u}\n",
                    capture->capture_identity ? capture->capture_identity : "", (unsigned long long)field.sequence,
                    (unsigned long long)session->fields, p1x, p1y, p2x, p2y) < 0) {
                (void)fclose(metadata); return 1;
            }
            if (fclose(metadata) != 0) return 1;
            capture->captured = 1;
        }
    }
    if (capture->audio_out) {
        const int16_t *frames = NULL;
        uint32_t count = 0;
        gw_audio_read_result result;
        if (gw_session_audio(session, &frames, &count, &result) != 0 ||
            (uint64_t)count * 4u > GW_ROUTE_CAPTURE_AUDIO_MAX_BYTES - capture->audio_bytes ||
            dump_audio_frames(capture->audio_out, frames, count) != 0) return 1;
        capture->audio_bytes += (uint64_t)count * 4u;
    }
    return 0;
}

static int parse_device(const char *text, uint32_t *device)
{
    if (!strcmp(text, "pad3")) *device = GW_DEVICE_PAD3;
    else if (!strcmp(text, "none")) *device = GW_DEVICE_NONE;
    else return 0;
    return 1;
}

static const char *timing_profile_name(uint32_t profile)
{
    switch (profile) {
    case GW_PROFILE_VA3_NTSC_U: return "U";
    case GW_PROFILE_VA3_NTSC_J: return "J";
    case GW_PROFILE_VA3_PAL_E: return "E";
    default: return "unknown";
    }
}

static const char *timing_reason_name(uint32_t reason)
{
    switch (reason) {
    case GW_TIMING_REASON_EXPLICIT: return "explicit";
    case GW_TIMING_REASON_DECLARATION: return "declaration";
    case GW_TIMING_REASON_BLANK_FALLBACK: return "blank-fallback";
    default: return "unknown";
    }
}

static int print_timing(const gw_session *session)
{
    const gw_timing_info *timing = &session->timing;
    return fprintf(stdout,
        "{\"schema\":\"genewhip-timing-v1\",\"profile\":\"%s\",\"reason\":\"%s\","
        "\"ready\":%s,\"master_hz\":%llu,\"line_ticks\":%u,\"lines_per_field\":%u,"
        "\"field_ticks\":%u,\"load_flags\":%u}\n",
        timing_profile_name(timing->profile), timing_reason_name(timing->reason),
        timing->ready ? "true" : "false", (unsigned long long)timing->master_hz,
        timing->line_ticks, timing->lines_per_field, timing->field_ticks,
        session->load_result.flags) < 0;
}

int main(int argc, char **argv)
{
    gw_config config = {sizeof(gw_config), GW_API_VERSION, GW_PROFILE_AUTO,
        GW_RESET_DETERMINISTIC_ZERO, 0, {GW_DEVICE_PAD3, GW_DEVICE_PAD3}, 0, 0, 0};
    gw_session session;
    gw_input_log log;
    const char *rom_path = NULL, *replay_path = NULL, *record_path = NULL, *reason = NULL, *dump_dir = NULL;
    const char *dump_audio_path = NULL, *dump_trace_path = NULL, *dump_instruction_path = NULL;
    const char *route_plan_path = NULL, *route_report_path = NULL;
    const char *save_path = NULL;
    int save_write_blocked = 0;
    const char *save_block_reason = NULL;
    unsigned long long route_probe_pc = 0;
    unsigned long long route_stop_horizon = 308;
    int route_instruction_probe = 0;
    int route_probe_only = 0;
    int route_probe_stack_before_a7 = 0;
    int print_image_info = 0;
    int print_timing_info = 0;
    int stop_on_unsupported = 0;
    gw_session_route_plan route_plan = {0};
    FILE *route_report = NULL;
    FILE *audio_out = NULL;
    route_capture capture = {NULL, NULL, 0, 0, 0, 0, 0, NULL};
    const char *capture_identity = NULL;
    unsigned long long capture_field_sequence = 0, capture_attempt = 0, capture_tick = 0;
    unsigned long long fields = 0, peek_address = 0, peek_length = 0;
    int have_peek = 0;
    size_t rom_size = 0;
    int status, have_fields = 0, exit_code = 0;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--fields") && i + 1 < argc) {
            char *end = NULL;
            if (argv[i + 1][0] == '-') return usage();
            fields = strtoull(argv[++i], &end, 10);
            if (!*argv[i] || *end || fields == 0 || fields > UINT32_MAX) return usage();
            have_fields = 1;
        } else if (!strcmp(argv[i], "--replay") && i + 1 < argc) {
            replay_path = argv[++i];
        } else if (!strcmp(argv[i], "--record") && i + 1 < argc) {
            record_path = argv[++i];
        } else if (!strcmp(argv[i], "--dump-fields") && i + 1 < argc) {
            dump_dir = argv[++i];
        } else if (!strcmp(argv[i], "--capture-field") && i + 1 < argc) {
            if (!parse_count(argv[++i], UINT32_MAX, &capture_field_sequence) || !capture_field_sequence) return usage();
        } else if (!strcmp(argv[i], "--capture-attempt-tick") && i + 2 < argc) {
            if (!parse_count(argv[++i], UINT16_MAX, &capture_attempt) || !capture_attempt ||
                !parse_count(argv[++i], UINT16_MAX, &capture_tick)) return usage();
        } else if (!strcmp(argv[i], "--capture-identity") && i + 1 < argc) {
            capture_identity = argv[++i];
            if (strlen(capture_identity) != 64u) return usage();
            for (size_t n = 0; n < 64u; ++n) {
                const char c = capture_identity[n];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return usage();
            }
        } else if (!strcmp(argv[i], "--peek") && i + 2 < argc) {
            char *end = NULL;
            peek_address = strtoull(argv[i + 1], &end, 0);
            if (!*argv[i + 1] || *end || peek_address > 0xFFFFFFu) return usage();
            peek_length = strtoull(argv[i + 2], &end, 10);
            if (!*argv[i + 2] || *end || peek_length == 0 || peek_length > 64) return usage();
            have_peek = 1;
            i += 2;
        } else if (!strcmp(argv[i], "--audio-rate") && i + 1 < argc) {
            unsigned long long rate;
            if (!parse_count(argv[++i], GW_AUDIO_MAX_RATE_HZ, &rate) ||
                (rate != 0 && rate < GW_AUDIO_MIN_RATE_HZ)) return usage();
            config.audio_rate_hz = (uint32_t)rate;
        } else if (!strcmp(argv[i], "--dump-audio") && i + 1 < argc) {
            dump_audio_path = argv[++i];
        } else if (!strcmp(argv[i], "--dump-audio-trace") && i + 1 < argc) {
            dump_trace_path = argv[++i];
        } else if (!strcmp(argv[i], "--dump-instruction-trace") && i + 1 < argc) {
            dump_instruction_path = argv[++i];
            config.diagnostics = 1;
        } else if (!strcmp(argv[i], "--route-probe-only")) {
            route_probe_only = 1;
        } else if (!strcmp(argv[i], "--route-probe-stack-before-a7")) {
            route_probe_stack_before_a7 = 1;
        } else if (!strcmp(argv[i], "--route-stop-horizon") && i + 1 < argc) {
            if (!parse_count(argv[++i], 308, &route_stop_horizon) || !route_stop_horizon) return usage();
        } else if (!strcmp(argv[i], "--route-instruction-probe") && i + 1 < argc) {
            if (!parse_count(argv[++i], 0xffffffu, &route_probe_pc)) return usage();
            route_instruction_probe = 1;
        } else if (!strcmp(argv[i], "--route-plan") && i + 1 < argc) {
            route_plan_path = argv[++i];
            config.diagnostics = 1;
        } else if (!strcmp(argv[i], "--route-report") && i + 1 < argc) {
            route_report_path = argv[++i];
        } else if (!strcmp(argv[i], "--save") && i + 1 < argc) {
            save_path = argv[++i];
        } else if (!strcmp(argv[i], "--region") && i + 1 < argc) {
            const char *region = argv[++i];
            if (!strcmp(region, "auto")) config.profile = GW_PROFILE_AUTO;
            else if (!strcmp(region, "U")) config.profile = GW_PROFILE_VA3_NTSC_U;
            else if (!strcmp(region, "J")) config.profile = GW_PROFILE_VA3_NTSC_J;
            else if (!strcmp(region, "E")) config.profile = GW_PROFILE_VA3_PAL_E;
            else return usage();
        } else if (!strcmp(argv[i], "--print-timing")) {
            print_timing_info = 1;
        } else if (!strcmp(argv[i], "--stop-on-unsupported")) {
            stop_on_unsupported = 1;
        } else if (!strcmp(argv[i], "--save-profile") && i + 1 < argc) {
            if (!strcmp(argv[i + 1], "none")) config.save_profile = GW_SAVE_PROFILE_NONE;
            else if (!strcmp(argv[i + 1], "sram-8k")) config.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
            else return usage();
            ++i;
        } else if (!strcmp(argv[i], "--print-image-info")) {
            print_image_info = 1;
        } else if (!strcmp(argv[i], "--mapper") && i + 1 < argc) {
            if (!strcmp(argv[i + 1], "none")) config.mapper_profile = GW_MAPPER_PROFILE_NONE;
            else if (!strcmp(argv[i + 1], "sega")) config.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
            else return usage();
            ++i;
        } else if (!strcmp(argv[i], "--port-device") && i + 2 < argc) {
            if (!parse_device(argv[i + 1], &config.port_device[0]) ||
                !parse_device(argv[i + 2], &config.port_device[1])) return usage();
            i += 2;
        } else if (argv[i][0] == '-' && argv[i][1] == '-') {
            return usage();
        } else if (!rom_path) {
            rom_path = argv[i];
        } else {
            return usage();
        }
    }
    if (!rom_path || (!have_fields && !route_plan_path) || (replay_path && record_path) ||
        (route_probe_only && (!route_instruction_probe || !route_plan_path)) ||
        /* Stack observation decorates the first probe pair in either a full
         * capture or a prefix. Only --route-probe-only changes termination. */
        (route_probe_stack_before_a7 && (!route_instruction_probe || !route_plan_path)) ||
        ((route_plan_path == NULL) != (route_report_path == NULL)) || (route_plan_path && (record_path || replay_path)) ||
        ((capture_field_sequence || capture_attempt || capture_tick) && (!dump_dir || !route_plan_path)) ||
        ((capture_field_sequence && capture_attempt) || (!capture_attempt && capture_tick) || (capture_attempt && !capture_tick)) ||
        ((capture_field_sequence || capture_attempt) &&
         (!capture_identity || !dump_audio_path || !config.audio_rate_hz)) ||
        (route_plan_path && dump_dir && !capture_field_sequence && !capture_attempt)) return usage();
    if (route_plan_path && gw_session_route_load(route_plan_path, &route_plan) != 0) {
        fputs("REJECT: route-plan\n", stderr);
        return 1;
    }
    if (route_probe_only && !route_plan.controller) {
        gw_session_route_plan_free(&route_plan);return usage();
    }
    if (route_probe_stack_before_a7 && !route_plan.controller) {
        gw_session_route_plan_free(&route_plan);return usage();
    }

    if (gw_read_rom_file(rom_path, rom_buffer, sizeof(rom_buffer), &rom_size, &reason)) {
        fprintf(stderr, "REJECT: %s\n", reason);
        return 1;
    }
    if (gw_input_log_init(&log) != 0) { fputs("ERROR: out of memory\n", stderr); return 1; }
    if (replay_path && gw_input_log_read(replay_path, &log, &reason) != 0) {
        fprintf(stderr, "REJECT: input-log %s\n", reason);
        gw_input_log_free(&log);
        return 1;
    }
    status = gw_session_open(&session, &config, rom_buffer, rom_size);
    if (status != 0) {
        /* Machine-NULL session: the observation line carries the load object
         * alone, so a rejected open stays a single structured record. */
        fputs("REJECT: ", stderr);
        (void)gw_session_print_observation(&session, stderr);
        gw_input_log_free(&log);
        return 1;
    }
    if (replay_path) (void)gw_session_attach_log(&session, &log, GW_SESSION_REPLAY);
    else if (record_path) (void)gw_session_attach_log(&session, &log, GW_SESSION_RECORD);
    if (print_timing_info && print_timing(&session)) exit_code = 1;
    if (print_image_info) (void)gw_session_print_image_info(&session, stdout, "headless");
    if (config.save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT && save_path) {
        gw_save_info info = {0};
        const char *save_reason = NULL;
        info.struct_size = sizeof(info);
        info.version = GW_API_VERSION;
        if (gw_save_file_read(save_path, save_buffer, sizeof(save_buffer), &info, &save_reason) == 0) {
            if (gw_set_save_data(session.machine, &info, save_buffer, sizeof(save_buffer)) != GW_OK) {
                fputs("SAVE: reject identity\n", stderr);
                save_write_blocked = 1;
                save_block_reason = "identity";
            }
        } else if (!save_reason || strcmp(save_reason, "missing") != 0) {
            /* The path exists but was rejected (unreadable, malformed, ...).
             * Keep the existing bytes instead of replacing them on exit. */
            fprintf(stderr, "SAVE: reject %s\n", save_reason ? save_reason : "read");
            save_write_blocked = 1;
            save_block_reason = save_reason ? save_reason : "read";
        }
    }
    if (dump_audio_path) {
        audio_out = fopen(dump_audio_path, route_plan_path ? "wbx" : "wb");
        if (!audio_out) { fputs("ERROR: could not write audio dump\n", stderr); exit_code = 1; }
    }
    if (!exit_code && dump_trace_path && gw_configure_audio_trace(session.machine, GW_AUDIO_TRACE_CAPACITY) != GW_OK) {
        fputs("ERROR: could not configure audio trace\n", stderr);
        exit_code = 1;
    }

    if (route_plan_path) {
        session.route_instruction_probe = route_instruction_probe;
        session.route_probe_only = route_probe_only;
        session.route_probe_stack_before_a7 = route_probe_stack_before_a7;
        session.route_stop_horizon = (uint32_t)route_stop_horizon;
        session.route_probe_pc = (uint32_t)route_probe_pc;
        route_report = fopen(route_report_path, (capture_field_sequence || capture_attempt) ? "wbx" : "wb");
        if (!route_report) { fputs("ERROR: could not write route report\n", stderr); exit_code = 1; }
        if (!exit_code && route_plan.controller) {
            capture.audio_out = audio_out;
            capture.field_dir = dump_dir;
            capture.field_sequence = capture_field_sequence;
            capture.source_attempt = capture_attempt;
            capture.source_tick = capture_tick;
            capture.capture_identity = capture_identity;
            if (gw_route_controller_run(&session, route_plan.controller, route_report,
                NULL, NULL, route_capture_field, &capture, config.audio_rate_hz != 0) != 0) exit_code = 1;
            if ((capture_field_sequence || capture_attempt) && (!capture.captured || !capture.audio_bytes)) {
                fputs("ERROR: selected route capture or enabled PCM is missing\n", stderr);
                exit_code = 1;
            }
            if (fclose(route_report) != 0) exit_code = 1;
            route_report = NULL;
        } else {
        if (!exit_code && fputs("{\"schema\":\"genewhip-phase6-tracer-v1\",\"observations\":[", route_report) == EOF) exit_code = 1;
        for (size_t n = 0; !exit_code && n < route_plan.operation_count; ++n) {
            gw_session_route_op *op = &route_plan.operations[n];
            uint64_t instructions = 0;
            uint64_t observations_before = session.route_observation_count;
            int route_status = gw_session_route_observe(&session, &route_plan, op,
                NULL, NULL, &instructions);
            if (route_status != 0) {
                fprintf(stderr, "ERROR: route observation %zu stopped (status %d tick %llu pc %u opcode %u stop %u d0 %u)\n",
                    n, route_status, (unsigned long long)session.tick, session.instruction_address,
                    session.opcode, session.stop_reason, session.route_last_d0);
                exit_code = 1;
                break;
            }
            route_status = gw_session_route_dispatch(&session, op->port, op->mask, op->dispatch_tick);
            if (route_status != 0) {
                fprintf(stderr, "ERROR: route dispatch %zu failed (status %d)\n", n, route_status);
                exit_code = 1;
                break;
            }
            if (fprintf(route_report, "%s{\"operation\":%zu,\"tick\":%llu,\"instructions\":%llu,\"observations\":%llu,"
                "\"address\":%u,\"value\":%u,\"port\":%u,\"mask\":%u}",
                n ? "," : "", n, (unsigned long long)session.tick,
                (unsigned long long)instructions,
                (unsigned long long)(session.route_observation_count - observations_before),
                op->address, op->value, op->port, op->mask) < 0) exit_code = 1;
        }
        if (route_report) {
            if (fprintf(route_report, "],\"queue_high_water\":%u}\n", session.route_queue_high_water) < 0)
                exit_code = 1;
            if (fclose(route_report) != 0) exit_code = 1;
            route_report = NULL;
        }
        }
    }
    for (unsigned long long n = 0; !route_plan_path && !exit_code && n < fields; ++n) {
        status = gw_session_step_field(&session);
        if (status != 0) {
            fprintf(stderr, "ERROR: core rejected a run request (status %d)\n", status);
            exit_code = 1;
            break;
        }
        if (stop_on_unsupported && gw_session_unsupported_stop(&session)) break;
        if (gw_session_print_field(&session, stdout) != 0) { exit_code = 1; break; }
        if (dump_dir && dump_field(&session, dump_dir, 0) != 0) {
            fputs("ERROR: could not write the field dump\n", stderr);
            exit_code = 1;
            break;
        }
        if (audio_out) {
            const int16_t *frames = NULL;
            uint32_t count = 0;
            gw_audio_read_result last;
            if (gw_session_audio(&session, &frames, &count, &last) != 0 ||
                dump_audio_frames(audio_out, frames, count) != 0) {
                fputs("ERROR: could not write audio dump\n", stderr);
                exit_code = 1;
                break;
            }
        }
    }
    /* One observation line whenever a machine exists, including a run that
     * stopped unsupported (the nonzero exit must not suppress the record). */
    if (session.machine && gw_session_print_observation(&session, stdout) != 0) exit_code = 1;
    if ((have_peek ? gw_session_print_final_peek(&session, stdout, (uint32_t)peek_address, (size_t)peek_length)
                   : gw_session_print_final(&session, stdout)) != 0) exit_code = 1;
    if (dump_audio_path && gw_session_print_audio_summary(&session, stdout) != 0) exit_code = 1;
    if (config.save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT && save_path) {
        gw_save_info info = {0};
        const char *save_reason = NULL;
        info.struct_size = sizeof(info);
        info.version = GW_API_VERSION;
        if (save_write_blocked) {
            fprintf(stderr, "SAVE: preserve %s\n", save_block_reason ? save_block_reason : "read");
        } else if (gw_get_save_info(session.machine, &info) != GW_OK ||
            gw_get_save_data(session.machine, save_buffer, sizeof(save_buffer)) != GW_OK ||
            gw_save_file_write(save_path, &info, save_buffer, sizeof(save_buffer), &save_reason) != 0) {
            fprintf(stderr, "SAVE: reject %s\n", save_reason ? save_reason : "write");
            exit_code = 1;
        } else {
            fprintf(stderr, "SAVE: wrote %s\n", save_path);
        }
    }
    if (audio_out && fclose(audio_out) != 0) exit_code = 1;
    gw_session_route_plan_free(&route_plan);
    if (dump_trace_path && dump_audio_trace(session.machine, dump_trace_path) != 0) {
        fputs("ERROR: could not write audio trace\n", stderr);
        exit_code = 1;
    }
    if (dump_instruction_path && dump_instruction_trace(session.machine, dump_instruction_path) != 0) {
        fputs("ERROR: could not write instruction trace\n", stderr);
        exit_code = 1;
    }
    if (record_path) {
        if (session.log_overflow) fputs("WARN: input log full, later input not recorded\n", stderr);
        if (gw_input_log_write(record_path, &log) != 0) { fputs("ERROR: could not write the log\n", stderr); exit_code = 1; }
    }
    if (fflush(stdout) != 0) exit_code = 1;
    gw_session_close(&session);
    gw_input_log_free(&log);
    return exit_code;
}
