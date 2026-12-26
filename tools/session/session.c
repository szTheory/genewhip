/* SPDX-License-Identifier: MIT */
#include "session.h"
#include "route_controller.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static void reset_audio_summary(gw_session *session);
static uint16_t read_le16(const uint8_t *p);
static uint32_t read_le32(const uint8_t *p);
static uint64_t read_le64(const uint8_t *p);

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

int gw_session_field_period_ns(const gw_timing_info *timing, uint64_t *out)
{
    uint64_t numerator, period;
    if (!timing || !out || !timing->ready || !timing->field_ticks || !timing->master_hz) return -1;
    /* field_ticks is uint32_t, so its largest product with 1e9 fits uint64_t. */
    numerator = (uint64_t)timing->field_ticks * UINT64_C(1000000000);
    period = numerator / timing->master_hz;
    if (!period) return -1;
    *out = period;
    return 0;
}

int gw_session_print_timing(const gw_session *session, FILE *out)
{
    const gw_timing_info *timing;
    if (!session || !out || !session->machine || !session->timing.ready) return 1;
    timing = &session->timing;
    return fprintf(out,
        "{\"schema\":\"genewhip-timing-v1\",\"profile\":\"%s\",\"reason\":\"%s\","
        "\"ready\":%s,\"master_hz\":%llu,\"line_ticks\":%u,\"lines_per_field\":%u,"
        "\"field_ticks\":%u,\"load_flags\":%u}\n",
        timing_profile_name(timing->profile), timing_reason_name(timing->reason),
        timing->ready ? "true" : "false", (unsigned long long)timing->master_hz,
        timing->line_ticks, timing->lines_per_field, timing->field_ticks,
        session->load_result.flags) < 0;
}

/* gw_classify_config fills the typed result for every configuration rejection
 * except VERSION: a config struct_size/version mismatch leaves a non-NULL result
 * unchanged by contract. gw_session_open/replace_rom rely on the result for the
 * failure diagnostic, so record that case explicitly (and never report GW_OK
 * for a rejected open). The classified status is authoritative. */
static void record_config_failure(gw_status classified, gw_load_result *result)
{
    if (classified == GW_OK) {
        /* The configuration is valid but machine allocation failed. */
        result->status = GW_ERROR_MEMORY;
        result->stage = GW_LOAD_STAGE_CONFIG;
        result->reason = GW_LOAD_REASON_MEMORY;
    } else if (result->status == GW_OK) {
        /* VERSION leaves the result unchanged; record it explicitly. */
        result->status = classified;
        result->stage = GW_LOAD_STAGE_CONFIG;
        result->reason = GW_LOAD_REASON_NONE;
    }
}

static void retire_route_events(gw_session *session)
{
    uint32_t keep = 0;
    for (uint32_t i = 0; i < session->route_pending_events; ++i) {
        if (session->route_event_ticks[i] > session->tick)
            session->route_event_ticks[keep++] = session->route_event_ticks[i];
    }
    session->route_pending_events = keep;
}

int gw_session_open(gw_session *session, const gw_config *config, const uint8_t *rom, size_t size)
{
    gw_status status;
    if (!session || !config || !rom) return (int)GW_ERROR_ARGUMENT;
    memset(session, 0, sizeof(*session));
    session->config = *config;
    session->load_result.struct_size = sizeof(session->load_result);
    session->load_result.version = GW_API_VERSION;
    status = gw_create(config, &session->machine);
    if (status != GW_OK) {
        gw_status classified = gw_classify_config(config, &session->load_result);
        record_config_failure(classified, &session->load_result);
        return (int)status;
    }
    status = gw_load_rom_image_ex(session->machine, rom, size, GW_IMAGE_FORMAT_AUTO,
        &session->load_result);
    if (status != GW_OK) {
        gw_destroy(session->machine);
        session->machine = NULL;
        return (int)status;
    }
    memset(&session->timing, 0, sizeof(session->timing));
    session->timing.struct_size = sizeof(session->timing);
    session->timing.version = GW_API_VERSION;
    status = gw_get_timing(session->machine, &session->timing);
    if (status != GW_OK || !session->timing.ready) {
        gw_destroy(session->machine);
        session->machine = NULL;
        session->load_result.status = status == GW_OK ? GW_ERROR_UNSUPPORTED : status;
        session->load_result.stage = GW_LOAD_STAGE_CONFIG;
        session->load_result.reason = GW_LOAD_REASON_NONE;
        session->load_result.flags = 0;
        return (int)session->load_result.status;
    }
    session->next_target = session->timing.field_ticks;
    reset_audio_summary(session);
    return 0;
}

static int schedule_event(gw_session *session, uint64_t tick, uint32_t type, uint32_t port, uint32_t mask)
{
    gw_event event;
    memset(&event, 0, sizeof(event));
    event.struct_size = sizeof(event);
    event.version = GW_API_VERSION;
    event.tick = tick;
    event.type = type;
    event.port = port;
    event.mask = mask;
    return (int)gw_schedule_event(session->machine, &event);
}

static void record(gw_session *session, uint64_t tick, uint32_t kind, uint32_t port, uint32_t mask)
{
    if (session->log_mode != GW_SESSION_RECORD || !session->log) return;
    if (gw_input_log_add(session->log, tick, kind, port, mask) != 0) session->log_overflow = 1;
}

static int reset_now(gw_session *session);

static uint64_t audio_hash_byte(uint64_t hash, uint8_t byte)
{
    return (hash ^ byte) * UINT64_C(1099511628211);
}

static uint64_t audio_hash_u32(uint64_t hash, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) hash = audio_hash_byte(hash, (uint8_t)(value >> (i * 8u)));
    return hash;
}

static uint64_t audio_hash_seed(uint32_t rate)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = audio_hash_u32(hash, rate);
    hash = audio_hash_u32(hash, GW_AUDIO_MIX_V1);
    hash = audio_hash_u32(hash, GW_AUDIO_FILTER_BLEP_V1);
    hash = audio_hash_byte(hash, 'S'); hash = audio_hash_byte(hash, '1');
    hash = audio_hash_byte(hash, '6'); hash = audio_hash_byte(hash, 'L');
    hash = audio_hash_byte(hash, 'E'); hash = audio_hash_byte(hash, '2');
    return hash;
}

static void reset_audio_summary(gw_session *session)
{
    memset(session->audio_frames, 0, sizeof(session->audio_frames));
    memset(&session->audio_last, 0, sizeof(session->audio_last));
    session->audio_last.struct_size = sizeof(session->audio_last);
    session->audio_last.version = GW_API_VERSION;
    session->audio_last.mix_id = GW_AUDIO_MIX_V1;
    session->audio_last.filter_id = GW_AUDIO_FILTER_BLEP_V1;
    session->audio_count = 0;
    session->audio_total_frames = 0;
    session->audio_hash = audio_hash_seed(session->config.audio_rate_hz);
    session->audio_complete = 1;
}

static int capture_audio(gw_session *session)
{
    gw_status status;
    memset(&session->audio_last, 0, sizeof(session->audio_last));
    session->audio_last.struct_size = sizeof(session->audio_last);
    session->audio_last.version = GW_API_VERSION;
    status = gw_audio_read(session->machine, &session->audio_frames[0][0],
        GW_SESSION_AUDIO_FRAMES, &session->audio_last);
    if (status != GW_OK) return (int)status;
    if (session->audio_last.lost != 0 || session->audio_last.first_index != session->audio_total_frames ||
        session->audio_last.mix_id != GW_AUDIO_MIX_V1 || session->audio_last.filter_id != GW_AUDIO_FILTER_BLEP_V1)
        session->audio_complete = 0;
    if (!session->route_disable_audio_hash)
        for (uint32_t i = 0; i < session->audio_last.produced; ++i) {
            uint16_t left = (uint16_t)session->audio_frames[i][0];
            uint16_t right = (uint16_t)session->audio_frames[i][1];
            session->audio_hash = audio_hash_byte(session->audio_hash, (uint8_t)left);
            session->audio_hash = audio_hash_byte(session->audio_hash, (uint8_t)(left >> 8));
            session->audio_hash = audio_hash_byte(session->audio_hash, (uint8_t)right);
            session->audio_hash = audio_hash_byte(session->audio_hash, (uint8_t)(right >> 8));
        }
    session->audio_count = session->audio_last.produced;
    session->audio_total_frames += session->audio_count;
    return 0;
}

/* The target the next field step runs to; also the tick a host reset is stamped with. */
static uint64_t step_target(const gw_session *session)
{
    uint64_t target = session->next_target;
    if (target < session->tick) /* A reset or overshoot already passed the target. */
        target = (session->tick / session->timing.field_ticks + 1) * session->timing.field_ticks;
    return target;
}

/* Stamps host input (or feeds the replay log) before running to target. */
static int schedule_inputs(gw_session *session, uint64_t target)
{
    if (session->log_mode == GW_SESSION_REPLAY && session->log) {
        const gw_input_log *log = session->log;
        while (session->replay_next < log->count && log->entries[session->replay_next].tick <= target) {
            const gw_input_entry *e = &log->entries[session->replay_next];
            int status = 0;
            if (e->kind == GW_LOG_RESET) {
                status = reset_now(session); /* Same point as the recorded host reset. */
            } else if (session->config.port_device[e->port] != GW_DEVICE_NONE) {
                status = schedule_event(session, e->tick, GW_EVENT_PAD_STATE, e->port, e->mask);
            }
            if (status != 0) return status;
            session->replay_next++;
        }
        return 0;
    }
    for (uint32_t port = 0; port < 2; ++port) {
        int status;
        if (session->config.port_device[port] == GW_DEVICE_NONE) continue;
        if (session->held[port] == session->scheduled[port]) continue;
        status = schedule_event(session, target, GW_EVENT_PAD_STATE, port, session->held[port]);
        if (status != 0) return status;
        session->scheduled[port] = session->held[port];
        record(session, target, GW_LOG_PAD, port, session->held[port]);
    }
    return 0;
}

void gw_session_set_input(gw_session *session, unsigned port, uint32_t mask)
{
    if (!session || port > 1 || session->log_mode == GW_SESSION_REPLAY) return;
    session->held[port] = mask & GW_BUTTON_MASK_PAD3;
}

uint32_t gw_session_key_button(gw_host_key key)
{
    switch (key) {
    case GW_KEY_UP: return GW_BUTTON_UP;
    case GW_KEY_DOWN: return GW_BUTTON_DOWN;
    case GW_KEY_LEFT: return GW_BUTTON_LEFT;
    case GW_KEY_RIGHT: return GW_BUTTON_RIGHT;
    case GW_KEY_Z: return GW_BUTTON_A;
    case GW_KEY_X: return GW_BUTTON_B;
    case GW_KEY_C: return GW_BUTTON_C;
    case GW_KEY_ENTER: return GW_BUTTON_START;
    }
    return 0;
}

int gw_session_attach_log(gw_session *session, gw_input_log *log, int mode)
{
    if (!session) return (int)GW_ERROR_ARGUMENT;
    if (mode == 0) {
        session->log = NULL;
        session->log_mode = 0;
        return 0;
    }
    if (!log || !log->entries || (mode != GW_SESSION_RECORD && mode != GW_SESSION_REPLAY))
        return (int)GW_ERROR_ARGUMENT;
    session->log = log;
    session->log_mode = mode;
    session->replay_next = 0;
    session->log_overflow = 0;
    return 0;
}

int gw_session_replace_rom(gw_session *session, const uint8_t *rom, size_t size)
{
    gw_machine *fresh = NULL;
    gw_timing_info fresh_timing;
    gw_status status;
    if (!session || !session->machine || !rom) return (int)GW_ERROR_ARGUMENT;
    memset(&session->load_result, 0, sizeof(session->load_result));
    session->load_result.struct_size = sizeof(session->load_result);
    session->load_result.version = GW_API_VERSION;
    status = gw_create(&session->config, &fresh);
    if (status != GW_OK) {
        gw_status classified = gw_classify_config(&session->config, &session->load_result);
        record_config_failure(classified, &session->load_result);
        return (int)status;
    }
    status = gw_load_rom_image_ex(fresh, rom, size, GW_IMAGE_FORMAT_AUTO,
        &session->load_result);
    if (status != GW_OK) {
        gw_destroy(fresh);
        return (int)status;
    }
    memset(&fresh_timing, 0, sizeof(fresh_timing));
    fresh_timing.struct_size = sizeof(fresh_timing);
    fresh_timing.version = GW_API_VERSION;
    status = gw_get_timing(fresh, &fresh_timing);
    if (status != GW_OK || !fresh_timing.ready) {
        gw_destroy(fresh);
        session->load_result.status = status == GW_OK ? GW_ERROR_UNSUPPORTED : status;
        session->load_result.stage = GW_LOAD_STAGE_CONFIG;
        session->load_result.reason = GW_LOAD_REASON_NONE;
        session->load_result.flags = 0;
        return (int)session->load_result.status;
    }
    gw_destroy(session->machine);
    session->machine = fresh;
    session->timing = fresh_timing;
    session->scheduled[0] = session->scheduled[1] = 0;
    session->next_target = session->timing.field_ticks;
    session->tick = 0;
    session->fields = 0;
    session->resets = 0;
    session->stop_reason = 0;
    session->instruction_address = session->opcode = session->fault_address = 0;
    reset_audio_summary(session);
    session->replay_next = 0;
    if (session->log_mode == GW_SESSION_RECORD && session->log) session->log->count = 0;
    return 0;
}

int gw_session_step_field(gw_session *session)
{
    gw_run_result result;
    uint64_t target;
    gw_status status;
    if (!session || !session->machine) return (int)GW_ERROR_ARGUMENT;
    if (session->paused) return GW_SESSION_PAUSED;
    target = step_target(session);
    status = (gw_status)schedule_inputs(session, target);
    if (status != GW_OK) return (int)status;
    memset(&result, 0, sizeof(result));
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    result.flags = GW_RUN_CONTINUE_PAST_FIELD; /* Run to the field-start target. */
    status = gw_run_until(session->machine, target, &result);
    if (status != GW_OK) return (int)status;
    status = (gw_status)capture_audio(session);
    if (status != GW_OK) return (int)status;
    session->next_target = target + session->timing.field_ticks;
    session->tick = result.actual_tick;
    session->stop_reason = result.stop_reason;
    session->instruction_address = result.instruction_address;
    session->opcode = result.opcode;
    session->fault_address = result.fault_address;
    session->fields++;
    return 0;
}

int gw_session_route_observe(gw_session *session, const gw_session_route_plan *plan,
    const gw_session_route_op *operation, gw_session_route_field_callback field_callback,
    void *context, uint64_t *instructions)
{
    uint64_t count = 0;
    if (!session || !session->machine || !plan || !plan->bytes || !operation ||
        !instructions || operation->type != 1 || operation->span_count == 0 ||
        operation->instruction_limit == 0 || operation->span_offset > plan->byte_count)
        return (int)GW_ERROR_ARGUMENT;
    *instructions = 0;
    while (count < operation->instruction_limit) {
        gw_run_result run;
        gw_diagnostic_record before, after;
        gw_status status;
        uint64_t target;
        memset(&before, 0, sizeof(before));
        before.struct_size = sizeof(before);
        before.version = GW_API_VERSION;
        status = gw_get_diagnostics(session->machine, &before);
        if (status != GW_OK) return (int)status;
        /* Reset-vector fetch advances the public machine before the first run. */
        session->tick = before.tick;
        if (before.stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION || before.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS)
            return (int)GW_ERROR_UNSUPPORTED;
        if (session->tick >= GW_MAX_TARGET_TICK) return (int)GW_ERROR_TIME;
        target = session->tick + 1;
        memset(&run, 0, sizeof(run));
        run.struct_size = sizeof(run);
        run.version = GW_API_VERSION;
        run.flags = GW_RUN_CONTINUE_PAST_FIELD;
        status = gw_run_until(session->machine, target, &run);
        if (status != GW_OK) return (int)status;
        session->tick = run.actual_tick;
        retire_route_events(session);
        session->stop_reason = run.stop_reason;
        session->instruction_address = run.instruction_address;
        session->opcode = run.opcode;
        session->fault_address = run.fault_address;
        memset(&after, 0, sizeof(after));
        after.struct_size = sizeof(after);
        after.version = GW_API_VERSION;
        status = gw_get_diagnostics(session->machine, &after);
        if (status != GW_OK) return (int)status;
        session->route_last_d0 = after.d[0];
        if (after.instructions > before.instructions) count += after.instructions - before.instructions;
        else count++;
        if (run.stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION || run.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS) {
            *instructions = count;
            return (int)GW_ERROR_UNSUPPORTED;
        }
        /* A one-instruction call may publish a field. Drain its complete PCM
         * queue immediately, retaining the same host evidence as field stepping. */
        {
            gw_video_field field;
            const uint32_t *pixels = NULL;
            memset(&field, 0, sizeof(field));
            field.struct_size = sizeof(field);
            field.version = GW_API_VERSION;
            if (gw_get_video_field(session->machine, &field, &pixels) == GW_OK &&
                field.sequence + 1 > session->fields) {
                session->fields = field.sequence + 1;
                if (capture_audio(session) != 0) return (int)GW_ERROR_ARGUMENT;
                if (field_callback && field_callback(context, session) != 0)
                    return (int)GW_ERROR_ARGUMENT;
            }
        }
        session->route_observation_count++;
        {
            size_t at = operation->span_offset;
            int matched = 1;
            for (uint16_t span_index = 0; span_index < operation->span_count; ++span_index) {
                uint8_t bytes[64];
                uint32_t address;
                uint8_t length;
                if (at > plan->byte_count || plan->byte_count - at < 8u) return (int)GW_ERROR_ARGUMENT;
                address = read_le32(plan->bytes + at);
                length = plan->bytes[at + 4];
                at += 8u;
                if (length == 0 || length > sizeof(bytes) || at > plan->byte_count ||
                    plan->byte_count - at < length) return (int)GW_ERROR_ARGUMENT;
                status = gw_peek_memory(session->machine, address, bytes, length);
                if (status != GW_OK) return (int)status;
                if (memcmp(bytes, plan->bytes + at, length) != 0) matched = 0;
                at += length;
            }
            if (matched) {
                *instructions = count;
                return 0;
            }
        }
        /* STOP may wake at a VDP interrupt. It is not a sticky unsupported stop. */
    }
    *instructions = count;
    return (int)GW_ERROR_CAPACITY;
}

int gw_session_route_dispatch(gw_session *session, unsigned port, uint32_t mask, uint64_t tick)
{
    if (!session || !session->machine || port > 1 || (mask & ~(uint32_t)GW_BUTTON_MASK_PAD3) != 0)
        return (int)GW_ERROR_ARGUMENT;
    if (session->config.port_device[port] == GW_DEVICE_NONE) return (int)GW_ERROR_UNSUPPORTED;
    if (tick == UINT64_MAX) tick = session->tick;
    if (tick < session->tick || tick > GW_MAX_TARGET_TICK) return (int)GW_ERROR_TIME;
    if (mask == session->held[port] && mask == session->scheduled[port]) return 0;
    if (session->route_pending_events >= GW_SESSION_ROUTE_EVENT_CAPACITY) return (int)GW_ERROR_CAPACITY;
    {
        int status = schedule_event(session, tick, GW_EVENT_PAD_STATE, port, mask);
        if (status != 0) return status;
    }
    session->route_pending_events++;
    session->route_event_ticks[session->route_pending_events - 1] = tick;
    if (session->route_pending_events > session->route_queue_high_water)
        session->route_queue_high_water = session->route_pending_events;
    session->held[port] = mask;
    session->scheduled[port] = mask;
    record(session, tick, GW_LOG_PAD, port, mask);
    return 0;
}

static uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p)
{
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

/* GWRP v1 uses a 12-byte header, 28-byte operation headers and variable spans.
 * Every span is a nonwrapping 24-bit public-memory read with exact expected bytes. */
int gw_session_route_load(const char *path, gw_session_route_plan *plan)
{
    FILE *file;
    long length;
    uint8_t *bytes;
    gw_session_route_op *operations = NULL;
    size_t op_count;
    size_t at;
    uint64_t previous_dispatch_tick = 0;
    int have_previous_dispatch_tick = 0;
    int observed_boundary_tick_seen = 0;
    int result = (int)GW_ERROR_ARGUMENT;
    if (!path || !plan || plan->bytes || plan->operations || plan->controller) return (int)GW_ERROR_ARGUMENT;
    file = fopen(path, "rb");
    if (!file) return (int)GW_ERROR_ARGUMENT;
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 12 || length > 1024 * 1024 ||
        fseek(file, 0, SEEK_SET) != 0) { (void)fclose(file); return (int)GW_ERROR_ARGUMENT; }
    bytes = (uint8_t *)malloc((size_t)length);
    if (!bytes) { (void)fclose(file); return (int)GW_ERROR_MEMORY; }
    if (fread(bytes, 1, (size_t)length, file) != (size_t)length || ferror(file)) goto done;
    if (fclose(file) != 0) { file = NULL; goto done; }
    file = NULL;
    if (memcmp(bytes, "GWRC", 4) == 0) {
        result = gw_route_controller_parse(bytes, (size_t)length, &plan->controller);
        goto done;
    }
    if (memcmp(bytes, "GWRP", 4) != 0 || read_le16(bytes + 4) != 1 || read_le32(bytes + 8) != 0) goto done;
    op_count = read_le16(bytes + 6);
    if (op_count == 0 || op_count > GW_SESSION_ROUTE_MAX_OPS) goto done;
    operations = (gw_session_route_op *)calloc(op_count, sizeof(*operations));
    if (!operations) { result = (int)GW_ERROR_MEMORY; goto done; }
    at = 12u;
    for (size_t i = 0; i < op_count; ++i) {
        const uint8_t *p;
        uint16_t span_count;
        if (at > (size_t)length || (size_t)length - at < 28u) goto done;
        p = bytes + at;
        span_count = read_le16(p + 2);
        if (p[0] != 1 || p[1] > 1 || span_count == 0 || span_count > 64 ||
            read_le32(p + 8) != 0 || (read_le32(p + 4) & ~(uint32_t)GW_BUTTON_MASK_PAD3) != 0 ||
            read_le64(p + 12) == 0 || read_le64(p + 12) > UINT64_C(100000) ||
            (read_le64(p + 20) != UINT64_MAX && read_le64(p + 20) > GW_MAX_TARGET_TICK)) goto done;
        operations[i].type = p[0];
        operations[i].port = p[1];
        operations[i].span_count = span_count;
        operations[i].mask = read_le32(p + 4);
        operations[i].instruction_limit = read_le64(p + 12);
        operations[i].dispatch_tick = read_le64(p + 20);
        if (operations[i].dispatch_tick == UINT64_MAX) {
            observed_boundary_tick_seen = 1;
        } else {
            if (observed_boundary_tick_seen ||
                (have_previous_dispatch_tick && operations[i].dispatch_tick < previous_dispatch_tick)) goto done;
            previous_dispatch_tick = operations[i].dispatch_tick;
            have_previous_dispatch_tick = 1;
        }
        at += 28u;
        operations[i].span_offset = at;
        for (uint16_t j = 0; j < span_count; ++j) {
            uint32_t address;
            uint8_t span_length;
            if (at > (size_t)length || (size_t)length - at < 8u) goto done;
            address = read_le32(bytes + at);
            span_length = bytes[at + 4];
            if (address > UINT32_C(0xffffff) || span_length == 0 || span_length > 64 ||
                bytes[at + 5] || bytes[at + 6] || bytes[at + 7] ||
                (uint64_t)address + span_length > UINT64_C(0x1000000)) goto done;
            at += 8u;
            if (at > (size_t)length || (size_t)length - at < span_length) goto done;
            if (j == 0) {
                operations[i].address = address;
                if (span_length == 2) operations[i].value = (uint16_t)(((uint16_t)bytes[at] << 8) | bytes[at + 1]);
            }
            at += span_length;
        }
    }
    if (at != (size_t)length) goto done;
    plan->bytes = bytes;
    plan->byte_count = (size_t)length;
    plan->operations = operations;
    plan->operation_count = op_count;
    bytes = NULL;
    operations = NULL;
    result = 0;
done:
    if (file) (void)fclose(file);
    free(bytes);
    free(operations);
    return result;
}

void gw_session_route_plan_free(gw_session_route_plan *plan)
{
    if (!plan) return;
    free(plan->bytes);
    free(plan->operations);
    gw_route_controller_free(plan->controller);
    memset(plan, 0, sizeof(*plan));
}

int gw_session_route_boundary(gw_session *s, uint64_t target, uint32_t flags,
    gw_session_route_field_callback callback, void *context, int *retired)
{
    gw_diagnostic_record before = {0}, after = {0};
    gw_run_result run = {0};
    gw_video_field field = {0};
    const uint32_t *pixels = NULL;
    int status;
    before.struct_size = after.struct_size = sizeof(before);
    before.version = after.version = GW_API_VERSION;
    run.struct_size = sizeof(run); run.version = GW_API_VERSION; run.flags = flags;
    if (gw_get_diagnostics(s->machine, &before) != GW_OK) return GW_ERROR_ARGUMENT;
    status = (int)gw_run_until(s->machine, target, &run);
    if (status != 0) return status;
    s->tick = run.actual_tick;
    s->stop_reason = run.stop_reason;
    s->instruction_address = run.instruction_address; s->opcode = run.opcode;
    s->fault_address = run.fault_address;
    retire_route_events(s);
    if (gw_get_diagnostics(s->machine, &after) != GW_OK) return GW_ERROR_ARGUMENT;
    /* Diagnostics are optional. The run result identifies the fetched opcode
     * and its address; interrupt entry deliberately clears opcode to zero and
     * pushes six bytes on the supervisor stack. The only supported guest opcode
     * encoded as zero is ORI.B #imm,Dn: it advances PC by four and leaves A7
     * unchanged. These public register observations keep IRQ entry from being
     * mistaken for guest retirement when the optional counter is disabled. */
    *retired = after.instructions > before.instructions ||
        (run.stop_reason != GW_STOP_UNSUPPORTED_INSTRUCTION &&
         run.stop_reason != GW_STOP_UNSUPPORTED_ADDRESS &&
         run.stop_reason != GW_STOP_UNSUPPORTED_STATE && run.instruction_address == before.pc &&
         (run.opcode != 0 || (after.pc == before.pc + 4u && after.a[7] == before.a[7])));
    s->route_last_d0 = after.d[0];
    s->route_observation_count++;
    if (gw_session_unsupported_stop(s)) return GW_ERROR_UNSUPPORTED;
    field.struct_size = sizeof(field); field.version = GW_API_VERSION;
    if (gw_get_video_field(s->machine, &field, &pixels) == GW_OK && field.sequence + 1 > s->fields) {
        s->fields = field.sequence + 1;
        if (capture_audio(s) != 0) return GW_ERROR_ARGUMENT;
        if (callback && callback(context, s) != 0) return GW_ERROR_ARGUMENT;
    }
    return 0;
}

void gw_session_set_paused(gw_session *session, int paused)
{
    if (session) session->paused = paused != 0;
}

int gw_session_unsupported_stop(const gw_session *session)
{
    return session && (session->stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION ||
        session->stop_reason == GW_STOP_UNSUPPORTED_ADDRESS ||
        session->stop_reason == GW_STOP_UNSUPPORTED_STATE);
}

int gw_session_audio(const gw_session *session, const int16_t **frames, uint32_t *count,
    gw_audio_read_result *last)
{
    if (!session || !frames || !count || !last) return (int)GW_ERROR_ARGUMENT;
    *frames = &session->audio_frames[0][0];
    *count = session->audio_count;
    *last = session->audio_last;
    return 0;
}

int gw_session_print_audio_summary(const gw_session *session, FILE *out)
{
    if (!session || !out) return 1;
    return fprintf(out, "{\"audio_rate_hz\":%u,\"mix_id\":%u,\"filter_id\":%u,\"frames\":%llu,"
        "\"lost\":%llu,\"clipped\":%llu,\"complete\":%s,\"fnv1a64\":\"%016llx\"}\n",
        session->config.audio_rate_hz, (unsigned)session->audio_last.mix_id,
        (unsigned)session->audio_last.filter_id, (unsigned long long)session->audio_total_frames,
        (unsigned long long)session->audio_last.lost, (unsigned long long)session->audio_last.clipped,
        session->audio_complete ? "true" : "false", (unsigned long long)session->audio_hash) < 0;
}

/* Resets the machine immediately. Recording and replay both reset here, between
 * field steps, so a sticky unsupported stop (which gw_run_until never leaves to
 * apply a queued event) cannot make replay diverge from the recorded run. */
static int reset_now(gw_session *session)
{
    gw_status status = gw_console_reset(session->machine);
    if (status != GW_OK) return (int)status;
    if (gw_session_unsupported_stop(session)) session->stop_reason = GW_STOP_TARGET;
    session->resets++;
    return 0;
}

int gw_session_reset(gw_session *session)
{
    int status;
    if (!session || !session->machine) return (int)GW_ERROR_ARGUMENT;
    if (session->log_mode == GW_SESSION_REPLAY) return 0; /* The log owns resets. */
    status = reset_now(session);
    if (status != 0) return status;
    /* Stamped with the target of the step it precedes, like pad changes. */
    record(session, step_target(session), GW_LOG_RESET, 0, 0);
    return 0;
}

int gw_session_field(const gw_session *session, gw_video_field *field, const uint32_t **pixels)
{
    if (!session || !session->machine || !field || !pixels) return (int)GW_ERROR_ARGUMENT;
    memset(field, 0, sizeof(*field));
    field->struct_size = sizeof(*field);
    field->version = GW_API_VERSION;
    return (int)gw_get_video_field(session->machine, field, pixels);
}

static uint64_t fnv_bytes(uint64_t hash, const uint8_t *bytes, size_t size)
{
    for (size_t i = 0; i < size; ++i) {
        hash ^= bytes[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

int gw_session_print_field(const gw_session *session, FILE *out)
{
    gw_video_field field;
    const uint32_t *pixels = NULL;
    uint64_t hash = UINT64_C(14695981039346656037);
    if (!out || gw_session_field(session, &field, &pixels) != 0) return 1;
    for (uint32_t row = 0; row < field.height; ++row)
        hash = fnv_bytes(hash, (const uint8_t *)pixels + (size_t)row * field.pitch_bytes, (size_t)field.width * 4u);
    return fprintf(out, "{\"sequence\":%" PRIu64 ",\"width\":%" PRIu32 ",\"height\":%" PRIu32
        ",\"pitch_bytes\":%" PRIu32 ",\"end_tick\":%" PRIu64 ",\"fnv1a64\":\"%016" PRIx64 "\"}\n",
        field.sequence, field.width, field.height, field.pitch_bytes, field.end_tick, hash) < 0;
}

/* FNV-1a 64 over one word as two big-endian bytes, so the digest is independent
 * of the host byte order. */
static uint64_t fnv_u16_be(uint64_t hash, uint16_t value)
{
    hash ^= (uint8_t)(value >> 8);
    hash *= UINT64_C(1099511628211);
    hash ^= (uint8_t)value;
    return hash * UINT64_C(1099511628211);
}

static int print_u32_array(FILE *out, const uint32_t *values, uint32_t count)
{
    if (fputs("[", out) == EOF) return 1;
    for (uint32_t i = 0; i < count; ++i)
        if (fprintf(out, "%s%u", i ? "," : "", (unsigned)values[i]) < 0) return 1;
    return fputs("]", out) == EOF;
}

static int print_u16_array(FILE *out, const uint16_t *values, uint32_t count)
{
    if (fputs("[", out) == EOF) return 1;
    for (uint32_t i = 0; i < count; ++i)
        if (fprintf(out, "%s%u", i ? "," : "", (unsigned)values[i]) < 0) return 1;
    return fputs("]", out) == EOF;
}

int gw_session_print_observation(const gw_session *session, FILE *out)
{
    gw_vdp_observation vdp;
    uint64_t cram_hash, vsram_hash;
    if (!session || !out) return 1;
    if (fprintf(out, "{\"schema\":\"genewhip-observation-v1\",\"tick\":%" PRIu64
            ",\"fields\":%" PRIu64 ",\"load\":{\"status\":%u,\"stage\":\"%s\","
            "\"reason\":\"%s\",\"observed_size\":%" PRIu64 ",\"observed_stack_vector\":%u,"
            "\"observed_reset_vector\":%u}",
            session->tick, session->fields, (unsigned)session->load_result.status,
            gw_session_load_stage_name(session->load_result.stage),
            gw_session_load_reason_name(session->load_result.reason),
            session->load_result.observed_size,
            (unsigned)session->load_result.observed_stack_vector,
            (unsigned)session->load_result.observed_reset_vector) < 0) return 1;
    if (!session->machine) return fputs("}\n", out) == EOF;
    memset(&vdp, 0, sizeof(vdp));
    vdp.struct_size = sizeof(vdp);
    vdp.version = GW_API_VERSION;
    if (gw_get_observation(session->machine, &vdp) != GW_OK) return 1;
    cram_hash = vsram_hash = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < GW_OBSERVATION_CRAM_WORDS; ++i) cram_hash = fnv_u16_be(cram_hash, vdp.cram[i]);
    for (uint32_t i = 0; i < GW_OBSERVATION_VSRAM_WORDS; ++i) vsram_hash = fnv_u16_be(vsram_hash, vdp.vsram[i]);
    if (fprintf(out, ",\"vdp\":{\"has_field\":%u,\"display_enabled\":%u,\"mode\":\"%s\","
            "\"field_sequence\":%" PRIu64 ","
            "\"bases\":{\"plane_a\":%u,\"plane_b\":%u,\"window\":%u,\"sat\":%u,\"hscroll\":%u},"
            "\"status\":{\"flags\":%u,\"sprite_overflow\":%s,\"sprite_collision\":%s,"
            "\"vint_pending\":%s,\"hint_pending\":%s,\"pal\":%s},"
            "\"counters\":{\"sprite_visited\":%u,\"sprite_drawn\":%u,\"sprite_clipped\":%u,"
            "\"sprite_overflow_lines\":%u,\"sprite_collision_pixels\":%u,"
            "\"plane_a_pixels\":%u,\"plane_b_pixels\":%u,\"sprite_pixels\":%u,"
            "\"display_enabled_lines\":%u,\"display_disabled_lines\":%u,"
            "\"fifo_count\":%u,\"dma_mode\":%u}",
            (unsigned)vdp.has_field, (unsigned)vdp.display_enabled,
            vdp.mode == GW_OBSERVATION_MODE_H40 ? "h40" : "h32", vdp.field_sequence,
            (unsigned)vdp.plane_a_base, (unsigned)vdp.plane_b_base,
            (unsigned)vdp.window_base, (unsigned)vdp.sat_base, (unsigned)vdp.hscroll_base,
            (unsigned)vdp.status_flags,
            (vdp.status_flags & GW_OBSERVATION_STATUS_SPRITE_OVERFLOW) ? "true" : "false",
            (vdp.status_flags & GW_OBSERVATION_STATUS_SPRITE_COLLISION) ? "true" : "false",
            (vdp.status_flags & GW_OBSERVATION_STATUS_VINT_PENDING) ? "true" : "false",
            (vdp.status_flags & GW_OBSERVATION_STATUS_HINT_PENDING) ? "true" : "false",
            (vdp.status_flags & GW_OBSERVATION_STATUS_PAL) ? "true" : "false",
            (unsigned)vdp.sprite_visited, (unsigned)vdp.sprite_drawn,
            (unsigned)vdp.sprite_clipped, (unsigned)vdp.sprite_overflow_lines,
            (unsigned)vdp.sprite_collision_pixels, (unsigned)vdp.plane_a_pixels,
            (unsigned)vdp.plane_b_pixels, (unsigned)vdp.sprite_pixels,
            (unsigned)vdp.display_enabled_lines, (unsigned)vdp.display_disabled_lines,
            (unsigned)vdp.fifo_count, (unsigned)vdp.dma_mode) < 0) return 1;
    if (fprintf(out, ",\"field_parity\":%u,\"display_height\":%u,"
            "\"vint_pending\":%u,\"vint_counter\":%u,"
            "\"hint_pending\":%u,\"hint_counter\":%u,"
            "\"hv_h\":%u,\"hv_v\":%u,\"sprite_overflow_entries\":%u,"
            "\"dma_bytes_remaining\":%u",
            (unsigned)vdp.field_parity, (unsigned)vdp.display_height,
            (unsigned)vdp.vint_pending, (unsigned)vdp.vint_counter,
            (unsigned)vdp.hint_pending, (unsigned)vdp.hint_counter,
            (unsigned)vdp.hv_h, (unsigned)vdp.hv_v,
            (unsigned)vdp.sprite_overflow_entries,
            (unsigned)vdp.dma_bytes_remaining) < 0) return 1;
    if (fputs(",\"registers\":", out) == EOF) return 1;
    if (print_u32_array(out, vdp.registers, GW_OBSERVATION_VDP_REGISTERS) != 0) return 1;
    if (fputs(",\"cram\":", out) == EOF) return 1;
    if (print_u16_array(out, vdp.cram, GW_OBSERVATION_CRAM_WORDS) != 0) return 1;
    if (fprintf(out, ",\"cram_fnv1a64\":\"%016" PRIx64 "\"", cram_hash) < 0) return 1;
    if (fputs(",\"vsram\":", out) == EOF) return 1;
    if (print_u16_array(out, vdp.vsram, GW_OBSERVATION_VSRAM_WORDS) != 0) return 1;
    if (fprintf(out, ",\"vsram_fnv1a64\":\"%016" PRIx64 "\"}}", vsram_hash) < 0) return 1;
    return fputs("\n", out) == EOF;
}

int gw_session_print_final(const gw_session *session, FILE *out)
{
    static uint8_t ram[GW_RAM_SIZE];
    if (!session || !session->machine || !out) return 1;
    if (gw_peek_memory(session->machine, 0xFF0000u, ram, sizeof(ram)) != GW_OK) return 1;
    return fprintf(out, "{\"fields\":%" PRIu64 ",\"ram_fnv1a64\":\"%016" PRIx64 "\"}\n",
        session->fields, fnv_bytes(UINT64_C(14695981039346656037), ram, sizeof(ram))) < 0;
}

int gw_session_print_final_peek(const gw_session *session, FILE *out, uint32_t address, size_t length)
{
    static uint8_t ram[GW_RAM_SIZE];
    uint8_t bytes[64];
    char hex[2 * sizeof(bytes) + 1];
    if (!session || !session->machine || !out || length == 0 || length > sizeof(bytes)) return 1;
    if (gw_peek_memory(session->machine, 0xFF0000u, ram, sizeof(ram)) != GW_OK) return 1;
    if (gw_peek_memory(session->machine, address, bytes, length) != GW_OK) return 1;
    for (size_t i = 0; i < length; ++i) snprintf(hex + 2 * i, 3, "%02x", bytes[i]);
    return fprintf(out, "{\"fields\":%" PRIu64 ",\"ram_fnv1a64\":\"%016" PRIx64 "\",\"peek\":\"%s\","
        "\"unsupported\":%d,\"stop_reason\":%u,\"instruction_address\":%u,\"opcode\":%u,\"fault_address\":%u}\n",
        session->fields, fnv_bytes(UINT64_C(14695981039346656037), ram, sizeof(ram)), hex,
        gw_session_unsupported_stop(session) ? 1 : 0, (unsigned)session->stop_reason,
        (unsigned)session->instruction_address, (unsigned)session->opcode, (unsigned)session->fault_address) < 0;
}

int gw_session_load_result(const gw_session *session, gw_load_result *result)
{
    if (!session || !result) return (int)GW_ERROR_ARGUMENT;
    *result = session->load_result;
    return 0;
}

const char *gw_session_load_stage_name(uint32_t stage)
{
    switch (stage) {
    case GW_LOAD_STAGE_NONE: return "none";
    case GW_LOAD_STAGE_CONFIG: return "config";
    case GW_LOAD_STAGE_CARTRIDGE: return "cartridge";
    case GW_LOAD_STAGE_IMAGE: return "image";
    default: return "unknown";
    }
}

const char *gw_session_load_reason_name(uint32_t reason)
{
    switch (reason) {
    case GW_LOAD_REASON_NONE: return "none";
    case GW_LOAD_REASON_INPUT_TOO_SMALL: return "input-too-small";
    case GW_LOAD_REASON_INPUT_TOO_LARGE: return "input-too-large";
    case GW_LOAD_REASON_ODD_SIZE: return "odd-size";
    case GW_LOAD_REASON_INVALID_RESET_VECTOR: return "invalid-reset-vector";
    case GW_LOAD_REASON_INVALID_STACK_VECTOR: return "invalid-stack-vector";
    case GW_LOAD_REASON_MAPPER_SIZE_UNSUPPORTED: return "mapper-size-unsupported";
    case GW_LOAD_REASON_MAPPER_POLICY_UNSUPPORTED: return "mapper-policy-unsupported";
    case GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED: return "region-profile-unsupported";
    case GW_LOAD_REASON_RESET_POLICY_UNSUPPORTED: return "reset-policy-unsupported";
    case GW_LOAD_REASON_MEMORY: return "memory";
    case GW_LOAD_REASON_IMAGE_TRUNCATED: return "image-truncated";
    case GW_LOAD_REASON_IMAGE_AMBIGUOUS: return "image-ambiguous";
    case GW_LOAD_REASON_IMAGE_ENCODING_UNSUPPORTED: return "image-encoding-unsupported";
    case GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED: return "image-decoded-size-unsupported";
    case GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED: return "image-split-unsupported";
    case GW_LOAD_REASON_IMAGE_SAVE_RAM_UNSUPPORTED: return "image-save-ram-unsupported";
    case GW_LOAD_REASON_IMAGE_TYPE_UNSUPPORTED: return "image-type-unsupported";
    case GW_LOAD_REASON_IMAGE_HEADER_INCONSISTENT: return "image-header-inconsistent";
    default: return "unknown";
    }
}

int gw_session_print_load_rejection(const gw_session *session, FILE *out, const char *name)
{
    if (!session || !out || !name) return 1;
    return fprintf(out, "REJECT: %s/%s %s\n",
        gw_session_load_stage_name(session->load_result.stage),
        gw_session_load_reason_name(session->load_result.reason), name) < 0;
}

int gw_session_print_image_info(const gw_session *session, FILE *out, const char *route)
{
    gw_image_info info;
    const char *cursor;
    if (!session || !out || !route || !session->machine || route[0] == '\0') return 1;
    /* `route` is a trusted literal, not a path: reject anything outside the
     * lowercase hyphenated alphabet before it reaches the JSON line. */
    for (cursor = route; *cursor; ++cursor) {
        if (!((*cursor >= 'a' && *cursor <= 'z') ||
                (*cursor >= '0' && *cursor <= '9') || *cursor == '-'))
            return 1;
    }
    memset(&info, 0, sizeof(info));
    info.struct_size = sizeof(info);
    info.version = GW_API_VERSION;
    if (gw_get_image_info(session->machine, &info) != GW_OK) return 1;
    return fprintf(out, "{\"schema\":\"genewhip-image-v1\",\"route\":\"%s\",\"status\":%u,"
        "\"stage\":\"%s\",\"reason\":\"%s\",\"format\":%" PRIu32 ",\"input_size\":%" PRIu64
        ",\"input_digest\":\"%016" PRIx64 "\",\"rom_size\":%" PRIu32
        ",\"rom_digest\":\"%016" PRIx64 "\",\"header_flags\":%" PRIu32 "}\n",
        route, (unsigned)session->load_result.status,
        gw_session_load_stage_name(session->load_result.stage),
        gw_session_load_reason_name(session->load_result.reason),
        info.format, info.input_size, info.input_digest,
        info.rom_size, info.rom_digest, info.header_flags) < 0;
}

void gw_session_close(gw_session *session)
{
    if (!session) return;
    gw_destroy(session->machine);
    memset(session, 0, sizeof(*session));
}
