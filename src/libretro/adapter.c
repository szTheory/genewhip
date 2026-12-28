/* SPDX-License-Identifier: MIT
 * Private synchronous Libretro adapter for the Genewhip C17 core. */
#include "libretro.h"
#include "genewhip/genewhip.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define GW_LIBRETRO_AUDIO_RATE UINT32_C(48000)
#define GW_LIBRETRO_MAX_WIDTH UINT32_C(320)
#define GW_LIBRETRO_MAX_PIXELS ((size_t)GW_LIBRETRO_MAX_WIDTH * GW_ACTIVE_LINES)
#define GW_LIBRETRO_REGION_KEY "genewhip_region"

/* Frontends store this key and these values in per-game override files, so
 * neither may be renamed. The first value is the default. */
static const struct retro_variable core_variables[] = {
    {GW_LIBRETRO_REGION_KEY, "Region (applied when content loads); auto|U|J|E"},
    {NULL, NULL}
};

static retro_environment_t environment_callback;
static retro_log_printf_t log_printf;
static retro_video_refresh_t video_callback;
static retro_audio_sample_t audio_sample_callback;
static retro_audio_sample_batch_t audio_batch_callback;
static retro_input_poll_t input_poll_callback;
static retro_input_state_t input_state_callback;

static gw_machine *owned_machine;
static unsigned controller_devices[2] = {
    RETRO_DEVICE_JOYPAD, RETRO_DEVICE_JOYPAD
};
static bool initialized;
static bool use_xrgb8888;
static bool run_failed;
static bool have_last_frame;
static uint8_t save_mirror[GW_SAVE_SIZE_8K];
static gw_save_info save_identity;
static bool save_available;
/* The core's serialized-state length, learned from gw_get_state_size after a
 * successful load and cleared on unload. GW_STATE_SIZE is deliberately not a
 * public constant, so this cache is the adapter's only source for the size the
 * Libretro ABI advertises. */
static size_t cached_state_size;
/* Host-side typed outcome of the latest load. Phase 14 stores it without adding
 * a second validation copy; a later phase surfaces it through the log. */
static gw_load_result typed_load_result;
/* Successful candidate timing is adopted with the machine. Advisory image/load
 * flags remain diagnostic only and never select host timing or region output. */
static gw_timing_info selected_timing;
static unsigned last_width = GW_LIBRETRO_MAX_WIDTH;
static unsigned last_height = GW_ACTIVE_LINES;
static uint64_t next_audio_index;
static uint32_t last_pixels[GW_LIBRETRO_MAX_PIXELS];
static uint32_t blank_pixels[GW_LIBRETRO_MAX_PIXELS];
static uint16_t converted_pixels[GW_LIBRETRO_MAX_PIXELS];
static int16_t audio_buffer[(size_t)GW_AUDIO_QUEUE_FRAMES * 2u];

typedef struct pad_button_map {
    unsigned retro_id;
    uint32_t gw_mask;
} pad_button_map;

static const pad_button_map pad_buttons[] = {
    {RETRO_DEVICE_ID_JOYPAD_UP, GW_BUTTON_UP},
    {RETRO_DEVICE_ID_JOYPAD_DOWN, GW_BUTTON_DOWN},
    {RETRO_DEVICE_ID_JOYPAD_LEFT, GW_BUTTON_LEFT},
    {RETRO_DEVICE_ID_JOYPAD_RIGHT, GW_BUTTON_RIGHT},
    {RETRO_DEVICE_ID_JOYPAD_B, GW_BUTTON_B},
    {RETRO_DEVICE_ID_JOYPAD_Y, GW_BUTTON_A},
    {RETRO_DEVICE_ID_JOYPAD_A, GW_BUTTON_C},
    {RETRO_DEVICE_ID_JOYPAD_START, GW_BUTTON_START}
};

static bool is_unsupported_stop(uint32_t reason)
{
    return reason == GW_STOP_UNSUPPORTED_INSTRUCTION ||
        reason == GW_STOP_UNSUPPORTED_ADDRESS ||
        reason == GW_STOP_UNSUPPORTED_STATE;
}

static void clear_save_state(void)
{
    save_available = false;
    memset(save_mirror, 0, sizeof(save_mirror));
    memset(&save_identity, 0, sizeof(save_identity));
}

/* Push frontend writes into the core before a run; pull guest writes after it.
 * Both are no-ops without a declared save profile. */
static bool push_save_mirror(void)
{
    if (!save_available)
        return true;
    return gw_set_save_data(owned_machine, &save_identity, save_mirror,
        GW_SAVE_SIZE_8K) == GW_OK;
}

static bool pull_save_mirror(void)
{
    if (!save_available)
        return true;
    return gw_get_save_data(owned_machine, save_mirror, GW_SAVE_SIZE_8K) == GW_OK;
}

static void clear_frame_state(void)
{
    have_last_frame = false;
    last_width = GW_LIBRETRO_MAX_WIDTH;
    last_height = GW_ACTIVE_LINES;
    memset(last_pixels, 0, sizeof(last_pixels));
}

/* Presentation-only names for the typed core outcome. The adapter never
 * validates content itself; these strings mirror the public session names
 * without calling the session module or adding a second reason enum. */
static const char *load_stage_name(uint32_t stage)
{
    switch (stage) {
    case GW_LOAD_STAGE_NONE: return "none";
    case GW_LOAD_STAGE_CONFIG: return "config";
    case GW_LOAD_STAGE_CARTRIDGE: return "cartridge";
    case GW_LOAD_STAGE_IMAGE: return "image";
    default: return "unknown";
    }
}

static const char *load_reason_name(uint32_t reason)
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

/* One bounded, closed-field line per failed load. It carries only typed names
 * and numbers, never ROM bytes, titles, paths or free-form input. Truncated
 * output is dropped rather than emitted partially. */
static void log_load_rejection(const char *stage, const char *reason,
    uint64_t size, uint32_t stack_vector, uint32_t reset_vector)
{
    char line[160];
    int written;

    written = snprintf(line, sizeof(line),
        "genewhip load-rejected stage=%s reason=%s size=%llu ssp=%08x pc=%08x",
        stage, reason, (unsigned long long)size, (unsigned int)stack_vector,
        (unsigned int)reset_vector);
    if (written < 0 || (size_t)written >= sizeof(line))
        return;
    fprintf(stderr, "%s\n", line);
    if (log_printf != NULL)
        log_printf(RETRO_LOG_ERROR, "%s\n", line);
}

static void log_typed_rejection(const gw_load_result *result)
{
    log_load_rejection(load_stage_name(result->stage),
        load_reason_name(result->reason), result->observed_size,
        result->observed_stack_vector, result->observed_reset_vector);
}

/* One roster drives both the presentation switch and the compile-time line-size
 * bound, so adding a longer name cannot silently bypass the assertion. */
#define GW_STATE_REASON_ROSTER(X) \
    X(GW_STATE_REASON_NONE, "none") \
    X(GW_STATE_REASON_NOT_LOADED, "not-loaded") \
    X(GW_STATE_REASON_CAPACITY, "capacity") \
    X(GW_STATE_REASON_INPUT_TOO_SMALL, "input-too-small") \
    X(GW_STATE_REASON_MAGIC, "magic") \
    X(GW_STATE_REASON_HEADER_SIZE, "header-size") \
    X(GW_STATE_REASON_FORMAT_VERSION, "format-version") \
    X(GW_STATE_REASON_TOTAL_SIZE, "total-size") \
    X(GW_STATE_REASON_CHECKSUM, "checksum") \
    X(GW_STATE_REASON_BEHAVIOUR_REVISION, "behaviour-revision") \
    X(GW_STATE_REASON_ROM_IDENTITY, "rom-identity") \
    X(GW_STATE_REASON_CONFIG_IDENTITY, "config-identity") \
    X(GW_STATE_REASON_FLAGS, "flags") \
    X(GW_STATE_REASON_RESERVED, "reserved") \
    X(GW_STATE_REASON_RANGE, "range")

/* Presentation-only names for the typed state-load outcome. Mirrors
 * load_reason_name over the closed GW_STATE_REASON_* set; the adapter never
 * re-validates state bytes, so these strings only name a core result. */
static const char *state_reason_name(uint32_t reason)
{
    switch (reason) {
#define GW_STATE_REASON_CASE(enum_value, name) case enum_value: return name;
    GW_STATE_REASON_ROSTER(GW_STATE_REASON_CASE)
#undef GW_STATE_REASON_CASE
    default: return "unknown";
    }
}

/* The state-refusal line is closed-field: a fixed prefix, one typed name and two
 * decimal integers. Each %llu field is at most 20 digits. The roster above
 * generates one assertion per name, so a future longer name trips the
 * compile-time bound instead of silently making the runtime truncation drop
 * load-bearing. */
#define STATE_REJECTION_LINE_SIZE 160
#define STATE_REJECTION_PREFIX "genewhip state-rejected reason="
#define STATE_REJECTION_DECIMAL_DIGITS 20
#define STATE_REJECTION_MAX_REASON_LEN (STATE_REJECTION_LINE_SIZE - 1u \
        - (sizeof(STATE_REJECTION_PREFIX) - 1u) \
        - (sizeof(" size=") - 1u) - STATE_REJECTION_DECIMAL_DIGITS \
        - (sizeof(" expected=") - 1u) - STATE_REJECTION_DECIMAL_DIGITS \
        - 1u /* newline */)

#define STATE_REASON_FITS(enum_value, name) \
    _Static_assert(sizeof(name) - 1u <= STATE_REJECTION_MAX_REASON_LEN, \
        "state reason name fits the bounded rejection line");
GW_STATE_REASON_ROSTER(STATE_REASON_FITS)
#undef STATE_REASON_FITS

/* A frontend may temporarily suppress environment queries during a metadata
 * probe. Retry a missing interface at restore time, using only the current
 * environment. A callback from a previous frontend must never be retained. */
static void request_log_interface(void)
{
    struct retro_log_callback log = {0};
    if (environment_callback != NULL &&
        environment_callback(RETRO_ENVIRONMENT_GET_LOG_INTERFACE, &log))
        log_printf = log.log;
}

/* One bounded, closed-field line per failed restore. It carries only typed names
 * and numbers, never state bytes, titles or paths. Truncated output is dropped
 * rather than emitted partially; the static assertion above makes that drop
 * branch unreachable for the closed reason set. */
static void log_state_rejection(const char *reason, uint64_t size,
    uint64_t expected)
{
    char line[STATE_REJECTION_LINE_SIZE];
    int written;

    written = snprintf(line, sizeof(line),
        STATE_REJECTION_PREFIX "%s size=%llu expected=%llu",
        reason, (unsigned long long)size, (unsigned long long)expected);
    if (written < 0 || (size_t)written >= sizeof(line))
        return;
    fprintf(stderr, "%s\n", line);
    if (log_printf != NULL)
        log_printf(RETRO_LOG_ERROR, "%s\n", line);
}

/* One bounded, closed-field line per successful restore. It carries only the
 * restored tick, never state bytes, titles or paths. There is no per-frame tick
 * static: the value is consumed here so the helper reads result->emulated_tick
 * exactly once per restore. */
static void log_restore_info(uint64_t tick)
{
    char line[96];
    int written;

    written = snprintf(line, sizeof(line),
        "genewhip state-restored tick=%llu", (unsigned long long)tick);
    if (written < 0 || (size_t)written >= sizeof(line))
        return;
    if (log_printf != NULL)
        log_printf(RETRO_LOG_INFO, "%s\n", line);
}

/* Repair adapter continuity after a successful restore: re-baseline the audio
 * index from the restored machine, clear the frame cache, record the restored
 * tick, and pull the save mirror so a frontend read sees the restored bytes and
 * the next push is a no-op. Called only on the success branch, so a refused
 * restore leaves the adapter's emulation state untouched.
 *
 * A failed mirror pull happens after the core has already applied the state, and
 * that apply cannot be undone. The restore is therefore reported as successful
 * (true keeps the ABI promise that false means "machine unchanged") but the
 * adapter cannot continue on a stale mirror: freeze the next run and emit one
 * bounded host-side rejection line so the outcome is typed and visible rather
 * than a silent frozen run. Pull-on-restore is sufficient: a one-shot
 * push-suppression flag would break the legitimate frontend-write-before-run
 * path. */
static bool repair_after_restore(const gw_state_load_result *result,
    uint64_t caller_size)
{
    next_audio_index = result->audio_first_index;
    clear_frame_state();
    log_restore_info(result->emulated_tick);
    if (!pull_save_mirror()) {
        run_failed = true;
        log_state_rejection("save-mirror-unavailable", caller_size,
            (uint64_t)cached_state_size);
    } else {
        run_failed = false;
    }
    return true;
}

/* One bounded, closed-field line per successful load. It carries only typed
 * names and numbers, never ROM bytes, titles, paths or free-form input.
 * Truncated output is dropped rather than emitted partially. */
static void log_image_info(const gw_image_info *info)
{
    char line[320];
    int written;

    written = snprintf(line, sizeof(line),
        "{\"schema\":\"genewhip-image-v1\",\"route\":\"libretro\",\"status\":0,"
        "\"stage\":\"cartridge\",\"reason\":\"none\",\"format\":%u,"
        "\"input_size\":%llu,\"input_digest\":\"%016llx\",\"rom_size\":%u,"
        "\"rom_digest\":\"%016llx\",\"header_flags\":%u}",
        (unsigned int)info->format, (unsigned long long)info->input_size,
        (unsigned long long)info->input_digest, (unsigned int)info->rom_size,
        (unsigned long long)info->rom_digest, (unsigned int)info->header_flags);
    if (written < 0 || (size_t)written >= sizeof(line))
        return;
    if (log_printf != NULL)
        log_printf(RETRO_LOG_INFO, "%s\n", line);
}

static bool reject_game_load(gw_machine *candidate)
{
    gw_destroy(candidate);
    retro_unload_game();
    return false;
}

/* The player's region choice, read at each load and never at reset. Only an
 * exact U, J or E replaces `profile`; the core still refuses a header it does
 * not admit. */
static uint32_t apply_region_option(uint32_t profile)
{
    struct retro_variable variable = {GW_LIBRETRO_REGION_KEY, NULL};

    if (environment_callback == NULL ||
        !environment_callback(RETRO_ENVIRONMENT_GET_VARIABLE, &variable) ||
        variable.value == NULL)
        return profile;
    if (strcmp(variable.value, "U") == 0)
        return GW_PROFILE_VA3_NTSC_U;
    if (strcmp(variable.value, "J") == 0)
        return GW_PROFILE_VA3_NTSC_J;
    if (strcmp(variable.value, "E") == 0)
        return GW_PROFILE_VA3_PAL_E;
    return profile;
}

static void request_pixel_format(void)
{
    enum retro_pixel_format format = RETRO_PIXEL_FORMAT_XRGB8888;
    use_xrgb8888 = environment_callback != NULL &&
        environment_callback(RETRO_ENVIRONMENT_SET_PIXEL_FORMAT, &format);
}

static void copy_frame_for_replay(const uint32_t *pixels,
    const gw_video_field *field)
{
    size_t row_bytes = (size_t)field->width * sizeof(uint32_t);
    const uint8_t *source = (const uint8_t *)pixels;
    unsigned y;

    for (y = 0; y < field->height; ++y) {
        memcpy(&last_pixels[(size_t)y * field->width],
            source + (size_t)y * field->pitch_bytes, row_bytes);
    }
    last_width = field->width;
    last_height = field->height;
    have_last_frame = true;
}

static bool valid_field(const gw_video_field *field, const uint32_t *pixels)
{
    if (pixels == NULL || field->pixel_format != GW_PIXEL_XRGB8888 ||
        (field->width != 256u && field->width != 320u) ||
        field->height != GW_ACTIVE_LINES ||
        field->width > GW_LIBRETRO_MAX_WIDTH ||
        field->pitch_bytes < field->width * sizeof(uint32_t) ||
        field->pitch_bytes > GW_LIBRETRO_MAX_WIDTH * sizeof(uint32_t) ||
        field->pitch_bytes % sizeof(uint32_t) != 0u) {
        return false;
    }
    return true;
}

static void emit_pixels(const uint32_t *pixels, unsigned width,
    unsigned height, size_t source_pitch)
{
    unsigned y;

    if (video_callback == NULL)
        return;
    if (use_xrgb8888) {
        video_callback(pixels, width, height, source_pitch);
        return;
    }

    for (y = 0; y < height; ++y) {
        const uint32_t *source = (const uint32_t *)
            ((const uint8_t *)pixels + (size_t)y * source_pitch);
        uint16_t *destination = &converted_pixels[(size_t)y * width];
        unsigned x;

        for (x = 0; x < width; ++x) {
            uint32_t pixel = source[x];
            uint16_t red = (uint16_t)((pixel >> 19) & UINT32_C(0x1f));
            uint16_t green = (uint16_t)((pixel >> 11) & UINT32_C(0x1f));
            uint16_t blue = (uint16_t)((pixel >> 3) & UINT32_C(0x1f));
            destination[x] = (uint16_t)((red << 10) | (green << 5) | blue);
        }
    }
    video_callback(converted_pixels, width, height,
        (size_t)width * sizeof(converted_pixels[0]));
}

static void emit_last_or_blank_frame(void)
{
    const uint32_t *pixels = have_last_frame ? last_pixels : blank_pixels;
    unsigned width = have_last_frame ? last_width : GW_LIBRETRO_MAX_WIDTH;
    unsigned height = have_last_frame ? last_height : GW_ACTIVE_LINES;

    emit_pixels(pixels, width, height, (size_t)width * sizeof(uint32_t));
}

static uint32_t read_pad_mask(unsigned port)
{
    uint32_t mask = 0;
    size_t i;

    if (input_state_callback == NULL || port >= 2u ||
        controller_devices[port] != RETRO_DEVICE_JOYPAD) {
        return 0;
    }
    for (i = 0; i < sizeof(pad_buttons) / sizeof(pad_buttons[0]); ++i) {
        if (input_state_callback(port, RETRO_DEVICE_JOYPAD, 0,
                pad_buttons[i].retro_id) != 0) {
            mask |= pad_buttons[i].gw_mask;
        }
    }
    return mask;
}

static bool schedule_input(uint64_t tick)
{
    unsigned port;

    for (port = 0; port < 2u; ++port) {
        gw_event event = {0};
        event.struct_size = sizeof(event);
        event.version = GW_API_VERSION;
        event.tick = tick;
        event.type = GW_EVENT_PAD_STATE;
        event.port = port;
        event.mask = read_pad_mask(port);
        if (gw_schedule_event(owned_machine, &event) != GW_OK)
            return false;
    }
    return true;
}

static bool drain_audio(void)
{
    unsigned reads;

    for (reads = 0; reads < 2u; ++reads) {
        gw_audio_read_result result = {0};
        uint32_t i;

        result.struct_size = sizeof(result);
        result.version = GW_API_VERSION;
        if (gw_audio_read(owned_machine, audio_buffer,
                GW_AUDIO_QUEUE_FRAMES, &result) != GW_OK ||
            result.lost != 0u || result.produced > GW_AUDIO_QUEUE_FRAMES ||
            result.first_index != next_audio_index) {
            return false;
        }
        if (result.produced == 0u)
            return true;

        next_audio_index += result.produced;
        if (audio_batch_callback != NULL) {
            size_t accepted = audio_batch_callback(audio_buffer,
                result.produced);
            if (accepted > result.produced)
                return false;
            /* A frontend may accept fewer frames; discard the rest once. */
        } else if (audio_sample_callback != NULL) {
            for (i = 0; i < result.produced; ++i) {
                audio_sample_callback(audio_buffer[2u * i],
                    audio_buffer[2u * i + 1u]);
            }
        }
    }
    return true;
}

static bool discard_incomplete_audio(void)
{
    gw_audio_read_result result = {0};

    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    if (gw_audio_read(owned_machine, audio_buffer,
            GW_AUDIO_QUEUE_FRAMES, &result) != GW_OK ||
        result.lost != 0u || result.produced > GW_AUDIO_QUEUE_FRAMES ||
        result.first_index != next_audio_index ||
        result.produced > UINT64_MAX - next_audio_index) {
        return false;
    }
    /* A stopped partial field is not delivered later after reset/recovery. */
    next_audio_index += result.produced;
    return true;
}

static void fail_run(void)
{
    run_failed = true;
    emit_last_or_blank_frame();
}

RETRO_API void retro_set_environment(retro_environment_t callback)
{
    environment_callback = callback;
    log_printf = NULL;
    request_log_interface();
    /* The frontend keeps its own copy and does not write through the pointer. */
    if (environment_callback != NULL)
        (void)environment_callback(RETRO_ENVIRONMENT_SET_VARIABLES,
            (void *)core_variables);
}

RETRO_API void retro_set_video_refresh(retro_video_refresh_t callback)
{
    video_callback = callback;
}

RETRO_API void retro_set_audio_sample(retro_audio_sample_t callback)
{
    audio_sample_callback = callback;
}

RETRO_API void retro_set_audio_sample_batch(retro_audio_sample_batch_t callback)
{
    audio_batch_callback = callback;
}

RETRO_API void retro_set_input_poll(retro_input_poll_t callback)
{
    input_poll_callback = callback;
}

RETRO_API void retro_set_input_state(retro_input_state_t callback)
{
    input_state_callback = callback;
}

RETRO_API void retro_init(void)
{
    initialized = true;
    run_failed = false;
    request_pixel_format();
}

RETRO_API void retro_deinit(void)
{
    retro_unload_game();
    initialized = false;
    use_xrgb8888 = false;
}

RETRO_API unsigned retro_api_version(void)
{
    return RETRO_API_VERSION;
}

RETRO_API void retro_get_system_info(struct retro_system_info *info)
{
    if (info == NULL)
        return;
    info->library_name = "Genewhip";
    info->library_version = "0.12.0";
    info->valid_extensions = "bin|gen|md|smd|mdx";
    /* need_fullpath = false and block_extract = false delegate archive
     * extraction to the frontend: RetroArch extracts a member and passes the
     * extracted bytes here, so neither the core nor this adapter reads a zip. */
    info->need_fullpath = false;
    info->block_extract = false;
}

RETRO_API void retro_get_system_av_info(struct retro_system_av_info *info)
{
    if (info == NULL)
        return;
    info->geometry.base_width = GW_LIBRETRO_MAX_WIDTH;
    info->geometry.base_height = GW_ACTIVE_LINES;
    info->geometry.max_width = GW_LIBRETRO_MAX_WIDTH;
    info->geometry.max_height = GW_ACTIVE_LINES;
    info->geometry.aspect_ratio = 4.0f / 3.0f;
    info->timing.fps = selected_timing.ready != 0u
        ? (double)selected_timing.master_hz / (double)selected_timing.field_ticks
        : (double)GW_MASTER_HZ / (double)GW_FIELD_TICKS;
    info->timing.sample_rate = (double)GW_LIBRETRO_AUDIO_RATE;
}

RETRO_API void retro_set_controller_port_device(unsigned port, unsigned device)
{
    if (port < 2u)
        controller_devices[port] = device;
}

RETRO_API void retro_reset(void)
{
    if (owned_machine != NULL) {
        if (gw_console_reset(owned_machine) == GW_OK) {
            run_failed = false;
            clear_frame_state();
        } else {
            run_failed = true;
        }
    }
}

RETRO_API void retro_run(void)
{
    gw_diagnostic_record diagnostics = {0};
    gw_run_result result = {0};
    gw_video_field field = {0};
    const uint32_t *pixels = NULL;
    uint64_t target_tick;
    uint64_t field_ticks;

    if (!initialized || owned_machine == NULL)
        return;
    if (selected_timing.ready == 0u || selected_timing.field_ticks == 0u) {
        fail_run();
        return;
    }
    field_ticks = (uint64_t)selected_timing.field_ticks;
    if (input_poll_callback != NULL)
        input_poll_callback();
    if (run_failed) {
        emit_last_or_blank_frame();
        return;
    }
    if (!push_save_mirror()) {
        fail_run();
        return;
    }

    diagnostics.struct_size = sizeof(diagnostics);
    diagnostics.version = GW_API_VERSION;
    if (gw_get_diagnostics(owned_machine, &diagnostics) != GW_OK) {
        fail_run();
        return;
    }
    if (is_unsupported_stop(diagnostics.stop_reason)) {
        emit_last_or_blank_frame();
        return;
    }
    if (diagnostics.tick > GW_MAX_TARGET_TICK - field_ticks ||
        !schedule_input(diagnostics.tick)) {
        fail_run();
        return;
    }

    target_tick = diagnostics.tick + field_ticks;
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    result.flags = 0;
    if (gw_run_until(owned_machine, target_tick, &result) != GW_OK) {
        fail_run();
        return;
    }
    if (!pull_save_mirror())
        run_failed = true;
    if (result.stop_reason != GW_STOP_FIELD_COMPLETE) {
        if (is_unsupported_stop(result.stop_reason)) {
            if (!discard_incomplete_audio())
                run_failed = true;
            emit_last_or_blank_frame();
            return;
        }
        fail_run();
        return;
    }

    field.struct_size = sizeof(field);
    field.version = GW_API_VERSION;
    if (gw_get_video_field(owned_machine, &field, &pixels) != GW_OK ||
        !valid_field(&field, pixels)) {
        fail_run();
        return;
    }
    copy_frame_for_replay(pixels, &field);
    emit_pixels(pixels, field.width, field.height, field.pitch_bytes);
    if (!drain_audio())
        run_failed = true;
}

/* The Libretro ABI asks for the constant length a save state occupies so the
 * frontend can allocate once. It is 0 before a load and after an unload (the
 * "unsupported" answer), and the core's constant while a game is loaded. */
RETRO_API size_t retro_serialize_size(void)
{
    return cached_state_size;
}

/* Write exactly the core's state bytes and zero the caller's padded tail, so a
 * save into any buffer at or above the advertised size is byte-identical over
 * the state span. A short, NULL or pre-load call is refused before the core
 * writes anything. */
RETRO_API bool retro_serialize(void *data, size_t size)
{
    gw_state_result result = {0};

    if (data == NULL || cached_state_size == 0u || size < cached_state_size)
        return false;
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    if (gw_get_state_data(owned_machine, data, cached_state_size, &result) != GW_OK)
        return false;
    /* The tail is [cached, size), never [0, size): zeroing from the start would
     * wipe the state the core just wrote. */
    memset((uint8_t *)data + cached_state_size, 0, size - cached_state_size);
    return true;
}

/* Load exactly the cached size from the frontend's buffer and ignore the tail.
 * The core refuses any length other than its own constant, so passing the
 * frontend's longer `size` would always fail; slicing to `cached_state_size` is
 * mandatory. A NULL, short or pre-load call is refused before the core reads a
 * partial header. The core validates every gate before applying anything, so a
 * refusal leaves the machine byte-identical. A state the core accepts is applied
 * and reported as loaded; a post-apply save-mirror pull failure freezes the next
 * run and emits a typed line but still returns true, because the machine has
 * already changed. */
RETRO_API bool retro_unserialize(const void *data, size_t size)
{
    gw_state_load_result result = {0};

    if (log_printf == NULL)
        request_log_interface();
    /* Every refusal emits exactly one typed line and leaves the machine and
     * adapter emulation state untouched; a refusal never sets run_failed. */
    if (data == NULL) {
        log_state_rejection("no-content", (uint64_t)size,
            (uint64_t)cached_state_size);
        return false;
    }
    if (cached_state_size == 0u || size < cached_state_size) {
        log_state_rejection("input-too-small", (uint64_t)size,
            (uint64_t)cached_state_size);
        return false;
    }
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    if (gw_set_state_data(owned_machine, data, cached_state_size, &result) != GW_OK) {
        log_state_rejection(state_reason_name(result.reason), (uint64_t)size,
            (uint64_t)cached_state_size);
        return false;
    }
    return repair_after_restore(&result, (uint64_t)size);
}

RETRO_API void retro_cheat_reset(void)
{
}

RETRO_API void retro_cheat_set(unsigned index, bool enabled, const char *code)
{
    (void)index;
    (void)enabled;
    (void)code;
}

RETRO_API bool retro_load_game(const struct retro_game_info *game)
{
    gw_config config = {0};
    gw_machine *candidate = NULL;
    gw_machine *previous;
    gw_image_info image = {0};
    gw_timing_info timing = {0};

    clear_save_state();
    /* A load attempt advertises no state until the success tail caches one, so
     * every failure path leaves serialize_size at 0. */
    cached_state_size = 0;
    if (game == NULL || game->data == NULL) {
        /* Host-only literal for the absent-content branch: the core never sees
         * a null content pointer, so this is not a typed GW_LOAD_REASON value. */
        log_load_rejection("none", "no-content", 0u, 0u, 0u);
        return reject_game_load(NULL);
    }
    memset(&typed_load_result, 0, sizeof(typed_load_result));
    typed_load_result.struct_size = sizeof(typed_load_result);
    typed_load_result.version = GW_API_VERSION;
    config.struct_size = sizeof(config);
    config.version = GW_API_VERSION;
    config.profile = GW_PROFILE_AUTO;
    config.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    config.port_device[0] = GW_DEVICE_PAD3;
    config.port_device[1] = GW_DEVICE_PAD3;
    config.audio_rate_hz = GW_LIBRETRO_AUDIO_RATE;
    /* One pre-classification call reports decoded block-0 header facts for the
     * existing save and mapper policies. Profile timing is resolved only by the
     * successfully loaded candidate and queried through its public API. */
    image.struct_size = sizeof(image);
    image.version = GW_API_VERSION;
    if (gw_classify_image(game->data, game->size, GW_IMAGE_FORMAT_AUTO,
            &image) != GW_OK)
        image.header_flags = 0;
    config.save_profile = (image.header_flags & GW_IMAGE_HEADER_SRAM_PROFILE) != 0
        ? GW_SAVE_PROFILE_SRAM_8K_16BIT : GW_SAVE_PROFILE_NONE;
    config.mapper_profile = (image.header_flags & GW_IMAGE_HEADER_SEGA_MAPPER) != 0
        ? GW_MAPPER_PROFILE_SEGA_512K_8BANK : GW_MAPPER_PROFILE_NONE;
    config.profile = apply_region_option(config.profile);
    if (gw_classify_config(&config, &typed_load_result) != GW_OK) {
        log_typed_rejection(&typed_load_result);
        return reject_game_load(NULL);
    }
    if (gw_create(&config, &candidate) != GW_OK) {
        /* gw_classify_config already accepted the config, so a gw_create
         * failure here is an allocation failure. That is a host-side outcome,
         * not a core taxonomy pair, so log the host-only create-failed literal
         * rather than claiming a config-stage typed reason the closed taxonomy
         * does not permit. */
        log_load_rejection("host", "create-failed", game->size,
            typed_load_result.observed_stack_vector,
            typed_load_result.observed_reset_vector);
        return reject_game_load(NULL);
    }
    if (gw_load_rom_image_ex(candidate, game->data, game->size,
            GW_IMAGE_FORMAT_AUTO, &typed_load_result) != GW_OK) {
        if (typed_load_result.reason == GW_LOAD_REASON_NONE) {
            /* The image load populates a typed reason on every validation
             * failure. A failure that leaves reason=none (cold init, or an
             * argument/version rejection) resolves after the bytes were
             * accepted, so report a distinct host-side reason instead of the
             * stale successful classify result. */
            log_load_rejection("host", "init-failed", game->size,
                typed_load_result.observed_stack_vector,
                typed_load_result.observed_reset_vector);
        } else {
            log_typed_rejection(&typed_load_result);
        }
        return reject_game_load(candidate);
    }
    {
        gw_image_info loaded = {0};

        loaded.struct_size = sizeof(loaded);
        loaded.version = GW_API_VERSION;
        if (gw_get_image_info(candidate, &loaded) == GW_OK)
            log_image_info(&loaded);
    }
    if (config.save_profile == GW_SAVE_PROFILE_SRAM_8K_16BIT) {
        save_identity.struct_size = sizeof(save_identity);
        save_identity.version = GW_API_VERSION;
        if (gw_get_save_info(candidate, &save_identity) != GW_OK) {
            /* Not a content-load rejection: the bytes loaded but the save
             * identity could not be established. Report a distinct host-side
             * reason instead of a typed reason=none content outcome. */
            log_load_rejection("host", "save-identity-unavailable",
                typed_load_result.observed_size,
                typed_load_result.observed_stack_vector,
                typed_load_result.observed_reset_vector);
            return reject_game_load(candidate);
        }
        memset(save_mirror, 0, sizeof(save_mirror));
        save_available = true;
    }

    /* Learn the core's serialized length before the machine is adopted. This is
     * outside the save-profile branch, so no-SRAM content advertises a size too.
     * A refusal here cannot happen after a successful load; treating one as a
     * host-side load failure keeps the cache from ever being stale, and doing it
     * before the transfer avoids destroying the same machine twice. */
    {
        uint32_t state_size = 0;

        if (gw_get_state_size(candidate, &state_size) != GW_OK) {
            log_load_rejection("host", "state-size-unavailable",
                typed_load_result.observed_size,
                typed_load_result.observed_stack_vector,
                typed_load_result.observed_reset_vector);
            return reject_game_load(candidate);
        }
        cached_state_size = (size_t)state_size;
    }

    timing.struct_size = sizeof(timing);
    timing.version = GW_API_VERSION;
    if (gw_get_timing(candidate, &timing) != GW_OK || timing.ready == 0u ||
        timing.field_ticks == 0u || timing.master_hz == 0u ||
        (timing.profile != GW_PROFILE_VA3_NTSC_U &&
         timing.profile != GW_PROFILE_VA3_NTSC_J &&
         timing.profile != GW_PROFILE_VA3_PAL_E)) {
        log_load_rejection("host", "timing-unavailable",
            typed_load_result.observed_size,
            typed_load_result.observed_stack_vector,
            typed_load_result.observed_reset_vector);
        return reject_game_load(candidate);
    }

    previous = owned_machine;
    owned_machine = candidate;
    selected_timing = timing;
    run_failed = false;
    next_audio_index = 0;
    memset(audio_buffer, 0, sizeof(audio_buffer));
    clear_frame_state();
    gw_destroy(previous);
    return true;
}

RETRO_API bool retro_load_game_special(unsigned type,
    const struct retro_game_info *info, size_t count)
{
    (void)type;
    (void)info;
    (void)count;
    return false;
}

RETRO_API void retro_unload_game(void)
{
    /* The mirror was refreshed after the last retro_run. Pulling again here
     * could overwrite save bytes a frontend wrote after its final run. */
    gw_destroy(owned_machine);
    owned_machine = NULL;
    cached_state_size = 0;
    clear_save_state();
    run_failed = false;
    next_audio_index = 0;
    memset(audio_buffer, 0, sizeof(audio_buffer));
    clear_frame_state();
    /* Unload, deinit and every failed load (which reaches reject_game_load)
     * return the report to the default NTSC value. */
    memset(&selected_timing, 0, sizeof(selected_timing));
}

RETRO_API unsigned retro_get_region(void)
{
    return selected_timing.ready != 0u &&
        selected_timing.profile == GW_PROFILE_VA3_PAL_E
        ? RETRO_REGION_PAL : RETRO_REGION_NTSC;
}

RETRO_API void *retro_get_memory_data(unsigned id)
{
    if (id == RETRO_MEMORY_SAVE_RAM && save_available)
        return save_mirror;
    return NULL;
}

RETRO_API size_t retro_get_memory_size(unsigned id)
{
    if (id == RETRO_MEMORY_SAVE_RAM && save_available)
        return GW_SAVE_SIZE_8K;
    return 0;
}
