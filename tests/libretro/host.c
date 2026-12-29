#define _POSIX_C_SOURCE 200809L
/* SPDX-License-Identifier: MIT
 * Actual-library Libretro lifecycle and ABI host. */
#include "libretro.h"
#include "../api/contract.h"

#include <errno.h>
#include <limits.h>
#include <dlfcn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct libretro_api {
    void (RETRO_CALLCONV *set_environment)(retro_environment_t);
    void (RETRO_CALLCONV *set_video_refresh)(retro_video_refresh_t);
    void (RETRO_CALLCONV *set_audio_sample)(retro_audio_sample_t);
    void (RETRO_CALLCONV *set_audio_sample_batch)(retro_audio_sample_batch_t);
    void (RETRO_CALLCONV *set_input_poll)(retro_input_poll_t);
    void (RETRO_CALLCONV *set_input_state)(retro_input_state_t);
    void (RETRO_CALLCONV *init)(void);
    void (RETRO_CALLCONV *deinit)(void);
    unsigned (RETRO_CALLCONV *api_version)(void);
    void (RETRO_CALLCONV *get_system_info)(struct retro_system_info *);
    void (RETRO_CALLCONV *get_system_av_info)(struct retro_system_av_info *);
    void (RETRO_CALLCONV *set_controller_port_device)(unsigned, unsigned);
    void (RETRO_CALLCONV *reset)(void);
    void (RETRO_CALLCONV *run)(void);
    size_t (RETRO_CALLCONV *serialize_size)(void);
    bool (RETRO_CALLCONV *serialize)(void *, size_t);
    bool (RETRO_CALLCONV *unserialize)(const void *, size_t);
    void (RETRO_CALLCONV *cheat_reset)(void);
    void (RETRO_CALLCONV *cheat_set)(unsigned, bool, const char *);
    bool (RETRO_CALLCONV *load_game)(const struct retro_game_info *);
    bool (RETRO_CALLCONV *load_game_special)(unsigned,
        const struct retro_game_info *, size_t);
    void (RETRO_CALLCONV *unload_game)(void);
    unsigned (RETRO_CALLCONV *get_region)(void);
    void *(RETRO_CALLCONV *get_memory_data)(unsigned);
    size_t (RETRO_CALLCONV *get_memory_size)(unsigned);
} libretro_api;

static unsigned video_calls;
static unsigned poll_calls;
static unsigned sample_calls;
static size_t audio_frames;
static bool pixel_format_accepted;
static bool callback_geometry_valid;
static bool callback_audio_valid;
static bool environment_accept_xrgb8888;
static bool callback_input_arguments_valid;
static bool callback_polled_before_input;
static int selected_input_port = -1;
static unsigned selected_input_id = RETRO_DEVICE_ID_JOYPAD_MASK;
static unsigned input_queries;
static unsigned input_query_ids[32];
static int16_t selected_input_value = 1;
static unsigned batch_calls;
static size_t batch_offered_frames;
static size_t batch_accepted_frames;
static size_t sample_observed_frames;
static size_t audio_observed_frames;
static size_t audio_accept_percent = 100u;
static unsigned poll_delay_microseconds;
static unsigned callback_width;
static unsigned callback_height;
static size_t callback_pitch;
static size_t callback_pixel_bytes;
static size_t callback_video_bytes;
static uint8_t callback_video[320u * 224u * sizeof(uint32_t)];
static int16_t callback_audio[GW_AUDIO_QUEUE_FRAMES * 2u];
static bool fixture_route_input;
static unsigned fixture_route_mask;
static bool environment_accept_log = true;
static unsigned log_calls;
static enum retro_log_level last_log_level;
static char last_log[1024];
/* Core-option stub. Both arms answer only while environment_accept_variables is
 * set, so every other mode sees a frontend without options. The query writes
 * region_option_value and then returns region_query_succeeds. */
static bool environment_accept_variables;
static bool region_query_succeeds;
static const char *region_option_value;
static unsigned region_option_queries;
static unsigned recorded_variable_count;
static char recorded_variable_key[64];
static char recorded_variable_value[128];

typedef struct route_input_event {
    unsigned field;
    unsigned id;
    unsigned asserted;
} route_input_event;

static void install_callbacks(libretro_api *api);
static struct retro_game_info memory_game(const uint8_t *bytes, size_t size);
static void begin_run_observation(void);
static void reset_log_capture(void);
static void check_rejection_line_is_safe(const char *text);
static unsigned long long log_size_field(const char *text);
static void check_restore_tick_field(const char *text);

static void RETRO_CALLCONV log_callback(enum retro_log_level level,
    const char *fmt, ...)
{
    va_list arguments;

    ++log_calls;
    last_log_level = level;
    last_log[0] = '\0';
    if (fmt == NULL)
        return;
    va_start(arguments, fmt);
    (void)vsnprintf(last_log, sizeof(last_log), fmt, arguments);
    va_end(arguments);
}

static bool RETRO_CALLCONV environment_callback(unsigned command, void *data)
{
    if (command == RETRO_ENVIRONMENT_SET_PIXEL_FORMAT && data != NULL) {
        enum retro_pixel_format format = *(const enum retro_pixel_format *)data;
        pixel_format_accepted = (format == RETRO_PIXEL_FORMAT_XRGB8888) &&
            environment_accept_xrgb8888;
        return pixel_format_accepted;
    }
    if (command == RETRO_ENVIRONMENT_GET_LOG_INTERFACE) {
        if (!environment_accept_log || data == NULL)
            return false;
        ((struct retro_log_callback *)data)->log = log_callback;
        return true;
    }
    if (command == RETRO_ENVIRONMENT_SET_VARIABLES && data != NULL &&
        environment_accept_variables) {
        const struct retro_variable *variables = data;

        recorded_variable_count = 0u;
        while (recorded_variable_count < 8u &&
            variables[recorded_variable_count].key != NULL)
            ++recorded_variable_count;
        if (recorded_variable_count > 0u) {
            (void)snprintf(recorded_variable_key, sizeof(recorded_variable_key),
                "%s", variables[0].key);
            (void)snprintf(recorded_variable_value,
                sizeof(recorded_variable_value), "%s",
                variables[0].value != NULL ? variables[0].value : "");
        }
        return true;
    }
    if (command == RETRO_ENVIRONMENT_GET_VARIABLE && data != NULL &&
        environment_accept_variables) {
        struct retro_variable *variable = data;

        if (variable->key == NULL ||
            strcmp(variable->key, "genewhip_region") != 0)
            return false;
        ++region_option_queries;
        variable->value = region_option_value;
        return region_query_succeeds;
    }
    return false;
}

static void RETRO_CALLCONV video_callback(const void *data, unsigned width,
    unsigned height, size_t pitch)
{
    ++video_calls;
    callback_geometry_valid = callback_geometry_valid && data != NULL &&
        (width == 256u || width == 320u) && height == 224u;
    callback_width = width;
    callback_height = height;
    callback_pitch = pitch;
    callback_pixel_bytes = pixel_format_accepted ? sizeof(uint32_t) : sizeof(uint16_t);
    callback_video_bytes = 0u;
    if (data == NULL || width > 320u || height > 224u ||
        pitch < (size_t)width * callback_pixel_bytes ||
        (size_t)width * height * callback_pixel_bytes > sizeof(callback_video)) {
        callback_geometry_valid = false;
        return;
    }
    {
        size_t row_bytes = (size_t)width * callback_pixel_bytes;
        unsigned y;
        for (y = 0; y < height; ++y) {
            memcpy(callback_video + (size_t)y * row_bytes,
                (const uint8_t *)data + (size_t)y * pitch, row_bytes);
        }
        callback_video_bytes = row_bytes * height;
    }
}

static void RETRO_CALLCONV audio_callback(int16_t left, int16_t right)
{
    ++sample_calls;
    if (sample_observed_frames < GW_AUDIO_QUEUE_FRAMES) {
        callback_audio[2u * sample_observed_frames] = left;
        callback_audio[2u * sample_observed_frames + 1u] = right;
        ++sample_observed_frames;
    } else {
        callback_audio_valid = false;
    }
}

static size_t RETRO_CALLCONV audio_batch_callback(const int16_t *data,
    size_t frames)
{
    size_t accepted;
    callback_audio_valid = callback_audio_valid && (data != NULL || frames == 0u) &&
        frames <= GW_AUDIO_QUEUE_FRAMES &&
        audio_observed_frames + frames <= GW_AUDIO_QUEUE_FRAMES;
    ++batch_calls;
    batch_offered_frames += frames;
    audio_frames += frames;
    if (data != NULL && frames > 0u &&
        audio_observed_frames + frames <= GW_AUDIO_QUEUE_FRAMES) {
        memcpy(callback_audio + audio_observed_frames * 2u, data,
            frames * 2u * sizeof(int16_t));
        audio_observed_frames += frames;
    }
    accepted = (frames * audio_accept_percent) / 100u;
    batch_accepted_frames += accepted;
    return accepted;
}

static void RETRO_CALLCONV input_poll_callback(void)
{
    ++poll_calls;
    callback_polled_before_input = true;
    if (poll_delay_microseconds > 0u) {
        struct timespec delay;
        delay.tv_sec = (time_t)(poll_delay_microseconds / 1000000u);
        delay.tv_nsec = (long)(poll_delay_microseconds % 1000000u) * 1000L;
        (void)nanosleep(&delay, NULL);
    }
}

static int16_t RETRO_CALLCONV input_state_callback(unsigned port,
    unsigned device, unsigned index, unsigned id)
{
    unsigned route_bit = id == RETRO_DEVICE_ID_JOYPAD_START ? GW_BUTTON_START :
        id == RETRO_DEVICE_ID_JOYPAD_RIGHT ? GW_BUTTON_RIGHT : 0u;
    ++input_queries;
    if (input_queries <= sizeof(input_query_ids) / sizeof(input_query_ids[0]))
        input_query_ids[input_queries - 1u] = id;
    callback_input_arguments_valid = callback_input_arguments_valid &&
        port < 2u && device == RETRO_DEVICE_JOYPAD && index == 0u &&
        id <= RETRO_DEVICE_ID_JOYPAD_R3;
    callback_polled_before_input = callback_polled_before_input &&
        (poll_calls > 0u);
    if (fixture_route_input)
        return port == 0u && route_bit != 0u &&
            (fixture_route_mask & route_bit) != 0u ? 1 : 0;
    return ((int)port == selected_input_port && id == selected_input_id) ? selected_input_value : 0;
}

static void *required_symbol(void *library, const char *name)
{
    void *symbol;
    (void)dlerror();
    symbol = dlsym(library, name);
    if (symbol == NULL) {
        const char *error = dlerror();
        fprintf(stderr, "FAIL: missing export %s: %s\n", name,
            error != NULL ? error : "unknown loader error");
        exit(1);
    }
    return symbol;
}

#define RESOLVE(library, name, function) do { \
    void *symbol__ = required_symbol((library), (name)); \
    CHECK(sizeof(function) == sizeof(symbol__), "POSIX function pointer representation"); \
    memcpy(&(function), &symbol__, sizeof(function)); \
} while (0)

static void resolve_api(void *library, libretro_api *api)
{
    RESOLVE(library, "retro_set_environment", api->set_environment);
    RESOLVE(library, "retro_set_video_refresh", api->set_video_refresh);
    RESOLVE(library, "retro_set_audio_sample", api->set_audio_sample);
    RESOLVE(library, "retro_set_audio_sample_batch", api->set_audio_sample_batch);
    RESOLVE(library, "retro_set_input_poll", api->set_input_poll);
    RESOLVE(library, "retro_set_input_state", api->set_input_state);
    RESOLVE(library, "retro_init", api->init);
    RESOLVE(library, "retro_deinit", api->deinit);
    RESOLVE(library, "retro_api_version", api->api_version);
    RESOLVE(library, "retro_get_system_info", api->get_system_info);
    RESOLVE(library, "retro_get_system_av_info", api->get_system_av_info);
    RESOLVE(library, "retro_set_controller_port_device", api->set_controller_port_device);
    RESOLVE(library, "retro_reset", api->reset);
    RESOLVE(library, "retro_run", api->run);
    RESOLVE(library, "retro_serialize_size", api->serialize_size);
    RESOLVE(library, "retro_serialize", api->serialize);
    RESOLVE(library, "retro_unserialize", api->unserialize);
    RESOLVE(library, "retro_cheat_reset", api->cheat_reset);
    RESOLVE(library, "retro_cheat_set", api->cheat_set);
    RESOLVE(library, "retro_load_game", api->load_game);
    RESOLVE(library, "retro_load_game_special", api->load_game_special);
    RESOLVE(library, "retro_unload_game", api->unload_game);
    RESOLVE(library, "retro_get_region", api->get_region);
    RESOLVE(library, "retro_get_memory_data", api->get_memory_data);
    RESOLVE(library, "retro_get_memory_size", api->get_memory_size);
}

static uint8_t *read_content(const char *path, size_t *size_out)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *bytes;
    CHECK(file != NULL, "open diagnostic ROM source");
    CHECK(fseek(file, 0, SEEK_END) == 0, "seek diagnostic ROM source");
    length = ftell(file);
    CHECK(length >= (long)GW_MIN_ROM_SIZE && length <= (long)GW_MAX_IMAGE_SIZE,
        "bounded image length");
    CHECK(fseek(file, 0, SEEK_SET) == 0, "rewind diagnostic ROM source");
    bytes = (uint8_t *)malloc((size_t)length);
    CHECK(bytes != NULL, "allocate caller-owned diagnostic ROM");
    CHECK(fread(bytes, 1, (size_t)length, file) == (size_t)length,
        "read diagnostic ROM source");
    CHECK(fgetc(file) == EOF && fclose(file) == 0,
        "finish diagnostic ROM read");
    *size_out = (size_t)length;
    return bytes;
}

static unsigned parse_unsigned(const char *text, unsigned maximum,
    const char *label)
{
    char *end = NULL;
    unsigned long parsed;
    errno = 0;
    parsed = strtoul(text, &end, 10);
    CHECK(errno == 0 && end != text && *end == '\0' && parsed <= maximum,
        label);
    return (unsigned)parsed;
}

static size_t parse_route_schedule(const char *text, unsigned fields,
    route_input_event events[16])
{
    char copy[512];
    char *item;
    char *save = NULL;
    size_t count = 0u;
    unsigned previous_field = 0u;
    if (text[0] == '\0' || strcmp(text, "-") == 0)
        return 0u;
    CHECK(strlen(text) < sizeof(copy), "bounded route input schedule");
    memcpy(copy, text, strlen(text) + 1u);
    for (item = strtok_r(copy, ",", &save); item != NULL;
        item = strtok_r(NULL, ",", &save)) {
        unsigned field = 0u, id = 0u, asserted = 0u;
        char extra = '\0';
        CHECK(count < 16u, "bounded route input event count");
        CHECK(sscanf(item, "%u:%u:%u%c", &field, &id, &asserted, &extra) == 3,
            "route input event syntax");
        CHECK(field > previous_field && field <= fields,
            "ordered route input field indexes");
        CHECK((id == RETRO_DEVICE_ID_JOYPAD_START ||
            id == RETRO_DEVICE_ID_JOYPAD_RIGHT) && asserted <= 1u,
            "route input uses only scenario Start and Right events");
        events[count].field = field;
        events[count].id = id;
        events[count].asserted = asserted;
        previous_field = field;
        ++count;
    }
    CHECK(count > 0u, "nonempty route input schedule parses");
    return count;
}

static void write_route_output(FILE *video, FILE *audio, unsigned field,
    unsigned input_mask)
{
    size_t i;
    CHECK(video_calls == 1u && callback_geometry_valid && pixel_format_accepted,
        "fixture route has one valid XRGB8888 video callback per field");
    CHECK(callback_width == 256u || callback_width == 320u,
        "fixture route uses modeled H32 or H40 width");
    CHECK(callback_height == 224u && callback_video_bytes ==
        (size_t)callback_width * callback_height * sizeof(uint32_t),
        "fixture route video callback has complete bounded rows");
    CHECK(callback_pitch >= (size_t)callback_width * sizeof(uint32_t),
        "fixture route pitch covers each row");
    CHECK(callback_audio_valid && batch_calls == 1u && sample_calls == 0u &&
        audio_observed_frames > 0u && audio_observed_frames == batch_offered_frames,
        "fixture route has one complete stereo batch callback per field");
    CHECK(poll_calls == 1u && input_queries == 16u &&
        callback_input_arguments_valid && callback_polled_before_input,
        "fixture route polls both supported controller snapshots once per field");
    CHECK(fwrite(callback_video, 1u, callback_video_bytes, video) ==
        callback_video_bytes, "write bounded callback video observation");
    for (i = 0u; i < audio_observed_frames * 2u; ++i) {
        uint16_t sample = (uint16_t)callback_audio[i];
        CHECK(fputc((int)(sample & UINT16_C(0x00ff)), audio) != EOF &&
            fputc((int)(sample >> 8), audio) != EOF,
            "write canonical little-endian callback PCM");
    }
    printf("GWROUTE,field=%u,width=%u,height=%u,pitch=%zu,pixel_format=XRGB8888,video_bytes=%zu,audio_frames=%zu,poll_calls=%u,input_queries=%u,input_mask=%u\n",
        field, callback_width, callback_height, callback_pitch,
        callback_video_bytes, audio_observed_frames, poll_calls,
        input_queries, input_mask);
}

static void run_fixture_route(libretro_api *api, const char *rom_path,
    const char *field_text, const char *schedule_text, const char *output_dir)
{
    route_input_event events[16] = {{0u, 0u, 0u}};
    size_t event_count;
    size_t rom_size = 0u;
    unsigned fields = parse_unsigned(field_text, 720u,
        "fixture route field count is bounded");
    unsigned field;
    size_t next_event = 0u;
    uint8_t *rom;
    struct retro_game_info game;
    char video_path[4096];
    char audio_path[4096];
    FILE *video;
    FILE *audio;
    CHECK(fields > 0u, "fixture route field count is positive");
    event_count = parse_route_schedule(schedule_text, fields, events);
    {
        int written = snprintf(video_path, sizeof(video_path), "%s/video.raw",
            output_dir);
        CHECK(written > 0 && (size_t)written < sizeof(video_path),
            "bounded route video path");
        written = snprintf(audio_path, sizeof(audio_path), "%s/audio.s16le",
            output_dir);
        CHECK(written > 0 && (size_t)written < sizeof(audio_path),
            "bounded route PCM path");
    }
    video = fopen(video_path, "wb");
    CHECK(video != NULL, "open bounded route video scratch");
    audio = fopen(audio_path, "wb");
    CHECK(audio != NULL, "open bounded route PCM scratch");
    rom = read_content(rom_path, &rom_size);
    install_callbacks(api);
    api->init();
    api->set_controller_port_device(0u, RETRO_DEVICE_JOYPAD);
    api->set_controller_port_device(1u, RETRO_DEVICE_JOYPAD);
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load admitted fixture bytes from caller memory");
    fixture_route_input = true;
    fixture_route_mask = 0u;
    /* Scenario frame numbers are master-tick boundaries: frame 1 is applied at
     * the start of callback field index 1, after the first field completes. */
    for (field = 0u; field < fields; ++field) {
        begin_run_observation();
        while (next_event < event_count && events[next_event].field == field) {
            unsigned bit = events[next_event].id == RETRO_DEVICE_ID_JOYPAD_START ?
                GW_BUTTON_START : GW_BUTTON_RIGHT;
            if (events[next_event].asserted != 0u)
                fixture_route_mask |= bit;
            else
                fixture_route_mask &= ~bit;
            ++next_event;
        }
        api->run();
        write_route_output(video, audio, field, fixture_route_mask);
    }
    CHECK(next_event == event_count, "all fixture route input events were delivered");
    fixture_route_input = false;
    fixture_route_mask = 0u;
    CHECK(fflush(video) == 0 && fclose(video) == 0,
        "finish bounded route video scratch");
    CHECK(fflush(audio) == 0 && fclose(audio) == 0,
        "finish bounded route PCM scratch");
    api->unload_game();
    api->deinit();
    free(rom);
    puts("PASS: source-scheduled fixture route used actual Libretro input, video and PCM callbacks");
}

static void install_callbacks(libretro_api *api)
{
    video_calls = 0;
    poll_calls = 0;
    sample_calls = 0;
    audio_frames = 0;
    pixel_format_accepted = false;
    callback_geometry_valid = true;
    callback_audio_valid = true;
    callback_input_arguments_valid = true;
    callback_polled_before_input = true;
    selected_input_port = -1;
    selected_input_id = RETRO_DEVICE_ID_JOYPAD_MASK;
    input_queries = 0;
    memset(input_query_ids, 0, sizeof(input_query_ids));
    selected_input_value = 1;
    batch_calls = 0;
    batch_offered_frames = 0;
    batch_accepted_frames = 0;
    sample_observed_frames = 0;
    audio_observed_frames = 0;
    audio_accept_percent = 100u;
    poll_delay_microseconds = 0u;
    callback_width = 0u;
    callback_height = 0u;
    callback_pitch = 0u;
    callback_pixel_bytes = sizeof(uint32_t);
    callback_video_bytes = 0u;
    memset(callback_video, 0, sizeof(callback_video));
    memset(callback_audio, 0, sizeof(callback_audio));
    environment_accept_xrgb8888 = true;
    log_calls = 0u;
    last_log_level = RETRO_LOG_DEBUG;
    last_log[0] = '\0';
    api->set_environment(environment_callback);
    api->set_video_refresh(video_callback);
    api->set_audio_sample(audio_callback);
    api->set_audio_sample_batch(audio_batch_callback);
    api->set_input_poll(input_poll_callback);
    api->set_input_state(input_state_callback);
}

static struct retro_game_info memory_game(const uint8_t *bytes, size_t size)
{
    struct retro_game_info game = {0};
    game.path = "__genewhip_intentionally_missing_rom__.bin";
    game.data = bytes;
    game.size = size;
    return game;
}

static void assert_one_run(libretro_api *api, const char *label)
{
    video_calls = 0;
    poll_calls = 0;
    audio_frames = 0;
    callback_geometry_valid = true;
    callback_audio_valid = true;
    api->run();
    CHECK(video_calls == 1u, label);
    CHECK(callback_geometry_valid, "actual field geometry and byte pitch");
    CHECK(callback_audio_valid && audio_frames > 0u,
        "stereo frames delivered through batch callback");
    CHECK(poll_calls >= 1u, "input polled during run");
}

static void check_system_contract(libretro_api *api)
{
    struct retro_system_info system = {0};
    struct retro_system_av_info av = {0};
    unsigned id;

    CHECK(api->api_version() == RETRO_API_VERSION, "canonical API version");
    api->get_system_info(&system);
    CHECK(system.library_name != NULL && strcmp(system.library_name, "Genewhip") == 0,
        "system name");
    CHECK(system.valid_extensions != NULL &&
        strcmp(system.valid_extensions, "bin|gen|md|smd|mdx") == 0,
        "supported extensions");
    CHECK(!system.need_fullpath && !system.block_extract,
        "memory content and no extraction requirement");
    api->get_system_av_info(&av);
    CHECK(av.geometry.base_width == 320u && av.geometry.base_height == 224u &&
        av.geometry.max_width == 320u && av.geometry.max_height == 224u,
        "reported NTSC geometry");
    CHECK(av.timing.fps == (double)GW_MASTER_HZ / (double)GW_FIELD_TICKS,
        "reported integer-derived field rate");
    CHECK(av.timing.sample_rate == 48000.0, "reported sample rate");
    CHECK(api->get_region() == RETRO_REGION_NTSC,
        "NTSC region before any load");
    CHECK(api->serialize_size() == 0u, "no state size before load");
    CHECK(!api->serialize(NULL, 0u) && !api->unserialize(NULL, 0u),
        "NULL state operations reject before load");
    CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == NULL &&
        api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == 0u,
        "save RAM is unavailable");
    for (id = RETRO_MEMORY_SYSTEM_RAM; id <= RETRO_MEMORY_ROM; ++id) {
        CHECK(api->get_memory_data(id) == NULL && api->get_memory_size(id) == 0u,
            "other memory regions are unavailable");
    }
    CHECK(!api->load_game_special(0u, NULL, 0u),
        "special content loading is unavailable");
    api->cheat_reset();
    api->cheat_set(0u, true, "inert");
    api->set_controller_port_device(0u, RETRO_DEVICE_ANALOG);
    api->set_controller_port_device(0u, RETRO_DEVICE_JOYPAD);
}

static void check_rejected_loads(libretro_api *api, const uint8_t *rom,
    size_t rom_size)
{
    struct retro_game_info game = memory_game(rom, rom_size);
    uint8_t *invalid_vectors = (uint8_t *)calloc(rom_size, 1u);
    CHECK(invalid_vectors != NULL, "allocate invalid-vector input");

    CHECK(!api->load_game(NULL), "reject null game");
    game.data = NULL;
    CHECK(!api->load_game(&game), "reject null content pointer");
    game.data = rom;
    game.size = 0u;
    CHECK(!api->load_game(&game), "reject zero-length content");
    game.size = GW_MIN_ROM_SIZE - 2u;
    CHECK(!api->load_game(&game), "reject short even content");
    game.size = rom_size - 1u;
    CHECK(!api->load_game(&game), "reject odd content length");
    /* A claimed length above the image ceiling is rejected by the core's
     * ceiling check before any byte of it is read or hashed. */
    game.size = (size_t)GW_MAX_IMAGE_SIZE + 2u;
    CHECK(!api->load_game(&game), "reject out-of-range content before reading it");
    game.data = invalid_vectors;
    game.size = rom_size;
    CHECK(!api->load_game(&game), "reject invalid reset vectors");
    free(invalid_vectors);

    video_calls = 0;
    audio_frames = 0;
    api->run();
    CHECK(video_calls == 0u && audio_frames == 0u,
        "failed load leaves no running machine or stale output");
}

static void run_smoke(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0;
    uint8_t *rom = read_content(rom_path, &rom_size);
    struct retro_game_info game;

    install_callbacks(api);
    api->init();
    CHECK(api->api_version() == RETRO_API_VERSION, "canonical API version");
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load memory-supplied diagnostic ROM");
    memset(rom, 0, rom_size);
    free(rom);
    assert_one_run(api, "one completed-field video callback");
    CHECK(pixel_format_accepted, "XRGB8888 negotiated");
    api->unload_game();
    api->deinit();
    puts("PASS: actual Libretro module loaded memory content and completed a field");
}

static void run_contract(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0;
    uint8_t *rom = read_content(rom_path, &rom_size);
    unsigned cycle;

    install_callbacks(api);
    check_system_contract(api);
    api->reset();
    api->init();
    check_rejected_loads(api, rom, rom_size);

    {
        size_t copied_size = rom_size;
        uint8_t *copied = (uint8_t *)malloc(copied_size);
        struct retro_game_info game;
        CHECK(copied != NULL, "allocate content-lifetime probe");
        memcpy(copied, rom, copied_size);
        game = memory_game(copied, copied_size);
        CHECK(api->load_game(&game),
            "inaccessible path is ignored for valid in-memory content");
        memset(copied, 0xa5, copied_size);
        free(copied);
        assert_one_run(api, "valid memory load survives caller buffer release");
    }

    {
        struct retro_game_info replacement = memory_game(rom, rom_size);
        CHECK(api->load_game(&replacement), "replace the currently loaded game");
        api->reset();
        assert_one_run(api, "console reset retains a runnable machine");
    }

    {
        struct retro_game_info bad_replacement = memory_game(NULL, rom_size);
        CHECK(!api->load_game(&bad_replacement), "reject failed replacement load");
        video_calls = 0;
        api->run();
        CHECK(video_calls == 0u,
            "failed replacement clears the owned game and previous output");
        {
            struct retro_game_info recovery = memory_game(rom, rom_size);
            CHECK(api->load_game(&recovery), "valid load recovers after failure");
            assert_one_run(api, "recovered game completes a field");
        }
    }

    api->unload_game();
    api->unload_game();
    api->deinit();
    api->deinit();
    for (cycle = 0; cycle < 32u; ++cycle) {
        struct retro_game_info game = memory_game(rom, rom_size);
        api->init();
        CHECK(api->load_game(&game), "bounded lifecycle cycle loads content");
        if ((cycle & 1u) == 0u)
            api->reset();
        api->unload_game();
        api->unload_game();
        api->deinit();
        api->deinit();
    }
    free(rom);
    puts("PASS: Libretro lifecycle, malformed recovery and capability contract");
}

typedef struct rom_writer {
    uint8_t bytes[1024];
    size_t position;
} rom_writer;

typedef struct field_observation {
    unsigned width;
    unsigned height;
    uint32_t source_pitch;
    uint64_t actual_tick;
    size_t pcm_frames;
    uint8_t pixels[320u * 224u * sizeof(uint32_t)];
    int16_t pcm[GW_AUDIO_QUEUE_FRAMES * 2u];
} field_observation;

typedef struct pad_probe {
    unsigned retro_id;
    uint32_t gw_mask;
    unsigned pin;
    bool th_low;
} pad_probe;

static void check_probe_is_visible(const field_observation *observation);

static const pad_probe supported_pads[] = {
    {RETRO_DEVICE_ID_JOYPAD_UP, GW_BUTTON_UP, 0u, false},
    {RETRO_DEVICE_ID_JOYPAD_DOWN, GW_BUTTON_DOWN, 1u, false},
    {RETRO_DEVICE_ID_JOYPAD_LEFT, GW_BUTTON_LEFT, 2u, false},
    {RETRO_DEVICE_ID_JOYPAD_RIGHT, GW_BUTTON_RIGHT, 3u, false},
    {RETRO_DEVICE_ID_JOYPAD_B, GW_BUTTON_B, 4u, false},
    {RETRO_DEVICE_ID_JOYPAD_Y, GW_BUTTON_A, 4u, true},
    {RETRO_DEVICE_ID_JOYPAD_A, GW_BUTTON_C, 5u, false},
    {RETRO_DEVICE_ID_JOYPAD_START, GW_BUTTON_START, 5u, true}
};

static void rom_emit16(rom_writer *writer, uint32_t value)
{
    CHECK(writer->position + 2u <= sizeof(writer->bytes), "input ROM word bound");
    writer->bytes[writer->position++] = (uint8_t)(value >> 8);
    writer->bytes[writer->position++] = (uint8_t)value;
}

static void rom_emit32(rom_writer *writer, uint32_t value)
{
    rom_emit16(writer, value >> 16);
    rom_emit16(writer, value & UINT32_C(0xffff));
}

static void rom_move_w_immediate(rom_writer *writer, uint32_t value,
    uint32_t address)
{
    rom_emit16(writer, UINT32_C(0x33fc)); /* MOVE.W #imm,(xxx).L */
    rom_emit16(writer, value);
    rom_emit32(writer, address);
}

static void rom_move_l_immediate(rom_writer *writer, uint32_t value,
    uint32_t address)
{
    rom_emit16(writer, UINT32_C(0x23fc)); /* MOVE.L #imm,(xxx).L */
    rom_emit32(writer, value);
    rom_emit32(writer, address);
}

static void rom_move_b_immediate(rom_writer *writer, uint32_t value,
    uint32_t address)
{
    rom_emit16(writer, UINT32_C(0x13fc)); /* MOVE.B #imm,(xxx).L */
    rom_emit16(writer, value);
    rom_emit32(writer, address);
}

static void build_pad_probe_rom(uint8_t *rom, unsigned port,
    const pad_probe *probe, bool h40)
{
    const uint32_t data_address = port == 0u
        ? UINT32_C(0x00a10003) : UINT32_C(0x00a10005);
    const uint32_t ctrl0 = UINT32_C(0x00a10009);
    const uint32_t ctrl1 = UINT32_C(0x00a1000b);
    const uint32_t data0 = UINT32_C(0x00a10003);
    const uint32_t data1 = UINT32_C(0x00a10005);
    rom_writer writer = {0};
    size_t bne_position;
    size_t bra_position;
    size_t unpressed_position;
    size_t loop_position;
    int displacement;

    CHECK(port < 2u && probe != NULL, "valid probe selection");
    rom_emit32(&writer, UINT32_C(0x00ffff00));
    rom_emit32(&writer, UINT32_C(0x00000200));
    writer.position = 0x200u;
    rom_move_w_immediate(&writer, UINT32_C(0x8144), UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, h40 ? UINT32_C(0x8c81) : UINT32_C(0x8c00),
        UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, UINT32_C(0x8f02), UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, UINT32_C(0x8701), UINT32_C(0x00c00004));
    rom_move_b_immediate(&writer, UINT32_C(0x40), ctrl0);
    rom_move_b_immediate(&writer, UINT32_C(0x40), ctrl1);
    rom_move_b_immediate(&writer, probe->th_low ? 0u : UINT32_C(0x40), data0);
    rom_move_b_immediate(&writer, probe->th_low ? 0u : UINT32_C(0x40), data1);

    loop_position = writer.position;
    rom_emit16(&writer, UINT32_C(0x1039)); /* MOVE.B data_port,D0 */
    rom_emit32(&writer, data_address);
    rom_emit16(&writer, UINT32_C(0x0800)); /* BTST #pin,D0 */
    rom_emit16(&writer, probe->pin);
    bne_position = writer.position;
    rom_emit16(&writer, UINT32_C(0x6600)); /* BNE.S unpressed */
    rom_emit16(&writer, UINT32_C(0x23fc)); /* Pressed => blue=1. */
    rom_emit32(&writer, UINT32_C(0xc0020000));
    rom_emit32(&writer, UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, UINT32_C(0x0002), UINT32_C(0x00c00000));
    bra_position = writer.position;
    rom_emit16(&writer, UINT32_C(0x6000)); /* BRA.S loop */
    rom_emit16(&writer, 0u);
    unpressed_position = writer.position;
    rom_emit16(&writer, UINT32_C(0x23fc)); /* Released => black. */
    rom_emit32(&writer, UINT32_C(0xc0020000));
    rom_emit32(&writer, UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, 0u, UINT32_C(0x00c00000));
    {
        size_t unpressed_bra = writer.position;
        rom_emit16(&writer, UINT32_C(0x6000));
        rom_emit16(&writer, 0u);
        displacement = (int)unpressed_position - (int)(bne_position + 2u);
        CHECK(displacement >= -128 && displacement <= 127,
            "input probe BNE displacement fits short branch");
        writer.bytes[bne_position + 1u] = (uint8_t)displacement;
        displacement = (int)loop_position - (int)(unpressed_bra + 2u);
        CHECK(displacement >= -128 && displacement <= 127,
            "input probe unpressed branch fits short branch");
        writer.bytes[unpressed_bra + 1u] = (uint8_t)displacement;
    }
    displacement = (int)loop_position - (int)(bra_position + 2u);
    CHECK(displacement >= -128 && displacement <= 127,
        "input probe pressed branch fits short branch");
    writer.bytes[bra_position + 1u] = (uint8_t)displacement;
    memcpy(rom, writer.bytes, sizeof(writer.bytes));
}

static void replace_probe_color(uint8_t *rom, uint16_t color)
{
    static const uint8_t pattern[] = {
        0x33u, 0xfcu, 0x00u, 0x02u, 0x00u, 0xc0u, 0x00u, 0x00u
    };
    size_t i;
    unsigned found = 0u;
    for (i = 0; i + sizeof(pattern) <= 1024u; ++i) {
        if (memcmp(rom + i, pattern, sizeof(pattern)) == 0) {
            rom[i + 2u] = (uint8_t)(color >> 8);
            rom[i + 3u] = (uint8_t)color;
            ++found;
        }
    }
    CHECK(found == 1u, "replace exactly one authored input-probe color");
}

static void build_sticky_stop_rom(uint8_t *rom, bool h40)
{
    rom_writer writer = {0};
    size_t loop_position;
    size_t dbra_position;
    int displacement;

    rom_emit32(&writer, UINT32_C(0x00ffff00));
    rom_emit32(&writer, UINT32_C(0x00000200));
    writer.position = 0x200u;
    rom_move_w_immediate(&writer, UINT32_C(0x8144), UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, h40 ? UINT32_C(0x8c81) : UINT32_C(0x8c00),
        UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, UINT32_C(0x8f02), UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, UINT32_C(0x8701), UINT32_C(0x00c00004));
    rom_move_l_immediate(&writer, UINT32_C(0xc0020000), UINT32_C(0x00c00004));
    rom_move_w_immediate(&writer, UINT32_C(0x0e2a), UINT32_C(0x00c00000));
    rom_emit16(&writer, UINT32_C(0x303c)); /* MOVE.W #20000,D0 */
    rom_emit16(&writer, UINT32_C(20000));
    loop_position = writer.position;
    rom_emit16(&writer, UINT32_C(0x4e71)); /* NOP */
    dbra_position = writer.position;
    rom_emit16(&writer, UINT32_C(0x51c8)); /* DBRA D0,loop */
    displacement = (int)loop_position - (int)(dbra_position + 2u);
    CHECK(displacement >= INT16_MIN && displacement <= INT16_MAX,
        "sticky-stop DBRA displacement fits word branch");
    rom_emit16(&writer, (uint16_t)displacement);
    rom_emit16(&writer, UINT32_C(0x4afc)); /* ILLEGAL: legal, still unsupported here */
    memcpy(rom, writer.bytes, sizeof(writer.bytes));
}

static gw_machine *reference_machine_profile(const uint8_t *rom, size_t rom_size,
    uint32_t profile)
{
    gw_config config = {0};
    gw_machine *machine = NULL;
    gw_image_info image = {0};
    config.struct_size = sizeof(config);
    config.version = GW_API_VERSION;
    config.profile = profile;
    config.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    config.port_device[0] = GW_DEVICE_PAD3;
    config.port_device[1] = GW_DEVICE_PAD3;
    config.audio_rate_hz = UINT32_C(48000);
    image.struct_size = sizeof(image);
    image.version = GW_API_VERSION;
    if (gw_classify_image(rom, rom_size, GW_IMAGE_FORMAT_AUTO, &image) == GW_OK) {
        config.save_profile = (image.header_flags & GW_IMAGE_HEADER_SRAM_PROFILE) != 0u
            ? GW_SAVE_PROFILE_SRAM_8K_16BIT : GW_SAVE_PROFILE_NONE;
        config.mapper_profile = (image.header_flags & GW_IMAGE_HEADER_SEGA_MAPPER) != 0u
            ? GW_MAPPER_PROFILE_SEGA_512K_8BANK : GW_MAPPER_PROFILE_NONE;
    }
    CHECK(gw_create(&config, &machine) == GW_OK,
        "create independent public-core reference");
    CHECK(gw_load_rom(machine, rom, rom_size) == GW_OK,
        "load input diagnostic into independent reference");
    return machine;
}

static gw_machine *reference_machine(const uint8_t *rom, size_t rom_size)
{
    return reference_machine_profile(rom, rom_size, GW_PROFILE_VA3_NTSC_U);
}

static gw_machine *reference_machine_auto(const uint8_t *rom, size_t rom_size)
{
    return reference_machine_profile(rom, rom_size, GW_PROFILE_AUTO);
}

static void reference_field(gw_machine *machine, uint32_t port0_mask,
    uint32_t port1_mask, uint64_t *audio_total, field_observation *observation)
{
    gw_diagnostic_record diagnostics = {0};
    gw_run_result result = {0};
    gw_video_field field = {0};
    gw_audio_read_result audio = {0};
    gw_timing_info timing = {0};
    const uint32_t masks[2] = {port0_mask, port1_mask};
    const uint32_t ports[2] = {0u, 1u};
    const uint32_t *pixels = NULL;
    int16_t audio_samples[GW_AUDIO_QUEUE_FRAMES * 2u];
    unsigned i;

    diagnostics.struct_size = sizeof(diagnostics);
    diagnostics.version = GW_API_VERSION;
    CHECK(gw_get_diagnostics(machine, &diagnostics) == GW_OK,
        "read reference tick before scheduling input");
    timing.struct_size = sizeof(timing);
    timing.version = GW_API_VERSION;
    CHECK(gw_get_timing(machine, &timing) == GW_OK && timing.ready == 1u,
        "read selected timing for independent reference field");
    for (i = 0; i < 2u; ++i) {
        gw_event event = {0};
        event.struct_size = sizeof(event);
        event.version = GW_API_VERSION;
        event.tick = diagnostics.tick;
        event.type = GW_EVENT_PAD_STATE;
        event.port = ports[i];
        event.mask = masks[i];
        CHECK(gw_schedule_event(machine, &event) == GW_OK,
            "schedule independent reference input");
    }
    result.struct_size = sizeof(result);
    result.version = GW_API_VERSION;
    {
        gw_status status = gw_run_until(machine,
            diagnostics.tick + timing.field_ticks, &result);
        if (status != GW_OK || result.stop_reason != GW_STOP_FIELD_COMPLETE) {
            fprintf(stderr,
                "reference field debug: status=%u reason=%u requested=%llu actual=%llu\n",
                status, result.stop_reason,
                (unsigned long long)result.requested_tick,
                (unsigned long long)result.actual_tick);
            fprintf(stderr,
                "reference fault debug: pc=%06x opcode=%04x fault=%06x\n",
                result.instruction_address, result.opcode, result.fault_address);
        }
        CHECK(status == GW_OK && result.stop_reason == GW_STOP_FIELD_COMPLETE,
            "reference completes one field using integer ticks");
    }
    field.struct_size = sizeof(field);
    field.version = GW_API_VERSION;
    CHECK(gw_get_video_field(machine, &field, &pixels) == GW_OK && pixels != NULL,
        "read independent reference field");
    CHECK(field.width <= 320u && field.height == 224u &&
        field.pitch_bytes >= field.width * sizeof(uint32_t),
        "reference field has bounded dimensions and pitch");
    observation->width = field.width;
    observation->height = field.height;
    observation->source_pitch = field.pitch_bytes;
    observation->actual_tick = result.actual_tick;
    for (i = 0; i < field.height; ++i) {
        memcpy(observation->pixels + (size_t)i * field.width * sizeof(uint32_t),
            (const uint8_t *)pixels + (size_t)i * field.pitch_bytes,
            (size_t)field.width * sizeof(uint32_t));
    }
    audio.struct_size = sizeof(audio);
    audio.version = GW_API_VERSION;
    CHECK(gw_audio_read(machine, audio_samples, GW_AUDIO_QUEUE_FRAMES, &audio) == GW_OK &&
        audio.lost == 0u && audio.produced <= GW_AUDIO_QUEUE_FRAMES,
        "drain independent reference stereo frames");
    CHECK(audio.first_index == *audio_total,
        "reference stereo sample indices remain continuous");
    observation->pcm_frames = audio.produced;
    memcpy(observation->pcm, audio_samples,
        (size_t)audio.produced * 2u * sizeof(int16_t));
    *audio_total += audio.produced;
    CHECK(*audio_total == (result.actual_tick * UINT64_C(48000)) / timing.master_hz,
        "cumulative reference PCM frames follow integer core ticks");
}

static void begin_run_observation(void)
{
    video_calls = 0;
    poll_calls = 0;
    sample_calls = 0;
    audio_frames = 0;
    input_queries = 0;
    batch_calls = 0;
    batch_offered_frames = 0;
    batch_accepted_frames = 0;
    sample_observed_frames = 0;
    audio_observed_frames = 0;
    callback_geometry_valid = true;
    callback_audio_valid = true;
    callback_input_arguments_valid = true;
    callback_polled_before_input = true;
    callback_video_bytes = 0u;
    memset(callback_video, 0, sizeof(callback_video));
    memset(callback_audio, 0, sizeof(callback_audio));
}

static void compare_xrgb_video(const field_observation *expected)
{
    unsigned y;
    CHECK(video_calls == 1u, "one video callback for a completed field");
    CHECK(callback_geometry_valid && callback_width == expected->width &&
        callback_height == expected->height,
        "callback uses current field geometry");
    CHECK(callback_pitch == expected->source_pitch,
        "XRGB callback reports the core field byte pitch");
    CHECK(callback_pixel_bytes == sizeof(uint32_t) &&
        callback_video_bytes == (size_t)expected->width * expected->height * sizeof(uint32_t),
        "XRGB callback carries a complete bounded image");
    for (y = 0; y < expected->height; ++y) {
        size_t row_bytes = (size_t)expected->width * sizeof(uint32_t);
        CHECK(memcmp(callback_video + (size_t)y * row_bytes,
            expected->pixels + (size_t)y * row_bytes, row_bytes) == 0,
            "video callback bytes match independent public-core output");
    }
}

static void compare_xrgb_output(const field_observation *expected)
{
    compare_xrgb_video(expected);
    CHECK(callback_audio_valid && batch_calls == 1u &&
        batch_offered_frames == expected->pcm_frames &&
        audio_observed_frames == expected->pcm_frames,
        "one bounded batch delivers the independent field's stereo frame count");
    CHECK(memcmp(callback_audio, expected->pcm,
        expected->pcm_frames * 2u * sizeof(int16_t)) == 0,
        "stereo PCM order matches independent public-core output");
    CHECK(poll_calls == 1u && input_queries == 16u &&
        callback_input_arguments_valid && callback_polled_before_input,
        "one poll precedes complete supported pad snapshots for both ports");
}

static void run_input_case(libretro_api *api, unsigned port,
    const pad_probe *probe, bool h40, unsigned batch_percent, unsigned delivery_mode,
    unsigned delay_microseconds, field_observation *last_observation)
{
    uint8_t rom[1024];
    struct retro_game_info game = {0};
    gw_machine *reference;
    uint64_t reference_audio_total = 0u;
    field_observation expected = {0};
    unsigned field_number;

    build_pad_probe_rom(rom, port, probe, h40);
    install_callbacks(api);
    api->set_controller_port_device(0u, RETRO_DEVICE_JOYPAD);
    api->set_controller_port_device(1u, RETRO_DEVICE_JOYPAD);
    selected_input_port = (int)port;
    selected_input_id = probe->retro_id;
    audio_accept_percent = batch_percent;
    poll_delay_microseconds = delay_microseconds;
    if (delivery_mode == 1u) {
        api->set_audio_sample_batch(NULL);
    } else if (delivery_mode == 2u) {
        api->set_audio_sample_batch(NULL);
        api->set_audio_sample(NULL);
    }
    api->init();
    game.path = "__genewhip_intentionally_missing_rom__.bin";
    game.data = rom;
    game.size = sizeof(rom);
    CHECK(api->load_game(&game), "load original input echo diagnostic from memory");
    reference = reference_machine(rom, sizeof(rom));

    for (field_number = 0; field_number < 2u; ++field_number) {
        if (delivery_mode == 2u && field_number == 1u) {
            api->set_video_refresh(video_callback);
            api->set_audio_sample_batch(audio_batch_callback);
        } else if (delivery_mode == 2u) {
            api->set_video_refresh(NULL);
        }
        begin_run_observation();
        api->run();
        reference_field(reference,
            port == 0u ? probe->gw_mask : 0u,
            port == 1u ? probe->gw_mask : 0u,
            &reference_audio_total, &expected);
        if (delivery_mode == 2u && field_number == 0u) {
            CHECK(video_calls == 0u && batch_calls == 0u && sample_calls == 0u,
                "missing video and audio callbacks are safe and discard bounded PCM");
        } else if (delivery_mode == 1u) {
            compare_xrgb_video(&expected);
            CHECK(callback_audio_valid && batch_calls == 0u &&
                sample_calls == expected.pcm_frames &&
                sample_observed_frames == expected.pcm_frames,
                "per-sample fallback emits each stereo frame finitely");
            CHECK(memcmp(callback_audio, expected.pcm,
                expected.pcm_frames * 2u * sizeof(int16_t)) == 0,
                "per-sample fallback preserves ordered left/right PCM");
            CHECK(poll_calls == 1u && input_queries == 16u &&
                callback_input_arguments_valid && callback_polled_before_input,
                "sample fallback retains input poll and snapshot ordering");
        } else {
            compare_xrgb_output(&expected);
        }
        if (field_number == 1u) {
            CHECK(expected.width == (h40 ? 320u : 256u),
                "H32 and H40 callback widths follow guest VDP mode");
            if (!h40) {
                CHECK(expected.source_pitch == 320u * sizeof(uint32_t),
                    "H32 reports the actual 1280-byte native core pitch");
            } else {
                CHECK(expected.source_pitch == expected.width * sizeof(uint32_t),
                    "H40 reports its actual core row pitch");
            }
            check_probe_is_visible(&expected);
            if (last_observation != NULL) {
                *last_observation = expected;
            }
        }
        CHECK(batch_accepted_frames ==
            (batch_offered_frames * batch_percent) / 100u,
            "bounded partial or complete batch acceptance is reported once");
    }
    gw_destroy(reference);
    api->unload_game();
    api->deinit();
}

static void run_unsupported_controller_case(libretro_api *api)
{
    uint8_t rom[1024];
    struct retro_game_info game = {0};
    gw_machine *reference;
    uint64_t reference_audio_total = 0u;
    field_observation expected = {0};
    unsigned field_number;

    build_pad_probe_rom(rom, 0u, &supported_pads[5], false);
    install_callbacks(api);
    api->set_controller_port_device(0u, RETRO_DEVICE_ANALOG);
    api->set_controller_port_device(1u, RETRO_DEVICE_JOYPAD);
    selected_input_port = 0;
    selected_input_id = RETRO_DEVICE_ID_JOYPAD_Y;
    api->init();
    game.path = "__genewhip_intentionally_missing_rom__.bin";
    game.data = rom;
    game.size = sizeof(rom);
    CHECK(api->load_game(&game), "load unsupported-device diagnostic");
    reference = reference_machine(rom, sizeof(rom));
    for (field_number = 0; field_number < 2u; ++field_number) {
        begin_run_observation();
        api->run();
        reference_field(reference, 0u, 0u, &reference_audio_total, &expected);
        compare_xrgb_video(&expected);
        CHECK(callback_audio_valid && batch_calls == 1u &&
            batch_offered_frames == expected.pcm_frames &&
            audio_observed_frames == expected.pcm_frames &&
            memcmp(callback_audio, expected.pcm,
                expected.pcm_frames * 2u * sizeof(int16_t)) == 0,
            "unsupported device does not change stereo output");
        CHECK(poll_calls == 1u && input_queries == 8u &&
            callback_input_arguments_valid && callback_polled_before_input,
            "analog device is neutral and input is sampled only on the Joypad port");
    }
    gw_destroy(reference);
    api->unload_game();
    api->deinit();
}

static void check_probe_is_visible(const field_observation *observation)
{
    size_t i;
    size_t count = (size_t)observation->width * observation->height;
    const uint32_t visible_red = UINT32_C(0x00310000);
    for (i = 0; i < count; ++i) {
        uint32_t pixel;
        memcpy(&pixel, observation->pixels + i * sizeof(pixel), sizeof(pixel));
        if (pixel == visible_red)
            return;
    }
    CHECK(false, "the selected mapped button changes the guest-visible backdrop");
}

static void run_callbacks(libretro_api *api)
{
    unsigned port;
    size_t button;
    field_observation delayed = {0};
    field_observation partial = {0};
    field_observation complete = {0};

    for (port = 0; port < 2u; ++port) {
        for (button = 0; button < sizeof(supported_pads) / sizeof(supported_pads[0]); ++button) {
            run_input_case(api, port, &supported_pads[button], false, 100u, 0u,
                0u, NULL);
        }
    }

    run_input_case(api, 0u, &supported_pads[3], true, 100u, 0u, 0u, NULL);
    run_input_case(api, 0u, &supported_pads[5], false, 100u, 0u, 0u, &complete);
    run_input_case(api, 0u, &supported_pads[5], false, 50u, 0u, 1000u, &partial);
    CHECK(memcmp(complete.pixels, partial.pixels,
        (size_t)complete.width * complete.height * sizeof(uint32_t)) == 0,
        "frontend delay and partial batch acceptance do not change the guest image");
    CHECK(complete.pcm_frames == partial.pcm_frames &&
        memcmp(complete.pcm, partial.pcm,
            complete.pcm_frames * 2u * sizeof(int16_t)) == 0,
        "frontend delay and partial batch acceptance do not change offered PCM");
    run_input_case(api, 0u, &supported_pads[5], false, 0u, 0u, 0u, &delayed);
    CHECK(delayed.pcm_frames == partial.pcm_frames &&
        memcmp(delayed.pixels, partial.pixels,
            (size_t)delayed.width * delayed.height * sizeof(uint32_t)) == 0 &&
        memcmp(delayed.pcm, partial.pcm,
            delayed.pcm_frames * 2u * sizeof(int16_t)) == 0,
        "zero-accepted batches terminate and preserve guest execution");

    run_input_case(api, 0u, &supported_pads[5], false, 100u, 1u, 0u, NULL);
    run_input_case(api, 0u, &supported_pads[5], false, 100u, 2u, 0u, NULL);
    run_unsupported_controller_case(api);

    puts("PASS: Libretro callback input, field, pitch and integer stereo timing");
}

static uint16_t convert_xrgb_oracle(uint32_t pixel)
{
    uint16_t red = (uint16_t)((pixel >> 19) & UINT32_C(0x1f));
    uint16_t green = (uint16_t)((pixel >> 11) & UINT32_C(0x1f));
    uint16_t blue = (uint16_t)((pixel >> 3) & UINT32_C(0x1f));
    return (uint16_t)((red << 10) | (green << 5) | blue);
}

static void run_pixel_conversion_case(libretro_api *api, uint16_t color,
    bool h40, bool environment_missing)
{
    uint8_t rom[1024];
    struct retro_game_info game = {0};
    gw_machine *reference;
    uint64_t reference_audio_total = 0u;
    field_observation expected = {0};
    unsigned field_number;

    build_pad_probe_rom(rom, 0u, &supported_pads[3], h40);
    replace_probe_color(rom, color);
    install_callbacks(api);
    environment_accept_xrgb8888 = false;
    if (environment_missing)
        api->set_environment(NULL);
    api->set_controller_port_device(0u, RETRO_DEVICE_JOYPAD);
    api->set_controller_port_device(1u, RETRO_DEVICE_JOYPAD);
    selected_input_port = 0;
    selected_input_id = RETRO_DEVICE_ID_JOYPAD_RIGHT;
    api->init();
    CHECK(!pixel_format_accepted,
        "rejected or absent pixel negotiation selects the default format");
    game.path = "__genewhip_intentionally_missing_rom__.bin";
    game.data = rom;
    game.size = sizeof(rom);
    CHECK(api->load_game(&game), "load pixel-conversion diagnostic from memory");
    reference = reference_machine(rom, sizeof(rom));

    for (field_number = 0; field_number < 2u; ++field_number) {
        size_t row_bytes;
        size_t pixels;
        size_t i;
        begin_run_observation();
        api->run();
        reference_field(reference, GW_BUTTON_RIGHT, 0u,
            &reference_audio_total, &expected);
        CHECK(video_calls == 1u && callback_geometry_valid &&
            callback_width == expected.width && callback_height == expected.height,
            "converted callback keeps the actual field geometry");
        CHECK(callback_pixel_bytes == sizeof(uint16_t) &&
            callback_pitch == (size_t)expected.width * sizeof(uint16_t),
            "0RGB1555 callback reports a bounded converted row pitch");
        CHECK(callback_video_bytes == (size_t)expected.width * expected.height *
            sizeof(uint16_t), "converted image contains every active pixel");
        row_bytes = (size_t)expected.width * sizeof(uint16_t);
        pixels = (size_t)expected.width * expected.height;
        for (i = 0; i < pixels; ++i) {
            uint32_t source_pixel;
            uint16_t actual_pixel;
            memcpy(&source_pixel, expected.pixels + i * sizeof(source_pixel),
                sizeof(source_pixel));
            memcpy(&actual_pixel, callback_video + i * sizeof(actual_pixel),
                sizeof(actual_pixel));
            CHECK(actual_pixel == convert_xrgb_oracle(source_pixel),
                "0RGB1555 channel values match the independent conversion oracle");
        }
        CHECK(callback_audio_valid && batch_calls == 1u &&
            batch_offered_frames == expected.pcm_frames &&
            audio_observed_frames == expected.pcm_frames &&
            memcmp(callback_audio, expected.pcm,
                expected.pcm_frames * 2u * sizeof(int16_t)) == 0,
            "pixel negotiation does not change independent stereo output");
        CHECK(callback_pitch == row_bytes,
            "conversion does not expose the wider borrowed source stride");
        if (field_number == 1u) {
            CHECK(expected.width == (h40 ? 320u : 256u),
                "converted H32/H40 callback uses the current VDP width");
            CHECK(expected.source_pitch == 320u * sizeof(uint32_t),
                "converted H32 and H40 paths read the fixed-width core rows safely");
        }
    }
    gw_destroy(reference);
    api->unload_game();
    api->deinit();
}

static void reference_discard_audio(gw_machine *machine, uint64_t *audio_total)
{
    gw_diagnostic_record diagnostics = {0};
    gw_audio_read_result audio = {0};
    int16_t output[GW_AUDIO_QUEUE_FRAMES * 2u];
    diagnostics.struct_size = sizeof(diagnostics);
    diagnostics.version = GW_API_VERSION;
    CHECK(gw_get_diagnostics(machine, &diagnostics) == GW_OK,
        "read terminal reference diagnostics");
    audio.struct_size = sizeof(audio);
    audio.version = GW_API_VERSION;
    CHECK(gw_audio_read(machine, output, GW_AUDIO_QUEUE_FRAMES, &audio) == GW_OK &&
        audio.lost == 0u && audio.produced <= GW_AUDIO_QUEUE_FRAMES &&
        audio.first_index == *audio_total,
        "discard incomplete terminal field PCM once without loss");
    *audio_total += audio.produced;
    CHECK(*audio_total == (diagnostics.tick * UINT64_C(48000)) / GW_MASTER_HZ,
        "terminal PCM discard preserves integer audio index progression");
}

static void assert_terminal_image(const field_observation *last,
    bool terminal_was_reached_during_this_run)
{
    unsigned y;
    size_t row_bytes = (size_t)last->width * sizeof(uint32_t);
    CHECK(video_calls == 1u && callback_geometry_valid &&
        callback_width == last->width && callback_height == last->height &&
        callback_pitch == (size_t)last->width * sizeof(uint32_t) &&
        callback_pixel_bytes == sizeof(uint32_t),
        "sticky stop emits one tightly packed repeat with last-complete geometry");
    for (y = 0; y < last->height; ++y) {
        CHECK(memcmp(callback_video + (size_t)y * row_bytes,
            last->pixels + (size_t)y * row_bytes, row_bytes) == 0,
            "sticky stop repeats the cached complete image byte-for-byte");
    }
    CHECK(batch_calls == 0u && sample_calls == 0u && audio_observed_frames == 0u,
        "sticky stop emits no new audio");
    CHECK(poll_calls == 1u &&
        input_queries == (terminal_was_reached_during_this_run ? 16u : 0u),
        "sticky stop does not query input after the terminal condition is known");
}

static void run_sticky_stop_case(libretro_api *api)
{
    uint8_t rom[1024];
    struct retro_game_info game = {0};
    gw_machine *reference;
    uint64_t reference_audio_total = 0u;
    field_observation expected = {0};
    field_observation last = {0};
    unsigned i;

    build_sticky_stop_rom(rom, false);
    install_callbacks(api);
    api->set_controller_port_device(0u, RETRO_DEVICE_JOYPAD);
    api->set_controller_port_device(1u, RETRO_DEVICE_JOYPAD);
    api->init();
    game.path = "__genewhip_intentionally_missing_rom__.bin";
    game.data = rom;
    game.size = sizeof(rom);
    CHECK(api->load_game(&game), "load bounded unsupported-stop diagnostic");
    reference = reference_machine(rom, sizeof(rom));

    for (i = 0; i < 2u; ++i) {
        begin_run_observation();
        api->run();
        reference_field(reference, 0u, 0u, &reference_audio_total, &expected);
        compare_xrgb_output(&expected);
        last = expected;
    }

    {
        gw_diagnostic_record before = {0};
        gw_diagnostic_record after = {0};
        gw_run_result result = {0};
        before.struct_size = sizeof(before);
        before.version = GW_API_VERSION;
        CHECK(gw_get_diagnostics(reference, &before) == GW_OK,
            "read core tick before unsupported field");
        result.struct_size = sizeof(result);
        result.version = GW_API_VERSION;
        CHECK(gw_run_until(reference, before.tick + GW_FIELD_TICKS, &result) == GW_OK &&
            result.stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION,
            "reference reaches the authored unsupported instruction after complete fields");
        after.struct_size = sizeof(after);
        after.version = GW_API_VERSION;
        CHECK(gw_get_diagnostics(reference, &after) == GW_OK &&
            after.tick == result.actual_tick && after.stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION,
            "unsupported stop is visible at its stable core tick");
        reference_discard_audio(reference, &reference_audio_total);

        begin_run_observation();
        api->run();
        assert_terminal_image(&last, true);
    }

    {
        gw_diagnostic_record before = {0};
        gw_diagnostic_record after = {0};
        gw_run_result result = {0};
        before.struct_size = sizeof(before);
        before.version = GW_API_VERSION;
        CHECK(gw_get_diagnostics(reference, &before) == GW_OK,
            "read core tick before sticky retry");
        result.struct_size = sizeof(result);
        result.version = GW_API_VERSION;
        CHECK(gw_run_until(reference, before.tick + GW_FIELD_TICKS, &result) == GW_OK &&
            result.stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION &&
            result.actual_tick == before.tick,
            "a later run does not step the sticky core");
        after.struct_size = sizeof(after);
        after.version = GW_API_VERSION;
        CHECK(gw_get_diagnostics(reference, &after) == GW_OK && after.tick == before.tick,
            "sticky retry leaves emulated time unchanged");
        begin_run_observation();
        api->run();
        assert_terminal_image(&last, false);
    }

    CHECK(gw_console_reset(reference) == GW_OK,
        "public-core console reset clears the terminal stop");
    api->reset();
    begin_run_observation();
    api->run();
    reference_field(reference, 0u, 0u, &reference_audio_total, &expected);
    compare_xrgb_output(&expected);
    gw_destroy(reference);
    api->unload_game();
    api->deinit();
}

static void run_blank_then_reload_case(libretro_api *api)
{
    uint8_t unsupported_rom[1024];
    uint8_t working_rom[1024];
    struct retro_game_info game = {0};
    gw_machine *reference;
    uint64_t audio_total = 0u;
    field_observation expected = {0};
    unsigned i;

    build_pad_probe_rom(unsupported_rom, 0u, &supported_pads[3], false);
    unsupported_rom[0x200u] = 0xc1u;
    unsupported_rom[0x201u] = 0x40u;
    install_callbacks(api);
    selected_input_port = 0;
    selected_input_id = supported_pads[3].retro_id;
    api->set_controller_port_device(0u, RETRO_DEVICE_JOYPAD);
    api->set_controller_port_device(1u, RETRO_DEVICE_JOYPAD);
    api->init();
    game.path = "__genewhip_intentionally_missing_rom__.bin";
    game.data = unsupported_rom;
    game.size = sizeof(unsupported_rom);
    CHECK(api->load_game(&game), "load first-instruction unsupported diagnostic");
    for (i = 0; i < 2u; ++i) {
        size_t pixel;
        begin_run_observation();
        api->run();
        CHECK(video_calls == 1u && callback_width == 320u &&
            callback_height == 224u && callback_pitch == 320u * sizeof(uint32_t),
            "pre-field terminal stop uses bounded maximum blank geometry");
        CHECK(callback_audio_valid && batch_calls == 0u && sample_calls == 0u,
            "pre-field terminal stop emits no audio");
        for (pixel = 0; pixel < 320u * 224u; ++pixel) {
            uint32_t value;
            memcpy(&value, callback_video + pixel * sizeof(value), sizeof(value));
            CHECK(value == 0u, "pre-field terminal stop emits deterministic blank pixels");
        }
        CHECK(poll_calls == 1u && input_queries == (i == 0u ? 16u : 0u),
            "first stop-detection run samples pads; sticky retries do not");
    }

    build_pad_probe_rom(working_rom, 0u, &supported_pads[3], false);
    game.data = working_rom;
    game.size = sizeof(working_rom);
    CHECK(api->load_game(&game), "valid replacement recovers from the blank terminal stop");
    reference = reference_machine(working_rom, sizeof(working_rom));
    begin_run_observation();
    api->run();
    reference_field(reference, GW_BUTTON_RIGHT, 0u, &audio_total, &expected);
    compare_xrgb_output(&expected);
    gw_destroy(reference);
    api->unload_game();
    api->deinit();
}

static void run_pixels_stop(libretro_api *api)
{
    static const uint16_t colors[] = {
        0x0000u, 0x000eu, 0x00e0u, 0x0e00u, 0x0eeeu, 0x0e2au
    };
    size_t i;
    for (i = 0; i < sizeof(colors) / sizeof(colors[0]); ++i)
        run_pixel_conversion_case(api, colors[i], false, false);
    run_pixel_conversion_case(api, UINT16_C(0x0e2a), true, false);
    run_pixel_conversion_case(api, UINT16_C(0x0eee), true, true);
    run_sticky_stop_case(api);
    run_blank_then_reload_case(api);
    puts("PASS: bounded 0RGB1555 conversion, sticky stop and recovery");
}

static uint32_t probe_pixel(unsigned x, unsigned y)
{
    uint32_t value = 0u;
    memcpy(&value, callback_video + ((size_t)y * 320u + x) * sizeof(value), sizeof(value));
    return value;
}

static size_t read_probe_payload(const char *path, uint8_t **data)
{
    FILE *file = fopen(path, "rb");
    long length;
    size_t count;
    CHECK(file != NULL, "open synthetic probe payload");
    CHECK(fseek(file, 0, SEEK_END) == 0 && (length = ftell(file)) >= 0 && fseek(file, 0, SEEK_SET) == 0,
        "measure synthetic probe payload");
    *data = (uint8_t *)malloc((size_t)length);
    CHECK(*data != NULL, "allocate synthetic probe payload");
    count = fread(*data, 1u, (size_t)length, file);
    CHECK(count == (size_t)length && fclose(file) == 0, "read synthetic probe payload");
    return count;
}

static uint16_t save_word(const uint8_t *mirror)
{
    return (uint16_t)(((unsigned)mirror[0] << 8) | (unsigned)mirror[1]);
}

static void save_set_word(uint8_t *mirror, uint16_t word)
{
    mirror[0] = (uint8_t)(word >> 8);
    mirror[1] = (uint8_t)word;
}

static uint32_t callback_pixel(unsigned x, unsigned y)
{
    uint32_t value = 0u;
    if (callback_pixel_bytes != sizeof(value) || x >= callback_width ||
        y >= callback_height)
        return 0u;
    memcpy(&value,
        callback_video + ((size_t)y * callback_width + x) * sizeof(value),
        sizeof(value));
    return value;
}

/* Minimal valid ROM with no extra-memory header, so the adapter selects the
 * NONE save profile. Vectors are valid; the program is a one-instruction loop. */
static void build_no_sram_rom(uint8_t *rom)
{
    memset(rom, 0, 1024u);
    rom[0] = 0x00u; rom[1] = 0xffu; rom[2] = 0xffu; rom[3] = 0x00u;
    rom[4] = 0x00u; rom[5] = 0x00u; rom[6] = 0x02u; rom[7] = 0x00u;
    rom[0x200] = 0x60u; /* BRA.S to itself */
    rom[0x201] = 0xfeu;
}

static void run_save_memory(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    uint8_t no_sram_rom[1024];
    struct retro_game_info game;
    uint8_t *mirror;
    void *pointer;
    unsigned id;

    build_no_sram_rom(no_sram_rom);
    install_callbacks(api);
    api->init();
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load battery-save fixture from memory");

    CHECK(api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == (size_t)GW_SAVE_SIZE_8K,
        "save fixture exposes exactly 8192 bytes");
    pointer = api->get_memory_data(RETRO_MEMORY_SAVE_RAM);
    CHECK(pointer != NULL, "save fixture exposes a non-NULL save buffer");
    mirror = (uint8_t *)pointer;
    CHECK(save_word(mirror) == 0u, "a fresh save load starts from zero bytes");
    for (id = RETRO_MEMORY_SYSTEM_RAM; id <= RETRO_MEMORY_ROM; ++id) {
        CHECK(api->get_memory_data(id) == NULL && api->get_memory_size(id) == 0u,
            "only RETRO_MEMORY_SAVE_RAM is exposed");
    }
    {
        size_t state_size = api->serialize_size();
        uint8_t *state;

        CHECK(state_size > 0u,
            "a loaded battery-save game advertises a positive state size");
        state = (uint8_t *)malloc(state_size);
        CHECK(state != NULL, "allocate the advertised state buffer");
        CHECK(api->serialize(state, state_size),
            "a loaded battery-save game serializes into the advertised size");
        CHECK(!api->serialize(NULL, state_size),
            "NULL state serialization is still refused after a load");
        free(state);
    }

    /* Guest-to-host: the boot-once fixture reads the zeroed save, writes word 1
     * and stays in its VBlank loop, so later fields keep the mirror stable. Read
     * a bottom-row pixel rendered after the guest has written CRAM. */
    begin_run_observation();
    api->run();
    CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == pointer,
        "save pointer is stable across the first run");
    CHECK(save_word(mirror) == 1u &&
        callback_pixel(0u, callback_height - 1u) == UINT32_C(0x00ff0000),
        "the fresh guest writes word 1 and draws the red fresh state");

    begin_run_observation();
    api->run();
    CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == pointer,
        "save pointer is stable across the second run");
    CHECK(save_word(mirror) == 1u &&
        callback_pixel(0u, callback_height - 1u) == UINT32_C(0x00ff0000),
        "a guest word write remains visible in the mirror on a later field");

    begin_run_observation();
    api->run();
    CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == pointer &&
        save_word(mirror) == 1u,
        "save pointer and bytes remain stable across a third run");

    /* Host-to-guest: a frontend write into the returned buffer before a run
     * reaches the guest, which continues and writes the next word back. */
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "reload the battery-save fixture");
    CHECK(api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == (size_t)GW_SAVE_SIZE_8K &&
        api->get_memory_data(RETRO_MEMORY_SAVE_RAM) != NULL,
        "reload re-exposes the save buffer");
    mirror = (uint8_t *)api->get_memory_data(RETRO_MEMORY_SAVE_RAM);
    CHECK(save_word(mirror) == 0u, "reload clears the previous save bytes");
    save_set_word(mirror, 1u);
    begin_run_observation();
    api->run();
    CHECK(save_word(mirror) == 2u &&
        callback_pixel(0u, callback_height - 1u) == UINT32_C(0x0000ff00),
        "a frontend word write before retro_run reaches the guest and is written back");

    /* Exported bytes alone carry continuation into a fresh load: word 2 selects
     * the authored residue state and writes word 3. */
    {
        uint16_t exported = save_word(mirror);
        CHECK(exported == 2u, "the second instance exports word 2");
        CHECK(api->load_game(&game), "reload from exported bytes only");
        mirror = (uint8_t *)api->get_memory_data(RETRO_MEMORY_SAVE_RAM);
        CHECK(api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == (size_t)GW_SAVE_SIZE_8K &&
            mirror != NULL && save_word(mirror) == 0u,
            "a fresh load starts from zero before importing exported bytes");
        save_set_word(mirror, exported);
        begin_run_observation();
        api->run();
        CHECK(save_word(mirror) == 3u &&
            callback_pixel(0u, callback_height - 1u) == UINT32_C(0x000000ff),
            "exported word 2 continues into the residue state and writes word 3");
    }

    /* No-SRAM content: no save region, but a loaded game still has state. */
    api->unload_game();
    CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == NULL &&
        api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == 0u,
        "unload clears the save buffer");
    game = memory_game(no_sram_rom, sizeof(no_sram_rom));
    CHECK(api->load_game(&game), "load no-SRAM content");
    CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == NULL &&
        api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == 0u,
        "no-SRAM content exposes no save buffer");
    for (id = RETRO_MEMORY_SYSTEM_RAM; id <= RETRO_MEMORY_ROM; ++id) {
        CHECK(api->get_memory_data(id) == NULL && api->get_memory_size(id) == 0u,
            "no-SRAM content exposes no other memory region");
    }
    {
        size_t state_size = api->serialize_size();
        uint8_t *state;

        CHECK(state_size > 0u, "no-SRAM content advertises a positive state size");
        state = (uint8_t *)malloc(state_size);
        CHECK(state != NULL, "allocate the no-SRAM advertised state buffer");
        CHECK(api->serialize(state, state_size),
            "no-SRAM content serializes into the advertised size");
        free(state);
    }
    api->unload_game();
    CHECK(api->serialize_size() == 0u,
        "unload clears the advertised state size");

    /* A failed replacement clears the exposed buffer; a later fresh load starts
     * from zero instead of the previous game's bytes. */
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "reload the save fixture before the failure case");
    begin_run_observation();
    api->run();
    CHECK(save_word((const uint8_t *)api->get_memory_data(RETRO_MEMORY_SAVE_RAM)) == 1u,
        "save fixture writes word 1 before the failed replacement");
    {
        struct retro_game_info bad = memory_game(NULL, rom_size);
        CHECK(!api->load_game(&bad), "reject a failed replacement load");
        CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == NULL &&
            api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == 0u,
            "a failed replacement exposes no stale save bytes");
    }
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load the save fixture after a failed replacement");
    CHECK(api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == (size_t)GW_SAVE_SIZE_8K &&
        save_word((const uint8_t *)api->get_memory_data(RETRO_MEMORY_SAVE_RAM)) == 0u,
        "a fresh load after failure starts from zero save bytes");

    api->unload_game();
    api->deinit();
    free(rom);
    puts("PASS: actual Libretro save RAM size, stable mirror and bidirectional synchronization");
}

/* Read the frozen little-endian header total_size at offset 8 without pulling in
 * src/state.h, which this host does not include. */
static uint32_t read_header_total_size(const uint8_t *state)
{
    return (uint32_t)state[8] | ((uint32_t)state[9] << 8) |
        ((uint32_t)state[10] << 16) | ((uint32_t)state[11] << 24);
}

/* Assert that one refused restore emits exactly one bounded, closed-field line
 * with the expected typed reason and the caller's size, at RETRO_LOG_ERROR. */
static void expect_state_rejection(libretro_api *api, const void *data,
    size_t size, const char *reason, const char *label)
{
    char expected[64];
    int written;

    written = snprintf(expected, sizeof(expected), "reason=%s", reason);
    CHECK(written > 0 && (size_t)written < sizeof(expected),
        "bounded expected state reason");
    reset_log_capture();
    CHECK(!api->unserialize(data, size), label);
    CHECK(log_calls == 1u, "exactly one log line per failed restore");
    CHECK(last_log_level == RETRO_LOG_ERROR, "state rejection uses RETRO_LOG_ERROR");
    CHECK(strncmp(last_log, "genewhip state-rejected ", 24u) == 0,
        "structured state rejection prefix");
    CHECK(strstr(last_log, expected) != NULL,
        "typed state reason appears in the rejection line");
    CHECK(log_size_field(last_log) == (unsigned long long)size,
        "state rejection reports the caller size");
    check_rejection_line_is_safe(last_log);
}

/* Mirror check_no_interface_fallback for a failed restore: with the log
 * interface refused, the stderr fallback must write exactly one line identical
 * field-for-field to the callback-path line. */
static void check_state_no_interface_fallback(libretro_api *api,
    const uint8_t *state, size_t state_size)
{
    FILE *captured;
    int saved_stderr;
    int capture_fd;
    char fallback_line[2048];
    size_t count;
    size_t newlines = 0u;
    size_t i;
    size_t refused_size = state_size - 1u;

    environment_accept_log = false;
    reset_log_capture();
    install_callbacks(api);
    fflush(stderr);
    saved_stderr = dup(STDERR_FILENO);
    CHECK(saved_stderr >= 0, "duplicate stderr for state fallback capture");
    captured = tmpfile();
    CHECK(captured != NULL, "open bounded state stderr capture file");
    capture_fd = fileno(captured);
    CHECK(capture_fd >= 0 && dup2(capture_fd, STDERR_FILENO) >= 0,
        "redirect stderr for state fallback capture");
    CHECK(!api->unserialize(state, refused_size),
        "no-interface failed restore returns false");
    fflush(stderr);
    CHECK(dup2(saved_stderr, STDERR_FILENO) >= 0, "restore stderr after state fallback");
    CHECK(close(saved_stderr) == 0, "close saved state stderr descriptor");
    CHECK(fseek(captured, 0, SEEK_SET) == 0, "rewind state stderr capture");
    count = fread(fallback_line, 1u, sizeof(fallback_line) - 1u, captured);
    fallback_line[count] = '\0';
    CHECK(fclose(captured) == 0, "close state stderr capture file");
    CHECK(log_calls == 0u, "no-interface state fallback never calls the log callback");
    for (i = 0u; fallback_line[i] != '\0'; ++i) {
        if (fallback_line[i] == '\n')
            ++newlines;
    }
    CHECK(newlines == 1u, "no-interface state fallback writes exactly one line");
    CHECK(strncmp(fallback_line, "genewhip state-rejected ", 24u) == 0,
        "no-interface state fallback keeps the structured prefix");
    CHECK(strstr(fallback_line, "reason=input-too-small") != NULL,
        "no-interface state fallback keeps the typed reason");
    check_rejection_line_is_safe(fallback_line);

    /* The same refused restore through the restored callback must produce an
     * identical line, field for field. */
    environment_accept_log = true;
    install_callbacks(api);
    expect_state_rejection(api, state, refused_size, "input-too-small",
        "callback path restored after state fallback");
    CHECK(strcmp(fallback_line, last_log) == 0,
        "state fallback line matches the callback line in every field");
}

/* Drive the serialize ABI exactly as a frontend would: learn the size, save into
 * the exact buffer and two differently sized padded ones, restore from a longer
 * buffer, and prove the short/NULL refusals and size stability across runs,
 * reset, restore and unload. The restore proves the adapter sliced to the cached
 * size, because the core refuses any other length with total-size. Every refused
 * restore is checked for one typed, closed-field line with the expected reason,
 * and must leave run_failed clear, so a field runs after the refusals. A
 * successful-restore continuation is proved separately by state-audio and
 * state-save-ram. */
static void run_state(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    struct retro_game_info game;
    uint8_t *exact = NULL;
    uint8_t *padded = NULL;
    uint8_t *padded_alt = NULL;
    uint8_t *restore = NULL;
    uint8_t *resaved = NULL;
    uint8_t *before = NULL;
    uint8_t *after = NULL;
    size_t state_size;
    size_t i;

    install_callbacks(api);
    CHECK(api->serialize_size() == 0u, "no state size before init and load");
    api->init();
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load the state-stress fixture from memory");
    state_size = api->serialize_size();
    CHECK(state_size > 0u, "a loaded game advertises a positive state size");

    for (i = 0u; i < 3u; ++i) {
        begin_run_observation();
        api->run();
        CHECK(video_calls == 1u && callback_geometry_valid,
            "the state fixture completes a field before the save");
    }
    CHECK(api->serialize_size() == state_size,
        "the advertised size is stable across runs");

    exact = (uint8_t *)malloc(state_size);
    padded = (uint8_t *)malloc(state_size + 64u);
    padded_alt = (uint8_t *)malloc(state_size + 128u);
    CHECK(exact != NULL && padded != NULL && padded_alt != NULL,
        "allocate state save buffers");
    memset(exact, 0, state_size);
    memset(padded, 0xA5, state_size + 64u);
    memset(padded_alt, 0x3C, state_size + 128u);
    CHECK(api->serialize(exact, state_size),
        "serialize into an exact-size buffer");
    CHECK(api->serialize(padded, state_size + 64u),
        "serialize into a padded buffer");
    CHECK(api->serialize(padded_alt, state_size + 128u),
        "serialize into a second, differently sized padded buffer");
    for (i = state_size; i < state_size + 64u; ++i) {
        CHECK(padded[i] == 0u, "the padded tail is zeroed");
    }
    for (i = state_size; i < state_size + 128u; ++i) {
        CHECK(padded_alt[i] == 0u, "the second padded tail is zeroed");
    }
    CHECK(memcmp(padded, exact, state_size) == 0 &&
        memcmp(padded_alt, exact, state_size) == 0,
        "saves into differently sized buffers agree over the state bytes");
    CHECK((size_t)read_header_total_size(exact) == state_size,
        "the advertised size equals the state header total size");

    CHECK(!api->serialize(NULL, state_size), "NULL serialize buffer is refused");
    {
        uint8_t *short_buffer = (uint8_t *)malloc(state_size);
        size_t k;

        CHECK(short_buffer != NULL, "allocate the short serialize buffer");
        memset(short_buffer, 0x5A, state_size);
        CHECK(!api->serialize(short_buffer, state_size - 1u),
            "a short serialize buffer is refused");
        for (k = 0u; k < state_size; ++k) {
            CHECK(short_buffer[k] == 0x5Au,
                "a refused serialize leaves the caller buffer untouched");
        }
        free(short_buffer);
    }
    resaved = (uint8_t *)malloc(state_size);
    CHECK(resaved != NULL, "allocate the post-refusal save buffer");
    CHECK(api->serialize(resaved, state_size) &&
        memcmp(resaved, exact, state_size) == 0,
        "a serialize refusal leaves the machine byte-identical");

    /* Copy the saved bytes into a longer buffer with a non-zero tail, move the
     * machine on, then restore from the longer buffer. */
    restore = (uint8_t *)malloc(state_size + 64u);
    CHECK(restore != NULL, "allocate the longer restore buffer");
    memcpy(restore, exact, state_size);
    memset(restore + state_size, 0x5A, 64u);
    for (i = 0u; i < 2u; ++i) {
        begin_run_observation();
        api->run();
        CHECK(video_calls == 1u && callback_geometry_valid,
            "the state fixture completes a field after the save");
    }
    /* A metadata probe can re-register the environment while queries are
     * suppressed. The first restore must recover the live logging interface. */
    environment_accept_log = false;
    api->set_environment(environment_callback);
    environment_accept_log = true;
    reset_log_capture();
    CHECK(api->unserialize(restore, state_size + 64u),
        "a longer restore buffer is sliced to the advertised size");
    CHECK(log_calls == 1u, "exactly one log line per successful restore");
    CHECK(last_log_level == RETRO_LOG_INFO, "state restore uses RETRO_LOG_INFO");
    CHECK(strncmp(last_log, "genewhip state-restored tick=", 29u) == 0,
        "structured state restore prefix");
    check_restore_tick_field(last_log);
    CHECK(api->serialize_size() == state_size,
        "the advertised size survives a restore");

    /* A refused restore must be visible as exactly one bounded typed line, must
     * leave the machine byte-identical, and must not set run_failed. */
    before = (uint8_t *)malloc(state_size);
    after = (uint8_t *)malloc(state_size);
    CHECK(before != NULL && after != NULL, "allocate restore-refusal buffers");
    CHECK(api->serialize(before, state_size),
        "capture the restored machine before the refusals");

    /* NULL content is a host-only branch: the core never sees it. */
    expect_state_rejection(api, NULL, state_size, "no-content",
        "a NULL restore buffer is refused");

    /* A buffer one byte short is refused before the core reads a partial
     * header. */
    expect_state_rejection(api, before, state_size - 1u, "input-too-small",
        "a short restore buffer is refused");
    CHECK(api->serialize(after, state_size) &&
        memcmp(before, after, state_size) == 0,
        "a short restore refusal leaves the machine byte-identical");

    /* A buffer shorter than the core header (8 bytes) is refused by the adapter
     * before the core can read a partial header. */
    expect_state_rejection(api, before, 8u, "input-too-small",
        "a restore buffer shorter than the core header is refused");

    /* One changed body byte trips the checksum gate. */
    {
        uint8_t *corrupt = (uint8_t *)malloc(state_size);
        CHECK(corrupt != NULL, "allocate the corrupted-state buffer");
        memcpy(corrupt, before, state_size);
        corrupt[state_size - 1u] ^= 0xFFu;
        expect_state_rejection(api, corrupt, state_size, "checksum",
            "a corrupted state is refused at the checksum gate");
        free(corrupt);
    }

    /* The stderr fallback writes the same line as the log callback. */
    check_state_no_interface_fallback(api, before, state_size);

    /* A refusal must not set run_failed: the next run still delivers a field and
     * PCM. */
    begin_run_observation();
    api->run();
    CHECK(video_calls == 1u && callback_geometry_valid,
        "a refused restore leaves run_failed clear, so the next run delivers a field");
    CHECK(audio_observed_frames > 0u,
        "a refused restore leaves the next run delivering PCM");

    /* A valid state saved from a different cartridge is refused at the ROM
     * identity gate (the core checks the checksum before the identity). */
    {
        uint8_t no_sram_rom[1024];

        build_no_sram_rom(no_sram_rom);
        /* Share the loaded cartridge's region field so that only its identity
         * differs: a Europe state offered to a blank header is refused for its
         * profile before the identity gate is reached. */
        CHECK(rom_size >= 0x1F3u, "the state fixture carries a region field");
        memcpy(no_sram_rom + 0x1F0u, rom + 0x1F0u, 3u);
        api->unload_game();
        game = memory_game(no_sram_rom, sizeof(no_sram_rom));
        CHECK(api->load_game(&game),
            "load a distinct ROM for the wrong-ROM refusal");
        CHECK(api->serialize_size() == state_size,
            "the distinct ROM advertises the same core state size");
        expect_state_rejection(api, before, state_size, "rom-identity",
            "a state saved from another cartridge is refused");
    }

    api->reset();
    CHECK(api->serialize_size() == state_size,
        "the advertised size is stable across a console reset");

    api->unload_game();
    CHECK(api->serialize_size() == 0u,
        "unload clears the advertised state size");
    api->deinit();
    free(after);
    free(before);
    free(resaved);
    free(restore);
    free(padded_alt);
    free(padded);
    free(exact);
    free(rom);
    puts("PASS: Libretro serialize size, zeroed tail and exact-size restore");
}

/* Restore continuity A/B for the save mirror across a fresh adapter session.
 * The battery fixture reads its save word once at reset, writes 1 and holds in a
 * VBlank loop, so a frontend write only reaches the guest across a reload. The
 * fresh session (unload + load) zeroes the mirror; a same-session restore would
 * pass without the fix and is deliberately not used. */
static void run_state_save_ram(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    struct retro_game_info game;
    uint8_t *mirror;
    uint8_t *state = NULL;
    size_t state_size;

    install_callbacks(api);
    api->init();
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load the battery-save fixture for the restore A/B");
    mirror = (uint8_t *)api->get_memory_data(RETRO_MEMORY_SAVE_RAM);
    CHECK(mirror != NULL, "the restore A/B fixture exposes a save buffer");
    CHECK(save_word(mirror) == 0u, "a fresh load starts from zero save bytes");

    begin_run_observation();
    api->run();
    CHECK(save_word(mirror) == 1u &&
        callback_pixel(0u, callback_height - 1u) == UINT32_C(0x00ff0000),
        "the guest boots from word 0, writes word 1 and draws red");

    state_size = api->serialize_size();
    CHECK(state_size > 0u, "the loaded fixture advertises a state size");
    state = (uint8_t *)malloc(state_size);
    CHECK(state != NULL, "allocate the state buffer for the restore A/B");
    CHECK(api->serialize(state, state_size), "serialize the word-1 machine");

    /* Force a fresh adapter session: unload then load the same bytes. This is the
     * quit/relaunch equivalent; it zeroes the mirror. */
    api->unload_game();
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "reload the same bytes into a fresh session");
    mirror = (uint8_t *)api->get_memory_data(RETRO_MEMORY_SAVE_RAM);
    CHECK(mirror != NULL && save_word(mirror) == 0u,
        "the fresh session zeroes the mirror, so the saved word differs (control)");

    CHECK(api->unserialize(state, state_size),
        "restore the word-1 state across a fresh session");
    CHECK(save_word(mirror) == 1u,
        "the mirror is re-pulled on restore, so an immediate read sees word 1");
    CHECK(mirror == (uint8_t *)api->get_memory_data(RETRO_MEMORY_SAVE_RAM),
        "the save pointer is unchanged by the restore");

    /* No frontend write: the next push must be a no-op, so the restored word
     * survives the field. Before the fix the push overwrites the core with the
     * stale zeroed load value, so the post-run pull reads 0. */
    begin_run_observation();
    api->run();
    CHECK(save_word(mirror) == 1u,
        "the next run pushes the restored word back as a no-op, leaving word 1");

    api->unload_game();
    api->deinit();
    free(state);
    free(rom);
    puts("PASS: restore re-pulls the save mirror across a fresh adapter session");
}

/* One captured post-restore field: packed XRGB bytes and the delivered stereo
 * PCM, owned by the caller and freed after the comparison. */
typedef struct state_capture {
    unsigned width;
    unsigned height;
    size_t video_bytes;
    uint8_t *video;
    size_t audio_frames;
    int16_t *pcm;
} state_capture;

static void capture_field(state_capture *capture)
{
    size_t pcm_bytes = audio_observed_frames * 2u * sizeof(int16_t);

    CHECK(video_calls == 1u && callback_geometry_valid,
        "the state fixture delivers one valid field");
    CHECK(callback_audio_valid, "the state fixture delivers valid PCM");
    capture->width = callback_width;
    capture->height = callback_height;
    capture->video_bytes = callback_video_bytes;
    capture->video = (uint8_t *)malloc(callback_video_bytes);
    CHECK(capture->video != NULL, "allocate a captured field");
    memcpy(capture->video, callback_video, callback_video_bytes);
    capture->audio_frames = audio_observed_frames;
    capture->pcm = (int16_t *)malloc(pcm_bytes == 0u ? 1u : pcm_bytes);
    CHECK(capture->pcm != NULL, "allocate captured PCM");
    if (pcm_bytes > 0u)
        memcpy(capture->pcm, callback_audio, pcm_bytes);
}

static void free_capture(state_capture *capture)
{
    free(capture->video);
    free(capture->pcm);
    capture->video = NULL;
    capture->pcm = NULL;
}

#define STATE_AUDIO_LEAD_FIELDS 2u
#define STATE_AUDIO_TAIL_FIELDS 3u

/* Restore continuity A/B for the audio index across a fresh adapter session.
 * Session A runs lead fields, serializes, then records M continuation fields.
 * A fresh session (unload + load) resets next_audio_index to 0; the restore must
 * re-baseline it from the restored first index so the first drain matches. Before
 * the fix that drain fails, the first field delivers no PCM, and run_failed is
 * sticky for every later field. */
static void run_state_audio(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    struct retro_game_info game;
    uint8_t *state = NULL;
    size_t state_size;
    state_capture expected[STATE_AUDIO_TAIL_FIELDS];
    state_capture actual[STATE_AUDIO_TAIL_FIELDS];
    unsigned field;

    memset(expected, 0, sizeof(expected));
    memset(actual, 0, sizeof(actual));

    install_callbacks(api);
    api->init();
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load the state-stress fixture for the audio A/B");

    for (field = 0u; field < STATE_AUDIO_LEAD_FIELDS; ++field) {
        begin_run_observation();
        api->run();
        CHECK(video_calls == 1u && callback_geometry_valid,
            "the state fixture completes a lead field");
    }

    state_size = api->serialize_size();
    CHECK(state_size > 0u, "the loaded fixture advertises a state size");
    state = (uint8_t *)malloc(state_size);
    CHECK(state != NULL, "allocate the state buffer for the audio A/B");
    CHECK(api->serialize(state, state_size), "serialize the mid-game state");

    /* Session A continuation: the straight run of M fields from the saved state. */
    for (field = 0u; field < STATE_AUDIO_TAIL_FIELDS; ++field) {
        begin_run_observation();
        api->run();
        capture_field(&expected[field]);
    }

    /* Fresh session: unload + load resets next_audio_index to 0; the restore must
     * re-baseline it from the restored first index. */
    api->unload_game();
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "reload the same bytes into a fresh session");
    CHECK(api->unserialize(state, state_size),
        "restore the mid-game state across a fresh session");

    for (field = 0u; field < STATE_AUDIO_TAIL_FIELDS; ++field) {
        begin_run_observation();
        api->run();
        CHECK(audio_frames > 0u,
            "each post-restore field delivers PCM after the audio re-baseline");
        capture_field(&actual[field]);
    }

    for (field = 0u; field < STATE_AUDIO_TAIL_FIELDS; ++field) {
        CHECK(actual[field].width == expected[field].width &&
            actual[field].height == expected[field].height &&
            actual[field].video_bytes == expected[field].video_bytes &&
            memcmp(actual[field].video, expected[field].video,
                expected[field].video_bytes) == 0,
            "each post-restore field matches the continuation video");
        CHECK(actual[field].audio_frames == expected[field].audio_frames &&
            memcmp(actual[field].pcm, expected[field].pcm,
                expected[field].audio_frames * 2u * sizeof(int16_t)) == 0,
            "each post-restore field matches the continuation PCM");
    }

    api->unload_game();
    api->deinit();
    for (field = 0u; field < STATE_AUDIO_TAIL_FIELDS; ++field) {
        free_capture(&expected[field]);
        free_capture(&actual[field]);
    }
    free(state);
    free(rom);
    puts("PASS: restore re-baselines the audio index across a fresh adapter session");
}

/* Restore continuity A/B for the frame cache on the stopped-machine path. A
 * successful restore must clear the cached frame, because retro_run re-emits
 * that cache when the machine is already stopped. The sticky-stop fixture
 * completes fields and then stops on the authored unsupported instruction, so a
 * state saved one field before the stop lets a fresh session repopulate its own
 * frame cache before the restore. Without clear_frame_state() the next run
 * replays the fresh session's pre-restore image instead of the blank stop-path
 * frame, so the assertion fails by name on that ablation. */
static void run_state_stop_frame(libretro_api *api)
{
    uint8_t rom[1024];
    struct retro_game_info game;
    gw_machine *reference;
    uint64_t reference_audio_total = 0u;
    uint8_t *state = NULL;
    size_t state_size;
    unsigned lead_fields = 0u;
    unsigned i;
    size_t pixel;
    bool non_blank = false;

    build_sticky_stop_rom(rom, false);

    /* Count the complete fields the public core delivers before the authored
     * unsupported instruction, so the saved state is exactly one field before
     * the terminal stop. The ROM never reads input, so the count is identical
     * with or without the adapter's pad scheduling. */
    reference = reference_machine(rom, sizeof(rom));
    for (;;) {
        gw_diagnostic_record before = {0};
        gw_run_result result = {0};

        before.struct_size = sizeof(before);
        before.version = GW_API_VERSION;
        CHECK(gw_get_diagnostics(reference, &before) == GW_OK,
            "read the sticky-stop reference tick");
        result.struct_size = sizeof(result);
        result.version = GW_API_VERSION;
        CHECK(gw_run_until(reference, before.tick + GW_FIELD_TICKS, &result) == GW_OK,
            "step the sticky-stop reference one field");
        if (result.stop_reason != GW_STOP_FIELD_COMPLETE) {
            CHECK(result.stop_reason == GW_STOP_UNSUPPORTED_INSTRUCTION,
                "the sticky-stop reference ends on the authored unsupported instruction");
            break;
        }
        reference_discard_audio(reference, &reference_audio_total);
        ++lead_fields;
        CHECK(lead_fields < 64u,
            "the sticky-stop reference stops within a bounded field count");
    }
    gw_destroy(reference);
    CHECK(lead_fields >= 1u,
        "the sticky-stop fixture completes at least one field before the stop");

    install_callbacks(api);
    api->set_controller_port_device(0u, RETRO_DEVICE_JOYPAD);
    api->set_controller_port_device(1u, RETRO_DEVICE_JOYPAD);
    api->init();
    game = memory_game(rom, sizeof(rom));
    CHECK(api->load_game(&game),
        "load the sticky-stop fixture for the frame-cache A/B");

    for (i = 0u; i < lead_fields; ++i) {
        begin_run_observation();
        api->run();
        CHECK(video_calls == 1u && callback_geometry_valid &&
            audio_observed_frames > 0u,
            "each lead field completes with video and PCM before the save");
    }

    state_size = api->serialize_size();
    CHECK(state_size > 0u, "the sticky-stop fixture advertises a state size");
    state = (uint8_t *)malloc(state_size);
    CHECK(state != NULL, "allocate the sticky-stop state buffer");
    CHECK(api->serialize(state, state_size),
        "serialize the machine one field before the terminal stop");

    /* Force a fresh adapter session, then complete one field so its own frame
     * cache holds a known non-blank image. The restore must discard it. */
    api->unload_game();
    game = memory_game(rom, sizeof(rom));
    CHECK(api->load_game(&game),
        "reload the sticky-stop fixture into a fresh session");
    begin_run_observation();
    api->run();
    CHECK(video_calls == 1u && callback_geometry_valid &&
        callback_pixel_bytes == sizeof(uint32_t),
        "the fresh session completes one field before the restore");
    for (pixel = 0u; pixel < (size_t)callback_width * callback_height; ++pixel) {
        uint32_t value = 0u;

        memcpy(&value, callback_video + pixel * sizeof(value), sizeof(value));
        if (value != 0u) {
            non_blank = true;
            break;
        }
    }
    CHECK(non_blank,
        "the fresh session caches a non-blank frame, so the stop-path assertion is not vacuous");

    CHECK(api->unserialize(state, state_size),
        "restore the pre-stop state across a fresh session");

    /* The restored machine is one field before the authored unsupported
     * instruction, so this run stops mid-field and takes the replay path. With
     * the cache cleared it emits the blank maximum-geometry frame; without the
     * clear it replays the fresh session's pre-restore image. */
    begin_run_observation();
    api->run();
    CHECK(video_calls == 1u && callback_geometry_valid,
        "the post-restore stop path emits one bounded frame");
    for (pixel = 0u; pixel < (size_t)callback_width * callback_height; ++pixel) {
        uint32_t value = 0u;

        memcpy(&value, callback_video + pixel * sizeof(value), sizeof(value));
        CHECK(value == 0u,
            "the post-restore stop path emits the blank frame, not the pre-restore image");
    }
    CHECK(callback_width == 320u && callback_height == 224u,
        "the post-restore stop path emits the blank maximum geometry");

    api->unload_game();
    api->deinit();
    free(state);
    puts("PASS: restore clears the frame cache on the stopped-machine path");
}

/* One bounded load of the SMD battery-save twin through the real module. The
 * adapter maps decoded header facts to the save profile before gw_create, so a
 * regression to a raw container offset would expose no save region here even
 * though the image line would still report the decoded header flag. */
static void run_save_memory_smd(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    struct retro_game_info game;
    uint8_t *mirror;

    install_callbacks(api);
    api->init();
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load the SMD battery-save twin from memory");
    CHECK(api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == (size_t)GW_SAVE_SIZE_8K,
        "the SMD twin selects the 8K save profile through decoded header facts");
    mirror = (uint8_t *)api->get_memory_data(RETRO_MEMORY_SAVE_RAM);
    CHECK(mirror != NULL, "the SMD twin exposes a non-NULL save buffer");
    CHECK(save_word(mirror) == 0u, "the SMD twin starts from zero save bytes");
    begin_run_observation();
    api->run();
    CHECK(save_word(mirror) == 1u,
        "the SMD twin guest writes through the decoded save profile");
    api->unload_game();
    api->deinit();
    free(rom);
    puts("PASS: actual Libretro adapter selects the decoded SMD save profile");
}

/* One bounded load through the real module, reporting the adapter's own typed
 * line for the supplied bytes. A successful load prints the genewhip-image-v1
 * line; a failed load prints the genewhip load-rejected line. The evidence
 * harness compares those lines across a container and its raw twin. */
static void run_image_parity(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    struct retro_game_info game;

    install_callbacks(api);
    api->init();
    game = memory_game(rom, rom_size);
    (void)api->load_game(&game);
    printf("%s\n", last_log);
    api->unload_game();
    api->deinit();
    free(rom);
}

static void run_mapper(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    uint8_t *unmarked;
    struct retro_game_info game;
    uint32_t bottom_pixels[16] = {0u};
    uint32_t distinct[2] = {0u, 0u};
    unsigned distinct_count = 0u;
    unsigned field;
    uint32_t page0_pixel;
    uint32_t page1_pixel;

    install_callbacks(api);
    api->init();
    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load the SEGA SSF mapper fixture from memory");
    CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == NULL &&
        api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == 0u,
        "the mapper fixture exposes no save region");

    for (field = 0u; field < 16u; ++field) {
        begin_run_observation();
        api->run();
        CHECK(video_calls == 1u && callback_geometry_valid && pixel_format_accepted,
            "the mapper fixture completes one video field per observation");
        bottom_pixels[field] = callback_pixel(0u, callback_height - 1u);
    }
    for (field = 0u; field < 16u; ++field) {
        uint32_t value = bottom_pixels[field];
        if (value == 0u)
            continue;
        if (distinct_count == 0u) {
            distinct[0] = value;
            distinct_count = 1u;
        } else if (value != distinct[0] && distinct_count == 1u) {
            distinct[1] = value;
            distinct_count = 2u;
        } else if (value != distinct[0] && value != distinct[1]) {
            distinct_count = 3u;
        }
    }
    CHECK(distinct_count == 2u,
        "the mapper fixture renders exactly two distinct nonzero page colors");
    page0_pixel = bottom_pixels[3];
    page1_pixel = bottom_pixels[11];
    CHECK(page0_pixel != 0u && page1_pixel != 0u && page0_pixel != page1_pixel,
        "authored field 3 and field 11 hold different bank-dependent pixels");
    CHECK((distinct[0] == page0_pixel && distinct[1] == page1_pixel) ||
        (distinct[0] == page1_pixel && distinct[1] == page0_pixel),
        "both observed colors are the authored page-0 and page-1 observations");

    /* Removing the header marker must not silently infer a mapper: the same
     * bytes load as a linear ROM and never show the page-1 pixel. */
    unmarked = (uint8_t *)malloc(rom_size);
    CHECK(unmarked != NULL, "allocate an unmarked mapper fixture copy");
    memcpy(unmarked, rom, rom_size);
    memset(unmarked + UINT32_C(0x100), 0, 8u);
    game = memory_game(unmarked, rom_size);
    CHECK(api->load_game(&game), "load the unmarked fixture copy as linear content");
    {
        uint32_t first;
        uint32_t second;
        begin_run_observation();
        api->run();
        first = callback_pixel(0u, callback_height - 1u);
        begin_run_observation();
        api->run();
        second = callback_pixel(0u, callback_height - 1u);
        CHECK(first == second,
            "the unmarked linear copy keeps a stable field");
        CHECK(first != page1_pixel,
            "the mapper is never inferred without the SEGA SSF header");
    }
    free(unmarked);

    /* A SEGA SSF header on an unsupported mapper size must fail the load. */
    {
        uint8_t *unsupported = (uint8_t *)calloc((size_t)UINT32_C(0x80000), 1u);
        struct retro_game_info rejected;
        CHECK(unsupported != NULL, "allocate an unsupported mapper-size ROM");
        unsupported[0] = 0x00u; unsupported[1] = 0xffu;
        unsupported[2] = 0xffu; unsupported[3] = 0x00u;
        unsupported[4] = 0x00u; unsupported[5] = 0x00u;
        unsupported[6] = 0x02u; unsupported[7] = 0x00u;
        memcpy(unsupported + UINT32_C(0x100), "SEGA SSF", 8u);
        unsupported[0x200] = 0x60u;
        unsupported[0x201] = 0xfeu;
        rejected = memory_game(unsupported, (size_t)UINT32_C(0x80000));
        CHECK(!api->load_game(&rejected),
            "reject an unsupported mapper size declared by SEGA SSF");
        CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == NULL &&
            api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == 0u,
            "a rejected mapper load exposes no save region");
        video_calls = 0u;
        api->run();
        CHECK(video_calls == 0u,
            "a rejected mapper load leaves no running machine");
        free(unsupported);
    }

    api->unload_game();
    api->deinit();
    free(rom);
    puts("PASS: actual Libretro adapter selects the SEGA SSF mapper and renders bank-dependent fields");
}

static void reset_log_capture(void)
{
    log_calls = 0u;
    last_log_level = RETRO_LOG_DEBUG;
    last_log[0] = '\0';
}

static unsigned long long log_size_field(const char *text)
{
    const char *field = strstr(text, "size=");
    char *end = NULL;
    unsigned long long value;

    CHECK(field != NULL, "rejection line reports the observed size");
    value = strtoull(field + 5, &end, 10);
    CHECK(end != field + 5, "rejection line size is decimal");
    return value;
}

/* Assert the successful-restore INFO line ends after one decimal tick, so a
 * regression in the success observable cannot pass silently. */
static void check_restore_tick_field(const char *text)
{
    const char *field = strstr(text, "tick=");
    char *end = NULL;

    CHECK(field != NULL, "state restore line reports the restored tick");
    (void)strtoull(field + 5, &end, 10);
    CHECK(end != field + 5, "state restore tick is decimal");
    CHECK(*end == '\0' || (*end == '\n' && end[1] == '\0'),
        "state restore line ends after the tick");
}

static void check_rejection_line_is_safe(const char *text)
{
    size_t i;

    for (i = 0u; text[i] != '\0'; ++i) {
        CHECK((text[i] >= 0x20 && text[i] <= 0x7e) || text[i] == '\n',
            "rejection line is printable ASCII without embedded content");
        CHECK(text[i] != '/' && text[i] != '\\',
            "rejection line carries no path separator");
    }
    CHECK(strstr(text, "SEGA") == NULL,
        "rejection line carries no commercial header identifier");
    CHECK(strstr(text, "GENEWHIP") == NULL,
        "rejection line carries no content marker");
}

static void expect_rejection(libretro_api *api,
    const struct retro_game_info *game, const char *stage, const char *reason,
    uint64_t size, const char *label)
{
    char expected_fields[128];
    int written;

    written = snprintf(expected_fields, sizeof(expected_fields),
        "stage=%s reason=%s", stage, reason);
    CHECK(written > 0 && (size_t)written < sizeof(expected_fields),
        "bounded expected rejection fields");
    reset_log_capture();
    CHECK(!api->load_game(game), label);
    CHECK(log_calls == 1u, "exactly one log line per failed load");
    CHECK(last_log_level == RETRO_LOG_ERROR, "rejection uses RETRO_LOG_ERROR");
    CHECK(strncmp(last_log, "genewhip load-rejected ", 23u) == 0,
        "structured rejection prefix");
    CHECK(strstr(last_log, expected_fields) != NULL,
        "typed stage and reason appear in the rejection line");
    CHECK(log_size_field(last_log) == (unsigned long long)size,
        "rejection line reports the exact observed size");
    check_rejection_line_is_safe(last_log);
}

static void check_no_interface_fallback(libretro_api *api, const uint8_t *rom)
{
    FILE *captured;
    int saved_stderr;
    int capture_fd;
    char fallback_line[2048];
    size_t count;
    size_t newlines = 0u;
    size_t i;
    struct retro_game_info game;

    environment_accept_log = false;
    reset_log_capture();
    install_callbacks(api);
    fflush(stderr);
    saved_stderr = dup(STDERR_FILENO);
    CHECK(saved_stderr >= 0, "duplicate stderr for fallback capture");
    captured = tmpfile();
    CHECK(captured != NULL, "open bounded stderr capture file");
    capture_fd = fileno(captured);
    CHECK(capture_fd >= 0 && dup2(capture_fd, STDERR_FILENO) >= 0,
        "redirect stderr for fallback capture");
    game = memory_game(rom, (size_t)GW_MIN_ROM_SIZE - 2u);
    CHECK(!api->load_game(&game), "no-interface failed load returns false");
    fflush(stderr);
    CHECK(dup2(saved_stderr, STDERR_FILENO) >= 0, "restore stderr");
    CHECK(close(saved_stderr) == 0, "close saved stderr descriptor");
    CHECK(fseek(captured, 0, SEEK_SET) == 0, "rewind stderr capture");
    count = fread(fallback_line, 1u, sizeof(fallback_line) - 1u, captured);
    fallback_line[count] = '\0';
    CHECK(fclose(captured) == 0, "close stderr capture file");
    CHECK(log_calls == 0u, "no-interface fallback never calls the log callback");
    for (i = 0u; fallback_line[i] != '\0'; ++i) {
        if (fallback_line[i] == '\n')
            ++newlines;
    }
    CHECK(newlines == 1u, "no-interface fallback writes exactly one line");
    CHECK(strncmp(fallback_line, "genewhip load-rejected ", 23u) == 0,
        "no-interface fallback keeps the structured prefix");
    CHECK(strstr(fallback_line,
        "stage=cartridge reason=input-too-small") != NULL,
        "no-interface fallback keeps the typed stage and reason");
    CHECK(log_size_field(fallback_line) ==
        (unsigned long long)((uint64_t)GW_MIN_ROM_SIZE - 2u),
        "no-interface fallback reports the exact size");
    check_rejection_line_is_safe(fallback_line);

    /* The same failed load through the restored callback must produce an
     * identical line, field for field. */
    environment_accept_log = true;
    install_callbacks(api);
    game = memory_game(rom, (size_t)GW_MIN_ROM_SIZE - 2u);
    expect_rejection(api, &game, "cartridge", "input-too-small",
        (uint64_t)GW_MIN_ROM_SIZE - 2u, "callback path restored after fallback");
    CHECK(strcmp(fallback_line, last_log) == 0,
        "fallback line matches the callback line in every field");
}

static void run_log_rejection(libretro_api *api, const char *rom_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    uint8_t *copy;
    struct retro_game_info game;

    CHECK(rom_size >= (size_t)GW_MIN_ROM_SIZE &&
        rom_size <= (size_t)GW_MAX_ROM_SIZE, "bounded control fixture");
    install_callbacks(api);
    api->init();

    /* Absent content is a host-only branch: the core never sees it. */
    expect_rejection(api, NULL, "none", "no-content", 0u, "reject null game");
    game = memory_game(rom, rom_size);
    game.data = NULL;
    expect_rejection(api, &game, "none", "no-content", 0u,
        "reject null content pointer");

    /* Zero length with a non-null pointer reaches the core size gate. */
    game = memory_game(rom, 0u);
    expect_rejection(api, &game, "cartridge", "input-too-small", 0u,
        "reject zero-length content");

    /* One even step below the minimum size. */
    game = memory_game(rom, (size_t)GW_MIN_ROM_SIZE - 2u);
    expect_rejection(api, &game, "cartridge", "input-too-small",
        (uint64_t)GW_MIN_ROM_SIZE - 2u, "reject short even content");

    /* Report an oversized length without allocating or reading it. The image
     * route classifies before the raw gate, so the claimed length must exceed
     * GW_MAX_IMAGE_SIZE to be refused before any read. */
    game = memory_game(rom, (size_t)GW_MAX_IMAGE_SIZE + 2u);
    expect_rejection(api, &game, "cartridge", "input-too-large",
        (uint64_t)GW_MAX_IMAGE_SIZE + 2u,
        "reject out-of-range content before reading it");

    /* Odd length after the size gates. */
    game = memory_game(rom, rom_size - 1u);
    expect_rejection(api, &game, "cartridge", "odd-size",
        (uint64_t)(rom_size - 1u), "reject odd content length");

    /* All-zero vectors: the stack vector is checked before the reset vector. */
    copy = (uint8_t *)calloc(rom_size, 1u);
    CHECK(copy != NULL, "allocate zero-vector input");
    game = memory_game(copy, rom_size);
    expect_rejection(api, &game, "cartridge", "invalid-stack-vector",
        (uint64_t)rom_size, "reject an all-zero stack vector");
    free(copy);

    /* Corrupt only the reset vector, leaving the stack vector valid. */
    copy = (uint8_t *)malloc(rom_size);
    CHECK(copy != NULL, "allocate invalid-reset-vector input");
    memcpy(copy, rom, rom_size);
    copy[4] = 0x00u;
    copy[5] = 0x00u;
    copy[6] = 0x02u;
    copy[7] = 0x01u;
    game = memory_game(copy, rom_size);
    expect_rejection(api, &game, "cartridge", "invalid-reset-vector",
        (uint64_t)rom_size, "reject an odd reset vector");
    free(copy);

    /* SEGA SSF at 0x100 selects the mapper profile; 1024 bytes is unsupported. */
    CHECK(rom_size >= 0x108u, "control fixture spans the mapper header");
    copy = (uint8_t *)malloc(rom_size);
    CHECK(copy != NULL, "allocate mapper-size input");
    memcpy(copy, rom, rom_size);
    memcpy(copy + 0x100u, "SEGA SSF", 8u);
    game = memory_game(copy, rom_size);
    expect_rejection(api, &game, "cartridge", "mapper-size-unsupported",
        (uint64_t)rom_size, "reject unsupported mapper size");
    free(copy);

    /* A malformed region declaration is still rejected at the cartridge stage.
     * The Europe admission-with-notice path is proved at the adapter level by
     * libretro_region_notice; this case keeps the rejection unchanged. */
    CHECK(rom_size >= 0x1F3u, "control fixture spans the region field");
    copy = (uint8_t *)malloc(rom_size);
    CHECK(copy != NULL, "allocate region input");
    memcpy(copy, rom, rom_size);
    memcpy(copy + 0x1F0u, "S  ", 3u);
    game = memory_game(copy, rom_size);
    expect_rejection(api, &game, "cartridge", "region-profile-unsupported",
        (uint64_t)rom_size, "reject a malformed region declaration");
    free(copy);

    check_no_interface_fallback(api, rom);

    api->unload_game();
    api->deinit();
    free(rom);
    puts("PASS: adapter-reachable rejection matrix emits one typed safe line per case");
}

static uint64_t state_tick(const uint8_t *state, size_t size)
{
    uint64_t tick = 0u;
    unsigned byte;
    CHECK(state != NULL && size >= 56u, "serialized state includes the tick field");
    for (byte = 0u; byte < 8u; ++byte)
        tick |= (uint64_t)state[48u + byte] << (byte * 8u);
    return tick;
}

static void check_e_save_memory_refusal(libretro_api *api,
    const uint8_t *rom, size_t rom_size)
{
    static const uint8_t save_header[12] = {
        0x52u, 0x41u, 0xe0u, 0x20u, 0x00u, 0x20u,
        0x00u, 0x00u, 0x00u, 0x20u, 0x1fu, 0xffu
    };
    uint8_t *save_rom = (uint8_t *)malloc(rom_size);
    uint8_t *wrong_rom = (uint8_t *)malloc(rom_size);
    uint8_t *mirror_before;
    uint8_t *state_before;
    uint8_t *wrong_state;
    struct retro_game_info game;
    struct retro_system_av_info av = {0};
    gw_machine *wrong_machine;
    void *active_memory;
    size_t state_size;
    uint32_t wrong_size = 0u;
    size_t i;

    CHECK(save_rom != NULL && wrong_rom != NULL,
        "allocate E save-memory and wrong-ROM controls");
    memcpy(save_rom, rom, rom_size);
    memcpy(save_rom + 0x1b0u, save_header, sizeof(save_header));
    game = memory_game(save_rom, rom_size);
    CHECK(api->load_game(&game), "load E candidate with authored SRAM header policy");
    api->get_system_av_info(&av);
    CHECK(api->get_region() == RETRO_REGION_PAL &&
        av.timing.fps == (double)53203424 / (double)1070460,
        "E SRAM candidate retains selected PAL AV and region");
    active_memory = api->get_memory_data(RETRO_MEMORY_SAVE_RAM);
    CHECK(active_memory != NULL &&
        api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == (size_t)8192u,
        "E SRAM candidate exposes its stable 8 KiB memory mirror");
    for (i = 0u; i < (size_t)8192u; ++i)
        ((uint8_t *)active_memory)[i] = (uint8_t)(i ^ 0xa5u);

    state_size = api->serialize_size();
    state_before = (uint8_t *)malloc(state_size);
    mirror_before = (uint8_t *)malloc((size_t)8192u);
    CHECK(state_before != NULL && mirror_before != NULL,
        "allocate E state and save-memory snapshots");
    memcpy(mirror_before, active_memory, (size_t)8192u);
    CHECK(api->serialize(state_before, state_size),
        "capture active E state before wrong-ROM refusal");

    memcpy(wrong_rom, save_rom, rom_size);
    wrong_rom[0x1000u] ^= 1u;
    wrong_machine = reference_machine_auto(wrong_rom, rom_size);
    CHECK(gw_get_state_size(wrong_machine, &wrong_size) == GW_OK &&
        wrong_size == state_size,
        "same-profile wrong-ROM control has the frozen state size");
    wrong_state = (uint8_t *)malloc(wrong_size);
    CHECK(wrong_state != NULL, "allocate same-profile wrong-ROM state");
    CHECK(state_save_and_validate(wrong_machine, wrong_state) == wrong_size,
        "serialize same-profile state from the different E ROM identity");
    CHECK(!api->unserialize(wrong_state, wrong_size),
        "same-profile wrong-ROM restore is refused on active E");
    {
        uint8_t *after = (uint8_t *)malloc(state_size);
        CHECK(after != NULL, "allocate post-refusal E state snapshot");
        CHECK(api->serialize(after, state_size) &&
            memcmp(after, state_before, state_size) == 0,
            "wrong-ROM refusal leaves the full E state payload unchanged");
        free(after);
    }
    api->get_system_av_info(&av);
    CHECK(api->get_region() == RETRO_REGION_PAL &&
        av.timing.fps == (double)53203424 / (double)1070460,
        "wrong-ROM refusal preserves active E AV and region");
    CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == active_memory &&
        api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == (size_t)8192u &&
        memcmp(active_memory, mirror_before, (size_t)8192u) == 0,
        "wrong-ROM refusal preserves the E SRAM mirror pointer, size and bytes");

    gw_destroy(wrong_machine);
    free(wrong_state);
    free(state_before);
    free(mirror_before);
    free(wrong_rom);
    free(save_rom);
    api->unload_game();
}

static void check_profile_delivery(libretro_api *api, const char *path,
    unsigned region, uint64_t master_hz, uint32_t field_ticks,
    uint32_t profile)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(path, &rom_size);
    struct retro_game_info game = memory_game(rom, rom_size);
    struct retro_system_av_info av = {0};
    gw_machine *reference;
    uint64_t reference_audio_total = 0u;
    field_observation expected = {0};
    size_t state_size;
    uint8_t *state;
    uint8_t *before_refusal;
    uint8_t *checkpoint;
    uint8_t *control_states;
    uint8_t *control_videos;
    int16_t *control_pcms;
    size_t control_video_bytes[2] = {0u, 0u};
    size_t control_pcm_frames[2] = {0u, 0u};
    uint64_t checkpoint_audio_total;
    unsigned field;

    CHECK(rom_size == 16384u, "authored AUTO fixture has the pinned 16 KiB size");
    CHECK(rom[0x1f0u] == (region == RETRO_REGION_PAL ? 'E' : 'U'),
        "authored AUTO fixture has the expected region byte");
    CHECK(api->load_game(&game), "admit authored AUTO fixture");
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)master_hz / (double)field_ticks &&
        av.timing.sample_rate == 48000.0 && av.geometry.base_height == 224u,
        "first AV query after admission reports selected clock before run");
    CHECK(api->get_region() == region, "Libretro region follows selected profile");
    reference = reference_machine_auto(rom, rom_size);
    {
        gw_timing_info timing = {0};
        timing.struct_size = sizeof(timing);
        timing.version = GW_API_VERSION;
        CHECK(gw_get_timing(reference, &timing) == GW_OK &&
            timing.profile == profile && timing.ready == 1u &&
            timing.lines_per_field == (profile == GW_PROFILE_VA3_PAL_E ? 313u : 262u) &&
            timing.field_ticks == field_ticks && timing.master_hz == master_hz,
            "independent API 13 reference resolved the expected profile tuple");
    }
    state_size = api->serialize_size();
    CHECK(state_size >= 56u, "loaded profile advertises a complete state header");
    state = (uint8_t *)malloc(state_size);
    before_refusal = (uint8_t *)malloc(state_size);
    checkpoint = (uint8_t *)malloc(state_size);
    control_states = (uint8_t *)malloc(state_size * 2u);
    control_videos = (uint8_t *)malloc(sizeof(callback_video) * 2u);
    control_pcms = (int16_t *)malloc(sizeof(callback_audio) * 2u);
    CHECK(state != NULL && before_refusal != NULL && checkpoint != NULL &&
        control_states != NULL && control_videos != NULL && control_pcms != NULL,
        "allocate bounded profile state buffers");
    for (field = 0u; field < 2u; ++field) {
        begin_run_observation();
        api->run();
        reference_field(reference, 0u, 0u, &reference_audio_total, &expected);
        compare_xrgb_output(&expected);
        CHECK(api->serialize(state, state_size),
            "serialize selected profile tick after callback delivery");
        CHECK(state_tick(state, state_size) == expected.actual_tick &&
            expected.actual_tick >= (uint64_t)field * field_ticks + UINT64_C(766080),
            "serialized tick matches actual selected-profile field boundary");
        api->get_system_av_info(&av);
        CHECK(av.timing.fps == (double)master_hz / (double)field_ticks &&
            api->get_region() == region,
            "later AV and region reports stay tied to the selected profile");
    }

    CHECK(api->serialize(checkpoint, state_size),
        "save same-profile checkpoint before the next field");
    checkpoint_audio_total = reference_audio_total;
    for (field = 0u; field < 2u; ++field) {
        begin_run_observation();
        api->run();
        reference_field(reference, 0u, 0u, &reference_audio_total, &expected);
        compare_xrgb_output(&expected);
        control_video_bytes[field] = callback_video_bytes;
        control_pcm_frames[field] = audio_observed_frames;
        memcpy(control_videos + field * sizeof(callback_video), callback_video,
            control_video_bytes[field]);
        memcpy(control_pcms + field * GW_AUDIO_QUEUE_FRAMES * 2u,
            callback_audio, control_pcm_frames[field] * 2u * sizeof(int16_t));
        CHECK(api->serialize(control_states + field * state_size, state_size) &&
            state_tick(control_states + field * state_size, state_size) == expected.actual_tick,
            "hold uninterrupted field output and complete state payload");
    }

    CHECK(api->unserialize(checkpoint, state_size),
        "restore same-profile checkpoint for deterministic replay");
    {
        gw_state_load_result restored = {0};
        restored.struct_size = sizeof(restored);
        restored.version = GW_API_VERSION;
        CHECK(gw_set_state_data(reference, checkpoint, state_size, &restored) == GW_OK,
            "restore independent API 13 checkpoint control");
    }
    reference_audio_total = checkpoint_audio_total;
    for (field = 0u; field < 2u; ++field) {
        const uint8_t *control_state = control_states + field * state_size;
        const uint8_t *control_video = control_videos + field * sizeof(callback_video);
        const int16_t *control_pcm = control_pcms + field * GW_AUDIO_QUEUE_FRAMES * 2u;

        begin_run_observation();
        api->run();
        reference_field(reference, 0u, 0u, &reference_audio_total, &expected);
        compare_xrgb_output(&expected);
        CHECK(callback_video_bytes == control_video_bytes[field] &&
            memcmp(callback_video, control_video, control_video_bytes[field]) == 0 &&
            audio_observed_frames == control_pcm_frames[field] &&
            memcmp(callback_audio, control_pcm,
                control_pcm_frames[field] * 2u * sizeof(int16_t)) == 0,
            "restored callback matches uninterrupted video and PCM bytes");
        CHECK(api->serialize(state, state_size) &&
            state_tick(state, state_size) == expected.actual_tick,
            "serialize restored continuation tick");
        if (field == 0u) {
            size_t offset;
            size_t body_differences = 0u;
            /* State roster v1 pins the previous-front pixel buffer at byte 133395.
             * Applying a checkpoint clears that front image; the first swap
             * may therefore differ only where the held prior image was nonzero. */
            for (offset = 0u; offset < state_size; ++offset) {
                if (state[offset] == control_state[offset] ||
                    (offset >= 32u && offset < 36u))
                    continue;
                CHECK(offset >= 133395u && offset < 133395u + 320u * 224u * 4u,
                    "first-swap state difference stays in previous-front pixels");
                {
                    size_t pixel = (offset - 133395u) / 4u;
                    size_t channel = (offset - 133395u) % 4u;
                    CHECK(channel < 3u && pixel / 320u < 224u &&
                        pixel % 320u < 256u,
                        "first-swap state difference is limited to active previous-front pixel bytes");
                }
                CHECK(state[offset] == 0u && control_state[offset] != 0u,
                    "first-swap exception is a held previous-front byte cleared by restore");
                ++body_differences;
            }
            CHECK(body_differences > 0u &&
                memcmp(state + 32u, control_state + 32u, 4u) != 0,
                "first swap retains only the documented back-buffer and CRC exception");
        } else {
            CHECK(memcmp(state, control_state, state_size) == 0,
                "second swap matches the complete uninterrupted state payload");
        }
    }

    if (profile == GW_PROFILE_VA3_PAL_E) {
        gw_machine *wrong_profile = reference_machine_profile(rom, rom_size,
            GW_PROFILE_VA3_NTSC_U);
        uint8_t *wrong_rom = (uint8_t *)malloc(rom_size);
        gw_machine *wrong_rom_machine;
        uint32_t wrong_size = 0u;
        uint8_t *wrong_state;
        void *active_memory;
        size_t active_memory_size;

        CHECK(api->serialize(before_refusal, state_size),
            "capture active E state before wrong-profile refusal");
        active_memory = api->get_memory_data(RETRO_MEMORY_SAVE_RAM);
        active_memory_size = api->get_memory_size(RETRO_MEMORY_SAVE_RAM);
        CHECK(gw_get_state_size(wrong_profile, &wrong_size) == GW_OK &&
            wrong_size == state_size,
            "wrong-profile control has the same frozen state size");
        wrong_state = (uint8_t *)malloc(wrong_size);
        CHECK(wrong_state != NULL, "allocate wrong-profile state control");
        CHECK(state_save_and_validate(wrong_profile, wrong_state) == wrong_size,
            "serialize same-ROM NTSC control for E refusal");
        CHECK(!api->unserialize(wrong_state, wrong_size),
            "wrong-profile state is refused against active E");
        CHECK(api->serialize(state, state_size) &&
            memcmp(state, before_refusal, state_size) == 0,
            "wrong-profile refusal leaves active E state byte-identical");
        CHECK(api->get_region() == RETRO_REGION_PAL,
            "wrong-profile refusal preserves active E region");
        api->get_system_av_info(&av);
        CHECK(av.timing.fps == (double)master_hz / (double)field_ticks,
            "wrong-profile refusal preserves active E timing");
        CHECK(api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == active_memory &&
            api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == active_memory_size,
            "wrong-profile refusal preserves active E save memory");

        CHECK(wrong_rom != NULL, "allocate wrong-ROM identity control");
        memcpy(wrong_rom, rom, rom_size);
        wrong_rom[0x1000u] ^= 1u;
        wrong_rom_machine = reference_machine_auto(wrong_rom, rom_size);
        CHECK(gw_get_state_size(wrong_rom_machine, &wrong_size) == GW_OK &&
            wrong_size == state_size,
            "wrong-ROM control has the same frozen state size");
        CHECK(state_save_and_validate(wrong_rom_machine, wrong_state) == wrong_size,
            "serialize same-profile state from a different ROM identity");
        CHECK(!api->unserialize(wrong_state, wrong_size),
            "same-profile wrong-ROM state is refused against active E");
        CHECK(api->serialize(state, state_size) &&
            memcmp(state, before_refusal, state_size) == 0,
            "wrong-ROM refusal leaves active E state byte-identical");
        CHECK(api->get_region() == RETRO_REGION_PAL &&
            api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == active_memory &&
            api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == active_memory_size,
            "wrong-ROM refusal preserves E region and save memory");
        api->get_system_av_info(&av);
        CHECK(av.timing.fps == (double)master_hz / (double)field_ticks,
            "wrong-ROM refusal preserves active E AV timing");
        begin_run_observation();
        api->run();
        reference_field(reference, 0u, 0u, &reference_audio_total, &expected);
        compare_xrgb_output(&expected);
        CHECK(api->serialize(state, state_size) &&
            state_tick(state, state_size) == expected.actual_tick,
            "callbacks and PCM cursor continue after atomic refusals");
        free(wrong_state);
        free(wrong_rom);
        gw_destroy(wrong_rom_machine);
        gw_destroy(wrong_profile);
        check_e_save_memory_refusal(api, rom, rom_size);
    }
    free(state);
    free(before_refusal);
    free(checkpoint);
    free(control_states);
    free(control_videos);
    free(control_pcms);
    gw_destroy(reference);
    api->unload_game();
    CHECK(api->get_region() == RETRO_REGION_NTSC,
        "unload clears selected profile reporting");
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)53693175 / (double)896040,
        "unload restores pinned NTSC AV defaults");
    free(rom);
}

static void run_region_notice(libretro_api *api, const char *rom_path,
    const char *e_path, const char *u_path)
{
    size_t rom_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    uint8_t *copy;
    struct retro_game_info game;
    struct retro_system_av_info av;

    CHECK(rom_size >= 0x1F3u, "region fixture spans the region field");
    CHECK(memcmp(rom + 0x1F0u, "E  ", 3u) == 0,
        "authored fixture declares Europe with an E-plus-spaces field");

    install_callbacks(api);
    api->init();
    CHECK(api->get_region() == RETRO_REGION_NTSC,
        "region is NTSC before any load");
    memset(&av, 0, sizeof(av));
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)53693175 / (double)896040 &&
        av.timing.sample_rate == 48000.0,
        "pre-load AV uses pinned NTSC defaults");

    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "load the Europe-declared fixture");
    CHECK(api->get_region() == RETRO_REGION_PAL,
        "an admitted Europe declaration reports PAL");
    memset(&av, 0, sizeof(av));
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)53203424 / (double)1070460 &&
        av.timing.sample_rate == 48000.0,
        "first AV query after E admission reports PAL before retro_run");

    copy = (uint8_t *)malloc(rom_size);
    CHECK(copy != NULL, "allocate a J-plus-spaces copy");
    memcpy(copy, rom, rom_size);
    memcpy(copy + 0x1F0u, "J  ", 3u);
    game = memory_game(copy, rom_size);
    CHECK(api->load_game(&game), "load a J-plus-spaces copy");
    CHECK(api->get_region() == RETRO_REGION_NTSC,
        "a non-Europe load does not inherit the Europe notice");
    memset(&av, 0, sizeof(av));
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)53693175 / (double)896040,
        "J selection keeps NTSC AV timing");
    free(copy);

    copy = (uint8_t *)malloc(rom_size);
    CHECK(copy != NULL, "allocate a blank-region copy");
    memcpy(copy, rom, rom_size);
    memcpy(copy + 0x1F0u, "   ", 3u);
    game = memory_game(copy, rom_size);
    CHECK(api->load_game(&game), "load a blank-region copy");
    CHECK(api->get_region() == RETRO_REGION_NTSC,
        "a blank region reports NTSC");
    free(copy);

    copy = (uint8_t *)malloc(rom_size);
    CHECK(copy != NULL, "allocate U-priority mixed-region copy");
    memcpy(copy, rom, rom_size);
    memcpy(copy + 0x1F0u, "U E", 3u);
    game = memory_game(copy, rom_size);
    CHECK(api->load_game(&game), "load a U-before-E mixed declaration");
    CHECK(api->get_region() == RETRO_REGION_NTSC,
        "selected profile, not an E advisory, reports mixed U/E as NTSC");
    memset(&av, 0, sizeof(av));
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)53693175 / (double)896040,
        "mixed U/E declaration uses the selected U clock");
    free(copy);

    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "reload the Europe-declared fixture");
    CHECK(api->get_region() == RETRO_REGION_PAL,
        "a Europe load after 60 Hz content reports PAL");

    copy = (uint8_t *)malloc(rom_size);
    CHECK(copy != NULL, "allocate a malformed-region copy");
    memcpy(copy, rom, rom_size);
    memcpy(copy + 0x1F0u, "S  ", 3u);
    game = memory_game(copy, rom_size);
    CHECK(!api->load_game(&game), "a malformed region still fails the load");
    CHECK(api->get_region() == RETRO_REGION_NTSC,
        "a failed load clears the Europe notice");
    CHECK(api->serialize_size() == 0u &&
        api->get_memory_data(RETRO_MEMORY_SAVE_RAM) == NULL &&
        api->get_memory_size(RETRO_MEMORY_SAVE_RAM) == 0u,
        "candidate failure clears state and save mirrors");
    memset(&av, 0, sizeof(av));
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)53693175 / (double)896040,
        "candidate failure clears stale PAL timing");
    free(copy);

    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "reload E after malformed candidate failure");
    memset(&av, 0, sizeof(av));
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)53203424 / (double)1070460,
        "successful reload re-adopts E timing");
    CHECK(!api->load_game(NULL), "absent content is rejected after active E");
    CHECK(api->serialize_size() == 0u && api->get_region() == RETRO_REGION_NTSC,
        "absent-content rejection unloads stale state and region");
    memset(&av, 0, sizeof(av));
    api->get_system_av_info(&av);
    CHECK(av.timing.fps == (double)53693175 / (double)896040,
        "absent-content rejection restores default NTSC timing");

    game = memory_game(rom, rom_size);
    CHECK(api->load_game(&game), "fresh E load after absent-content rejection");
    api->unload_game();
    CHECK(api->get_region() == RETRO_REGION_NTSC,
        "unload returns the region report to NTSC");
    api->deinit();
    install_callbacks(api);
    api->init();
    check_profile_delivery(api, u_path, RETRO_REGION_NTSC,
        UINT64_C(53693175), UINT32_C(896040), GW_PROFILE_VA3_NTSC_U);
    check_profile_delivery(api, e_path, RETRO_REGION_PAL,
        UINT64_C(53203424), UINT32_C(1070460), GW_PROFILE_VA3_PAL_E);
    check_profile_delivery(api, u_path, RETRO_REGION_NTSC,
        UINT64_C(53693175), UINT32_C(896040), GW_PROFILE_VA3_NTSC_U);
    api->deinit();
    free(rom);
    puts("PASS: selected profile AV, region, callbacks, PCM and serialized ticks follow U-E-U");
}

static void run_input_probe(libretro_api *api, const char *payload_path)
{
    uint8_t *bytes = NULL;
    size_t size = read_probe_payload(payload_path, &bytes);
    struct retro_game_info game = memory_game(bytes, size);
    struct retro_system_info info = {0};
    CHECK(size == 24u && memcmp(bytes, "GENEWHIP INPUT PROBE V1\n", size) == 0,
        "accept only fixed synthetic probe payload");
    api->get_system_info(&info);
    CHECK(info.library_name != NULL && strcmp(info.library_name, "Genewhip Input Probe") == 0 &&
        info.library_version != NULL && strcmp(info.library_version, "0.1-probe") == 0 &&
        info.valid_extensions != NULL && strcmp(info.valid_extensions, "gwprobe") == 0 && !info.need_fullpath,
        "distinct test probe identity and memory content contract");
    install_callbacks(api);
    {
        struct retro_game_info wrong = memory_game((const uint8_t *)"unrelated", 9u);
        CHECK(!api->load_game(NULL) && !api->load_game(&wrong),
            "reject null and unrelated content cleanly");
        environment_accept_xrgb8888 = false;
        CHECK(!api->load_game(&game), "reject required XRGB8888 negotiation failure");
        environment_accept_xrgb8888 = true;
    }
    CHECK(api->load_game(&game), "load synthetic probe through actual shared module");
    selected_input_port = -1;
    api->run();
    CHECK(poll_calls == 1u && input_queries == 2u && callback_input_arguments_valid && callback_polled_before_input &&
        input_query_ids[0] == RETRO_DEVICE_ID_JOYPAD_START && input_query_ids[1] == RETRO_DEVICE_ID_JOYPAD_RIGHT,
        "poll exactly once before port-zero JOYPAD Start and Right queries");
    CHECK(callback_width == 320u && callback_height == 224u && callback_pitch == 1280u && pixel_format_accepted,
        "capture exact XRGB8888 probe geometry and pitch");
    CHECK(probe_pixel(0u,0u)==UINT32_C(0x000000ff) && probe_pixel(50u,50u)==UINT32_C(0x00303030) &&
        probe_pixel(50u,100u)==UINT32_C(0x00303030) && probe_pixel(50u,150u)==UINT32_C(0x00303030),
        "identity border and all indicators start inactive");
    selected_input_port=0; selected_input_id=RETRO_DEVICE_ID_JOYPAD_START; selected_input_value=7; api->run();
    CHECK(probe_pixel(50u,50u)==UINT32_C(0x00ffffff) && probe_pixel(50u,100u)==UINT32_C(0x00303030) &&
        probe_pixel(50u,150u)==UINT32_C(0x00303030), "Start changes only Start-seen indicator");
    selected_input_id=RETRO_DEVICE_ID_JOYPAD_RIGHT; api->run();
    CHECK(probe_pixel(50u,100u)==UINT32_C(0x0000ff00) && probe_pixel(50u,150u)==UINT32_C(0x0000ff00),
        "Right lights current and persistent indicators");
    selected_input_port=-1; api->run();
    CHECK(probe_pixel(50u,100u)==UINT32_C(0x00303030) && probe_pixel(50u,150u)==UINT32_C(0x0000ff00),
        "released Right clears current indicator and retains seen indicator");
    api->reset(); api->run();
    CHECK(probe_pixel(50u,50u)==UINT32_C(0x00303030) && probe_pixel(50u,150u)==UINT32_C(0x00303030),
        "reset clears independent input latches");
    api->unload_game(); free(bytes);
    puts("PASS: isolated libretro input callback drives source-defined pixels");
}

static void check_region_report(libretro_api *api, unsigned region,
    const char *label)
{
    struct retro_system_av_info av = {0};

    api->get_system_av_info(&av);
    CHECK(api->get_region() == region && av.timing.fps ==
        (region == RETRO_REGION_PAL ? (double)53203424 / (double)1070460
                                    : (double)53693175 / (double)896040),
        label);
}

static void load_with_region_option(libretro_api *api, const char *value,
    const uint8_t *rom, size_t rom_size, unsigned region, const char *label)
{
    struct retro_game_info game = memory_game(rom, rom_size);

    region_option_value = value;
    CHECK(api->load_game(&game), label);
    check_region_report(api, region, label);
}

/* The genewhip_region core option through the built module: registration, every
 * value and fallback, load-time-only application and the unchanged header gate. */
static void run_region_option(libretro_api *api, const char *e_path,
    const char *u_path)
{
    static const char *const unknown_values[] = {
        "", "u", "j", "e", "U ", "UE", "PAL", "NTSC"
    };
    size_t e_size = 0u;
    size_t u_size = 0u;
    uint8_t *e_rom = read_content(e_path, &e_size);
    uint8_t *u_rom = read_content(u_path, &u_size);
    uint8_t *refused;
    uint8_t *j_state;
    struct retro_game_info game;
    size_t state_size;
    unsigned queries;
    size_t i;

    CHECK(e_size >= 0x1F3u && memcmp(e_rom + 0x1F0u, "E  ", 3u) == 0,
        "authored fixture declares Europe");
    CHECK(u_size >= 0x1F3u && u_rom[0x1F0u] == 'U',
        "authored fixture declares the Americas");

    /* This process has made no retro_set_environment call yet. */
    api->init();
    game = memory_game(e_rom, e_size);
    CHECK(api->load_game(&game), "load without an environment callback");
    check_region_report(api, RETRO_REGION_PAL,
        "no environment callback keeps the Europe header");
    api->unload_game();
    api->deinit();

    environment_accept_variables = true;
    region_query_succeeds = true;
    region_option_value = "auto";
    install_callbacks(api);
    CHECK(recorded_variable_count == 1u &&
        strcmp(recorded_variable_key, "genewhip_region") == 0,
        "the module registers one core option keyed genewhip_region");
    CHECK(strcmp(recorded_variable_value,
        "Region (applied when content loads); auto|U|J|E") == 0,
        "the option label says it applies at load and defaults to auto");
    api->init();

    queries = region_option_queries;
    load_with_region_option(api, "auto", e_rom, e_size, RETRO_REGION_PAL,
        "auto follows the Europe header");
    CHECK(region_option_queries == queries + 1u, "a load reads the option");
    load_with_region_option(api, "auto", u_rom, u_size, RETRO_REGION_NTSC,
        "auto follows the Americas header");
    load_with_region_option(api, "U", e_rom, e_size, RETRO_REGION_NTSC,
        "U overrides a Europe header");
    load_with_region_option(api, "J", e_rom, e_size, RETRO_REGION_NTSC,
        "J overrides a Europe header");
    load_with_region_option(api, "E", e_rom, e_size, RETRO_REGION_PAL,
        "E keeps a Europe header in PAL");
    load_with_region_option(api, "E", u_rom, u_size, RETRO_REGION_PAL,
        "E overrides an Americas header");

    for (i = 0u; i < sizeof(unknown_values) / sizeof(unknown_values[0]); ++i) {
        load_with_region_option(api, unknown_values[i], e_rom, e_size,
            RETRO_REGION_PAL, "an unknown value keeps the Europe header");
        load_with_region_option(api, unknown_values[i], u_rom, u_size,
            RETRO_REGION_NTSC, "an unknown value keeps the Americas header");
    }
    load_with_region_option(api, NULL, e_rom, e_size, RETRO_REGION_PAL,
        "a NULL value keeps the Europe header");
    load_with_region_option(api, NULL, u_rom, u_size, RETRO_REGION_NTSC,
        "a NULL value keeps the Americas header");
    region_query_succeeds = false;
    load_with_region_option(api, "U", e_rom, e_size, RETRO_REGION_PAL,
        "a false query is auto even when a value was written");
    load_with_region_option(api, "E", u_rom, u_size, RETRO_REGION_NTSC,
        "a false query never forces PAL");
    region_query_succeeds = true;

    load_with_region_option(api, "auto", e_rom, e_size, RETRO_REGION_PAL,
        "load as auto before changing the option");
    region_option_value = "U";
    queries = region_option_queries;
    api->reset();
    begin_run_observation();
    api->run();
    CHECK(video_calls == 1u && callback_geometry_valid,
        "the reset machine delivers a field");
    check_region_report(api, RETRO_REGION_PAL, "reset keeps the loaded region");
    CHECK(region_option_queries == queries,
        "reset and run do not read the option");
    api->unload_game();
    load_with_region_option(api, "U", e_rom, e_size, RETRO_REGION_NTSC,
        "reloading content applies the new region");

    /* J and U share timing, so only the state identity tells them apart. */
    load_with_region_option(api, "J", e_rom, e_size, RETRO_REGION_NTSC,
        "load under J to save a state");
    state_size = api->serialize_size();
    j_state = (uint8_t *)malloc(state_size);
    CHECK(j_state != NULL && api->serialize(j_state, state_size),
        "save a state under J");
    load_with_region_option(api, "U", e_rom, e_size, RETRO_REGION_NTSC,
        "reload under U");
    expect_state_rejection(api, j_state, state_size, "config-identity",
        "a state saved under J is refused under U");
    load_with_region_option(api, "J", e_rom, e_size, RETRO_REGION_NTSC,
        "reload under J");
    CHECK(api->unserialize(j_state, state_size),
        "the same state restores under J");

    refused = (uint8_t *)malloc(e_size);
    CHECK(refused != NULL, "allocate the refused-header copy");
    memcpy(refused, e_rom, e_size);
    memcpy(refused + 0x1F0u, "8  ", 3u);
    region_option_value = "E";
    game = memory_game(refused, e_size);
    expect_rejection(api, &game, "cartridge", "region-profile-unsupported",
        (uint64_t)e_size, "option E does not admit a header the core refuses");
    check_region_report(api, RETRO_REGION_NTSC,
        "the refused load clears the region report");
    CHECK(api->serialize_size() == 0u, "the refused load leaves no content");

    api->deinit();
    free(refused);
    free(j_state);
    free(u_rom);
    free(e_rom);
    puts("PASS: genewhip_region values, fallbacks and load-time application");
}

/* A state saved while every title ran as NTSC-U, offered to a Europe or Japan
 * header: refused under auto with the reason its new region implies, then
 * restored under U. */
static void run_region_option_state(libretro_api *api, const char *rom_path,
    const char *state_path)
{
    size_t rom_size = 0u;
    size_t state_size = 0u;
    uint8_t *rom = read_content(rom_path, &rom_size);
    uint8_t *state = read_content(state_path, &state_size);
    uint8_t *before;
    uint8_t *after;
    const char *reason;
    char restored_line[64];
    unsigned header_region;
    int written;

    CHECK(rom_size >= 0x1F3u && (rom[0x1F0u] == 'E' || rom[0x1F0u] == 'J'),
        "the upgrade image declares Europe or Japan");
    /* A Europe header now runs PAL, a new trajectory revision. A Japan header
     * keeps the revision and differs only in configuration. */
    reason = rom[0x1F0u] == 'E' ? "behaviour-revision" : "config-identity";
    header_region = rom[0x1F0u] == 'E' ? RETRO_REGION_PAL : RETRO_REGION_NTSC;

    environment_accept_variables = true;
    region_query_succeeds = true;
    region_option_value = "auto";
    install_callbacks(api);
    api->init();
    load_with_region_option(api, "auto", rom, rom_size, header_region,
        "load the header's own region");
    CHECK(api->serialize_size() == state_size,
        "the old state has the current state size");
    before = (uint8_t *)malloc(state_size);
    after = (uint8_t *)malloc(state_size);
    CHECK(before != NULL && after != NULL, "allocate refusal snapshots");
    CHECK(api->serialize(before, state_size), "snapshot before the refusal");
    expect_state_rejection(api, state, state_size, reason,
        "the old state is refused under auto");
    CHECK(api->serialize(after, state_size) &&
        memcmp(before, after, state_size) == 0,
        "the refusal leaves the machine byte-identical");

    load_with_region_option(api, "U", rom, rom_size, RETRO_REGION_NTSC,
        "reload under U");
    written = snprintf(restored_line, sizeof(restored_line),
        "genewhip state-restored tick=%llu\n",
        (unsigned long long)state_tick(state, state_size));
    CHECK(written > 0 && (size_t)written < sizeof(restored_line),
        "bounded expected restore line");
    reset_log_capture();
    CHECK(api->unserialize(state, state_size), "the old state restores under U");
    CHECK(log_calls == 1u && strcmp(last_log, restored_line) == 0,
        "the restore reports the saved tick");
    begin_run_observation();
    api->run();
    CHECK(video_calls == 1u && callback_geometry_valid &&
        audio_observed_frames > 0u,
        "the restored game delivers a field and PCM");

    api->unload_game();
    api->deinit();
    free(after);
    free(before);
    free(state);
    free(rom);
    printf("PASS: region-option-state refused under auto reason=%s; restored under U\n",
        reason);
}

int main(int argc, char **argv)
{
    static const char *const mandatory_exports[] = {
        "retro_set_environment", "retro_set_video_refresh", "retro_set_audio_sample",
        "retro_set_audio_sample_batch", "retro_set_input_poll", "retro_set_input_state",
        "retro_init", "retro_deinit", "retro_api_version", "retro_get_system_info",
        "retro_get_system_av_info", "retro_set_controller_port_device", "retro_reset",
        "retro_run", "retro_serialize_size", "retro_serialize", "retro_unserialize",
        "retro_cheat_reset", "retro_cheat_set", "retro_load_game",
        "retro_load_game_special", "retro_unload_game", "retro_get_region",
        "retro_get_memory_data", "retro_get_memory_size"
    };
    void *library;
    size_t i;
    libretro_api api = {0};

    if (argc < 2 || argc > 7)
        CHECK(false, "usage: libretro_host MODE SHARED_OBJECT ROM [FIELDS SCHEDULE OUTPUT_DIR]");
    CHECK((strcmp(argv[1], "fixture-route") == 0 && argc == 7) ||
        (strcmp(argv[1], "region-notice") == 0 && argc == 6) ||
        ((strcmp(argv[1], "region-option") == 0 ||
            strcmp(argv[1], "region-option-state") == 0) && argc == 5) ||
        (strcmp(argv[1], "fixture-route") != 0 &&
            strcmp(argv[1], "region-notice") != 0 &&
            strcmp(argv[1], "region-option") != 0 &&
            strcmp(argv[1], "region-option-state") != 0 && argc == 4),
        "mode has the expected bounded arguments");
    library = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        const char *error = dlerror();
        fprintf(stderr, "FAIL: dlopen actual core: %s\n",
            error != NULL ? error : "unknown loader error");
        return 1;
    }
    for (i = 0; i < sizeof(mandatory_exports) / sizeof(mandatory_exports[0]); ++i)
        (void)required_symbol(library, mandatory_exports[i]);
    resolve_api(library, &api);

    if (strcmp(argv[1], "smoke") == 0)
        run_smoke(&api, argv[3]);
    else if (strcmp(argv[1], "contract") == 0)
        run_contract(&api, argv[3]);
    else if (strcmp(argv[1], "callbacks") == 0)
        run_callbacks(&api);
    else if (strcmp(argv[1], "pixels-stop") == 0)
        run_pixels_stop(&api);
    else if (strcmp(argv[1], "fixture-route") == 0)
        run_fixture_route(&api, argv[3], argv[4], argv[5], argv[6]);
    else if (strcmp(argv[1], "input-probe") == 0)
        run_input_probe(&api, argv[3]);
    else if (strcmp(argv[1], "save-memory") == 0)
        run_save_memory(&api, argv[3]);
    else if (strcmp(argv[1], "save-memory-smd") == 0)
        run_save_memory_smd(&api, argv[3]);
    else if (strcmp(argv[1], "state") == 0)
        run_state(&api, argv[3]);
    else if (strcmp(argv[1], "state-save-ram") == 0)
        run_state_save_ram(&api, argv[3]);
    else if (strcmp(argv[1], "state-audio") == 0)
        run_state_audio(&api, argv[3]);
    else if (strcmp(argv[1], "state-stop-frame") == 0)
        run_state_stop_frame(&api);
    else if (strcmp(argv[1], "mapper") == 0)
        run_mapper(&api, argv[3]);
    else if (strcmp(argv[1], "log-rejection") == 0)
        run_log_rejection(&api, argv[3]);
    else if (strcmp(argv[1], "region-notice") == 0)
        run_region_notice(&api, argv[3], argv[4], argv[5]);
    else if (strcmp(argv[1], "region-option") == 0)
        run_region_option(&api, argv[3], argv[4]);
    else if (strcmp(argv[1], "region-option-state") == 0)
        run_region_option_state(&api, argv[3], argv[4]);
    else if (strcmp(argv[1], "image-parity") == 0)
        run_image_parity(&api, argv[3]);
    else
        CHECK(false, "mode must be smoke, contract, callbacks, pixels-stop, fixture-route, input-probe, save-memory, save-memory-smd, state, state-save-ram, state-audio, state-stop-frame, mapper, log-rejection, region-notice, region-option, region-option-state or image-parity");

    CHECK(dlclose(library) == 0, "close actual shared object");
    return 0;
}
