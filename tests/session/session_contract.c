/* SPDX-License-Identifier: MIT
 * SDL-free session contract: field stepping, pause, reset, bounded ROM reads
 * and display sanitizing. The test ROM is authored here as machine words.
 */
#define _POSIX_C_SOURCE 200809L
#include "contract.h"
#include "rom_file.h"
#include "session.h"
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

static const gw_config CONFIG = {sizeof(gw_config), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
    GW_RESET_DETERMINISTIC_ZERO, 1, {GW_DEVICE_PAD3, GW_DEVICE_PAD3}, 0, 0, 0};

/* addq.l #1,d0 ; bra.s back to the addq: D0 counts completed loop passes. */
static void counter_rom(uint8_t *rom)
{
    rom_init(rom, 1024);
    rom[512] = 0x52; rom[513] = 0x80; /* addq.l #1,d0 */
    rom[514] = 0x60; rom[515] = 0xfc; /* bra.s -4 */
}

static void region_counter_rom(uint8_t *rom, const char declaration[3])
{
    counter_rom(rom);
    memcpy(rom + 0x1f0, declaration, 3);
}

static uint32_t d0(const gw_session *s)
{
    gw_diagnostic_record d = {0};
    d.struct_size = sizeof(d); d.version = GW_API_VERSION;
    CHECK(gw_get_diagnostics(s->machine, &d) == GW_OK, "diagnostics");
    return d.d[0];
}

static uint64_t machine_tick(const gw_session *s)
{
    gw_diagnostic_record d = {0};
    d.struct_size = sizeof(d); d.version = GW_API_VERSION;
    CHECK(gw_get_diagnostics(s->machine, &d) == GW_OK, "diagnostics");
    return d.tick;
}

static void stepping_and_pause(void)
{
    uint8_t rom[1024];
    gw_session s, control;
    gw_video_field field;
    const uint32_t *pixels = NULL;
    uint64_t before;
    counter_rom(rom);
    CHECK(gw_session_open(&s, &CONFIG, rom, sizeof(rom)) == 0, "open");
    CHECK(s.timing.profile == GW_PROFILE_VA3_NTSC_U && s.timing.ready &&
          s.timing.field_ticks == 896040, "session caches explicit U timing");
    CHECK(gw_session_field(&s, &field, &pixels) == (int)GW_ERROR_EMPTY, "no field before first step");
    CHECK(gw_session_step_field(&s) == 0, "step 1");
    CHECK(s.fields == 1 && s.tick >= GW_FIELD_TICKS && s.tick < 2 * GW_FIELD_TICKS, "one field target per step");
    CHECK(gw_session_field(&s, &field, &pixels) == 0 && field.sequence == 0, "field 0 published");
    CHECK(gw_session_step_field(&s) == 0, "step 2");
    CHECK(s.tick >= 2 * GW_FIELD_TICKS && s.tick < 3 * GW_FIELD_TICKS, "second target");
    CHECK(gw_session_field(&s, &field, &pixels) == 0 && field.sequence == 1, "field 1 published");

    gw_session_set_paused(&s, 1);
    before = machine_tick(&s);
    CHECK(gw_session_step_field(&s) == GW_SESSION_PAUSED, "paused step declined");
    CHECK(machine_tick(&s) == before && s.fields == 2, "paused session did not run the machine");
    gw_session_set_paused(&s, 0);
    CHECK(gw_session_step_field(&s) == 0 && s.fields == 3, "resumed step runs");

    /* Same ROM stepped without pausing reaches the same machine state. */
    CHECK(gw_session_open(&control, &CONFIG, rom, sizeof(rom)) == 0, "open control");
    for (int i = 0; i < 3; ++i) CHECK(gw_session_step_field(&control) == 0, "control step");
    CHECK(d0(&control) == d0(&s) && machine_tick(&control) == machine_tick(&s), "pause is not observable by the guest");
    gw_session_close(&control);
    gw_session_close(&s);
    CHECK(s.machine == NULL, "close clears the machine");
}

static void automatic_timing_and_replacement(void)
{
    static const char u_decl[3] = {'U', ' ', ' '};
    static const char j_decl[3] = {'J', ' ', ' '};
    static const char e_decl[3] = {'E', ' ', ' '};
    static const char bad_decl[3] = {'X', ' ', ' '};
    uint8_t u_rom[1024], j_rom[1024], e_rom[1024], bad_rom[1024];
    gw_config auto_config = CONFIG, explicit_u = CONFIG;
    gw_session active, independent, forced, replayed, japanese;
    gw_input_log log;
    const uint64_t u_period = UINT64_C(896040), e_period = UINT64_C(1070460);
    region_counter_rom(u_rom, u_decl);
    region_counter_rom(j_rom, j_decl);
    region_counter_rom(e_rom, e_decl);
    region_counter_rom(bad_rom, bad_decl);
    auto_config.profile = GW_PROFILE_AUTO;
    auto_config.audio_rate_hz = 48000;
    CHECK(gw_input_log_init(&log) == 0, "region log init");

    CHECK(gw_session_open(&active, &auto_config, u_rom, sizeof(u_rom)) == 0, "AUTO U open");
    CHECK(active.timing.profile == GW_PROFILE_VA3_NTSC_U &&
          active.timing.reason == GW_TIMING_REASON_DECLARATION && active.timing.field_ticks == u_period,
          "AUTO resolves U declaration");
    {
        uint64_t period = 0;
        CHECK(gw_session_field_period_ns(&active.timing, &period) == 0 &&
              period == UINT64_C(16688154), "U host period uses selected timing tuple");
    }
    CHECK(gw_session_attach_log(&active, &log, GW_SESSION_RECORD) == 0, "attach region log");
    gw_session_set_input(&active, 0, GW_BUTTON_A);
    CHECK(gw_session_step_field(&active) == 0 && log.count == 1 && log.entries[0].tick == u_period,
          "U host input uses selected field target");
    CHECK(gw_session_reset(&active) == 0 && log.count == 2 && log.entries[1].tick == 2 * u_period,
          "U reset uses selected next target");

    CHECK(gw_session_replace_rom(&active, e_rom, sizeof(e_rom)) == 0, "AUTO U to E replacement");
    CHECK(active.timing.profile == GW_PROFILE_VA3_PAL_E &&
          active.timing.reason == GW_TIMING_REASON_DECLARATION && active.timing.field_ticks == e_period,
          "replacement publishes selected E timing with machine");
    {
        uint64_t period = 0;
        CHECK(gw_session_field_period_ns(&active.timing, &period) == 0 &&
              period == UINT64_C(20120133), "E replacement refreshes host period");
    }
    CHECK(active.fields == 0 && active.tick == 0 && active.next_target == e_period && log.count == 0,
          "successful replacement resets counters and record log on E grid");
    gw_session_set_input(&active, 0, GW_BUTTON_B);
    CHECK(gw_session_step_field(&active) == 0 && active.tick >= e_period &&
          active.next_target == 2 * e_period && active.fields == 1 && active.audio_total_frames > 0 &&
          log.count == 1 && log.entries[0].tick == e_period,
          "E first target and host input use selected period");
    CHECK(gw_session_reset(&active) == 0 && log.count == 2 &&
          log.entries[1].kind == GW_LOG_RESET && log.entries[1].tick == 2 * e_period,
          "E reset is recorded at the selected next target");
    CHECK(gw_session_step_field(&active) == 0 && active.fields == 2 &&
          active.next_target == 3 * e_period, "E second target follows selected cadence");
    CHECK(gw_session_open(&replayed, &auto_config, e_rom, sizeof(e_rom)) == 0 &&
          gw_session_attach_log(&replayed, &log, GW_SESSION_REPLAY) == 0,
          "open E replay session");
    CHECK(gw_session_step_field(&replayed) == 0 && gw_session_step_field(&replayed) == 0 &&
          replayed.fields == active.fields && replayed.resets == active.resets &&
          replayed.tick == active.tick && d0(&replayed) == d0(&active) &&
          replayed.audio_total_frames == active.audio_total_frames,
          "E input and reset replay match counters, machine and audio");
    gw_session_close(&replayed);
    {
        gw_machine *old_machine = active.machine;
        uint64_t old_tick = active.tick, old_target = active.next_target;
        uint64_t old_audio = active.audio_total_frames, old_fields = active.fields;
        CHECK(gw_session_replace_rom(&active, bad_rom, sizeof(bad_rom)) == (int)GW_ERROR_ROM,
              "malformed replacement is rejected");
        CHECK(active.machine == old_machine && active.tick == old_tick && active.next_target == old_target &&
              active.audio_total_frames == old_audio && active.fields == old_fields &&
              active.timing.profile == GW_PROFILE_VA3_PAL_E && active.timing.field_ticks == e_period,
              "rejected replacement preserves machine timing, target, fields and audio");
        {
            uint64_t period = 0;
            CHECK(gw_session_field_period_ns(&active.timing, &period) == 0 &&
                  period == UINT64_C(20120133), "rejected replacement preserves the host period");
        }
        CHECK(active.load_result.reason == GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED,
              "rejected replacement keeps typed region refusal");
    }
    CHECK(gw_session_step_field(&active) == 0 && active.next_target == 4 * e_period,
          "E continues on preserved target after rejection");
    CHECK(gw_session_replace_rom(&active, u_rom, sizeof(u_rom)) == 0 &&
          active.timing.profile == GW_PROFILE_VA3_NTSC_U && active.timing.field_ticks == u_period &&
          active.fields == 0 && active.tick == 0 && active.next_target == u_period &&
          active.audio_total_frames == 0 && log.count == 0,
          "AUTO E to U replacement resets state and adopts U timing");
    {
        uint64_t period = 0;
        CHECK(gw_session_field_period_ns(&active.timing, &period) == 0 &&
              period == UINT64_C(16688154), "U replacement restores NTSC host period");
    }
    CHECK(gw_session_step_field(&active) == 0 && active.fields == 1 &&
          active.next_target == 2 * u_period && active.audio_total_frames > 0,
          "U first target and audio counter use the reselected period");

    CHECK(gw_session_open(&independent, &auto_config, u_rom, sizeof(u_rom)) == 0 &&
          independent.timing.field_ticks == u_period, "independent U session keeps its timing");
    CHECK(gw_session_step_field(&independent) == 0 && independent.next_target == 2 * u_period,
          "independent session steps on U grid");

    explicit_u.profile = GW_PROFILE_VA3_NTSC_U;
    CHECK(gw_session_open(&forced, &explicit_u, e_rom, sizeof(e_rom)) == 0 &&
          forced.timing.profile == GW_PROFILE_VA3_NTSC_U &&
          forced.timing.reason == GW_TIMING_REASON_EXPLICIT &&
          (forced.load_result.flags & GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED),
          "explicit U on E preserves admission notice");
    CHECK(gw_session_replace_rom(&forced, e_rom, sizeof(e_rom)) == 0 &&
          forced.timing.profile == GW_PROFILE_VA3_NTSC_U &&
          forced.timing.reason == GW_TIMING_REASON_EXPLICIT,
          "explicit override survives replacement");
    {
        uint64_t period = 0;
        CHECK(gw_session_field_period_ns(&forced.timing, &period) == 0 &&
              period == UINT64_C(16688154), "forced U keeps its NTSC host period");
    }

    CHECK(gw_session_open(&japanese, &auto_config, j_rom, sizeof(j_rom)) == 0 &&
          japanese.timing.profile == GW_PROFILE_VA3_NTSC_J &&
          japanese.timing.reason == GW_TIMING_REASON_DECLARATION && japanese.timing.field_ticks == u_period,
          "AUTO selects the J twin on the NTSC cadence");
    {
        uint64_t period = 0;
        CHECK(gw_session_field_period_ns(&japanese.timing, &period) == 0 &&
              period == UINT64_C(16688154), "J host period uses selected timing tuple");
    }
    gw_session_close(&japanese);

    gw_session_close(&forced);
    gw_session_close(&independent);
    gw_session_close(&active);
    CHECK(gw_session_open(&active, &auto_config, u_rom, sizeof(u_rom)) == 0 &&
          active.timing.profile == GW_PROFILE_VA3_NTSC_U && active.fields == 0 &&
          active.next_target == u_period, "fresh reopen starts with resolved U timing");
    gw_session_close(&active);
    gw_input_log_free(&log);
}

static void reset_behavior(void)
{
    uint8_t rom[1024];
    gw_session s, control;
    gw_video_field field;
    const uint32_t *pixels = NULL;
    uint32_t after_one, after_two, control_two;
    counter_rom(rom);
    CHECK(gw_session_open(&s, &CONFIG, rom, sizeof(rom)) == 0, "open");
    CHECK(gw_session_open(&control, &CONFIG, rom, sizeof(rom)) == 0, "open control");
    CHECK(gw_session_step_field(&s) == 0 && gw_session_step_field(&control) == 0, "first fields");
    after_one = d0(&s);
    CHECK(after_one > 1000, "guest counted during the first field");
    CHECK(gw_session_reset(&s) == 0 && s.resets == 1, "reset request accepted");
    CHECK(gw_session_step_field(&s) == 0 && gw_session_step_field(&control) == 0, "second fields");
    after_two = d0(&s);
    control_two = d0(&control);
    CHECK(control_two > after_one + after_one / 2, "control keeps counting");
    CHECK(after_two < after_one + after_one / 2, "reset zeroed the guest counter at the current tick");
    CHECK(gw_session_field(&s, &field, &pixels) == 0 && field.sequence == 1, "next field still publishes after reset");
    gw_session_close(&control);
    gw_session_close(&s);
}

static void field_period_and_guest_clock_independence(void)
{
    static const char e_decl[3] = {'E', ' ', ' '};
    uint8_t rom[1024];
    gw_config config = CONFIG;
    gw_session s;
    gw_timing_info invalid = {0};
    uint64_t period = UINT64_C(77), host_deadline = UINT64_C(1000);
    region_counter_rom(rom, e_decl);
    config.profile = GW_PROFILE_AUTO;
    CHECK(gw_session_open(&s, &config, rom, sizeof(rom)) == 0, "open E for host period test");
    CHECK(gw_session_field_period_ns(&s.timing, &period) == 0 &&
          period == UINT64_C(20120133), "E period uses exact integer floor conversion");
    CHECK(gw_session_field_period_ns(&invalid, &period) != 0 && period == UINT64_C(20120133),
          "unready timing is rejected without overwriting output");
    invalid.ready = 1;
    invalid.field_ticks = 1;
    CHECK(gw_session_field_period_ns(&invalid, &period) != 0 && period == UINT64_C(20120133),
          "zero selected clock is rejected without overwriting output");
    invalid.master_hz = UINT64_MAX;
    CHECK(gw_session_field_period_ns(&invalid, &period) != 0 && period == UINT64_C(20120133),
          "sub-nanosecond period is rejected without overwriting output");
    for (int i = 0; i < 3; ++i) {
        host_deadline += period;
        if (i == 0) host_deadline += UINT64_C(900000000); /* Host lateness does not enter the core. */
        CHECK(gw_session_step_field(&s) == 0, "E field step ignores host deadline");
        CHECK(s.next_target == (uint64_t)(i + 2) * UINT64_C(1070460),
              "guest target advances only by selected field ticks");
    }
    CHECK(host_deadline > period * 3 && s.tick >= UINT64_C(3211380),
          "host deadline and emulated tick remain independent clocks");
    gw_session_close(&s);
}

static void invalid_open(void)
{
    uint8_t rom[1024];
    gw_session s;
    counter_rom(rom);
    rom[7] = 0x01; /* odd reset PC */
    CHECK(gw_session_open(&s, &CONFIG, rom, sizeof(rom)) == (int)GW_ERROR_ROM, "odd reset PC rejected");
    CHECK(s.machine == NULL, "failed open holds no machine");
}

/* A config-stage VERSION is the one classify failure that leaves the result
 * unchanged. The session must still store a typed failure (stage config, status
 * VERSION, reason none) so a rejected open never reports GW_OK. */
static void config_version_open(void)
{
    uint8_t rom[1024];
    gw_session s;
    gw_load_result r;
    gw_config bad;
    counter_rom(rom);

    bad = CONFIG;
    bad.version = GW_API_VERSION + 1;
    CHECK(gw_session_open(&s, &bad, rom, sizeof(rom)) == (int)GW_ERROR_VERSION,
          "wrong config version rejected");
    CHECK(s.machine == NULL, "config-version open holds no machine");
    CHECK(gw_session_load_result(&s, &r) == 0, "load result copy");
    CHECK(r.status == GW_ERROR_VERSION && r.stage == GW_LOAD_STAGE_CONFIG &&
          r.reason == GW_LOAD_REASON_NONE, "config VERSION stored as typed failure");
    CHECK(r.status != GW_OK, "config-version open never reports GW_OK");

    bad = CONFIG;
    bad.struct_size = sizeof(bad) + 1;
    CHECK(gw_session_open(&s, &bad, rom, sizeof(rom)) == (int)GW_ERROR_VERSION,
          "wrong config size rejected");
    CHECK(gw_session_load_result(&s, &r) == 0, "load result copy after size mismatch");
    CHECK(r.status == GW_ERROR_VERSION && r.stage == GW_LOAD_STAGE_CONFIG &&
          r.reason == GW_LOAD_REASON_NONE, "config size VERSION stored as typed failure");

    /* The replacement path shares the same classify seam. */
    CHECK(gw_session_open(&s, &CONFIG, rom, sizeof(rom)) == 0, "open valid baseline");
    s.config.version = GW_API_VERSION + 1;
    CHECK(gw_session_replace_rom(&s, rom, sizeof(rom)) == (int)GW_ERROR_VERSION,
          "replacement with a wrong config version rejected");
    CHECK(gw_session_load_result(&s, &r) == 0, "load result copy after replacement failure");
    CHECK(r.status == GW_ERROR_VERSION && r.stage == GW_LOAD_STAGE_CONFIG &&
          r.reason == GW_LOAD_REASON_NONE && r.status != GW_OK,
          "replacement config VERSION stored as typed failure");
    CHECK(s.machine != NULL, "failed replacement keeps the current machine");
    gw_session_close(&s);
}

static void write_file(const char *path, size_t size)
{
    FILE *f = fopen(path, "wb");
    static const uint8_t zero[4096];
    CHECK(f != NULL, "create temp file");
    for (size_t done = 0; done < size;) {
        size_t n = size - done < sizeof(zero) ? size - done : sizeof(zero);
        CHECK(fwrite(zero, 1, n, f) == n, "write temp file");
        done += n;
    }
    CHECK(fclose(f) == 0, "close temp file");
}

static void rom_files(void)
{
    static uint8_t buffer[GW_MAX_ROM_SIZE];
    const char *dir = "session_contract_files"; /* Under the ctest working directory. */
    char path[128], out[16];
    const char *reason = NULL;
    size_t size = 0;
    CHECK(mkdir(dir, 0700) == 0 || errno == EEXIST, "temp dir");

    snprintf(path, sizeof(path), "%s/ok.bin", dir);
    write_file(path, 1024);
    CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) == 0 && size == 1024, "regular file read");

    snprintf(path, sizeof(path), "%s/absent.bin", dir);
    CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) != 0 && !strcmp(reason, "missing"), "missing");

    CHECK(gw_read_rom_file(dir, buffer, sizeof(buffer), &size, &reason) != 0 && !strcmp(reason, "not-regular-file"),
        "directory");

    snprintf(path, sizeof(path), "%s/big.bin", dir);
    write_file(path, (size_t)GW_MAX_ROM_SIZE + 2);
    memset(buffer, 0xa5, sizeof(buffer));
    CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) != 0 && !strcmp(reason, "too-large"), "too large");
    CHECK(buffer[0] == 0xa5 && buffer[sizeof(buffer) - 1] == 0xa5, "oversized file was not read into the buffer");
    CHECK(remove(path) == 0, "remove big");

    snprintf(path, sizeof(path), "%s/odd.bin", dir);
    write_file(path, 1025);
    CHECK(gw_read_rom_file(path, buffer, sizeof(buffer), &size, &reason) == 0 && size == 1025,
        "odd size is no longer a host pre-reject");
    CHECK(remove(path) == 0, "remove odd");
    snprintf(path, sizeof(path), "%s/ok.bin", dir);
    CHECK(remove(path) == 0 && rmdir(dir) == 0, "cleanup");

    gw_sanitize_display("a\x1b[2J\x07z\xc3\xa9", out, sizeof(out));
    CHECK(!strcmp(out, "a?[2J?z??"), "control, escape and non-ASCII bytes replaced");
    gw_sanitize_display("some/dir/name.bin", out, sizeof(out));
    CHECK(!strcmp(out, "name.bin"), "directories are dropped");
    gw_sanitize_display("0123456789abcdefghij", out, 8);
    CHECK(!strcmp(out, "0123456"), "output truncated and terminated");
}

/* addq.w #1,(0xFF0000).l ; mulu d1,d0 (unsupported: sticky stop). RAM word counts boots. */
static void stop_rom(uint8_t *rom)
{
    rom_init(rom, 1024);
    rom[512] = 0x52; rom[513] = 0x79; rom[514] = 0x00; rom[515] = 0xff; rom[516] = 0x00; rom[517] = 0x00;
    rom[518] = 0xc0; rom[519] = 0xc1;
}

static uint16_t boot_count(const gw_session *s)
{
    uint8_t word[2];
    CHECK(gw_peek_memory(s->machine, 0xff0000u, word, 2) == GW_OK, "peek counter");
    return (uint16_t)(word[0] << 8 | word[1]);
}

/* A reset requested after an unsupported stop replays identically (review CR-02). */
static void reset_after_unsupported_stop(void)
{
    uint8_t rom[1024];
    gw_session live, replayed;
    gw_input_log log;
    CHECK(gw_input_log_init(&log) == 0, "log init");
    stop_rom(rom);
    CHECK(gw_session_open(&live, &CONFIG, rom, sizeof(rom)) == 0, "open live");
    CHECK(gw_session_attach_log(&live, &log, GW_SESSION_RECORD) == 0, "record");
    gw_session_set_input(&live, 0, 0x41); /* a pad entry at the stopping step's target */
    CHECK(gw_session_step_field(&live) == 0, "step to the stop");
    CHECK(gw_session_unsupported_stop(&live) && boot_count(&live) == 1, "stopped after one boot");
    CHECK(live.tick < GW_FIELD_TICKS, "stop lands before the step target");
    CHECK(gw_session_reset(&live) == 0, "reset after stop");
    CHECK(!gw_session_unsupported_stop(&live), "reset clears the stop");
    for (int i = 0; i < 3; ++i) CHECK(gw_session_step_field(&live) == 0, "step after reset");
    CHECK(gw_session_unsupported_stop(&live) && boot_count(&live) == 2, "second boot stopped again");
    CHECK(gw_session_reset(&live) == 0 && gw_session_step_field(&live) == 0, "second reset and step");
    CHECK(!live.log_overflow && log.count == 3, "pad and two resets recorded");

    CHECK(gw_session_open(&replayed, &CONFIG, rom, sizeof(rom)) == 0, "open replay");
    CHECK(gw_session_attach_log(&replayed, &log, GW_SESSION_REPLAY) == 0, "replay");
    for (int i = 0; i < 5; ++i) CHECK(gw_session_step_field(&replayed) == 0, "replay step");
    CHECK(replayed.fields == live.fields && replayed.resets == live.resets, "replay counters");
    CHECK(boot_count(&replayed) == boot_count(&live) && boot_count(&live) == 3, "replay reached the same boot count");
    CHECK(replayed.tick == live.tick && replayed.stop_reason == live.stop_reason, "replay stop state matches");
    gw_session_close(&live);
    gw_session_close(&replayed);
    gw_input_log_free(&log);
}

int main(void)
{
    reset_after_unsupported_stop();
    stepping_and_pause();
    automatic_timing_and_replacement();
    field_period_and_guest_clock_independence();
    reset_behavior();
    invalid_open();
    config_version_open();
    rom_files();
    puts("PASS: session_contract");
    return 0;
}
