/* SPDX-License-Identifier: MIT */
#include "internal.h"
#include <stdlib.h>

/* The only core allocation sites. Counting is per-instance, never global. */
static void *core_allocate(gw_machine *owner, size_t size)
{
#ifdef GW_TEST_HOOKS
    if (owner && owner->fail_next_rom_allocation) {
        owner->fail_next_rom_allocation = 0;
        return NULL;
    }
#endif
    void *p = malloc(size);
#ifdef GW_TEST_HOOKS
    if (p && owner) {
        ++owner->allocations;
        owner->owned_bytes_current += size;
        if (owner->owned_bytes_current > owner->owned_bytes_peak)
            owner->owned_bytes_peak = owner->owned_bytes_current;
    }
#else
    (void)owner;
#endif
    return p;
}
static void core_free(gw_machine *owner, void *p, size_t size)
{
#ifdef GW_TEST_HOOKS
    if (p && owner) owner->owned_bytes_current -= size;
#else
    (void)owner;
    (void)size;
#endif
    free(p);
}

#ifdef GW_TEST_HOOKS
/* Private test link seam: not declared or installed as public API. */
uint64_t gw_test_allocation_count(const gw_machine *m) { return m->allocations; }
size_t gw_test_owned_bytes_current(const gw_machine *m) { return m ? m->owned_bytes_current : 0; }
size_t gw_test_owned_bytes_peak(const gw_machine *m) { return m ? m->owned_bytes_peak : 0; }
void gw_test_fail_next_rom_allocation(gw_machine *m) { if (m) m->fail_next_rom_allocation = 1; }
#endif

uint32_t gw_api_version(void) { return GW_API_VERSION; }

/* FNV-1a 64 over the exact copied ROM bytes. Binds a save to its cartridge
 * without reading a path, clock or environment. */
static uint64_t rom_digest(const uint8_t *bytes, size_t size)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i) {
        hash ^= bytes[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static int reset_stack_frame_in_work_ram(uint32_t sp)
{
    /* A7 is 32 bits, but the MC68000 presents only A23..A0 to the bus.
     * The six-byte initial exception frame is written below the reset A7. */
    uint32_t frame = (sp - UINT32_C(6)) & UINT32_C(0xffffff);
    return frame >= UINT32_C(0xe00000) && frame <= UINT32_C(0xfffffa);
}

gw_status gw_create(const gw_config *config, gw_machine **out)
{
    gw_machine *m;
    if (!config || !out) return GW_ERROR_ARGUMENT;
    if (config->struct_size != sizeof(*config) || config->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (config->profile != GW_PROFILE_VA3_NTSC_U) return GW_ERROR_PROFILE;
    if (config->save_profile != GW_SAVE_PROFILE_NONE &&
        config->save_profile != GW_SAVE_PROFILE_SRAM_8K_16BIT) return GW_ERROR_PROFILE;
    if (config->mapper_profile != GW_MAPPER_PROFILE_NONE &&
        config->mapper_profile != GW_MAPPER_PROFILE_SEGA_512K_8BANK) return GW_ERROR_PROFILE;
    if (config->reset_policy != GW_RESET_DETERMINISTIC_ZERO) return GW_ERROR_UNSUPPORTED;
    if (config->diagnostics > 1) return GW_ERROR_ARGUMENT;
    if (config->audio_rate_hz != 0 && (config->audio_rate_hz < GW_AUDIO_MIN_RATE_HZ ||
        config->audio_rate_hz > GW_AUDIO_MAX_RATE_HZ)) return GW_ERROR_ARGUMENT;
    for (unsigned i = 0; i < 2; ++i)
        if (config->port_device[i] != GW_DEVICE_NONE && config->port_device[i] != GW_DEVICE_PAD3)
            return GW_ERROR_UNSUPPORTED;
    m = core_allocate(NULL, sizeof(*m));
    if (!m) return GW_ERROR_MEMORY;
    memset(m, 0, sizeof(*m));
    m->config = *config;
    m->save_profile = config->save_profile;
    m->mapper_profile = config->mapper_profile;
    m->diagnostic_capacity = config->diagnostics ? GW_DIAGNOSTIC_CAPACITY : 0;
    gw_audio_cold_init(&m->audio, config->audio_rate_hz);
    gw_psg_cold_init(m);
    gw_ym2612_cold_init(m);
    gw_z80_cold_init(&m->z80);
#ifdef GW_TEST_HOOKS
    m->allocations = 1;
    m->owned_bytes_current = sizeof(*m);
    m->owned_bytes_peak = sizeof(*m);
#endif
    *out = m;
    return GW_OK;
}

void gw_destroy(gw_machine *m)
{
    if (!m) return;
    core_free(m, m->rom, m->rom_size);
    core_free(m, m, sizeof(*m));
}

gw_status gw_load_rom(gw_machine *m, const void *bytes, size_t size)
{
    const uint8_t *input = bytes;
    uint8_t *copy;
    uint32_t sp, pc;
    if (!m || !input) return GW_ERROR_ARGUMENT;
    if (size < GW_MIN_ROM_SIZE || size > GW_MAX_ROM_SIZE || (size & 1u)) return GW_ERROR_ROM;
    sp = gw_be32(input);
    pc = gw_be32(input + 4);
    if ((sp & 1u) || sp < UINT32_C(0xe00006) || !reset_stack_frame_in_work_ram(sp) ||
        (pc & 1u) || pc < 512 || pc > size - 2) return GW_ERROR_ROM;
    /* The Sega mapper profile accepts exactly 1, 2 or 4 MiB power-of-two
     * images (2, 4 or 8 pages). Every other size is rejected before allocation,
     * so a failed replacement leaves the machine unchanged. */
    if (m->mapper_profile == GW_MAPPER_PROFILE_SEGA_512K_8BANK &&
        size != UINT32_C(0x100000) && size != UINT32_C(0x200000) &&
        size != UINT32_C(0x400000)) return GW_ERROR_ROM;
    copy = core_allocate(m, size);
    if (!copy) return GW_ERROR_MEMORY;
    memcpy(copy, input, size);
    core_free(m, m->rom, m->rom_size);
    m->rom = copy;
    m->rom_size = size;
    m->rom_digest = rom_digest(copy, size);
    memset(m->save, 0, sizeof(m->save));
    m->save_enabled = 0;
    return gw_cold_init(m);
}

gw_status gw_cold_init(gw_machine *m)
{
    if (!m) return GW_ERROR_ARGUMENT;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    /* Deterministic power-on bank latch: slot N shows page N masked by the
     * loaded page count (so a 4 MiB image boots linear), and slot 0 is fixed to
     * page 0. The cartridge latch survives console/guest reset. */
    if (m->mapper_profile == GW_MAPPER_PROFILE_SEGA_512K_8BANK) {
        uint32_t page_count = (uint32_t)(m->rom_size / GW_MAPPER_PAGE_SIZE);
        uint32_t page_mask = page_count ? page_count - 1u : 0u;
        for (uint32_t i = 0; i < GW_MAPPER_SLOTS; ++i)
            m->mapper_bank[i] = (uint8_t)(i & page_mask);
        m->mapper_bank[0] = 0;
    } else {
        memset(m->mapper_bank, 0, sizeof(m->mapper_bank));
    }
    memset(m->ram, 0, sizeof(m->ram));
    m->tick = 0;
    m->event_count = 0;
    /* Battery-backed save bytes and the ROM digest survive cold init; only the
     * bus enable latch clears. */
    m->save_enabled = 0;
    gw_diagnostics_clear(m);
    gw_audio_cold_init(&m->audio, m->config.audio_rate_hz);
    gw_psg_cold_init(m);
    gw_ym2612_cold_init(m);
    gw_z80_cold_init(&m->z80);
    gw_vdp_cold_init(m);
    gw_io_cold_init(m);
    gw_cpu_reset(m);
    return GW_OK;
}

static void console_reset(gw_machine *m)
{
    gw_vdp_console_reset(m);
    gw_io_console_reset(m); /* Latches clear; held buttons and queued events stay. */
    gw_psg_console_reset(m); /* Model choice: PSG registers and phase are retained. */
    gw_z80_sync(m, m->tick);
    gw_ym2612_console_reset(m);
    gw_z80_console_reset(&m->z80);
    m->z80.next_cycle_tick = m->tick;
    gw_cpu_reset(m);
}

gw_status gw_console_reset(gw_machine *m)
{
    if (!m) return GW_ERROR_ARGUMENT;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    if (m->tick > GW_MAX_TARGET_TICK) return GW_ERROR_TIME;
    console_reset(m);
    return GW_OK;
}

gw_status gw_schedule_event(gw_machine *m, const gw_event *event)
{
    size_t at;
    if (!m || !event) return GW_ERROR_ARGUMENT;
    if (event->struct_size != sizeof(*event) || event->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    if (event->reserved) return GW_ERROR_ARGUMENT;
    if (event->type == GW_EVENT_CONSOLE_RESET) {
        if (event->port || event->mask) return GW_ERROR_ARGUMENT;
    } else if (event->type == GW_EVENT_PAD_STATE) {
        /* Everything is validated before the queue is touched. */
        if (event->port >= 2 || (event->mask & ~(uint32_t)GW_BUTTON_MASK_PAD3)) return GW_ERROR_ARGUMENT;
        if (m->config.port_device[event->port] != GW_DEVICE_PAD3) return GW_ERROR_UNSUPPORTED;
    } else {
        return GW_ERROR_UNSUPPORTED;
    }
    if (event->tick < m->tick || event->tick > GW_MAX_TARGET_TICK) return GW_ERROR_TIME;
    if (m->event_count == GW_EVENT_CAPACITY) return GW_ERROR_CAPACITY;
    at = m->event_count++;
    while (at && m->events[at - 1].tick > event->tick) {
        m->events[at] = m->events[at - 1];
        --at;
    }
    m->events[at] = *event;
    return GW_OK;
}

/* Instruction-boundary application: pad events update held buttons (the same
 * rule the bus applies at I/O reads), resets reset the console, both in
 * (tick, insertion) order. */
static void apply_events(gw_machine *m)
{
    for (;;) {
        gw_io_advance(m, m->tick);
        if (!m->event_count || m->events[0].tick > m->tick) break;
        --m->event_count;
        memmove(m->events, m->events + 1, m->event_count * sizeof(m->events[0]));
        console_reset(m);
    }
}

gw_status gw_run_until(gw_machine *m, uint64_t target, gw_run_result *result)
{
    int field_stop = 0;
    if (!m || !result) return GW_ERROR_ARGUMENT;
    if (result->struct_size != sizeof(*result) || result->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    if (target < m->tick || target > GW_MAX_TARGET_TICK) return GW_ERROR_TIME;
    if (result->flags & ~GW_RUN_CONTINUE_PAST_FIELD) return GW_ERROR_ARGUMENT;
    m->video.fields_this_run = 0;
    for (;;) {
        if (gw_stop_is_unsupported(m->cpu.stop_reason)) break;
        apply_events(m);
        gw_vdp_advance(m, m->tick);
        if (gw_stop_is_unsupported(m->cpu.stop_reason)) break;
        if (m->video.fields_this_run && !(result->flags & GW_RUN_CONTINUE_PAST_FIELD)) {
            field_stop = 1;
            break;
        }
        if (m->tick >= target) break;
        if (m->cpu.stop_reason == GW_STOP_CPU_STOPPED) {
            /* STOP (MC68000UM): an interrupt above the mask resumes after the STOP
             * instruction. Otherwise time advances to the next queued event or the target;
             * when a wake or a field stop is possible the step ends at the next line
             * boundary (or the scheduled VINT), so devices and fields stay current. */
            int level = gw_vdp_irq_level(m);
            unsigned mask = (m->cpu.sr >> 8) & 7u;
            if (level > (int)mask) {
                m->cpu.stop_reason = GW_STOP_TARGET;
                (void)gw_cpu_accept_interrupt(m, level);
            } else {
                uint64_t next = target;
                int wakeable = ((m->vdp.reg[1] & 0x20u) && mask < 6u) ||
                               ((m->vdp.reg[0] & 0x10u) && mask < 4u);
                if (m->event_count && m->events[0].tick < next) next = m->events[0].tick;
                if (wakeable || !(result->flags & GW_RUN_CONTINUE_PAST_FIELD)) {
                    if (m->video.next_line_tick < next) next = m->video.next_line_tick;
                    if (m->vdp.vint_scheduled && m->vdp.vint_tick > m->tick &&
                        m->vdp.vint_tick < next) next = m->vdp.vint_tick;
                }
                m->tick = next;
                apply_events(m);
            }
        } else {
            /* Pending interrupts are recognized only between instructions, and only when
             * the level exceeds the SR mask. Entry replaces the instruction fetch. */
            int level = gw_vdp_irq_level(m);
            if (level > (int)((m->cpu.sr >> 8) & 7u)) {
                (void)gw_cpu_accept_interrupt(m, level);
            } else {
                gw_cpu_step(m);
                if (m->config.diagnostics) gw_diagnostics_record(m);
            }
        }
    }
    if (m->video.fields_this_run > 1) {
        uint64_t extra = m->video.fields_this_run - 1;
        m->video.dropped = m->video.dropped > UINT64_MAX - extra ? UINT64_MAX : m->video.dropped + extra;
    }
    gw_z80_sync(m, m->tick);
    gw_audio_sync(m, m->tick);
    result->requested_tick = target;
    result->actual_tick = m->tick;
    result->overshoot_ticks = m->tick > target ? m->tick - target : 0;
    if (field_stop) {
        uint64_t end = m->video.front_sequence * GW_FIELD_TICKS +
                       (uint64_t)GW_ACTIVE_LINES * GW_LINE_TICKS;
        result->overshoot_ticks = m->tick - end;
    }
    result->stop_reason = field_stop ? GW_STOP_FIELD_COMPLETE : m->cpu.stop_reason;
    result->instruction_address = m->cpu.instruction_address;
    result->opcode = m->cpu.opcode;
    result->fault_address = m->cpu.fault_address;
    return GW_OK;
}


gw_status gw_get_video_field(const gw_machine *m, gw_video_field *field, const uint32_t **pixels)
{
    const gw_video_out *o;
    if (!m || !field || !pixels) return GW_ERROR_ARGUMENT;
    if (field->struct_size != sizeof(*field) || field->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    o = &m->video;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    if (!o->has_field) return GW_ERROR_EMPTY;
    field->pixel_format = GW_PIXEL_XRGB8888;
    field->width = o->front_width;
    field->height = GW_ACTIVE_LINES;
    field->pitch_bytes = GW_VDP_MAX_WIDTH * (uint32_t)sizeof(uint32_t);
    field->start_tick = o->front_sequence * GW_FIELD_TICKS;
    field->end_tick = field->start_tick + (uint64_t)GW_ACTIVE_LINES * GW_LINE_TICKS;
    field->sequence = o->front_sequence;
    field->dropped = o->dropped;
    field->flags = 0;
    memset(field->reserved, 0, sizeof(field->reserved));
    *pixels = &o->buffers[o->back ^ 1u][0][0];
    return GW_OK;
}

gw_status gw_get_save_info(const gw_machine *m, gw_save_info *info)
{
    if (!m || !info) return GW_ERROR_ARGUMENT;
    if (info->struct_size != sizeof(*info) || info->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    if (m->save_profile == GW_SAVE_PROFILE_NONE) return GW_ERROR_UNSUPPORTED;
    info->profile = m->save_profile;
    info->size = GW_SAVE_SIZE_8K;
    info->rom_size = (uint32_t)m->rom_size;
    info->reserved = 0;
    info->rom_digest = m->rom_digest;
    return GW_OK;
}

gw_status gw_get_save_size(const gw_machine *m, uint32_t *size)
{
    if (!m || !size) return GW_ERROR_ARGUMENT;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    if (m->save_profile == GW_SAVE_PROFILE_NONE) return GW_ERROR_UNSUPPORTED;
    *size = GW_SAVE_SIZE_8K;
    return GW_OK;
}

gw_status gw_get_save_data(const gw_machine *m, void *output, size_t capacity)
{
    if (!m || !output) return GW_ERROR_ARGUMENT;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    if (m->save_profile == GW_SAVE_PROFILE_NONE) return GW_ERROR_UNSUPPORTED;
    if (capacity < GW_SAVE_SIZE_8K) return GW_ERROR_CAPACITY;
    memcpy(output, m->save, GW_SAVE_SIZE_8K);
    return GW_OK;
}

gw_status gw_set_save_data(gw_machine *m, const gw_save_info *info,
    const void *bytes, size_t size)
{
    if (!m || !info || !bytes) return GW_ERROR_ARGUMENT;
    if (info->struct_size != sizeof(*info) || info->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    if (m->save_profile == GW_SAVE_PROFILE_NONE) return GW_ERROR_UNSUPPORTED;
    if (info->reserved) return GW_ERROR_ARGUMENT;
    /* Whole-identity validation precedes the only mutation. */
    if (info->profile != m->save_profile || info->size != GW_SAVE_SIZE_8K ||
        info->rom_size != (uint32_t)m->rom_size || info->rom_digest != m->rom_digest ||
        size != GW_SAVE_SIZE_8K)
        return GW_ERROR_SAVE;
    memcpy(m->save, bytes, GW_SAVE_SIZE_8K);
    return GW_OK;
}
