/* SPDX-License-Identifier: MIT */
#include "internal.h"
#include "image.h"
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
 * without reading a path, clock or environment. The loop lives in image.c so
 * the raw and image paths cannot drift. */
static uint64_t rom_digest(const uint8_t *bytes, size_t size)
{
    return gw_image_digest(bytes, size);
}

static int reset_stack_frame_in_work_ram(uint32_t sp)
{
    /* A7 is 32 bits, but the MC68000 presents only A23..A0 to the bus.
     * The six-byte initial exception frame is written below the reset A7. */
    uint32_t frame = (sp - UINT32_C(6)) & UINT32_C(0xffffff);
    return frame >= UINT32_C(0xe00000) && frame <= UINT32_C(0xfffffa);
}

/* Shared cartridge gate predicates. The raw and decoded-SMD paths call these
 * in the same order, so the two cannot drift and the two vector reasons stay
 * separately reachable. */
static int stack_vector_valid(uint32_t sp)
{
    return !(sp & 1u) && sp >= UINT32_C(0xe00006) &&
        reset_stack_frame_in_work_ram(sp);
}

static int reset_vector_valid(uint32_t pc, size_t size)
{
    return !(pc & 1u) && pc >= 512 && (uint64_t)pc <= (uint64_t)size - 2;
}

static int mapper_size_supported(uint32_t profile, size_t size)
{
    if (profile != GW_MAPPER_PROFILE_SEGA_512K_8BANK) return 1;
    return size == UINT32_C(0x100000) || size == UINT32_C(0x200000) ||
        size == UINT32_C(0x400000);
}

/* Writes a typed load/config outcome. Callers validate result->struct_size and
 * result->version before reaching here, so a size/version mismatch never
 * touches the caller's bytes. */
static void finish_load_result(gw_load_result *result, gw_status status, uint32_t stage,
    uint32_t reason, uint64_t size, uint32_t sp, uint32_t pc)
{
    if (!result) return;
    result->status = status;
    result->stage = stage;
    result->reason = reason;
    result->flags = 0;
    result->observed_size = size;
    result->observed_stack_vector = sp;
    result->observed_reset_vector = pc;
    result->reserved[0] = 0;
    result->reserved[1] = 0;
}

gw_status gw_classify_config(const gw_config *config, gw_load_result *result)
{
    if (!config) return GW_ERROR_ARGUMENT;
    if (result && (result->struct_size != sizeof(*result) ||
        result->version != GW_API_VERSION)) return GW_ERROR_VERSION;
    if (config->struct_size != sizeof(*config) || config->version != GW_API_VERSION)
        return GW_ERROR_VERSION; /* VERSION leaves a non-NULL result unchanged. */
    if ((config->profile != GW_PROFILE_VA3_NTSC_U &&
         config->profile != GW_PROFILE_VA3_NTSC_J &&
         config->profile != GW_PROFILE_VA3_PAL_E &&
         config->profile != GW_PROFILE_AUTO) ||
        (config->save_profile != GW_SAVE_PROFILE_NONE &&
         config->save_profile != GW_SAVE_PROFILE_SRAM_8K_16BIT)) {
        finish_load_result(result, GW_ERROR_PROFILE, GW_LOAD_STAGE_CONFIG,
            GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED, 0, 0, 0);
        return GW_ERROR_PROFILE;
    }
    if (config->mapper_profile != GW_MAPPER_PROFILE_NONE &&
        config->mapper_profile != GW_MAPPER_PROFILE_SEGA_512K_8BANK) {
        finish_load_result(result, GW_ERROR_PROFILE, GW_LOAD_STAGE_CONFIG,
            GW_LOAD_REASON_MAPPER_POLICY_UNSUPPORTED, 0, 0, 0);
        return GW_ERROR_PROFILE;
    }
    if (config->reset_policy != GW_RESET_DETERMINISTIC_ZERO) {
        finish_load_result(result, GW_ERROR_UNSUPPORTED, GW_LOAD_STAGE_CONFIG,
            GW_LOAD_REASON_RESET_POLICY_UNSUPPORTED, 0, 0, 0);
        return GW_ERROR_UNSUPPORTED;
    }
    if (config->diagnostics > 1) {
        finish_load_result(result, GW_ERROR_ARGUMENT, GW_LOAD_STAGE_CONFIG,
            GW_LOAD_REASON_NONE, 0, 0, 0);
        return GW_ERROR_ARGUMENT;
    }
    if (config->audio_rate_hz != 0 && (config->audio_rate_hz < GW_AUDIO_MIN_RATE_HZ ||
        config->audio_rate_hz > GW_AUDIO_MAX_RATE_HZ)) {
        finish_load_result(result, GW_ERROR_ARGUMENT, GW_LOAD_STAGE_CONFIG,
            GW_LOAD_REASON_NONE, 0, 0, 0);
        return GW_ERROR_ARGUMENT;
    }
    for (unsigned i = 0; i < 2; ++i) {
        if (config->port_device[i] != GW_DEVICE_NONE &&
            config->port_device[i] != GW_DEVICE_PAD3) {
            finish_load_result(result, GW_ERROR_UNSUPPORTED, GW_LOAD_STAGE_CONFIG,
                GW_LOAD_REASON_NONE, 0, 0, 0);
            return GW_ERROR_UNSUPPORTED;
        }
    }
    finish_load_result(result, GW_OK, GW_LOAD_STAGE_CONFIG, GW_LOAD_REASON_NONE, 0, 0, 0);
    return GW_OK;
}

gw_status gw_create(const gw_config *config, gw_machine **out)
{
    gw_status status;
    gw_machine *m;
    if (!config || !out) return GW_ERROR_ARGUMENT;
    status = gw_classify_config(config, NULL);
    if (status != GW_OK) return status;
    m = core_allocate(NULL, sizeof(*m));
    if (!m) return GW_ERROR_MEMORY;
    memset(m, 0, sizeof(*m));
    m->config = *config;
    m->requested_profile = config->profile;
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

/* Bounded region classification gate: reject malformed content before the
 * caller's profile override, then resolve a profile. Reads the documented
 * region field [0x1F0,0x1F3). The declaration matrix takes the complete alias
 * "EUR" as Europe (so its 'U' does not select NTSC-U); otherwise J, U and E/e
 * letters in any order (U, then J, then E), or a space-padded ASCII hex nibble
 * at 0x1F0 where bit 0 = 60 Hz Japan, bit 2 = 60 Hz Americas and bit 3 =
 * Europe. A blank/all-zero field is unspecified and accepted (user decision
 * 2026-12-14). A field the matrix does not decode still takes the v0.9.1
 * admission below. PAL execution readiness is checked after profile selection.
 * GW_MIN_ROM_SIZE (514) exceeds the field's exclusive end (499), and the size
 * and vector gates return first, so this read is always in bounds. No
 * allocation and no machine write precedes it. */
enum region_class { REGION_CLASS_MALFORMED = 0, REGION_CLASS_BLANK = 1,
    REGION_CLASS_J = 2, REGION_CLASS_U = 3, REGION_CLASS_E = 4 };

static int ascii_hex_nibble(uint8_t byte)
{
    if (byte >= '0' && byte <= '9') return (int)(byte - '0');
    if (byte >= 'A' && byte <= 'F') return (int)(byte - 'A') + 10;
    if (byte >= 'a' && byte <= 'f') return (int)(byte - 'a') + 10;
    return -1;
}

static int region_matrix_class(const uint8_t field[3])
{
    unsigned i;
    int saw_j = 0, saw_u = 0, saw_e = 0, blank = 1;
    if (field[0] == 'E' && field[1] == 'U' && field[2] == 'R')
        return REGION_CLASS_E;
    for (i = 0; i < 3; ++i) {
        uint8_t c = field[i];
        if (c == 0 || c == ' ') continue;
        blank = 0;
        if (c == 'J') saw_j = 1;
        else if (c == 'U') saw_u = 1;
        else if (c == 'E' || c == 'e') saw_e = 1;
        else {
            int nibble;
            if (i != 0 || (field[1] != 0 && field[1] != ' ') ||
                (field[2] != 0 && field[2] != ' ')) return REGION_CLASS_MALFORMED;
            nibble = ascii_hex_nibble(c);
            if (nibble < 0) return REGION_CLASS_MALFORMED;
            /* Numeric masks need a J/U bit. This keeps 0, 2, 8 and A
             * unsupported; combinations with J/U retain documented priority. */
            if (!(nibble & 0x5)) return REGION_CLASS_MALFORMED;
            if (nibble & 1) saw_j = 1;
            if (nibble & 4) saw_u = 1;
            if (nibble & 8) saw_e = 1;
            if (!saw_j && !saw_u) return REGION_CLASS_MALFORMED;
        }
    }
    if (blank) return REGION_CLASS_BLANK;
    if (saw_u) return REGION_CLASS_U;
    if (saw_j) return REGION_CLASS_J;
    if (saw_e) return REGION_CLASS_E;
    return REGION_CLASS_MALFORMED;
}

/* v0.9.1 loaded every field with a leading E/e, or a J or U anywhere, so an
 * upgrade must not refuse one. Its blank and hex-mask admissions are already
 * inside the matrix. A leading E wins here, as it did then. */
static int region_declaration_class_field(const uint8_t field[3])
{
    int region = region_matrix_class(field);
    if (region != REGION_CLASS_MALFORMED) return region;
    if (field[0] == 'E' || field[0] == 'e') return REGION_CLASS_E;
    if (memchr(field, 'U', 3)) return REGION_CLASS_U;
    if (memchr(field, 'J', 3)) return REGION_CLASS_J;
    return REGION_CLASS_MALFORMED;
}

typedef struct { uint32_t profile, lines, field_ticks; uint64_t hz;
    uint8_t guest_region_bits; } profile_timing;
static const profile_timing profile_timings[] = {
    { GW_PROFILE_VA3_NTSC_U, 262, 896040, UINT64_C(53693175), 0x80u },
    { GW_PROFILE_VA3_NTSC_J, 262, 896040, UINT64_C(53693175), 0x00u },
    { GW_PROFILE_VA3_PAL_E, 313, 1070460, UINT64_C(53203424), 0xc0u },
};

static const profile_timing *timing_for_profile(uint32_t profile)
{
    for (size_t i = 0; i < sizeof(profile_timings) / sizeof(profile_timings[0]); ++i)
        if (profile_timings[i].profile == profile) return &profile_timings[i];
    return NULL;
}

uint32_t gw_field_lines(const gw_machine *m)
{
    const profile_timing *timing = m ? timing_for_profile(m->config.profile) : NULL;
    return timing ? timing->lines : GW_LINES_PER_FIELD;
}

uint64_t gw_field_ticks(const gw_machine *m)
{
    const profile_timing *timing = m ? timing_for_profile(m->config.profile) : NULL;
    return timing ? timing->field_ticks : GW_FIELD_TICKS;
}

uint64_t gw_master_hz(const gw_machine *m)
{
    const profile_timing *timing = m ? timing_for_profile(m->config.profile) : NULL;
    return timing ? timing->hz : GW_MASTER_HZ;
}

uint8_t gw_profile_guest_version(uint32_t profile)
{
    const profile_timing *timing = timing_for_profile(profile);
    return (uint8_t)((timing ? timing->guest_region_bits : 0x80u) | 0x20u);
}

static int resolve_profile(uint32_t request, int region, uint32_t *profile,
    uint32_t *reason)
{
    if (region == REGION_CLASS_MALFORMED) return 0;
    if (request != GW_PROFILE_AUTO) {
        *profile = request;
        *reason = GW_TIMING_REASON_EXPLICIT;
    } else if (region == REGION_CLASS_BLANK) {
        *profile = GW_PROFILE_VA3_NTSC_U;
        *reason = GW_TIMING_REASON_BLANK_FALLBACK;
    } else {
        *profile = region == REGION_CLASS_U ? GW_PROFILE_VA3_NTSC_U :
            region == REGION_CLASS_J ? GW_PROFILE_VA3_NTSC_J : GW_PROFILE_VA3_PAL_E;
        *reason = GW_TIMING_REASON_DECLARATION;
    }
    return 1;
}

static int region_declaration_class(const uint8_t *input)
{
    return region_declaration_class_field(input + 0x1F0);
}

gw_status gw_load_rom_ex(gw_machine *m, const void *bytes, size_t size,
    gw_load_result *result)
{
    const uint8_t *input = bytes;
    uint8_t *copy;
    uint32_t sp = 0, pc = 0;
    gw_status status;
    int region;
    uint32_t selected_profile, selection_reason;
    if (!m || !input) return GW_ERROR_ARGUMENT;
    if (result && (result->struct_size != sizeof(*result) ||
        result->version != GW_API_VERSION)) return GW_ERROR_VERSION;
    if (size < GW_MIN_ROM_SIZE) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INPUT_TOO_SMALL, size, 0, 0);
        return GW_ERROR_ROM;
    }
    if (size > GW_MAX_ROM_SIZE) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INPUT_TOO_LARGE, size, 0, 0);
        return GW_ERROR_ROM;
    }
    if (size & 1u) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_ODD_SIZE, size, 0, 0);
        return GW_ERROR_ROM;
    }
    /* size is now 514..4 MiB and even, so the two reset vectors are readable. */
    sp = gw_be32(input);
    pc = gw_be32(input + 4);
    if (!stack_vector_valid(sp)) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INVALID_STACK_VECTOR, size, sp, pc);
        return GW_ERROR_ROM;
    }
    if (!reset_vector_valid(pc, size)) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INVALID_RESET_VECTOR, size, sp, pc);
        return GW_ERROR_ROM;
    }
    /* The Sega mapper profile accepts exactly 1, 2 or 4 MiB power-of-two
     * images (2, 4 or 8 pages). Every other size is rejected before allocation,
     * so a failed replacement leaves the machine unchanged. */
    if (!mapper_size_supported(m->mapper_profile, size)) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_MAPPER_SIZE_UNSUPPORTED, size, sp, pc);
        return GW_ERROR_ROM;
    }
    /* A Europe declaration is admitted with a typed notice; malformed or
     * ambiguous declarations are refused before selection. The check
     * sits after the size and vector gates and before allocation, so a rejected
     * load leaves the machine unchanged and every earlier negative keeps its
     * typed reason. A blank or all-zero field is unspecified and accepted. */
    region = region_declaration_class(input);
    if (!resolve_profile(m->requested_profile, region, &selected_profile, &selection_reason)) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED, size, sp, pc);
        return GW_ERROR_ROM;
    }
    copy = core_allocate(m, size);
    if (!copy) {
        finish_load_result(result, GW_ERROR_MEMORY, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_MEMORY, size, sp, pc);
        return GW_ERROR_MEMORY;
    }
    memcpy(copy, input, size);
    core_free(m, m->rom, m->rom_size);
    m->rom = copy;
    m->rom_size = size;
    m->rom_digest = rom_digest(copy, size);
    /* Observation-only identity: a raw load reports itself as RAW, and the
     * image path's RAW delegation inherits these fields from this commit. */
    m->image_format = GW_IMAGE_FORMAT_RAW;
    m->image_input_size = (uint64_t)size;
    m->image_input_digest = m->rom_digest;
    m->config.profile = selected_profile;
    m->selection_reason = selection_reason;
    memset(m->save, 0, sizeof(m->save));
    m->save_enabled = 0;
    status = gw_cold_init(m);
    if (status == GW_OK) {
        finish_load_result(result, GW_OK, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_NONE, size, sp, pc);
        /* This admission notice describes the declaration or selected PAL profile.
         * Readiness comes from gw_get_timing. Rejections leave the flag clear. */
        if (result && (region == REGION_CLASS_E || selected_profile == GW_PROFILE_VA3_PAL_E))
            result->flags = GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED;
    }
    return status;
}

gw_status gw_load_rom(gw_machine *m, const void *bytes, size_t size)
{
    return gw_load_rom_ex(m, bytes, size, NULL);
}

/* The decoded-view accessor table a format supplies to the one shared
 * decode-commit path. Both decoded formats read every cartridge gate through
 * the format's accessor and materialize through the format's materializer. */
typedef struct {
    void (*read)(const uint8_t *input, size_t decoded_offset, void *out,
        size_t length);
    void (*materialize)(const uint8_t *input, size_t container_size, uint8_t *out);
    uint32_t format;
} decoded_image_accessors;

/* The one decode-commit path. Every cartridge gate runs on the decoded view
 * through the format's accessor before any allocation, the single decoded
 * allocation happens last, and the decoded bytes become the machine ROM and save
 * identity. The container length/digest are retained as provenance only.
 * Nothing here allocates or writes machine state until every gate has passed. */
static gw_status load_decoded_image(gw_machine *m, const uint8_t *input, size_t size,
    size_t decoded_size, const decoded_image_accessors *accessors,
    gw_load_result *result)
{
    uint8_t vector_bytes[8];
    uint8_t region_field[3];
    uint32_t sp, pc;
    uint8_t *copy;
    int region;
    uint32_t selected_profile, selection_reason;
    gw_status status;

    accessors->read(input, 0, vector_bytes, sizeof(vector_bytes));
    sp = gw_be32(vector_bytes);
    pc = gw_be32(vector_bytes + 4);
    if (!stack_vector_valid(sp)) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INVALID_STACK_VECTOR, size, sp, pc);
        return GW_ERROR_ROM;
    }
    if (!reset_vector_valid(pc, decoded_size)) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INVALID_RESET_VECTOR, size, sp, pc);
        return GW_ERROR_ROM;
    }
    if (!mapper_size_supported(m->mapper_profile, decoded_size)) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_MAPPER_SIZE_UNSUPPORTED, size, sp, pc);
        return GW_ERROR_ROM;
    }
    accessors->read(input, 0x1F0, region_field, sizeof(region_field));
    region = region_declaration_class_field(region_field);
    if (!resolve_profile(m->requested_profile, region, &selected_profile, &selection_reason)) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED, size, sp, pc);
        return GW_ERROR_ROM;
    }
    copy = core_allocate(m, decoded_size);
    if (!copy) {
        finish_load_result(result, GW_ERROR_MEMORY, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_MEMORY, size, sp, pc);
        return GW_ERROR_MEMORY;
    }
    accessors->materialize(input, size, copy);
    core_free(m, m->rom, m->rom_size);
    m->rom = copy;
    m->rom_size = decoded_size;
    m->rom_digest = rom_digest(copy, decoded_size);
    m->image_format = accessors->format;
    m->image_input_size = (uint64_t)size;
    m->image_input_digest = gw_image_digest(input, size);
    m->config.profile = selected_profile;
    m->selection_reason = selection_reason;
    memset(m->save, 0, sizeof(m->save));
    m->save_enabled = 0;
    status = gw_cold_init(m);
    if (status == GW_OK) {
        finish_load_result(result, GW_OK, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_NONE, size, sp, pc);
        /* The notice reflects the decoded declaration and resolved profile. */
        if (result && (region == REGION_CLASS_E || selected_profile == GW_PROFILE_VA3_PAL_E))
            result->flags = GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED;
    }
    return status;
}

static const decoded_image_accessors smd_accessors = {
    gw_image_smd_read, gw_image_smd_materialize, GW_IMAGE_FORMAT_SMD
};
static const decoded_image_accessors mdx_accessors = {
    gw_image_mdx_read, gw_image_mdx_materialize, GW_IMAGE_FORMAT_MDX
};

static gw_status load_smd_image(gw_machine *m, const uint8_t *input, size_t size,
    size_t decoded_size, gw_load_result *result)
{
    return load_decoded_image(m, input, size, decoded_size, &smd_accessors, result);
}

static gw_status load_mdx_image(gw_machine *m, const uint8_t *input, size_t size,
    size_t decoded_size, gw_load_result *result)
{
    return load_decoded_image(m, input, size, decoded_size, &mdx_accessors, result);
}

/* Image entry point. Classification is pure; every RAW outcome delegates to the
 * untouched raw loader, so the legacy result is reproduced exactly. A valid SMD
 * or MDX container is decoded after classification through the one shared
 * decode-commit path. Every current GW_IMAGE_CLASS_* outcome is handled above,
 * so the default is a defensive guard reserved for a future outcome. */
gw_status gw_load_rom_image_ex(gw_machine *m, const void *bytes, size_t size,
    uint32_t format_hint, gw_load_result *result)
{
    gw_image_classification classification;

    if (!m || !bytes) return GW_ERROR_ARGUMENT;
    if (result && (result->struct_size != sizeof(*result) ||
        result->version != GW_API_VERSION)) return GW_ERROR_VERSION;
    if (format_hint != GW_IMAGE_FORMAT_RAW && format_hint != GW_IMAGE_FORMAT_SMD &&
        format_hint != GW_IMAGE_FORMAT_MDX && format_hint != GW_IMAGE_FORMAT_AUTO)
        return GW_ERROR_ARGUMENT;
    if (size > (size_t)GW_MAX_IMAGE_SIZE) {
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INPUT_TOO_LARGE, size, 0, 0);
        return GW_ERROR_ROM;
    }
    if (gw_image_classify(bytes, size, format_hint, &classification) != GW_OK)
        return GW_ERROR_ARGUMENT;
    if (classification.outcome == GW_IMAGE_CLASS_RAW)
        return gw_load_rom_ex(m, bytes, size, result);

    switch (classification.outcome) {
    case GW_IMAGE_CLASS_AMBIGUOUS:
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
            GW_LOAD_REASON_IMAGE_AMBIGUOUS, size, 0, 0);
        return GW_ERROR_ROM;
    case GW_IMAGE_CLASS_TRUNCATED:
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
            GW_LOAD_REASON_IMAGE_TRUNCATED, size, 0, 0);
        return GW_ERROR_ROM;
    case GW_IMAGE_CLASS_DECODED_SIZE_UNSUPPORTED:
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
            GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED, size, 0, 0);
        return GW_ERROR_ROM;
    case GW_IMAGE_CLASS_UNSUPPORTED:
        /* A format-SMD header rejection. The classifier applied the matrix
         * before its truncation/envelope branches, so the header outcome maps
         * to its own typed reason here: GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED,
         * IMAGE_SAVE_RAM_UNSUPPORTED, IMAGE_TYPE_UNSUPPORTED or
         * IMAGE_HEADER_INCONSISTENT. */
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
            gw_image_smd_reason((enum gw_smd_header_outcome)
                classification.header_outcome), size, 0, 0);
        return GW_ERROR_ROM;
    case GW_IMAGE_CLASS_SMD:
        /* The header matrix validated the container; decode into the final
         * allocation after every cartridge gate has read the decoded view. */
        return load_smd_image(m, (const uint8_t *)bytes, size,
            classification.decoded_size, result);
    case GW_IMAGE_CLASS_MDX:
        /* The explicit hint or the XOR-hidden marker selected MDX; the same
         * decoded-view gates and single allocation apply. */
        return load_mdx_image(m, (const uint8_t *)bytes, size,
            classification.decoded_size, result);
    default:
        /* Unreachable from the current classifier: every GW_IMAGE_CLASS_* value
         * has an explicit arm above. Kept as a reserved guard so a future
         * classification outcome cannot silently fall through as success. */
        finish_load_result(result, GW_ERROR_ROM, GW_LOAD_STAGE_IMAGE,
            GW_LOAD_REASON_IMAGE_ENCODING_UNSUPPORTED, size, 0, 0);
        return GW_ERROR_ROM;
    }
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
    /* Clear the whole queue, not just the count: a consumed or pending entry
     * leaves stale bytes in the fixed-capacity array, and the serializer emits
     * every slot, so a stale tail would travel in the body. */
    memset(m->events, 0, sizeof(m->events));
    m->event_count = 0;
    /* Normalise the gw_event scaffolding. GW_STATE_EVENT_FIELDS serializes only
     * tick/type/port/mask, and gw_test_state_digest hashes only those four below
     * event_count, so struct_size/version/reserved are not state. Seeding them
     * here makes a whole-array comparison across a cold init hold without
     * entering a state byte; the reserved field is already zero from the memset. */
    for (uint32_t i = 0; i < GW_EVENT_CAPACITY; ++i) {
        m->events[i].struct_size = (uint32_t)sizeof(gw_event);
        m->events[i].version = GW_API_VERSION;
    }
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
    /* The two long vector fetches advance tick by 112 without running a field,
     * so the sound chips must be carried to the new tick to keep the documented
     * invariant audio.finalised_frames == gw_audio_frames_at_clock(tick, rate,
     * gw_master_hz(m)) that the state loader gates on. The ym reset line is held
     * here, so the advance
     * adds no FM output; the PSG steps are the same ones a later run would take,
     * so this only pulls finalisation forward. */
    gw_audio_sync(m, m->tick);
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
    if (!timing_for_profile(m->config.profile))
        return GW_ERROR_UNSUPPORTED;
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
             * boundary (or the scheduled VINT or HINT due tick), so devices and fields
             * stay current. */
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
                    if (m->vdp.hint_scheduled && m->vdp.hint_tick > m->tick &&
                        m->vdp.hint_tick < next) next = m->vdp.hint_tick;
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
        uint64_t end = m->video.front_sequence * gw_field_ticks(m) +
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
    field->start_tick = o->front_sequence * gw_field_ticks(m);
    field->end_tick = field->start_tick + (uint64_t)GW_ACTIVE_LINES * GW_LINE_TICKS;
    field->sequence = o->front_sequence;
    field->dropped = o->dropped;
    field->flags = (o->front_sequence & 1u) ? GW_VIDEO_FIELD_FLAG_ODD : 0u;
    memset(field->reserved, 0, sizeof(field->reserved));
    *pixels = &o->buffers[o->back ^ 1u][0][0];
    return GW_OK;
}

gw_status gw_get_observation(const gw_machine *m, gw_vdp_observation *o)
{
    const gw_vdp *v;
    unsigned i, hv;
    /* Size/version are validated before any field write, so a rejected output is
     * completely unchanged. The query is valid before a load. */
    if (!m || !o) return GW_ERROR_ARGUMENT;
    if (o->struct_size != sizeof(*o) || o->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    v = &m->vdp;
    o->has_field = m->video.has_field ? 1u : 0u;
    o->display_enabled = (v->reg[1] & 0x40u) ? 1u : 0u;
    o->mode = gw_vdp_h40(v) ? GW_OBSERVATION_MODE_H40 : GW_OBSERVATION_MODE_H32;
    o->plane_a_base = gw_vdp_plane_a_base(v);
    o->plane_b_base = gw_vdp_plane_b_base(v);
    o->window_base = gw_vdp_window_base(v);
    o->sat_base = gw_vdp_sat_base(v);
    o->hscroll_base = gw_vdp_hscroll_base(v);
    o->status_flags =
        (v->sprite_flags & 0x40u ? GW_OBSERVATION_STATUS_SPRITE_OVERFLOW : 0u) |
        (v->sprite_flags & 0x20u ? GW_OBSERVATION_STATUS_SPRITE_COLLISION : 0u) |
        (v->vint_pending ? GW_OBSERVATION_STATUS_VINT_PENDING : 0u) |
        (v->hint_pending ? GW_OBSERVATION_STATUS_HINT_PENDING : 0u) |
        (m->config.profile == GW_PROFILE_VA3_PAL_E ? GW_OBSERVATION_STATUS_PAL : 0u);
    o->field_sequence = m->video.front_sequence;
    for (i = 0; i < GW_OBSERVATION_VDP_REGISTERS; ++i) o->registers[i] = v->reg[i];
    o->sprite_visited = m->observation.last.sprite_visited;
    o->sprite_drawn = m->observation.last.sprite_drawn;
    o->sprite_clipped = m->observation.last.sprite_clipped;
    o->sprite_overflow_lines = m->observation.last.sprite_overflow_lines;
    o->sprite_collision_pixels = m->observation.last.sprite_collision_pixels;
    o->plane_a_pixels = m->observation.last.plane_a_pixels;
    o->plane_b_pixels = m->observation.last.plane_b_pixels;
    o->sprite_pixels = m->observation.last.sprite_pixels;
    o->display_enabled_lines = m->observation.last.display_enabled_lines;
    o->display_disabled_lines = m->observation.last.display_disabled_lines;
    o->fifo_count = v->fifo_count;
    o->dma_mode = v->dma.mode;
    for (i = 0; i < GW_OBSERVATION_CRAM_WORDS; ++i) o->cram[i] = v->cram[i];
    for (i = 0; i < GW_OBSERVATION_VSRAM_WORDS; ++i) o->vsram[i] = v->vsram[i];
    /* Live mirrors and derived values read from already-hashed state: the query
     * mutates nothing. */
    hv = gw_vdp_hv_word(m);
    o->field_parity = (uint32_t)(m->video.front_sequence & 1u);
    o->display_height = GW_ACTIVE_LINES;
    o->vint_pending = v->vint_pending ? 1u : 0u;
    /* Ticks remaining between line-224 scheduling and the stored VINT due tick; zero
     * when no VINT is scheduled or it is already due. Derived from hashed state only. */
    o->vint_counter = (v->vint_scheduled && v->vint_tick > m->tick)
        ? (uint32_t)(v->vint_tick - m->tick) : 0u;
    o->hint_pending = v->hint_pending ? 1u : 0u;
    o->hint_counter = v->hint_counter;
    o->hv_v = (uint32_t)((hv >> 8) & 0xffu);
    o->hv_h = (uint32_t)(hv & 0xffu);
    o->sprite_overflow_entries = m->observation.last.sprite_overflow_entries;
    /* Only a running fill or copy has bytes left to deliver. An armed-but-unstarted or
     * disarmed fill keeps a stale programmed length while the engine is idle, which the
     * public contract reports as 0. */
    o->dma_bytes_remaining =
        (v->dma.mode == GW_VDP_DMA_FILL || v->dma.mode == GW_VDP_DMA_COPY)
            ? v->dma.remaining : 0u;
    memset(o->reserved, 0, sizeof(o->reserved));
    return GW_OK;
}

gw_status gw_get_image_info(const gw_machine *m, gw_image_info *info)
{
    if (!m || !info) return GW_ERROR_ARGUMENT;
    if (info->struct_size != sizeof(*info) || info->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    info->flags = 0;
    if (m->image_format == GW_IMAGE_FORMAT_NONE) {
        /* Legacy fallback: a load that predates the identity fields (or a
         * machine whose ROM was installed without a commit) reports RAW with
         * the decoded bytes as both input and decoded identity. */
        info->format = GW_IMAGE_FORMAT_RAW;
        info->input_size = (uint64_t)m->rom_size;
        info->input_digest = m->rom_digest;
        info->header_flags = gw_image_header_flags(m->rom, m->rom_size);
    } else {
        info->format = m->image_format;
        info->input_size = m->image_input_size;
        info->input_digest = m->image_input_digest;
        info->header_flags = gw_image_header_flags(m->rom, m->rom_size);
    }
    info->rom_size = (uint32_t)m->rom_size;
    info->rom_digest = m->rom_digest;
    info->reserved[0] = 0;
    info->reserved[1] = 0;
    return GW_OK;
}

gw_status gw_get_timing(const gw_machine *m, gw_timing_info *info)
{
    const profile_timing *timing;
    if (!m || !info) return GW_ERROR_ARGUMENT;
    if (info->struct_size != sizeof(*info) || info->version != GW_API_VERSION)
        return GW_ERROR_VERSION;
    if (!m->rom) return GW_ERROR_NOT_LOADED;
    timing = timing_for_profile(m->config.profile);
    if (!timing) return GW_ERROR_UNSUPPORTED;
    info->profile = timing->profile;
    info->reason = m->selection_reason;
    info->ready = 1u;
    info->lines_per_field = timing->lines;
    info->field_ticks = timing->field_ticks;
    info->line_ticks = GW_LINE_TICKS;
    info->master_hz = timing->hz;
    return GW_OK;
}

gw_status gw_get_save_info(const gw_machine *m, gw_save_info *info){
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
