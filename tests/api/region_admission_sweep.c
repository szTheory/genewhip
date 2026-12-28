/* SPDX-License-Identifier: MIT
 * Exhaustive region admission control. Every one of the 256^3 values of the
 * three-byte region field [0x1F0,0x1F3) is loaded through the public API under
 * GW_PROFILE_AUTO and held against two frozen predicates: the classifier as it
 * stood at 51c21fb2, before v0.9.1's admission rule was restored, and v0.9.1's
 * own admission predicate.
 *
 *   A field the frozen classifier accepts keeps its profile and flags.
 *   A field only v0.9.1 admitted loads: first byte 'E'/'e' gives PAL-E, else
 *   any 'U' gives NTSC-U, else any 'J' gives NTSC-J.
 *   Every other field is refused and leaves the machine unloaded.
 *
 * No alphabet, sampling or test hook is involved. The headers are synthetic; no
 * private ROM bytes or paths enter this file.
 */
#include "contract.h"

#define FIELD_COUNT UINT32_C(0x1000000)

/* Frozen copies. They are the oracle: never share them with src/core.c and
 * never edit them to follow it. */
static int frozen_hex_nibble(uint8_t byte)
{
    if (byte >= '0' && byte <= '9') return (int)(byte - '0');
    if (byte >= 'A' && byte <= 'F') return (int)(byte - 'A') + 10;
    if (byte >= 'a' && byte <= 'f') return (int)(byte - 'a') + 10;
    return -1;
}

enum api13_class { API13_MALFORMED = 0, API13_BLANK = 1, API13_J = 2,
    API13_U = 3, API13_E = 4 };

/* region_declaration_class_field at 51c21fb2. */
static int frozen_api13_class(const uint8_t field[3])
{
    unsigned i;
    int saw_j = 0, saw_u = 0, saw_e = 0, blank = 1;
    if (field[0] == 'E' && field[1] == 'U' && field[2] == 'R')
        return API13_E;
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
                (field[2] != 0 && field[2] != ' ')) return API13_MALFORMED;
            nibble = frozen_hex_nibble(c);
            if (nibble < 0) return API13_MALFORMED;
            if (!(nibble & 0x5)) return API13_MALFORMED;
            if (nibble & 1) saw_j = 1;
            if (nibble & 4) saw_u = 1;
            if (nibble & 8) saw_e = 1;
            if (!saw_j && !saw_u) return API13_MALFORMED;
        }
    }
    if (blank) return API13_BLANK;
    if (saw_u) return API13_U;
    if (saw_j) return API13_J;
    if (saw_e) return API13_E;
    return API13_MALFORMED;
}

enum v091_class { V091_MALFORMED = 0, V091_SIXTY_HZ = 1, V091_EUROPE = 2 };

/* region_declaration_class_field at tag v0.9.1. */
static int frozen_v091_class(const uint8_t field[3])
{
    int blank = 1;
    unsigned i;
    if (field[0] == 'E' || field[0] == 'e') return V091_EUROPE;
    for (i = 0; i < 3; ++i) {
        if (field[i] != 0x00 && field[i] != ' ') blank = 0;
        if (field[i] == 'J' || field[i] == 'U') return V091_SIXTY_HZ;
    }
    if (blank) return V091_SIXTY_HZ;
    if (field[1] != 0x00 && field[1] != ' ') return V091_MALFORMED;
    if (field[2] != 0x00 && field[2] != ' ') return V091_MALFORMED;
    {
        int nibble = frozen_hex_nibble(field[0]);
        if (nibble < 0 || nibble == 0xE) return V091_MALFORMED;
        return (nibble & 0x5) != 0 ? V091_SIXTY_HZ : V091_MALFORMED;
    }
}

typedef struct {
    int admitted;
    int restored; /* Admitted only because v0.9.1 admitted it. */
    uint32_t profile, reason, flags;
} expectation;

static void fail_field(const uint8_t field[3], const char *what)
{
    fprintf(stderr, "FAIL: region field %02x %02x %02x: %s\n",
        field[0], field[1], field[2], what);
    exit(1);
}

static expectation expect_field(const uint8_t field[3])
{
    expectation e = { 0, 0, 0, 0, 0 };
    int current = frozen_api13_class(field);
    if (current != API13_MALFORMED) {
        e.admitted = 1;
        e.reason = current == API13_BLANK ? GW_TIMING_REASON_BLANK_FALLBACK
                                          : GW_TIMING_REASON_DECLARATION;
        e.profile = current == API13_E ? GW_PROFILE_VA3_PAL_E :
            current == API13_J ? GW_PROFILE_VA3_NTSC_J : GW_PROFILE_VA3_NTSC_U;
    } else if (frozen_v091_class(field) != V091_MALFORMED) {
        int europe = field[0] == 'E' || field[0] == 'e';
        int u = memchr(field, 'U', 3) != NULL;
        int j = memchr(field, 'J', 3) != NULL;
        if (!europe && !u && !j)
            fail_field(field, "v0.9.1 admitted it with no E, U or J");
        e.admitted = 1;
        e.restored = 1;
        e.reason = GW_TIMING_REASON_DECLARATION;
        e.profile = europe ? GW_PROFILE_VA3_PAL_E :
            u ? GW_PROFILE_VA3_NTSC_U : GW_PROFILE_VA3_NTSC_J;
    }
    e.flags = e.profile == GW_PROFILE_VA3_PAL_E ?
        GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED : 0u;
    return e;
}

static void check_admitted(const gw_machine *m, gw_status status,
    const gw_load_result *r, const uint8_t field[3], uint32_t profile,
    uint32_t reason, uint32_t flags)
{
    gw_timing_info timing = { sizeof(timing), GW_API_VERSION };
    if (status != GW_OK || r->status != GW_OK) fail_field(field, "must load");
    if (r->reason != GW_LOAD_REASON_NONE || r->flags != flags)
        fail_field(field, "load reason or flags");
    if (gw_get_timing(m, &timing) != GW_OK || timing.profile != profile ||
        timing.reason != reason)
        fail_field(field, "selected profile or selection reason");
}

/* `m` must never have loaded anything, so NOT_LOADED proves the refusal. */
static void check_refused(const gw_machine *m, gw_status status,
    const gw_load_result *r, const uint8_t field[3])
{
    gw_timing_info timing = { sizeof(timing), GW_API_VERSION };
    if (status != GW_ERROR_ROM || r->status != GW_ERROR_ROM)
        fail_field(field, "must be refused");
    if (r->stage != GW_LOAD_STAGE_CARTRIDGE ||
        r->reason != GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED || r->flags != 0)
        fail_field(field, "typed region refusal");
    if (gw_get_timing(m, &timing) != GW_ERROR_NOT_LOADED)
        fail_field(field, "refusal must leave the machine unloaded");
}

static gw_machine *auto_machine(void)
{
    gw_machine *m = NULL;
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_AUTO,
        GW_RESET_DETERMINISTIC_ZERO, 0, { GW_DEVICE_NONE, GW_DEVICE_NONE }, 0 };
    CHECK(gw_create(&c, &m) == GW_OK, "create AUTO machine");
    return m;
}

static gw_load_result fresh_result(void)
{
    gw_load_result r;
    memset(&r, 0, sizeof(r));
    r.struct_size = sizeof(r);
    r.version = GW_API_VERSION;
    return r;
}

static void sweep(gw_machine *loaded, gw_machine *unloaded)
{
    uint8_t rom[1024];
    uint32_t value, cases = 0, admitted = 0, restored = 0, refused = 0;
    rom_init(rom, sizeof(rom));
    for (value = 0; value < FIELD_COUNT; ++value) {
        const uint8_t field[3] = { (uint8_t)(value >> 16),
            (uint8_t)(value >> 8), (uint8_t)value };
        expectation e = expect_field(field);
        gw_load_result r = fresh_result();
        memcpy(rom + 0x1F0, field, sizeof(field));
        if (e.admitted) {
            gw_status status = gw_load_rom_ex(loaded, rom, sizeof(rom), &r);
            check_admitted(loaded, status, &r, field, e.profile, e.reason,
                e.flags);
            ++admitted;
            restored += (uint32_t)e.restored;
        } else {
            gw_status status = gw_load_rom_ex(unloaded, rom, sizeof(rom), &r);
            check_refused(unloaded, status, &r, field);
            ++refused;
        }
        ++cases;
    }
    CHECK(cases == UINT32_C(16777216), "every three-byte value was loaded");
    CHECK(admitted + refused == cases, "every case was classified");
    printf("region fields: %lu cases, %lu admitted (%lu only by the v0.9.1 "
        "rule), %lu refused\n", (unsigned long)cases, (unsigned long)admitted,
        (unsigned long)restored, (unsigned long)refused);
}

/* Named fields with literal expectations, through both public load entry
 * points, so a mistake in a frozen copy cannot pass unnoticed. */
static void named_fields(gw_machine *loaded, gw_machine *unloaded)
{
    static const struct { const char *field; uint32_t profile, reason; }
    admitted[] = {
        { "USA", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
        { "JAP", GW_PROFILE_VA3_NTSC_J, GW_TIMING_REASON_DECLARATION },
        { "JPN", GW_PROFILE_VA3_NTSC_J, GW_TIMING_REASON_DECLARATION },
        { "1 J", GW_PROFILE_VA3_NTSC_J, GW_TIMING_REASON_DECLARATION },
        { "Eur", GW_PROFILE_VA3_PAL_E, GW_TIMING_REASON_DECLARATION },
        { "EuR", GW_PROFILE_VA3_PAL_E, GW_TIMING_REASON_DECLARATION },
        { "EUX", GW_PROFILE_VA3_PAL_E, GW_TIMING_REASON_DECLARATION },
        { "JUK", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
        { "J\xFF\x80", GW_PROFILE_VA3_NTSC_J, GW_TIMING_REASON_DECLARATION },
        { "E\x7F\x01", GW_PROFILE_VA3_PAL_E, GW_TIMING_REASON_DECLARATION },
        { "U!#", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
        { "UJ ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
        { "JU ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_DECLARATION },
        { "\0\0", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_BLANK_FALLBACK },
        { "   ", GW_PROFILE_VA3_NTSC_U, GW_TIMING_REASON_BLANK_FALLBACK },
    };
    static const char *const refused[] = {
        "usa", "jap", "8  ", "A  ", "0  ", "2  ",
    };
    static const uint32_t hints[] = { GW_IMAGE_FORMAT_RAW,
        GW_IMAGE_FORMAT_AUTO };
    uint8_t rom[1024];
    size_t i, h;
    rom_init(rom, sizeof(rom));
    for (i = 0; i < sizeof(admitted) / sizeof(admitted[0]); ++i) {
        const uint8_t *field = rom + 0x1F0;
        uint32_t flags = admitted[i].profile == GW_PROFILE_VA3_PAL_E ?
            GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED : 0u;
        gw_load_result r = fresh_result();
        gw_status status;
        memcpy(rom + 0x1F0, admitted[i].field, 3);
        status = gw_load_rom_ex(loaded, rom, sizeof(rom), &r);
        check_admitted(loaded, status, &r, field, admitted[i].profile,
            admitted[i].reason, flags);
        for (h = 0; h < sizeof(hints) / sizeof(hints[0]); ++h) {
            r = fresh_result();
            status = gw_load_rom_image_ex(loaded, rom, sizeof(rom), hints[h], &r);
            check_admitted(loaded, status, &r, field, admitted[i].profile,
                admitted[i].reason, flags);
        }
    }
    for (i = 0; i < sizeof(refused) / sizeof(refused[0]); ++i) {
        const uint8_t *field = rom + 0x1F0;
        gw_load_result r = fresh_result();
        gw_status status;
        memcpy(rom + 0x1F0, refused[i], 3);
        status = gw_load_rom_ex(unloaded, rom, sizeof(rom), &r);
        check_refused(unloaded, status, &r, field);
        for (h = 0; h < sizeof(hints) / sizeof(hints[0]); ++h) {
            r = fresh_result();
            status = gw_load_rom_image_ex(unloaded, rom, sizeof(rom), hints[h],
                &r);
            check_refused(unloaded, status, &r, field);
        }
    }
}

int main(void)
{
    gw_machine *loaded = auto_machine();
    gw_machine *unloaded = auto_machine();
    sweep(loaded, unloaded);
    named_fields(loaded, unloaded);
    gw_destroy(loaded);
    gw_destroy(unloaded);
    puts("region_admission_sweep: PASS");
    return 0;
}
