/* SPDX-License-Identifier: MIT
 * The state serializer contract: the 64-byte little-endian header at its locked
 * offsets, the size identity, and (in the Task 2 legs) an independently
 * recomputed CRC-32 over the two spans. The buffer is heap-allocated because
 * GW_STATE_SIZE is roughly half a megabyte.
 *
 * The test includes the private struct and the serializer header by relative
 * path, so it needs no CMake include directory, and it registers
 * unconditionally: the hooks-only allocation-counter legs compile out in the
 * hooks-off production lane, but the header and CRC legs run in both.
 */
#include "../../src/internal.h"
#include "../../src/state.h"
#include "contract.h"

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t le64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8u; ++i) value |= (uint64_t)p[i] << (i * 8u);
    return value;
}

/* A deterministic minimal machine: a 2048-byte BRA-self cartridge, cold init,
 * no run. Both lanes build the same bytes, so the printed CRC-32 is a
 * byte-derived witness of hooks-on/hooks-off equality. */
static gw_machine *make_machine(void)
{
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_PAD3, GW_DEVICE_PAD3 }, 22050 };
    uint8_t rom[2048];
    gw_machine *m = NULL;
    rom_init(rom, sizeof(rom));
    CHECK(gw_create(&c, &m) == GW_OK, "create machine");
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load rom");
    return m;
}

static void header_fields(void)
{
    gw_machine *m = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    size_t written;

    CHECK(buffer != NULL, "state buffer allocation");
    memset(buffer, 0xA5, GW_STATE_SIZE);
    written = gw_state_write(m, buffer);

    CHECK(written == (size_t)GW_STATE_SIZE, "writer cursor ends at GW_STATE_SIZE");
    CHECK(le32(buffer + GW_STATE_OFF_MAGIC) == GW_STATE_MAGIC, "header magic GWST");
    CHECK(le16(buffer + GW_STATE_OFF_FORMAT_VERSION) == GW_STATE_FORMAT_VERSION,
          "header format_version 1");
    CHECK(le16(buffer + GW_STATE_OFF_HEADER_SIZE) == 64u, "header header_size 64");
    CHECK(le32(buffer + GW_STATE_OFF_TOTAL_SIZE) == (uint32_t)GW_STATE_SIZE,
          "header total_size equals GW_STATE_SIZE");
    CHECK(le32(buffer + GW_STATE_OFF_BEHAVIOUR_REVISION) == GW_STATE_BEHAVIOUR_REVISION,
          "header behaviour_revision 1");
    CHECK(le32(buffer + GW_STATE_OFF_API_VERSION) == GW_API_VERSION,
          "header api_version equals GW_API_VERSION");
    CHECK(le32(buffer + GW_STATE_OFF_ROM_SIZE) == (uint32_t)m->rom_size,
          "header rom_size equals machine rom_size");
    CHECK(le64(buffer + GW_STATE_OFF_ROM_DIGEST) == m->rom_digest,
          "header rom_digest equals machine rom_digest");
    CHECK(le32(buffer + GW_STATE_OFF_FLAGS) == 0u, "header flags zero");
    for (unsigned i = 0; i < 8u; ++i)
        CHECK(buffer[GW_STATE_OFF_RESERVED + i] == 0u, "header reserved zero");
    CHECK(le64(buffer + GW_STATE_OFF_EMULATED_TICK) == m->tick,
          "header emulated_tick equals machine tick");
    CHECK(le64(buffer + GW_STATE_OFF_FIELD_SEQUENCE) == m->video.front_sequence,
          "header emulated_field_sequence equals machine front_sequence");
    CHECK(buffer[GW_STATE_SIZE - 1u] != 0xA5u,
          "last body byte was written, not left as fill");

    free(buffer);
    gw_destroy(m);
    puts("header fields: PASS");
}

/* An independent bitwise CRC-32, written here rather than shared with the core,
 * so the test cannot inherit a bug from the implementation it checks. */
static uint32_t crc32_bytes(uint32_t crc, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        crc ^= (uint32_t)p[i];
        for (unsigned k = 0; k < 8u; ++k)
            crc = (crc >> 1) ^
                  (UINT32_C(0xEDB88320) & (uint32_t)-(int32_t)(crc & 1u));
    }
    return crc;
}

static uint32_t compute_crc32(const uint8_t *buffer)
{
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    crc = crc32_bytes(crc, buffer, GW_STATE_OFF_CRC32);
    crc = crc32_bytes(crc, buffer + GW_STATE_OFF_FLAGS,
                      (size_t)GW_STATE_SIZE - GW_STATE_OFF_FLAGS);
    return crc ^ UINT32_C(0xFFFFFFFF);
}

static void header_and_crc(void)
{
    gw_machine *m = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    uint8_t *flipped = malloc(GW_STATE_SIZE);
    uint32_t stored;

    CHECK(buffer != NULL && flipped != NULL, "crc buffers");
    CHECK(gw_state_write(m, buffer) == (size_t)GW_STATE_SIZE, "write for crc");
    stored = le32(buffer + GW_STATE_OFF_CRC32);
    CHECK(compute_crc32(buffer) == stored,
          "recomputed CRC over [0,32) and [36,total) matches stored crc32");

    memcpy(flipped, buffer, GW_STATE_SIZE);
    flipped[GW_STATE_SIZE / 2u] ^= 0xFFu;
    CHECK(compute_crc32(flipped) != stored, "a one-byte body flip changes the CRC");

    memcpy(flipped, buffer, GW_STATE_SIZE);
    flipped[GW_STATE_OFF_MAGIC] ^= 0xFFu;
    CHECK(compute_crc32(flipped) != stored,
          "a one-byte header magic flip changes the CRC");

    free(buffer);
    free(flipped);
    gw_destroy(m);
    puts("header and CRC: PASS");
}

/* Print the two stable values plan 44-04 pins: the size and the deterministic
 * minimal machine's stored CRC-32. Both lanes build the same bytes, so the
 * pinned CRC is a byte-derived witness of hooks-on/hooks-off equality. */
static void size_print(void)
{
    gw_machine *m = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    uint32_t crc;

    CHECK(buffer != NULL, "size buffer allocation");
    CHECK(GW_STATE_SIZE == GW_STATE_HEADER_SIZE + GW_STATE_BODY_SIZE,
          "GW_STATE_SIZE is the header plus the body");
    CHECK(gw_state_write(m, buffer) == (size_t)GW_STATE_SIZE,
          "writer cursor equals GW_STATE_SIZE");
    crc = le32(buffer + GW_STATE_OFF_CRC32);
    printf("state_size=%lu\n", (unsigned long)GW_STATE_SIZE);
    printf("state_crc32=%08x\n", (unsigned)crc);

    free(buffer);
    gw_destroy(m);
    puts("size print: PASS");
}

static void init_state_result(gw_state_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

/* The published API 11 surface: the version, the exact result size and the
 * closed reason set, checked as independent literals rather than a second copy
 * of the header. */
static void api11_surface(void)
{
    CHECK(GW_API_VERSION == 11, "API version 11");
    CHECK(gw_api_version() == 11, "reported API version 11");
    CHECK(sizeof(gw_state_result) == 64, "state result is 64 bytes");
    CHECK(GW_STATE_REASON_NONE == 0, "reason NONE is 0");
    CHECK(GW_STATE_REASON_NOT_LOADED == 1, "reason NOT_LOADED is 1");
    CHECK(GW_STATE_REASON_CAPACITY == 2, "reason CAPACITY is 2");
    CHECK(GW_STATE_REASON_INPUT_TOO_SMALL == 3, "reason INPUT_TOO_SMALL is 3");
    CHECK(GW_STATE_REASON_MAGIC == 4, "reason MAGIC is 4");
    CHECK(GW_STATE_REASON_HEADER_SIZE == 5, "reason HEADER_SIZE is 5");
    CHECK(GW_STATE_REASON_FORMAT_VERSION == 6, "reason FORMAT_VERSION is 6");
    CHECK(GW_STATE_REASON_TOTAL_SIZE == 7, "reason TOTAL_SIZE is 7");
    CHECK(GW_STATE_REASON_CHECKSUM == 8, "reason CHECKSUM is 8");
    CHECK(GW_STATE_REASON_BEHAVIOUR_REVISION == 9, "reason BEHAVIOUR_REVISION is 9");
    CHECK(GW_STATE_REASON_ROM_IDENTITY == 10, "reason ROM_IDENTITY is 10");
    CHECK(GW_STATE_REASON_CONFIG_IDENTITY == 11, "reason CONFIG_IDENTITY is 11");
    CHECK(GW_STATE_REASON_FLAGS == 12, "reason FLAGS is 12");
    CHECK(GW_STATE_REASON_RESERVED == 13, "reason RESERVED is 13");
    CHECK(GW_STATE_REASON_RANGE == 14, "reason RANGE is 14");
    puts("api 11 surface: PASS");
}

/* The success fields and the documented refusal order: a wrong struct_size or
 * version leaves the result byte-unchanged, a short capacity leaves the caller
 * buffer unchanged, and NULL arguments are refused before any write. */
static void result_refusal(void)
{
    gw_machine *m = make_machine();
    gw_machine *unloaded = machine(); /* created, never loaded */
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    uint8_t *unchanged = malloc(GW_STATE_SIZE);
    gw_state_result r;
    gw_state_result sentinel;
    gw_state_result before;
    uint32_t size = 0;

    CHECK(buffer != NULL && unchanged != NULL, "state api buffers");

    init_state_result(&r);
    CHECK(gw_get_state_data(m, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "state save succeeds");
    CHECK(r.status == GW_OK, "result status GW_OK");
    CHECK(r.reason == GW_STATE_REASON_NONE, "result reason NONE");
    CHECK(r.flags == 0, "result flags zero");
    CHECK(r.state_size == (uint32_t)GW_STATE_SIZE,
          "result state_size is GW_STATE_SIZE");
    CHECK(r.format_version == 1, "result format_version 1");
    CHECK(r.behaviour_revision == 1, "result behaviour_revision 1");
    CHECK(r.emulated_tick == m->tick, "result emulated_tick equals machine tick");
    CHECK(r.emulated_field_sequence == m->video.front_sequence,
          "result emulated_field_sequence equals machine front_sequence");
    CHECK(r.rom_digest == m->rom_digest,
          "result rom_digest equals machine rom_digest");
    CHECK(r.reserved[0] == 0 && r.reserved[1] == 0, "result reserved zero");

    /* A wrong struct_size and then a wrong version each refuse with VERSION and
     * leave every result byte alone. */
    memset(&sentinel, 0xa5, sizeof(sentinel));
    sentinel.struct_size = sizeof(sentinel) - 1u;
    sentinel.version = GW_API_VERSION;
    before = sentinel;
    CHECK(gw_get_state_data(m, buffer, GW_STATE_SIZE, &sentinel) == GW_ERROR_VERSION,
          "wrong struct_size rejected with VERSION");
    CHECK(memcmp(&sentinel, &before, sizeof(sentinel)) == 0,
          "wrong struct_size leaves the result unchanged");

    memset(&sentinel, 0xa5, sizeof(sentinel));
    sentinel.struct_size = sizeof(sentinel);
    sentinel.version = GW_API_VERSION + 1u;
    before = sentinel;
    CHECK(gw_get_state_data(m, buffer, GW_STATE_SIZE, &sentinel) == GW_ERROR_VERSION,
          "wrong version rejected with VERSION");
    CHECK(memcmp(&sentinel, &before, sizeof(sentinel)) == 0,
          "wrong version leaves the result unchanged");

    /* A capacity of GW_STATE_SIZE - 1 refuses with CAPACITY and leaves the
     * sentinel-filled caller buffer unchanged. */
    memset(buffer, 0xc3, GW_STATE_SIZE);
    memcpy(unchanged, buffer, GW_STATE_SIZE);
    init_state_result(&r);
    CHECK(gw_get_state_data(m, buffer, GW_STATE_SIZE - 1u, &r) == GW_ERROR_CAPACITY,
          "capacity-1 rejected with CAPACITY");
    CHECK(memcmp(buffer, unchanged, GW_STATE_SIZE) == 0,
          "capacity refusal leaves the buffer unchanged");

    /* NULL machine, buffer and result each return ARGUMENT. */
    init_state_result(&r);
    CHECK(gw_get_state_data(NULL, buffer, GW_STATE_SIZE, &r) == GW_ERROR_ARGUMENT,
          "NULL machine is ARGUMENT");
    CHECK(gw_get_state_data(m, NULL, GW_STATE_SIZE, &r) == GW_ERROR_ARGUMENT,
          "NULL buffer is ARGUMENT");
    CHECK(gw_get_state_data(m, buffer, GW_STATE_SIZE, NULL) == GW_ERROR_ARGUMENT,
          "NULL result is ARGUMENT");

    /* gw_get_state_size reports the constant after a load and refuses before. */
    CHECK(gw_get_state_size(m, &size) == GW_OK && size == (uint32_t)GW_STATE_SIZE,
          "state size is GW_STATE_SIZE after a load");
    size = 0;
    CHECK(gw_get_state_size(unloaded, &size) == GW_ERROR_NOT_LOADED,
          "state size is NOT_LOADED before a load");
    CHECK(size == 0, "refused state size leaves the output unchanged");

    free(buffer);
    free(unchanged);
    gw_destroy(m);
    gw_destroy(unloaded);
    puts("result fields and refusals: PASS");
}

int main(void)
{
    header_fields();
    header_and_crc();
    size_print();
    api11_surface();
    result_refusal();
    puts("state_contract: PASS");
    return 0;
}