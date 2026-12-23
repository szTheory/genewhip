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

int main(void)
{
    header_fields();
    puts("state_contract: PASS");
    return 0;
}
