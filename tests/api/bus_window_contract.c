/* SPDX-License-Identifier: MIT */
/* Public-API contract for the Phase 41 bus-window fixes. Loads an authored MIT
 * fixture, runs 300 fields, and asserts the source-derived work-RAM values and
 * the VDP observation. No emulator output is an oracle. */
#include "contract.h"

#define FIXTURE_SIZE 1024u

static uint8_t peek_byte(gw_machine *m, uint32_t address)
{
    uint8_t byte = 0;
    CHECK(gw_peek_memory(m, address, &byte, sizeof(byte)) == GW_OK, "peek byte");
    return byte;
}

static uint16_t peek_word(gw_machine *m, uint32_t address)
{
    uint8_t bytes[2] = {0, 0};
    CHECK(gw_peek_memory(m, address, bytes, sizeof(bytes)) == GW_OK, "peek word");
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static void check_observation(gw_machine *m, const char *name)
{
    gw_vdp_observation o = {0};
    o.struct_size = sizeof(o);
    o.version = GW_API_VERSION;
    CHECK(gw_get_observation(m, &o) == GW_OK, "observation");
    (void)name;
    CHECK(o.has_field == 1, "observation has field");
    CHECK(o.display_enabled == 1, "display enabled");
    CHECK(o.display_enabled_lines == 224, "224 enabled lines");
    CHECK(o.plane_a_pixels > 0, "plane A pixels");
}

static gw_machine *load_fixture(const char *path)
{
    uint8_t rom[FIXTURE_SIZE];
    FILE *file = fopen(path, "rb");
    CHECK(file != NULL, "fixture open");
    CHECK(fread(rom, 1, sizeof(rom), file) == sizeof(rom), "fixture size");
    CHECK(fgetc(file) == EOF, "fixture exact size");
    fclose(file);
    gw_machine *m = machine();
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load fixture");
    return m;
}

static void check_combined(const char *path)
{
    gw_machine *m = load_fixture(path);
    gw_run_result r = run(m, 300u * GW_FIELD_TICKS);
    CHECK(r.stop_reason == GW_STOP_TARGET, "combined reaches target");
    CHECK(peek_byte(m, 0x00ff0000) == 0xff, "combined TxDATA read value");
    CHECK(peek_byte(m, 0x00ff0002) == 0x00, "combined RxDATA read value");
    CHECK(peek_byte(m, 0x00ff0004) == 0x00, "combined S-CTRL read value");
    CHECK(peek_byte(m, 0x00ff0006) == 0x40, "combined serial write does not touch the port control");
    CHECK(peek_byte(m, 0x00ff0010) == 0x12, "combined word write stores the MSB only");
    CHECK(peek_byte(m, 0x00ff0012) == 0xbb, "combined word write leaves the odd byte unchanged");
    CHECK(peek_word(m, 0x00ff0014) == 0x1212, "combined word read duplicates the byte");
    CHECK(peek_byte(m, 0x00ff0016) == 0x12, "combined long access is two MSB-only word writes");
    CHECK(peek_byte(m, 0x00ff0018) == 0xee, "combined long access leaves the first odd byte");
    CHECK(peek_byte(m, 0x00ff001a) == 0x56, "combined long access stores the second MSB");
    CHECK(peek_byte(m, 0x00ff001c) == 0xee, "combined long access leaves the second odd byte");
    check_observation(m, "combined");
    gw_destroy(m);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2, "usage: bus_window_contract <init_combined.bin>");
    check_combined(argv[1]);
    puts("bus_window_contract: PASS (serial window and Z80 word lane)");
    return 0;
}
