/* SPDX-License-Identifier: MIT */
/* Public-API contract for the Phase 41 bus-window fixes. Loads authored MIT
 * fixtures, runs 300 fields, and asserts the source-derived work-RAM values and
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
    if (gw_get_observation(m, &o) != GW_OK || o.has_field != 1 ||
        o.display_enabled != 1 || o.display_enabled_lines != 224 ||
        o.plane_a_pixels == 0) {
        fprintf(stderr, "FAIL: observation for %s (line %d)\n", name, __LINE__);
        exit(1);
    }
}

static gw_machine *load_fixture(const char *path)
{
    uint8_t rom[FIXTURE_SIZE];
    FILE *file = fopen(path, "rb");
    CHECK(file != NULL, "fixture open");
    size_t got = fread(rom, 1, sizeof(rom), file);
    int extra = fgetc(file);
    fclose(file);
    CHECK(got == sizeof(rom), "fixture size");
    CHECK(extra == EOF, "fixture exact size");
    gw_machine *m = machine();
    if (gw_load_rom(m, rom, sizeof(rom)) != GW_OK) {
        gw_destroy(m);
        CHECK(0, "load fixture");
    }
    return m;
}

static void check_io_window(const char *path)
{
    gw_machine *m = load_fixture(path);
    gw_run_result r = run(m, 300u * GW_FIELD_TICKS);
    CHECK(r.stop_reason == GW_STOP_TARGET, "io window reaches target");
    CHECK(peek_byte(m, 0x00ff0000) == 0xff, "TxDATA read value");
    CHECK(peek_byte(m, 0x00ff0002) == 0x00, "RxDATA read value");
    CHECK(peek_byte(m, 0x00ff0004) == 0x00, "S-CTRL read value");
    CHECK(peek_byte(m, 0x00ff0006) == 0xff, "TxDATA port 2 read value");
    CHECK(peek_byte(m, 0x00ff0008) == 0x00, "RxDATA port 2 read value");
    CHECK(peek_byte(m, 0x00ff000a) == 0x00, "S-CTRL port 2 read value");
    CHECK(peek_byte(m, 0x00ff000c) == 0xff, "TxDATA port 3 read value");
    CHECK(peek_byte(m, 0x00ff000e) == 0x00, "RxDATA port 3 read value");
    CHECK(peek_byte(m, 0x00ff0010) == 0x00, "S-CTRL port 3 read value");
    CHECK(peek_byte(m, 0x00ff0012) == 0x40, "serial write does not touch port 0 control");
    CHECK(peek_byte(m, 0x00ff0014) == 0x40, "serial write does not touch the port control");
    check_observation(m, "io window");
    gw_destroy(m);
}

static void check_z80_ram_word(const char *path)
{
    gw_machine *m = load_fixture(path);
    gw_run_result r = run(m, 300u * GW_FIELD_TICKS);
    CHECK(r.stop_reason == GW_STOP_TARGET, "z80 ram reaches target");
    CHECK(peek_byte(m, 0x00ff0000) == 0x12, "word write stores the MSB only");
    CHECK(peek_byte(m, 0x00ff0002) == 0xbb, "word write leaves the odd byte unchanged");
    CHECK(peek_word(m, 0x00ff0004) == 0x1212, "word read duplicates the byte");
    CHECK(peek_byte(m, 0x00ff0006) == 0x12, "long access is two MSB-only word writes");
    CHECK(peek_byte(m, 0x00ff0008) == 0xee, "long access leaves the first odd byte");
    CHECK(peek_byte(m, 0x00ff000a) == 0x56, "long access stores the second MSB");
    CHECK(peek_byte(m, 0x00ff000c) == 0xee, "long access leaves the second odd byte");
    CHECK(peek_byte(m, 0x00ff0020) == 0xa5, "0xA02000 mirrors 0xA00000");
    CHECK(peek_byte(m, 0x00ff0022) == 0xa5, "upper RAM is distinct under the 8 KiB mask");
    CHECK(peek_byte(m, 0x00ff0024) == 0x33, "boundary word write stores the MSB");
    CHECK(peek_byte(m, 0x00ff0026) == 0x22, "boundary word write leaves the last byte");
    check_observation(m, "z80 ram");
    gw_destroy(m);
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

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8); p[1] = (uint8_t)value;
}

/* Run a short guest program and return the live machine so the caller can peek
 * the work-RAM cells it wrote before destroying it. */
static gw_machine *run_guest_machine(const uint8_t *program, size_t length,
                                     gw_run_result *result)
{
    uint8_t rom[FIXTURE_SIZE];
    gw_machine *m = machine();
    rom_init(rom, sizeof(rom));
    CHECK(length <= FIXTURE_SIZE - 0x200, "guest program fits");
    memcpy(rom + 0x200, program, length);
    if (gw_load_rom(m, rom, sizeof(rom)) != GW_OK) {
        gw_destroy(m);
        CHECK(0, "load public bus guest");
    }
    *result = run(m, 3000);
    return m;
}

static gw_run_result run_guest(const uint8_t *program, size_t length)
{
    gw_run_result r;
    gw_machine *m = run_guest_machine(program, length, &r);
    gw_destroy(m);
    return r;
}

/* move.w #0,%sr ; <read opcode> <address> ; bra.s * */
static gw_run_result run_read_guest(uint16_t opcode, uint32_t address)
{
    uint8_t program[12];
    put16(program, 0x46fc); put16(program + 2, 0x2700);
    put16(program + 4, opcode); put32(program + 6, address);
    put16(program + 10, 0x60fe);
    return run_guest(program, 12);
}

static void check_fail_closed(void)
{
    uint8_t odd_word[12];
    put16(odd_word, 0x33fc); put16(odd_word + 2, 0x0000);
    put32(odd_word + 4, 0x00a00001); put16(odd_word + 8, 0x60fe);
    gw_run_result odd = run_guest(odd_word, 10);
    CHECK(odd.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "odd z80 word stays fail-closed");
    CHECK(odd.fault_address == 0x00a00001, "odd z80 word reports the exact address");

    gw_run_result odd_read = run_read_guest(0x3039, 0x00a00001); /* move.w (abs).l,%d0 */
    CHECK(odd_read.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "odd z80 word read stays fail-closed");
    CHECK(odd_read.fault_address == 0x00a00001, "odd z80 word read reports the exact address");

    uint8_t serial_word[12];
    put16(serial_word, 0x33fc); put16(serial_word + 2, 0x0000);
    put32(serial_word + 4, 0x00a10010); put16(serial_word + 8, 0x60fe);
    gw_run_result serial = run_guest(serial_word, 10);
    CHECK(serial.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "serial word access stays fail-closed");
    CHECK(serial.fault_address == 0x00a10010, "serial word reports the exact address");

    gw_run_result above = run_read_guest(0x1039, 0x00a10021); /* move.b (abs).l,%d0 */
    CHECK(above.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "serial above window stays fail-closed");
    CHECK(above.fault_address == 0x00a10021, "serial above window reports the exact address");

    gw_run_result below = run_read_guest(0x1039, 0x00a0ffff);
    CHECK(below.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "address below the serial window stays fail-closed");
    CHECK(below.fault_address == 0x00a0ffff, "address below window reports the exact address");

    /* Without a BUSREQ the Z80 RAM read value is unknown; a byte reads 0xFF and
     * a word duplicates it to 0xFFFF, not a zero-extended 0x00FF. */
    uint8_t ungranted_word[16];
    put16(ungranted_word, 0x3039); put32(ungranted_word + 2, 0x00a00000);
    put16(ungranted_word + 6, 0x33c0); put32(ungranted_word + 8, 0x00ff0000);
    put16(ungranted_word + 12, 0x60fe);
    gw_run_result word_result;
    gw_machine *word_machine = run_guest_machine(ungranted_word, 14, &word_result);
    CHECK(word_result.stop_reason == GW_STOP_TARGET, "ungranted word read completes");
    CHECK(peek_word(word_machine, 0x00ff0000) == 0xffff,
          "ungranted word read duplicates the unknown byte");
    gw_destroy(word_machine);

    uint8_t ungranted_byte[16];
    put16(ungranted_byte, 0x1039); put32(ungranted_byte + 2, 0x00a00000);
    put16(ungranted_byte + 6, 0x13c0); put32(ungranted_byte + 8, 0x00ff0002);
    put16(ungranted_byte + 12, 0x60fe);
    gw_run_result byte_result;
    gw_machine *byte_machine = run_guest_machine(ungranted_byte, 14, &byte_result);
    CHECK(byte_result.stop_reason == GW_STOP_TARGET, "ungranted byte read completes");
    CHECK(peek_byte(byte_machine, 0x00ff0002) == 0xff,
          "ungranted byte read returns the unknown byte");
    gw_destroy(byte_machine);
}

int main(int argc, char **argv)
{
    CHECK(argc == 4, "usage: bus_window_contract <io_window.bin> <z80_ram_word.bin> <init_combined.bin>");
    check_io_window(argv[1]);
    check_z80_ram_word(argv[2]);
    check_combined(argv[3]);
    check_fail_closed();
    puts("bus_window_contract: PASS (serial window, Z80 word lane, fail-closed lanes)");
    return 0;
}
