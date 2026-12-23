/* SPDX-License-Identifier: MIT
 * The state loader contract: a valid state saved from one machine loads into a
 * fresh same-config machine through the public gw_set_state_data and
 * re-serializes to the same body bytes. The destination is a fresh machine with
 * the same deterministic ROM and config, so the ROM and config identity gates
 * pass and the apply is the only write.
 *
 * The test includes the private struct and the serializer header by relative
 * path, so it needs no CMake include directory. The hooks-only cursor accessors
 * and allocation counters are used only in the hooks build; the lane registers
 * unconditionally so the hooks-off production build exercises the same public
 * surface.
 */
#include "../../src/internal.h"
#include "../../src/state.h"
#include "../../src/state_roster.h"
#include "contract.h"

static gw_config load_config(void)
{
    gw_config c = { sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, { GW_DEVICE_PAD3, GW_DEVICE_PAD3 }, 22050 };
    return c;
}

/* A deterministic minimal machine: a 2048-byte BRA-self cartridge, cold init.
 * Every call builds the same ROM bytes, so two machines share rom_size and
 * rom_digest and the ROM identity gate passes. */
static gw_machine *make_machine(void)
{
    gw_config c = load_config();
    uint8_t rom[2048];
    gw_machine *m = NULL;
    rom_init(rom, sizeof(rom));
    CHECK(gw_create(&c, &m) == GW_OK, "create machine");
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load rom");
    return m;
}

static void init_load_result(gw_state_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

/* A valid state round-trips: run the source past one published field, advance
 * audio.first_index through gw_audio_read so the LOAD-05 equality is non-zero,
 * save, load into a fresh machine, and re-serialize. */
static void happy_path(void)
{
    gw_machine *source = make_machine();
    gw_machine *dest = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    uint8_t *reserialized = malloc(GW_STATE_SIZE);
    gw_state_load_result r;
    gw_audio_read_result ar;
    int16_t pcm[2 * 64];
    size_t i;
    int body_same = 1;
    int header_same = 1;

    CHECK(buffer != NULL && reserialized != NULL, "happy path buffers");
    /* Two field periods publish field 1, so front_sequence is non-zero and the
     * save-time field-sequence assertion cannot pass as 0 == 0. */
    run(source, (uint64_t)2 * GW_FIELD_TICKS);
    CHECK(source->video.front_sequence > 0,
          "source published at least one field");
    memset(&ar, 0, sizeof(ar));
    ar.struct_size = sizeof(ar);
    ar.version = GW_API_VERSION;
    CHECK(gw_audio_read(source, pcm, 64, &ar) == GW_OK, "source audio read");
    CHECK(source->audio.first_index > 0, "source audio first index advanced");
    CHECK(gw_state_write(source, buffer) == (size_t)GW_STATE_SIZE,
          "save source state");

    init_load_result(&r);
    CHECK(gw_set_state_data(dest, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "load into a fresh machine");
    CHECK(r.status == GW_OK, "result status GW_OK");
    CHECK(r.reason == GW_STATE_REASON_NONE, "result reason NONE");
    CHECK(r.flags == 0, "result flags zero");
    CHECK(r.state_size == (uint32_t)GW_STATE_SIZE, "result state_size");
    CHECK(r.format_version == GW_STATE_FORMAT_VERSION, "result format_version");
    CHECK(r.behaviour_revision == GW_STATE_BEHAVIOUR_REVISION,
          "result behaviour_revision");
    CHECK(r.emulated_tick == source->tick && r.emulated_tick != 0,
          "result emulated_tick equals the restored non-zero tick");
    CHECK(r.audio_first_index == source->audio.first_index &&
          r.audio_first_index > 0,
          "result audio_first_index equals the restored non-zero source index");
    CHECK(r.rom_digest == source->rom_digest, "result rom_digest");
    CHECK(dest->audio.first_index == source->audio.first_index,
          "restored audio first index");
    CHECK(r.emulated_field_sequence == source->video.front_sequence &&
          r.emulated_field_sequence > 0,
          "result field sequence is the non-zero save-time value");
    CHECK(dest->video.front_sequence == 0,
          "loaded front_sequence is reset, not restored");
    CHECK(r.reserved[0] == 0 && r.reserved[1] == 0, "result reserved zero");

    CHECK(gw_state_write(dest, reserialized) == (size_t)GW_STATE_SIZE,
          "re-serialize the loaded machine");
    for (i = GW_STATE_HEADER_SIZE; i < GW_STATE_SIZE; ++i)
        if (buffer[i] != reserialized[i]) body_same = 0;
    for (i = 0; i < GW_STATE_HEADER_SIZE; ++i) {
        if (i >= GW_STATE_OFF_CRC32 && i < GW_STATE_OFF_FLAGS) continue;
        if (i >= GW_STATE_OFF_FIELD_SEQUENCE && i < GW_STATE_HEADER_SIZE)
            continue;
        if (buffer[i] != reserialized[i]) header_same = 0;
    }
    CHECK(body_same, "loaded machine re-serializes to the same body");
    CHECK(header_same,
          "loaded machine re-serializes to the same header outside crc and "
          "field sequence");

#ifdef GW_TEST_HOOKS
    /* The validate accessor runs on the const source itself: it writes nothing,
     * so the const signature is load-bearing. The apply accessor runs on a
     * disposable heap copy, freed with free() because the ROM is shared. */
    CHECK(gw_test_state_validate_cursor(source, buffer, GW_STATE_SIZE) ==
          (size_t)GW_STATE_SIZE, "validate cursor ends at GW_STATE_SIZE");
    {
        gw_machine *scratch = make_machine();
        gw_machine *copy = malloc(sizeof(struct gw_machine));
        CHECK(copy != NULL, "cursor copy allocation");
        memcpy(copy, scratch, sizeof(struct gw_machine));
        CHECK(gw_test_state_apply_cursor(copy, buffer, GW_STATE_SIZE) ==
              (size_t)GW_STATE_SIZE, "apply cursor ends at GW_STATE_SIZE");
        free(copy);
        gw_destroy(scratch);
    }
#endif

    free(buffer);
    free(reserialized);
    gw_destroy(dest);
    gw_destroy(source);
    puts("happy path: PASS");
}

int main(int argc, char **argv)
{
    CHECK(argc == 2, "fixture directory argument");
    (void)argv;
    happy_path();
    puts("state_load_contract: PASS");
    return 0;
}
