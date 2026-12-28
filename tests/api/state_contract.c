/* SPDX-License-Identifier: MIT
 * The state serializer contract: the 64-byte little-endian header at its locked
 * offsets, the size identity, and (in the Task 2 legs) an independently
 * recomputed CRC-32 over the two spans. The buffer is heap-allocated because
 * GW_STATE_SIZE is roughly half a megabyte.
 *
 * The test includes the private struct and the serializer header by relative
 * path, so it needs no CMake include directory, and it registers
 * unconditionally, so every leg runs in both the hooks-on and hooks-off lanes.
 * "Save allocates nothing" is not asserted here: the accounting wrappers need a
 * non-const owner and both public state functions hold a const machine, so the
 * property is proven by the static no-allocation scan in
 * tests/evidence/state_format_contract.py, whose real-malloc control can fail.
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

/* The published API 13 surface: the version, the exact result sizes and the
 * closed reason set, checked as independent literals rather than a second copy
 * of the header. */
static void api13_surface(void)
{
    CHECK(GW_API_VERSION == 13, "API version 13");
    CHECK(gw_api_version() == 13, "reported API version 13");
    CHECK(sizeof(gw_state_result) == 64, "state result is 64 bytes");
    CHECK(sizeof(gw_state_load_result) == 72, "load result is 72 bytes");
    CHECK(GW_ERROR_STATE == 12, "state error is 12");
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
    puts("api 12 surface: PASS");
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
    CHECK(r.status == GW_ERROR_CAPACITY &&
          r.reason == GW_STATE_REASON_CAPACITY,
          "capacity refusal carries the typed CAPACITY reason");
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

/* The save is const: every machine byte, including the SRAM buffer and the
 * enable latch, is unchanged. The whole-struct heap copy is the only comparison
 * that also covers padding and the hooks tail; the SRAM and latch are named
 * explicitly so a failure says which invariant broke. The copy is freed with
 * free(), never gw_destroy (the ROM pointer is shared).
 *
 * Allocation freedom is proven by the static scan in
 * tests/evidence/state_format_contract.py. The per-instance allocation counters
 * cannot observe a call made through a const gw_machine, so asserting them here
 * would be vacuous rather than a guard. */
static void read_only(void)
{
    gw_machine *m = make_machine();
    struct gw_machine *copy;
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    gw_state_result r;
    size_t i;
    int save_intact = 1;

    CHECK(buffer != NULL, "read-only buffer allocation");
    copy = malloc(sizeof *copy);
    CHECK(copy != NULL, "read-only machine copy allocation");

    /* Seed the battery buffer and latch so a flush or a mutation would show. */
    memset(m->save, 0x5a, sizeof m->save);
    m->save_enabled = 1;
    memcpy(copy, m, sizeof *m);

    init_state_result(&r);
    CHECK(gw_get_state_data(m, buffer, GW_STATE_SIZE, &r) == GW_OK,
          "read-only save succeeds");

    CHECK(memcmp(copy, m, sizeof *m) == 0,
          "save leaves every machine byte unchanged");
    for (i = 0; i < sizeof m->save; ++i)
        if (m->save[i] != 0x5a) save_intact = 0;
    CHECK(save_intact, "save leaves the SRAM bytes unchanged");
    CHECK(m->save_enabled == 1, "save leaves the enable latch unchanged");

    free(copy);
    free(buffer);
    gw_destroy(m);
    puts("read only: PASS");
}

/* The writer never touches a byte outside the caller's GW_STATE_SIZE window and
 * refuses a capacity of GW_STATE_SIZE - 1 without writing anything. */
static void buffer_guards(void)
{
    gw_machine *m = make_machine();
    uint8_t *guarded = malloc(GW_STATE_SIZE + 2u);
    uint8_t *sentinel = malloc(GW_STATE_SIZE);
    uint8_t *unchanged = malloc(GW_STATE_SIZE);
    gw_state_result r;

    CHECK(guarded != NULL && sentinel != NULL && unchanged != NULL,
          "guard buffers");

    memset(guarded, 0x5a, GW_STATE_SIZE + 2u);
    init_state_result(&r);
    CHECK(gw_get_state_data(m, &guarded[1], GW_STATE_SIZE + 1u, &r) == GW_OK,
          "save into a guarded buffer succeeds");
    CHECK(guarded[0] == 0x5a, "byte before the output is untouched");
    CHECK(guarded[GW_STATE_SIZE + 1u] == 0x5a,
          "byte after the output is untouched");

    memset(sentinel, 0xc3, GW_STATE_SIZE);
    memcpy(unchanged, sentinel, GW_STATE_SIZE);
    init_state_result(&r);
    CHECK(gw_get_state_data(m, sentinel, GW_STATE_SIZE - 1u, &r) ==
          GW_ERROR_CAPACITY, "capacity-1 is refused with CAPACITY");
    CHECK(r.status == GW_ERROR_CAPACITY &&
          r.reason == GW_STATE_REASON_CAPACITY,
          "capacity refusal is typed");
    CHECK(memcmp(sentinel, unchanged, GW_STATE_SIZE) == 0,
          "capacity-1 leaves the buffer unchanged");

    free(guarded);
    free(sentinel);
    free(unchanged);
    gw_destroy(m);
    puts("buffer guards: PASS");
}

/* Two saves of one state are byte-identical, and an 0xAA-filled and a
 * 0x55-filled buffer produce identical output: a body byte left by a
 * mis-dispatched KIND would keep its fill and fail. The failure names the first
 * offset that retained the fill value. */
static void two_saves_and_no_holes(void)
{
    gw_machine *m = make_machine();
    uint8_t *a = malloc(GW_STATE_SIZE);
    uint8_t *b = malloc(GW_STATE_SIZE);
    size_t i;
    size_t first;

    CHECK(a != NULL && b != NULL, "no-hole buffers");

    CHECK(gw_state_write(m, a) == (size_t)GW_STATE_SIZE, "first save cursor");
    CHECK(gw_state_write(m, b) == (size_t)GW_STATE_SIZE, "second save cursor");
    CHECK(memcmp(a, b, GW_STATE_SIZE) == 0,
          "two saves of one state are byte-identical");

    memset(a, 0xAA, GW_STATE_SIZE);
    memset(b, 0x55, GW_STATE_SIZE);
    CHECK(gw_state_write(m, a) == (size_t)GW_STATE_SIZE, "0xAA save cursor");
    CHECK(gw_state_write(m, b) == (size_t)GW_STATE_SIZE, "0x55 save cursor");
    first = GW_STATE_SIZE;
    for (i = 0; i < GW_STATE_SIZE; ++i) {
        if (a[i] != b[i]) { first = i; break; }
    }
    if (first != GW_STATE_SIZE)
        fprintf(stderr, "state byte %lu retained the fill value\n",
                (unsigned long)first);
    CHECK(first == GW_STATE_SIZE,
          "0xAA and 0x55 outputs are byte-identical (no hole)");

    free(a);
    free(b);
    gw_destroy(m);
    puts("two saves and no holes: PASS");
}

/* Offset-independent differential helpers: the body is [GW_STATE_HEADER_SIZE,
 * GW_STATE_SIZE), so the CRC difference in the header is always asserted
 * separately. */
static size_t body_diff_count(const uint8_t *a, const uint8_t *b)
{
    size_t n = 0;
    for (size_t i = GW_STATE_HEADER_SIZE; i < GW_STATE_SIZE; ++i)
        if (a[i] != b[i]) ++n;
    return n;
}

static size_t body_first_diff(const uint8_t *a, const uint8_t *b)
{
    for (size_t i = GW_STATE_HEADER_SIZE; i < GW_STATE_SIZE; ++i)
        if (a[i] != b[i]) return i;
    return GW_STATE_SIZE;
}

static void save_pair(gw_machine *a, gw_machine *b, uint8_t *ba, uint8_t *bb)
{
    CHECK(gw_state_write(a, ba) == (size_t)GW_STATE_SIZE, "differential save a");
    CHECK(gw_state_write(b, bb) == (size_t)GW_STATE_SIZE, "differential save b");
}

/* gw_cold_init clears the whole event queue, not just event_count. The writer
 * emits every fixed-capacity event slot, so a machine that queued an event and
 * then cold-initialized must serialize identically to a freshly cold-initialized
 * machine. Without the queue clear, the dead entry changes the body bytes. */
static void cold_init_clears_events(void)
{
    gw_machine *a = make_machine();
    gw_machine *b = make_machine();
    uint8_t *ba = malloc(GW_STATE_SIZE);
    uint8_t *bb = malloc(GW_STATE_SIZE);
    gw_event event;

    CHECK(ba != NULL && bb != NULL, "cold-init event buffers");
    memset(&event, 0, sizeof event);
    event.struct_size = sizeof event;
    event.version = GW_API_VERSION;
    event.type = GW_EVENT_PAD_STATE;
    event.port = 0;
    event.mask = GW_BUTTON_A;
    event.tick = a->tick;
    CHECK(gw_schedule_event(a, &event) == GW_OK, "schedule an event");
    CHECK(a->event_count == 1, "the event is queued");
    CHECK(gw_cold_init(a) == GW_OK, "cold init after a queued event");
    CHECK(a->event_count == 0, "cold init zeroes the event count");
    save_pair(a, b, ba, bb);
    CHECK(memcmp(ba, bb, GW_STATE_SIZE) == 0,
          "cold init leaves no stale event bytes in the serialized body");

    free(ba);
    free(bb);
    gw_destroy(a);
    gw_destroy(b);
    puts("cold init clears events: PASS");
}

/* One pixel in two otherwise-identical machines changes exactly four body bytes,
 * in B,G,R,00 order on this little-endian host. Both sentinels carry a distinct
 * high byte, so all four bytes of the window differ. The stored CRC differs too,
 * and it is asserted outside the body diff. */
static void golden_pixel(void)
{
    gw_machine *a = make_machine();
    gw_machine *b = make_machine();
    uint8_t *ba = malloc(GW_STATE_SIZE);
    uint8_t *bb = malloc(GW_STATE_SIZE);
    static const uint8_t expect_a[4] = { 0x56, 0x34, 0x12, 0x01 };
    static const uint8_t expect_b[4] = { 0xEF, 0xCD, 0xAB, 0x00 };
    size_t d;
    size_t i;

    CHECK(ba != NULL && bb != NULL, "golden pixel buffers");
    a->video.buffers[a->video.back][0][0] = UINT32_C(0x01123456);
    b->video.buffers[b->video.back][0][0] = UINT32_C(0x00ABCDEF);
    save_pair(a, b, ba, bb);

    CHECK(body_diff_count(ba, bb) == 4u,
          "one pixel changes exactly four body bytes");
    d = body_first_diff(ba, bb);
    CHECK(d + 4u <= GW_STATE_SIZE, "the pixel window fits in the body");
    for (i = 0; i < 4u; ++i)
        CHECK(ba[d + i] == expect_a[i] && bb[d + i] == expect_b[i],
              "the pixel is written B,G,R,00 little-endian");
    CHECK(le32(ba + GW_STATE_OFF_CRC32) != le32(bb + GW_STATE_OFF_CRC32),
          "the pixel difference changes the stored CRC");

    free(ba);
    free(bb);
    gw_destroy(a);
    gw_destroy(b);
    puts("golden pixel: PASS");
}

/* Only buffers[video.back] travels. A change in the inactive buffer must not
 * reach the bytes; flipping back makes the other buffer active and its pixel
 * must then travel (positive control). */
static void active_only(void)
{
    gw_machine *a = make_machine();
    gw_machine *b = make_machine();
    uint8_t *ba = malloc(GW_STATE_SIZE);
    uint8_t *bb = malloc(GW_STATE_SIZE);
    static const uint8_t pixel_le[4] = { 0x56, 0x34, 0x12, 0x01 };
    size_t d;

    CHECK(ba != NULL && bb != NULL, "active-only buffers");

    a->video.buffers[a->video.back ^ 1u][0][0] = UINT32_C(0x01123456);
    save_pair(a, b, ba, bb);
    CHECK(memcmp(ba, bb, GW_STATE_SIZE) == 0,
          "the inactive pixel buffer does not change the bytes");

    a->video.back = (uint8_t)(a->video.back ^ 1u);
    save_pair(a, b, ba, bb);
    CHECK(memcmp(ba, bb, GW_STATE_SIZE) != 0,
          "flipping back makes the other buffer's pixel travel");
    d = body_first_diff(ba, bb);
    CHECK(d + 4u <= GW_STATE_SIZE, "the newly active pixel window fits");
    CHECK(memcmp(ba + d, pixel_le, 4u) == 0,
          "the newly active buffer's pixel appears in the body");

    free(ba);
    free(bb);
    gw_destroy(a);
    gw_destroy(b);
    puts("active only: PASS");
}

/* video.next_line_tick is derived and excluded; video.next_line is serialized.
 * The four config-derived live duplicates carry no on-disk form; the canonical
 * config.profile identity field does. */
static void derived_and_config_copy_absent(void)
{
    gw_machine *a = make_machine();
    gw_machine *b = make_machine();
    uint8_t *ba = malloc(GW_STATE_SIZE);
    uint8_t *bb = malloc(GW_STATE_SIZE);
    size_t i;

    CHECK(ba != NULL && bb != NULL, "derived buffers");

    a->video.next_line_tick =
        b->video.next_line_tick ^ UINT64_C(0xFFFFFFFFFFFFFFFF);
    save_pair(a, b, ba, bb);
    CHECK(memcmp(ba, bb, GW_STATE_SIZE) == 0,
          "video.next_line_tick does not change the bytes");
    a->video.next_line_tick = b->video.next_line_tick;

    a->video.next_line = b->video.next_line ^ UINT64_C(0xFFFFFFFFFFFFFFFF);
    save_pair(a, b, ba, bb);
    CHECK(body_diff_count(ba, bb) == 8u,
          "video.next_line changes exactly eight body bytes");
    a->video.next_line = b->video.next_line;

    a->audio.rate_hz = b->audio.rate_hz ^ UINT32_C(0x00000001);
    save_pair(a, b, ba, bb);
    CHECK(memcmp(ba, bb, GW_STATE_SIZE) == 0,
          "audio.rate_hz does not change the bytes");
    a->audio.rate_hz = b->audio.rate_hz;

    a->save_profile = b->save_profile ^ UINT32_C(0x00000001);
    save_pair(a, b, ba, bb);
    CHECK(memcmp(ba, bb, GW_STATE_SIZE) == 0,
          "save_profile does not change the bytes");
    a->save_profile = b->save_profile;

    a->mapper_profile = b->mapper_profile ^ UINT32_C(0x00000001);
    save_pair(a, b, ba, bb);
    CHECK(memcmp(ba, bb, GW_STATE_SIZE) == 0,
          "mapper_profile does not change the bytes");
    a->mapper_profile = b->mapper_profile;

    for (i = 0; i < GW_IO_PORTS; ++i)
        a->io.device[i] = (uint8_t)(b->io.device[i] ^ 0xFFu);
    save_pair(a, b, ba, bb);
    CHECK(memcmp(ba, bb, GW_STATE_SIZE) == 0,
          "io.device does not change the bytes");
    for (i = 0; i < GW_IO_PORTS; ++i) a->io.device[i] = b->io.device[i];

    a->config.profile = b->config.profile ^ UINT32_C(0xFFFFFFFF);
    save_pair(a, b, ba, bb);
    CHECK(body_diff_count(ba, bb) == 4u,
          "config.profile changes exactly four body bytes");

    free(ba);
    free(bb);
    gw_destroy(a);
    gw_destroy(b);
    puts("derived and config copy absent: PASS");
}

/* The SRAM bytes travel in order, with no flush and no reordering. */
static void sram_travels(void)
{
    gw_machine *a = make_machine();
    gw_machine *b = make_machine();
    uint8_t *ba = malloc(GW_STATE_SIZE);
    uint8_t *bb = malloc(GW_STATE_SIZE);
    static const uint8_t run[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    size_t i;
    size_t d;

    CHECK(ba != NULL && bb != NULL, "sram buffers");
    for (i = 0; i < sizeof run; ++i) {
        a->save[100u + i] = run[i];
        b->save[100u + i] = 0;
    }
    save_pair(a, b, ba, bb);
    CHECK(body_diff_count(ba, bb) == sizeof run,
          "the SRAM run travels as exactly that many bytes");
    d = body_first_diff(ba, bb);
    CHECK(d + sizeof run <= GW_STATE_SIZE, "the SRAM run fits in the body");
    CHECK(memcmp(ba + d, run, sizeof run) == 0,
          "the SRAM run travels in order");

    free(ba);
    free(bb);
    gw_destroy(a);
    gw_destroy(b);
    puts("sram travels: PASS");
}

/* The pin file is the single committed home of the published byte count and
 * the deterministic minimal machine's CRC-32. This leg binds both to what the
 * compiler and the writer actually produce, so a changed constant, a changed
 * body byte, or a stale pin fails here in both lanes. The Python
 * state_format_contract binds the same pin to the docs prose. */
static void size_pin(void)
{
    gw_machine *m = make_machine();
    uint8_t *buffer = malloc(GW_STATE_SIZE);
    FILE *file;
    char line[128];
    unsigned long pin_size = 0;
    unsigned long historical_crc = 0;
    int size_lines = 0;
    int crc_lines = 0;
    uint32_t crc, historical;
    uint8_t *historical_bytes;

    historical_bytes = malloc(GW_STATE_SIZE);
    CHECK(buffer != NULL && historical_bytes != NULL, "pin buffer allocation");
    CHECK(gw_state_write(m, buffer) == (size_t)GW_STATE_SIZE, "pin save cursor");
    crc = le32(buffer + GW_STATE_OFF_CRC32);

    file = fopen(GW_STATE_SIZE_PIN, "rb");
    if (file == NULL) {
        fprintf(stderr, "FAIL: cannot open state pin %s\n", GW_STATE_SIZE_PIN);
        exit(1);
    }
    while (fgets(line, sizeof line, file) != NULL) {
        unsigned long value = 0;
        if (sscanf(line, "size=%lu", &value) == 1) {
            pin_size = value;
            ++size_lines;
        } else if (sscanf(line, "crc32=%lx", &value) == 1) {
            historical_crc = value;
            ++crc_lines;
        }
    }
    fclose(file);

    if (size_lines != 1) {
        fprintf(stderr, "FAIL: %s has %d size= lines, expected exactly one\n",
                GW_STATE_SIZE_PIN, size_lines);
        exit(1);
    }
    if (crc_lines != 1) {
        fprintf(stderr, "FAIL: %s has %d crc32= lines, expected exactly one\n",
                GW_STATE_SIZE_PIN, crc_lines);
        exit(1);
    }
    if (pin_size != (unsigned long)GW_STATE_SIZE) {
        fprintf(stderr, "FAIL: pinned size %lu != GW_STATE_SIZE %lu in %s\n",
                pin_size, (unsigned long)GW_STATE_SIZE, GW_STATE_SIZE_PIN);
        exit(1);
    }
    memcpy(historical_bytes, buffer, GW_STATE_SIZE);
    historical_bytes[GW_STATE_OFF_API_VERSION] = 12u;
    historical_bytes[GW_STATE_OFF_API_VERSION + 1u] = 0u;
    historical_bytes[GW_STATE_OFF_API_VERSION + 2u] = 0u;
    historical_bytes[GW_STATE_OFF_API_VERSION + 3u] = 0u;
    historical = compute_crc32(historical_bytes);
    if ((uint32_t)historical_crc != historical || crc != UINT32_C(0xe9fb9221)) {
        fprintf(stderr,
                "FAIL: historical API-12 CRC %08lx / recomputed %08x; API-13 CRC %08x\n",
                historical_crc, (unsigned)historical, (unsigned)crc);
        exit(1);
    }
    printf("state_size_pin=%lu\n", pin_size);
    printf("state_crc32_api12_pin=%08lx\n", historical_crc);
    printf("state_crc32_api13=%08x\n", (unsigned)crc);

    free(buffer);
    free(historical_bytes);
    gw_destroy(m);
    puts("size pin: PASS");
}

int main(void)
{
    header_fields();
    header_and_crc();
    size_print();
    size_pin();
    api13_surface();
    result_refusal();
    read_only();
    buffer_guards();
    cold_init_clears_events();
    two_saves_and_no_holes();
    golden_pixel();
    active_only();
    derived_and_config_copy_absent();
    sram_travels();
    puts("state_contract: PASS");
    return 0;
}
