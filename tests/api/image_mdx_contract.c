/* SPDX-License-Identifier: MIT
 * Phase 39 MDX contract. Proves the explicit-hint authority, the marker-only
 * AUTO rule, the single skip-4/XOR-0x40 transform, the even-length rule and the
 * decoded load end to end against an authored raw twin. The encoder here is
 * written from the construction and never calls the decoder, so a shared wrong
 * transform cannot cancel out.
 */
#include "contract.h"
#ifdef GW_TEST_HOOKS
#include "internal.h"
#include "image.h"
#endif

#define RAW_BLOCK 16384u
#define MDX_PREFIX 4u

static void init_info(gw_image_info *info)
{
    memset(info, 0, sizeof(*info));
    info->struct_size = sizeof(*info);
    info->version = GW_API_VERSION;
}

static void init_result(gw_load_result *r)
{
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->version = GW_API_VERSION;
}

static gw_machine *save_machine(void)
{
    gw_machine *m = NULL;
    gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, {0, 0}, 0};
    c.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
    CHECK(gw_create(&c, &m) == GW_OK, "save machine create");
    return m;
}

static gw_machine *mapper_machine(void)
{
    gw_machine *m = NULL;
    gw_config c = {sizeof(c), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 1, {0, 0}, 0};
    c.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
    CHECK(gw_create(&c, &m) == GW_OK, "mapper machine create");
    return m;
}

static gw_machine *seeded_machine(void)
{
    uint8_t raw[1024];
    gw_machine *m = machine();
    rom_init(raw, sizeof(raw));
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), NULL) == GW_OK, "seed raw load");
    return m;
}

/* Load-path rejection: distinct reason at the expected stage and no machine,
 * allocation-count, owned-bytes or owned-bytes-peak change. */
static void expect_reject_at(gw_machine *m, const uint8_t *rom, size_t size,
    uint32_t hint, uint32_t stage, uint32_t reason, const char *name)
{
    gw_diagnostic_record before = snapshot(m), after;
    uint8_t ram_before[GW_RAM_SIZE], ram_after[GW_RAM_SIZE];
    uint8_t rom_before[1024], rom_after[1024];
    gw_load_result r;
    uint64_t alloc_before = gw_test_allocation_count(m);
    size_t owned_before = gw_test_owned_bytes_current(m);
    size_t peak_before = gw_test_owned_bytes_peak(m);

    CHECK(gw_peek_memory(m, 0xff0000, ram_before, sizeof(ram_before)) == GW_OK,
          "prior RAM for MDX rejection");
    CHECK(gw_peek_memory(m, 0, rom_before, sizeof(rom_before)) == GW_OK,
          "prior ROM for MDX rejection");
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, rom, size, hint, &r) == GW_ERROR_ROM, name);
    CHECK(r.status == GW_ERROR_ROM && r.stage == stage && r.reason == reason, name);
    CHECK(r.observed_size == (uint64_t)size, name);
    CHECK(r.flags == 0 && r.reserved[0] == 0 && r.reserved[1] == 0, name);
    after = snapshot(m);
    CHECK(memcmp(&before, &after, sizeof(before)) == 0, name);
    CHECK(gw_peek_memory(m, 0xff0000, ram_after, sizeof(ram_after)) == GW_OK, name);
    CHECK(gw_peek_memory(m, 0, rom_after, sizeof(rom_after)) == GW_OK, name);
    CHECK(memcmp(ram_before, ram_after, sizeof(ram_after)) == 0, name);
    CHECK(memcmp(rom_before, rom_after, sizeof(rom_after)) == 0, name);
    CHECK(gw_test_allocation_count(m) == alloc_before, name);
    CHECK(gw_test_owned_bytes_current(m) == owned_before, name);
    CHECK(gw_test_owned_bytes_peak(m) == peak_before, name);
}

/* The authored raw twin: rom_init's vectors and region declaration survive so
 * the decoded load reaches the cartridge gates, every other byte carries a
 * deterministic pattern, and the last byte is 0xAA so a dropped trailing byte is
 * observable. */
static void build_raw_twin(uint8_t *raw, size_t size)
{
    rom_init(raw, size);
    for (size_t i = 0; i < size; ++i) {
        if (i < 8u || (i >= 0x1F0u && i <= 0x1F2u)) continue;
        raw[i] = (uint8_t)(i * 37u + 11u);
    }
    raw[size - 1u] = 0xAA;
}

/* Independent encoder: an opaque four-byte prefix, then every raw byte XORed
 * with 0x40, then an optional trailing padding byte. It never calls
 * gw_image_mdx_*. */
static void encode_mdx(const uint8_t *raw, size_t raw_size, int has_trailing,
    uint8_t trailing, uint8_t *out)
{
    out[0] = 0xDE;
    out[1] = 0xAD;
    out[2] = 0xBE;
    out[3] = 0xEF;
    for (size_t i = 0; i < raw_size; ++i)
        out[MDX_PREFIX + i] = raw[i] ^ 0x40;
    if (has_trailing)
        out[MDX_PREFIX + raw_size] = trailing;
}

/* Independent SMD encoder: the documented 512-byte header, then the odd-first
 * 16 KiB de-interleave written from the construction. It never calls
 * gw_image_smd_*, so a shared wrong mapping cannot cancel out. */
static void encode_smd(const uint8_t *raw, size_t raw_size, uint8_t *out)
{
    size_t blocks = raw_size / RAW_BLOCK;

    memset(out, 0, 512u);
    out[0x00] = (uint8_t)blocks;
    out[0x01] = 0x03;
    out[0x08] = 0xaa;
    out[0x09] = 0xbb;
    out[0x0a] = 0x06;
    for (size_t b = 0; b < blocks; ++b) {
        uint8_t *block = out + 512u + b * RAW_BLOCK;
        for (size_t i = 0; i < RAW_BLOCK / 2u; ++i) {
            block[i] = raw[b * RAW_BLOCK + 2u * i + 1u];             /* odd decoded */
            block[RAW_BLOCK / 2u + i] = raw[b * RAW_BLOCK + 2u * i]; /* even decoded */
        }
    }
}

/* End-to-end decode: a marker-less MDX behind the explicit hint loads to its raw
 * twin, and both the present and the absent trailing byte decode to the same
 * even body. */
static void mdx_known_answer_load(void)
{
    uint8_t raw[RAW_BLOCK];
    uint8_t container[MDX_PREFIX + RAW_BLOCK + 1u];
    uint8_t peeked[RAW_BLOCK];
    gw_machine *m = machine();
    gw_load_result r;
    gw_image_info info;
    size_t fixture_a_size = MDX_PREFIX + RAW_BLOCK;
    size_t fixture_b_size = MDX_PREFIX + RAW_BLOCK + 1u;

    build_raw_twin(raw, sizeof(raw));

    /* Fixture A: no trailing byte. */
    encode_mdx(raw, sizeof(raw), 0, 0, container);
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, container, fixture_a_size,
          GW_IMAGE_FORMAT_MDX, &r) == GW_OK,
          "marker-less MDX hint decodes fixture A");
    CHECK(r.status == GW_OK && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
          r.reason == GW_LOAD_REASON_NONE,
          "fixture A decodes to a cartridge success");
    CHECK(r.observed_size == (uint64_t)fixture_a_size,
          "fixture A reports the container length as observed size");
    init_info(&info);
    CHECK(gw_get_image_info(m, &info) == GW_OK, "fixture A image info");
    CHECK(info.format == GW_IMAGE_FORMAT_MDX, "fixture A reports format MDX");
    CHECK(info.rom_size == RAW_BLOCK, "fixture A decoded size is the raw twin length");
    CHECK(info.input_size == (uint64_t)fixture_a_size,
          "fixture A input size is the container length");
    CHECK(info.input_digest != info.rom_digest,
          "fixture A container and decoded digests differ");
    CHECK(gw_peek_memory(m, 0, peeked, sizeof(peeked)) == GW_OK,
          "fixture A decoded ROM is readable");
    CHECK(memcmp(peeked, raw, sizeof(raw)) == 0,
          "fixture A decoded bytes match the raw twin");

    /* Fixture B: a trailing 0xFF is padding and is dropped, not XORed in. */
    encode_mdx(raw, sizeof(raw), 1, 0xFF, container);
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, container, fixture_b_size,
          GW_IMAGE_FORMAT_MDX, &r) == GW_OK,
          "fixture B with a trailing byte decodes to the raw twin");
    CHECK(r.observed_size == (uint64_t)fixture_b_size,
          "fixture B reports the container length as observed size");
    init_info(&info);
    CHECK(gw_get_image_info(m, &info) == GW_OK, "fixture B image info");
    CHECK(info.rom_size == RAW_BLOCK, "fixture B decoded size is the raw twin length");
    CHECK(gw_peek_memory(m, 0, peeked, sizeof(peeked)) == GW_OK,
          "fixture B decoded ROM is readable");
    CHECK(peeked[RAW_BLOCK - 1u] == 0xAA, "fixture B drops the trailing byte");
    CHECK(memcmp(peeked, raw, sizeof(raw)) == 0,
          "fixture B decoded bytes match the raw twin");

    gw_destroy(m);
}

/* MDX-04: an already-decoded image passed with an SMD hint is refused at the
 * image stage as ambiguous. It is never silently accepted as RAW and never
 * decoded a second time, and the machine and every allocation counter are
 * unchanged. The guard is the !smd_marker term in src/image.c; the mutation gate
 * removes it in a copied tree and requires the first assertion here to fail. */
static void guard_double_normalization(void)
{
    /* Case 1: decode a valid one-block SMD, then hand the decoded bytes back
     * with an SMD hint. A decoded raw twin has no SMD copier header, so the
     * hint/content disagreement is ambiguous rather than a silent RAW load. */
    {
        uint8_t raw[RAW_BLOCK];
        uint8_t container[512u + RAW_BLOCK];
        uint8_t decoded[RAW_BLOCK];
        gw_machine *m = machine();
        gw_load_result r;

        rom_init(raw, sizeof(raw));
        encode_smd(raw, sizeof(raw), container);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_AUTO, &r) == GW_OK,
              "guard: the valid SMD decodes before the relabel");
        CHECK(gw_peek_memory(m, 0, decoded, sizeof(decoded)) == GW_OK,
              "guard: the decoded SMD is readable");
        CHECK(memcmp(decoded, raw, sizeof(raw)) == 0,
              "guard: the decoded SMD equals its raw twin");
        expect_reject_at(m, decoded, sizeof(decoded), GW_IMAGE_FORMAT_SMD,
            GW_LOAD_STAGE_IMAGE, GW_LOAD_REASON_IMAGE_AMBIGUOUS,
            "already-decoded image with an SMD hint is ambiguous");
        gw_destroy(m);
    }

    /* Case 2: a decoded twin that itself carries both SMD header evidence and
     * the RAW SEGA marker is ambiguous too. The disagreement check runs before
     * the header matrix, so a mislabeled decoded image never loads. */
    {
        uint8_t raw[RAW_BLOCK];
        uint8_t container[512u + RAW_BLOCK];
        uint8_t decoded[RAW_BLOCK];
        gw_machine *m = machine();
        gw_load_result r;

        rom_init(raw, sizeof(raw));
        raw[0x08] = 0xaa;
        raw[0x09] = 0xbb;
        raw[0x0a] = 0x06;
        memcpy(raw + 0x100, "SEGA", 4);
        encode_smd(raw, sizeof(raw), container);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_AUTO, &r) == GW_OK,
              "guard: the mislabeled decoded twin decodes before the relabel");
        CHECK(gw_peek_memory(m, 0, decoded, sizeof(decoded)) == GW_OK,
              "guard: the mislabeled decoded twin is readable");
        CHECK(memcmp(decoded, raw, sizeof(raw)) == 0,
              "guard: the mislabeled decoded twin equals its raw twin");
        expect_reject_at(m, decoded, sizeof(decoded), GW_IMAGE_FORMAT_SMD,
            GW_LOAD_STAGE_IMAGE, GW_LOAD_REASON_IMAGE_AMBIGUOUS,
            "already-decoded image carrying SMD and RAW evidence is ambiguous");
        gw_destroy(m);
    }
}

/* Task 1 hint authority: an explicit hint selects MDX without the marker, AUTO
 * selects it only on the marker, an SMD hint on the same bytes is ambiguous, and
 * a container shorter than the prefix is truncated without underflow. */
static void task1_hint_authority(void)
{
    uint8_t raw[RAW_BLOCK];
    uint8_t container[MDX_PREFIX + RAW_BLOCK];
    uint8_t marked[MDX_PREFIX + RAW_BLOCK];
    gw_machine *m = machine();
    gw_image_info info;
    gw_load_result r;
    size_t container_size = MDX_PREFIX + RAW_BLOCK;

    build_raw_twin(raw, sizeof(raw));
    encode_mdx(raw, sizeof(raw), 0, 0, container);

    /* The explicit hint alone selects MDX; the marker is not required. */
    init_info(&info);
    CHECK(gw_classify_image(container, container_size, GW_IMAGE_FORMAT_MDX,
          &info) == GW_OK, "explicit MDX hint selects marker-less MDX");
    CHECK(info.format == GW_IMAGE_FORMAT_MDX && info.rom_size == RAW_BLOCK,
          "explicit MDX hint reports the decoded length");
    CHECK(info.rom_digest == gw_image_mdx_digest(container, container_size),
          "classifier reports the MDX decoded digest");
    CHECK(info.rom_digest != info.input_digest,
          "classifier MDX decoded digest differs from the container digest");

    /* A rejected MDX classification leaves the decoded digest zero. */
    init_info(&info);
    CHECK(gw_classify_image(container, MDX_PREFIX, GW_IMAGE_FORMAT_MDX,
          &info) == GW_ERROR_ROM, "four-byte MDX container rejects classification");
    CHECK(info.rom_digest == 0, "classifier leaves the MDX digest zero on rejection");

    /* Under AUTO the same bytes stay RAW because there is no marker. */
    init_info(&info);
    CHECK(gw_classify_image(container, container_size, GW_IMAGE_FORMAT_AUTO,
          &info) == GW_OK, "AUTO on marker-less MDX bytes classifies RAW");
    CHECK(info.format == GW_IMAGE_FORMAT_RAW && info.rom_size == container_size,
          "AUTO on marker-less MDX bytes reports the RAW size");

    /* The marker at 0x104 is the XOR image of SEGA at decoded 0x100; with it
     * present AUTO selects MDX. */
    memcpy(marked, container, container_size);
    marked[0x104] = 0x13;
    marked[0x105] = 0x05;
    marked[0x106] = 0x07;
    marked[0x107] = 0x01;
    init_info(&info);
    CHECK(gw_classify_image(marked, container_size, GW_IMAGE_FORMAT_AUTO,
          &info) == GW_OK, "AUTO selects MDX only when the marker is present");
    CHECK(info.format == GW_IMAGE_FORMAT_MDX && info.rom_size == RAW_BLOCK,
          "AUTO with the marker reports the decoded length");

    /* An SMD hint on the same MDX bytes is ambiguous, never a decode. */
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, container, container_size, GW_IMAGE_FORMAT_SMD,
          &r) == GW_ERROR_ROM, "SMD hint on MDX bytes rejects");
    CHECK(r.stage == GW_LOAD_STAGE_IMAGE &&
          r.reason == GW_LOAD_REASON_IMAGE_AMBIGUOUS,
          "SMD hint on MDX bytes is image-ambiguous");

    /* A container shorter than the prefix is truncated, never an underflow. */
    for (size_t size = 0; size < MDX_PREFIX; ++size) {
        uint8_t tiny[MDX_PREFIX] = {0xDE, 0xAD, 0xBE, 0xEF};
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, tiny, size, GW_IMAGE_FORMAT_MDX, &r) ==
              GW_ERROR_ROM, "short MDX container rejects");
        CHECK(r.stage == GW_LOAD_STAGE_IMAGE &&
              r.reason == GW_LOAD_REASON_IMAGE_TRUNCATED,
              "short MDX container is image-truncated");
    }

    gw_destroy(m);
}

/* Task 2 hint/marker matrix, size-never-selects rule, truncation and
 * decoded-size bounds, and the even-length rule on both fixtures. Every
 * assertion name is distinct so the mutation gate can match a first failure. */
static void task_hint_matrix(void)
{
    uint8_t raw[RAW_BLOCK];
    /* Sized for Fixture B: the same buffer also carries the trailing byte. */
    uint8_t container[MDX_PREFIX + RAW_BLOCK + 1u];
    uint8_t marked[MDX_PREFIX + RAW_BLOCK];
    uint8_t sega_raw[1024];
    uint8_t no_marker_1028[1028];
    uint8_t no_marker_1029[1029];
    gw_machine *m = machine();
    gw_image_info info;
    gw_load_result r;
    size_t container_size = MDX_PREFIX + RAW_BLOCK;

    build_raw_twin(raw, sizeof(raw));
    encode_mdx(raw, sizeof(raw), 0, 0, container);

    /* The explicit hint decodes a marker-less container. */
    init_info(&info);
    CHECK(gw_classify_image(container, container_size, GW_IMAGE_FORMAT_MDX,
          &info) == GW_OK,
          "hint matrix: explicit hint decodes a marker-less container");
    CHECK(info.format == GW_IMAGE_FORMAT_MDX && info.rom_size == RAW_BLOCK,
          "hint matrix: explicit hint reports the decoded size");

    /* AUTO selects MDX only on the marker. */
    memcpy(marked, container, container_size);
    marked[0x104] = 0x13;
    marked[0x105] = 0x05;
    marked[0x106] = 0x07;
    marked[0x107] = 0x01;
    init_info(&info);
    CHECK(gw_classify_image(marked, container_size, GW_IMAGE_FORMAT_AUTO,
          &info) == GW_OK,
          "hint matrix: AUTO selects MDX on the marker");
    CHECK(info.format == GW_IMAGE_FORMAT_MDX && info.rom_size == RAW_BLOCK,
          "hint matrix: AUTO marker reports the decoded size");
    init_info(&info);
    CHECK(gw_classify_image(container, container_size, GW_IMAGE_FORMAT_AUTO,
          &info) == GW_OK,
          "hint matrix: AUTO without the marker stays RAW");
    CHECK(info.format == GW_IMAGE_FORMAT_RAW && info.rom_size == container_size,
          "hint matrix: AUTO without the marker reports the container size");

    /* No size parity or length heuristic selects MDX. */
    rom_init(no_marker_1028, sizeof(no_marker_1028));
    init_info(&info);
    CHECK(gw_classify_image(no_marker_1028, sizeof(no_marker_1028),
          GW_IMAGE_FORMAT_AUTO, &info) == GW_OK,
          "hint matrix: marker-less 1028 bytes under AUTO stays RAW");
    CHECK(info.format == GW_IMAGE_FORMAT_RAW && info.rom_size == 1028,
          "hint matrix: marker-less 1028 bytes reports the RAW size");
    rom_init(no_marker_1029, sizeof(no_marker_1029));
    init_info(&info);
    CHECK(gw_classify_image(no_marker_1029, sizeof(no_marker_1029),
          GW_IMAGE_FORMAT_AUTO, &info) == GW_OK,
          "hint matrix: marker-less 1029 bytes under AUTO stays RAW");
    CHECK(info.format == GW_IMAGE_FORMAT_RAW && info.rom_size == 1029,
          "hint matrix: marker-less 1029 bytes reports the RAW size");

    /* SMD and RAW hints on MDX bytes (the marker-bearing container) stay
     * ambiguous. */
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, marked, container_size, GW_IMAGE_FORMAT_SMD,
          &r) == GW_ERROR_ROM, "hint matrix: SMD hint on MDX bytes rejects");
    CHECK(r.stage == GW_LOAD_STAGE_IMAGE &&
          r.reason == GW_LOAD_REASON_IMAGE_AMBIGUOUS,
          "hint matrix: SMD hint on MDX bytes is image-ambiguous");
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, marked, container_size, GW_IMAGE_FORMAT_RAW,
          &r) == GW_ERROR_ROM, "hint matrix: RAW hint on MDX bytes rejects");
    CHECK(r.stage == GW_LOAD_STAGE_IMAGE &&
          r.reason == GW_LOAD_REASON_IMAGE_AMBIGUOUS,
          "hint matrix: RAW hint on MDX bytes is image-ambiguous");

    /* A raw image carrying SEGA at 0x100 under an explicit MDX hint stays
     * ambiguous: the plain SEGA marker is positive RAW evidence. */
    rom_init(sega_raw, sizeof(sega_raw));
    memcpy(sega_raw + 0x100, "SEGA", 4);
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, sega_raw, sizeof(sega_raw), GW_IMAGE_FORMAT_MDX,
          &r) == GW_ERROR_ROM,
          "hint matrix: SEGA-bearing raw under an MDX hint rejects");
    CHECK(r.stage == GW_LOAD_STAGE_IMAGE &&
          r.reason == GW_LOAD_REASON_IMAGE_AMBIGUOUS,
          "hint matrix: SEGA-bearing raw under an MDX hint is image-ambiguous");

    /* Sizes 0..3 are below the prefix: truncated, never an underflow. */
    for (size_t size = 0; size < MDX_PREFIX; ++size) {
        uint8_t tiny[MDX_PREFIX] = {0xDE, 0xAD, 0xBE, 0xEF};
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, tiny, size, GW_IMAGE_FORMAT_MDX, &r) ==
              GW_ERROR_ROM, "hint matrix: container below the prefix rejects");
        CHECK(r.stage == GW_LOAD_STAGE_IMAGE &&
              r.reason == GW_LOAD_REASON_IMAGE_TRUNCATED,
              "hint matrix: container below the prefix is image-truncated");
    }

    /* Sizes 4 and 5 decode to zero, below the 514-byte envelope. */
    {
        uint8_t four[5] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00};
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, four, 4, GW_IMAGE_FORMAT_MDX, &r) ==
              GW_ERROR_ROM, "hint matrix: four-byte container rejects");
        CHECK(r.stage == GW_LOAD_STAGE_IMAGE &&
              r.reason == GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED,
              "hint matrix: four-byte container is decoded-size-unsupported");
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, four, 5, GW_IMAGE_FORMAT_MDX, &r) ==
              GW_ERROR_ROM, "hint matrix: five-byte container rejects");
        CHECK(r.stage == GW_LOAD_STAGE_IMAGE &&
              r.reason == GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED,
              "hint matrix: five-byte container is decoded-size-unsupported");
    }

    /* Even-length rule on both fixtures: Fixture A keeps its last raw byte and
     * Fixture B drops the trailing byte rather than XORing it into the image. */
    {
        uint8_t peeked[RAW_BLOCK];
        size_t fixture_b_size = MDX_PREFIX + RAW_BLOCK + 1u;
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, container_size,
              GW_IMAGE_FORMAT_MDX, &r) == GW_OK,
              "hint matrix: fixture A decodes");
        CHECK(gw_peek_memory(m, 0, peeked, sizeof(peeked)) == GW_OK,
              "hint matrix: fixture A decoded ROM readable");
        CHECK(peeked[RAW_BLOCK - 1u] == 0xAA,
              "hint matrix: fixture A keeps its last raw byte");
        encode_mdx(raw, sizeof(raw), 1, 0xFF, container);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, fixture_b_size,
              GW_IMAGE_FORMAT_MDX, &r) == GW_OK,
              "hint matrix: fixture B with a trailing byte decodes");
        CHECK(gw_peek_memory(m, 0, peeked, sizeof(peeked)) == GW_OK,
              "hint matrix: fixture B decoded ROM readable");
        CHECK(peeked[RAW_BLOCK - 1u] == 0xAA,
              "hint matrix: fixture B drops its trailing byte");
    }

    gw_destroy(m);
}

/* Task 2 (39-02): the hand-computed transform, the multi-block decoder, the
 * even-length arithmetic and the accessor/materialize agreement. The encoder
 * never calls gw_image_mdx_*; the hand-computed literals break the circularity
 * that a shared rule would otherwise leave. */
static void task2_decode_primitives(void)
{
    /* The known-answer vector: the body is a literal, not a decoder result. The
     * last four raw bytes are "SEGA", so the encoded tail is the marker proof
     * (0x53 ^ 0x40 = 0x13 ... 0x41 ^ 0x40 = 0x01). */
    static const uint8_t known_raw[9] = {
        0x00, 0x40, 0xFF, 0x7F, 0x80, 0x53, 0x45, 0x47, 0x41
    };
    static const uint8_t known_encoded[9] = {
        0x40, 0x00, 0xBF, 0x3F, 0xC0, 0x13, 0x05, 0x07, 0x01
    };
    uint8_t known_container[MDX_PREFIX + sizeof(known_raw)];
    uint8_t known_decoded[sizeof(known_raw)];
    uint8_t raw[3u * RAW_BLOCK];
    uint8_t container[MDX_PREFIX + 3u * RAW_BLOCK];
    uint8_t out[3u * RAW_BLOCK];
    uint8_t read_buf[16];
    size_t i;

    /* The independent encoder reproduces the hand-computed body, the accessor
     * returns each encoded byte, and the materializer reproduces the raw
     * vector. */
    encode_mdx(known_raw, sizeof(known_raw), 0, 0, known_container);
    CHECK(memcmp(known_container + MDX_PREFIX, known_encoded,
          sizeof(known_encoded)) == 0,
          "known-answer encoder produces the hand-computed body");
    CHECK(known_raw[5] == 'S' && known_raw[6] == 'E' && known_raw[7] == 'G' &&
          known_raw[8] == 'A', "known-answer raw tail is the SEGA marker");
    CHECK(known_encoded[5] == 0x13 && known_encoded[6] == 0x05 &&
          known_encoded[7] == 0x07 && known_encoded[8] == 0x01,
          "known-answer encoded tail is the XOR-hidden SEGA marker");
    for (i = 0; i < sizeof(known_raw); ++i)
        CHECK(gw_image_mdx_byte(known_container, i) == known_raw[i],
              "gw_image_mdx_byte decodes each hand-computed encoded byte");
    /* The nine-byte vector has an odd body, so the even-length rule decodes
     * eight bytes: the materializer reproduces the even raw body and drops the
     * ninth, while the per-byte accessor above still proves the full SEGA row. */
    gw_image_mdx_materialize(known_container, sizeof(known_container),
        known_decoded);
    CHECK(gw_image_mdx_decoded_size(sizeof(known_container)) ==
          sizeof(known_raw) - 1u,
          "known-answer odd body decodes to the even length");
    CHECK(memcmp(known_decoded, known_raw, sizeof(known_raw) - 1u) == 0,
          "known-answer materialize reproduces the even raw body");

    /* Multi-block: a 49152-byte twin with a distinct 16-byte marker at each
     * decoded 16 KiB boundary and a distinctive last byte proves the decoder
     * runs past the first block. */
    {
        static const uint8_t marker0[16] = {
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
        };
        static const uint8_t marker1[16] = {
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0, 0x01
        };
        static const uint8_t marker2[16] = {
            0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98,
            0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f, 0x10
        };

        for (i = 0; i < sizeof(raw); ++i)
            raw[i] = (uint8_t)(i * 53u + 17u);
        memcpy(raw, marker0, sizeof(marker0));
        memcpy(raw + RAW_BLOCK, marker1, sizeof(marker1));
        memcpy(raw + 2u * RAW_BLOCK, marker2, sizeof(marker2));
        raw[sizeof(raw) - 1u] = 0xAA;
        encode_mdx(raw, sizeof(raw), 0, 0, container);
        gw_image_mdx_materialize(container, MDX_PREFIX + sizeof(raw), out);
        CHECK(memcmp(out, raw, sizeof(raw)) == 0,
              "multi-block materialize reproduces the 49152-byte twin");
        CHECK(memcmp(out, marker0, sizeof(marker0)) == 0,
              "multi-block marker appears at decoded 0");
        CHECK(memcmp(out + RAW_BLOCK, marker1, sizeof(marker1)) == 0,
              "multi-block marker appears at decoded 16384");
        CHECK(memcmp(out + 2u * RAW_BLOCK, marker2, sizeof(marker2)) == 0,
              "multi-block marker appears at decoded 32768");
        CHECK(out[sizeof(raw) - 1u] == 0xAA,
              "multi-block last raw byte survives the decode");
    }

    /* The even-length rule: sizes 0..5 decode to zero and both fixture shapes
     * return the raw length, never an odd size. */
    for (i = 0; i <= 5; ++i)
        CHECK(gw_image_mdx_decoded_size(i) == 0,
              "decoded size is zero below the minimum body");
    CHECK(gw_image_mdx_decoded_size(MDX_PREFIX + RAW_BLOCK) == RAW_BLOCK,
          "fixture A decoded size is the raw length");
    CHECK(gw_image_mdx_decoded_size(MDX_PREFIX + RAW_BLOCK + 1u) == RAW_BLOCK,
          "fixture B decoded size is the raw length");
    for (i = 0; i < 64; ++i)
        CHECK((gw_image_mdx_decoded_size(MDX_PREFIX + i) & 1u) == 0,
              "decoded size is never odd");

    /* Accessor, read and materialize agree over the gate spans: reset vectors,
     * region declaration and the two advisory header spans. */
    {
        const size_t spans[4][2] = {
            {0x000u, 8u}, {0x1f0u, 3u}, {0x100u, 8u}, {0x1b0u, 12u}
        };
        for (size_t s = 0; s < 4; ++s) {
            size_t off = spans[s][0], len = spans[s][1];
            for (i = 0; i < len; ++i)
                CHECK(gw_image_mdx_byte(container, off + i) == out[off + i],
                      "gw_image_mdx_byte agrees with materialize over a gate span");
            gw_image_mdx_read(container, off, read_buf, len);
            CHECK(memcmp(read_buf, out + off, len) == 0,
                  "gw_image_mdx_read agrees with materialize over a gate span");
        }
    }

    /* The decoded digest is the raw twin's digest, not the container's. */
    CHECK(gw_image_mdx_digest(container, MDX_PREFIX + sizeof(raw)) ==
          gw_image_digest(raw, sizeof(raw)),
          "decoded digest equals the raw twin's digest");
}

/* Task 3 (39-02): every cartridge gate reads the decoded MDX view. The
 * container bytes and the decoded bytes disagree in each fixture, so a
 * container-byte read fails by name. */
static void task3_decoded_gates(void)
{
    /* Stack vector: the container prefix 0xDEADBEEF is an odd, invalid vector,
     * so a container-byte gate would reject; the decoded SSP is valid and the
     * decoded bytes load. */
    {
        uint8_t raw[RAW_BLOCK];
        uint8_t container[MDX_PREFIX + RAW_BLOCK];
        uint8_t peeked[RAW_BLOCK];
        gw_machine *m = machine();
        gw_load_result r;

        build_raw_twin(raw, sizeof(raw));
        encode_mdx(raw, sizeof(raw), 0, 0, container);
        CHECK(container[0] == 0xDE && container[1] == 0xAD &&
              container[2] == 0xBE && container[3] == 0xEF,
              "stack fixture container prefix is a different vector");
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_MDX, &r) == GW_OK,
              "valid decoded SSP loads while the container prefix is invalid");
        CHECK(gw_peek_memory(m, 0, peeked, sizeof(peeked)) == GW_OK,
              "decoded-gate fixture ROM is readable");
        CHECK(memcmp(peeked, raw, sizeof(raw)) == 0,
              "decoded-gate fixture bytes match the raw twin");
        gw_destroy(m);
    }

    /* The matching decoded twin with an even SSP below 0xe00006 rejects with
     * the decoded SSP, not the container prefix. */
    {
        uint8_t raw[RAW_BLOCK];
        uint8_t container[MDX_PREFIX + RAW_BLOCK];
        gw_machine *m = machine();
        gw_load_result r;

        rom_init(raw, sizeof(raw));
        put32(raw, 0x00000000u); /* even but below 0xe00006 */
        encode_mdx(raw, sizeof(raw), 0, 0, container);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_MDX, &r) == GW_ERROR_ROM,
              "decoded invalid SSP rejects");
        CHECK(r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_INVALID_STACK_VECTOR,
              "decoded invalid SSP is a cartridge-stage rejection");
        CHECK(r.observed_stack_vector == 0x00000000u,
              "observed stack vector is the decoded SSP, not the container prefix");
        gw_destroy(m);
    }

    /* Reset PC: a decoded PC beyond decoded_size - 2 rejects with the decoded
     * PC, not the container's first four bytes. */
    {
        uint8_t raw[RAW_BLOCK];
        uint8_t container[MDX_PREFIX + RAW_BLOCK];
        gw_machine *m = machine();
        gw_load_result r;

        rom_init(raw, sizeof(raw));
        put32(raw + 4, 0x4000u); /* 16384 > decoded_size - 2 = 16382 */
        encode_mdx(raw, sizeof(raw), 0, 0, container);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_MDX, &r) == GW_ERROR_ROM,
              "decoded out-of-range reset PC rejects");
        CHECK(r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_INVALID_RESET_VECTOR,
              "decoded out-of-range reset PC is a cartridge-stage rejection");
        CHECK(r.observed_reset_vector == 0x4000u,
              "observed reset vector is the decoded PC");
        gw_destroy(m);
    }

    /* Region: the container's 0x1F0 byte is not 'E' but the decoded 0x1F0 is,
     * so the PAL notice must come from the decoded region field. */
    {
        uint8_t raw[RAW_BLOCK];
        uint8_t container[MDX_PREFIX + RAW_BLOCK];
        gw_machine *m = machine();
        gw_load_result r;

        rom_init(raw, sizeof(raw));
        raw[0x1F0] = 'E';
        encode_mdx(raw, sizeof(raw), 0, 0, container);
        CHECK(container[0x1F0] != 'E',
              "PAL fixture container region byte differs from the decoded region");
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_MDX, &r) == GW_OK,
              "decoded Europe region loads");
        CHECK(r.flags == GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED,
              "PAL notice is read from the decoded region field");
        gw_destroy(m);
    }

    /* A malformed decoded region field rejects; the container bytes cannot
     * produce that classification. */
    {
        uint8_t raw[RAW_BLOCK];
        uint8_t container[MDX_PREFIX + RAW_BLOCK];
        gw_machine *m = machine();
        gw_load_result r;

        rom_init(raw, sizeof(raw));
        raw[0x1F1] = 0x41; /* malformed decoded region field */
        encode_mdx(raw, sizeof(raw), 0, 0, container);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
              GW_IMAGE_FORMAT_MDX, &r) == GW_ERROR_ROM,
              "malformed decoded region rejects");
        CHECK(r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED,
              "malformed decoded region is region-profile-unsupported");
        gw_destroy(m);
    }

    /* Mapper: the container length 0x100004 is not a supported mapper size, but
     * the decoded length 0x100000 is, so the gate must read the decoded size. */
    {
        const size_t raw_size = 0x100000u;
        uint8_t *raw = malloc(raw_size);
        uint8_t *container = malloc(MDX_PREFIX + raw_size);
        gw_machine *mapper = mapper_machine();
        gw_machine *plain = machine();
        gw_load_result r;
        gw_image_info info;

        CHECK(raw && container, "1 MiB MDX fixture allocation");
        rom_init(raw, raw_size);
        encode_mdx(raw, raw_size, 0, 0, container);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(mapper, container, MDX_PREFIX + raw_size,
              GW_IMAGE_FORMAT_MDX, &r) == GW_OK,
              "1 MiB decoded MDX loads under the mapper profile");
        init_info(&info);
        CHECK(gw_get_image_info(mapper, &info) == GW_OK, "1 MiB MDX image info");
        CHECK(info.rom_size == 0x100000u, "1 MiB MDX reports the decoded size");
        init_result(&r);
        CHECK(gw_load_rom_image_ex(plain, container, MDX_PREFIX + raw_size,
              GW_IMAGE_FORMAT_MDX, &r) == GW_OK,
              "the same decoded size loads under a non-mapper profile");
        gw_destroy(mapper);
        gw_destroy(plain);
        free(raw);
        free(container);
    }
}

/* Task 4 (39-02): the decoded bytes are the machine and save identity; the
 * container length and digest are provenance only. */
static void task4_decoded_identity(void)
{
    uint8_t raw[RAW_BLOCK];
    uint8_t container[MDX_PREFIX + RAW_BLOCK];
    gw_machine *mdx_save = save_machine();
    gw_machine *raw_save = save_machine();
    gw_load_result r;
    gw_image_info info;
    gw_save_info mdx_save_info, raw_save_info;

    build_raw_twin(raw, sizeof(raw));
    encode_mdx(raw, sizeof(raw), 0, 0, container);

    init_result(&r);
    CHECK(gw_load_rom_image_ex(mdx_save, container, sizeof(container),
          GW_IMAGE_FORMAT_MDX, &r) == GW_OK, "MDX twin loads on a save machine");
    init_info(&info);
    CHECK(gw_get_image_info(mdx_save, &info) == GW_OK, "MDX twin image info");
    CHECK(info.format == GW_IMAGE_FORMAT_MDX, "image info reports format MDX");
    CHECK(info.input_size == (uint64_t)sizeof(container),
          "image info input size is the container length");
    CHECK(info.rom_size == RAW_BLOCK, "image info rom size is the decoded length");
    CHECK(info.input_digest != info.rom_digest,
          "container and decoded digests differ for an MDX");
    CHECK(info.rom_digest == gw_image_mdx_digest(container, sizeof(container)),
          "image info rom digest is the decoded digest");

    CHECK(gw_load_rom_ex(raw_save, raw, sizeof(raw), NULL) == GW_OK,
          "raw twin loads on a save machine");
    memset(&mdx_save_info, 0, sizeof(mdx_save_info));
    mdx_save_info.struct_size = sizeof(mdx_save_info);
    mdx_save_info.version = GW_API_VERSION;
    CHECK(gw_get_save_info(mdx_save, &mdx_save_info) == GW_OK,
          "MDX twin save info");
    memset(&raw_save_info, 0, sizeof(raw_save_info));
    raw_save_info.struct_size = sizeof(raw_save_info);
    raw_save_info.version = GW_API_VERSION;
    CHECK(gw_get_save_info(raw_save, &raw_save_info) == GW_OK,
          "raw twin save info");
    CHECK(mdx_save_info.rom_size == raw_save_info.rom_size,
          "MDX and raw twins report the same save rom size");
    CHECK(mdx_save_info.rom_digest == raw_save_info.rom_digest,
          "MDX and raw twins report the same save digest");
    CHECK(info.rom_digest == raw_save_info.rom_digest,
          "MDX image digest equals the raw twin's save identity");

    gw_destroy(raw_save);
    gw_destroy(mdx_save);
}

/* Task 5 (39-02): the decode is the last and only allocation, every rejection
 * allocates nothing, and a failed decoded allocation leaves the machine and
 * every counter unchanged. */
static void task5_allocation_discipline(void)
{
    uint8_t raw[RAW_BLOCK];
    uint8_t container[MDX_PREFIX + RAW_BLOCK];
    gw_machine *m = machine();
    gw_load_result r;
    size_t base_peak, after_raw;

    build_raw_twin(raw, sizeof(raw));
    encode_mdx(raw, sizeof(raw), 0, 0, container);

    /* A successful replacement's peak is base + old ROM + decoded ROM; a decode
     * temporary would raise it by one more ROM. */
    base_peak = gw_test_owned_bytes_peak(m);
    CHECK(gw_load_rom_ex(m, raw, sizeof(raw), NULL) == GW_OK,
          "raw twin load for peak");
    after_raw = gw_test_owned_bytes_peak(m);
    CHECK(after_raw == base_peak + sizeof(raw), "raw load peak is base plus the ROM");
    init_result(&r);
    CHECK(gw_load_rom_image_ex(m, container, sizeof(container),
          GW_IMAGE_FORMAT_MDX, &r) == GW_OK, "MDX twin replacement loads");
    CHECK(gw_test_owned_bytes_peak(m) == base_peak + 2u * sizeof(raw),
          "MDX replacement peak is base + old ROM + decoded ROM");
    CHECK(gw_test_owned_bytes_current(m) == base_peak + sizeof(raw),
          "MDX replacement current is base + decoded ROM");
    gw_destroy(m);

    /* Every MDX-reachable rejection allocates nothing and leaves the machine,
     * RAM, ROM and every counter unchanged. */
    {
        uint8_t tiny[4] = {0xde, 0xad, 0xbe, 0xef};
        uint8_t small[264];
        uint8_t ambiguous[1024];
        uint8_t bad_vector[RAW_BLOCK];
        uint8_t bad_container[MDX_PREFIX + RAW_BLOCK];
        gw_machine *seed = seeded_machine();

        expect_reject_at(seed, tiny, 3, GW_IMAGE_FORMAT_MDX,
            GW_LOAD_STAGE_IMAGE, GW_LOAD_REASON_IMAGE_TRUNCATED,
            "truncated MDX rejection allocates nothing");
        memset(small, 0, sizeof(small));
        expect_reject_at(seed, small, sizeof(small), GW_IMAGE_FORMAT_MDX,
            GW_LOAD_STAGE_IMAGE, GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED,
            "decoded-size-unsupported MDX rejection allocates nothing");
        memset(ambiguous, 0, sizeof(ambiguous));
        ambiguous[0x08] = 0xaa;
        ambiguous[0x09] = 0xbb;
        ambiguous[0x0a] = 0x06;
        expect_reject_at(seed, ambiguous, sizeof(ambiguous), GW_IMAGE_FORMAT_MDX,
            GW_LOAD_STAGE_IMAGE, GW_LOAD_REASON_IMAGE_AMBIGUOUS,
            "ambiguous hint/content MDX rejection allocates nothing");
        rom_init(bad_vector, sizeof(bad_vector));
        put32(bad_vector, 0x00000000u);
        encode_mdx(bad_vector, sizeof(bad_vector), 0, 0, bad_container);
        expect_reject_at(seed, bad_container, sizeof(bad_container),
            GW_IMAGE_FORMAT_MDX, GW_LOAD_STAGE_CARTRIDGE,
            GW_LOAD_REASON_INVALID_STACK_VECTOR,
            "decoded-vector MDX rejection allocates nothing");
        gw_destroy(seed);
    }

    /* A failed decoded allocation is a memory rejection with no state change. */
    {
        uint8_t seed[1024];
        gw_machine *f = machine();
        gw_diagnostic_record before, after;
        uint8_t ram_before[GW_RAM_SIZE], ram_after[GW_RAM_SIZE];
        uint8_t rom_before[1024], rom_after[1024];
        uint64_t alloc_before;
        size_t owned_before, peak_before;

        rom_init(seed, sizeof(seed));
        CHECK(gw_load_rom_ex(f, seed, sizeof(seed), NULL) == GW_OK,
              "failure seed load");
        before = snapshot(f);
        CHECK(gw_peek_memory(f, 0xff0000, ram_before, sizeof(ram_before)) == GW_OK,
              "failure prior RAM");
        CHECK(gw_peek_memory(f, 0, rom_before, sizeof(rom_before)) == GW_OK,
              "failure prior ROM");
        alloc_before = gw_test_allocation_count(f);
        owned_before = gw_test_owned_bytes_current(f);
        peak_before = gw_test_owned_bytes_peak(f);

        gw_test_fail_next_rom_allocation(f);
        init_result(&r);
        CHECK(gw_load_rom_image_ex(f, container, sizeof(container),
              GW_IMAGE_FORMAT_MDX, &r) == GW_ERROR_MEMORY,
              "failed MDX allocation returns GW_ERROR_MEMORY");
        CHECK(r.status == GW_ERROR_MEMORY && r.stage == GW_LOAD_STAGE_CARTRIDGE &&
              r.reason == GW_LOAD_REASON_MEMORY,
              "failed MDX allocation reports the memory reason");
        after = snapshot(f);
        CHECK(memcmp(&before, &after, sizeof(before)) == 0,
              "failed MDX allocation leaves the machine unchanged");
        CHECK(gw_peek_memory(f, 0xff0000, ram_after, sizeof(ram_after)) == GW_OK,
              "failure post RAM");
        CHECK(gw_peek_memory(f, 0, rom_after, sizeof(rom_after)) == GW_OK,
              "failure post ROM");
        CHECK(memcmp(ram_before, ram_after, sizeof(ram_after)) == 0,
              "failed MDX allocation leaves RAM unchanged");
        CHECK(memcmp(rom_before, rom_after, sizeof(rom_after)) == 0,
              "failed MDX allocation leaves ROM unchanged");
        CHECK(gw_test_allocation_count(f) == alloc_before,
              "failed MDX allocation leaves the allocation count unchanged");
        CHECK(gw_test_owned_bytes_current(f) == owned_before,
              "failed MDX allocation leaves owned bytes unchanged");
        CHECK(gw_test_owned_bytes_peak(f) == peak_before,
              "failed MDX allocation leaves the owned-bytes peak unchanged");
        gw_destroy(f);
    }
}

int main(void)
{
    mdx_known_answer_load();
    guard_double_normalization();
    task2_decode_primitives();
    task1_hint_authority();
    task_hint_matrix();
    task3_decoded_gates();
    task4_decoded_identity();
    task5_allocation_discipline();
    puts("image_mdx_contract: PASS");
    return 0;
}
