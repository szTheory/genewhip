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

int main(void)
{
    mdx_known_answer_load();
    task1_hint_authority();
    puts("image_mdx_contract: PASS");
    return 0;
}
