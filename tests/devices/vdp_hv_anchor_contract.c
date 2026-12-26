/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the HV counter anchor maps (plan GW-31-03,
 * HV-01 through HV-03). This is not hardware evidence: the anchor bytes are
 * measured-secondary (gendev t=768, Nemesis) and the anchor ticks are model-scoped.
 * Between anchors the H byte is the model's linear interpolation, so no arbitrary
 * between-anchor tick is asserted as a hardware value. The measured mid-line V
 * increment at H 0x85/0xA5 is recorded as an anchor but deliberately not implemented;
 * the line-based V sequence and the line-224 byte 0xE0 stay exact. Interlace models only
 * the documented field bit (V low bit = current field parity); the exact external
 * interlace sequence is unknown.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("vdp_hv_anchor_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

#define LINE(n) (UINT64_C(n) * UINT64_C(3420))

/* The map is a pure function of the master tick and register 12, so the cases set the
 * tick and the width register directly instead of advancing a whole field. */
static void expect_hv(gw_machine *m, uint64_t tick, unsigned reg12, unsigned expected_h,
                      const char *name)
{
    m->tick = tick;
    m->vdp.reg[12] = (uint8_t)reg12;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) == expected_h, name);
}

static void expect_v(gw_machine *m, uint64_t tick, unsigned expected_v, const char *name)
{
    m->tick = tick;
    CHECK(((gw_vdp_hv_word(m) >> 8) & 0xFFu) == expected_v, name);
}

/* H32 measured anchors: 0x00, 0x04, 0x05, 0x85 (end of active), the 0x93 hold through
 * tick 2959, the discrete sync jump to 0xE9 at 2960 and 0xFF at 3400. */
static void h32_anchors_are_pinned(void)
{
    static const struct { uint64_t tick; unsigned h; const char *name; } cases[] = {
        {   0, 0x00u, "H32 H=0x00 at tick 0" },
        {  80, 0x04u, "H32 H=0x04 at tick 80" },
        { 100, 0x05u, "H32 H=0x05 at tick 100" },
        {2660, 0x85u, "H32 H=0x85 at tick 2660" },
        {2940, 0x93u, "H32 H=0x93 at tick 2940" },
        {2959, 0x93u, "H32 H=0x93 held at tick 2959" },
        {2960, 0xE9u, "H32 H=0xE9 at the sync jump tick 2960" },
        {3400, 0xFFu, "H32 H=0xFF at tick 3400" },
    };
    gw_machine *m = machine();
    unsigned i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        expect_hv(m, cases[i].tick, 0, cases[i].h, cases[i].name);
    /* Negative control: the pre-jump byte must not leak into the first hold tick. */
    m->tick = 2940;
    m->vdp.reg[12] = 0;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) != 0x92u,
          "H32 tick 2940 rejects the pre-jump byte 0x92");
    gw_destroy(m);
}

/* H40 measured anchors: 0x00, 0x05, 0x06, 0xA5 (end of active), the 0xB6 hold through
 * tick 2966, the discrete sync jump to 0xE4 at 2967 and 0xFF at 3404. */
static void h40_anchors_are_pinned(void)
{
    static const struct { uint64_t tick; unsigned h; const char *name; } cases[] = {
        {   0, 0x00u, "H40 H=0x00 at tick 0" },
        {  82, 0x05u, "H40 H=0x05 at tick 82" },
        {  98, 0x06u, "H40 H=0x06 at tick 98" },
        {2675, 0xA5u, "H40 H=0xA5 at tick 2675" },
        {2950, 0xB6u, "H40 H=0xB6 at tick 2950" },
        {2966, 0xB6u, "H40 H=0xB6 held at tick 2966" },
        {2967, 0xE4u, "H40 H=0xE4 at the sync jump tick 2967" },
        {3404, 0xFFu, "H40 H=0xFF at tick 3404" },
    };
    gw_machine *m = machine();
    unsigned i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        expect_hv(m, cases[i].tick, 1, cases[i].h, cases[i].name);
    /* Negative control: the sync-range byte must not appear at the last hold tick. */
    m->tick = 2950;
    m->vdp.reg[12] = 1;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) != 0xE4u,
          "H40 tick 2950 rejects the sync-range byte 0xE4");
    gw_destroy(m);
}

/* V anchors: line 224 is 0xE0, line 234 is 0xEA, line 235 is 0xE5, line 261 is 0xFF.
 * The measured mid-line V increment at H 0x85/0xA5 is recorded but not implemented, so
 * line 234 plus 2660 ticks still reads 0xEA and the line-224 VINT assertion is unchanged. */
static void v_anchors_are_pinned(void)
{
    gw_machine *m = machine();
    m->vdp.reg[12] = 0;
    expect_v(m, LINE(224), 0xE0u, "V=0xE0 at line 224");
    expect_v(m, LINE(234), 0xEAu, "V=0xEA at line 234");
    expect_v(m, LINE(235), 0xE5u, "V=0xE5 at line 235");
    expect_v(m, LINE(261), 0xFFu, "V=0xFF at line 261");
    expect_v(m, LINE(234) + UINT64_C(2660), 0xEAu,
             "V=0xEA at line 234 plus the mid-line increment point (recorded, not implemented)");
    gw_destroy(m);
}

/* PAL V28 has two inclusive counter spans before the byte projection. Exercise every
 * raster line through the guest HV port for both widths, in both parities. */
static void pal_v_counter_is_projected_after_span_selection(void)
{
    gw_machine *m = machine();
    unsigned width, field, line;
    m->config.profile = GW_PROFILE_VA3_PAL_E;
    for (width = 0; width < 2; ++width) {
        m->vdp.reg[12] = width ? 1u : 0u;
        for (field = 0; field < 2; ++field) {
            for (line = 0; line < 313; ++line) {
                unsigned raw = line <= 258 ? line : 0x1CAu + line - 259u;
                uint32_t value = 0;
                m->tick = (uint64_t)field * UINT64_C(1070460) +
                          (uint64_t)line * UINT64_C(3420);
                CHECK(gw_vdp_read(m, 0x8u, 2u, &value) == 1,
                      "PAL HV counter is available through the VDP port");
                CHECK(((value >> 8) & 0xffu) == (raw & 0xffu),
                      "PAL V byte projects the independently selected full counter");
                CHECK((value & 0xffu) == 0u,
                      "H anchor remains at line start for either field and width");
            }
        }
    }
    gw_destroy(m);
}

/* With interlace bits in register 12 the V low bit is the current field parity; the
 * upper V bits and the H map do not move. No other interlace V byte is asserted: the
 * exact external interlace sequence is unknown (Phase 32). */
static void interlace_field_bit(void)
{
    gw_machine *m = machine();
    m->vdp.reg[12] = 0x04u; /* interlace LSM0 */
    expect_v(m, 0, 0x00u, "interlace V low bit is 0 in the first field");
    expect_v(m, GW_FIELD_TICKS, 0x01u, "interlace V low bit is 1 in the second field");
    expect_v(m, 2u * GW_FIELD_TICKS, 0x00u, "interlace V low bit is 0 in the third field");
    /* The non-interlaced sequence at the same ticks is unchanged (line 0 reads 0x00). */
    m->vdp.reg[12] = 0;
    expect_v(m, GW_FIELD_TICKS, 0x00u, "the non-interlaced V byte is unchanged at a field boundary");
    /* The H map is width-selected by bit 0 only, so the interlace bits cannot move it. */
    expect_hv(m, 2660, 0x04u, 0x85u, "the interlace bit leaves the H32 anchor at 0x85");
    gw_destroy(m);
}

/* One shared table cannot satisfy both widths: the measured sync jumps sit at different
 * ticks and different bytes, and the two pre-jump hold bytes differ. The expected values
 * are independent literals; each actual value comes from the production map, so a changed
 * anchor table fails here instead of comparing literals to literals. */
static void width_controls(void)
{
    gw_machine *m = machine();
    m->vdp.reg[12] = 0;
    m->tick = 2960; /* H32 sync jump */
    CHECK((gw_vdp_hv_word(m) & 0xFFu) == 0xE9u, "H32 jumps to 0xE9 at tick 2960");
    m->vdp.reg[12] = 1;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) != 0xE9u,
          "H40 at tick 2960 still holds the pre-jump byte, not 0xE9");
    m->vdp.reg[12] = 0;
    m->tick = 2967; /* H40 sync jump */
    CHECK((gw_vdp_hv_word(m) & 0xFFu) != 0xE4u,
          "H32 at tick 2967 holds 0xE9, not the H40 sync byte 0xE4");
    m->vdp.reg[12] = 1;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) == 0xE4u, "H40 jumps to 0xE4 at tick 2967");
    m->vdp.reg[12] = 0;
    m->tick = 2940;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) == 0x93u, "H32 holds 0x93 before its sync jump");
    m->vdp.reg[12] = 1;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) != 0x93u,
          "H40 does not hold the H32 pre-jump byte 0x93");
    m->vdp.reg[12] = 0;
    m->tick = 2950;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) != 0xB6u,
          "H32 does not hold the H40 pre-jump byte 0xB6");
    m->vdp.reg[12] = 1;
    CHECK((gw_vdp_hv_word(m) & 0xFFu) == 0xB6u, "H40 holds 0xB6 before its sync jump");
    gw_destroy(m);
}

int main(void)
{
    h32_anchors_are_pinned();
    h40_anchors_are_pinned();
    v_anchors_are_pinned();
    pal_v_counter_is_projected_after_span_selection();
    interlace_field_bit();
    width_controls();
    puts("vdp_hv_anchor_contract: PASS (measured-secondary anchors; between-anchor values "
         "are model-scoped, not hardware evidence)");
    return 0;
}
#endif
