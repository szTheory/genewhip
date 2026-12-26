/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the display-edge region spans (plan
 * GW-32-02, DISP-03). This is not hardware evidence: the 3420-tick line and the
 * linear tick map are model-scoped, and the exact HBLANK tick stays declared
 * unknown under the `hblank-window` ledger row. Every expected endpoint below is
 * recomputed from the literal 3420 / 342 / 420 / 224 / 262 inputs, never read
 * from gw_vdp_region, so a changed helper fails instead of echoing itself.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("display_region_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

#define LINE_TICKS UINT64_C(3420)
#define FIELD_LINES UINT64_C(262)
#define FIELD_TICKS (FIELD_LINES * LINE_TICKS)     /* 896040 */
#define ACTIVE_LINE_COUNT UINT64_C(224)
#define LAST_DOT (LINE_TICKS - 1u)                 /* 3419 */
/* Authored first-blank dot offsets: H32 ceil(256 * 3420 / 342) = 2560 and H40
 * ceil(320 * 3420 / 420) = 2606. The last active offset is one less. */
#define H32_FIRST_BLANK UINT64_C(2560)
#define H40_FIRST_BLANK UINT64_C(2606)

static int inside(gw_vdp_region_span span, uint64_t tick)
{
    return tick >= span.start && tick <= span.end;
}

static void expect_span(gw_machine *m, int h40, gw_vdp_region_kind kind, uint32_t field_line,
                        uint64_t expected_start, uint64_t expected_end, const char *name)
{
    gw_vdp_region_span span;
    m->vdp.reg[12] = h40 ? 1u : 0u;
    span = gw_vdp_region(m, kind, field_line);
    CHECK(span.start == expected_start, name);
    CHECK(span.end == expected_end, name);
}

/* Every span endpoint, inclusive at both ends, from independent literals. */
static void spans_are_pinned(void)
{
    static const struct {
        int h40;
        gw_vdp_region_kind kind;
        uint32_t field_line;
        uint64_t start;
        uint64_t end;
        const char *name;
    } cases[] = {
        { 0, GW_VDP_REGION_ACTIVE_LINES, 0,
          0, ACTIVE_LINE_COUNT * LINE_TICKS - 1u, "ACTIVE_LINES start 0 and end 766079" },
        { 0, GW_VDP_REGION_VBLANK, 0,
          ACTIVE_LINE_COUNT * LINE_TICKS, FIELD_TICKS - 1u, "VBLANK start 766080 and end 896039" },
        { 0, GW_VDP_REGION_ACTIVE_DOTS, 0,
          0, H32_FIRST_BLANK - 1u, "H32 ACTIVE_DOTS line 0 ends at 2559" },
        { 0, GW_VDP_REGION_HBLANK, 0,
          H32_FIRST_BLANK, LAST_DOT, "H32 HBLANK line 0 starts at 2560 and ends at 3419" },
        { 1, GW_VDP_REGION_ACTIVE_DOTS, 0,
          0, H40_FIRST_BLANK - 1u, "H40 ACTIVE_DOTS line 0 ends at 2605" },
        { 1, GW_VDP_REGION_HBLANK, 0,
          H40_FIRST_BLANK, LAST_DOT, "H40 HBLANK line 0 starts at 2606 and ends at 3419" },
        { 0, GW_VDP_REGION_ACTIVE_DOTS, 223,
          UINT64_C(223) * LINE_TICKS, UINT64_C(223) * LINE_TICKS + H32_FIRST_BLANK - 1u,
          "H32 ACTIVE_DOTS line 223 spans 762660..765219" },
        { 0, GW_VDP_REGION_HBLANK, 261,
          UINT64_C(261) * LINE_TICKS + H32_FIRST_BLANK, UINT64_C(261) * LINE_TICKS + LAST_DOT,
          "H32 HBLANK line 261 spans 895180..896039" },
    };
    gw_machine *m = machine();
    unsigned i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        expect_span(m, cases[i].h40, cases[i].kind, cases[i].field_line,
                    cases[i].start, cases[i].end, cases[i].name);
    gw_destroy(m);
}

/* The 223/224/225 vertical boundary and the last active dot in both widths. */
static void boundaries_classify(void)
{
    gw_machine *m = machine();
    gw_vdp_region_span active_lines, vblank, h32, h40;
    m->vdp.reg[12] = 0;
    active_lines = gw_vdp_region(m, GW_VDP_REGION_ACTIVE_LINES, 0);
    vblank = gw_vdp_region(m, GW_VDP_REGION_VBLANK, 0);
    CHECK(inside(active_lines, UINT64_C(223) * LINE_TICKS), "line 223 is inside ACTIVE_LINES");
    CHECK(!inside(vblank, UINT64_C(223) * LINE_TICKS), "line 223 is not inside VBLANK");
    CHECK(!inside(active_lines, UINT64_C(224) * LINE_TICKS), "negative: line 224 is not inside ACTIVE_LINES");
    CHECK(UINT64_C(224) * LINE_TICKS == vblank.start, "line 224 starts exactly at VBLANK.start");
    CHECK(inside(vblank, UINT64_C(224) * LINE_TICKS), "line 224 is inside VBLANK");
    CHECK(inside(vblank, UINT64_C(225) * LINE_TICKS), "line 225 is inside VBLANK");

    h32 = gw_vdp_region(m, GW_VDP_REGION_ACTIVE_DOTS, 0);
    CHECK(inside(h32, H32_FIRST_BLANK - 1u), "H32 last active offset 2559 is inside ACTIVE_DOTS");
    CHECK(!inside(h32, H32_FIRST_BLANK), "negative: H32 offset 2560 is not inside ACTIVE_DOTS");
    m->vdp.reg[12] = 1;
    h40 = gw_vdp_region(m, GW_VDP_REGION_ACTIVE_DOTS, 0);
    CHECK(inside(h40, H40_FIRST_BLANK - 1u), "H40 last active offset 2605 is inside ACTIVE_DOTS");
    CHECK(!inside(h40, H40_FIRST_BLANK), "negative: H40 offset 2606 is not inside ACTIVE_DOTS");
    gw_destroy(m);
}

/* The horizontal spans are field-relative and identical in the next field, while
 * the HV V low bit still alternates. reg[12] = 0x04 makes the parity visible: the
 * substitution runs only when (reg[12] & 0x06) is nonzero. */
static void fields_share_horizontal_spans(void)
{
    gw_machine *m = machine();
    gw_vdp_region_span even_span, odd_span;
    unsigned even_v, odd_v;
    m->vdp.reg[12] = 0x04u;
    m->tick = 0;
    even_span = gw_vdp_region(m, GW_VDP_REGION_ACTIVE_DOTS, 0);
    even_v = (gw_vdp_hv_word(m) >> 8) & 1u;
    m->tick = GW_FIELD_TICKS;
    odd_span = gw_vdp_region(m, GW_VDP_REGION_ACTIVE_DOTS, 0);
    odd_v = (gw_vdp_hv_word(m) >> 8) & 1u;
    CHECK(even_span.start == odd_span.start && even_span.end == odd_span.end,
          "the ACTIVE_DOTS span is identical in the even and odd field");
    CHECK(even_v == 0u, "HV V low bit is 0 in the even field");
    CHECK(odd_v == 1u, "HV V low bit is 1 in the odd field");
    gw_destroy(m);
}

static unsigned read_status(gw_machine *m)
{
    uint32_t value = 0;
    CHECK(gw_vdp_read(m, 0x4u, 2u, &value) == 1, "status port read succeeds");
    return value;
}

/* PAL VBlank follows the selected 313-line field while the active picture stays
 * 224 lines. Status reads straddle the exact independently authored transitions. */
static void pal_vblank_status_and_spans(void)
{
    gw_machine *m = machine();
    gw_vdp_region_span active, blank;
    m->config.profile = GW_PROFILE_VA3_PAL_E;
    m->vdp.reg[1] = 0x44u;
    CHECK((read_status(m) & 0x01u) != 0u,
          "guest status PAL bit follows the selected PAL profile");
    active = gw_vdp_region(m, GW_VDP_REGION_ACTIVE_LINES, 0);
    blank = gw_vdp_region(m, GW_VDP_REGION_VBLANK, 0);
    CHECK(active.start == 0u && active.end == UINT64_C(766079),
          "PAL active span stays at 224 lines");
    CHECK(blank.start == UINT64_C(766080) && blank.end == UINT64_C(1070459),
          "PAL VBlank spans from line 224 through line 312");
    m->vdp.reg[12] = 0u;
    m->tick = UINT64_C(2559);
    CHECK((read_status(m) & 0x04u) == 0u, "PAL H32 HBlank is clear before tick 2560");
    m->tick = UINT64_C(2560);
    CHECK((read_status(m) & 0x04u) != 0u, "PAL H32 HBlank sets at tick 2560");
    m->vdp.reg[12] = 1u;
    m->tick = UINT64_C(2605);
    CHECK((read_status(m) & 0x04u) == 0u, "PAL H40 HBlank is clear before tick 2606");
    m->tick = UINT64_C(2606);
    CHECK((read_status(m) & 0x04u) != 0u, "PAL H40 HBlank sets at tick 2606");
    m->vdp.reg[12] = 0u;
    m->tick = UINT64_C(766079);
    CHECK((read_status(m) & 0x08u) == 0u, "PAL VBlank is clear before line 224");
    m->tick = UINT64_C(766080);
    CHECK((read_status(m) & 0x08u) != 0u, "PAL VBlank sets at tick 766080");
    m->tick = UINT64_C(1070459);
    CHECK((read_status(m) & 0x08u) != 0u, "PAL VBlank holds through tick 1070459");
    m->tick = UINT64_C(1070460);
    CHECK((read_status(m) & 0x08u) == 0u, "PAL VBlank clears at field wrap");
    m->vdp.reg[1] = 0x04u;
    CHECK((read_status(m) & 0x08u) != 0u,
          "disabled display keeps VBlank asserted in the next PAL field");
    CHECK((read_status(m) & 0x01u) != 0u,
          "disabled display does not clear selected-profile PAL status");
    gw_destroy(m);
}

int main(void)
{
    spans_are_pinned();
    boundaries_classify();
    fields_share_horizontal_spans();
    pal_vblank_status_and_spans();
    puts("display_region_contract: PASS");
    return 0;
}
#endif
