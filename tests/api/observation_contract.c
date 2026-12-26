/* SPDX-License-Identifier: MIT
 * Observation contract: the bounded copy-out VDP snapshot (API 8). Built with
 * GW_TEST_HOOKS so it can set private registers/memory directly and use
 * gw_test_state_digest to prove the query never changes execution state. */
#include "contract.h"
#include <stddef.h>
#ifdef GW_TEST_HOOKS
#include "internal.h"
#include "state_digest.h"
#endif

static void obs_init(gw_vdp_observation *o)
{
    memset(o, 0, sizeof(*o));
    o->struct_size = (uint32_t)sizeof(*o);
    o->version = GW_API_VERSION;
}

static uint64_t digest(gw_machine *m)
{
#ifdef GW_TEST_HOOKS
    return gw_test_state_digest(m);
#else
    (void)m;
    return 0;
#endif
}

/* Every query in this test must leave the diagnostic snapshot and (hooks builds)
 * the execution digest untouched. */
static void query(gw_machine *m, gw_vdp_observation *o)
{
    gw_diagnostic_record before = snapshot(m), after;
    uint64_t d = digest(m);
    CHECK(gw_get_observation(m, o) == GW_OK, "observation query succeeds");
    after = snapshot(m);
    CHECK(memcmp(&before, &after, sizeof(before)) == 0, "query leaves diagnostics unchanged");
    CHECK(digest(m) == d, "query leaves execution digest unchanged");
#ifdef GW_TEST_HOOKS
    CHECK(o->reserved[0] == 0 && o->reserved[1] == 0 && o->reserved[2] == 0 &&
          o->reserved[3] == 0 && o->reserved[4] == 0 && o->reserved[5] == 0 &&
          o->reserved[6] == 0 && o->reserved[7] == 0, "reserved tail is zero");
#endif
}

/* FNV-1a 64 over a run of XRGB words, so "identical pixels" is asserted, not
 * only an observation-struct memcmp. Public API only: available in every lane. */
static uint64_t pixels_hash(const uint32_t *pixels, size_t words)
{
    uint64_t h = UINT64_C(14695981039346656037);
    size_t i;
    for (i = 0; i < words; ++i) {
        uint32_t v = pixels[i];
        unsigned b;
        for (b = 0; b < 4; ++b) {
            h ^= (v >> (8u * b)) & 0xffu;
            h *= UINT64_C(1099511628211);
        }
    }
    return h;
}

/* Hash the newest completed field's defined pixels. */
static uint64_t field_pixels_hash(gw_machine *m)
{
    gw_video_field f;
    const uint32_t *p = NULL;
    memset(&f, 0, sizeof(f));
    f.struct_size = (uint32_t)sizeof(f);
    f.version = GW_API_VERSION;
    CHECK(gw_get_video_field(m, &f, &p) == GW_OK, "video field available");
    return pixels_hash(p, (size_t)f.width * f.height);
}

#ifdef GW_TEST_HOOKS
static void put_word(uint8_t *vram, unsigned at, unsigned word)
{
    vram[at & 0xffffu] = (uint8_t)(word >> 8);
    vram[(at + 1u) & 0xffffu] = (uint8_t)word;
}

/* Clear guest-visible VDP state and the observation block for a direct render
 * setup, leaving the machine loaded. */
static void render_reset(gw_machine *m)
{
    memset(m->vdp.vram, 0, sizeof(m->vdp.vram));
    memset(m->vdp.cram, 0, sizeof(m->vdp.cram));
    memset(m->vdp.vsram, 0, sizeof(m->vdp.vsram));
    memset(m->vdp.sat_cache, 0, sizeof(m->vdp.sat_cache));
    memset(m->vdp.reg, 0, sizeof(m->vdp.reg));
    memset(&m->observation, 0, sizeof(m->observation));
    m->video.back_width = 256;
}

/* Opaque tile 0 and an opaque name-table entry so plane A covers every pixel. */
static void opaque_plane_a(gw_machine *m, unsigned reg2)
{
    unsigned base, cell;
    m->vdp.reg[2] = (uint8_t)reg2;
    memset(m->vdp.vram, 0xff, 32);
    base = gw_vdp_plane_a_base(&m->vdp);
    for (cell = 0; cell < 32; ++cell) put_word(m->vdp.vram, base + cell * 2u, 0x0000);
}

static void sprite_entry(gw_machine *m, unsigned index, int y, int x,
    unsigned size, unsigned link, unsigned pattern)
{
    unsigned at = gw_vdp_sat_base(&m->vdp) + index * 8u;
    put_word(m->vdp.vram, at, (unsigned)(y + 128) & 0x3ffu);
    m->vdp.vram[(at + 2u) & 0xffffu] = (uint8_t)size;
    m->vdp.vram[(at + 3u) & 0xffffu] = (uint8_t)(link & 0x7fu);
    put_word(m->vdp.vram, at + 4u, pattern);
    put_word(m->vdp.vram, at + 6u, (unsigned)(x + 128) & 0x1ffu);
    gw_test_sat_cache_rebuild(m);
}

static void render_full_field(gw_machine *m, uint64_t sequence)
{
    uint32_t line;
    for (line = 0; line < GW_ACTIVE_LINES; ++line) gw_render_line(m, line);
    gw_render_publish(m, sequence);
}

static void check_counter_bounds(const gw_vdp_observation *o)
{
    const uint64_t pixels = (uint64_t)GW_ACTIVE_LINES * 320u;
    CHECK(o->sprite_visited <= (uint64_t)GW_ACTIVE_LINES * 80u, "visited bounded");
    CHECK(o->sprite_drawn <= (uint64_t)GW_ACTIVE_LINES * 80u, "drawn bounded");
    CHECK(o->sprite_clipped <= (uint64_t)GW_ACTIVE_LINES * 80u, "clipped bounded");
    CHECK(o->sprite_overflow_lines <= GW_ACTIVE_LINES, "overflow lines bounded");
    CHECK(o->sprite_overflow_entries <= (uint64_t)GW_ACTIVE_LINES * 80u,
        "overflow entries bounded");
    CHECK(o->sprite_collision_pixels <= pixels, "collision pixels bounded");
    CHECK(o->plane_a_pixels <= pixels, "plane A pixels bounded");
    CHECK(o->plane_b_pixels <= pixels, "plane B pixels bounded");
    CHECK(o->sprite_pixels <= pixels, "sprite pixels bounded");
    CHECK(o->display_enabled_lines <= GW_ACTIVE_LINES, "enabled lines bounded");
    CHECK(o->display_disabled_lines <= GW_ACTIVE_LINES, "disabled lines bounded");
}
#endif

int main(void)
{
    uint8_t rom[1024];
    gw_machine *m;
    gw_vdp_observation o, sentinel, expect;
    uint64_t d;
    unsigned i;

    CHECK(sizeof(gw_vdp_observation) == 480, "gw_vdp_observation is 480 bytes");
    CHECK(offsetof(gw_vdp_observation, field_parity) == 408, "field_parity at 408");
    CHECK(offsetof(gw_vdp_observation, display_height) == 412, "display_height at 412");
    CHECK(offsetof(gw_vdp_observation, vint_pending) == 416, "vint_pending at 416");
    CHECK(offsetof(gw_vdp_observation, vint_counter) == 420, "vint_counter at 420");
    CHECK(offsetof(gw_vdp_observation, hint_pending) == 424, "hint_pending at 424");
    CHECK(offsetof(gw_vdp_observation, hint_counter) == 428, "hint_counter at 428");
    CHECK(offsetof(gw_vdp_observation, hv_h) == 432, "hv_h at 432");
    CHECK(offsetof(gw_vdp_observation, hv_v) == 436, "hv_v at 436");
    CHECK(offsetof(gw_vdp_observation, sprite_overflow_entries) == 440,
        "sprite_overflow_entries at 440");
    CHECK(offsetof(gw_vdp_observation, dma_bytes_remaining) == 444,
        "dma_bytes_remaining at 444");
    CHECK(offsetof(gw_vdp_observation, reserved) == 448, "reserved tail at 448");
    rom_init(rom, sizeof(rom));
    m = machine();

    /* Valid before a load: has_field 0 and zero memories. Diagnostics need a
     * loaded machine, so only the digest is compared here. */
    obs_init(&o);
    d = digest(m);
    CHECK(gw_get_observation(m, &o) == GW_OK, "query before load returns OK");
    CHECK(digest(m) == d, "pre-load query leaves digest unchanged");
    CHECK(o.has_field == 0 && o.field_sequence == 0 && o.display_enabled == 0, "pre-load has no field");
    CHECK(o.mode == GW_OBSERVATION_MODE_H32, "pre-load mode is H32");
    for (i = 0; i < GW_OBSERVATION_VDP_REGISTERS; ++i) CHECK(o.registers[i] == 0, "pre-load register zero");
    for (i = 0; i < GW_OBSERVATION_CRAM_WORDS; ++i) CHECK(o.cram[i] == 0, "pre-load CRAM zero");
    for (i = 0; i < GW_OBSERVATION_VSRAM_WORDS; ++i) CHECK(o.vsram[i] == 0, "pre-load VSRAM zero");
    for (i = 0; i < 8; ++i) CHECK(o.reserved[i] == 0, "pre-load reserved zero");

    /* NULL arguments. */
    CHECK(gw_get_observation(NULL, &o) == GW_ERROR_ARGUMENT, "NULL machine is ARGUMENT");
    CHECK(gw_get_observation(m, NULL) == GW_ERROR_ARGUMENT, "NULL output is ARGUMENT");

    /* Wrong struct_size/version fail closed and leave the output byte-identical. */
    memset(&sentinel, 0xa5, sizeof(sentinel));
    sentinel.struct_size = (uint32_t)sizeof(sentinel);
    sentinel.version = GW_API_VERSION + 1u;
    expect = sentinel;
    CHECK(gw_get_observation(m, &sentinel) == GW_ERROR_VERSION, "wrong version is VERSION");
    CHECK(memcmp(&sentinel, &expect, sizeof(sentinel)) == 0, "wrong version leaves output unchanged");
    memset(&sentinel, 0xa5, sizeof(sentinel));
    sentinel.struct_size = (uint32_t)sizeof(sentinel) - 1u;
    sentinel.version = GW_API_VERSION;
    expect = sentinel;
    CHECK(gw_get_observation(m, &sentinel) == GW_ERROR_VERSION, "wrong size is VERSION");
    CHECK(memcmp(&sentinel, &expect, sizeof(sentinel)) == 0, "wrong size leaves output unchanged");
    /* A caller still built against the literal API 7 shape fails closed with the
     * output byte-unchanged, before any field write. */
    memset(&sentinel, 0xa5, sizeof(sentinel));
    sentinel.struct_size = 440u;
    sentinel.version = 7u;
    expect = sentinel;
    CHECK(gw_get_observation(m, &sentinel) == GW_ERROR_VERSION, "old API 7 shape is VERSION");
    CHECK(memcmp(&sentinel, &expect, sizeof(sentinel)) == 0,
        "old API 7 shape leaves output unchanged");

#ifdef GW_TEST_HOOKS
    /* Representative register values: the reported bases are exactly the masks
     * the renderer uses (H32 and H40 variants). */
    m->vdp.reg[2] = 0x28;  /* plane A clear/scroll base bits */
    m->vdp.reg[3] = 0x36;  /* window base; H40 ignores bit 1 */
    m->vdp.reg[4] = 0x05;  /* plane B base */
    m->vdp.reg[5] = 0x6b;  /* SAT base; H40 ignores bit 0 */
    m->vdp.reg[13] = 0x15; /* hscroll table base */
    m->vdp.reg[12] = 0x00;
    obs_init(&o);
    CHECK(gw_get_observation(m, &o) == GW_OK, "H32 base query");
    CHECK(o.mode == GW_OBSERVATION_MODE_H32, "H32 mode bit");
    CHECK(o.plane_a_base == ((0x28u & 0x38u) << 10), "plane A base mask");
    CHECK(o.plane_b_base == ((0x05u & 0x07u) << 13), "plane B base mask");
    CHECK(o.window_base == ((0x36u & 0x3eu) << 10), "window base mask H32");
    CHECK(o.sat_base == ((0x6bu & 0x7fu) << 9), "SAT base mask H32");
    CHECK(o.hscroll_base == ((0x15u & 0x3fu) << 10), "hscroll base mask");
    m->vdp.reg[12] = 0x01u;
    obs_init(&o);
    CHECK(gw_get_observation(m, &o) == GW_OK, "H40 base query");
    CHECK(o.mode == GW_OBSERVATION_MODE_H40, "H40 mode bit");
    CHECK(o.window_base == ((0x36u & 0x3cu) << 10), "window base mask H40");
    CHECK(o.sat_base == ((0x6bu & 0x7eu) << 9), "SAT base mask H40");

    /* Load, program a supported display, set memories, complete a field. */
#endif
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
#ifdef GW_TEST_HOOKS
    m->vdp.reg[1] = 0x44u; /* display enabled + Mode 5 */
    m->vdp.reg[2] = 0x28u;
    m->vdp.reg[3] = 0x34u;
    m->vdp.reg[4] = 0x05u;
    m->vdp.reg[5] = 0x6au;
    m->vdp.reg[12] = 0x00u;
    m->vdp.reg[13] = 0x15u;
    for (i = 0; i < GW_OBSERVATION_CRAM_WORDS; ++i) m->vdp.cram[i] = (uint16_t)(0x0100u + i);
    for (i = 0; i < GW_OBSERVATION_VSRAM_WORDS; ++i) m->vdp.vsram[i] = (uint16_t)(0x0200u + i);
#endif
    (void)run(m, 2u * (uint64_t)GW_FIELD_TICKS);
    obs_init(&o);
    query(m, &o);
    CHECK(o.has_field == 1, "completed field reported");
    CHECK(o.field_sequence >= 1, "field sequence advanced");
    CHECK(o.display_enabled == 1, "display enabled reported");
    CHECK(o.mode == GW_OBSERVATION_MODE_H32, "mode reported H32");
    /* The new API-8 fields are live or latched exactly as documented. */
    CHECK(o.field_parity == (o.field_sequence & 1u), "field parity derived from sequence");
    CHECK(o.display_height == GW_ACTIVE_LINES, "display height is 224");
    CHECK(o.sprite_overflow_entries <= (uint64_t)GW_ACTIVE_LINES * 80u,
        "sprite overflow entries bounded");
    CHECK(o.dma_mode != 0u || o.dma_bytes_remaining == 0u,
        "DMA bytes remaining is zero when idle");
#ifdef GW_TEST_HOOKS
    for (i = 0; i < GW_OBSERVATION_VDP_REGISTERS; ++i)
        CHECK(o.registers[i] == m->vdp.reg[i], "register copy matches");
    for (i = 0; i < GW_OBSERVATION_CRAM_WORDS; ++i)
        CHECK(o.cram[i] == m->vdp.cram[i], "CRAM copy matches");
    for (i = 0; i < GW_OBSERVATION_VSRAM_WORDS; ++i)
        CHECK(o.vsram[i] == m->vdp.vsram[i], "VSRAM copy matches");
    CHECK(o.plane_a_base == gw_vdp_plane_a_base(&m->vdp), "reported plane A base");
    CHECK(o.plane_b_base == gw_vdp_plane_b_base(&m->vdp), "reported plane B base");
    CHECK(o.window_base == gw_vdp_window_base(&m->vdp), "reported window base");
    CHECK(o.sat_base == gw_vdp_sat_base(&m->vdp), "reported SAT base");
    CHECK(o.hscroll_base == gw_vdp_hscroll_base(&m->vdp), "reported hscroll base");
    CHECK(o.fifo_count == m->vdp.fifo_count, "fifo count reported");
    CHECK(o.dma_mode == m->vdp.dma.mode, "dma mode reported");
    /* The live timing observables match their documented source of truth. */
    CHECK(o.hint_counter == m->vdp.hint_counter, "hint counter matches state");
    {
        unsigned hv = gw_vdp_hv_word(m);
        CHECK(o.hv_h == (hv & 0xffu), "hv_h matches gw_vdp_hv_word");
        CHECK(o.hv_v == ((hv >> 8) & 0xffu), "hv_v matches gw_vdp_hv_word");
    }
    /* vint_counter is the live ticks-to-VINT countdown while one is scheduled. */
    m->vdp.vint_scheduled = 1;
    m->vdp.vint_tick = m->tick + 500u;
    obs_init(&o);
    query(m, &o);
    CHECK(o.vint_counter == 500u, "VINT counter counts down to the scheduled due tick");
    m->vdp.vint_scheduled = 0;
    m->vdp.vint_tick = 0;
    obs_init(&o);
    query(m, &o);
    CHECK(o.vint_counter == 0u, "VINT counter is 0 with no scheduled VINT");
    /* Pending mirrors track the private flags, not another derived field. */
    m->vdp.vint_pending = 1;
    m->vdp.hint_pending = 1;
    obs_init(&o);
    query(m, &o);
    CHECK(o.vint_pending == 1u && o.hint_pending == 1u, "pending mirrors report set flags");
    CHECK((o.status_flags & GW_OBSERVATION_STATUS_VINT_PENDING) != 0u &&
          (o.status_flags & GW_OBSERVATION_STATUS_HINT_PENDING) != 0u,
        "pending status bits set with the flags");
    m->vdp.vint_pending = 0;
    m->vdp.hint_pending = 0;
    obs_init(&o);
    query(m, &o);
    CHECK(o.vint_pending == 0u && o.hint_pending == 0u, "pending mirrors report clear flags");
    /* dma_bytes_remaining reports a running transfer's length and nothing otherwise. */
    m->vdp.dma.mode = GW_VDP_DMA_FILL;
    m->vdp.dma.remaining = 8u;
    obs_init(&o);
    query(m, &o);
    CHECK(o.dma_mode == GW_VDP_DMA_FILL && o.dma_bytes_remaining == 8u,
        "running fill reports its remaining bytes");
    /* An armed-then-disarmed fill leaves a stale length while the engine is idle. */
    m->vdp.dma.mode = GW_VDP_DMA_IDLE;
    m->vdp.dma.fill_pending = 0u;
    m->vdp.dma.remaining = 64u;
    obs_init(&o);
    query(m, &o);
    CHECK(o.dma_mode == GW_VDP_DMA_IDLE && o.dma_bytes_remaining == 0u,
        "idle engine reports no remaining bytes despite a stale length");
    m->vdp.dma.remaining = 0u;
#endif

#ifdef GW_TEST_HOOKS
    {
        uint32_t k;

        /* A fully rendered enabled field counts 224 enabled lines. */
        render_reset(m);
        m->vdp.reg[1] = 0x40u; /* display enabled; renderer called directly */
        render_full_field(m, 10);
        obs_init(&o);
        query(m, &o);
        CHECK(o.display_enabled_lines == 224 && o.display_disabled_lines == 0,
            "enabled field counts 224 enabled lines");
        check_counter_bounds(&o);

        /* A fully rendered disabled field is the inverse. */
        render_reset(m);
        render_full_field(m, 11);
        obs_init(&o);
        query(m, &o);
        CHECK(o.display_enabled_lines == 0 && o.display_disabled_lines == 224,
            "disabled field counts 224 disabled lines");

        /* Plane A at a known base covers the active width. */
        render_reset(m);
        m->vdp.reg[1] = 0x40u;
        opaque_plane_a(m, 0x20u);
        gw_render_line(m, 0);
        gw_render_publish(m, 12);
        obs_init(&o);
        query(m, &o);
        CHECK(o.plane_a_pixels == 256, "plane A pixels equal the active width");

        /* A visible opaque sprite is visited, drawn and covers pixels. */
        render_reset(m);
        m->vdp.reg[1] = 0x40u;
        m->vdp.reg[5] = 0x20u; /* SAT base 0x4000 */
        memset(m->vdp.vram, 0xff, 32);
        sprite_entry(m, 0, 0, 0, 0, 0, 0);
        gw_render_line(m, 0);
        gw_render_publish(m, 13);
        obs_init(&o);
        query(m, &o);
        CHECK(o.sprite_visited >= 1 && o.sprite_drawn >= 1 && o.sprite_pixels >= 1,
            "visible sprite visited, drawn and covering pixels");
        CHECK(o.sprite_clipped == 0, "visible on-screen sprite is not clipped");

        /* The same sprite fully off-screen is clipped and never drawn. */
        render_reset(m);
        m->vdp.reg[1] = 0x40u;
        m->vdp.reg[5] = 0x20u;
        memset(m->vdp.vram, 0xff, 32);
        sprite_entry(m, 0, 0, -128, 0, 0, 0);
        gw_render_line(m, 0);
        gw_render_publish(m, 14);
        obs_init(&o);
        query(m, &o);
        CHECK(o.sprite_clipped >= 1 && o.sprite_drawn == 0 && o.sprite_pixels == 0,
            "off-screen sprite is clipped and not drawn");

        /* 17 visible sprites exceed the H32 16-per-line limit: one overflow line. */
        render_reset(m);
        m->vdp.reg[1] = 0x40u;
        m->vdp.reg[5] = 0x20u;
        memset(m->vdp.vram, 0xff, 32);
        for (k = 0; k < 17; ++k) sprite_entry(m, k, 0, 0, 0, k == 16u ? 0u : k + 1u, 0);
        gw_render_line(m, 0);
        gw_render_publish(m, 15);
        obs_init(&o);
        query(m, &o);
        CHECK(o.sprite_clipped >= 1, "17th sprite is clipped");
        CHECK(o.sprite_overflow_lines == 1, "one overflow line counted");
        CHECK(o.sprite_overflow_entries == 1, "one entry dropped by the per-line limit");

        /* Two opaque sprites at the same pixel produce collision pixels. */
        render_reset(m);
        m->vdp.reg[1] = 0x40u;
        m->vdp.reg[5] = 0x20u;
        memset(m->vdp.vram, 0xff, 32);
        sprite_entry(m, 0, 0, 0, 0, 1, 0);
        sprite_entry(m, 1, 0, 0, 0, 0, 0);
        gw_render_line(m, 0);
        gw_render_publish(m, 16);
        obs_init(&o);
        query(m, &o);
        CHECK(o.sprite_drawn >= 1 && o.sprite_collision_pixels >= 1,
            "overlapping opaque sprites count collision pixels");

        /* Reset policy: console reset preserves the last counters, cold init clears. */
        render_reset(m);
        m->vdp.reg[1] = 0x40u;
        render_full_field(m, 17);
        obs_init(&o);
        query(m, &o);
        CHECK(o.display_enabled_lines == 224, "counters before reset");
        CHECK(gw_console_reset(m) == GW_OK, "console reset");
        obs_init(&o);
        query(m, &o);
        CHECK(o.display_enabled_lines == 224, "console reset preserves counters");
        CHECK(gw_cold_init(m) == GW_OK, "cold init");
        obs_init(&o);
        query(m, &o);
        CHECK(o.display_enabled_lines == 0 && o.sprite_visited == 0 && o.plane_a_pixels == 0,
            "cold init clears counters");

        /* Digest sensitivity: an execution-affecting field is hashed, an
         * observation-only field is excluded. */
        {
            uint64_t before = gw_test_state_digest(m);
            m->vdp.hint_counter ^= 1u;
            CHECK(gw_test_state_digest(m) != before, "execution state is hashed");
            m->vdp.hint_counter ^= 1u;
            m->vdp.hint_tick ^= 1u;
            CHECK(gw_test_state_digest(m) != before, "the HINT due tick is hashed");
            m->vdp.hint_tick ^= 1u;
            CHECK(gw_test_state_digest(m) == before, "restoring the HINT due tick matches");
            m->vdp.hint_scheduled ^= 1u;
            CHECK(gw_test_state_digest(m) != before, "the HINT waiting flag is hashed");
            m->vdp.hint_scheduled ^= 1u;
            CHECK(gw_test_state_digest(m) == before, "restoring the HINT waiting flag matches");
            m->vdp.hint_reload ^= 1u;
            CHECK(gw_test_state_digest(m) != before, "the pending HINT reload is hashed");
            m->vdp.hint_reload ^= 1u;
            CHECK(gw_test_state_digest(m) == before, "restoring the pending HINT reload matches");
            m->vdp.interlace2 ^= 1u;
            CHECK(gw_test_state_digest(m) != before, "the latched interlace mode 2 is hashed");
            m->vdp.interlace2 ^= 1u;
            CHECK(gw_test_state_digest(m) == before, "restoring the latched interlace mode matches");
            m->observation.last.sprite_overflow_entries = 123u;
            CHECK(gw_test_state_digest(m) == before,
                "observation-only field leaves the digest");
            m->observation.last.sprite_overflow_entries = 0u;
            CHECK(gw_test_state_digest(m) == before, "restoring observation state matches");
        }
    }
#endif

    /* Chunk invariance: the same machine tick yields byte-identical observation
     * images under single-target, field-chunked and line-chunked runs. */
    {
        gw_machine *single = machine(), *fielded = machine(), *lined = machine();
        gw_machine *fast = machine(), *stepped = machine();
        gw_vdp_observation os, of, ol, ofs, ost;
        gw_run_result r, rf;
        uint8_t stop_rom[1024];
        uint64_t target = 2u * (uint64_t)GW_FIELD_TICKS, actual, tick, chunk;
        uint64_t ps, pf, pl, pfs, pst;

        CHECK(gw_load_rom(single, rom, sizeof(rom)) == GW_OK, "single load");
        CHECK(gw_load_rom(fielded, rom, sizeof(rom)) == GW_OK, "field load");
        CHECK(gw_load_rom(lined, rom, sizeof(rom)) == GW_OK, "line load");

        r = run(single, target);
        actual = r.actual_tick;
        obs_init(&os);
        query(single, &os);
        ps = field_pixels_hash(single);

        rf = run_field(fielded, (uint64_t)GW_FIELD_TICKS);
        CHECK(rf.stop_reason == GW_STOP_FIELD_COMPLETE, "first field step completes a field");
        rf = run_field(fielded, rf.actual_tick + (uint64_t)GW_FIELD_TICKS);
        CHECK(rf.stop_reason == GW_STOP_FIELD_COMPLETE, "second field step completes a field");
        r = run(fielded, actual);
        CHECK(r.actual_tick == actual, "field-chunked run reaches the single-target tick");
        obs_init(&of);
        query(fielded, &of);
        pf = field_pixels_hash(fielded);

        tick = 0;
        for (;;) {
            chunk = tick + (uint64_t)GW_LINE_TICKS;
            if (chunk + 2u * (uint64_t)GW_LINE_TICKS >= actual) break;
            r = run(lined, chunk);
            tick = r.actual_tick;
        }
        r = run(lined, actual);
        CHECK(r.actual_tick == actual, "line-chunked run reaches the single-target tick");
        obs_init(&ol);
        query(lined, &ol);
        pl = field_pixels_hash(lined);

        CHECK(memcmp(&os, &of, sizeof(os)) == 0, "field-chunked observation is byte-identical");
        CHECK(memcmp(&os, &ol, sizeof(os)) == 0, "line-chunked observation is byte-identical");
        CHECK(ps == pf, "field-chunked pixels match the single-target field");
        CHECK(ps == pl, "line-chunked pixels match the single-target field");

        /* Fast-forward: one large idle target in one call against line-by-line stepping,
         * compared at the same exact actual tick. A BRA.S -2 ROM never stops the CPU, so
         * gw_run_until advances the VDP a few cycles at a time and an earlier version of
         * this block never spanned the GW_LINES_PER_FIELD threshold in gw_vdp_advance. A
         * STOP-ROM run with no wake source parks the CPU and lets one advance call span
         * many fields, which fires the whole-field skip branch (asserted below through the
         * test-only counter). Two register-10 values cover both sides of the skip's
         * hint_pending condition. */
        {
            static const struct { uint8_t reg10; const char *name; } cases[] = {
                { 0u, "HINT period 0 is inside the active range" },
                { 225u, "HINT period 225 is outside the active range" },
            };
            unsigned ff;
            for (ff = 0; ff < sizeof(cases) / sizeof(cases[0]); ++ff) {
                rom_init(stop_rom, sizeof(stop_rom));
                /* STOP #$2700: supervisor set, interrupt mask 7, so the CPU parks
                 * instead of taking the unsupported user/trace-state stop. */
                stop_rom[512] = 0x4e; stop_rom[513] = 0x72;
                stop_rom[514] = 0x27; stop_rom[515] = 0x00;
                CHECK(gw_load_rom(fast, stop_rom, sizeof(stop_rom)) == GW_OK, "fast load");
                CHECK(gw_load_rom(stepped, stop_rom, sizeof(stop_rom)) == GW_OK, "stepped load");
                /* At phase 0 the skip branch requires hint_counter == register 10. */
                fast->vdp.reg[10] = cases[ff].reg10;
                fast->vdp.hint_counter = cases[ff].reg10;
                stepped->vdp.reg[10] = cases[ff].reg10;
                stepped->vdp.hint_counter = cases[ff].reg10;

                r = run(fast, 10u * (uint64_t)GW_FIELD_TICKS);
                actual = r.actual_tick;
                CHECK(fast->vdp.fast_forward_fields > 0, cases[ff].name);
                obs_init(&ofs);
                query(fast, &ofs);
                pfs = field_pixels_hash(fast);
                for (tick = (uint64_t)GW_LINE_TICKS; tick < actual;
                     tick += (uint64_t)GW_LINE_TICKS) {
                    r = run(stepped, tick);
                    CHECK(r.actual_tick == tick, "line-by-line run reaches each line tick");
                }
                r = run(stepped, actual);
                CHECK(r.actual_tick == actual, "line-by-line run reaches the idle tick");
                CHECK(stepped->vdp.fast_forward_fields == 0,
                    "line-by-line stepping never enters the fast-forward branch");
                obs_init(&ost);
                query(stepped, &ost);
                pst = field_pixels_hash(stepped);
                CHECK(memcmp(&ofs, &ost, sizeof(ofs)) == 0,
                    "fast-forward observation matches line-by-line at the same tick");
                CHECK(pfs == pst, "fast-forward pixels match line-by-line at the same tick");
                /* The skipped fields are equivalent by construction: no guest access can
                 * occur inside one advance call, so the mandatory trailing full field
                 * re-derives hint_tick, hint_reload and hint_counter line by line and
                 * reproduces the synthesized VINT/HINT pending flags. Equal execution
                 * digests prove that equivalence for the branch just executed. */
                CHECK(gw_test_state_digest(fast) == gw_test_state_digest(stepped),
                    "fast-forward and line-by-line runs reach the same execution digest");
            }
        }

        gw_destroy(single);
        gw_destroy(fielded);
        gw_destroy(lined);
        gw_destroy(fast);
        gw_destroy(stepped);
    }

    gw_destroy(m);
    {
        gw_machine *pal = machine();
        uint32_t status = 0;
        uint8_t rom[1024];
        gw_load_result load = {0};
        gw_machine *override = machine();
        pal->config.profile = GW_PROFILE_VA3_PAL_E;
        obs_init(&o);
        CHECK(gw_get_observation(pal, &o) == GW_OK,
              "unloaded selected profile observation succeeds");
        CHECK((o.status_flags & GW_OBSERVATION_STATUS_PAL) != 0u,
              "observation PAL status follows the resolved E profile before execution");
        CHECK(gw_vdp_read(pal, 0x4u, 2u, &status) == 1 && (status & 1u) != 0u,
              "guest status port reports PAL for the resolved E profile");
        rom_init(rom, sizeof(rom));
        memcpy(rom + 0x1f0, "E  ", 3);
        load.struct_size = sizeof(load); load.version = GW_API_VERSION;
        CHECK(gw_load_rom_ex(override, rom, sizeof(rom), &load) == GW_OK,
              "E declaration loads under an explicit U override");
        CHECK(load.flags == GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED,
              "the E declaration still carries the historical admission notice");
        CHECK(override->config.profile == GW_PROFILE_VA3_NTSC_U,
              "the explicit U override remains selected");
        status = 0;
        CHECK(gw_vdp_read(override, 0x4u, 2u, &status) == 1 && (status & 1u) == 0u,
              "guest PAL status follows selected U, not the E load notice");
        obs_init(&o);
        query(override, &o);
        CHECK((o.status_flags & GW_OBSERVATION_STATUS_PAL) == 0u,
              "observation PAL status follows selected U, not the E load notice");
        gw_destroy(pal);
        gw_destroy(override);
    }
    puts("observation_contract: PASS");
    return 0;
}
