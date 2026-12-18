/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the two-tap sprite evaluation order
 * (plan GW-33-02, SPR-04). This is not hardware evidence: the exact H-border
 * positions of the select and fetch taps are unknown and no retrieved source
 * measures traversal phase order, so both sit at line boundaries and the order
 * is recorded as declared-unknown. The
 * fixture proves the three FIFO commit-tick buckets around one line, that a
 * Y-only rewrite after select is stale on the selected line and fresh on the
 * next selected line, that a size/link rewrite after select leaves the bound
 * height and chain stale, that a register-5 base change mixes the cached Y with
 * the new base's live pattern/X, the eval buffer's digest sensitivity, and that
 * console reset clears the eval buffer so a pre-reset selection cannot render
 * afterwards.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("sprite_evaluation_order_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"
#include "state_digest.h"

#define SAT_BASE 0x4000u
#define TARGET   3u   /* The line whose three commit-tick buckets are proved. */

/* Authored colour literals, never read back from the renderer. Each is the
 * documented table value for its CRAM word at normal intensity (docs/video.md). */
#define BACKDROP_WORD 0x0000u /* CRAM[0] -> 0x000000 */
#define OLD_WORD      0x0E00u /* CRAM[1] -> 0x0000FF */
#define NEW_WORD      0x00E0u /* CRAM[2] -> 0x00FF00 */

#define BACKDROP_COLOUR 0x000000u
#define OLD_COLOUR      0x0000FFu
#define NEW_COLOUR      0x00FF00u

#define OLD_Y     128u /* Top 0: covers lines 0..7. */
#define NEW_Y     136u /* Top 8: covers lines 8..15. */
#define OLD_TILE  0x480u
#define NEW_TILE  0x481u

static void put_word(gw_vdp *v, unsigned address, unsigned word)
{
    v->vram[address & 0xffffu] = (uint8_t)(word >> 8);
    v->vram[(address + 1u) & 0xffffu] = (uint8_t)word;
}

static void put_tile(gw_vdp *v, unsigned tile, uint8_t byte)
{
    unsigned i;
    for (i = 0; i < 32u; ++i) v->vram[(tile * 32u + i) & 0xffffu] = byte;
}

static void reg_write(gw_machine *m, unsigned reg, unsigned value)
{
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, 0x8000u | (reg << 8) | (value & 0xffu)) == 1,
          "register write");
}

/* CD5..CD0 = 000001 selects a VRAM write; the two control words carry the address. */
static void address_vram(gw_machine *m, unsigned address)
{
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, (address & 0x3fffu) | (1u << 14)) == 1,
          "address low word");
    CHECK(gw_vdp_write(m, VDP_CTRL, 2, (address >> 14) & 3u) == 1, "address high word");
}

static void data_write(gw_machine *m, unsigned value)
{
    CHECK(gw_vdp_write(m, VDP_DATA, 2, value) == 1, "data write");
}

/* Mode-5 H32 scene: display on, backdrop CRAM[0], no planes or window, two sprite
 * palette entries, and one 8x8 sprite at entry 0 covering lines 0..7. */
static gw_machine *scene(void)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    gw_vdp *v = &m->vdp;
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    reg_write(m, 1, 0x44u);   /* Mode 5 selected, display enabled. */
    reg_write(m, 12, 0x00u);  /* H32. */
    reg_write(m, 5, 0x20u);   /* SAT base 0x4000. */
    reg_write(m, 7, 0x00u);   /* Backdrop CRAM[0]. */
    reg_write(m, 15, 2u);     /* Auto-increment. */
    CHECK(gw_vdp_sat_base(v) == SAT_BASE, "SAT base 0x4000");
    v->cram[1] = OLD_WORD;
    v->cram[2] = NEW_WORD;
    put_tile(v, OLD_TILE, 0x11u); /* Colour 1 -> CRAM[1] blue. */
    put_tile(v, NEW_TILE, 0x22u); /* Colour 2 -> CRAM[2] green. */
    put_word(v, SAT_BASE, OLD_Y);
    v->vram[SAT_BASE + 2u] = 0x00u;      /* Size 0: 8x8. */
    v->vram[SAT_BASE + 3u] = 0x00u;      /* End of list. */
    put_word(v, SAT_BASE + 4u, OLD_TILE);
    put_word(v, SAT_BASE + 6u, 128u);    /* X word 128 -> x = 0..7. */
    gw_test_sat_cache_rebuild(m);
    return m;
}

/* Queue through the real data port a full Y-and-pattern rewrite of entry 0. The
 * caller positions m->tick first so the four commits land in the desired bucket. */
static void rewrite_entry0(gw_machine *m)
{
    address_vram(m, SAT_BASE);
    data_write(m, NEW_Y);                        /* Y word (cached). */
    data_write(m, 0x0000u);                      /* Size 0, link 0 (cached). */
    data_write(m, NEW_TILE);                     /* Pattern word (live). */
    data_write(m, 128u);                         /* X word (live). */
    CHECK(m->vdp.fifo_count == 4u, "the rewrite queues four words");
}

static void advance_to(gw_machine *m, uint64_t tick)
{
    gw_vdp_advance(m, tick);
}

/* Queue one word through the real data port. The caller positions m->tick first
 * so the commit lands in the desired bucket. */
static void write_word_at(gw_machine *m, unsigned address, unsigned word)
{
    address_vram(m, address);
    data_write(m, word);
    CHECK(m->vdp.fifo_count == 1u, "the rewrite queues one word");
}

static uint32_t line_pixel(const gw_machine *m, unsigned line, unsigned x)
{
    return m->video.buffers[m->video.back][line][x];
}

/* Every pixel of the sprite's eight columns on `line` has `colour`. */
static int line_has_colour(const gw_machine *m, unsigned line, uint32_t colour)
{
    unsigned x;
    for (x = 0; x < 8u; ++x)
        if (line_pixel(m, line, x) != colour) return 0;
    return 1;
}

/* Every pixel `start .. start + count - 1` on `line` has `colour`. */
static int line_region_has_colour(const gw_machine *m, unsigned line, unsigned start,
                                  unsigned count, uint32_t colour)
{
    unsigned x;
    for (x = start; x < start + count; ++x)
        if (line_pixel(m, line, x) != colour) return 0;
    return 1;
}

static void free_scene(gw_machine *m)
{
    gw_destroy(m);
}

/* Bucket 1: the rewrite commits at or before the drain of line TARGET-1, so the
 * select for TARGET already sees the new cached Y/size. The sprite has moved off
 * TARGET (new Y), and a line the new Y covers draws the new pattern. */
static void before_select(void)
{
    gw_machine *m = scene();
    m->tick = (uint64_t)(TARGET - 2u) * GW_LINE_TICKS + 1000u;
    rewrite_entry0(m);
    advance_to(m, (uint64_t)(TARGET - 1u) * GW_LINE_TICKS); /* drains at its start */
    advance_to(m, (uint64_t)TARGET * GW_LINE_TICKS);
    CHECK(m->vdp.sat_cache[0].y == NEW_Y, "the cache already holds the new Y");
    CHECK(line_has_colour(m, TARGET, BACKDROP_COLOUR),
          "before select: the new cached Y moved the sprite off the target line");
    CHECK(line_has_colour(m, TARGET, NEW_COLOUR) == 0,
          "control: the target line is not the new-pattern sprite");
    advance_to(m, 8u * GW_LINE_TICKS);
    CHECK(line_has_colour(m, 8u, NEW_COLOUR),
          "before select: the new cached Y draws the new pattern where it covers");
    free_scene(m);
}

/* Bucket 2 (decisive): the rewrite drains at the head of TARGET, after its select
 * and before its fetch. The bound old Y keeps the sprite on TARGET while the live
 * pattern is the new one; sat_cache already holds the new Y. */
static void between_taps(void)
{
    gw_machine *m = scene();
    advance_to(m, (uint64_t)(TARGET - 1u) * GW_LINE_TICKS); /* select(TARGET) old */
    m->tick = (uint64_t)(TARGET - 1u) * GW_LINE_TICKS + 1000u;
    rewrite_entry0(m);
    advance_to(m, (uint64_t)TARGET * GW_LINE_TICKS);        /* drains before fetch */
    CHECK(m->vdp.sat_cache[0].y == NEW_Y, "the cache holds the new Y after the drain");
    CHECK(line_has_colour(m, TARGET, NEW_COLOUR),
          "between taps: the bound old Y keeps the sprite with the new pattern");
    CHECK(line_has_colour(m, TARGET, OLD_COLOUR) == 0,
          "control: the drawing did not re-read the stale pattern");
    CHECK(line_has_colour(m, TARGET, BACKDROP_COLOUR) == 0,
          "control: the drawing did not re-read the new cached Y");
    free_scene(m);
}

/* Bucket 3: the rewrite drains after the fetch of TARGET and after the select of
 * TARGET+1. TARGET keeps the old pattern; TARGET+1 keeps the bound old Y but
 * fetches the new pattern; TARGET+2 is selected from the new cache. */
static void after_fetch(void)
{
    gw_machine *m = scene();
    advance_to(m, (uint64_t)TARGET * GW_LINE_TICKS); /* line TARGET rendered old */
    CHECK(line_has_colour(m, TARGET, OLD_COLOUR), "after fetch: the target line is the baseline");
    m->tick = (uint64_t)TARGET * GW_LINE_TICKS + 1000u;
    rewrite_entry0(m);
    advance_to(m, (uint64_t)(TARGET + 1u) * GW_LINE_TICKS); /* drains at TARGET+1 head */
    CHECK(line_has_colour(m, TARGET, OLD_COLOUR),
          "after fetch: the target line stayed unchanged");
    CHECK(line_has_colour(m, TARGET + 1u, NEW_COLOUR),
          "after fetch: the next evaluated line shows the new live pattern");
    advance_to(m, (uint64_t)(TARGET + 2u) * GW_LINE_TICKS);
    CHECK(line_has_colour(m, TARGET + 2u, BACKDROP_COLOUR),
          "after fetch: the next selected line uses the new cached Y");
    advance_to(m, 8u * GW_LINE_TICKS);
    CHECK(line_has_colour(m, 8u, NEW_COLOUR),
          "after fetch: the new cached Y draws the new pattern where it covers");
    free_scene(m);
}

/* A Y-only rewrite that commits between the taps moves the cache but not the
 * line already selected. The target line keeps the bound old Y; a later selected
 * line uses the new cached Y. A renderer that read sat_cache while drawing would
 * move the sprite off the target line, so the pixel assertion is discriminating. */
static void y_only_staleness(void)
{
    gw_machine *m = scene();
    advance_to(m, (uint64_t)(TARGET - 1u) * GW_LINE_TICKS); /* select(TARGET) with the old Y */
    m->tick = (uint64_t)(TARGET - 1u) * GW_LINE_TICKS + 1000u;
    write_word_at(m, SAT_BASE, NEW_Y);                      /* Only the cached Y changes. */
    advance_to(m, (uint64_t)TARGET * GW_LINE_TICKS);        /* Drains before fetch(TARGET). */
    CHECK(m->vdp.sat_cache[0].y == NEW_Y, "y-only: the cache holds the new Y after the drain");
    CHECK(line_has_colour(m, TARGET, OLD_COLOUR),
          "y-only: the bound old Y keeps the sprite on the target line");
    CHECK(line_has_colour(m, TARGET, BACKDROP_COLOUR) == 0,
          "control: a live-cache draw would have moved the sprite off the target line");
    advance_to(m, 8u * GW_LINE_TICKS);
    CHECK(line_has_colour(m, 8u, OLD_COLOUR),
          "y-only: the next selected line uses the new cached Y");
    free_scene(m);
}

/* A two-entry chain so a size/link rewrite has a chain to break. */
static gw_machine *scene_two(void)
{
    gw_machine *m = scene();
    gw_vdp *v = &m->vdp;
    put_word(v, SAT_BASE + 8u, OLD_Y);
    v->vram[SAT_BASE + 10u] = 0x00u;
    v->vram[SAT_BASE + 11u] = 0x00u;
    put_word(v, SAT_BASE + 12u, NEW_TILE);
    put_word(v, SAT_BASE + 14u, 136u); /* X word 136 -> x = 8..15. */
    v->vram[SAT_BASE + 3u] = 0x01u;    /* Entry 0 links to entry 1. */
    gw_test_sat_cache_rebuild(m);
    return m;
}

/* A size/link rewrite that commits between the taps leaves the selected line's
 * bound height and chain stale; the next selected line uses the new size/link.
 * The bound candidate record is inspected after the drain (before the tail
 * select for the next line overwrites it). */
static void size_link_staleness(void)
{
    gw_machine *m = scene_two();
    advance_to(m, (uint64_t)(TARGET - 1u) * GW_LINE_TICKS); /* select(TARGET) binds both */
    m->tick = (uint64_t)(TARGET - 1u) * GW_LINE_TICKS + 1000u;
    /* Size 1 (16 rows) and link 0 (end the chain) in the one size/link word. */
    write_word_at(m, SAT_BASE + 2u, (1u << 8) | 0x00u);
    /* Drain the between-taps write without running the line step, so the bound
     * candidate for TARGET is still inspectable. */
    advance_to(m, (uint64_t)TARGET * GW_LINE_TICKS - 1u);
    CHECK(m->vdp.sat_cache[0].size == 1u && m->vdp.sat_cache[0].link == 0u,
          "size/link: the cache holds the new shape and chain after the drain");
    CHECK(m->vdp.sprite_eval.valid == 1u && m->vdp.sprite_eval.line == TARGET,
          "size/link: the target line is still the selected line");
    CHECK(m->vdp.sprite_eval.count == 2u && m->vdp.sprite_eval.entries[0].size == 0u,
          "size/link: the bound candidate keeps the old height and chain");
    advance_to(m, (uint64_t)TARGET * GW_LINE_TICKS);        /* Fetch and draw with the old bound */
    CHECK(line_has_colour(m, TARGET, OLD_COLOUR),
          "size/link: the first bound sprite keeps the target line");
    CHECK(line_region_has_colour(m, TARGET, 8u, 8u, NEW_COLOUR),
          "size/link: the stale chain still draws the linked second sprite");
    advance_to(m, 8u * GW_LINE_TICKS);
    /* The taller sprite covers line 8 with its second 8-row tile (0x481), so the
     * new cached height is proved by a non-backdrop line; the new cached link is
     * proved by the linked second sprite's columns being backdrop. */
    CHECK(line_has_colour(m, 8u, NEW_COLOUR),
          "size/link: the new cached height covers the next selected line");
    CHECK(line_region_has_colour(m, 8u, 8u, 8u, BACKDROP_COLOUR),
          "size/link: the new cached link drops the second sprite");
    free_scene(m);
}

/* A register-5 base change keeps the cached Y while the new base supplies the live
 * pattern and X; pointing reg[5] back at the old base makes the pattern follow the
 * base, proving the fixture observes the base rather than a constant. */
static void base_change_mix(void)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    gw_vdp *v = &m->vdp;
    gw_vdp_sat_entry before[GW_VDP_SAT_ENTRIES];
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    reg_write(m, 1, 0x44u);
    reg_write(m, 12, 0x00u);
    reg_write(m, 5, 0x20u); /* Base A = 0x4000. */
    reg_write(m, 7, 0x00u);
    v->cram[1] = OLD_WORD;
    v->cram[2] = NEW_WORD;
    put_tile(v, OLD_TILE, 0x11u);
    put_tile(v, NEW_TILE, 0x22u);
    /* Entry at A: cached Y line 0, pattern/X A. The first four bytes go through
     * the write path so the cache holds A's Y/size/link. */
    gw_vdp_vram_write(v, (uint16_t)SAT_BASE, (uint8_t)(OLD_Y >> 8), GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(v, (uint16_t)(SAT_BASE + 1u), (uint8_t)OLD_Y, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(v, (uint16_t)(SAT_BASE + 2u), 0x00u, GW_VDP_VRAM_FIFO);
    gw_vdp_vram_write(v, (uint16_t)(SAT_BASE + 3u), 0x00u, GW_VDP_VRAM_FIFO);
    put_word(v, SAT_BASE + 4u, OLD_TILE);
    put_word(v, SAT_BASE + 6u, 128u);
    /* Entry at B: distinct Y and pattern/X. Outside the current (A) window. */
    put_word(v, 0x8000u, 400u); /* Y top 272: off-screen. */
    v->vram[0x8002u] = 0x00u;
    v->vram[0x8003u] = 0x00u;
    put_word(v, 0x8004u, NEW_TILE);
    put_word(v, 0x8006u, 128u);
    CHECK(v->sat_cache[0].y == OLD_Y, "B's writes left the cache at A's Y");
    memcpy(before, v->sat_cache, sizeof(before));
    reg_write(m, 5, 0x40u); /* Base B = 0x8000. */
    CHECK(memcmp(before, v->sat_cache, sizeof(before)) == 0,
          "a register-5 change leaves every cache byte unchanged");
    gw_render_line(m, 0u);
    CHECK(line_pixel(m, 0u, 0u) == NEW_COLOUR,
          "the cached A Y draws B's live pattern at line 0");
    reg_write(m, 5, 0x20u); /* Control: back to A. */
    gw_render_line(m, 0u);
    CHECK(line_pixel(m, 0u, 0u) == OLD_COLOUR,
          "control: pointing reg[5] at A makes the pattern follow the base");
    gw_destroy(m);
}

/* Two sprites selected for one line: a machine to mutate field by field. */
static gw_machine *two_candidates(void)
{
    gw_machine *m = scene();
    gw_vdp *v = &m->vdp;
    put_word(v, SAT_BASE + 8u, OLD_Y);
    v->vram[SAT_BASE + 10u] = 0x00u;
    v->vram[SAT_BASE + 11u] = 0x00u;
    put_word(v, SAT_BASE + 12u, NEW_TILE);
    put_word(v, SAT_BASE + 14u, 136u);
    v->vram[SAT_BASE + 3u] = 0x01u; /* Entry 0 links to entry 1. */
    gw_test_sat_cache_rebuild(m);
    gw_render_sprite_fetch(m, 2u);
    CHECK(m->vdp.sprite_eval.valid == 1u && m->vdp.sprite_eval.count == 2u,
          "two candidates selected for one line");
    return m;
}

/* Every eval field and every selected candidate field changes the digest when
 * mutated; the observation-only counter does not. */
static void digest_sensitivity(void)
{
    gw_machine *m = two_candidates();
    gw_machine *c = (gw_machine *)malloc(sizeof(*c));
    uint64_t base;
    CHECK(c != NULL, "digest copy allocates");
    base = gw_test_state_digest(m);

#define MUTATES(field_mutation, name) do { \
        *c = *m; \
        field_mutation; \
        CHECK(gw_test_state_digest(c) != base, name); \
    } while (0)

    MUTATES(c->vdp.sprite_eval.line += 1u, "the eval line is hashed");
    MUTATES(c->vdp.sprite_eval.count += 1u, "the eval count is hashed");
    MUTATES(c->vdp.sprite_eval.overflow ^= 1u, "the eval overflow flag is hashed");
    MUTATES(c->vdp.sprite_eval.masked ^= 1u, "the eval masked flag is hashed");
    MUTATES(c->vdp.sprite_eval.valid ^= 1u, "the eval valid flag is hashed");
    MUTATES(c->vdp.sprite_eval.fetched ^= 1u, "the eval fetched flag is hashed");
    MUTATES(c->vdp.sprite_eval.entries[0].slot ^= 1u, "the candidate slot is hashed");
    MUTATES(c->vdp.sprite_eval.entries[0].y ^= 0x0100u, "the bound Y is hashed");
    MUTATES(c->vdp.sprite_eval.entries[0].size ^= 1u, "the bound size is hashed");
    MUTATES(c->vdp.sprite_eval.entries[0].pattern ^= 1u, "the fetched pattern is hashed");
    MUTATES(c->vdp.sprite_eval.entries[0].x ^= 1u, "the fetched X is hashed");
#undef MUTATES

    /* The per-line deltas are derived observation scratch that only feed the
     * counters; the digest inclusion contract keeps them out. */
    *c = *m;
    c->vdp.sprite_eval.visited_delta += 1u;
    c->vdp.sprite_eval.clipped_delta += 1u;
    c->vdp.sprite_eval.overflow_entries_delta += 1u;
    CHECK(gw_test_state_digest(c) == base,
          "the derived eval deltas are not hashed");

    *c = *m;
    c->observation.last.sprite_overflow_entries = 123u;
    CHECK(gw_test_state_digest(c) == base,
          "the observation-only entry counter is not hashed");
    free(c);
    free_scene(m);
}

/* Console reset clears the eval buffer, so a selection made before the reset
 * cannot render after it. */
static void console_reset_clears(void)
{
    gw_machine *m = scene();
    gw_render_sprite_fetch(m, TARGET);
    CHECK(m->vdp.sprite_eval.valid == 1u && m->vdp.sprite_eval.count == 1u,
          "a pre-reset selection exists");
    gw_vdp_console_reset(m);
    CHECK(m->vdp.sprite_eval.valid == 0u && m->vdp.sprite_eval.count == 0u,
          "console reset clears the eval buffer");
    /* Re-enable display without repopulating anything; the cache is cleared too. */
    m->vdp.reg[1] = 0x44u;
    m->video.back_width = 256u;
    gw_render_line(m, TARGET);
    CHECK(line_has_colour(m, TARGET, BACKDROP_COLOUR),
          "the pre-reset selection does not render after the reset");
    free_scene(m);
}

int main(void)
{
    before_select();
    between_taps();
    after_fetch();
    y_only_staleness();
    size_link_staleness();
    base_change_mix();
    digest_sensitivity();
    console_reset_clears();
    puts("sprite_evaluation_order_contract: PASS");
    return 0;
}
#endif
