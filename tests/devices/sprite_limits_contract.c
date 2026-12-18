/* SPDX-License-Identifier: MIT
 * Genewhip MODEL CONFORMANCE contract for the sprite limit rules (plan GW-33-04,
 * SPR-05). This is not hardware evidence: SOVR from the 21st/17th touching entry
 * is the locked count-only convention, SCOL is opaque-overlap only, and the X=0
 * masking rule ("first" is the drawable-count reading) is a model convention. The
 * pixel budget is an explicit Genewhip convention and the alternative "either
 * limit sets SOVR" outcome stays a recorded candidate, never an expectation.
 *
 * Table-driven in the window_matrix_contract style: each row authors its own
 * scene, pixel probes and counters, and applies one mutation as its negative
 * control. A row builds a fresh machine, lays the sprite table out and rebuilds
 * the attribute cache from VRAM, so the renderer sees exactly what the row wrote.
 * Two cases need a second render or a drain between the taps and are separate
 * functions: the pixel budget and the between-taps X write.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("sprite_limits_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

#define SAT_BASE 0x4000u
#define TARGET   3u /* The line the between-taps X case proves. */

/* Status bits (vdp.h): SOVR 0x40, SCOL 0x20. */
#define SOVR_BIT 0x40u
#define SCOL_BIT 0x20u

/* Authored CRAM words and their documented normal-intensity XRGB values. */
#define BLUE_WORD   0x0E00u /* CRAM[1] -> 0x0000FF */
#define GREEN_WORD  0x00E0u /* CRAM[2] -> 0x00FF00 */
#define RED_WORD    0x000Eu /* CRAM[3] -> 0xFF0000 */

#define BLUE_COLOUR     0x0000FFu
#define GREEN_COLOUR    0x00FF00u
#define RED_COLOUR      0xFF0000u
#define BACKDROP_COLOUR 0x000000u

/* Authored pattern tiles: four consecutive tiles per colour so a multi-cell sprite
 * reads only authored data. Every byte of a tile carries one colour nibble pair. */
#define BLUE_TILE  0x480u /* 0x11 -> colour 1 (blue) */
#define GREEN_TILE 0x490u /* 0x22 -> colour 2 (green) */
#define RED_TILE   0x4A0u /* 0x33 -> colour 3 (red) */
#define CLEAR_TILE 0x4B0u /* 0x00 -> every pixel transparent */
#define TILE_RUN   4u     /* Widest authored sprite: four cells. */

#define NO_PROBE 0xFFFFu
#define NO_LINE  0xFFFFu

typedef struct sprite_desc {
    unsigned y;
    unsigned size; /* width cells - 1 in bits 3-2, height cells - 1 in bits 1-0 */
    unsigned tile;
    unsigned x;    /* raw X word: 0 is the masking value, 128 is screen x 0 */
} sprite_desc;

typedef struct probe { unsigned x; uint32_t colour; } probe;

#define S(y, sz, t, x) { (y), (sz), (t), (x) }
#define P(x, c) { (x), (c) }
#define P_NONE { NO_PROBE, 0u }

typedef enum {
    LAY_LADDER,     /* ladder_n blue 8x8 sprites, x word 128 + 8*i */
    LAY_X0_LAST,    /* ladder_n - 1 ladder sprites, then one red X=0 entry */
    LAY_LEAD_X0,    /* lead_x0 red X=0 entries, then the n authored sprites */
    LAY_AUTHORED,   /* the n authored sprites, verbatim */
    LAY_X0_BUDGET   /* lead_x0 X=0 entries, then ladder_n 4-cell blue sprites */
} layout_kind;

typedef enum {
    CTRL_ADD,     /* append one ladder sprite */
    CTRL_REMOVE,  /* remove sprite ctrl_index */
    CTRL_X_SET,   /* set sprite ctrl_index's X word to ctrl_x */
    CTRL_TILE,    /* set sprite ctrl_index's tile to ctrl_tile */
    CTRL_PREPEND  /* insert a leading blue 8x8 sprite at screen x 0 */
} ctrl_kind;

typedef struct cell {
    const char *name;
    layout_kind layout;
    int h40;
    unsigned ladder_n;   /* LAY_LADDER, LAY_X0_LAST, LAY_X0_BUDGET */
    unsigned lead_x0;    /* LAY_LEAD_X0, LAY_X0_BUDGET */
    unsigned n;          /* authored sprites in s[] */
    sprite_desc s[3];
    unsigned line;
    probe probes[3];
    unsigned line2;      /* NO_LINE when unused */
    probe probes2[2];
    int sovr, scol, masked;
    unsigned visited, drawn, clipped;
    ctrl_kind ctrl;
    unsigned ctrl_index;
    unsigned ctrl_x;
    unsigned ctrl_tile;
    int ctrl_sovr, ctrl_scol, ctrl_masked;
    unsigned ctrl_visited, ctrl_drawn, ctrl_clipped;
    probe ctrl_probes[3];
} cell;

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

static void put_tile_run(gw_vdp *v, unsigned tile, uint8_t byte)
{
    unsigned i;
    for (i = 0; i < TILE_RUN; ++i) put_tile(v, tile + i, byte);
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

/* Mode-5 scene: display on, backdrop CRAM[0], no planes or window, three sprite
 * palette entries and the four authored pattern tiles. */
static gw_machine *scene(int h40)
{
    uint8_t rom[1024];
    gw_machine *m = machine();
    gw_vdp *v = &m->vdp;
    rom_init(rom, sizeof(rom));
    CHECK(gw_load_rom(m, rom, sizeof(rom)) == GW_OK, "load");
    reg_write(m, 1, 0x44u);                  /* Mode 5 selected, display enabled. */
    reg_write(m, 12, h40 ? 0x01u : 0x00u);   /* H40 / H32. */
    reg_write(m, 5, 0x20u);                  /* SAT base 0x4000. */
    reg_write(m, 7, 0x00u);                  /* Backdrop CRAM[0]. */
    reg_write(m, 15, 2u);                    /* Auto-increment. */
    CHECK(gw_vdp_sat_base(v) == SAT_BASE, "SAT base 0x4000");
    v->cram[1] = BLUE_WORD;
    v->cram[2] = GREEN_WORD;
    v->cram[3] = RED_WORD;
    put_tile_run(v, BLUE_TILE, 0x11u);
    put_tile_run(v, GREEN_TILE, 0x22u);
    put_tile_run(v, RED_TILE, 0x33u);
    put_tile_run(v, CLEAR_TILE, 0x00u);
    return m;
}

static sprite_desc ladder_sprite(unsigned i)
{
    sprite_desc d;
    d.y = 128u;
    d.size = 0u;
    d.tile = BLUE_TILE;
    d.x = 128u + 8u * i;
    return d;
}

static sprite_desc x0_sprite(void)
{
    sprite_desc d;
    d.y = 128u;
    d.size = 0u;
    d.tile = RED_TILE;
    d.x = 0u;
    return d;
}

/* Build the row's sprite list. The link chain is 0 -> 1 -> ... -> end, written by
 * lay_out; no row needs a custom chain. */
static unsigned build(const cell *c, sprite_desc *out)
{
    unsigned i, k = 0;
    switch (c->layout) {
    case LAY_LADDER:
        for (i = 0; i < c->ladder_n; ++i) out[k++] = ladder_sprite(i);
        break;
    case LAY_X0_LAST:
        for (i = 0; i + 1u < c->ladder_n; ++i) out[k++] = ladder_sprite(i);
        out[k++] = x0_sprite();
        break;
    case LAY_LEAD_X0:
        for (i = 0; i < c->lead_x0; ++i) out[k++] = x0_sprite();
        for (i = 0; i < c->n; ++i) out[k++] = c->s[i];
        break;
    case LAY_AUTHORED:
        for (i = 0; i < c->n; ++i) out[k++] = c->s[i];
        break;
    case LAY_X0_BUDGET:
        for (i = 0; i < c->lead_x0; ++i) out[k++] = x0_sprite();
        for (i = 0; i < c->ladder_n; ++i) {
            sprite_desc d;
            d.y = 128u;
            d.size = 0x0Cu; /* 4 cells wide (32 px), 8 rows. */
            d.tile = BLUE_TILE;
            d.x = 128u + 32u * i;
            out[k++] = d;
        }
        break;
    }
    return k;
}

static unsigned apply_control(const cell *c, sprite_desc *list, unsigned count)
{
    unsigned i;
    switch (c->ctrl) {
    case CTRL_ADD:
        CHECK(count < 22u, "control add fits");
        list[count] = ladder_sprite(count);
        ++count;
        break;
    case CTRL_REMOVE:
        CHECK(c->ctrl_index < count, "control remove index in range");
        for (i = c->ctrl_index; i + 1u < count; ++i) list[i] = list[i + 1u];
        --count;
        break;
    case CTRL_X_SET:
        CHECK(c->ctrl_index < count, "control X index in range");
        list[c->ctrl_index].x = c->ctrl_x;
        break;
    case CTRL_TILE:
        CHECK(c->ctrl_index < count, "control tile index in range");
        list[c->ctrl_index].tile = c->ctrl_tile;
        break;
    case CTRL_PREPEND:
        CHECK(count < 22u, "control prepend fits");
        for (i = count; i > 0u; --i) list[i] = list[i - 1u];
        list[0].y = 128u;
        list[0].size = 0u;
        list[0].tile = BLUE_TILE;
        list[0].x = 128u;
        ++count;
        break;
    }
    return count;
}

/* Write the SAT entries, link them, and rebuild the attribute cache from VRAM so
 * the renderer sees exactly this table (a direct poke alone leaves the cache empty). */
static void lay_out(gw_machine *m, const sprite_desc *list, unsigned count)
{
    gw_vdp *v = &m->vdp;
    unsigned i;
    CHECK(count <= GW_VDP_SAT_ENTRIES, "the table fits the cache window");
    for (i = 0; i < count; ++i) {
        unsigned at = SAT_BASE + i * 8u;
        put_word(v, at, list[i].y);
        v->vram[at + 2u] = (uint8_t)list[i].size;
        v->vram[at + 3u] = (uint8_t)((i + 1u < count) ? i + 1u : 0u);
        put_word(v, at + 4u, list[i].tile);
        put_word(v, at + 6u, list[i].x);
    }
    gw_test_sat_cache_rebuild(m);
}

static uint32_t pixel(const gw_machine *m, unsigned line, unsigned x)
{
    return m->video.buffers[m->video.back][line][x];
}

static void check_pixels(const gw_machine *m, unsigned line, const probe *p, const char *name)
{
    unsigned i;
    for (i = 0; i < 3u && p[i].x != NO_PROBE; ++i) {
        char label[192];
        snprintf(label, sizeof(label), "%s: x=%u", name, p[i].x);
        CHECK(pixel(m, line, p[i].x) == p[i].colour, label);
    }
}

static void check_counters(const gw_machine *m, int sovr, int scol, int masked,
                           unsigned visited, unsigned drawn, unsigned clipped,
                           const char *name)
{
    const gw_vdp_field_counters *c = &m->observation.partial;
    char label[192];
    snprintf(label, sizeof(label), "%s: SOVR", name);
    CHECK(((m->vdp.sprite_flags & SOVR_BIT) != 0u) == (sovr != 0), label);
    snprintf(label, sizeof(label), "%s: SCOL", name);
    CHECK(((m->vdp.sprite_flags & SCOL_BIT) != 0u) == (scol != 0), label);
    snprintf(label, sizeof(label), "%s: masked", name);
    CHECK((m->vdp.sprite_eval.masked != 0u) == (masked != 0), label);
    snprintf(label, sizeof(label), "%s: visited=%u", name, visited);
    CHECK(c->sprite_visited == visited, label);
    snprintf(label, sizeof(label), "%s: drawn=%u", name, drawn);
    CHECK(c->sprite_drawn == drawn, label);
    snprintf(label, sizeof(label), "%s: clipped=%u", name, clipped);
    CHECK(c->sprite_clipped == clipped, label);
}

static void run_cell(const cell *c)
{
    sprite_desc list[22];
    unsigned count = build(c, list);
    gw_machine *m = scene(c->h40);
    char control_name[192];

    lay_out(m, list, count);
    gw_render_line(m, c->line);
    check_pixels(m, c->line, c->probes, c->name);
    check_counters(m, c->sovr, c->scol, c->masked, c->visited, c->drawn, c->clipped,
                   c->name);
    if (c->line2 != NO_LINE) {
        char label[192];
        snprintf(label, sizeof(label), "%s (next line)", c->name);
        gw_render_line(m, c->line2);
        check_pixels(m, c->line2, c->probes2, label);
    }
    gw_destroy(m);

    /* One mutation per row: the negative control. */
    snprintf(control_name, sizeof(control_name), "%s (control)", c->name);
    count = build(c, list);
    count = apply_control(c, list, count);
    m = scene(c->h40);
    lay_out(m, list, count);
    gw_render_line(m, c->line);
    check_pixels(m, c->line, c->ctrl_probes, control_name);
    check_counters(m, c->ctrl_sovr, c->ctrl_scol, c->ctrl_masked, c->ctrl_visited,
                   c->ctrl_drawn, c->ctrl_clipped, control_name);
    gw_destroy(m);
}

static const cell cases[] = {
    /* SOVR comes from the count source only: the 21st (H40) / 17th (H32) touching
     * entry sets it, X=0 or not. An X=0 entry consumes a per-line slot. */
    {
        .name = "H40 20 touching sprites: SOVR clear", .layout = LAY_LADDER, .h40 = 1,
        .ladder_n = 20u, .line = 0u,
        .probes = {P(0u, BLUE_COLOUR), P(152u, BLUE_COLOUR), P_NONE},
        .line2 = NO_LINE,
        .sovr = 0, .scol = 0, .masked = 0, .visited = 20u, .drawn = 20u, .clipped = 0u,
        .ctrl = CTRL_ADD, .ctrl_sovr = 1, .ctrl_visited = 21u, .ctrl_drawn = 20u,
        .ctrl_clipped = 1u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P(152u, BLUE_COLOUR), P_NONE},
    },
    {
        .name = "H40 21 touching sprites: SOVR set", .layout = LAY_LADDER, .h40 = 1,
        .ladder_n = 21u, .line = 0u,
        .probes = {P(0u, BLUE_COLOUR), P(160u, BACKDROP_COLOUR), P_NONE},
        .line2 = NO_LINE,
        .sovr = 1, .scol = 0, .masked = 0, .visited = 21u, .drawn = 20u, .clipped = 1u,
        .ctrl = CTRL_REMOVE, .ctrl_index = 20u,
        .ctrl_sovr = 0, .ctrl_visited = 20u, .ctrl_drawn = 20u, .ctrl_clipped = 0u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P(160u, BACKDROP_COLOUR), P_NONE},
    },
    {
        .name = "H32 16 touching sprites: SOVR clear", .layout = LAY_LADDER, .h40 = 0,
        .ladder_n = 16u, .line = 0u,
        .probes = {P(0u, BLUE_COLOUR), P(120u, BLUE_COLOUR), P_NONE},
        .line2 = NO_LINE,
        .sovr = 0, .scol = 0, .masked = 0, .visited = 16u, .drawn = 16u, .clipped = 0u,
        .ctrl = CTRL_ADD, .ctrl_sovr = 1, .ctrl_visited = 17u, .ctrl_drawn = 16u,
        .ctrl_clipped = 1u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P(120u, BLUE_COLOUR), P_NONE},
    },
    {
        .name = "H32 17 touching sprites: SOVR set", .layout = LAY_LADDER, .h40 = 0,
        .ladder_n = 17u, .line = 0u,
        .probes = {P(0u, BLUE_COLOUR), P(128u, BACKDROP_COLOUR), P_NONE},
        .line2 = NO_LINE,
        .sovr = 1, .scol = 0, .masked = 0, .visited = 17u, .drawn = 16u, .clipped = 1u,
        .ctrl = CTRL_REMOVE, .ctrl_index = 16u,
        .ctrl_sovr = 0, .ctrl_visited = 16u, .ctrl_drawn = 16u, .ctrl_clipped = 0u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P(128u, BACKDROP_COLOUR), P_NONE},
    },
    {
        .name = "H40 X=0 21st touching entry: SOVR set", .layout = LAY_X0_LAST, .h40 = 1,
        .ladder_n = 21u, .line = 0u,
        .probes = {P(0u, BLUE_COLOUR), P(152u, BLUE_COLOUR), P_NONE},
        .line2 = NO_LINE,
        .sovr = 1, .scol = 0, .masked = 0, .visited = 21u, .drawn = 20u, .clipped = 1u,
        .ctrl = CTRL_REMOVE, .ctrl_index = 20u,
        .ctrl_sovr = 0, .ctrl_visited = 20u, .ctrl_drawn = 20u, .ctrl_clipped = 0u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P(152u, BLUE_COLOUR), P_NONE},
    },
    {
        .name = "H32 16 leading X=0 entries consume every slot", .layout = LAY_LEAD_X0,
        .h40 = 0, .lead_x0 = 16u, .n = 1u,
        .s = {S(128u, 0u, GREEN_TILE, 128u), S(0u, 0u, 0u, 0u), S(0u, 0u, 0u, 0u)},
        .line = 0u, .probes = {P(0u, BACKDROP_COLOUR), P_NONE, P_NONE},
        .line2 = NO_LINE,
        .sovr = 1, .scol = 0, .masked = 0, .visited = 17u, .drawn = 0u, .clipped = 17u,
        .ctrl = CTRL_REMOVE, .ctrl_index = 0u,
        .ctrl_sovr = 0, .ctrl_masked = 0, .ctrl_visited = 16u, .ctrl_drawn = 1u,
        .ctrl_clipped = 15u,
        .ctrl_probes = {P(0u, GREEN_COLOUR), P_NONE, P_NONE},
    },
    /* SCOL is opaque-overlap only: not a transparent overlap, not an X=0 layer. */
    {
        .name = "SCOL: two opaque sprites overlap", .layout = LAY_AUTHORED, .h40 = 0,
        .n = 2u,
        .s = {S(128u, 0u, BLUE_TILE, 128u), S(128u, 0u, GREEN_TILE, 128u),
              S(0u, 0u, 0u, 0u)},
        .line = 0u, .probes = {P(0u, BLUE_COLOUR), P_NONE, P_NONE},
        .line2 = NO_LINE,
        .sovr = 0, .scol = 1, .masked = 0, .visited = 2u, .drawn = 1u, .clipped = 0u,
        .ctrl = CTRL_TILE, .ctrl_index = 1u, .ctrl_tile = CLEAR_TILE,
        .ctrl_sovr = 0, .ctrl_scol = 0, .ctrl_masked = 0, .ctrl_visited = 2u,
        .ctrl_drawn = 1u, .ctrl_clipped = 0u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P_NONE, P_NONE},
    },
    {
        .name = "SCOL: transparent overlap is clear", .layout = LAY_AUTHORED, .h40 = 0,
        .n = 2u,
        .s = {S(128u, 0u, CLEAR_TILE, 128u), S(128u, 0u, GREEN_TILE, 128u),
              S(0u, 0u, 0u, 0u)},
        .line = 0u, .probes = {P(0u, GREEN_COLOUR), P_NONE, P_NONE},
        .line2 = NO_LINE,
        .sovr = 0, .scol = 0, .masked = 0, .visited = 2u, .drawn = 1u, .clipped = 0u,
        .ctrl = CTRL_TILE, .ctrl_index = 0u, .ctrl_tile = BLUE_TILE,
        .ctrl_sovr = 0, .ctrl_scol = 1, .ctrl_masked = 0, .ctrl_visited = 2u,
        .ctrl_drawn = 1u, .ctrl_clipped = 0u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P_NONE, P_NONE},
    },
    {
        .name = "SCOL: X=0 entry over a drawn pixel is clear", .layout = LAY_AUTHORED,
        .h40 = 0, .n = 2u,
        .s = {S(128u, 0u, BLUE_TILE, 128u), S(128u, 0u, RED_TILE, 0u),
              S(0u, 0u, 0u, 0u)},
        .line = 0u, .probes = {P(0u, BLUE_COLOUR), P_NONE, P_NONE},
        .line2 = NO_LINE,
        .sovr = 0, .scol = 0, .masked = 1, .visited = 2u, .drawn = 1u, .clipped = 1u,
        .ctrl = CTRL_X_SET, .ctrl_index = 1u, .ctrl_x = 128u,
        .ctrl_sovr = 0, .ctrl_scol = 1, .ctrl_masked = 0, .ctrl_visited = 2u,
        .ctrl_drawn = 1u, .ctrl_clipped = 0u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P_NONE, P_NONE},
    },
    /* X=0 masking: parsed and counted, not drawn, suppresses lower entries after a
     * non-first X=0 and re-enables on the next line. */
    {
        .name = "X=0 after a drawn sprite masks lower entries", .layout = LAY_AUTHORED,
        .h40 = 0, .n = 3u,
        .s = {S(128u, 0u, BLUE_TILE, 128u), S(128u, 0u, RED_TILE, 0u),
              S(128u, 1u, GREEN_TILE, 136u)},
        .line = 0u,
        .probes = {P(4u, BLUE_COLOUR), P(12u, BACKDROP_COLOUR), P_NONE},
        .line2 = 8u, .probes2 = {P(12u, GREEN_COLOUR), P_NONE},
        .sovr = 0, .scol = 0, .masked = 1, .visited = 2u, .drawn = 1u, .clipped = 1u,
        .ctrl = CTRL_X_SET, .ctrl_index = 1u, .ctrl_x = 200u,
        .ctrl_sovr = 0, .ctrl_scol = 0, .ctrl_masked = 0, .ctrl_visited = 3u,
        .ctrl_drawn = 3u, .ctrl_clipped = 0u,
        .ctrl_probes = {P(4u, BLUE_COLOUR), P(12u, GREEN_COLOUR), P(76u, RED_COLOUR)},
    },
    {
        .name = "X=0 first masks nothing", .layout = LAY_AUTHORED, .h40 = 0, .n = 2u,
        .s = {S(128u, 0u, RED_TILE, 0u), S(128u, 0u, GREEN_TILE, 136u),
              S(0u, 0u, 0u, 0u)},
        .line = 0u, .probes = {P(12u, GREEN_COLOUR), P_NONE, P_NONE},
        .line2 = NO_LINE,
        .sovr = 0, .scol = 0, .masked = 0, .visited = 2u, .drawn = 1u, .clipped = 1u,
        .ctrl = CTRL_PREPEND,
        .ctrl_sovr = 0, .ctrl_scol = 0, .ctrl_masked = 1, .ctrl_visited = 2u,
        .ctrl_drawn = 1u, .ctrl_clipped = 1u,
        .ctrl_probes = {P(4u, BLUE_COLOUR), P(12u, BACKDROP_COLOUR), P_NONE},
    },
    {
        .name = "consecutive leading X=0 entries mask nothing", .layout = LAY_AUTHORED,
        .h40 = 0, .n = 3u,
        .s = {S(128u, 0u, RED_TILE, 0u), S(128u, 0u, RED_TILE, 0u),
              S(128u, 0u, GREEN_TILE, 136u)},
        .line = 0u, .probes = {P(12u, GREEN_COLOUR), P_NONE, P_NONE},
        .line2 = NO_LINE,
        .sovr = 0, .scol = 0, .masked = 0, .visited = 3u, .drawn = 1u, .clipped = 2u,
        .ctrl = CTRL_PREPEND,
        .ctrl_sovr = 0, .ctrl_scol = 0, .ctrl_masked = 1, .ctrl_visited = 2u,
        .ctrl_drawn = 1u, .ctrl_clipped = 1u,
        .ctrl_probes = {P(4u, BLUE_COLOUR), P(12u, BACKDROP_COLOUR), P_NONE},
    },
    /* An X=0 entry never consumes the pixel budget: eight X=0 entries then eight
     * 32-pixel sprites exactly fill the 256-column H32 budget. */
    {
        .name = "H32 X=0 entries do not consume the pixel budget",
        .layout = LAY_X0_BUDGET, .h40 = 0, .lead_x0 = 8u, .ladder_n = 8u, .line = 0u,
        .probes = {P(0u, BLUE_COLOUR), P(255u, BLUE_COLOUR), P_NONE},
        .line2 = NO_LINE,
        .sovr = 0, .scol = 0, .masked = 0, .visited = 16u, .drawn = 8u, .clipped = 8u,
        .ctrl = CTRL_REMOVE, .ctrl_index = 0u,
        .ctrl_sovr = 0, .ctrl_scol = 0, .ctrl_masked = 0, .ctrl_visited = 15u,
        .ctrl_drawn = 8u, .ctrl_clipped = 7u,
        .ctrl_probes = {P(0u, BLUE_COLOUR), P(255u, BLUE_COLOUR), P_NONE},
    },
};

/* The pixel budget is a Genewhip convention: 312 of 320 columns are spent, then a
 * 32-pixel sprite draws its leftmost eight columns and is charged to sprite_clipped
 * and sprite_overflow_lines. SOVR stays clear; the alternative "either limit sets
 * SOVR" outcome is a recorded candidate, not an adopted expectation. */
static void pixel_budget_cell(void)
{
    gw_machine *m = scene(1); /* H40: 320-column budget. */
    sprite_desc list[11];
    unsigned i;

    list[0].y = 128u;
    list[0].size = 0x08u; /* 3 cells wide (24 px), 8 rows. */
    list[0].tile = RED_TILE;
    list[0].x = 128u;
    for (i = 1; i <= 9u; ++i) {
        list[i].y = 128u;
        list[i].size = 0x0Cu; /* 4 cells wide (32 px), 8 rows. */
        list[i].tile = BLUE_TILE;
        list[i].x = 128u + 32u * i;
    }
    /* 24 + 9 * 32 = 312 columns charged; this sprite gets eight of its 32. */
    list[10].y = 128u;
    list[10].size = 0x0Cu;
    list[10].tile = GREEN_TILE;
    list[10].x = 152u; /* Screen x 24. */
    lay_out(m, list, 11u);
    gw_render_line(m, 0u);

    CHECK(pixel(m, 0u, 24u) == GREEN_COLOUR,
          "pixel budget: the first leftover column is drawn");
    CHECK(pixel(m, 0u, 31u) == GREEN_COLOUR,
          "pixel budget: the eighth leftover column is drawn");
    CHECK(pixel(m, 0u, 32u) == BLUE_COLOUR,
          "pixel budget: the ninth column is cut (leftmost-columns convention)");
    CHECK((m->vdp.sprite_flags & SOVR_BIT) == 0u,
          "pixel budget: exceeding the budget leaves SOVR clear");
    CHECK((m->vdp.sprite_flags & SCOL_BIT) == 0u, "pixel budget: no collision");
    CHECK(m->observation.partial.sprite_overflow_lines == 1u,
          "pixel budget: the line is counted in sprite_overflow_lines");
    CHECK(m->observation.partial.sprite_clipped == 1u,
          "pixel budget: the cut is charged to sprite_clipped");
    CHECK(m->observation.partial.sprite_overflow_entries == 0u,
          "pixel budget: no entry-limit drop");
    CHECK(m->observation.partial.sprite_drawn == 11u,
          "pixel budget: all eleven sprites draw at least one pixel");
    gw_destroy(m);
}

/* Select owns the masking decision with the X it reads at select time. An X write
 * drained between the taps leaves B suppressed while M, never selected, stays
 * undrawn; the same write drained before select draws M and B. */
static void between_taps_x(void)
{
    sprite_desc list[3];
    gw_machine *m;

    list[0].y = 128u; list[0].size = 0u; list[0].tile = BLUE_TILE; list[0].x = 128u;
    list[1].y = 128u; list[1].size = 0u; list[1].tile = RED_TILE;  list[1].x = 0u;
    list[2].y = 128u; list[2].size = 0u; list[2].tile = GREEN_TILE; list[2].x = 136u;

    /* Baseline: select(TARGET) ran at the tail of line TARGET-1 with M at X=0. */
    m = scene(0);
    lay_out(m, list, 3u);
    gw_vdp_advance(m, (uint64_t)(TARGET - 1u) * GW_LINE_TICKS);
    CHECK(m->vdp.sprite_eval.valid == 1u && m->vdp.sprite_eval.line == TARGET,
          "between taps: TARGET is selected");
    CHECK(m->vdp.sprite_eval.masked == 1u && m->vdp.sprite_eval.count == 1u,
          "between taps: the select-time X=0 suppressed the lower entry");
    m->tick = (uint64_t)(TARGET - 1u) * GW_LINE_TICKS + 1000u;
    address_vram(m, SAT_BASE + 8u + 6u); /* M's X word. */
    data_write(m, 200u);                 /* Screen x 72. */
    CHECK(m->vdp.fifo_count == 1u, "between taps: the X write is queued");
    gw_vdp_advance(m, (uint64_t)TARGET * GW_LINE_TICKS); /* Drains before fetch(TARGET). */
    CHECK(pixel(m, TARGET, 4u) == BLUE_COLOUR, "between taps: A is drawn");
    CHECK(pixel(m, TARGET, 12u) == BACKDROP_COLOUR,
          "between taps: B stays suppressed by the select-time X");
    CHECK(pixel(m, TARGET, 76u) == BACKDROP_COLOUR,
          "between taps: M was not selected, so the later X does not draw it");
    gw_destroy(m);

    /* Control: the same write drains before select(TARGET), so M and B are bound. */
    m = scene(0);
    lay_out(m, list, 3u);
    m->tick = (uint64_t)(TARGET - 2u) * GW_LINE_TICKS + 1000u;
    address_vram(m, SAT_BASE + 8u + 6u);
    data_write(m, 200u);
    gw_vdp_advance(m, (uint64_t)(TARGET - 1u) * GW_LINE_TICKS); /* Drains, then selects. */
    gw_vdp_advance(m, (uint64_t)TARGET * GW_LINE_TICKS);
    CHECK(pixel(m, TARGET, 12u) == GREEN_COLOUR,
          "between taps control: B is drawn when the X write lands before select");
    CHECK(pixel(m, TARGET, 76u) == RED_COLOUR,
          "between taps control: M is drawn at its new X");
    gw_destroy(m);
}

int main(void)
{
    unsigned i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) run_cell(&cases[i]);
    pixel_budget_cell();
    between_taps_x();
    puts("sprite_limits_contract: PASS");
    return 0;
}
#endif
