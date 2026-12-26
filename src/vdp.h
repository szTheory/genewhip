/* SPDX-License-Identifier: MIT */
#ifndef GW_VDP_H
#define GW_VDP_H
#include "genewhip/genewhip.h"

#define GW_VDP_REGISTERS 24u
#define GW_VDP_FIFO_DEPTH 4u
#define GW_VDP_MAX_WIDTH 320u
/* Sprite attribute table capacity in entries: the widest H40 traversal the model
 * performs. Each entry keeps the first four bytes only (Y, size, link). */
#define GW_VDP_SAT_ENTRIES 80u
/* One line's selected sprite candidates: the H40 per-line limit (20) plus the
 * 21st probe that proves the count source overflow. */
#define GW_VDP_SPRITES_MAX 21u

/* One cached sprite attribute. Y is the raw 16-bit Y word; size is the raw size
 * byte; link is the 7-bit link field. X and the pattern word stay live in VRAM. */
typedef struct gw_vdp_sat_entry {
    uint16_t y;
    uint8_t size;
    uint8_t link;
} gw_vdp_sat_entry;

/* One candidate selected for a line. y and size are bound from the cache at
 * select time, so a guest write committed between the taps changes pattern/X
 * (fetched live at the head of the line) but not the position/shape already
 * selected. pattern and X are fetched from the current SAT base at line head. */
typedef struct gw_vdp_sprite_candidate {
    uint16_t y;
    uint8_t size;
    uint8_t slot;    /* Traversal index below the 64/80 frame bound. */
    uint16_t pattern;
    uint16_t x;
} gw_vdp_sprite_candidate;

/* One line's evaluation buffer. Selection for line N runs at the tail of line
 * N-1 from cached Y/size/link; the live pattern/X fetch for line N runs at its
 * head. The per-line observation deltas are computed here and applied once by
 * the draw stage, after the line-0 observation reset. Execution-affecting and
 * hashed in src/state_digest.c (the deltas are derived and not hashed). */
typedef struct gw_vdp_sprite_eval {
    uint16_t line;
    uint8_t count;
    uint8_t overflow; /* Count source exceeded the per-line limit. */
    uint8_t masked;   /* A non-first X=0 entry stopped this line's traversal. */
    uint8_t valid;    /* A selection exists for `line`. */
    uint8_t fetched;  /* Live pattern/X are present for the selected candidates. */
    uint16_t visited_delta;
    uint16_t clipped_delta;
    uint16_t overflow_entries_delta;
    gw_vdp_sprite_candidate entries[GW_VDP_SPRITES_MAX];
} gw_vdp_sprite_eval;

/* Which path produced one VRAM byte. CPU/FIFO, 68000 DMA and fill update the
 * sprite attribute cache; a VRAM copy writes VRAM only and leaves the cache
 * untouched (the documented stale-cache behaviour, docs/video.md). */
typedef enum gw_vdp_vram_source {
    GW_VDP_VRAM_FIFO = 0,
    GW_VDP_VRAM_DMA68K,
    GW_VDP_VRAM_FILL,
    GW_VDP_VRAM_COPY
} gw_vdp_vram_source;

typedef struct gw_vdp_fifo_entry {
    uint64_t commit_tick; /* Modeled access-slot tick at which the write lands. */
    uint16_t address;
    uint16_t data;
    uint8_t code;
} gw_vdp_fifo_entry;

/* External-access slots per line. Independent hardware observation: Nemesis VRAM-access
 * measurements, gendev forum thread t=851 (H32 16 active / 166 blank, H40 18 / 204).
 * The blank counts are the model's 166/204 external-access slot table; the measured
 * record reports 167+4 (H32) and 205+5 (H40) VBlank external slots, and Technical
 * Overview p.45 reports 167/205 transfer bytes (Phase 34 reconciles both). Model-scoped
 * approximations; see docs/video.md. Each enumerator carries one tagged authority class
 * so a reviewer can classify it without reading prose. */
enum {
    /* provenance: measured-secondary; gendev t=851 (Nemesis, 2010-12-30) H32 active slots;
     * the measured record reports 16 active external slots. */
    GW_VDP_DMA_RATE_H32_ACTIVE = 16,
    /* provenance: measured-secondary; the model's 166/204 external-access slot table (H32
     * 166); the measured record reports 167+4 (H32) and 205+5 (H40) VBlank external slots
     * and Technical Overview p.45 reports 167/205 transfer bytes. */
    GW_VDP_DMA_RATE_H32_BLANK = 166,
    /* provenance: measured-secondary; gendev t=851 (Nemesis, 2010-12-30) H40 active slots;
     * the measured record reports 18 active external slots. */
    GW_VDP_DMA_RATE_H40_ACTIVE = 18,
    /* provenance: measured-secondary; the model's 166/204 external-access slot table (H40
     * 204); the measured record reports 167+4 (H32) and 205+5 (H40) VBlank external slots
     * and Technical Overview p.45 reports 167/205 transfer bytes. */
    GW_VDP_DMA_RATE_H40_BLANK = 204,
};
/* Slots consumed per transfer unit (model-scoped): a VRAM word is two byte accesses, a
 * CRAM/VSRAM word one; a fill byte one; a copy byte two (read plus write), which halves
 * the copy rate as reported for hardware in the gendev forum. */
enum {
    /* provenance: authored; two byte accesses per word in the same gendev t=851 measurement. */
    GW_VDP_DMA_COST_VRAM_WORD = 2,
    /* provenance: authored; one word access for CRAM/VSRAM. */
    GW_VDP_DMA_COST_CRAM_WORD = 1,
    /* provenance: primary; Technical Overview 1.00 p.45 fill rate 15/166 (H32) and 17/204
     * (H40) bytes per line; one slot per fill byte. */
    GW_VDP_DMA_COST_FILL_BYTE = 1,
    /* provenance: primary; Technical Overview 1.00 p.45 copy rate 8/83 (H32) and 9/102
     * (H40) bytes per line; two slots per copy byte (read plus write). */
    GW_VDP_DMA_COST_COPY_BYTE = 2,
};

/* DMA Transfer Capacity, Sega Technical Overview 1.00 p.45 (primary, digest-bound; ledger row dma-capacity-manual).
 * TRANSFER BYTES PER LINE, quoted:
 *   MEMORY TO VRAM  H32 16 active / 167 VBlank; H40 18 / 205
 *   VRAM FILL       H32 15 active / 166 VBlank; H40 17 / 204
 *   VRAM COPY       H32  8 active /  83 VBlank; H40  9 / 102
 * Model bytes per line derive from the sole slot authority (a VRAM word is two slots and
 * two bytes, a fill byte one slot, a copy byte two slots). The manual's memory VBlank
 * count is one above the model's 166/204 slot table and its fill active count is one
 * below the model's 16/18; both differences are declared in docs/video.md and no slot
 * count changes. This block is evidence, not a pacing input: slots_for_line reads
 * GW_VDP_DMA_RATE_*. */
enum {
    GW_VDP_DMA_CAPACITY_H32_MEMORY_ACTIVE = 16,
    GW_VDP_DMA_CAPACITY_H32_MEMORY_BLANK  = 167,
    GW_VDP_DMA_CAPACITY_H32_FILL_ACTIVE   = 15,
    GW_VDP_DMA_CAPACITY_H32_FILL_BLANK    = 166,
    GW_VDP_DMA_CAPACITY_H32_COPY_ACTIVE   = 8,
    GW_VDP_DMA_CAPACITY_H32_COPY_BLANK    = 83,
    GW_VDP_DMA_CAPACITY_H40_MEMORY_ACTIVE = 18,
    GW_VDP_DMA_CAPACITY_H40_MEMORY_BLANK  = 205,
    GW_VDP_DMA_CAPACITY_H40_FILL_ACTIVE   = 17,
    GW_VDP_DMA_CAPACITY_H40_FILL_BLANK    = 204,
    GW_VDP_DMA_CAPACITY_H40_COPY_ACTIVE   = 9,
    GW_VDP_DMA_CAPACITY_H40_COPY_BLANK    = 102,
};

/* VINT assertion offset inside line 224, in master ticks, per display width. The
 * documented fact is only that VINT is raised once per field in a 14.7 microsecond band
 * at the start of vertical blanking (Software Development Manual v2 p.15); that
 * interval converts to about 789 master ticks at the NTSC master clock. The chosen tick
 * is the start of that band as an emulator-derived hypothesis (Genesis Plus GX
 * VINT_H32_MCYCLE 770 / VINT_H40_MCYCLE 788, with Eke at HC 0x02 and MacDonald near
 * HC 0x08 disagreeing). It is model-scoped: the exact hardware tick is unknown and no
 * cycle-accuracy is claimed (docs/video.md). */
#define GW_VDP_VINT_OFFSET_TICKS_H32 770u
#define GW_VDP_VINT_OFFSET_TICKS_H40 788u

/* HINT assertion offset inside its scheduling line, in master ticks, per display width.
 * The measured H-code anchors are HC 0x86 (H32) and HC 0xA6 (H40); the existing linear H
 * map converts them to 2680 and 2690 master ticks. 2690 is the rounded conversion of
 * 0xA6 (the floor map reports 0xA5 at that tick), so a fixture asserts the due tick and
 * never HC 0xA6 itself. Model-scoped: the hardware outcome of a HINT due on line 224 is
 * unknown and no cycle accuracy is claimed (docs/video.md). */
#define GW_VDP_HINT_OFFSET_TICKS_H32 2680u
#define GW_VDP_HINT_OFFSET_TICKS_H40 2690u

enum { GW_VDP_DMA_IDLE = 0, GW_VDP_DMA_68K, GW_VDP_DMA_FILL, GW_VDP_DMA_COPY };

/* DMA state. 68000-to-VDP transfers run synchronously inside the halting bus access
 * (mode is GW_VDP_DMA_68K only while that access executes); fill and copy persist
 * across CPU instructions and are advanced by gw_vdp_advance. */
typedef struct gw_vdp_dma {
    uint8_t mode;
    uint8_t fill_pending; /* Fill command seen; the next data-port write starts it. */
    uint8_t target_code;  /* CODE_* the transfer writes (VRAM for fill and copy). */
    uint8_t fill_byte;
    uint8_t increment;    /* Register 15 captured at start (fill and copy). */
    uint16_t dest;        /* Fill/copy destination VRAM byte address. */
    uint32_t source;      /* 68k: 23-bit word address; copy: VRAM byte address. */
    uint32_t remaining;   /* Units left: words (68k) or bytes (fill, copy). */
    uint64_t next_tick;   /* Slot tick of the next fill/copy byte. */
} gw_vdp_dma;

typedef struct gw_vdp {
    uint8_t reg[GW_VDP_REGISTERS];
    uint8_t vram[65536];
    uint16_t cram[64];
    uint16_t vsram[40];
    /* Write-through sprite attribute cache: the Y/size/link fields (first four bytes)
     * of the entries inside the current register-5 window. Every VRAM byte write that
     * can reach the window updates it through gw_vdp_vram_write; a register-5 change
     * does not reload it, so a base change keeps the old cached fields. Execution-
     * affecting and hashed entry by entry in src/state_digest.c. Deliberately NOT
     * conditional on GW_TEST_HOOKS: several test targets include this header without
     * that define while linking a core built with it, and a conditional field would
     * change the struct layout. */
    gw_vdp_sat_entry sat_cache[GW_VDP_SAT_ENTRIES];
    /* One-line evaluation buffer: the candidates selected for the next line
     * from the cache, then their live pattern/X. Execution-affecting (the
     * renderer draws from it) and hashed field by field in src/state_digest.c.
     * Deliberately NOT conditional on GW_TEST_HOOKS for the same struct-layout
     * reason as sat_cache. */
    gw_vdp_sprite_eval sprite_eval;
    uint16_t latch_first; /* First command word while latch_pending. */
    uint8_t latch_pending;
    uint8_t code;     /* Active access code (CD3..CD0 subset). */
    uint16_t address; /* Active address, auto-incremented by register 15. */
    gw_vdp_fifo_entry fifo[GW_VDP_FIFO_DEPTH];
    uint8_t fifo_count;
    gw_vdp_dma dma;
    uint8_t vint_pending;   /* Raised once per field; cleared by acknowledgement (level 6). */
    uint8_t hint_pending;   /* Raised when the counter expires; cleared by acknowledgement (level 4). */
    uint8_t hint_counter;   /* Lines left before the next HINT; reloaded from register 10. */
    uint8_t vint_scheduled; /* A VINT assertion is waiting for vint_tick. */
    uint64_t vint_tick;
    /* HINT schedule. All three are execution-affecting and hashed in this order in
     * src/state_digest.c: hint_tick is the tick of the scheduled HINT inside the line,
     * hint_scheduled marks a waiting assertion, and hint_reload is the register-10 value
     * captured at expiry and applied at the due tick (a later register-10 write is
     * deferred to the next reload). */
    uint64_t hint_tick;
    uint8_t hint_scheduled;
    uint8_t hint_reload;
    uint8_t sprite_flags; /* Status SOVR 0x40 / SCOL 0x20; set by the sprite engine, cleared by status reads. */
    /* Latched interlace mode 2: register 12 LSM bits equal 0x06, latched at line 0
     * when the field starts. Execution-affecting and hashed in src/state_digest.c.
     * A mid-field LSM change is UNKNOWN: the field keeps its latched mode. */
    uint8_t interlace2;
    uint64_t advanced_tick;
    /* Total fields synthesized by the whole-field fast-forward in gw_vdp_advance.
     * Not execution-affecting and never hashed; it exists so a contract can prove
     * the skip branch actually ran rather than inferring it from state that is
     * equivalent by construction. Deliberately NOT conditional on GW_TEST_HOOKS:
     * several test targets include this header without that define while linking a
     * core built with it, and a conditional field would give them a different
     * struct layout. */
    uint64_t fast_forward_fields;
} gw_vdp;

/* The single VRAM byte-write entry point: stores the byte and, unless the source
 * is a copy, updates the sprite attribute cache when the address is inside the
 * current register-5 window. */
void gw_vdp_vram_write(gw_vdp *v, uint16_t address, uint8_t value, gw_vdp_vram_source source);

/* Per-field render/sprite counters, produced by src/render.c and latched at
 * publish. Nothing here affects execution; the block is excluded from the digest.
 * Every count is bounded well below 2^32 for one 224-line field. The final
 * member counts entries dropped by the per-line entry limit only; X=0 entries
 * and entries cut by the pixel budget are counted by sprite_clipped instead. */
typedef struct gw_vdp_field_counters {
    uint32_t sprite_visited;
    uint32_t sprite_drawn;
    uint32_t sprite_clipped;
    uint32_t sprite_overflow_lines;
    uint32_t sprite_collision_pixels;
    uint32_t plane_a_pixels;
    uint32_t plane_b_pixels;
    uint32_t sprite_pixels;
    uint32_t display_enabled_lines;
    uint32_t display_disabled_lines;
    uint32_t sprite_overflow_entries;
} gw_vdp_field_counters;

/* Observation-only state: partial is being accumulated for the field in progress
 * (reset at line 0); last is the newest completed field, latched at
 * gw_render_publish. Cleared by cold init/load, preserved by console reset. */
typedef struct gw_vdp_observation_state {
    gw_vdp_field_counters partial;
    gw_vdp_field_counters last;
    uint64_t last_field_sequence;
} gw_vdp_observation_state;

/* Shared base-address helpers. These are the single source of truth for the masks
 * the renderer uses and the observation query reports, so the two cannot
 * disagree. */
static inline uint32_t gw_vdp_h40(const gw_vdp *v) { return (uint32_t)v->reg[12] & 1u; }
static inline uint32_t gw_vdp_hscroll_base(const gw_vdp *v)
{
    return ((uint32_t)v->reg[13] & 0x3fu) << 10;
}
static inline uint32_t gw_vdp_plane_a_base(const gw_vdp *v)
{
    return ((uint32_t)v->reg[2] & 0x38u) << 10;
}
static inline uint32_t gw_vdp_plane_b_base(const gw_vdp *v)
{
    return ((uint32_t)v->reg[4] & 0x07u) << 13;
}
static inline uint32_t gw_vdp_window_base(const gw_vdp *v)
{
    return ((uint32_t)v->reg[3] & (gw_vdp_h40(v) ? 0x3cu : 0x3eu)) << 10;
}
static inline uint32_t gw_vdp_sat_base(const gw_vdp *v)
{
    return ((uint32_t)v->reg[5] & (gw_vdp_h40(v) ? 0x7eu : 0x7fu)) << 9;
}

typedef struct gw_video_out {
    uint32_t buffers[2][GW_ACTIVE_LINES][GW_VDP_MAX_WIDTH]; /* XRGB8888 */
    uint8_t back;          /* Index being rendered; the other is the front. */
    uint8_t has_field;
    uint32_t back_width;   /* Latched at line 0 of the field being rendered. */
    uint32_t front_width;
    uint64_t front_sequence;
    uint64_t dropped;
    uint64_t fields_this_run; /* Per-call scratch, not observable machine state. */
    uint64_t next_line;       /* Absolute index of the next line to render. */
    uint64_t next_line_tick;  /* next_line * GW_LINE_TICKS. */
} gw_video_out;

void gw_vdp_cold_init(gw_machine *m);
void gw_vdp_console_reset(gw_machine *m);
/* Bring the VDP to master tick `tick`: commit due FIFO writes, render each line
 * at its start tick and publish at line 224. May set an unsupported-state stop. */
void gw_vdp_advance(gw_machine *m, uint64_t tick);
/* Port accesses; return 0 with an unsupported-address stop for unmodeled ones. */
int gw_vdp_read(gw_machine *m, uint32_t address, unsigned size, uint32_t *value);
int gw_vdp_write(gw_machine *m, uint32_t address, unsigned size, uint32_t value);
/* Interrupt request level the VDP presents (6 VINT, 4 HINT, 0 none): a pending source
 * counts only while its enable bit (register 1 IE0, register 0 IE1) is set. VINT wins. */
int gw_vdp_irq_level(const gw_machine *m);
/* Acknowledge the source taken at `level` (6 or 4); the other source is untouched and is
 * re-evaluated by the next gw_vdp_irq_level call. */
void gw_vdp_irq_ack(gw_machine *m, int level);
/* First modeled external-access slot at or after `tick`. */
uint64_t gw_vdp_next_slot(const gw_machine *m, uint64_t tick);
/* HV counter word: V byte in bits 15..8, H byte in bits 7..0. The single map
 * shared by the HV read path and the observation query. */
unsigned gw_vdp_hv_word(const gw_machine *m);

/* Closed set of display-edge regions. One private helper, gw_vdp_region, is the
 * single source of truth for the vertical and horizontal interval arithmetic
 * used by slots_for_line, status_word and gw_vdp_line_step. */
typedef enum gw_vdp_region_kind {
    GW_VDP_REGION_ACTIVE_LINES,
    GW_VDP_REGION_VBLANK,
    GW_VDP_REGION_ACTIVE_DOTS,
    GW_VDP_REGION_HBLANK
} gw_vdp_region_kind;

/* An inclusive field-relative master-tick span: both `start` and `end` are
 * inside the region. */
typedef struct gw_vdp_region_span {
    uint64_t start;
    uint64_t end;
} gw_vdp_region_span;

/* Declared sampling points for gw_vdp_region, in field-relative master ticks.
 * `field_line` is the line inside the selected field (0..261 NTSC-U/J or
 * 0..312 PAL-E); every span
 * is inclusive at both endpoints.
 *
 * - ACTIVE_LINES: starts at 0 and ends at GW_ACTIVE_LINES * GW_LINE_TICKS - 1.
 * - VBLANK: starts at GW_ACTIVE_LINES * GW_LINE_TICKS and ends at
 *   gw_field_ticks(m) - 1 for the selected profile.
 * - ACTIVE_DOTS for `field_line`: starts at field_line * GW_LINE_TICKS and ends
 *   at the last offset whose offset * total is less than active *
 *   GW_LINE_TICKS.
 * - HBLANK for `field_line`: starts at the first offset whose offset * total is
 *   at least active * GW_LINE_TICKS and ends at that line's last tick,
 *   field_line * GW_LINE_TICKS + GW_LINE_TICKS - 1.
 *
 * `total` and `active` are the H32 342/256 and H40 420/320 pixel counts. Both
 * horizontal spans are field-relative and repeat identically in the next field;
 * the vertical spans ignore `field_line`. The helper is private to the core and
 * is not part of the public API. */
gw_vdp_region_span gw_vdp_region(const gw_machine *m, gw_vdp_region_kind kind,
                                 uint32_t field_line);

void gw_render_line(gw_machine *m, uint32_t line);
/* Phase 33 two-tap sprite evaluation. Select binds cached Y/size for `line` into
 * the eval buffer at the tail of the previous line; fetch fills live pattern/X at
 * the head of `line`. gw_render_line re-derives both when called directly. */
void gw_render_sprite_select(gw_machine *m, uint32_t line);
void gw_render_sprite_fetch(gw_machine *m, uint32_t line);
void gw_render_publish(gw_machine *m, uint64_t sequence);
uint32_t gw_cram_to_xrgb(uint16_t cram_word);
/* Shadow/highlight resolution (Genewhip convention, docs/video.md). */
enum { GW_INTENSITY_NORMAL = 0, GW_INTENSITY_SHADOW = 1, GW_INTENSITY_HIGHLIGHT = 2 };
uint32_t gw_cram_to_xrgb_intensity(uint16_t cram_word, unsigned intensity);
#endif
