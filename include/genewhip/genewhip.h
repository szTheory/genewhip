/* SPDX-License-Identifier: MIT */
#ifndef GENEWHIP_GENEWHIP_H
#define GENEWHIP_GENEWHIP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Source API/structure version, independent of the 0.x package version.
 * Configuration, event-input and snapshot/result structures must be zero-initialized,
 * with struct_size = sizeof(struct)
 * and version = GW_API_VERSION. This version requires exact sizes; incompatible
 * versions/sizes are rejected before mutation. Recompile on 0.x API upgrades;
 * no cross-compiler binary ABI is promised; the in-memory result structs are
 * exact-size at this API, while the on-disk state format is frozen and
 * documented in docs/state.md.
 * Integer fields use native host representation, ROM/memory bytes big endian.
 * Requires 8-bit bytes and exact-width 8/16/32/64-bit unsigned types.
 *
 * All pointers must designate valid suitably aligned objects of the stated size.
 * Caller buffers must not overlap each other or any machine-owned storage.
 * The sole borrowed pointer is the pixel pointer from gw_get_video_field: it is
 * core-owned, read-only, and valid until the next gw_run_until, gw_load_rom,
 * gw_cold_init, gw_console_reset or gw_destroy on that machine. All other
 * outputs, including gw_load_result and any future observation snapshot, are
 * copies that remain valid independently.
 * One host thread may access an instance at a time; callers serialize access.
 * Independent instances can run concurrently. No callbacks or reentrancy.
 * The core uses no clocks, files, environment, network or host device services.
 * Create/load allocate; all other ordinary calls are bounded and allocation-free.
 * Work is bounded by the requested tick span; storage is bounded by limits below.
 * Stop-reason and error values are identifiers, not an ordered scale.
 */
#define GW_API_VERSION UINT32_C(13)
/* Resolved/requested cartridge region profiles. AUTO is a request only and is
 * replaced with the resolved U/J/E identity after a successful load. */
#define GW_PROFILE_VA3_NTSC_U UINT32_C(1)
#define GW_PROFILE_VA3_NTSC_J UINT32_C(3)
#define GW_PROFILE_VA3_PAL_E UINT32_C(4)
#define GW_PROFILE_AUTO UINT32_C(5)
#define GW_TIMING_REASON_EXPLICIT UINT32_C(1)
#define GW_TIMING_REASON_DECLARATION UINT32_C(2)
#define GW_TIMING_REASON_BLANK_FALLBACK UINT32_C(3)
#define GW_RESET_DETERMINISTIC_ZERO UINT32_C(1)
/* NTSC (U and J) master clock. PAL E differs: query gw_get_timing. */
#define GW_MASTER_HZ UINT64_C(53693175)
#define GW_CPU_DIVIDER UINT32_C(7)
#define GW_MIN_ROM_SIZE UINT32_C(514)
#define GW_MAX_ROM_SIZE UINT32_C(4194304)
/* Image-path container ceiling: a raw image plus its copier header. The raw
 * gw_load_rom_ex boundary stays GW_MAX_ROM_SIZE. */
#define GW_MAX_IMAGE_SIZE (GW_MAX_ROM_SIZE + UINT32_C(512))
#define GW_RAM_SIZE UINT32_C(65536)
#define GW_EVENT_CAPACITY UINT32_C(64)
#define GW_DIAGNOSTIC_CAPACITY UINT32_C(256)
#define GW_AUDIO_MIN_RATE_HZ UINT32_C(8000)
#define GW_AUDIO_MAX_RATE_HZ UINT32_C(192000)
#define GW_AUDIO_QUEUE_FRAMES UINT32_C(8192)
#define GW_AUDIO_TRACE_CAPACITY UINT32_C(4096)
#define GW_AUDIO_MIX_V1 UINT32_C(1)
#define GW_AUDIO_FILTER_BLEP_V1 UINT32_C(1)
#define GW_AUDIO_FLAG_DISABLED UINT32_C(1)
/* Battery-backed cartridge save (SRAM). One documented profile only: a linear
 * 16-bit 8 KiB window at 0x00200000..0x00201fff, enabled through the existing
 * write-only 0x00a130f1 register (bit 0). The host owns persistence; the core
 * never reads a path, clock or environment. */
#define GW_SAVE_SIZE_8K UINT32_C(8192)
#define GW_SAVE_PROFILE_NONE UINT32_C(0)
#define GW_SAVE_PROFILE_SRAM_8K_16BIT UINT32_C(1)
/* Cartridge mapper profile (opt-in). One documented profile only: the Sega
 * bank-switched mapper presents eight 512 KiB slots over 0x000000..0x3FFFFF.
 * Slot 0 is fixed to page 0; byte writes to the odd registers
 * 0x00a130f3, f5, f7, f9, fb, fd and ff select a six-bit page for slots 1-7.
 * 0x00a130f1 stays the Phase 10 SRAM/control register. Supported ROM sizes are
 * exactly 1, 2 or 4 MiB power-of-two images (2, 4 or 8 pages). NONE is the
 * default and keeps every pre-existing linear and SRAM behavior. SSF2, 32X,
 * other mappers, TMSS and commercial compatibility remain unproven. */
#define GW_MAPPER_PROFILE_NONE UINT32_C(0)
#define GW_MAPPER_PROFILE_SEGA_512K_8BANK UINT32_C(1)
#define GW_MAPPER_PAGE_SIZE UINT32_C(0x80000)
#define GW_MAPPER_SLOTS UINT32_C(8)
#define GW_MAPPER_WINDOW_SIZE UINT32_C(0x400000)
#define GW_MAPPER_MIN_ROM_SIZE UINT32_C(0x100000)
enum { GW_AUDIO_CHIP_YM_PORT0 = 1, GW_AUDIO_CHIP_YM_PORT1 = 2, GW_AUDIO_CHIP_PSG = 3 };
enum { GW_AUDIO_SOURCE_68000 = 1, GW_AUDIO_SOURCE_Z80 = 2 };
/* Integer headroom of 2^32 ticks. The longest single stall inside one bus access is a
 * 65535-word VRAM DMA (2 slots per word, at least 16 slots per line): 8192 lines, about
 * 2.8e7 ticks (< 2^25). One instruction holds a handful of such stalls at most, so 2^32
 * covers well over a hundred of them and tick arithmetic cannot wrap. */
#define GW_MAX_TARGET_TICK (UINT64_MAX - (UINT64_C(1) << 32))
/* NTSC raster in master ticks: 262 lines of 3420 ticks, 224 of them active.
 * GW_LINES_PER_FIELD and GW_FIELD_TICKS are NTSC values; PAL E differs, so query
 * gw_get_timing for the loaded profile. GW_LINE_TICKS and GW_ACTIVE_LINES apply
 * to every profile. */
#define GW_LINE_TICKS UINT32_C(3420)
#define GW_LINES_PER_FIELD UINT32_C(262)
#define GW_ACTIVE_LINES UINT32_C(224)
#define GW_FIELD_TICKS UINT32_C(896040)

typedef struct gw_machine gw_machine;
typedef uint32_t gw_status;
enum {
    GW_OK = 0,
    GW_ERROR_ARGUMENT = 1,
    GW_ERROR_VERSION = 2,
    GW_ERROR_PROFILE = 3,
    GW_ERROR_MEMORY = 4,
    GW_ERROR_ROM = 5,
    GW_ERROR_NOT_LOADED = 6,
    GW_ERROR_TIME = 7,
    GW_ERROR_CAPACITY = 8,
    GW_ERROR_UNSUPPORTED = 9,
    GW_ERROR_EMPTY = 10, /* No completed video field exists yet. */
    GW_ERROR_SAVE = 11,  /* Save identity/size mismatch; nothing was copied. */
    GW_ERROR_STATE = 12  /* State content refused; nothing was applied. */
};
/* Load-result stage: which validation layer produced the status. NONE is the
 * initial/unknown value; CONFIG is a gw_config rejection; CARTRIDGE is a
 * gw_load_rom_ex input rejection or a successful load; IMAGE is a
 * gw_load_rom_image_ex classification or decode rejection (truncated,
 * ambiguous, encoding-unsupported, decoded-size-unsupported, split-unsupported,
 * save-ram-unsupported, type-unsupported or header-inconsistent). */
enum {
    GW_LOAD_STAGE_NONE = 0,
    GW_LOAD_STAGE_CONFIG = 1,
    GW_LOAD_STAGE_CARTRIDGE = 2,
    GW_LOAD_STAGE_IMAGE = 3
};
/* Typed load failure reason. NONE accompanies success and validation failures
 * that carry no content reason (ARGUMENT, VERSION). The cartridge reasons are
 * reported in the documented precedence order. REGION_PROFILE_UNSUPPORTED is
 * reachable at CONFIG (a profile or save profile) and at CARTRIDGE (a region
 * declaration that is malformed or unsupported). The eight IMAGE
 * reasons are reported at GW_LOAD_STAGE_IMAGE and never displace the raw
 * precedence: the four Phase 37 reasons plus the four SMD-header reasons
 * SPLIT_UNSUPPORTED, SAVE_RAM_UNSUPPORTED, TYPE_UNSUPPORTED and
 * HEADER_INCONSISTENT. Phase 38 decodes SMD and Phase 39 decodes MDX: an
 * explicit MDX hint or the XOR-hidden SEGA marker selects the skip-4/XOR-0x40
 * transform. IMAGE_ENCODING_UNSUPPORTED is reserved: no current classifier
 * outcome emits it, and the loader keeps a defensive default for a future
 * outcome. */
enum {
    GW_LOAD_REASON_NONE = 0,
    GW_LOAD_REASON_INPUT_TOO_SMALL = 1,
    GW_LOAD_REASON_INPUT_TOO_LARGE = 2,
    GW_LOAD_REASON_ODD_SIZE = 3,
    GW_LOAD_REASON_INVALID_RESET_VECTOR = 4,
    GW_LOAD_REASON_INVALID_STACK_VECTOR = 5,
    GW_LOAD_REASON_MAPPER_SIZE_UNSUPPORTED = 6,
    GW_LOAD_REASON_MAPPER_POLICY_UNSUPPORTED = 7,
    GW_LOAD_REASON_REGION_PROFILE_UNSUPPORTED = 8, /* config: profile/save; cartridge: region declaration */
    GW_LOAD_REASON_RESET_POLICY_UNSUPPORTED = 9,
    GW_LOAD_REASON_MEMORY = 10,
    GW_LOAD_REASON_IMAGE_TRUNCATED = 11,
    GW_LOAD_REASON_IMAGE_AMBIGUOUS = 12,
    GW_LOAD_REASON_IMAGE_ENCODING_UNSUPPORTED = 13,
    GW_LOAD_REASON_IMAGE_DECODED_SIZE_UNSUPPORTED = 14,
    GW_LOAD_REASON_IMAGE_SPLIT_UNSUPPORTED = 15,
    GW_LOAD_REASON_IMAGE_SAVE_RAM_UNSUPPORTED = 16,
    GW_LOAD_REASON_IMAGE_TYPE_UNSUPPORTED = 17,
    GW_LOAD_REASON_IMAGE_HEADER_INCONSISTENT = 18
};
/* On successful load, bit 0 means declared Europe or PAL selected: the region
 * declaration resolved to Europe, or the selected profile is PAL E. It is a
 * notice only; gw_get_timing reports the selected timing and readiness.
 * Rejected loads leave flags zero. */
#define GW_LOAD_FLAG_REGION_PAL_NOTICE UINT32_C(0x01)
/* Deprecated: the former name of GW_LOAD_FLAG_REGION_PAL_NOTICE, kept so that
 * existing source still compiles. Use the new name. */
#define GW_LOAD_FLAG_REGION_PAL_TIMING_UNMODELED GW_LOAD_FLAG_REGION_PAL_NOTICE
/* Image-format vocabulary. NONE is the initial/unknown value. AUTO is a
 * hint-only value accepted by gw_load_rom_image_ex and gw_classify_image and is
 * never reported in gw_image_info.format. AMBIGUOUS reports conflicting
 * positive content evidence rather than a guess. */
#define GW_IMAGE_FORMAT_NONE UINT32_C(0)
#define GW_IMAGE_FORMAT_RAW UINT32_C(1)
#define GW_IMAGE_FORMAT_SMD UINT32_C(2)
#define GW_IMAGE_FORMAT_MDX UINT32_C(3)
#define GW_IMAGE_FORMAT_AUTO UINT32_C(4)
#define GW_IMAGE_FORMAT_AMBIGUOUS UINT32_C(5)
/* Advisory header facts in gw_image_info.header_flags. They describe the image
 * bytes and select no profile or mapper; hosts keep their own policy. */
#define GW_IMAGE_HEADER_SRAM_PROFILE UINT32_C(0x01)
#define GW_IMAGE_HEADER_SEGA_MAPPER UINT32_C(0x02)
enum {
    GW_STOP_TARGET = 0,
    GW_STOP_CPU_STOPPED = 1,
    GW_STOP_UNSUPPORTED_INSTRUCTION = 2,
    GW_STOP_UNSUPPORTED_ADDRESS = 3,
    GW_STOP_UNSUPPORTED_STATE = 4,
    GW_STOP_FIELD_COMPLETE = 5 /* Run-result reason only; never a sticky CPU stop. */
};
/* Input bit for gw_run_result.flags; unknown bits are rejected. */
#define GW_RUN_CONTINUE_PAST_FIELD UINT32_C(1)
enum { GW_EVENT_CONSOLE_RESET = 1, GW_EVENT_PAD_STATE = 2 };
enum { GW_DEVICE_NONE = 0, GW_DEVICE_PAD3 = 1 };
/* Three-button pad bits in gw_event.mask; a set bit means pressed. */
enum {
    GW_BUTTON_UP = 1, GW_BUTTON_DOWN = 2, GW_BUTTON_LEFT = 4, GW_BUTTON_RIGHT = 8,
    GW_BUTTON_B = 16, GW_BUTTON_C = 32, GW_BUTTON_A = 64, GW_BUTTON_START = 128,
    GW_BUTTON_MASK_PAD3 = 255
};
/* Video pixel formats. GW_PIXEL_XRGB8888 is a Genewhip convention defined
 * byte-wise: each pixel is one uint32_t holding 0x00RRGGBB in host byte order,
 * so the four bytes in memory are B, G, R, 0x00 on little-endian hosts and
 * 0x00, R, G, B on big-endian hosts. */
enum { GW_PIXEL_XRGB8888 = 1 };
/* gw_video_field.flags bit 0: 1 = odd field, 0 = even or first field. */
#define GW_VIDEO_FIELD_FLAG_ODD UINT32_C(0x01)

typedef struct gw_config {
    uint32_t struct_size;
    uint32_t version;
    uint32_t profile;
    uint32_t reset_policy;
    uint32_t diagnostics; /* 0 or 1: optional counters/records; inspection always works. */
    /* Controller per port (GW_DEVICE_*). Current behavior: GW_DEVICE_NONE and
     * GW_DEVICE_PAD3 are accepted; any other value returns UNSUPPORTED. A pad is
     * read by the guest through the I/O ports (see docs/input.md); a NONE port
     * reads pull-ups and rejects pad events. */
    uint32_t port_device[2];
    /* 0 disables PCM synthesis only; otherwise 8000..192000 Hz. Fixed per instance. */
    uint32_t audio_rate_hz;
    /* Cartridge save profile (GW_SAVE_PROFILE_*). Zero (NONE) keeps the existing
     * no-SRAM behavior. Any value other than NONE or SRAM_8K_16BIT is rejected
     * with GW_ERROR_PROFILE. Fixed per instance; append-only API field. */
    uint32_t save_profile;
    /* Cartridge mapper profile (GW_MAPPER_PROFILE_*). Zero (NONE) keeps the
     * existing linear ROM view. GW_MAPPER_PROFILE_SEGA_512K_8BANK is the one
     * documented opt-in Sega profile: eight 512 KiB slots over
     * 0x000000..0x3FFFFF, slot 0 fixed to page 0, page selectors at
     * 0x00a130f3..0x00a130ff and 1/2/4 MiB power-of-two images. Any other
     * value is rejected with GW_ERROR_PROFILE. Fixed per instance;
     * append-only API field. */
    uint32_t mapper_profile;
} gw_config;

/* Resolved, instance-owned timing identity. Initialize struct_size and version
 * before calling gw_get_timing; every failure leaves this record unchanged. */
typedef struct gw_timing_info {
    uint32_t struct_size;
    uint32_t version;
    uint32_t profile;
    uint32_t reason;
    uint32_t ready;
    uint32_t lines_per_field;
    uint32_t field_ticks;
    uint32_t line_ticks;
    uint64_t master_hz;
} gw_timing_info;

/* Save identity and geometry. Zero-initialize, set struct_size = sizeof(struct)
 * and version = GW_API_VERSION before passing to gw_get_save_info or
 * gw_set_save_data. reserved must be zero. rom_digest is FNV-1a 64 over the
 * exact copied ROM bytes. Copy-out queries fill profile, size, rom_size and
 * rom_digest; the host container reader fills them the same way. */
typedef struct gw_save_info {
    uint32_t struct_size;
    uint32_t version;
    uint32_t profile;    /* GW_SAVE_PROFILE_SRAM_8K_16BIT */
    uint32_t size;       /* GW_SAVE_SIZE_8K */
    uint32_t rom_size;   /* Exact loaded ROM length in bytes. */
    uint32_t reserved;   /* Must be zero. */
    uint64_t rom_digest; /* FNV-1a 64 of the copied ROM bytes. */
} gw_save_info;

/* Typed result of gw_load_rom_ex or gw_classify_config. Exactly 48 bytes.
 * Zero-initialize, set struct_size = sizeof(struct) and version = GW_API_VERSION
 * before passing it; a wrong size/version returns GW_ERROR_VERSION and leaves
 * the result unchanged. `status` repeats the function's gw_status return.
 * `stage` is GW_LOAD_STAGE_*: CONFIG for gw_classify_config and cartridge
 * failures, CARTRIDGE for a successful or failed gw_load_rom_ex load, and IMAGE
 * for a gw_load_rom_image_ex classification rejection. `reason` is
 * GW_LOAD_REASON_NONE on success and for ARGUMENT/VERSION, otherwise the typed
 * content reason; the eight IMAGE reasons are IMAGE_TRUNCATED, IMAGE_AMBIGUOUS,
 * IMAGE_ENCODING_UNSUPPORTED, IMAGE_DECODED_SIZE_UNSUPPORTED,
 * IMAGE_SPLIT_UNSUPPORTED, IMAGE_SAVE_RAM_UNSUPPORTED, IMAGE_TYPE_UNSUPPORTED
 * and IMAGE_HEADER_INCONSISTENT. `observed_size` is the caller-provided size when it is known
 * (zero for config validation); the two observed vectors are the input's reset
 * stack pointer and reset PC when the size was large enough to read them and
 * zero otherwise. flags and reserved must be zero. The result is a copy: no
 * pointer into machine state is retained. `flags` is zero on input; on a
 * successful load it carries GW_LOAD_FLAG_REGION_PAL_NOTICE when the declaration
 * resolves to Europe or the selected profile is PAL. Every rejected load leaves
 * flags zero. */
typedef struct gw_load_result {
    uint32_t struct_size;
    uint32_t version;
    uint32_t status;
    uint32_t stage;                 /* GW_LOAD_STAGE_* */
    uint32_t reason;                /* GW_LOAD_REASON_* */
    uint32_t flags;                 /* Zero on input; GW_LOAD_FLAG_* on success. */
    uint64_t observed_size;         /* Caller-provided length when known, else zero. */
    uint32_t observed_stack_vector; /* Reset SSP: decoded words 0..3 for SMD and MDX, input words 0..3 for RAW; else zero. */
    uint32_t observed_reset_vector; /* Reset PC: decoded words 4..7 for SMD and MDX, input words 4..7 for RAW; else zero. */
    uint32_t reserved[2];           /* Must be zero. */
} gw_load_result;

/* Image facts. Exactly 56 bytes. Zero-initialize, set struct_size = sizeof(struct)
 * and version = GW_API_VERSION before passing it to gw_classify_image or
 * gw_get_image_info; a wrong size/version returns GW_ERROR_VERSION and leaves the
 * bytes unchanged. format is GW_IMAGE_FORMAT_* (never AUTO). flags is reserved
 * zero. input_size is the exact caller-provided length; input_digest is FNV-1a 64
 * over those exact input bytes and is provenance only. rom_size is the decoded
 * image length. rom_digest is FNV-1a 64 over the decoded bytes and is the
 * machine/save identity. gw_classify_image never materializes an image, so it
 * reports rom_digest equal to input_digest for RAW, the decoded digest for a
 * decodable MDX classification, and zero for every SMD container and every
 * rejected classification. gw_get_image_info after a successful SMD or MDX load
 * reports the decoded-bytes digest, after a RAW load reports the machine ROM
 * digest (equal to input_digest), and after a rejected load leaves the struct
 * unchanged. header_flags
 * carries GW_IMAGE_HEADER_* advisory facts for RAW and for a loaded SMD or MDX,
 * read through the format's decoded view. reserved must be zero. */
typedef struct gw_image_info {
    uint32_t struct_size;
    uint32_t version;
    uint32_t format;        /* GW_IMAGE_FORMAT_*; NONE before a query. */
    uint32_t flags;         /* Reserved; zero. */
    uint64_t input_size;    /* Exact caller-provided length. */
    uint64_t input_digest;  /* FNV-1a 64 over the exact input bytes. */
    uint32_t rom_size;      /* Decoded image length. */
    uint32_t header_flags;  /* GW_IMAGE_HEADER_* advisory facts; RAW and decoded SMD/MDX. */
    uint64_t rom_digest;    /* FNV-1a 64 over decoded bytes; RAW, loaded SMD and loaded MDX. */
    uint32_t reserved[2];   /* Must be zero. */
} gw_image_info;

/* VDP observation capacities and identifiers (API 8). */
#define GW_OBSERVATION_VDP_REGISTERS UINT32_C(24)
#define GW_OBSERVATION_CRAM_WORDS UINT32_C(64)
#define GW_OBSERVATION_VSRAM_WORDS UINT32_C(40)
enum { GW_OBSERVATION_MODE_H32 = 1, GW_OBSERVATION_MODE_H40 = 2 };
/* Bits in gw_vdp_observation.status_flags. GW_OBSERVATION_STATUS_PAL is set
 * when the selected profile is PAL E. */
#define GW_OBSERVATION_STATUS_SPRITE_OVERFLOW UINT32_C(0x01)
#define GW_OBSERVATION_STATUS_SPRITE_COLLISION UINT32_C(0x02)
#define GW_OBSERVATION_STATUS_VINT_PENDING UINT32_C(0x04)
#define GW_OBSERVATION_STATUS_HINT_PENDING UINT32_C(0x08)
#define GW_OBSERVATION_STATUS_PAL UINT32_C(0x10)

/* Bounded, copy-out VDP observation snapshot. Exactly 480 bytes. Zero-initialize,
 * set struct_size = sizeof(struct) and version = GW_API_VERSION before passing to
 * gw_get_observation. A wrong size or version returns GW_ERROR_VERSION and NULL
 * arguments return GW_ERROR_ARGUMENT; on either failure the output bytes are
 * unchanged. The query is const, copy-out and allocation-free: it never mutates
 * machine state, returns no borrowed pointer, and its state is excluded from the
 * execution digest. It is valid before a load, reporting has_field 0.
 * registers, cram and vsram are complete copies of the current VDP memories. The
 * eleven render/sprite counters plus live timing observables follow: the
 * per-field counters describe the newest completed field (reset at line 0,
 * latched at publish); cold init/load clears them and console reset preserves
 * them. fifo_count and dma_mode are diagnostic extras frozen here. reserved must
 * be zero. */
typedef struct gw_vdp_observation {
    uint32_t struct_size;
    uint32_t version;
    uint32_t has_field;
    uint32_t display_enabled;
    uint32_t mode;                 /* GW_OBSERVATION_MODE_H32 or H40. */
    uint32_t plane_a_base;
    uint32_t plane_b_base;
    uint32_t window_base;
    uint32_t sat_base;
    uint32_t hscroll_base;
    uint32_t status_flags;         /* GW_OBSERVATION_STATUS_* bits. */
    uint64_t field_sequence;       /* Newest completed field, zero before the first. */
    uint32_t registers[GW_OBSERVATION_VDP_REGISTERS];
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
    uint32_t fifo_count;
    uint32_t dma_mode;
    uint16_t cram[GW_OBSERVATION_CRAM_WORDS];
    uint16_t vsram[GW_OBSERVATION_VSRAM_WORDS];
    uint32_t field_parity;         /* front_sequence bit 0; 0 = even/first field. */
    uint32_t display_height;       /* GW_ACTIVE_LINES (224). */
    uint32_t vint_pending;         /* Live mirror of the VINT pending flag (1/0). */
    uint32_t vint_counter;         /* Ticks until the scheduled VINT; 0 when none. */
    uint32_t hint_pending;         /* Live mirror of the HINT pending flag (1/0). */
    uint32_t hint_counter;         /* Lines until the next HINT. */
    uint32_t hv_h;                 /* Live H counter byte. */
    uint32_t hv_v;                 /* Live V counter byte. */
    uint32_t sprite_overflow_entries; /* Newest field's entries dropped by the per-line limit. */
    uint32_t dma_bytes_remaining;  /* Fill/copy bytes left; 0 idle. */
    uint32_t reserved[8];          /* Must be zero. */
} gw_vdp_observation;

typedef struct gw_audio_read_result {
    uint32_t struct_size;
    uint32_t version;
    uint64_t first_index;
    uint64_t lost;
    uint64_t clipped;
    uint32_t produced;
    uint32_t flags;
    uint32_t mix_id;
    uint32_t filter_id;
    uint32_t reserved[4];
} gw_audio_read_result;

typedef struct gw_audio_write {
    uint64_t tick;
    uint32_t chip;
    uint32_t reg;
    uint32_t value;
    uint32_t source;
} gw_audio_write;

typedef struct gw_run_result {
    uint32_t struct_size;
    uint32_t version;
    /* INPUT, unlike every other field here: zero or GW_RUN_CONTINUE_PAST_FIELD.
     * Zero stops with GW_STOP_FIELD_COMPLETE at the first safe boundary at or
     * after each field end; the flag runs to target and keeps only the latest
     * field (superseded fields count in gw_video_field.dropped). Unknown bits
     * return ARGUMENT before any mutation. Machine results never depend on it. */
    uint32_t flags;
    uint64_t requested_tick;
    uint64_t actual_tick;
    /* max(actual_tick - requested_tick, 0), except GW_STOP_FIELD_COMPLETE where it
     * is actual_tick - end_tick of the completed field (the boundary overshoot). */
    uint64_t overshoot_ticks;
    uint32_t stop_reason;
    uint32_t instruction_address; /* Start of last attempted instruction. */
    uint32_t opcode; /* Low 16 bits; zero if opcode fetch failed. */
    /* Unsupported 68000 address: bus address. Z80 faults set bit 30 (bit 31
     * remains reserved for VDP mode): unsupported instruction uses
     * 0x40000000 | z80_pc and opcode = prefix<<8 | byte; unsupported address
     * uses 0x40000000 | z80_address. */
    uint32_t fault_address;
} gw_run_result;

typedef struct gw_event {
    uint32_t struct_size;
    uint32_t version;
    uint64_t tick;
    uint32_t type; /* GW_EVENT_CONSOLE_RESET or GW_EVENT_PAD_STATE. */
    uint32_t port; /* Controller port 0..1 for pad events; reset requires 0. */
    uint32_t mask; /* Full GW_BUTTON_* state for pad events (a later event replaces it); reset requires 0. */
    uint32_t reserved; /* Must be zero. */
} gw_event;

/* Completed-field description. start_tick is the start tick of line 0 of the
 * field; end_tick is the start tick of line 224 of the same field (the publish
 * tick, field_index * the selected profile's field_ticks +
 * GW_ACTIVE_LINES * GW_LINE_TICKS). NTSC public defaults remain
 * GW_LINES_PER_FIELD=262 and GW_FIELD_TICKS=896040.
 * sequence counts fields from zero since cold init. dropped counts fields
 * superseded inside one run call (host observation only, excluded from machine
 * equivalence). Only width * 4 bytes of each pitch_bytes row are defined. */
typedef struct gw_video_field {
    uint32_t struct_size;
    uint32_t version;
    uint32_t pixel_format; /* GW_PIXEL_XRGB8888 */
    uint32_t width;        /* 256 (H32) or 320 (H40), latched at line 0 of the field. */
    uint32_t height;       /* 224 */
    uint32_t pitch_bytes;
    uint64_t start_tick;
    uint64_t end_tick;
    uint64_t sequence;
    uint64_t dropped;
    uint32_t flags;        /* Bit 0 = GW_VIDEO_FIELD_FLAG_ODD; other bits are zero. */
    uint32_t reserved[3];  /* Zero. */
} gw_video_field;

typedef struct gw_diagnostic_record {
    uint32_t struct_size;
    uint32_t version;
    uint64_t tick;
    uint32_t profile;
    uint32_t pc;
    uint32_t sr;
    uint32_t d[8];
    uint32_t a[8];
    uint32_t initial_ssp;
    uint32_t initial_pc;
    uint32_t stop_reason;
    uint32_t diagnostics_enabled;
    uint64_t instructions;
    uint64_t exceptions;
    uint64_t exception_returns;
    uint64_t external_resets;
} gw_diagnostic_record;

/* Copy-out only: no caller initialization needed. One attempted instruction,
 * recorded at its returned CPU boundary; layout follows GW_API_VERSION. */
typedef struct gw_diagnostic_event {
    uint64_t tick;
    uint32_t instruction_address;
    uint32_t opcode;
    uint32_t stop_reason;
    uint32_t fault_address;
} gw_diagnostic_event;

/* Set record capacity 0..GW_DIAGNOSTIC_CAPACITY; zero disables counters and
 * recording. Clears records, dropped count and optional counters, without
 * changing machine execution state. Invalid arguments leave all state intact.
 * config.diagnostics=1 starts with maximum capacity; zero starts disabled.
 * May be called before load. No allocation, callbacks, formatting or output. */
gw_status gw_configure_diagnostics(gw_machine *machine, size_t capacity);
/* Copy earliest retained records without consuming them. Requires space for all
 * retained records; CAPACITY leaves outputs unchanged. NULL events is valid for
 * capacity zero. count/dropped are required. No borrowed pointers. Overflow
 * drops newest records and saturates dropped at UINT64_MAX. Cold init/load
 * clears records/counters; console reset preserves them. Disabled produces none.
 * Tick units, threading and non-overlap rules match the rest of this API. */
gw_status gw_get_diagnostic_events(const gw_machine *machine,
    gw_diagnostic_event *events, size_t capacity, size_t *count, uint64_t *dropped);

/* Configure bounded, disabled-by-default chip-write tracing. Capacity is 0..4096;
 * records are copied without consuming, overflow drops newest and saturates dropped.
 * PSG writes are recorded with effective tick, chip/register/value and source. */
gw_status gw_configure_audio_trace(gw_machine *machine, size_t capacity);
gw_status gw_get_audio_writes(const gw_machine *machine, gw_audio_write *writes,
    size_t capacity, size_t *count, uint64_t *dropped);

uint32_t gw_api_version(void);
/* On failure *out is unchanged. Success transfers ownership to caller.
 * PROFILE accepts U/J/E and AUTO requests; a successful load resolves AUTO
 * through the decoded declaration, while explicit profiles override valid
 * declarations. Malformed declarations refuse before override. PROFILE also
 * rejects any mapper_profile other than NONE or SEGA_512K_8BANK. UNSUPPORTED
 * rejects any reset_policy other than DETERMINISTIC_ZERO. ARGUMENT rejects
 * NULL pointers or diagnostics > 1; VERSION rejects wrong structure size/version.
 * Memory: one fixed machine allocation plus at most GW_MAX_ROM_SIZE ROM bytes.
 * During replacement load both old and new ROM copies may temporarily coexist. */
gw_status gw_create(const gw_config *config, gw_machine **out);
void gw_destroy(gw_machine *machine); /* NULL is permitted; otherwise exactly once. */
/* Copies GW_MIN_ROM_SIZE..GW_MAX_ROM_SIZE even-length bytes. ARGUMENT for NULL
 * machine/bytes; ROM for invalid length or reset vectors; MEMORY if allocation
 * fails. Length is checked before inspecting bytes, allocating or copying.
 * Reset PC must be even, >= 512, and <= size-2; initial SSP must be even and
 * within 0xe00006..0xfffffe. All other bytes are copied unchanged; checksums
 * and instruction support are not validated as cartridge identity, while the
 * documented region declaration is consulted for profile selection. The field
 * accepts the documented three-byte matrix, where AUTO chooses U, J, then E and
 * blank falls back to U. A field outside the matrix still loads if v0.9.1 loaded
 * it: a leading E or e selects PAL E, else any U selects U, else any J selects J.
 * Everything else is malformed and refuses before an override. A declaration
 * that resolves to Europe carries GW_LOAD_FLAG_REGION_PAL_NOTICE; selected PAL
 * reports timing and is executable at every supported audio rate. PCM uses the
 * selected profile's nominal master rate (53,203,424 Hz for PAL E; GW_MASTER_HZ
 * for U/J). 60 Hz and blank fields carry no notice unless PAL was explicitly
 * selected.
 * Caller can release bytes after
 * return. Validate size/vectors before replacing ROM. Failure leaves machine
 * unchanged. Explicit requests take precedence over the declaration. Successful
 * load performs cold init. One documented battery-backed save profile and one
 * documented opt-in Sega mapper profile are supported (see GW_SAVE_PROFILE_* and
 * GW_MAPPER_PROFILE_*). With GW_MAPPER_PROFILE_SEGA_512K_8BANK only exactly 1,
 * 2 or 4 MiB power-of-two images are accepted; every other size returns
 * GW_ERROR_ROM before allocation. SSF2, 32X, other mappers, TMSS and commercial
 * compatibility remain unproven.
 * This is a thin wrapper for gw_load_rom_ex(machine, bytes, size, NULL). */
gw_status gw_load_rom(gw_machine *machine, const void *bytes, size_t size);
/* Typed load. Same validation, status values, precedence and no-mutation
 * guarantee as gw_load_rom, and fills *result when result is non-NULL. The
 * result's struct_size/version are validated before any machine or result
 * write; a mismatch returns GW_ERROR_VERSION with the result unchanged.
 * NULL machine or bytes returns GW_ERROR_ARGUMENT with the result unchanged.
 * One non-NULL result then records one of: INPUT_TOO_SMALL, INPUT_TOO_LARGE,
 * ODD_SIZE, INVALID_STACK_VECTOR, INVALID_RESET_VECTOR,
 * MAPPER_SIZE_UNSUPPORTED, REGION_PROFILE_UNSUPPORTED, MEMORY, or NONE on
 * success, all at stage CARTRIDGE.
 * Precedence is size-too-small, size-too-large, odd size, stack vector, reset
 * vector, mapper size, region declaration, memory. A malformed region
 * declaration (see gw_load_rom) rejects at the cartridge stage with
 * REGION_PROFILE_UNSUPPORTED; an accepted one resolves or is overridden. A
 * declaration that resolves to Europe, or a selected PAL profile, sets
 * GW_LOAD_FLAG_REGION_PAL_NOTICE. A failed load leaves the machine unchanged. */
gw_status gw_load_rom_ex(gw_machine *machine, const void *bytes, size_t size,
    gw_load_result *result);
/* Image load entry point. Same validation, result structure and no-mutation
 * guarantee as gw_load_rom_ex, plus a format_hint of GW_IMAGE_FORMAT_RAW, SMD,
 * MDX or AUTO. A hint outside that set returns GW_ERROR_ARGUMENT with the result
 * unchanged. An input above GW_MAX_IMAGE_SIZE is rejected at the cartridge stage
 * with INPUT_TOO_LARGE. The input is classified on positive content evidence;
 * every RAW outcome delegates to gw_load_rom_ex unchanged, reproducing its result
 * byte-for-byte. A validated SMD container is decoded: every cartridge gate runs
 * on the decoded bytes, the single allocation happens last, and the decoded bytes
 * become the machine ROM and save identity while the container length/digest are
 * provenance only. An explicit MDX hint decodes even without the marker; under
 * AUTO only the XOR-hidden SEGA marker at 0x104 selects MDX. The decode skips
 * four bytes, XORs every remaining byte with 0x40, and drops an odd trailing
 * byte via the (size - 4) & ~1 even-length rule. Every cartridge gate runs on the
 * decoded bytes, which are the identity. IMAGE_ENCODING_UNSUPPORTED is reserved:
 * no current classifier outcome emits it, and the loader keeps a defensive
 * default for a future outcome. A truncated, ambiguous or
 * decoded-size-unsupported input reports its specific image reason.
 * gw_load_rom_ex stays raw-only and unchanged. */
gw_status gw_load_rom_image_ex(gw_machine *machine, const void *bytes, size_t size,
    uint32_t format_hint, gw_load_result *result);
/* Classify an image without allocating or mutating anything. format_hint is
 * GW_IMAGE_FORMAT_RAW, SMD, MDX or AUTO; any other value returns ARGUMENT. The
 * hint is validated before the size ceiling, so an invalid hint returns ARGUMENT
 * even for an oversized declared size.
 * Positive content evidence only. The SMD evidence class is AA BB at 0x08..0x09
 * with a documented copier type 0x02..0x07 at 0x0A. A bare AA BB, or an AA BB
 * with any other type byte, is not evidence, so an ordinary raw image whose
 * bus-error vector begins AA BB stays RAW. A split byte at 0x02, a save-RAM
 * type, another copier type or a count mismatch is reported as
 * GW_IMAGE_FORMAT_SMD with its typed UNSUPPORTED outcome. An explicit MDX hint
 * selects MDX even without the marker; under AUTO the XOR-hidden SEGA marker at
 * 0x104 selects MDX, and everything else is RAW. A raw image that merely has the container shape stays RAW. Two kinds of
 * evidence, or a hint that disagrees with the content, reports AMBIGUOUS rather
 * than a guess. On a filled outcome *info reports format, input size, decoded
 * size, input digest, decoded digest (RAW and MDX) and advisory header flags
 * (RAW, and SMD/MDX through the decoded view). GW_OK identifies format and size arithmetic only: it applies no cartridge
 * gate and does not promise the image will load. AMBIGUOUS, TRUNCATED, UNSUPPORTED
 * and DECODED_SIZE_UNSUPPORTED outcomes fill *info and return GW_ERROR_ROM; an
 * input above GW_MAX_IMAGE_SIZE fills format NONE with zero digests and returns
 * GW_ERROR_ROM. ARGUMENT and VERSION leave *info unchanged. */
gw_status gw_classify_image(const void *bytes, size_t size, uint32_t format_hint,
    gw_image_info *info);
/* Copy image facts for the loaded image. ARGUMENT for NULL machine/info; VERSION
 * for a wrong struct_size/version; NOT_LOADED before a successful load. After a
 * successful SMD or MDX load, format is SMD or MDX, input size/digest describe
 * the container bytes and decoded ROM size/digest describe the decoded image; a
 * RAW load reports format RAW with input and decoded sizes equal to the loaded
 * ROM length and input and decoded digests equal to the machine ROM digest.
 * header_flags reports the advisory header facts read through the decoded view
 * for every loaded format. On failure *info is unchanged. */
gw_status gw_get_image_info(const gw_machine *machine, gw_image_info *info);
/* Returns the selected profile, reason and fixed timing tuple after a successful
 * load, including before the first run. ARGUMENT covers NULL; VERSION covers a
 * wrong exact size/version; NOT_LOADED follows those checks. All failures leave
 * info unchanged. The selected timing tuple is independent of readiness. Every
 * recognized profile is ready at supported audio rates; an unknown profile is
 * unsupported. */
gw_status gw_get_timing(const gw_machine *machine, gw_timing_info *info);
/* Classify a configuration without allocating or mutating anything. Applies
 * exactly the gw_create validation order and status values: VERSION,
 * PROFILE with REGION_PROFILE_UNSUPPORTED for an unknown profile or save
 * profile, PROFILE with MAPPER_POLICY_UNSUPPORTED for an unknown mapper, and
 * UNSUPPORTED with RESET_POLICY_UNSUPPORTED for an unsupported reset policy;
 * diagnostics/audio-rate failures return ARGUMENT (reason NONE) and an unknown
 * port device returns UNSUPPORTED (reason NONE). Success fills stage CONFIG,
 * reason NONE and status GW_OK. This is the single config-validation source of
 * truth used by gw_create. A non-NULL result is filled only after its
 * struct_size/version are validated; ARGUMENT and VERSION leave it unchanged. */
gw_status gw_classify_config(const gw_config *config, gw_load_result *result);
/* Cold init: zero RAM/registers as emulator policy, clear events/counters/stops,
 * restart timeline at zero, fetch SSP/PC (four word cycles, ready tick 112).
 * Console reset: preserve RAM and monotonic time; reset CPU from ROM vectors,
 * clear terminal stop, retain queued events/counters. Both zero D0-D7/A0-A6
 * and set SR=0x2700/A7=SSP as deterministic CPU policy; no claim is made about
 * otherwise unspecified physical CPU register values on reset.
 * Console reset clears VDP registers, command latch and FIFO but keeps VRAM, CRAM,
 * VSRAM, the completed field and the raster phase. Guest RESET only signals
 * external reset and continues; it does not reset the VDP yet. */
gw_status gw_cold_init(gw_machine *machine);
gw_status gw_console_reset(gw_machine *machine);
/* Absolute master ticks; finish current instruction before returning. Actual
 * tick can exceed target; no exact-tick or hardware-cycle accuracy guarantee.
 * target < current or > GW_MAX_TARGET_TICK is rejected without mutation.
 * Due events settle even when target equals current, and after an instruction
 * overshoots target. With no due event, target == current is a no-op. Queued
 * resets may add further overshoot. The 2^32-tick integer headroom
 * (see GW_MAX_TARGET_TICK) is an overflow guard, NOT a promised maximum overshoot
 * or hardware timing bound.
 * A profile without a modeled timing row returns GW_ERROR_UNSUPPORTED before
 * mutation. Recognized U/J/E profiles run with PCM disabled or at supported
 * rates; PAL PCM uses its selected nominal master clock. PCM counts follow
 * actual_tick, including instruction-boundary overshoot.
 * GW_OK means the request was valid: ALWAYS inspect stop_reason. Unsupported
 * opcode/address/state stops are sticky until reset/load; partial instruction
 * effects and elapsed bus cycles are retained, with no rollback guarantee.
 * Unknown opcodes (including legal unimplemented ones) never become guest
 * illegal-instruction exceptions. STOP awaits console reset in this subset.
 * With result->flags == 0 the call returns GW_STOP_FIELD_COMPLETE at the first
 * safe boundary at or after the next field end, overshoot as documented on
 * gw_run_result; GW_RUN_CONTINUE_PAST_FIELD runs to target instead. Results
 * never depend on the flag. Invalid requests leave result and machine unchanged. */
gw_status gw_run_until(gw_machine *machine, uint64_t target_tick, gw_run_result *result);
/* Copy oldest interleaved native-endian int16 stereo frames into out. Empty queues
 * return GW_OK with produced=0. NULL arguments, zero capacity, or a byte-size
 * overflow return ARGUMENT; wrong result size/version returns VERSION; unloaded
 * machines return NOT_LOADED. Failure leaves out/result unchanged. Queue overflow
 * drops oldest frames and reports lost; drain at field stops for lossless output.
 * Queue clears on load/cold init/destroy; console reset preserves it and indices.
 * Fixed per-machine storage; no allocation, callback, or borrowed pointer. */
gw_status gw_audio_read(gw_machine *machine, int16_t *out,
    uint32_t capacity_frames, gw_audio_read_result *result);
/* Copy event into bounded queue, sorted by tick and then insertion order.
 * Late events (< current tick) rejected; full queue returns CAPACITY unchanged.
 * Apply at first instruction boundary at/after tick; reset fetches advance time.
 * CPU STOP can advance to a queued reset; unsupported stops require direct reset.
 * Events must be submitted before running across their timestamp.
 * Pad events (GW_EVENT_PAD_STATE) are applied at bus time: a guest I/O read at
 * tick t observes every pad event with tick <= t, in (tick, insertion) order.
 * Validation precedes mutation: port > 1 or mask bits beyond GW_BUTTON_MASK_PAD3
 * return ARGUMENT, a port configured GW_DEVICE_NONE returns UNSUPPORTED. */
gw_status gw_schedule_event(gw_machine *machine, const gw_event *event);
/* Describe the newest completed field and borrow its pixels (see lifetime rule
 * at the top). NULL arguments return ARGUMENT, wrong size/version VERSION, and
 * EMPTY before the first completed field after cold init; outputs stay unchanged
 * on any failure. Pixels are width x height GW_PIXEL_XRGB8888 rows, pitch_bytes
 * apart. */
gw_status gw_get_video_field(const gw_machine *machine, gw_video_field *field,
    const uint32_t **pixels);
/* Copy the bounded VDP observation snapshot described above. NULL machine or
 * output returns ARGUMENT; a wrong struct_size/version returns VERSION before any
 * field is written, and both leave the output unchanged. Valid before a load
 * (has_field 0). Const, allocation-free, observation-only: it does not advance
 * time, mutate machine state or change the execution digest. One host thread per
 * instance; independent instances may be queried concurrently. */
gw_status gw_get_observation(const gw_machine *machine, gw_vdp_observation *observation);
/* Copy current CPU snapshot without advancing time or clearing counters.
 * Optional counters saturate at UINT64_MAX; disabled counters read zero. */
gw_status gw_get_diagnostics(const gw_machine *machine, gw_diagnostic_record *record);
/* Side-effect-free byte copy for diagnostic inspection, not an emulated bus
 * read. At most GW_RAM_SIZE bytes; contiguous loaded ROM or work RAM only.
 * 24-bit address space, RAM mirrors at 0xe00000..0xffffff. Zero size permits
 * NULL output. When the mapper profile is active, addresses below the
 * GW_MAPPER_WINDOW_SIZE are translated through the 68000 bank table and a span
 * whose first and last bytes fall in different 512 KiB slots is rejected.
 * Invalid span leaves output unchanged. No wrapping spans. */
gw_status gw_peek_memory(const gw_machine *machine, uint32_t address, void *output, size_t size);

/* Battery-backed save exchange. The core owns the bounded 8192-byte buffer;
 * the host owns filesystem persistence. The buffer is zeroed by a successful
 * gw_load_rom, preserved by gw_cold_init and gw_console_reset, and its enable
 * latch is cleared by load and cold init. None of these calls allocate. */
/* Copy the current save identity. ARGUMENT for NULL pointers; VERSION for a
 * wrong struct_size/version; NOT_LOADED before a successful load; UNSUPPORTED
 * for the NONE profile. On failure the output is unchanged. */
gw_status gw_get_save_info(const gw_machine *machine, gw_save_info *info);
/* Copy the save byte capacity (GW_SAVE_SIZE_8K). Same error ordering as
 * gw_get_save_info except that nothing is written on failure. */
gw_status gw_get_save_size(const gw_machine *machine, uint32_t *size);
/* Copy exactly GW_SAVE_SIZE_8K bytes; capacity below that returns CAPACITY and
 * leaves the output unchanged. ARGUMENT for NULL machine/output; NOT_LOADED
 * before load; UNSUPPORTED for the NONE profile. */
gw_status gw_get_save_data(const gw_machine *machine, void *output, size_t capacity);
/* Validate then copy. The identity must match profile, exact size, ROM size and
 * ROM digest, reserved must be zero and size must equal GW_SAVE_SIZE_8K;
 * anything else returns GW_ERROR_SAVE (or ARGUMENT for reserved) without
 * mutating any save byte. ARGUMENT for NULL pointers; VERSION for a wrong
 * struct_size/version; NOT_LOADED before load; UNSUPPORTED for the NONE profile. */
gw_status gw_set_save_data(gw_machine *machine, const gw_save_info *info,
    const void *bytes, size_t size);

/* State snapshot exchange (API 12). The core serializes its whole execution
 * state into a caller-owned buffer; the host owns filesystem persistence and
 * compression. The on-disk byte layout is frozen and documented in
 * docs/state.md. The save calls are const over the machine, bounded and
 * allocation-free; loading is part of this surface through gw_set_state_data. */
/* Typed state-reason identifiers. The set is closed: values are assigned once
 * and never renumbered, and a later API that needs a new reason must reuse an
 * existing value rather than append one, or the API version must change. NONE
 * accompanies success and the ARGUMENT/VERSION refusals that carry no content
 * reason; the remaining values name the reader gate that refused a state. */
enum {
    GW_STATE_REASON_NONE = 0,
    GW_STATE_REASON_NOT_LOADED = 1,
    GW_STATE_REASON_CAPACITY = 2,
    GW_STATE_REASON_INPUT_TOO_SMALL = 3,
    GW_STATE_REASON_MAGIC = 4,
    GW_STATE_REASON_HEADER_SIZE = 5,
    GW_STATE_REASON_FORMAT_VERSION = 6,
    GW_STATE_REASON_TOTAL_SIZE = 7,
    GW_STATE_REASON_CHECKSUM = 8,
    GW_STATE_REASON_BEHAVIOUR_REVISION = 9,
    GW_STATE_REASON_ROM_IDENTITY = 10,
    GW_STATE_REASON_CONFIG_IDENTITY = 11,
    GW_STATE_REASON_FLAGS = 12,
    GW_STATE_REASON_RESERVED = 13,
    GW_STATE_REASON_RANGE = 14
};
/* Typed result of gw_get_state_data. Exactly 64 bytes. Zero-initialize, set
 * struct_size = sizeof(struct) and version = GW_API_VERSION before passing it; a
 * wrong size/version returns GW_ERROR_VERSION and leaves the result unchanged.
 * `status` repeats the function's gw_status return. `reason` is GW_STATE_REASON_*
 * and is NONE for success and for the ARGUMENT/VERSION refusals. `flags` is zero
 * on success. `state_size` is the exact serialized length, `format_version` and
 * `behaviour_revision` are the frozen format identity, and `emulated_tick`,
 * `emulated_field_sequence` and `rom_digest` repeat the values the state header
 * carries. reserved must be zero. The result is a copy: no pointer into machine
 * state is retained. */
typedef struct gw_state_result {
    uint32_t struct_size;
    uint32_t version;
    uint32_t status;                /* Repeats the gw_status return. */
    uint32_t reason;                /* GW_STATE_REASON_* */
    uint32_t flags;                 /* Zero on success. */
    uint32_t state_size;            /* Exact serialized length in bytes. */
    uint32_t format_version;        /* Layout identity, currently 1. */
    uint32_t behaviour_revision;    /* Trajectory identity: 1 NTSC U/J, 2 PAL E. */
    uint64_t emulated_tick;
    uint64_t emulated_field_sequence;
    uint64_t rom_digest;            /* FNV-1a 64 of the loaded ROM bytes. */
    uint32_t reserved[2];           /* Must be zero. */
} gw_state_result;
/* Copy the serialized state byte capacity (a fixed constant; learn it from this
 * call or docs/state.md). ARGUMENT for NULL machine or size; NOT_LOADED before a
 * successful load. On failure nothing is written. */
gw_status gw_get_state_size(const gw_machine *machine, uint32_t *size);
/* Copy exactly the capacity reported by gw_get_state_size into a caller buffer.
 * ARGUMENT for NULL machine/buffer/result; VERSION for a wrong struct_size or
 * version, which leaves the result unchanged; NOT_LOADED before a successful
 * load; CAPACITY when capacity is below the reported size, which leaves the
 * buffer unchanged. On success every documented result field is filled and
 * `status` is GW_OK. */
gw_status gw_get_state_data(const gw_machine *machine, void *buffer,
    size_t capacity, gw_state_result *result);
/* Typed result of gw_set_state_data. Exactly 72 bytes, no padding. Zero-
 * initialize, set struct_size = sizeof(struct) and version = GW_API_VERSION
 * before passing it; a wrong size/version returns GW_ERROR_VERSION and leaves
 * the result unchanged. `status` repeats the function's gw_status return;
 * `reason` is GW_STATE_REASON_* and is NONE on success; `flags` is zero on
 * success. `state_size` is GW_STATE_SIZE, `format_version` and
 * `behaviour_revision` are the frozen format identity, and `emulated_tick`,
 * `emulated_field_sequence`, `rom_digest` and `audio_first_index` describe the
 * restored state. `emulated_field_sequence` is the save-time header value and
 * is never restored into video.front_sequence; `audio_first_index` is the
 * restored m->audio.first_index. reserved must be zero. The recorded
 * api_version lives in the state header, not here. The result is a copy: no
 * pointer into machine state is retained. */
typedef struct gw_state_load_result {
    uint32_t struct_size;
    uint32_t version;
    uint32_t status;                /* Repeats the gw_status return. */
    uint32_t reason;                /* GW_STATE_REASON_* */
    uint32_t flags;                 /* Zero on success. */
    uint32_t state_size;            /* Exact serialized length in bytes. */
    uint32_t format_version;        /* Layout identity, currently 1. */
    uint32_t behaviour_revision;    /* Trajectory identity: 1 NTSC U/J, 2 PAL E. */
    uint64_t emulated_tick;         /* Restored m->tick. */
    uint64_t emulated_field_sequence; /* Save-time header value, not restored. */
    uint64_t rom_digest;            /* FNV-1a 64 of the loaded ROM bytes. */
    uint64_t audio_first_index;     /* Restored m->audio.first_index. */
    uint32_t reserved[2];           /* Must be zero. */
} gw_state_load_result;
/* Validate then load a state produced by gw_get_state_data. ARGUMENT for NULL
 * machine/bytes/result; VERSION for a wrong result struct_size or version,
 * which leaves the result unchanged; NOT_LOADED before a successful ROM load;
 * GW_ERROR_STATE for every content refusal, with the typed GW_STATE_REASON_*
 * in the result and the machine left byte-identical. Every gate and the body
 * checksum are validated before any machine write, so a refusal applies
 * nothing. On success the result is filled and the machine carries the
 * restored state; loading is allocation-free and never writes m->config. */
gw_status gw_set_state_data(gw_machine *machine, const void *bytes, size_t size,
    gw_state_load_result *result);

#ifdef __cplusplus
}
#endif
#endif
