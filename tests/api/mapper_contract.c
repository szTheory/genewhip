/* SPDX-License-Identifier: MIT
 * API 6 Sega mapper contract. Expectations follow the documented Sega
 * bank-switched mapper: eight 512 KiB slots over 0x000000..0x3FFFFF, slot 0
 * fixed to page 0, and byte writes to 0x00a130f3..0x00a130ff selecting a
 * six-bit page for slots 1-7. No emulator-derived oracle is used here.
 *
 * This file is the Wave 0 contract. Task 1 records the full behavior list so
 * Task 2 turns it green; the mapper bus decode is intentionally absent when
 * only the API surface exists.
 */
#include "../../src/internal.h"
#include "../../src/state_digest.h"
#include "contract.h"

#define MAPPER_PAGE UINT32_C(0x80000)
#define MAPPER_REG_BASE UINT32_C(0x00a130f1)

static uint8_t rom4[GW_MAPPER_WINDOW_SIZE];
/* Up to 2 MiB multi-page ROM for the slot/boundary/masking matrix. */
static uint8_t rom_pages[UINT32_C(0x200000)];

#define PAGE_MARK_OFFSET UINT32_C(0x100)

/* Synthetic multi-page ROM for the boundary matrix: valid vectors at 0, a
 * self-looping BRA at 0x200, a page marker (0xA0 + page) at every page start
 * for pages 1..N-1 and again at page_start+0x100 for every page (page 0's start
 * byte is the SSP, so the +0x100 copy makes page 0 addressable), plus a slot-4
 * body marker and distinctive last-two-bytes per page. */
static void synth_pages(size_t size)
{
    size_t pages = size / MAPPER_PAGE;
    memset(rom_pages, 0, sizeof(rom_pages));
    put32(rom_pages, 0x00ffff00);
    put32(rom_pages + 4, 0x00000200);
    rom_pages[0x200] = 0x60; rom_pages[0x201] = 0xfe; /* BRA self */
    rom_pages[0x8000] = 0x77; /* physical byte for the Z80 bank path */
    for (size_t page = 0; page < pages; ++page) {
        size_t base = page * MAPPER_PAGE;
        rom_pages[base + PAGE_MARK_OFFSET] = (uint8_t)(0xa0u + page);
        rom_pages[base + PAGE_MARK_OFFSET + 1u] = (uint8_t)(0x50u + page);
        rom_pages[base + UINT32_C(0x2000)] = (uint8_t)(0xb0u + page);
        rom_pages[base + MAPPER_PAGE - 2u] = (uint8_t)(0xc0u + page);
        rom_pages[base + MAPPER_PAGE - 1u] = (uint8_t)(0xd0u + page);
        if (page > 0) {
            rom_pages[base] = (uint8_t)(0xa0u + page);
            rom_pages[base + 1] = (uint8_t)(0x50u + page);
        }
    }
}

/* Distinct authored markers at every page start. Page 0 start is the reset
 * stack vector (0x00), so its marker is the vector high byte; page 1..7 starts
 * carry 0x80+page / 0x40+page so a selected page is observable. */
static const uint8_t *synth_rom(size_t size)
{
    memset(rom4, 0, sizeof(rom4));
    put32(rom4, 0x00ffff00);
    put32(rom4 + 4, 0x00000200);
    rom4[0x200] = 0x60; rom4[0x201] = 0xfe; /* BRA self */
    for (uint32_t page = 1; page < size / MAPPER_PAGE; ++page) {
        rom4[page * MAPPER_PAGE] = (uint8_t)(0x80u + page);
        rom4[page * MAPPER_PAGE + 1u] = (uint8_t)(0x40u + page);
    }
    return rom4;
}

static gw_machine *create_profile(uint32_t mapper_profile)
{
    gw_machine *m = NULL;
    gw_config c = {0};
    c.struct_size = sizeof(c);
    c.version = GW_API_VERSION;
    c.profile = GW_PROFILE_VA3_NTSC_U;
    c.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    c.diagnostics = 1;
    c.port_device[0] = GW_DEVICE_NONE;
    c.port_device[1] = GW_DEVICE_NONE;
    c.save_profile = GW_SAVE_PROFILE_NONE;
    c.mapper_profile = mapper_profile;
    CHECK(gw_create(&c, &m) == GW_OK, "create mapper machine");
    return m;
}

static gw_machine *load_sega(size_t size)
{
    gw_machine *m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, synth_rom(size), size) == GW_OK, "load sega mapper ROM");
    return m;
}

static void clear_stop(gw_machine *m)
{
    m->cpu.stop_reason = GW_STOP_TARGET;
    m->cpu.fault_address = 0;
}

static uint32_t page_of(const gw_machine *m, uint32_t address)
{
    return m->mapper_bank[address >> 19];
}

static gw_machine *create_mapper_save(void)
{
    gw_machine *m = NULL;
    gw_config c;
    memset(&c, 0, sizeof(c));
    c.struct_size = sizeof(c);
    c.version = GW_API_VERSION;
    c.profile = GW_PROFILE_VA3_NTSC_U;
    c.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    c.diagnostics = 1;
    c.port_device[0] = GW_DEVICE_NONE;
    c.port_device[1] = GW_DEVICE_NONE;
    c.save_profile = GW_SAVE_PROFILE_SRAM_8K_16BIT;
    c.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
    CHECK(gw_create(&c, &m) == GW_OK, "create mapper+save machine");
    return m;
}

static void check_unloaded_zero_bank(gw_machine *m)
{
    CHECK(m->rom == NULL && m->rom_size == 0, "rejected load leaves an unloaded machine");
    for (unsigned i = 0; i < GW_MAPPER_SLOTS; ++i)
        CHECK(m->mapper_bank[i] == 0, "rejected load leaves the bank table zero");
}

static void api_version_and_profile(void)
{
    gw_machine *out;
    gw_config c = {0};
    CHECK(GW_API_VERSION == 11, "API version 11");
    CHECK(gw_api_version() == 11, "reported API version 11");

    c.struct_size = sizeof(c);
    c.version = GW_API_VERSION;
    c.profile = GW_PROFILE_VA3_NTSC_U;
    c.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    c.mapper_profile = 2;
    out = (gw_machine *)(uintptr_t)0x1;
    CHECK(gw_create(&c, &out) == GW_ERROR_PROFILE && out == (gw_machine *)(uintptr_t)0x1,
          "foreign mapper profile rejected with *out unchanged");
    c.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
    out = NULL;
    CHECK(gw_create(&c, &out) == GW_OK && out != NULL, "sega mapper profile accepted");
    gw_destroy(out);
}

static void load_size_rules(void)
{
    gw_machine *m;
    uint8_t linear[514];

    /* NONE keeps the existing 514-byte linear acceptance. */
    rom_init(linear, sizeof(linear));
    m = create_profile(GW_MAPPER_PROFILE_NONE);
    CHECK(gw_load_rom(m, linear, sizeof(linear)) == GW_OK, "NONE accepts 514-byte linear ROM");
    gw_destroy(m);

    /* SEGA accepts exactly 1, 2 and 4 MiB power-of-two images. */
    {
        static const size_t sizes[] = {0x100000, 0x200000, 0x400000};
        for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
            m = load_sega(sizes[i]);
            CHECK(m->mapper_profile == GW_MAPPER_PROFILE_SEGA_512K_8BANK, "profile stored");
            gw_destroy(m);
        }
    }

    /* SEGA rejects 512 KiB, 1.5 MiB, 3 MiB, odd and over-4-MiB sizes. */
    {
        static const size_t sizes[] = {0x80000, 0x180000, 0x300000, 0x100001, 0x400002};
        for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
            m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
            synth_rom(sizeof(rom4));
            CHECK(gw_load_rom(m, rom4, sizes[i]) == GW_ERROR_ROM, "SEGA rejects unsupported size");
            CHECK(m->rom == NULL && m->rom_size == 0, "rejected size leaves an unloaded machine");
            gw_destroy(m);
        }
    }
}

static void bank_table_and_slot_zero(void)
{
    gw_machine *m = load_sega(0x400000);
    uint32_t value = 0;
    uint64_t tick;

    CHECK(m->mapper_bank[0] == 0, "slot 0 fixed to page 0");
    for (uint32_t i = 0; i < GW_MAPPER_SLOTS; ++i)
        CHECK(m->mapper_bank[i] == (uint8_t)(i & (0x400000u / MAPPER_PAGE - 1u)),
              "load resets the bank latch to consecutive masked pages");

    /* Slot 0 reads page 0 regardless of the control register or page writes. */
    CHECK(gw_bus_read(m, 0x000000, 2, &value) == 1 && value == 0x00ff, "slot 0 reads page 0 vectors");
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE, 1, 0) == 1, "control register accepts zero");
    CHECK(gw_bus_read(m, 0x000000, 2, &value) == 1 && value == 0x00ff, "control write cannot remap slot 0");
    clear_stop(m);
    tick = m->tick;
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 1) == 1, "slot 1 page write succeeds");
    CHECK(m->tick == tick + 4u * GW_CPU_DIVIDER, "page write charges four clocks");
    CHECK(m->mapper_bank[1] == 1, "slot 1 selects the written page");
    CHECK(gw_bus_read(m, 0x000000, 2, &value) == 1 && value == 0x00ff, "page write cannot remap slot 0");
    gw_destroy(m);
}

static void page_register_decode(void)
{
    gw_machine *m = load_sega(0x400000);
    uint32_t value = 0;

    /* Each odd register 0xa130f3..0xa130ff selects its own slot 1..7. */
    for (uint32_t slot = 1; slot < GW_MAPPER_SLOTS; ++slot) {
        uint32_t reg = MAPPER_REG_BASE + 2u * slot;
        clear_stop(m);
        CHECK(gw_bus_write(m, reg, 1, slot) == 1, "page register write succeeds");
        CHECK(m->mapper_bank[slot] == slot, "page register selects its slot");
        CHECK(gw_bus_read(m, slot * MAPPER_PAGE, 1, &value) == 1 &&
              value == (uint32_t)(0x80u + slot), "selected page is visible at the slot start");
        /* Values 0..0x3f are accepted and masked by page_count-1 (7 here). */
        clear_stop(m);
        CHECK(gw_bus_write(m, reg, 1, 0x3f) == 1 && m->mapper_bank[slot] == 7,
              "six-bit value is masked by the page count");
        CHECK(gw_bus_read(m, slot * MAPPER_PAGE, 1, &value) == 1 && value == 0x87,
              "masked page 7 is visible");
    }

    /* Values 0x40..0xff stop unsupported, charge nothing and keep the page. */
    {
        static const uint32_t bad_values[] = {0x40, 0xff};
        for (unsigned i = 0; i < sizeof(bad_values) / sizeof(bad_values[0]); ++i) {
            uint64_t tick;
            clear_stop(m);
            CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 3) == 1, "select page 3 before rejection");
            tick = m->tick;
            CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, bad_values[i]) == 0, "out-of-range page rejected");
            CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
                  m->cpu.fault_address == MAPPER_REG_BASE + 2, "rejection is a typed unsupported address");
            CHECK(m->tick == tick, "rejected page write charges nothing");
            CHECK(m->mapper_bank[1] == 3, "rejected page write keeps the previous page");
        }
    }

    /* Word, long, even-address and read accesses fail closed. */
    {
        static const struct { uint32_t address; unsigned size; } bad[] = {
            {MAPPER_REG_BASE + 2, 2}, {MAPPER_REG_BASE + 2, 4},
            {MAPPER_REG_BASE + 1, 1} /* even 0xa130f2 */
        };
        for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            clear_stop(m);
            CHECK(gw_bus_write(m, bad[i].address, bad[i].size, 0) == 0,
                  "non-byte or even page-register write fails closed");
            CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "write rejection is typed");
        }
        clear_stop(m);
        CHECK(gw_bus_read(m, MAPPER_REG_BASE + 2, 1, &value) == 0, "page-register read fails closed");
        CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "read rejection is typed");
    }
    gw_destroy(m);
}

static void translation_and_span(void)
{
    gw_machine *m = load_sega(0x400000);
    uint32_t value = 0;
    uint8_t peek[8];

    /* A word whose two bytes are in one slot is two big-endian bytes. */
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 1) == 1, "select page 1 in slot 1");
    CHECK(gw_bus_read(m, 0x080000, 2, &value) == 1 && value == 0x8141,
          "word serves two big-endian bytes from the selected page");
    CHECK(gw_bus_read(m, 0x000000, 2, &value) == 1 && value == 0x00ff,
          "slot 0 remains page 0 after translation");

    /* Below the window, the diagnostic copy translates mapper addresses. */
    CHECK(gw_peek_memory(m, 0x080000, peek, sizeof(peek)) == GW_OK && peek[0] == 0x81 && peek[1] == 0x41,
          "peek translates a mapper address");
    memset(peek, 0xa5, sizeof(peek));
    CHECK(gw_peek_memory(m, 0x07FFFC, peek, 8) == GW_ERROR_ARGUMENT,
          "peek rejects a span crossing a slot boundary");
    for (size_t i = 0; i < sizeof(peek); ++i) CHECK(peek[i] == 0xa5, "rejected peek leaves output unchanged");

    /* Outside the mapper window the cartridge is not mapped. */
    clear_stop(m);
    CHECK(gw_bus_read(m, 0x400000, 1, &value) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS, "read at 0x400000 stops unsupported");
    gw_destroy(m);
}

/* VDP control-port helpers: register writes and a two-word command. */
static void vdp_reg(gw_machine *m, unsigned reg, uint8_t value)
{
    CHECK(gw_bus_write(m, UINT32_C(0x00c00004), 2,
                       UINT32_C(0x8000) | ((uint32_t)reg << 8) | value) == 1,
          "VDP register write succeeds");
}

static void vdp_command(gw_machine *m, uint16_t first, uint16_t second)
{
    CHECK(gw_bus_write(m, UINT32_C(0x00c00004), 2, first) == 1, "VDP command first word");
    CHECK(gw_bus_write(m, UINT32_C(0x00c00004), 2, second) == 1, "VDP command second word");
}

/* Arm a 68000-to-VRAM DMA of `words` from the 23-bit word source `source`
 * (byte address = source << 1) into VRAM offset `dest`, then run the command.
 * Register 23 carries DMD = 00 (68k-to-VDP) and the source high bits. */
static void vdp_dma_from_rom(gw_machine *m, uint32_t source, uint16_t words,
                             uint16_t dest, uint16_t increment)
{
    vdp_reg(m, 1, 0x14); /* M1, Mode 5, display off. */
    vdp_reg(m, 15, (uint8_t)increment);
    vdp_reg(m, 19, (uint8_t)(words & 0xffu));
    vdp_reg(m, 20, (uint8_t)(words >> 8));
    vdp_reg(m, 21, (uint8_t)(source & 0xffu));
    vdp_reg(m, 22, (uint8_t)((source >> 8) & 0xffu));
    vdp_reg(m, 23, (uint8_t)((source >> 16) & 0x7fu));
    vdp_command(m, (uint16_t)(UINT32_C(0x4000) | (dest & 0x3fffu)),
                (uint16_t)(0x80u | ((dest >> 14) & 3u)));
}

/* CR-01 regression: the 68k-to-VDP DMA source read honors the mapper bank
 * table. It must fetch the selected page (not the untranslated logical address)
 * and must never index past the loaded ROM. */
static void vdp_dma_reads_selected_page(void)
{
    gw_machine *m;

    /* Two-page 1 MiB image. Slot 4 defaults to page 0, so logical 0x200000 is
     * a banked read: the translated word is page 0's reset SSP (0x00ff). An
     * untranslated peek would index m->rom[0x200000], one page past the ROM. */
    synth_pages(0x100000);
    m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, rom_pages, 0x100000) == GW_OK, "load 1 MiB DMA mapper ROM");
    CHECK(m->mapper_bank[4] == 0, "1 MiB default slot 4 is page 0");
    clear_stop(m);
    vdp_dma_from_rom(m, UINT32_C(0x100000), 1, 0, 2);
    CHECK(m->vdp.vram[0] == 0x00 && m->vdp.vram[1] == 0xff,
          "1 MiB DMA from logical 0x200000 serves page 0 without an out-of-bounds read");
    gw_destroy(m);

    /* Two-page 1 MiB image with slot 1 explicitly on page 0: logical 0x080100
     * must yield page 0's +0x100 marker (0xa0, 0x50), not page 1's (0xa1, 0x51). */
    synth_pages(0x100000);
    m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, rom_pages, 0x100000) == GW_OK, "load 1 MiB selected-page DMA ROM");
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 0) == 1 && m->mapper_bank[1] == 0,
          "select page 0 in slot 1 for DMA");
    vdp_dma_from_rom(m, UINT32_C(0x040080), 1, 0, 2);
    CHECK(m->vdp.vram[0] == 0xa0 && m->vdp.vram[1] == 0x50,
          "DMA reads the page selected in slot 1");
    gw_destroy(m);

    /* Same slot now on page 1: the transferred word follows the bank table. */
    synth_pages(0x100000);
    m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, rom_pages, 0x100000) == GW_OK, "reload 1 MiB selected-page DMA ROM");
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 1) == 1 && m->mapper_bank[1] == 1,
          "select page 1 in slot 1 for DMA");
    vdp_dma_from_rom(m, UINT32_C(0x040080), 1, 0, 2);
    CHECK(m->vdp.vram[0] == 0xa1 && m->vdp.vram[1] == 0x51,
          "DMA follows a page change in slot 1");
    gw_destroy(m);
}

static void page_predicate_negative_control(void)
{
    gw_machine *m = load_sega(0x400000);
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 1) == 1, "select page 1 in slot 1");
    CHECK(page_of(m, 0x080000) == 1, "negative control baseline: slot 1 is page 1");
    /* Deliberately wrong expectation: the predicate must report false. */
    CHECK(page_of(m, 0x080000) != 0, "negative control: slot 1 is not page 0");
    CHECK(page_of(m, 0x100000) != 1, "negative control: slot 2 is not page 1");
    puts("negative control (slot/page): PASS");
    gw_destroy(m);
}

static void digest_extension(void)
{
#ifdef GW_TEST_HOOKS
    gw_machine *a = create_profile(GW_MAPPER_PROFILE_NONE);
    gw_machine *b = create_profile(GW_MAPPER_PROFILE_NONE);
    gw_machine *c = load_sega(0x400000);
    gw_machine *d = load_sega(0x400000);
    uint64_t none_digest;

    CHECK(gw_load_rom(a, synth_rom(2048), 2048) == GW_OK, "load NONE a");
    CHECK(gw_load_rom(b, synth_rom(2048), 2048) == GW_OK, "load NONE b");
    none_digest = gw_test_state_digest(a);
    b->mapper_bank[3] = 5; b->mapper_bank[7] = 1;
    b->mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
    CHECK(gw_test_state_digest(b) != none_digest,
          "mapper fields affect the digest only through the profile extension");

    CHECK(gw_test_state_digest(c) == gw_test_state_digest(d), "identical mapper state has one digest");
    d->mapper_bank[5] ^= 1u;
    CHECK(gw_test_state_digest(c) != gw_test_state_digest(d), "one-byte bank difference splits the digest");
    gw_destroy(a); gw_destroy(b); gw_destroy(c); gw_destroy(d);
#else
    (void)rom4;
#endif
}

/* Task 1: rejection matrix. Unsupported profiles, sizes and reset vectors must
 * return a precise typed status and never expose or mutate a partial machine. */
static void rejection_matrix(void)
{
    gw_machine *m;
    gw_machine *out;
    gw_config c;

    /* Unknown mapper profiles never yield a machine and leave *out alone. */
    {
        static const uint32_t profiles[] = {2u, UINT32_C(0xFFFFFFFF)};
        for (unsigned i = 0; i < sizeof(profiles) / sizeof(profiles[0]); ++i) {
            memset(&c, 0, sizeof(c));
            c.struct_size = sizeof(c);
            c.version = GW_API_VERSION;
            c.profile = GW_PROFILE_VA3_NTSC_U;
            c.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
            c.mapper_profile = profiles[i];
            out = NULL;
            CHECK(gw_create(&c, &out) == GW_ERROR_PROFILE && out == NULL,
                  "unknown mapper profile rejected with *out NULL");
            out = (gw_machine *)(uintptr_t)0x1;
            CHECK(gw_create(&c, &out) == GW_ERROR_PROFILE &&
                  out == (gw_machine *)(uintptr_t)0x1,
                  "unknown mapper profile leaves *out unchanged");
        }
    }

    /* A non-VA3 region is rejected even when the mapper profile is valid; the
     * region is never inferred from ROM bytes. */
    memset(&c, 0, sizeof(c));
    c.struct_size = sizeof(c);
    c.version = GW_API_VERSION;
    c.profile = 2;
    c.reset_policy = GW_RESET_DETERMINISTIC_ZERO;
    c.mapper_profile = GW_MAPPER_PROFILE_SEGA_512K_8BANK;
    out = NULL;
    CHECK(gw_create(&c, &out) == GW_ERROR_PROFILE && out == NULL,
          "non-VA3 region rejected with a valid mapper profile");

    synth_rom(GW_MAPPER_WINDOW_SIZE);

    /* Sega mapper rejects every non-power-of-two, sub-1-MiB or over-4-MiB size. */
    {
        static const size_t sizes[] = {0x80000u, 0x180000u, 0x300000u, 0x400002u, 0x100001u};
        for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
            m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
            CHECK(gw_load_rom(m, rom4, sizes[i]) == GW_ERROR_ROM,
                  "mapper rejects an unsupported size");
            check_unloaded_zero_bank(m);
            gw_destroy(m);
        }
    }

    /* Exactly 1, 2 and 4 MiB load when their vectors are valid. */
    {
        static const size_t sizes[] = {0x100000u, 0x200000u, 0x400000u};
        for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
            synth_rom(sizes[i]);
            m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
            CHECK(gw_load_rom(m, rom4, sizes[i]) == GW_OK, "mapper accepts a supported size");
            gw_destroy(m);
        }
    }

    /* Invalid reset vectors on a supported size are rejected before allocation. */
    {
        static const struct { size_t offset; uint32_t value; } bad[] = {
            {0, UINT32_C(0x00ffff01)},  /* odd SSP */
            {0, UINT32_C(0x00100000)},  /* SSP outside work RAM */
            {4, UINT32_C(0x00000201)},  /* odd reset PC */
            {4, UINT32_C(0x00000100)},  /* PC below 512 */
            {4, UINT32_C(0x00100000)}   /* PC beyond size-2 */
        };
        uint8_t vectors[8];
        synth_rom(0x100000);
        memcpy(vectors, rom4, sizeof(vectors));
        for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            memcpy(rom4, vectors, sizeof(vectors));
            put32(rom4 + bad[i].offset, bad[i].value);
            m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
            CHECK(gw_load_rom(m, rom4, 0x100000) == GW_ERROR_ROM,
                  "mapper rejects an invalid reset vector");
            check_unloaded_zero_bank(m);
            gw_destroy(m);
        }
        memcpy(rom4, vectors, sizeof(vectors));
    }

    /* NONE keeps the existing even-size 514..4 MiB rule. */
    {
        static const size_t bad_sizes[] = {512u, 4194306u};
        synth_rom(GW_MAPPER_WINDOW_SIZE);
        m = create_profile(GW_MAPPER_PROFILE_NONE);
        CHECK(gw_load_rom(m, rom4, 514) == GW_OK, "NONE accepts a 514-byte ROM");
        gw_destroy(m);
        m = create_profile(GW_MAPPER_PROFILE_NONE);
        CHECK(gw_load_rom(m, rom4, GW_MAPPER_WINDOW_SIZE) == GW_OK, "NONE accepts a 4 MiB ROM");
        gw_destroy(m);
        for (unsigned i = 0; i < sizeof(bad_sizes) / sizeof(bad_sizes[0]); ++i) {
            m = create_profile(GW_MAPPER_PROFILE_NONE);
            CHECK(gw_load_rom(m, rom4, bad_sizes[i]) == GW_ERROR_ROM,
                  "NONE rejects an out-of-range size");
            check_unloaded_zero_bank(m);
            gw_destroy(m);
        }
    }

    /* A NONE machine decodes no page register: byte writes to any odd selector
     * stop typed without charging clocks and mutate nothing. The general state
     * digest is unsuitable here because bus.c records fault_address in it. */
    {
        uint8_t linear[2048];
        uint64_t tick;
        size_t prior_size;
        uint64_t prior_digest;
        uint8_t prior_save[GW_SAVE_SIZE_8K];
        uint8_t prior_enabled;
        uint8_t prior_bank[GW_MAPPER_SLOTS];
        uint16_t prior_cram[64];
        rom_init(linear, sizeof(linear));
        m = create_profile(GW_MAPPER_PROFILE_NONE);
        CHECK(gw_load_rom(m, linear, sizeof(linear)) == GW_OK, "load NONE machine");
        prior_size = m->rom_size;
        prior_digest = m->rom_digest;
        memcpy(prior_save, m->save, sizeof(prior_save));
        prior_enabled = m->save_enabled;
        memcpy(prior_bank, m->mapper_bank, sizeof(prior_bank));
        memcpy(prior_cram, m->vdp.cram, sizeof(prior_cram));
        for (uint32_t reg = UINT32_C(0xa130f3); reg <= UINT32_C(0xa130ff); reg += 2u) {
            clear_stop(m);
            tick = m->tick;
            CHECK(gw_bus_write(m, reg, 1, 1) == 0, "NONE page register write fails closed");
            CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
                  m->cpu.fault_address == reg, "NONE page register write is a typed unsupported address");
            CHECK(m->tick == tick, "NONE page register write charges no clocks");
        }
        CHECK(m->rom_size == prior_size && m->rom_digest == prior_digest,
              "NONE rejections keep the ROM size and digest");
        CHECK(memcmp(m->save, prior_save, sizeof(prior_save)) == 0,
              "NONE rejections keep the save bytes");
        CHECK(m->save_enabled == prior_enabled, "NONE rejections keep the save latch");
        CHECK(memcmp(m->mapper_bank, prior_bank, sizeof(prior_bank)) == 0,
              "NONE rejections keep the bank table");
        CHECK(memcmp(m->vdp.cram, prior_cram, sizeof(prior_cram)) == 0,
              "NONE rejections keep VDP CRAM");
        gw_destroy(m);
    }
}

/* Task 1: a failed mapper replacement is byte-identical. Snapshot ROM size,
 * digest, save bytes, latch and all eight bank bytes, then attempt each invalid
 * size and vector and compare every field. */
static void atomic_replacement(void)
{
    static const size_t bad_sizes[] = {0x80000u, 0x180000u, 0x300000u, 0x400002u, 0x100001u};
    static const struct { size_t offset; uint32_t value; } bad_vectors[] = {
        {0, UINT32_C(0x00ffff01)}, {0, UINT32_C(0x00100000)},
        {4, UINT32_C(0x00000201)}, {4, UINT32_C(0x00000100)}, {4, UINT32_C(0x00100000)}
    };
    gw_machine *m;
    size_t prior_size;
    uint64_t prior_digest;
    uint8_t prior_save[GW_SAVE_SIZE_8K];
    uint8_t prior_enabled;
    uint8_t prior_bank[GW_MAPPER_SLOTS];
    uint8_t vectors[8];

    synth_rom(0x100000);
    m = create_mapper_save();
    CHECK(gw_load_rom(m, rom4, 0x100000) == GW_OK, "load mapper+save 1 MiB ROM");
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1 && m->save_enabled,
          "enable SRAM before the failure matrix");
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 1, 0xab) == 1 && m->save[0] == 0xab,
          "seed a save byte before the failure matrix");
    clear_stop(m);
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f3), 1, 1) == 1 && m->mapper_bank[1] == 1,
          "select a nonzero page before the failure matrix");

    prior_size = m->rom_size;
    prior_digest = m->rom_digest;
    memcpy(prior_save, m->save, sizeof(prior_save));
    prior_enabled = m->save_enabled;
    memcpy(prior_bank, m->mapper_bank, sizeof(prior_bank));
    memcpy(vectors, rom4, sizeof(vectors));

    for (unsigned i = 0; i < sizeof(bad_sizes) / sizeof(bad_sizes[0]); ++i) {
        CHECK(gw_load_rom(m, rom4, bad_sizes[i]) == GW_ERROR_ROM,
              "replacement rejects an unsupported size");
        CHECK(m->rom_size == prior_size && m->rom_digest == prior_digest &&
              m->save_enabled == prior_enabled &&
              memcmp(m->save, prior_save, sizeof(prior_save)) == 0 &&
              memcmp(m->mapper_bank, prior_bank, sizeof(prior_bank)) == 0,
              "failed size replacement is byte-identical");
    }
    for (unsigned i = 0; i < sizeof(bad_vectors) / sizeof(bad_vectors[0]); ++i) {
        memcpy(rom4, vectors, sizeof(vectors));
        put32(rom4 + bad_vectors[i].offset, bad_vectors[i].value);
        CHECK(gw_load_rom(m, rom4, 0x100000) == GW_ERROR_ROM,
              "replacement rejects an invalid vector");
        CHECK(m->rom_size == prior_size && m->rom_digest == prior_digest &&
              m->save_enabled == prior_enabled &&
              memcmp(m->save, prior_save, sizeof(prior_save)) == 0 &&
              memcmp(m->mapper_bank, prior_bank, sizeof(prior_bank)) == 0,
              "failed vector replacement is byte-identical");
    }
    memcpy(rom4, vectors, sizeof(vectors));
    gw_destroy(m);
}

/* Task 2: slot boundaries, page masking and register widths on a 2 MiB
 * synthetic ROM, plus the 1 MiB two-page alias matrix. */
static void boundary_and_masking(void)
{
    gw_machine *m;
    uint32_t value = 0;
    uint64_t tick;

    synth_pages(0x200000);
    m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, rom_pages, 0x200000) == GW_OK, "load 2 MiB synthetic ROM");

    /* Slot-0/slot-1 boundary bytes do not alias. */
    clear_stop(m);
    CHECK(gw_bus_read(m, UINT32_C(0x07fffe), 1, &value) == 1 && value == 0xc0,
          "slot 0 penultimate byte is page 0");
    CHECK(gw_bus_read(m, UINT32_C(0x07ffff), 1, &value) == 1 && value == 0xd0,
          "slot 0 last byte is page 0");
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 1) == 1, "select slot 1 page 1");
    CHECK(gw_bus_read(m, UINT32_C(0x080000), 1, &value) == 1 && value == 0xa1,
          "slot 1 first byte is the selected page");
    CHECK(gw_bus_read(m, UINT32_C(0x080100), 1, &value) == 1 && value == 0xa1,
          "slot 1 +0x100 marker is the selected page");

    /* Slot 7 still translates at 0x3FFFFF; 0x400000 leaves the window. */
    clear_stop(m);
    CHECK(gw_bus_write(m, UINT32_C(0x00a130ff), 1, 3) == 1, "select slot 7 page 3");
    CHECK(gw_bus_read(m, UINT32_C(0x3ffffe), 1, &value) == 1 && value == 0xc3,
          "slot 7 penultimate byte is page 3");
    CHECK(gw_bus_read(m, UINT32_C(0x3fffff), 1, &value) == 1 && value == 0xd3,
          "slot 7 last byte is page 3");
    clear_stop(m);
    CHECK(gw_bus_read(m, UINT32_C(0x400000), 1, &value) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "0x400000 leaves the mapper window");

    /* Every slot 1-7 selects each of the four pages with an exact marker. */
    for (uint32_t slot = 1; slot < GW_MAPPER_SLOTS; ++slot) {
        uint32_t reg = MAPPER_REG_BASE + 2u * slot;
        for (uint32_t page = 0; page < 4u; ++page) {
            clear_stop(m);
            CHECK(gw_bus_write(m, reg, 1, page) == 1, "page register write succeeds");
            CHECK(m->mapper_bank[slot] == page, "page register stores the masked page");
            CHECK(gw_bus_read(m, slot * MAPPER_PAGE + PAGE_MARK_OFFSET, 1, &value) == 1 &&
                  value == 0xa0u + page, "selected page marker is visible");
            if (page > 0) {
                CHECK(gw_bus_read(m, slot * MAPPER_PAGE, 1, &value) == 1 &&
                      value == 0xa0u + page, "selected page start marker is visible");
            } else {
                CHECK(gw_bus_read(m, slot * MAPPER_PAGE, 1, &value) == 1 && value == 0x00,
                      "page 0 slot start is the reset SSP byte");
            }
        }
    }
    gw_destroy(m);

    /* Masking on a 1 MiB two-page ROM: pages 2 and 3 alias 0 and 1, 0x3f is
     * accepted and masked, 0x40 stops typed and keeps the previous page. */
    synth_pages(0x100000);
    m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, rom_pages, 0x100000) == GW_OK, "load 1 MiB two-page ROM");
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 2) == 1 && m->mapper_bank[1] == 0,
          "page 2 masks to page 0");
    CHECK(gw_bus_read(m, UINT32_C(0x080100), 1, &value) == 1 && value == 0xa0,
          "masked page 0 marker is visible");
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 3) == 1 && m->mapper_bank[1] == 1,
          "page 3 masks to page 1");
    CHECK(gw_bus_read(m, UINT32_C(0x080100), 1, &value) == 1 && value == 0xa1,
          "masked page 1 marker is visible");
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 0x3f) == 1 && m->mapper_bank[1] == 1,
          "0x3f is accepted and masked to page 1");
    clear_stop(m);
    tick = m->tick;
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 0x40) == 0 &&
          m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
          m->cpu.fault_address == MAPPER_REG_BASE + 2 &&
          m->tick == tick && m->mapper_bank[1] == 1,
          "0x40 stops typed, charges nothing and keeps the page");

    /* Word, long and even-alias writes and reads fail closed and keep the page. */
    {
        static const struct { uint32_t address; unsigned size; } bad[] = {
            {MAPPER_REG_BASE + 2, 2}, {MAPPER_REG_BASE + 2, 4},
            {MAPPER_REG_BASE + 1, 1} /* even 0xa130f2 */
        };
        for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            clear_stop(m);
            tick = m->tick;
            CHECK(gw_bus_write(m, bad[i].address, bad[i].size, 0) == 0,
                  "non-byte or even page-register write fails closed");
            CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS &&
                  m->tick == tick && m->mapper_bank[1] == 1,
                  "rejected page-register write keeps the page and charges nothing");
        }
        clear_stop(m);
        CHECK(gw_bus_read(m, MAPPER_REG_BASE + 2, 1, &value) == 0 &&
              m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
              "page-register read fails closed");
    }
    gw_destroy(m);
}

/* Task 2: the mapper and Phase 10 SRAM profiles compose. The exact 8 KiB save
 * window wins only at 0x200000..0x201fff; the rest of slot 4 shows the selected
 * page, and disabling SRAM restores the mapped page immediately. */
static void sram_composition(void)
{
    gw_machine *m;
    uint32_t value = 0;

    synth_pages(0x200000);
    m = create_mapper_save();
    CHECK(gw_load_rom(m, rom_pages, 0x200000) == GW_OK, "load mapper+save 2 MiB ROM");
    clear_stop(m);
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f9), 1, 1) == 1 && m->mapper_bank[4] == 1,
          "select slot 4 page 1");
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 1) == 1 && m->save_enabled,
          "enable SRAM");
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 1, &value) == 1 && value == 0,
          "window start reads the zero save buffer");
    CHECK(gw_bus_write(m, UINT32_C(0x00200000), 1, 0x5a) == 1 && m->save[0] == 0x5a,
          "window start writes the save buffer");
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 1, &value) == 1 && value == 0x5a,
          "window start reads the save byte");
    CHECK(gw_bus_write(m, UINT32_C(0x00201fff), 1, 0x7e) == 1 && m->save[0x1fff] == 0x7e,
          "window last byte writes the save buffer");
    CHECK(gw_bus_read(m, UINT32_C(0x00201fff), 1, &value) == 1 && value == 0x7e,
          "window last byte reads the save buffer");
    CHECK(gw_bus_read(m, UINT32_C(0x00202000), 1, &value) == 1 && value == 0xb1,
          "outside the 8 KiB window shows slot 4 page 1");
    CHECK(gw_bus_write(m, UINT32_C(0x00a130f1), 1, 0) == 1 && !m->save_enabled,
          "disable SRAM");
    CHECK(gw_bus_read(m, UINT32_C(0x00200000), 1, &value) == 1 && value == 0xa1,
          "disable restores the mapped slot 4 page at 0x200000");
    CHECK(gw_bus_read(m, UINT32_C(0x00202000), 1, &value) == 1 && value == 0xb1,
          "outside the window still shows slot 4 page 1");
    gw_destroy(m);
}

/* Task 2: load, cold init, console reset, a scheduled reset event and a failed
 * replacement each have a documented effect on the bank table. */
static void lifecycle(void)
{
    gw_machine *m;
    gw_event event;

    synth_pages(0x200000);
    m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, rom_pages, 0x200000) == GW_OK, "load lifecycle ROM");
    for (uint32_t i = 0; i < GW_MAPPER_SLOTS; ++i)
        CHECK(m->mapper_bank[i] == (uint8_t)(i & 3u), "load sets consecutive masked pages");
    CHECK(m->mapper_bank[0] == 0, "load keeps slot 0 on page 0");

    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 2) == 1 && m->mapper_bank[1] == 2,
          "select page 2 in slot 1");
    CHECK(gw_cold_init(m) == GW_OK && m->mapper_bank[1] == 1,
          "cold init restores the default latch");
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 2) == 1 && m->mapper_bank[1] == 2,
          "select page 2 again");
    CHECK(gw_console_reset(m) == GW_OK && m->mapper_bank[1] == 2,
          "console reset preserves the bank table");

    memset(&event, 0, sizeof(event));
    event.struct_size = sizeof(event);
    event.version = GW_API_VERSION;
    event.type = GW_EVENT_CONSOLE_RESET;
    event.tick = m->tick + UINT64_C(1000);
    CHECK(gw_schedule_event(m, &event) == GW_OK, "schedule a console reset event");
    (void)run(m, m->tick + UINT64_C(2000));
    CHECK(m->mapper_bank[1] == 2, "a scheduled reset preserves the bank table");

    CHECK(gw_load_rom(m, rom_pages, 0x80000) == GW_ERROR_ROM &&
          m->mapper_bank[1] == 2 && m->rom_size == 0x200000,
          "failed replacement preserves the bank table and ROM");
    gw_destroy(m);
}

/* Task 2: the mapper digest extension is active only for the mapper profile. */
static void mapper_digest(void)
{
#ifdef GW_TEST_HOOKS
    gw_machine *a;
    gw_machine *b;
    gw_machine *n1;
    gw_machine *n2;
    uint8_t linear[2048];

    synth_pages(0x200000);
    a = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    b = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(a, rom_pages, 0x200000) == GW_OK, "load digest machine a");
    CHECK(gw_load_rom(b, rom_pages, 0x200000) == GW_OK, "load digest machine b");
    CHECK(gw_test_state_digest(a) == gw_test_state_digest(b),
          "identical mapper state has one digest");
    clear_stop(a);
    CHECK(gw_bus_write(a, MAPPER_REG_BASE + 2, 1, 2) == 1, "change a page for the digest");
    CHECK(gw_test_state_digest(a) != gw_test_state_digest(b),
          "a page register change splits the mapper digest");

    rom_init(linear, sizeof(linear));
    n1 = create_profile(GW_MAPPER_PROFILE_NONE);
    n2 = create_profile(GW_MAPPER_PROFILE_NONE);
    CHECK(gw_load_rom(n1, linear, sizeof(linear)) == GW_OK, "load NONE digest machine 1");
    CHECK(gw_load_rom(n2, linear, sizeof(linear)) == GW_OK, "load NONE digest machine 2");
    n1->mapper_bank[1] = 5; n1->mapper_bank[7] = 1;
    n2->mapper_bank[1] = 2; n2->mapper_bank[7] = 6;
    CHECK(gw_test_state_digest(n1) == gw_test_state_digest(n2),
          "NONE digest ignores the mapper bank bytes");
    gw_destroy(a); gw_destroy(b); gw_destroy(n1); gw_destroy(n2);
#endif
}

/* Task 2: the Z80 nine-bit physical bank path stays independent of mapper_bank. */
static void z80_independence(void)
{
    gw_machine *m;
    uint8_t before = 0, after = 0, again = 0;

    synth_pages(0x200000);
    m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, rom_pages, 0x200000) == GW_OK, "load Z80 independence ROM");
    m->z80.bank = 1;
    CHECK(gw_z80_mem_read(m, UINT16_C(0x8000), &before, 0, 0) == 1,
          "Z80 read before the mapper change");
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 3) == 1, "change mapper slot 1");
    m->z80.bank = 1;
    CHECK(gw_z80_mem_read(m, UINT16_C(0x8000), &after, 0, 0) == 1,
          "Z80 read after the mapper change");
    CHECK(before == after && before == 0x77,
          "Z80 physical bank path is independent of mapper_bank");
    m->mapper_bank[1] = 2;
    m->mapper_bank[5] = 7;
    m->z80.bank = 1;
    CHECK(gw_z80_mem_read(m, UINT16_C(0x8000), &again, 0, 0) == 1 && again == before,
          "direct bank-table edits do not affect the Z80 physical read");
    gw_destroy(m);
}

/* Task 2: the slot-page predicate used by the negative control. The negative
 * control deliberately claims a wrong page and proves the assertion can fail. */
static int slot_page_predicate(const gw_machine *m, uint32_t slot, uint32_t expected)
{
    return slot < GW_MAPPER_SLOTS && m->mapper_bank[slot] == expected;
}

static void wrong_bank_negative_control(void)
{
    gw_machine *m;

    synth_pages(0x200000);
    m = create_profile(GW_MAPPER_PROFILE_SEGA_512K_8BANK);
    CHECK(gw_load_rom(m, rom_pages, 0x200000) == GW_OK, "load negative-control ROM");
    clear_stop(m);
    CHECK(gw_bus_write(m, MAPPER_REG_BASE + 2, 1, 1) == 1, "select slot 1 page 1");
    CHECK(slot_page_predicate(m, 1, 1), "negative control baseline: slot 1 is page 1");
    CHECK(!slot_page_predicate(m, 1, 3), "negative control: slot 1 is not page 3");
    CHECK(slot_page_predicate(m, 3, 3), "negative control baseline: slot 3 is page 3");
    CHECK(!slot_page_predicate(m, 3, 1), "negative control: slot 3 is not page 1");
    puts("negative control (mapper bank): PASS");
    gw_destroy(m);
}

int main(void)
{
    api_version_and_profile();
    load_size_rules();
    bank_table_and_slot_zero();
    page_register_decode();
    translation_and_span();
    vdp_dma_reads_selected_page();
    page_predicate_negative_control();
    digest_extension();
    rejection_matrix();
    atomic_replacement();
    boundary_and_masking();
    sram_composition();
    lifecycle();
    mapper_digest();
    z80_independence();
    wrong_bank_negative_control();
    puts("mapper_contract: PASS");
    return 0;
}
