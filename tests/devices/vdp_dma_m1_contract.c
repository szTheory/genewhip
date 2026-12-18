/* SPDX-License-Identifier: MIT
 * Genewhip contract for CD5 control-port commands while register 1 M1 (DMA enable) is
 * clear (alisia-vdp-control-latch). Hardware updates the command and address registers
 * and starts no transfer; a game can therefore issue a DMA-flagged command twice, once
 * with M1 set to move data and once with M1 clear to leave the VDP pointed at the
 * destination (Charles MacDonald genvdp.txt; SpritesMind VDP internals t=1291; Genesis
 * Plus GX vdp_68k_ctrl_w updates addr/code before gating DMA on reg[1] & 0x10 and uses
 * code & 0x0F for data-port access). Genewhip used to stop fail-closed on that legal
 * idiom. The negative controls pin the still-fail-closed M1-set cases.
 *
 * Hooks-gated; the CMake registration skips this test when hooks are off.
 */
#include "devrom.h"

#ifndef GW_TEST_HOOKS
int main(void) { puts("vdp_dma_m1_contract: SKIPPED (hooks off)"); return 0; }
#else
#include "internal.h"

#define CODE_VRAM_WRITE_LOCAL 1u

static void write_word(gw_machine *m, uint32_t address, uint16_t value)
{
    CHECK(gw_bus_write(m, address, 2, value), "word write accepted");
}

static void write_reg(gw_machine *m, unsigned reg, unsigned value)
{
    write_word(m, VDP_CTRL, (uint16_t)(0x8000u | (reg << 8) | value));
}

/* The Alisia Dragoon helper sequence at ROM 0x2AF8: enable DMA, program length and source,
 * run the 448-word VRAM DMA to 0xF800, clear M1, then re-issue the same command as one
 * 32-bit control write so the address/code registers point at the destination again. */
static void m1_clear_command_updates_without_dma(void)
{
    gw_machine *m = machine();
    write_reg(m, 15, 2);        /* auto-increment 2 */
    write_reg(m, 1, 0x34);      /* M1 set, mode 5, display off */
    write_reg(m, 19, 0xc0);     /* length 0x01c0 = 448 words */
    write_reg(m, 20, 0x01);
    write_reg(m, 21, 0xe0);     /* source word address 0x7f83e0 -> RAM 0xFF07C0 */
    write_reg(m, 22, 0x83);
    write_reg(m, 23, 0x7f);     /* source bit 22 set, DMD = 68k-to-VRAM */

    /* First command with M1 set: the transfer runs and the address advances past it. */
    write_word(m, VDP_CTRL, 0x7800);
    write_word(m, VDP_CTRL, 0x0083);
    CHECK(m->cpu.stop_reason == 0, "M1-set VRAM DMA command does not stop");
    CHECK(m->vdp.address == 0xfb80, "the 448-word DMA advanced the address to 0xFB80");
    CHECK(m->vdp.dma.mode == GW_VDP_DMA_IDLE, "the 68k DMA completed");

    write_reg(m, 1, 0x24);      /* M1 clear: the helper disables DMA before re-pointing */

    /* Second command, one 32-bit write: CD5 is present but M1 is clear. */
    CHECK(gw_bus_write(m, VDP_CTRL, 4, UINT32_C(0x78000083)),
          "M1-clear CD5 command is accepted");
    CHECK(m->cpu.stop_reason == 0, "M1-clear CD5 command does not stop");
    CHECK(m->vdp.code == CODE_VRAM_WRITE_LOCAL, "the command updates the access code to VRAM write");
    CHECK(m->vdp.address == 0xf800u, "the command updates the address to 0xF800");
    CHECK(m->vdp.dma.mode == GW_VDP_DMA_IDLE, "no DMA starts while M1 is clear");

    /* The following data-port word must land at the re-pointed VRAM address. */
    write_word(m, VDP_DATA, 0x1234);
    gw_vdp_advance(m, m->tick + GW_FIELD_TICKS);
    CHECK(m->vdp.vram[0xf800] == 0x12 && m->vdp.vram[0xf801] == 0x34,
          "the data word lands at the re-pointed VRAM address");
    CHECK(m->vdp.address == 0xf802u, "the data write applies the register-15 increment");
    gw_destroy(m);
}

/* M1 set still validates the register-23 mode against the command code: a read-direction
 * DMA command stays fail-closed and records the second half of the long write. */
static void m1_set_read_dma_still_stops(void)
{
    gw_machine *m = machine();
    write_reg(m, 15, 2);
    write_reg(m, 1, 0x34);      /* M1 set */
    write_reg(m, 23, 0x40);     /* DMD = 68k-to-VRAM */
    CHECK(gw_bus_write(m, VDP_CTRL, 4, UINT32_C(0x000000a0)) == 0,
          "M1-set read-direction DMA is refused");
    CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "M1-set read-direction DMA records an unsupported-address stop");
    CHECK(m->cpu.fault_address == VDP_CTRL + 2u,
          "the fault address is the second half of the long write");
    gw_destroy(m);
}

/* An undefined access code is still fail-closed even with M1 clear, so the M1 change does
 * not turn every malformed command into a silent no-op. */
static void m1_clear_undefined_code_still_stops(void)
{
    gw_machine *m = machine();
    write_reg(m, 15, 2);
    write_reg(m, 1, 0x24);      /* M1 clear */
    write_word(m, VDP_CTRL, 0x0000);
    CHECK(gw_bus_write(m, VDP_CTRL, 2, 0x0030) == 0,
          "undefined code 0x0C is refused with M1 clear");
    CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "undefined code records an unsupported-address stop");
    gw_destroy(m);
}

/* M1 gates CD5 only: CD4 still updates, so an M1-free copy command keeps its CD4 code
 * instead of collapsing to a VRAM access. CD4-bearing data codes are unmodeled. */
static void m1_clear_copy_code_stays_unmodeled(void)
{
    gw_machine *m = machine();
    write_reg(m, 15, 2);
    write_reg(m, 1, 0x24);      /* M1 clear */
    write_reg(m, 23, 0xc0);     /* DMD = copy */
    write_word(m, VDP_CTRL, 0x0000);
    CHECK(gw_bus_write(m, VDP_CTRL, 2, 0x00c0) == 0,
          "M1-free copy code 0x30 stays fail-closed");
    CHECK(m->cpu.stop_reason == GW_STOP_UNSUPPORTED_ADDRESS,
          "M1-free copy code records an unsupported-address stop");
    gw_destroy(m);
}

int main(void)
{
    m1_clear_command_updates_without_dma();
    m1_set_read_dma_still_stops();
    m1_clear_undefined_code_still_stops();
    m1_clear_copy_code_stays_unmodeled();
    puts("vdp_dma_m1_contract: PASS (M1 gates DMA only; command/address update regardless)");
    return 0;
}
#endif
