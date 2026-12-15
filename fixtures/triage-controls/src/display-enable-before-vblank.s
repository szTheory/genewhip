/* SPDX-License-Identifier: MIT
 * Original Genewhip triage display-enable-before-VBlank fixture (plan GW-16-02).
 * Authored 68000 source only: the documented VDP setup with the display off,
 * the VDP vertical interrupt enabled (register 1 = 0x24: Mode 5 plus IE0), then
 * the interrupt mask lowered so the level-6 VINT handler runs during the first
 * VBlank and writes register 1 = 0x64 (Mode 5 plus display on plus IE0).
 *
 * Independent expected value, derived from this authored program and documented
 * VDP behaviour (never from emulator output):
 *   - field 0: 224 display-disabled lines, 0 display-enabled lines, 0 plane-A
 *     pixels and a uniformly black field (the zero hash for its 320x224 or
 *     256x224 XRGB buffer);
 *   - field 1 onward and the newest field at the 300-field bound: 224
 *     display-enabled lines, 0 display-disabled lines, 2560 plane-A pixels
 *     (forty H40 tiles across one tile row, 40 x 8 x 8) and a non-black field
 *     hash.
 * The named transition is display-disabled after field 0 to display-enabled from
 * field 1. There is no title-conditional behaviour and no commercial
 * compatibility claim.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0070
        .long   0x00000340              /* level 4 autovector (HINT): hint below */
        .long   0x00000350              /* level 5: never raised by the VDP: spurious below */
        .long   0x00000360              /* level 6 autovector (VINT): vint below */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP TRIAGE DISP"
        .org    0x01f0
        .ascii  "JUE"

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */
        move.w  #0x8f02,0x00c00004      /* register 15: auto-increment 2 */
        move.w  #0x8c81,0x00c00004      /* register 12: H40 (RS0=1, RS1=0) */
        move.w  #0x8230,0x00c00004      /* register 2: plane A base 0x30 */
        move.w  #0x8700,0x00c00004      /* register 7: backdrop index 0 */
        move.w  #0x9001,0x00c00004      /* register 16: plane A 64 cells wide */

        move.l  #0xc0000000,0x00c00004  /* CRAM write, address 0 */
        move.w  #0x0000,0x00c00000      /* entry 0: black backdrop */
        move.w  #0x000e,0x00c00000      /* entry 1: red */

        move.l  #0x40200000,0x00c00004  /* VRAM write, tile 1 at 0x0020 */
        moveq   #15,%d1
tile:   move.w  #0x1111,0x00c00000      /* colour 1 in both nibbles */
        dbf     %d1,tile

        move.l  #0x40000003,0x00c00004  /* VRAM write, plane A row 0 at 0xc000 */
        moveq   #39,%d1                 /* forty H40 name-table words */
row:    move.w  #0x0001,0x00c00000      /* tile 1, palette line 0 */
        dbf     %d1,row

        move.w  #0x8124,0x00c00004      /* register 1: Mode 5, IE0, display off */

        move.w  #0x2000,%sr             /* accept interrupts */
done:   bra.s   done

        .org    0x0340                  /* handler addresses are fixed: no relocations */
hint:   rte

        .org    0x0350
spurious:
        rte

        .org    0x0360
vint:   move.w  #0x8164,0x00c00004      /* display on, IE0, Mode 5 */
        rte
