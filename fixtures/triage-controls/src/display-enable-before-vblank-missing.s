/* SPDX-License-Identifier: MIT
 * Original Genewhip triage display-enable-before-VBlank defective negative
 * control (plan GW-16-02). This is the identical guest to
 * display-enable-before-vblank.s except that the level-6 VINT handler performs no
 * VDP write and only returns from the exception. Register 1 therefore stays at
 * 0x24 (Mode 5 plus IE0, display off) for the whole run, so every line is the
 * backdrop only.
 *
 * Declared independent expected value (derived from this authored program and
 * documented VDP behaviour, never from emulator output): at the 300-field bound
 * the newest field has 224 display-disabled lines, 0 display-enabled lines, 0
 * plane-A pixels and a uniformly black field hash. The classifier must report
 * display-disabled for this defective control.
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
vint:   rte                             /* defect: the display is never enabled */
