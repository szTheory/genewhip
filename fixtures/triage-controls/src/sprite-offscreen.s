/* SPDX-License-Identifier: MIT
 * Original Genewhip triage sprite-offscreen fixture (plan GW-17-02) and the
 * mutual negative control for sprite-visible. Documented rule (OC-1): the same
 * H40 plane A row 0, tile 1, CRAM 1 and linked two-entry 8x8 sprite chain as
 * sprite-visible, but both X words are 0. X is a 9-bit screen-column field
 * offset by 128, so X = 0 places the sprite's left edge at screen column -128,
 * entirely outside the 0..319 H40 active width; the renderer marks each such
 * sprite clipped with no overflow.
 *
 * Source-derived expected counter tuple, from the documented sprite format and
 * horizontal clipping rule, never from emulator output:
 *   sprite_visited        = 2 entries * 224 enabled lines = 448
 *   sprite_drawn          = 0
 *   sprite_clipped        = 2 sprites * 8 lines = 16 (> 0)
 *   sprite_overflow_lines = 0
 *   sprite_pixels         = 0
 *   plane_a_pixels        > 0
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP SPR OFFS"
        .org    0x01f0
        .ascii  "JUE"

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */
        move.w  #0x8f02,0x00c00004      /* register 15: auto-increment 2 */
        move.w  #0x8c81,0x00c00004      /* register 12: H40, RS0 = RS1 */
        move.w  #0x8230,0x00c00004      /* register 2: plane A base 0x30 */
        move.w  #0x8508,0x00c00004      /* register 5: SAT base 0x1000 */
        move.w  #0x8700,0x00c00004      /* register 7: backdrop index 0 */

        move.l  #0xc0000000,0x00c00004  /* CRAM write, address 0 */
        move.w  #0x0000,0x00c00000      /* entry 0: black backdrop */
        move.w  #0x000e,0x00c00000      /* entry 1: red (plane A palette 0) */

        move.l  #0x40200000,0x00c00004  /* VRAM write, tile 1 at 0x0020 */
        moveq   #15,%d1
tile:   move.w  #0x1111,0x00c00000      /* colour 1 in both nibbles */
        dbf     %d1,tile

        move.l  #0x40000003,0x00c00004  /* VRAM write, plane A 0xc000 */
        moveq   #31,%d1
row:    move.w  #0x0001,0x00c00000      /* tile 1, palette line 0 */
        dbf     %d1,row

        move.l  #0x50000000,0x00c00004  /* VRAM write, SAT 0x1000 */
        move.w  #0x00c0,0x00c00000      /* entry 0 Y: screen line 64 */
        move.w  #0x0001,0x00c00000      /* size 8x8, link 1 */
        move.w  #0x2001,0x00c00000      /* palette line 1, tile 1 */
        move.w  #0x0000,0x00c00000      /* entry 0 X: left edge -128 */
        move.w  #0x00c0,0x00c00000      /* entry 1 Y: screen line 64 */
        move.w  #0x0000,0x00c00000      /* size 8x8, link 0 terminates */
        move.w  #0x2001,0x00c00000      /* palette line 1, tile 1 */
        move.w  #0x0000,0x00c00000      /* entry 1 X: left edge -128 */

        move.w  #0x8144,0x00c00004      /* register 1: Mode 5, display on */

done:   bra.s   done
