/* SPDX-License-Identifier: MIT
 * Original Genewhip triage sprite-visible fixture (plan GW-17-02). Documented
 * rule (OC-1): H40 display; sprite table at VRAM 0x1000 (register 5 = 0x08);
 * two linked 8x8 sprites, entry 0's link byte 1 and entry 1's link byte 0 (the
 * list terminator, not a cyclic link back to entry 0), at screen (64,64) and
 * (96,64); each has size byte 0 (one 8x8 cell) and pattern word 0x2001 =
 * palette line 1 (bits 14-13 = 01), tile 1. Palette line 1 colour 1 is CRAM
 * index 17, populated nonzero here, so the sprite's nonzero tile colour samples
 * a real entry. Plane A row 0 is tile 1, palette line 0, colour 1 (CRAM 1).
 * X and Y are 9/10-bit fields offset by 128, so 192 is screen 64.
 *
 * Source-derived expected counter tuple, from the documented sprite format and
 * the H40 limits, never from emulator output:
 *   sprite_visited        = 2 entries * 224 enabled lines = 448
 *   sprite_drawn          = 2 sprites * 8 lines = 16 (the check requires >= 2)
 *   sprite_clipped        = 0
 *   sprite_overflow_lines = 0
 *   sprite_pixels         = 2 * 8 * 8 = 128 (> 0)
 *   plane_a_pixels        > 0
 *   CRAM entries 16..63   not all zero
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP SPR VISIBLE"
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
        move.l  #0xc0220000,0x00c00004  /* CRAM write, address 0x22 (entry 17) */
        move.w  #0x00e0,0x00c00000      /* entry 17: green, sprite palette 1 */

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
        move.w  #0x00c0,0x00c00000      /* entry 0 X: screen column 64 */
        move.w  #0x00c0,0x00c00000      /* entry 1 Y: screen line 64 */
        move.w  #0x0000,0x00c00000      /* size 8x8, link 0 terminates */
        move.w  #0x2001,0x00c00000      /* palette line 1, tile 1 */
        move.w  #0x00e0,0x00c00000      /* entry 1 X: screen column 96 */

        move.w  #0x8144,0x00c00004      /* register 1: Mode 5, display on */

done:   bra.s   done
