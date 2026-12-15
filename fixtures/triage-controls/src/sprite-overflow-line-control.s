/* SPDX-License-Identifier: MIT
 * Original Genewhip triage sprite-overflow-line-control fixture (plan GW-17-02)
 * and the negative control for sprite-overflow-line. Documented rule (OC-1):
 * the same H40 plane, tile 1, CRAM entries and on-screen X schedule as
 * sprite-overflow-line, but exactly 20 linked 8x8 sprites on screen line 64 at
 * columns 32 + 8*i for i = 0..19. Twenty is the documented H40 per-line entry
 * limit, so no sprite is dropped and no line exceeds the limit. Each sprite is
 * one 8x8 cell (size byte 0) with pattern word 0x2001 = palette line 1, tile 1;
 * CRAM index 17 is populated nonzero. Entry 19's link byte 0 terminates.
 *
 * Source-derived expected counter tuple, from the documented per-line entry
 * limit and 8-line sprite height, never from emulator output:
 *   sprite_visited        = 20 entries * 224 enabled lines = 4480
 *   sprite_drawn          = 20 drawn sprites * 8 lines = 160
 *   sprite_clipped        = 0
 *   sprite_overflow_lines = 0
 *   sprite_pixels         = 20 * 8 * 8 = 1280
 *   plane_a_pixels        > 0
 */
        .cpu 68000
        .text

        .macro  spr y,x,w,link,tile,pal /* one sprite entry, screen coordinates */
        .word   (\y)+128
        .byte   (((\w)-1)<<2),(\link)
        .word   ((\pal)<<13)+(\tile)
        .word   (\x)+128
        .endm

        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP SPR OVR CTL"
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
        lea     sat(%pc),%a2
        moveq   #(20*4)-1,%d1
satload: move.w (%a2)+,0x00c00000      /* copy the authored SAT block */
        dbf     %d1,satload

        move.w  #0x8144,0x00c00004      /* register 1: Mode 5, display on */

done:   bra.s   done

sat:    .set    i,0
        .rept   20
        .set    lk,i+1
        .ifeq   i-19
        .set    lk,0                    /* entry 19: link 0 terminates the list */
        .endif
        spr     64,32+8*i,1,lk,1,1
        .set    i,i+1
        .endr
