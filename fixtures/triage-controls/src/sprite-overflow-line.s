/* SPDX-License-Identifier: MIT
 * Original Genewhip triage sprite-overflow-line fixture (plan GW-17-02).
 * Documented rule (OC-1): H40 display; sprite table at VRAM 0x1000 (register 5
 * = 0x08); a linked chain of 21 8x8 sprites on screen line 64 at distinct
 * on-screen columns 32 + 8*i for i = 0..20. All 21 are horizontally on-screen
 * (columns 32..199 inside the 0..319 H40 width), so the last one is dropped by
 * the documented H40 per-line entry limit of 20 sprites, not by horizontal
 * clipping or the 320-pixel budget: 21 * 8 = 168 columns spends less than 320.
 * Each sprite is one 8x8 cell (size byte 0) with pattern word 0x2001 = palette
 * line 1, tile 1; CRAM index 17 (palette line 1 colour 1) is populated nonzero.
 * Link bytes are 1..20 and entry 20's link byte 0 terminates the list.
 *
 * Source-derived expected counter tuple, from the documented per-line entry
 * limit and 8-line sprite height, never from emulator output:
 *   sprite_visited        = 21 entries * 224 enabled lines = 4704
 *   sprite_drawn          = 20 drawn sprites * 8 lines = 160
 *   sprite_clipped        = 1 dropped sprite * 8 lines = 8 (> 0)
 *   sprite_overflow_lines = 8 (the eight lines the 21st sprite touches)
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
        .ascii  "GENEWHIP SPR OVRFLOW"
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
        moveq   #(21*4)-1,%d1
satload: move.w (%a2)+,0x00c00000      /* copy the authored SAT block */
        dbf     %d1,satload

        move.w  #0x8144,0x00c00004      /* register 1: Mode 5, display on */

done:   bra.s   done

sat:    .set    i,0
        .rept   21
        .set    lk,i+1
        .ifeq   i-20
        .set    lk,0                    /* entry 20: link 0 terminates the list */
        .endif
        spr     64,32+8*i,1,lk,1,1
        .set    i,i+1
        .endr
