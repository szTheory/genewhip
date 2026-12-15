/* SPDX-License-Identifier: MIT
 * Original Genewhip progression-static-frame fixture (plan GW-18-02). Documented
 * rule (OC-1): H40 display; register 15 auto-increment 2; register 12 = 0x8C81;
 * register 2 plane A base 0x30; register 7 backdrop index 0. CRAM entry 0 is the
 * nonzero blue backdrop 0x0E00 and CRAM entry 1 is red 0x000E. Tile 1 is a solid
 * nonzero colour (pattern 0x1111) sampled by plane A row 0 (tile 1, palette line
 * 0). After display is enabled the guest enters a tight loop that increments a
 * 32-bit work-RAM counter at 0x00ff0000 and never writes the VDP again, so the
 * composed field is fixed after setup.
 *
 * Source-derived expected hash signature, from the fixed VDP content and the
 * authored loop (never from Genewhip output):
 *   newest fnv1a64 != the all-zero hash (the field is never black)
 *   at most one setup transition at field 0, then every field hash identical
 *   distinct fnv1a64 <= 2
 *   trailing identical run >= 120
 *   stop_reason == 0
 *   work RAM nonzero (ram_fnv1a64 != the all-zero 64 KiB digest)
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP PRG STATIC"
        .org    0x01f0
        .ascii  "JUE"

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */
        move.w  #0x8f02,0x00c00004      /* register 15: auto-increment 2 */
        move.w  #0x8c81,0x00c00004      /* register 12: H40, RS0 = RS1 */
        move.w  #0x8230,0x00c00004      /* register 2: plane A base 0x30 */
        move.w  #0x8700,0x00c00004      /* register 7: backdrop index 0 */

        move.l  #0xc0000000,0x00c00004  /* CRAM write, address 0 */
        move.w  #0x0e00,0x00c00000      /* entry 0: nonzero blue backdrop */
        move.w  #0x000e,0x00c00000      /* entry 1: red (plane A palette 0) */

        move.l  #0x40200000,0x00c00004  /* VRAM write, tile 1 at 0x0020 */
        moveq   #15,%d1
tile:   move.w  #0x1111,0x00c00000      /* colour 1 in both nibbles */
        dbf     %d1,tile

        move.l  #0x40000003,0x00c00004  /* VRAM write, plane A 0xc000 */
        moveq   #31,%d1
row:    move.w  #0x0001,0x00c00000      /* tile 1, palette line 0 */
        dbf     %d1,row

        move.w  #0x8144,0x00c00004      /* register 1: Mode 5, display on */

loop:   addq.l  #1,0x00ff0000           /* work-RAM counter; no VDP writes */
        bra.s   loop
