/* SPDX-License-Identifier: MIT
 * Original Genewhip progression-advance fixture (plan GW-18-02). Documented rule
 * (OC-1): the same H40 display, nonzero blue backdrop (CRAM entry 0 = 0x0E00),
 * plane A row 0 and display setup as progression-static-frame, but tile 1 uses
 * pattern 0x1212 so every pixel samples colour 1 or colour 2, and CRAM entry 1
 * (red 0x000E) and entry 2 (green 0x00E0) are both nonzero. Each iteration the
 * guest increments a 32-bit work-RAM counter at 0x00ff0000, rewinds the CRAM
 * write address to entry 1 and writes the full 32-bit counter with one move.l;
 * the bus splits that into two 16-bit data-port writes, so the high half lands
 * in entry 1 and the low half in entry 2.
 *
 * Source-derived expected hash signature, from the authored loop (never from
 * Genewhip output):
 *   newest fnv1a64 != the all-zero hash (the field is never black)
 *   the trailing identical run is below STATIC_RUN (120)
 *   the trailing 60-field distinct-hash set exceeds STRIPE_SET_MAX (4)
 *   stop_reason == 0
 *   work RAM nonzero (ram_fnv1a64 != the all-zero 64 KiB digest)
 * The sampled counter is not field-synchronous, so no exact per-field value or
 * exact 300-distinct-hash count is claimed.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP PRG ADVANCE"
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
        move.w  #0x000e,0x00c00000      /* entry 1: red */
        move.w  #0x00e0,0x00c00000      /* entry 2: green */

        move.l  #0x40200000,0x00c00004  /* VRAM write, tile 1 at 0x0020 */
        moveq   #15,%d1
tile:   move.w  #0x1212,0x00c00000      /* pixels sample colour 1 or colour 2 */
        dbf     %d1,tile

        move.l  #0x40000003,0x00c00004  /* VRAM write, plane A 0xc000 */
        moveq   #31,%d1
row:    move.w  #0x0001,0x00c00000      /* tile 1, palette line 0 */
        dbf     %d1,row

        move.w  #0x8144,0x00c00004      /* register 1: Mode 5, display on */

loop:
        addq.l  #1,0x00ff0000           /* advance the 32-bit counter */
        move.l  #0xc0020000,0x00c00004  /* CRAM write, address 2 (entry 1) */
        move.l  0x00ff0000,0x00c00000   /* high half -> entry 1, low -> entry 2 */
        bra.s   loop
