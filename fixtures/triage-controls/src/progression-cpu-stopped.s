/* SPDX-License-Identifier: MIT
 * Original Genewhip progression-cpu-stopped fixture (plan GW-18-02). Documented
 * rule (OC-1): identical visual setup to progression-static-frame (nonzero blue
 * backdrop CRAM entry 0 = 0x0E00, red CRAM entry 1 = 0x000E, tile 1 solid
 * colour 0x1111, plane A row 0 populated, display on), then the guest executes
 * stop #0x2700 with interrupts masked and no wake source. The CPU halts while
 * the VDP keeps publishing the last frame, so the field stays fixed after the
 * stop. Unlike progression-static-frame the guest never writes work RAM.
 *
 * Source-derived expected hash signature, from the authored source and the
 * documented stop semantics (never from Genewhip output):
 *   newest fnv1a64 != the all-zero hash (the field is never black)
 *   stop_reason == 1 (GW_STOP_CPU_STOPPED)
 *   trailing identical run >= 120
 *   plane A pixels > 0
 *   work RAM equals the all-zero 64 KiB digest (ram_fnv1a64)
 * progression-static-frame is the control: the same pixels with a running loop
 * and stop_reason 0.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP PRG CPUSTOP"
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

        stop    #0x2700                 /* halt: mask 7, no wake source */
done:   bra.s   done                    /* unreachable terminal branch */
