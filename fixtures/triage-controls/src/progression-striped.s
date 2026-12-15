/* SPDX-License-Identifier: MIT
 * Original Genewhip progression-striped fixture (plan GW-18-02). Documented rule
 * (OC-1): the same H40 display, nonzero blue backdrop (CRAM entry 0 = 0x0E00),
 * plane A row 0 and display setup as progression-static-frame, with tile 1 a
 * solid nonzero colour (0x1111) sampled from CRAM entry 1. The VDP vertical
 * interrupt is enabled (register 1 = 0x64) and the level-6 handler, once per
 * VBlank, increments a 32-bit work-RAM counter at 0x00ff0000, rewinds the CRAM
 * write address to entry 1 and writes one of two nonzero visible colours from
 * the counter's low bit: red 0x000E when the bit is clear, green 0x00E0 when it
 * is set. Because the write happens during VBlank, each whole field is one
 * colour. The colour conversion ignores CRAM bit 0, so neither phase renders
 * black; the field therefore takes at most two hashes and is never black.
 *
 * Source-derived expected hash signature, from the authored interrupt handler
 * and the documented field cadence (never from Genewhip output):
 *   newest fnv1a64 != the all-zero hash (the field is never black)
 *   at most 2 distinct hashes in the trailing 60-field window
 *   at least 8 adjacent hash changes in that window (the low bit flips per VINT)
 *   trailing identical run below STATIC_RUN (120)
 *   stop_reason == 0
 *   work RAM nonzero (ram_fnv1a64 != the all-zero 64 KiB digest)
 * The low bit is not field-synchronous with the sampled field boundary, so no
 * strict alternation period is claimed; only the closed-set and change-count
 * properties are asserted.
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
        .ascii  "GENEWHIP PRG STRIPE"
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

        move.l  #0x40200000,0x00c00004  /* VRAM write, tile 1 at 0x0020 */
        moveq   #15,%d1
tile:   move.w  #0x1111,0x00c00000      /* colour 1 in both nibbles */
        dbf     %d1,tile

        move.l  #0x40000003,0x00c00004  /* VRAM write, plane A 0xc000 */
        moveq   #31,%d1
row:    move.w  #0x0001,0x00c00000      /* tile 1, palette line 0 */
        dbf     %d1,row

        move.w  #0x8164,0x00c00004      /* register 1: Mode 5, display on, IE0 */
        move.w  #0x2000,%sr             /* accept interrupts */
done:   bra.s   done

        .org    0x0340                  /* handler addresses are fixed: no relocations */
hint:   rte

        .org    0x0350
spurious:
        rte

        .org    0x0360
vint:   addq.l  #1,0x00ff0000           /* one counter step per field */
        move.l  #0xc0020000,0x00c00004  /* CRAM write, address 2 (entry 1) */
        move.l  0x00ff0000,%d0
        andi.l  #1,%d0                  /* counter low bit */
        beq.s   red
        move.w  #0x00e0,0x00c00000      /* bit set: green */
        rte
red:    move.w  #0x000e,0x00c00000      /* bit clear: red */
        rte
