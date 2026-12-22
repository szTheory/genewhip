/* SPDX-License-Identifier: MIT
 * Original Genewhip Z80 RAM word-lane fixture (plan GW-41-01).
 * Exercises the 68000 word/long access lane into Z80 RAM at 0xA00000..0xA03FFF.
 * Expected values are source-derived from Charles MacDonald gen-hw.txt v0.8
 * section 1.2: a word write stores only the MSB at the addressed byte and
 * leaves the next byte unchanged; a word read duplicates the addressed byte
 * into both halves; a long access is the existing two-word split. No emulator
 * output is an oracle.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP Z80 RAM WORD"
        .org    0x01f0
        .ascii  "JUE"

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */

        /* Hold the Z80 in reset and request the 68000 bus. */
        move.w  #0x0000,0x00a11200
        move.w  #0x0100,0x00a11100
poll:
        move.w  0x00a11100,%d0
        btst    #8,%d0
        bne.s   poll

        /* Seed four bytes, then prove a word write stores only the MSB. */
        move.b  #0xaa,0x00a00000
        move.b  #0xbb,0x00a00001
        move.b  #0xcc,0x00a00002
        move.b  #0xdd,0x00a00003
        move.w  #0x1234,0x00a00000
        move.b  0x00a00000,%d0
        move.b  %d0,0x00ff0000
        move.b  0x00a00001,%d0
        move.b  %d0,0x00ff0002
        move.w  0x00a00000,%d0
        move.w  %d0,0x00ff0004

        /* Seed four bytes, then prove a long write is two MSB-only words. */
        move.b  #0xee,0x00a00010
        move.b  #0xee,0x00a00011
        move.b  #0xee,0x00a00012
        move.b  #0xee,0x00a00013
        move.l  #0x12345678,0x00a00010
        move.b  0x00a00010,%d0
        move.b  %d0,0x00ff0006
        move.b  0x00a00011,%d0
        move.b  %d0,0x00ff0008
        move.b  0x00a00012,%d0
        move.b  %d0,0x00ff000a
        move.b  0x00a00013,%d0
        move.b  %d0,0x00ff000c

        /* The 8 KiB window mirrors: 0xA02000 aliases 0xA00000. */
        move.b  #0x11,0x00a00000
        move.b  #0xa5,0x00a02000
        move.b  0x00a00000,%d0
        move.b  %d0,0x00ff0020

        /* 0xA03000 is distinct from 0xA00000 only under the 0x1FFF mask; a
         * 0x0FFF mask would alias them. */
        move.b  #0x22,0x00a03000
        move.b  0x00a00000,%d0
        move.b  %d0,0x00ff0022

        /* Upper boundary: a word write at 0xA03FFE stores the MSB and leaves
         * the last byte at 0xA03FFF unchanged. */
        move.b  #0x11,0x00a03ffe
        move.b  #0x22,0x00a03fff
        move.w  #0x3344,0x00a03ffe
        move.b  0x00a03ffe,%d0
        move.b  %d0,0x00ff0024
        move.b  0x00a03fff,%d0
        move.b  %d0,0x00ff0026

        /* Release the bus. */
        move.w  #0x0000,0x00a11100

        /* VDP display setup cloned from the triage control. */
        move.w  #0x8f02,0x00c00004      /* register 15: auto-increment 2 */
        move.w  #0x8c81,0x00c00004      /* register 12: H40, RS0 = RS1 */
        move.w  #0x8230,0x00c00004      /* register 2: plane A base 0x30 */
        move.w  #0x8700,0x00c00004      /* register 7: backdrop index 0 */

        move.l  #0xc0000000,0x00c00004  /* CRAM write, address 0 */
        move.w  #0x0000,0x00c00000      /* entry 0: black backdrop */
        move.w  #0x000e,0x00c00000      /* entry 1: red */

        move.l  #0x40200000,0x00c00004  /* VRAM write, tile 1 at 0x0020 */
        moveq   #15,%d1
tile:   move.w  #0x1111,0x00c00000      /* colour 1 in both nibbles */
        dbf     %d1,tile

        move.l  #0x40000003,0x00c00004  /* VRAM write, plane A 0xc000 */
        moveq   #31,%d1
row:    move.w  #0x0001,0x00c00000      /* tile 1, palette line 0 */
        dbf     %d1,row

        move.w  #0x8144,0x00c00004      /* register 1: Mode 5, display on */

done:   bra.s   done
