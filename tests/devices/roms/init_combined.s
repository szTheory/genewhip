/* SPDX-License-Identifier: MIT
 * Original Genewhip combined bus-window fixture (plan GW-41-01).
 * Exercises both Phase 41 gaps in one run: the byte-only serial register block
 * at 0xA1000F..0xA1001F (writes ignored, reads from the documented reset table)
 * and the 68000 word/long access lane into Z80 RAM at 0xA00000..0xA03FFF.
 * Every expected value is source-derived from the cited register maps:
 * Sega Technical Overview 1.00 pp.74/77 and Charles MacDonald gen-hw.txt v0.8
 * sections 1.2/3.0 (word writes store only the MSB, word reads duplicate the
 * addressed byte; serial reset table TxDATA 0xFF, RxDATA 0x00, S-CTRL 0x00).
 * No emulator output is an oracle.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP INIT COMBINED"
        .org    0x01f0
        .ascii  "JUE"

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */

        /* Port control latches written before the serial block. */
        move.b  #0x40,0x00a10009
        move.b  #0x40,0x00a1000b

        /* Serial-block writes complete and must not touch the control latches. */
        move.b  #0x00,0x00a10013
        move.b  #0x00,0x00a10019
        move.b  #0x00,0x00a1001f

        /* Serial reads return the reset table; the port-1 latch is untouched. */
        move.b  0x00a1000f,%d0
        move.b  %d0,0x00ff0000
        move.b  0x00a10011,%d0
        move.b  %d0,0x00ff0002
        move.b  0x00a10013,%d0
        move.b  %d0,0x00ff0004
        move.b  0x00a1000b,%d0
        move.b  %d0,0x00ff0006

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
        move.b  %d0,0x00ff0010
        move.b  0x00a00001,%d0
        move.b  %d0,0x00ff0012
        move.w  0x00a00000,%d0
        move.w  %d0,0x00ff0014

        /* Seed four bytes, then prove a long write is two MSB-only words. */
        move.b  #0xee,0x00a00010
        move.b  #0xee,0x00a00011
        move.b  #0xee,0x00a00012
        move.b  #0xee,0x00a00013
        move.l  #0x12345678,0x00a00010
        move.b  0x00a00010,%d0
        move.b  %d0,0x00ff0016
        move.b  0x00a00011,%d0
        move.b  %d0,0x00ff0018
        move.b  0x00a00012,%d0
        move.b  %d0,0x00ff001a
        move.b  0x00a00013,%d0
        move.b  %d0,0x00ff001c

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
