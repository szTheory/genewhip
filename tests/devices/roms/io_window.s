/* SPDX-License-Identifier: MIT
 * Original Genewhip serial-window fixture (plan GW-41-01).
 * Exercises only the byte-only serial register block at 0xA1000F..0xA1001F:
 * writes complete and are ignored, reads return the documented reset table.
 * Expected values are source-derived from Sega Technical Overview 1.00 pp.74/77
 * and Charles MacDonald gen-hw.txt v0.8 section 3.0 (TxDATA 0xFF, RxDATA 0x00,
 * S-CTRL 0x00); the port-1 control latch keeps the value written after the
 * serial block. No emulator output is an oracle.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP IO WINDOW"
        .org    0x01f0
        .ascii  "JUE"

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */

        /* Port control latches written before the serial block. */
        move.b  #0x40,0x00a10009
        move.b  #0x40,0x00a1000b

        /* Non-zero serial writes complete and must neither change a read value
         * nor touch either control latch. A stored-write regression would make
         * the 0x5A visible in the reads below. */
        move.b  #0x5a,0x00a1000f
        move.b  #0x5a,0x00a10011
        move.b  #0x5a,0x00a10013
        move.b  #0x5a,0x00a10015
        move.b  #0x5a,0x00a10017
        move.b  #0x5a,0x00a10019
        move.b  #0x5a,0x00a1001b
        move.b  #0x5a,0x00a1001d
        move.b  #0x5a,0x00a1001f

        /* Reads return the reset table for all three ports. */
        move.b  0x00a1000f,%d0
        move.b  %d0,0x00ff0000
        move.b  0x00a10011,%d0
        move.b  %d0,0x00ff0002
        move.b  0x00a10013,%d0
        move.b  %d0,0x00ff0004
        move.b  0x00a10015,%d0
        move.b  %d0,0x00ff0006
        move.b  0x00a10017,%d0
        move.b  %d0,0x00ff0008
        move.b  0x00a10019,%d0
        move.b  %d0,0x00ff000a
        move.b  0x00a1001b,%d0
        move.b  %d0,0x00ff000c
        move.b  0x00a1001d,%d0
        move.b  %d0,0x00ff000e
        move.b  0x00a1001f,%d0
        move.b  %d0,0x00ff0010

        /* Both port control latches keep the value written before the block. */
        move.b  0x00a10009,%d0
        move.b  %d0,0x00ff0012
        move.b  0x00a1000b,%d0
        move.b  %d0,0x00ff0014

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
