/* SPDX-License-Identifier: MIT
 * One-field SECAM-policy negative: the triage control cloned verbatim with only
 * the region declaration at 0x1f0 changed. No distinct SECAM header code is
 * documented; `8` is the documented new-style Europe-only 50 Hz declaration,
 * recorded here as SECAM by policy rather than as a hardware fact.
 * Original Genewhip triage positive control (plan GW-14-05). Authored 68000
 * source only: documented VDP setup, plane A row 0 filled with tile 1, then one
 * bounded CRAM rewrite from red to blue. The named visible transition is that
 * single CRAM entry 1 rewrite; there is no title-conditional behavior and no
 * commercial compatibility claim.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP TRIAGE CTRL"
        .org    0x01f0
        .ascii  "8  "

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */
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

        move.l  #0x00020000,%d0          /* bounded delay before the transition */
delay:  subq.l  #1,%d0
        bne.s   delay

        move.l  #0xc0020000,0x00c00004  /* CRAM write, address 2 (entry 1) */
        move.w  #0x0e00,0x00c00000      /* named transition: red -> blue */

done:   bra.s   done
