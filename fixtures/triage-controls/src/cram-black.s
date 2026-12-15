/* SPDX-License-Identifier: MIT
 * Original Genewhip triage CRAM-black negative control (plan GW-14-05).
 * Documented VDP setup with the display enabled, but CRAM entry 0 and 1 stay
 * zero and every name-table entry stays transparent, so the composed field is
 * uniformly black. Authored source; no commercial compatibility claim.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP TRIAGE BLACK"
        .org    0x01f0
        .ascii  "JUE"

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */
        move.w  #0x8f02,0x00c00004      /* register 15: auto-increment 2 */
        move.w  #0x8c81,0x00c00004      /* register 12: H40, RS0 = RS1 */
        move.w  #0x8230,0x00c00004      /* register 2: plane A base 0x30 */
        move.w  #0x8700,0x00c00004      /* register 7: backdrop index 0 */
        move.w  #0x8144,0x00c00004      /* register 1: Mode 5, display on */

done:   bra.s   done
