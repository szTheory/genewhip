/* SPDX-License-Identifier: MIT
 * Original Genewhip triage unsupported-mode negative control (plan GW-14-05).
 * Documented VDP setup that selects interlaced output (register 12 = 0x02).
 * The core's documented D-23 policy models only V28 non-interlaced Mode 5, so
 * the run stops with the sticky unsupported-state reason and the register/value
 * fault address. Authored source; no commercial compatibility claim.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00              /* initial stack in work RAM */
        .long   0x00000200              /* reset vector */
        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP TRIAGE MODE"
        .org    0x01f0
        .ascii  "JUE"

        .org    0x0200
start:
        move.w  #0x2700,%sr              /* supervisor, interrupts masked */
        move.w  #0x8f02,0x00c00004      /* register 15: auto-increment 2 */
        move.w  #0x8c02,0x00c00004      /* register 12: interlace, unsupported */

done:   bra.s   done
