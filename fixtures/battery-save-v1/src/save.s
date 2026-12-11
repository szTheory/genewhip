/* SPDX-License-Identifier: MIT
 * Original, asset-free Genewhip battery-save fixture source.
 *
 * The program declares the Phase 10 save profile in its header (extra memory
 * RA/E0/20, 0x00200000..0x00201fff), enables the SRAM lane through 0x00a130f1,
 * reads the prior word and branches to one of three authored states:
 *   fresh     (word 0) -> write 1, marker 0, CRAM entry 0 = 0x000e (red)
 *   continued (word 1) -> write 2, marker 1, CRAM entry 0 = 0x00e0 (green)
 *   residue   (other)  -> write 3, marker 2, CRAM entry 0 = 0x0e00 (blue)
 * The marker lives at 0x00ff0010. No emulator-derived value is encoded here.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00
        .long   0x00000200

        .org    0x0100
        .ascii  "SEGA MEGA DRIVE "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP BATTERY SV"
        .space  29
        .ascii  "GENEWHIP BATTERY SV"
        .space  29
        .ascii  "GM 00000000-00"
        .word   0
        .ascii  "J               "
        .long   0x00000000              /* ROM start */
        .long   0x00003fff              /* ROM end */
        .long   0x00ff0000              /* RAM start */
        .long   0x00ffffff              /* RAM end */
        .ascii  "RA"                    /* extra memory: linear 16-bit battery-backed lane (0xE0) */
        .byte   0xe0
        .byte   0x20
        .long   0x00200000              /* extra memory start */
        .long   0x00201fff              /* extra memory end */
        .space  52
        .ascii  "JUE             "

        .org    0x0200
reset:
        move.w  #0x2700,%sr
        lea     0x00c00000,%a0          /* VDP data port */
        lea     0x00c00004,%a1          /* VDP control port */
        move.w  #0x8144,(%a1)           /* display enabled */
        move.w  #0x8f02,(%a1)           /* auto-increment 2 */
        move.w  #0x8700,(%a1)           /* backdrop uses CRAM entry 0 */
        move.b  #1,0x00a130f1           /* enable the battery-backed save lane */

        move.w  0x00200000,%d0          /* prior save word */
        move.w  %d0,%d1
        beq.s   state_zero              /* prior word 0 -> fresh */
        subq.w  #1,%d1
        beq.s   state_one               /* prior word 1 -> continued */
        bra.s   state_other

state_zero:
        move.w  #1,0x00200000
        move.w  #0,0x00ff0010
        move.w  #0x000e,%d2
        bra.s   set_cram

state_one:
        move.w  #2,0x00200000
        move.w  #1,0x00ff0010
        move.w  #0x00e0,%d2
        bra.s   set_cram

state_other:
        move.w  #3,0x00200000
        move.w  #2,0x00ff0010
        move.w  #0x0e00,%d2

set_cram:
        move.l  #0xc0000000,(%a1)       /* CRAM entry 0, code 3 */
        move.w  %d2,(%a0)

loop:
        move.w  (%a1),%d0
        btst    #3,%d0                  /* hold after VBlank */
        beq.s   loop
        bra.s   loop

        .org    0x3fff
        .byte   0xff
