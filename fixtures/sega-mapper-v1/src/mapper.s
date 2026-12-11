/* SPDX-License-Identifier: MIT
 * Original, asset-free Genewhip Sega mapper fixture source.
 *
 * A 1 MiB image with two 512 KiB pages. The header declares "SEGA SSF" so the
 * host can select GW_MAPPER_PROFILE_SEGA_512K_8BANK. At reset the program
 * selects page 0 into slot 1 with a byte write to 0x00a130f3, reads the word at
 * 0x00080400 (slot 1, offset 0x400) and writes it to CRAM entry 0, so the
 * backdrop is 0x06ec. It writes page 0 to 0x00ff0010 and holds for eight VBlank
 * edges, then selects page 1, reads 0x0224, writes marker 1 and holds again.
 *
 * The marker words are authored source constants, not values derived from a run.
 */
        .cpu 68000
        .text
        .org    0x0000
        .long   0x00ffff00
        .long   0x00000200

        .org    0x0100
        .ascii  "SEGA SSF        "
        .ascii  "(C)26 GENEWHIP  "
        .ascii  "GENEWHIP SEGA MAPP"
        .space  30
        .ascii  "GENEWHIP SEGA MAPP"
        .space  30
        .ascii  "GM 00000000-00"
        .word   0
        .ascii  "J               "
        .long   0x00000000              /* ROM start */
        .long   0x003fffff              /* ROM end (last address the console sees) */
        .long   0x00ff0000              /* RAM start */
        .long   0x00ffffff              /* RAM end */
        .ascii  "            "          /* no extra memory */
        .space  52
        .ascii  "JUE             "

        .org    0x0200
reset:
        move.w  #0x2700,%sr
        lea     0x00c00000,%a0          /* VDP data port */
        lea     0x00c00004,%a1          /* VDP control port */
        move.w  #0x8004,(%a1)           /* display enabled */
        move.w  #0x8144,(%a1)
        move.w  #0x8230,(%a1)
        move.w  #0x8407,(%a1)
        move.w  #0x8f02,(%a1)           /* auto-increment 2 */
        move.w  #0x8700,(%a1)           /* backdrop uses CRAM entry 0 */
        bra     main                    /* jump over the page-0 marker */

        .org    0x0400
page0_marker:
        .word   0x06ec                  /* page 0 marker, visible at slot1+0x400 */

        .org    0x0500
main:
        /* page 0 */
        move.b  #0,0x00a130f3           /* select page 0 in slot 1 */
        move.w  0x00080400,%d2          /* read page marker through slot 1 */
        move.l  #0xc0000000,(%a1)       /* CRAM entry 0, code 3 */
        move.w  %d2,(%a0)
        move.w  #0,0x00ff0010           /* authored RAM marker 0 */
        moveq   #7,%d1
hold0:
poll0_set:
        move.w  (%a1),%d0
        btst    #3,%d0                  /* VBlank flag */
        beq.s   poll0_set
poll0_clear:
        move.w  (%a1),%d0
        btst    #3,%d0
        bne.s   poll0_clear
        dbra    %d1,hold0

        /* page 1 */
        move.b  #1,0x00a130f3           /* select page 1 in slot 1 */
        move.w  0x00080400,%d2          /* read page marker through slot 1 */
        move.l  #0xc0000000,(%a1)       /* CRAM entry 0, code 3 */
        move.w  %d2,(%a0)
        move.w  #1,0x00ff0010           /* authored RAM marker 1 */
        moveq   #7,%d1
hold1:
poll1_set:
        move.w  (%a1),%d0
        btst    #3,%d0
        beq.s   poll1_set
poll1_clear:
        move.w  (%a1),%d0
        btst    #3,%d0
        bne.s   poll1_clear
        dbra    %d1,hold1

        bra     main

        .org    0x080400
page1_marker:
        .word   0x0224                  /* page 1 marker, visible at slot1+0x400 */

        .org    0x0fffff
        .byte   0xff
