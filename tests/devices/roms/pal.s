/* SPDX-License-Identifier: MIT
 * Original Genewhip region probe. No external assets.
 * RAM bytes at FF0000: version, active-low pad, big-endian field counter.
 */
        .cpu 68000
        .text
        .org 0
        .long 0x00ffff00,0x00000200
        .org 0x100
        .ascii "SEGA MEGA DRIVE "
        .ascii "(C)26 GENEWHIP  "
        .ascii "GENEWHIP REGION PROBE"
        .org 0x150
        .ascii "GENEWHIP REGION PROBE"
        .org 0x180
        .ascii "GM 00000000-00"
        .word 0
        .ascii "J               "
        .long 0,0x3fff,0xff0000,0xffffff
        .org 0x1f0
        .ascii "E               "
        .org 0x200
        move.w #0x2700,%sr
        lea 0xc00000,%a0
        lea 0xc00004,%a1
        move.w #0x8004,(%a1)
        move.w #0x8144,(%a1)
        move.w #0x8700,(%a1)
        move.w #0x8f02,(%a1)
        move.b #0x40,0xa10009
        move.b #0x40,0xa10003
        move.b 0xa10001,%d0
        move.b %d0,0xff0000
        clr.w 0xff0002
        move.w #0x000e,%d1
        andi.b #0xc0,%d0
        cmpi.b #0xc0,%d0
        bne.s paint
        move.w #0x00e0,%d1
paint:
        move.l #0xc0000000,(%a1)
        move.w %d1,(%a0)
wait_blank:
        move.w (%a1),%d0
        btst #3,%d0
        beq.s wait_blank
        addq.w #1,0xff0002
        move.b 0xa10003,%d0
        move.b %d0,0xff0001
        move.w %d1,%d2
        btst #4,%d0
        bne.s draw
        move.w #0x0e00,%d2
draw:
        move.l #0xc0000000,(%a1)
        move.w %d2,(%a0)
wait_active:
        move.w (%a1),%d0
        btst #3,%d0
        bne.s wait_active
        bra.s wait_blank
        .org 0x3fff
        .byte 0xff
