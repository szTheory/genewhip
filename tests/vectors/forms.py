#!/usr/bin/env python3
"""The one sub-form classifier for the M68000 vector lane; standard library only.

Register and memory (or register and immediate) variants of one mnemonic are
separate sub-forms so that each denominator is visible. This module is imported
by the runner, the inventory generator and the report tools; there is exactly
one classifier.
"""

SR_FORMS = {0x003C: "ORItoCCR", 0x007C: "ORItoSR", 0x023C: "ANDItoCCR", 0x027C: "ANDItoSR",
            0x0A3C: "EORItoCCR", 0x0A7C: "EORItoSR"}
BIT_NAMES = ["BTST", "BCHG", "BCLR", "BSET"]
SHIFT_NAMES = ["AS", "LS", "ROX", "RO"]


def sub_form(op):
    """Mnemonic form of an opcode word, from the M68000PRM encoding groups.

    Register and memory (or register and immediate) variants of one mnemonic are
    separate sub-forms so that each denominator is visible."""
    group = op >> 12
    if op in SR_FORMS:
        return SR_FORMS[op]
    # Line 1010/1111 exception frames (classified, never dispatched).
    if group == 0xA:
        return "LINEA"
    if group == 0xF:
        return "LINEF"
    # Newly admitted families whose encodings would otherwise be swallowed by
    # the generic group 4/8/9/B/C/D handlers below.
    if op & 0xF130 == 0xD100 and (op >> 6) & 3 != 3:
        return "ADDX.mem" if op & 0x8 else "ADDX.reg"
    if op & 0xF130 == 0x9100 and (op >> 6) & 3 != 3:
        return "SUBX.mem" if op & 0x8 else "SUBX.reg"
    if op & 0xF1F8 == 0xC100:
        return "ABCD.reg"
    if op & 0xF1F8 == 0xC108:
        return "ABCD.mem"
    if op & 0xF1F8 == 0x8100:
        return "SBCD.reg"
    if op & 0xF1F8 == 0x8108:
        return "SBCD.mem"
    if op & 0xFFC0 == 0x4800:
        return "NBCD"
    if op & 0xFFC0 == 0x4000:
        return "NEGX.b"
    if op & 0xFFC0 == 0x4040:
        return "NEGX.w"
    if op & 0xFFC0 == 0x4080:
        return "NEGX.l"
    if op & 0xF1F8 == 0xC140:
        return "EXG.DD"
    if op & 0xF1F8 == 0xC148:
        return "EXG.AA"
    if op & 0xF1F8 == 0xC188:
        return "EXG.DA"
    # MOVEP carries its word/long selector in bit 6, so the mask must keep it.
    movep = op & 0xF178
    if movep == 0x0108:
        return "MOVEP.w"
    if movep == 0x0148:
        return "MOVEP.l"
    # Stack and system instructions (before JSR/JMP and the group handlers).
    if op & 0xFFF8 == 0x4E50:
        return "LINK.A7" if op & 7 == 7 else "LINK"
    if op & 0xFFF8 == 0x4E58:
        return "UNLINK.A7" if op & 7 == 7 else "UNLINK"
    if op & 0xF0F8 == 0x50C8:
        return "DBcc"
    if op & 0xF0F8 == 0x50C0:
        return "Scc.reg"
    if op & 0xF0C0 == 0x50C0 and (op >> 3) & 7 >= 2:
        return "Scc.mem"
    if op & 0xF1C0 == 0x4180:
        return "CHK"
    if op & 0xF1C0 == 0x81C0:
        return "DIVS"
    if op & 0xF1C0 == 0x80C0:
        return "DIVU"
    if op & 0xF1C0 == 0xC1C0:
        return "MULS"
    if op & 0xF1C0 == 0xC0C0:
        return "MULU"
    if op == 0x4E73:
        return "RTE"
    if op == 0x4E77:
        return "RTR"
    if op == 0x4E72:
        return "STOP"
    if op == 0x4E70:
        return "RESET"
    if op == 0x4E76:
        return "TRAPV"
    if op & 0xFFF0 == 0x4E40:
        return "TRAP"
    if op & 0xFFC0 == 0x4AC0:
        return "TAS"
    if op & 0xFFF8 == 0x4E68:
        return "MOVEfromUSP"
    if op & 0xFFF8 == 0x4E60:
        return "MOVEtoUSP"
    if group in (1, 2, 3):
        return "MOVEA" if (op >> 6) & 7 == 1 else "MOVE"
    if op & 0xF100 == 0x7000:
        return "MOVEQ"
    if op == 0x4E71:
        return "NOP"
    if op == 0x4E75:
        return "RTS"
    if op & 0xFFC0 == 0x4E80:
        return "JSR"
    if op & 0xFFC0 == 0x4EC0:
        return "JMP"
    if op & 0xF1C0 == 0x41C0:
        return "LEA"
    if op & 0xFF00 == 0x4200 and op & 0xC0 != 0xC0:
        return "CLR"
    if op & 0xFF00 == 0x4A00 and op & 0xC0 != 0xC0:
        return "TST"
    if op & 0xFF00 == 0x4400 and op & 0xC0 != 0xC0:
        return "NEG"
    if op & 0xFF00 == 0x4600 and op & 0xC0 != 0xC0:
        return "NOT"
    if op & 0xFFC0 == 0x40C0:
        return "MOVEfromSR"
    if op & 0xFFC0 == 0x44C0:
        return "MOVEtoCCR"
    if op & 0xFFC0 == 0x46C0:
        return "MOVEtoSR"
    if op & 0xFFF8 in (0x4880, 0x48C0):
        return "EXT"
    if op & 0xFFC0 == 0x4840 and op & 0x38 != 0:
        return "PEA"
    if op & 0xFFF8 == 0x4840:
        return "SWAP"
    if op & 0xFB80 == 0x4880:
        return "MOVEM.l" if op & 0x40 else "MOVEM.w"
    if group == 6:
        cond = (op >> 8) & 15
        return "BRA" if cond == 0 else "BSR" if cond == 1 else "Bcc"
    if op & 0xF000 == 0x5000 and op & 0xC0 != 0xC0:
        return "SUBQ" if op & 0x100 else "ADDQ"
    if group == 0 and op & 0xF100 == 0x0100 and (op >> 3) & 7 != 1:
        return BIT_NAMES[(op >> 6) & 3] + ".reg"
    if group == 0 and op & 0xFF00 == 0x0800:
        return BIT_NAMES[(op >> 6) & 3] + ".imm"
    immediates = {0x0600: "ADDI", 0x0400: "SUBI", 0x0C00: "CMPI", 0x0200: "ANDI", 0x0000: "ORI",
                  0x0A00: "EORI"}
    if group == 0 and op & 0xC0 != 0xC0 and op & 0xFF00 in immediates:
        return immediates[op & 0xFF00]
    if group == 0xE:
        if (op >> 6) & 3 == 3:
            return SHIFT_NAMES[(op >> 9) & 3] + ("L" if op & 0x100 else "R") + ".mem"
        return SHIFT_NAMES[(op >> 3) & 3] + ("L" if op & 0x100 else "R")
    if group == 0xB and (op >> 6) & 7 in (4, 5, 6):
        return "CMPM" if (op >> 3) & 7 == 1 else "EOR"
    if group in (0x8, 0xC) and (op >> 6) & 7 not in (3, 7):
        if (op >> 6) & 7 >= 4 and (op >> 3) & 7 in (0, 1):
            return "other"
        return "OR" if group == 0x8 else "AND"
    arithmetic = {0xD: "ADD", 0x9: "SUB", 0xB: "CMP"}
    if group in arithmetic:
        return arithmetic[group] + ("A" if (op >> 6) & 3 == 3 else "")
    return "other"
